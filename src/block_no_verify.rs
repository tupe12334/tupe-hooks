//! Runs the npm package `block-no-verify` on `Bash` and GitHub tool calls.
//! The rules live in the package. This module starts it and reads its answer.

use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use polyhook::types::{HookEvent, HookEventEvent, HookResponse};

/// The package version, used by the `pnpm` fallback.
const VERSION: &str = "1.4.10";
/// The installed package, relative to HOME.
const INSTALLED: &str = ".local/share/block-no-verify/node_modules/.bin/block-no-verify";
/// Under the 600 s default timeout of a Claude Code command hook, so this error shows first.
const LIMIT: Duration = Duration::from_secs(570);
/// The wait for stderr after exit 2, and for stdin after exit 0.
const SHORT_WAIT: Duration = Duration::from_secs(1);
const POLL: Duration = Duration::from_millis(10);
const EMPTY_REASON: &str = "block-no-verify blocked this call without a reason";

/// Returns a block when the package exits 2. Starts nothing for other events.
pub fn check(event: &HookEvent, raw: &[u8]) -> Result<Option<HookResponse>, Error> {
    if event.event != HookEventEvent::ToolBefore || !is_guarded(event.tool.as_deref()) {
        return Ok(None);
    }
    let command = program(env::var_os("HOME").as_deref());
    Ok(run(command, raw, LIMIT)?.map(|reason| HookResponse::block(&reason)))
}

/// Bash and the GitHub tools. The match ignores case, so no spelling gets past it.
fn is_guarded(tool: Option<&str>) -> bool {
    tool.is_some_and(|tool| {
        let lower = tool.to_ascii_lowercase();
        lower == "bash" || lower.starts_with("mcp__github__")
    })
}

/// The installed package when it is an executable file, else the `pnpm` fallback.
fn program(home: Option<&OsStr>) -> Command {
    let installed = home
        .filter(|home| !home.is_empty())
        .map(|home| Path::new(home).join(INSTALLED))
        .filter(|path| is_executable(path));
    match installed {
        Some(path) => Command::new(path),
        None => {
            let spec = format!("block-no-verify@{VERSION}");
            let mut command = Command::new("pnpm");
            command.args(["dlx", spec.as_str()]);
            command
        }
    }
}

fn is_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

/// Runs `command` with `event` on stdin. `Ok(None)` passes, `Ok(Some(reason))` blocks.
fn run(mut command: Command, event: &[u8], limit: Duration) -> Result<Option<String>, Error> {
    let deadline = Instant::now() + limit;
    let mut child = command
        .stdin(Stdio::piped())
        // The package prints its own JSON here, and that would break the reply.
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(Error::Start)?;

    // Threads do the stdin and stderr I/O, so a big event or stderr cannot block this function.
    let (written_tx, written_rx) = mpsc::channel();
    if let Some(mut stdin) = child.stdin.take() {
        let bytes = event.to_vec();
        thread::spawn(move || {
            let result = stdin.write_all(&bytes);
            drop(stdin);
            let _ = written_tx.send(result);
        });
    }
    let (stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>();
    if let Some(mut stderr) = child.stderr.take() {
        thread::spawn(move || {
            let mut chunk = [0u8; 8192];
            loop {
                match stderr.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stderr_tx.send(chunk[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        });
    }

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::TimedOut);
            }
            Err(e) => return Err(Error::Wait(e)),
        }
    };

    // The stdin and stderr waits end at the deadline too, even if a grandchild holds the pipes.
    let until = (Instant::now() + SHORT_WAIT).min(deadline);
    match status.code() {
        Some(0) => match written_rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(Ok(())) => Ok(None),
            Ok(Err(e)) => Err(Error::Input(e)),
            Err(_) => Err(Error::Input(io::Error::other("the writer did not finish"))),
        },
        // Exit 2 blocks, whatever happened to stdin.
        Some(2) => {
            let reason = text(&collect(&stderr_rx, until));
            Ok(Some(if reason.is_empty() {
                EMPTY_REASON.to_owned()
            } else {
                reason
            }))
        }
        code => Err(Error::Failed {
            code,
            stderr: text(&collect(&stderr_rx, until)),
        }),
    }
}

/// Reads the stderr that arrives before `until`. It returns early when the reader ends.
fn collect(rx: &Receiver<Vec<u8>>, until: Instant) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Ok(chunk) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        bytes.extend(chunk);
    }
    bytes
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// Why the package gave no verdict. The hook shows the error, and the call passes.
#[derive(Debug)]
pub enum Error {
    /// The program could not be started.
    Start(io::Error),
    /// The exit status could not be read.
    Wait(io::Error),
    /// The program exited 0 before the event was fully written.
    Input(io::Error),
    /// An exit code other than 0 or 2, or no exit code (a signal).
    Failed { code: Option<i32>, stderr: String },
    /// The program did not finish within the limit.
    TimedOut,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Start(e) => write!(f, "cannot start the program: {e}"),
            Self::Wait(e) => write!(f, "cannot read the exit status: {e}"),
            Self::Input(e) => write!(f, "the event was not fully written: {e}"),
            Self::Failed { code, stderr } => {
                match code {
                    Some(code) => write!(f, "exit code {code}")?,
                    None => write!(f, "stopped without an exit code")?,
                }
                if stderr.is_empty() {
                    Ok(())
                } else {
                    write!(f, ": {stderr}")
                }
            }
            Self::TimedOut => write!(f, "no result within {} s", LIMIT.as_secs()),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `script` with `sh -c`, in place of the package.
    fn sh(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.args(["-c", script]);
        command
    }

    #[test]
    fn a_hung_program_is_stopped_at_the_limit() {
        let start = Instant::now();
        let result = run(sh("sleep 30"), b"", Duration::from_millis(200));
        assert!(matches!(result, Err(Error::TimedOut)), "{result:?}");
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_grandchild_that_keeps_stderr_open_does_not_hold_the_block() {
        let start = Instant::now();
        let result = run(
            sh("sleep 30 & echo nope >&2; exit 2"),
            b"",
            Duration::from_secs(20),
        );
        assert_eq!(result.unwrap(), Some("nope".to_owned()));
        assert!(start.elapsed() < Duration::from_secs(10));
    }
}
