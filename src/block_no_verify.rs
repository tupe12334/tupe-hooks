//! Runs the npm package `block-no-verify` on `Bash` and GitHub tool calls.
//! The rules live in the package. This module starts it and reads its answer.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use polyhook::types::{HookEvent, HookEventEvent, HookResponse};
use wait_timeout::ChildExt;

use crate::error::BlockNoVerifyError;

/// The package version, used by the `pnpm` fallback.
pub(crate) const VERSION: &str = "1.4.10";
/// The installed package, relative to HOME.
const INSTALLED: &str = ".local/share/block-no-verify/node_modules/.bin/block-no-verify";
/// Under the 600 s default timeout of a Claude Code command hook, so this error shows first.
pub(crate) const LIMIT: Duration = Duration::from_secs(570);
/// The wait for stderr after exit 2, and for stdin after exit 0.
const SHORT_WAIT: Duration = Duration::from_secs(1);

/// The command that installs the package. The error texts name it.
pub(crate) fn install_command() -> String {
    format!("npm install --prefix ~/.local/share/block-no-verify block-no-verify@{VERSION}")
}

/// Returns a block when the package exits 2. Starts nothing for other events.
pub fn check(event: &HookEvent, raw: &[u8]) -> Result<Option<HookResponse>, BlockNoVerifyError> {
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
            // --silent keeps pnpm's progress off stderr, which would become part of the block reason.
            command.args(["--silent", "dlx", spec.as_str()]);
            command
        }
    }
}

/// Whether `path` is an executable file. A failed lookup counts as no, not as an error:
/// an error would skip the check, so `pnpm` runs it instead.
fn is_executable(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(e) => {
            if e.kind() != io::ErrorKind::NotFound {
                eprintln!(
                    "tupe-hooks: block-no-verify: cannot read {}, so pnpm runs the check: {e}",
                    path.display()
                );
            }
            false
        }
    }
}

/// Runs `command` with `event` on stdin. `Ok(None)` passes, `Ok(Some(reason))` blocks.
fn run(
    mut command: Command,
    event: &[u8],
    limit: Duration,
) -> Result<Option<String>, BlockNoVerifyError> {
    let deadline = Instant::now() + limit;
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .stdin(Stdio::piped())
        // The package prints its own JSON here, and that would break the reply.
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|source| BlockNoVerifyError::Start {
            program: program.clone(),
            source,
        })?;

    let (written_rx, stderr_rx) = match start_io(&mut child, event) {
        Ok(channels) => channels,
        Err(source) => {
            return Err(BlockNoVerifyError::Thread {
                source,
                stop: stop(&mut child),
            })
        }
    };

    let status = match child.wait_timeout(limit) {
        Ok(Some(status)) => status,
        Ok(None) => {
            return Err(BlockNoVerifyError::TimedOut {
                stop: stop(&mut child),
            })
        }
        Err(source) => {
            return Err(BlockNoVerifyError::Wait {
                source,
                stop: stop(&mut child),
            })
        }
    };

    // The stdin and stderr waits end at the deadline too, even if a grandchild holds the pipes.
    let until = (Instant::now() + SHORT_WAIT).min(deadline);
    match status.code() {
        Some(0) => match written_rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(Ok(())) => Ok(None),
            Ok(Err(e)) => Err(BlockNoVerifyError::Input(e)),
            Err(_) => Err(BlockNoVerifyError::InputUnfinished),
        },
        // Exit 2 blocks, whatever happened to stdin.
        Some(2) => {
            let reason = collect(&stderr_rx, until);
            Ok(Some(if reason.is_empty() {
                format!(
                    "{program} ended with exit code 2, which blocks this call, but it printed no reason. Ask the user to run: {}",
                    install_command()
                )
            } else {
                reason
            }))
        }
        code => Err(BlockNoVerifyError::Failed {
            code,
            stderr: collect(&stderr_rx, until),
        }),
    }
}

/// The result of the stdin write, and the stderr chunks or the read error.
type IoChannels = (Receiver<io::Result<()>>, Receiver<io::Result<Vec<u8>>>);

/// Starts the threads that write stdin and read stderr. The builder returns an error when the OS
/// cannot start a thread; `thread::spawn` would panic instead.
fn start_io(child: &mut Child, event: &[u8]) -> io::Result<IoChannels> {
    // The threads let a big event or stderr avoid blocking this function.
    let (written_tx, written_rx) = mpsc::channel();
    if let Some(mut stdin) = child.stdin.take() {
        let bytes = event.to_vec();
        thread::Builder::new().spawn(move || {
            let result = stdin.write_all(&bytes);
            drop(stdin);
            let _ = written_tx.send(result);
        })?;
    }
    let (stderr_tx, stderr_rx) = mpsc::channel();
    if let Some(mut stderr) = child.stderr.take() {
        thread::Builder::new().spawn(move || {
            let mut chunk = [0u8; 8192];
            loop {
                match stderr.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if stderr_tx.send(Ok(chunk[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => {
                        let _ = stderr_tx.send(Err(e));
                        break;
                    }
                }
            }
        })?;
    }
    Ok((written_rx, stderr_rx))
}

/// Kills the child and then waits for it. It does not wait after a failed kill: that could block with no limit.
fn stop(child: &mut Child) -> Option<io::Error> {
    child.kill().and_then(|()| child.wait()).err()
}

/// Reads the stderr that arrives before `until`, as trimmed text. It returns early when the reader ends.
/// A read error is added to the text, so the reason still shows what was read.
fn collect(rx: &Receiver<io::Result<Vec<u8>>>, until: Instant) -> String {
    let mut bytes = Vec::new();
    let mut failure = None;
    while let Ok(chunk) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
        match chunk {
            Ok(chunk) => bytes.extend(chunk),
            Err(e) => {
                failure = Some(e);
                break;
            }
        }
    }
    let text = String::from_utf8_lossy(&bytes).trim().to_owned();
    match failure {
        None => text,
        Some(e) => {
            let note = format!("(the rest of stderr could not be read: {e})");
            if text.is_empty() {
                note
            } else {
                format!("{text} {note}")
            }
        }
    }
}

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
        assert!(
            matches!(result, Err(BlockNoVerifyError::TimedOut { stop: None })),
            "{result:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_stderr_read_error_is_added_after_the_text() {
        let (tx, rx) = mpsc::channel();
        tx.send(Ok(b"nope".to_vec())).unwrap();
        tx.send(Err(io::Error::other("boom"))).unwrap();
        let until = Instant::now() + Duration::from_secs(1);
        assert_eq!(
            collect(&rx, until),
            "nope (the rest of stderr could not be read: boom)"
        );
    }

    #[test]
    fn a_failed_stop_is_named_after_the_error() {
        let error = BlockNoVerifyError::TimedOut {
            stop: Some(io::Error::other("boom")),
        };
        assert!(error
            .to_string()
            .ends_with("; the package could not be stopped: boom"));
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

    #[test]
    fn a_program_that_exits_before_reading_stdin_is_reported_at_the_short_wait() {
        let start = Instant::now();
        // `exec 3<&0` keeps the pipe on fd 3. The background sleep gets it as stdin,
        // so nobody reads the 1 MB event and the writer never finishes.
        let event = vec![b'x'; 1 << 20];
        let result = run(
            sh("exec 3<&0; sleep 5 0<&3 & exit 0"),
            &event,
            Duration::from_secs(20),
        );
        assert!(
            matches!(result, Err(BlockNoVerifyError::InputUnfinished)),
            "{result:?}"
        );
        assert!(start.elapsed() < Duration::from_secs(4));
    }
}
