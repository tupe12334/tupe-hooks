//! The failures of the binary that have their own type.

use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::ExitStatus;

use crate::block_no_verify::{install_command, LIMIT};

/// Where a user reports a problem with the hook.
const ISSUES: &str = "https://github.com/tupe12334/tupe-hooks/issues";

/// Why the binary stopped before a hook ran.
#[derive(Debug)]
pub enum Error {
    /// The hook event could not be read from stdin.
    Input(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Input(e) => write!(
                f,
                "cannot read the hook event on stdin, so no hook ran: {e}"
            ),
        }
    }
}

/// A part of the protected paths file that cannot be used, or a HOME that is not set.
#[derive(Debug)]
pub enum PathsFault {
    /// The file is there, but it cannot be read.
    Read { path: PathBuf, source: io::Error },
    /// One line is not UTF-8.
    Encoding {
        path: PathBuf,
        number: usize,
        source: std::str::Utf8Error,
    },
    /// One line is not a usable regular expression.
    Pattern {
        path: PathBuf,
        number: usize,
        source: regex::Error,
    },
    /// HOME is not set or is empty, so the paths file cannot be found.
    NoHome,
}

impl fmt::Display for PathsFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read { path, source } => write!(
                f,
                "cannot read {}, so no path in it is protected. Make it readable. Cause: {source}",
                path.display()
            ),
            Self::Encoding {
                path,
                number,
                source,
            } => write!(
                f,
                "{}:{number} is not UTF-8, so what it names is not protected. Fix the line. Cause: {source}",
                path.display()
            ),
            Self::Pattern {
                path,
                number,
                source,
            } => {
                // The text of `regex::Error` holds the pattern, and the pattern is private.
                // So the cause is a fixed text.
                let cause = match source {
                    regex::Error::CompiledTooBig(_) => "the regular expression is too big",
                    _ => "the regular expression has a syntax error",
                };
                write!(
                    f,
                    "{}:{number} is not a usable pattern, so what it names is not protected. Fix the line. Cause: {cause}",
                    path.display()
                )
            }
            Self::NoHome => f.write_str(
                "HOME is not set, so no path in ~/.claude/hooks/protected-paths.txt is protected. Set HOME.",
            ),
        }
    }
}

impl StdError for PathsFault {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Read { source, .. } => Some(source),
            Self::Encoding { source, .. } => Some(source),
            // The text of `regex::Error` holds the pattern, and the pattern is private.
            // So no source is returned, and a caller that prints the source chain does not show it.
            // The derived `Debug` still holds the pattern: never print it.
            Self::Pattern { .. } | Self::NoHome => None,
        }
    }
}

/// The faults of the protected paths file, in the order of its lines. The other lines still work.
#[derive(Debug)]
pub struct ProtectedPathsError(pub Vec<PathsFault>);

impl fmt::Display for ProtectedPathsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, fault) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{fault}")?;
        }
        Ok(())
    }
}

impl StdError for ProtectedPathsError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.0
            .first()
            .map(|fault| fault as &(dyn StdError + 'static))
    }
}

/// The installed package could not be looked up, so `pnpm` runs the check.
#[derive(Debug)]
pub struct Lookup {
    pub path: PathBuf,
    pub source: io::Error,
}

impl fmt::Display for Lookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "cannot read {}: {}", self.path.display(), self.source)
    }
}

impl StdError for Lookup {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.source)
    }
}

/// Why the rest of the stderr of the package could not be read.
#[derive(Debug)]
pub enum StderrError {
    /// The read failed.
    Read(io::Error),
    /// The reader did not end in time.
    Unfinished,
}

impl fmt::Display for StderrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(e) => write!(f, "{e}"),
            Self::Unfinished => f.write_str("it did not end in time"),
        }
    }
}

impl StdError for StderrError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Read(e) => Some(e),
            Self::Unfinished => None,
        }
    }
}

/// What the package printed to stderr. `error` is set when the rest could not be read.
#[derive(Debug)]
pub struct Stderr {
    pub text: String,
    pub error: Option<StderrError>,
}

impl Stderr {
    pub fn is_empty(&self) -> bool {
        self.text.is_empty() && self.error.is_none()
    }
}

impl fmt::Display for Stderr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)?;
        if let Some(error) = &self.error {
            let space = if self.text.is_empty() { "" } else { " " };
            let fault = BlockFault::CutStderr(error);
            write!(f, "{space}({fault})")?;
        }
        Ok(())
    }
}

/// The package exited 2, so it blocks the call. `lookup` is set when `pnpm` ran in its place.
#[derive(Debug)]
pub struct Blocked {
    pub program: String,
    pub stderr: Stderr,
    pub lookup: Option<Lookup>,
}

impl Blocked {
    /// The faults behind the block, in the order they are reported.
    pub fn faults(&self) -> Vec<BlockFault<'_>> {
        let mut faults = Vec::new();
        if let Some(lookup) = &self.lookup {
            faults.push(BlockFault::Lookup(lookup));
        }
        if self.stderr.is_empty() {
            faults.push(BlockFault::NoReason {
                program: &self.program,
            });
        }
        if let Some(error) = &self.stderr.error {
            faults.push(BlockFault::CutStderr(error));
        }
        faults
    }
}

impl fmt::Display for Blocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.stderr.is_empty() {
            let fault = BlockFault::NoReason {
                program: &self.program,
            };
            write!(f, "{fault}")?;
        } else {
            write!(f, "{}", self.stderr)?;
        }
        if let Some(lookup) = &self.lookup {
            let fault = BlockFault::Lookup(lookup);
            write!(f, " ({fault})")?;
        }
        Ok(())
    }
}

/// A fault behind a block. The deny holds the fault, and stderr gets it too.
#[derive(Debug)]
pub enum BlockFault<'a> {
    /// The installed package could not be read, so `pnpm` ran the check.
    Lookup(&'a Lookup),
    /// The package exited 2 and printed no reason.
    NoReason { program: &'a str },
    /// The rest of the stderr of the package could not be read.
    CutStderr(&'a StderrError),
}

impl fmt::Display for BlockFault<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Lookup(lookup) => write!(f, "pnpm ran because of this: {lookup}"),
            Self::NoReason { program } => write!(
                f,
                "{program} ended with exit code 2, which blocks this call, but it printed no reason. Ask the user to run: {}",
                install_command()
            ),
            Self::CutStderr(error) => {
                write!(f, "the rest of stderr could not be read: {error}")
            }
        }
    }
}

impl BlockFault<'_> {
    /// The stderr text: the fault, its effect on the call and the next step.
    pub fn report(&self) -> String {
        match self {
            Self::Lookup(_) => format!(
                "{self}. The call is blocked. To use the installed package, make that path readable or run: {}",
                install_command()
            ),
            Self::NoReason { .. } => self.to_string(),
            Self::CutStderr(_) => format!(
                "{self}. The call is blocked, but its reason can be missing or incomplete. Try the call again. If this repeats, open an issue at {ISSUES}"
            ),
        }
    }
}

/// Why the `block-no-verify` package gave no verdict. The hook shows the error, and the call passes.
#[derive(Debug)]
pub enum BlockNoVerifyError {
    /// The program could not be started.
    Start { program: String, source: io::Error },
    /// The threads for the event and stderr could not be started. `stop` is the result of stopping the program.
    Thread {
        source: io::Error,
        stop: Option<io::Error>,
    },
    /// The exit status could not be read. `stop` is the result of stopping the program.
    Wait {
        source: io::Error,
        stop: Option<io::Error>,
    },
    /// The event could not be written to the program.
    Input(io::Error),
    /// The program exited 0 before it read the whole event.
    InputUnfinished,
    /// An exit status other than 0 or 2.
    Failed { status: ExitStatus, stderr: Stderr },
    /// The program did not finish within the limit. `stop` is the result of stopping the program.
    TimedOut {
        stderr: Stderr,
        stop: Option<io::Error>,
    },
    /// The installed package could not be looked up. `cause` is set when running `pnpm` failed.
    Fallback {
        lookup: Lookup,
        cause: Option<Box<BlockNoVerifyError>>,
    },
}

impl fmt::Display for BlockNoVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Self::Fallback { lookup, cause } = self {
            return match cause {
                None => write!(
                    f,
                    "{lookup}. pnpm ran the check in its place and did not block the call. To fix it, make that path readable or run: {}",
                    install_command()
                ),
                Some(cause) => write!(
                    f,
                    "{cause}; {}. To use the installed package, make that path readable",
                    BlockFault::Lookup(lookup)
                ),
            };
        }
        let advice = match self {
            Self::Thread { .. }
            | Self::Wait { .. }
            | Self::TimedOut { .. }
            | Self::Input(_)
            | Self::InputUnfinished => {
                format!("Try the call again. If this repeats, open an issue at {ISSUES}")
            }
            _ => format!("To fix it, put node on PATH and run: {}", install_command()),
        };
        write!(
            f,
            "check skipped, so this hook did not block the call. {advice}. Cause: "
        )?;
        let stop = match self {
            Self::Thread { stop, .. } | Self::Wait { stop, .. } | Self::TimedOut { stop, .. } => {
                stop.as_ref()
            }
            _ => None,
        };
        match self {
            Self::Start { program, source } => write!(f, "cannot start {program}: {source}")?,
            Self::Thread { source, .. } => {
                write!(f, "cannot start a thread for the package: {source}")?;
            }
            Self::Wait { source, .. } => write!(f, "cannot read the exit status: {source}")?,
            Self::Input(e) => write!(f, "the package did not read the whole event: {e}")?,
            Self::InputUnfinished => write!(
                f,
                "the package ended with exit code 0 before it read the whole event"
            )?,
            Self::Failed { status, stderr } => {
                write!(f, "the package ended with {status}")?;
                append_stderr(f, stderr)?;
            }
            Self::TimedOut { stderr, .. } => {
                write!(f, "no result within {} s", LIMIT.as_secs())?;
                append_stderr(f, stderr)?;
            }
            // Written above.
            Self::Fallback { .. } => {}
        }
        if let Some(e) = stop {
            write!(f, "; the package could not be stopped: {e}")?;
        }
        Ok(())
    }
}

/// Adds `: ` and the stderr text, when there is any.
fn append_stderr(f: &mut fmt::Formatter<'_>, stderr: &Stderr) -> fmt::Result {
    if stderr.is_empty() {
        Ok(())
    } else {
        write!(f, ": {stderr}")
    }
}

impl StdError for BlockNoVerifyError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Start { source, .. }
            | Self::Thread { source, .. }
            | Self::Wait { source, .. }
            | Self::Input(source) => Some(source),
            Self::Failed { stderr, .. } | Self::TimedOut { stderr, .. } => stderr
                .error
                .as_ref()
                .map(|e| e as &(dyn StdError + 'static)),
            Self::Fallback {
                cause: Some(cause), ..
            } => Some(cause.as_ref()),
            Self::Fallback {
                lookup,
                cause: None,
            } => Some(lookup),
            Self::InputUnfinished => None,
        }
    }
}
