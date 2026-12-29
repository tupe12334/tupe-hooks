//! The failures of the binary that have their own type.

use std::error::Error as StdError;
use std::fmt;
use std::io;

use crate::block_no_verify::{install_command, LIMIT};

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
    /// An exit code other than 0 or 2, or no exit code (a signal).
    Failed { code: Option<i32>, stderr: String },
    /// The program did not finish within the limit. `stop` is the result of stopping the program.
    TimedOut { stop: Option<io::Error> },
}

impl fmt::Display for BlockNoVerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "check skipped, so this hook did not block the call. To fix it, put node on PATH and run: {}. Cause: ",
            install_command()
        )?;
        let stop = match self {
            Self::Thread { stop, .. } | Self::Wait { stop, .. } | Self::TimedOut { stop } => {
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
            Self::Failed { code, stderr } => {
                match code {
                    Some(code) => write!(f, "the package ended with exit code {code}")?,
                    None => write!(f, "the package was stopped by a signal")?,
                }
                if !stderr.is_empty() {
                    write!(f, ": {stderr}")?;
                }
            }
            Self::TimedOut { .. } => write!(f, "no result within {} s", LIMIT.as_secs())?,
        }
        if let Some(e) = stop {
            write!(f, "; the package could not be stopped: {e}")?;
        }
        Ok(())
    }
}

impl StdError for BlockNoVerifyError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Start { source, .. }
            | Self::Thread { source, .. }
            | Self::Wait { source, .. }
            | Self::Input(source) => Some(source),
            Self::InputUnfinished | Self::Failed { .. } | Self::TimedOut { .. } => None,
        }
    }
}
