//! The failures of the binary that have their own type.

use std::fmt;
use std::io;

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
