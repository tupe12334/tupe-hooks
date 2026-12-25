//! The failures of the binary that have their own type.

use std::fmt;
use std::io;
use std::path::PathBuf;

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

/// Why the refs-first hook could not check a call. One variant per failing step.
#[derive(Debug)]
pub enum RefsFirstError {
    /// There is no home directory to build the default state folder path.
    NoHome,
    /// The state folder could not be created.
    CreateDir { path: PathBuf, source: io::Error },
    /// An old marker could not be read or removed.
    CleanOld { path: PathBuf, source: io::Error },
    /// The marker of this call could not be written.
    WriteMarker { path: PathBuf, source: io::Error },
}

impl fmt::Display for RefsFirstError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHome => write!(
                f,
                "cannot find the home directory for the state folder; the delete call was not checked"
            ),
            Self::CreateDir { path, source } => write!(
                f,
                "cannot create the state folder {}: {source}; the delete call was not checked",
                path.display()
            ),
            Self::CleanOld { path, source } => write!(
                f,
                "cannot clean old markers at {}: {source}; the delete call was not checked",
                path.display()
            ),
            Self::WriteMarker { path, source } => write!(
                f,
                "cannot write the marker {}: {source}; the delete call was not checked",
                path.display()
            ),
        }
    }
}

impl std::error::Error for RefsFirstError {}
