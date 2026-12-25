//! Every failure of the binary, and what the reader of stderr must know.

/// Why a hook did not run or did not reach the agent.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "cannot read the hook event on stdin, so no hook ran. Check the hook registration. Cause: {0}"
    )]
    Input(#[source] std::io::Error),
    /// A String, because polyhook returns one.
    #[error(
        "the hook event on stdin is not valid, so no hook ran. Check the hook registration. Cause: {0}"
    )]
    Event(String),
    #[error(
        "cannot write to stdout, so the reply did not reach the agent. Check the hook runner. Cause: {0}"
    )]
    Output(#[source] std::io::Error),
    /// The source comes from the hook crate, which owns its own error type.
    #[error("{name}: {source}")]
    Hook {
        name: &'static str,
        source: Box<dyn std::error::Error>,
    },
}
