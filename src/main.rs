//! Runs every hook in [`HOOKS`] on one agent event. The first block wins.

mod block_no_verify;
mod error;
mod protected_data;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use error::Error;
use polyhook::response::serialize_response;
use polyhook::types::{HookEvent, HookResponse};

/// Returns a block, or `None` when the hook has nothing to say about the event.
/// The path is the event `cwd`, when it has one. The bytes are the raw event.
type Hook = fn(
    &HookEvent,
    Option<&Path>,
    &[u8],
) -> Result<Option<HookResponse>, Box<dyn std::error::Error>>;

/// To add a hook, add its crate to `Cargo.toml` or a module here, and one line below.
const HOOKS: &[(&str, Hook)] = &[
    // First, so no other block hides this safety deny.
    ("bash-rm-guard", |event, cwd, _| {
        bash_rm_guard::decide(event, cwd).map_err(Into::into)
    }),
    (protected_data::NAME, |event, _, _| {
        protected_data::check(event).map_err(Into::into)
    }),
    (block_no_verify::NAME, |event, _, raw| {
        block_no_verify::check(event, raw).map_err(Into::into)
    }),
    ("rein-first", |event, _, _| {
        rein_first::check(event).map_err(Into::into)
    }),
    ("finished-line", |event, _, _| {
        finished_line::check(event).map_err(Into::into)
    }),
];

fn main() -> ExitCode {
    let mut raw = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut raw) {
        return fail(&Error::Input(e).to_string());
    }
    // polyhook does not keep `cwd`, so it is read from the same bytes.
    let cwd = serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|value| value.get("cwd")?.as_str().map(PathBuf::from));
    let event = match polyhook::read_from(&mut raw.as_slice()) {
        Ok(event) => event,
        Err(e) => return fail(&e.to_string()),
    };
    let mut errors = Vec::new();
    for (name, hook) in HOOKS {
        match hook(&event, cwd.as_deref(), raw.as_slice()) {
            Ok(Some(block)) => {
                report(&errors);
                return match polyhook::respond(&block) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fail(&e.to_string()),
                };
            }
            Ok(None) => {}
            // One broken hook must not stop the others.
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }
    if !errors.is_empty() {
        report(&errors);
        return ExitCode::from(1);
    }
    // Not `respond(approve)`: on Claude Code that is an explicit "allow", which
    // skips the permission flow. Without the event, polyhook stays neutral.
    println!(
        "{}",
        serialize_response(&HookResponse::approve(), &event.caller)
    );
    ExitCode::SUCCESS
}

/// One line on stderr. The `tupe-hooks: ` prefix is only here.
pub(crate) fn line(text: impl std::fmt::Display) -> String {
    format!("tupe-hooks: {text}")
}

/// An error can have more than one line, so each hook error starts its own `tupe-hooks: ` line.
fn report(errors: &[String]) {
    for error in errors {
        eprintln!("{}", line(error));
    }
}

/// Exit 1 is a non-blocking error: a broken hook must never lock the agent out.
fn fail(message: &str) -> ExitCode {
    eprintln!("{}", line(message));
    ExitCode::from(1)
}
