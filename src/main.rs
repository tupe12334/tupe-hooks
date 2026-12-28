//! Runs every hook in [`HOOKS`] on one agent event. The first block wins.

mod error;
mod refs_first;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use error::Error;
use polyhook::response::serialize_response;
use polyhook::types::{HookEvent, HookResponse};

/// Returns a block, or `None` when the hook has nothing to say about the event.
/// The path is the event `cwd`, when it has one.
type Hook =
    fn(&HookEvent, Option<&Path>) -> Result<Option<HookResponse>, Box<dyn std::error::Error>>;

/// A hook is a crate, or a module in this repository when it is a small rule of this binary.
/// Add one line here for each hook.
const HOOKS: &[(&str, Hook)] = &[
    // First, so no other block hides this safety deny.
    ("bash-rm-guard", |event, cwd| {
        bash_rm_guard::decide(event, cwd).map_err(Into::into)
    }),
    ("refs-first", |event, _| {
        refs_first::check(event).map_err(Into::into)
    }),
    ("rein-first", |event, _| {
        rein_first::check(event).map_err(Into::into)
    }),
    ("finished-line", |event, _| {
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
        match hook(&event, cwd.as_deref()) {
            Ok(Some(block)) => {
                if !errors.is_empty() {
                    eprintln!("tupe-hooks: {}", errors.join("; "));
                }
                return match polyhook::respond(&with_errors(block, &errors)) {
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
        return fail(&errors.join("; "));
    }
    // Not `respond(approve)`: on Claude Code that is an explicit "allow", which
    // skips the permission flow. Without the event, polyhook stays neutral.
    println!(
        "{}",
        serialize_response(&HookResponse::approve(), &event.caller)
    );
    ExitCode::SUCCESS
}

/// Adds the errors of earlier hooks to a block reason, so the agent sees them.
fn with_errors(block: HookResponse, errors: &[String]) -> HookResponse {
    match block {
        HookResponse::BlockResponse(b) if !errors.is_empty() => {
            HookResponse::block(&format!("{}\ntupe-hooks: {}", b.message, errors.join("; ")))
        }
        other => other,
    }
}

/// Exit 1 is a non-blocking error: a broken hook must never lock the agent out.
fn fail(message: &str) -> ExitCode {
    eprintln!("tupe-hooks: {message}");
    ExitCode::from(1)
}
