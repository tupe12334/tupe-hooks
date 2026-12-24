//! Runs every hook in [`HOOKS`] on one agent event. The first block wins.

use std::io::Write;
use std::process::ExitCode;

use polyhook::response::serialize_response;
use polyhook::types::{HookEvent, HookResponse};

/// Returns a block, or `None` when the hook has nothing to say about the event.
type Hook = fn(&HookEvent) -> Result<Option<HookResponse>, String>;

/// To add a hook, add its crate to `Cargo.toml` and one line here.
const HOOKS: &[(&str, Hook)] = &[
    ("rein-first", rein_first::check),
    ("comrade", comrade::hook::check),
];

fn main() -> ExitCode {
    let event = match polyhook::read() {
        Ok(event) => event,
        Err(e) => return fail(&e.to_string()),
    };
    let mut errors = Vec::new();
    for (name, hook) in HOOKS {
        match hook(&event) {
            Ok(Some(block)) => {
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
        return fail(&errors.join("; "));
    }
    // Not `respond(approve)`: on Claude Code that is an explicit "allow", which
    // skips the permission flow. Without the event, polyhook stays neutral.
    let approve = serialize_response(&HookResponse::approve(), &event.caller);
    match writeln!(std::io::stdout(), "{approve}") {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&e.to_string()),
    }
}

/// Exit 1 is a non-blocking error: a broken hook must never lock the agent out.
fn fail(message: &str) -> ExitCode {
    eprintln!("tupe-hooks: {message}");
    ExitCode::from(1)
}
