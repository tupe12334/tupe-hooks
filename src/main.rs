//! Runs every hook in [`HOOKS`] on one agent event. The first block wins.

mod error;

use std::process::ExitCode;

use error::Error;
use polyhook::response::serialize_response;
use polyhook::types::{HookEvent, HookResponse};

/// Returns a block, or `None` when the hook has nothing to say about the event.
type Hook = fn(&HookEvent) -> Result<Option<HookResponse>, Box<dyn std::error::Error>>;

/// To add a hook, add its crate to `Cargo.toml` and one line here.
const HOOKS: &[(&str, Hook)] = &[
    ("rein-first", |event| {
        rein_first::check(event).map_err(Into::into)
    }),
    ("finished-line", |event| {
        finished_line::check(event).map_err(Into::into)
    }),
];

fn main() -> ExitCode {
    let event = match polyhook::read() {
        Ok(event) => event,
        Err(e) => return fail(&[Error::Input(e)]),
    };
    let mut errors = Vec::new();
    for (name, hook) in HOOKS {
        match hook(&event) {
            Ok(Some(block)) => {
                report(&errors);
                return match polyhook::respond(&block) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fail(&[Error::Output(e)]),
                };
            }
            Ok(None) => {}
            // One broken hook must not stop the others.
            Err(source) => errors.push(Error::Hook { name, source }),
        }
    }
    if !errors.is_empty() {
        return fail(&errors);
    }
    // Not `respond(approve)`: on Claude Code that is an explicit "allow", which
    // skips the permission flow. Without the event, polyhook stays neutral.
    println!(
        "{}",
        serialize_response(&HookResponse::approve(), &event.caller)
    );
    ExitCode::SUCCESS
}

/// Exit 1 is a non-blocking error: a broken hook must never lock the agent out.
fn fail(errors: &[Error]) -> ExitCode {
    report(errors);
    ExitCode::from(1)
}

fn report(errors: &[Error]) {
    // One process is one hook run, so the time and the process id name the run.
    let seconds = std::time::UNIX_EPOCH.elapsed().map_or(0, |t| t.as_secs());
    let run_code = format!("{seconds}-{}", std::process::id());
    for error in errors {
        eprintln!(
            "tupe-hooks: {error}. This is our fault, not yours. \
             The check is skipped and does not block the agent. Run code: {run_code}"
        );
    }
}
