//! Runs every hook in [`HOOKS`] on one agent event. The first block wins.

mod error;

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

/// To add a hook, add its crate to `Cargo.toml` and one line here.
const HOOKS: &[(&str, Hook)] = &[
    // First, so no other block hides this safety deny.
    ("bash-rm-guard", |event, cwd| {
        bash_rm_guard::decide(event, cwd).map_err(Into::into)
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
        return fail("input", "input", &Error::Input(e).to_string());
    }
    // polyhook does not keep `cwd`, so it is read from the same bytes.
    let cwd = serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|value| value.get("cwd")?.as_str().map(PathBuf::from));
    let event = match polyhook::read_from(&mut raw.as_slice()) {
        Ok(event) => event,
        Err(e) => return fail("input", "input", &e.to_string()),
    };
    let mut errors = Vec::new();
    for (name, hook) in HOOKS {
        match hook(&event, cwd.as_deref()) {
            Ok(Some(block)) => {
                report(&errors);
                return match polyhook::respond(&block) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fail("output", "output", &e.to_string()),
                };
            }
            Ok(None) => {}
            // One broken hook must not stop the others.
            Err(e) => errors.push((*name, e.to_string())),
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

/// One error line: the level, the hook, the kind, then the message on one line.
fn error_line(hook: &str, kind: &str, message: &str) -> String {
    let message = message.replace('\n', " ");
    format!("tupe-hooks: level=error hook={hook} kind={kind} {message}")
}

/// Prints one error line for each failed hook.
fn report(errors: &[(&str, String)]) {
    for (name, message) in errors {
        eprintln!("{}", error_line(name, "hook", message));
    }
}

/// Exit 1 is a non-blocking error: a broken hook must never lock the agent out.
fn fail(hook: &str, kind: &str, message: &str) -> ExitCode {
    eprintln!("{}", error_line(hook, kind, message));
    ExitCode::from(1)
}
