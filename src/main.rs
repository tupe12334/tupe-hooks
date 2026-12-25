//! Runs every hook in [`HOOKS`] on one agent event. The first block wins.

use std::io::Write;
use std::process::ExitCode;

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
        Err(e) => {
            let names: Vec<&str> = HOOKS.iter().map(|(name, _)| *name).collect();
            let message = format!("input error: {e}; skipped checks: {}", names.join(", "));
            return fail("", &message);
        }
    };
    let mut errors = Vec::new();
    for (name, hook) in HOOKS {
        match hook(&event) {
            Ok(Some(block)) => {
                if !errors.is_empty() {
                    eprintln!("tupe-hooks: {}", errors.join("; "));
                }
                return match block_json(&block, &errors).and_then(|json| write_line(&json)) {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(e) => fail(&event.session_id, &e),
                };
            }
            Ok(None) => {}
            // One broken hook must not stop the others.
            Err(e) => errors.push(format!("{name}: {e}")),
        }
    }
    if !errors.is_empty() {
        return fail(&event.session_id, &errors.join("; "));
    }
    // Not `respond(approve)`: on Claude Code that is an explicit "allow", which
    // skips the permission flow. Without the event, polyhook stays neutral.
    let approve = serialize_response(&HookResponse::approve(), &event.caller).to_string();
    match write_line(&approve) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&event.session_id, &e),
    }
}

/// Writes one line and flushes. A closed stdout is an error, not a panic.
fn write_line(line: &str) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    let io_error = |e: std::io::Error| format!("cannot write the response: {e}");
    writeln!(out, "{line}").map_err(io_error)?;
    out.flush().map_err(io_error)
}

/// Earlier hook errors go in `systemMessage`, so a block does not hide them.
fn block_json(block: &HookResponse, errors: &[String]) -> Result<String, String> {
    let mut buf = Vec::new();
    polyhook::respond_to(&mut buf, block)?;
    let mut value: serde_json::Value = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;
    if !errors.is_empty() {
        value["systemMessage"] = errors.join("; ").into();
    }
    Ok(value.to_string())
}

/// Exit 1 is a non-blocking error: a broken hook must never lock the agent out.
fn fail(session: &str, message: &str) -> ExitCode {
    let session = if session.is_empty() {
        "no session id"
    } else {
        session
    };
    eprintln!("tupe-hooks: {message} (session: {session}). Next: fix the error, then retry.");
    ExitCode::from(1)
}
