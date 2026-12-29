//! Runs every hook in [`HOOKS`] on one agent event. The first block wins.

mod block_no_verify;
mod error;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use error::Error;
use polyhook::response::serialize_response;
use polyhook::types::{HookEvent, HookEventEvent, HookResponse};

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
        // The crate passes a Bash call without a command, so it is reported here.
        if event.event == HookEventEvent::ToolBefore
            && event.tool.as_deref() == Some("bash")
            && !has_command(event)
        {
            return Err(missing("tool_input.command", "bash-rm-guard"));
        }
        bash_rm_guard::decide(event, cwd).map_err(Into::into)
    }),
    (block_no_verify::NAME, |event, _, raw| {
        block_no_verify::check(event, raw).map_err(Into::into)
    }),
    ("rein-first", |event, _, _| {
        rein_first::check(event).map_err(Into::into)
    }),
    ("finished-line", |event, _, _| {
        // The crate passes a stop without a transcript, so it is reported here.
        if event.event == HookEventEvent::TurnStop
            && event.transcript_path.is_none()
            && std::env::var_os("FINISHED_LINE_OFF").is_none_or(|v| v != "1")
        {
            return Err(missing("transcript_path", "finished-line"));
        }
        finished_line::check(event).map_err(Into::into)
    }),
];

/// The keys that can hold the event name, for every agent that polyhook knows.
const EVENT_NAME_KEYS: [&str; 7] = [
    "hook_event_name",
    "event",
    "hookEvent",
    "hook_event",
    "hookName",
    "type",
    "kind",
];

fn has_command(event: &HookEvent) -> bool {
    event
        .input
        .as_ref()
        .and_then(|input| input.get("command"))
        .is_some_and(serde_json::Value::is_string)
}

fn missing(field: &'static str, hook: &'static str) -> Box<dyn std::error::Error> {
    Box::new(Error::MissingField {
        field,
        hook: Some(hook),
    })
}

/// The field without which no hook can tell what the event is about.
fn missing_for_all(event: &HookEvent, value: &serde_json::Value) -> Option<&'static str> {
    // polyhook reads an event without a name and a tool as a notification.
    let named = || {
        EVENT_NAME_KEYS
            .iter()
            .any(|key| value.get(key).is_some_and(serde_json::Value::is_string))
    };
    match event.event {
        HookEventEvent::Notification if !named() => Some("hook_event_name"),
        HookEventEvent::ToolBefore if event.tool.is_none() => Some("tool_name"),
        _ => None,
    }
}

fn main() -> ExitCode {
    let mut raw = Vec::new();
    if let Err(e) = std::io::stdin().read_to_end(&mut raw) {
        return fail(&Error::Input(e).to_string());
    }
    // polyhook does not keep every field, so the same bytes are read here too.
    // It reports invalid JSON below.
    let value: serde_json::Value = serde_json::from_slice(&raw).unwrap_or_default();
    let cwd = value
        .get("cwd")
        .and_then(|cwd| cwd.as_str())
        .map(PathBuf::from);
    let event = match polyhook::read_from(&mut raw.as_slice()) {
        Ok(event) => event,
        Err(e) => return fail(&e.to_string()),
    };
    if let Some(field) = missing_for_all(&event, &value) {
        return fail(&Error::MissingField { field, hook: None }.to_string());
    }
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
