//! Runs every hook in [`HOOKS`] on one agent event. The first block wins.

mod error;

use std::io::Write;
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
                let mut reply = Vec::new();
                return match polyhook::respond_to(&mut reply, &block) {
                    Ok(()) => print(&reply),
                    Err(e) => fail(&[Error::Output(std::io::Error::other(e))]),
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
    let pass = serialize_response(&HookResponse::approve(), &event.caller);
    print(format!("{pass}\n").as_bytes())
}

/// Not `println!`: that panics on a full or closed stdout. The flush is here
/// because a lost reply is seen only then.
fn print(text: &[u8]) -> ExitCode {
    let mut stdout = std::io::stdout();
    match stdout.write_all(text).and_then(|()| stdout.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(&[Error::Output(e)]),
    }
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
            "tupe-hooks: {error}. The check is skipped and does not block the agent. \
             To report this, open {}/issues and give this full message. Run code: {run_code}",
            env!("CARGO_PKG_REPOSITORY")
        );
    }
}
