//! Runs every hook in [`HOOKS`] on one agent event. The first block wins.

mod error;

use std::io::{Read, Write};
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
        return fail(&[Error::Input(e)]);
    }
    // polyhook does not keep `cwd`, so it is read from the same bytes.
    let cwd = serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|value| value.get("cwd")?.as_str().map(PathBuf::from));
    let event = match polyhook::read_from(&mut raw.as_slice()) {
        Ok(event) => event,
        Err(e) => return fail(&[Error::Event(e)]),
    };
    let mut errors = Vec::new();
    for (name, hook) in HOOKS {
        match hook(&event, cwd.as_deref()) {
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
