use std::io::Write;
use std::process::Stdio;

use assert_cmd::Command;
use tempfile::TempDir;

/// Builds a PreToolUse event. Inputs here never contain quotes, so `format!` is safe.
fn event(tool: &str, session: &str) -> String {
    format!(
        r#"{{"hook_event_name":"PreToolUse","tool_name":"{tool}","tool_input":{{}},"session_id":"{session}"}}"#
    )
}

/// Runs the binary once with the given state folder and returns its output.
fn run(state: &std::path::Path, input: &str) -> std::process::Output {
    Command::cargo_bin("tupe-hooks")
        .unwrap()
        .env_remove("FINISHED_LINE_OFF")
        .env("XDG_STATE_HOME", state)
        .env("POLYHOOK_CALLER", "claude-code")
        .write_stdin(input.to_string())
        .output()
        .unwrap()
}

#[test]
fn runs_rein_first() {
    let state = TempDir::new().unwrap();
    let input = event("AskUserQuestion", "s1");

    let first = run(state.path(), &input);
    assert!(first.status.success());
    let stdout = String::from_utf8(first.stdout).unwrap();
    assert!(
        stdout.contains(r#""permissionDecision":"deny""#),
        "first call must block: {stdout}"
    );

    let second = run(state.path(), &input);
    assert!(second.status.success());
    assert_eq!(String::from_utf8(second.stdout).unwrap().trim(), "{}");
}

#[test]
fn passes_other_tools() {
    let state = TempDir::new().unwrap();
    let input = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"session_id":"s1"}"#;
    let output = run(state.path(), input);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "{}");
}

#[test]
fn a_broken_hook_does_not_block() {
    // A file where the state folder should be makes rein-first fail.
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("not-a-folder");
    std::fs::write(&state, "").unwrap();

    let output = run(&state, &event("WrapUp", "s1"));
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("tupe-hooks: rein-first:"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("(session: s1)"), "stderr: {stderr}");
}

#[test]
fn unreadable_input_has_no_session_id() {
    let output = run(TempDir::new().unwrap().path(), "not json");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("(session: no session id)"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("skipped checks: rein-first, finished-line"),
        "stderr: {stderr}"
    );
}

#[test]
fn a_closed_stdout_fails_without_a_panic() {
    let state = TempDir::new().unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_tupe-hooks"))
        .env_remove("FINISHED_LINE_OFF")
        .env("XDG_STATE_HOME", state.path())
        .env("POLYHOOK_CALLER", "claude-code")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Close the read end first, so writing the block hits a broken pipe.
    drop(child.stdout.take());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(event("AskUserQuestion", "s1").as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();

    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("(session: s1)"), "stderr: {stderr}");
    assert!(!stderr.contains("panicked"), "stderr: {stderr}");
}

#[test]
fn a_stop_that_asks_the_user_is_blocked_once() {
    let state = TempDir::new().unwrap();
    let input =
        r#"{"hook_event_name":"Stop","session_id":"s1","last_assistant_message":"May I push?"}"#;

    let first = String::from_utf8(run(state.path(), input).stdout).unwrap();
    assert!(first.contains(r#""decision":"block""#), "{first}");

    let second = run(state.path(), input);
    assert_eq!(String::from_utf8(second.stdout).unwrap().trim(), "{}");
}

#[test]
fn runs_finished_line_on_stop() {
    let state = TempDir::new().unwrap();
    let transcript = state.path().join("transcript.jsonl");
    std::fs::write(
        &transcript,
        r#"{"type":"user","turnOrigin":"human","message":{"content":"go"}}
{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Edit"}]}}"#,
    )
    .unwrap();
    let input = format!(
        r#"{{"hook_event_name":"Stop","session_id":"s1","transcript_path":"{}","last_assistant_message":"done"}}"#,
        transcript.display()
    );

    let output = run(state.path(), &input);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains(r#""decision":"block""#), "{stdout}");
    assert!(stdout.contains("Finished"), "{stdout}");

    // A broken earlier hook is reported, and the later block still works.
    let broken = TempDir::new().unwrap();
    std::fs::write(broken.path().join("rein-first"), "").unwrap();
    let output = run(broken.path(), &input.replace("done", "May I push?"));
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("Finished"), "{stdout}");
    assert!(
        stdout.contains(r#""systemMessage":"rein-first:"#),
        "stdout: {stdout}"
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("tupe-hooks: rein-first:"),
        "stderr: {stderr}"
    );
}
