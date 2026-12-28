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
    assert!(
        stderr.contains("does not block the agent"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("Run code: "), "stderr: {stderr}");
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
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("tupe-hooks: rein-first:"),
        "stderr: {stderr}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn reports_a_reply_that_did_not_reach_the_agent() {
    // The first call blocks and the `Bash` call passes: both replies are lost.
    for tool in ["AskUserQuestion", "Bash"] {
        let state = TempDir::new().unwrap();
        let input = state.path().join("event.json");
        std::fs::write(&input, event(tool, "s1")).unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_tupe-hooks"))
            .env("XDG_STATE_HOME", state.path())
            .env("POLYHOOK_CALLER", "claude-code")
            .stdin(std::fs::File::open(&input).unwrap())
            .stdout(std::fs::File::create("/dev/full").unwrap())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{tool}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("cannot write to stdout"),
            "{tool}: {stderr}"
        );
    }
}

#[test]
fn accepts_a_finished_line_that_waits_for_the_owner() {
    let state = TempDir::new().unwrap();
    let transcript = state.path().join("transcript.jsonl");
    std::fs::write(
        &transcript,
        r#"{"type":"user","turnOrigin":"human","message":{"content":"go"}}
{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Edit"}]}}"#,
    )
    .unwrap();
    // `\\n` keeps the newline escaped inside the JSON string.
    let message = "Edit done.\\n🙋 Finished: NO, waiting for the owner: which branch to use";
    let input = format!(
        r#"{{"hook_event_name":"Stop","session_id":"s1","transcript_path":"{}","last_assistant_message":"{message}"}}"#,
        transcript.display()
    );

    let output = run(state.path(), &input);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "{}");
}

#[test]
fn runs_bash_rm_guard_with_the_cwd() {
    let state = TempDir::new().unwrap();
    // Parsed only. The command is never run, so no file is touched.
    let input = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/a"},"cwd":"/tmp/a/b","session_id":"s1"}"#;
    let stdout = String::from_utf8(run(state.path(), input).stdout).unwrap();
    assert!(
        stdout.contains("working directory or its ancestor"),
        "{stdout}"
    );
}

#[test]
fn passes_a_safe_bash_command() {
    let state = TempDir::new().unwrap();
    let input = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"session_id":"s1"}"#;
    let output = run(state.path(), input);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "{}");
}

#[test]
fn reports_a_check_that_could_not_run() {
    let empty = TempDir::new().unwrap();
    // Bash grammar rejects this, and `bash` is not on PATH to confirm it.
    let input = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"a\n| b"},"session_id":"s1"}"#;
    let output = Command::cargo_bin("tupe-hooks")
        .unwrap()
        .env("PATH", empty.path())
        .env("XDG_STATE_HOME", empty.path())
        .env("POLYHOOK_CALLER", "claude-code")
        .write_stdin(input)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("tupe-hooks: bash-rm-guard: cannot run the `bash` syntax check"),
        "stderr: {stderr}"
    );
}

#[test]
fn says_that_no_hook_ran_when_stdin_cannot_be_read() {
    let dir = TempDir::new().unwrap();
    // Reading a folder fails.
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_tupe-hooks"))
        .stdin(std::fs::File::open(dir.path()).unwrap())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("so no hook ran"), "stderr: {stderr}");
}

#[test]
fn says_that_no_hook_ran_when_the_event_is_not_valid() {
    let state = TempDir::new().unwrap();
    let output = run(state.path(), "no json");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("is not valid, so no hook ran"), "{stderr}");
}
