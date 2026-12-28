use assert_cmd::Command;
use serde_json::json;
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
}

#[test]
fn a_state_folder_that_cannot_be_used_lets_the_delete_pass() {
    let dir = TempDir::new().unwrap();
    // A file where the state folder should be makes refs-first fail.
    let state = dir.path().join("not-a-folder");
    std::fs::write(&state, "").unwrap();

    let input = tool_call("Bash", json!({ "command": "gh issue delete 1" }), "s1");
    let output = run(&state, &input);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("tupe-hooks: refs-first:"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("the call was not checked"),
        "stderr: {stderr}"
    );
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
fn a_block_names_an_earlier_hook_that_failed() {
    let empty = TempDir::new().unwrap();
    // bash-rm-guard fails without `bash` on PATH. refs-first then blocks the gh call.
    let input = tool_call("Bash", json!({ "command": "gh issue delete 1 |" }), "s1");
    let output = Command::cargo_bin("tupe-hooks")
        .unwrap()
        .env("PATH", empty.path())
        .env("XDG_STATE_HOME", empty.path())
        .env("POLYHOOK_CALLER", "claude-code")
        .write_stdin(input)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let reason = stdout["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(reason.contains("points at each record"), "{reason}");
    assert!(
        reason.contains("tupe-hooks: bash-rm-guard: cannot run the `bash` syntax check"),
        "{reason}"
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

/// Builds a real Claude Code PreToolUse event for any tool.
fn tool_call(tool: &str, tool_input: serde_json::Value, session: &str) -> String {
    json!({
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
        "session_id": session,
    })
    .to_string()
}

/// Runs the binary without `POLYHOOK_CALLER`, so polyhook must read the caller from the JSON.
fn run_without_caller(state: &std::path::Path, input: &str) -> std::process::Output {
    Command::cargo_bin("tupe-hooks")
        .unwrap()
        .env_remove("POLYHOOK_CALLER")
        .env("XDG_STATE_HOME", state)
        .write_stdin(input.to_string())
        .output()
        .unwrap()
}

#[test]
fn blocks_an_mcp_delete_once_and_passes_reads() {
    let state = TempDir::new().unwrap();
    let delete = tool_call("mcp__fideslayer__registry__delete_run", json!({}), "s1");

    let first = String::from_utf8(run_without_caller(state.path(), &delete).stdout).unwrap();
    assert!(first.contains(r#""permissionDecision":"deny""#), "{first}");
    assert!(first.contains("points at each record"), "{first}");

    let second = run_without_caller(state.path(), &delete);
    assert_eq!(String::from_utf8(second.stdout).unwrap().trim(), "{}");

    for tool in [
        "mcp__fideslayer__registry__get_run",
        "mcp__fideslayer__registry__unarchive_run",
    ] {
        let output = run_without_caller(state.path(), &tool_call(tool, json!({}), "s1"));
        assert_eq!(
            String::from_utf8(output.stdout).unwrap().trim(),
            "{}",
            "{tool}"
        );
    }
}

#[test]
fn blocks_each_gh_or_curl_delete_however_it_is_wrapped() {
    let cases = [
        ("for id in 1 2; do gh issue delete $id; done", true),
        ("gh repo delete owner/name --yes", true),
        ("rtk gh release delete v1", true),
        ("env GH_TOKEN=x gh issue delete 3", true),
        ("echo 4 | xargs gh issue delete", true),
        ("gh api -X DELETE repos/owner/name/issues/comments/1", true),
        ("gh api --method=DELETE repos/owner/name", true),
        ("curl -X DELETE https://api.example.test/item", true),
        ("curl -X delete https://api.example.test/item", true),
        ("curl -sX DELETE https://api.example.test/item", true),
        (
            "curl -H 'A: a;b' -X DELETE https://api.example.test/item",
            true,
        ),
        ("bash -c \"gh repo delete x\"", true),
        ("sh -c 'curl -X DELETE https://api.example.test/i'", true),
        ("bash -lc \"cd /tmp && gh issue delete 1\"", true),
        ("eval \"gh release delete v1\"", true),
        ("bash -c \"echo hi\"", false),
        ("echo \"gh repo delete x\"", false),
        ("gh pr view 1", false),
        ("gh api repos/owner/name", false),
    ];
    for (command, blocks) in cases {
        let state = TempDir::new().unwrap();
        let input = tool_call("Bash", json!({ "command": command }), "s1");

        let first = String::from_utf8(run(state.path(), &input).stdout).unwrap();
        assert_eq!(
            first.contains("points at each record"),
            blocks,
            "{command}: {first}"
        );
        if blocks {
            let second = run(state.path(), &input);
            assert_eq!(
                String::from_utf8(second.stdout).unwrap().trim(),
                "{}",
                "{command}"
            );
        }
    }
}

#[test]
fn each_kind_of_delete_blocks_once_per_session() {
    let state = TempDir::new().unwrap();
    let blocked: Vec<bool> = [
        "gh issue delete 1",
        "gh release delete v1",
        "gh issue delete 2",
    ]
    .into_iter()
    .map(|command| {
        let input = tool_call("Bash", json!({ "command": command }), "s1");
        let stdout = String::from_utf8(run(state.path(), &input).stdout).unwrap();
        stdout.contains("points at each record")
    })
    .collect();
    assert_eq!(blocked, [true, true, false]);
}
