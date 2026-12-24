use assert_cmd::Command;
use tempfile::TempDir;

/// Builds a PreToolUse event. Inputs here never contain quotes, so `format!` is safe.
fn event(tool: &str, session: &str) -> String {
    format!(
        r#"{{"hook_event_name":"PreToolUse","tool_name":"{tool}","tool_input":{{}},"session_id":"{session}"}}"#
    )
}

/// Runs the binary once with the given state folder and returns its output.
/// The comrade config folder is inside the state folder, and COMRADE_MODEL is unset.
fn run(state: &std::path::Path, input: &str) -> std::process::Output {
    run_as(state, input, None)
}

/// Like [`run`], with `COMRADE_MODEL` set when `model` is given.
fn run_as(state: &std::path::Path, input: &str, model: Option<&str>) -> std::process::Output {
    let mut command = Command::cargo_bin("tupe-hooks").unwrap();
    command
        .env("XDG_STATE_HOME", state)
        .env("COMRADE_CONFIG_DIR", state.join("comrade-config"))
        .env("POLYHOOK_CALLER", "claude-code")
        .env_remove("COMRADE_MODEL");
    if let Some(model) = model {
        command.env("COMRADE_MODEL", model);
    }
    command.write_stdin(input.to_string()).output().unwrap()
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
    // A real Bash event has a command. comrade rejects a Bash event without one.
    let input = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"session_id":"s1"}"#;
    let output = run(state.path(), input);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "{}");
}

#[test]
fn runs_comrade() {
    let state = TempDir::new().unwrap();
    let config = state.path().join("comrade-config");
    std::fs::create_dir_all(&config).unwrap();
    // /p is outside any repo, so outside_repo must block for the rule to apply.
    std::fs::write(
        config.join("config.toml"),
        "outside_repo = \"block\"\n\n[[rule]]\nname = \"source-code\"\nfiles = [\"*.rs\"]\nallowed_models = [\"haiku\"]\n",
    )
    .unwrap();
    let input = r#"{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"/p/a.rs"},"session_id":"s1"}"#;

    let opus = run_as(state.path(), input, Some("claude-opus-5-5"));
    assert!(opus.status.success());
    let stdout = String::from_utf8(opus.stdout).unwrap();
    assert!(
        stdout.contains(r#""permissionDecision":"deny""#),
        "opus must be blocked: {stdout}"
    );

    let haiku = run_as(state.path(), input, Some("claude-haiku-5-5"));
    assert!(haiku.status.success());
    assert_eq!(String::from_utf8(haiku.stdout).unwrap().trim(), "{}");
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
