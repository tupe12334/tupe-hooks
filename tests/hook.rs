use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use assert_cmd::Command;
use tempfile::TempDir;

/// Builds a PreToolUse event with a safe command. Inputs here never contain quotes, so `format!` is safe.
fn event(tool: &str, session: &str) -> String {
    format!(
        r#"{{"hook_event_name":"PreToolUse","tool_name":"{tool}","tool_input":{{"command":"ls"}},"session_id":"{session}"}}"#
    )
}

/// The stand-in for the package. It runs the shell code in `$FAKE`.
fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fake-package.sh")
}

/// A temporary HOME with the fake package where the hook looks for the installed one.
fn home_with_package() -> TempDir {
    let home = TempDir::new().unwrap();
    let bin = home
        .path()
        .join(".local/share/block-no-verify/node_modules/.bin");
    std::fs::create_dir_all(&bin).unwrap();
    symlink(fixture(), bin.join("block-no-verify")).unwrap();
    home
}

/// A temporary folder with a `pnpm` that is the fake package.
fn bin_with_pnpm() -> TempDir {
    let bin = TempDir::new().unwrap();
    symlink(fixture(), bin.path().join("pnpm")).unwrap();
    bin
}

/// The binary, set up with a HOME, a fake package and a state folder.
fn hook(home: &Path, state: &Path, fake: &str) -> Command {
    let mut command = Command::cargo_bin("tupe-hooks").unwrap();
    command
        .env_remove("FINISHED_LINE_OFF")
        .env("HOME", home)
        .env("FAKE", fake)
        .env("XDG_STATE_HOME", state)
        .env("POLYHOOK_CALLER", "claude-code");
    command
}

/// The fake package that reads its event and passes.
const PASS: &str = "cat >/dev/null; exit 0";

/// Runs the binary once with the given state folder and returns its output.
/// The fake package passes, so a Bash event does not block here.
fn run(state: &Path, input: &str) -> std::process::Output {
    let home = home_with_package();
    hook(home.path(), state, PASS)
        .write_stdin(input.to_string())
        .output()
        .unwrap()
}

/// The stdout of a block is one JSON object with a `deny` and the reason.
fn deny_reason(stdout: &[u8]) -> String {
    let value: serde_json::Value = serde_json::from_slice(stdout).unwrap();
    assert_eq!(
        value.pointer("/hookSpecificOutput/permissionDecision"),
        Some(&serde_json::json!("deny")),
        "{value}"
    );
    value["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
        .to_owned()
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
fn a_stop_that_asks_the_user_is_blocked_once() {
    let state = TempDir::new().unwrap();
    let transcript = state.path().join("transcript.jsonl");
    std::fs::write(&transcript, "").unwrap();
    let input = format!(
        r#"{{"hook_event_name":"Stop","session_id":"s1","transcript_path":"{}","last_assistant_message":"May I push?"}}"#,
        transcript.display()
    );

    let first = String::from_utf8(run(state.path(), &input).stdout).unwrap();
    assert!(first.contains(r#""decision":"block""#), "{first}");

    let second = run(state.path(), &input);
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
fn each_failed_hook_starts_its_own_line() {
    // Plain files where the state folders should be make both hooks fail.
    let state = TempDir::new().unwrap();
    std::fs::write(state.path().join("rein-first"), "").unwrap();
    std::fs::write(state.path().join("finished-line"), "").unwrap();
    let work = TempDir::new().unwrap();
    let transcript = work.path().join("transcript.jsonl");
    std::fs::write(
        &transcript,
        r#"{"type":"user","turnOrigin":"human","message":{"content":"go"}}
{"type":"assistant","message":{"content":[{"type":"tool_use","name":"Edit"}]}}"#,
    )
    .unwrap();
    // The question makes rein-first use its state.
    let input = format!(
        r#"{{"hook_event_name":"Stop","session_id":"s1","transcript_path":"{}","last_assistant_message":"May I push?"}}"#,
        transcript.display()
    );

    let output = run(state.path(), &input);
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).unwrap();
    let lines: Vec<&str> = stderr.lines().collect();
    let count = |prefix: &str| lines.iter().filter(|l| l.starts_with(prefix)).count();
    assert_eq!(count("tupe-hooks: rein-first: "), 1, "stderr: {stderr}");
    assert_eq!(count("tupe-hooks: finished-line: "), 1, "stderr: {stderr}");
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
    let home = home_with_package();
    // Bash grammar rejects this, and `bash` is not on PATH to confirm it.
    let input = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"a\n| b"},"session_id":"s1"}"#;
    let output = hook(home.path(), empty.path(), PASS)
        .env("PATH", empty.path())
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
fn reports_an_event_without_a_needed_field() {
    let no_event = "tupe-hooks: the hook event has no `hook_event_name`, so no hook ran";
    let no_tool = "tupe-hooks: the hook event has no `tool_name`, so no hook ran";
    let no_command =
        "tupe-hooks: bash-rm-guard: the hook event has no `tool_input.command`, so bash-rm-guard did not run";
    let no_transcript =
        "tupe-hooks: finished-line: the hook event has no `transcript_path`, so finished-line did not run";
    for (input, message) in [
        ("{}", no_event),
        ("[]", no_event),
        (r#"{"hook_event_name":"PreToolUse"}"#, no_tool),
        (
            r#"{"hook_event_name":"PreToolUse","tool_name":"Bash"}"#,
            no_command,
        ),
        (
            r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":5}}"#,
            no_command,
        ),
        (
            r#"{"hook_event_name":"Stop","session_id":"s1","last_assistant_message":"done"}"#,
            no_transcript,
        ),
    ] {
        let output = run(TempDir::new().unwrap().path(), input);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{input}: {stderr}");
        assert!(output.stdout.is_empty(), "{input}");
        assert_eq!(stderr.trim_end(), message, "{input}");
    }
}

#[test]
fn passes_an_event_that_no_hook_checks() {
    for input in [
        r#"{"hook_event_name":"Notification","session_id":"s1"}"#,
        r#"{"hook_event_name":"SomeNewEvent","session_id":"s1"}"#,
        r#"{"hook_event_name":"PostToolUse","tool_name":"Bash","session_id":"s1"}"#,
    ] {
        let output = run(TempDir::new().unwrap().path(), input);
        assert!(output.status.success(), "{input}");
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "{}");
    }
}

#[test]
fn finished_line_off_needs_no_transcript() {
    let state = TempDir::new().unwrap();
    let home = home_with_package();
    hook(home.path(), state.path(), PASS)
        .env("FINISHED_LINE_OFF", "1")
        .write_stdin(r#"{"hook_event_name":"Stop","session_id":"s1"}"#)
        .assert()
        .success();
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

/// A Bash event with about 1 MB of padding, more than a pipe holds.
fn big_bash_event() -> String {
    format!(
        r#"{{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"ls","pad":"{}"}},"session_id":"s1"}}"#,
        "x".repeat(1 << 20)
    )
}

/// The `PATH` with a fake `pnpm` folder first, and the real `PATH` after it.
fn path_with(bin: &Path) -> String {
    format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

#[test]
fn blocks_with_the_reason_from_the_package() {
    let home = home_with_package();
    let state = TempDir::new().unwrap();
    // The fake's stdout must not reach the reply: only the block JSON may.
    let fake = "printf '{\"fake\":true}'; echo 'no rm here' >&2; cat >/dev/null; exit 2";
    let output = hook(home.path(), state.path(), fake)
        .write_stdin(event("Bash", "s1"))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(deny_reason(&output.stdout), "no rm here");
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn blocks_with_a_fixed_reason_when_stderr_is_empty() {
    let home = home_with_package();
    let state = TempDir::new().unwrap();
    let output = hook(home.path(), state.path(), "exit 2")
        .write_stdin(event("Bash", "s1"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let reason = deny_reason(&output.stdout);
    assert!(
        reason.contains("ended with exit code 2, which blocks this call, but it printed no reason"),
        "{reason}"
    );
    assert!(reason.contains("block-no-verify@1.4.10"), "{reason}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(stderr, format!("tupe-hooks: block-no-verify: {reason}\n"));
}

#[test]
fn blocks_when_the_package_does_not_read_the_event() {
    let home = home_with_package();
    let state = TempDir::new().unwrap();
    let output = hook(home.path(), state.path(), "exit 2")
        .write_stdin(big_bash_event())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(deny_reason(&output.stdout)
        .contains("ended with exit code 2, which blocks this call, but it printed no reason"));
}

#[test]
fn blocks_when_stderr_is_over_64_kb() {
    let home = home_with_package();
    let state = TempDir::new().unwrap();
    let fake = "head -c 70000 /dev/zero | tr '\\0' x >&2; cat >/dev/null; exit 2";
    let output = hook(home.path(), state.path(), fake)
        .write_stdin(event("Bash", "s1"))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(deny_reason(&output.stdout).len() >= 65_536);
}

#[test]
fn hands_the_raw_event_to_the_package() {
    let home = home_with_package();
    let state = TempDir::new().unwrap();
    let input = event("Bash", "s1");
    let output = hook(
        home.path(),
        state.path(),
        r#"cat > "$HOME/raw.json"; exit 0"#,
    )
    .write_stdin(input.clone())
    .output()
    .unwrap();
    assert!(output.status.success());
    assert_eq!(
        std::fs::read_to_string(home.path().join("raw.json")).unwrap(),
        input
    );
}

#[test]
fn starts_the_package_only_for_bash_and_github_tools() {
    let fake = r#"touch "$HOME/started"; cat >/dev/null; exit 0"#;
    let stop = r#"{"hook_event_name":"Stop","session_id":"s1","last_assistant_message":"done"}"#;
    for input in [event("Read", "s1"), stop.to_string()] {
        let home = home_with_package();
        let state = TempDir::new().unwrap();
        hook(home.path(), state.path(), fake)
            .write_stdin(input.clone())
            .output()
            .unwrap();
        assert!(!home.path().join("started").exists(), "{input}");
    }

    let home = home_with_package();
    let state = TempDir::new().unwrap();
    let output = hook(home.path(), state.path(), fake)
        .write_stdin(event("mcp__github__create_issue", "s1"))
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(home.path().join("started").exists());
}

#[test]
fn reports_a_package_that_exits_with_another_code() {
    let cases = [
        (
            "echo boom >&2; cat >/dev/null; exit 1",
            "Cause: the package ended with exit status: 1: boom",
        ),
        (
            "cat >/dev/null; exit 127",
            "Cause: the package ended with exit status: 127",
        ),
    ];
    for (fake, line) in cases {
        let home = home_with_package();
        let state = TempDir::new().unwrap();
        let output = hook(home.path(), state.path(), fake)
            .write_stdin(event("Bash", "s1"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{fake}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(line), "stderr: {stderr}");
    }
}

#[test]
fn reports_a_package_stopped_by_a_signal() {
    let home = home_with_package();
    let state = TempDir::new().unwrap();
    let output = hook(home.path(), state.path(), "kill -TERM $$")
        .write_stdin(event("Bash", "s1"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("Cause: the package ended with signal: 15"),
        "stderr: {stderr}"
    );
}

#[test]
fn reports_a_package_that_cannot_start() {
    // No package, and no `pnpm` on PATH.
    let home = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let empty = TempDir::new().unwrap();
    let output = hook(home.path(), state.path(), PASS)
        .env("PATH", empty.path())
        .write_stdin(event("Bash", "s1"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("tupe-hooks: block-no-verify: check skipped"),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains(
            "npm install --prefix ~/.local/share/block-no-verify block-no-verify@1.4.10. Cause: cannot start pnpm: "
        ),
        "stderr: {stderr}"
    );
}

#[test]
fn says_when_the_installed_folder_cannot_be_read_and_still_runs_pnpm() {
    let home = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let bin = home
        .path()
        .join(".local/share/block-no-verify/node_modules/.bin");
    std::fs::create_dir_all(&bin).unwrap();
    let file = bin.join("block-no-verify");
    std::fs::write(&file, "").unwrap();
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::metadata(&file).is_ok() {
        // Root can read the folder, so the lookup works. Nothing to test here.
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        return;
    }
    let fake_bin = bin_with_pnpm();
    let run_pnpm = |fake: &str| {
        hook(home.path(), state.path(), fake)
            .env("PATH", path_with(fake_bin.path()))
            .write_stdin(event("Bash", "s1"))
            .output()
            .unwrap()
    };
    let passed = run_pnpm(PASS);
    let blocked = run_pnpm("echo nope >&2; cat >/dev/null; exit 2");
    let failed = run_pnpm("cat >/dev/null; exit 1");
    let both = run_pnpm("cat >/dev/null; exit 2");
    // Restore the mode before the temporary folder is removed.
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(passed.status.code(), Some(1));
    let stderr = String::from_utf8(passed.stderr).unwrap();
    assert!(
        stderr.contains("pnpm ran the check in its place and did not block the call"),
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("check skipped"), "stderr: {stderr}");

    assert!(blocked.status.success());
    let reason = deny_reason(&blocked.stdout);
    assert!(
        reason.contains("nope") && reason.contains("pnpm ran because of this: cannot read"),
        "{reason}"
    );
    let block_stderr = String::from_utf8(blocked.stderr).unwrap();
    assert!(
        block_stderr
            .starts_with("tupe-hooks: block-no-verify: pnpm ran because of this: cannot read ")
            && block_stderr.contains("The call is blocked"),
        "stderr: {block_stderr}"
    );
    assert_eq!(block_stderr.lines().count(), 1, "stderr: {block_stderr}");

    assert!(both.status.success());
    let both_reason = deny_reason(&both.stdout);
    assert!(both_reason.contains("printed no reason"), "{both_reason}");
    let both_stderr = String::from_utf8(both.stderr).unwrap();
    let lines: Vec<&str> = both_stderr.lines().collect();
    assert_eq!(lines.len(), 2, "stderr: {both_stderr}");
    assert!(
        lines[0].contains("pnpm ran because of this"),
        "stderr: {both_stderr}"
    );
    assert!(
        lines[1].contains("printed no reason"),
        "stderr: {both_stderr}"
    );

    assert_eq!(failed.status.code(), Some(1));
    let stderr = String::from_utf8(failed.stderr).unwrap();
    assert!(
        stderr.contains("check skipped")
            && stderr.contains("pnpm ran because of this: cannot read")
            && stderr.contains("make that path readable"),
        "stderr: {stderr}"
    );
}

#[test]
fn reports_a_cut_reason_behind_a_block() {
    let home = home_with_package();
    let state = TempDir::new().unwrap();
    // The background sleep keeps stderr open after the package exits 2.
    let output = hook(
        home.path(),
        state.path(),
        "sleep 5 & echo nope >&2; cat >/dev/null; exit 2",
    )
    .write_stdin(event("Bash", "s1"))
    .output()
    .unwrap();
    assert!(output.status.success());
    let reason = deny_reason(&output.stdout);
    assert!(
        reason.starts_with("nope (the rest of stderr could not be read: "),
        "{reason}"
    );
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(stderr.lines().count(), 1, "stderr: {stderr}");
    assert!(
        stderr.starts_with("tupe-hooks: block-no-verify: the rest of stderr could not be read: ")
            && stderr.contains("The call is blocked")
            && stderr.contains("Try the call again"),
        "stderr: {stderr}"
    );
}

/// Runs a Bash event with a fake `pnpm` first on PATH, and returns the arguments it got.
/// With no `home`, HOME is not set at all.
fn run_with_fake_pnpm(home: Option<&Path>) -> String {
    let bin = bin_with_pnpm();
    let state = TempDir::new().unwrap();
    let args = state.path().join("args");
    let mut command = hook(
        home.unwrap_or(state.path()),
        state.path(),
        r#"cat >/dev/null; echo "$@" > "$ARGS"; exit 0"#,
    );
    if home.is_none() {
        command.env_remove("HOME");
    }
    let output = command
        .env("ARGS", &args)
        .env("PATH", path_with(bin.path()))
        .write_stdin(event("Bash", "s1"))
        .output()
        .unwrap();
    assert!(output.status.success());
    std::fs::read_to_string(args).unwrap()
}

#[test]
fn falls_back_to_pnpm_without_the_package() {
    let home = TempDir::new().unwrap();
    assert_eq!(
        run_with_fake_pnpm(Some(home.path())),
        "--silent dlx block-no-verify@1.4.10\n"
    );
}

#[test]
fn falls_back_to_pnpm_when_the_installed_file_is_not_executable() {
    let home = TempDir::new().unwrap();
    let bin = home
        .path()
        .join(".local/share/block-no-verify/node_modules/.bin");
    std::fs::create_dir_all(&bin).unwrap();
    let file = bin.join("block-no-verify");
    std::fs::write(&file, "exit 0\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        run_with_fake_pnpm(Some(home.path())),
        "--silent dlx block-no-verify@1.4.10\n"
    );
}

#[test]
fn falls_back_to_pnpm_when_home_is_not_set() {
    assert_eq!(
        run_with_fake_pnpm(None),
        "--silent dlx block-no-verify@1.4.10\n"
    );
}
