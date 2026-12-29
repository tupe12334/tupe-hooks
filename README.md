# tupe-hooks

One binary that runs all of my AI agent hooks.

## Hooks

| Hook | What it does | Matcher or event |
| --- | --- | --- |
| [bash-rm-guard](https://github.com/tupe12334/bash-rm-guard) | Blocks a `Bash` command that would open a "Dangerous rm" or parse approval prompt, and tells the agent another way | `Bash` |
| protected-data | Blocks a `Bash` command that deletes a protected path or Docker volumes, and tells the agent to ask the owner first. The paths come from [a local file](#protected-paths) | `Bash` |
| [block-no-verify](https://www.npmjs.com/package/block-no-verify) | Blocks a `Bash` or GitHub tool call that skips the git hooks. The rules live in the npm package | `Bash`, `mcp__github__.*` |
| [rein-first](https://github.com/tupe12334/rein-first) | Blocks the first call or final question that needs the user, and sends the agent to the rein programs | `WrapUp\|AskUserQuestion`, `Stop` |
| [finished-line](https://github.com/tupe12334/finished-line) | Blocks a Stop after a turn that did work and has no status-emoji `Finished:` line | `Stop` |

## Install

```sh
cargo install --git https://github.com/tupe12334/tupe-hooks
```

Install the npm package for `block-no-verify`. Without it, `tupe-hooks` runs `pnpm dlx block-no-verify@1.4.10`:

```sh
npm install --prefix ~/.local/share/block-no-verify block-no-verify@1.4.10
```

Add it to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit|Bash|WrapUp|AskUserQuestion",
        "hooks": [{ "type": "command", "command": "POLYHOOK_CALLER=claude-code tupe-hooks" }]
      },
      {
        "matcher": "mcp__github__.*",
        "hooks": [{ "type": "command", "command": "POLYHOOK_CALLER=claude-code tupe-hooks" }]
      }
    ],
    "Stop": [{ "hooks": [{ "type": "command", "command": "POLYHOOK_CALLER=claude-code tupe-hooks" }] }]
  }
}
```

`POLYHOOK_CALLER=claude-code` stops another agent's environment variables from changing the reply format. The `block-no-verify` check stops a hung package after 570 seconds, before the 600 second default timeout of Claude Code, and reports an error. Do not set a hook `timeout` below 600 seconds: Claude Code can stop the hook first and hide that error.

## Protected paths

The `protected-data` hook reads `~/.claude/hooks/protected-paths.txt`. The file has one regular expression per line. Empty lines and lines that start with `#` are skipped:

```text
# Slow to download again
data-example
\.cache/models-example
```

The hook blocks these commands when the text of the command matches a pattern:

- `rm`, `unlink` and `rmdir`
- `find` with `-delete` or `-exec rm`

A pattern matches anywhere in the text after the command word.

With no file, only the Docker rules work. They block `docker volume prune`, `docker volume rm` and `docker system prune` with `--volumes`.

Check it. Send one made-up event as text. The command in it does not run:

```sh
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"unlink data-example/x"},"session_id":"check"}' | POLYHOOK_CALLER=claude-code tupe-hooks
```

The reply holds `"permissionDecision":"deny"` and the line of the file that matched. A reply of `{}` means that the file is missing, is in another folder, or has no pattern that matches. The example uses `data-example`. Use a path that your own file protects instead.

The hook has no way to allow one call. After a yes, the owner runs the command in their own terminal.

A file that cannot be read, or a line that is not a valid pattern, shows an error on stderr. The error names the line. It never shows the pattern. A missing HOME also shows an error. The other lines and the other hooks still work.

This is a check of the text of a command. It is not full protection.

## Add a hook

1. Write the hook as a library or a module in `src/`. It returns `Result<Option<HookResponse>, E>`, and it can use the event, the event `cwd` and the raw event bytes.
2. Add the crate to `Cargo.toml`, or a `mod` line for the module to `src/main.rs`. Then add one line to `HOOKS` in `src/main.rs`.
3. Add its tools to the matcher, or its event, and one row to the table above.

The hooks run in order, and the first block wins. A hook that does not handle an event returns nothing. If a hook fails, the call passes.

## License

MIT or Apache-2.0, at your option.
