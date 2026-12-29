# tupe-hooks

One binary that runs all of my AI agent hooks.

## Hooks

| Hook | What it does | Matcher or event |
| --- | --- | --- |
| [bash-rm-guard](https://github.com/tupe12334/bash-rm-guard) | Blocks a `Bash` command that would open a "Dangerous rm" or parse approval prompt, and tells the agent another way | `Bash` |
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

## Add a hook

1. Write the hook as a library or a module in `src/`. It returns `Result<Option<HookResponse>, E>`, and it can use the event, the event `cwd` and the raw event bytes.
2. Add the crate to `Cargo.toml`, or a `mod` line for the module to `src/main.rs`. Then add one line to `HOOKS` in `src/main.rs`.
3. Add its tools to the matcher, or its event, and one row to the table above.

The hooks run in order, and the first block wins. A hook that does not handle an event returns nothing. If a hook fails, the call passes. An event without a field that a hook needs is a failure too: `tupe-hooks` names the field on stderr and exits 1.

## License

MIT or Apache-2.0, at your option.
