# tupe-hooks

One binary that runs all of my AI agent hooks.

## Hooks

| Hook | What it does | Matcher or event |
| --- | --- | --- |
| [bash-rm-guard](https://github.com/tupe12334/bash-rm-guard) | Blocks a `Bash` command that would open a "Dangerous rm" or parse approval prompt, and tells the agent another way | `Bash` |
| refs-first | Blocks the first delete, archive or move of data, through an MCP tool or `gh` or `curl`, until the agent lists the links that point at each record | `Bash`, `mcp__.*(delete\|archive\|move).*` |
| [rein-first](https://github.com/tupe12334/rein-first) | Blocks the first call or final question that needs the user, and sends the agent to the rein programs | `WrapUp\|AskUserQuestion`, `Stop` |
| [finished-line](https://github.com/tupe12334/finished-line) | Blocks a Stop after a turn that did work and has no status-emoji `Finished:` line | `Stop` |

## Install

```sh
cargo install --git https://github.com/tupe12334/tupe-hooks
```

Add it to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Edit|Write|MultiEdit|NotebookEdit|Bash|WrapUp|AskUserQuestion|mcp__.*(delete|archive|move).*",
        "hooks": [{ "type": "command", "command": "tupe-hooks" }]
      }
    ],
    "Stop": [{ "hooks": [{ "type": "command", "command": "tupe-hooks" }] }]
  }
}
```

## Add a hook

1. Write the hook as a crate with a function `fn(&HookEvent) -> Result<Option<HookResponse>, Box<dyn std::error::Error>>`. A hook that is a small rule of this binary can be a module in `src/` instead.
2. Add the crate to `Cargo.toml` or the module to `src/`, and one line to `HOOKS` in `src/main.rs`.
3. Add its tools to the matcher, or its event, and one row to the table above.

The hooks run in order, and the first block wins. A hook that does not handle an event returns nothing. If a hook fails, the call passes.

## License

MIT or Apache-2.0, at your option.
