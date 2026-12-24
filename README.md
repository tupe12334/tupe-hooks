# tupe-hooks

One binary that runs all of my AI agent hooks.

## Hooks

| Hook | What it does | Matcher |
| --- | --- | --- |
| [rein-first](https://github.com/tupe12334/rein-first) | Blocks the first call that needs the user, and sends the agent to the rein programs | `WrapUp\|AskUserQuestion` |
| [comrade](https://github.com/tupe12334/comrade) | Blocks an edit when the model may not edit that file type | `Edit\|Write\|MultiEdit\|NotebookEdit\|Bash` |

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
        "matcher": "Edit|Write|MultiEdit|NotebookEdit|Bash|WrapUp|AskUserQuestion",
        "hooks": [{ "type": "command", "command": "tupe-hooks" }]
      }
    ]
  }
}
```

## Add a hook

1. Write the hook as a library with a function `fn(&HookEvent) -> Result<Option<HookResponse>, String>`.
2. Add the crate to `Cargo.toml` and one line to `HOOKS` in `src/main.rs`.
3. Add its tools to the matcher and one row to the table above.

The hooks run in order, and the first block wins. If a hook fails, the call passes.

## License

MIT or Apache-2.0, at your option.
