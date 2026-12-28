//! Blocks the first destructive data call until the agent lists what points at each record.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tree_sitter::{Node, Parser, Tree};

use crate::error::RefsFirstError;
use polyhook::types::{HookEvent, HookEventEvent, HookResponse};

/// After this time the next call is a first call again.
const RESET_AFTER: Duration = Duration::from_secs(30 * 60);

const MESSAGE: &str = "\
Before you delete, archive or move a record, list every link or reference that points at each record.
Include links on pull requests, check and report URLs, shared links, other records and docs. Do not list only the links that a record points to.
1. Find each reference that points at each record, with search or the list tools.
2. If the owner must approve, the question must say what will break for each reference. If an earlier approval question did not say it, ask the owner again.
3. Then call the tool again. This block approves nothing.";

/// Returns the block for the first destructive data call of an agent in a session.
/// Returns `None` for every other call.
///
/// # Errors
///
/// When the state folder cannot be used. Let the call pass then, or the agent
/// can never delete anything.
pub fn check(event: &HookEvent) -> Result<Option<HookResponse>, RefsFirstError> {
    if event.event != HookEventEvent::ToolBefore {
        return Ok(None);
    }
    let Some(kind) = destructive_kind(event) else {
        return Ok(None);
    };
    let first = is_first_call(&state_dir()?, &marker_key(event, &kind))?;
    Ok(first.then(|| HookResponse::block(MESSAGE)))
}

/// Returns the kind of call when it deletes, archives or moves data, else `None`.
fn destructive_kind(event: &HookEvent) -> Option<String> {
    let tool = event.tool.as_deref()?;
    if tool.starts_with("mcp__") {
        // The tool's own name is the last part: `mcp__server__delete_run`.
        let name = tool.rsplit("__").next()?;
        let destructive = name
            .split(['_', '-'])
            .any(|word| matches!(word, "delete" | "archive" | "move"));
        return destructive.then(|| tool.to_owned());
    }
    if tool == "bash" {
        let command = event.input.as_ref()?.get("command")?.as_str()?;
        return bash_kind(command);
    }
    None
}

/// The kind of the first `gh` or `curl` call in a bash script, or `None`.
fn bash_kind(script: &str) -> Option<String> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .ok()?;
    let tree = parser.parse(script, None)?;
    command_nodes(&tree)
        .into_iter()
        .find_map(|node| gh_or_curl_kind(node, script.as_bytes()))
}

/// Every `command` node in source order. Loops, pipes, substitutions and lists hold them too.
fn command_nodes(tree: &Tree) -> Vec<Node<'_>> {
    let mut found = Vec::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "command" {
            found.push(node);
        }
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    found
}

/// Finds a `gh` or `curl` call in one command, so `xargs`, an `env` prefix or `rtk gh` does not hide it.
/// Quotes are removed from each word, but a quoted text stays one word.
fn gh_or_curl_kind(command: Node, source: &[u8]) -> Option<String> {
    let mut cursor = command.walk();
    let nodes = command
        .child_by_field_name("name")
        .into_iter()
        .chain(command.children_by_field_name("argument", &mut cursor));
    let raws = nodes
        .map(|node| node.utf8_text(source))
        .collect::<Result<Vec<&str>, _>>()
        .ok()?;
    let texts: Vec<String> = raws
        .iter()
        .map(|raw| raw.replace(['"', '\''], ""))
        .collect();
    let words: Vec<&str> = texts.iter().map(String::as_str).collect();
    words.iter().enumerate().find_map(|(i, word)| {
        let rest = &words[i + 1..];
        let raw_rest = &raws[i + 1..];
        match (word.rsplit('/').next()?, rest) {
            ("gh", ["repo", verb, ..]) if matches!(*verb, "delete" | "archive" | "rename") => {
                Some(format!("gh repo {verb}"))
            }
            ("gh", ["release", "delete", ..]) => Some("gh release delete".to_owned()),
            ("gh", ["issue", "delete", ..]) => Some("gh issue delete".to_owned()),
            ("gh", ["api", ..]) if sets_delete(rest) => Some("gh api DELETE".to_owned()),
            ("curl", _) if sets_delete(rest) => Some("curl DELETE".to_owned()),
            ("bash" | "sh" | "zsh", _) => {
                let flag = rest.iter().position(|word| is_c_flag(word))?;
                bash_kind(unquote(raw_rest.get(flag + 1)?))
            }
            ("eval", _) => {
                let script = raw_rest.iter().copied().map(unquote).collect::<Vec<_>>();
                bash_kind(&script.join(" "))
            }
            _ => None,
        }
    })
}

/// True for a short-option group that holds `c`, as `-c` or `-lc` does.
fn is_c_flag(word: &str) -> bool {
    word.strip_prefix('-')
        .is_some_and(|group| !group.starts_with('-') && group.contains('c'))
}

/// Removes one pair of quotes around a word, so the script keeps its inner quotes.
fn unquote(raw: &str) -> &str {
    raw.strip_prefix(['"', '\''])
        .and_then(|inner| inner.strip_suffix(['"', '\'']))
        .unwrap_or(raw)
}

/// True when the words set the HTTP method to DELETE, as `-X DELETE`,
/// `-sX DELETE`, `-XDELETE`, `-sXDELETE` or `--method=DELETE` do.
fn sets_delete(words: &[&str]) -> bool {
    (0..words.len()).any(|i| {
        // HTTP methods are case-sensitive on the wire, but curl and gh accept `delete`.
        method_at(words, i).is_some_and(|m| m.eq_ignore_ascii_case("DELETE"))
    })
}

/// The method that the word at `i` sets, or `None`. In a short-flag group `X`
/// takes the rest of the word, or the next word when the group ends there.
fn method_at<'a>(words: &[&'a str], i: usize) -> Option<&'a str> {
    let word = words[i];
    if let Some(method) = word
        .strip_prefix("--request=")
        .or_else(|| word.strip_prefix("--method="))
    {
        return Some(method);
    }
    if matches!(word, "--request" | "--method") {
        return words.get(i + 1).copied();
    }
    let group = word
        .strip_prefix('-')
        .filter(|group| !group.starts_with('-'))?;
    let after_x = group.split_once('X')?.1;
    if after_x.is_empty() {
        words.get(i + 1).copied()
    } else {
        Some(after_x)
    }
}

/// One marker per session, agent and kind of call. A subagent shares the session id.
fn marker_key(event: &HookEvent, kind: &str) -> String {
    let agent = event.agent_id.as_deref().unwrap_or("main");
    format!("{}.{agent}.{kind}", event.session_id)
}

fn state_dir() -> Result<PathBuf, RefsFirstError> {
    // The XDG spec says to ignore a relative path.
    let xdg = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute());
    let state = match xdg {
        Some(path) => path,
        None => std::env::home_dir()
            .ok_or(RefsFirstError::NoHome)?
            .join(".local/state"),
    };
    Ok(state.join("tupe-hooks").join("refs-first"))
}

/// Returns true for the first call of `key` since the last reset.
fn is_first_call(dir: &Path, key: &str) -> Result<bool, RefsFirstError> {
    fs::create_dir_all(dir).map_err(|source| RefsFirstError::CreateDir {
        path: dir.to_path_buf(),
        source,
    })?;
    remove_expired(dir)?;
    let marker = dir.join(file_name(key));
    // `create_new` is atomic, so only one of two calls at once is the first.
    match fs::File::create_new(&marker) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(false),
        Err(source) => Err(RefsFirstError::WriteMarker {
            path: marker,
            source,
        }),
    }
}

/// Removes the markers older than `RESET_AFTER`. This is a copy of the marker
/// logic in rein-first `src/blocker.rs`, because that module is private there.
fn remove_expired(dir: &Path) -> Result<(), RefsFirstError> {
    let old = |path: &Path, source| RefsFirstError::CleanOld {
        path: path.to_path_buf(),
        source,
    };
    for entry in fs::read_dir(dir).map_err(|e| old(dir, e))? {
        let entry = entry.map_err(|e| old(dir, e))?;
        let path = entry.path();
        let age = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .and_then(|time| time.elapsed().map_err(io::Error::other));
        let age = match age {
            Ok(age) => age,
            // Another call can remove the marker first.
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(old(&path, e)),
        };
        if age < RESET_AFTER {
            continue;
        }
        if let Err(e) = fs::remove_file(&path) {
            // Another call can remove the same file first.
            if e.kind() != ErrorKind::NotFound {
                return Err(old(&path, e));
            }
        }
    }
    Ok(())
}

/// The key comes from the hook input, so it must not leave the state folder.
fn file_name(key: &str) -> String {
    key.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-".contains(c) {
                c
            } else {
                '-'
            }
        })
        .collect()
}
