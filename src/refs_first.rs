//! Blocks the first destructive data call until the agent lists what points at each record.

use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::error::RefsFirstError;
use polyhook::types::{HookEvent, HookEventEvent, HookResponse};

/// After this time the next call is a first call again.
const RESET_AFTER: Duration = Duration::from_secs(30 * 60);

/// Characters that end one shell command segment.
const SEPARATORS: [char; 9] = [';', '&', '|', '(', ')', '{', '}', '`', '\n'];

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
        return command
            .split(|c: char| SEPARATORS.contains(&c))
            .find_map(gh_or_curl_kind);
    }
    None
}

/// Finds a `gh` or `curl` call anywhere in one command segment, so a loop,
/// `xargs`, an `env` prefix or `rtk gh` does not hide it.
fn gh_or_curl_kind(segment: &str) -> Option<String> {
    let words: Vec<&str> = segment
        .split_whitespace()
        .map(|word| word.trim_matches(['"', '\'']))
        .collect();
    words.iter().enumerate().find_map(|(i, word)| {
        let rest = &words[i + 1..];
        match (word.rsplit('/').next()?, rest) {
            ("gh", ["repo", verb, ..]) if matches!(*verb, "delete" | "archive" | "rename") => {
                Some(format!("gh repo {verb}"))
            }
            ("gh", ["release", "delete", ..]) => Some("gh release delete".to_owned()),
            ("gh", ["issue", "delete", ..]) => Some("gh issue delete".to_owned()),
            ("gh", ["api", ..]) if sets_delete(rest) => Some("gh api DELETE".to_owned()),
            ("curl", _) if sets_delete(rest) => Some("curl DELETE".to_owned()),
            _ => None,
        }
    })
}

/// True when the words set the HTTP method to DELETE, as `-X DELETE`,
/// `--method=DELETE` or `-XDELETE` do.
fn sets_delete(words: &[&str]) -> bool {
    words.iter().enumerate().any(|(i, word)| {
        let method = match *word {
            "-X" | "--request" | "--method" => words.get(i + 1).copied(),
            other => other
                .strip_prefix("--request=")
                .or_else(|| other.strip_prefix("--method="))
                .or_else(|| other.strip_prefix("-X")),
        };
        // HTTP methods are case-sensitive on the wire, but curl and gh accept `delete`.
        method.is_some_and(|m| m.eq_ignore_ascii_case("DELETE"))
    })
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
