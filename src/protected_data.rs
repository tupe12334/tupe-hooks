//! Blocks a Bash command that deletes the owner's data: a protected path or a Docker volume.
//! The protected paths are private, so they come from a local file and are not in this repository.
//!
//! This is a move of a shell guard, with the same rules on the text of the command. A plain space is
//! the only white space between words, as in that guard.

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use polyhook::types::{HookEvent, HookEventEvent, HookResponse};
use regex::Regex;

use crate::error::{PathsFault, ProtectedPathsError};

/// The name of this hook in `HOOKS` and on stderr.
pub(crate) const NAME: &str = "protected-data";
/// The protected paths, relative to HOME. One regular expression per line.
const PATHS: &str = ".claude/hooks/protected-paths.txt";
const DOCKER: &str = r"(?s)docker +(?:volume +(?:prune|rm)|system +prune.*--volumes)";

/// Returns a block when the command deletes a protected path or a Docker volume.
/// A fault in the paths file is written to stderr when a block is made, and returned otherwise.
pub fn check(event: &HookEvent) -> Result<Option<HookResponse>, ProtectedPathsError> {
    if event.event != HookEventEvent::ToolBefore
        || !event
            .tool
            .as_deref()
            .is_some_and(|tool| tool.eq_ignore_ascii_case("bash"))
    {
        return Ok(None);
    }
    let Some(command) = event
        .input
        .as_ref()
        .and_then(|input| input.get("command"))
        .and_then(|value| value.as_str())
    else {
        return Ok(None);
    };
    let (paths, faults) = protected_paths(env::var_os("HOME").as_deref());
    if let Some(what) = verdict(command, &paths) {
        for fault in &faults {
            // Ignored: `eprintln!` panics on a broken pipe, and that would lose the deny.
            let _ = writeln!(io::stderr(), "{}", crate::line(format!("{NAME}: {fault}")));
        }
        return Ok(Some(HookResponse::block(&format!(
            "{NAME}: this command {what}. Ask the owner in chat and get an explicit yes first."
        ))));
    }
    if faults.is_empty() {
        Ok(None)
    } else {
        Err(ProtectedPathsError(faults))
    }
}

/// What the command does, when a rule matches. The paths come first.
fn verdict(command: &str, paths: &[Regex]) -> Option<&'static str> {
    if paths.iter().any(|path| path.is_match(command)) {
        return Some("deletes a protected path");
    }
    let docker = Regex::new(DOCKER).expect("DOCKER is a valid regular expression");
    if docker.is_match(command) {
        return Some("deletes Docker volumes");
    }
    None
}

/// The rules of the paths file under HOME, and the faults of the file.
/// No HOME, an empty HOME or a missing file gives no rules and no fault.
fn protected_paths(home: Option<&OsStr>) -> (Vec<Regex>, Vec<PathsFault>) {
    let Some(home) = home.filter(|home| !home.is_empty()) else {
        return (Vec::new(), Vec::new());
    };
    let path = PathBuf::from(home).join(PATHS);
    match fs::read(&path) {
        Ok(bytes) => parse(&path, &bytes),
        Err(source) if source.kind() == ErrorKind::NotFound => (Vec::new(), Vec::new()),
        Err(source) => (Vec::new(), vec![PathsFault::Read { path, source }]),
    }
}

/// Reads one rule per line. A fault in one line does not stop the other lines.
fn parse(path: &Path, bytes: &[u8]) -> (Vec<Regex>, Vec<PathsFault>) {
    let mut rules = Vec::new();
    let mut faults = Vec::new();
    for (index, raw) in bytes.split(|&byte| byte == b'\n').enumerate() {
        let number = index + 1;
        let line = match std::str::from_utf8(raw) {
            Ok(line) => line.trim(),
            Err(source) => {
                faults.push(PathsFault::Line {
                    path: path.to_path_buf(),
                    number,
                    source: Box::new(source),
                });
                continue;
            }
        };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match path_rule(line) {
            Ok(rule) => rules.push(rule),
            Err(source) => faults.push(PathsFault::Line {
                path: path.to_path_buf(),
                number,
                source: Box::new(source),
            }),
        }
    }
    (rules, faults)
}

/// The rule for one pattern. The command word follows the start, a space, a separator, a quote or a parenthesis.
/// `(?s)` lets `.` match a newline.
fn path_rule(pattern: &str) -> Result<Regex, regex::Error> {
    // Alone first: a line such as `a)|(b` must be a fault, and not change the rule around it.
    Regex::new(pattern)?;
    Regex::new(&format!(
        r#"(?s)(?:^|[;&|(`"' ])(?:(?:rm|unlink|rmdir) .*(?:{pattern})|find .*(?:{pattern}).*(?:-delete|-exec +rm))"#
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RM: &str = "deletes a protected path";
    const DOCKER_WHAT: &str = "deletes Docker volumes";

    /// The rules of one path, `data-example`, made by `parse`.
    fn rules() -> Vec<Regex> {
        let (rules, faults) = parse(Path::new("protected-paths.txt"), b"data-example\n");
        assert!(faults.is_empty());
        rules
    }

    #[test]
    fn blocks_a_protected_path() {
        let rules = rules();
        let commands = [
            "rm -rf ~/data-example",
            "unlink ~/data-example/x",
            "rmdir ~/data-example",
            "echo hi; rm ~/data-example",
            "echo hi;rm ~/data-example",
            "cd / && rm ~/data-example",
            "true | rm ~/data-example",
            "(rm ~/data-example)",
            "echo $(rm ~/data-example)",
            "echo `rm ~/data-example`",
            r#"sh -c "rm ~/data-example""#,
            "sh -c 'rm ~/data-example'",
            r#"rm -rf "$HOME/data-example""#,
            "sudo rm ~/data-example",
            "rm ~/tmp\nls ~/data-example",
            "find ~/data-example -delete",
            "sudo find ~/data-example -name x -exec rm {} +",
            "find ~/data-example -exec  rm {} +",
        ];
        for command in commands {
            assert_eq!(verdict(command, &rules), Some(RM), "{command}");
        }
    }

    #[test]
    fn blocks_docker_volumes() {
        let rules = rules();
        let commands = [
            "docker volume prune",
            "docker  volume  rm x",
            "sudo docker volume rm x",
            r#""docker volume rm x""#,
            "docker system prune --volumes",
            "docker system prune -a --volumes",
            "docker system prune -a\n--volumes",
        ];
        for command in commands {
            assert_eq!(verdict(command, &rules), Some(DOCKER_WHAT), "{command}");
        }
    }

    #[test]
    fn passes_other_commands() {
        let rules = rules();
        let commands = [
            "ls ~/data-example",
            "rm ~/other",
            "farm ~/data-example",
            "find ~/data-example -name x",
            "find ~/other -delete",
            "docker volume ls",
            "docker system prune -af",
            "podman volume rm x",
            "git status",
        ];
        for command in commands {
            assert_eq!(verdict(command, &rules), None, "{command}");
        }
    }

    #[test]
    fn known_gaps_stay_as_in_the_shell_guard() {
        let rules = rules();
        let commands = [
            "/bin/rm ~/data-example",
            "echo hi\nrm ~/data-example",
            "rm\t~/data-example",
            "find . -delete -path '*data-example*'",
            "find ~/data-example -exec /bin/rm {} +",
            "find ~/data-example | xargs rm",
        ];
        for command in commands {
            assert_eq!(verdict(command, &rules), None, "{command}");
        }
    }

    #[test]
    fn parse_skips_comments_and_blank_lines() {
        let (rules, faults) = parse(
            Path::new("protected-paths.txt"),
            b"# a comment\n\n   \r\ndata-example\r\n",
        );
        assert!(faults.is_empty());
        assert_eq!(rules.len(), 1);
        assert_eq!(verdict("rm ~/other", &rules), None);
        assert_eq!(verdict("rm ~/data-example", &rules), Some(RM));
    }

    #[test]
    fn parse_reports_bad_lines_and_keeps_the_good_ones() {
        let (rules, faults) = parse(
            Path::new("protected-paths.txt"),
            b"data-(\na)|(b\n\xff\ndata-example\n",
        );
        let numbers: Vec<usize> = faults
            .iter()
            .map(|fault| match fault {
                PathsFault::Line { number, .. } => *number,
                PathsFault::Read { .. } => panic!("no read fault expected"),
            })
            .collect();
        assert_eq!(numbers, [1, 2, 3]);
        assert_eq!(verdict("rm ~/data-example", &rules), Some(RM));
    }

    #[test]
    fn parse_protects_each_alternative() {
        let (rules, faults) = parse(Path::new("protected-paths.txt"), b"one|two\n");
        assert!(faults.is_empty());
        assert_eq!(verdict("rm ~/one", &rules), Some(RM));
        assert_eq!(verdict("rm ~/two", &rules), Some(RM));
        assert_eq!(verdict("ls one", &rules), None);
    }
}
