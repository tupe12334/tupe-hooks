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
    if let Some(rule) = verdict(command, &paths) {
        for fault in &faults {
            // Ignored: `eprintln!` panics on a broken pipe, and that would lose the deny.
            let _ = writeln!(io::stderr(), "{}", crate::line(format!("{NAME}: {fault}")));
        }
        return Ok(Some(HookResponse::block(&format!(
            "{NAME}: the text of this command matches {rule}, which protects the owner's data. Ask the owner in chat and get an explicit yes first. This hook still blocks the command after a yes, so the owner must run it in their own terminal."
        ))));
    }
    if faults.is_empty() {
        Ok(None)
    } else {
        Err(ProtectedPathsError(faults))
    }
}

/// One rule of the paths file.
struct PathRule {
    /// The line in the file, from 1.
    number: usize,
    regex: Regex,
}

/// The rule that the command matches, as text that names the rule and never shows its pattern.
/// The first path rule that matches wins. The Docker rule comes after the paths.
fn verdict(command: &str, paths: &[PathRule]) -> Option<String> {
    if let Some(rule) = paths.iter().find(|rule| rule.regex.is_match(command)) {
        return Some(format!("line {} of ~/{PATHS}", rule.number));
    }
    let docker = Regex::new(DOCKER).expect("DOCKER is a valid regular expression");
    if docker.is_match(command) {
        return Some("the Docker volume rule".to_owned());
    }
    None
}

/// The rules of the paths file under HOME, and the faults of the file.
/// A HOME that is not set or is empty is a fault. A missing file gives no rules and no fault.
/// A path with nothing at it gives no fault, but a broken symbolic link does.
fn protected_paths(home: Option<&OsStr>) -> (Vec<PathRule>, Vec<PathsFault>) {
    let Some(home) = home.filter(|home| !home.is_empty()) else {
        return (Vec::new(), vec![PathsFault::NoHome]);
    };
    let path = PathBuf::from(home).join(PATHS);
    match fs::read(&path) {
        Ok(bytes) => parse(&path, &bytes),
        // A broken symbolic link reads as not found, but something is there.
        Err(source)
            if source.kind() == ErrorKind::NotFound && fs::symlink_metadata(&path).is_err() =>
        {
            (Vec::new(), Vec::new())
        }
        Err(source) => (Vec::new(), vec![PathsFault::Read { path, source }]),
    }
}

/// Reads one rule per line. A fault in one line does not stop the other lines.
fn parse(path: &Path, bytes: &[u8]) -> (Vec<PathRule>, Vec<PathsFault>) {
    // A UTF-8 byte order mark is not part of the first pattern.
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let mut rules = Vec::new();
    let mut faults = Vec::new();
    for (index, raw) in bytes.split(|&byte| byte == b'\n').enumerate() {
        let number = index + 1;
        let line = match std::str::from_utf8(raw) {
            Ok(line) => line.trim(),
            Err(source) => {
                faults.push(PathsFault::Encoding {
                    path: path.to_path_buf(),
                    number,
                    source,
                });
                continue;
            }
        };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match path_rule(line) {
            Ok(regex) => rules.push(PathRule { number, regex }),
            Err(source) => faults.push(PathsFault::Pattern {
                path: path.to_path_buf(),
                number,
                source,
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

    const DOCKER_WHAT: &str = "the Docker volume rule";

    /// The text of the rule on this line of the paths file.
    fn rule_at(number: usize) -> String {
        format!("line {number} of ~/{PATHS}")
    }

    /// The rules of one path, `data-example`, made by `parse`. It is on line 1.
    fn rules() -> Vec<PathRule> {
        let (rules, faults) = parse(Path::new("protected-paths.txt"), b"data-example\n");
        assert!(faults.is_empty());
        rules
    }

    #[test]
    fn blocks_a_protected_path() {
        let rules = rules();
        let want = rule_at(1);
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
            assert_eq!(
                verdict(command, &rules).as_deref(),
                Some(want.as_str()),
                "{command}"
            );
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
            assert_eq!(
                verdict(command, &rules).as_deref(),
                Some(DOCKER_WHAT),
                "{command}"
            );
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
        assert_eq!(verdict("rm ~/data-example", &rules), Some(rule_at(4)));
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
                PathsFault::Encoding { number, .. } | PathsFault::Pattern { number, .. } => *number,
                PathsFault::Read { .. } | PathsFault::NoHome => panic!("no such fault expected"),
            })
            .collect();
        assert_eq!(numbers, [1, 2, 3]);
        // The pattern is private, so its text must not reach the message.
        let text = faults[0].to_string();
        assert!(text.contains("is not a usable pattern"), "{text}");
        assert!(!text.contains("data-("), "{text}");
        assert_eq!(verdict("rm ~/data-example", &rules), Some(rule_at(4)));
    }

    #[test]
    fn parse_protects_each_alternative() {
        let (rules, faults) = parse(Path::new("protected-paths.txt"), b"one|two\n");
        assert!(faults.is_empty());
        assert_eq!(verdict("rm ~/one", &rules), Some(rule_at(1)));
        assert_eq!(verdict("rm ~/two", &rules), Some(rule_at(1)));
        assert_eq!(verdict("ls one", &rules), None);
    }

    #[test]
    fn parse_skips_a_byte_order_mark() {
        let (rules, faults) = parse(
            Path::new("protected-paths.txt"),
            b"\xef\xbb\xbfdata-example\n",
        );
        assert!(faults.is_empty());
        assert_eq!(verdict("rm ~/data-example", &rules), Some(rule_at(1)));
    }

    #[cfg(unix)]
    #[test]
    fn a_broken_symbolic_link_is_a_read_fault() {
        let home = tempfile::TempDir::new().unwrap();
        let dir = home.path().join(".claude/hooks");
        fs::create_dir_all(&dir).unwrap();
        std::os::unix::fs::symlink(home.path().join("missing"), dir.join("protected-paths.txt"))
            .unwrap();
        let (rules, faults) = protected_paths(Some(home.path().as_os_str()));
        assert!(rules.is_empty());
        assert!(
            matches!(faults.as_slice(), [PathsFault::Read { .. }]),
            "{faults:?}"
        );
    }
}
