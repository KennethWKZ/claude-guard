//! zsh's `=NAME`: at the start of a word it is the path of the command NAME, so `=sudo ls` runs sudo, and `=(CMD)` is
//! a file holding what CMD prints. Claude's shell is zsh. docs/adr/0018-zsh-equals-names-a-command.md.

use super::{CODE, code_mask, heredoc_starts};

/// The readings of `command` to check besides the text itself: with each command by its name, which is how rules know
/// it, and with the path it stands for (`mv x =claude-guard`). Empty when nothing in it is expanded.
pub(crate) fn readings(command: &str) -> Vec<String> {
    let Some(by_name) = written_out(command) else {
        return Vec::new();
    };
    let by_path = expand(command, &path_of).filter(|p| *p != by_name);
    std::iter::once(by_name).chain(by_path).collect()
}

/// `command` with each `=NAME` written as `NAME` and each `=(CMD)` as `<(CMD)`, or None when it has neither.
pub(crate) fn written_out(command: &str) -> Option<String> {
    expand(command, &|_| None)
}

/// Where zsh finds `name`, when that path needs no quoting.
fn path_of(name: &str) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::var("PATH").ok()?;
    let found = path.split(':').map(|d| format!("{d}/{name}")).find(|p| {
        p.starts_with('/')
            && std::fs::metadata(p)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    })?;
    let plain = |c: char| c.is_ascii_alphanumeric() || "/._+-".contains(c);
    found.chars().all(plain).then_some(found)
}

fn expand(command: &str, path_of: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    if !command.contains('=') {
        return None;
    }
    let lines: Vec<&str> = command.split('\n').collect();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut stack = vec![CODE];
    let mut bodies: std::collections::VecDeque<(bool, String)> = Default::default();
    let mut found = false;
    let mut open_line = false;
    for (n, line) in lines.iter().enumerate() {
        if !open_line && let Some((tabs, end)) = bodies.front() {
            let text = if *tabs {
                line.trim_start_matches('\t')
            } else {
                line
            };
            if text == end {
                bodies.pop_front();
            }
            out.push(line.to_string());
            continue;
        }
        let chars: Vec<char> = line.chars().collect();
        let (mask, continued) = code_mask(&chars, &mut stack);
        open_line = continued;
        bodies.extend(
            heredoc_starts(&chars)
                .into_iter()
                .filter(|(at, ..)| mask[*at])
                .map(|(_, tabs, end)| (tabs, end)),
        );
        let mut text = String::with_capacity(line.len());
        let mut done = 0;
        for (i, &c) in chars.iter().enumerate() {
            if i < done {
                continue;
            }
            let next = match chars.get(i + 1) {
                // `=\` at the end of a line: the name goes on in the next one.
                Some('\\') if i + 2 == chars.len() => {
                    lines.get(n + 1).and_then(|l| l.chars().next())
                }
                next => next.copied(),
            };
            if c == '=' && mask[i] && begins_value(&chars, i) {
                if next == Some('(') {
                    found = true;
                    text.push('<');
                    continue;
                }
                if next.is_some_and(|c| c.is_alphanumeric() || "_\"'\\$`".contains(c)) {
                    found = true;
                    let end = (i + 1..chars.len())
                        .find(|&k| " \t;&|()<>".contains(chars[k]))
                        .unwrap_or(chars.len());
                    let name: String = chars[i + 1..end].iter().collect();
                    if let Some(path) = path_of(&name) {
                        text.push_str(&path);
                        done = end;
                    }
                    continue;
                }
            }
            text.push(c);
        }
        out.push(text);
    }
    found.then(|| out.join("\n"))
}

/// Words that may come before an assignment in its command.
const BEFORE_ASSIGNMENT: &[&str] = &[
    "export", "alias", "typeset", "declare", "local", "readonly", "command", "builtin", "do",
    "then", "else", "!",
];

/// Whether the `=` at `i` starts a word, or the value of an assignment (`x==ls`). An argument such as `pkg==1.2` is
/// neither.
fn begins_value(chars: &[char], i: usize) -> bool {
    let word_from = chars[..i]
        .iter()
        .rposition(|c| " \t;&|()<>`".contains(*c))
        .map_or(0, |p| p + 1);
    let word = &chars[word_from..i];
    if word_from >= 2 && chars[word_from - 2] == '\\' {
        return false;
    }
    match word {
        [] => true,
        [.., '='] => {
            let before: String = chars[..=i].iter().collect();
            let command = before.rsplit([';', '&', '|', '(', '{', '`']).next();
            command.unwrap_or_default().split_whitespace().all(|w| {
                BEFORE_ASSIGNMENT.contains(&w) || w.split_once('=').is_some_and(|(n, _)| is_name(n))
            })
        }
        _ => false,
    }
}

fn is_name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::{expand, written_out};

    #[test]
    fn names_and_substitutions() {
        for (command, read) in [
            ("=ls -a", "ls -a"),
            ("a; =b c|=d", "a; b c|d"),
            ("echo \"$(=ls)\"", "echo \"$(ls)\""),
            ("=\"ls\"", "\"ls\""),
            ("=\\\nls", "\\\nls"),
            ("x==ls; =$x", "x=ls; $x"),
            ("a=1 b==ls; export c==ls", "a=1 b=ls; export c=ls"),
            ("cat =(ls)", "cat <(ls)"),
            ("cat <<E\n=ls\nE\n=ls", "cat <<E\n=ls\nE\nls"),
            (
                "cat <<A <<-B\n=a\nA\n=b\n\tB\n=c",
                "cat <<A <<-B\n=a\nA\n=b\n\tB\nc",
            ),
            ("cat <<E \\\n=a\n=b\nE\n=c", "cat <<E \\\na\n=b\nE\nc"),
        ] {
            assert_eq!(written_out(command).as_deref(), Some(read), "{command:?}");
            assert_eq!(written_out(read), None, "{read:?}");
        }
    }

    #[test]
    fn other_equals_signs() {
        for command in [
            "a=b",
            "uv add a==1.2 b==c",
            "x=1 test a==b",
            "[[ a == b ]]",
            "[ a = b ]",
            "[[ a =~ b ]]",
            "echo '=ls' \"=ls\" \\=ls a\\ =ls",
            "echo ====",
            "x=(ls)",
            "echo --a=b =./x =/x",
            "ls # =ls",
        ] {
            assert_eq!(written_out(command), None, "{command:?}");
        }
    }

    #[test]
    fn the_path_a_name_stands_for() {
        let path = |n: &str| (n == "tool").then(|| "/opt/bin/tool".to_string());
        for (command, read) in [
            ("mv x =tool; =tool a", "mv x /opt/bin/tool; /opt/bin/tool a"),
            ("x==tool", "x=/opt/bin/tool"),
            ("=other =\"tool\"", "other \"tool\""),
        ] {
            assert_eq!(expand(command, &path).as_deref(), Some(read));
        }
    }
}
