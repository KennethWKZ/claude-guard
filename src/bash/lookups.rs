//! A plain lookup among a file command's arguments: `cp $K/$(basename d/x.go) d/x.go`.
//! docs/adr/0025-a-lookup-is-an-argument.md has the reasoning.

use super::{KEYWORDS, SEPARATORS, contains, context, is_assignment, re};
use regex::Regex;
use std::sync::LazyLock;

/// Commands that never run a file they are given.
const FILE_COMMANDS: &[&str] = &["cp", "mv", "chmod", "cmp", "diff", "ls", "cat", "wc"];

/// Commands that only print something about their arguments.
const LOOKUPS: &[&str] = &[
    "basename", "dirname", "realpath", "stat", "date", "id", "pwd",
];

/// The tokens with each unquoted `$(LOOKUP …)` among a file command's arguments as part of its word, so the words
/// after it stay that command's arguments; `None` when there is none. The lexer ends a command at the `)`, which
/// makes the next word look like a command of its own.
pub(super) fn left_out(tokens: &[String]) -> Option<Vec<String>> {
    if !tokens.iter().any(|t| contains(LOOKUPS, t)) || renamed() {
        return None;
    }
    let mut out: Vec<String> = Vec::with_capacity(tokens.len());
    let mut start = 0;
    let mut changed = false;
    let mut i = 0;
    while let Some(t) = tokens.get(i) {
        if t == "(" && in_file_command(&out[start..]) {
            if let Some(len) = lookup(&tokens[i + 1..]) {
                if let Some(word) = out.last_mut() {
                    word.pop();
                    word.push_str("__substitution__");
                }
                changed = true;
                i += len + 2;
                continue;
            }
        }
        out.push(t.clone());
        if contains(SEPARATORS, t) || t == "\n" {
            start = out.len();
        }
        i += 1;
    }
    changed.then_some(out)
}

/// True if `words` are a file command and arguments, the last ending in the `$` of a `$(`.
fn in_file_command(words: &[String]) -> bool {
    let mut words = words
        .iter()
        .skip_while(|w| contains(KEYWORDS, w) || is_assignment(w));
    words
        .next()
        .is_some_and(|verb| contains(FILE_COMMANDS, verb))
        && words.last().is_some_and(|w| w.ends_with('$'))
}

/// How many tokens a lookup at the start of `tokens` has before its `)`: one simple command, with nothing nested in it
/// and no redirection.
fn lookup(tokens: &[String]) -> Option<usize> {
    if !tokens.first().is_some_and(|v| contains(LOOKUPS, v)) {
        return None;
    }
    let len = tokens.iter().position(|t| t == ")")?;
    let plain = |t: &String| {
        !contains(SEPARATORS, t) && !t.contains("$(") && !t.contains(['`', '<', '>', '\n', '#'])
    };
    (tokens[..len].iter().all(plain)).then_some(len)
}

/// Whether a file command or a lookup may be something else here: a function, an alias or a sourced file.
fn renamed() -> bool {
    static RENAMES: LazyLock<Regex> = LazyLock::new(|| {
        re(&format!(
            r"\b(?:{names})\s*\(\s*\)|\bfunction\s+(?:{names})\b|\balias\b|(?:^|[\s;&|({{])(?:source|\.)\s",
            names = [FILE_COMMANDS, LOOKUPS].concat().join("|")
        ))
    });
    context::all_texts().iter().any(|t| RENAMES.is_match(t))
}
