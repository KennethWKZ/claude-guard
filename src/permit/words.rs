//! The words of a command made only of plain text, for approvals that accept one fixed shape. Anything the shell would
//! act on, beside the few things listed in `Tok`, is an error: nothing here tries to understand other shell.

use super::command::R;

pub(super) const MAX_COMMAND: usize = 4096;
/// The one substitution a deploy may hold: a number for `nice`.
const NICE: &str = "\"$(test-workers --nice)\"";
const JOB_DIR: &str = "$CLAUDE_JOB_DIR/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Tok {
    /// Exactly this text, as the program gets it.
    Word(String),
    /// Text only `echo` may have: it can hold spaces and `$?`.
    Text,
    Nice,
    /// `;` or a newline, and `&&`.
    End,
    And,
    Pipe,
    /// `>` and `>>`.
    To,
    /// `2>&1`.
    Merge,
}

/// Characters the shell passes on as they are, wherever they stand in a word (`=` and `~` first in it aside).
pub(super) fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_./:@%+,=-".contains(c)
}

pub(super) fn tokens(text: &str) -> R<Vec<(Tok, usize, usize)>> {
    if text.len() > MAX_COMMAND {
        return Err("a command this long isn't read".into());
    }
    if let Some(c) = text
        .chars()
        .find(|c| !(matches!(c, ' '..='\x7e') || *c == '\n'))
    {
        return Err(format!("{c:?} in the command"));
    }
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(c) = text[i..].chars().next() {
        let at = i;
        let rest = &text[i..];
        let starts = |s: &str| rest.starts_with(s);
        let (tok, len) = match c {
            ' ' => {
                i += 1;
                continue;
            }
            ';' | '\n' => (Tok::End, 1),
            _ if starts("&&") => (Tok::And, 2),
            '|' if !starts("||") && !starts("|&") => (Tok::Pipe, 1),
            _ if starts(">>") && !starts(">>&") && !starts(">>|") && !starts(">>!") => (Tok::To, 2),
            '>' if !starts(">&") && !starts(">|") && !starts(">!") && !starts(">(") => (Tok::To, 1),
            _ if starts("2>&1") => (Tok::Merge, 4),
            _ if starts(NICE) => (Tok::Nice, NICE.len()),
            _ => word(rest)?,
        };
        i += len;
        // A word ends where the shell ends it, so `a"b"`, `x(` and `2>&12` are refused.
        let glued = !matches!(tok, Tok::End | Tok::And | Tok::Pipe | Tok::To)
            && text[i..].starts_with(|n: char| !" \n;&|>".contains(n));
        if glued {
            return Err(unread(rest));
        }
        out.push((tok, at, i));
    }
    Ok(out)
}

pub(super) fn unread(rest: &str) -> String {
    let shown: String = rest.chars().take_while(|c| *c != '\n').take(24).collect();
    format!("{shown:?} isn't something it reads here; run it as a command of its own")
}

fn word(rest: &str) -> R<(Tok, usize)> {
    let first = rest.chars().next().unwrap_or(' ');
    if let Some(quoted) = rest.strip_prefix(['"', '\'']) {
        let len = quoted.find(first).ok_or_else(|| unread(rest))?;
        let body = &quoted[..len];
        let tok = if first == '"' {
            match (
                job_file(body)?,
                // `"$?[X=1]"` is arithmetic, which can set a variable.
                body.contains("$?[") || body.replace("$?", "").contains(['$', '`', '\\']),
            ) {
                (Some(file), _) => Tok::Word(file),
                (None, true) => return Err(unread(rest)),
                (None, false) if body.contains("$?") => Tok::Text,
                (None, false) => literal(body),
            }
        } else {
            literal(body)
        };
        return Ok((tok, len + 2));
    }
    if rest.starts_with("$?") {
        return Ok((Tok::Text, 2));
    }
    let skip = if rest.starts_with(JOB_DIR) {
        JOB_DIR.len()
    } else if rest.starts_with("~/") {
        2
    } else {
        0
    };
    let len = skip
        + rest[skip..]
            .find(|c| !plain(c))
            .unwrap_or(rest.len() - skip);
    let text = &rest[..len];
    if text.is_empty() || text.starts_with('=') {
        return Err(unread(rest));
    }
    if let Some(file) = job_file(text)? {
        return Ok((Tok::Word(file), len));
    }
    Ok((
        Tok::Word(match text.strip_prefix("~/") {
            Some(t) => format!("{}/{t}", crate::home()),
            None => text.to_string(),
        }),
        len,
    ))
}

fn literal(body: &str) -> Tok {
    if !body.is_empty() && body.chars().all(plain) {
        Tok::Word(body.to_string())
    } else {
        Tok::Text
    }
}

/// `$CLAUDE_JOB_DIR/…`, with the folder the session has.
fn job_file(text: &str) -> R<Option<String>> {
    let Some(file) = text.strip_prefix(JOB_DIR) else {
        return Ok(None);
    };
    let dir = std::env::var("CLAUDE_JOB_DIR").unwrap_or_default();
    if !dir.starts_with('/') || !file.chars().all(plain) {
        return Err("a job folder it can't read".into());
    }
    Ok(Some(format!("{}/{file}", dir.trim_end_matches('/'))))
}

/// `-20`.
pub(super) fn lines(a: &str) -> bool {
    a.strip_prefix('-').is_some_and(number)
}

pub(super) fn number(a: &str) -> bool {
    (1..=5).contains(&a.len()) && a.chars().all(|c| c.is_ascii_digit())
}
