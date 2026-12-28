//! What may stand between the start of a simple command and the command itself: redirects (`>f sudo ls`), zsh's own
//! words (`noglob`, `repeat 3`) and a default value that is the command (`${y:-sudo} ls`); and `<(...)`, where another
//! command stands. The rules read a command by its first word, so this writes it out with that word first.
//! docs/adr/0019-what-may-stand-before-a-command.md.

use super::{KEYWORDS, PREFIXES, contains};
use crate::pyfs;
use crate::shell_comments::Comments;

/// Wrappers with options and numbers of their own before the command, besides `PREFIXES`.
const MORE_WRAPPERS: &[&str] = &[
    "eval",
    "timeout",
    "gtimeout",
    "stdbuf",
    "setsid",
    "caffeinate",
    "sudo",
];
/// zsh words that change how the command after them is read, not which one runs.
const MODIFIERS: &[&str] = &["noglob", "nocorrect"];
/// How deep nested quotes and substitutions are followed.
const MAX_NEST: usize = 64;
/// How many defaults inside defaults are filled in.
const MAX_DEFAULTS: usize = 8;

/// A command inside `<(...)` or `>(...)`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Process {
    pub body: String,
    /// `<(...)`: the command that reads what it prints. None for `>(...)`.
    pub reader: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Reading {
    /// The command with each redirect after the words it stood among and zsh's words left out, when that changes it.
    pub plain: Option<String>,
    /// `plain` with defaults filled in where a command or an assigned value stands, when there are any; and once more
    /// with nothing for `${NAME:+WORD}`, which is empty while NAME isn't set (`${DRY:+echo} git push`).
    pub defaults: Vec<String>,
    pub processes: Vec<Process>,
}

/// Reads `command` (newlines as separators). Text that doesn't close its quotes or brackets gives nothing.
pub(super) fn read(command: &str) -> Reading {
    let plain = scan(command, Fill::No);
    let (text, processes) = match plain {
        Some(s) => (s.changed.then_some(s.out), s.processes),
        None => (None, Vec::new()),
    };
    let written = text.as_deref().unwrap_or(command);
    let filled = |fill| {
        let s = scan(written, fill).filter(|s| s.filled)?;
        Some(s.out)
    };
    let mut defaults = Vec::new();
    if written.contains("${") {
        defaults.extend(filled(Fill::Set));
        defaults.extend(filled(Fill::Unset));
        defaults.dedup();
    }
    Reading {
        plain: text,
        defaults,
        processes,
    }
}

/// Whether defaults are filled in, and as what `${NAME:+WORD}` counts.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Fill {
    #[default]
    No,
    /// WORD.
    Set,
    /// Nothing.
    Unset,
}

fn scan(command: &str, fill: Fill) -> Option<Scan> {
    let mut s = Scan {
        c: command.chars().collect(),
        fill,
        ..Default::default()
    };
    while s.i < s.c.len() {
        s.simple_command()?;
        s.separator()?;
    }
    Some(s)
}

/// A piece of a simple command as written, with the blanks before it.
enum Piece {
    Word(String),
    Redirect(String),
}

#[derive(Default)]
pub(super) struct Scan {
    pub(super) c: Vec<char>,
    pub(super) i: usize,
    comments: Comments,
    /// Heredocs whose bodies start after this line: (leading tabs dropped, end marker).
    heredocs: Vec<(bool, String)>,
    out: String,
    changed: bool,
    fill: Fill,
    filled: bool,
    processes: Vec<Process>,
}

fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

impl Scan {
    pub(super) fn of(text: &str) -> Scan {
        Scan {
            c: text.chars().collect(),
            ..Default::default()
        }
    }

    pub(super) fn at(&self, k: usize) -> Option<char> {
        self.c.get(self.i + k).copied()
    }

    pub(super) fn text(&self, from: usize) -> String {
        self.c[from..self.i.min(self.c.len())].iter().collect()
    }

    /// Blanks, and a backslash before a newline.
    pub(super) fn blanks(&mut self) {
        loop {
            match (self.at(0), self.at(1)) {
                (Some(c), _) if is_blank(c) => self.i += 1,
                (Some('\\'), Some('\n')) => self.i += 2,
                _ => return,
            }
        }
    }

    /// The separators, comment and heredoc bodies up to the next command, copied.
    pub(super) fn separator(&mut self) -> Option<()> {
        let from = self.i;
        while let Some(c) = self.at(0) {
            if c == '\n' {
                self.newline();
            } else if ";&|()".contains(c) || is_blank(c) {
                if c == '&' && self.at(1) == Some('>') {
                    break;
                }
                self.i += 1;
            } else if !self.comment() {
                break;
            }
        }
        if self.i == from && self.i < self.c.len() {
            return None;
        }
        self.out.push_str(&self.text(from));
        Some(())
    }

    /// Skips a comment, when one starts here.
    pub(super) fn comment(&mut self) -> bool {
        let starts = self.comments.starts(&self.c, self.i);
        while starts && self.at(0).is_some_and(|c| c != '\n') {
            self.i += 1;
        }
        starts
    }

    /// A newline in code, with the heredoc bodies after it.
    pub(super) fn newline(&mut self) {
        self.i += 1;
        for (tabs, end) in std::mem::take(&mut self.heredocs) {
            while self.i < self.c.len() {
                let from = self.i;
                while self.at(0).is_some_and(|c| c != '\n') {
                    self.i += 1;
                }
                let line = self.text(from);
                self.i = (self.i + 1).min(self.c.len());
                let line = if tabs {
                    line.trim_start_matches('\t')
                } else {
                    &line
                };
                if line == end {
                    break;
                }
            }
        }
    }

    fn simple_command(&mut self) -> Option<()> {
        let mut pieces: Vec<Piece> = Vec::new();
        let mut head = true;
        let mut wrapped = false;
        let mut verb = String::new();
        let first_process = self.processes.len();
        // How many words from here on belong to a zsh word (`repeat COUNT`, `function NAME`).
        let mut skip = 0;
        loop {
            let from = self.i;
            self.blanks();
            let blanks = self.text(from);
            let word_from = self.i;
            if self.arithmetic() {
                pieces.push(Piece::Word(blanks + &self.text(word_from)));
                head = false;
                continue;
            }
            if self.ends() {
                self.i = from;
                break;
            }
            if self.redirect()? {
                pieces.push(Piece::Redirect(blanks + &self.text(word_from)));
                continue;
            }
            self.word(true, 0)?;
            let raw = self.text(word_from);
            if raw.is_empty() {
                return None;
            }
            if skip > 0 {
                skip -= 1;
                self.changed = true;
                continue;
            }
            if !head {
                // zsh ends a command at `}` too: `{ a } always { b }`.
                head = raw == "}";
                wrapped = false;
                pieces.push(Piece::Word(blanks + &raw));
                continue;
            }
            let name = unquoted(&raw);
            if raw == "[[" {
                pieces.push(Piece::Word(blanks + &self.test(word_from)?));
                head = false;
                continue;
            }
            if contains(MODIFIERS, &name) || name == "repeat" || name == "function" {
                skip = usize::from(!contains(MODIFIERS, &name));
                self.changed = true;
                continue;
            }
            let assigns = raw
                .split_once('=')
                .is_some_and(|(n, _)| is_name(n.trim_end_matches('+')));
            let raw = if self.fill != Fill::No {
                self.with_defaults(raw)?
            } else {
                raw
            };
            if raw == "always"
                && matches!(pieces.last(), Some(Piece::Word(w)) if w.trim_start() == "}")
            {
                self.changed = true;
                pieces.push(Piece::Word(" ;".into()));
                continue;
            }
            let option = wrapped && name.starts_with(|c: char| c == '-' || c.is_ascii_digit());
            let base = pyfs::basename(&name).to_string();
            let wraps = contains(PREFIXES, &base) || contains(MORE_WRAPPERS, &base);
            wrapped |= wraps;
            pieces.push(Piece::Word(blanks + &raw));
            if !(assigns || option || wraps || name == "!" || contains(KEYWORDS, &name)) {
                verb = base;
                head = false;
            }
        }
        for p in &mut self.processes[first_process..] {
            if let Some(reader) = &mut p.reader {
                reader.clone_from(&verb);
            }
        }
        let last_word = pieces.iter().rposition(|p| matches!(p, Piece::Word(_)));
        let first_redirect = pieces.iter().position(|p| matches!(p, Piece::Redirect(_)));
        let moved = first_redirect.is_some_and(|r| last_word.is_some_and(|w| r < w));
        self.changed |= moved;
        let mut after = String::new();
        for p in &pieces {
            let (text, to) = match p {
                Piece::Redirect(t) if moved => (t, &mut after),
                Piece::Word(t) | Piece::Redirect(t) => (t, &mut self.out),
            };
            let glued = !text.starts_with([' ', '\t', '\\']);
            let redirect = matches!(p, Piece::Redirect(_));
            if glued
                && moved
                && (redirect || to.ends_with(|c: char| !c.is_whitespace() && !";&|()".contains(c)))
            {
                to.push(' ');
            }
            to.push_str(text);
        }
        self.out.push_str(&after);
        Some(())
    }

    /// Moves past a `((...))` that starts here.
    pub(super) fn arithmetic(&mut self) -> bool {
        let to = match (self.at(0), self.at(1)) {
            (Some('('), Some('(')) => self.comments.arithmetic(&self.c, self.i),
            _ => None,
        };
        self.i = to.unwrap_or(self.i);
        to.is_some()
    }

    /// Whether the simple command ends here, where a word could start.
    pub(super) fn ends(&mut self) -> bool {
        let stop = match self.at(0) {
            None => true,
            Some('&') => self.at(1) != Some('>'),
            Some(c) => "\n;|()".contains(c),
        };
        stop || self.comments.starts(&self.c, self.i)
    }

    /// `[[ ... ]]` from `from`, where `<`, `>`, `&&` and `(` are its own.
    pub(super) fn test(&mut self, from: usize) -> Option<String> {
        loop {
            self.blanks();
            let word = self.i;
            match self.at(0)? {
                c if c == '\n' || ";&|()<>".contains(c) => self.i += 1,
                _ => {
                    self.word(false, 0)?;
                    if self.text(word) == "]]" {
                        return Some(self.text(from));
                    }
                }
            }
        }
    }

    /// Reads a redirect with its target; false when none starts here.
    pub(super) fn redirect(&mut self) -> Option<bool> {
        let start = self.i;
        let mut k = 0;
        if self.at(0) == Some('{') {
            // bash's `{fd}>file`.
            k = 1;
            while self
                .at(k)
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                k += 1;
            }
            if self.at(k) != Some('}') {
                return Some(false);
            }
            k += 1;
        } else {
            while self.at(k).is_some_and(|c| c.is_ascii_digit()) {
                k += 1;
            }
        }
        const OPERATORS: &[&str] = &[
            "&>>", "<<<", "<<-", "&>", ">>", ">&", ">|", "<<", "<>", "<&", ">", "<",
        ];
        let rest: String = self.c[self.i + k..].iter().take(4).collect();
        let Some(op) = OPERATORS.iter().find(|op| rest.starts_with(**op)) else {
            return Some(false);
        };
        if op.len() == 1 && rest[1..].starts_with('(') || k > 0 && op.starts_with('&') {
            return Some(false);
        }
        self.i += k + op.len();
        // zsh's `>>|` and `>!`.
        if op.contains('>') && matches!(self.at(0), Some('|' | '!')) && self.at(1) != Some('|') {
            self.i += 1;
        }
        self.blanks();
        let from = self.i;
        self.word(true, 0)?;
        if self.i == from {
            self.i = start;
            return None;
        }
        if op.starts_with("<<") && *op != "<<<" {
            let end = unquoted(&self.text(from));
            self.heredocs.push((*op == "<<-", end));
        }
        Some(true)
    }

    /// Moves past one word. `keep`: note the commands in its `<(...)`.
    pub(super) fn word(&mut self, keep: bool, nest: usize) -> Option<()> {
        while let Some(c) = self.at(0) {
            match c {
                '<' | '>' if self.at(1) == Some('(') => {
                    let from = self.i + 2;
                    self.i += 1;
                    self.parens(nest + 1)?;
                    if keep {
                        self.processes.push(Process {
                            body: self.c[from..self.i - 1].iter().collect(),
                            reader: (c == '<').then(String::new),
                        });
                    }
                }
                '(' => self.parens(nest + 1)?,
                c if is_blank(c) || "\n;&|()<>".contains(c) => return Some(()),
                _ => self.unit(nest)?,
            }
        }
        Some(())
    }

    /// Moves past a backslash and the char after it; none after it ends the reading.
    fn escaped(&mut self) -> Option<()> {
        self.at(1)?;
        self.i += 2;
        Some(())
    }

    /// Moves past one char, quoted string or expansion.
    pub(super) fn unit(&mut self, nest: usize) -> Option<()> {
        if nest > MAX_NEST {
            return None;
        }
        match (self.at(0)?, self.at(1)) {
            ('\\', _) => self.escaped()?,
            ('\'', _) => {
                self.i += 1;
                self.until('\'', false)?;
            }
            ('$', Some('\'')) => {
                self.i += 2;
                self.until('\'', true)?;
            }
            ('`', _) => {
                self.i += 1;
                self.until('`', true)?;
            }
            ('"', _) => {
                self.i += 1;
                while self.at(0)? != '"' {
                    self.expansion_or_char(nest)?;
                }
                self.i += 1;
            }
            _ => self.expansion_or_char(nest)?,
        }
        Some(())
    }

    /// `$(...)`, `${...}`, backticks, an escaped char, or one char: what double quotes leave alive.
    pub(super) fn expansion_or_char(&mut self, nest: usize) -> Option<()> {
        match (self.at(0)?, self.at(1)) {
            ('\\', _) => self.escaped()?,
            ('`', _) => {
                self.i += 1;
                self.until('`', true)?;
            }
            ('$', Some('(')) => {
                self.i += 1;
                self.parens(nest + 1)?;
            }
            ('$', Some('{')) => {
                self.i += 2;
                while self.at(0)? != '}' {
                    self.unit(nest + 1)?;
                }
                self.i += 1;
            }
            _ => self.i += 1,
        }
        Some(())
    }

    fn until(&mut self, end: char, escapes: bool) -> Option<()> {
        while self.at(0)? != end {
            if escapes && self.at(0) == Some('\\') {
                self.escaped()?;
            } else {
                self.i += 1;
            }
        }
        self.i += 1;
        Some(())
    }

    /// Moves past `(...)`: code, with its own quotes, comments, heredocs and case patterns.
    pub(super) fn parens(&mut self, nest: usize) -> Option<()> {
        if nest > MAX_NEST {
            return None;
        }
        if self.at(1) == Some('(')
            && let Some(to) = self.comments.arithmetic(&self.c, self.i)
        {
            self.i = to;
            return Some(());
        }
        self.i += 1;
        let mut cases = 0usize;
        loop {
            let c = self.at(0)?;
            if c == '\n' {
                self.newline();
            } else if c == ')' && cases == 0 {
                self.i += 1;
                return Some(());
            } else if c == '(' {
                self.parens(nest + 1)?;
            } else if self.comment() || is_blank(c) || ";&|)".contains(c) {
                self.i += usize::from(is_blank(c) || ";&|)".contains(c));
            } else if c == '<' && self.at(1) == Some('<') {
                self.redirect()?;
            } else if "<>".contains(c) {
                self.i += 1;
            } else {
                let from = self.i;
                self.word(false, nest)?;
                match self.text(from).as_str() {
                    "case" => cases += 1,
                    "esac" => cases = cases.saturating_sub(1),
                    _ => {}
                }
            }
        }
    }

    /// `word` with each `${NAME:-DEFAULT}` outside single quotes (`-`, `=`, `+`, with or without `:`) as its default.
    fn with_defaults(&mut self, word: String) -> Option<String> {
        let mut word = word;
        for _ in 0..MAX_DEFAULTS {
            match filled_once(&word, self.fill)? {
                Some(w) => {
                    self.filled = true;
                    word = w;
                }
                None => break,
            }
        }
        Some(word)
    }
}

/// `word` with its first default filled in; `Some(None)` when it has none.
fn filled_once(word: &str, fill: Fill) -> Option<Option<String>> {
    let mut s = Scan::of(word);
    let mut in_double = false;
    while let Some(c) = s.at(0) {
        if c == '"' {
            in_double = !in_double;
            s.i += 1;
            continue;
        }
        if (c, s.at(1)) != ('$', Some('{')) {
            if in_double {
                s.expansion_or_char(0)?;
            } else {
                s.unit(0)?;
            }
            continue;
        }
        let open = s.i;
        s.expansion_or_char(0)?;
        let inner: String = s.c[open + 2..s.i - 1].iter().collect();
        if let Some((op, default)) = default_in(&inner) {
            let default = if op == '+' && fill == Fill::Unset {
                ""
            } else {
                default
            };
            let before: String = s.c[..open].iter().collect();
            let after: String = s.c[s.i..].iter().collect();
            return Some(Some(format!("{before}{default}{after}")));
        }
    }
    Some(None)
}

/// The operator and default in `NAME:-DEFAULT`, the inside of a `${...}`; zsh's flags (`(P)NAME`) may come first.
fn default_in(inner: &str) -> Option<(char, &str)> {
    let inner = match inner.strip_prefix('(') {
        Some(rest) => rest.split_once(')')?.1,
        None => inner,
    };
    let special = inner.starts_with(['@', '*', '?', '!']);
    let len = if special {
        1
    } else {
        inner
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(inner.len())
    };
    let rest = &inner[len..];
    if len == 0 {
        return None;
    }
    let rest = rest.strip_prefix(':').unwrap_or(rest);
    let op = rest.chars().next().filter(|c| "-=+".contains(*c))?;
    Some((op, &rest[1..]))
}

pub(super) fn is_name(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `word` without its quotes and backslashes.
pub(super) fn unquoted(word: &str) -> String {
    let mut out = String::new();
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {}
            '\\' => out.extend(chars.next()),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(command: &str) -> String {
        read(command).plain.unwrap_or_else(|| "same".into())
    }

    fn defaults(command: &str) -> String {
        match read(command).defaults.as_slice() {
            [] => "same".into(),
            all => all.join(" | "),
        }
    }

    #[test]
    fn redirects_go_after_the_words() {
        for (command, want) in [
            (">f a b", " a b >f"),
            ("x=1 2>&1 a;b", "x=1 a 2>&1;b"),
            ("</dev/null a | 2> /x b # c", " a </dev/null | b 2> /x # c"),
            ("a >f b >g c", "a b c >f >g"),
            ("env <f a", "env a <f"),
            (">$(echo \")\") a", " a >$(echo \")\")"),
            ("<<E a\n>f b\nE\n>f c", " a <<E\n>f b\nE\n c >f"),
            ("<<-'E F' a\n\tE F\n>f c", " a <<-'E F'\n\tE F\n c >f"),
        ] {
            let got = plain(command);
            assert_eq!(got.replace("  ", " "), want, "{command:?}");
            assert_eq!(plain(&got), "same", "{got:?}");
        }
    }

    #[test]
    fn what_stays_the_same() {
        for command in [
            "a >f 2>&1",
            "a | b >f; c",
            "[[ a < b && c > d ]] && e",
            "(( a < b )) && c",
            "echo $((1<<2)) a",
            "cat <<E\n>f a\nE",
            "x=\"$(cat <<'E'\nit's\nE\n)\" a >f",
            "x=$(case a in a) b;; esac) c >f",
            "# >f a",
            "diff <(a) <(b)",
            "a() { b >f; }",
            "for ((i=0;i<3;i++)); do a; done",
            "a 'unclosed",
            "a\\",
            ">f a \"b\\",
            ">f a ${b\\",
            ">f a $'b\\",
            ">\\",
            "<<\\",
            "",
        ] {
            assert_eq!(plain(command), "same", "{command:?}");
        }
    }

    #[test]
    fn zsh_words_go() {
        for (command, want) in [
            ("noglob a b", " a b"),
            ("x=1 nocorrect noglob a", "x=1 a"),
            ("repeat 3 a", " a"),
            ("repeat 3; do a; done", "; do a; done"),
            ("{ a } always { b }", "{ a } ; { b }"),
            ("function f { a }", " { a }"),
            ("echo noglob a", "same"),
        ] {
            assert_eq!(plain(command).replace("  ", " "), want, "{command:?}");
        }
    }

    #[test]
    fn defaults_stand_for_the_command() {
        for (command, want) in [
            ("${y:-a} b", "a b"),
            ("\"${y-a}\" b", "\"a\" b"),
            ("${y:-${z:=a}} b", "a b"),
            ("x=${y:+a} b", "x=a b | x= b"),
            ("${y:+echo} b", "echo b |  b"),
            ("env ${1:-a} b", "env a b"),
            ("${(P)y:-a} b", "a b"),
            ("a ${y:-b}", "same"),
            ("${#y} ${y:1:2} ${y#a} ${y:?a}", "same"),
            ("'${y:-a}' b", "same"),
        ] {
            assert_eq!(defaults(command), want, "{command:?}");
        }
    }

    #[test]
    fn commands_in_process_substitutions() {
        let found = |c: &str| -> Vec<(String, Option<String>)> {
            let all = read(c).processes.into_iter();
            all.map(|p| (p.body, p.reader)).collect()
        };
        let reads = |body: &str, by: &str| (body.to_string(), Some(by.to_string()));
        assert_eq!(found("cat <(a \")\" b)"), [reads("a \")\" b", "cat")]);
        assert_eq!(
            found("x | env diff <(a) - < <(b <(c))"),
            [reads("a", "diff"), reads("b <(c)", "diff")]
        );
        assert_eq!(found("a > >(b)"), [("b".to_string(), None)]);
        assert!(found("echo '<(a)' \"<(a)\" $(b <(a))").is_empty());
    }

    #[test]
    fn long_and_deep_text_ends() {
        for c in [
            "$(".repeat(50_000),
            ">f a ".repeat(20_000),
            "((".repeat(50_000),
        ] {
            read(&c);
        }
    }

    #[test]
    fn any_text_can_be_read() {
        const PARTS: &[&str] = &[
            "a", " ", "\\", "'", "\"", "`", "$", "$(", "${", "$((", "((", "(", ")", "}", "{ ", "<",
            ">", "<(", ">&", "<<", "<<-E", "&>", "&", ";", "\n", "#", "=", ":-", "[[ ", "]]",
            "case ", "esac", "repeat ", "é", "1",
        ];
        let mut seed = 7u64;
        for _ in 0..60_000 {
            let mut text = String::new();
            for _ in 0..12 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                text.push_str(PARTS[(seed % PARTS.len() as u64) as usize]);
            }
            read(&text);
        }
    }
}
