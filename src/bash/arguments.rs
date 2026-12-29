//! A function's body and the string of `bash -c` with the arguments they get filled in: `q() { "$@"; }; q dropdb a` runs
//! `dropdb a`, and `bash -c 'rm -rf "$1"' x ~/a` deletes `~/a`. This writes the command out with each call as what it
//! runs, to be read beside the command as written.
//! docs/adr/0022-arguments-are-filled-in.md.

use super::command_start::{Scan, is_name};
use super::empty_words::trimmed;
use super::{
    C_SHELLS, KEYWORDS, contains, context, pyfs, re, shell_options, wrapped_writes, wrappers,
};
use regex::Regex;
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;
use std::sync::LazyLock;

/// How deep calls in calls are written out.
const MAX_NEST: usize = 8;
/// How often a function that calls itself is written out inside itself.
const MAX_ITSELF: usize = 2;
/// The most calls in one command, and the most text they become.
const MAX_CALLS: usize = 600;
const MAX_WRITTEN: usize = 200_000;
/// The most arguments a `shift` that may not run is tried with.
const MAX_SHIFTS: usize = 6;
const LONG: usize = 4000;

/// An argument (`$1`, `${@:2}`, `$#`), or a loop through all of them (`for d; do`).
static POSITIONAL: LazyLock<Regex> =
    LazyLock::new(|| re(r"\$\{?[#!]?[0-9@*#]|\bfor\s+\w+\s*(?:;|\n|\bdo\b)"));
/// `"$@"` and `"${@:2:1}"`, after the first quote.
static EACH: LazyLock<Regex> = LazyLock::new(|| re(r#"^\$(?:@|\{(@(?::\d+(?::\d+)?)?)\})""#));
static NAME: LazyLock<Regex> = LazyLock::new(|| re(r"\\.|\$([A-Za-z_]\w*)"));
static LAST_NAME: LazyLock<Regex> = LazyLock::new(|| re(r"\$([A-Za-z_]\w*)(:?)$"));

#[derive(Clone, Debug, PartialEq)]
enum Kind {
    /// The first word of a simple command, and the others.
    Verb,
    Word,
    Assignment,
    Redirect,
    /// `if`, `{`, `!`, `case` and so on, where a command may start.
    Keyword,
    /// `;`, `&&`, `(`, a newline.
    Separator,
    /// Heredoc bodies the shell fills in.
    Body,
    /// Heredoc bodies it leaves alone.
    Plain,
    Comment,
    /// A function's name and where its body stands, brackets included.
    Function(String, Range<usize>),
}

#[derive(Clone, Debug)]
struct Token {
    kind: Kind,
    at: Range<usize>,
    /// It may not run, or run more than once: in an `if`, a loop, a `case`, or after `&&` and `||`.
    sometimes: bool,
}

/// Reads text into tokens.
#[derive(Default)]
struct Reader {
    out: Vec<Token>,
    /// Open `if`s, loops and `case`s, and for each `case` whether a pattern comes next.
    open: usize,
    cases: Vec<bool>,
    joined: bool,
    /// Whether each heredoc that starts on this line is quoted.
    heredocs: Vec<bool>,
    /// A command may start here.
    head: bool,
    /// In the words of `for NAME in WORDS`.
    listed: bool,
}

impl Reader {
    fn push(&mut self, kind: Kind, at: Range<usize>) {
        self.out.push(Token {
            kind,
            at,
            sometimes: self.open > 0 || self.joined,
        });
    }

    fn separator(&mut self, s: &mut Scan) {
        let from = s.i;
        let two: String = s.c[from..].iter().take(2).collect();
        let double = ["&&", "||", ";;", ";&", ";|", "|&"].contains(&two.as_str());
        s.i += if double { 2 } else { 1 };
        self.push(Kind::Separator, from..s.i);
        match two.as_str() {
            "&&" | "||" => self.joined = true,
            t if t.starts_with([';', '&']) => self.joined = false,
            _ => {}
        }
        if let Some(pattern) = self.cases.last_mut() {
            match two.as_str() {
                ";;" | ";&" | ";|" => *pattern = true,
                t if t.starts_with(')') => *pattern = false,
                _ => {}
            }
        }
        (self.head, self.listed) = (true, false);
    }

    fn newline(&mut self, s: &mut Scan) {
        let from = s.i;
        s.newline();
        self.push(Kind::Separator, from..from + 1);
        if s.i > from + 1 {
            let quoted = self.heredocs.iter().all(|q| *q);
            let kind = if quoted { Kind::Plain } else { Kind::Body };
            self.push(kind, from + 1..s.i);
        }
        self.heredocs.clear();
        (self.head, self.listed, self.joined) = (true, false, false);
    }

    /// `WORD in`, after `case`.
    fn case(&mut self, s: &mut Scan) -> Option<()> {
        loop {
            s.blanks();
            let from = s.i;
            s.word(false, 0)?;
            if s.i == from {
                return None;
            }
            self.push(Kind::Word, from..s.i);
            if s.text(from) == "in" {
                self.cases.push(true);
                return Some(());
            }
        }
    }

    /// A word where a command may start.
    fn first(&mut self, s: &mut Scan, from: usize, raw: &str) -> Option<()> {
        if raw == "[[" {
            s.test(from)?;
            self.push(Kind::Verb, from..s.i);
            self.head = false;
            return Some(());
        }
        if let Some((name, body)) = definition(s, raw)? {
            self.push(Kind::Function(name, body), from..s.i);
            self.head = false;
            return Some(());
        }
        let before = ["!", "time", "noglob", "nocorrect"];
        let opens = ["if", "while", "until", "for", "select", "case"].contains(&raw);
        let closes = ["fi", "done", "esac"].contains(&raw);
        if opens || closes || before.contains(&raw) || contains(KEYWORDS, raw) {
            self.push(Kind::Keyword, from..s.i);
            self.open = if closes {
                self.open.saturating_sub(1)
            } else {
                self.open + usize::from(opens)
            };
            self.listed = raw == "for" || raw == "select";
            match raw {
                "case" => self.case(s)?,
                "esac" => {
                    self.cases.pop();
                }
                _ => {}
            }
        } else if assigns(raw) {
            self.push(Kind::Assignment, from..s.i);
        } else {
            self.push(Kind::Verb, from..s.i);
            self.head = false;
        }
        Some(())
    }
}

/// A redirect that keeps nothing: input, `2>&1`, `/dev/null`.
fn quiet(redirect: &str) -> bool {
    let r = redirect.trim_start_matches(|c: char| c.is_ascii_digit());
    // A heredoc's body stands on its own lines.
    let heredoc = r.starts_with("<<") && !r.starts_with("<<<");
    !heredoc && (r.starts_with('<') || r.contains("/dev/null") || r.contains(">&"))
}

fn assigns(raw: &str) -> bool {
    raw.split_once('=').is_some_and(|(n, _)| {
        let n = n.strip_suffix('+').unwrap_or(n);
        is_name(n.split('[').next().unwrap_or(""))
    })
}

/// The text of `s` in tokens; None when it doesn't close its quotes or brackets.
fn tokens(s: &mut Scan) -> Option<Vec<Token>> {
    let mut r = Reader {
        head: true,
        ..Default::default()
    };
    while s.i < s.c.len() {
        s.blanks();
        let from = s.i;
        let Some(c) = s.at(0) else { break };
        if s.comment() {
            r.push(Kind::Comment, from..s.i);
        } else if c == '\n' {
            r.newline(s);
        } else if r.head && s.arithmetic() {
            r.push(Kind::Word, from..s.i);
        } else if ";&|()".contains(c) && !(c == '&' && s.at(1) == Some('>')) {
            r.separator(s);
        } else if s.redirect()? {
            let raw = s.text(from);
            let marker = raw.trim_start_matches(|c: char| c.is_ascii_digit());
            if marker.starts_with("<<") && !marker.starts_with("<<<") {
                r.heredocs.push(marker.contains(['\'', '"', '\\']));
            }
            r.push(Kind::Redirect, from..s.i);
        } else {
            s.word(false, 0)?;
            if s.i == from {
                return None;
            }
            let raw = s.text(from);
            let pattern = r.cases.last() == Some(&true) && raw != "esac";
            if r.listed && raw == "do" {
                r.push(Kind::Keyword, from..s.i);
                (r.head, r.listed) = (true, false);
            } else if pattern || !r.head || r.listed {
                r.push(Kind::Word, from..s.i);
            } else {
                r.first(s, from, &raw)?;
            }
        }
    }
    Some(r.out)
}

/// `f() BODY` and `function f BODY`, after its first word `raw` was read: the name and the body. `Some(None)`: no
/// definition, and `s` stays.
#[allow(clippy::option_option)]
fn definition(s: &mut Scan, raw: &str) -> Option<Option<(String, Range<usize>)>> {
    let after = s.i;
    let plain = |n: &str| !n.is_empty() && !n.contains(['=', '$', '"', '\'', '`']);
    let mut name = None;
    if raw == "function" {
        s.blanks();
        let at = s.i;
        s.word(false, 0)?;
        let word = s.text(at);
        name = Some(word.strip_suffix("()").unwrap_or(&word).to_string());
        s.blanks();
        if s.at(0) == Some('(') && s.at(1) == Some(')') {
            s.i += 2;
        }
    } else if let Some((n, rest)) = raw.split_once("()") {
        if matches!(rest, "" | "{") {
            // `f(){`: the brace is part of the word.
            name = Some(n.to_string());
            s.i -= rest.len();
        }
    } else {
        s.blanks();
        if s.at(0) == Some('(') {
            s.i += 1;
            s.blanks();
            if s.at(0) == Some(')') {
                s.i += 1;
                name = Some(raw.to_string());
            }
        }
    }
    while name.is_some() && s.at(0).is_some_and(char::is_whitespace) {
        s.i += 1;
    }
    let body = s.i;
    let Some(name) = name.filter(|n| plain(n) && matches!(s.at(0), Some('(' | '{'))) else {
        s.i = after;
        return Some(None);
    };
    if s.at(0) == Some('(') {
        s.parens(0)?;
    } else {
        let rest: String = s.c[body..].iter().collect();
        s.i = body + brace_end(&rest)?;
    }
    Some(Some((name, body..s.i)))
}

/// Where the block that opens `text` ends.
fn brace_end(text: &str) -> Option<usize> {
    let mut s = Scan::of(text);
    let mut r = Reader {
        head: true,
        ..Default::default()
    };
    let mut depth = 0usize;
    while s.i < s.c.len() {
        s.blanks();
        let from = s.i;
        let c = s.at(0)?;
        if s.comment() || r.head && s.arithmetic() {
            continue;
        }
        if c == '\n' {
            r.newline(&mut s);
            continue;
        }
        if ";&|()".contains(c) && !(c == '&' && s.at(1) == Some('>')) {
            r.separator(&mut s);
            continue;
        }
        if s.redirect()? {
            continue;
        }
        s.word(false, 0)?;
        if s.i == from {
            return None;
        }
        let raw = s.text(from);
        if r.cases.last() == Some(&true) && raw != "esac" || !r.head {
            continue;
        }
        if r.listed {
            if raw == "do" {
                (r.head, r.listed) = (true, false);
            }
            continue;
        }
        match raw.as_str() {
            "{" => depth += 1,
            "}" => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(s.i);
                }
            }
            // A function in it: its brace comes next, or is part of the word.
            w if w.ends_with("(){") => depth += 1,
            w if w == "function" || w.ends_with("()") => {}
            w => r.first(&mut s, from, w)?,
        }
    }
    None
}

/// The arguments a text gets.
#[derive(Clone)]
struct Arguments {
    /// As written, quotes included; None: not known.
    list: Option<Vec<String>>,
    /// `$0`, as written.
    zero: Option<String>,
    /// How many the first `shift` that may not run takes.
    shifts: Option<usize>,
    /// One that wasn't given stays as written: a script checks how many it got (`[ $# -eq 2 ] || exit`).
    keeps: bool,
}

impl Arguments {
    /// What stands for `${INNER}`; None when it is no argument or isn't known. `quoted`: between double quotes.
    fn filled(&self, inner: &str, quoted: bool) -> Option<String> {
        let list = self.list.as_ref()?;
        let digits = inner
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(inner.len());
        let special = inner.starts_with(['@', '*', '#']);
        let (name, rest) = inner.split_at(if special { 1 } else { digits });
        let show = |raw: &String| if quoted { content(raw) } else { spread(raw) };
        let word = match name {
            "#" => return rest.is_empty().then(|| list.len().to_string()),
            "@" | "*" => {
                let part = slice(list, rest)?;
                return Some(part.iter().map(show).collect::<Vec<_>>().join(" "));
            }
            "0" => Some(self.zero.as_ref()?),
            n => list.get(n.parse::<usize>().ok()? - 1),
        };
        if word.is_none() && self.keeps && rest.is_empty() {
            return None;
        }
        let shown = word.map(show).unwrap_or_default();
        if rest.is_empty() {
            return Some(shown);
        }
        let operator = rest.strip_prefix(':').unwrap_or(rest);
        if let Some(default) = operator.strip_prefix(['-', '=', '?']) {
            return Some(if shown.is_empty() {
                default.to_string()
            } else {
                shown
            });
        }
        if let Some(other) = operator.strip_prefix('+') {
            return Some(if shown.is_empty() {
                shown
            } else {
                other.to_string()
            });
        }
        trimmed(&shown, rest)
    }
}

/// The part of `list` that `:2` or `:2:1` names; all of it for nothing.
fn slice<'a>(list: &'a [String], range: &str) -> Option<&'a [String]> {
    let Some(range) = range.strip_prefix(':') else {
        return range.is_empty().then_some(list);
    };
    let mut numbers = range.splitn(2, ':').map(|n| n.trim().parse::<usize>().ok());
    let from = (numbers.next()??.max(1) - 1).min(list.len());
    let most = match numbers.next() {
        Some(n) => n?,
        None => list.len(),
    };
    Some(&list[from..from.saturating_add(most).min(list.len())])
}

/// `$b` as `${b}`, so what comes after it isn't read as part of the name.
fn named(text: &str) -> String {
    NAME.replace_all(text, |c: &regex::Captures| match c.get(1) {
        Some(name) => format!("${{{}}}", name.as_str()),
        None => c[0].to_string(),
    })
    .into_owned()
}

/// What a word as written holds, as text for between double quotes.
fn content(raw: &str) -> String {
    let mut s = Scan::of(raw);
    let mut out = String::new();
    let mut double = false;
    let special = |c: char| "$`\"\\".contains(c);
    while let Some(c) = s.at(0) {
        let from = s.i;
        match (c, s.at(1)) {
            ('"', _) => {
                double = !double;
                s.i += 1;
            }
            ('\'', _) | ('$', Some('\'')) if !double => {
                if s.unit(0).is_none() {
                    return raw.to_string();
                }
                let from = from + usize::from(c == '$') + 1;
                for c in &s.c[from..s.i - 1] {
                    if special(*c) {
                        out.push('\\');
                    }
                    out.push(*c);
                }
            }
            ('\\', Some(n)) => {
                s.i += 2;
                if double || special(n) {
                    out.push('\\');
                }
                out.push(n);
            }
            _ => {
                if s.expansion_or_char(0).is_none() {
                    return raw.to_string();
                }
                out.push_str(&s.text(from));
            }
        }
    }
    named(&out)
}

/// What a word becomes where the shell splits it (`$1`): its text when that is plain, else the word as written.
fn spread(raw: &str) -> String {
    let text = content(raw);
    let plain = |c: char| c.is_alphanumeric() || " _-./:=@%+,~*{}$".contains(c);
    if text.chars().all(plain) {
        text
    } else {
        raw.to_string()
    }
}

/// The words `"$@"` stands for, as written.
fn each(list: &[String]) -> String {
    let words: Vec<String> = list
        .iter()
        .map(|w| {
            if w.contains('\'') {
                w.clone()
            } else {
                named(w)
            }
        })
        .collect();
    words.join(" ")
}

/// `raw` with the arguments filled in. `body`: it is a heredoc's, where quotes are text.
fn fill_word(raw: &str, a: &mut Arguments, nest: usize, body: bool) -> Option<String> {
    if !raw.contains(['$', '`']) {
        return Some(raw.to_string());
    }
    let mut s = Scan::of(raw);
    let mut out = String::new();
    let mut double = body;
    while let Some(c) = s.at(0) {
        let from = s.i;
        if c == '"' && !body {
            double = !double;
            s.i += 1;
            let rest: String = s.c[s.i..].iter().take(16).collect();
            if let (true, Some(m), Some(list)) = (double, EACH.captures(&rest), &a.list) {
                let range = m.get(1).map_or("", |m| &m.as_str()[1..]);
                out.push_str(&each(slice(list, range)?));
                s.i += m[0].chars().count();
                double = false;
                continue;
            }
            out.push('"');
            continue;
        }
        if c == '$' && s.at(1) == Some('(') && s.at(2) != Some('(') {
            s.expansion_or_char(0)?;
            let t = s.text(from);
            let code = fill(&t[2..t.len() - 1], &mut a.clone(), nest + 1)?;
            out.push_str(&format!("$({code})"));
            continue;
        }
        if c == '`' {
            s.expansion_or_char(0)?;
            let t = s.text(from);
            let code = t[1..t.len() - 1].replace("\\`", "`").replace("\\$", "$");
            out.push_str(&format!("$({})", fill(&code, &mut a.clone(), nest + 1)?));
            continue;
        }
        let inner = match (c, s.at(1)) {
            ('$', Some('{')) => {
                s.expansion_or_char(0)?;
                let t = s.text(from);
                Some(t[2..t.len() - 1].to_string())
            }
            ('$', Some(n)) if n.is_ascii_digit() || "@*#".contains(n) => {
                s.i += 2;
                Some(n.to_string())
            }
            _ => None,
        };
        if let Some(inner) = inner {
            let text = match a.filled(&inner, double) {
                // `${1:-$2}`.
                Some(t) if inner.len() > 1 && inner.contains(&t) && nest < MAX_NEST => {
                    fill_word(&t, a, nest + 1, double)?
                }
                Some(t) => t,
                None => s.text(from),
            };
            // `$H:$1`: zsh would read what the argument puts after the colon as a modifier.
            if let Some(name) = LAST_NAME.captures(&out) {
                let end = format!("${{{}}}{}", &name[1], &name[2]);
                out.truncate(out.len() - name[0].len());
                out.push_str(&end);
            }
            out.push_str(&text);
            continue;
        }
        if double {
            s.expansion_or_char(0)?;
        } else {
            s.unit(0)?;
        }
        out.push_str(&s.text(from));
    }
    Some(out)
}

/// `text` with the arguments filled in, in order: `shift` and `set --` change them.
fn fill(text: &str, a: &mut Arguments, nest: usize) -> Option<String> {
    if nest > MAX_NEST {
        return None;
    }
    let mut s = Scan::of(text);
    let all = tokens(&mut s)?;
    let part = |t: &Token| s.c[t.at.clone()].iter().collect::<String>();
    let mut out = String::new();
    let mut copied = 0;
    let mut k = 0;
    while let Some(t) = all.get(k) {
        out.extend(&s.c[copied..t.at.start]);
        copied = t.at.end;
        k += 1;
        let raw = part(t);
        match &t.kind {
            // A function gets arguments of its own.
            Kind::Function(..) | Kind::Separator | Kind::Plain => out.push_str(&raw),
            Kind::Comment => {}
            Kind::Body => out.push_str(&fill_word(&raw, a, nest, true)?),
            Kind::Keyword => {
                out.push_str(&raw);
                // `for d; do` and `for d do` go through the arguments.
                let name = all.get(k).filter(|t| raw == "for" && t.kind == Kind::Word);
                let next = all.get(k + 1).map(&part).unwrap_or_default();
                if let (Some(name), Some(list), true) = (name, &a.list, next != "in") {
                    let end = if next == "do" { ";" } else { "" };
                    out.push_str(&format!(" {} in {}{end}", part(name), each(list)));
                    copied = name.at.end;
                    k += 1;
                }
            }
            Kind::Verb if raw == "shift" || raw == "set" => {
                let mut words = Vec::new();
                while let Some(w) = all.get(k).filter(|w| w.kind == Kind::Word) {
                    words.push(fill_word(&part(w), a, nest, false)?);
                    copied = w.at.end;
                    k += 1;
                }
                if raw == "set" {
                    if words.first().is_some_and(|w| w == "--") {
                        a.list = Some(split(&words[1..].join(" "))?);
                    }
                    out.push_str(&format!("set {}", words.join(" ")));
                } else {
                    let by = match a.shifts.filter(|_| t.sometimes) {
                        Some(n) => {
                            a.shifts = Some(0);
                            n
                        }
                        None if t.sometimes => 0,
                        None => words.first().map_or(1, |w| w.parse().unwrap_or(1)),
                    };
                    if let Some(list) = &mut a.list {
                        list.drain(..by.min(list.len()));
                    }
                    out.push(':');
                }
            }
            _ => out.push_str(&fill_word(&raw, a, nest, false)?),
        }
    }
    out.extend(&s.c[copied..]);
    Some(out)
}

/// Every way a script reads its text with `list` as its arguments, as written; empty when it takes none.
pub(super) fn script(text: &str, list: &[String], name: &str) -> Vec<String> {
    if !POSITIONAL.is_match(text) {
        return Vec::new();
    }
    ways(text, list, Some(name), true).unwrap_or_default()
}

/// A word the lexer gave, without its quotes, as it could be written: a `$` in it stays the shell's.
pub(super) fn quoted(word: &str) -> String {
    if word.contains(['$', '`']) {
        format!("\"{}\"", word.replace('"', "\\\""))
    } else {
        wrappers::shell_quote(word)
    }
}

/// Whether every `aws` in it talks to an emulator on this machine.
pub(super) fn only_local(text: &str) -> bool {
    static AWS: LazyLock<Regex> = LazyLock::new(|| re(r"(?:^|[\s;&|(/])aws\s"));
    static LOCAL: LazyLock<Regex> = LazyLock::new(|| {
        re(r#"--endpoint-url[= ]["']?https?://(?:localhost|127\.0\.0\.1)[:/"'\s]"#)
    });
    let calls = AWS.find_iter(text).count();
    calls > 0 && calls == LOCAL.find_iter(text).count()
}

/// The words of a list as written.
fn split(text: &str) -> Option<Vec<String>> {
    let mut s = Scan::of(text);
    let mut out = Vec::new();
    loop {
        s.blanks();
        let from = s.i;
        if s.at(0).is_none() {
            return Some(out);
        }
        s.word(false, 0)?;
        if s.i == from {
            return None;
        }
        out.push(s.text(from));
    }
}

/// Every way `body` may read its arguments: more than one when a `shift` may not run.
fn ways(body: &str, list: &[String], zero: Option<&str>, keeps: bool) -> Option<Vec<String>> {
    let mut a = Arguments {
        list: Some(list.to_vec()),
        zero: zero.map(str::to_string),
        shifts: None,
        keeps,
    };
    let mut s = Scan::of(body);
    let all = tokens(&mut s)?;
    let unsure = |t: &Token| {
        t.kind == Kind::Verb
            && t.sometimes
            && s.c[t.at.clone()].iter().eq(&['s', 'h', 'i', 'f', 't'])
    };
    if !all.iter().any(unsure) {
        return Some(vec![fill(body, &mut a, 0)?]);
    }
    let mut out: Vec<String> = Vec::new();
    // A long script is read fewer ways.
    let most = if body.len() > LONG { 2 } else { MAX_SHIFTS };
    for n in 0..=list.len().min(most) {
        a.shifts = Some(n);
        let way = fill(body, &mut a.clone(), 0)?;
        if !out.contains(&way) {
            out.push(way);
        }
    }
    Some(out)
}

/// The string `bash -c` runs, as that shell reads it; None when this shell builds part of it by running something.
fn decoded(raw: &str) -> Option<String> {
    let inside = |q: char| raw.strip_prefix(q).and_then(|r| r.strip_suffix(q));
    if let Some(t) = inside('\'') {
        return (!t.contains('\'')).then(|| t.to_string());
    }
    let mut out = String::new();
    let mut chars = inside('"')?.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' | '`' => return None,
            '$' if chars.peek() == Some(&'(') => return None,
            '\\' => match chars.next()? {
                '\n' => {}
                n if "$`\"\\".contains(n) => out.push(n),
                n => out.extend(['\\', n]),
            },
            c => out.push(c),
        }
    }
    Some(out)
}

#[derive(Default)]
struct Writer {
    /// The text as given, for the names it uses outside a function.
    whole: String,
    /// How often each function was written out.
    times: HashMap<String, usize>,
    /// Whether what is being written out had arguments filled in: the rest was read as written already.
    filled: bool,
    /// Something reads what the commands print: `$(q a)`, `q a | sh`, `q a > f`.
    captured: bool,
    /// The bodies of each function: every definition of it.
    functions: HashMap<String, Vec<Rc<str>>>,
    /// Where the last `cd` went, for the files it sources.
    folder: Option<String>,
    /// The functions being written out, the outermost first.
    stack: Vec<String>,
    calls: usize,
    written: usize,
    changed: bool,
    cut: bool,
    /// A push, cloud write or deploy that only the arguments show.
    hidden: Option<String>,
}

impl Writer {
    fn define(&mut self, name: &str, body: &str) {
        let inside = body.strip_prefix('{').and_then(|b| b.strip_suffix('}'));
        let body = inside.map_or(body, |b| b.trim().trim_end_matches(';'));
        let bodies = self.functions.entry(name.to_string()).or_default();
        if !bodies.iter().any(|b| **b == *body) {
            bodies.push(body.into());
        }
    }

    /// The functions a sourced file defines.
    fn source(&mut self, file: &str) {
        let folder = self
            .folder
            .as_ref()
            .filter(|_| !file.starts_with(['/', '~', '$']));
        let text = folder
            .and_then(|f| context::file(&format!("{f}/{file}")))
            .or_else(|| context::file(file));
        let Some(text) = text.filter(|t| t.contains("()") || t.contains("function ")) else {
            return;
        };
        let mut s = Scan::of(&text);
        for t in tokens(&mut s).unwrap_or_default() {
            if let Kind::Function(name, body) = &t.kind {
                let body: String = s.c[body.clone()].iter().collect();
                self.define(name, &body);
            }
        }
    }

    /// `text` with its calls written out and without its definitions.
    fn text(&mut self, text: &str, nest: usize) -> Option<String> {
        let much = self.calls > MAX_CALLS || self.written > MAX_WRITTEN || nest > MAX_NEST;
        if much || super::past_deadline() {
            self.cut = true;
            return Some(text.to_string());
        }
        let mut s = Scan::of(text);
        let all = tokens(&mut s)?;
        let part = |t: &Token| s.c[t.at.clone()].iter().collect::<String>();
        let mut out = String::new();
        let mut copied = 0;
        let mut k = 0;
        while k < all.len() {
            // One simple command, its assignments and redirects included.
            let simple = |t: &&Token| {
                matches!(
                    t.kind,
                    Kind::Verb | Kind::Word | Kind::Assignment | Kind::Redirect
                )
            };
            let n = all[k..].iter().take_while(simple).count();
            let command = &all[k..k + n.max(1)];
            k += command.len();
            out.extend(&s.c[copied..command[0].at.start]);
            copied = command[command.len() - 1].at.end;
            if n == 0 {
                match &command[0].kind {
                    Kind::Function(name, body) => {
                        let body: String = s.c[body.clone()].iter().collect();
                        self.define(name, &body);
                        out.push(':');
                    }
                    Kind::Body => out.push_str(&self.inside(&part(&command[0]), nest)?),
                    _ => out.push_str(&part(&command[0])),
                }
                continue;
            }
            let of = |kind: Kind| -> Vec<String> {
                command
                    .iter()
                    .filter(|t| t.kind == kind)
                    .map(part)
                    .collect()
            };
            let words = of(Kind::Word);
            let verb = of(Kind::Verb).into_iter().next().unwrap_or_default();
            match (verb.as_str(), words.as_slice()) {
                ("source" | ".", [file, ..]) => self.source(&content(file)),
                ("cd", [dir]) => self.folder = Some(content(dir)),
                _ => {}
            }
            let piped = |t: Option<&Token>| {
                t.is_some_and(|t| {
                    t.kind == Kind::Separator && matches!(part(t).as_str(), "|" | "|&")
                })
            };
            let keeps = piped(all.get(k)) || !of(Kind::Redirect).iter().all(|r| quiet(r));
            let captured = self.captured;
            self.captured |= keeps;
            let call = self.call(&verb, &words, nest);
            let leave_out = !piped(all[..k - n].last()) && self.says_nothing_new(&verb, &words);
            self.captured = captured;
            if let Some(call) = call? {
                let mut set = String::new();
                for a in of(Kind::Assignment) {
                    set += &format!("{}; ", self.inside(&a, nest)?);
                }
                let after = of(Kind::Redirect).join(" ");
                // One command by itself needs no braces, and its output goes where it is read: `q a | sh`.
                let one = set.is_empty() && !call.contains([';', '\n', '&', '|', '(', '#']);
                let run = if one && !call.trim().is_empty() {
                    format!("{} {after}", call.trim())
                } else {
                    format!("{{ {set}{call}\n}} {after}")
                };
                self.written += run.len();
                out.push_str(run.trim_end());
                continue;
            }
            if leave_out {
                out.push(':');
                continue;
            }
            let mut at = command[0].at.start;
            for (j, t) in command.iter().enumerate() {
                out.extend(&s.c[at..t.at.start]);
                at = t.at.end;
                match self.shell_string(command, j, &part, nest)? {
                    Some(new) => out.push_str(&new),
                    None => out.push_str(&self.inside(&part(t), nest)?),
                }
            }
        }
        out.extend(&s.c[copied..]);
        Some(out)
    }

    /// Whether a simple command that calls nothing can be left out: it only prints or tests, sets nothing for the commands
    /// after it, nothing reads what it prints, and what it runs in a `$(…)` was read as written.
    fn says_nothing_new(&self, verb: &str, words: &[String]) -> bool {
        const PRINTS: &[&str] = &[
            ":", "[", "echo", "exit", "false", "printf", "return", "sleep", "test", "true", "wait",
        ];
        const READS: &[&str] = &[
            "basename", "cat", "cut", "date", "diff", "dirname", "du", "file", "grep", "head",
            "jq", "ls", "rg", "sort", "stat", "tail", "uniq", "wc", "which",
        ];
        let calls = |w: &String| w.contains("$(") || w.contains("<(") || w.contains('`');
        let known = contains(PRINTS, verb)
            || verb.starts_with("[[")
            || !self.filled && contains(READS, verb);
        let new = |w: &String| {
            if self.filled {
                // A message with a name in it (`die "no key at $KEY"`) shows what the script's author meant to show.
                let message = w.contains(char::is_whitespace);
                calls(w) || w.contains('$') && !message
            } else {
                calls(w) && !self.functions.is_empty()
            }
        };
        let sets = verb == "printf" && words.iter().any(|w| w.starts_with("-v"));
        !self.captured && known && !sets && !words.iter().any(new) && !verb.contains(['$', '`'])
    }

    /// A later call's text with names of its own for what only the function uses (`local d=$1`): the rules read one value
    /// for a name in the whole text.
    fn own_names(&mut self, verb: &str, body: &str, way: String) -> String {
        static SET: LazyLock<Regex> = LazyLock::new(|| {
            re(
                r"(?:^|[\s;&|({])(local\s+|typeset\s+|declare\s+)?(?:for\s+([A-Za-z_]\w*)\b|([A-Za-z_]\w*)\+?=)",
            )
        });
        let times = self.times.entry(verb.to_string()).or_default();
        *times += 1;
        let n = *times;
        if n == 1 {
            return way;
        }
        let mut names: Vec<(String, bool)> = Vec::new();
        for c in SET.captures_iter(body) {
            let Some(name) = c.get(2).or_else(|| c.get(3)) else {
                continue;
            };
            let name = name.as_str().to_string();
            if !names.iter().any(|(known, _)| *known == name) {
                names.push((name, c.get(1).is_some()));
            }
        }
        let mut way = way;
        for (name, local) in names {
            let used = re(&format!(
                r"(?:\$\{{?[#!]?|(?:^|[\s;&|({{])(?:for\s+)?){name}\b"
            ));
            let count = |t: &str| used.find_iter(t).count();
            let others: usize = if local {
                let bodies = self.functions.iter().filter(|(f, _)| *f != verb);
                bodies.flat_map(|(_, b)| b).map(|b| count(b)).sum()
            } else {
                count(&self.whole).saturating_sub(count(body))
            };
            if others == 0 {
                way = used
                    .replace_all(&way, |c: &regex::Captures| format!("{}_{n}", &c[0]))
                    .into_owned();
            }
        }
        way
    }

    /// Whether writing something out changed it, the flag for the rest kept.
    fn changes<T>(&mut self, write: impl FnOnce(&mut Self) -> T) -> (T, bool) {
        let before = std::mem::take(&mut self.changed);
        let made = write(self);
        (made, std::mem::replace(&mut self.changed, before))
    }

    /// What a call of a function runs; `Some(None)` when it isn't one, or its arguments change nothing.
    #[allow(clippy::option_option)]
    fn call(&mut self, verb: &str, words: &[String], nest: usize) -> Option<Option<String>> {
        if verb == "eval" && !self.functions.is_empty() {
            let plain = |w: &String| (!w.contains(['"', '\'', '\\', '`'])).then(|| w.clone());
            let code: Option<Vec<String>> = words
                .iter()
                .map(|w| decoded(w).or_else(|| plain(w)))
                .collect();
            let Some(code) = code else {
                return Some(None);
            };
            let (new, changed) = self.changes(|w| w.text(&code.join(" "), nest + 1));
            let new = new.filter(|_| changed);
            self.changed |= new.is_some();
            return Some(new);
        }
        let Some(bodies) = self.functions.get(verb).cloned() else {
            return Some(None);
        };
        // One that calls itself: a few times is enough.
        if self.stack.iter().filter(|f| *f == verb).count() >= MAX_ITSELF {
            return Some(None);
        }
        self.calls += 1;
        let list: Option<Vec<String>> = words.iter().map(|w| self.inside(w, nest)).collect();
        let list = list?;
        let mut runs = Vec::new();
        let mut any = false;
        self.stack.push(verb.to_string());
        let filled = std::mem::replace(&mut self.filled, true);
        for body in bodies {
            let takes = POSITIONAL.is_match(&body);
            let shown = !takes || wrapped_writes::ask_text(&body).is_some();
            for way in ways(&body, &list, None, false).unwrap_or_default() {
                let way = self.own_names(verb, &body, way);
                if !shown && self.hidden.is_none() && !only_local(&way) {
                    self.hidden = wrapped_writes::ask_text(&way);
                }
                let (new, changed) = self.changes(|w| w.text(&way, nest + 1));
                any |= changed || takes;
                runs.push(new.unwrap_or(way));
            }
        }
        self.stack.pop();
        self.filled = filled;
        if !any || runs.is_empty() {
            return Some(None);
        }
        self.changed = true;
        Some(Some(runs.join("\n")))
    }

    /// The word at `j`, when it is the string of `bash -c STRING NAME ARGUMENTS`, with those filled in.
    #[allow(clippy::option_option)]
    fn shell_string(
        &mut self,
        command: &[Token],
        j: usize,
        part: &dyn Fn(&Token) -> String,
        nest: usize,
    ) -> Option<Option<String>> {
        let words: Vec<usize> = (0..command.len())
            .filter(|i| matches!(command[*i].kind, Kind::Verb | Kind::Word))
            .collect();
        let word = |k: usize| part(&command[words[k]]);
        let Some(at) = words.iter().position(|i| *i == j).filter(|at| *at >= 2) else {
            return Some(None);
        };
        let Some(shell) = (0..at)
            .rev()
            .find(|k| contains(C_SHELLS, pyfs::basename(&word(*k))))
        else {
            return Some(None);
        };
        let options: Vec<String> = (shell + 1..words.len())
            .map(|k| word(k).trim_matches('"').to_string())
            .collect();
        if !shell_options::read(&word(shell), &options)
            .strings()
            .contains(&(at - shell - 1))
        {
            return Some(None);
        }
        let Some(code) = decoded(&word(at)) else {
            return Some(None);
        };
        let mut rest: Vec<String> = (at + 1..words.len()).map(word).collect();
        let given = !rest.is_empty() && POSITIONAL.is_match(&code);
        let zero = if given { rest.remove(0) } else { String::new() };
        let all = if given {
            ways(&code, &rest, Some(&zero), false)
        } else {
            Some(vec![code.clone()])
        };
        let Some(all) = all else {
            return Some(None);
        };
        self.calls += 1;
        let filled = std::mem::replace(&mut self.filled, true);
        let mut runs = Vec::new();
        let mut any = given;
        for way in all {
            let (new, changed) = self.changes(|w| w.text(&way, nest + 1));
            any |= changed;
            runs.push(new.unwrap_or(way));
        }
        self.filled = filled;
        if !any {
            return Some(None);
        }
        let new = runs.join("\n");
        self.changed = true;
        self.written += new.len();
        Some(Some(wrappers::shell_quote(&new)))
    }

    /// `raw` with the calls in its `$(…)` and `<(…)` written out.
    fn inside(&mut self, raw: &str, nest: usize) -> Option<String> {
        if !raw.contains("$(") && !raw.contains("<(") {
            return Some(raw.to_string());
        }
        let mut s = Scan::of(raw);
        let mut out = String::new();
        let mut double = false;
        let captured = std::mem::replace(&mut self.captured, true);
        while let Some(c) = s.at(0) {
            let from = s.i;
            let sum = s.at(2) == Some('(');
            if s.at(1) == Some('(') && (c == '$' && !sum || c == '<' && !double) {
                s.i += 1;
                s.parens(0)?;
                let t = s.text(from);
                let body = &t[2..t.len() - 1];
                let new = self.text(body, nest + 1);
                let new = new.unwrap_or_else(|| body.to_string());
                out.push_str(&format!("{c}({new})"));
                continue;
            }
            if c == '"' {
                double = !double;
                s.i += 1;
            } else if double {
                s.expansion_or_char(0)?;
            } else {
                s.unit(0)?;
            }
            out.push_str(&s.text(from));
        }
        self.captured = captured;
        Some(out)
    }
}

/// `text` with the arguments of its functions, of the strings it hands to a shell and of `set --` filled in, when that
/// changes it, and why that alone asks, if it does.
pub(super) fn reading(text: &str) -> Option<(String, Option<String>)> {
    static CALLS: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r#"\(\s*\)|\bfunction\s|\bset\s+--|\b(?:ba|z|da|k)?sh['"]?\s+(?:[-+]|["'$`])|(?:^|[;&|({\n]\s*|\b(?:then|do)\s+)(?:source|\.)\s"#,
        )
    });
    if !CALLS.is_match(text) {
        return None;
    }
    let mut a = Arguments {
        list: None,
        zero: None,
        shifts: None,
        keeps: false,
    };
    let set = text
        .contains("set --")
        .then(|| fill(text, &mut a, 0))
        .flatten()
        .filter(|t| t != text);
    // A block's output may go to something that runs it: `{ q a; } | sh`.
    static RUNS_OUTPUT: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"\|&?\s*(?:\S*/)?(?:\w*sh|xargs|while|until|for|if|env|nice|sudo|ssh|docker|tee|python\S*|node|[{(])\b?|\beval\b|<\(|\bexec\s*[0-9]*[<>]",
        )
    });
    let mut w = Writer {
        whole: text.to_string(),
        captured: RUNS_OUTPUT.is_match(text),
        changed: set.is_some(),
        filled: set.is_some(),
        ..Default::default()
    };
    let out = w.text(set.as_deref().unwrap_or(text), 0)?;
    if !w.changed || out == text {
        return None;
    }
    let much = w.cut.then(|| {
        format!(
            "calls its functions with more arguments than the guard fills in ({MAX_CALLS} calls). Approve it after reading what they run."
        )
    });
    Some((out, w.hidden.or(much)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `text` written out on one line, without the braces and `:` left for definitions.
    fn out(text: &str) -> String {
        let new = reading(text).map_or("same".into(), |(t, _)| t);
        let new = new.trim_start_matches([':', ';', ' ', '\n']);
        new.replace("\n}", " }")
    }

    #[test]
    fn arguments_take_their_place() {
        for (text, want) in [
            ("f() { \"$@\"; }; f a 'b c'", "a 'b c'"),
            ("f() { a \"$1\" $2; }; f 'x y' z", "a \"x y\" z"),
            ("f() { a \"-$1-\"; }; f 'x $y'", "a \"-x \\$y-\""),
            ("f() { a \"-$1-\"; }; f \"x $y\"", "a \"-x ${y}-\""),
            ("f() { a $#; }; f x y", "a 2"),
            ("f() { a \"${1:-d}\" \"${2:-d}\"; }; f x", "a \"x\" \"d\""),
            ("f() { a \"${1##*/}\"; }; f x/y", "a \"y\""),
            ("f() { a \"${@:2}\"; }; f x y z", "a y z"),
            ("f() { a \"$H:$1\"; }; f x", "a \"${H}:x\""),
            ("f() { a '$1' \\$1; }; f x", "a '$1' \\$1"),
            ("f() { shift; a \"$@\"; }; f x y", "{ :; a y }"),
            ("f() { a \"$1\"; }; f x > o", "a \"x\" > o"),
            ("f() { a \"$1\"; }; b=c f x", "{ b=c; a \"x\" }"),
            ("f() { a \"$1\"; }; f x && f y", "a \"x\" && a \"y\""),
            ("bash -c 'a \"$1\" $0' n x", "bash -c 'a \"x\" n' n x"),
            ("set -- x y; a \"$2\"", "set -- x y; a \"y\""),
        ] {
            assert_eq!(out(text), want, "{text}");
        }
    }

    #[test]
    fn what_takes_none_stays() {
        for text in [
            "f() { a; }; f x",
            "a() { b; }",
            "a \"$1\"",
            "bash -c 'a $1'",
            "bash -c 'a' x y",
            "echo 'f() { $1; }; f a'",
            "awk '{ print $1 }' f",
        ] {
            assert_eq!(out(text), "same", "{text}");
        }
    }

    #[test]
    fn any_text_can_be_read() {
        const PARTS: &[&str] = &[
            "f()",
            "{",
            "}",
            "f(){",
            "function f",
            "f",
            "\"$@\"",
            "$1",
            "${1",
            "${2:-x}",
            "shift",
            "set --",
            "bash -c",
            "'$1'",
            "for",
            "d",
            "in",
            "do",
            "done",
            "if",
            "then",
            "fi",
            "case",
            "esac",
            ";;",
            ";",
            "&&",
            "|",
            "&",
            "\n",
            "(",
            ")",
            "\"",
            "'",
            "`",
            "$(",
            "<<E",
            "E",
            "[[",
            "]]",
            "((",
            "))",
            "#",
            "\\",
            "eval",
            "é",
            "x=1",
            "> o",
        ];
        let mut seed = 11u64;
        for _ in 0..20_000 {
            let mut text = String::from("f() { \"$@\"; }\n");
            for _ in 0..12 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                text.push_str(PARTS[(seed >> 33) as usize % PARTS.len()]);
                text.push_str(if seed >> 40 & 3 == 0 { "" } else { " " });
            }
            let started = std::time::Instant::now();
            reading(&text);
            assert!(started.elapsed().as_secs() < 2, "{text}");
        }
    }
}
