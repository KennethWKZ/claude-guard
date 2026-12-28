//! What a command's own words hold, read without running anything (Rust only; used for SSM payloads, `ssm`).
//!
//! - Variables the command sets (`P=$(jq …)`, `cmd='…'`, `params="$(cat f)"`; the last assignment wins), `$TMPDIR`
//!   and `$HOME` from the hook's own environment; any other variable is unknown.
//! - Substitutions built from a few read-only tools, in a pipeline: `cat FILE`, `$(< FILE)`, `base64` (encode and
//!   decode, strict alphabet), `tr -d '\n'`, `echo` and `printf '%s'`, and a small part of `jq`: `-n`, `-r`, `-R`,
//!   `-s`, `--arg`, `--argjson`, `--rawfile`, `--slurpfile`, and filters made of `.`, `.name`, `$name`, literals,
//!   arrays, objects, parentheses and `| split("…")`, `| join("…")`, `| tostring`.
//! - Files as `scripts` reads them (project or temp folder, 256 KiB), or as written earlier in the same command by a
//!   heredoc (the caller's `read`) or by one of those tools (`jq … > p.json`, `printf '%s' "$P" > p.json`).
//!
//! Anything else is unknown (None): the caller treats the value as unreadable. Work is bounded (`MAX_STEPS`,
//! `MAX_TEXT`), so no input can make it slow.

use serde_json::{Map, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use super::pyfs;
use super::scripts::{MAX_SCRIPT, Script};
use crate::shell_comments::Comments;

/// Evaluations one `Values` may do.
const MAX_STEPS: usize = 256;
/// The longest text a value may grow to.
const MAX_TEXT: usize = 2 * MAX_SCRIPT as usize;

pub(super) struct Values<'a> {
    /// (name, value as written), in command order.
    assigns: Vec<(String, String)>,
    /// (target as written, the pipeline that writes it, its last simple command without the redirect).
    made: Vec<(String, Vec<Vec<String>>)>,
    read: &'a mut dyn FnMut(&str) -> Script,
    steps: usize,
    depth: usize,
    /// Why the last file read failed, for the caller's reason.
    pub(super) missing: Option<String>,
}

/// The variables and files a text sets, as `Values` holds them.
type Set = (Vec<(String, String)>, Vec<(String, Vec<Vec<String>>)>);

thread_local! {
    /// What each text around sets: every nested check asks again.
    static AROUND: RefCell<HashMap<String, Rc<Set>>> = RefCell::default();
}

/// Forgets the texts read for the command before.
pub(super) fn reset() {
    AROUND.with(|a| a.borrow_mut().clear());
}

fn around(text: String) -> Rc<Set> {
    if let Some(known) = AROUND.with(|a| a.borrow().get(&text).cloned()) {
        return known;
    }
    let (stripped, _, _) = super::split_heredocs(&text, true);
    let mut assigns = assignments(&stripped);
    assigns.extend(heredoc_vars(&text));
    let made = super::lex_lines(&stripped)
        .map(|tokens| producers(&super::segments_with_seps(tokens)))
        .unwrap_or_default();
    let set = Rc::new((assigns, made));
    AROUND.with(|a| a.borrow_mut().insert(text, set.clone()));
    set
}

impl<'a> Values<'a> {
    /// `command`: the command text (for assignments); `segs`: its simple commands (for files it writes).
    /// `whole`: the same text with its heredoc bodies, for variables set from one (`S=$(cat <<'EOF' … EOF)`,
    /// `read -r -d '' S <<'EOF' … EOF`).
    pub(super) fn new(
        command: &str,
        whole: &str,
        segs: &[(Vec<String>, String)],
        read: &'a mut dyn FnMut(&str) -> Script,
    ) -> Self {
        // The commands around this one first (`id=$(aws ssm … "$P")` sees the `P=` before it), so its own win.
        let mut assigns = Vec::new();
        let mut made = Vec::new();
        for outer in super::context::outer_texts() {
            let set = around(outer);
            assigns.extend(set.0.iter().cloned());
            made.extend(set.1.iter().cloned());
        }
        assigns.extend(assignments(command));
        assigns.extend(heredoc_vars(whole));
        made.extend(producers(segs));
        Values {
            assigns,
            made,
            read,
            steps: 0,
            depth: 0,
            missing: None,
        }
    }

    fn step(&mut self) -> Option<()> {
        self.steps += 1;
        (self.steps <= MAX_STEPS && self.depth < 12).then_some(())
    }

    /// A variable's value: its last assignment in the command, else `TMPDIR`/`HOME` from the environment.
    pub(super) fn var(&mut self, name: &str) -> Option<String> {
        self.step()?;
        let raw = self
            .assigns
            .iter()
            .rev()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone());
        match raw {
            Some(r) => {
                self.depth += 1;
                let v = self.raw(&r);
                self.depth -= 1;
                v
            }
            None if matches!(name, "TMPDIR" | "HOME") => std::env::var(name).ok(),
            None => None,
        }
    }

    /// A path word (`$W`, `"$W"`, `${W}/sub`) with its variables put in, when each one it names is assigned once in
    /// the command (or is `HOME`/`TMPDIR`) and its value can be read; None otherwise (a loop or a reassigned
    /// variable may hold another value when the word runs).
    pub(super) fn path(&mut self, word: &str) -> Option<String> {
        let names = word.match_indices('$').map(|(i, _)| {
            let rest = word[i + 1..].trim_start_matches('{');
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            rest[..end].to_string()
        });
        for n in names {
            let mut values = self.assigns.iter().filter(|(a, _)| *a == n).map(|(_, v)| v);
            let first = values.next();
            if n.is_empty() || values.any(|v| Some(v) != first) {
                return None;
            }
        }
        let v = self.raw(word)?;
        (!v.is_empty() && !v.contains('$')).then_some(v)
    }

    /// A shell word as written (quotes included), as the shell expands it.
    pub(super) fn raw(&mut self, raw: &str) -> Option<String> {
        self.step()?;
        let c: Vec<char> = raw.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < c.len() {
            match c[i] {
                '\'' => {
                    let end = (i + 1..c.len()).find(|&j| c[j] == '\'')?;
                    out.extend(&c[i + 1..end]);
                    i = end + 1;
                }
                '"' => {
                    i += 1;
                    loop {
                        match c.get(i)? {
                            '"' => break,
                            '\\' if matches!(c.get(i + 1), Some('$' | '`' | '"' | '\\')) => {
                                out.push(c[i + 1]);
                                i += 2;
                            }
                            '\\' if c.get(i + 1) == Some(&'\n') => i += 2,
                            '$' => self.dollar(&c, &mut i, &mut out)?,
                            '`' => return None,
                            ch => {
                                out.push(*ch);
                                i += 1;
                            }
                        }
                    }
                    i += 1;
                }
                '\\' => {
                    out.extend(c.get(i + 1));
                    i += 2;
                }
                '$' => self.dollar(&c, &mut i, &mut out)?,
                '`' => return None,
                ch => {
                    out.push(ch);
                    i += 1;
                }
            }
            if out.len() > MAX_TEXT {
                return None;
            }
        }
        Some(out)
    }

    /// A word as the lexer gave it (quotes gone, `$…` kept), with its `$…` expanded as inside double quotes.
    pub(super) fn word(&mut self, w: &str) -> Option<String> {
        self.step()?;
        let c: Vec<char> = w.chars().collect();
        let mut out = String::new();
        let mut i = 0;
        while i < c.len() {
            match c[i] {
                '$' => self.dollar(&c, &mut i, &mut out)?,
                '`' => return None,
                ch => {
                    out.push(ch);
                    i += 1;
                }
            }
            if out.len() > MAX_TEXT {
                return None;
            }
        }
        Some(out)
    }

    /// Expands the `$…` at `c[*i]` into `out`; None when it can't be known.
    fn dollar(&mut self, c: &[char], i: &mut usize, out: &mut String) -> Option<()> {
        match c.get(*i + 1) {
            Some('(') if c.get(*i + 2) != Some(&'(') => {
                let end = close_paren(c, *i + 1)?;
                let inner: String = c[*i + 2..end].iter().collect();
                self.depth += 1;
                let v = self.sub(&inner);
                self.depth -= 1;
                out.push_str(&v?);
                *i = end + 1;
            }
            Some('{') => {
                let end = (*i + 2..c.len()).find(|&j| c[j] == '}')?;
                let name: String = c[*i + 2..end].iter().collect();
                if !is_name(&name) {
                    return None;
                }
                out.push_str(&self.var(&name)?);
                *i = end + 1;
            }
            Some(ch) if ch.is_ascii_alphabetic() || *ch == '_' => {
                let end = (*i + 1..c.len())
                    .find(|&j| !(c[j].is_ascii_alphanumeric() || c[j] == '_'))
                    .unwrap_or(c.len());
                let name: String = c[*i + 1..end].iter().collect();
                out.push_str(&self.var(&name)?);
                *i = end;
            }
            Some(_) if !matches!(c.get(*i + 1), Some(' ' | '"' | '/' | ':' | ',' | ']')) => {
                return None;
            }
            _ => {
                out.push('$');
                *i += 1;
            }
        }
        Some(())
    }

    /// The output of `$(inner)`, trailing newlines removed, when it is a pipeline of the tools this reads.
    pub(super) fn sub(&mut self, inner: &str) -> Option<String> {
        self.step()?;
        let tokens = super::lex_lines(inner).ok()?;
        let segs = super::segments_with_seps(tokens);
        if segs.is_empty()
            || segs[..segs.len() - 1]
                .iter()
                .any(|(_, sep)| !super::is_pipe(sep))
        {
            return None;
        }
        let pipeline: Vec<Vec<String>> = segs.into_iter().map(|(s, _)| s).collect();
        let out = self.pipeline(&pipeline)?;
        Some(out.trim_end_matches('\n').to_string())
    }

    fn pipeline(&mut self, segs: &[Vec<String>]) -> Option<String> {
        let mut input: Option<String> = None;
        for seg in segs {
            input = Some(self.run(seg, input)?);
        }
        input
    }

    /// One simple command's output, given its stdin.
    fn run(&mut self, seg: &[String], stdin: Option<String>) -> Option<String> {
        self.step()?;
        let mut words: Vec<&String> = Vec::new();
        let mut stdin = stdin;
        let mut i = 0;
        while i < seg.len() {
            let a = seg[i].as_str();
            if a == "<" {
                stdin = Some(self.file(seg.get(i + 1)?).ok()?);
                i += 2;
                continue;
            }
            if let Some(f) = a
                .strip_prefix('<')
                .filter(|f| !f.is_empty() && !f.starts_with('<'))
            {
                stdin = Some(self.file(f).ok()?);
                i += 1;
                continue;
            }
            // Error output only.
            if a == "2>" || a == "2>&1" || a.starts_with("2>") {
                i += if a == "2>" { 2 } else { 1 };
                continue;
            }
            if a.chars().all(|c| c.is_ascii_digit()) && seg.get(i + 1).is_some_and(|n| n == ">") {
                i += 3;
                continue;
            }
            if a.starts_with('>') || a.starts_with("&>") {
                return None;
            }
            words.push(&seg[i]);
            i += 1;
        }
        let verb = pyfs::basename(words.first()?);
        let args: Vec<String> = words[1..].iter().map(|s| s.to_string()).collect();
        match verb {
            "" => stdin,
            "cat" => {
                let files: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
                if files.is_empty() {
                    return stdin;
                }
                let mut out = String::new();
                for f in files {
                    out.push_str(&self.file(f).ok()?);
                }
                Some(out)
            }
            "jq" | "gojq" | "jaq" => self.jq(&args, stdin),
            "base64" | "gbase64" => {
                let decode = args
                    .iter()
                    .any(|a| matches!(a.as_str(), "-d" | "-D" | "--decode"));
                let mut input = stdin;
                let mut k = 0;
                while k < args.len() {
                    let a = args[k].as_str();
                    if matches!(a, "-i" | "--input") {
                        input = Some(self.file(args.get(k + 1)?).ok()?);
                        k += 2;
                    } else if let Some(f) = a.strip_prefix("--input=") {
                        input = Some(self.file(f).ok()?);
                        k += 1;
                    } else if matches!(a, "-w" | "-b" | "--wrap") {
                        k += 2;
                    } else if !a.starts_with('-') {
                        input = Some(self.file(a).ok()?);
                        k += 1;
                    } else {
                        k += 1;
                    }
                }
                let input = input?;
                if decode {
                    decode_base64(&input)
                } else {
                    Some(encode_base64(input.as_bytes()))
                }
            }
            "tr" if args.len() == 2 && args[0] == "-d" && (args[1] == "\\n" || args[1] == "\n") => {
                Some(stdin?.replace('\n', ""))
            }
            "echo" => {
                let (newline, rest) = match args.first().map(String::as_str) {
                    Some("-n") => (false, &args[1..]),
                    _ => (true, &args[..]),
                };
                let mut parts = Vec::new();
                for a in rest {
                    parts.push(self.word(a)?);
                }
                let mut out = parts.join(" ");
                if newline {
                    out.push('\n');
                }
                Some(out)
            }
            "printf" => {
                let format = self.word(args.first()?)?;
                match (format.as_str(), args.get(1)) {
                    ("%s", Some(a)) => self.word(a),
                    ("%s\\n", Some(a)) | ("%s\n", Some(a)) => self.word(a).map(|v| v + "\n"),
                    (f, None) if !f.contains('%') && !f.contains('\\') => Some(f.to_string()),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// A file's text: written earlier in the command by a tool this reads, else as the caller reads files.
    pub(super) fn file(&mut self, path: &str) -> Result<String, String> {
        if self.step().is_none() {
            return Err(format!("{path} is too much work to read"));
        }
        let expanded = self.word(path).unwrap_or_else(|| path.to_string());
        let same = |a: &str, b: &str| a.trim_start_matches("./") == b.trim_start_matches("./");
        let made: Vec<(String, Vec<Vec<String>>)> = self.made.clone();
        for (target, pipeline) in made.iter().rev() {
            let t = self.word(target).unwrap_or_else(|| target.clone());
            if same(&t, &expanded) || same(target, path) {
                self.depth += 1;
                let v = self.pipeline(pipeline);
                self.depth -= 1;
                if let Some(v) = v {
                    return Ok(v);
                }
            }
        }
        let mut tries = vec![path.to_string()];
        if expanded != path {
            tries.push(expanded.clone());
        }
        let mut why = format!("{expanded} isn't a file in the project or a temp folder");
        for p in tries {
            match (self.read)(&p) {
                Script::Text(t, _) => return Ok(t),
                Script::TooBig(..) => why = format!("{expanded} is too big to check"),
                Script::Skip => {}
            }
            // Written by a heredoc in a command around this one.
            if let Some(t) = super::context::file(&p) {
                return Ok(t);
            }
        }
        self.missing = Some(why.clone());
        Err(why)
    }

    /// The part of `jq` this reads: options, variables and a filter of literals, arrays, objects and a few functions.
    fn jq(&mut self, args: &[String], stdin: Option<String>) -> Option<String> {
        let (mut null, mut raw_out, mut raw_in, mut slurp) = (false, false, false, false);
        let mut vars: Map<String, Value> = Map::new();
        let mut filter: Option<String> = None;
        let mut files: Vec<String> = Vec::new();
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            match a {
                "--arg" => {
                    let v = self.word(args.get(i + 2)?)?;
                    vars.insert(args.get(i + 1)?.clone(), Value::String(v));
                    i += 3;
                }
                "--argjson" => {
                    let v = self.word(args.get(i + 2)?)?;
                    vars.insert(args.get(i + 1)?.clone(), serde_json::from_str(&v).ok()?);
                    i += 3;
                }
                "--rawfile" => {
                    let v = self.file(args.get(i + 2)?).ok()?;
                    vars.insert(args.get(i + 1)?.clone(), Value::String(v));
                    i += 3;
                }
                "--slurpfile" => {
                    let v: Value = serde_json::from_str(&self.file(args.get(i + 2)?).ok()?).ok()?;
                    vars.insert(args.get(i + 1)?.clone(), Value::Array(vec![v]));
                    i += 3;
                }
                "--null-input" => {
                    null = true;
                    i += 1;
                }
                "--raw-output" | "--join-output" => {
                    raw_out = true;
                    i += 1;
                }
                "--raw-input" => {
                    raw_in = true;
                    i += 1;
                }
                "--slurp" => {
                    slurp = true;
                    i += 1;
                }
                "--compact-output"
                | "--monochrome-output"
                | "--color-output"
                | "--tab"
                | "--sort-keys"
                | "--ascii-output"
                | "--exit-status" => i += 1,
                "--indent" => i += 2,
                "--" => {
                    i += 1;
                    for w in &args[i..] {
                        if filter.is_none() {
                            filter = Some(w.clone());
                        } else {
                            files.push(w.clone());
                        }
                    }
                    break;
                }
                _ if a.starts_with("--") => return None,
                _ if a.starts_with('-') && a.len() > 1 => {
                    for ch in a[1..].chars() {
                        match ch {
                            'n' => null = true,
                            'r' | 'j' => raw_out = true,
                            'R' => raw_in = true,
                            's' => slurp = true,
                            'c' | 'M' | 'C' | 'S' | 'a' | 'e' => {}
                            _ => return None,
                        }
                    }
                    i += 1;
                }
                _ => {
                    if filter.is_none() {
                        filter = Some(a.to_string());
                    } else {
                        files.push(a.to_string());
                    }
                    i += 1;
                }
            }
        }
        let filter = filter?;
        let input = if null {
            Value::Null
        } else {
            let text = if files.is_empty() {
                stdin?
            } else {
                let mut t = String::new();
                for f in &files {
                    t.push_str(&self.file(f).ok()?);
                }
                t
            };
            match (raw_in, slurp) {
                (true, true) => Value::String(text),
                (true, false) => {
                    let line = text.strip_suffix('\n').unwrap_or(&text);
                    if line.contains('\n') {
                        return None;
                    }
                    Value::String(line.to_string())
                }
                (false, true) => Value::Array(vec![serde_json::from_str(&text).ok()?]),
                (false, false) => serde_json::from_str(&text).ok()?,
            }
        };
        let tokens = jq_tokens(&filter)?;
        let mut p = JqParser {
            t: &tokens,
            at: 0,
            vars: &vars,
        };
        let v = p.pipe(&input)?;
        if p.at != tokens.len() {
            return None;
        }
        Some(match v {
            Value::String(s) if raw_out => s,
            other => other.to_string(),
        })
    }
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The index of the `)` closing the `(` at `open`, skipping quoted text and escapes.
fn close_paren(c: &[char], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut i = open;
    while i < c.len() {
        match c[i] {
            '\\' => i += 1,
            '\'' => i = (i + 1..c.len()).find(|&j| c[j] == '\'')?,
            '"' => {
                i += 1;
                while i < c.len() && c[i] != '"' {
                    if c[i] == '\\' {
                        i += 1;
                    } else if c[i] == '$' && c.get(i + 1) == Some(&'(') {
                        i = close_paren(c, i + 1)?;
                    }
                    i += 1;
                }
            }
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// The command's words as written (quotes kept), split at unquoted blanks and operators; then `NAME=VALUE` ones.
pub(super) fn assignments(command: &str) -> Vec<(String, String)> {
    let c: Vec<char> = command.chars().collect();
    let mut out = Vec::new();
    let mut comments = Comments::default();
    let mut i = 0;
    while i < c.len() {
        if c[i].is_whitespace() || ";&|()<>".contains(c[i]) {
            i += 1;
            continue;
        }
        // A comment runs to the end of its line (an apostrophe in it opens nothing).
        if comments.starts(&c, i) {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
            continue;
        }
        let start = i;
        while i < c.len() && !(c[i].is_whitespace() || ";&|()<>".contains(c[i])) {
            match c[i] {
                '\\' => i += 2,
                '\'' => match (i + 1..c.len()).find(|&j| c[j] == '\'') {
                    Some(e) => i = e + 1,
                    None => i += 1,
                },
                '"' => {
                    i += 1;
                    while i < c.len() && c[i] != '"' {
                        if c[i] == '\\' {
                            i += 1;
                        } else if c[i] == '$' && c.get(i + 1) == Some(&'(') {
                            if let Some(e) = close_paren(&c, i + 1) {
                                i = e;
                            }
                        }
                        i += 1;
                    }
                    i += 1;
                }
                '$' if c.get(i + 1) == Some(&'(') => match close_paren(&c, i + 1) {
                    Some(e) => i = e + 1,
                    None => i += 2,
                },
                _ => i += 1,
            }
        }
        let word: String = c[start..i.min(c.len())].iter().collect();
        if let Some((name, value)) = word.split_once('=') {
            if is_name(name) {
                out.push((name.to_string(), value.to_string()));
            }
        }
    }
    out
}

static HEREDOC_VAR: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    super::re(
        r#"(?m)(?:\b([A-Za-z_][A-Za-z0-9_]*)=["']?\$\(\s*cat\s*<<-?\s*|\bread\s+(?:-[a-zA-Z]+\s+(?:''\s+|""\s+)?)*([A-Za-z_][A-Za-z0-9_]*)\s*<<-?\s*)(['"])?([A-Za-z_][A-Za-z0-9_]*)(['"])?[^\n]*\n"#,
    )
});

/// Variables set from a heredoc: `S=$(cat <<'EOF' … EOF)` and `read -r -d '' S <<'EOF' … EOF`, as single-quoted
/// values (a quoted delimiter keeps the body as written; an unquoted one would expand it, so it stays unknown).
fn heredoc_vars(whole: &str) -> Vec<(String, String)> {
    if !whole.contains("<<") {
        return Vec::new();
    }
    let mut out = Vec::new();
    for c in HEREDOC_VAR.captures_iter(whole) {
        let name = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
        let delim = &c[4];
        let body_start = c.get(0).map_or(0, |m| m.end());
        let mut body = Vec::new();
        let mut closed = false;
        for line in whole[body_start..].split('\n') {
            if line.trim_start_matches('\t') == delim || line.trim() == format!("{delim})") {
                closed = true;
                break;
            }
            body.push(line);
        }
        if !closed {
            continue;
        }
        if c.get(3).is_none() {
            out.push((name.to_string(), "$(unknown heredoc)".to_string()));
            continue;
        }
        let text = body.join("\n");
        out.push((
            name.to_string(),
            format!("'{}'", text.replace('\'', "'\\''")),
        ));
    }
    out
}

/// Files the command writes with a tool `Values` reads: `jq … > f`, `printf '%s' "$P" > f`, `… | tee f`.
fn producers(segs: &[(Vec<String>, String)]) -> Vec<(String, Vec<Vec<String>>)> {
    let mut out = Vec::new();
    for k in 0..segs.len() {
        let seg = &segs[k].0;
        let mut start = k;
        while start > 0 && super::is_pipe(&segs[start - 1].1) {
            start -= 1;
        }
        let before: Vec<Vec<String>> = segs[start..k].iter().map(|(s, _)| s.clone()).collect();
        if seg.first().is_some_and(|v| pyfs::basename(v) == "tee") {
            for f in seg[1..]
                .iter()
                .filter(|a| !a.starts_with('-') && !a.starts_with('>'))
            {
                out.push((f.clone(), before.clone()));
            }
            continue;
        }
        let mut target = None;
        let mut words = Vec::new();
        let mut i = 0;
        while i < seg.len() {
            let a = seg[i].as_str();
            if a == ">" || a == ">|" {
                target = seg.get(i + 1).cloned();
                i += 2;
            } else if let Some(t) = a
                .strip_prefix('>')
                .filter(|t| !t.is_empty() && !t.starts_with(['>', '&']))
            {
                target = Some(t.trim_start_matches('|').to_string());
                i += 1;
            } else {
                words.push(seg[i].clone());
                i += 1;
            }
        }
        if let Some(t) = target {
            let mut pipeline = before;
            pipeline.push(words);
            out.push((t, pipeline));
        }
    }
    out
}

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(super) fn encode_base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for k in 0..4 {
            if k <= chunk.len() {
                out.push(B64[((n >> (18 - 6 * k)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Strict base64 (standard alphabet, padded, blanks ignored) of UTF-8 text no bigger than a script; else None.
pub(super) fn decode_base64(text: &str) -> Option<String> {
    let s: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if s.is_empty() || s.len() % 4 != 0 || s.len() / 4 * 3 > MAX_SCRIPT as usize {
        return None;
    }
    let pad = s.iter().rev().take_while(|b| **b == b'=').count();
    if pad > 2 || s[..s.len() - pad].contains(&b'=') {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        for &b in chunk {
            let v = if b == b'=' {
                0
            } else {
                B64.iter().position(|&x| x == b)? as u32
            };
            n = (n << 6) | v;
        }
        out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
    }
    out.truncate(out.len() - pad);
    String::from_utf8(out).ok()
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Punct(char),
    Str(String),
    Var(String),
    Ident(String),
    Num(f64),
    Field(String),
}

fn jq_tokens(f: &str) -> Option<Vec<Tok>> {
    let c: Vec<char> = f.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        if ch.is_whitespace() {
            i += 1;
        } else if "{}[](),:|".contains(ch) {
            out.push(Tok::Punct(ch));
            i += 1;
        } else if ch == '"' {
            let mut j = i + 1;
            while j < c.len() && c[j] != '"' {
                if c[j] == '\\' {
                    j += 1;
                }
                j += 1;
            }
            let lit: String = c[i..=j.min(c.len() - 1)].iter().collect();
            out.push(Tok::Str(serde_json::from_str(&lit).ok()?));
            i = j + 1;
        } else if ch == '$' || ch == '.' || ch.is_ascii_alphabetic() || ch == '_' {
            let mut j = i + 1;
            while j < c.len() && (c[j].is_ascii_alphanumeric() || c[j] == '_') {
                j += 1;
            }
            let name: String = c[i + 1..j].iter().collect();
            out.push(match ch {
                '$' if !name.is_empty() => Tok::Var(name),
                '.' => Tok::Field(name),
                _ if ch.is_ascii_alphabetic() || ch == '_' => Tok::Ident(c[i..j].iter().collect()),
                _ => return None,
            });
            i = j;
        } else if ch.is_ascii_digit() {
            let mut j = i;
            while j < c.len() && (c[j].is_ascii_digit() || c[j] == '.') {
                j += 1;
            }
            out.push(Tok::Num(c[i..j].iter().collect::<String>().parse().ok()?));
            i = j;
        } else {
            return None;
        }
    }
    Some(out)
}

struct JqParser<'t> {
    t: &'t [Tok],
    at: usize,
    vars: &'t Map<String, Value>,
}

impl JqParser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.at)
    }

    fn eat(&mut self, ch: char) -> bool {
        if self.peek() == Some(&Tok::Punct(ch)) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    /// `term | term | …`, each applied to the output before it.
    fn pipe(&mut self, input: &Value) -> Option<Value> {
        let mut v = self.postfix(input)?;
        while self.eat('|') {
            v = self.postfix(&v)?;
        }
        Some(v)
    }

    /// A term with `[N]` indexes and `.name` fields after it (`$p[0]`, `$p[0].Parameters`).
    fn postfix(&mut self, input: &Value) -> Option<Value> {
        let mut v = self.term(input)?;
        loop {
            if self.peek() == Some(&Tok::Punct('[')) {
                if let (Some(Tok::Num(n)), Some(Tok::Punct(']'))) =
                    (self.t.get(self.at + 1), self.t.get(self.at + 2))
                {
                    v = v.get(*n as usize).cloned().unwrap_or(Value::Null);
                    self.at += 3;
                    continue;
                }
                return Some(v);
            }
            if let Some(Tok::Field(name)) = self.peek() {
                if name.is_empty() {
                    return Some(v);
                }
                let name = name.clone();
                v = v.get(&name).cloned().unwrap_or(Value::Null);
                self.at += 1;
                continue;
            }
            return Some(v);
        }
    }

    fn term(&mut self, input: &Value) -> Option<Value> {
        let tok = self.peek()?.clone();
        self.at += 1;
        match tok {
            Tok::Field(name) if name.is_empty() => Some(input.clone()),
            Tok::Field(name) => match input {
                Value::Object(o) => Some(o.get(&name).cloned().unwrap_or(Value::Null)),
                Value::Null => Some(Value::Null),
                _ => None,
            },
            Tok::Var(name) => self.vars.get(&name).cloned(),
            Tok::Str(s) => Some(Value::String(s)),
            Tok::Num(n) => serde_json::Number::from_f64(n).map(Value::Number),
            Tok::Ident(id) => match id.as_str() {
                "null" => Some(Value::Null),
                "true" => Some(Value::Bool(true)),
                "false" => Some(Value::Bool(false)),
                "tostring" => Some(match input {
                    Value::String(s) => Value::String(s.clone()),
                    other => Value::String(other.to_string()),
                }),
                "split" | "join" => {
                    if !self.eat('(') {
                        return None;
                    }
                    let Value::String(sep) = self.pipe(input)? else {
                        return None;
                    };
                    if !self.eat(')') {
                        return None;
                    }
                    match (id.as_str(), input) {
                        ("split", Value::String(s)) => Some(Value::Array(
                            s.split(sep.as_str())
                                .map(|p| Value::String(p.into()))
                                .collect(),
                        )),
                        ("join", Value::Array(items)) => Some(Value::String(
                            items
                                .iter()
                                .map(|i| i.as_str().map(str::to_string))
                                .collect::<Option<Vec<_>>>()?
                                .join(&sep),
                        )),
                        _ => None,
                    }
                }
                _ => None,
            },
            Tok::Punct('(') => {
                let v = self.pipe(input)?;
                self.eat(')').then_some(v)
            }
            Tok::Punct('[') => {
                let mut items = Vec::new();
                if !self.eat(']') {
                    loop {
                        items.push(self.pipe(input)?);
                        if self.eat(']') {
                            break;
                        }
                        if !self.eat(',') {
                            return None;
                        }
                    }
                }
                Some(Value::Array(items))
            }
            Tok::Punct('{') => {
                let mut obj = Map::new();
                if !self.eat('}') {
                    loop {
                        let key_tok = self.peek()?.clone();
                        self.at += 1;
                        let key = match &key_tok {
                            Tok::Ident(k) | Tok::Str(k) | Tok::Var(k) => k.clone(),
                            _ => return None,
                        };
                        let value = if self.eat(':') {
                            self.postfix(input)?
                        } else if let Tok::Var(k) = &key_tok {
                            self.vars.get(k)?.clone()
                        } else {
                            input.get(&key).cloned().unwrap_or(Value::Null)
                        };
                        obj.insert(key, value);
                        if self.eat('}') {
                            break;
                        }
                        if !self.eat(',') {
                            return None;
                        }
                    }
                }
                Some(Value::Object(obj))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vals(
        cmd: &str,
        files: &[(&str, &str)],
        f: impl FnOnce(&mut Values) -> Option<String>,
    ) -> Option<String> {
        let files: Vec<(String, String)> = files
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let mut read = move |p: &str| match files.iter().find(|(n, _)| n == p) {
            Some((_, t)) => Script::Text(t.clone(), std::path::PathBuf::from(p)),
            None => Script::Skip,
        };
        let segs = super::super::segments_with_seps(super::super::lex_lines(cmd).unwrap());
        let mut v = Values::new(cmd, cmd, &segs, &mut read);
        f(&mut v)
    }

    #[test]
    fn base64_round_trips_and_is_strict() {
        for s in ["", "a", "ab", "abc", "reboot\n", "héllo wörld"] {
            assert_eq!(
                decode_base64(&encode_base64(s.as_bytes())).as_deref(),
                Some(s).filter(|s| !s.is_empty())
            );
        }
        assert_eq!(decode_base64("cmVi\nb290").as_deref(), Some("reboot"));
        assert_eq!(decode_base64("cmVib290Cg"), None, "unpadded");
        assert_eq!(decode_base64("cm-ib290"), None, "url alphabet");
        assert_eq!(decode_base64("c=Vib290"), None, "padding inside");
        assert_eq!(decode_base64("/w=="), None, "not UTF-8");
    }

    #[test]
    fn variables_and_substitutions() {
        let script = "uptime\n";
        let files = [("/tmp/x.sh", script)];
        assert_eq!(
            vals(
                "P=$(jq -n --rawfile s /tmp/x.sh '{commands:[$s]}'); aws x",
                &files,
                |v| v.var("P")
            )
            .as_deref(),
            Some(r#"{"commands":["uptime\n"]}"#)
        );
        assert_eq!(
            vals(
                r#"c="$(cat /tmp/x.sh)"; P=$(jq -n --arg c "$c" '{"commands": [$c]}')"#,
                &files,
                |v| v.var("P")
            )
            .as_deref(),
            Some(r#"{"commands":["uptime"]}"#)
        );
        assert_eq!(
            vals("x", &files, |v| v
                .word(r#"{"commands":[$(jq -Rs . < /tmp/x.sh)]}"#))
            .as_deref(),
            Some(r#"{"commands":["uptime\n"]}"#)
        );
        assert_eq!(
            vals("x", &files, |v| v.word(
                "$(jq -Rs '{commands: (. | split(\"\\n\"))}' /tmp/x.sh)"
            ))
            .as_deref(),
            Some(r#"{"commands":["uptime",""]}"#)
        );
        assert_eq!(
            vals("b=$(base64 < /tmp/x.sh | tr -d '\\n')", &files, |v| v
                .var("b"))
            .as_deref(),
            Some("dXB0aW1lCg==")
        );
        assert_eq!(
            vals("P=$(python3 -c 'print(1)')", &files, |v| v.var("P")),
            None
        );
        assert_eq!(vals("x", &files, |v| v.var("NOPE")), None);
        assert_eq!(
            vals("x", &files, |v| v.word("$(cat /tmp/missing.sh)")),
            None
        );
    }

    #[test]
    fn files_written_in_the_command() {
        let files = [("/tmp/x.sh", "df -h\n")];
        let cmd = "jq -n --rawfile s /tmp/x.sh '{commands:[$s]}' > /tmp/p.json; aws ssm send-command --parameters file:///tmp/p.json";
        assert_eq!(
            vals(cmd, &files, |v| v.file("/tmp/p.json").ok()).as_deref(),
            Some(r#"{"commands":["df -h\n"]}"#)
        );
        let cmd = r#"D=/tmp/w; P='{"commands":["ls"]}'; printf '%s' "$P" > $D/p.json"#;
        assert_eq!(
            vals(cmd, &files, |v| v.file("$D/p.json").ok()).as_deref(),
            Some(r#"{"commands":["ls"]}"#)
        );
    }

    #[test]
    fn heredoc_variables() {
        let cmd = "S=$(cat <<'EOF'\nuptime\necho \"it's $HOME\"\nEOF\n)\nread -r -d '' T <<'END'\nreboot\nEND\nU=$(cat <<EOF\n$HOME\nEOF\n)";
        assert_eq!(
            vals(cmd, &[], |v| v.var("S")).as_deref(),
            Some("uptime\necho \"it's $HOME\"")
        );
        assert_eq!(vals(cmd, &[], |v| v.var("T")).as_deref(), Some("reboot"));
        assert_eq!(vals(cmd, &[], |v| v.var("U")), None);
        assert_eq!(
            vals("x", &[("/tmp/p.json", r#"{"commands":["ls"]}"#)], |v| v
                .word(
                    "$(jq -n --slurpfile p /tmp/p.json '{Parameters:$p[0]}')"
                ))
            .as_deref(),
            Some(r#"{"Parameters":{"commands":["ls"]}}"#)
        );
    }

    #[test]
    fn assignments_keep_quotes() {
        assert_eq!(
            assignments(r#"a='x y' b="$(jq -n '{c: 1}')"; c=$(cat "f g") echo d=1"#),
            [
                ("a".to_string(), "'x y'".to_string()),
                ("b".to_string(), r#""$(jq -n '{c: 1}')""#.to_string()),
                ("c".to_string(), r#"$(cat "f g")"#.to_string()),
                ("d".to_string(), "1".to_string()),
            ]
        );
    }
}
