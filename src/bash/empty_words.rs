//! A variable nothing sets leaves nothing where it stands: `$y sudo ls` runs `sudo ls`, and `su${y}do ls` does too. So
//! does one emptied before (`unset y`), one trimmed to nothing (`${x#abc}`) and a substitution that prints nothing.
//! This writes the command out without them. A variable something may have set stays as written.
//! docs/adr/0020-a-variable-nothing-sets-is-empty.md.

use super::command_start::{Scan, is_name, unquoted};
use super::{KEYWORDS, contains, context, re, ssm};
use crate::pyfs;
use regex::Regex;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::LazyLock;

/// Variables a shell fills in by itself (zsh and bash started with an empty environment, and what `read`, `getopts`,
/// `mapfile` and `[[ =~ ]]` leave).
pub(super) const SHELLS_OWN: &[&str] = &[
    "_",
    "aliases",
    "ARGC",
    "BASH",
    "BASH_ARGV0",
    "BASH_COMMAND",
    "BASH_EXECUTION_STRING",
    "BASHOPTS",
    "BASHPID",
    "BASH_REMATCH",
    "BASH_SOURCE",
    "BASH_SUBSHELL",
    "BASH_VERSINFO",
    "BASH_VERSION",
    "builtins",
    "COLUMNS",
    "commands",
    "COMP_WORDBREAKS",
    "CPUTYPE",
    "DIRSTACK",
    "EGID",
    "EPOCHREALTIME",
    "EPOCHSECONDS",
    "EUID",
    "fpath",
    "FPATH",
    "FUNCNAME",
    "FUNCNEST",
    "functions",
    "GID",
    "GROUPS",
    "histchars",
    "HISTCHARS",
    "HISTCMD",
    "HISTSIZE",
    "HOME",
    "HOST",
    "HOSTNAME",
    "HOSTTYPE",
    "IFS",
    "keymaps",
    "KEYTIMEOUT",
    "LINENO",
    "LINES",
    "LISTMAX",
    "LOGNAME",
    "MACHTYPE",
    "MAILCHECK",
    "MAPFILE",
    "match",
    "MATCH",
    "module_path",
    "MODULE_PATH",
    "modules",
    "NULLCMD",
    "OLDPWD",
    "OPTARG",
    "OPTERR",
    "OPTIND",
    "options",
    "OSTYPE",
    "parameters",
    "path",
    "PATH",
    "PIPESTATUS",
    "pipestatus",
    "PPID",
    "PROMPT",
    "PROMPT3",
    "PROMPT4",
    "PS1",
    "PS3",
    "PS4",
    "PWD",
    "RANDOM",
    "READNULLCMD",
    "reply",
    "REPLY",
    "reswords",
    "SAVEHIST",
    "SECONDS",
    "SHELL",
    "SHELLOPTS",
    "SHLVL",
    "signals",
    "SPROMPT",
    "SRANDOM",
    "status",
    "TERM",
    "termcap",
    "TIMEFMT",
    "TMPPREFIX",
    "TTYIDLE",
    "UID",
    "usergroups",
    "USER",
    "USERNAME",
    "VENDOR",
    "widgets",
    "WORDCHARS",
];
/// Builtins that set the variables they name.
pub(super) const SETTERS: &[&str] = &[
    "read",
    "vared",
    "getopts",
    "mapfile",
    "readarray",
    "zparseopts",
    "sysread",
    "zstat",
    "strftime",
    "let",
    "for",
    "select",
    "foreach",
    "coproc",
    "wait",
];
pub(super) const DECLARE: &[&str] = &[
    "export", "local", "declare", "typeset", "readonly", "integer", "float",
];
const REMOTE: &[&str] = &[
    "ssh",
    "mosh",
    "docker",
    "podman",
    "nerdctl",
    "kubectl",
    "oc",
    "orb",
    "orbctl",
    "limactl",
    "vagrant",
    "devcontainer",
];
/// Substitutions that print nothing.
const SILENT: &[&str] = &["", ":", "true", "false"];
/// The longest value and pattern worked out for `${x#abc}`.
const MAX_VALUE: usize = 100;
/// How deep substitutions inside substitutions are written out.
const MAX_NEST: usize = 16;

static LOGIN_SHELL: LazyLock<Regex> =
    LazyLock::new(|| re(r"\b(?:ba|z|k)?sh\s+(?:-\w+\s+)*(?:--login|--interactive|-\w*[li])"));
pub(super) static ARITHMETIC_SET: LazyLock<Regex> =
    LazyLock::new(|| re(r"([A-Za-z_]\w*)(?:\[[^\]]*\])?\s*(?:[-+*/%&|^]|<<|>>)?="));
static PRINTED_CODE: LazyLock<Regex> =
    LazyLock::new(|| re(r"^<\((?:echo|printf)\s[^$`]*(?:\$\w[^$`]*)*\)$"));
pub(super) static DEFAULT_SET: LazyLock<Regex> =
    LazyLock::new(|| re(r"\$\{(?:\([^)]*\))?(\w+):?:?="));

/// What a variable holds, as far as the text tells.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Held {
    Nothing,
    /// Emptied, then given something only under a condition (`DRY=; [ $n ] && DRY=echo`).
    Perhaps,
    Text(String),
    Unknown,
}

/// What a text sets.
#[derive(Clone, Default)]
struct Set {
    /// The last value each variable took, in the order read.
    held: HashMap<String, Held>,
    /// Every variable given something anywhere, the command it is for included (`y=a cmd`).
    given: Vec<String>,
    /// Those emptied since.
    emptied: Vec<String>,
    /// Code that can't be read here ran (`source f`): anything it could set is unknown.
    unread: bool,
    /// A command for another machine or a container, which has variables of its own.
    remote: bool,
    /// `set -- WORDS`.
    arguments: bool,
    /// Functions are defined: their bodies run later, with arguments.
    functions: bool,
}

/// The commands around this one, read only when a variable needs them.
pub(super) struct Around {
    /// Outermost first.
    texts: Vec<String>,
    command: String,
    sets: RefCell<HashMap<usize, Rc<Set>>>,
}

thread_local! {
    /// What each text sets by its end, and whether it could be read: every nested check asks again.
    static READ: RefCell<HashMap<String, (Rc<Set>, bool)>> = RefCell::default();
}

/// Forgets the texts read for the command before.
pub(super) fn reset() {
    READ.with(|r| r.borrow_mut().clear());
}

/// What `text` sets anywhere, and whether it could be read.
fn set_in(text: &str) -> (Rc<Set>, bool) {
    if let Some(known) = READ.with(|r| r.borrow().get(text).cloned()) {
        return known;
    }
    let mut w = Writer::new(None, false);
    let whole = w.text(text, 0).is_some();
    // Text that can't be read may set anything.
    w.set.unread |= !whole;
    w.set.given.append(&mut w.set.emptied);
    let read = (Rc::new(w.set), whole);
    READ.with(|r| r.borrow_mut().insert(text.to_string(), read.clone()));
    read
}

/// A hash of what the commands around a script may set, for its cached verdict: `$y dropdb a` is another command where `y` may hold
/// something.
pub(super) fn fingerprint() -> u64 {
    use std::hash::{Hash, Hasher};
    let mut names = std::collections::BTreeSet::new();
    let (mut remote, mut unread) = (false, false);
    for text in context::all_texts() {
        let (set, _) = set_in(&text);
        names.extend(set.given.iter().cloned());
        remote |= set.remote;
        unread |= set.unread;
    }
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (names, remote, unread).hash(&mut h);
    h.finish()
}

impl Around {
    pub(super) fn of(texts: Vec<String>, command: &str) -> Self {
        Around {
            texts,
            command: command.to_string(),
            sets: RefCell::default(),
        }
    }

    /// What text `k` sets up to where the next one stands in it, when that is plain to see: `y=a; unset y; bash -c '$y
    /// b'`; else what it sets anywhere.
    fn set_before(&self, k: usize) -> Rc<Set> {
        if let Some(known) = self.sets.borrow().get(&k) {
            return known.clone();
        }
        let text = &self.texts[k];
        let inner = self.texts.get(k + 1).unwrap_or(&self.command);
        let (all, whole) = set_in(text);
        let at = text
            .find(inner.as_str())
            .filter(|at| *at > 0 && whole && !all.functions);
        let before = at.and_then(|at| {
            let mut before = Writer::new(None, false);
            before.text(&text[..at], 0);
            before.set.remote = all.remote;
            (before.open == 0).then(|| Rc::new(before.set))
        });
        let set = before.unwrap_or(all);
        self.sets.borrow_mut().insert(k, set.clone());
        set
    }

    /// What the commands around give `name`, the nearest first; None when nothing there may set it.
    pub(super) fn held(&self, name: &str) -> Option<Held> {
        let gives = |s: &Set| s.given.iter().any(|n| n == name);
        for (k, text) in self.texts.iter().enumerate().rev() {
            let (all, _) = set_in(text);
            if all.remote {
                return Some(Held::Unknown);
            }
            if !all.unread && !gives(&all) {
                continue;
            }
            let s = self.set_before(k);
            if s.unread {
                return Some(Held::Unknown);
            }
            if gives(&s) {
                let known = s.held.get(name).filter(|_| !s.functions);
                return Some(match known {
                    Some(Held::Text(v)) => Held::Text(v.clone()),
                    _ => Held::Unknown,
                });
            }
        }
        // Only a login or interactive shell reads the profile again; what Claude's own shell exports, the hook sees.
        let login = self.texts.iter().any(|t| LOGIN_SHELL.is_match(t));
        (login && in_profile(name)).then_some(Held::Unknown)
    }
}

fn in_profile(name: &str) -> bool {
    let sets = re(&format!(r"(?m)(?:^|[\s;&]){}=", regex::escape(name)));
    let home = super::home();
    [
        ".zshenv",
        ".zprofile",
        ".zshrc",
        ".zlogin",
        ".profile",
        ".bash_profile",
        ".bashrc",
    ]
    .iter()
    .filter_map(|f| std::fs::read(format!("{home}/{f}")).ok())
    .any(|t| sets.is_match(&String::from_utf8_lossy(&t)))
}

/// `text` without the words that turn out empty, when that changes it. `typed`: it is the command itself, which gets no
/// arguments; a script or `bash -c` may get some.
pub(super) fn reading(text: &str, typed: bool) -> Option<String> {
    (!ssm::server_mode()).then(|| written_out(text, typed))?
}

fn written_out(command: &str, typed: bool) -> Option<String> {
    if !command.contains(['$', '`']) {
        return None;
    }
    let around = Around::of(context::outer_texts(), command);
    let mut first = Writer::new(Some(&around), typed);
    first.text(command, 0)?;
    let mut w = Writer::new(Some(&around), typed);
    if first.set.functions {
        // A body reads what is set anywhere before the call.
        first.set.given.append(&mut first.set.emptied);
        w.anywhere = Some(first.set);
    }
    w.text(command, 0).filter(|out| out != command)
}

struct Writer<'a> {
    /// None while one of those is read itself.
    around: Option<&'a Around>,
    typed: bool,
    set: Set,
    anywhere: Option<Set>,
    /// How many `if`, loops and `case` are open, and whether `&&` or `||` stands before this command.
    open: usize,
    after_and_or: bool,
    /// Inside `eval`, where a value may hold any code.
    evals: usize,
}

impl<'a> Writer<'a> {
    fn new(around: Option<&'a Around>, typed: bool) -> Self {
        Writer {
            around,
            typed,
            set: Set::default(),
            anywhere: None,
            open: 0,
            after_and_or: false,
            evals: 0,
        }
    }

    /// `text` written out; None when it doesn't close its quotes or brackets.
    fn text(&mut self, text: &str, nest: usize) -> Option<String> {
        let mut s = Scan::of(text);
        let mut out = String::new();
        let mut copied = 0;
        while s.i < s.c.len() {
            for (from, to, word) in self.simple_command(&mut s, nest)? {
                out.extend(&s.c[copied..from]);
                out.push_str(&word);
                copied = to;
            }
            if s.at(0) == Some('(') && s.at(1) == Some(')') {
                self.set.functions = true;
            }
            let from = s.i;
            s.separator()?;
            let between = s.text(from);
            self.after_and_or = between.contains("&&")
                || between.contains("||")
                || self.after_and_or && !between.contains([';', '\n', '|']);
        }
        out.extend(&s.c[copied..]);
        Some(out)
    }

    /// The words of the next simple command that read otherwise: from, to, and the word.
    fn simple_command(&mut self, s: &mut Scan, nest: usize) -> Option<Vec<(usize, usize, String)>> {
        let mut edits = Vec::new();
        // The words from the command on, and the assignments before it.
        let mut words: Vec<String> = Vec::new();
        let mut assigned: Vec<(String, Held, bool)> = Vec::new();
        let mut first = true;
        loop {
            s.blanks();
            let from = s.i;
            if s.arithmetic() {
                self.arithmetic(&s.text(from));
                continue;
            }
            if s.ends() {
                break;
            }
            if s.redirect()? {
                continue;
            }
            s.word(false, 0)?;
            let raw = s.text(from);
            if raw.is_empty() {
                return None;
            }
            if words.is_empty() && raw == "[[" {
                s.test(from)?;
                continue;
            }
            if words.is_empty() && (is_header(&raw) || raw == "function") {
                self.set.functions = true;
                if raw == "function" {
                    s.blanks();
                    s.word(false, 0)?;
                }
                continue;
            }
            if words.is_empty() {
                match raw.as_str() {
                    "if" | "while" | "until" | "for" | "select" | "case" => self.open += 1,
                    "fi" | "done" | "esac" => self.open = self.open.saturating_sub(1),
                    _ => {}
                }
            }
            // The words of `case WORD in PATTERN` are no command.
            if std::mem::take(&mut first) && raw == "case" {
                while !s.ends() {
                    let from = s.i;
                    if !s.redirect()? {
                        s.word(false, 0)?;
                    }
                    s.blanks();
                    if s.i == from {
                        return None;
                    }
                }
                break;
            }
            let read = self.word(&raw, nest, words.is_empty())?;
            if let Some(w) = &read {
                edits.push((from, s.i, w.clone()));
            }
            let read = read.unwrap_or(raw);
            if read.is_empty() {
                continue;
            }
            if words.is_empty() {
                if let Some((name, value, adds)) = assignment(&read) {
                    if value != Held::Nothing {
                        self.set.given.push(name.clone());
                    }
                    assigned.push((name, value, adds));
                    continue;
                }
                let plain = ["command", "builtin", "noglob", "nocorrect", "!", "time"];
                if contains(KEYWORDS, &read) || contains(&plain, &read) {
                    // `if y=a; then`: what comes before a keyword is over.
                    continue;
                }
            }
            if let Some((name, ..)) = assignment(&read) {
                // `env y=a CMD`, `docker run -e y=a`: for what this runs.
                self.set.given.push(name);
            }
            words.push(unquoted(&read));
        }
        if words.is_empty() {
            for (name, value, adds) in assigned {
                self.assign(name, value, adds);
            }
        }
        self.sets(&words, nest);
        Some(edits)
    }

    fn assign(&mut self, name: String, value: Held, adds: bool) {
        let value = match (adds, value) {
            (true, Held::Nothing) => return,
            (true, new) => match (self.held(&name), new) {
                (Held::Nothing | Held::Perhaps, new) => new,
                (Held::Text(old), Held::Text(new)) => Held::Text(old + &new),
                _ => Held::Unknown,
            },
            (false, new) => new,
        };
        let sometimes = self.open > 0 || self.after_and_or;
        let value = match (value, self.set.held.get(&name)) {
            (Held::Text(_) | Held::Unknown, Some(Held::Nothing | Held::Perhaps)) if sometimes => {
                Held::Perhaps
            }
            (Held::Nothing, Some(Held::Text(_) | Held::Unknown | Held::Perhaps)) if sometimes => {
                Held::Perhaps
            }
            (value, _) => value,
        };
        if value == Held::Nothing {
            let (gone, given) = std::mem::take(&mut self.set.given)
                .into_iter()
                .partition(|n| *n == name);
            self.set.given = given;
            self.set.emptied.extend::<Vec<String>>(gone);
        } else {
            self.set.given.push(name.clone());
        }
        self.set.held.insert(name, value);
    }

    fn unknown(&mut self, name: &str) {
        let name: String = name
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if is_name(&name) {
            self.assign(name, Held::Unknown, false);
        }
    }

    fn arithmetic(&mut self, text: &str) {
        for c in ARITHMETIC_SET.captures_iter(text) {
            self.unknown(&c[1]);
        }
    }

    /// Notes what a simple command sets by running.
    fn sets(&mut self, words: &[String], nest: usize) {
        let Some((verb, args)) = words.split_first() else {
            return;
        };
        let verb = verb.as_str();
        if self.evals > 0 && verb.contains(['$', '`']) {
            self.unread();
        }
        self.set.remote |= words.iter().any(|w| contains(REMOTE, pyfs::basename(w)));
        let names = args.iter().filter(|a| !a.starts_with('-'));
        if contains(DECLARE, verb) {
            for a in names {
                if let Some((name, value, adds)) = assignment(a) {
                    self.assign(name, value, adds);
                } else if a.contains(['$', '`']) {
                    // `export $(cat f)`.
                    self.unread();
                }
            }
        } else if contains(SETTERS, verb) {
            let until_in = args.iter().take_while(|a| *a != "in");
            for a in until_in {
                self.unknown(a);
            }
        } else if verb == "print" || verb == "printf" {
            if let Some(k) = args.iter().position(|a| a == "-v") {
                self.unknown(args.get(k + 1).map_or("", String::as_str));
            }
        } else if verb == "unset" {
            if !args.iter().any(|a| a == "-f") {
                for a in names {
                    self.assign(a.clone(), Held::Nothing, false);
                }
            }
        } else if verb == "set" {
            if let Some(k) = args.iter().position(|a| a == "-A" || a == "+A") {
                self.unknown(args.get(k + 1).map_or("", String::as_str));
            } else {
                let options = |a: &&String| a.starts_with(['-', '+']) && *a != "--";
                self.set.arguments |= args.iter().skip_while(options).any(|a| a != "--");
            }
        } else if verb == "source" || verb == "." {
            match args.first().filter(|a| PRINTED_CODE.is_match(a)) {
                // `source <(echo 'y=a')`: the code is there to read.
                Some(code) => self.arithmetic(code),
                None => self.unread(),
            }
        } else if verb == "eval" {
            let code = args.join(" ");
            if nest >= MAX_NEST {
                self.unread();
            } else {
                // Code that doesn't parse doesn't run, so it sets nothing.
                self.evals += 1;
                self.text(&code, nest + 1);
                self.evals -= 1;
            }
        }
    }

    /// Code that can't be read here ran: what is held is no longer known.
    fn unread(&mut self) {
        self.set.unread = true;
        self.set.held.clear();
    }

    /// What `name` holds; `Nothing` only when nothing seen could have set it.
    fn held(&self, name: &str) -> Held {
        if let Some(all) = &self.anywhere {
            if all.unread || all.given.iter().any(|n| n == name) {
                return Held::Unknown;
            }
        }
        if let Some(h) = self.set.held.get(name) {
            return h.clone();
        }
        // `held_values` left it to be seen.
        let own = contains(SHELLS_OWN, name)
            || name.starts_with("ZSH_")
            || super::held_values::NOTHING.contains(name) && name.starts_with("cg_");
        if self.set.unread || own || std::env::var_os(name).is_some_and(|v| !v.is_empty()) {
            return Held::Unknown;
        }
        let around = self.around.and_then(|a| a.held(name));
        around.unwrap_or(Held::Nothing)
    }

    fn arguments(&self) -> Held {
        let s = self.anywhere.as_ref().unwrap_or(&self.set);
        if self.typed && !s.functions && !s.arguments && !self.set.arguments {
            Held::Nothing
        } else {
            Held::Unknown
        }
    }

    /// `raw` with what turns out empty left out; `Some(None)` when nothing in it does. In an argument that stays a word
    /// and holds no code (`$REF:main`), only what splits a word goes (`ma${y}in`).
    #[allow(clippy::option_option)]
    fn word(&mut self, raw: &str, nest: usize, first: bool) -> Option<Option<String>> {
        if !raw.contains(['$', '`']) {
            return Some(None);
        }
        for c in DEFAULT_SET.captures_iter(raw) {
            self.unknown(&c[1]);
        }
        let read = self.without_empty(raw, nest, first, false)?;
        let code = || unquoted(raw).contains(char::is_whitespace);
        match read {
            Some(w) if !first && !w.is_empty() && !code() => {
                self.without_empty(raw, nest, first, true)
            }
            read => Some(read),
        }
    }

    /// `within`: only between two letters or digits.
    #[allow(clippy::option_option)]
    fn without_empty(
        &mut self,
        raw: &str,
        nest: usize,
        first: bool,
        within: bool,
    ) -> Option<Option<String>> {
        let mut s = Scan::of(raw);
        let mut out = String::new();
        let mut in_double = false;
        // `"$@"` and `"${a[@]}"` are no word at all when empty; `"$y"` is an empty one.
        let mut all = false;
        while let Some(c) = s.at(0) {
            let from = s.i;
            if c == '"' {
                in_double = !in_double;
                s.i += 1;
                out.push(c);
                continue;
            }
            if c == '$' && s.at(1) == Some('$') {
                s.i += 2;
            } else if let Some((len, p)) = Parameter::at(&mut s) {
                s.i += len;
                let value = match p.name.as_str() {
                    "@" | "*" | "argv" => self.arguments(),
                    n if n.starts_with(|c: char| c.is_ascii_digit()) => self.arguments(),
                    n => self.held(n),
                };
                let value = match value {
                    Held::Perhaps if first => Held::Nothing,
                    v => v,
                };
                let splits = |s: &Scan| {
                    let next = s.c[s.i..].iter().find(|c| **c != '"');
                    let last = out.chars().rev().find(|c| *c != '"');
                    last.is_some_and(char::is_alphanumeric)
                        && next.is_some_and(|c| c.is_alphanumeric() || *c == '$')
                };
                if let Some(v) = p.value(&value).filter(|_| !within || splits(&s)) {
                    all |= p.all && v.is_empty();
                    out.push_str(&v);
                    continue;
                }
            } else if in_double {
                s.expansion_or_char(0)?;
            } else if matches!(c, '<' | '>') && s.at(1) == Some('(') {
                s.i += 1;
                s.parens(0)?;
            } else {
                s.unit(0)?;
            }
            let piece = s.text(from);
            out.push_str(&self.substitution(&piece, nest).unwrap_or(piece));
        }
        if out == raw {
            return Some(None);
        }
        let empty_quotes = !out.is_empty() && out.chars().all(|c| c == '"' || c == '\'');
        if empty_quotes && !all {
            return Some(None);
        }
        // `$BIN/env`: a path, already read by its last part.
        if out.starts_with('/') && !raw.starts_with('/')
            || out.starts_with("\"/") && raw.starts_with("\"$")
        {
            return Some(None);
        }
        if empty_quotes {
            out.clear();
        }
        // It is a word, not the start of a comment.
        if out.starts_with('#') {
            out.insert(0, '\\');
        }
        Some(Some(out))
    }

    /// A substitution written out: nothing when it prints nothing.
    fn substitution(&mut self, piece: &str, nest: usize) -> Option<String> {
        if let Some(body) = piece.strip_prefix('`') {
            let body = body.strip_suffix('`')?;
            return contains(SILENT, body.trim()).then(String::new);
        }
        if piece.starts_with("$((") {
            self.arithmetic(piece);
            return None;
        }
        let (open, body) = ["$(", "<(", ">("]
            .iter()
            .find_map(|o| Some((o, piece.strip_prefix(o)?)))?;
        let body = body.strip_suffix(')')?;
        if *open == "$(" && contains(SILENT, body.trim()) {
            return Some(String::new());
        }
        if nest >= MAX_NEST {
            return None;
        }
        // It runs in a shell of its own: what it sets stays there.
        let before = self.set.clone();
        let read = self.text(body, nest + 1);
        self.set = before;
        Some(format!("{open}{})", read?))
    }
}

/// `f()`, not `a=()`.
fn is_header(word: &str) -> bool {
    word.ends_with("()") && !word.contains('=')
}

/// `NAME=value`, `NAME+=value` or `NAME[i]=value`: the name, what it holds then, and whether it adds.
fn assignment(word: &str) -> Option<(String, Held, bool)> {
    let (left, value) = word.split_once('=')?;
    let adds = left.ends_with('+');
    let left = left.trim_end_matches('+');
    let (name, index) = left
        .split_once('[')
        .map_or((left, false), |(n, _)| (n, true));
    if !is_name(name) {
        return None;
    }
    let array = value.strip_prefix('(').and_then(|v| v.strip_suffix(')'));
    let held = match array {
        Some(items) if items.trim().is_empty() => Held::Nothing,
        Some(_) => Held::Unknown,
        None if value.contains(['$', '`']) => Held::Unknown,
        None => match unquoted(value) {
            v if v.is_empty() && !index => Held::Nothing,
            _ if index => Held::Unknown,
            v => Held::Text(v),
        },
    };
    Some((name.to_string(), held, adds))
}

/// A `$NAME` or `${NAME...}`.
struct Parameter {
    name: String,
    /// `$@`, `${a[@]}`.
    all: bool,
    /// What follows the name in the braces.
    rest: String,
}

impl Parameter {
    /// The one that starts here, with its length.
    fn at(s: &mut Scan) -> Option<(usize, Parameter)> {
        if s.at(0) != Some('$') {
            return None;
        }
        if s.at(1) == Some('{') {
            let from = s.i;
            let closed = s.expansion_or_char(0);
            let end = std::mem::replace(&mut s.i, from);
            closed?;
            return Some((end - from, Self::inside(&s.c[from + 2..end - 1])?));
        }
        let rest: Vec<char> = s.c[s.i + 1..].iter().take(200).copied().collect();
        let (len, mut p) = Self::name(&rest)?;
        p.rest.clear();
        Some((len + 1, p))
    }

    fn inside(inner: &[char]) -> Option<Parameter> {
        // zsh's flags: `${(f)y}`.
        let flags = match inner.first() {
            Some('(') => inner.iter().position(|c| *c == ')')? + 1,
            _ => 0,
        };
        let inner = &inner[flags..];
        let (len, mut p) = Self::name(inner)?;
        p.rest = inner[len..].iter().collect();
        Some(p)
    }

    /// The name at the start, with zsh's `=`, `~` and `^` before it and the index after it.
    fn name(text: &[char]) -> Option<(usize, Parameter)> {
        let marks = text.iter().take_while(|c| "=~^".contains(**c)).count();
        let word = &text[marks..];
        let ident = |c: &&char| c.is_ascii_alphanumeric() || **c == '_';
        let len = match word.first()? {
            '@' | '*' => 1,
            c if c.is_ascii_digit() => word.iter().take_while(|c| c.is_ascii_digit()).count(),
            _ => word.iter().take_while(ident).count(),
        };
        let name: String = word[..len].iter().collect();
        if len == 0 || name == "0" {
            return None;
        }
        let mut all = name == "@";
        let mut end = marks + len;
        if text.get(end) == Some(&'[') {
            if let Some(close) = text[end..].iter().position(|c| *c == ']') {
                all |= text[end + 1..end + close] == ['@'];
                end += close + 1;
            }
        }
        let p = Parameter {
            name,
            all,
            rest: String::new(),
        };
        Some((end, p))
    }

    /// What stands in its place when it holds `held`, where that is known and differs from the plain value.
    fn value(&self, held: &Held) -> Option<String> {
        let rest = self.rest.as_str();
        let trims = rest.starts_with(['#', '%', '/', '^', ',', '@'])
            || rest.starts_with(':') && !rest[1..].starts_with(['-', '=', '+', '?', ':']);
        match held {
            Held::Nothing if rest.is_empty() || trims => Some(String::new()),
            Held::Text(v) if trims => {
                let v = trimmed(v, rest)?;
                let plain = |c: char| c.is_alphanumeric() || " _-./:@%+,=".contains(c);
                v.chars().all(plain).then_some(v)
            }
            _ => None,
        }
    }
}

/// `value` after the operator of `${NAME...}`: `#abc`, `%abc`, `/a/b`, `:1:2`, `^^`.
pub(super) fn trimmed(value: &str, operator: &str) -> Option<String> {
    let v: Vec<char> = value.chars().collect();
    if v.len() > MAX_VALUE || operator.len() > MAX_VALUE || operator.contains(['$', '`']) {
        return None;
    }
    let text = |c: &[char]| c.iter().collect::<String>();
    let fits =
        |part: &[char], pattern: &str| pyfs::fnmatchcase(&text(part), pattern).unwrap_or(false);
    match operator {
        "^^" => return Some(value.to_uppercase()),
        ",," => return Some(value.to_lowercase()),
        _ => {}
    }
    if let Some(range) = operator.strip_prefix(':') {
        let mut parts = range.splitn(2, ':').map(|n| n.trim().parse::<usize>());
        let from = parts.next()?.ok()?.min(v.len());
        let len = match parts.next() {
            Some(n) => n.ok()?,
            None => v.len(),
        };
        return Some(text(&v[from..from.saturating_add(len).min(v.len())]));
    }
    let cut = |longest: bool, front: bool, pattern: &str| {
        let pattern = unquoted(pattern);
        let part = |n: usize| if front { &v[..n] } else { &v[v.len() - n..] };
        let mut lengths = 0..=v.len();
        let fitting = |n: &usize| fits(part(*n), &pattern);
        let n = if longest {
            lengths.rev().find(fitting)
        } else {
            lengths.find(fitting)
        };
        let n = n.unwrap_or(0);
        text(if front { &v[n..] } else { &v[..v.len() - n] })
    };
    if let Some(p) = operator.strip_prefix("##") {
        return Some(cut(true, true, p));
    }
    if let Some(p) = operator.strip_prefix('#') {
        return Some(cut(false, true, p));
    }
    if let Some(p) = operator.strip_prefix("%%") {
        return Some(cut(true, false, p));
    }
    if let Some(p) = operator.strip_prefix('%') {
        return Some(cut(false, false, p));
    }
    let replace = operator.strip_prefix('/')?;
    let (every, replace) = match replace.strip_prefix('/') {
        Some(r) => (true, r),
        None => (false, replace),
    };
    let (pattern, with) = replace.split_once('/').unwrap_or((replace, ""));
    let (pattern, with) = (unquoted(pattern), unquoted(with));
    // `/#a` and `/%a` hold the pattern to one end.
    if pattern.is_empty() || !every && pattern.starts_with(['#', '%']) {
        return None;
    }
    let mut out = String::new();
    let mut i = 0;
    let mut done = false;
    while i < v.len() {
        let end = (i + 1..=v.len()).rev().find(|e| fits(&v[i..*e], &pattern));
        match end.filter(|_| every || !done) {
            Some(e) => {
                out.push_str(&with);
                i = e;
                done = true;
            }
            None => {
                out.push(v[i]);
                i += 1;
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn out(command: &str) -> String {
        written_out(command, true).unwrap_or_else(|| "same".into())
    }

    #[test]
    fn what_nothing_sets_goes() {
        for (command, want) in [
            ("$cg_y a b", " a b"),
            ("a; ${cg_y} b", "a;  b"),
            ("a${cg_y}b$cg_y c", "ab c"),
            ("a b${cg_y}c \"b\"$cg_y\"c\" $cg_y", "a bc \"b\"\"c\" "),
            ("a\"$cg_y\"b", "a\"\"b"),
            ("a \"$cg_y b\"", "a \" b\""),
            ("$cg_y#a; $cg_y b", "\\#a;  b"),
            ("$@ a", " a"),
            ("\"$@\" a", " a"),
            ("\"${cg_y[@]}\" a", " a"),
            ("a $(b $cg_y c)", "a $(b  c)"),
            ("a <($cg_y c)", "a <( c)"),
            ("a <(\"$@\" c)", "a <( c)"),
            ("a <<E\n$cg_y\nE\n$cg_y b", "a <<E\n$cg_y\nE\n b"),
            ("cg_x=${cg_y}a; b", "cg_x=a; b"),
            ("${cg_y^^} a", " a"),
            ("${cg_y: -1} a", " a"),
            ("`true` a$(:)b", " ab"),
            ("$cg_y[1] a", " a"),
        ] {
            assert_eq!(out(command), want, "{command:?}");
        }
    }

    #[test]
    fn what_may_be_set_stays() {
        for command in [
            "\"$cg_y\" a",
            "'$cg_y' a",
            "\\$cg_y a",
            "a # $cg_y",
            "a >$cg_y b",
            "a $cg_y:b b/$cg_y b=$cg_y \"b/v${cg_y}\"",
            "${cg_y:-a} ${cg_y-a} ${cg_y:?a} ${#cg_y}",
            "$HOME $PATH $? $$ $! $# $0 $-",
            "$cg_y/a b",
            "\"$cg_y/a\" b",
            "case $cg_y in a) b;; esac",
            "[[ $cg_y == a ]]",
            "source f; $cg_y a",
            ". f; $cg_y a",
            "eval \"$(a)\"; $cg_y a",
            "eval cg_y=a; $cg_y a",
            "f() { \"$@\" a; }",
            "f () { $1 a; }",
            "function f { $1 a; }",
            "f() { $cg_y a; }; cg_y=b; f",
            "set -- a; $1 b",
            "export $(a); $cg_y b",
            "eval \"$HOME\"; $cg_y a",
            "function f { local cg_y=$1; $cg_y a; }",
            "((cg_y = 1)); $cg_y a",
            "a $((cg_y += 1)); $cg_y a",
            "${cg_y:=a}; $cg_y b",
            "cg_y[1]=a; $cg_y b",
            "a 'unclosed $cg_y",
        ] {
            assert_eq!(out(command), "same", "{command:?}");
        }
    }

    #[test]
    fn the_last_value_counts() {
        for (command, want) in [
            (
                "cg_y=a; $cg_y b; cg_y=; $cg_y b",
                "cg_y=a; $cg_y b; cg_y=;  b",
            ),
            ("cg_y=; cg_y=a; $cg_y b", "same"),
            ("cg_y=(); cg_y+=(a); ${cg_y[@]} b", "same"),
            ("cg_y=a; unset -f cg_y; $cg_y b", "same"),
            ("cg_y=a b; $cg_y c", "cg_y=a b;  c"),
            ("a $(cg_y=b); $cg_y c", "a $(cg_y=b);  c"),
            (
                "cg_y=; [ a ] && cg_y=b; $cg_y c",
                "cg_y=; [ a ] && cg_y=b;  c",
            ),
            (
                "cg_y=; if a; then cg_y=b; fi; $cg_y c",
                "cg_y=; if a; then cg_y=b; fi;  c",
            ),
            ("cg_y=; [ a ] && cg_y=b; c $cg_y d", "same"),
            ("cg_y=; if a; then b; fi; cg_y=c; $cg_y d", "same"),
            ("[ a ] && cg_y=b; $cg_y c", "same"),
            (
                "cg_y=a; [ b ] && cg_y=; $cg_y c",
                "cg_y=a; [ b ] && cg_y=;  c",
            ),
            ("cg_y=a; [ b ] && cg_y=; c $cg_y d", "same"),
            ("cg_y=(); $1 a; \"$@\" b", "cg_y=();  a;  b"),
            ("source f; unset cg_y; $cg_y a", "source f; unset cg_y;  a"),
        ] {
            assert_eq!(out(command), want, "{command:?}");
        }
    }

    #[test]
    fn values_are_worked_out() {
        for (value, operator, want) in [
            ("abc", "#a", "bc"),
            ("abab", "##*b", ""),
            ("abab", "#*b", "ab"),
            ("abab", "%b*", "aba"),
            ("abab", "%%b*", "a"),
            ("abc", "%x", "abc"),
            ("abab", "/a/x", "xbab"),
            ("abab", "//a", "bb"),
            ("abab", "//?/x", "xxxx"),
            ("abc", ":1", "bc"),
            ("abc", ":1:1", "b"),
            ("abc", ":9", ""),
            ("abc", "^^", "ABC"),
            ("ABC", ",,", "abc"),
            ("abc", "#\"a\"", "bc"),
        ] {
            assert_eq!(
                trimmed(value, operator).as_deref(),
                Some(want),
                "{value} {operator}"
            );
        }
        assert_eq!(trimmed("abc", "#$x"), None);
        assert_eq!(trimmed(&"a".repeat(MAX_VALUE + 1), "#a"), None);
    }

    #[test]
    fn the_commands_around_count() {
        for (around, want) in [
            ("export cg_z=a; unset cg_z; bash -c '$cg_z b'", " b"),
            ("export cg_z=a; bash -c '$cg_z b'; unset cg_z", "same"),
            ("cg_z=a bash -c '$cg_z b'; cg_z=", "same"),
            (
                "cg_z=; for x in a; do bash -c '$cg_z b'; export cg_z=a; done",
                "same",
            ),
            (
                "f() { bash -c '$cg_z b'; }; export cg_z=a; f; unset cg_z",
                "same",
            ),
            ("bash -c '$cg_z b'", " b"),
        ] {
            let _around = context::push(around, None, false);
            let _this = context::push("$cg_z b", None, false);
            assert_eq!(out("$cg_z b"), want, "{around:?}");
        }
        let _outer = context::push("cg_y=a bash -c '$cg_y b; $cg_z b'; echo $cg_z", None, false);
        let _this = context::push("$cg_y b; $cg_z b", None, false);
        assert_eq!(out("$cg_y b; $cg_z b"), "$cg_y b;  b");
        let _remote = context::push("ssh a '$cg_z b'", None, false);
        let _there = context::push("$cg_z b", None, false);
        assert_eq!(out("$cg_z b"), "same");
    }

    #[test]
    fn a_script_may_get_arguments() {
        assert_eq!(written_out("$1 a; \"$@\" b", false), None);
        assert_eq!(written_out("$cg_y a", false).as_deref(), Some(" a"));
    }

    #[test]
    fn any_text_can_be_read() {
        const PARTS: &[&str] = &[
            "a", " ", "\\", "'", "\"", "`", "$", "$(", "${", "$((", "((", "(", ")", "}", "{ ", "<",
            ">", "<(", "<<E", "&", ";", "\n", "#", "=", ":", "%", "/", "[", "]", "[[ ", "]]",
            "case ", "eval ", "unset ", "source ", "f()", "$y", "${y", "y=", "@", "é", "1",
        ];
        let mut seed = 11u64;
        for _ in 0..60_000 {
            let mut text = String::new();
            for _ in 0..12 {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                text.push_str(PARTS[(seed % PARTS.len() as u64) as usize]);
            }
            written_out(&text, true);
        }
        for c in [
            "$y ".repeat(20_000),
            "$(".repeat(50_000),
            "`$y` ".repeat(20_000),
            format!("{} a", "eval ".repeat(50_000)),
            "${y:-".repeat(50_000),
            "eval \"".repeat(20_000),
        ] {
            written_out(&c, true);
        }
    }
}
