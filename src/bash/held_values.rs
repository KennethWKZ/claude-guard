//! Every value a variable may hold where a command uses it, followed in the order the shell runs the command: through
//! `&&` and `||`, `if`, loops, `case`, subshells, functions, `read`, `unset`, `eval` and the files it sources. A rule that
//! lets something through because of a name (`d=a_test; … DROP DATABASE $d`) may trust only this.
//!
//! What can't be followed is unknown, and text that doesn't parse leaves every name unknown.
//! docs/adr/0021-database-names-are-followed-in-order.md.

use super::command_start::{Scan, is_name, unquoted};
use super::empty_words::{
    ARITHMETIC_SET, Around, DECLARE, DEFAULT_SET, SETTERS, SHELLS_OWN, trimmed,
};
use super::scripts::Script;
use super::{contains, context, pyfs, re};
use regex::Regex;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::LazyLock;

/// The most values one name may hold before it counts as unknown.
const MAX_VALUES: usize = 64;
/// The longest value followed.
const MAX_LENGTH: usize = 200;
/// How deep `$(…)`, `eval` and sourced files are followed.
const MAX_NEST: usize = 8;
/// Times the text is read until nothing new turns up (a loop's end feeds its start).
const MAX_PASSES: usize = 6;
/// Names copied and commands read in all, so no input makes this slow.
const MAX_WORK: usize = 500_000;
/// The most ways one `sh -c` string is written out.
const MAX_WRITTEN: usize = 64;

/// `$NAME` and `${NAME…}` without another expansion inside.
static REFERENCE: LazyLock<Regex> =
    LazyLock::new(|| re(r"\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*[^{}$`]*)\})"));

/// Stands for a name that turned out empty, so a rule can tell `DROP DATABASE $d` from a statement cut short.
pub(super) const NOTHING: &str = "${cg_nothing}";

/// Every value a name may hold; None: unknown.
type Values = Option<Vec<String>>;

fn both(a: &Values, b: &Values) -> Values {
    let (Some(a), Some(b)) = (a, b) else {
        return None;
    };
    let mut all = a.clone();
    all.extend(b.iter().filter(|v| !a.contains(v)).cloned());
    (all.len() <= MAX_VALUES).then_some(all)
}

/// `into` with `more` added; true when that changed it.
fn add(into: &mut HashMap<String, Values>, name: &str, more: &Values) -> bool {
    match into.get_mut(name) {
        Some(old) => {
            let new = both(old, more);
            let grew = new != *old;
            *old = new;
            grew
        }
        None => {
            into.insert(name.to_string(), more.clone());
            true
        }
    }
}

/// What a name no command here has set yet holds.
#[derive(Clone, Copy, PartialEq, PartialOrd, Default)]
enum Unset {
    /// What the environment gave it.
    #[default]
    Before,
    /// Anything the text ever gives it: a function's body runs later.
    Anywhere,
    /// Anything: code that can't be read ran.
    Unknown,
}

#[derive(Clone, Default)]
struct State {
    held: Rc<HashMap<String, Values>>,
    unset: Unset,
}

#[derive(PartialEq)]
enum Kind {
    Text,
    Paren,
    Brace,
    If,
    Loop,
    Case,
}

/// An open block, or the text itself, with the list of commands being read in it.
struct Block {
    kind: Kind,
    /// Before the block.
    before: State,
    /// After the condition.
    condition: Option<State>,
    /// Where other branches, `break` and `continue` leave off.
    left: Option<State>,
    /// The number of this loop in the text, and whether its body surely runs.
    index: usize,
    runs: bool,
    has_else: bool,
    function: bool,
    /// The state before each `&&` and `||` of this list, for what doesn't run.
    skipped: Option<State>,
    /// Before this list, for a command in the background.
    list: State,
    had_or: bool,
    /// The last operator was `|`: what stands after it may run in a shell of its own.
    piped: bool,
}

/// What the names in a command hold.
#[derive(Default)]
pub(super) struct Held {
    /// By reference as written (`d`, `p##*:`): every value at any place it stands.
    used: HashMap<String, Values>,
    /// Every value a name is ever given.
    given: HashMap<String, Values>,
    /// The commands that run a database client through another program, written out.
    strings: Vec<(String, Option<Vec<String>>)>,
}

impl Held {
    /// Reads `text`; `read` gives the files it sources.
    pub(super) fn of(text: &str, read: &mut dyn FnMut(&str) -> Script) -> Held {
        let around = Around::of(context::texts_around(), text);
        let mut r = Reader {
            around: &around,
            read,
            held: Held::default(),
            in_functions: HashSet::new(),
            loop_ends: Vec::new(),
            loops: 0,
            written: HashMap::new(),
            written_so_far: HashSet::new(),
            work: Cell::new(0),
            grew: false,
            unread: false,
            unread_function: false,
            apart: 0,
            state: State::default(),
            blocks: Vec::new(),
        };
        for _ in 0..MAX_PASSES {
            r.grew = false;
            r.loops = 0;
            r.state = State::default();
            r.blocks.clear();
            r.written_so_far.clear();
            r.apart = 0;
            r.held.strings.clear();
            if r.text(text, 0).is_none() {
                break;
            }
            if !r.grew {
                return r.held;
            }
        }
        // The names it gives are kept, as unknown.
        let given = r.held.given.into_keys().map(|n| (n, None)).collect();
        Held {
            given,
            ..Held::default()
        }
    }

    /// Every value of a `$NAME` or `${NAME…}` reference, given without its `$` and braces.
    pub(super) fn values(&self, reference: &str) -> Option<&[String]> {
        static EMPTY: [String; 1] = [String::new()];
        if NOTHING[2..].trim_end_matches('}') == reference {
            return Some(&EMPTY);
        }
        self.used.get(reference)?.as_deref()
    }

    /// Every value the text gives `name`; None when it gives none, `Some(None)` when it isn't known.
    #[allow(clippy::option_option)]
    pub(super) fn given(&self, name: &str) -> Option<Option<&[String]>> {
        self.given.get(name).map(|v| v.as_deref())
    }

    /// The ways the shell writes out `words`, a simple command that runs a database client through another program.
    pub(super) fn written_out(&self, words: &[String]) -> Option<Vec<Vec<String>>> {
        let lexed = |t: &str| {
            super::raw_segments(&super::lex_lines(t).ok()?)
                .into_iter()
                .next()
        };
        let mut all = Vec::new();
        // The same words may stand in more than one place.
        for (_, ways) in self
            .strings
            .iter()
            .filter(|(raw, _)| lexed(raw).as_deref() == Some(words))
        {
            for w in ways.as_ref()? {
                all.push(lexed(w)?);
            }
        }
        (!all.is_empty()).then_some(all)
    }
}

struct Reader<'a> {
    around: &'a Around,
    read: &'a mut dyn FnMut(&str) -> Script,
    held: Held,
    /// Names a function sets outside itself: they may change at any call.
    in_functions: HashSet<String>,
    loop_ends: Vec<State>,
    loops: usize,
    /// Files its commands may write, by their last part: where, and which ones so far.
    written: HashMap<String, HashSet<(usize, usize)>>,
    written_so_far: HashSet<String>,
    work: Cell<usize>,
    grew: bool,
    /// Code that can't be read ran somewhere, or in a function.
    unread: bool,
    unread_function: bool,
    /// Inside how many `$(…)`.
    apart: usize,
    state: State,
    blocks: Vec<Block>,
}

impl Reader<'_> {
    /// What `name` holds before anything here sets it.
    fn before(&self, name: &str) -> Values {
        let own = contains(SHELLS_OWN, name) || name.starts_with("ZSH_");
        let set = own
            || std::env::var_os(name).is_some_and(|v| !v.is_empty())
            || self.around.held(name).is_some();
        (!set).then(|| vec![String::new()])
    }

    fn holds(&self, name: &str) -> Values {
        self.holds_in(&self.state, name)
    }

    fn holds_in(&self, state: &State, name: &str) -> Values {
        if self.unread_function {
            return None;
        }
        let anywhere = || match self.held.given.get(name) {
            Some(v) => both(v, &self.before(name)),
            None => self.before(name),
        };
        if self.in_functions.contains(name) {
            return if state.unset == Unset::Unknown {
                None
            } else {
                anywhere()
            };
        }
        match (state.held.get(name), state.unset) {
            (Some(v), _) => v.clone(),
            (None, Unset::Before) => self.before(name),
            (None, Unset::Anywhere) if !self.unread => anywhere(),
            _ => None,
        }
    }

    /// Either may have happened.
    fn either(&self, a: &State, b: &State) -> State {
        if Rc::ptr_eq(&a.held, &b.held) && a.unset == b.unset {
            return a.clone();
        }
        self.work.set(self.work.get() + a.held.len() + b.held.len());
        let names: HashSet<&String> = a.held.keys().chain(b.held.keys()).collect();
        let held = names
            .into_iter()
            .map(|n| (n.clone(), both(&self.holds_in(a, n), &self.holds_in(b, n))))
            .collect();
        State {
            held: Rc::new(held),
            unset: if a.unset > b.unset { a.unset } else { b.unset },
        }
    }

    fn or(&self, a: Option<State>, b: &State) -> State {
        a.map_or_else(|| b.clone(), |a| self.either(&a, b))
    }

    fn give(&mut self, name: &str, value: &Values) {
        self.grew |= add(&mut self.held.given, name, value);
    }

    /// `local`: the name is the function's own.
    fn set(&mut self, name: &str, value: Values, local: bool) {
        self.give(name, &value);
        if !local && self.blocks.iter().any(|b| b.function) {
            self.grew |= self.in_functions.insert(name.to_string());
        }
        self.work.set(self.work.get() + self.state.held.len());
        Rc::make_mut(&mut self.state.held).insert(name.to_string(), value);
    }

    /// Code that can't be read ran: it may have set anything.
    fn unread(&mut self) {
        self.grew |= !std::mem::replace(&mut self.unread, true);
        if self.blocks.iter().any(|b| b.function) {
            self.grew |= !std::mem::replace(&mut self.unread_function, true);
        }
        let names: Vec<String> = self.state.held.keys().cloned().collect();
        for n in names {
            self.give(&n, &None);
        }
        self.state = State {
            held: Rc::default(),
            unset: Unset::Unknown,
        };
    }

    fn open(&mut self, kind: Kind, function: bool) {
        let before = self.state.clone();
        if function {
            self.state = State {
                held: Rc::default(),
                unset: Unset::Anywhere,
            };
        }
        self.blocks.push(Block {
            kind,
            before,
            condition: None,
            left: None,
            index: 0,
            runs: false,
            has_else: false,
            function,
            skipped: None,
            list: self.state.clone(),
            had_or: false,
            piped: false,
        });
    }

    fn close(&mut self, kind: &Kind) -> Option<Block> {
        self.end_list(false);
        self.blocks.pop().filter(|b| b.kind == *kind)
    }

    fn open_loop(&mut self, runs: bool) {
        self.open(Kind::Loop, false);
        let index = self.loops;
        self.loops += 1;
        if self.loop_ends.len() <= index {
            self.loop_ends.push(self.state.clone());
        }
        self.state = self.either(&self.state, &self.loop_ends[index]);
        let state = self.state.clone();
        if let Some(b) = self.blocks.last_mut() {
            (b.index, b.runs, b.list) = (index, runs, state);
        }
    }

    /// The end of a list of commands joined by `&&`, `||` and `|`.
    fn end_list(&mut self, background: bool) {
        let Some(b) = self.blocks.last_mut() else {
            return;
        };
        let (skipped, list) = (b.skipped.take(), b.list.clone());
        b.had_or = false;
        let mut now = self.or(skipped, &self.state);
        if background {
            now = self.either(&now, &list);
        }
        self.start_list(now);
    }

    fn start_list(&mut self, state: State) {
        if let Some(b) = self.blocks.last_mut() {
            b.skipped = None;
            b.had_or = false;
            b.piped = false;
            b.list = state.clone();
        }
        self.state = state;
    }

    /// `&&`, `||` or `|`.
    fn operator(&mut self, op: &str) {
        let now = self.state.clone();
        let Some(b) = self.blocks.last_mut() else {
            return;
        };
        let skipped = b.skipped.take();
        let uncertain = op != "&&" || b.had_or || b.piped;
        b.had_or |= op == "||";
        b.piped = op == "|";
        let list = b.list.clone();
        let mut skipped = self.or(skipped, &now);
        if op == "|" {
            skipped = self.either(&skipped, &list);
        }
        if uncertain {
            self.state = skipped.clone();
        }
        if let Some(b) = self.blocks.last_mut() {
            b.skipped = Some(skipped);
        }
    }

    fn text(&mut self, text: &str, nest: usize) -> Option<()> {
        if nest > MAX_NEST {
            return None;
        }
        let depth = self.blocks.len();
        self.open(Kind::Text, false);
        let mut s = Scan::of(text);
        // Whether the next block is a function's body, and whether an operator stands before the next command.
        let mut header = false;
        let mut joined = false;
        while s.i < s.c.len() {
            let from = s.i;
            let words = self.command(&mut s, nest, &mut header)?;
            joined &= words == 0;
            self.separators(&mut s, words, &mut header, &mut joined)?;
            if s.i == from {
                return None;
            }
        }
        let end = self.close(&Kind::Text)?;
        self.state = self.or(end.left, &self.state);
        (self.blocks.len() == depth).then_some(())
    }

    fn separators(
        &mut self,
        s: &mut Scan,
        words: usize,
        header: &mut bool,
        joined: &mut bool,
    ) -> Option<()> {
        let mut words = words;
        while let Some(c) = s.at(0) {
            let next = s.at(1);
            match c {
                '\n' => {
                    let from = s.i;
                    s.newline();
                    // Heredoc bodies, filled in where their command stands.
                    self.uses(&s.text(from));
                    if !*joined {
                        self.end_list(false);
                    }
                }
                ';' if matches!(next, Some(';' | '&' | '|')) => {
                    s.i += if s.at(2) == Some('&') { 3 } else { 2 };
                    self.end_list(false);
                    let falls = next != Some(';') || s.c[s.i - 1] == '&';
                    let now = self.state.clone();
                    let b = self.blocks.last_mut().filter(|b| b.kind == Kind::Case)?;
                    let (left, before) = (b.left.take(), b.before.clone());
                    let left = self.or(left, &now);
                    let start = if falls {
                        self.either(&before, &left)
                    } else {
                        before
                    };
                    if let Some(b) = self.blocks.last_mut() {
                        b.left = Some(left);
                    }
                    self.start_list(start);
                }
                ';' => {
                    s.i += 1;
                    self.end_list(false);
                }
                '&' if next == Some('>') => break,
                '&' if next == Some('&') => {
                    s.i += 2;
                    self.operator("&&");
                    *joined = true;
                }
                '&' => {
                    s.i += 1;
                    self.end_list(true);
                }
                '|' => {
                    s.i += if matches!(next, Some('|' | '&')) {
                        2
                    } else {
                        1
                    };
                    self.operator(if next == Some('|') { "||" } else { "|" });
                    *joined = true;
                }
                '(' if self.sum(s) => {}
                '(' => {
                    s.i += 1;
                    if words == 1 && s.at(0) == Some(')') {
                        s.i += 1;
                        *header = true;
                    } else {
                        self.open(Kind::Paren, std::mem::take(header));
                        *joined = false;
                    }
                }
                ')' => {
                    s.i += 1;
                    let b = self.blocks.last()?;
                    if b.kind == Kind::Case {
                        let start = b.before.clone();
                        self.start_list(start);
                    } else {
                        // What a subshell sets stays there.
                        self.state = self.close(&Kind::Paren)?.before;
                    }
                    *joined = false;
                }
                c if c == ' ' || c == '\t' => s.i += 1,
                _ if s.comment() => {}
                _ => break,
            }
            if c != ' ' && c != '\t' {
                words = 0;
            }
        }
        Some(())
    }

    /// Reads the next simple command with the keywords before it; how many words it has.
    fn command(&mut self, s: &mut Scan, nest: usize, header: &mut bool) -> Option<usize> {
        self.work.set(self.work.get() + 10);
        if self.work.get() > MAX_WORK || super::past_deadline() {
            return None;
        }
        let start = s.i;
        let mut words: Vec<String> = Vec::new();
        let mut assigned: Vec<String> = Vec::new();
        // After `}`, `done` and the like only redirects may stand.
        let mut closed = false;
        let mut count = 0;
        loop {
            s.blanks();
            let from = s.i;
            if s.arithmetic() {
                self.arithmetic(&s.text(from));
                count += 1;
                continue;
            }
            if s.ends() {
                break;
            }
            if s.redirect()? {
                let raw = s.text(from);
                if let Some(name) = raw.strip_prefix('{') {
                    // `{fd}>file` sets `fd`.
                    let name: String = name.chars().take_while(|c| *c != '}').collect();
                    self.set(&name, None, false);
                }
                if let Some((_, target)) = raw.rsplit_once('>') {
                    self.writes(target.trim_start_matches(['|', '!', '&', ' ']), start, nest);
                }
                self.within(&raw, nest)?;
                continue;
            }
            s.word(false, 0)?;
            let raw = s.text(from);
            if raw.is_empty() {
                return None;
            }
            count += 1;
            if closed {
                return None;
            }
            if words.is_empty() && assigned.is_empty() {
                if raw == "[[" {
                    s.test(from)?;
                    self.within(&s.text(from), nest)?;
                    continue;
                }
                // `f(){`: the word holds the block's start too.
                let glued = raw.ends_with("(){") && !raw.contains('=');
                if glued {
                    self.open(Kind::Brace, true);
                    continue;
                }
                if raw == "function" || raw.ends_with("()") && !raw.contains('=') {
                    if raw == "function" {
                        s.blanks();
                        s.word(false, 0)?;
                    }
                    *header = true;
                    continue;
                }
                if let Some(ends) = self.keyword(&raw, s, nest, header)? {
                    closed = ends;
                    if raw == "for" || raw == "select" || raw == "case" {
                        break;
                    }
                    continue;
                }
                // A function's body that is no block.
                if *header {
                    return None;
                }
            }
            self.within(&raw, nest)?;
            if words.is_empty() && is_assignment(&raw) {
                assigned.push(raw);
            } else {
                words.push(raw);
            }
        }
        if words.is_empty() {
            for a in assigned {
                self.assign(&a, false);
            }
        } else {
            for a in &assigned {
                if let Some((name, _, value)) = parts(a) {
                    let value = self.worth(value);
                    self.give(name, &value);
                }
            }
            self.server(&words, &assigned);
            if !contains(READERS, pyfs::basename(&unquoted(&words[0]))) {
                for w in &words[1..] {
                    self.writes(w, start, nest);
                }
            }
            let raw = s.text(start);
            if raw.contains('$') && (raw.contains("mysql") || raw.contains("mariadb")) {
                let ways = self.ways(&raw);
                self.held.strings.push((raw, ways));
            }
            self.run(&words, nest)?;
        }
        Some(count)
    }

    /// A keyword where a command may start; `Some(true)`: it ends a block.
    #[allow(clippy::option_option)]
    fn keyword(
        &mut self,
        raw: &str,
        s: &mut Scan,
        nest: usize,
        header: &mut bool,
    ) -> Option<Option<bool>> {
        match raw {
            "!" | "time" | "noglob" | "nocorrect" => {}
            "{" => self.open(Kind::Brace, std::mem::take(header)),
            "}" => {
                let b = self.close(&Kind::Brace)?;
                if b.function {
                    self.state = b.before;
                }
                return Some(Some(true));
            }
            "if" => self.open(Kind::If, false),
            "then" => {
                let now = self.state.clone();
                let b = self.blocks.last_mut().filter(|b| b.kind == Kind::If)?;
                b.condition = Some(now.clone());
                self.start_list(now);
            }
            "elif" | "else" => {
                self.end_list(false);
                let now = self.state.clone();
                let b = self.blocks.last_mut().filter(|b| b.kind == Kind::If)?;
                b.has_else |= raw == "else";
                let (left, condition) = (b.left.take(), b.condition.clone()?);
                let left = self.or(left, &now);
                self.blocks.last_mut()?.left = Some(left);
                self.start_list(condition);
            }
            "fi" => {
                let b = self.close(&Kind::If)?;
                let mut now = self.or(b.left, &self.state);
                if !b.has_else {
                    now = self.either(&now, &b.condition?);
                }
                self.state = now;
                return Some(Some(true));
            }
            "while" | "until" => self.open_loop(false),
            "for" | "select" => self.each(raw, s, nest)?,
            "do" => {
                let now = self.state.clone();
                let b = self.blocks.last_mut().filter(|b| b.kind == Kind::Loop)?;
                b.condition = Some(now.clone());
                self.start_list(now);
            }
            "done" => {
                let b = self.close(&Kind::Loop)?;
                let end = self.or(b.left, &self.state);
                let ends = self.either(&self.loop_ends[b.index], &end);
                self.grew |= !same(&ends, &self.loop_ends[b.index]);
                self.loop_ends[b.index] = ends;
                self.state = if b.runs {
                    end
                } else {
                    self.either(&end, &b.condition?)
                };
                return Some(Some(true));
            }
            "case" => {
                while !s.ends() {
                    let from = s.i;
                    if !s.redirect()? {
                        s.word(false, 0)?;
                    }
                    self.within(&s.text(from), nest)?;
                    s.blanks();
                    if s.i == from {
                        return None;
                    }
                }
                self.open(Kind::Case, false);
            }
            "esac" => {
                let b = self.close(&Kind::Case)?;
                let now = self.or(b.left, &self.state);
                self.state = self.either(&now, &b.before);
                return Some(Some(true));
            }
            _ => return Some(None),
        }
        Some(Some(false))
    }

    /// `for NAME in WORDS` and `for ((…))`.
    fn each(&mut self, verb: &str, s: &mut Scan, nest: usize) -> Option<()> {
        s.blanks();
        let from = s.i;
        if s.arithmetic() {
            let text = s.text(from);
            self.arithmetic(&text);
            self.open_loop(false);
            self.arithmetic(&text);
            return Some(());
        }
        let mut words = Vec::new();
        while !s.ends() {
            let from = s.i;
            s.word(false, 0)?;
            if s.i == from {
                return None;
            }
            let raw = s.text(from);
            self.within(&raw, nest)?;
            words.push(raw);
            s.blanks();
        }
        let (name, rest) = words.split_first()?;
        if !is_name(name) {
            return None;
        }
        let mut values: Values = None;
        let mut runs = false;
        if let Some(list) = rest
            .strip_prefix(&["in".to_string()])
            .filter(|_| verb == "for")
        {
            let mut all = Some(Vec::new());
            for w in list {
                let each = self.words(w);
                runs |= !w.contains('$') && each.is_some();
                all = both(&all, &each);
            }
            values = all;
        }
        self.open_loop(runs);
        self.set(name, values, false);
        Some(())
    }

    /// Every word a word of a `for` list may turn into.
    fn words(&self, raw: &str) -> Values {
        let quoted = raw.starts_with(['"', '\'']);
        if !quoted && raw.contains(['*', '?', '[', '~']) && !raw.contains("${")
            || !quoted && brace_list(raw)
        {
            return None;
        }
        let all = self.worth(raw)?;
        if raw.contains(['"', '\'']) || !raw.contains('$') {
            return Some(all);
        }
        // bash splits it at blanks, zsh doesn't; a name with a blank in it is no database.
        (!self.held.given.contains_key("IFS")).then(|| {
            all.iter()
                .flat_map(|v| v.split_whitespace().map(str::to_string))
                .collect()
        })
    }

    /// Every value of a word as written, quotes taken off.
    fn worth(&self, raw: &str) -> Values {
        let pieces = pieces(raw)?;
        let mut all = vec![String::new()];
        for p in pieces {
            let values = match p {
                Piece::Text(t) => vec![t],
                Piece::Reference(r) => self.reference(&r)?,
                Piece::Code(_) => return None,
            };
            if all.len() * values.len() > MAX_VALUES {
                return None;
            }
            all = all
                .iter()
                .flat_map(|a| values.iter().map(move |v| format!("{a}{v}")))
                .collect();
        }
        all.dedup();
        all.iter().all(|v| v.len() <= MAX_LENGTH).then_some(all)
    }

    /// Every value of `NAME` or `NAME##*:`.
    fn reference(&self, inner: &str) -> Values {
        let end = inner
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(inner.len());
        let (name, rest) = inner.split_at(end);
        let all = if is_name(name) {
            self.holds(name)?
        } else {
            self.state.held.get(name)?.clone()?
        };
        if rest.is_empty() {
            return Some(all);
        }
        if rest.starts_with(":?") || rest.starts_with('?') {
            // Empty, it ends the command.
            return Some(all.into_iter().filter(|v| !v.is_empty()).collect());
        }
        let default = [":-", "-", ":=", "="]
            .iter()
            .find_map(|o| rest.strip_prefix(o));
        let mut out = Vec::new();
        for v in all {
            let v = match default {
                // Unset or empty isn't told apart, so both ways count.
                Some(d) if v.is_empty() => {
                    if !rest.starts_with(':') {
                        out.push(String::new());
                    }
                    d.chars().all(plain).then(|| d.to_string())?
                }
                Some(_) => v,
                None => trimmed(&v, rest)?,
            };
            if !out.contains(&v) {
                out.push(v);
            }
        }
        Some(out)
    }

    /// Notes what each reference in `raw` holds here, in single quotes too: a string may be read again inside.
    fn uses(&mut self, raw: &str) {
        if self.apart > 0 {
            return;
        }
        for c in REFERENCE.captures_iter(raw) {
            let Some(r) = c.get(1).or_else(|| c.get(2)) else {
                continue;
            };
            let value = self.reference(r.as_str());
            self.grew |= add(&mut self.held.used, r.as_str(), &value);
            // The name alone, for a command that is read again with its values in front.
            let name: String = r
                .as_str()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let value = self.holds(&name);
            self.grew |= add(&mut self.held.used, &name, &value);
        }
    }

    /// The references in a word, and the commands in its `$(…)`, which run in a shell of their own.
    fn within(&mut self, raw: &str, nest: usize) -> Option<()> {
        if !raw.contains(['$', '`', '(']) {
            return Some(());
        }
        for c in DEFAULT_SET.captures_iter(raw) {
            self.set(&c[1], None, false);
        }
        self.uses(raw);
        // Two words in a redirect: read past the operator.
        let word = raw.trim_start_matches(|c: char| c.is_ascii_digit() || "<>&|- \t".contains(c));
        let word = if raw.starts_with("<(") || raw.starts_with(">(") {
            raw
        } else {
            word
        };
        let Some(pieces) = pieces(word) else {
            return Some(());
        };
        for p in pieces {
            let Piece::Code(code) = p else { continue };
            if code.starts_with("$((") {
                self.arithmetic(&code);
                continue;
            }
            let body = match code.strip_prefix('`') {
                Some(b) => b.trim_end_matches('`').replace("\\`", "`"),
                None => match code.split_once('(') {
                    Some((_, b)) => b.strip_suffix(')').unwrap_or(b).to_string(),
                    None => continue,
                },
            };
            // The rules read it as a command of its own, so what its names hold isn't what they hold out here.
            let state = self.state.clone();
            self.apart += 1;
            let blocks = std::mem::take(&mut self.blocks);
            let read = self.text(&body, nest + 1);
            self.blocks = blocks;
            self.apart -= 1;
            self.state = state;
            read?;
        }
        Some(())
    }

    /// `((…))` as a command.
    fn sum(&mut self, s: &mut Scan) -> bool {
        let from = s.i;
        let is = s.arithmetic();
        if is {
            self.arithmetic(&s.text(from));
        }
        is
    }

    fn arithmetic(&mut self, text: &str) {
        for c in ARITHMETIC_SET.captures_iter(text) {
            self.set(&c[1], None, false);
        }
    }

    fn assign(&mut self, raw: &str, local: bool) {
        let Some((name, adds, value)) = parts(raw) else {
            return;
        };
        let array = raw[name.len()..].starts_with('[') || value.starts_with('(');
        let mut new = if array { None } else { self.worth(value) };
        if adds {
            new = match (self.holds(name), new) {
                (Some(old), Some(new)) if old.len() * new.len() <= MAX_VALUES => Some(
                    old.iter()
                        .flat_map(|o| new.iter().map(move |n| format!("{o}{n}")))
                        .collect(),
                ),
                _ => None,
            };
        }
        self.set(name, new, local);
    }

    /// `export ${p}_HOST=a`: any of the names it may build.
    fn built(&mut self, raw: &str, local: bool) {
        let (left, value) = raw.split_once('=').unwrap_or((raw, ""));
        let names = self
            .worth(left)
            .filter(|all| all.iter().all(|n| is_name(n)));
        let Some(names) = names.filter(|_| raw.contains('=')) else {
            return self.unread();
        };
        let value = self.worth(value);
        for n in names {
            let either = both(&self.holds(&n), &value);
            self.set(&n, either, local);
        }
    }

    /// A command held in a variable: it may be `read` or `export`.
    fn unknown_command(&mut self, verb: &str, args: &[String]) {
        let all = self.worth(verb);
        let sets = |v: &String| {
            let first = v.split_whitespace().next().unwrap_or("");
            contains(SETTERS, first)
                || contains(DECLARE, first)
                || matches!(
                    first,
                    "eval" | "source" | "." | "unset" | "printf" | "print"
                )
        };
        if all.as_ref().is_some_and(|all| all.iter().any(sets)) {
            return self.unread();
        }
        if all.is_none() {
            for a in args {
                let a = unquoted(a);
                let name = a.split('=').next().unwrap_or("");
                if is_name(name) && self.holds(name) != Some(vec![String::new()]) {
                    self.set(name, None, false);
                }
            }
        }
    }

    /// Notes that the command at `at` may write `file`.
    fn writes(&mut self, file: &str, at: usize, nest: usize) {
        let file = unquoted(file);
        if file.is_empty() || file.starts_with('-') || file.len() > MAX_LENGTH {
            return;
        }
        let name = pyfs::basename(&file).to_string();
        self.written_so_far.insert(name.clone());
        self.grew |= self.written.entry(name).or_default().insert((nest, at));
    }

    /// A sourced file's text: what the command writes to it, else what is there. Written more than once, or later than
    /// it is read, it isn't known.
    fn file(&mut self, file: &str) -> Option<String> {
        let name = pyfs::basename(file);
        match self.written.get(name).map_or(0, HashSet::len) {
            0 => {}
            1 if self.written_so_far.contains(name) => return context::written(file),
            _ => return None,
        }
        match (self.read)(file) {
            Script::Text(t, _) => Some(t),
            _ => None,
        }
    }

    /// The server mysql takes from its environment.
    fn server(&mut self, words: &[String], assigned: &[String]) {
        if !words.iter().any(|w| is_client(w)) {
            return;
        }
        for name in ["MYSQL_HOST", "MYSQL_TCP_PORT"] {
            let own = assigned
                .iter()
                .rev()
                .filter_map(|a| parts(a))
                .find(|p| p.0 == name);
            let value = match own {
                Some((_, _, v)) => self.worth(v),
                None => self.holds(name),
            };
            self.grew |= add(&mut self.held.used, name, &value);
        }
    }

    /// What a simple command sets by running.
    fn run(&mut self, words: &[String], nest: usize) -> Option<()> {
        let mut words = words;
        while let Some(("command" | "builtin", rest)) =
            words.split_first().map(|(w, r)| (w.as_str(), r))
        {
            words = rest;
        }
        let Some((verb, args)) = words.split_first() else {
            return Some(());
        };
        let dynamic = |a: &String| a.contains(['$', '`']);
        if dynamic(verb) {
            self.unknown_command(verb, args);
            return Some(());
        }
        let verb = unquoted(verb);
        match verb.as_str() {
            v if contains(DECLARE, v) => {
                // `-n` names another variable; `-i`, `-l`, `-u`, `-L` and the like change the value.
                let changes = args
                    .iter()
                    .take_while(|a| a.starts_with(['-', '+']))
                    .any(|a| a[1..].contains(|c: char| !"xgrfp-".contains(c)));
                let local = v != "export" && v != "readonly";
                let refers = |a: &String| a.starts_with('-') && a.contains('n');
                if args.iter().take_while(|a| a.starts_with('-')).any(refers) {
                    // Another name for a variable: setting either sets both.
                    self.grew |= !std::mem::replace(&mut self.unread_function, true);
                }
                for a in args.iter().filter(|a| !a.starts_with(['-', '+'])) {
                    match parts(a) {
                        Some((name, ..)) if changes => self.set(name, None, local),
                        Some(_) => self.assign(a, local),
                        None if dynamic(a) => self.built(a, local),
                        None if local && is_name(a) => self.set(a, None, true),
                        None => {}
                    }
                }
            }
            v if contains(SETTERS, v) => {
                for a in args {
                    if dynamic(a) && v != "let" {
                        self.unread();
                    }
                    let a = unquoted(a);
                    let end = a
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .unwrap_or(a.len());
                    if is_name(&a[..end]) {
                        self.set(&a[..end], None, false);
                    }
                }
            }
            "print" | "printf" => {
                if let Some(k) = args.iter().position(|a| a.starts_with("-v")) {
                    let name = match args[k].as_str() {
                        "-v" => args.get(k + 1).cloned().unwrap_or_default(),
                        glued => glued[2..].to_string(),
                    };
                    match unquoted(&name) {
                        n if is_name(&n) => self.set(&n, None, false),
                        _ => self.unread(),
                    }
                }
            }
            "unset" if !args.iter().any(|a| a == "-f") => {
                for a in args.iter().filter(|a| !a.starts_with('-')) {
                    match unquoted(a) {
                        n if is_name(&n) => self.set(&n, Some(vec![String::new()]), false),
                        _ => self.unread(),
                    }
                }
            }
            "set" if args.iter().any(|a| a == "-A" || a == "+A") => self.unread(),
            // The arguments of a sourced file move.
            "set" | "shift" => Rc::make_mut(&mut self.state.held)
                .retain(|n, _| !n.starts_with(|c: char| c.is_ascii_digit())),
            "trap" => {
                let code = args.first().map(|a| unquoted(a)).unwrap_or_default();
                if code.contains(['=', '$', '`']) && TRAP_SETS.is_match(&code) {
                    self.unread();
                }
            }
            "source" | "." => self.source(args, nest),
            "eval" => {
                if args.iter().any(dynamic) {
                    self.unread();
                } else {
                    let code: Vec<String> = args.iter().map(|a| unquoted(a)).collect();
                    let depth = self.blocks.len();
                    if self.text(&code.join(" "), nest + 1).is_none() {
                        self.blocks.truncate(depth);
                        self.unread();
                    }
                }
            }
            "break" | "continue" | "return" => {
                let now = self.state.clone();
                let leaves = |b: &&mut Block| match verb.as_str() {
                    "return" => b.kind == Kind::Text,
                    _ => b.kind == Kind::Loop,
                };
                let mut lefts = Vec::new();
                for (k, b) in self.blocks.iter_mut().enumerate() {
                    if leaves(&&mut *b) {
                        lefts.push((k, b.left.take()));
                    }
                }
                for (k, left) in lefts {
                    let left = self.or(left, &now);
                    self.blocks[k].left = Some(left);
                }
            }
            _ => {}
        }
        Some(())
    }

    fn source(&mut self, args: &[String], nest: usize) {
        let file = args.first().and_then(|f| match f.contains(['$', '~']) {
            true if f.starts_with(['~', '$']) && !f.contains(['`', '(']) => {
                let plain = self.worth(f).filter(|v| v.len() == 1 && !v[0].is_empty());
                Some(plain.map_or_else(|| unquoted(f), |v| v[0].clone()))
            }
            true => self.worth(f).filter(|v| v.len() == 1).map(|v| v[0].clone()),
            false => Some(unquoted(f)),
        });
        let Some(text) = file.and_then(|f| self.file(&f)) else {
            return self.unread();
        };
        // `. f a b`: its `$1` and `$2`.
        let given: Vec<(String, Values)> = args
            .iter()
            .enumerate()
            .skip(1)
            .map(|(k, a)| (k.to_string(), self.worth(a)))
            .collect();
        let before = self.state.clone();
        Rc::make_mut(&mut self.state.held).extend(given.iter().cloned());
        let depth = self.blocks.len();
        if self.text(&text, nest + 1).is_none() {
            self.blocks.truncate(depth);
            self.unread();
        }
        let held = Rc::make_mut(&mut self.state.held);
        for (k, _) in given {
            match before.held.get(&k) {
                Some(v) => held.insert(k, v.clone()),
                None => held.remove(&k),
            };
        }
    }

    /// The ways a simple command's words are written out, each name with one value all along. A name that isn't known
    /// stays, renamed when the string sets one of its own by that name.
    fn ways(&self, raw: &str) -> Option<Vec<String>> {
        let mut ways = vec![(HashMap::<String, String>::new(), String::new())];
        let mut s = Scan::of(raw);
        let mut double = false;
        while let Some(c) = s.at(0) {
            let from = s.i;
            if c == '"' {
                double = !double;
                s.i += 1;
            } else if double || c == '$' {
                s.expansion_or_char(0)?;
                if c == '$' && s.i == from + 1 {
                    while s
                        .at(0)
                        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                    {
                        s.i += 1;
                    }
                }
            } else {
                s.unit(0)?;
            }
            let piece = s.text(from);
            let reference = REFERENCE
                .captures(&piece)
                .filter(|m| m[0] == piece)
                .and_then(|m| Some(m.get(1).or_else(|| m.get(2))?.as_str().to_string()));
            let Some(r) = reference else {
                ways.iter_mut().for_each(|w| w.1.push_str(&piece));
                continue;
            };
            let known = self
                .reference(&r)
                .filter(|all| all.iter().all(|v| v.chars().all(plain)));
            let Some(all) = known else {
                let name = r
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .next()?;
                let sets = re(&format!(
                    r"\b(?:{name}\+?=|(?:for|read)\b[^;\n]*\b{name}\b)"
                ));
                let stays = match sets.is_match(raw) {
                    true => "${cg_outer}".to_string(),
                    false => piece,
                };
                ways.iter_mut().for_each(|w| w.1.push_str(&stays));
                continue;
            };
            let mut next = Vec::new();
            for (chosen, text) in ways {
                let values = match chosen.get(&r) {
                    Some(v) => vec![v.clone()],
                    None => all.clone(),
                };
                for v in values {
                    let mut chosen = chosen.clone();
                    chosen.insert(r.clone(), v.clone());
                    // Set only sometimes: a name that is empty when it isn't.
                    let shown = if v.is_empty() && all.len() > 1 {
                        NOTHING
                    } else {
                        &v
                    };
                    next.push((chosen, format!("{text}{shown}")));
                }
            }
            if next.len() > MAX_WRITTEN {
                return None;
            }
            ways = next;
        }
        Some(ways.into_iter().map(|w| w.1).collect())
    }
}

fn is_client(word: &str) -> bool {
    matches!(
        pyfs::basename(word),
        "mysql" | "mariadb" | "mysqladmin" | "local-mysql"
    )
}

/// Whether a simple command names a MySQL client after its first word, or in a string.
pub(super) fn runs_client(words: &[String]) -> bool {
    words
        .iter()
        .skip(1)
        .any(|w| is_client(w) || w.contains(' ') && (w.contains("mysql") || w.contains("mariadb")))
}

/// Commands that leave the files they name as they are.
const READERS: &[&str] = &[
    ".", "source", "[", "bash", "cat", "cd", "chmod", "diff", "docker", "echo", "grep", "head",
    "jq", "ls", "mkdir", "mysql", "php", "printf", "rg", "sh", "sleep", "tail", "test", "wc",
    "zsh",
];

static TRAP_SETS: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:^|[;&\s])(?:[A-Za-z_]\w*\+?=|read\b|eval\b|source\b|\.\s)"));

fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_-./:@%+,".contains(c)
}

fn same(a: &State, b: &State) -> bool {
    let sorted = |v: &Values| {
        v.clone().map(|mut v| {
            v.sort();
            v
        })
    };
    a.unset == b.unset
        && a.held.len() == b.held.len()
        && a.held
            .iter()
            .all(|(n, v)| b.held.get(n).is_some_and(|w| sorted(v) == sorted(w)))
}

/// `{a,b}` or `{1..3}` outside a `${…}`.
fn brace_list(raw: &str) -> bool {
    raw.replace("${", "").split('{').skip(1).any(|r| {
        let inner = r.split('}').next().unwrap_or("");
        inner.contains(',') || inner.contains("..")
    })
}

/// `NAME=value`, `NAME+=value`, `NAME[i]=value`: the name, whether it adds, and the value as written.
fn parts(raw: &str) -> Option<(&str, bool, &str)> {
    let (left, value) = raw.split_once('=')?;
    let adds = left.ends_with('+');
    let left = left.strip_suffix('+').unwrap_or(left);
    let name = left.split_once('[').map_or(left, |(n, _)| n);
    is_name(name).then_some((name, adds, value))
}

fn is_assignment(raw: &str) -> bool {
    parts(raw).is_some()
}

enum Piece {
    Text(String),
    /// `NAME` or `NAME##*:`.
    Reference(String),
    /// `$(…)`, `$((…))`, backticks, `<(…)`, or an expansion that isn't followed.
    Code(String),
}

/// A word in pieces, quotes taken off.
fn pieces(raw: &str) -> Option<Vec<Piece>> {
    let mut s = Scan::of(raw);
    let mut out = Vec::new();
    let mut double = false;
    while let Some(c) = s.at(0) {
        let from = s.i;
        match (c, s.at(1)) {
            ('"', _) => {
                double = !double;
                s.i += 1;
            }
            ('\'', _) if !double => {
                s.unit(0)?;
                let t = s.text(from);
                out.push(Piece::Text(t[1..t.len() - 1].to_string()));
            }
            ('\\', Some(n)) => {
                s.i += 2;
                let kept = double && !"$`\"\\\n".contains(n);
                out.push(Piece::Text(if kept {
                    format!("\\{n}")
                } else {
                    n.to_string()
                }));
            }
            ('<' | '>', Some('(')) if !double => {
                s.i += 1;
                s.parens(0)?;
                out.push(Piece::Code(s.text(from)));
            }
            ('$', Some('\'')) if !double => {
                s.unit(0)?;
                out.push(Piece::Code(String::new()));
            }
            ('$', Some(n)) if n.is_ascii_alphabetic() || n == '_' => {
                s.i += 1;
                while s
                    .at(0)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    s.i += 1;
                }
                // zsh reads an index after it.
                if s.at(0) == Some('[') {
                    out.push(Piece::Code(String::new()));
                } else {
                    out.push(Piece::Reference(s.text(from + 1)));
                }
            }
            ('$', Some('{')) => {
                s.expansion_or_char(0)?;
                let t = s.text(from);
                out.push(match REFERENCE.captures(&t).filter(|m| m[0] == t) {
                    Some(m) => Piece::Reference(m[2].to_string()),
                    None => Piece::Code(t),
                });
            }
            ('`', _) | ('$', Some('(')) => {
                s.expansion_or_char(0)?;
                out.push(Piece::Code(s.text(from)));
            }
            ('$', Some(n)) if n.is_ascii_digit() => {
                s.i += 2;
                out.push(Piece::Reference(n.to_string()));
            }
            // `$@`, `$?`.
            ('$', Some(n)) if !n.is_whitespace() && n != '"' => {
                s.i += 2;
                out.push(Piece::Code(String::new()));
            }
            _ => {
                s.i += 1;
                out.push(Piece::Text(c.to_string()));
            }
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `$d` holds where `text` uses it, `?` when that isn't known.
    fn d(text: &str) -> String {
        let mut read = |f: &str| match f {
            "prod.sh" => Script::Text("d=prod".into(), f.into()),
            "first.sh" => Script::Text("d=\"$1\"_x".into(), f.into()),
            "shift.sh" => Script::Text("shift; d=$1".into(), f.into()),
            "other.sh" => Script::Text("x=1; go() { y=2; }; go".into(), f.into()),
            _ => Script::Skip,
        };
        let held = Held::of(text, &mut read);
        held.values("d").map_or("?".into(), |v| {
            let mut v = v.to_vec();
            v.sort();
            v.join(",")
        })
    }

    #[test]
    fn values_follow_the_order_of_the_command() {
        for (text, want) in [
            ("d=a; b $d", "a"),
            ("b $d; d=a", ""),
            ("d=a; b $d; d=c; b $d", "a,c"),
            ("d=a; d=c; b $d", "c"),
            ("d=a; d+=c; b $d", "ac"),
            ("e=a; d=$e; e=c; b $d", "a"),
            ("d=a c; b $d", ""),
            ("export d=a; b $d", "a"),
            ("typeset -i d=a; b $d", "?"),
            ("d=(a c); b $d", "?"),
            ("d=$(a); b $d", "?"),
            ("d=$1; b $d", "?"),
            ("d='$e'; b $d", "$e"),
            ("d=a; unset d; b $d", ""),
            ("d=a; read d; b $d", "?"),
            ("d=a; read e; b $d", "a"),
            ("d=a; ((d=2)); b $d", "?"),
            ("d=a; : $((d+=1)); b $d", "?"),
            ("d=a; b ${d:=c}", "?"),
            ("d=a; b {d}>f; b $d", "?"),
            ("d=a; typeset -n r=d; r=c; b $d", "?"),
            ("r=read; d=a; $r d; b $d", "?"),
            ("r=ls; d=a; $r d; b $d", "a"),
            ("d=a; $r e; b $d", "a"),
        ] {
            assert_eq!(d(text), want, "{text}");
        }
    }

    #[test]
    fn what_may_not_run_counts_both_ways() {
        for (text, want) in [
            ("a && d=a; b $d", ",a"),
            ("a && d=a && b $d", "a"),
            ("a && d=a || b $d", ",a"),
            ("a || d=a && b $d", ",a"),
            ("d=a | c; b $d", ",a"),
            ("d=a & b $d", ",a"),
            ("(d=a; b); b $d", ""),
            ("d=a; (d=c); b $d", "a"),
            ("d=a; e=$(d=c); b $d", "a"),
            ("if x; then d=a; fi; b $d", ",a"),
            (
                "if x; then d=a; elif y; then d=c; else d=e; fi; b $d",
                "a,c,e",
            ),
            ("if x; then d=a; b $d; fi", "a"),
            ("case $x in a) d=a;; c|e) d=c;; esac; b $d", ",a,c"),
            ("case $x in a) d=a; b $d;; esac", "a"),
            ("{ d=a; }; b $d", "a"),
            ("d=a; [[ x && y ]] && b $d", "a"),
        ] {
            assert_eq!(d(text), want, "{text}");
        }
    }

    #[test]
    fn a_loop_feeds_its_start() {
        for (text, want) in [
            ("for d in a c; do b $d; done", "a,c"),
            ("for d in a c; do :; done; b $d", "a,c"),
            ("for d in a \"\"; do b $d; done", ",a"),
            ("for d; do b $d; done", "?"),
            ("for d in *; do b $d; done", "?"),
            ("for d in {a,c}; do b $d; done", "?"),
            ("d=a; for i in 1 2; do b $d; d=c; done", "a,c"),
            (
                "d=a; while x; do b $d; for j in 1; do d=c; done; done",
                "a,c",
            ),
            ("d=a; while x; do e=$d; d=c; done; b $d", "a,c"),
            ("for p in x:a y:c; do d=${p#*:}; b $d; done", "a,c"),
            ("d=a; while x; do d=c; y && break; d=a; done; b $d", "a,c"),
            ("d=a; while read -r d; do b $d; done", "?"),
            ("for ((d=1; d<3; d++)); do b $d; done", "?"),
        ] {
            assert_eq!(d(text), want, "{text}");
        }
    }

    #[test]
    fn functions_files_and_eval_are_followed() {
        for (text, want) in [
            ("d=a; . other.sh; b $d", "a"),
            ("d=a; . prod.sh; b $d", "prod"),
            ("d=a; . gone.sh; b $d", "?"),
            (". gone.sh; d=a; b $d", "a"),
            ("d=a; x && . prod.sh; b $d", "a,prod"),
            (". first.sh a; b $d", "a_x"),
            ("for p in a c; do . first.sh $p; b $d; done", "a_x,c_x"),
            (". first.sh; b $d", "?"),
            (". shift.sh a c; b $d", "?"),
            ("d=a; . first.sh; b $d", "?"),
            ("d=$1; . other.sh a; b $d", "?"),
            ("d=a; for p in x y; do export ${p}_z=1; done; b $d", "a"),
            ("d=a; for p in c d; do export ${p}=1; done; b $d", "1,a"),
            ("d=a; export ${p}=1; b $d", "?"),
            ("d=a; export $(e); b $d", "?"),
            ("d=a; eval d=c; b $d", "c"),
            ("d=a; eval \"$x\"; b $d", "?"),
            ("f() { d=c; }; d=a; f; b $d", ",a,c"),
            ("f() { local d=c; }; d=a; f; b $d", "a"),
            ("f() { b $d; }; d=a; f", ",a"),
            ("function f { read d; }; d=a; f; b $d", "?"),
            ("trap 'd=c' EXIT; d=a; b $d", "a"),
            ("d=a; trap 'd=c' DEBUG; b $d", "?"),
            ("d=a; b $d; case", "?"),
            ("d=a; b $d; fi", "?"),
        ] {
            assert_eq!(d(text), want, "{text}");
        }
    }

    #[test]
    fn any_text_can_be_read() {
        const PARTS: &[&str] = &[
            "for",
            "d",
            "in",
            "do",
            "done",
            "if",
            "then",
            "else",
            "fi",
            "case",
            "esac",
            "while",
            "{",
            "}",
            "(",
            ")",
            "f()",
            ";;",
            ";",
            "&&",
            "||",
            "|",
            "&",
            "\n",
            "\"",
            "'",
            "`",
            "$(",
            "${",
            "$d",
            "d=a",
            "d=$d$d",
            "<<E",
            "E",
            "[[",
            "]]",
            "((",
            "))",
            "eval",
            ". prod.sh",
            "<(",
            "#",
            "\\",
            "read d",
            "break",
            "é",
        ];
        let mut seed = 7u64;
        for _ in 0..20_000 {
            let mut text = String::new();
            for _ in 0..12 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                text.push_str(PARTS[(seed >> 33) as usize % PARTS.len()]);
                text.push_str(if seed >> 40 & 3 == 0 { "" } else { " " });
            }
            let started = std::time::Instant::now();
            d(&text);
            assert!(started.elapsed().as_secs() < 2, "{text}");
        }
    }
}
