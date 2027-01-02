//! GitHub writes that run without a prompt, from the `[[github]]` entries of `environments.local.toml`: branch pushes,
//! PR edits, reviews, closes and merges, issues, CI reruns and cancels, and named workflows, per owner or repository
//! (docs/adr/0014-github-writes-by-owner.md).
//!
//! A command often does more than the write, so it isn't approved whole. Each write is read strictly and proved against
//! the configuration, then taken out of the command. The caller judges what is left as if the write weren't there, and
//! a write this can't prove stays in that text and prompts as before.

use super::command::{Found, R, git_program, real_dir, slug};
use super::map::Map;
use crate::shell_cd::{self, Here};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// What an entry can allow, as `parse` reads it.
pub const ACTIONS: &str = "push, pr, merge, close, review, issue or run";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Push,
    Pr,
    Merge,
    Close,
    Review,
    Issue,
    Run,
}

impl Action {
    pub fn parse(s: &str) -> Option<Action> {
        Some(match s {
            "push" => Action::Push,
            "pr" => Action::Pr,
            "merge" => Action::Merge,
            "close" => Action::Close,
            "review" => Action::Review,
            "issue" => Action::Issue,
            "run" => Action::Run,
            _ => return None,
        })
    }
}

/// The writes proved, and the command without them.
pub struct Settled {
    pub found: Vec<Found>,
    pub rest: String,
}

/// gh subcommands read here, with the options that take a value and the ones that don't. Any other option prompts:
/// `--delete-branch`, `--admin`, `--delete-last` and `--rebase` on `update-branch` are left out on purpose.
type Gh = (
    &'static str,
    &'static str,
    Action,
    &'static [&'static str],
    &'static [&'static str],
);
const GH: &[Gh] = &[
    (
        "pr",
        "create",
        Action::Pr,
        &[
            "-t",
            "--title",
            "-b",
            "--body",
            "-F",
            "--body-file",
            "-B",
            "--base",
            "-H",
            "--head",
            "-a",
            "--assignee",
            "-l",
            "--label",
            "-m",
            "--milestone",
            "-r",
            "--reviewer",
            "-T",
            "--template",
        ],
        &[
            "-d",
            "--draft",
            "-f",
            "--fill",
            "--fill-first",
            "--fill-verbose",
        ],
    ),
    (
        "pr",
        "edit",
        Action::Pr,
        &[
            "-t",
            "--title",
            "-b",
            "--body",
            "-F",
            "--body-file",
            "-B",
            "--base",
            "-m",
            "--milestone",
            "--add-assignee",
            "--remove-assignee",
            "--add-label",
            "--remove-label",
            "--add-reviewer",
            "--remove-reviewer",
        ],
        &["--remove-milestone"],
    ),
    (
        "pr",
        "comment",
        Action::Pr,
        &["-b", "--body", "-F", "--body-file"],
        &["--edit-last", "--create-if-none"],
    ),
    ("pr", "ready", Action::Pr, &[], &["--undo"]),
    ("pr", "reopen", Action::Pr, &["-c", "--comment"], &[]),
    ("pr", "update-branch", Action::Pr, &[], &[]),
    ("pr", "close", Action::Close, &["-c", "--comment"], &[]),
    (
        "pr",
        "review",
        Action::Review,
        &["-b", "--body", "-F", "--body-file"],
        &[
            "-a",
            "--approve",
            "-c",
            "--comment",
            "-r",
            "--request-changes",
        ],
    ),
    (
        "issue",
        "create",
        Action::Issue,
        &[
            "-t",
            "--title",
            "-b",
            "--body",
            "-F",
            "--body-file",
            "-a",
            "--assignee",
            "-l",
            "--label",
            "-m",
            "--milestone",
            "-p",
            "--project",
            "-T",
            "--template",
            "--type",
        ],
        &[],
    ),
    (
        "issue",
        "edit",
        Action::Issue,
        &[
            "-t",
            "--title",
            "-b",
            "--body",
            "-F",
            "--body-file",
            "-m",
            "--milestone",
            "--add-assignee",
            "--remove-assignee",
            "--add-label",
            "--remove-label",
            "--add-project",
            "--remove-project",
            "--type",
        ],
        &["--remove-milestone", "--remove-type"],
    ),
    (
        "issue",
        "comment",
        Action::Issue,
        &["-b", "--body", "-F", "--body-file"],
        &["--edit-last", "--create-if-none"],
    ),
    (
        "issue",
        "close",
        Action::Issue,
        &["-c", "--comment", "-r", "--reason"],
        &[],
    ),
    ("issue", "reopen", Action::Issue, &["-c", "--comment"], &[]),
    (
        "pr",
        "merge",
        Action::Merge,
        &[
            "-t",
            "--subject",
            "-b",
            "--body",
            "-F",
            "--body-file",
            "--match-head-commit",
        ],
        &[
            "-m",
            "--merge",
            "-s",
            "--squash",
            "-r",
            "--rebase",
            "--auto",
            "--disable-auto",
        ],
    ),
    (
        "run",
        "rerun",
        Action::Run,
        &["-j", "--job"],
        &["--failed", "-d", "--debug"],
    ),
    ("run", "cancel", Action::Run, &[], &[]),
];
const WORKFLOW_VALUES: &[&str] = &["-r", "--ref", "-f", "--raw-field", "-F", "--field"];
const PUSH_FLAGS: &[&str] = &[
    "-q",
    "--quiet",
    "-v",
    "--verbose",
    "-u",
    "--set-upstream",
    "--porcelain",
    "--progress",
    NO_TAGS,
];
const NO_TAGS: &str = "--no-follow-tags";
/// git runs what a credential helper names, so only none, macOS's own, and gh's as `gh auth setup-git` writes it.
const HELPERS: &[&str] = &[
    "",
    "osxkeychain",
    "!gh auth git-credential",
    "!/opt/homebrew/bin/gh auth git-credential",
    "!/usr/local/bin/gh auth git-credential",
];
const KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "while", "until", "do", "!", "{",
];

/// Text that can change what `git` or `gh` means or where it points, so no write in the command is proved.
static REBINDS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(
        r"(?x)
        \bset-url\b | \binsteadOf\b | \bset-default\b | \bgit/config\b | \.gitconfig\b
        | \bremote\s+(?:add|rename|remove|rm|set-head)\b
        | \bconfig\b[^;&|\n]*\b(?:remote|push|url|include|includeIf|submodule|branch|core|alias|credential)\.
        | \b(?:git|gh|cd|rtk)\s*\(\)",
    )
    .unwrap()
});
/// Commands that run text this can't see, or change the shell the write runs in.
pub(super) const SHELL_CHANGES: &[&str] = &[
    "eval", "source", ".", "alias", "unalias", "pushd", "popd", "setopt", "unsetopt", "function",
    "builtin", "chdir", "shopt", "emulate", "case", "exec", "chroot", "trap",
];
const RUNNERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "python", "python3", "node", "perl", "ruby", "xargs",
];
/// Variables that move `git` or `gh` somewhere else.
pub(super) fn moves_tools(name: &str) -> bool {
    matches!(
        name,
        "PATH"
            | "HOME"
            | "CDPATH"
            | "IFS"
            | "GH_HOST"
            | "GH_CONFIG_DIR"
            | "GH_ENTERPRISE_TOKEN"
            | "XDG_CONFIG_HOME"
            | "SSH_ASKPASS"
    ) || name.starts_with("GIT_")
}
/// Why a subagent's push is blocked, after the file it changes.
pub const STARTS_PIPELINES: &str = "which decides what a push starts";
/// The other reason: the hook can't see what the push will hold.
pub const ON_ITS_OWN: &str =
    "a subagent's push goes in a command of its own, with only reads beside it";
/// Beside a subagent's push, only what can't add a commit after the hook has read what the push holds.
const BESIDE_A_PUSH: &[&str] = &[
    "cd", "export", "[", "test", "fi", "done", "}", "cut", "sort", "uniq",
];
const GIT_READS: &[&str] = &[
    "status",
    "log",
    "show",
    "diff",
    "rev-parse",
    "rev-list",
    "merge-base",
    "ls-remote",
];
/// Why a push that is otherwise fine asks: the bash hook tells the agent how to send it instead.
pub const FOLLOWS_TAGS: &str = "git's push.followTags would send tags with it";
static WRITE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"\bgit\b[^;&|\n]*\bpush\b|\bgh\s+(?:pr|issue|run|workflow)\s").unwrap()
});
static MAKES_TAGS: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"\bgit\b[^;&|\n]*\btag\b").unwrap());
static MOVES_HEAD: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r"\b(?:checkout|switch|rebase|bisect|symbolic-ref|branch\s+-[mM])\b").unwrap()
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Sep {
    Start,
    Seq,
    And,
    Or,
    Other,
}

/// One word: its text with quotes removed, or None where the shell fills part of it in. `raw` is as written.
#[derive(Debug, Clone)]
pub(super) struct Word {
    pub(super) text: Option<String>,
    pub(super) raw: String,
    /// It can't become several words or none: everything the shell fills in is inside double quotes.
    whole: bool,
    pub(super) start: usize,
    end: usize,
}

pub(super) struct Stmt {
    pub(super) words: Vec<Word>,
    redirects: Vec<String>,
    end: usize,
    pub(super) before: Sep,
    pub(super) after: Sep,
    /// Inside a loop, a condition, a group or a sub-shell.
    pub(super) nested: bool,
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Index just past the `)` that closes the `$(` whose body starts at `i`.
fn close(c: &[char], mut i: usize) -> R<usize> {
    let mut depth = 1;
    while i < c.len() {
        match c[i] {
            '\\' => i += 1,
            '\'' => i = skip_single(c, i)?,
            '"' => i = skip_double(c, i)?,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(i + 1);
                }
            }
            '<' if c.get(i + 1) == Some(&'<') && c.get(i + 2) != Some(&'<') => {
                let (tabs, delim, after) = heredoc(c, i)?;
                let nl = (after..c.len())
                    .find(|k| c[*k] == '\n')
                    .ok_or("a heredoc with no body")?;
                i = skip_body(c, nl + 1, tabs, &delim)?.saturating_sub(1);
            }
            _ => {}
        }
        i += 1;
    }
    Err("its quoting can't be read".into())
}

/// Index of the closing quote.
fn skip_single(c: &[char], i: usize) -> R<usize> {
    (i + 1..c.len())
        .find(|k| c[*k] == '\'')
        .ok_or_else(|| "its quoting can't be read".into())
}

fn skip_double(c: &[char], i: usize) -> R<usize> {
    let mut k = i + 1;
    while k < c.len() {
        match c[k] {
            '\\' => k += 1,
            '"' => return Ok(k),
            '$' if c.get(k + 1) == Some(&'(') => k = close(c, k + 2)? - 1,
            _ => {}
        }
        k += 1;
    }
    Err("its quoting can't be read".into())
}

/// `<<WORD` or `<<-WORD` at `i`: (leading tabs dropped, the delimiter, index after it).
fn heredoc(c: &[char], i: usize) -> R<(bool, String, usize)> {
    let mut k = i + 2;
    let tabs = c.get(k) == Some(&'-');
    k += usize::from(tabs);
    while matches!(c.get(k), Some(' ' | '\t')) {
        k += 1;
    }
    let quote = c.get(k).copied().filter(|q| "'\"".contains(*q));
    k += usize::from(quote.is_some());
    let from = k;
    while c
        .get(k)
        .is_some_and(|x| x.is_ascii_alphanumeric() || *x == '_')
    {
        k += 1;
    }
    let delim: String = c[from..k].iter().collect();
    if delim.is_empty() || quote.is_some() && c.get(k).copied() != quote {
        return Err("a heredoc it can't read".into());
    }
    Ok((tabs, delim, k + usize::from(quote.is_some())))
}

/// Index of the line after a heredoc body that starts at `i`.
fn skip_body(c: &[char], mut i: usize, tabs: bool, delim: &str) -> R<usize> {
    while i < c.len() {
        let nl = (i..c.len()).find(|k| c[*k] == '\n').unwrap_or(c.len());
        let line: String = c[i..nl].iter().collect();
        let line = if tabs {
            line.trim_start_matches('\t')
        } else {
            &line
        };
        if line == delim {
            return Ok(nl);
        }
        i = nl + 1;
    }
    Err("a heredoc with no end".into())
}

/// The simple commands of `c`, in order, heredoc bodies skipped. Commands inside `$(…)` stay part of their word.
pub(super) fn statements(c: &[char]) -> R<Vec<Stmt>> {
    let mut out = Vec::new();
    let mut words: Vec<Word> = Vec::new();
    let mut redirects: Vec<String> = Vec::new();
    let mut bodies: Vec<(bool, String)> = Vec::new();
    let (mut before, mut groups, mut i) = (Sep::Start, 0i32, 0);
    let mut flush = |words: &mut Vec<Word>,
                     redirects: &mut Vec<String>,
                     end: usize,
                     before: &mut Sep,
                     next: Sep,
                     groups: &mut i32| {
        if words.is_empty() {
            // A blank line after `&&` or `|` doesn't end the list.
            if redirects.is_empty() && !(next == Sep::Seq && *before != Sep::Seq) {
                *before = next;
            }
            redirects.clear();
            return;
        }
        let bare = |w: &Word| w.raw.clone();
        let mut opened = 0;
        for w in words.iter() {
            match bare(w).as_str() {
                "if" | "while" | "until" | "for" | "case" | "select" | "{" => opened += 1,
                "then" | "do" | "else" | "elif" | "!" | "time" => {}
                _ => break,
            }
        }
        let closed = matches!(bare(&words[0]).as_str(), "fi" | "done" | "esac" | "}");
        *groups += opened;
        out.push(Stmt {
            words: std::mem::take(words),
            redirects: std::mem::take(redirects),
            end,
            before: *before,
            after: next,
            nested: *groups > 0,
        });
        if closed {
            *groups -= 1;
        }
        *before = next;
    };
    while i < c.len() {
        let ch = c[i];
        let two = c.get(i + 1).copied().unwrap_or('\0');
        match ch {
            ' ' | '\t' | '\r' => i += 1,
            '\\' if two == '\n' => i += 2,
            '#' => i = (i..c.len()).find(|k| c[*k] == '\n').unwrap_or(c.len()),
            '\n' => {
                flush(
                    &mut words,
                    &mut redirects,
                    i,
                    &mut before,
                    Sep::Seq,
                    &mut groups,
                );
                i += 1;
                for (tabs, delim) in bodies.drain(..) {
                    i = (skip_body(c, i, tabs, &delim)? + 1).min(c.len());
                }
            }
            ';' => {
                flush(
                    &mut words,
                    &mut redirects,
                    i,
                    &mut before,
                    Sep::Seq,
                    &mut groups,
                );
                i += 1;
            }
            '&' if two == '&' => {
                flush(
                    &mut words,
                    &mut redirects,
                    i,
                    &mut before,
                    Sep::And,
                    &mut groups,
                );
                i += 2;
            }
            '&' if two != '>' => {
                flush(
                    &mut words,
                    &mut redirects,
                    i,
                    &mut before,
                    Sep::Other,
                    &mut groups,
                );
                i += 1;
            }
            '|' => {
                let sep = if two == '|' { Sep::Or } else { Sep::Other };
                flush(&mut words, &mut redirects, i, &mut before, sep, &mut groups);
                i += if "|&".contains(two) { 2 } else { 1 };
            }
            '(' => {
                flush(
                    &mut words,
                    &mut redirects,
                    i,
                    &mut before,
                    Sep::Other,
                    &mut groups,
                );
                groups += 1;
                i += 1;
            }
            ')' => {
                flush(
                    &mut words,
                    &mut redirects,
                    i,
                    &mut before,
                    Sep::Other,
                    &mut groups,
                );
                groups = (groups - 1).max(0);
                i += 1;
            }
            '<' if two == '<' && c.get(i + 2) != Some(&'<') => {
                let (tabs, delim, after) = heredoc(c, i)?;
                redirects.push(c[i..after].iter().collect());
                bodies.push((tabs, delim));
                i = after;
            }
            '<' | '>' | '&' => {
                if two == '(' {
                    return Err("a process substitution".into());
                }
                let mut from = i;
                // `2>&1`: the word just before, with no space, is the stream it redirects.
                if let Some(w) = words.last()
                    && w.end == i
                    && w.raw.chars().all(|x| x.is_ascii_digit())
                {
                    from = w.start;
                    words.pop();
                }
                while i < c.len() && "<>&|!".contains(c[i]) {
                    i += 1;
                }
                while matches!(c.get(i), Some(' ' | '\t')) {
                    i += 1;
                }
                let target = word(c, i, &HashMap::new())?;
                i = target.end;
                redirects.push(c[from..i].iter().collect());
            }
            _ => {
                let w = word(c, i, &HashMap::new())?;
                // A blank only Unicode knows (no-break space, form feed) ends a word before it starts.
                if w.end == i {
                    return Err("a character it can't read".into());
                }
                i = w.end;
                words.push(w);
            }
        }
    }
    flush(
        &mut words,
        &mut redirects,
        c.len(),
        &mut before,
        Sep::Seq,
        &mut groups,
    );
    if !bodies.is_empty() {
        return Err("a heredoc with no body".into());
    }
    Ok(out)
}

/// The word at `i`, with the variables in `vars` filled in.
pub(super) fn word(c: &[char], start: usize, vars: &HashMap<String, String>) -> R<Word> {
    let mut text = Some(String::new());
    let mut whole = true;
    let mut i = start;
    let push = |t: &mut Option<String>, s: &str| {
        if let Some(t) = t.as_mut() {
            t.push_str(s);
        }
    };
    let mut quoted = false;
    while i < c.len() {
        let ch = c[i];
        if !quoted && (ch.is_whitespace() || ";|&<>()".contains(ch)) {
            break;
        }
        match ch {
            '"' => quoted = !quoted,
            '\'' if !quoted => {
                let e = skip_single(c, i)?;
                push(&mut text, &c[i + 1..e].iter().collect::<String>());
                i = e;
            }
            '\\' if i + 1 < c.len() => {
                i += 1;
                if quoted && !"$`\"\\\n".contains(c[i]) {
                    push(&mut text, "\\");
                }
                if c[i] != '\n' {
                    push(&mut text, &c[i].to_string());
                }
            }
            '$' => {
                let next = c.get(i + 1).copied().unwrap_or(' ');
                if next == '\'' && !quoted {
                    return Err("a $'…' string".into());
                }
                if !(next == '(' || next == '{' || next == '_' || next.is_ascii_alphanumeric()) {
                    if "?!#@*$-".contains(next) {
                        text = None;
                        whole &= quoted;
                        i += 1;
                    } else {
                        push(&mut text, "$");
                    }
                } else if next == '(' {
                    i = close(c, i + 2)? - 1;
                    text = None;
                    whole &= quoted;
                } else {
                    let brace = next == '{';
                    let from = i + 1 + usize::from(brace);
                    let mut e = from;
                    while c
                        .get(e)
                        .is_some_and(|x| x.is_ascii_alphanumeric() || *x == '_')
                    {
                        e += 1;
                    }
                    let name: String = c[from..e].iter().collect();
                    let plain = !brace || c.get(e) == Some(&'}');
                    if brace {
                        // `${x:-…}` and the like: to the closing brace, never read.
                        e = (e..c.len())
                            .find(|k| c[*k] == '}')
                            .ok_or("its quoting can't be read")?
                            + 1;
                    }
                    match vars.get(&name).filter(|_| plain && is_name(&name)) {
                        Some(v) => push(&mut text, v),
                        None => {
                            text = None;
                            whole &= quoted;
                        }
                    }
                    i = e - 1;
                }
            }
            '`' => {
                i = (i + 1..c.len())
                    .find(|k| c[*k] == '`')
                    .ok_or("its quoting can't be read")?;
                text = None;
                whole &= quoted;
            }
            '~' if i == start && !quoted => {
                let next = c.get(i + 1).copied().unwrap_or('/');
                if next == '/' || next.is_whitespace() {
                    push(&mut text, &crate::home());
                } else {
                    text = None;
                    whole = false;
                }
            }
            '*' | '?' | '[' | ']' | '{' | '}' if !quoted => {
                // Alone it is a test or a group; in a word it is a pattern.
                let alone = i == start
                    && c.get(i + 1)
                        .is_none_or(|x| x.is_whitespace() || ";|&)".contains(*x));
                if alone {
                    push(&mut text, &ch.to_string());
                } else {
                    text = None;
                    whole = false;
                }
            }
            _ => push(&mut text, &ch.to_string()),
        }
        i += 1;
    }
    if quoted {
        return Err("its quoting can't be read".into());
    }
    Ok(Word {
        text,
        raw: c[start..i].iter().collect(),
        whole,
        start,
        end: i,
    })
}

/// `NAME=value` as written: the name and where the value starts.
fn assignment(w: &Word) -> Option<(&str, usize)> {
    let (name, _) = w.raw.split_once('=')?;
    is_name(name).then_some((name, w.start + name.chars().count() + 1))
}

/// The words before the command itself: keywords, assignments, and wrappers that run it unchanged.
pub(super) fn command_at(words: &[Word]) -> (usize, usize) {
    let raw = |i: usize| words.get(i).map_or("", |w| w.raw.as_str());
    let mut i = 0;
    while KEYWORDS.contains(&raw(i)) || words.get(i).is_some_and(|w| assignment(w).is_some()) {
        i += 1;
    }
    let mut k = i;
    loop {
        match raw(k) {
            "rtk" if raw(k + 1) == "bypass" => k += 2,
            "rtk" | "command" | "time" => k += 1,
            "nice" if raw(k + 1) == "-n" => k += 3,
            "timeout" => k += 2,
            _ => return (i, k),
        }
    }
}

fn is_gh_write(args: &[Word]) -> bool {
    let raw = |i: usize| args.get(i).map_or("", |w| w.raw.as_str());
    (raw(0), raw(1)) == ("workflow", "run") || GH.iter().any(|g| (g.0, g.1) == (raw(0), raw(1)))
}

pub(super) struct Reader<'a> {
    map: &'a Map,
    c: Vec<char>,
    moves_head: bool,
    makes_tags: bool,
    subagent: bool,
}

impl<'a> Reader<'a> {
    /// For questions about a folder only, with no command text.
    pub(super) fn new(map: &'a Map) -> Self {
        Reader {
            map,
            c: Vec::new(),
            moves_head: false,
            makes_tags: false,
            subagent: false,
        }
    }

    fn git(&self, dir: &Path, args: &[&str]) -> Option<String> {
        let out = std::process::Command::new(git_program()?)
            .arg("-C")
            .arg(dir)
            .args(["-c", "core.fsmonitor=false"])
            .args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8(out.stdout).ok())?
            .map(|s| s.trim().to_string())
    }

    /// `owner/repo` of a github.com address, or of an SSH alias the configuration names.
    fn github(&self, url: &str) -> Option<String> {
        let rest = match url.split_once("://") {
            Some((_, r)) => r.split('/').next()?,
            None => url.split_once(':')?.0,
        };
        let host = rest.rsplit('@').next()?.split(':').next()?;
        let known = host == "github.com" || self.map.github_hosts.iter().any(|h| h == host);
        let repo = slug(url)?;
        (known && repo.matches('/').count() == 1).then_some(repo)
    }

    fn rule(&self, repo: &str, action: Action) -> R<&super::map::GithubRule> {
        let rule = self
            .map
            .github(repo)
            .ok_or_else(|| format!("{repo} isn't in the [[github]] entries"))?;
        if !rule.allow.contains(&action) {
            return Err(format!("{} doesn't allow this", rule.label));
        }
        if self.subagent && !rule.subagents.contains(&action) {
            return Err(format!("{} doesn't allow this to a subagent", rule.label));
        }
        Ok(rule)
    }

    /// `git [-C DIR] push REMOTE REFSPEC…` run in `dir`: every branch it moves, when each may move without asking.
    fn push(&self, dir: Option<&Path>, args: &[Word]) -> R<Vec<Found>> {
        let read = |w: &Word| w.text.clone().ok_or("a word the shell fills in");
        let mut dir = dir.map(Path::to_path_buf);
        let mut args = args;
        loop {
            // Which login git uses doesn't change where the push goes.
            if args.first().is_some_and(|w| w.raw == "-c")
                && args
                    .get(1)
                    .and_then(|w| w.text.as_deref())
                    .and_then(|v| v.strip_prefix("credential.helper="))
                    .is_some_and(|h| HELPERS.contains(&h))
            {
                args = &args[2..];
                continue;
            }
            if args.first().is_none_or(|w| w.raw != "-C") {
                break;
            }
            let to = read(args.get(1).ok_or("-C without a folder")?)?;
            let from = dir.clone().unwrap_or_default();
            if dir.is_none() && !to.starts_with('/') {
                return Err("a folder it can't follow".into());
            }
            dir = Some(real_dir(&from, &to)?);
            args = &args[2..];
        }
        if args.first().is_none_or(|w| w.raw != "push") {
            return Err("not a push".into());
        }
        let dir = dir.ok_or("a folder it can't follow")?;
        let mut names = Vec::new();
        let mut no_tags = false;
        for w in &args[1..] {
            let a = read(w)?;
            if a.starts_with('-') {
                if !PUSH_FLAGS.contains(&a.as_str()) {
                    return Err(format!("git push {a}"));
                }
                no_tags |= a == NO_TAGS;
            } else {
                names.push(a);
            }
        }
        let Some((remote, refspecs)) = names.split_first().filter(|(_, r)| !r.is_empty()) else {
            return Err("name the remote and the branch".into());
        };
        let plain = |s: &str| {
            !s.is_empty()
                && !s.contains("..")
                && !s.starts_with('-')
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
        };
        if !plain(remote) || remote.contains('/') {
            return Err("the remote isn't a plain name".into());
        }
        let repo = self.github_repo(&dir, remote)?;
        let rule = self.rule(&repo, Action::Push)?;
        self.sends_only_branches(&dir, remote)?;
        let tags_follow = !no_tags && self.tags_follow(&dir);
        let exists = |r: String| {
            self.git(&dir, &["show-ref", "--verify", "-q", &r])
                .is_some()
        };
        let mut found = Vec::new();
        for spec in refspecs {
            let (from, to) = spec.split_once(':').unwrap_or((spec, spec));
            let short = |s: &str| s.strip_prefix("refs/heads/").unwrap_or(s).to_string();
            let (src, mut branch) = (short(from), short(to));
            if !plain(&src)
                || !plain(&branch)
                || src.starts_with("refs/")
                || branch.starts_with("refs/")
            {
                return Err(format!("{spec} isn't a plain branch push"));
            }
            // git reads `tags/x` as the tag x when the remote has one.
            if ["tags/", "heads/", "remotes/"]
                .iter()
                .any(|p| src.starts_with(p) || branch.starts_with(p))
            {
                return Err(format!("{spec} may not be a branch"));
            }
            if branch == "HEAD" {
                if self.moves_head {
                    return Err("HEAD after a checkout or switch".into());
                }
                branch = self
                    .git(&dir, &["symbolic-ref", "--short", "HEAD"])
                    .ok_or("HEAD isn't on a branch")?;
            }
            if exists(format!("refs/tags/{src}")) || exists(format!("refs/tags/{branch}")) {
                return Err(format!("{spec} is also a tag's name"));
            }
            // `git push origin SHA:name` makes a branch only when git can tell `name` is one.
            let is_branch = to.starts_with("refs/heads/")
                || to == "HEAD"
                || src == "HEAD"
                || exists(format!("refs/heads/{src}"))
                || exists(format!("refs/remotes/{remote}/{branch}"));
            if !is_branch {
                return Err(format!("{branch} isn't a branch it can see"));
            }
            if rule.asks_for(&branch) {
                return Err(format!("{} asks before a push to {branch}", rule.label));
            }
            // Whether the remote has a tag already can't be told from here, so any annotated one in the history counts.
            let tagged = tags_follow
                && (self.makes_tags
                    || self
                        .git(
                            &dir,
                            &[
                                "for-each-ref",
                                "--merged",
                                &src,
                                "--format=%(objecttype)",
                                "refs/tags",
                            ],
                        )
                        .is_none_or(|l| l.lines().any(|t| t == "tag")));
            if tagged {
                return Err(FOLLOWS_TAGS.into());
            }
            if self.subagent {
                self.no_pipeline_change(&dir, remote, &src, &branch)?;
            }
            found.push(Found {
                rule: rule.label.clone(),
                target: format!("{repo}:{branch}"),
            });
        }
        Ok(found)
    }

    /// The one GitHub repository a push to `remote` goes to.
    pub(super) fn github_repo(&self, dir: &Path, remote: &str) -> R<String> {
        let urls = self
            .git(dir, &["remote", "get-url", "--push", "--all", remote])
            .ok_or("no such remote")?;
        if urls.lines().count() != 1 {
            return Err("the remote pushes to more than one place".into());
        }
        self.github(&urls)
            .ok_or_else(|| "the remote isn't on GitHub".into())
    }

    /// git sends annotated tags along with any push, a delete too, unless the command says not to.
    pub(super) fn tags_follow(&self, dir: &Path) -> bool {
        self.git(dir, &["config", "--type=bool", "--get", "push.followTags"])
            .is_some_and(|v| v != "false")
    }

    /// `remote` is read from the repository a push to it goes to (`pushurl` can name another one).
    pub(super) fn reads_where_it_pushes(&self, dir: &Path, remote: &str) -> R<()> {
        let urls = self
            .git(dir, &["remote", "get-url", "--all", remote])
            .ok_or("no such remote")?;
        let first = urls.lines().next().and_then(|u| self.github(u));
        let same = first.is_some_and(|r| self.github_repo(dir, remote).is_ok_and(|p| p == r));
        same.then_some(())
            .ok_or_else(|| "the remote is read from another place than it pushes to".into())
    }

    /// git's configuration makes a push to `remote` send nothing beside what it names, and start no unknown program.
    pub(super) fn sends_only_branches(&self, dir: &Path, remote: &str) -> R<()> {
        for (key, fine) in [
            (format!("remote.{remote}.mirror"), &["false"][..]),
            ("push.recurseSubmodules".into(), &["no", "check", "false"]),
            ("submodule.recurse".into(), &["false"]),
            ("push.pushOption".into(), &[]),
            // Another place, or another program there, than the remote's address says.
            (format!("remotes.{remote}"), &[]),
            (format!("remote.{remote}.receivepack"), &[]),
            (format!("remote.{remote}.uploadpack"), &[]),
            (format!("remote.{remote}.vcs"), &[]),
        ] {
            if let Some(v) = self.git(dir, &["config", "--get", &key])
                && !fine.contains(&v.as_str())
            {
                return Err(format!(
                    "git's {key} makes it push more than the branch, or somewhere else"
                ));
            }
        }
        let configured = self
            .git(
                dir,
                &[
                    "config",
                    "-z",
                    "--get-regexp",
                    r"^credential\.(.*\.)?helper$",
                ],
            )
            .unwrap_or_default();
        if configured
            .split_terminator('\0')
            .any(|c| !HELPERS.contains(&c.split_once('\n').map_or("", |(_, value)| value)))
        {
            return Err("git's configuration names a credential helper it doesn't know".into());
        }
        Ok(())
    }

    /// A subagent's push may not change what a push starts, in any commit it adds: a workflow runs with the repository's
    /// secrets.
    fn no_pipeline_change(&self, dir: &Path, remote: &str, src: &str, branch: &str) -> R<()> {
        let known = format!("refs/remotes/{remote}/{branch}");
        let on_remote = format!("--remotes={remote}");
        let new: Vec<&str> = match self.git(dir, &["show-ref", "--verify", "-q", &known]) {
            Some(_) => vec![src, "--not", &known],
            None => vec![src, "--not", &on_remote],
        };
        let mut args = vec!["log", "--format=", "--name-only", "-m", "-z"];
        args.extend(new);
        args.push("--");
        let changed = self.git(dir, &args).ok_or("what it adds can't be read")?;
        match changed
            .split(['\0', '\n'])
            .find(|f| !f.is_empty() && crate::away::is_pipeline_file(f))
        {
            Some(f) => Err(format!("it changes {f}, {STARTS_PIPELINES}")),
            None => Ok(()),
        }
    }

    /// The one GitHub repository the remotes of `dir` name. A fork's clone has two, and gh may pick either.
    pub(super) fn repo_of(&self, dir: Option<&Path>) -> R<String> {
        let dir = dir.ok_or("a folder it can't follow")?;
        let list = self
            .git(
                dir,
                &["config", "--get-regexp", r"^remote\..*\.(url|gh-resolved)$"],
            )
            .ok_or("no remote to tell the repository")?;
        let mut repos: Vec<String> = Vec::new();
        for line in list.lines() {
            let (key, value) = line.split_once(' ').ok_or("a remote it can't read")?;
            if key.ends_with(".gh-resolved") {
                if value != "base" {
                    return Err("gh is set to another repository here".into());
                }
                continue;
            }
            if let Some(r) = self.github(value)
                && !repos.contains(&r)
            {
                repos.push(r);
            }
        }
        match repos.as_slice() {
            [one] => Ok(one.clone()),
            _ => Err("name the repository with -R owner/repo".into()),
        }
    }

    fn gh(
        &self,
        dir: Option<&Path>,
        vars: &HashMap<String, String>,
        args: &[Word],
    ) -> R<Vec<Found>> {
        let raw = |i: usize| args.get(i).map_or("", |w| w.raw.as_str());
        let workflow = (raw(0), raw(1)) == ("workflow", "run");
        let known = GH.iter().find(|g| (g.0, g.1) == (raw(0), raw(1)));
        let (action, values, flags) = match known {
            Some(g) => (g.2, g.3, g.4),
            None if workflow => (Action::Run, WORKFLOW_VALUES, &[][..]),
            None => return Err("not a gh write it reads".into()),
        };
        let mut repo = None;
        let mut names = Vec::new();
        let mut i = 2;
        while i < args.len() {
            let w = &args[i];
            i += 1;
            let written = w.raw.split('=').next().unwrap_or(&w.raw);
            let is_repo = matches!(written, "-R" | "--repo");
            if !w.raw.starts_with('-') {
                // The number, branch or run id. A link could name any repository.
                let t = match (&w.text, action) {
                    (Some(t), _) => t.clone(),
                    (None, Action::Run) if w.whole && !workflow => continue,
                    _ => return Err("a word the shell fills in".into()),
                };
                if t.contains(':') {
                    return Err("a link or another owner's branch".into());
                }
                names.push(t);
            } else if is_repo || values.contains(&written) {
                let inline = w.raw.contains('=');
                let v = if inline {
                    w
                } else {
                    i += 1;
                    args.get(i - 1).ok_or("an option without its value")?
                };
                if !v.whole {
                    return Err("an option value that could become several words".into());
                }
                if is_repo {
                    let t = v.text.as_deref().ok_or("a word the shell fills in")?;
                    let t = if inline {
                        t.split_once('=').map_or("", |x| x.1)
                    } else {
                        t
                    };
                    let ok = t.matches('/').count() == 1 && !t.contains(':');
                    repo = Some(ok.then(|| t.to_string()).ok_or("-R isn't owner/repo")?);
                }
            } else if !flags.contains(&w.raw.as_str()) {
                return Err(format!("gh {} {} {written}", raw(0), raw(1)));
            }
        }
        if repo.is_none() && std::env::var_os("GH_REPO").is_some() {
            return Err("GH_REPO is set in the session".into());
        }
        let repo = match repo.or_else(|| vars.get("GH_REPO").cloned()) {
            Some(r) if r.matches('/').count() == 1 && !r.contains(':') => r,
            Some(_) => return Err("GH_REPO isn't owner/repo".into()),
            None => self.repo_of(dir)?,
        };
        let rule = self.rule(&repo, action)?;
        if workflow {
            let [name] = names.as_slice() else {
                return Err("name one workflow file".into());
            };
            if !rule.runs(name) {
                return Err(format!("{} doesn't list workflow {name}", rule.label));
            }
        }
        Ok(vec![Found {
            rule: rule.label.clone(),
            target: format!("{repo} {} {}", raw(0), raw(1)),
        }])
    }
}

/// The statement can't change what a push in the same command sends.
fn reads_only(s: &Stmt) -> bool {
    if s.words
        .iter()
        .any(|w| w.raw.contains("$(") || w.raw.contains('`'))
    {
        return false;
    }
    let (own, at) = command_at(&s.words);
    let raw = |i: usize| s.words.get(i).map_or("", |w| w.raw.as_str());
    match raw(at) {
        "" => own > 0,
        "git" => {
            let mut k = at + 1;
            // `-c` can make a read run something; on the push itself it was checked already.
            let mut set = false;
            while matches!(raw(k), "-C" | "-c") {
                set |= raw(k) == "-c";
                k += 2;
            }
            raw(k) == "push" || !set && GIT_READS.contains(&raw(k))
        }
        "gh" => {
            is_gh_write(&s.words[at + 1..])
                || matches!(raw(at + 2), "view" | "list" | "status" | "checks")
        }
        n => BESIDE_A_PUSH.contains(&n) || super::command::INERT.contains(&n),
    }
}

/// The GitHub writes in `command` the configuration lets through, and the command without them. Err when there is none,
/// with the reason if it holds a push or a gh write it couldn't prove.
pub fn settle(
    map: &Map,
    command: &str,
    cwd: &str,
    subagent: bool,
) -> Result<Settled, Option<String>> {
    if map.github.is_empty() || !WRITE.is_match(command) {
        return Err(None);
    }
    prove(map, command, cwd, subagent).map_err(Some)
}

fn prove(map: &Map, command: &str, cwd: &str, subagent: bool) -> R<Settled> {
    if REBINDS.is_match(command) {
        return Err("it changes what git or gh does".into());
    }
    let c: Vec<char> = command.chars().collect();
    let stmts = statements(&c)?;
    let r = Reader {
        map,
        moves_head: MOVES_HEAD.is_match(command),
        makes_tags: MAKES_TAGS.is_match(command),
        subagent,
        c,
    };
    // Names something other than one plain assignment can set.
    let mut set: HashMap<String, usize> = HashMap::new();
    for w in stmts.iter().flat_map(|s| &s.words) {
        if let Some((n, _)) = assignment(w) {
            *set.entry(n.to_string()).or_default() += 1;
        }
    }
    const SETTERS: &[&str] = &[
        "for",
        "read",
        "select",
        "local",
        "declare",
        "typeset",
        "mapfile",
        "readarray",
        "getopts",
        "printf",
        "readonly",
    ];
    for s in &stmts {
        let (_, at) = command_at(&s.words);
        if s.words
            .get(at)
            .is_some_and(|w| SETTERS.contains(&w.raw.as_str()))
        {
            for w in &s.words[at + 1..] {
                let n = w.raw.split('=').next().unwrap_or("").to_string();
                *set.entry(n).or_default() += 2;
            }
        }
        let named = s.words.get(at).map_or("", |w| w.raw.as_str());
        if SHELL_CHANGES.contains(&named) {
            return Err(format!("{named} can change what the rest does"));
        }
        if named == "set"
            && shell_cd::follows_links(s.words[at + 1..].iter().map(|w| w.raw.as_str()))
        {
            return Err("it makes cd follow links".into());
        }
        let moved = |w: &Word| assignment(w).is_some_and(|(n, _)| moves_tools(n));
        if s.words.iter().any(moved)
            || named == "unset"
                && s.words[at + 1..]
                    .iter()
                    .any(|w| moves_tools(&w.raw) || w.raw.starts_with("GH_"))
        {
            return Err("it sets a variable git or gh obeys".into());
        }
    }
    let mut vars: HashMap<String, String> = HashMap::new();
    let mut here = Here::start(cwd);
    let (mut found, mut why, mut cuts) = (Vec::new(), None, Vec::new());
    let mut pushes = false;
    for (n, s) in stmts.iter().enumerate() {
        // Runs for certain, and in this shell: not after `&&`, in a loop, in a pipe or in the background.
        let straight =
            !s.nested && matches!(s.before, Sep::Start | Sep::Seq) && s.after != Sep::Other;
        let first = s.words[0].raw.as_str();
        let words = s
            .words
            .iter()
            .map(|w| word(&r.c, w.start, &vars))
            .collect::<R<Vec<Word>>>()?;
        let from = usize::from(first == "export");
        if words[from.min(words.len())..]
            .iter()
            .all(|w| assignment(w).is_some())
            && words.len() > from
        {
            for w in &words[from..] {
                let Some((name, at)) = assignment(w) else {
                    continue;
                };
                let value = word(&r.c, at, &vars)?.text.filter(|v| {
                    !v.is_empty()
                        && v.chars()
                            .all(|x| x.is_ascii_alphanumeric() || "-_./:@+".contains(x))
                });
                match value {
                    Some(v) if straight && set.get(name) == Some(&1) => {
                        vars.insert(name.to_string(), v);
                    }
                    _ => {
                        vars.remove(name);
                        if name == "GH_REPO" {
                            return Err("GH_REPO isn't a plain value".into());
                        }
                    }
                }
            }
            continue;
        }
        let (own, at) = command_at(&words);
        let Some(name) = words.get(at).map(|w| w.raw.as_str()) else {
            continue;
        };
        if words[..own].iter().any(|w| w.raw.starts_with("GH_REPO=")) {
            continue;
        }
        let args = &words[at + 1..];
        if name == "cd" {
            let to = match args {
                [w] if straight && at == 0 => w.text.as_deref(),
                _ => None,
            };
            here = to
                .filter(|t| !t.starts_with('-'))
                .and_then(|t| here.as_ref()?.cd(t).ok());
            continue;
        }
        // Something further down the pipe would run what the write prints.
        let piped = stmts[n..]
            .iter()
            .take_while(|s| s.after == Sep::Other)
            .zip(&stmts[n + 1..]);
        let mut runs = piped.map(|(_, next)| {
            let (_, at) = command_at(&next.words);
            next.words
                .get(at)
                .is_some_and(|w| RUNNERS.contains(&w.raw.rsplit('/').next().unwrap_or("")))
        });
        if runs.any(|r| r) {
            why = Some("its output goes to something that runs it".into());
            continue;
        }
        let dir = here.as_ref().and_then(|h| h.real().ok());
        let proved = match name {
            "git" if args.iter().any(|w| w.raw == "push") => r.push(dir.as_deref(), args),
            "gh" if is_gh_write(args) => r.gh(dir.as_deref(), &vars, args),
            _ => continue,
        };
        match proved {
            Ok(f) => {
                pushes |= name == "git";
                found.extend(f);
                // What the shell still fills in, and where the output goes, is judged with the rest.
                let mut keep = vec!["true".to_string()];
                keep.extend(
                    words[own..]
                        .iter()
                        .filter(|w| w.text.is_none())
                        .map(|w| w.raw.clone()),
                );
                keep.extend(s.redirects.iter().cloned());
                cuts.push((words[own].start, s.end, keep.join(" ")));
            }
            Err(e) => why = Some(e),
        }
    }
    if subagent && pushes && stmts.iter().any(|s| !reads_only(s)) {
        return Err(ON_ITS_OWN.into());
    }
    if found.is_empty() {
        return Err(why.unwrap_or_else(|| "no GitHub write in it".into()));
    }
    let mut rest = String::new();
    let mut at = 0;
    for (start, end, keep) in cuts {
        rest.extend(&r.c[at..start]);
        rest.push_str(&keep);
        if end < r.c.len() {
            rest.push(' ');
        }
        at = end;
    }
    rest.extend(&r.c[at..]);
    Ok(Settled { found, rest })
}

/// Where the settings a session in `cwd` obeys keep their ask rules: the managed policy, the person's, the project's.
pub fn settings_files(cwd: &str) -> Vec<String> {
    let home = crate::pwd::own_home().unwrap_or_else(crate::home);
    let mut files = crate::asks::managed_files();
    files.push(format!("{home}/.claude/settings.json"));
    let mut dir: Option<PathBuf> = std::fs::canonicalize(cwd).ok();
    while let Some(d) = dir {
        for f in ["settings.json", "settings.local.json"] {
            files.push(format!("{}/.claude/{f}", d.display()));
        }
        dir = d.parent().map(Path::to_path_buf);
    }
    files
}
