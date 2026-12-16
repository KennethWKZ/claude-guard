//! Rule 7, Rust only: an unbraced `$name:` that zsh reads as a history modifier. Claude Code's Bash tool runs zsh,
//! and zsh applies modifiers to unbraced parameters: `git push origin $h:refs/heads/main` pushes
//! `<sha>efs/heads/main` (`:r` drops an extension, the rest stays as text). bash reads `$h:r` as text, so only text
//! a zsh parses counts.
//!
//! What zsh does, with `h=/dir/na.me.ext`. macOS `/bin/zsh` 5.9 (`-f -c`, and the Claude Code Bash tool, which runs
//! it as the login shell) and Homebrew zsh 5.9.2 (plain `zsh -c`, with startup files) agreed on every case:
//!
//! | After `$h:`                                    | zsh                                                     |
//! | ---------------------------------------------- | ------------------------------------------------------- |
//! | `a A c e h l P q Q r s t u`                    | modifier (`:s` always, even with no delimiter: an error) |
//! | `&`                                            | modifier inside `"..."`, `${...}` and heredoc bodies; unquoted it is the `&` operator |
//! | `f g w` then a modifier letter (`:fr`, `:gs/a/b/`, `:wr`) | modifier; followed by anything else, text     |
//! | `F W` then `:N:` / `:sep:` then a modifier (`:F:2:r`) | modifier                                         |
//! | other letters (`b d i j k m n o p v x y z`, other capitals), digits (`$host:22`), `/` (`$host:/path`), `:` `-` `=` `.` `,` `+` `@` `%` `^` `_` `{` `}` `]` `~` `!` `#`, a space, the end | text |
//! | `\r`, `'r'`, `"r"`, `$'r'` (quoted or escaped first char)            | text                              |
//!
//! | Form                                                         | zsh                                     |
//! | ------------------------------------------------------------ | --------------------------------------- |
//! | `$h:r`, `"$h:r"`, `x=$h:r`, `[[ $h:r == ... ]]`, `$(echo $h:r)`, backticks, `<<<$h:r` | modifier            |
//! | unquoted heredoc body (`<<EOF`, `<<-EOF`), quotes in it are text (`'$h:r'` still modifies) | modifier     |
//! | quoted heredoc (`<<'EOF'`, `<<"EOF"`, `<<\EOF`, `<<E'O'F`), `'$h:r'`, `$'$h:r'`, `\$h:r`, `"\$h:r"` | text   |
//! | `${h}:r`, `${h:r}`, `${h:-d}`, `${h}x:r`, `$h.x:r`, `$h-x:r`, `https://host:remote`, a comment | text           |
//! | `${h:-$x:r}`, `"${h:-'$x:r'}"` (quotes are text inside `"${...}"`) | modifier on `$x`                  |
//! | `${h:-'$x:r'}` (unquoted `${...}`: single quotes still quote)   | text                                    |
//! | `$1:h`, `$10:h`, `$@:h`, `$*:h`, `"$@:h"`, `$#:h`, `$?:h`, `$$:h`, `$!:h`, `$-:h`, `$0:t`, `$_:t` | modifier |
//! | `$h2:r`, `$_x:r`, `$h[1,4]:r`, `$h[2]:u`, `$=h:r`, `$~h:r`, `$^h:r`, `$#h:r`, `$+h:r` | modifier            |
//! | `eval 'echo $h:r'`, `zsh -c 'echo $h:r'`                      | modifier                                |
//! | `bash -c '...'`, `sh -c '...'`, `emulate sh -c '...'`, `setopt ksharrays` | text                        |
//!
//! So the rule reads zsh's text: the command itself (inside `$(...)`, backticks, double quotes, `${...}` words and
//! unquoted heredoc bodies), and strings and scripts zsh runs: `zsh -c STRING`, `eval ARGS`, here-strings and
//! heredocs fed to zsh, `source`/`.` (which run in the current shell), `echo ... | zsh`, `cat FILE | zsh`,
//! `zsh FILE`, and `./FILE` with a zsh shebang (on disk, or written earlier in the command). What bash, sh, dash
//! or ksh run (`bash -c '$h:r'` is text there), a wrapper's argv (`timeout 9 ...`, `find -exec ...`) and a remote
//! shell (`ssh host '...'`) aren't scanned, only searched for strings they hand to zsh (`bash -c 'zsh -c "..."'`);
//! `eval`, `source` and `.` inside them run in that shell. Interpreter code (`os.system` runs `/bin/sh`) isn't
//! followed, nor `emulate` or `setopt ksharrays` inside a command (they turn modifiers off).
//!
//! It runs last, after every other rule and the pip rule allowed the command, so a slow or failing check here can't
//! cost another rule its verdict. Text zsh can't parse (an open quote at the end) runs nothing, so it isn't blocked.

use super::{
    C_SHELLS, Cwd, cd_targets, expand_vars, heredoc_target, lex_lines, nested_commands,
    output_runs, printed_lines, printed_to_file, raw_segments, read_script_cd, runs_file,
    same_path, scripts, segments_with_seps, shell_runs_stdin, stdin_shell_at, strip_redirs,
    substitutions, wrappers,
};
use crate::pyfs;
use std::cell::Cell;
use std::path::PathBuf;

/// Modifier letters zsh applies to an unbraced parameter (`&` is handled apart: an operator outside quotes).
const MODIFIERS: &str = "aAcehlPqQrstu";
/// How deep strings run by zsh are followed (`zsh -c "zsh -c '...'"`).
const MAX_DEPTH: usize = 50;
/// The most texts one check reads (strings, scripts, substitution bodies); past it the rest is left alone.
const MAX_WALKS: usize = 1_000;
/// How deep heredoc bodies inside substitutions inside heredoc bodies are scanned.
const MAX_SCAN_DEPTH: usize = 50;

thread_local! {
    static WALKS: Cell<usize> = const { Cell::new(0) };
}

/// Where the modifier sits: the parameter as written after `$` (`h`, `1`, `=h`, `h[1]`), the modifier letter, and
/// the text after the colon (cut short).
#[derive(Debug, Clone, PartialEq)]
struct Hit {
    param: String,
    modifier: char,
    after: String,
}

/// The reason to block `command`, if zsh would apply a history modifier to an unbraced parameter in it.
pub(super) fn reason(command: &str, cwd: &Cwd) -> Option<String> {
    WALKS.with(|w| w.set(0));
    let hit = walk(command, cwd, 0, ZSH)?;
    let Hit {
        param,
        modifier,
        after,
    } = hit;
    Some(format!(
        "zsh reads `${param}:{after}` as ${param} with its `:{modifier}` modifier applied (Claude's shell is zsh: \
         modifiers work on unbraced names), so the text after the colon changes. Brace the name to keep the colon \
         as text: `${{{param}}}:{after}`; write `${{{param}:{modifier}}}` if you meant the modifier."
    ))
}

/// How a text is read: by zsh (scanned unless it already was) or by another shell (bash, sh, a remote shell, a
/// wrapper's argv), where only strings it hands to zsh count.
#[derive(Clone, Copy, PartialEq)]
struct Shell {
    /// zsh runs it, so `eval`, `source` and `.` in it run in zsh too.
    zsh: bool,
    /// Scan it for modifiers: zsh text not already scanned as part of the text around it.
    scan: bool,
    /// Put the variables it sets in once more (not for text that already had them put in).
    expand: bool,
}

const ZSH: Shell = Shell {
    zsh: true,
    scan: true,
    expand: true,
};
const OTHER: Shell = Shell {
    zsh: false,
    scan: false,
    expand: true,
};

impl Shell {
    /// The same shell for a text of its own (scanned when zsh reads it, variables expanded).
    fn fresh(self) -> Shell {
        Shell {
            zsh: self.zsh,
            scan: self.zsh,
            expand: true,
        }
    }
}

/// A text run from another one, how it is read, and the script file it came from (for the cycle check).
struct Run {
    text: String,
    shell: Shell,
    file: Option<PathBuf>,
}

fn run(text: String, shell: Shell) -> Run {
    Run {
        text,
        shell,
        file: None,
    }
}

fn walk(text: &str, cwd: &Cwd, depth: usize, shell: Shell) -> Option<Hit> {
    if depth > MAX_DEPTH {
        return None;
    }
    let walks = WALKS.with(|w| {
        w.set(w.get() + 1);
        w.get()
    });
    if walks > MAX_WALKS {
        return None;
    }
    let s = scan(text, Frame::Top, 0);
    if !s.closed {
        return None;
    }
    if shell.scan && s.hit.is_some() {
        return s.hit;
    }
    for r in runs(&s, cwd, shell) {
        let hit = match &r.file {
            Some(canon) => {
                if !scripts::enter(canon) {
                    continue; // already being read
                }
                let hit = walk(&r.text, cwd, depth + 1, r.shell);
                scripts::leave(canon);
                hit
            }
            None => walk(&r.text, cwd, depth + 1, r.shell),
        };
        if hit.is_some() {
            return hit;
        }
    }
    None
}

/// The scanner's place in the text.
#[derive(Clone, Copy, PartialEq)]
enum Frame {
    Top,
    /// `$(...)`, with its open `(` count.
    Sub(u32),
    /// `$((...))`, with its open `(` count.
    Arith(u32),
    Tick,
    Double,
    Single,
    AnsiC,
    /// `${...}`: inside double quotes (or a heredoc body) single quotes are text; its open `{` count.
    Brace {
        dq: bool,
        depth: u32,
    },
    /// The bottom of an unquoted heredoc body: like double quotes, but `"` is text and nothing closes it.
    Here,
}

impl Frame {
    fn code(self) -> bool {
        matches!(
            self,
            Frame::Top | Frame::Sub(_) | Frame::Arith(_) | Frame::Tick
        )
    }
}

/// A heredoc the scanner read: its body, whether the delimiter was quoted, and the text around its operator.
struct Heredoc {
    quoted: bool,
    body: String,
    /// The operator's line up to `<<`.
    before: String,
    /// The rest of that line after the delimiter word.
    after: String,
    /// The text after the bodies, when `after` ends in `|` (the pipeline goes on after them).
    later: String,
}

struct Scan {
    hit: Option<Hit>,
    /// False when the text ends inside a quote or substitution: zsh refuses it.
    closed: bool,
    heredocs: Vec<Heredoc>,
    /// The text without heredoc bodies and end markers, for the lexer.
    stripped: String,
}

/// A heredoc operator waiting for its body: (strip tabs, delimiter, quoted, line start, `<<` at, word end).
struct Pending {
    dash: bool,
    delim: String,
    quoted: bool,
    line_start: usize,
    op_at: usize,
    word_end: usize,
}

fn scan(text: &str, bottom: Frame, scan_depth: usize) -> Scan {
    let chars: Vec<char> = text.chars().collect();
    let n = chars.len();
    let mut stack: Vec<Frame> = vec![bottom];
    let mut hit: Option<Hit> = None;
    let mut heredocs: Vec<Heredoc> = Vec::new();
    let mut cut: Vec<std::ops::Range<usize>> = Vec::new();
    // Backslashes of `\$` in double quotes: the shell drops them, the Python-compatible lexer keeps them, so the
    // string `zsh -c "echo \$h:r"` hands over reads `echo $h:r` only with them gone.
    let mut drop: Vec<usize> = Vec::new();
    let mut pending: Vec<Pending> = Vec::new();
    let mut line_start = 0;
    let mut i = 0;
    while i < n {
        let c = chars[i];
        let top = *stack.last().unwrap_or(&bottom);
        if c == '\n' && !top.code() {
            line_start = i + 1;
        }
        match top {
            Frame::Single => {
                if c == '\'' {
                    stack.pop();
                }
            }
            Frame::AnsiC => {
                if c == '\\' {
                    i += 1;
                } else if c == '\'' {
                    stack.pop();
                }
            }
            Frame::Double | Frame::Here => match c {
                '\\' => {
                    if top == Frame::Double && chars.get(i + 1) == Some(&'$') {
                        drop.push(i);
                    }
                    i += 1;
                }
                '"' if top == Frame::Double => {
                    stack.pop();
                }
                '`' => stack.push(Frame::Tick),
                '$' => {
                    i = dollar(&chars, i, top, &mut stack, &mut hit);
                    continue;
                }
                _ => {}
            },
            Frame::Brace { dq, depth } => match c {
                '\\' => i += 1,
                '\'' if !dq => stack.push(Frame::Single),
                '"' => stack.push(Frame::Double),
                '`' => stack.push(Frame::Tick),
                '{' => {
                    if let Some(f) = stack.last_mut() {
                        *f = Frame::Brace {
                            dq,
                            depth: depth + 1,
                        };
                    }
                }
                '}' => {
                    if depth == 0 {
                        stack.pop();
                    } else if let Some(f) = stack.last_mut() {
                        *f = Frame::Brace {
                            dq,
                            depth: depth - 1,
                        };
                    }
                }
                '$' => {
                    i = dollar(&chars, i, top, &mut stack, &mut hit);
                    continue;
                }
                _ => {}
            },
            Frame::Top | Frame::Sub(_) | Frame::Arith(_) | Frame::Tick => {
                let word_start =
                    i == 0 || chars[i - 1].is_whitespace() || ";&|()<>".contains(chars[i - 1]);
                match c {
                    '\\' => i += 1,
                    '\'' => stack.push(Frame::Single),
                    '"' => stack.push(Frame::Double),
                    '`' if top == Frame::Tick => {
                        stack.pop();
                    }
                    '`' => stack.push(Frame::Tick),
                    '#' if word_start => {
                        while i < n && chars[i] != '\n' {
                            i += 1;
                        }
                        continue;
                    }
                    '$' => {
                        i = dollar(&chars, i, top, &mut stack, &mut hit);
                        continue;
                    }
                    '(' => {
                        if let Some(Frame::Sub(p) | Frame::Arith(p)) = stack.last_mut() {
                            *p += 1;
                        }
                    }
                    ')' => match stack.last_mut() {
                        Some(Frame::Sub(0)) => {
                            stack.pop();
                        }
                        Some(Frame::Arith(0)) => {
                            stack.pop();
                            if chars.get(i + 1) == Some(&')') {
                                i += 1;
                            }
                        }
                        Some(Frame::Sub(p) | Frame::Arith(p)) => *p -= 1,
                        _ => {}
                    },
                    '<' if !matches!(top, Frame::Arith(_))
                        && chars.get(i + 1) == Some(&'<')
                        && chars.get(i + 2) != Some(&'<')
                        && (i == 0 || chars[i - 1] != '<') =>
                    {
                        if let Some((dash, delim, quoted, word_end)) = heredoc_op(&chars, i) {
                            pending.push(Pending {
                                dash,
                                delim,
                                quoted,
                                line_start,
                                op_at: i,
                                word_end,
                            });
                            i = word_end;
                            continue;
                        }
                    }
                    '\n' => {
                        if !pending.is_empty() {
                            let op_line_end = i;
                            let mut k = i + 1;
                            let mut batch: Vec<(Pending, String)> = Vec::new();
                            for p in pending.drain(..) {
                                let body_start = k;
                                let mut lines: Vec<String> = Vec::new();
                                while k < n {
                                    let end = (k..n).find(|&j| chars[j] == '\n').unwrap_or(n);
                                    let line: String = chars[k..end].iter().collect();
                                    k = (end + 1).min(n);
                                    let cmp = if p.dash {
                                        line.trim_start_matches('\t')
                                    } else {
                                        line.as_str()
                                    };
                                    if cmp == p.delim {
                                        break;
                                    }
                                    lines.push(line);
                                }
                                cut.push(body_start..k);
                                let body = lines.join("\n");
                                if !p.quoted && hit.is_none() && scan_depth < MAX_SCAN_DEPTH {
                                    let inner = scan(&body, Frame::Here, scan_depth + 1);
                                    if inner.closed {
                                        hit = inner.hit;
                                    }
                                }
                                batch.push((p, body));
                            }
                            for (p, body) in batch {
                                let after: String = chars[p.word_end..op_line_end].iter().collect();
                                let later = if after.trim_end().ends_with('|') {
                                    chars[k..].iter().collect()
                                } else {
                                    String::new()
                                };
                                heredocs.push(Heredoc {
                                    quoted: p.quoted,
                                    body,
                                    before: chars[p.line_start..p.op_at].iter().collect(),
                                    after,
                                    later,
                                });
                            }
                            i = k;
                            line_start = k;
                            continue;
                        }
                        line_start = i + 1;
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }
    let mut stripped = String::with_capacity(text.len());
    let mut cuts = cut.iter().peekable();
    let mut drops = drop.iter().copied().peekable();
    let mut k = 0;
    while k < n {
        if let Some(r) = cuts.peek() {
            if k >= r.start {
                k = k.max(r.end);
                cuts.next();
                continue;
            }
        }
        while drops.peek().is_some_and(|&d| d < k) {
            drops.next();
        }
        if drops.peek() == Some(&k) {
            drops.next();
        } else {
            stripped.push(chars[k]);
        }
        k += 1;
    }
    Scan {
        hit,
        closed: stack.len() == 1,
        heredocs,
        stripped,
    }
}

/// A heredoc operator at `i` (`<<`, `<<-`): (strip tabs, delimiter as unquoted, quoted, index after the word).
fn heredoc_op(chars: &[char], i: usize) -> Option<(bool, String, bool, usize)> {
    let n = chars.len();
    let mut k = i + 2;
    let dash = chars.get(k) == Some(&'-');
    if dash {
        k += 1;
    }
    while matches!(chars.get(k), Some(' ' | '\t')) {
        k += 1;
    }
    let mut delim = String::new();
    let mut quoted = false;
    while k < n {
        let c = chars[k];
        if c.is_whitespace() || ";&|()<>".contains(c) {
            break;
        }
        match c {
            '\'' | '"' => {
                quoted = true;
                k += 1;
                while k < n && chars[k] != c {
                    if c == '"' && chars[k] == '\\' && k + 1 < n {
                        k += 1;
                    }
                    delim.push(chars[k]);
                    k += 1;
                }
                k += 1;
            }
            '\\' => {
                quoted = true;
                if let Some(&d) = chars.get(k + 1) {
                    delim.push(d);
                }
                k += 2;
            }
            _ => {
                delim.push(c);
                k += 1;
            }
        }
    }
    (!delim.is_empty()).then_some((dash, delim, quoted, k.min(n)))
}

/// Reads the `$` at `i`: opens `${`, `$(`, `$((` or `$'`, or reads a parameter and records a modifier after it.
/// Returns where to go on.
fn dollar(
    chars: &[char],
    i: usize,
    top: Frame,
    stack: &mut Vec<Frame>,
    hit: &mut Option<Hit>,
) -> usize {
    let in_dq = matches!(
        top,
        Frame::Double | Frame::Here | Frame::Brace { dq: true, .. }
    );
    match chars.get(i + 1) {
        Some('{') => {
            stack.push(Frame::Brace {
                dq: in_dq,
                depth: 0,
            });
            return i + 2;
        }
        Some('(') => {
            if chars.get(i + 2) == Some(&'(') {
                stack.push(Frame::Arith(0));
                return i + 3;
            }
            stack.push(Frame::Sub(0));
            return i + 2;
        }
        Some('\'') if !in_dq => {
            stack.push(Frame::AnsiC);
            return i + 2;
        }
        _ => {}
    }
    let Some(end) = param_end(chars, i) else {
        return i + 1;
    };
    // `&` is an operator outside quotes; in `"..."`, `${...}` and heredoc bodies it is the repeat modifier.
    let amp = !top.code();
    if hit.is_none() && chars.get(end) == Some(&':') && modifier_at(chars, end + 1, amp) {
        let after: String = chars[end + 1..]
            .iter()
            .take_while(|c| !c.is_whitespace() && !"'\"`;&|()<>".contains(**c))
            .take(24)
            .collect();
        *hit = Some(Hit {
            param: chars[i + 1..end].iter().collect(),
            modifier: chars.get(end + 1).copied().unwrap_or(':'),
            after,
        });
    }
    end
}

/// The end of the parameter whose `$` is at `i`: flags (`$=h`, `$~h`, `$^h`, `$+h`, `$#h`), then a name, digits
/// (`$10` is parameter ten in zsh) or one special (`@ * # ? $ ! -`), then subscripts (`$h[1,4]`). None if no
/// parameter follows the `$`.
fn param_end(chars: &[char], i: usize) -> Option<usize> {
    let is_name = |c: &char| c.is_ascii_alphanumeric() || *c == '_';
    let mut j = i + 1;
    while matches!(chars.get(j), Some('^' | '=' | '~' | '+')) {
        j += 1;
    }
    if chars.get(j) == Some(&'#') && chars.get(j + 1).is_some_and(is_name) {
        j += 1;
    }
    match chars.get(j) {
        Some(c) if c.is_ascii_alphabetic() || *c == '_' => {
            while chars.get(j).is_some_and(is_name) {
                j += 1;
            }
        }
        Some(c) if c.is_ascii_digit() => {
            while chars.get(j).is_some_and(char::is_ascii_digit) {
                j += 1;
            }
        }
        Some('@' | '*' | '#' | '?' | '$' | '!' | '-') => j += 1,
        _ => return None,
    }
    while chars.get(j) == Some(&'[') {
        let mut depth = 0u32;
        let mut close = None;
        for (k, c) in chars.iter().enumerate().skip(j).take(256) {
            match c {
                '[' => depth += 1,
                ']' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(k);
                        break;
                    }
                }
                '\n' => break,
                _ => {}
            }
        }
        match close {
            Some(k) => j = k + 1,
            None => break,
        }
    }
    Some(j)
}

/// True if zsh reads the text at `k` (just after the colon) as a modifier.
fn modifier_at(chars: &[char], k: usize, amp: bool) -> bool {
    let mut k = k;
    for _ in 0..64 {
        match chars.get(k) {
            Some(c) if MODIFIERS.contains(*c) => return true,
            Some('&') => return amp,
            // Prefixes that need a modifier after them: `:fr`, `:gs/a/b/`, `:wr`.
            Some('f' | 'g' | 'w') => k += 1,
            // `:F:N:` and `:W:sep:` take a delimited argument, then a modifier: `:F:2:r`.
            Some('F' | 'W') => {
                let Some(&d) = chars.get(k + 1) else {
                    return false;
                };
                if d.is_alphanumeric() || d.is_whitespace() || d == '_' {
                    return false;
                }
                let close = chars
                    .iter()
                    .enumerate()
                    .skip(k + 2)
                    .take(64)
                    .find(|(_, c)| **c == d || c.is_whitespace())
                    .map(|(m, _)| m);
                match close {
                    Some(m) if chars[m] == d => k = m + 1,
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
    false
}

/// An unquoted heredoc body as the shell around it leaves it: `\$`, `` \` `` and `\\` lose their backslash, and a
/// backslash-newline joins lines. Other expansions stay as written.
fn unescape_heredoc(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut it = body.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.peek() {
                Some('$' | '`' | '\\') => {
                    if let Some(n) = it.next() {
                        out.push(n);
                    }
                    continue;
                }
                Some('\n') => {
                    it.next();
                    continue;
                }
                _ => {}
            }
        }
        out.push(c);
    }
    out
}

/// How the shell word `w` reads what it runs: zsh for `zsh`; `source` and `.` run it in the current shell (`ctx`);
/// any other shell is another shell.
fn reader(w: &str, ctx: Shell) -> Shell {
    match pyfs::basename(w) {
        "zsh" => ZSH,
        "source" | "." => ctx.fresh(),
        _ => OTHER,
    }
}

/// Who runs what a simple command reads on stdin, if anything does: `zsh`, `bash -s`, `timeout 9 zsh`,
/// `source /dev/stdin` (the current shell), or another shell through a wrapper (`ssh host`, `docker exec -i c sh`).
fn stdin_reader(seg: &[String], ctx: Shell) -> Option<Shell> {
    let s = strip_redirs(seg);
    if s.is_empty() {
        return None;
    }
    if shell_runs_stdin(&s) {
        return stdin_shell_at(&s).map(|at| reader(&s[at], ctx));
    }
    wrappers::runs_stdin_through(&s).then_some(OTHER)
}

/// Where a pipeline from segment `from` ends up.
enum Pipe {
    /// A shell runs it, after these filters.
    Shell(Shell, Vec<Vec<String>>),
    /// It goes on past the last segment (`cat <<EOF |`), through these filters so far.
    Continues(Vec<Vec<String>>),
    /// No shell runs it.
    Data,
}

fn pipe_from(
    segs: &[(Vec<String>, String)],
    from: usize,
    mut chain: Vec<Vec<String>>,
    ctx: Shell,
) -> Pipe {
    for (seg, sep) in segs.iter().skip(from) {
        if let Some(shell) = stdin_reader(seg, ctx) {
            return Pipe::Shell(shell, chain);
        }
        chain.push(seg.clone());
        if !super::is_pipe(sep) {
            return Pipe::Data;
        }
    }
    Pipe::Continues(chain)
}

/// The simple command a heredoc's line holds up to `before`: the line lexed whole, or the piece after the last
/// operator when the line doesn't lex alone (`x="$(cat <<EOF`).
fn piece_before(before: &str) -> &str {
    before
        .rsplit([';', '&', '|', '(', ')'])
        .next()
        .unwrap_or("")
}

/// Who runs a heredoc's body, and through which filters: the command reading it (`zsh <<'EOF'`,
/// `timeout 9 bash <<EOF`, `source /dev/stdin <<EOF`), the command running its output (`eval "$(cat <<'EOF'`,
/// `bash -c "$(cat <<EOF`), or a shell its pipeline ends in (`cat <<'EOF' | zsh`, or `cat <<'EOF' |` with the shell
/// on the first command line after the body). None for data.
fn heredoc_reader(h: &Heredoc, ctx: Shell) -> Option<(Shell, Vec<Vec<String>>)> {
    let tokens = lex_lines(&h.before).or_else(|_| lex_lines(piece_before(&h.before)));
    if let Ok(tokens) = tokens {
        if let Some(shell) = raw_segments(&tokens)
            .pop()
            .and_then(|seg| stdin_reader(&seg, ctx))
        {
            return Some((shell, Vec::new()));
        }
    }
    if let Some(shell) = output_reader(&h.before, ctx) {
        return Some((shell, Vec::new()));
    }
    let tokens = lex_lines(&format!("true {}", h.after)).ok()?;
    let segs = segments_with_seps(tokens);
    if segs.first().is_none_or(|(_, sep)| !super::is_pipe(sep)) {
        return None;
    }
    match pipe_from(&segs, 1, Vec::new(), ctx) {
        Pipe::Shell(shell, chain) => Some((shell, chain)),
        Pipe::Data => None,
        Pipe::Continues(mut chain) => {
            for line in h.later.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let segs = segments_with_seps(lex_lines(line).ok()?);
                match pipe_from(&segs, 0, std::mem::take(&mut chain), ctx) {
                    Pipe::Shell(shell, c) => return Some((shell, c)),
                    Pipe::Continues(c) => chain = c,
                    Pipe::Data => return None,
                }
            }
            None
        }
    }
}

/// Who runs the output of a heredoc whose line runs up to `before` (`super::output_runs`): eval or the command
/// itself (`$(cat <<EOF ...)`) in the current shell, `zsh -c "$(cat <<EOF`, `source <(cat <<EOF`, `bash <(...)`.
fn output_reader(before: &str, ctx: Shell) -> Option<Shell> {
    if !output_runs(before) {
        return None;
    }
    let cut = before.rfind('(')?;
    let opener = &before[..cut];
    let dollar = opener.ends_with('$');
    let consumer = &opener[..opener.len().saturating_sub(1)];
    let consumer = consumer.strip_suffix('"').unwrap_or(consumer);
    let tokens = lex_lines(piece_before(consumer)).ok()?;
    match raw_segments(&tokens).into_iter().next() {
        None => dollar.then_some(ctx.fresh()),
        Some(seg) if seg[0] == "eval" => Some(ctx.fresh()),
        Some(seg) => stdin_shell_at(&seg).map(|at| reader(&seg[at], ctx)),
    }
}

/// True if a script's first line runs it with zsh (`#!/bin/zsh`, `#!/usr/bin/env zsh`, `#!/usr/bin/env -S zsh -e`).
fn zsh_shebang(text: &str) -> bool {
    let Some(line) = text.lines().next().and_then(|l| l.strip_prefix("#!")) else {
        return false;
    };
    let mut words = line.split_whitespace();
    let Some(mut prog) = words.next() else {
        return false;
    };
    if pyfs::basename(prog) == "env" {
        match words.find(|w| !w.starts_with('-')) {
            Some(p) => prog = p,
            None => return false,
        }
    }
    pyfs::basename(prog) == "zsh"
}

/// The script file a simple command runs: (path, fed by name, who reads it). `zsh FILE`, `bash FILE`, `source FILE`,
/// `. FILE` (also behind argv wrappers); `./FILE` or `/path/FILE` as the command: no reader yet, its shebang decides
/// (`scripts::read_script` reads only shell shebangs or none).
fn script_file(rs: &[String], ctx: Shell) -> Option<(String, bool, Option<Shell>)> {
    let (file, _) = runs_file(rs)?;
    let mut seg = rs.to_vec();
    while let Some(inner) = wrappers::argv_wrapper_inner(&seg) {
        seg = inner;
    }
    let seg = strip_redirs(&seg);
    let verb = seg.first()?;
    let b = pyfs::basename(verb);
    if C_SHELLS.contains(&b) || b == "source" || b == "." {
        return Some((file, true, Some(reader(verb, ctx))));
    }
    Some((file, false, None))
}

/// A script file a command runs: (path as written, fed to a shell by name or on stdin, who reads it if known
/// before its shebang is read, filters on the way: `cat F | sed ... | zsh`).
type ScriptRun = (String, bool, Option<Shell>, Vec<Vec<String>>);

/// The texts `s` runs, and how each is read (`ctx`: how `s` itself is read).
fn runs(s: &Scan, cwd: &Cwd, ctx: Shell) -> Vec<Run> {
    let mut out: Vec<Run> = Vec::new();
    // Files written in this command: (path, text as written to disk).
    let mut written: Vec<(String, String)> = Vec::new();
    for h in &s.heredocs {
        // An unquoted body reaches its reader after the shell around it expanded it: `\$h:r` is then `$h:r`.
        let text = if h.quoted {
            h.body.clone()
        } else {
            unescape_heredoc(&h.body)
        };
        if let Some((shell, chain)) = heredoc_reader(h, ctx) {
            for t in super::filters::outputs(&chain, &text) {
                out.push(run(t, shell));
            }
        }
        if let Some(f) = heredoc_target(&format!("{} {}", piece_before(&h.before), h.after)) {
            written.push((f, text));
        }
    }
    let Ok(tokens) = lex_lines(&s.stripped) else {
        return out;
    };
    let raw_segs = raw_segments(&tokens);
    let segs = segments_with_seps(tokens.clone());
    // `zsh -c STRING`, `bash -c STRING`, `eval ARGS`, here-strings and `<(echo ...)` fed to a shell, `source` or `.`.
    for (seg, _) in &segs {
        let shell = if seg[0] == "eval" {
            ctx.fresh()
        } else {
            match stdin_shell_at(seg) {
                Some(at) => reader(&seg[at], ctx),
                None => continue,
            }
        };
        out.extend(nested_commands(seg).into_iter().map(|t| run(t, shell)));
    }
    // The shell that runs a pipeline from each segment on, and the filters before it, found in one pass from the
    // end (a long pipeline is linear, not quadratic).
    let readers: Vec<Option<Shell>> = segs.iter().map(|(s, _)| stdin_reader(s, ctx)).collect();
    let mut first: Vec<Option<usize>> = vec![None; segs.len() + 1];
    for j in (0..segs.len()).rev() {
        first[j] = if readers[j].is_some() {
            Some(j)
        } else if super::is_pipe(&segs[j].1) {
            first[j + 1]
        } else {
            None
        };
    }
    let shell_from = |from: usize| -> Option<(Shell, Vec<Vec<String>>)> {
        let j = first.get(from).copied().flatten()?;
        let chain = segs[from..j].iter().map(|(s, _)| s.clone()).collect();
        Some((readers[j]?, chain))
    };
    // `echo '...' | zsh`, `printf ... | sed ... | bash`.
    for (i, (seg, sep)) in segs.iter().enumerate() {
        if !super::is_pipe(sep) {
            continue;
        }
        let Some(lines) = printed_lines(seg) else {
            continue;
        };
        if let Some((shell, chain)) = shell_from(i + 1) {
            for t in super::filters::outputs(&chain, &lines.join("\n")) {
                out.push(run(t, shell));
            }
        }
    }
    // Script files: `zsh F`, `bash F`, `source F`, `./F` (its shebang decides), `zsh < F`, `cat F | zsh`.
    for rs in &raw_segs {
        if let Some(w) = printed_to_file(rs) {
            written.push(w);
        }
    }
    let mut files: Vec<ScriptRun> = Vec::new();
    for rs in &raw_segs {
        if let Some((f, explicit, shell)) = script_file(rs, ctx) {
            files.push((f, explicit, shell, Vec::new()));
        }
        if let Some(k) = rs.iter().position(|w| w == "<") {
            if let (Some(shell), Some(f)) = (stdin_reader(rs, ctx), rs.get(k + 1)) {
                files.push((f.clone(), true, Some(shell), Vec::new()));
            }
        }
    }
    for (i, (seg, sep)) in segs.iter().enumerate() {
        if !super::is_pipe(sep) || pyfs::basename(&seg[0]) != "cat" {
            continue;
        }
        if let Some((shell, chain)) = shell_from(i + 1) {
            for a in strip_redirs(&seg[1..])
                .into_iter()
                .filter(|a| !a.starts_with('-'))
            {
                files.push((a, true, Some(shell), chain.clone()));
            }
        }
    }
    let cds = cd_targets(&segs, cwd);
    let by_shebang = |text: &str| if zsh_shebang(text) { ZSH } else { OTHER };
    for (f, explicit, shell, chain) in files {
        if let Some((_, body)) = written.iter().rev().find(|(w, _)| same_path(w, &f)) {
            let shell = shell.unwrap_or_else(|| by_shebang(body));
            for t in super::filters::outputs(&chain, body) {
                out.push(run(t, shell));
            }
            continue;
        }
        if WALKS.with(|w| w.get()) >= MAX_WALKS {
            break;
        }
        // Reading a file counts against the budget too.
        WALKS.with(|w| w.set(w.get() + 1));
        if let scripts::Script::Text(text, canon) = read_script_cd(&f, cwd, explicit, &cds) {
            let shell = shell.unwrap_or_else(|| by_shebang(&text));
            for t in super::filters::outputs(&chain, &text) {
                out.push(Run {
                    text: t,
                    shell,
                    file: Some(canon.clone()),
                });
            }
        }
    }
    // Substitution bodies run in the same shell; zsh's were scanned with this text.
    let same = Shell {
        scan: false,
        ..ctx.fresh()
    };
    out.extend(substitutions(&s.stripped).into_iter().map(|b| run(b, same)));
    // What a wrapper runs, rebuilt (`timeout 9 zsh -c ...`, `find . -exec zsh -c ...`, `ssh host '...'`): argv or a
    // remote shell, so only strings handed to zsh inside it count.
    for rs in &raw_segs {
        out.extend(
            wrappers::wrapped_commands(rs)
                .into_iter()
                .map(|w| run(w, OTHER)),
        );
    }
    // The variables the command sets put in: `c='echo $h:r'; zsh -c "$c"`.
    if ctx.expand {
        if let Some(x) = expand_vars(&s.stripped, &tokens) {
            out.push(run(
                x,
                Shell {
                    scan: false,
                    expand: false,
                    ..ctx
                },
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(cmd: &str) -> Option<String> {
        let s = scan(cmd, Frame::Top, 0);
        if !s.closed {
            return None;
        }
        s.hit.map(|h| format!("{}:{}", h.param, h.modifier))
    }

    #[test]
    fn scanner_follows_the_probe_table() {
        // Every char after `$h:`, unquoted.
        for c in ('a'..='z').chain('A'..='Z') {
            let want = "aAcehlPqQrstu".contains(c);
            assert_eq!(hit(&format!("echo $h:{c}zz")).is_some(), want, "$h:{c}zz");
        }
        for d in '0'..='9' {
            assert_eq!(hit(&format!("echo $h:{d}")), None);
        }
        for p in [
            "/", ":", "-", "=", ".", ",", "+", "@", "%", "^", "_", "~", "!", "]", "}", "{",
        ] {
            assert_eq!(hit(&format!("echo $h:{p}x")), None, "$h:{p}x");
        }
        assert_eq!(hit("echo $h:&zz"), None);
        assert_eq!(hit("echo \"$h:&\"").as_deref(), Some("h:&"));
        assert_eq!(hit("echo \"$h:;\""), None);
        assert_eq!(hit("echo $h:fr").as_deref(), Some("h:f"));
        assert_eq!(hit("echo $h:fzz"), None);
        assert_eq!(hit("echo $h:gs/a/b/").as_deref(), Some("h:g"));
        assert_eq!(hit("echo $h:gzz"), None);
        assert_eq!(hit("echo $h:wr").as_deref(), Some("h:w"));
        assert_eq!(hit("echo $h:F:2:r").as_deref(), Some("h:F"));
        assert_eq!(hit("echo $h:Fzz"), None);
        assert_eq!(hit("echo $h:W:x:r").as_deref(), Some("h:W"));
        assert_eq!(hit("echo $h:Wzz"), None);
        assert_eq!(hit("echo $h:s"), Some("h:s".into()));
        // Specials and flags.
        for p in [
            "1", "10", "@", "*", "#", "?", "$", "!", "-", "0", "_", "=h", "~h", "^h", "#h", "+h",
        ] {
            assert_eq!(
                hit(&format!("echo ${p}:h")),
                Some(format!("{p}:h")),
                "${p}:h"
            );
        }
        assert_eq!(hit("echo $h[1,4]:r").as_deref(), Some("h[1,4]:r"));
        assert_eq!(hit("echo $h[1]x:r"), None);
        // Quoting.
        assert_eq!(hit("echo '$h:r'"), None);
        assert_eq!(hit("echo $'$h:r'"), None);
        assert_eq!(hit("echo \\$h:r"), None);
        assert_eq!(hit("echo \"\\$h:r\""), None);
        assert_eq!(hit("echo $h:\\r"), None);
        assert_eq!(hit("echo $h:'r'"), None);
        assert_eq!(hit("echo \"'$h:r'\"").as_deref(), Some("h:r"));
        assert_eq!(hit("echo x # $h:r"), None);
        assert_eq!(hit("echo a#$h:r").as_deref(), Some("h:r"));
        // Braces.
        assert_eq!(hit("echo ${h}:r"), None);
        assert_eq!(hit("echo ${h:r} ${h:-d}"), None);
        assert_eq!(hit("echo ${h:-$x:r}").as_deref(), Some("x:r"));
        assert_eq!(hit("echo ${h:-$x:&}").as_deref(), Some("x:&"));
        assert_eq!(hit("echo ${h:-'$x:r'}"), None);
        assert_eq!(hit("echo \"${h:-'$x:r'}\"").as_deref(), Some("x:r"));
        // Heredocs.
        assert_eq!(hit("cat <<EOF\n$h:r\nEOF").as_deref(), Some("h:r"));
        assert_eq!(hit("cat <<-EOF\n\t'$h:r'\n\tEOF").as_deref(), Some("h:r"));
        assert_eq!(hit("cat <<EOF\n$h:&\nEOF").as_deref(), Some("h:&"));
        assert_eq!(hit("cat <<EOF\n\\$h:r\nEOF"), None);
        for q in ["'EOF'", "\"EOF\"", "\\EOF", "E'O'F"] {
            assert_eq!(hit(&format!("cat <<{q}\n$h:r\nEOF\necho ok")), None, "{q}");
        }
        assert_eq!(
            hit("cat <<'EOF'\n$h:r\nEOF\necho $h:t").as_deref(),
            Some("h:t")
        );
        // Substitutions.
        assert_eq!(hit("echo $(echo $h:r)").as_deref(), Some("h:r"));
        assert_eq!(hit("echo \"$(echo $h:r)\"").as_deref(), Some("h:r"));
        assert_eq!(hit("echo `echo $h:r`").as_deref(), Some("h:r"));
        assert_eq!(hit("echo $(( 1 + 2 )) $h:t").as_deref(), Some("h:t"));
        // An open quote: zsh refuses the command.
        assert_eq!(hit("echo \"$h:r"), None);
    }

    #[test]
    fn unescape_heredoc_keeps_other_text() {
        assert_eq!(unescape_heredoc("a \\$h:r \\` \\\\ \\x"), "a $h:r ` \\ \\x");
        assert_eq!(unescape_heredoc("a\\\nb"), "ab");
    }

    #[test]
    fn shebangs() {
        assert!(zsh_shebang("#!/bin/zsh\nls"));
        assert!(zsh_shebang("#!/usr/bin/env zsh\nls"));
        assert!(zsh_shebang("#!/usr/bin/env -S zsh -e\nls"));
        assert!(!zsh_shebang("#!/bin/bash\nls"));
        assert!(!zsh_shebang("ls\n"));
        assert!(!zsh_shebang("#!/usr/bin/env\n"));
    }

    #[test]
    fn deep_and_wide_input_stays_bounded() {
        let deep = "$(".repeat(5_000) + "echo $h:r" + &")".repeat(5_000);
        assert_eq!(hit(&deep).as_deref(), Some("h:r"));
        let nested = "x=$(cat <<EOF\n".repeat(200);
        let _ = scan(&nested, Frame::Top, 0);
        let long = format!("echo $h:{}", "f".repeat(10_000));
        assert_eq!(hit(&long), None);
        let cwd = Cwd::Falsy;
        let many = "zsh -c 'zsh -c \"echo ok\"'; ".repeat(2_000);
        assert_eq!(reason(&many, &cwd), None);
    }
}
