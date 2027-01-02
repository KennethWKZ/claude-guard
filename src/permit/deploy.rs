//! Deploy scripts that run without a prompt, from the `[[deploy_script]]` entries of `environments.local.toml`: a
//! package.json script whose text the person wrote down, with their AWS profile, from a clean checkout that holds the
//! newest commit of its branch on origin (docs/adr/0030-listed-deploy-scripts.md).
//!
//! The whole command must fit a small grammar, and anything else prompts. Nothing here tries to understand other shell:
//! a reader that did was wrong in more than thirty ways.
//!
//! ```text
//! command = { setup sep } step { sep step }          sep = ";" | newline | "&&" (after a cd, "&&" up to the last deploy)
//! setup   = "cd" PATH | "export" { "AWS_PROFILE=" NAME | "AWS_REGION=" NAME | "AWS_PAGER=" }
//! step    = deploy | "echo" { TEXT } | "date" [ +FORMAT ] | "tail" -N LOG [ "|" cut ]
//! deploy  = { "AWS_PROFILE=" NAME | "AWS_REGION=" NAME } [ "nice" -n N ] [ "timeout" N ]
//!           "pnpm" [ "run" ] [ "--silent" ] SCRIPT
//!           [ "> LOG" ] [ "2>&1" ] [ "|" "tail" -N ] [ "|" cut ]
//! ```

use super::command::{self, Ctx, Found, PNPM_BUILTINS, R};
use super::github::{self, SHELL_CHANGES, Sep, Settled, Stmt};
use super::map::{DeployRule, Map};
use crate::shell_cd::Here;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const STATUS_LIMIT: Duration = Duration::from_secs(2);
/// The hook has 10 seconds in all (README, "claude-guard permit").
const REMOTE_LIMIT: Duration = Duration::from_secs(8);
const MAX_COMMAND: usize = 4096;
/// Each deploy reads package.json, and the hook has to answer in time.
const MAX_DEPLOYS: usize = 4;
/// The one substitution a deploy may hold: a number for `nice`.
const NICE: &str = "\"$(test-workers --nice)\"";
const JOB_DIR: &str = "$CLAUDE_JOB_DIR/";
/// Set in the session, these win over the profile, or point git at another checkout.
const MISLEADING: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
];

/// The checkout to look at once everything else has passed.
#[derive(Debug, PartialEq, Eq)]
pub struct Checkout {
    pub top: PathBuf,
    pub branch: String,
}

/// The listed deploys in `command`, the command without them, and the checkout they deploy. Err with the reason when it
/// names a listed script but can't be proved; None when it is about something else.
pub fn settle(map: &Map, command: &str, cwd: &str) -> Result<(Settled, Checkout), Option<String>> {
    let Some(script) = map
        .deploys
        .iter()
        .map(|r| &r.script)
        .find(|s| command.contains("pnpm") && command.contains(s.as_str()))
    else {
        return Err(None);
    };
    let say = |e: String| Some(format!("{script}: {e}"));
    let read = read(command).map_err(say)?;
    let mut here = Here::start(cwd).ok_or_else(|| say("no such folder".into()))?;
    for to in &read.folders {
        here = here.cd(to).map_err(say)?;
    }
    let dir = here.real().map_err(say)?;
    // Without a repository or an entry for it, this is another project's script of the same name.
    let (top, repo) = command::repo_of(&mut Ctx::new(map), &dir).map_err(|_| None)?;
    let mut branch: Option<&str> = None;
    let mut found = Vec::new();
    for d in &read.deploys {
        let rule = map.deploy(&repo, &d.script).ok_or(None)?;
        prove(rule, d, &read, &dir, &top).map_err(say)?;
        if branch.is_some_and(|b| b != rule.up_to_date_with) {
            return Err(say("two deploys that follow different branches".into()));
        }
        branch = Some(&rule.up_to_date_with);
        found.push(Found {
            rule: rule.label.clone(),
            target: format!("{} {} ({})", rule.repo, rule.script, rule.aws_profile),
        });
    }
    let branch = branch.ok_or(None)?.to_string();
    let settled = Settled {
        found,
        rest: read.rest,
    };
    Ok((settled, Checkout { top, branch }))
}

fn prove(rule: &DeployRule, d: &Deploy, read: &Command, dir: &Path, top: &Path) -> R<()> {
    fits(rule, d, read, top)?;
    if let Some(k) = MISLEADING.iter().find(|k| std::env::var_os(k).is_some()) {
        return Err(format!("{k} is set in the session"));
    }
    scripts(rule, dir, top)
}

/// The part of the proof the command's text decides: its profile and its log.
fn fits(rule: &DeployRule, d: &Deploy, read: &Command, top: &Path) -> R<()> {
    let wanted = |p: &String| *p == rule.aws_profile;
    let all = read.profiles.iter().chain(&d.profile);
    if !all.clone().all(wanted) || all.count() == 0 {
        return Err(format!(
            "the command must set AWS_PROFILE={}",
            rule.aws_profile
        ));
    }
    let listed = |x: &String| rule.aws_region.as_ref() == Some(x);
    if let Some(other) = read.regions.iter().chain(&d.region).find(|x| !listed(x)) {
        return Err(format!("AWS_REGION={other} isn't in {}", rule.label));
    }
    match &d.log {
        Some(log) => outside(log, top),
        None => Ok(()),
    }
}

// --- The command to send instead ----------------------------------------------------------------------------------

/// For a command that runs listed deploys in a shape `settle` refuses: one command per deploy that it accepts. Empty when
/// the shape is fine, when the command only names a script, and whenever it isn't clear which checkout it would deploy.
pub fn instead(map: &Map, command: &str, cwd: &str, session: &str) -> Vec<String> {
    let runs = running(map, command, cwd).unwrap_or_default();
    let fine = read(command).is_ok_and(|c| {
        c.deploys.len() == runs.len()
            && c.deploys
                .iter()
                .zip(&runs)
                .all(|(d, (rule, top))| fits(rule, d, &c, top).is_ok())
    });
    if fine {
        return Vec::new();
    }
    let id: String = session
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(8)
        .collect();
    let mut send: Vec<String> = Vec::new();
    for (rule, top) in &runs {
        let log = format!("/tmp/{}-{id}.log", rule.script.replace([':', '/'], "-"));
        let region = rule
            .aws_region
            .as_ref()
            .map_or(String::new(), |x| format!("AWS_REGION={x} "));
        let one = format!(
            "cd {} && AWS_PROFILE={} {region}pnpm run {} > {log} 2>&1; echo \"exit $?\"; tail -20 {log}",
            top.display(),
            rule.aws_profile,
            rule.script
        );
        // Never send a command that would be refused: that could go round for ever.
        if settle(map, &one, "/").is_err() {
            return Vec::new();
        }
        if !send.contains(&one) {
            send.push(one);
        }
    }
    send
}

/// The listed deploys the command runs, in order, each with its checkout. None when any part of that is in doubt, or when
/// the command sets something for them that the command to send would drop.
fn running<'m>(map: &'m Map, command: &str, cwd: &str) -> Option<Vec<(&'m DeployRule, PathBuf)>> {
    let named = |r: &DeployRule| command.contains(&r.script);
    if command.len() > MAX_COMMAND || !command.contains("pnpm") || !map.deploys.iter().any(named) {
        return None;
    }
    let c: Vec<char> = command.chars().collect();
    if has_bare_paren(&c) {
        return None;
    }
    let stmts = github::statements(&c).ok()?;
    let mut ctx = Ctx::new(map);
    let mut here = Here::start(cwd)?;
    let mut moves: Vec<usize> = Vec::new();
    let mut sets: Vec<(String, Option<String>)> = Vec::new();
    let mut out: Vec<(&DeployRule, PathBuf)> = Vec::new();
    for (n, s) in stmts.iter().enumerate() {
        if s.words.iter().any(|w| UNCLEAR.contains(&w.raw.as_str())) {
            return None;
        }
        let (own, at) = github::command_at(&s.words);
        let at = at.min(s.words.len());
        let words: Vec<Option<&str>> = s.words[at..].iter().map(|w| w.text.as_deref()).collect();
        let before = s.words[..own].iter().filter_map(|w| assigned(&w.raw));
        match words.as_slice() {
            // `NAME=value` alone stays in the shell, unless the name is already exported or the shell obeys it.
            [] => {
                for (name, value) in before {
                    if name == "AWS_PROFILE" {
                        sets.push((name, value));
                    } else if reaches_programs(&name) {
                        return None;
                    }
                }
            }
            [Some("export"), ..] => {
                for w in &s.words[at + 1..] {
                    sets.push(assigned(&w.raw)?);
                }
            }
            [Some("set"), opts @ ..] => {
                let plain = |o: &Option<&str>| {
                    o.is_some_and(|o| {
                        o == "pipefail"
                            || o.strip_prefix('-')
                                .is_some_and(|f| f.chars().all(|x| "euxo".contains(x)))
                    })
                };
                if !opts.iter().all(plain) {
                    return None;
                }
            }
            [Some(name), ..] if SHELL_CHANGES.contains(name) || SETS.contains(name) => return None,
            [Some("cd"), to @ ..] => {
                let [Some(to)] = to else { return None };
                let by_path = to.starts_with(['/', '.']) || std::env::var_os("CDPATH").is_none();
                if at != 0 || s.nested || s.after == Sep::Other || to.starts_with('-') || !by_path {
                    return None;
                }
                here = here.cd(to).ok()?;
                moves.push(n);
            }
            [Some("pnpm"), args @ ..] => {
                let script = match args {
                    [Some("run"), Some("--silent"), Some(s)] => s,
                    [Some("run" | "--silent"), Some(s)] => s,
                    [Some(s)] => s,
                    _ => continue,
                };
                if !map.deploys.iter().any(|r| r.script == *script) {
                    continue;
                }
                if out.len() == MAX_DEPLOYS || !moves.iter().all(|k| certain(&stmts, *k, n)) {
                    return None;
                }
                let (top, repo) = command::repo_of(&mut ctx, &here.real().ok()?).ok()?;
                // Another repository's script of the same name stays as it is.
                let rule = map.deploy(&repo, script)?;
                let kept = |(name, value): (String, Option<String>)| match name.as_str() {
                    "AWS_PROFILE" => value.as_ref() == Some(&rule.aws_profile),
                    "AWS_REGION" => value.is_some() && value == rule.aws_region,
                    "AWS_PAGER" => true,
                    _ => false,
                };
                if !sets.iter().cloned().chain(before).all(kept) {
                    return None;
                }
                out.push((rule, top));
            }
            _ => {}
        }
    }
    (!out.is_empty()).then_some(out)
}

/// A `(` outside quotes that isn't `$(` or `$((`: a function, an array, a pattern or a sub-shell. A deploy in one may not
/// run, or not here.
fn has_bare_paren(c: &[char]) -> bool {
    let (mut double, mut i) = (false, 0);
    while i < c.len() {
        match c[i] {
            '\\' => i += 1,
            '"' => double = !double,
            '\'' if !double => i = (i + 1..c.len()).find(|k| c[*k] == '\'').unwrap_or(c.len()),
            '$' if c.get(i + 1) == Some(&'(') => i += 1 + usize::from(c.get(i + 2) == Some(&'(')),
            '(' if !double => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

/// Words that start something this doesn't follow, wherever they stand.
const UNCLEAR: &[&str] = &["always", "coproc", "repeat", "function", "[["];
/// Commands that set, export or drop variables in ways not read here.
const SETS: &[&str] = &[
    "typeset", "declare", "local", "readonly", "integer", "float", "unset", "read", "env",
];

/// `NAME=value` as written: the name, and the value when it is plain text.
fn assigned(raw: &str) -> Option<(String, Option<String>)> {
    let (name, value) = raw.split_once('=')?;
    let ok = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    let value = value.trim_matches(['"', '\'']);
    let text = value.chars().all(plain).then(|| value.to_string());
    ok.then(|| (name.to_string(), text))
}

/// A plain `NAME=value` that programs started later would see, or that changes how the shell finds them.
fn reaches_programs(name: &str) -> bool {
    const SHELL: &[&str] = &[
        "path",
        "cdpath",
        "fpath",
        "module_path",
        "ENV",
        "BASH_ENV",
        "ZDOTDIR",
    ];
    let prefixed = [
        "AWS_",
        "NODE_",
        "NPM_",
        "npm_",
        "PNPM_",
        "SLS_",
        "SERVERLESS_",
    ]
    .iter()
    .any(|p| name.starts_with(p));
    prefixed
        || SHELL.contains(&name)
        || github::moves_tools(name)
        || std::env::var_os(name).is_some()
}

/// Statement `k` has run whenever statement `n` does.
fn certain(stmts: &[Stmt], k: usize, n: usize) -> bool {
    match stmts[k].before {
        Sep::Start | Sep::Seq => true,
        Sep::And => stmts[k + 1..=n].iter().all(|s| s.before == Sep::And),
        _ => false,
    }
}

// --- The grammar ------------------------------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Command {
    folders: Vec<String>,
    profiles: Vec<String>,
    regions: Vec<String>,
    deploys: Vec<Deploy>,
    /// The command with each deploy replaced by `true`, for the ask rules.
    rest: String,
}

#[derive(Debug, PartialEq, Eq)]
struct Deploy {
    script: String,
    profile: Option<String>,
    region: Option<String>,
    log: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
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
fn plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_./:@%+,=-".contains(c)
}

fn tokens(text: &str) -> R<Vec<(Tok, usize, usize)>> {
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

fn unread(rest: &str) -> String {
    let shown: String = rest.chars().take_while(|c| *c != '\n').take(24).collect();
    format!(
        "{shown:?} isn't something it reads beside a deploy; run the deploy as a command of its own"
    )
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

fn read(command: &str) -> R<Command> {
    let toks = tokens(command)?;
    let mut out = Command::default();
    let mut steps = false;
    // A `cd` that fails must stop the deploy, so everything up to the last deploy hangs on it.
    let mut loose = false;
    let mut i = 0;
    while i < toks.len() {
        if toks[i].0 == Tok::End && command[toks[i].1..].starts_with('\n') {
            i += 1;
            continue;
        }
        let end = toks[i..]
            .iter()
            .position(|t| matches!(t.0, Tok::End | Tok::And))
            .map_or(toks.len(), |k| i + k);
        let stmt: Vec<Tok> = toks[i..end].iter().map(|t| t.0.clone()).collect();
        let text = toks[i..end]
            .first()
            .map_or("", |first| &command[first.1..toks[end - 1].2]);
        let mut left = text;
        match stmt.as_slice() {
            [Tok::Word(w), args @ ..] if (w == "cd" || w == "export") && !steps => {
                setup(w, args, &mut out).ok_or_else(|| unread(text))?;
            }
            s if step(s) => steps = true,
            s => {
                out.deploys.push(deploy(s).ok_or_else(|| unread(text))?);
                if loose {
                    return Err("join cd and the deploy with &&".into());
                }
                if out.deploys.len() > MAX_DEPLOYS {
                    return Err("too many deploys in one command".into());
                }
                steps = true;
                left = "true";
            }
        }
        out.rest.push_str(left);
        out.rest.push('\n');
        loose |= !out.folders.is_empty() && toks.get(end).is_some_and(|t| t.0 == Tok::End);
        // `a &&` with nothing after it isn't a command.
        if toks.get(end).is_some_and(|t| t.0 == Tok::And) && end + 1 >= toks.len() {
            return Err(unread(text));
        }
        i = end + 1;
    }
    Ok(out)
}

/// `cd` and `export` stand first, so they have run whenever anything after them does.
fn setup(name: &str, args: &[Tok], out: &mut Command) -> Option<()> {
    if name == "cd" {
        let [Tok::Word(to)] = args else { return None };
        // Any other relative name can be looked up in CDPATH.
        let known = ["/", "./", "../"].iter().any(|p| to.starts_with(p)) || to == "." || to == "..";
        return known.then(|| out.folders.push(to.clone()));
    }
    for a in args {
        let Tok::Word(a) = a else { return None };
        match a.split_once('=')? {
            ("AWS_PROFILE", p) => out.profiles.push(p.to_string()),
            ("AWS_REGION", x) => out.regions.push(x.to_string()),
            ("AWS_PAGER", "") => {}
            _ => return None,
        }
    }
    (!args.is_empty()).then_some(())
}

fn step(s: &[Tok]) -> bool {
    match s {
        [Tok::Word(w), args @ ..] if w == "echo" => {
            args.iter().all(|a| matches!(a, Tok::Word(_) | Tok::Text))
        }
        [Tok::Word(w)] => w == "date",
        [Tok::Word(w), Tok::Word(f)] if w == "date" => f.starts_with('+'),
        [Tok::Word(w), Tok::Word(n), Tok::Word(log), more @ ..] if w == "tail" => {
            lines(n) && log.starts_with('/') && cut(more)
        }
        _ => false,
    }
}

/// `-20`.
fn lines(a: &str) -> bool {
    a.strip_prefix('-').is_some_and(number)
}

fn number(a: &str) -> bool {
    (1..=5).contains(&a.len()) && a.chars().all(|c| c.is_ascii_digit())
}

/// Nothing, or `| cut -c1-200`.
fn cut(s: &[Tok]) -> bool {
    match s {
        [] => true,
        [Tok::Pipe, Tok::Word(w), Tok::Word(range)] if w == "cut" => range
            .strip_prefix("-c")
            .is_some_and(|r| r.split('-').count() == 2 && r.split('-').all(number)),
        _ => false,
    }
}

fn deploy(s: &[Tok]) -> Option<Deploy> {
    let word = |t: Option<&Tok>| match t {
        Some(Tok::Word(w)) => Some(w.as_str().to_string()),
        _ => None,
    };
    let is = |t: Option<&Tok>, want: &str| matches!(t, Some(Tok::Word(w)) if w == want);
    let mut i = 0;
    let (mut profile, mut region) = (None, None);
    while let Some((name, value)) = word(s.get(i)).as_deref().and_then(|w| w.split_once('=')) {
        let slot = match name {
            "AWS_PROFILE" => &mut profile,
            "AWS_REGION" => &mut region,
            _ => return None,
        };
        if slot.replace(value.to_string()).is_some() {
            return None;
        }
        i += 1;
    }
    if is(s.get(i), "nice") {
        let level = s.get(i + 2)?;
        let ok = *level == Tok::Nice || matches!(level, Tok::Word(n) if number(n));
        if !is(s.get(i + 1), "-n") || !ok {
            return None;
        }
        i += 3;
    }
    if is(s.get(i), "timeout") {
        word(s.get(i + 1)).filter(|n| number(n))?;
        i += 2;
    }
    if !is(s.get(i), "pnpm") {
        return None;
    }
    i += 1;
    let run = is(s.get(i), "run");
    i += usize::from(run);
    i += usize::from(is(s.get(i), "--silent"));
    let script = word(s.get(i)).filter(|w| run || !PNPM_BUILTINS.contains(&w.as_str()))?;
    let mut rest = &s[i + 1..];
    let mut log = None;
    if let [Tok::To, Tok::Word(file), more @ ..] = rest {
        log = Some(file.clone());
        rest = more;
    }
    if let [Tok::Merge, more @ ..] = rest {
        rest = more;
    }
    if let [Tok::Pipe, Tok::Word(w), Tok::Word(n), more @ ..] = rest
        && w == "tail"
        && lines(n)
    {
        rest = more;
    }
    cut(rest).then_some(Deploy {
        script,
        profile,
        region,
        log,
    })
}

// --- What the deploy uses ---------------------------------------------------------------------------------------

/// A new or ordinary file in a temp or job folder, and not in the checkout (which can itself be in temp).
fn outside(file: &str, top: &Path) -> R<()> {
    let no = || Err(format!("output to {file}, not a temp or job folder"));
    let jobs = format!("{}/.claude/jobs/", crate::home());
    let known = ["/tmp/", "/private/tmp/", jobs.as_str()]
        .iter()
        .any(|d| file.starts_with(d));
    if !known || file.split('/').any(|p| p == "..") {
        return no();
    }
    let p = Path::new(file);
    // A link here could lead into the checkout, also one to a file that isn't there yet.
    // So could a second name for one of its files.
    if std::fs::symlink_metadata(p).is_ok_and(|m| !m.is_file() || m.nlink() != 1) {
        return no();
    }
    // By identity, not name: macOS has two paths to its data volume.
    let id = |d: &Path| std::fs::metadata(d).ok().map(|m| (m.dev(), m.ino()));
    let Some(Ok(dir)) = p.parent().map(std::fs::canonicalize) else {
        return no();
    };
    let checkout = id(top);
    if dir.starts_with(top) || checkout.is_some() && dir.ancestors().any(|d| id(d) == checkout) {
        return no();
    }
    Ok(())
}

/// The package.json script and every script it names must be text the entry lists.
fn scripts(rule: &DeployRule, dir: &Path, top: &Path) -> R<()> {
    // pnpm takes the nearest package.json, package.yaml or package.json5, so only the folder where it must be the first.
    if dir != top || !top.join("package.json").is_file() {
        return Err("run it from the top of the repository, next to package.json".into());
    }
    let (_, all) = command::package_scripts(top)?;
    let mut todo = vec![rule.script.clone()];
    let mut seen: Vec<String> = Vec::new();
    while let Some(name) = todo.pop() {
        if seen.contains(&name) {
            continue;
        }
        let body = all
            .get(&name)
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("package.json has no script {name}"))?;
        if !rule.runs.iter().any(|r| r == body) {
            return Err(format!(
                "package.json's {name} isn't the text in {}",
                rule.label
            ));
        }
        for hook in [format!("pre{name}"), format!("post{name}")] {
            if all.contains_key(&hook) {
                return Err(format!("package.json also runs {hook}"));
            }
        }
        // Any word that is a script's name counts as a call: too many is safe, one missed isn't.
        todo.extend(
            body.split(|c: char| c.is_whitespace() || ";&|()'\"`$".contains(c))
                .filter(|w| all.contains_key(*w))
                .map(str::to_string),
        );
        seen.push(name);
    }
    Ok(())
}

/// The checkout has nothing uncommitted and holds the newest commit of its branch on origin. Last, since it asks the
/// remote.
pub fn current(checkout: &Checkout) -> R<()> {
    let Checkout { top, branch } = checkout;
    let dir = top.to_string_lossy();
    // `core.worktree`, or a `.git` git doesn't accept, makes git look at other files than the deploy.
    let judged = crate::bash::git_within(&dir, &["rev-parse", "--show-toplevel"], STATUS_LIMIT)
        .and_then(|t| std::fs::canonicalize(t.trim_end_matches('\n')).ok());
    if judged.as_ref() != Some(top) {
        return Err("git looks at another checkout here".into());
    }
    match crate::bash::uncommitted(&dir, STATUS_LIMIT) {
        None => return Err("git status couldn't be read".into()),
        Some(0) => {}
        Some(n) => return Err(format!("uncommitted changes ({n})")),
    }
    let listed = crate::bash::git_within(
        &dir,
        &["ls-remote", "origin", &format!("refs/heads/{branch}")],
        REMOTE_LIMIT,
    )
    .ok_or_else(|| format!("origin/{branch} couldn't be read"))?;
    let newest = listed.split_whitespace().next().unwrap_or_default();
    if newest.len() < 40 || !newest.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("origin has no branch {branch}"));
    }
    crate::bash::git_within(
        &dir,
        &["merge-base", "--is-ancestor", newest, "HEAD"],
        STATUS_LIMIT,
    )
    .map(|_| ())
    .ok_or_else(|| format!("behind origin/{branch}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn where_output_may_go() {
        let repo = Path::new("/opt/example/api");
        let real = std::fs::canonicalize("/tmp").unwrap();
        for (file, top, ok) in [
            ("/tmp/claude-guard-none.log", repo, true),
            ("/private/tmp/claude-guard-none.log", repo, true),
            ("/tmp/claude-guard-none.log", real.as_path(), false),
            ("/tmp/../etc/a.log", repo, false),
            ("/tmp/no-such-folder-here/a.log", repo, false),
            ("/tmp/", repo, false),
            ("/opt/example/api/a.log", repo, false),
            ("a.log", repo, false),
        ] {
            assert_eq!(outside(file, top).is_ok(), ok, "{file} with {top:?}");
        }
    }

    #[test]
    fn every_character_outside_the_grammar_is_refused() {
        let d = "AWS_PROFILE=x pnpm deploy:stg";
        assert!(read(d).is_ok());
        for c in "`!#$&()*<?[]\\^{}~\r\t\u{b}\u{c}\0\u{a0}\u{e9}\u{2028}\"'".chars() {
            for at in 0..=d.len() {
                let (a, b) = d.split_at(at);
                let cmd = format!("{a}{c}{b}");
                assert!(read(&cmd).is_err(), "{cmd:?}");
            }
        }
    }
}
