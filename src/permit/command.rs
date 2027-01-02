//! What a Bash command would do, read strictly enough to prove every target non-prod, or an error naming why not.
//! Anything it can't read is an error: the caller then leaves the prompt to the person.

use super::map::{Env, Map, ScriptRule, prod_word};
use crate::shell_cd::Here;
use crate::shlex;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// pnpm script lookups followed from the command: `pnpm a` -> `pnpm run b` -> `pnpm run c` is three.
pub const MAX_PNPM_DEPTH: usize = 3;
const MAX_WALK_DIRS: usize = 5000;
const MAX_PACKAGE_BYTES: u64 = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub rule: String,
    pub target: String,
}

pub(crate) type R<T> = Result<T, String>;

/// Commands that change nothing a prompt guards; allowed anywhere in a command, never approved on their own.
pub(crate) const INERT: &[&str] = &[
    "echo", "true", "pwd", "date", "sleep", "tail", "head", "grep", "wc", "ls",
];
/// What may read another command's output after a `|`.
const PIPE_FILTERS: &[&str] = &["tail", "head", "grep", "wc"];
/// Terraform and OpenTofu subcommands that always ask, in any environment.
const TF_ALWAYS: &[&str] = &[
    "destroy",
    "import",
    "state",
    "taint",
    "untaint",
    "force-unlock",
    "output",
    "console",
    "workspace",
];
/// Words that keep a wrapper script's call asking, wherever they appear.
const WRAPPER_ALWAYS: &[&str] = &[
    "destroy",
    "-destroy",
    "--destroy",
    "-auto-approve",
    "--auto-approve",
    "import",
    "state",
    "taint",
    "untaint",
    "force-unlock",
    "output",
    "console",
    "workspace",
];
/// pnpm's own commands: `pnpm <name>` runs these, not a script of that name (`pnpm run <name>` runs the script).
pub(super) const PNPM_BUILTINS: &[&str] = &[
    "add",
    "approve-builds",
    "audit",
    "bin",
    "cache",
    "cat-file",
    "cat-index",
    "config",
    "create",
    "dedupe",
    "deploy",
    "dlx",
    "doctor",
    "env",
    "exec",
    "fetch",
    "find-hash",
    "i",
    "ignored-builds",
    "import",
    "init",
    "install",
    "install-test",
    "it",
    "licenses",
    "link",
    "list",
    "ln",
    "ls",
    "outdated",
    "pack",
    "patch",
    "patch-commit",
    "patch-remove",
    "prune",
    "publish",
    "rb",
    "rebuild",
    "remove",
    "rm",
    "root",
    "self-update",
    "server",
    "setup",
    "store",
    "un",
    "uninstall",
    "unlink",
    "up",
    "update",
    "why",
];
const SLS_VALUE_FLAGS: &[&str] = &[
    "--region",
    "-r",
    "--aws-profile",
    "--config",
    "-c",
    "--function",
    "-f",
    "--param",
    "--app",
    "--org",
];
const SLS_BOOL_FLAGS: &[&str] = &[
    "--verbose",
    "--force",
    "--conceal",
    "--update-config",
    "-u",
    "--aws-s3-accelerate",
    "--enforce-hash-update",
    "--minify-template",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    Start,
    And,
    Seq,
    Pipe,
    End,
}

pub(crate) struct Segment {
    pub(crate) words: Vec<String>,
    pub(crate) before: Op,
    pub(crate) after: Op,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The Bash call itself.
    Top,
    /// A package.json script body: only Serverless deploys, pnpm scripts, `cd` and inert commands.
    Script,
}

pub struct Ctx<'a> {
    pub map: &'a Map,
    origins: HashMap<PathBuf, Option<String>>,
}

impl<'a> Ctx<'a> {
    pub fn new(map: &'a Map) -> Self {
        Ctx {
            map,
            origins: HashMap::new(),
        }
    }

    fn origin(&mut self, top: &Path) -> Option<String> {
        if let Some(o) = self.origins.get(top) {
            return o.clone();
        }
        let o = git_origin(top).and_then(|u| slug(&u));
        self.origins.insert(top.to_path_buf(), o.clone());
        o
    }
}

/// Every target the command reaches, each proven non-prod; Err with the first reason it can't be.
pub fn analyse(ctx: &mut Ctx, command: &str, cwd: &Path) -> R<Vec<Found>> {
    let here = Here::start(&cwd.to_string_lossy()).ok_or("the session's folder doesn't exist")?;
    let mut found = Vec::new();
    let command = if ctx.map.ssm_read.is_empty() {
        command.into()
    } else {
        super::server::send_and_fetch(command)
    };
    run_text(ctx, &command, here, Mode::Top, 0, &mut found)?;
    if found.is_empty() {
        return Err("nothing in it is a deploy or apply permit approves".into());
    }
    Ok(found)
}

/// Refuses text that names prod or a flag that lifts a script's own safety stop.
pub(super) fn names_prod(text: &str) -> R<()> {
    if let Some(flag) = STOP_LIFTERS.iter().find(|f| text.contains(**f)) {
        return Err(format!("{flag} always asks"));
    }
    if prod_word(text) {
        return Err("it names prod".into());
    }
    Ok(())
}

const STOP_LIFTERS: &[&str] = &["--prod-go", "--allow-replace"];

pub(crate) fn text_checks(text: &str) -> R<()> {
    if let Some(flag) = STOP_LIFTERS.iter().find(|f| text.contains(**f)) {
        return Err(format!("{flag} always asks"));
    }
    if let Some(c) = active_char(text)? {
        return Err(format!(
            "{c:?} can change what runs (expansion, glob or comment), which permit doesn't read"
        ));
    }
    names_prod(text)
}

/// The first character the shell would act on rather than pass through: unquoted `$`, backticks, globs, braces,
/// `#` and `~`, and the `=` of zsh's `=NAME`; inside double quotes only `$` and backticks; nothing inside single quotes. Control characters
/// (other than newline, tab and CR) count anywhere. An escaped character outside quotes still counts.
fn active_char(text: &str) -> R<Option<char>> {
    let mut q: Option<char> = None;
    let mut chars = text.chars().peekable();
    let mut starts_word = true;
    while let Some(c) = chars.next() {
        let first = std::mem::replace(&mut starts_word, c.is_whitespace() || ";&|".contains(c));
        if c.is_control() && !"\n\t\r".contains(c) {
            return Ok(Some(c));
        }
        match q {
            Some('\'') if c == '\'' => q = None,
            Some('\'') => {}
            Some(_) if c == '"' => q = None,
            Some(_) if c == '$' || c == '`' => return Ok(Some(c)),
            Some(_) if c == '\\' => {
                if let Some(n) = chars.next()
                    && (n == '$' || n == '`' || (n.is_control() && !"\n\t\r".contains(n)))
                {
                    return Ok(Some(n));
                }
            }
            Some(_) => {}
            None if c == '\'' || c == '"' => q = Some(c),
            None if c == '\\' => {
                if let Some(n) = chars.next()
                    && ("$`#*?[]{}~".contains(n) || (n.is_control() && !"\n\t\r".contains(n)))
                {
                    return Ok(Some(n));
                }
            }
            None if "$`#*?[]{}~".contains(c) => return Ok(Some(c)),
            None if c == '=' && first && chars.peek().is_some_and(|n| !" \t\n=".contains(*n)) => {
                return Ok(Some(c));
            }
            None => {}
        }
    }
    if q.is_some() {
        return Err("its quoting can't be read".into());
    }
    Ok(None)
}

/// `on_server`: also read `||` and `> /dev/null`, which only choose between reads and drop their output.
pub(crate) fn segments(text: &str, on_server: bool) -> R<Vec<Segment>> {
    let toks = shlex::split_lines(text).map_err(|_| "its quoting can't be read")?;
    let mut out = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut before = Op::Start;
    let mut i = 0;
    while i < toks.len() {
        let t = &toks[i];
        i += 1;
        let op = match t.as_str() {
            "&&" => Op::And,
            ";" | "\n" => Op::Seq,
            "|" => Op::Pipe,
            "||" if on_server => Op::Seq,
            ">" if on_server && toks.get(i).is_some_and(|f| f == "/dev/null") => {
                i += 1;
                if matches!(cur.last().map(String::as_str), Some("1" | "2")) {
                    cur.pop();
                }
                continue;
            }
            ">&" => {
                // `2>&1` or `>&2`: one output stream joined to the other; the shell reads `2` before `>&` as the fd.
                if !matches!(toks.get(i).map(String::as_str), Some("1" | "2")) {
                    return Err("a redirection permit doesn't read".into());
                }
                i += 1;
                if matches!(cur.last().map(String::as_str), Some("1" | "2")) {
                    cur.pop();
                }
                continue;
            }
            w if !w.is_empty() && w.chars().all(|c| ";&|()!<>".contains(c)) => {
                return Err(format!("the shell operator {w} isn't one permit reads"));
            }
            _ => {
                cur.push(t.clone());
                continue;
            }
        };
        if cur.is_empty() {
            // Blank lines, and a newline after `&&`, `|` or `;` (the command goes on below).
            if t == "\n" {
                continue;
            }
            return Err("an empty command between operators".into());
        }
        out.push(Segment {
            words: std::mem::take(&mut cur),
            before,
            after: op,
        });
        before = op;
    }
    if cur.is_empty() {
        if matches!(before, Op::And | Op::Pipe) {
            return Err("it ends with an operator".into());
        }
    } else {
        out.push(Segment {
            words: cur,
            before,
            after: Op::End,
        });
    }
    Ok(out)
}

/// `rtk <tool> …`, `rtk bypass|err <command>`, `command`, `time`, `noglob`: the command they run.
pub(crate) fn unwrap_words(mut w: &[String]) -> R<&[String]> {
    for _ in 0..6 {
        match w.first().map(String::as_str) {
            Some("rtk") => {
                w = &w[1..];
                if matches!(w.first().map(String::as_str), Some("bypass" | "err")) {
                    w = &w[1..];
                    if w.first().is_some_and(|a| a == "--") {
                        w = &w[1..];
                    }
                }
                if w.first().is_some_and(|a| a.starts_with('-')) {
                    return Err("rtk options permit doesn't read".into());
                }
            }
            Some("command") if w.get(1).is_some_and(|a| a.starts_with('-')) => {
                return Err("command with options".into());
            }
            Some("command" | "time" | "noglob") => w = &w[1..],
            _ => return Ok(w),
        }
    }
    Err("too many wrappers".into())
}

/// `command` with a plain `rtk ` removed where a simple command starts (outside quotes): the form rtk's own
/// PreToolUse rewrite gives `pnpm …`, `npx …` and the like, which claude-guard bash judged before the rewrite.
pub fn without_rtk(command: &str) -> String {
    let c: Vec<char> = command.chars().collect();
    let mut out = String::with_capacity(command.len());
    let (mut i, mut q, mut start) = (0, None::<char>, true);
    while i < c.len() {
        let ch = c[i];
        if start && q.is_none() {
            if ch == ' ' || ch == '\t' {
                out.push(ch);
                i += 1;
                continue;
            }
            let word: String = c[i..c.len().min(i + 4)].iter().collect();
            if word == "rtk " || word == "rtk\t" {
                i += 4;
                while i < c.len() && (c[i] == ' ' || c[i] == '\t') {
                    i += 1;
                }
            }
            start = false;
            continue;
        }
        match q {
            Some(qc) => {
                if ch == '\\' && qc == '"' && i + 1 < c.len() {
                    out.push(ch);
                    i += 1;
                    out.push(c[i]);
                    i += 1;
                    continue;
                }
                if ch == qc {
                    q = None;
                }
            }
            None if ch == '\'' || ch == '"' => q = Some(ch),
            None if ch == '\\' && i + 1 < c.len() => {
                out.push(ch);
                i += 1;
                out.push(c[i]);
                i += 1;
                continue;
            }
            None if ";|&\n".contains(ch) => start = true,
            None => {}
        }
        out.push(ch);
        i += 1;
    }
    out
}

fn run_text(
    ctx: &mut Ctx,
    text: &str,
    mut here: Here,
    mode: Mode,
    depth: usize,
    found: &mut Vec<Found>,
) -> R<()> {
    text_checks(text)?;
    let mut cur = here.real()?;
    for seg in segments(text, false)? {
        let words = unwrap_words(&seg.words)?;
        let Some(name) = words.first().map(String::as_str) else {
            return Err("an empty command".into());
        };
        if crate::shell_words::assign(name).is_some() {
            return Err("a variable set before the command".into());
        }
        if seg.before == Op::Pipe {
            if !PIPE_FILTERS.contains(&name) {
                return Err(format!("{name} reads another command's output"));
            }
            continue;
        }
        let args = &words[1..];
        match name {
            "cd" => {
                if !matches!(seg.after, Op::And | Op::End) {
                    return Err("a cd not followed by &&".into());
                }
                if args.len() != 1 || args[0].starts_with('-') {
                    return Err("a cd permit can't follow".into());
                }
                here = here.cd(&args[0])?;
                cur = here.real()?;
            }
            n if INERT.contains(&n) => {}
            "sls" | "serverless" => found.push(serverless(ctx.map, args)?),
            "npx" if matches!(args.first().map(String::as_str), Some("sls" | "serverless")) => {
                found.push(serverless(ctx.map, &args[1..])?)
            }
            "pnpm" => pnpm(ctx, args, &here, depth + 1, found)?,
            "tofu" | "terraform" if mode == Mode::Top => found.push(tofu(ctx, args, &cur)?),
            "aws" if mode == Mode::Top => found.extend(super::server::aws(ctx.map, args)?),
            "terramate" if mode == Mode::Top => found.push(terramate(ctx, args, &cur)?),
            "bash" | "sh" | "zsh"
                if mode == Mode::Top && args.first().is_some_and(|a| !a.starts_with('-')) =>
            {
                found.push(wrapper(ctx, &args[0], &args[1..], &cur)?)
            }
            n if mode == Mode::Top && n.contains('/') => found.push(wrapper(ctx, n, args, &cur)?),
            n => return Err(format!("{n} isn't something permit approves")),
        }
    }
    Ok(())
}

/// The folder a program told to run in `p` (`git -C`, `tofu -chdir`) uses: links followed, unlike `cd` (`Here`).
pub(crate) fn real_dir(cur: &Path, p: &str) -> R<PathBuf> {
    if p.is_empty() {
        return Err("an empty folder name".into());
    }
    let full = if p.starts_with('/') {
        PathBuf::from(p)
    } else {
        cur.join(p)
    };
    match std::fs::canonicalize(&full) {
        Ok(d) if d.is_dir() => Ok(d),
        _ => Err(format!("{p} isn't a folder that exists")),
    }
}

// --- Serverless -------------------------------------------------------------------------------------------------

fn serverless(map: &Map, args: &[String]) -> R<Found> {
    match args.first().map(String::as_str) {
        Some("deploy") => {}
        Some("remove") => return Err("serverless remove always asks".into()),
        _ => return Err("only serverless deploy is approved".into()),
    }
    let mut i = if args.get(1).is_some_and(|a| a == "function") {
        2
    } else {
        1
    };
    let mut stage: Option<&str> = None;
    while i < args.len() {
        let a = args[i].as_str();
        let given = if let Some(v) = a.strip_prefix("--stage=").or_else(|| a.strip_prefix("-s=")) {
            i += 1;
            Some(v)
        } else if a == "-s" || a == "--stage" {
            i += 2;
            Some(args.get(i - 1).ok_or("--stage without a value")?.as_str())
        } else {
            None
        };
        if let Some(v) = given {
            if stage.replace(v).is_some() {
                return Err("more than one --stage".into());
            }
            continue;
        }
        let (flag, value) = match a.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (a, None),
        };
        if SLS_VALUE_FLAGS.contains(&flag) {
            if value.is_none() {
                if args.get(i + 1).is_none_or(|v| v.starts_with('-')) {
                    return Err(format!("{flag} without a value"));
                }
                i += 1;
            }
            i += 1;
            continue;
        }
        if SLS_BOOL_FLAGS.contains(&flag) && value.is_none() {
            i += 1;
            continue;
        }
        if flag == "-p" || flag == "--package" {
            return Err("--package deploys a package built elsewhere".into());
        }
        return Err(format!(
            "the serverless argument {a} isn't one permit knows"
        ));
    }
    let stage = stage.ok_or("no --stage (the default stage in serverless.yml isn't read)")?;
    if !map.stages.iter().any(|s| s == stage) {
        return Err(format!("stage {stage} isn't a non-prod stage in the map"));
    }
    Ok(Found {
        rule: "serverless.nonprod_stages".into(),
        target: format!("stage {stage}"),
    })
}

// --- pnpm scripts -----------------------------------------------------------------------------------------------

fn pnpm(
    ctx: &mut Ctx,
    args: &[String],
    here: &Here,
    depth: usize,
    found: &mut Vec<Found>,
) -> R<()> {
    if depth > MAX_PNPM_DEPTH {
        return Err(format!(
            "pnpm scripts nest more than {MAX_PNPM_DEPTH} levels"
        ));
    }
    let (mut run, mut silent, mut i) = (false, false, 0);
    while let Some(a) = args.get(i) {
        match a.as_str() {
            "run" if !run => run = true,
            "--silent" if !silent => silent = true,
            _ => break,
        }
        i += 1;
    }
    let script = args
        .get(i)
        .filter(|s| !s.starts_with('-'))
        .ok_or("a pnpm command that isn't `pnpm [run] [--silent] <script>`")?;
    if i + 1 != args.len() {
        return Err("arguments after the pnpm script name".into());
    }
    if !run && PNPM_BUILTINS.contains(&script.as_str()) {
        return Err(format!("pnpm {script} is pnpm's own command, not a script"));
    }
    let cur = here.real()?;
    // Listed scripts have their own conditions, whatever their text is today.
    if !ctx.map.deploys.is_empty()
        && let Ok((_, repo)) = repo_of(ctx, &cur)
        && ctx.map.deploy(&repo, script).is_some()
    {
        return Err(format!("{script} is listed in [[deploy_script]]"));
    }
    let (dir, scripts) = package_scripts(&cur)?;
    let body = scripts
        .get(script)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("package.json has no script {script}"))?;
    for hook in [format!("pre{script}"), format!("post{script}")] {
        if scripts.contains_key(&hook) {
            return Err(format!("package.json also runs {hook}"));
        }
    }
    let before = found.len();
    run_text(ctx, body, here.in_program(&dir), Mode::Script, depth, found)?;
    if found.len() == before {
        return Err(format!(
            "pnpm script {script} deploys nothing permit approves"
        ));
    }
    Ok(())
}

/// The nearest package.json from `cur` up (as pnpm finds it) and its `scripts`.
pub(super) fn package_scripts(
    cur: &Path,
) -> R<(PathBuf, serde_json::Map<String, serde_json::Value>)> {
    for dir in cur.ancestors() {
        let file = dir.join("package.json");
        let Ok(meta) = std::fs::metadata(&file) else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_PACKAGE_BYTES {
            return Err("package.json can't be read".into());
        }
        let text = std::fs::read_to_string(&file).map_err(|_| "package.json can't be read")?;
        let v: serde_json::Value =
            serde_json::from_str(&text).map_err(|_| "package.json isn't valid JSON")?;
        let scripts = match v.get("scripts") {
            Some(serde_json::Value::Object(m)) => m.clone(),
            _ => serde_json::Map::new(),
        };
        return Ok((dir.to_path_buf(), scripts));
    }
    Err("no package.json".into())
}

// --- Terraform and OpenTofu -------------------------------------------------------------------------------------

/// `plan` or `apply <saved plan>` with options that can't widen what it changes.
fn tf_sub(sub: &str, rest: &[String]) -> R<()> {
    if TF_ALWAYS.contains(&sub) {
        return Err(format!("{sub} always asks"));
    }
    if sub != "apply" && sub != "plan" {
        return Err(format!(
            "only plan and apply <saved plan file> are approved, not {sub}"
        ));
    }
    let mut positional = 0;
    for a in rest {
        if !a.starts_with('-') {
            // A saved plan carries the configuration and backend it was made with: only one in the target folder.
            if a.contains('/') {
                return Err("a plan file from another folder".into());
            }
            positional += 1;
            continue;
        }
        let a = a
            .strip_prefix('-')
            .filter(|x| x.starts_with('-'))
            .unwrap_or(a);
        let (name, value) = match a.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (a, None),
        };
        let ok = match name {
            "-auto-approve" | "-destroy" | "-replace" | "-target" | "-refresh-only" | "-state"
            | "-state-out" | "-backup" => return Err(format!("{name} always asks")),
            "-var-file" | "-var" => {
                return Err(format!("{name} can name another environment"));
            }
            "-input" => matches!(value, Some("true" | "false")),
            "-lock" => value == Some("true"),
            "-no-color" | "-compact-warnings" | "-json" | "-concise" => value.is_none(),
            "-parallelism" => value.is_some_and(|v| v.parse::<u16>().is_ok()),
            "-lock-timeout" => {
                value.is_some_and(|v| !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric()))
            }
            "-out" => sub == "plan" && value.is_some_and(|v| !v.is_empty()),
            "-detailed-exitcode" => sub == "plan" && value.is_none(),
            _ => false,
        };
        if !ok {
            return Err(format!("the {sub} option {a} isn't one permit knows"));
        }
    }
    match (sub, positional) {
        ("plan", 0) | ("apply", 1) => Ok(()),
        ("apply", 0) => Err("a bare apply (no saved plan file) always asks".into()),
        _ => Err(format!("unexpected arguments to {sub}")),
    }
}

fn tf_env() -> R<()> {
    for (k, _) in std::env::vars_os() {
        let k = k.to_string_lossy();
        if k == "TF_WORKSPACE" || k == "TF_DATA_DIR" || k.starts_with("TF_CLI_ARGS") {
            return Err(format!("{k} is set"));
        }
    }
    Ok(())
}

fn tf_workspace(dir: &Path) -> R<()> {
    match std::fs::read_to_string(dir.join(".terraform/environment")) {
        Ok(w) if w.trim() != "default" => Err("a workspace other than default is selected".into()),
        _ => Ok(()),
    }
}

fn tofu(ctx: &mut Ctx, args: &[String], cur: &Path) -> R<Found> {
    let mut i = 0;
    let mut chdir = None;
    while let Some(a) = args.get(i).filter(|a| a.starts_with('-')) {
        match a.strip_prefix("-chdir=") {
            Some(d) if chdir.is_none() => chdir = Some(d),
            _ => return Err(format!("the option {a} before the subcommand")),
        }
        i += 1;
    }
    let sub = args.get(i).ok_or("no subcommand")?;
    tf_sub(sub, &args[i + 1..])?;
    tf_env()?;
    let dir = match chdir {
        Some(d) => real_dir(cur, d)?,
        None => cur.to_path_buf(),
    };
    tf_workspace(&dir)?;
    let (top, slug) = repo_of(ctx, &dir)?;
    let rel = rel_path(&top, &dir)?;
    let rule = nonprod_stack(ctx.map, &slug, &rel)?;
    Ok(Found {
        rule: rule.to_string(),
        target: format!("{slug}:{} ({sub})", show(&rel)),
    })
}

/// Terramate's `-C DIR`, `--chdir DIR`, `--chdir=DIR` at `args[*i]`: true (and `i` moved past it) when it is one.
fn take_chdir<'a>(args: &'a [String], i: &mut usize, chdir: &mut Option<&'a str>) -> R<bool> {
    let a = args[*i].as_str();
    let v = if a == "-C" || a == "--chdir" {
        *i += 1;
        args.get(*i)
            .map(String::as_str)
            .ok_or("--chdir without a value")?
    } else if let Some(v) = a.strip_prefix("--chdir=").or_else(|| a.strip_prefix("-C=")) {
        v
    } else {
        return Ok(false);
    };
    if chdir.replace(v).is_some() {
        return Err("more than one --chdir".into());
    }
    *i += 1;
    Ok(true)
}

fn terramate(ctx: &mut Ctx, args: &[String], cur: &Path) -> R<Found> {
    let mut chdir: Option<&str> = None;
    let mut i = 0;
    while args.get(i).is_some_and(|a| a.starts_with('-')) {
        if !take_chdir(args, &mut i, &mut chdir)? {
            return Err(format!(
                "the terramate option {} isn't one permit knows",
                args[i]
            ));
        }
    }
    if args.get(i).map(String::as_str) != Some("run") {
        return Err("only terramate run is approved".into());
    }
    i += 1;
    while let Some(a) = args.get(i) {
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') {
            break;
        }
        if take_chdir(args, &mut i, &mut chdir)? {
            continue;
        }
        let ok = matches!(
            a.as_str(),
            "--no-recursive" | "--continue-on-error" | "--reverse" | "--changed"
        ) || a.starts_with("--tags=")
            || a.starts_with("--no-tags=");
        if !ok {
            return Err(format!("the terramate option {a} isn't one permit knows"));
        }
        i += 1;
    }
    let inner = &args[i..];
    if !matches!(
        inner.first().map(String::as_str),
        Some("tofu" | "terraform")
    ) {
        return Err("terramate run approves only tofu or terraform".into());
    }
    let sub = inner
        .get(1)
        .filter(|s| !s.starts_with('-'))
        .ok_or("options before the tofu subcommand")?;
    tf_sub(sub, &inner[2..])?;
    tf_env()?;
    let folder = match chdir {
        Some(d) => real_dir(cur, d)?,
        None => cur.to_path_buf(),
    };
    let (top, slug) = repo_of(ctx, &folder)?;
    let rel = rel_path(&top, &folder)?;
    let rule = nonprod_stack(ctx.map, &slug, &rel)?.to_string();
    // Terramate runs every stack below the folder: each folder under it must be non-prod too.
    let mut stack = vec![(folder.clone(), rel.clone())];
    let mut seen = 0;
    while let Some((dir, r)) = stack.pop() {
        seen += 1;
        if seen > MAX_WALK_DIRS {
            return Err("too many folders below the run folder".into());
        }
        nonprod_stack(ctx.map, &slug, &r)?;
        tf_workspace(&dir)?;
        let entries = std::fs::read_dir(&dir).map_err(|_| "a folder below can't be read")?;
        for e in entries {
            let e = e.map_err(|_| "a folder below can't be read")?;
            let name = e.file_name();
            let name = name.to_str().ok_or("a folder name that isn't UTF-8")?;
            if name.starts_with('.') {
                continue;
            }
            let ft = e.file_type().map_err(|_| "a folder below can't be read")?;
            let p = e.path();
            if ft.is_symlink() {
                if p.is_dir() {
                    return Err(format!("{name} below the run folder is a symlink"));
                }
                continue;
            }
            if ft.is_dir() {
                if p.join(".git").exists() {
                    return Err("a nested repository below the run folder".into());
                }
                let child = if r.is_empty() {
                    name.to_string()
                } else {
                    format!("{r}/{name}")
                };
                stack.push((p, child));
            }
        }
    }
    Ok(Found {
        rule,
        target: format!("{slug}:{}/** (terramate {sub})", show(&rel)),
    })
}

fn nonprod_stack<'m>(map: &'m Map, slug: &str, rel: &str) -> R<&'m str> {
    match map.stack(slug, rel) {
        None => Err(format!("no stack rule matches {slug}:{}", show(rel))),
        Some(r) if r.env != Env::Nonprod => Err(format!(
            "{slug}:{} is {} ({})",
            show(rel),
            r.env.name(),
            r.label
        )),
        Some(r) => Ok(&r.label),
    }
}

fn show(rel: &str) -> &str {
    if rel.is_empty() { "." } else { rel }
}

// --- Wrapper scripts --------------------------------------------------------------------------------------------

fn wrapper(ctx: &mut Ctx, path: &str, args: &[String], cur: &Path) -> R<Found> {
    let full = if path.starts_with('/') {
        PathBuf::from(path)
    } else {
        cur.join(path)
    };
    let file = std::fs::canonicalize(&full)
        .ok()
        .filter(|f| f.is_file())
        .ok_or_else(|| format!("{path} isn't a script that exists"))?;
    let parent = file.parent().ok_or("a script with no folder")?;
    let (top, slug) = repo_of(ctx, parent)?;
    let rel = rel_path(&top, &file)?;
    let rule = ctx
        .map
        .script(&slug, &rel)
        .ok_or_else(|| format!("{slug}:{rel} isn't a script in the map"))?;
    let env_arg = nonprod_environment(rule, args)?;
    let rest: Vec<&str> = args
        .iter()
        .enumerate()
        .filter(|(k, _)| *k != rule.arg - 1)
        .map(|(_, a)| a.as_str())
        .collect();
    if rest != ["apply"] {
        return Err(format!("only `{rel} <env> apply` is approved"));
    }
    Ok(Found {
        rule: rule.label.clone(),
        target: format!("{slug}:{rel} {env_arg} (apply)"),
    })
}

/// The non-prod environment a listed script runs for with `args`, or why it isn't one.
fn nonprod_environment<'a>(rule: &ScriptRule, args: &'a [String]) -> R<&'a String> {
    let env_arg = args
        .get(rule.arg - 1)
        .ok_or("the script's environment argument is missing")?;
    if let Some(w) = args.iter().find(|a| WRAPPER_ALWAYS.contains(&a.as_str())) {
        return Err(format!("{w} always asks"));
    }
    if !rule.nonprod_arg(env_arg) {
        return Err(format!(
            "{env_arg} isn't a non-prod argument for {}",
            rule.path
        ));
    }
    Ok(env_arg)
}

/// Whether the map lists the script at `file` (canonical) and each of `runs` (its arguments, as the shell splits them)
/// is for a non-prod environment, by the check `wrapper` makes.
pub(super) fn listed_for_nonprod(ctx: &mut Ctx, file: &Path, runs: &[Vec<String>]) -> bool {
    /// What the shell may still change in a word.
    const OPEN: &[char] = &['$', '`', '*', '?', '[', '{', '~'];
    let Some((top, slug)) = file.parent().and_then(|dir| repo_of(ctx, dir).ok()) else {
        return false;
    };
    let Some(rule) = rel_path(&top, file)
        .ok()
        .and_then(|rel| ctx.map.script(&slug, &rel))
    else {
        return false;
    };
    !runs.is_empty()
        && runs.iter().all(|args| {
            nonprod_environment(rule, args).is_ok()
                && !args
                    .iter()
                    .any(|a| a.contains(OPEN) || a.contains("__substitution__"))
        })
}

// --- Repositories -----------------------------------------------------------------------------------------------

fn git_top(dir: &Path) -> Option<PathBuf> {
    dir.ancestors()
        .find(|d| std::fs::symlink_metadata(d.join(".git")).is_ok())
        .map(Path::to_path_buf)
}

pub(super) fn repo_of(ctx: &mut Ctx, dir: &Path) -> R<(PathBuf, String)> {
    let top = git_top(dir).ok_or("not inside a git repository")?;
    let top = std::fs::canonicalize(&top).map_err(|_| "the repository folder can't be read")?;
    let slug = ctx
        .origin(&top)
        .ok_or("the repository has no origin remote permit can read")?;
    Ok((top, slug))
}

fn rel_path(top: &Path, p: &Path) -> R<String> {
    let rel = p
        .strip_prefix(top)
        .map_err(|_| "a path outside its repository")?;
    let s = rel.to_str().ok_or("a path that isn't UTF-8")?;
    Ok(s.trim_end_matches('/').to_string())
}

const GIT_CANDIDATES: &[&str] = &[
    "/opt/homebrew/bin/git",
    "/usr/local/bin/git",
    "/usr/bin/git",
];

pub(crate) fn git_program() -> Option<&'static str> {
    GIT_CANDIDATES
        .iter()
        .copied()
        .find(|p| Path::new(p).is_file())
}

/// `git remote get-url origin` with only the repository's own config: no global or system config and none of the
/// session's environment, which a repository's settings can change.
fn git_origin(top: &Path) -> Option<String> {
    let git = git_program()?;
    let out = std::process::Command::new(git)
        .arg("-C")
        .arg(top)
        .args(["remote", "get-url", "origin"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", top)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let url = String::from_utf8(out.stdout).ok()?;
    let url = url.trim();
    (!url.is_empty()).then(|| url.to_string())
}

/// `owner/repo` (or a longer `group/sub/repo`) from an ssh, scp-like or https remote URL; None for local paths.
pub fn slug(url: &str) -> Option<String> {
    let path = if let Some((scheme, rest)) = url.split_once("://") {
        if !matches!(scheme, "ssh" | "git+ssh" | "git" | "http" | "https") {
            return None;
        }
        rest.split_once('/')?.1
    } else {
        let (host, path) = url.split_once(':')?;
        if host.contains('/') || host.is_empty() {
            return None;
        }
        path
    };
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    let segs: Vec<&str> = path.split('/').collect();
    let ok = segs.len() >= 2
        && segs.iter().all(|s| {
            !s.is_empty()
                && *s != "."
                && *s != ".."
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        });
    ok.then(|| path.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs() {
        for (url, want) in [
            (
                "git@github.com:example-org/infra.git",
                Some("example-org/infra"),
            ),
            (
                "ssh://git@github.com:22/example-org/infra.git",
                Some("example-org/infra"),
            ),
            (
                "https://github.com/example-org/infra",
                Some("example-org/infra"),
            ),
            (
                "https://user@host.example/example-org/infra.git/",
                Some("example-org/infra"),
            ),
            (
                "https://host.example/group/sub/repo.git",
                Some("group/sub/repo"),
            ),
            ("/srv/git/infra.git", None),
            ("file:///srv/git/infra.git", None),
            ("https://host.example/solo", None),
            ("git@host:a/../b", None),
        ] {
            assert_eq!(slug(url).as_deref(), want, "{url}");
        }
    }

    fn seg_words(cmd: &str) -> Result<Vec<Vec<String>>, String> {
        segments(cmd, false).map(|s| s.into_iter().map(|s| s.words).collect())
    }

    #[test]
    fn rtk_prefixes_removed_outside_quotes() {
        assert_eq!(without_rtk("rtk pnpm a"), "pnpm a");
        assert_eq!(
            without_rtk("cd x && rtk  pnpm a | rtk grep b; rtk\tnpx c"),
            "cd x && pnpm a | grep b; npx c"
        );
        assert_eq!(
            without_rtk("echo 'a; rtk b' \"; rtk c\""),
            "echo 'a; rtk b' \"; rtk c\""
        );
        assert_eq!(without_rtk("rtkx a && artk b"), "rtkx a && artk b");
    }

    #[test]
    fn splits_and_redirections() {
        assert_eq!(
            seg_words("tofu apply p.tfplan 2>&1 | tail -5").unwrap(),
            vec![
                vec!["tofu".to_string(), "apply".into(), "p.tfplan".into()],
                vec!["tail".to_string(), "-5".into()]
            ]
        );
        for bad in [
            "a > f",
            "a || b",
            "a & b",
            "(a)",
            "a && && b",
            "a &&",
            "a <<X",
            "! a",
        ] {
            assert!(seg_words(bad).is_err(), "{bad}");
        }
        assert_eq!(seg_words("a\n\nb\n").unwrap().len(), 2);
    }
}
