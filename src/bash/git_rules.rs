//! git commands that lose work (Rust only):
//!
//! - Discards of uncommitted changes (`reset --hard`, `checkout -- PATHS`/`.`/`-f`, `restore PATHS`, `switch -f`)
//!   and deletes of untracked files (`clean -f`) ask for approval, but only when something would be lost: the guard
//!   runs `git status` (or `git clean -n`) in the folder the command runs in. Nothing to lose: allowed.
//! - `stash clear`, `reflog expire` to now and `gc --prune=now` always ask.
//! - Force pushes (`--force`, `-f`, its long-option prefixes, a `+` refspec) and `--mirror` are blocked;
//!   `--force-with-lease` is the allowed form.
//!
//! The git calls run no code the repository configures: `core.fsmonitor` is off, every filter driver not defined in
//! the user's or system config is replaced by `cat`, no optional locks are taken, the command's own `-c` is never
//! passed on, and the dry run of a clean is built from the options it knows, with `-n` last. A call that fails, runs
//! past `GIT_TIMEOUT`, or would pass the per-hook `BUDGET` counts as "something would be lost".

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::pyfs;

const GIT_TIMEOUT: Duration = Duration::from_millis(1500);
/// git calls and wall time one hook call may spend on these checks.
const BUDGET: (usize, Duration) = (12, Duration::from_millis(3000));
/// Paths named in a reason, at most.
const SHOWN: usize = 3;
pub(super) const FORCE_REASON: &str =
    "git push --force is blocked. Use --force-with-lease, or run it yourself.";

/// Subcommands git runs itself; any other word may be an alias from the repository's config.
const BUILTINS: &[&str] = &[
    "add",
    "am",
    "apply",
    "archive",
    "bisect",
    "blame",
    "branch",
    "bundle",
    "cat-file",
    "checkout",
    "cherry-pick",
    "clean",
    "clone",
    "commit",
    "config",
    "describe",
    "diff",
    "fetch",
    "for-each-ref",
    "format-patch",
    "fsck",
    "gc",
    "grep",
    "help",
    "init",
    "lfs",
    "log",
    "ls-files",
    "ls-remote",
    "ls-tree",
    "maintenance",
    "merge",
    "merge-base",
    "mv",
    "notes",
    "prune",
    "pull",
    "push",
    "range-diff",
    "rebase",
    "reflog",
    "remote",
    "reset",
    "restore",
    "rev-list",
    "rev-parse",
    "revert",
    "rm",
    "shortlog",
    "show",
    "show-ref",
    "sparse-checkout",
    "stash",
    "status",
    "submodule",
    "switch",
    "symbolic-ref",
    "tag",
    "update-ref",
    "version",
    "worktree",
];

thread_local! {
    /// git outputs already read in this hook call: (folder, global options, arguments) -> stdout.
    static CACHE: RefCell<HashMap<String, Option<String>>> = RefCell::new(HashMap::new());
    /// git calls made in this hook call, and when the first one started.
    static SPENT: RefCell<(usize, Option<Instant>)> = const { RefCell::new((0, None)) };
}

/// Forget cached outputs and the spent budget (start of a hook call).
pub(super) fn reset() {
    CACHE.with(|c| c.borrow_mut().clear());
    SPENT.with(|s| *s.borrow_mut() = (0, None));
}

/// A git command line: the `-C` folders, the global options passed on to the check (`--git-dir`, `--work-tree`), its
/// subcommand and the words after it.
struct Call {
    c_dirs: Vec<String>,
    global: Vec<String>,
    sub: String,
    rest: Vec<String>,
    /// `-c remote.<name>.mirror=true` on the command line.
    mirror_config: bool,
}

fn parse(seg: &[String]) -> Option<Call> {
    if seg.is_empty() || pyfs::basename(&seg[0]) != "git" {
        return None;
    }
    let mut c_dirs = Vec::new();
    let mut global = Vec::new();
    let mut aliases: Vec<(String, String)> = Vec::new();
    let mut mirror_config = false;
    let mut i = 1;
    while i < seg.len() {
        let a = seg[i].as_str();
        match a {
            "-C" => {
                c_dirs.push(seg.get(i + 1)?.clone());
                i += 2;
            }
            "-c" => {
                // Read, never passed on: an alias defined here, or a remote set to mirror.
                let kv = seg.get(i + 1)?;
                let (k, v) = kv.split_once('=').unwrap_or((kv, "true"));
                let k = k.to_ascii_lowercase();
                if let Some(name) = k.strip_prefix("alias.") {
                    aliases.push((name.to_string(), v.to_string()));
                } else if k.starts_with("remote.") && k.ends_with(".mirror") && v != "false" {
                    mirror_config = true;
                }
                i += 2;
            }
            "--config-env" | "--namespace" | "--exec-path" | "--super-prefix" => i += 2,
            "--git-dir" | "--work-tree" => {
                global.push(format!("{a}={}", seg.get(i + 1)?));
                i += 2;
            }
            _ if a.starts_with("--git-dir=") || a.starts_with("--work-tree=") => {
                global.push(a.to_string());
                i += 1;
            }
            _ if a.starts_with('-') => i += 1,
            _ => {
                let mut call = Call {
                    c_dirs,
                    global,
                    sub: a.to_string(),
                    rest: seg[i + 1..].to_vec(),
                    mirror_config,
                };
                if let Some((_, v)) = aliases.iter().rev().find(|(n, _)| *n == call.sub) {
                    expand_alias(&mut call, v);
                }
                return Some(call);
            }
        }
    }
    None
}

/// `wipe` defined as `reset --hard` makes `wipe X` read as `reset --hard X`. A shell alias (`!cmd`) isn't followed.
fn expand_alias(call: &mut Call, value: &str) {
    let mut words = value.split_whitespace().map(str::to_string);
    if let Some(first) = words.next().filter(|w| !w.starts_with('!')) {
        call.sub = first;
        let mut rest: Vec<String> = words.collect();
        rest.append(&mut call.rest);
        call.rest = rest;
    }
}

/// Short option letters in a cluster (`-fdx` -> fdx); empty for long options and non-options.
fn letters(a: &str) -> &str {
    match a.strip_prefix('-') {
        Some(r) if !r.starts_with('-') => r,
        _ => "",
    }
}

/// Whether long option `arg` (`--name` or `--name=value`) names `full`, which git also takes as a prefix of at least
/// two letters (`--har` is `--hard`; an ambiguous prefix makes git fail, which loses nothing).
fn long_is(arg: &str, full: &str) -> bool {
    let name = arg.split('=').next().unwrap_or(arg);
    name.len() >= 4 && name.starts_with("--") && full.starts_with(name)
}

/// Whether an option before `--` is one of `longs` or holds the letter `short`.
fn has(rest: &[String], longs: &[&str], short: Option<char>) -> bool {
    rest.iter().take_while(|a| *a != "--").any(|a| {
        longs.iter().any(|l| long_is(a, l)) || short.is_some_and(|c| letters(a).contains(c))
    })
}

/// The block reason for a force or mirror push, if `seg` is one.
pub(super) fn push_block(seg: &[String]) -> Option<String> {
    let call = parse(seg)?;
    if call.sub != "push" {
        // The Python guard's looser match, kept: `push` and `-f` anywhere (`git $sub push -f`, where the subcommand
        // can't be read).
        let args = &seg[1..];
        let loose = args.iter().any(|a| a == "push")
            && (args.iter().any(|a| a == "--force" || a == "-f")
                || args
                    .iter()
                    .filter(|a| !a.starts_with("--"))
                    .any(|a| super::dash_letters_contain(a, &['f'])));
        return loose.then(|| FORCE_REASON.to_string());
    }
    let mut operands = false;
    let mut force = false;
    let mut mirror = call.mirror_config;
    for a in &call.rest {
        if !operands && a == "--" {
            operands = true;
        } else if !operands && a.starts_with("--") {
            // Prefixes of --force are ambiguous with --force-with-lease, so git refuses them; blocked all the same.
            force |= a.len() >= 5 && "--force".starts_with(a.split('=').next().unwrap_or(a));
            mirror |= long_is(a, "--mirror");
        } else if !operands && a.starts_with('-') {
            force |= letters(a).contains('f');
        } else if a.starts_with('+') {
            force = true;
        }
    }
    if mirror {
        Some("git push --mirror overwrites and deletes remote refs to match this repository. Run it yourself if you mean it.".into())
    } else {
        force.then(|| FORCE_REASON.to_string())
    }
}

/// What a discard overwrites: the working tree only (staged changes survive), or the index too.
#[derive(Clone, Copy)]
enum Loses {
    Worktree,
    All,
}

/// The approval reason for a git command that would lose work, if `seg` is one. `dirs`: the folders it may run in
/// (empty when unknown); `env_repo`: the command sets `GIT_DIR` or the like, so the folder doesn't tell the repository.
pub(super) fn ask(seg: &[String], dirs: &[String], env_repo: bool) -> Option<String> {
    let mut call = parse(seg)?;
    let dirs: Vec<String> = if env_repo {
        Vec::new()
    } else {
        folders(&call, dirs)
    };
    if !BUILTINS.contains(&call.sub.as_str()) {
        if let Some(v) = dirs.first().and_then(|d| {
            git(
                d,
                &call.global,
                &["config", "--get", &format!("alias.{}", call.sub)],
            )
        }) {
            expand_alias(&mut call, v.trim());
        }
    }
    let rest = call.rest.as_slice();
    let first = rest.first().map(String::as_str);
    match call.sub.as_str() {
        "stash" if first == Some("clear") => Some(
            "git stash clear deletes every stash entry. Approve if you meant to; git stash drop <n> removes one."
                .into(),
        ),
        "reflog"
            if first == Some("expire")
                && rest.iter().any(|a| {
                    ["--expire=", "--expire-unreachable="].iter().any(|p| {
                        a.strip_prefix(p)
                            .is_some_and(|v| matches!(v, "now" | "all" | "0"))
                    })
                }) =>
        {
            Some(history_reason("git reflog expire"))
        }
        "gc" if rest
            .iter()
            .any(|a| matches!(a.as_str(), "--prune=now" | "--prune=all")) =>
        {
            Some(history_reason("git gc --prune"))
        }
        "reset" if has(rest, &["--hard"], None) => {
            discard(&call, &dirs, "git reset --hard", &[], Loses::All)
        }
        "switch" if has(rest, &["--force", "--discard-changes"], Some('f')) => discard(
            &call,
            &dirs,
            "git switch --discard-changes",
            &[],
            Loses::All,
        ),
        "checkout" => checkout_paths(rest, |p| {
            dirs.first()
                .is_some_and(|d| std::path::Path::new(&format!("{d}/{p}")).exists())
        })
        .and_then(|(paths, loses)| discard(&call, &dirs, "git checkout", &paths, loses)),
        "restore" => restore_paths(rest)
            .and_then(|(paths, loses)| discard(&call, &dirs, "git restore", &paths, loses)),
        "clean" => clean(&call, &dirs),
        _ => None,
    }
}

fn history_reason(what: &str) -> String {
    format!("lost commits would become unrecoverable ({what} to now). Approve if you meant to.")
}

/// Paths a checkout overwrites, and with what: after `--`, or `.`, `:/`, a glob or a file that `exists`, from the
/// index (with a tree-ish named before them, from it, index too); every path for `-f`. None for a branch switch (git
/// itself refuses one that would overwrite changes) and for `-p`.
fn checkout_paths(rest: &[String], exists: impl Fn(&str) -> bool) -> Option<(Vec<String>, Loses)> {
    let is_path = |a: &str| is_pathspec(a) || exists(a);
    if has(rest, &["--patch"], Some('p')) {
        return None;
    }
    let tree_ish = |words: &[String]| words.iter().any(|a| !a.starts_with('-') && !is_path(a));
    if let Some(at) = rest.iter().position(|a| a == "--") {
        let paths: Vec<String> = rest[at + 1..].to_vec();
        let loses = if rest[..at].iter().any(|a| !a.starts_with('-')) {
            Loses::All
        } else {
            Loses::Worktree
        };
        return (!paths.is_empty()).then_some((paths, loses));
    }
    if has(rest, &["--force"], Some('f')) {
        return Some((Vec::new(), Loses::All));
    }
    let paths: Vec<String> = rest
        .iter()
        .filter(|a| !a.starts_with('-') && is_path(a))
        .cloned()
        .collect();
    let loses = if tree_ish(rest) {
        Loses::All
    } else {
        Loses::Worktree
    };
    (!paths.is_empty()).then_some((paths, loses))
}

fn is_pathspec(a: &str) -> bool {
    a == "." || a.starts_with(":/") || a.contains(['*', '?', '['])
}

/// Paths a restore overwrites (the working tree; with `--staged --worktree` the index too); every path for
/// `--pathspec-from-file`. None for `--staged` alone (it only unstages) and `-p`.
fn restore_paths(rest: &[String]) -> Option<(Vec<String>, Loses)> {
    if has(rest, &["--patch"], Some('p')) {
        return None;
    }
    let staged = has(rest, &["--staged"], Some('S'));
    let worktree = has(rest, &["--worktree"], Some('W'));
    if staged && !worktree {
        return None;
    }
    let loses = if staged { Loses::All } else { Loses::Worktree };
    if rest.iter().any(|a| long_is(a, "--pathspec-from-file")) {
        return Some((Vec::new(), loses));
    }
    let mut paths = Vec::new();
    let mut operands = false;
    let mut skip = false;
    for a in rest {
        if skip {
            skip = false;
        } else if !operands && a == "--" {
            operands = true;
        } else if !operands && (a == "-s" || a == "--source") {
            skip = true;
        } else if operands || !a.starts_with('-') {
            paths.push(a.clone());
        }
    }
    (!paths.is_empty()).then_some((paths, loses))
}

/// `dirs` with the command's `-C` folders applied.
fn folders(call: &Call, dirs: &[String]) -> Vec<String> {
    dirs.iter()
        .map(|b| {
            call.c_dirs.iter().fold(b.clone(), |acc, d| {
                if d.starts_with('/') {
                    d.clone()
                } else {
                    format!("{}/{d}", acc.trim_end_matches('/'))
                }
            })
        })
        .collect()
}

/// stdout of a read-only git command in `dir`, or None when it fails, runs too long or the budget is spent.
fn git(dir: &str, global: &[String], args: &[&str]) -> Option<String> {
    let key = format!("{dir}\0{}\0{}", global.join("\0"), args.join("\0"));
    if let Some(hit) = CACHE.with(|c| c.borrow().get(&key).cloned()) {
        return hit;
    }
    let out = spend().then(|| run_git(dir, global, &[], args)).flatten();
    CACHE.with(|c| c.borrow_mut().insert(key, out.clone()));
    out
}

/// Takes one call from the per-hook budget; false once it's spent.
fn spend() -> bool {
    SPENT.with(|s| {
        let mut s = s.borrow_mut();
        let start = *s.1.get_or_insert_with(Instant::now);
        s.0 += 1;
        s.0 <= BUDGET.0 && start.elapsed() < BUDGET.1
    })
}

/// Runs git with the safety options; `extra` comes before the subcommand (filter overrides).
fn run_git(dir: &str, global: &[String], extra: &[String], args: &[&str]) -> Option<String> {
    let mut child = Command::new("git")
        .current_dir(dir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "--no-optional-locks",
        ])
        .args(global)
        .args(extra)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        let _ = tx.send(s);
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() < GIT_TIMEOUT => {
                std::thread::sleep(Duration::from_millis(5))
            }
            _ => {
                // git and anything it started (a filter that ignored `cat`): the whole process group.
                let _ = Command::new("/bin/kill")
                    .args(["-KILL", "--", &format!("-{}", child.id())])
                    .stderr(Stdio::null())
                    .status();
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    // Something git started may still hold the pipe: wait no longer than the time left.
    let text = rx
        .recv_timeout(GIT_TIMEOUT.saturating_sub(start.elapsed()))
        .ok()?;
    status.filter(|s| s.success()).map(|_| text)
}

/// `-c` overrides that turn every filter driver not defined in the user's or system config into `cat`, so the
/// status check runs no command the repository chose. None when the config can't be read.
fn filter_overrides(dir: &str, global: &[String]) -> Option<Vec<String>> {
    if !spend() {
        return None;
    }
    let out = run_git(
        dir,
        global,
        &[],
        &[
            "config",
            "--show-scope",
            "--name-only",
            "--get-regexp",
            r"^filter\.",
        ],
    );
    // `git config --get-regexp` exits 1 when nothing matches: no filters.
    let out = out.unwrap_or_default();
    let mut names: Vec<String> = Vec::new();
    for line in out.lines() {
        let Some((scope, key)) = line.split_once('\t') else {
            continue;
        };
        if matches!(scope, "global" | "system") {
            continue;
        }
        let Some(name) = key
            .strip_prefix("filter.")
            .and_then(|k| k.rsplit_once('.'))
            .map(|(n, _)| n.to_string())
        else {
            continue;
        };
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Some(
        names
            .iter()
            .flat_map(|n| {
                [
                    format!("filter.{n}.clean=cat"),
                    format!("filter.{n}.smudge=cat"),
                    format!("filter.{n}.process="),
                    format!("filter.{n}.required=false"),
                ]
            })
            .flat_map(|kv| ["-c".to_string(), kv])
            .collect(),
    )
}

/// Tracked files whose changes `loses` would drop under `paths` (every path when empty), from `git status`; None
/// when that can't be told.
fn changed(dir: &str, global: &[String], paths: &[String], loses: Loses) -> Option<Vec<String>> {
    let key = format!("status\0{dir}\0{}\0{}", global.join("\0"), paths.join("\0"));
    let out = match CACHE.with(|c| c.borrow().get(&key).cloned()) {
        Some(hit) => hit,
        None => {
            let out = filter_overrides(dir, global).and_then(|extra| {
                let mut args = vec![
                    "status",
                    "--porcelain=v1",
                    "--untracked-files=no",
                    "--ignore-submodules=all",
                ];
                if !paths.is_empty() {
                    args.push("--");
                    args.extend(paths.iter().map(String::as_str));
                }
                spend()
                    .then(|| run_git(dir, global, &extra, &args))
                    .flatten()
            });
            CACHE.with(|c| c.borrow_mut().insert(key, out.clone()));
            out
        }
    }?;
    Some(
        out.lines()
            .filter(|l| {
                let b = l.as_bytes();
                let (x, y) = (b.first().copied(), b.get(1).copied());
                match loses {
                    Loses::Worktree => y.is_some_and(|c| c != b' '),
                    Loses::All => x.is_some_and(|c| c != b' ') || y.is_some_and(|c| c != b' '),
                }
            })
            .map(|l| l.get(3..).unwrap_or(l).to_string())
            .collect(),
    )
}

/// Runs `check` in each folder; the list of what would be lost, or None when nothing would be.
fn lost_in(dirs: &[String], check: impl Fn(&str) -> Option<Vec<String>>) -> Option<String> {
    let mut lost: Vec<String> = Vec::new();
    let mut unknown = dirs.is_empty();
    for d in dirs {
        match check(d) {
            Some(files) => lost.extend(files),
            None => unknown = true,
        }
    }
    if lost.is_empty() && !unknown {
        return None;
    }
    Some(if lost.is_empty() {
        "the guard couldn't check which".to_string()
    } else {
        list(&lost)
    })
}

fn discard(
    call: &Call,
    dirs: &[String],
    what: &str,
    paths: &[String],
    loses: Loses,
) -> Option<String> {
    let which = lost_in(dirs, |d| changed(d, &call.global, paths, loses))?;
    Some(format!(
        "uncommitted changes would be lost ({what}: {which}). Approve if you meant to; otherwise run git stash push -u first."
    ))
}

/// The dry run of a clean, built from the options git documents for it: `-d -x -X -q -e PATTERN` and pathspecs,
/// then `-n`. None for an option it doesn't know (`--no-dry-run` would undo `-n`). Also whether it forces, removes
/// ignored files, or is already a dry run.
struct CleanRun {
    args: Option<Vec<String>>,
    force: bool,
    ignored: bool,
    dry: bool,
}

fn clean_run(rest: &[String]) -> CleanRun {
    let mut run = CleanRun {
        args: None,
        force: false,
        ignored: false,
        dry: false,
    };
    let mut opts: Vec<String> = Vec::new();
    let mut paths: Vec<String> = Vec::new();
    let mut known = true;
    let mut operands = false;
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        if operands || !a.starts_with('-') || a == "-" {
            paths.push(a.to_string());
        } else if a == "--" {
            operands = true;
        } else if a.starts_with("--") {
            if long_is(a, "--force") {
                run.force = true;
            } else if long_is(a, "--dry-run") || long_is(a, "--interactive") {
                run.dry = true;
            } else if long_is(a, "--quiet") {
                opts.push("-q".into());
            } else if long_is(a, "--exclude") {
                match a.split_once('=') {
                    Some((_, p)) => opts.push(format!("--exclude={p}")),
                    None => {
                        i += 1;
                        opts.push(format!(
                            "--exclude={}",
                            rest.get(i).map_or("", String::as_str)
                        ));
                    }
                }
            } else {
                known = false;
            }
        } else {
            let l = letters(a);
            for (k, c) in l.char_indices() {
                match c {
                    'f' => run.force = true,
                    'n' | 'i' => run.dry = true,
                    'd' | 'q' => opts.push(format!("-{c}")),
                    'x' | 'X' => {
                        run.ignored = true;
                        opts.push(format!("-{c}"));
                    }
                    'e' => {
                        // The rest of the cluster, or the next word, is the pattern.
                        let p = &l[k + 1..];
                        let p = if p.is_empty() {
                            i += 1;
                            rest.get(i).map_or("", String::as_str)
                        } else {
                            p
                        };
                        opts.push(format!("--exclude={p}"));
                        break;
                    }
                    _ => known = false,
                }
            }
        }
        i += 1;
    }
    if known {
        let mut args = vec!["clean".to_string()];
        args.extend(opts);
        args.push("-n".into());
        args.push("--".into());
        args.extend(paths);
        run.args = Some(args);
    }
    run
}

fn clean(call: &Call, dirs: &[String]) -> Option<String> {
    let run = clean_run(&call.rest);
    if run.dry && run.args.is_some() {
        return None;
    }
    // Without -f git refuses, unless the repository sets clean.requireForce to false.
    if !run.force {
        let required = dirs.first().and_then(|d| {
            git(
                d,
                &call.global,
                &["config", "--type=bool", "--get", "clean.requireForce"],
            )
        });
        if required.as_deref().map(str::trim) != Some("false") {
            return None;
        }
    }
    let which = match &run.args {
        Some(args) => {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let found = lost_in(dirs, |d| {
                git(d, &call.global, &args).map(|out| {
                    out.lines()
                        .filter_map(|l| l.strip_prefix("Would remove "))
                        .map(str::to_string)
                        .collect()
                })
            });
            // -x and -X always ask: ignored files are where secrets and local state live.
            match (found, run.ignored) {
                (Some(w), _) => w,
                (None, true) => "none right now".to_string(),
                (None, false) => return None,
            }
        }
        None => "the guard couldn't check which: an option it doesn't know".to_string(),
    };
    let also = if run.ignored {
        ", ignored files such as .env included"
    } else {
        ""
    };
    Some(format!(
        "untracked files would be deleted (git clean: {which}{also}). Approve if you meant to; otherwise list them with git clean -n and move them to the Trash."
    ))
}

fn list(paths: &[String]) -> String {
    let mut shown: Vec<&str> = paths.iter().take(SHOWN).map(String::as_str).collect();
    if paths.len() > SHOWN {
        shown.push("…");
    }
    format!(
        "{} file{}: {}",
        paths.len(),
        if paths.len() == 1 { "" } else { "s" },
        shown.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn clean_dry_run_keeps_only_known_options_and_puts_n_last() {
        let r = clean_run(&w("-fdx -e keep.txt src"));
        assert!(r.force && r.ignored && !r.dry);
        assert_eq!(
            r.args.unwrap().join(" "),
            "clean -d -x --exclude=keep.txt -n -- src"
        );
        // An option it doesn't know never reaches git: `--no-dry-run` would undo -n.
        assert!(clean_run(&w("-f --forc --no-dry-run")).args.is_none());
        assert!(clean_run(&w("-f --f")).force);
        assert!(clean_run(&w("--dry")).dry);
    }

    #[test]
    fn long_options_match_their_prefixes() {
        assert!(has(&w("--har"), &["--hard"], None));
        assert!(!has(&w("--h"), &["--hard"], None));
        assert!(has(
            &w("--disc main"),
            &["--force", "--discard-changes"],
            Some('f')
        ));
        assert!(!has(&w("-- --hard"), &["--hard"], None));
    }

    #[test]
    fn checkout_with_a_tree_ish_loses_the_index_too() {
        let none = |_: &str| false;
        assert!(matches!(
            checkout_paths(&w("-- ."), none),
            Some((_, Loses::Worktree))
        ));
        assert!(matches!(
            checkout_paths(&w("HEAD -- ."), none),
            Some((_, Loses::All))
        ));
        assert!(matches!(
            checkout_paths(&w("HEAD ."), none),
            Some((_, Loses::All))
        ));
        assert!(checkout_paths(&w("main"), none).is_none());
        let file = |p: &str| p == "f.txt";
        assert!(matches!(
            checkout_paths(&w("f.txt"), file),
            Some((_, Loses::Worktree))
        ));
        assert!(matches!(
            checkout_paths(&w("HEAD f.txt"), file),
            Some((_, Loses::All))
        ));
    }
}
