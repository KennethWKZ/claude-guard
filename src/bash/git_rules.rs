//! git commands that lose work (Rust only):
//!
//! - Discards of uncommitted changes (`reset --hard`, `checkout -- PATHS`/`.`/`-f`, `restore PATHS`, `switch -f`,
//!   `read-tree --reset -u`, `checkout-index -f`, `git show|cat-file REV:f > f`, `worktree remove -f`, `submodule
//!   deinit -f`) and deletes of untracked files (`clean -f`, also with `-c clean.requireForce=false`) ask for
//!   approval, but only when something would be lost: the guard runs `git status` (or `git clean -n`) in the folder
//!   the command runs in. Nothing to lose: allowed.
//! - `stash clear` (and `update-ref -d refs/stash`), `reflog expire|drop` and `gc --prune`, `prune`, `repack -a -d`
//!   to now (also through `gc.pruneExpire` set to now), and `filter-branch`/`filter-repo` always ask.
//! - Force pushes (`--force`, `-f`, its long-option prefixes, a `+` refspec, `-c remote.*.push=+…`) and `--mirror`
//!   (also `-c remote.*.mirror`, `--config-env`) are blocked, and so is a push with `-c include.path`, whose config
//!   the guard can't read; `--force-with-lease` is the allowed form. Git takes any unique prefix of a long option
//!   (`--h` for `--hard`, `--p=now`), so the checks do too.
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
    /// Folders an earlier part of the command checks out fresh (`git worktree add`, `git clone`).
    static CREATED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Remember a folder the command itself checks out (absolute path), before the git calls after it are checked.
pub(super) fn note_created(path: String) {
    CREATED.with(|c| c.borrow_mut().push(path.trim_end_matches('/').to_string()));
}

/// The folder a `git worktree add` or `git clone` checks out, as written; None for any other git call.
pub(super) fn created_tree(seg: &[String]) -> Option<String> {
    let call = parse(seg)?;
    let rest = call.rest.as_slice();
    let (words, valued): (&[String], &[&str]) = match call.sub.as_str() {
        "worktree" if rest.first().is_some_and(|w| w == "add") => {
            (&rest[1..], &["-b", "-B", "--reason"])
        }
        "clone" => (
            rest,
            &[
                "-b",
                "--branch",
                "-o",
                "--origin",
                "-u",
                "--upload-pack",
                "--depth",
                "--reference",
                "--reference-if-able",
                "--separate-git-dir",
                "-c",
                "--config",
                "--template",
                "-j",
                "--jobs",
                "--filter",
                "--shallow-since",
                "--shallow-exclude",
                "--bundle-uri",
                "--server-option",
            ],
        ),
        _ => return None,
    };
    let mut pos = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let w = words[i].as_str();
        if w == "--" {
            pos.extend(words[i + 1..].iter().cloned());
            break;
        } else if valued.contains(&w) {
            i += 1;
        } else if !w.starts_with('-') {
            pos.push(w.to_string());
        }
        i += 1;
    }
    match call.sub.as_str() {
        "worktree" => pos.into_iter().next(),
        _ => pos.get(1).cloned().or_else(|| {
            let src = pos.first()?.trim_end_matches('/').trim_end_matches(".git");
            Some(pyfs::basename(src).to_string())
        }),
    }
}

/// `real` (links followed) is a temp folder or in one.
pub(super) fn is_temp(real: &str) -> bool {
    in_temp(&format!("{}/x", real.trim_end_matches('/')))
}

/// The name a `claude-guard worktree new NAME` gives its worktree (made at `<main repo>/.claude/worktrees/NAME`).
pub(super) fn guard_worktree_new(seg: &[String]) -> Option<String> {
    if seg.first().map(|v| pyfs::basename(v)) != Some("claude-guard")
        || seg.get(1).map(String::as_str) != Some("worktree")
        || seg.get(2).map(String::as_str) != Some("new")
    {
        return None;
    }
    let mut i = 3;
    while i < seg.len() {
        let a = seg[i].as_str();
        if matches!(a, "--settings" | "--log") {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            return (!a.contains(['$', '`', '/', '*', '?'])).then(|| a.to_string());
        }
    }
    None
}

/// The main checkout's root for a folder in a repository or one of its worktrees (the git common dir's parent).
pub(super) fn main_root(dir: &str) -> Option<String> {
    let common = git(
        dir,
        &[],
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    common.trim().strip_suffix("/.git").map(str::to_string)
}

/// Where `git worktree add` or `git worktree move` puts a worktree, as written; None for any other git call.
pub(super) fn worktree_dest(seg: &[String]) -> Option<String> {
    let call = parse(seg)?;
    if call.sub != "worktree" {
        return None;
    }
    match call.rest.first().map(String::as_str) {
        Some("add") => created_tree(seg),
        Some("move") => {
            let mut pos = Vec::new();
            let mut opts = true;
            for w in &call.rest[1..] {
                if opts && w == "--" {
                    opts = false;
                } else if !(opts && w.starts_with('-')) {
                    pos.push(w.clone());
                }
            }
            pos.get(1).cloned()
        }
        _ => None,
    }
}

/// What the guard does with a worktree placed by `git worktree add|move`.
pub(super) enum Place {
    Block(String),
    Ask(String),
}

/// Agent worktrees live in `<repo>/.claude/worktrees/<name>` of the repository git runs in (its main checkout, also
/// when run from another worktree): anywhere else blocks. A repository in a temp folder, or a folder that isn't in
/// one, is left alone; a destination the guard can't read, or a repository without a main checkout, asks. `dest`:
/// the destination with the command's own values filled in. Rust only.
pub(super) fn worktree_place(seg: &[String], dest: &str, dirs: &[String]) -> Option<Place> {
    let call = parse(seg)?;
    let sub = call.rest.first()?.clone();
    if dirs.is_empty() {
        return None;
    }
    let unsure = |why: &str| {
        Some(Place::Ask(format!(
            "git worktree {sub}: the guard can't tell where the worktree goes ({why}). Agent worktrees go in <repo>/.claude/worktrees/<name>."
        )))
    };
    if !call.global.is_empty() {
        return unsure("--git-dir or --work-tree");
    }
    if dest.contains(['$', '`', '*', '?']) || dest.starts_with("__substitution__") {
        return unsure(dest);
    }
    for d in folders(&call, dirs) {
        let Some(common) = git_read(
            &d,
            &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        ) else {
            continue; // not a repository: git refuses
        };
        let common = common.trim().trim_end_matches('/');
        let Some(top) = common.strip_suffix("/.git") else {
            return unsure("a repository without a main checkout");
        };
        if in_temp(top) {
            continue;
        }
        let at = if dest.starts_with('/') {
            dest.to_string()
        } else {
            format!("{}/{dest}", d.trim_end_matches('/'))
        };
        let (Ok(real), Ok(top_real)) = (pyfs::realpath(&at), pyfs::realpath(top)) else {
            return unsure(dest);
        };
        let home = format!("{}/.claude/worktrees/", top_real.trim_end_matches('/'));
        let name = real.trim_end_matches('/').strip_prefix(&home).unwrap_or("");
        if name.is_empty() || name.contains('/') || name == "." || name == ".." {
            return Some(Place::Block(format!(
                "git worktree {sub} puts the worktree outside this repository's .claude/worktrees ({dest}). Agent worktrees go in {top_real}/.claude/worktrees/<name>, and git creates the folders: git worktree add {top_real}/.claude/worktrees/<name> <branch>."
            )));
        }
    }
    None
}

/// A worktree the agent may drop whatever it holds: in $TMPDIR or /tmp, or a registered agent worktree's root
/// (`<repo>/.claude/worktrees/<name>`).
fn throwaway_tree(at: &str) -> bool {
    let real = real_dir(at);
    in_temp(at) || super::agent_worktree_root(&real).is_some_and(|r| r == real)
}

/// A folder after symlinks (the part that exists), as written when it can't be resolved.
fn real_dir(at: &str) -> String {
    pyfs::realpath(at).unwrap_or_else(|_| at.trim_end_matches('/').to_string())
}

/// Forget cached outputs and the spent budget (start of a hook call).
pub(super) fn reset() {
    CACHE.with(|c| c.borrow_mut().clear());
    SPENT.with(|s| *s.borrow_mut() = (0, None));
    CREATED.with(|c| c.borrow_mut().clear());
}

/// A git command line: the `-C` folders, the global options passed on to the check (`--git-dir`, `--work-tree`), its
/// subcommand and the words after it.
struct Call {
    c_dirs: Vec<String>,
    global: Vec<String>,
    sub: String,
    rest: Vec<String>,
    /// `-c remote.<name>.mirror=true` (or `--config-env` for it) on the command line.
    mirror_config: bool,
    /// `-c remote.<name>.push=+…`: a forced refspec from the config.
    force_config: bool,
    /// `-c include.path=…`: config the guard can't read.
    include_config: bool,
    /// `-c clean.requireForce=false`: `git clean` without `-f` deletes.
    clean_unforced: bool,
    /// `-c gc.pruneExpire=now` (or the reflog expiries): gc prunes everything unreachable.
    prune_config: bool,
}

/// What a `-c KEY=VALUE` (or `--config-env KEY=ENV`, value None) given to git changes for these checks.
fn read_config(call: &mut ConfigFlags, key: &str, value: Option<&str>) {
    let k = key.to_ascii_lowercase();
    let now = value.is_none_or(prune_now);
    if k.starts_with("remote.") && k.ends_with(".mirror") {
        call.mirror |= value.is_none_or(|v| {
            !matches!(
                v.to_ascii_lowercase().as_str(),
                "false" | "no" | "off" | "0" | ""
            )
        });
    } else if k.starts_with("remote.") && k.ends_with(".push") {
        call.force |= value.is_none_or(|v| v.starts_with('+'));
    } else if k == "include.path" || (k.starts_with("includeif.") && k.ends_with(".path")) {
        call.include = true;
    } else if k == "clean.requireforce" {
        // The last one given wins.
        call.unforced = value.is_none_or(|v| {
            matches!(
                v.to_ascii_lowercase().as_str(),
                "false" | "no" | "off" | "0" | ""
            )
        });
    } else if matches!(
        k.as_str(),
        "gc.pruneexpire" | "gc.reflogexpire" | "gc.reflogexpireunreachable"
    ) {
        call.prune |= now;
    }
}

#[derive(Default)]
struct ConfigFlags {
    mirror: bool,
    force: bool,
    include: bool,
    unforced: bool,
    prune: bool,
}

/// An expiry that drops everything unreachable right away.
fn prune_now(v: &str) -> bool {
    matches!(
        v.to_ascii_lowercase().as_str(),
        "now" | "all" | "0" | "immediately"
    )
}

fn parse(seg: &[String]) -> Option<Call> {
    if seg.is_empty() || pyfs::basename(&seg[0]) != "git" {
        return None;
    }
    let mut c_dirs = Vec::new();
    let mut global = Vec::new();
    let mut aliases: Vec<(String, String)> = Vec::new();
    let mut flags = ConfigFlags::default();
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
                } else {
                    read_config(&mut flags, &k, Some(v));
                }
                i += 2;
            }
            "--config-env" => {
                // The value comes from an environment variable the guard can't see.
                let kv = seg.get(i + 1)?;
                read_config(
                    &mut flags,
                    kv.split_once('=').map_or(kv.as_str(), |(k, _)| k),
                    None,
                );
                i += 2;
            }
            _ if a.starts_with("--config-env=") => {
                let kv = &a["--config-env=".len()..];
                read_config(&mut flags, kv.split_once('=').map_or(kv, |(k, _)| k), None);
                i += 1;
            }
            "--namespace" | "--exec-path" | "--super-prefix" => i += 2,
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
                    mirror_config: flags.mirror,
                    force_config: flags.force,
                    include_config: flags.include,
                    clean_unforced: flags.unforced,
                    prune_config: flags.prune,
                };
                // Config keys, alias names among them, are case-insensitive.
                let sub = call.sub.to_ascii_lowercase();
                if let Some((_, v)) = aliases.iter().rev().find(|(n, _)| *n == sub) {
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
    let mut words = value
        .split_whitespace()
        .map(|w| w.trim_matches(['"', '\'']).to_string());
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
    name.len() >= 3 && name.starts_with("--") && full.starts_with(name)
}

/// The values of the long options among `fulls` (or a prefix of one), `--opt=v` or `--opt v`, in order; before
/// `--`. A later one wins in git, but any value that prunes now asks (a reader can miss which came last).
fn long_values(rest: &[String], fulls: &[&str]) -> Vec<String> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < rest.len() && rest[i] != "--" {
        let a = &rest[i];
        if fulls.iter().any(|f| long_is(a, f)) {
            match a.split_once('=') {
                Some((_, x)) => v.push(x.to_string()),
                None => {
                    v.extend(rest.get(i + 1).cloned());
                    i += 1;
                }
            }
        }
        i += 1;
    }
    v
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
    if call.include_config {
        return Some("git push --force or --mirror may come from the config file it includes (-c include.path), which the guard can't read. Run it yourself if you mean it.".into());
    }
    let mut operands = false;
    // A configured `remote.*.push=+…` forces when the command names no refspec, or one without a colon (git maps it
    // through the configured one, `+` included); `src:dst` refspecs, `--delete`, `--all` and `--tags` replace it.
    let words: Vec<&String> = call.rest.iter().filter(|a| !a.starts_with('-')).collect();
    let mut mapped = words.len() <= 1;
    let mut k = 1;
    while k < words.len() {
        if words[k] == "tag" {
            k += 2;
            continue;
        }
        mapped |= !words[k].contains(':');
        k += 1;
    }
    let replaced = call.rest.iter().any(|a| {
        ["--all", "--tags", "--delete"]
            .iter()
            .any(|o| long_is(a, o))
            || a == "-d"
    });
    let mut force = call.force_config && mapped && !replaced;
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

/// Branches a push asks for: they run the deploy pipelines.
const DEPLOY_BRANCHES: &[&str] = &["master", "main", "develop"];
/// Branches whose remote delete is blocked.
const PROTECTED_BRANCHES: &[&str] = &["master", "main", "develop", "staging"];

pub(crate) const PUSH_DEPLOY_REASON: &str = "pushes to a deploy branch or a tag";
pub(crate) const PUSH_UNKNOWN_REASON: &str = "pushes where the guard can't tell the target";
pub(crate) const PUSH_AWAY_REASON: &str = "pushes while the user is away";
pub(crate) const PUSH_DELETE_REASON: &str = "deletes a protected branch on the remote";

/// What a push to a protected place needs.
pub(super) enum PushRule {
    Block(String),
    Ask(String),
}

static ASK_EVERY_PUSH: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// From here on a push to any branch asks (`claude-guard away`). Set by the hook as installed only, so the test
/// suites give the same answers whether the person is away or not.
pub(crate) fn ask_every_push() {
    ASK_EVERY_PUSH.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// `push_target_here`, and while the person is away every push it lets through asks too.
pub(super) fn push_target(seg: &[String], dirs: &[String], switches: bool) -> Option<PushRule> {
    push_target_here(seg, dirs, switches).or_else(|| {
        (ASK_EVERY_PUSH.load(std::sync::atomic::Ordering::Relaxed)
            && parse(seg).is_some_and(|c| c.sub == "push"))
        .then(|| PushRule::Ask(PUSH_AWAY_REASON.to_string()))
    })
}

/// `git push` by target: a delete of master, main, develop or staging blocks; a push to master, main or develop, a
/// tag push (`--tags`, `--follow-tags`, `refs/tags/…`, `tag NAME`, a name that is a local tag), `--all` and a target it
/// can't tell ask; a push to any other branch, or a delete of one, passes. A bare `git push` goes where `@{push}`
/// says (the current branch's push target). `dirs`: the folders the command runs in. `switches`: the command also
/// checks out or switches branches, so the current branch when the push runs can't be read beforehand. Rust only.
fn push_target_here(seg: &[String], dirs: &[String], switches: bool) -> Option<PushRule> {
    let call = parse(seg)?;
    if call.sub != "push" {
        return None;
    }
    let dirs = folders(&call, dirs);
    let dir = dirs.first();
    let ask = |what: String| {
        Some(PushRule::Ask(format!(
            "{PUSH_DEPLOY_REASON} ({what}): master, main and develop run deploy pipelines, and most repos deploy on any tag. Approve if you meant to."
        )))
    };
    let unknown = |why: &str| {
        Some(PushRule::Ask(format!(
            "{PUSH_UNKNOWN_REASON} ({why}). Approve if it doesn't go to master, main, develop or a tag; naming the branch (git push origin <branch>) lets it through."
        )))
    };
    let mut delete = false;
    let mut operands: Vec<&str> = Vec::new();
    let mut i = 0;
    let mut opts_done = false;
    while i < call.rest.len() {
        let a = call.rest[i].as_str();
        if opts_done || !a.starts_with('-') || a == "-" {
            operands.push(a);
        } else if a == "--" {
            opts_done = true;
        } else if a.starts_with("--") {
            let name = a.split('=').next().unwrap_or(a);
            if long_is(name, "--tags") || long_is(name, "--follow-tags") {
                return ask(name.to_string());
            }
            if long_is(name, "--all") || long_is(name, "--branches") {
                return ask(format!("git push {name}"));
            }
            if long_is(name, "--delete") {
                delete = true;
            }
            if !a.contains('=')
                && ["--repo", "--receive-pack", "--exec", "--push-option"]
                    .iter()
                    .any(|o| long_is(name, o))
            {
                i += 1;
            }
        } else {
            let l = letters(a);
            delete |= l.contains('d');
            if l.ends_with('o') {
                i += 1;
            }
        }
        i += 1;
    }
    // The first operand is the remote; the rest are refspecs (`tag NAME` is `refs/tags/NAME`).
    let mut targets: Vec<(String, bool)> = Vec::new();
    let mut k = 1;
    while k < operands.len() {
        let spec = operands[k].trim_start_matches('+');
        if spec == "tag" {
            return ask(format!("tag {}", operands.get(k + 1).unwrap_or(&"")));
        }
        let unreadable = |s: &str| s.contains(['$', '`', '*', '?', '[']);
        let (src, dst) = spec.split_once(':').unwrap_or((spec, spec));
        // `${H}:refs/heads/master`: the destination alone says where it lands.
        if unreadable(dst) || dst.is_empty() && unreadable(src) {
            return unknown(&format!("refspec {spec}"));
        }
        let src_read = !unreadable(src);
        if switches && (src == "HEAD" || dst == "HEAD") {
            return unknown("HEAD after a checkout or switch in the same command");
        }
        let dst = if dst == "HEAD" || dst.is_empty() && !spec.contains(':') {
            match dir.and_then(|d| git(d, &call.global, &["symbolic-ref", "--short", "-q", "HEAD"]))
            {
                Some(b) => b.trim().to_string(),
                None => return unknown("HEAD isn't a branch it can read"),
            }
        } else {
            dst.to_string()
        };
        if src.starts_with("refs/tags/") || dst.starts_with("refs/tags/") {
            return ask(format!("tag {dst}"));
        }
        let is_tag = |n: &str| {
            dir.is_some_and(|d| {
                git(
                    d,
                    &call.global,
                    &["show-ref", "--verify", "-q", &format!("refs/tags/{n}")],
                )
                .is_some()
                    && git(
                        d,
                        &call.global,
                        &["show-ref", "--verify", "-q", &format!("refs/heads/{n}")],
                    )
                    .is_none()
            })
        };
        if src_read && !src.is_empty() && !src.starts_with("refs/") && !delete && is_tag(src) {
            return ask(format!("tag {src}"));
        }
        let gone = delete || (src.is_empty() && spec.contains(':'));
        targets.push((dst.trim_start_matches("refs/heads/").to_string(), gone));
        k += 1;
    }
    if operands.len() <= 1 {
        if delete {
            return None;
        }
        // `git push` / `git push origin`: where the current branch pushes.
        if switches {
            return unknown("the current branch after a checkout or switch in the same command");
        }
        let Some(d) = dir else {
            return unknown("no folder to read the current branch in");
        };
        let at = git(
            d,
            &call.global,
            &[
                "rev-parse",
                "--abbrev-ref",
                "--symbolic-full-name",
                "@{push}",
            ],
        )
        .map(|o| {
            o.trim()
                .split_once('/')
                .map(|(_, b)| b.to_string())
                .unwrap_or_default()
        })
        .filter(|b| !b.is_empty())
        .or_else(|| {
            git(d, &call.global, &["symbolic-ref", "--short", "-q", "HEAD"])
                .map(|b| b.trim().to_string())
        });
        match at {
            Some(b) => targets.push((b, false)),
            None => return unknown("the current branch's push target isn't readable"),
        }
    }
    for (branch, gone) in &targets {
        if *gone && PROTECTED_BRANCHES.contains(&branch.as_str()) {
            return Some(PushRule::Block(format!(
                "{PUSH_DELETE_REASON} ({branch}): master, main, develop and staging hold what is deployed. Run it yourself if you mean it."
            )));
        }
    }
    targets
        .iter()
        .find(|(b, gone)| !gone && DEPLOY_BRANCHES.contains(&b.as_str()))
        .and_then(|(b, _)| ask(format!("git push to {b}")))
}

/// What a discard overwrites: the working tree only (staged changes survive), or the index too.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Loses {
    Worktree,
    All,
}

/// The approval reason for a git command that would lose work, if `seg` is one. `tee`: the next simple command when
/// this one's output is piped into it (`git show HEAD:f | tee f`); `dirs`: the folders it may run in (empty when
/// unknown); `env_repo`: the command sets `GIT_DIR` or the like, so the folder doesn't tell the repository;
/// `command`: the whole command text (`GIT_CONFIG_PARAMETERS=` and the like aren't words of the simple command).
/// What a whole-tree `git stash [push]` just before saved: untracked files too with `-u`, ignored ones as well with
/// `-a`. `key`: the `-C` folders and global options it ran with, which a later git call must share.
pub(super) struct Stashed {
    untracked: bool,
    ignored: bool,
    key: String,
}

/// The `Stashed` of a `git stash` / `git stash push` of the whole tree; None for anything else (pathspecs, `-p`,
/// `--staged`, `save`, options it doesn't know).
pub(super) fn stash_saves(seg: &[String]) -> Option<Stashed> {
    let call = parse(seg)?;
    if call.sub != "stash" {
        return None;
    }
    let mut rest = call.rest.as_slice();
    if rest.first().is_some_and(|w| w == "push") {
        rest = &rest[1..];
    }
    let (mut untracked, mut ignored) = (false, false);
    let mut i = 0;
    while i < rest.len() {
        let w = rest[i].as_str();
        match w {
            "-u" | "--include-untracked" => untracked = true,
            "--no-include-untracked" => untracked = false,
            "-a" | "--all" => ignored = true,
            "-k" | "--keep-index" | "--no-keep-index" | "-q" | "--quiet" => {}
            "-m" | "--message" => i += 1,
            _ if w.starts_with("--message=") || (w.starts_with("-m") && w.len() > 2) => {}
            _ => return None,
        }
        i += 1;
    }
    Some(Stashed {
        untracked: untracked || ignored,
        ignored,
        key: format!("{:?}{:?}", call.c_dirs, call.global),
    })
}

/// A `git diff [HEAD] [-- PATHS] > FILE` just before: the patch of the changes it saved. `head`: against HEAD, so
/// staged changes are in it too. `key`: the `-C` folders and global options it ran with.
pub(super) struct DiffSaved {
    head: bool,
    /// Where the patch went, as written.
    target: String,
    args: Vec<String>,
    key: String,
}

/// The `DiffSaved` of a `git diff` whose patch goes to a file (`>`/`>>`, not /dev/null); None for options that
/// change what it prints (`--stat`, `--name-only`, a revision other than HEAD, ...).
pub(super) fn diff_saves(seg: &[String]) -> Option<DiffSaved> {
    let call = parse(seg)?;
    if call.sub != "diff" {
        return None;
    }
    let rest = &call.rest;
    let at = rest
        .iter()
        .position(|w| matches!(w.as_str(), ">" | ">>" | ">|"))?;
    if at > 0 && rest[at - 1].chars().all(|c| c.is_ascii_digit()) && rest[at - 1] != "1" {
        return None;
    }
    let target = rest.get(at + 1)?;
    if target == "/dev/null" {
        return None;
    }
    let mut words: Vec<String> = rest[..at].to_vec();
    words.extend(rest[at + 2..].iter().cloned());
    let (mut head, mut paths, mut after) = (false, Vec::new(), false);
    for w in &words {
        if after {
            paths.push(w.clone());
        } else if w == "--" {
            after = true;
        } else if w == "HEAD" && !head && paths.is_empty() {
            head = true;
        } else if matches!(
            w.as_str(),
            "--binary" | "--no-color" | "--no-ext-diff" | "--full-index"
        ) || w
            .strip_prefix("-U")
            .is_some_and(|n| n.chars().all(|c| c.is_ascii_digit()))
            || w.starts_with("--unified=")
        {
        } else if w.starts_with('-') {
            return None;
        } else {
            paths.push(w.clone());
        }
    }
    let mut args: Vec<String> = Vec::new();
    if head {
        args.push("HEAD".into());
    }
    args.push("--".into());
    args.extend(paths);
    Some(DiffSaved {
        head,
        target: target.clone(),
        args,
        key: format!("{:?}{:?}", call.c_dirs, call.global),
    })
}

/// Whether every file `paths`/`loses` would lose in each folder is in the saved patch, as text (not "Binary files
/// differ"): `git diff --numstat` with the same arguments lists them.
fn diff_covers(
    saved: &DiffSaved,
    dirs: &[String],
    global: &[String],
    paths: &[String],
    loses: Loses,
) -> bool {
    if dirs.is_empty() || (loses == Loses::All && !saved.head) {
        return false;
    }
    dirs.iter().all(|d| {
        let Some(lost) = changed(d, global, paths, loses, false) else {
            return false;
        };
        let Some(extra) = filter_overrides(d, global) else {
            return false;
        };
        let mut args: Vec<&str> = vec!["diff", "--numstat", "--no-ext-diff", "--no-textconv"];
        args.extend(saved.args.iter().map(String::as_str));
        let Some(out) = spend().and_then(|limit| run_git(d, global, &extra, &args, limit)) else {
            return false;
        };
        let text: Vec<&str> = out
            .lines()
            .filter(|l| !l.starts_with("-\t-\t"))
            .filter_map(|l| l.splitn(3, '\t').nth(2))
            .collect();
        // A patch written over a file the discard restores is lost with it.
        let into = saved
            .target
            .strip_prefix(&format!("{}/", d.trim_end_matches('/')))
            .unwrap_or(&saved.target);
        lost.iter().all(|f| text.contains(&f.as_str()) && f != into)
    })
}

/// A folder in $TMPDIR or /tmp (after symlinks).
fn in_temp(at: &str) -> bool {
    let real = std::fs::canonicalize(at)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| at.to_string());
    real.starts_with("/private/tmp/")
        || real
            .strip_prefix("/private/var/folders/")
            .and_then(|r| r.splitn(3, '/').nth(2))
            .is_some_and(|r| r.starts_with("T/"))
}

/// `stashed`: a whole-tree `git stash` joined to this command by `&&` in the same folder, so the tracked changes
/// (and with `-u`/`-a` the untracked or ignored files) a discard would drop are already saved.
pub(super) fn ask(
    seg: &[String],
    tee: Option<&[String]>,
    dirs: &[String],
    env_repo: bool,
    command: &str,
    stashed: Option<&Stashed>,
    diffed: Option<&DiffSaved>,
) -> Option<String> {
    if seg
        .first()
        .is_some_and(|v| pyfs::basename(v) == "git-filter-repo")
        && !rewrite_dry(&seg[1..])
    {
        return Some(rewrite_reason("git filter-repo"));
    }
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
    if let Some(s) = stashed.filter(|s| s.key == format!("{:?}{:?}", call.c_dirs, call.global)) {
        let saved = match call.sub.as_str() {
            "reset" | "switch" | "checkout" | "restore" | "read-tree" | "checkout-index" => true,
            "clean" => {
                s.untracked
                    && (s.ignored
                        || !(has(&call.rest, &[], Some('x')) || has(&call.rest, &[], Some('X'))))
            }
            _ => false,
        };
        if saved {
            return None;
        }
    }
    // A repository inside a temp folder, or an agent worktree (`<repo>/.claude/worktrees/<name>`), holds nothing a
    // delete there couldn't drop anyway.
    let discards = matches!(
        call.sub.as_str(),
        "reset"
            | "switch"
            | "checkout"
            | "restore"
            | "read-tree"
            | "checkout-index"
            | "clean"
            | "show"
            | "cat-file"
            | "submodule"
    );
    if discards
        && call.global.is_empty()
        && !dirs.is_empty()
        && dirs
            .iter()
            .all(|d| in_temp(d) || super::in_agent_worktree(&real_dir(d)))
    {
        return None;
    }
    if let Some(saved) = diffed.filter(|s| s.key == format!("{:?}{:?}", call.c_dirs, call.global)) {
        let rest = call.rest.as_slice();
        let target = match call.sub.as_str() {
            "reset" if has(rest, &["--hard"], None) => Some((Vec::new(), Loses::All)),
            "checkout" => checkout_paths(rest, |p| {
                dirs.first()
                    .is_some_and(|d| std::path::Path::new(&format!("{d}/{p}")).exists())
            }),
            "restore" => restore_paths(rest),
            _ => None,
        };
        if let Some((paths, loses)) = target {
            if diff_covers(saved, &dirs, &call.global, &paths, loses) {
                return None;
            }
        }
    }
    // `GIT_CONFIG_PARAMETERS="'gc.pruneExpire'='now'"`, `GIT_CONFIG_KEY_0=gc.pruneExpire GIT_CONFIG_VALUE_0=now`.
    let env_prune = env_config_prunes(command);
    let rest = call.rest.as_slice();
    let first = rest.first().map(String::as_str);
    match call.sub.as_str() {
        // Nothing to lose: no stash entries, or a repository in a temp folder.
        "stash" if first == Some("clear") => {
            let harmless = !dirs.is_empty()
                && dirs.iter().all(|d| {
                    (call.global.is_empty() && in_temp(d))
                        || git(d, &call.global, &["stash", "list"])
                            .is_some_and(|o| o.trim().is_empty())
                });
            (!harmless).then(|| STASH_CLEAR.into())
        }
        "update-ref"
            if has(rest, &["--delete"], Some('d'))
                && rest.iter().any(|a| a == "refs/stash" || a == "stash") =>
        {
            Some(STASH_CLEAR.into())
        }
        "reflog" if first == Some("drop") => Some(history_reason("git reflog drop")),
        "reflog"
            if first == Some("expire")
                && long_values(&rest[1..], &["--expire", "--expire-unreachable"])
                    .iter()
                    .any(|v| prune_now(v)) =>
        {
            Some(history_reason("git reflog expire"))
        }
        "gc" if long_values(rest, &["--prune"]).iter().any(|v| prune_now(v))
            || ((call.prune_config || env_prune) && !has(rest, &["--no-prune"], None)) =>
        {
            Some(history_reason("git gc --prune"))
        }
        "maintenance" if first == Some("run") && (call.prune_config || env_prune) => {
            Some(history_reason("git maintenance run with gc.pruneExpire"))
        }
        "prune"
            if !has(rest, &["--dry-run"], Some('n')) && {
                let v = long_values(rest, &["--expire"]);
                v.is_empty() || v.iter().any(|v| prune_now(v))
            } =>
        {
            Some(history_reason("git prune"))
        }
        "repack" if repack_drops(rest) => Some(history_reason("git repack -a -d")),
        "config" if config_sets_prune(rest) => Some(history_reason("git config gc.pruneExpire")),
        "filter-branch" | "filter-repo" if !rewrite_dry(rest) => {
            Some(rewrite_reason(&format!("git {}", call.sub)))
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
        .and_then(|(paths, loses)| {
            discard_in(
                &call,
                &dirs,
                "git checkout",
                &paths,
                loses,
                conflict_side(rest),
            )
        }),
        "restore" => restore_paths(rest).and_then(|(paths, loses)| {
            discard_in(
                &call,
                &dirs,
                "git restore",
                &paths,
                loses,
                conflict_side(rest),
            )
        }),
        "read-tree"
            if has(rest, &["--reset"], None)
                && rest.iter().take_while(|a| *a != "--").any(|a| a == "-u")
                && last_flag(rest, &["--dry-run", "-n"], &["--no-dry-run"]) != Some(true) =>
        {
            discard(&call, &dirs, "git read-tree --reset -u", &[], Loses::All)
        }
        "checkout-index" if has(rest, &["--force"], Some('f')) => {
            let all = has(rest, &["--all"], Some('a'));
            let paths: Vec<String> = rest
                .iter()
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .collect();
            (all || !paths.is_empty()).then_some(())?;
            let paths = if all { Vec::new() } else { paths };
            discard(
                &call,
                &dirs,
                "git checkout-index -f",
                &paths,
                Loses::Worktree,
            )
        }
        "show" | "cat-file" => {
            // A file that isn't there yet, or lies outside the repository, holds no edits to lose.
            let targets: Vec<String> = overwritten(seg, tee)
                .into_iter()
                .filter(|t| {
                    dirs.is_empty()
                        || dirs.iter().any(|d| {
                            let at = if t.starts_with('/') {
                                t.clone()
                            } else {
                                format!("{}/{t}", d.trim_end_matches('/'))
                            };
                            at.starts_with(&format!("{}/", d.trim_end_matches('/')))
                                && std::path::Path::new(&at).is_file()
                        })
                })
                .collect();
            (!targets.is_empty()).then_some(())?;
            discard(
                &call,
                &dirs,
                &format!("git {} into a file", call.sub),
                &targets,
                Loses::Worktree,
            )
        }
        "worktree" if first == Some("remove") && has(&rest[1..], &["--force"], Some('f')) => {
            let trees: Vec<String> = rest[1..]
                .iter()
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .collect();
            dirty_trees(&dirs, &trees, "git worktree remove --force")
        }
        "submodule" => {
            let at = rest.iter().position(|a| a == "deinit")?;
            let words = &rest[at + 1..];
            let all = rest.iter().any(|a| a == "--all");
            // `--force` before or after `deinit`; a later `--no-force` undoes it.
            let force = last_flag(rest, &["--force", "-f"], &["--no-force"]) == Some(true)
                || rest
                    .iter()
                    .filter(|a| !a.starts_with("--"))
                    .any(|a| letters(a).contains('f'))
                    && last_flag(rest, &["--force"], &["--no-force"]) != Some(false);
            if !force {
                return None;
            }
            let paths: Vec<String> = words
                .iter()
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .collect();
            if all || paths.is_empty() {
                return Some(discard_reason(
                    "git submodule deinit --force",
                    "the guard couldn't check which",
                ));
            }
            dirty_trees(&dirs, &paths, "git submodule deinit --force")
        }
        "clean" => clean(&call, &dirs, command),
        _ => None,
    }
}

const STASH_CLEAR: &str = "git stash clear deletes every stash entry. Approve if you meant to; git stash drop <n> removes one.";

/// The last of a set of on and off flags: Some(true) when an `on` came last.
fn last_flag(rest: &[String], on: &[&str], off: &[&str]) -> Option<bool> {
    rest.iter()
        .take_while(|a| *a != "--")
        .filter_map(|a| {
            let name = a.split('=').next().unwrap_or(a);
            if on.contains(&name) {
                Some(!matches!(
                    a.split_once('=').map(|(_, v)| v.to_ascii_lowercase()),
                    Some(ref v) if matches!(v.as_str(), "false" | "0" | "no" | "off")
                ))
            } else if off.contains(&name) {
                Some(false)
            } else {
                None
            }
        })
        .last()
}

/// `repack -a -d` drops unreachable objects in old packs (`-A` keeps them as loose objects, unless
/// `--unpack-unreachable=now`).
fn repack_drops(rest: &[String]) -> bool {
    let d = has(rest, &["--delete"], Some('d')) || rest.iter().any(|a| a == "-d");
    let big_a = rest
        .iter()
        .take_while(|a| *a != "--")
        .any(|a| letters(a).contains('A'));
    let small_a = has(rest, &["--all"], Some('a'));
    let unpack_now = long_values(rest, &["--unpack-unreachable"])
        .iter()
        .any(|v| prune_now(v));
    let keeps = has(rest, &["--keep-unreachable"], None)
        || long_values(rest, &["--unpack-unreachable"])
            .iter()
            .any(|v| !prune_now(v));
    d && ((small_a && !big_a && !keeps) || unpack_now)
}

/// `git config [scope] gc.pruneExpire now` (and the reflog expiries).
fn config_sets_prune(rest: &[String]) -> bool {
    let words: Vec<&String> = rest.iter().filter(|a| !a.starts_with('-')).collect();
    let (key, value) = match words.as_slice() {
        [s, k, v, ..] if *s == "set" => (k.as_str(), v.as_str()),
        [k, v, ..] => (k.as_str(), v.as_str()),
        _ => return false,
    };
    matches!(
        key.to_ascii_lowercase().as_str(),
        "gc.pruneexpire" | "gc.reflogexpire" | "gc.reflogexpireunreachable"
    ) && prune_now(value)
}

/// Whether the command's `GIT_CONFIG_*` variables set `gc.pruneExpire` (or a reflog expiry) to now.
fn env_config_prunes(command: &str) -> bool {
    if !command.contains("GIT_CONFIG_") {
        return false;
    }
    let lower = command.to_ascii_lowercase();
    ["gc.pruneexpire", "gc.reflogexpire"].iter().any(|k| {
        lower.match_indices(k).any(|(at, _)| {
            let after: String = lower[at + k.len()..].chars().take(24).collect();
            ["now", "all"].iter().any(|v| after.contains(v))
        })
    })
}

/// Files a `git show|cat-file` overwrites with its output: a `>` redirect's target, or what the `tee` it is piped
/// into writes (not `>>` appends).
fn overwritten(seg: &[String], tee: Option<&[String]>) -> Vec<String> {
    let mut out = Vec::new();
    for (i, a) in seg.iter().enumerate() {
        if matches!(a.as_str(), ">" | ">|") {
            out.extend(seg.get(i + 1).cloned());
        } else if let Some(t) = a
            .strip_prefix('>')
            .filter(|t| !t.is_empty() && !t.starts_with(['>', '&']))
        {
            out.push(t.trim_start_matches('|').to_string());
        }
    }
    if let Some(t) = tee.filter(|t| t.first().is_some_and(|v| pyfs::basename(v) == "tee")) {
        if !t[1..].iter().any(|a| a == "-a" || long_is(a, "--append")) {
            let mut ops = false;
            for (i, a) in t[1..].iter().enumerate() {
                if i > 0 && matches!(t[i].as_str(), ">" | ">>" | ">|") {
                    continue;
                }
                if !ops && a == "--" {
                    ops = true;
                } else if (ops || !a.starts_with('-')) && !a.starts_with('>') {
                    out.push(a.clone());
                }
            }
        }
    }
    out.retain(|f| f != "/dev/null" && !f.starts_with('&') && !f.is_empty());
    out
}

/// A history rewrite that only reports: `--help`, `--version`, `--analyze`, `--dry-run`.
fn rewrite_dry(rest: &[String]) -> bool {
    rest.iter().take_while(|a| *a != "--").any(|a| {
        ["--help", "--version", "--analyze", "--dry-run"]
            .iter()
            .any(|o| a == o)
            || a == "-h"
    })
}

fn rewrite_reason(what: &str) -> String {
    format!(
        "rewrites the history of the branches it is given ({what}). Approve if you meant to; work on a fresh clone or back up the refs first."
    )
}

fn history_reason(what: &str) -> String {
    format!(
        "lost commits would become unrecoverable ({what}, unreachable objects pruned now). Approve if you meant to."
    )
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
    let out = spend().and_then(|left| run_git(dir, global, &[], args, left));
    CACHE.with(|c| c.borrow_mut().insert(key, out.clone()));
    out
}

/// Takes one call from the per-hook budget: the time that call may run (`GIT_TIMEOUT`, or less when the budget's
/// time runs out first), or None once it's spent.
fn spend() -> Option<Duration> {
    SPENT.with(|s| {
        let mut s = s.borrow_mut();
        let start = *s.1.get_or_insert_with(Instant::now);
        s.0 += 1;
        let left = BUDGET.1.checked_sub(start.elapsed())?;
        (s.0 <= BUDGET.0 && !left.is_zero()).then(|| left.min(GIT_TIMEOUT))
    })
}

/// A tool's absolute path from the absolute folders in `PATH` (a relative entry would run a file from the folder the
/// hook runs in); None when it isn't installed.
pub(super) fn absolute_tool(name: &str) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .map(|d| d.join(name))
        .find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .map(|p| p.to_string_lossy().into_owned())
}

/// Runs git with the safety options; `extra` comes before the subcommand (filter overrides).
fn run_git(
    dir: &str,
    global: &[String],
    extra: &[String],
    args: &[&str],
    limit: Duration,
) -> Option<String> {
    let (ok, out, _) = run_limited(git_command(dir, global, extra, args)?, limit)?;
    ok.then_some(out)
}

fn git_command(dir: &str, global: &[String], extra: &[String], args: &[&str]) -> Option<Command> {
    let mut cmd = Command::new(absolute_tool("git")?);
    cmd.current_dir(dir)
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
        // History as it is, not as the checkout's replace refs or graft file rewrite it.
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_GRAFT_FILE", "/dev/null");
    if std::env::var_os("GIT_SSH_COMMAND").is_none() {
        cmd.env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes");
    }
    Some(cmd)
}

/// Runs a read-only git command in `dir` (`ls-tree`, `cat-file`) with the same safety options, timeout and per-hook
/// budget as the status check; its stdout when it succeeds. Rust only.
pub(super) fn git_read(dir: &str, args: &[&str]) -> Option<String> {
    let limit = spend()?;
    run_git(dir, &[], &[], args, limit)
}

/// A read-only git command in `dir` with the same safety options and its own time limit, outside the per-hook budget.
/// It doesn't fetch what a partial clone lacks: that would ask the remote again for every object.
pub(crate) fn git_within(dir: &str, args: &[&str], limit: Duration) -> Option<String> {
    let mut cmd = git_command(dir, &[], &[], args)?;
    cmd.env("GIT_NO_LAZY_FETCH", "1");
    let (ok, out, _) = run_limited(cmd, limit)?;
    ok.then_some(out)
}

/// How many files in `dir`'s checkout differ from `HEAD`: edited, staged, new, or hidden from `git status` by
/// `update-index`. None when git can't say in time.
pub(crate) fn uncommitted(dir: &str, limit: Duration) -> Option<usize> {
    let filters = filter_overrides(dir, &[])?;
    let status = run_git(
        dir,
        &[],
        &filters,
        &[
            "status",
            "--porcelain",
            "--untracked-files=normal",
            "--ignore-submodules=none",
        ],
        limit,
    )?;
    let files = run_git(dir, &[], &[], &["ls-files", "-v"], limit)?;
    let hidden = files
        .lines()
        .filter(|l| l.starts_with(|c: char| c == 'S' || c.is_ascii_lowercase()));
    Some(status.lines().count() + hidden.count())
}

/// Runs a read-only helper the guard needs (`docker inspect`) under the same timeout and per-hook budget as the git
/// calls: (exit status was success, stdout, stderr), or None when it can't start, runs too long or the budget is
/// spent.
pub(super) fn run_checked(
    program: &str,
    args: &[String],
    env: &[(&str, &str)],
) -> Option<(bool, String, String)> {
    let limit = spend()?;
    let mut cmd = Command::new(program);
    cmd.args(args).envs(env.iter().copied());
    run_limited(cmd, limit)
}

/// Spawns `cmd` in its own process group with no stdin, waits at most `limit`, and kills the whole group when it
/// runs past it.
fn run_limited(mut cmd: Command, limit: Duration) -> Option<(bool, String, String)> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let mut stderr = child.stderr.take()?;
    let (tx, rx) = mpsc::channel();
    let tx2 = tx.clone();
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stdout.read_to_string(&mut s);
        let _ = tx.send((true, s));
    });
    std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        let _ = tx2.send((false, s));
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                // The command and anything it started (a filter that ignored `cat`): the whole process group.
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
    // Something it started may still hold a pipe: wait no longer than the time left.
    let (mut out, mut err) = (None, None);
    for _ in 0..2 {
        let (is_out, text) = rx
            .recv_timeout(limit.saturating_sub(start.elapsed()))
            .ok()?;
        if is_out {
            out = Some(text);
        } else {
            err = Some(text);
        }
    }
    let status = status?;
    Some((status.success(), out?, err?))
}

/// `-c` overrides that turn every filter driver not defined in the user's or system config into `cat`, so the
/// status check runs no command the repository chose. None when the config can't be read.
fn filter_overrides(dir: &str, global: &[String]) -> Option<Vec<String>> {
    let limit = spend()?;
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
        limit,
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
fn changed(
    dir: &str,
    global: &[String],
    paths: &[String],
    loses: Loses,
    skip_unmerged: bool,
) -> Option<Vec<String>> {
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
                spend().and_then(|limit| run_git(dir, global, &extra, &args, limit))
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
                if skip_unmerged && unmerged(b) {
                    return false;
                }
                match loses {
                    Loses::Worktree => y.is_some_and(|c| c != b' '),
                    Loses::All => x.is_some_and(|c| c != b' ') || y.is_some_and(|c| c != b' '),
                }
            })
            .map(|l| l.get(3..).unwrap_or(l).to_string())
            .collect(),
    )
}

/// A porcelain v1 line for an unmerged path: `UU`, `AA`, `DD`, `AU`, `UA`, `DU`, `UD`.
fn unmerged(line: &[u8]) -> bool {
    matches!(
        line.get(..2),
        Some(b"UU" | b"AA" | b"DD" | b"AU" | b"UA" | b"DU" | b"UD")
    )
}

/// Runs `check` in each folder; the list of what would be lost, or None when nothing would be.
fn lost_in(dirs: &[String], check: impl Fn(&str) -> Option<Vec<String>>) -> Option<String> {
    let mut lost: Vec<String> = Vec::new();
    let mut unknown = dirs.is_empty();
    for d in dirs {
        // Checked out fresh earlier in this command: only what the command itself did there can be lost.
        let fresh = !std::path::Path::new(d).exists()
            && CREATED.with(|c| c.borrow().iter().any(|p| p == d.trim_end_matches('/')));
        if fresh {
            continue;
        }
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
    discard_in(call, dirs, what, paths, loses, false)
}

/// `discard`; with `resolving` (a side or merge taken: `--ours`, `--theirs`, `-m`), unmerged paths aren't lost: the
/// command resolves a merge conflict there, and `git checkout -m` recreates it.
fn discard_in(
    call: &Call,
    dirs: &[String],
    what: &str,
    paths: &[String],
    loses: Loses,
    resolving: bool,
) -> Option<String> {
    let which = lost_in(dirs, |d| changed(d, &call.global, paths, loses, resolving))?;
    Some(discard_reason(what, &which))
}

/// A checkout or restore that takes one side of a merge conflict, or recreates it: `--ours`, `--theirs`, `-m`,
/// `--merge`.
fn conflict_side(rest: &[String]) -> bool {
    has(rest, &["--ours", "--theirs", "--merge"], Some('m'))
}

fn discard_reason(what: &str, which: &str) -> String {
    format!(
        "uncommitted changes would be lost ({what}: {which}). Approve if you meant to; otherwise run git stash push -u first."
    )
}

/// Worktrees or submodules (paths relative to the folder git runs in) removed with their changes: the reason when
/// one has uncommitted or untracked files, or can't be checked.
fn dirty_trees(dirs: &[String], trees: &[String], what: &str) -> Option<String> {
    if trees.is_empty() {
        return None;
    }
    let which = lost_in(dirs, |d| {
        let mut files = Vec::new();
        for t in trees {
            let at = if t.starts_with('/') {
                t.clone()
            } else {
                format!("{}/{t}", d.trim_end_matches('/'))
            };
            if !std::path::Path::new(&at).is_dir() {
                continue; // git refuses a path that isn't a worktree; nothing to lose
            }
            if what == "git worktree remove --force" && throwaway_tree(&at) {
                continue;
            }
            let extra = filter_overrides(&at, &[])?;
            let args = [
                "status",
                "--porcelain=v1",
                "--untracked-files=normal",
                "--ignore-submodules=all",
            ];
            let out = spend().and_then(|limit| run_git(&at, &[], &extra, &args, limit))?;
            // Ignored files aren't listed; untracked build output (`node_modules/`, `target/`) is rebuilt.
            files.extend(
                out.lines()
                    .map(|l| l.get(3..).unwrap_or(l))
                    .filter(|f| {
                        what != "git worktree remove --force"
                            || !f
                                .trim_end_matches('/')
                                .split('/')
                                .any(|part| super::REBUILDABLE.contains(&part))
                    })
                    .map(|f| format!("{t}/{f}")),
            );
        }
        Some(files)
    })?;
    Some(discard_reason(what, &which))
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
                // `--dry-run=false` (as some readers take it) doesn't make it a dry run.
                run.dry = !a.split_once('=').is_some_and(|(_, v)| {
                    matches!(
                        v.to_ascii_lowercase().as_str(),
                        "false" | "0" | "no" | "off"
                    )
                });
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

fn clean(call: &Call, dirs: &[String], command: &str) -> Option<String> {
    let run = clean_run(&call.rest);
    if run.dry && run.args.is_some() {
        return None;
    }
    // Without -f git refuses, unless clean.requireForce is false: on the command line (`-c`, `GIT_CONFIG_*`), set by
    // `git config` earlier in the command, or in the repository.
    let set_here = call.clean_unforced || text_sets_unforced(command);
    if !run.force && !set_here {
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

/// Whether the command text turns `clean.requireForce` off anywhere (`git config clean.requireForce false`,
/// `GIT_CONFIG_KEY_0=clean.requireForce GIT_CONFIG_VALUE_0=false`): the first boolean after the key decides. Which
/// setting runs last isn't followed (`false || true` keeps false), so any off counts.
fn text_sets_unforced(command: &str) -> bool {
    let lower = command.to_ascii_lowercase();
    lower
        .match_indices("clean.requireforce")
        .filter_map(|(at, k)| {
            lower[at + k.len()..]
                .split(|c: char| c.is_whitespace() || "='\";&|()".contains(c))
                .filter(|w| !w.is_empty())
                .take(6)
                .find_map(|w| match w {
                    "false" | "no" | "off" | "0" => Some(true),
                    "true" | "yes" | "on" | "1" => Some(false),
                    _ => None,
                })
        })
        .any(|off| off)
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
    fn config_from_the_command_line() {
        let call = |s: &str| parse(&w(s)).unwrap();
        assert!(call("git -c remote.origin.push=+refs/heads/a:refs/heads/a push").force_config);
        assert!(!call("git -c remote.origin.push=refs/heads/a:refs/heads/a push").force_config);
        assert!(call("git --config-env=remote.origin.mirror=M push").mirror_config);
        assert!(call("git --config-env remote.origin.mirror=M push").mirror_config);
        assert!(call("git -c include.path=/x push").include_config);
        assert!(call("git -c includeIf.onbranch:main.path=/x push").include_config);
        assert!(call("git -c clean.requireForce=0 clean").clean_unforced);
        assert!(
            !call("git -c clean.requireForce=false -c clean.requireForce=true clean")
                .clean_unforced
        );
        assert!(call("git -c gc.pruneExpire=now gc").prune_config);
        assert!(!call("git -c gc.pruneExpire=2.weeks.ago gc").prune_config);
        let words: Vec<String> = ["git", "-c", "ALIAS.WIPE=reset \"--hard\"", "WiPe"]
            .map(String::from)
            .to_vec();
        let aliased = parse(&words).unwrap();
        assert_eq!(
            (aliased.sub.as_str(), aliased.rest.as_slice()),
            ("reset", &["--hard".to_string()][..])
        );
    }

    #[test]
    fn pushes_forced_through_config() {
        let block = |s: &str| push_block(&w(s));
        assert!(
            block("git -c remote.origin.push=+refs/heads/a:refs/heads/a push origin").is_some()
        );
        assert!(
            block("git -c remote.origin.push=+refs/heads/a:refs/heads/a push origin a").is_some()
        );
        assert!(
            block("git -c remote.origin.push=+refs/heads/a:refs/heads/a push origin a:a").is_none()
        );
        assert!(
            block("git -c remote.origin.push=+refs/heads/a:refs/heads/a push --delete origin a")
                .is_none()
        );
        assert!(block("git -c include.path=/x push origin").is_some());
        assert!(block("git -c user.name=x push origin main").is_none());
    }

    #[test]
    fn history_and_overwrite_helpers() {
        assert!(config_sets_prune(&w("gc.pruneExpire now")));
        assert!(config_sets_prune(&w("--global gc.pruneExpire all")));
        assert!(config_sets_prune(&w("set gc.reflogExpire now")));
        assert!(!config_sets_prune(&w("gc.pruneExpire 2.weeks.ago")));
        assert!(!config_sets_prune(&w("user.name now")));
        assert!(repack_drops(&w("-a -d")));
        assert!(repack_drops(&w("-ad")));
        assert!(repack_drops(&w("-A -d --unpack-unreachable=now")));
        assert!(!repack_drops(&w("-A -d")));
        assert!(!repack_drops(&w("-a -d --keep-unreachable")));
        assert!(!repack_drops(&w("-a")));
        assert!(env_config_prunes(
            "GIT_CONFIG_PARAMETERS=\"'gc.pruneExpire'='now'\" git gc"
        ));
        assert!(env_config_prunes(
            "GIT_CONFIG_KEY_0=gc.pruneExpire GIT_CONFIG_VALUE_0=now git gc"
        ));
        assert!(!env_config_prunes("git config gc.pruneExpire now"));
        assert!(text_sets_unforced(
            "git config clean.requireForce false && git clean -d"
        ));
        assert!(text_sets_unforced(
            "GIT_CONFIG_KEY_0=clean.requireForce GIT_CONFIG_VALUE_0=false git clean"
        ));
        assert!(!text_sets_unforced(
            "GIT_CONFIG_KEY_0=clean.requireForce GIT_CONFIG_VALUE_0=true git clean"
        ));
        assert_eq!(overwritten(&w("git show HEAD:f > f"), None), ["f"]);
        assert_eq!(overwritten(&w("git show HEAD:f >| f"), None), ["f"]);
        assert!(overwritten(&w("git show HEAD:f >> f"), None).is_empty());
        assert!(overwritten(&w("git show HEAD:f 2> /dev/null"), None).is_empty());
        assert_eq!(
            overwritten(&w("git show HEAD:f"), Some(&w("tee f g"))),
            ["f", "g"]
        );
        assert!(overwritten(&w("git show HEAD:f"), Some(&w("tee -a f"))).is_empty());
        assert!(rewrite_dry(&w("--force --dry-run")));
        assert!(rewrite_dry(&w("--analyze")));
        assert!(!rewrite_dry(&w("--force --path x")));
    }

    #[test]
    fn long_options_match_their_prefixes() {
        assert!(has(&w("--har"), &["--hard"], None));
        // git takes any unique prefix; an ambiguous one makes it fail, which loses nothing.
        assert!(has(&w("--h"), &["--hard"], None));
        assert!(!has(&w("--"), &["--hard"], None));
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

    #[test]
    fn merge_sides_and_unmerged_lines() {
        for c in [
            "--ours f",
            "--theirs -- f",
            "-m f",
            "--merge f",
            "--ours --staged f",
        ] {
            assert!(conflict_side(&w(c)), "{c}");
        }
        for c in ["f", "-- --ours", "-f f", "HEAD f"] {
            assert!(!conflict_side(&w(c)), "{c}");
        }
        for l in ["UU f", "AA f", "DD f", "AU f", "UA f", "DU f", "UD f"] {
            assert!(unmerged(l.as_bytes()), "{l}");
        }
        for l in [" M f", "M  f", "MM f", "A  f", "D  f", "R  a -> b"] {
            assert!(!unmerged(l.as_bytes()), "{l}");
        }
    }
}
