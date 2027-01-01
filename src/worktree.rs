//! `claude-guard worktree create|remove`: Claude Code's WorktreeCreate and WorktreeRemove hooks, which replace its own
//! worktree creation. What they set up, and what fails open or exits 1: README.md, "claude-guard worktree create|remove".

use crate::{hookio, husky, quiet_panic};
use serde_json::Value;
use std::fs;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const INSTALL_TIMEOUT: Duration = Duration::from_secs(300);
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
const FETCH_MAX_AGE: Duration = Duration::from_secs(24 * 3600);
const LOCK_WAIT: Duration = Duration::from_secs(360);
const NICE: &str = "10";
const STALE_AGENT: Duration = Duration::from_secs(24 * 3600);

/// Every untracked file by name: a folder of our own links would otherwise show as one untracked folder.
const STATUS: [&str; 4] = ["status", "--porcelain", "-z", "--untracked-files=all"];

type R<T> = Result<T, String>;

pub struct Options {
    /// Settings files to read instead of Claude Code's (tests), lowest precedence first.
    pub settings: Option<Vec<String>>,
    /// Skip the dependency installs (tests).
    pub no_deps: bool,
    /// `worktree new --head`: branch from the current commit whatever `worktree.baseRef` says.
    pub base_ref: Option<String>,
    pub log: String,
}

impl Options {
    pub fn default_log() -> String {
        format!("{}/.local/state/claude-guard/worktree.log", crate::home())
    }
}

pub fn main(mode: &str, opts: &Options) -> i32 {
    let input = hookio::read_stdin();
    let Some(Value::Object(data)) = hookio::parse(&input) else {
        return fail(opts, mode, "the hook input is not a JSON object");
    };
    let result = quiet_panic::guarded(|| match mode {
        "create" => create(&data, opts),
        _ => remove(&data, opts),
    });
    match result {
        Ok(Ok(Some(path))) => {
            println!("{path}");
            0
        }
        Ok(Ok(None)) => 0,
        Ok(Err(e)) => fail(opts, mode, &e),
        Err(()) => fail(opts, mode, "internal error (panic)"),
    }
}

fn fail(opts: &Options, mode: &str, e: &str) -> i32 {
    eprintln!("claude-guard worktree {mode}: {e}");
    log(opts, &format!("{mode}: {e}"));
    1
}

fn warn(opts: &Options, w: &str) {
    eprintln!("claude-guard worktree: {w}");
    log(opts, &format!("create: {w}"));
}

fn log(opts: &Options, line: &str) {
    crate::logfile::append_retained(
        &opts.log,
        &format!(
            "{} claude-guard {} {line}\n",
            crate::now_utc(),
            env!("CARGO_PKG_VERSION")
        ),
    );
}

// ---------- terminal commands ----------

/// `worktree new <name> [--head]`, `rm <name or path>`, `list`, `ports`: the same worktrees from a terminal.
pub fn cli(mode: &str, args: &[String], opts: &Options) -> i32 {
    let r = quiet_panic::guarded(|| match mode {
        "new" => cli_new(args, opts),
        "rm" => cli_rm(args),
        "list" => cli_list(),
        _ => cli_ports(),
    });
    match r {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            eprintln!("claude-guard worktree {mode}: {e}");
            1
        }
        Err(()) => {
            eprintln!("claude-guard worktree {mode}: internal error (panic)");
            1
        }
    }
}

fn here() -> R<String> {
    std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .map_err(|e| format!("no current folder: {e}"))
}

fn cli_new(args: &[String], opts: &Options) -> R<()> {
    let [name] = args else {
        return Err("usage: claude-guard worktree new <name> [--head]".into());
    };
    let mut data = serde_json::Map::new();
    data.insert("name".into(), Value::from(name.as_str()));
    data.insert("cwd".into(), Value::from(here()?));
    let dir = create(&data, opts)?.ok_or("no worktree made")?;
    println!("{dir}");
    Ok(())
}

fn cli_rm(args: &[String]) -> R<()> {
    let [target] = args else {
        return Err("usage: claude-guard worktree rm <name or path>".into());
    };
    let main = main_root(&here()?)?;
    let p = if target.starts_with('/') {
        target.trim_end_matches('/').to_string()
    } else {
        check_name(target)?;
        format!("{main}/.claude/worktrees/{target}")
    };
    if !p.contains("/.claude/worktrees/") || !is_worktree_root(&p) {
        return Err(format!("{p} is not a worktree under .claude/worktrees"));
    }
    let main = main_root(&p)?;
    match remove_worktree(&main, &p, false)? {
        Some(b) => println!("removed {p}; kept branch {b}: it has commits no other ref holds"),
        None => println!("removed {p}"),
    }
    Ok(())
}

fn cli_list() -> R<()> {
    let main = main_root(&here()?)?;
    let list = git(&main, &["worktree", "list", "--porcelain"])?;
    let prefix = format!("{main}/.claude/worktrees/");
    let mut rows = Vec::new();
    for block in list.split("\n\n") {
        let Some(path) = block.lines().find_map(|l| l.strip_prefix("worktree ")) else {
            continue;
        };
        let Some(name) = path.strip_prefix(&prefix) else {
            continue;
        };
        let branch = block
            .lines()
            .find_map(|l| l.strip_prefix("branch refs/heads/"))
            .unwrap_or("(detached)");
        let state = match git(path, &STATUS) {
            // Our own symlinkDirectories links aren't changes (as in `remove_worktree`).
            Ok(st)
                if st.split('\0').filter(|e| !e.is_empty()).all(|e| {
                    e.strip_prefix("?? ")
                        .is_some_and(|f| own_link(&main, path, f))
                }) =>
            {
                "clean"
            }
            Ok(_) => "changes",
            Err(_) => "?",
        };
        let ports = crate::worktree_ports::lookup(path).map_or("-".to_string(), |b| {
            format!("{b}-{}", b + crate::worktree_ports::SIZE - 1)
        });
        let running = git(path, &["rev-parse", "--absolute-git-dir"])
            .map(|g| crate::worktree_run::running(&g))
            .unwrap_or_default();
        let run = if running.is_empty() {
            "-".to_string()
        } else {
            running
                .iter()
                .map(|(_, c)| c.as_str())
                .collect::<Vec<_>>()
                .join("; ")
        };
        rows.push([
            name.to_string(),
            branch.to_string(),
            state.to_string(),
            ports,
            run,
        ]);
    }
    if rows.is_empty() {
        println!("no worktrees under {prefix}");
        return Ok(());
    }
    let head = ["NAME", "BRANCH", "STATE", "PORTS", "RUNNING"];
    let widths: Vec<usize> = (0..4)
        .map(|i| {
            rows.iter()
                .map(|r| r[i].len())
                .chain([head[i].len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let line = |c: [&str; 5]| {
        format!(
            "{:w0$}  {:w1$}  {:w2$}  {:w3$}  {}",
            c[0],
            c[1],
            c[2],
            c[3],
            c[4],
            w0 = widths[0],
            w1 = widths[1],
            w2 = widths[2],
            w3 = widths[3]
        )
    };
    println!("{}", line(head).trim_end());
    for r in &rows {
        println!("{}", line([&r[0], &r[1], &r[2], &r[3], &r[4]]).trim_end());
    }
    Ok(())
}

fn cli_ports() -> R<()> {
    let top = git(&here()?, &["rev-parse", "--show-toplevel"])?;
    for (k, v) in checkout_env(&top)? {
        println!("{k}={v}");
    }
    Ok(())
}

/// What a command in checkout `top` gets: its ports and, in a `.claude/worktrees/` worktree, its own test
/// database (`DB_DATABASE`, created if missing; a problem there is a warning, not a failure).
pub(crate) fn checkout_env(top: &str) -> R<Vec<(String, String)>> {
    let base = crate::worktree_ports::allocate(top)?;
    let mut env = crate::worktree_run::port_env(base);
    if let Some(db) = main_root(top)
        .ok()
        .and_then(|m| crate::worktree_db::name_for(&m, top))
    {
        if let Err(e) = crate::worktree_db::ensure(&db) {
            eprintln!("claude-guard worktree: database {db}: {e}");
        }
        env.push(("DB_DATABASE".into(), db));
    }
    Ok(env)
}

// ---------- create ----------

pub(crate) fn create(data: &serde_json::Map<String, Value>, opts: &Options) -> R<Option<String>> {
    let name = data
        .get("name")
        .and_then(Value::as_str)
        .ok_or("no \"name\" in the hook input")?;
    check_name(name)?;
    let cwd = session_dir(data)?;
    let main = main_root(&cwd)?;
    let dir = format!("{main}/.claude/worktrees/{name}");
    if Path::new(&dir).exists() {
        // `claude --worktree <name>` reopening a worktree it made before.
        if is_worktree_root(&dir) {
            return Ok(Some(dir));
        }
        return Err(format!("{dir} exists and is not a git worktree"));
    }
    let mut settings = Settings::load(&main, opts);
    if let Some(b) = &opts.base_ref {
        settings.base_ref = b.clone();
    }
    let branch = format!("worktree-{name}");
    let new_branch = git(
        &main,
        &[
            "show-ref",
            "--verify",
            "--quiet",
            &format!("refs/heads/{branch}"),
        ],
    )
    .is_err();
    let added = if new_branch {
        let base = base_commit(&main, &cwd, &settings.base_ref);
        add_worktree(&main, &dir, &["--no-track", "-b", &branch, &dir, &base])
    } else {
        add_worktree(&main, &dir, &[&dir, &branch])
    };
    if let Err(e) = added {
        if new_branch {
            // git refuses this for a branch another worktree has checked out.
            let _ = git(&main, &["branch", "-D", "--quiet", &branch]);
        }
        return Err(e);
    }
    // From here on the worktree exists: nothing may stop its path from being printed.
    match quiet_panic::guarded(|| setup(&main, &dir, &settings, opts)) {
        Ok(warnings) => warnings.iter().for_each(|w| warn(opts, w)),
        Err(()) => warn(opts, "setup stopped by an internal error (panic)"),
    }
    match crate::worktree_ports::allocate(&dir) {
        Ok(base) => eprintln!(
            "claude-guard worktree: ports {base}-{} for dev servers (claude-guard worktree run -- <command> sets PORT)",
            base + crate::worktree_ports::SIZE - 1
        ),
        Err(e) => warn(opts, &format!("ports: {e}")),
    }
    match quiet_panic::guarded(|| sweep_agent_worktrees(&main, &dir)) {
        Ok(warnings) => warnings.iter().for_each(|w| warn(opts, w)),
        Err(()) => warn(opts, "sweep stopped by an internal error (panic)"),
    }
    Ok(Some(dir))
}

/// `git worktree add`, leaving no worktree behind when it fails. git-crypt looks for its keys in the checkout's own git
/// folder, which a new worktree gets without them, so there the key folder is linked before any file is checked out
/// (docs/adr/0013-git-crypt-keys-are-linked-into-worktrees.md).
fn add_worktree(main: &str, dir: &str, args: &[&str]) -> R<()> {
    let common = git(
        main,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    let keys = Path::new(&common).join("git-crypt");
    if !keys.is_dir() {
        return git(main, &[&["worktree", "add", "--quiet"], args].concat()).map(|_| ());
    }
    git(
        main,
        &[&["worktree", "add", "--quiet", "--no-checkout"], args].concat(),
    )?;
    let checked_out = git(dir, &["rev-parse", "--absolute-git-dir"])
        .and_then(|own| {
            std::os::unix::fs::symlink(&keys, format!("{own}/git-crypt"))
                .map_err(|e| format!("link the git-crypt keys: {e}"))
        })
        // Forced: the index is still empty, so every file counts as deleted. Runs the post-checkout hook, as a plain
        // `worktree add` does.
        .and_then(|()| git(dir, &["checkout", "--quiet", "--force"]));
    if let Err(e) = checked_out {
        let _ = git(main, &["worktree", "remove", "--force", dir]);
        return Err(e);
    }
    Ok(())
}

/// Claude Code's names are slugs (`bold-oak-a3f2`, `agent-a1b2...`, a user's `feature/x`): refuse anything that
/// could leave `.claude/worktrees/` or be read as a git option.
pub(crate) fn check_name(name: &str) -> R<()> {
    let ok_chars = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '+'));
    let ok_parts = name
        .split('/')
        .all(|p| !p.is_empty() && p != "." && p != ".." && !p.starts_with('-'));
    if name.is_empty() || name.len() > 200 || !ok_chars || !ok_parts || name.ends_with(".lock") {
        return Err(format!("refusing worktree name {name:?}"));
    }
    Ok(())
}

fn session_dir(data: &serde_json::Map<String, Value>) -> R<String> {
    match data.get("cwd").and_then(Value::as_str) {
        Some(c) if !c.is_empty() => Ok(c.to_string()),
        _ => std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|e| format!("no cwd: {e}")),
    }
}

/// The main checkout's root: the folder holding the common `.git` directory, also when `start` is in a worktree.
pub(crate) fn main_root(start: &str) -> R<String> {
    let common = git(
        start,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?;
    match common.strip_suffix("/.git") {
        Some(root) if !root.is_empty() => Ok(root.to_string()),
        _ => Err(format!(
            "{start}: not in a git checkout with a .git folder ({common})"
        )),
    }
}

pub(crate) fn is_worktree_root(dir: &str) -> bool {
    let Ok(top) = git(dir, &["rev-parse", "--show-toplevel"]) else {
        return false;
    };
    match (fs::canonicalize(&top), fs::canonicalize(dir)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// `worktree.baseRef`: "head" branches from the session's HEAD; "fresh" (the default) from `origin/HEAD`,
/// fetched first when the last fetch is over a day old (capped, never prompting), else the local HEAD.
fn base_commit(main: &str, cwd: &str, base_ref: &str) -> String {
    let head = || git(cwd, &["rev-parse", "HEAD"]).unwrap_or_else(|_| "HEAD".into());
    if base_ref == "head" {
        return head();
    }
    let Ok(remote_head) = git(
        main,
        &["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"],
    ) else {
        return head();
    };
    if fetch_is_stale(main) {
        if let Some(branch) = remote_head.strip_prefix("refs/remotes/origin/") {
            let _ = fetch(main, branch);
        }
    }
    git(
        main,
        &[
            "rev-parse",
            "--verify",
            "--quiet",
            "refs/remotes/origin/HEAD^{commit}",
        ],
    )
    .unwrap_or_else(|_| head())
}

fn fetch_is_stale(main: &str) -> bool {
    let Ok(common) = git(
        main,
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    ) else {
        return false;
    };
    fs::metadata(format!("{common}/FETCH_HEAD"))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_none_or(|age| age > FETCH_MAX_AGE)
}

fn fetch(main: &str, branch: &str) -> R<()> {
    let mut c = Command::new("git");
    c.args(["-C", main, "fetch", "--quiet", "origin", branch])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if std::env::var_os("GIT_SSH_COMMAND").is_none() {
        c.env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes");
    }
    run_with_timeout(c, FETCH_TIMEOUT)
}

// ---------- settings ----------

struct Settings {
    base_ref: String,
    symlinks: Vec<String>,
}

impl Settings {
    /// Claude Code's settings files, lowest precedence first: user, project, local project, managed.
    /// `baseRef` takes the last one set; `symlinkDirectories` joins them all.
    fn load(main: &str, opts: &Options) -> Settings {
        let files = opts.settings.clone().unwrap_or_else(|| {
            let user_dir = std::env::var("CLAUDE_CONFIG_DIR")
                .unwrap_or_else(|_| format!("{}/.claude", crate::home()));
            vec![
                format!("{user_dir}/settings.json"),
                format!("{main}/.claude/settings.json"),
                format!("{main}/.claude/settings.local.json"),
                "/Library/Application Support/ClaudeCode/managed-settings.json".into(),
            ]
        });
        let mut s = Settings {
            base_ref: "fresh".into(),
            symlinks: Vec::new(),
        };
        for f in files {
            let Ok(text) = fs::read_to_string(&f) else {
                continue;
            };
            let Some(wt) = hookio::parse(text.as_bytes()).and_then(|v| v.get("worktree").cloned())
            else {
                continue;
            };
            if let Some(b) = wt.get("baseRef").and_then(Value::as_str) {
                s.base_ref = b.to_string();
            }
            for d in wt
                .get("symlinkDirectories")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !s.symlinks.iter().any(|x| x == d) {
                    s.symlinks.push(d.to_string());
                }
            }
        }
        s
    }
}

// ---------- setup ----------

fn setup(main: &str, dir: &str, settings: &Settings, opts: &Options) -> Vec<String> {
    let mut warnings = Vec::new();
    symlink_dirs(main, dir, &settings.symlinks, &mut warnings);
    if let Err(e) = worktree_include(main, dir) {
        warnings.push(format!(".worktreeinclude: {e}"));
    }
    let husky_input =
        serde_json::json!({"hook_event_name": "SessionStart", "cwd": dir}).to_string();
    if let husky::Outcome::Error(e) = husky::decide(husky_input.as_bytes(), false) {
        warnings.push(format!("husky hooks: {e}"));
    }
    if !opts.no_deps {
        install_deps(main, dir, &settings.symlinks, &mut warnings);
    }
    warnings
}

/// A relative path that stays inside the folder it's joined to.
fn safe_rel(p: &str) -> bool {
    let p = p.trim_end_matches('/');
    !p.is_empty()
        && !p.starts_with('/')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

fn symlink_dirs(main: &str, dir: &str, list: &[String], warnings: &mut Vec<String>) {
    for d in list {
        if !safe_rel(d) {
            warnings.push(format!("symlinkDirectories: skipped {d:?}"));
            continue;
        }
        let d = d.trim_end_matches('/');
        if !Path::new(&format!("{main}/{d}")).is_dir()
            || Path::new(&format!("{dir}/{d}")).symlink_metadata().is_ok()
        {
            continue;
        }
        for p in without_worktrees(main, d) {
            let (src, dst) = (format!("{main}/{p}"), format!("{dir}/{p}"));
            let made = Path::new(&dst)
                .parent()
                .map_or(Ok(()), fs::create_dir_all)
                .and_then(|()| std::os::unix::fs::symlink(&src, &dst));
            if let Err(e) = made {
                warnings.push(format!("symlinkDirectories {p}: {e}"));
            }
        }
    }
}

/// `rel` (in the main checkout) as the paths a worktree may link or copy: itself, or its entries when it holds
/// `.claude/worktrees`, and never that folder or anything in it (docs/adr/0010-worktrees-never-link-back.md).
fn without_worktrees(main: &str, rel: &str) -> Vec<String> {
    // Two real paths when `.claude/worktrees` is itself a link: where it sits and where it leads.
    let worktrees: Vec<PathBuf> = [
        fs::canonicalize(format!("{main}/.claude")).map(|c| c.join("worktrees")),
        fs::canonicalize(format!("{main}/.claude/worktrees")),
    ]
    .into_iter()
    .flatten()
    .collect();
    let real = |p: &str| fs::canonicalize(format!("{main}/{p}")).ok();
    let holds = |p: &str| real(p).is_some_and(|r| worktrees.iter().any(|w| w.starts_with(&r)));
    let inside = |p: &str| real(p).is_some_and(|r| worktrees.iter().any(|w| r.starts_with(w)));
    if inside(rel) {
        return Vec::new();
    }
    if !holds(rel) {
        return vec![rel.to_string()];
    }
    fs::read_dir(format!("{main}/{rel}"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .map(|name| format!("{rel}/{name}"))
        .filter(|p| !holds(p) && !inside(p))
        .collect()
}

/// Copy what `.worktreeinclude` names and git ignores, as Claude Code does; whole folders are cloned at once.
fn worktree_include(main: &str, dir: &str) -> R<()> {
    let include = format!("{main}/.worktreeinclude");
    if !Path::new(&include).is_file() {
        return Ok(());
    }
    let listed = git(
        main,
        &[
            "ls-files",
            "--others",
            "--ignored",
            "--directory",
            "-z",
            &format!("--exclude-from={include}"),
        ],
    )?;
    let candidates: Vec<&str> = listed
        .split('\0')
        .filter(|p| !p.is_empty() && safe_rel(p) && !p.starts_with(".claude/worktrees"))
        .collect();
    if candidates.is_empty() {
        return Ok(());
    }
    let ignored = git_stdin(
        main,
        &["check-ignore", "-z", "--stdin"],
        &candidates.join("\0"),
    )?;
    let mut errors = Vec::new();
    for listed in ignored.split('\0').filter(|p| !p.is_empty()) {
        let listed = listed.trim_end_matches('/');
        if Path::new(&format!("{dir}/{listed}"))
            .symlink_metadata()
            .is_ok()
        {
            continue;
        }
        for p in without_worktrees(main, listed) {
            let (src, dst) = (format!("{main}/{p}"), format!("{dir}/{p}"));
            if let Err(e) = Path::new(&dst)
                .parent()
                .map_or(Ok(()), fs::create_dir_all)
                .map_err(|e| e.to_string())
                .and_then(|()| clone_path(&src, &dst))
            {
                errors.push(format!("{p}: {e}"));
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Run `install` with the links in `links` (main checkout folders it could write to) taken out of worktree `dir`, so it
/// builds real folders there. A link the install made no folder for belongs to another project and comes back; after
/// a failed install none does, since a later install by hand would go through it
/// (docs/adr/0029-installs-never-go-through-a-link.md).
fn install_unlinked(
    main: &str,
    dir: &str,
    folder: &str,
    links: &[&str],
    install: impl FnOnce() -> R<()>,
) -> R<()> {
    let mut taken = Vec::new();
    for l in links.iter().filter(|l| own_link(main, dir, l)) {
        fs::remove_file(format!("{dir}/{l}"))
            .map_err(|e| format!("not run: {l} links to the main checkout: {e}"))?;
        taken.push(l);
    }
    let target = format!("{dir}/{folder}");
    if Path::new(&target).is_symlink() && !resolves_inside(&target, dir) {
        return Err(format!("not run: {folder} links out of the worktree"));
    }
    let result = install();
    let mut problems: Vec<String> = result.as_ref().err().cloned().into_iter().collect();
    for l in taken {
        let path = format!("{dir}/{l}");
        if Path::new(&path).symlink_metadata().is_ok() {
            continue;
        }
        if result.is_err() {
            problems.push(format!("{l} is missing"));
        } else if let Err(e) = std::os::unix::fs::symlink(format!("{main}/{l}"), &path) {
            problems.push(format!("{l}: {e}"));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("; "))
    }
}

fn resolves_inside(path: &str, dir: &str) -> bool {
    match (fs::canonicalize(path), fs::canonicalize(dir)) {
        (Ok(p), Ok(d)) => p.starts_with(d),
        _ => false,
    }
}

fn install_deps(main: &str, dir: &str, symlinks: &[String], warnings: &mut Vec<String>) {
    let has = |f: &str| Path::new(&format!("{dir}/{f}")).is_file();
    if !has("pnpm-lock.yaml") && !has("composer.lock") {
        return;
    }
    // Agents often start together: one install per repository at a time keeps the Mac usable.
    let _lock = match RepoLock::acquire(main) {
        Ok(l) => Some(l),
        Err(e) => {
            warnings.push(format!("install lock: {e}; installing without it"));
            None
        }
    };
    let symlinks = symlinks.iter().map(|l| l.trim_end_matches('/'));
    if has("pnpm-lock.yaml") {
        // Any workspace package can have its own node_modules.
        let links: Vec<&str> = symlinks
            .clone()
            .filter(|l| l.split('/').any(|c| c == "node_modules"))
            .collect();
        let r = install_unlinked(main, dir, "node_modules", &links, || {
            run_logged(
                dir,
                &[
                    "nice",
                    "-n",
                    NICE,
                    "pnpm",
                    "install",
                    "--frozen-lockfile",
                    "--prefer-offline",
                ],
            )
        });
        if let Err(e) = r {
            warnings.push(format!("pnpm install: {e}"));
        }
    }
    if has("composer.lock") {
        let links: Vec<&str> = symlinks
            .filter(|l| l.split('/').next() == Some("vendor"))
            .collect();
        let r = install_unlinked(main, dir, "vendor", &links, || {
            let (src, dst) = (format!("{main}/vendor"), format!("{dir}/vendor"));
            if Path::new(&src).is_dir() && Path::new(&dst).symlink_metadata().is_err() {
                if let Err(e) = clone_path(&src, &dst) {
                    warnings.push(format!("vendor clone: {e}; composer installs it in full"));
                }
            }
            run_logged(
                dir,
                &[
                    "nice",
                    "-n",
                    NICE,
                    "composer",
                    "install",
                    "--no-scripts",
                    "--prefer-dist",
                    "--no-interaction",
                    "--no-progress",
                ],
            )
        });
        match r {
            Err(e) => warnings.push(format!("composer install: {e}")),
            Ok(()) if has("artisan") => {
                // --no-scripts skips Laravel's cache clear; a cached provider of a removed package breaks artisan.
                for f in ["packages.php", "services.php"] {
                    let _ = fs::remove_file(format!("{dir}/bootstrap/cache/{f}"));
                }
                if let Err(e) = run_logged(
                    dir,
                    &["nice", "-n", NICE, "php", "artisan", "package:discover"],
                ) {
                    warnings.push(format!("artisan package:discover: {e}"));
                }
            }
            Ok(()) => {}
        }
    }
}

// ---------- remove ----------

fn remove(data: &serde_json::Map<String, Value>, _opts: &Options) -> R<Option<String>> {
    let p = data
        .get("worktree_path")
        .and_then(Value::as_str)
        .ok_or("no \"worktree_path\" in the hook input")?;
    if !Path::new(p).exists() {
        return Ok(None);
    }
    if !p.contains("/.claude/worktrees/") || !is_worktree_root(p) {
        return Err(format!(
            "{p} is not a worktree under .claude/worktrees; left alone"
        ));
    }
    let main = main_root(p)?;
    if let Some(b) = remove_worktree(&main, p, false)? {
        eprintln!(
            "claude-guard worktree remove: kept branch {b}: it has commits no other ref holds"
        );
    }
    Ok(None)
}

/// Remove a clean worktree and its `worktree-*` branch. Returns the branch name when it was kept because it
/// holds commits no other ref has; with `only_if_no_commits`, such a worktree is left whole instead.
pub(crate) fn remove_worktree(main: &str, p: &str, only_if_no_commits: bool) -> R<Option<String>> {
    // Our own symlinkDirectories links show as untracked: they don't count as work, and go before the remove.
    let status = git(p, &STATUS)?;
    let (ours, work): (Vec<&str>, Vec<&str>) = status
        .split('\0')
        .filter(|e| !e.is_empty())
        .partition(|e| e.strip_prefix("?? ").is_some_and(|f| own_link(main, p, f)));
    if !work.is_empty() {
        return Err(format!("{p} has uncommitted or untracked changes; kept"));
    }
    let branch = git(p, &["symbolic-ref", "--quiet", "--short", "HEAD"])
        .ok()
        .filter(|b| b.starts_with("worktree-"));
    let unique = match &branch {
        Some(b) => !git(
            main,
            &[
                "rev-list",
                "--max-count=1",
                b,
                "--not",
                &format!("--exclude={b}"),
                "--branches",
                "--tags",
                "--remotes",
            ],
        )?
        .is_empty(),
        None => false,
    };
    if unique && only_if_no_commits {
        return Err(format!("{p} has commits no other ref holds; kept"));
    }
    for e in ours {
        let f = e[3..].trim_end_matches('/');
        fs::remove_file(format!("{p}/{f}")).map_err(|err| format!("unlink {f}: {err}"))?;
    }
    if let Ok(git_dir) = git(p, &["rev-parse", "--absolute-git-dir"]) {
        for problem in crate::worktree_run::stop_all(&git_dir) {
            eprintln!("claude-guard worktree: {problem}");
        }
    }
    git(main, &["worktree", "remove", p])?;
    crate::worktree_ports::release(p);
    if let Some(db) = crate::worktree_db::name_for(main, p) {
        match crate::worktree_db::drop(&db) {
            Ok(true) => eprintln!("claude-guard worktree: dropped database {db}"),
            Ok(false) => {}
            Err(e) => eprintln!("claude-guard worktree: database {db}: {e}"),
        }
    }
    match branch {
        Some(b) if unique => Ok(Some(b)),
        Some(b) => git(main, &["branch", "-D", "--quiet", &b]).map(|_| None),
        None => Ok(None),
    }
}

/// Claude Code calls no WorktreeRemove for a subagent worktree a hook made, and removes its own clean ones at
/// once. So each create clears this repository's `agent-*` worktrees that are a day old, unlocked, clean, hold no
/// commits of their own and run no `worktree run` server.
fn sweep_agent_worktrees(main: &str, keep: &str) -> Vec<String> {
    let Ok(list) = git(main, &["worktree", "list", "--porcelain"]) else {
        return Vec::new();
    };
    let prefix = format!("{main}/.claude/worktrees/agent-");
    let mut warnings = Vec::new();
    for block in list.split("\n\n") {
        let Some(path) = block.lines().find_map(|l| l.strip_prefix("worktree ")) else {
            continue;
        };
        let locked = block
            .lines()
            .any(|l| l == "locked" || l.starts_with("locked "));
        if !path.starts_with(&prefix) || path == keep || locked || !older_than(path, STALE_AGENT) {
            continue;
        }
        // A dev server still running there (`worktree run`) means someone is using it.
        let serving = git(path, &["rev-parse", "--absolute-git-dir"])
            .is_ok_and(|g| !crate::worktree_run::running(&g).is_empty());
        if serving {
            continue;
        }
        if let Err(e) = remove_worktree(main, path, true) {
            warnings.push(format!("sweep: {e}"));
        }
    }
    warnings
}

/// The worktree's git link file (written at creation) is older than `age`.
fn older_than(path: &str, age: Duration) -> bool {
    fs::symlink_metadata(format!("{path}/.git"))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|a| a > age)
}

/// `f` (relative to worktree `wt`) is a symlink to the same path in the main checkout, as `symlink_dirs` makes.
fn own_link(main: &str, wt: &str, f: &str) -> bool {
    let f = f.trim_end_matches('/');
    safe_rel(f)
        && fs::read_link(format!("{wt}/{f}"))
            .is_ok_and(|t| t.to_string_lossy() == format!("{main}/{f}"))
}

// ---------- processes and files ----------

/// `git -C dir args...`: trimmed stdout, or an error naming the command and git's message.
pub(crate) fn git(dir: &str, args: &[&str]) -> R<String> {
    git_stdin(dir, args, "")
}

fn git_stdin(dir: &str, args: &[&str], input: &str) -> R<String> {
    use std::io::Write;
    let mut child = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("git: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input.as_bytes())
            .map_err(|e| format!("git: {e}"))?;
    }
    let out = child.wait_with_output().map_err(|e| format!("git: {e}"))?;
    // check-ignore exits 1 when nothing is ignored: an empty answer, not an error.
    let empty_ok = args.first() == Some(&"check-ignore") && out.status.code() == Some(1);
    if out.status.success() || empty_ok {
        let s = String::from_utf8_lossy(&out.stdout);
        return Ok(s.trim_end_matches('\n').to_string());
    }
    Err(format!(
        "git {}: {}",
        args.first().unwrap_or(&""),
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// Run a setup command in `dir` with its output on our stderr (stdout carries only the worktree path).
fn run_logged(dir: &str, argv: &[&str]) -> R<()> {
    let err = std::io::stderr()
        .as_fd()
        .try_clone_to_owned()
        .map_err(|e| e.to_string())?;
    let err2 = err.try_clone().map_err(|e| e.to_string())?;
    let mut c = Command::new(argv[0]);
    c.args(&argv[1..])
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(err))
        .stderr(Stdio::from(err2));
    run_with_timeout(c, INSTALL_TIMEOUT)
}

fn run_with_timeout(mut c: Command, limit: Duration) -> R<()> {
    let mut child = c.spawn().map_err(|e| e.to_string())?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => return Ok(()),
            Ok(Some(st)) => return Err(format!("exited with {st}")),
            Ok(None) if start.elapsed() > limit => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("stopped after {}s", limit.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Copy a file or a whole folder: one APFS clone (shares blocks until either side writes), else `cp -R`.
fn clone_path(src: &str, dst: &str) -> R<()> {
    if clonefile(src, dst).is_ok() {
        return Ok(());
    }
    let out = Command::new("cp")
        .args(["-R", src, dst])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cp: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "cp: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[cfg(target_os = "macos")]
fn clonefile(src: &str, dst: &str) -> R<()> {
    use std::ffi::{CString, c_char, c_int};
    unsafe extern "C" {
        fn clonefile(src: *const c_char, dst: *const c_char, flags: u32) -> c_int;
    }
    const CLONE_NOFOLLOW: u32 = 1;
    let s = CString::new(src).map_err(|e| e.to_string())?;
    let d = CString::new(dst).map_err(|e| e.to_string())?;
    // SAFETY: both pointers are NUL-terminated strings that outlive the call; clonefile only reads them.
    let rc = unsafe { clonefile(s.as_ptr(), d.as_ptr(), CLONE_NOFOLLOW) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

#[cfg(not(target_os = "macos"))]
fn clonefile(_src: &str, _dst: &str) -> R<()> {
    Err("no clonefile on this system".into())
}

/// A per-repository lock folder under the temp dir; a holder that died is cleared by the next waiter.
struct RepoLock(String);

impl RepoLock {
    fn acquire(main: &str) -> R<RepoLock> {
        let base = std::env::temp_dir().join("claude-guard-worktree-locks");
        fs::create_dir_all(&base).map_err(|e| e.to_string())?;
        let path = base
            .join(format!("{:016x}", fnv1a(main)))
            .to_string_lossy()
            .into_owned();
        let start = Instant::now();
        loop {
            if fs::create_dir(&path).is_ok() {
                let _ = fs::write(format!("{path}/pid"), std::process::id().to_string());
                return Ok(RepoLock(path));
            }
            let holder = fs::read_to_string(format!("{path}/pid")).unwrap_or_default();
            let dead = !holder.trim().is_empty() && !pid_alive(holder.trim());
            if dead {
                let _ = fs::remove_dir_all(&path);
                continue;
            }
            if start.elapsed() > LOCK_WAIT {
                return Err(format!("still held after {}s", LOCK_WAIT.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

impl Drop for RepoLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn pid_alive(pid: &str) -> bool {
    pid.chars().all(|c| c.is_ascii_digit())
        && Command::new("kill")
            .args(["-0", pid])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

pub(crate) fn fnv1a(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["bold-oak-a3f2", "agent-a1b2c3", "feature/x", "v1.2_x+y"] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "", "../x", "a/../b", "/abs", "-x", "a//b", "x.lock", "a b", "a\nb", "a/.", "a;b",
        ] {
            assert!(check_name(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn rel_paths() {
        assert!(safe_rel(".husky/_/"));
        assert!(safe_rel("node_modules"));
        for bad in ["", "/etc", "../x", "a/../b", ".", "a//b"] {
            assert!(!safe_rel(bad), "{bad:?}");
        }
    }
}
