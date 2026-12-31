//! Dependency installs and clones in a temp folder outside the ones the person listed in `[temp_deps]`: noted while the
//! command is read, and logged or blocked once the setting is known (`permit::temp_deps`). docs/adr/0028.

use super::{KEYWORDS, SEPARATORS, git_rules, home_path, is_assignment, shellvals, wrappers};
use crate::{pyfs, shell_cd};
use std::cell::RefCell;

pub const REASON: &str = "dependencies in a temp folder that isn't in your [temp_deps] list";

/// What the command puts in a temp folder, and the folder (absolute, links followed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub what: String,
    pub folder: String,
}

thread_local! {
    static FOUND: RefCell<Vec<Found>> = const { RefCell::new(Vec::new()) };
}

pub fn reset() {
    FOUND.with(|f| f.borrow_mut().clear());
}

pub fn found() -> Vec<Found> {
    FOUND.with(|f| f.borrow().clone())
}

struct Tool {
    names: &'static [&'static str],
    installs: &'static [&'static str],
    folder: &'static [&'static str],
    /// Other options that take a value, so the value isn't read as the subcommand.
    valued: &'static [&'static str],
    /// With one of these it writes no dependency folder in the project.
    skips: &'static [&'static str],
    locks: &'static [&'static str],
    manifest: &'static str,
}

const TOOLS: &[Tool] = &[
    Tool {
        names: &["npm"],
        installs: &["install", "i", "in", "add", "ci", "clean-install"],
        folder: &["-C", "--prefix"],
        valued: &[
            "--registry",
            "--cache",
            "--userconfig",
            "--loglevel",
            "-w",
            "--workspace",
        ],
        skips: &["-g", "--global", "--package-lock-only", "--dry-run"],
        locks: &["package-lock.json", "npm-shrinkwrap.json"],
        manifest: "package.json",
    },
    Tool {
        names: &["pnpm"],
        installs: &["install", "i", "add", "ci"],
        folder: &["-C", "--dir"],
        valued: &[
            "--filter",
            "-F",
            "--reporter",
            "--loglevel",
            "--store-dir",
            "--registry",
        ],
        skips: &["-g", "--global", "--lockfile-only"],
        locks: &["pnpm-lock.yaml", "pnpm-workspace.yaml"],
        manifest: "package.json",
    },
    Tool {
        names: &["yarn", "bun"],
        installs: &["install", "i", "add"],
        folder: &["--cwd"],
        valued: &["--registry", "--cache-folder"],
        skips: &["-g", "--global", "--dry-run", "--lockfile-only"],
        locks: &["yarn.lock", "bun.lock", "bun.lockb"],
        manifest: "package.json",
    },
    Tool {
        names: &["composer"],
        installs: &["install", "i", "update", "u", "require"],
        folder: &["-d", "--working-dir"],
        valued: &[],
        skips: &["--dry-run", "--no-install"],
        locks: &["composer.lock"],
        manifest: "composer.json",
    },
    Tool {
        names: &["uv"],
        installs: &["sync", "add"],
        folder: &["--directory", "--project"],
        valued: &["--cache-dir", "--config-file", "--color"],
        skips: &["--dry-run", "--no-sync"],
        locks: &["uv.lock"],
        manifest: "pyproject.toml",
    },
    Tool {
        names: &["cargo"],
        installs: &[
            "build", "b", "check", "c", "test", "t", "run", "r", "clippy", "bench", "nextest",
        ],
        folder: &["-C", "--manifest-path"],
        valued: &["--config", "--color", "-Z"],
        skips: &["--target-dir"],
        locks: &["Cargo.lock"],
        manifest: "Cargo.toml",
    },
];

/// `yarn` alone installs, except with one of these.
const YARN_INFO: &[&str] = &["-v", "--version", "-h", "--help"];

/// The value of `args[i]` when it is one of `names` (`--dir X`, `--dir=X`), and how many words it takes.
fn value<'a>(args: &'a [String], i: usize, names: &[&str]) -> Option<(&'a str, usize)> {
    let w = args[i].as_str();
    if names.contains(&w) {
        return Some((args.get(i + 1)?, 2));
    }
    let (name, v) = w.split_once('=')?;
    names.contains(&name).then_some((v, 1))
}

/// The tool, its install subcommand and the folder option of a simple command that installs dependencies.
fn install(seg: &[String]) -> Option<(&'static Tool, String, Option<String>)> {
    let name = pyfs::basename(seg.first()?);
    let tool = TOOLS.iter().find(|t| t.names.contains(&name))?;
    let args = &seg[1..];
    let (mut sub, mut folder) = (None, None);
    let mut i = 0;
    while i < args.len() && args[i] != "--" {
        let w = args[i].as_str();
        if let Some((v, n)) = value(args, i, tool.folder) {
            folder = Some(v.to_string());
            i += n;
        } else if tool.skips.contains(&w.split('=').next().unwrap_or(w)) {
            return None;
        } else if tool.valued.contains(&w) {
            i += 2;
        } else {
            if sub.is_none() && !w.starts_with(['-', '+']) {
                sub = Some(w);
            }
            i += 1;
        }
    }
    let what = match sub {
        Some(s) if tool.installs.contains(&s) => format!("{name} {s}"),
        None if name == "yarn" && !args.iter().any(|a| YARN_INFO.contains(&a.as_str())) => {
            name.into()
        }
        _ => return None,
    };
    Some((tool, what, folder))
}

/// The virtual environment `python -m venv DIR` or `uv venv [DIR]` makes.
fn venv(seg: &[String]) -> Option<String> {
    let name = pyfs::basename(seg.first()?);
    let words: Vec<&str> = seg[1..].iter().map(String::as_str).collect();
    let args = match words.as_slice() {
        ["-m", "venv", args @ ..] if name.starts_with("python") => args,
        ["venv", args @ ..] if name == "uv" => args,
        _ => return None,
    };
    let mut i = 0;
    while let Some(w) = args.get(i) {
        if matches!(*w, "--python" | "-p" | "--prompt") {
            i += 2;
        } else if w.starts_with('-') {
            i += 1;
        } else {
            return Some(w.to_string());
        }
    }
    (name == "uv").then(|| ".venv".to_string())
}

/// The folder the tool writes in: the nearest one at or above `dir` with its lock file, else with its manifest, else
/// `dir` (a workspace installs at its root).
fn project_root(tool: &Tool, dir: &str) -> String {
    let above = |files: &[&str]| {
        std::path::Path::new(dir)
            .ancestors()
            .find(|d| files.iter().any(|f| d.join(f).is_file()))
            .map(|d| d.to_string_lossy().into_owned())
    };
    above(tool.locks)
        .or_else(|| above(&[tool.manifest]))
        .unwrap_or_else(|| dir.to_string())
}

/// Note what a command (its tokens) installs or clones in a temp folder. One folder is followed, unlike the rules that
/// must not miss one: a `cd` is taken to work, a subshell's ends with it, and after one that can't be read nothing is
/// noted.
pub(super) fn note(tokens: &[String], cwd: Option<&str>, vals: &mut shellvals::Values) {
    let mut here = cwd.map(str::to_string);
    let mut outer = Vec::new();
    let mut words: Vec<String> = Vec::new();
    for t in tokens.iter().chain(std::iter::once(&";".to_string())) {
        if t != "\n" && !SEPARATORS.contains(&t.as_str()) {
            words.push(t.clone());
            continue;
        }
        let from = words
            .iter()
            .position(|w| !KEYWORDS.contains(&w.as_str()))
            .unwrap_or(words.len());
        let mut seg = words.split_off(from);
        words.clear();
        drop_redirections(&mut seg);
        match seg.first().map(String::as_str) {
            Some("cd" | "chdir" | "pushd") => {
                here = match seg[1..].iter().find(|a| !a.starts_with('-') || *a == "-") {
                    None => Some(home_path("~")),
                    Some(d) if d == "-" => None,
                    Some(d) => here.and_then(|h| place(&h, d, vals)),
                };
            }
            Some("popd") => here = None,
            Some(_) => {
                if let Some(h) = &here {
                    simple(seg, h, vals);
                }
            }
            None => {}
        }
        match t.as_str() {
            "(" => outer.push(here.clone()),
            ")" => here = outer.pop().unwrap_or(here),
            _ => {}
        }
    }
}

/// `git clone URL 2>&1`: the `2` isn't a folder.
fn drop_redirections(seg: &mut Vec<String>) {
    if let Some(at) = seg.iter().position(|w| w.starts_with(['>', '<'])) {
        let fd = at > 0 && seg[at - 1].chars().all(|c| c.is_ascii_digit());
        seg.truncate(at - usize::from(fd));
    }
}

/// `path` as a command run in `base` means it; None when it can't be read.
fn place(base: &str, path: &str, vals: &mut shellvals::Values) -> Option<String> {
    let path = match path.contains('$') {
        true => vals.path(path)?,
        false => path.to_string(),
    };
    let path = home_path(&path);
    (!path.contains(['$', '`', '*', '?']) && !path.starts_with("__substitution__"))
        .then(|| shell_cd::by_name(base, &path))
}

fn simple(mut seg: Vec<String>, dir: &str, vals: &mut shellvals::Values) {
    loop {
        let assigned = seg.iter().take_while(|w| is_assignment(w)).count();
        if seg[..assigned]
            .iter()
            .any(|w| w.starts_with("CARGO_TARGET_DIR="))
        {
            return;
        }
        seg.drain(..assigned);
        if seg.is_empty() {
            return;
        }
        match wrappers::argv_wrapper_inner(&seg) {
            Some(inner) => seg = inner,
            None => break,
        }
    }
    let mut at = |base: &str, path: &str| pyfs::realpath(&place(base, path, vals)?).ok();
    let parent = |p: String| pyfs::dirname(&p).to_string();
    let hit = if let Some(made) = venv(&seg) {
        at(dir, &made).map(|d| ("venv".to_string(), parent(d)))
    } else if let Some((tool, what, folder)) = install(&seg) {
        at(dir, folder.as_deref().unwrap_or("."))
            .map(|d| match d.ends_with("/Cargo.toml") {
                true => parent(d),
                false => d,
            })
            .map(|d| (what, project_root(tool, &d)))
    } else if let Some((base, dest)) = git_rules::clone_dest(&seg, dir) {
        at(&base, &dest).map(|d| ("git clone".to_string(), d))
    } else {
        None
    };
    if let Some((what, folder)) = hit.filter(|(_, d)| git_rules::is_temp(d)) {
        FOUND.with(|f| f.borrow_mut().push(Found { what, folder }));
    }
}
