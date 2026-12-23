//! The files that keep this guard running (Rust only; asks): Claude Code's user settings, which register its hooks,
//! the installed program, and `permit`'s map. Writing, replacing, linking over, deleting or moving one away asks, and
//! so does a mode that stops it being read or run, or moving away a folder that holds one. Reading, copying from and
//! backing up stay allowed. The logs are left out: the guard writes them itself and nothing depends on them.
//!
//! It catches mistakes and plain tricks. A program written to hide what it changes, or one that edits its own
//! settings (`claude plugin install`), isn't seen.

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use super::persist::{How, Target, glob_could_be, operands, opt_value, resolve, target, targets};
use super::{Cwd, home_path, pyfs};

pub(super) const REASON: &str = "changes a file that keeps claude-guard running";

const PROGRAM: &str = ".local/bin/claude-guard";
const FILES: &[&str] = &[
    ".claude/settings.json",
    PROGRAM,
    ".config/claude-guard/environments.toml",
    ".config/claude-guard/environments.local.toml",
    AWAY[0],
    AWAY[1],
    AWAY[2],
];
/// What may run while the person is away, and until when.
const AWAY: [&str; 3] = [
    ".config/claude-guard/away-pushes.toml",
    ".local/state/claude-guard/away.json",
    ".local/state/claude-guard/away.on",
];
const PROJECT_SETTINGS: &str = "a project's Claude Code settings";
pub(super) const AWAY_REASON: &str = "only the user says they are away";

/// `path` below the user's home, lower case: macOS reads `~/.Claude/Settings.json` as the same file.
fn below_home(path: &str) -> Option<String> {
    let path = path
        .strip_prefix("/System/Volumes/Data")
        .unwrap_or(path)
        .to_lowercase();
    super::persist::own_homes().iter().find_map(|h| {
        let h = h.trim_end_matches('/').to_lowercase();
        let rest = path.strip_prefix(&h)?.strip_prefix('/')?;
        (!h.is_empty()).then(|| rest.trim_end_matches('/').to_string())
    })
}

pub(super) fn is_away(file: &str) -> bool {
    AWAY.contains(&file)
}

/// A project's own settings can turn every hook off (`disableAllHooks`), so while the person is away they count too.
fn project_settings(path: &str) -> Option<&'static str> {
    let p = path.to_lowercase();
    ((p.ends_with("/.claude/settings.json") || p.ends_with("/.claude/settings.local.json"))
        && crate::away::on())
    .then_some(PROJECT_SETTINGS)
}

/// `claude-guard away start` in a command: refused like `ok <id>` (docs/adr/0004), under any name for the program.
pub(super) fn away_start(segs: &[(Vec<String>, String)]) -> Option<String> {
    segs.iter()
        .any(|(seg, _)| {
            unwrapped(seg)
                .get(1..3)
                .is_some_and(|a| a[0] == "away" && a[1] == "start")
        })
        .then(|| {
            format!("{AWAY_REASON}. Show them the line to run: `! claude-guard away start LIMIT`.")
        })
}

/// The file `path` names, as it is or once symlinks are followed.
pub(super) fn file(path: &str) -> Option<&'static str> {
    named(path).or_else(|| project_settings(path)).or_else(|| {
        let real = |p: &Path| std::fs::canonicalize(p).ok();
        let p = Path::new(path);
        let followed = real(p).or_else(|| Some(real(p.parent()?)?.join(p.file_name()?)))?;
        named(followed.to_str()?).or_else(|| {
            FILES.iter().copied().find(|f| {
                super::persist::own_homes()
                    .iter()
                    .any(|h| real(&Path::new(h).join(f)).is_some_and(|r| r == followed))
            })
        })
    })
}

fn named(path: &str) -> Option<&'static str> {
    let rel = below_home(path)?;
    FILES.iter().copied().find(|f| {
        rel == *f
            || glob_could_be(
                &format!("/{rel}"),
                &pyfs::dirname(&format!("/{f}")),
                &[pyfs::basename(f)],
            )
    })
}

/// A folder with one of the files in it, at any depth.
pub(super) fn holds_one(path: &str) -> bool {
    below_home(path).is_some_and(|rel| {
        !rel.is_empty() && FILES.iter().any(|f| f.starts_with(&format!("{rel}/")))
    })
}

/// A mode that takes reading (or, for the program and folders, running) away from the owner.
fn shuts(mode: &str, needs_exec: bool) -> bool {
    if mode.chars().all(|c| c.is_ascii_digit()) {
        let owner = mode
            .chars()
            .rev()
            .nth(2)
            .and_then(|c| c.to_digit(8))
            .unwrap_or(0);
        return owner & 4 == 0 || (needs_exec && owner & 1 == 0);
    }
    mode.split(',').any(|clause| {
        let Some(at) = clause.find(['-', '=']) else {
            return false;
        };
        let (who, what) = (&clause[..at], &clause[at + 1..]);
        let owner = who.is_empty() || who.contains(['u', 'a']);
        let gone = |c: char| (clause.as_bytes()[at] == b'-') == what.contains(c);
        owner && (gone('r') || (needs_exec && gone('x')))
    })
}

/// Writes that `persist::targets` doesn't list.
fn more_targets(seg: &[String]) -> Vec<Target> {
    let args = &seg[1..];
    let into = |dir: String| target(&format!("{}/*", dir.trim_end_matches('/')), How::Write);
    match pyfs::basename(&seg[0]) {
        "sponge" => operands(args)
            .into_iter()
            .map(|a| target(a, How::Write))
            .collect(),
        "plutil"
            if args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "-replace" | "-insert" | "-remove" | "-convert" | "-create"
                )
            }) =>
        {
            args.last()
                .map(|a| target(a, How::Write))
                .into_iter()
                .collect()
        }
        "patch" => operands(args)
            .first()
            .map(|a| target(a, How::Write))
            .into_iter()
            .collect(),
        "unzip" => opt_value(args, "-d", "-d").map(into).into_iter().collect(),
        "cp" | "gcp" | "rsync" | "ditto" => match operands(args)[..] {
            [ref from @ .., to]
                if from.iter().any(|s| {
                    s.ends_with("/.") || s.ends_with('/') || seg[0].ends_with("ditto")
                }) =>
            {
                vec![into(to.clone())]
            }
            _ => Vec::new(),
        },
        // `ln -sfn DIR ~/.claude` puts another folder in its place; without -n the link goes inside.
        "ln" | "gln"
            if args.iter().any(|a| {
                a.starts_with('-') && !a.starts_with("--") && a.contains(['n', 'h', 'T'])
            }) =>
        {
            operands(args)
                .last()
                .map(|a| target(a, How::Delete))
                .into_iter()
                .collect()
        }
        _ => Vec::new(),
    }
}

/// Whether `~` names another folder by the time the command writes: every `HOME=` in it is a statement of its own
/// (`export HOME=$(mktemp -d)`), and none is the real home. `HOME=/tmp/x cp a ~/b` still writes the real `~/b`.
fn home_is_elsewhere(command: &str) -> bool {
    static ANY: LazyLock<Regex> = LazyLock::new(|| super::re(r"(?:^|[\s;&|(])HOME="));
    static STATEMENT: LazyLock<Regex> = LazyLock::new(|| {
        super::re(
            r#"(?:^|[;&|\n]\s*)(?:export\s+(?:\w+=\S*\s+)*HOME=("[^"]*"|'[^']*'|\$\([^)]*\)|[^\s;&|]*)|HOME=("[^"]*"|'[^']*'|\$\([^)]*\)|[^\s;&|]*)\s*(?:[;&\n]|$))"#,
        )
    });
    let set: Vec<String> = STATEMENT
        .captures_iter(command)
        .filter_map(|c| {
            c.get(1)
                .or(c.get(2))
                .map(|m| m.as_str().trim_matches(['"', '\'']).to_string())
        })
        .collect();
    let real = |v: &String| {
        let v = home_path(v);
        v.starts_with('~')
            || super::persist::own_homes()
                .iter()
                .any(|h| v.trim_end_matches('/') == h.trim_end_matches('/'))
    };
    !set.is_empty() && set.len() == ANY.find_iter(command).count() && !set.iter().any(real)
}

/// What an interpreter script run from a file does to one of the files, as `persist::code_commands` words it. Its
/// other findings (a script that writes `~/.zshrc`) stay with inline code.
pub(super) fn script_commands(code: &str) -> Vec<String> {
    let mut found = super::persist::code_commands(code);
    found.retain(|c| {
        crate::shlex::split_plain(c)
            .ok()
            .and_then(|words| words.last().map(|p| home_path(p)))
            .is_some_and(|p| file(&p).is_some() || holds_one(&p))
    });
    found
}

/// `$HOME` inside a word too (`/System/Volumes/Data$HOME/.claude`); `home_path` reads it only at the start.
fn with_home(word: &str) -> String {
    match word.find("$HOME").or_else(|| word.find("${HOME}")) {
        Some(at) if at > 0 => {
            let home = super::home();
            word.replace("${HOME}", &home).replace("$HOME", &home)
        }
        _ => word.to_string(),
    }
}

/// This program's own installer: `scripts/install.sh` of a claude-guard checkout, or `cargo install` into
/// `~/.local`. Its script lies outside the session's folder as a rule, so the script reader never opens it.
fn installs(seg: &[String], cwd: &Cwd, cds: &[String]) -> Option<String> {
    let is_checkout = |dir: &str| {
        std::fs::read_to_string(format!("{dir}/Cargo.toml"))
            .is_ok_and(|t| t.lines().any(|l| l.trim() == "name = \"claude-guard\""))
    };
    let (verb, args) = seg.split_first()?;
    let script = match pyfs::basename(verb) {
        "sh" | "bash" | "zsh" | "dash" => {
            let options = args.iter().take_while(|a| a.starts_with('-'));
            if options.clone().any(|o| o == "-n") {
                return None;
            }
            args.get(options.count())?
        }
        "cargo" if args.first().is_some_and(|a| a == "install") => {
            let root = opt_value(args, "--root", "--root")?;
            let into_home = resolve(&root, cwd, cds)
                .iter()
                .any(|r| below_home(r).as_deref() == Some(".local"));
            let ours = args.iter().any(|a| a.contains("claude-guard"))
                || opt_value(args, "--path", "--path")
                    .is_some_and(|p| resolve(&p, cwd, cds).iter().any(|d| is_checkout(d)));
            return (into_home && ours).then(|| "cargo install".into());
        }
        _ => verb,
    };
    resolve(&with_home(script), cwd, cds)
        .iter()
        .filter_map(|p| p.strip_suffix("/scripts/install.sh"))
        .any(is_checkout)
        .then(|| script.clone())
}

fn reason(what: &str) -> String {
    format!(
        "{REASON} ({what}): the settings that turn its hooks on, the program, permit's map, or what may run while you're away. A mistake here switches the guard off for every session. Approve if you meant it."
    )
}

/// The command itself: `nice`, `timeout 9`, `env A=1` and leading assignments dropped.
fn unwrapped(seg: &[String]) -> Vec<String> {
    let mut seg = seg.to_vec();
    loop {
        let set = seg.iter().take_while(|w| super::is_assignment(w)).count();
        seg.drain(..set);
        if seg.is_empty() {
            return seg;
        }
        match super::wrappers::argv_wrapper_inner(&seg) {
            Some(inner) => seg = inner,
            None => return seg,
        }
    }
}

/// The approval reason when `segs`, wrappers (`nice`, `timeout`) kept, change one of the files.
pub(super) fn ask_reason(
    segs: &[(Vec<String>, String)],
    command: &str,
    cwd: &Cwd,
    cds: &[String],
) -> Option<String> {
    let elsewhere = home_is_elsewhere(command);
    segs.iter().find_map(|(seg, _)| {
        let seg = &unwrapped(seg)[..];
        if seg.is_empty() {
            return None;
        }
        if let Some(what) = installs(seg, cwd, cds) {
            return Some(reason(&what));
        }
        targets(seg)
            .into_iter()
            .chain(more_targets(seg))
            .filter(|t| !(elsewhere && super::persist::via_home(&t.word)))
            .find(|t| {
                resolve(&with_home(&t.word), cwd, cds)
                    .iter()
                    .any(|p| match &t.how {
                        How::Write => file(p).is_some(),
                        How::Delete => file(p).is_some() || holds_one(p),
                        How::Mode(m) => match file(p) {
                            Some(f) => shuts(m, f == PROGRAM),
                            None => holds_one(p) && shuts(m, true),
                        },
                    })
            })
            .map(|t| reason(&t.word))
    })
}
