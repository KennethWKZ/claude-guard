//! What a check knows about the command around the code it reads, for interpreter code that takes values from the
//! environment or from files (`os.environ["CMD"]`, `open("cmd.txt").read()`).
//!
//! A frame per check (`push`, popped when the guard drops): the variables the command assigns (`CMD=... python3`,
//! `export CMD=...`, `CMD=...;`), the hook's `cwd`, and files written earlier in the same command (`echo ... >
//! cmd.txt`, `cat > cmd.txt <<EOF`). Nested checks see their outer frames too.
//!
//! The hook can't see the environment the command will really run in, so a variable the command doesn't set is
//! unknown (no value), not a guess.

use regex::Regex;
use std::cell::RefCell;
use std::sync::LazyLock;

#[derive(Default)]
struct Frame {
    /// The command text as checked (heredoc bodies included).
    text: String,
    vars: Vec<(String, String)>,
    cwd: Option<String>,
    written: Vec<(String, String)>,
    /// The command of the frame around it, written another way.
    rewritten: bool,
}

thread_local! {
    static FRAMES: RefCell<Vec<Frame>> = const { RefCell::new(Vec::new()) };
    /// The `HOME=` a command runs what it runs with (`HOME=/tmp/h bash -c ...`), innermost last.
    static HOMES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

/// Pops its home when dropped.
pub(super) struct HomeGuard;

impl Drop for HomeGuard {
    fn drop(&mut self) {
        HOMES.with(|h| {
            h.borrow_mut().pop();
        });
    }
}

/// Check what a command runs with `HOME` set to `home` (`~` and `$HOME` there), until the guard drops.
pub(super) fn push_home(home: String) -> HomeGuard {
    HOMES.with(|h| h.borrow_mut().push(home));
    HomeGuard
}

/// The home the code being checked runs with, if a command around it set one.
pub(super) fn home() -> Option<String> {
    HOMES.with(|h| h.borrow().last().cloned())
}

/// Pops its frame when dropped.
pub(super) struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        FRAMES.with(|f| {
            f.borrow_mut().pop();
        });
    }
}

static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    super::re(
        r#"(?:^|[\s;&|(])(?:export\s+)?([A-Za-z_]\w*)=(?:'([^']*)'|"((?:[^"\\]|\\.)*)"|([^\s;&|)]*))"#,
    )
});

/// A frame for checking `command` (its variable assignments) in `cwd`. `rewritten`: it is the command being checked,
/// written another way.
pub(super) fn push(command: &str, cwd: Option<&str>, rewritten: bool) -> Guard {
    let vars = ASSIGN
        .captures_iter(command)
        .map(|c| {
            let v = c
                .get(2)
                .or_else(|| c.get(3))
                .or_else(|| c.get(4))
                .map(|m| m.as_str())
                .unwrap_or("");
            (c[1].to_string(), v.to_string())
        })
        .collect();
    FRAMES.with(|f| {
        f.borrow_mut().push(Frame {
            text: command.to_string(),
            vars,
            cwd: cwd.map(str::to_string),
            written: Vec::new(),
            rewritten,
        })
    });
    Guard
}

/// The texts of the commands around the check running now, outermost first, its own excluded.
pub(super) fn outer_texts() -> Vec<String> {
    FRAMES.with(|f| {
        let f = f.borrow();
        let n = f.len().saturating_sub(1);
        f[..n].iter().map(|fr| fr.text.clone()).collect()
    })
}

/// `outer_texts` with its own: what stands around a script it runs.
pub(super) fn all_texts() -> Vec<String> {
    FRAMES.with(|f| f.borrow().iter().map(|fr| fr.text.clone()).collect())
}

/// `outer_texts` without the commands that the check's own command, or one around it, is only another way of writing.
pub(super) fn texts_around() -> Vec<String> {
    FRAMES.with(|f| {
        let f = f.borrow();
        let mut out = Vec::new();
        let mut same = true;
        for fr in f.iter().rev() {
            if !same {
                out.push(fr.text.clone());
            }
            same = fr.rewritten;
        }
        out.reverse();
        out
    })
}

/// Whether the command being checked, or one around it, matches.
pub(super) fn any_text(test: impl Fn(&str) -> bool) -> bool {
    FRAMES.with(|f| f.borrow().iter().any(|fr| test(&fr.text)))
}

/// Files the command writes (`echo ... > f`, `cat > f <<EOF`), for later reads in the same command.
pub(super) fn add_written(files: &[(String, String)]) {
    FRAMES.with(|f| {
        if let Some(top) = f.borrow_mut().last_mut() {
            for w in files {
                if !top.written.contains(w) {
                    top.written.push(w.clone());
                }
            }
        }
    });
}

/// A hash of what each variable and written file holds here, as `var` and `written` give them: a script checked clean
/// under one context can read other values under another (`CMD=reboot bash run.sh`), so a cached verdict keys on it.
pub(super) fn fingerprint() -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    let last = |all: &mut dyn Iterator<Item = &(String, String)>| {
        let mut held = std::collections::BTreeMap::new();
        for (name, value) in all {
            held.insert(name.clone(), value.clone());
        }
        held
    };
    FRAMES.with(|f| {
        let f = f.borrow();
        last(&mut f.iter().flat_map(|fr| &fr.vars)).hash(&mut h);
        last(&mut f.iter().flat_map(|fr| &fr.written)).hash(&mut h);
    });
    h.finish()
}

/// The value the command gives environment variable `name`, innermost frame first.
pub(super) fn var(name: &str) -> Option<String> {
    FRAMES.with(|f| {
        f.borrow().iter().rev().find_map(|fr| {
            fr.vars
                .iter()
                .rev()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        })
    })
}

/// The text this command, or one around it, writes to `path` (`echo ... > f` before `bash run.sh`, whose `run.sh`
/// reads `f`), innermost frame and latest write first.
pub(super) fn written(path: &str) -> Option<String> {
    let path = path.trim_start_matches("./");
    FRAMES.with(|f| {
        f.borrow().iter().rev().find_map(|fr| {
            fr.written
                .iter()
                .rev()
                .find(|(p, _)| p.trim_start_matches("./") == path)
                .map(|(_, t)| t.clone())
        })
    })
}

/// The text of file `path`: written earlier in the command, else read from disk under the script rules (project
/// or temp folder, not third-party, at most 256 KiB, text).
pub(super) fn file(path: &str) -> Option<String> {
    if let Some(w) = written(path) {
        return Some(w);
    }
    let cwd = FRAMES.with(|f| f.borrow().iter().rev().find_map(|fr| fr.cwd.clone()));
    match super::scripts::read_script(path, cwd.as_deref(), true) {
        super::scripts::Script::Text(t, _) => Some(t),
        _ => None,
    }
}
