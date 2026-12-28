//! Where `cd` leaves the shell. It follows `..` by name: after `cd LINK/..` it stands in the folder that holds LINK, not
//! in the parent of what LINK points at, which is what resolving the whole path gives. docs/adr/0016.

use crate::pyfs;
use std::path::PathBuf;

/// `dir` from `base` (absolute), as `cd` reads it.
pub fn by_name(base: &str, dir: &str) -> String {
    let joined = joined(base, dir);
    if goes_up(&joined) {
        pyfs::normpath(&joined)
    } else {
        joined
    }
}

fn joined(base: &str, dir: &str) -> String {
    if dir.starts_with('/') {
        dir.to_string()
    } else {
        format!("{}/{dir}", base.trim_end_matches('/'))
    }
}

fn goes_up(path: &str) -> bool {
    path.split('/').any(|c| c == "..")
}

/// The names the shell may have for the folder a command starts in: the hook's `cwd`, and `$PWD` when that is another
/// name for it (Claude started in a linked folder).
pub fn start(cwd: &str) -> Vec<String> {
    let mut names = vec![cwd.to_string()];
    if let Ok(pwd) = std::env::var("PWD")
        && pwd != cwd
        && pwd.starts_with('/')
        && std::fs::canonicalize(&pwd).is_ok_and(|p| Some(p) == std::fs::canonicalize(cwd).ok())
    {
        names.push(pwd);
    }
    names
}

/// Every folder `cd DIR` may lead to from `base`, for rules that must not miss one: by name, and through the links for
/// a shell told to follow them (`cd -P`, `set -P`, `setopt chase_links`).
pub fn all(base: &str, dir: &str) -> Vec<String> {
    let named = by_name(base, dir);
    let joined = joined(base, dir);
    let linked = goes_up(&joined)
        .then(|| pyfs::realpath(&joined).ok())
        .flatten()
        .filter(|l| pyfs::realpath(&named).is_ok_and(|n| n != *l));
    std::iter::once(named).chain(linked).collect()
}

/// Whether `set` with these arguments makes `cd` follow links (`set -P`, `set -eP`, `set -o physical`).
pub fn follows_links<'a>(mut args: impl Iterator<Item = &'a str>) -> bool {
    args.any(|a| {
        let option = a.to_ascii_lowercase().replace('_', "");
        matches!(option.as_str(), "physical" | "chaselinks" | "chasedots")
            || a.starts_with('-') && !a.starts_with("--") && a.contains(['P', 'w'])
    })
}

/// The folder a command has moved to, for rules that approve: one folder, or none when that isn't certain.
#[derive(Clone)]
pub struct Here(Vec<String>);

impl Here {
    pub fn start(cwd: &str) -> Option<Here> {
        std::fs::canonicalize(cwd).ok().map(|_| Here(start(cwd)))
    }

    /// The folder a program starts its own shell in: `dir`, by this shell's name for it or its real one.
    pub fn in_program(&self, dir: &std::path::Path) -> Here {
        let same = self.real().is_ok_and(|r| r == dir);
        let mut names = if same { self.0.clone() } else { Vec::new() };
        names.push(dir.to_string_lossy().into_owned());
        names.dedup();
        Here(names)
    }

    pub fn cd(&self, dir: &str) -> Result<Here, String> {
        if dir.is_empty() {
            return Err("an empty folder name".into());
        }
        let next = Here(self.0.iter().map(|n| by_name(n, dir)).collect());
        if next.0.iter().all(|n| std::path::Path::new(n).is_dir()) {
            next.real().map(|_| next)
        } else {
            Err(format!("{dir} isn't a folder that exists"))
        }
    }

    /// The folder itself, links followed.
    pub fn real(&self) -> Result<PathBuf, String> {
        let mut found = self.0.iter().map(std::fs::canonicalize);
        let first = found
            .next()
            .and_then(Result::ok)
            .ok_or("a folder that doesn't exist")?;
        if found.all(|f| f.is_ok_and(|f| f == first)) {
            Ok(first)
        } else {
            Err(
                "a cd whose folder depends on the link this session started in; use the full path"
                    .into(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dots_drop_the_name_before_them() {
        for (base, dir, to) in [
            ("/a/b", "c", "/a/b/c"),
            ("/a/b/", "c/", "/a/b/c/"),
            ("/a/b", "..", "/a"),
            ("/a/b", "link/..", "/a/b"),
            ("/a/b", "link/../c", "/a/b/c"),
            ("/a/b", "/x/link/..", "/x"),
            ("/a/b", "../../../..", "/"),
            ("/a/b", "./c", "/a/b/./c"),
            ("/a/b", "c..d", "/a/b/c..d"),
        ] {
            assert_eq!(by_name(base, dir), to, "{dir} from {base}");
        }
    }
}
