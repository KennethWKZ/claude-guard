//! Script files a command runs, read from disk so every rule holds inside them (Rust only, newline pass):
//! `bash|sh|zsh|dash|ksh FILE`, `source FILE`, `. FILE`, `./FILE` or `/path/FILE` as the command (also behind argv
//! wrappers), `cat FILE... | bash`, `bash < FILE`.
//!
//! - A path is read relative to the hook's `cwd`, with `~` and `$HOME` expanded; a relative path that isn't there is
//!   also tried under each folder the command `cd`s or `pushd`es to (`cd sub && bash x.sh`; `read_script_cd`). A
//!   missing file, a directory, or a relative path with no text `cwd` is not read (the command is checked as written).
//! - Third-party folders are never read (`node_modules`, `vendor`, `.venv`, `venv`, `site-packages`, `.git`).
//! - Only scripts Claude could have written are read: inside `cwd` (the project) or a temp folder (`/tmp`,
//!   `$TMPDIR`). Tools and dotfiles elsewhere (`/opt/homebrew/bin/brew`, `~/.zshrc`) are not, so their own internals
//!   don't trip the rules. A `cwd` of the home folder or `/` is too broad to count; then only temp folders do.
//! - Binaries are not scripts: ELF and Mach-O headers, or a NUL byte in the first line (bash's own test). NUL bytes
//!   later in a file are dropped before the check.
//! - Run as the command itself (`./x`), a file counts only with a shell shebang (`#!/bin/bash`,
//!   `#!/usr/bin/env -S zsh -e`) or none (the kernel hands it to sh); `#!/usr/bin/env node` is not a shell script.
//!   Fed to a shell explicitly (`bash x.py`, `cat x | sh`), any text file counts.
//! - Over `MAX_SCRIPT` bytes, the command is blocked (fail closed) rather than checked in part.
//! - A file already being checked (`a.sh` sources `b.sh`, which sources `a.sh`) is not read again.
//!
//! The file can change between this check and the run; the guard checks what is on disk when the command is sent.

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};

pub(super) const MAX_SCRIPT: u64 = 256 * 1024;
const SNIFF: usize = 8 * 1024;
const SHELL_NAMES: &[&str] = &["sh", "bash", "zsh", "dash", "ksh"];

pub(super) enum Script {
    /// The text to check, and the canonical path (for `enter`/`leave`).
    Text(String, PathBuf),
    /// Too big to check: the path as written.
    /// Too big to read whole: the name as given, and the file it resolved to.
    TooBig(String, std::path::PathBuf),
    Skip,
}

thread_local! {
    static OPEN: RefCell<HashSet<PathBuf>> = RefCell::new(HashSet::new());
}

/// Marks `path` as being checked; false if it already is (a cycle).
pub(super) fn enter(path: &Path) -> bool {
    OPEN.with(|o| o.borrow_mut().insert(path.to_path_buf()))
}

/// The text being checked comes from a script on disk, not from the command itself.
pub(super) fn inside() -> bool {
    OPEN.with(|o| !o.borrow().is_empty())
}

pub(super) fn leave(path: &Path) {
    OPEN.with(|o| {
        o.borrow_mut().remove(path);
    });
}

fn is_binary(head: &[u8]) -> bool {
    const MAGICS: &[&[u8]] = &[
        b"\x7fELF",
        b"\xcf\xfa\xed\xfe",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xfe\xed\xfa\xce",
        b"\xca\xfe\xba\xbe",
    ];
    // bash refuses a file with a NUL in its first line ("cannot execute binary file") and runs one with a NUL later,
    // so only a NUL in the first line makes it binary; a later one can't hide the rest from the check.
    let first_line = head.split(|b| *b == b'\n').next().unwrap_or(head);
    MAGICS.iter().any(|m| head.starts_with(m)) || first_line.contains(&0)
}

/// True if the first line names a shell, or there is no shebang.
fn shell_shebang(head: &[u8]) -> bool {
    let Some(rest) = head.strip_prefix(b"#!") else {
        return true;
    };
    let line = String::from_utf8_lossy(rest.split(|b| *b == b'\n').next().unwrap_or(b""));
    let mut words = line.split_whitespace();
    let Some(first) = words.next() else {
        return true;
    };
    let mut prog = first.rsplit('/').next().unwrap_or(first);
    if prog == "env" {
        prog = words.find(|w| !w.starts_with('-')).unwrap_or("");
        prog = prog.rsplit('/').next().unwrap_or(prog);
    }
    SHELL_NAMES.contains(&prog)
}

/// Reads `file` as a script to check. `explicit`: fed to a shell by name or on stdin, so any text file counts;
/// otherwise run as the command, so only a shell script does.
pub(super) fn read_script(file: &str, cwd: Option<&str>, explicit: bool) -> Script {
    let expanded = super::home_path(file);
    let path = if expanded.starts_with('/') {
        PathBuf::from(&expanded)
    } else {
        match cwd {
            Some(c) => Path::new(c).join(&expanded),
            None => return Script::Skip,
        }
    };
    let Ok(meta) = std::fs::metadata(&path) else {
        return Script::Skip;
    };
    if !meta.is_file() {
        return Script::Skip;
    }
    let Ok(mut f) = std::fs::File::open(&path) else {
        return Script::Skip;
    };
    let mut head = vec![0u8; SNIFF];
    let n = f.read(&mut head).unwrap_or(0);
    head.truncate(n);
    if is_binary(&head) || (!explicit && !shell_shebang(&head)) {
        return Script::Skip;
    }
    let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
    if !in_allowed_root(&canon, cwd) || third_party(&canon) {
        return Script::Skip;
    }
    if meta.len() > MAX_SCRIPT {
        return Script::TooBig(file.to_string(), canon);
    }
    let mut rest = Vec::new();
    if f.take(MAX_SCRIPT).read_to_end(&mut rest).is_err() {
        return Script::Skip;
    }
    head.extend(rest);
    let text = String::from_utf8_lossy(&head).replace('\0', "");
    Script::Text(text, canon)
}

/// Third-party code inside a project (installed packages, vendored code), which Claude didn't write.
fn third_party(canon: &Path) -> bool {
    canon.components().any(|c| {
        matches!(
            c.as_os_str().to_str(),
            Some("node_modules" | "vendor" | ".venv" | "venv" | "site-packages" | ".git")
        )
    })
}

/// True if `canon` is inside the project (`cwd`, unless it is the home folder or `/`) or a temp folder.
fn in_allowed_root(canon: &Path, cwd: Option<&str>) -> bool {
    let canon_of = |p: &str| std::fs::canonicalize(p).ok();
    let mut roots: Vec<PathBuf> = [
        "/tmp".to_string(),
        std::env::var("TMPDIR").unwrap_or_default(),
    ]
    .iter()
    .filter(|p| !p.is_empty())
    .filter_map(|p| canon_of(p))
    .collect();
    if let Some(c) = cwd.and_then(canon_of) {
        let home = canon_of(&super::home());
        if c != Path::new("/") && Some(&c) != home.as_ref() {
            roots.push(c);
        }
    }
    roots.iter().any(|r| canon.starts_with(r))
}

/// `cd` or `pushd` to the script's own folder, as scripts spell it: `"${0:A:h}"`, `"${0:h}"`, `"${0%/*}"`,
/// `"$(dirname "$0")"` (also `--`, `${0}` and `${BASH_SOURCE[0]}`), quoted or not.
static OWN_DIR_CD: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    super::re(concat!(
        r#"(?m)(^|[\s;&|({])(cd|pushd)\s+(?:--\s+)?"#,
        r#"(?:"?\$\{0:(?:A:)?h\}"?|"?\$\{0%/\*\}"?"#,
        r#"|"?\$\(\s*dirname\s+(?:--\s+)?"?\$(?:0|\{0\}|\{BASH_SOURCE\[0\]\}|BASH_SOURCE)"?\s*\)"?)"#,
        r#"([\s;&|)]|$)"#,
    ))
});

/// The script's text with its `cd` to its own folder written as that folder (`cd "${0:A:h}"` in `/r/x/run.sh`
/// becomes `cd '/r/x'`), so relative paths after it are read where the script runs them. `canon`: the script's
/// absolute path; a folder holding `'` is left alone. Rust only.
pub(super) fn own_dir_cds(text: &str, canon: &Path) -> String {
    let Some(dir) = canon
        .is_absolute()
        .then(|| canon.parent())
        .flatten()
        .and_then(|d| d.to_str())
        .filter(|d| !d.contains('\''))
    else {
        return text.to_string();
    };
    if !text.contains("$0") && !text.contains("${0") && !text.contains("BASH_SOURCE") {
        return text.to_string();
    }
    OWN_DIR_CD
        .replace_all(text, |c: &regex::Captures| {
            format!("{}{} '{dir}'{}", &c[1], &c[2], &c[3])
        })
        .into_owned()
}

/// The reason to block a script too big to check.
pub(super) fn too_big_reason(file: &str) -> String {
    format!(
        "{file} is a script over {} KiB, too big for the guard to check. Run it yourself with ! after reading it.",
        MAX_SCRIPT / 1024
    )
}

/// A shell, `source`, `.` or eval running text read from a file at run time: `bash -c "$(cat f)"`, `eval "$(< f)"`,
/// `. /dev/stdin <<< "$(cat f)"`, `source <(cat f)`, `bash <(cat f)`.
static BUILT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    super::re(concat!(
        r#"(?:(?:^|[\s;&|({])(?:\S*/)?(?:bash|sh|zsh|dash|ksh)\s+(?:(?:[-+][\w-]*|[a-z]+)\s+)*?-[a-zA-Z]*c[a-zA-Z]*\s+(?:(?:[-+][\w-]*|[a-z]+)\s+)*?"#,
        r#"|(?:^|[\s;&|({])eval\s+"#,
        r#"|(?:^|[\s;&|({])(?:source|\.|(?:\S*/)?(?:bash|sh|zsh|dash|ksh))\s[^;&|\n]*?<<<\s*)"#,
        r#"["']?(?:\$\(\s*(?:cat\s+(?:--\s+)?|<\s*)|`\s*cat\s+)["']?([^\s"'`)|;&<>]+)["']?\s*(?:\)|`)"#,
        r#"|(?:^|[\s;&|({])(?:source|\.|(?:\S*/)?(?:bash|sh|zsh|dash|ksh))\s+(?:(?:[-+]\S*|[a-z]+)\s+)*<\(\s*cat\s+(?:--\s+)?["']?([^\s"'`)|;&<>]+)["']?\s*\)"#,
    ))
});

/// Files whose text a command runs as a script it builds at run time (`bash -c "$(cat f)"`, `source <(cat f)`), to
/// be read like script files. Rust only.
pub(super) fn built_from_files(command: &str) -> Vec<String> {
    if !command.contains("cat") && !command.contains("$(<") && !command.contains("$( <") {
        return Vec::new();
    }
    let mut out: Vec<String> = BUILT
        .captures_iter(command)
        .filter_map(|c| {
            c.get(1)
                .or_else(|| c.get(2))
                .map(|m| m.as_str().to_string())
        })
        .collect();
    out.dedup();
    out
}

#[cfg(test)]
mod own_dir_tests {
    use super::own_dir_cds;
    use std::path::Path;

    #[test]
    fn own_folder_cds_become_the_folder() {
        let p = Path::new("/r/ops/run.sh");
        for cd in [
            "cd \"${0:A:h}\"",
            "cd ${0:h}",
            "cd \"${0%/*}\"",
            "cd \"$(dirname \"$0\")\"",
            "cd -- \"$(dirname -- \"${BASH_SOURCE[0]}\")\"",
            "pushd \"$(dirname \"${0}\")\"",
        ] {
            let out = own_dir_cds(&format!("set -e\n{cd} && ls ../x\n"), p);
            assert!(out.contains(" '/r/ops' && ls ../x"), "{cd}: {out}");
        }
        assert!(own_dir_cds("cd \"$(dirname \"$0\")\" || exit 1", p).starts_with("cd '/r/ops' ||"));
        // Other folders, relative paths and folders with a quote are left alone.
        for t in [
            "cd \"$HOME\"",
            "cd \"$(dirname \"$1\")\"",
            "echo \"${0:A:h}\"",
        ] {
            assert_eq!(own_dir_cds(t, p), t);
        }
        assert_eq!(
            own_dir_cds("cd \"${0:A:h}\"", Path::new("run.sh")),
            "cd \"${0:A:h}\""
        );
        assert_eq!(
            own_dir_cds("cd \"${0:A:h}\"", Path::new("/r/it's/run.sh")),
            "cd \"${0:A:h}\""
        );
    }
}

#[cfg(test)]
mod built_tests {
    use super::*;

    #[test]
    fn files_read_as_scripts() {
        for (c, f) in [
            ("bash -c \"$(cat run.sh)\"", "run.sh"),
            ("sh -lc \"$(< x.sh)\"", "x.sh"),
            ("eval \"$(cat steps.txt)\"", "steps.txt"),
            (". /dev/stdin <<< \"$(cat s.sh)\"", "s.sh"),
            ("source <(cat lib.sh)", "lib.sh"),
            ("bash <(cat a/b.sh)", "a/b.sh"),
            ("bash -c \"`cat x.sh`\"", "x.sh"),
        ] {
            assert_eq!(built_from_files(c), vec![f.to_string()], "{c}");
        }
        for c in [
            "echo \"$(cat notes.txt)\"",
            "git commit -m \"$(cat msg.txt)\"",
            "grep x <<< \"$(cat f)\"",
            "diff <(cat a) <(cat b)",
            "bash run.sh \"$(cat arg.txt)\"",
        ] {
            assert!(built_from_files(c).is_empty(), "{c}");
        }
    }
}
