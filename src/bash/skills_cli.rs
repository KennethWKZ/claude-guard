//! The skills CLI (`npx skills`, also `add-skill`): a skill comes only from GitHub, at a fixed commit or version tag.
//! Reasoning: docs/adr/0008-skills-cli-only-at-a-fixed-commit.md. Fails closed: a source it can't read is blocked.
//!
//! `check` hands over one simple command at a time, with `npx`, `pnpm dlx`, `timeout`, `bash -c` and the like already
//! taken off, so only the CLI's own words are read here.

use std::sync::LazyLock;

use regex::Regex;

use super::{is_redirect_op, is_redirect_word};
use crate::pyfs;

pub(super) const REASON: &str = "skills CLI: ";

const ADVICE: &str = "Use the full address of a commit someone has read: `npx -y skills add https://github.com/OWNER/REPO/tree/<40-character commit> -s NAME`.";

/// A full commit, or a version tag with at least one dot (`v1.2`, `gh-axi-v0.1.55`): projects move `v1`. The version may
/// come from the command (`…-v$(jq -r .version …)`).
static FIXED_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[0-9a-fA-F]{40}|(?:[A-Za-z0-9_.-]+-)?v?[0-9]+(?:\.[0-9]+)+(?:[-+][0-9A-Za-z.+-]+)?|(?:[A-Za-z0-9_.-]+-)?v(?:\$|`|__substitution__).*)$")
        .expect("INFALLIBLE: a constant pattern")
});

/// Whether a program word starts the skills CLI: `skills`, `skills@1.10.1`, `add-skill`, a path to it, or its GitHub
/// repository. A scoped package (`@acme/skills`) is another tool.
fn is_cli(word: &str) -> bool {
    if word.starts_with('@') {
        return false;
    }
    let name = pyfs::basename(word);
    let name = name.split_once(['@', '#']).map_or(name, |(n, _)| n);
    matches!(name, "skills" | "add-skill")
}

/// Why a source isn't allowed, or None for a fixed GitHub commit or tag, or a folder on this Mac. Only the
/// `github.com/OWNER/REPO/tree/REF` address counts as fixed: the CLI installs `main` for `owner/repo@COMMIT#main` and
/// reads `owner/repo/tree/COMMIT` as a folder on the default branch, and the guard's words lose what follows a `#`.
fn source_problem(source: &str) -> Option<&'static str> {
    const LOCAL: &[&str] = &[
        "./", "../", "/", "~/", "$HOME/", "${HOME}/", "$PWD/", "${PWD}/",
    ];
    if matches!(source, "." | "..") || LOCAL.iter().any(|p| source.starts_with(p)) {
        return None;
    }
    if source.starts_with(['$', '`']) || source.starts_with("__substitution__") {
        return Some("is only known when the command runs");
    }
    let path = ["https://github.com/", "github.com/", "git@github.com:"]
        .iter()
        .find_map(|prefix| {
            let head = source.get(..prefix.len())?;
            head.eq_ignore_ascii_case(prefix)
                .then(|| &source[prefix.len()..])
        });
    let Some(path) = path else {
        let owner = source.split('/').next().unwrap_or("");
        return Some(
            if owner.contains(['.', ':', '@']) && !owner.starts_with("github:") {
                "isn't a github.com address"
            } else {
                "has no fixed commit"
            },
        );
    };
    let parts: Vec<&str> = path.split('/').collect();
    match parts[..] {
        [_, _, "tree", tree_ref, ..] if FIXED_REF.is_match(tree_ref) => None,
        [_, _, "tree", tree_ref, ..] if tree_ref.starts_with('$') => {
            Some("takes its commit from a variable: write the commit out")
        }
        _ => Some("has no full commit or version tag, so it can change after anyone has read it"),
    }
}

/// The reason to block one simple command, if it runs the skills CLI in a way that takes a skill nobody has fixed.
/// `lines`: the newline pass, the only one that keeps `add \` and an address on the next line in one command, so only
/// it can tell that no source is named.
pub(super) fn reason(seg: &[String], lines: bool) -> Option<String> {
    let (program, args) = seg.split_first()?;
    if !is_cli(program) {
        return None;
    }
    let blocked = |what: &str| Some(format!("{REASON}{what} {ADVICE}"));
    let command = args.first().map_or("", String::as_str);
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return None;
    }
    let sources = match command {
        "add" | "a" | "use" | "install" | "i" => &args[1..],
        "experimental_install" => &[],
        "update" | "upgrade" => {
            return blocked("`skills update` installs whatever each source holds today, unread.");
        }
        "find" | "search" | "f" | "s" => {
            return blocked(
                "`skills find` offers skills from skills.sh, where fake copies of known skills spread.",
            );
        }
        // `add-skill owner/repo`: the older name also takes the source on its own.
        word if word.contains('/') && pyfs::basename(program).starts_with("add-skill") => args,
        _ => return None,
    };
    if let Some(name) = sources
        .iter()
        .find(|a| a.to_ascii_lowercase().contains("security-audit"))
    {
        return Some(format!(
            "{REASON}`{name}` is blocked: malware spread as security-audit skills, and no copy is approved."
        ));
    }
    let mut named = false;
    for (i, word) in sources.iter().enumerate() {
        let after = |f: fn(&str) -> bool| i > 0 && f(&sources[i - 1]);
        if is_redirect_op(word)
            || is_redirect_word(word)
            || after(is_redirect_op)
            || after(|w| w == "--metadata")
        {
            continue;
        }
        // Skill and agent names have none of these characters; every other word is read as a source, wherever it stands.
        if word.starts_with('-') || !word.contains(['/', ':', '.', '$', '`', '#']) {
            continue;
        }
        named = true;
        // The first pass keeps the line break of `add \` in front of an address that starts the next line.
        let word = word.trim_start_matches('\n');
        if let Some(problem) = source_problem(word) {
            return blocked(&format!("`{word}` {problem}."));
        }
    }
    if named || !lines {
        return None;
    }
    blocked(&format!(
        "`skills {command}` names no source here, so it takes one from its input or from skills-lock.json."
    ))
}
