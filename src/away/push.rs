//! Pushes the person named when they left. One runs only when the whole command is plain pushes and reads, the
//! repository and branch were named and are on the safe list, and the push does nothing more than move that branch
//! forward: no tag, force, delete or change to a pipeline file.

use crate::permit::command::{
    INERT, Op, R, git_program, real_dir, segments, slug, text_checks, unwrap_words,
};
use crate::permit::map::{self, Value};
use std::path::{Path, PathBuf};

const QUIET_FLAGS: &[&str] = &[
    "-q",
    "--quiet",
    "-v",
    "--verbose",
    "-u",
    "--set-upstream",
    "--porcelain",
    "--progress",
    NO_TAGS,
];
const NO_TAGS: &str = "--no-follow-tags";
const HOSTS: &[&str] = &["github.com", "bitbucket.org", "ssh.bitbucket.org"];

struct Safe {
    hosts: Vec<String>,
    pushes: Vec<(String, String)>,
    /// The entries marked `default = true`: what a start without `--push` allows.
    usual: Vec<(String, String)>,
}

fn safe_path() -> String {
    format!("{}/.config/claude-guard/away-pushes.toml", crate::home())
}

/// The safe list, read whole: any error refuses every push.
fn safe_list(text: &str) -> R<Safe> {
    let doc = map::parse(text)?;
    let strings = |v: &Value, what: &str| -> R<Vec<String>> {
        match v {
            Value::Arr(items) => items
                .iter()
                .map(|i| match i {
                    Value::Str(s) => Ok(s.clone()),
                    _ => Err(format!("{what} must be a list of strings")),
                })
                .collect(),
            _ => Err(format!("{what} must be a list of strings")),
        }
    };
    let mut safe = Safe {
        hosts: HOSTS.iter().map(|h| h.to_string()).collect(),
        pushes: Vec::new(),
        usual: Vec::new(),
    };
    let mut schema = false;
    for (k, v) in &doc.root {
        match (k.as_str(), v) {
            ("schema", Value::Int(1)) => schema = true,
            ("hosts", v) => safe.hosts = strings(v, "hosts")?,
            _ => return Err(format!("{k} isn't a key it reads, or has a wrong value")),
        }
    }
    if !schema {
        return Err("schema = 1 is missing".into());
    }
    if let Some((name, _)) = doc.tables.first() {
        return Err(format!("unknown table [{name}]"));
    }
    for (name, tables) in &doc.arrays {
        if name != "push" {
            return Err(format!("unknown table [[{name}]]"));
        }
        for t in tables {
            let (mut repo, mut branches, mut usual) = (None, Vec::new(), false);
            for (k, v) in t {
                match (k.as_str(), v) {
                    ("repo", Value::Str(s)) => repo = Some(s.clone()),
                    ("branches", v) => branches = strings(v, "branches")?,
                    ("default", Value::Bool(b)) => usual = *b,
                    _ => {
                        return Err(format!(
                            "push.{k} isn't a key it reads, or has a wrong value"
                        ));
                    }
                }
            }
            let repo = repo.ok_or("a [[push]] without a repo")?;
            if branches.is_empty() {
                return Err(format!("{repo} has no branches"));
            }
            let pairs = branches.into_iter().map(|b| (repo.clone(), b));
            if usual {
                safe.usual.extend(pairs.clone());
            }
            safe.pushes.extend(pairs);
        }
    }
    Ok(safe)
}

fn read_safe_list() -> R<Safe> {
    let path = safe_path();
    let text =
        std::fs::read_to_string(&path).map_err(|_| format!("there is no safe list at {path}"))?;
    safe_list(&text).map_err(|e| format!("{path}: {e}"))
}

/// In a lease: any branch under `away/`. Work made while the person is away goes there, for them to keep or drop.
pub const OWN_BRANCHES: &str = "away/*";

fn is_own_branch(branch: &str) -> bool {
    branch.strip_prefix("away/").is_some_and(|b| !b.is_empty())
}

/// The `away/` branches of each repository on the safe list.
fn own_branches(safe: &Safe) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for (repo, _) in &safe.pushes {
        let pair = (repo.clone(), OWN_BRANCHES.to_string());
        if !out.contains(&pair) {
            out.push(pair);
        }
    }
    out
}

/// What `away start` was told about pushes.
#[derive(Debug, PartialEq, Eq)]
pub enum Asked {
    Usual,
    Named(Vec<(String, String)>),
    None,
}

/// The pushes that may run: the safe list's usual ones, or the named ones when it has every one of them; and with
/// either, `away/` branches in every repository on it.
pub fn chosen(asked: Asked) -> R<Vec<(String, String)>> {
    match asked {
        Asked::None => Ok(vec![]),
        Asked::Usual if !Path::new(&safe_path()).exists() => Ok(vec![]),
        Asked::Usual => {
            let safe =
                read_safe_list().map_err(|e| format!("{e}. Fix it, or start with --no-push"))?;
            Ok([safe.usual.clone(), own_branches(&safe)].concat())
        }
        Asked::Named(pushes) => {
            let safe = read_safe_list()?;
            match pushes.iter().find(|p| !safe.pushes.contains(p)) {
                Some((repo, branch)) => Err(format!(
                    "{repo}:{branch} isn't on your safe list ({}), so a push there would wait",
                    safe_path()
                )),
                None => Ok([pushes, own_branches(&safe)].concat()),
            }
        }
    }
}

/// Files that decide what a push starts.
pub(crate) fn is_pipeline_file(path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    let name = p.rsplit('/').next().unwrap_or(&p);
    let folder = |d: &str| p.starts_with(&format!("{d}/")) || p.contains(&format!("/{d}/"));
    folder(".github")
        || folder(".circleci")
        || folder(".husky")
        || matches!(
            name,
            "bitbucket-pipelines.yml"
                | ".gitlab-ci.yml"
                | "azure-pipelines.yml"
                | "jenkinsfile"
                | "vercel.json"
                | "netlify.toml"
                | ".gitmodules"
        )
        || (name.starts_with("codemagic") && (name.ends_with(".yaml") || name.ends_with(".yml")))
}

/// git as the push itself will run it: the same environment and config.
fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = std::process::Command::new(git_program()?)
        .arg("-C")
        .arg(dir)
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).ok())?
}

fn host(url: &str) -> Option<&str> {
    let rest = match url.split_once("://") {
        Some((_, r)) => r.split('/').next()?,
        None => url.split_once(':')?.0,
    };
    let rest = rest.rsplit('@').next()?;
    Some(rest.split(':').next().unwrap_or(rest))
}

/// `git push` in `dir` with `args` after `push`: the repository and branch it moves, or why it isn't a plain push.
fn plain_push(dir: &Path, args: &[String], hosts: &[String]) -> R<(String, String)> {
    let mut words = Vec::new();
    for a in args {
        if a.starts_with('-') {
            if !QUIET_FLAGS.contains(&a.as_str()) {
                return Err(format!("git push {a}"));
            }
        } else {
            words.push(a.as_str());
        }
    }
    let [remote, refspec] = words[..] else {
        return Err("name the remote and one branch: git push origin BRANCH".into());
    };
    let name_ok = |s: &str| {
        !s.is_empty()
            && !s.contains("..")
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
    };
    if !name_ok(remote) || remote.contains('/') {
        return Err("the remote isn't a plain name".into());
    }
    let (from, to) = refspec.split_once(':').unwrap_or((refspec, refspec));
    let to = to.strip_prefix("refs/heads/").unwrap_or(to);
    if !name_ok(from) || !name_ok(to) || to.starts_with("refs/") || from.starts_with("refs/tags/") {
        return Err(format!("{refspec} isn't a plain branch push"));
    }
    let branch = if to == "HEAD" {
        git(dir, &["symbolic-ref", "--short", "HEAD"])
            .ok_or("HEAD isn't on a branch")?
            .trim()
            .to_string()
    } else {
        to.to_string()
    };
    let urls =
        git(dir, &["remote", "get-url", "--push", "--all", remote]).ok_or("no such remote")?;
    let mut urls = urls.lines();
    let (Some(url), None) = (urls.next(), urls.next()) else {
        return Err("the remote pushes to more than one place".into());
    };
    if !host(url).is_some_and(|h| hosts.iter().any(|x| x == h)) {
        return Err("the remote's host isn't on the safe list".into());
    }
    let repo = slug(url).ok_or("the remote isn't owner/repo")?;
    let tags_follow = git(dir, &["config", "--type=bool", "--get", "push.followTags"])
        .is_some_and(|v| v.trim() != "false");
    if tags_follow && !args.iter().any(|a| a == NO_TAGS) {
        return Err(format!(
            "git's push.followTags would send tags too; send it as: git push {NO_TAGS} {remote} {refspec}"
        ));
    }
    for (key, fine) in [
        (&format!("remote.{remote}.mirror"), &["false"][..]),
        (&"push.recurseSubmodules".into(), &["no", "check", "false"]),
        (&"submodule.recurse".into(), &["false"]),
        (&"push.pushOption".into(), &[]),
    ] {
        if let Some(v) = git(dir, &["config", "--get", key]) {
            if !fine.contains(&v.trim()) {
                return Err(format!("git's {key} makes it push more than the branch"));
            }
        }
    }
    let exists = |r: &str| git(dir, &["show-ref", "--verify", "-q", r]).is_some();
    if from.starts_with("tags/")
        || exists(&format!("refs/tags/{from}")) && !exists(&format!("refs/heads/{from}"))
    {
        return Err(format!("{from} is a tag"));
    }
    let known = format!("refs/remotes/{remote}/{branch}");
    // A branch the remote doesn't have yet adds what none of the remote's branches has.
    let new = is_own_branch(&branch) && !exists(&known);
    let (base, others) = if new {
        (from.to_string(), format!("--remotes={remote}"))
    } else {
        (format!("{known}..{from}"), String::new())
    };
    if !new && git(dir, &["merge-base", "--is-ancestor", &known, from]).is_none() {
        return Err(format!(
            "it doesn't just move {remote}/{branch} forward from where it was last fetched"
        ));
    }
    let mut log = vec!["log", "--format=", "--name-only", "-m", "-z", &base];
    if new {
        log.extend(["--not", &others]);
    }
    log.push("--");
    let changed = git(dir, &log).ok_or("what it adds can't be read")?;
    if let Some(f) = changed
        .split(['\0', '\n'])
        .find(|f| !f.is_empty() && is_pipeline_file(f))
    {
        return Err(format!("it changes {f}, which decides what a push starts"));
    }
    Ok((repo, branch))
}

/// The push `command` makes when it is one of `named`, still on the safe list, with only reads around it.
pub fn covered(named: &[(String, String)], command: &str, cwd: &str) -> R<String> {
    let safe = read_safe_list()?;
    text_checks(command)?;
    let mut dir: PathBuf =
        std::fs::canonicalize(cwd).map_err(|_| "the session's folder doesn't exist")?;
    let mut pushed = Vec::new();
    for seg in segments(command, false)? {
        let words = unwrap_words(&seg.words)?;
        let (name, args) = words.split_first().ok_or("an empty command")?;
        if seg.before == Op::Pipe {
            if !matches!(name.as_str(), "tail" | "head" | "grep" | "wc") {
                return Err(format!("{name} reads the push's output"));
            }
            continue;
        }
        match name.as_str() {
            "cd" => match args {
                [to] if seg.after == Op::And && !to.starts_with('-') => dir = real_dir(&dir, to)?,
                _ => return Err("a cd that can't be followed".into()),
            },
            n if INERT.contains(&n) => {}
            "git" => {
                let (mut at, mut args) = (dir.clone(), args);
                while let [flag, to, rest @ ..] = args
                    && flag == "-C"
                {
                    at = real_dir(&at, to)?;
                    args = rest;
                }
                match args.split_first() {
                    Some((verb, rest)) if verb == "push" => {
                        pushed.push(plain_push(&at, rest, &safe.hosts)?)
                    }
                    Some((verb, rest))
                        if matches!(verb.as_str(), "status" | "log" | "rev-parse")
                            && !rest.iter().any(|a| a.starts_with("--output")) => {}
                    _ => return Err("another git command beside the push".into()),
                }
            }
            n => return Err(format!("{n} beside the push")),
        }
    }
    if pushed.is_empty() {
        return Err("it isn't a push".into());
    }
    for p in &pushed {
        let own = (p.0.clone(), OWN_BRANCHES.to_string());
        if is_own_branch(&p.1) && named.contains(&own) {
            if !safe.pushes.iter().any(|(repo, _)| *repo == p.0) {
                return Err(format!("{} is no longer on the safe list", p.0));
            }
            continue;
        }
        if !named.contains(p) {
            return Err(format!("{}:{} wasn't named", p.0, p.1));
        }
        if !safe.pushes.contains(p) {
            return Err(format!("{}:{} is no longer on the safe list", p.0, p.1));
        }
    }
    Ok(pushed
        .iter()
        .map(|(r, b)| format!("{r}:{b}"))
        .collect::<Vec<_>>()
        .join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_lists() {
        let ok = safe_list("schema = 1\nhosts = [\"github.com\"]\n[[push]]\nrepo = \"o/r\"\nbranches = [\"main\", \"dev\"]\n").unwrap();
        assert_eq!((ok.hosts.len(), ok.pushes.len()), (1, 2));
        assert!(ok.usual.is_empty());
        let entry = |repo: &str, more: &str| {
            format!("[[push]]\nrepo = \"{repo}\"\nbranches = [\"main\", \"dev\"]\n{more}")
        };
        let marked = safe_list(&format!(
            "schema = 1\n{}{}{}",
            entry("o/a", "default = true\n"),
            entry("o/b", "default = false\n"),
            entry("o/c", "")
        ))
        .unwrap();
        let pair = |r: &str, b: &str| (r.to_string(), b.to_string());
        assert_eq!(marked.usual, [pair("o/a", "main"), pair("o/a", "dev")]);
        assert_eq!(marked.pushes.len(), 6);
        for bad in [
            "",
            "schema = 2\n",
            "[[push]]\nrepo = \"o/r\"\nbranches = [\"main\"]\n",
            "schema = 1\nall = true\n",
            "schema = 1\n[push]\nrepo = \"o/r\"\n",
            "schema = 1\n[[push]]\nbranches = [\"main\"]\n",
            "schema = 1\n[[push]]\nrepo = \"o/r\"\n",
            "schema = 1\n[[push]]\nrepo = \"o/r\"\nbranches = \"main\"\n",
            "schema = 1\ndefault = true\n",
            "schema = 1\n[[push]]\nrepo = \"o/r\"\nbranches = [\"main\"]\ndefault = \"yes\"\n",
        ] {
            assert!(safe_list(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn pipeline_files() {
        for f in [
            ".github/workflows/ci.yml",
            ".github/actions/x/action.yml",
            "app/.github/x",
            "bitbucket-pipelines.yml",
            "Bitbucket-Pipelines.yml",
            "codemagic.yaml",
            "codemagic-ios.yml",
            "vercel.json",
            "web/vercel.json",
            "Jenkinsfile",
            ".husky/pre-push",
        ] {
            assert!(is_pipeline_file(f), "{f}");
        }
        for f in [
            "src/main.rs",
            "docs/github/x.md",
            "vercel.json.md",
            "README.md",
        ] {
            assert!(!is_pipeline_file(f), "{f}");
        }
    }

    #[test]
    fn hosts() {
        for (u, h) in [
            ("git@github.com:o/r.git", "github.com"),
            (
                "ssh://git@ssh.bitbucket.org:443/o/r.git",
                "ssh.bitbucket.org",
            ),
            ("https://user:pw@github.com/o/r", "github.com"),
            ("https://github.com@evil.example/o/r", "evil.example"),
        ] {
            assert_eq!(host(u), Some(h), "{u}");
        }
        assert_eq!(host("/tmp/repo"), None);
    }
}
