//! Pushes the person named when they left. One runs only when the whole command is plain pushes and reads, the
//! repository and branch were named and are on the safe list, and the push does nothing more than move that branch
//! forward: no tag, force, delete or change to a pipeline file.

use crate::permit::command::{
    INERT, Op, R, git_program, real_dir, segments, slug, text_checks, unwrap_words,
};
use crate::permit::map::{self, Value};
use crate::shell_cd::Here;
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

/// One plain push: the repository and branch it moves, and where it takes that from.
struct Push {
    to: (String, String),
    dir: PathBuf,
    remote: String,
    from: String,
}

/// A branch, remote or pattern that is nothing but a name.
fn name_ok(s: &str) -> bool {
    !s.is_empty()
        && !s.contains("..")
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
}

/// `git push` in `dir` with `args` after `push`, or why it isn't a plain push.
fn plain_push(dir: &Path, args: &[String], hosts: &[String]) -> R<Push> {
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
    Ok(Push {
        to: (repo, branch),
        dir: dir.to_path_buf(),
        remote: remote.into(),
        from: from.into(),
    })
}

/// A `git fetch` or `git ls-remote` beside the push, checked once the push is known.
struct Read {
    dir: PathBuf,
    fetches: bool,
    args: Vec<String>,
}

const FETCH_FLAGS: &[&str] = &[
    "-q",
    "--quiet",
    "-v",
    "--verbose",
    "-p",
    "--prune",
    "--no-tags",
    "--progress",
];
const LS_REMOTE_FLAGS: &[&str] = &[
    "-q",
    "--quiet",
    "--heads",
    "--branches",
    "-t",
    "--tags",
    "--refs",
    "--exit-code",
    "--symref",
];

/// Whether `read` leaves every push what the checks saw: it asks the same remote for plain names, and what a fetch
/// brings goes to `refs/remotes/` only, while the push sends `HEAD` or a local branch.
fn leaves_alone(read: &Read, pushes: &[Push]) -> R<()> {
    let what = if read.fetches { "fetch" } else { "ls-remote" };
    let flags = if read.fetches {
        FETCH_FLAGS
    } else {
        LS_REMOTE_FLAGS
    };
    let config =
        |key: &str| git(&read.dir, &["config", "--get-all", key]).map(|v| v.trim().to_string());
    let mut names = Vec::new();
    for a in &read.args {
        if a.starts_with('-') {
            if !flags.contains(&a.as_str()) {
                return Err(format!("git {what} {a} beside the push"));
            }
        } else if !name_ok(a) || a == "tag" {
            return Err(format!("git {what} {a} beside the push"));
        } else {
            names.push(a.as_str());
        }
    }
    let remote = match names.first() {
        Some(r) => r.to_string(),
        None => {
            if config("fetch.all").is_some_and(|v| v != "false") {
                return Err(format!(
                    "git {what} reads every remote here; name the push's"
                ));
            }
            git(&read.dir, &["symbolic-ref", "--short", "HEAD"])
                .and_then(|b| config(&format!("branch.{}.remote", b.trim())))
                .unwrap_or_else(|| "origin".into())
        }
    };
    for key in ["uploadpack", "vcs"] {
        if config(&format!("remote.{remote}.{key}")).is_some() {
            return Err(format!("git's remote.{remote}.{key} runs another program"));
        }
    }
    for p in pushes {
        if p.remote != remote || p.dir != read.dir {
            return Err(format!(
                "git {what} of another remote or folder beside the push"
            ));
        }
        if !read.fetches {
            continue;
        }
        let own = format!("refs/remotes/{remote}/");
        let maps = config(&format!("remote.{remote}.fetch")).unwrap_or_default();
        if maps.is_empty()
            || !maps.lines().all(|m| {
                m.split_once(':')
                    .is_some_and(|(_, to)| to.starts_with(&own))
            })
        {
            return Err("git's settings make a fetch change more than what was fetched".into());
        }
        let local = format!("refs/heads/{}", p.from);
        if p.from != "HEAD" && git(&read.dir, &["show-ref", "--verify", "-q", &local]).is_none() {
            return Err(format!(
                "a fetch beside the push can move {}; push HEAD or a local branch",
                p.from
            ));
        }
    }
    Ok(())
}

/// `command` with what the shell fills in the same way every time written out: the home folder where `cd` or `git -C`
/// takes it (`~/x`, `$HOME/x`, `"$HOME/x"`), and a digit for the `$?` an `echo` prints. Anything else stays as it is,
/// for `text_checks` to refuse.
fn written_out(command: &str, home: &str) -> R<String> {
    let plain_home = home.starts_with('/')
        && home
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c));
    let ends = |rest: &str, quoted: bool| match rest.chars().next() {
        None => !quoted,
        Some('/') => true,
        Some('"') => quoted,
        Some(c) => !quoted && (c.is_whitespace() || ";&|".contains(c)),
    };
    let mut out = String::new();
    let (mut quote, mut word, mut before, mut first) =
        (None, String::new(), String::new(), String::new());
    let mut piped = false;
    let mut i = 0;
    while let Some(c) = command[i..].chars().next() {
        let rest = &command[i..];
        if quote.is_none() && (c.is_whitespace() || ";&|()".contains(c)) {
            if !word.is_empty() {
                if first.is_empty() {
                    first.clone_from(&word);
                }
                before = std::mem::take(&mut word);
            }
            if c == '\n' || ";&|()".contains(c) {
                first.clear();
                before.clear();
            }
            piped |= c == '|';
        } else {
            let opens = word.is_empty() || word == "\"" && quote == Some('"');
            if plain_home && opens && matches!(before.as_str(), "cd" | "-C") {
                let quoted = quote.is_some();
                let forms: &[&str] = if quoted {
                    &["$HOME", "${HOME}"]
                } else {
                    &["~", "$HOME", "${HOME}"]
                };
                if let Some(f) = forms
                    .iter()
                    .find(|f| rest.strip_prefix(**f).is_some_and(|r| ends(r, quoted)))
                {
                    out.push_str(home.trim_end_matches('/'));
                    word.push_str(home);
                    i += f.len();
                    continue;
                }
            }
            if first == "echo" && quote != Some('\'') && rest.starts_with("$?") {
                if piped {
                    return Err("after a pipe, `$?` isn't the push's own result".into());
                }
                out.push('0');
                word.push('0');
                i += 2;
                continue;
            }
            match quote {
                Some(q) if c == q => quote = None,
                None if c == '\'' || c == '"' => quote = Some(c),
                _ => {}
            }
            word.push(c);
            if c == '\\' && quote != Some('\'') {
                out.push(c);
                i += 1;
                let Some(next) = command[i..].chars().next() else {
                    break;
                };
                word.push(next);
                out.push(next);
                i += next.len_utf8();
                continue;
            }
        }
        out.push(c);
        i += c.len_utf8();
    }
    Ok(out)
}

/// Whether `command` commits as well as pushes. Read loosely: a commit message can hold anything, and a yes only
/// changes what the refusal says.
pub fn commits_too(command: &str) -> bool {
    static COMMIT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?:^|[;&|(\n])\s*(?:rtk\s+)?git\s+(?:-[cC]\s+\S+\s+)*commit\b").unwrap()
    });
    COMMIT.is_match(command)
}

/// Where the pushes in `command` go, as `OWNER/REPO:BRANCH`, for the waiting list to match with a later push. Read
/// loosely, so it approves nothing; empty when any of them can't be read, or a subshell may move to another folder.
pub fn targets(command: &str, cwd: &str) -> Vec<String> {
    let command = crate::shell_words::heredocs(command, None, &|_| false);
    let command = written_out(&command, &crate::home()).unwrap_or(command);
    let tokens = crate::shlex::split_lines(&command).unwrap_or_default();
    let is_operator = |t: &String| t.chars().all(|c| ";&|()\n".contains(c)) && !t.is_empty();
    if tokens.iter().any(|t| is_operator(t) && t.contains('(')) {
        return Vec::new();
    }
    let mut here = Here::start(cwd);
    let mut found = Vec::new();
    for words in tokens.split(is_operator) {
        let words = match words {
            [first, rest @ ..] if first == "rtk" => rest,
            _ => words,
        };
        match words {
            [cd, dir] if cd == "cd" => here = here.and_then(|h| h.cd(dir).ok()),
            [git, args @ ..] if git == "git" => {
                let mut at = here.as_ref().and_then(|h| h.real().ok());
                let mut args = args;
                while let [flag, value, rest @ ..] = args
                    && matches!(flag.as_str(), "-C" | "-c")
                {
                    if flag == "-C" {
                        at = at.and_then(|d| real_dir(&d, value).ok());
                    }
                    args = rest;
                }
                if args.first().is_some_and(|verb| verb == "push") {
                    match at.and_then(|d| target(&d, &args[1..])) {
                        Some(t) => found.push(t),
                        None => return Vec::new(),
                    }
                }
            }
            _ => {}
        }
    }
    found
}

/// Where `git push` with `args` goes from `dir`, when it names one branch.
fn target(dir: &Path, args: &[String]) -> Option<String> {
    // `2>&1` comes as `2`, `>&`, `1`.
    let end = args.iter().position(|a| a.contains(['<', '>']));
    let mut args = &args[..end.unwrap_or(args.len())];
    if let (Some(_), [rest @ .., last]) = (end, args)
        && last.chars().all(|c| c.is_ascii_digit())
    {
        args = rest;
    }
    let words: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let [remote, refspec] = words[..] else {
        return None;
    };
    let to = refspec.rsplit(':').next()?;
    let to = to.strip_prefix("refs/heads/").unwrap_or(to);
    if !name_ok(remote) || !name_ok(to) || to.starts_with("refs/") {
        return None;
    }
    let branch = if to == "HEAD" {
        git(dir, &["symbolic-ref", "--short", "HEAD"])?
    } else {
        to.to_string()
    };
    let repo = slug(git(dir, &["remote", "get-url", "--push", remote])?.trim())?;
    Some(format!("{repo}:{}", branch.trim()))
}

/// The pushes `command` makes, as `OWNER/REPO:BRANCH`, when each is one of `named`, still on the safe list, with only
/// reads around it.
pub fn covered(named: &[(String, String)], command: &str, cwd: &str) -> R<Vec<String>> {
    let safe = read_safe_list()?;
    let command = &written_out(command, &crate::home())?;
    text_checks(command)?;
    let mut here = Here::start(cwd).ok_or("the session's folder doesn't exist")?;
    let mut pushes: Vec<Push> = Vec::new();
    let mut reads = Vec::new();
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
                [to] if seg.after == Op::And && !to.starts_with('-') => here = here.cd(to)?,
                _ => return Err("a cd that can't be followed".into()),
            },
            n if INERT.contains(&n) => {}
            "git" => {
                let (mut at, mut args) = (here.real()?, args);
                while let [flag, to, rest @ ..] = args
                    && flag == "-C"
                {
                    at = real_dir(&at, to)?;
                    args = rest;
                }
                match args.split_first() {
                    Some((verb, rest)) if verb == "push" => {
                        pushes.push(plain_push(&at, rest, &safe.hosts)?)
                    }
                    Some((verb, rest)) if matches!(verb.as_str(), "fetch" | "ls-remote") => reads
                        .push(Read {
                            dir: at,
                            fetches: verb == "fetch",
                            args: rest.to_vec(),
                        }),
                    Some((verb, rest))
                        if matches!(verb.as_str(), "status" | "log" | "rev-parse")
                            && !rest.iter().any(|a| a.starts_with("--output")) => {}
                    _ => {
                        return Err(
                            "another git command beside the push; send the push by itself".into(),
                        );
                    }
                }
            }
            n => return Err(format!("{n} beside the push; send the push by itself")),
        }
    }
    for read in &reads {
        leaves_alone(read, &pushes)?;
    }
    let pushed: Vec<_> = pushes.into_iter().map(|p| p.to).collect();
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
    Ok(pushed.iter().map(|(r, b)| format!("{r}:{b}")).collect())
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
