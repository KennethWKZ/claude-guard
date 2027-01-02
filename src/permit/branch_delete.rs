//! Deletes of merged branches on GitHub that run without a prompt, from the `[[branch_delete]]` entries of
//! `environments.local.toml`: one branch, when origin's own copy of a branch the entry names holds all its commits
//! (docs/adr/0031-merged-branch-deletes.md).
//!
//! ```text
//! command = [ "cd" PATH "&&" ] delete { sep after }          sep = ";" | newline | "&&"
//! delete  = "git" [ "-C" PATH ] "push" { "-q" | "--no-follow-tags" } "origin" ( "--delete" | "-d" ) BRANCH
//!           [ "2>&1" ] [ "|" "tail" -N ]                     options and words in any order
//! after   = "echo" { TEXT } | "git" "fetch" { "-q" | "-p" | "--prune" } "origin" | "git" "branch" "-d" BRANCH
//! ```

use super::command::{self, Found, R};
use super::github::{FOLLOWS_TAGS, Reader, Settled};
use super::map::{BranchDeleteRule, Map};
use super::words::{self, Tok, unread};
use crate::shell_cd::Here;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// For all the lookups together. The hook has 10 seconds in all (README, "claude-guard permit").
const LIMIT: Duration = Duration::from_secs(8);
const REMOTE_LIMIT: Duration = Duration::from_secs(6);
const REMOTE: &str = "origin";
/// Never approved, whatever an entry says. The bash guard blocks these deletes as well.
const PROTECTED: &[&str] = &["main", "master", "develop", "staging", "production"];

/// A delete whose text is fine, to look up once everything else has passed.
pub struct Delete {
    dir: PathBuf,
    repo: String,
    branch: String,
    into: Vec<String>,
    label: String,
}

/// The delete in `command` and the command without it. Err with the reason when an entry covers the repository but the
/// command can't be approved; None when it is about something else.
pub fn settle(
    map: &Map,
    command: &str,
    cwd: &str,
    subagent: bool,
) -> Result<(Settled, Delete), Option<String>> {
    let names_one = command.contains("push")
        && command
            .split_whitespace()
            .any(|w| matches!(w, "-d" | "--delete"));
    if map.branch_deletes.is_empty() || !names_one {
        return Err(None);
    }
    let reader = Reader::new(map);
    let entry = |dir: &Path| -> Option<(String, &BranchDeleteRule)> {
        let repo = reader.github_repo(dir, REMOTE).ok()?;
        let rule = map.branch_delete(&repo)?;
        (!subagent || rule.subagents).then_some((repo, rule))
    };
    let call = match read(command) {
        Ok(call) => call,
        // Worth a reason only where an entry would have answered.
        Err(e) => return Err(entry(Path::new(cwd)).map(|_| e)),
    };
    let mut here = Here::start(cwd).ok_or(None)?;
    if let Some(to) = &call.cd {
        here = here.cd(to).map_err(Some)?;
    }
    let mut dir = here.real().map_err(Some)?;
    // git follows links in `-C`, where the shell's cd goes by name.
    if let Some(to) = &call.folder {
        dir = command::real_dir(&dir, to).map_err(Some)?;
    }
    let (repo, rule) = entry(&dir).ok_or(None)?;
    reader.reads_where_it_pushes(&dir, REMOTE).map_err(Some)?;
    reader.sends_only_branches(&dir, REMOTE).map_err(Some)?;
    if !call.no_tags && reader.tags_follow(&dir) {
        return Err(Some(format!("{FOLLOWS_TAGS}: add --no-follow-tags")));
    }
    may_go(&call.branch, rule).map_err(Some)?;
    Ok((
        Settled {
            found: Vec::new(),
            rest: call.rest,
        },
        Delete {
            dir,
            repo,
            branch: call.branch,
            into: rule.merged_into.clone(),
            label: rule.label.clone(),
        },
    ))
}

fn may_go(branch: &str, rule: &BranchDeleteRule) -> R<()> {
    let kept = |b: &str| b.eq_ignore_ascii_case(branch);
    if PROTECTED.iter().any(|b| kept(b)) || rule.merged_into.iter().any(|b| kept(b)) {
        return Err(format!("{branch} is a branch others are merged into"));
    }
    if rule.keep.iter().any(|g| g.matches(branch)) {
        return Err(format!("{} keeps {branch}", rule.label));
    }
    Ok(())
}

/// Asks origin, last, whether one of the entry's branches holds every commit of the branch.
pub fn merged(d: &Delete) -> R<Found> {
    let Delete { branch, .. } = d;
    let dir = d.dir.to_string_lossy();
    let start = Instant::now();
    let left = |most: Duration| most.min(LIMIT.saturating_sub(start.elapsed()));
    // git picks the one ref the name fits, so a tag or another ref of that name could be what it deletes.
    let others = ["refs/tags/", "refs/remotes/", "refs/"].map(|p| format!("{p}{branch}"));
    let head = format!("refs/heads/{branch}");
    let into: Vec<String> = d.into.iter().map(|b| format!("refs/heads/{b}")).collect();
    let mut args = vec!["ls-remote", "--symref", REMOTE, head.as_str()];
    args.extend(others.iter().chain(&into).map(String::as_str));
    let listed = crate::bash::git_within(&dir, &args, left(REMOTE_LIMIT))
        .ok_or("origin couldn't be read in time")?;
    let tip = |name: &str| {
        listed.lines().find_map(|l| {
            let (sha, at) = l.split_once('\t')?;
            let full = sha.len() >= 40 && sha.chars().all(|c| c.is_ascii_hexdigit());
            (at == name && full).then(|| sha.to_string())
        })
    };
    if others.iter().any(|o| tip(o).is_some()) {
        return Err(format!("{branch} is also the name of a tag or another ref"));
    }
    let stands_for = |l: &str| l.starts_with("ref: ") && l.ends_with(&format!("\t{head}"));
    if listed.lines().any(stands_for) {
        return Err(format!("{branch} stands for another branch"));
    }
    let sha = tip(&head).ok_or_else(|| format!("origin has no branch {branch}"))?;
    let git = |args: &[&str]| crate::bash::git_within(&dir, args, left(LIMIT)).is_some();
    let here = |commit: &str| git(&["cat-file", "-e", &format!("{commit}^{{commit}}")]);
    let fetch = "run git fetch first, in a command of its own";
    if !here(&sha) {
        return Err(format!(
            "{branch} has commits this checkout doesn't; {fetch}"
        ));
    }
    let mut unread = false;
    for (name, at) in d.into.iter().zip(&into) {
        let Some(base) = tip(at) else { continue };
        if !here(&base) {
            unread = true;
        } else if git(&["merge-base", "--is-ancestor", &sha, &base]) {
            return Ok(Found {
                rule: d.label.clone(),
                target: format!("{} delete {branch} ({sha}), all in {name}", d.repo),
            });
        }
    }
    Err(if unread {
        format!(
            "{branch} isn't in what this checkout has of {}; {fetch}",
            d.into.join(" or ")
        )
    } else {
        format!(
            "{branch} has commits that aren't in {}",
            d.into.join(" or ")
        )
    })
}

// --- The shape ----------------------------------------------------------------------------------------------------

struct Call {
    cd: Option<String>,
    /// The folder of `git -C`.
    folder: Option<String>,
    branch: String,
    no_tags: bool,
    /// The command with the delete replaced by `true`, for the ask rules.
    rest: String,
}

fn read(command: &str) -> R<Call> {
    let toks = words::tokens(command)?;
    let is_end = |t: &Tok| matches!(t, Tok::End | Tok::And);
    let mut cd = None;
    let mut found: Option<Push> = None;
    let mut rest = String::new();
    for part in toks.split_inclusive(|t| is_end(&t.0)) {
        let (stmt, sep) = match part.split_last() {
            Some((last, stmt)) if is_end(&last.0) => (stmt, Some(&last.0)),
            _ => (part, None),
        };
        let (Some(first), Some(last)) = (stmt.first(), stmt.last()) else {
            // A blank line, but not `;` or `&&` with nothing before it.
            if !part.iter().all(|t| command[t.1..].starts_with('\n')) {
                return Err(unread(command));
            }
            continue;
        };
        let text = &command[first.1..last.2];
        let words: Vec<&Tok> = stmt.iter().map(|t| &t.0).collect();
        let mut left = text;
        match (words.as_slice(), &found) {
            ([Tok::Word(w), Tok::Word(to)], None) if w == "cd" && cd.is_none() => {
                // A `cd` that fails must stop the delete.
                if sep != Some(&Tok::And) || !by_path(to) {
                    return Err("join cd and the delete with &&, and give cd a path".into());
                }
                cd = Some(to.clone());
            }
            (w, None) => {
                found = Some(delete(w).ok_or_else(|| unread(text))?);
                left = "true";
            }
            (w, Some(_)) if after(w) => {}
            _ => return Err(unread(text)),
        }
        rest.push_str(left);
        rest.push('\n');
    }
    if toks.last().is_some_and(|t| t.0 == Tok::And) {
        return Err(unread(command));
    }
    let push = found.ok_or_else(|| unread(command))?;
    Ok(Call {
        cd,
        folder: push.folder,
        branch: push.branch,
        no_tags: push.no_tags,
        rest,
    })
}

/// Any other relative name can be looked up in CDPATH.
fn by_path(to: &str) -> bool {
    ["/", "./", "../"].iter().any(|p| to.starts_with(p)) || to == "." || to == ".."
}

struct Push {
    folder: Option<String>,
    branch: String,
    no_tags: bool,
}

/// `git [-C PATH] push … origin … BRANCH` with a delete option.
fn delete(words: &[&Tok]) -> Option<Push> {
    let end = words
        .iter()
        .position(|t| !matches!(t, Tok::Word(_)))
        .unwrap_or(words.len());
    let (call, more) = words.split_at(end);
    let more = match more {
        [Tok::Merge, more @ ..] => more,
        more => more,
    };
    let quiet = match more {
        [] => true,
        [Tok::Pipe, Tok::Word(w), Tok::Word(n)] => w == "tail" && words::lines(n),
        _ => false,
    };
    let call: Vec<&str> = call
        .iter()
        .filter_map(|t| match t {
            Tok::Word(w) => Some(w.as_str()),
            _ => None,
        })
        .collect();
    let (folder, args) = match command_of(&call)? {
        ["-C", to, "push", args @ ..] => (Some(to.to_string()), args),
        ["push", args @ ..] => (None, args),
        _ => return None,
    };
    let (mut deletes, mut names, mut no_tags) = (0, Vec::new(), false);
    for a in args {
        match *a {
            "--delete" | "-d" => deletes += 1,
            "--no-follow-tags" => no_tags = true,
            "-q" | "--quiet" => {}
            a if a.starts_with('-') => return None,
            a => names.push(a),
        }
    }
    match names.as_slice() {
        [REMOTE, name] if quiet && deletes == 1 && plain_branch(name) => Some(Push {
            folder,
            branch: name.to_string(),
            no_tags,
        }),
        _ => None,
    }
}

/// The words after `git`, which rtk's own hook can put `rtk` before.
fn command_of<'a>(call: &'a [&'a str]) -> Option<&'a [&'a str]> {
    match call {
        ["git", rest @ ..] | ["rtk", "git", rest @ ..] => Some(rest),
        _ => None,
    }
}

/// A branch name git reads as just that.
fn plain_branch(name: &str) -> bool {
    let odd = ["refs/", "heads/", "tags/", "remotes/", "-", ".", "/"]
        .iter()
        .any(|p| name.starts_with(p));
    !odd && !name.is_empty()
        // `tag` before a name makes it a tag.
        && !matches!(name, "HEAD" | "tag")
        && !["..", "//", "/."].iter().any(|p| name.contains(p))
        && !["/", ".", ".lock"].iter().any(|p| name.ends_with(p))
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
}

/// What may follow the delete. `git branch -d` refuses an unmerged branch by itself.
fn after(words: &[&Tok]) -> bool {
    if let [Tok::Word(echo), args @ ..] = words
        && echo == "echo"
    {
        return args.iter().all(|a| matches!(a, Tok::Word(_) | Tok::Text));
    }
    let call: Option<Vec<&str>> = words
        .iter()
        .map(|t| match t {
            Tok::Word(w) => Some(w.as_str()),
            _ => None,
        })
        .collect();
    match call.as_deref().and_then(command_of) {
        Some(["fetch", args @ .., REMOTE]) => args
            .iter()
            .all(|a| matches!(*a, "-q" | "--quiet" | "-p" | "--prune")),
        Some(["branch", "-d", name]) => plain_branch(name),
        _ => false,
    }
}
