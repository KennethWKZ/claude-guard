//! A deploy, an AWS write or a package release in a script file the command runs: `bash a.sh`, `python3 a.py`.
//! docs/adr/0027-a-script-that-deploys-asks.md has the reasoning.

use super::{
    context, lex_lines, nested_commands, pyfs, raw_segments, re, split_heredocs, substitutions,
    text_hash, wrapped_writes,
};
use regex::Regex;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;
use std::sync::LazyLock;

pub(crate) const REASON: &str = "runs a script that deploys, writes to AWS or publishes";

const MAX_NEST: usize = 6;

thread_local! {
    /// What each text changes: a script is read once per way of reading the command around it.
    static SEEN: RefCell<HashMap<u64, Option<String>>> = RefCell::new(HashMap::new());
}

pub(super) fn reason(what: &str, file: &str) -> String {
    format!(
        "{REASON} ({what} in {}), where Claude Code's own ask rules can't see it. Approve if you meant to.",
        pyfs::basename(file)
    )
}

/// The file `written` names from the folder `cwd`, with its links resolved.
pub(super) fn found(written: &str, cwd: Option<&str>) -> Option<std::path::PathBuf> {
    let path = super::home_path(written);
    std::fs::canonicalize(Path::new(cwd.unwrap_or("/")).join(path)).ok()
}

/// Whether another check answers for this file: `tf.sh`, which the ask rules judge by its arguments, or a script the
/// permit map lists, when each of `runs` (the arguments of each run) is for a non-prod environment.
pub(super) fn left_to_others(file: &Path, runs: &[Vec<String>]) -> bool {
    /// Something set around the run can send it elsewhere: `TF_WORKSPACE=live`, `export …`.
    static SETS: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?:^|[\s;&|({])(?:[A-Za-z_]\w*\+?=|export\s|declare\s|typeset\s)"));
    static ELSEWHERE: LazyLock<Regex> =
        LazyLock::new(|| re(r"\bTF_(?:WORKSPACE|DATA_DIR|CLI_ARGS\w*)="));
    if file.file_name().is_some_and(|n| n == "tf.sh") {
        return true;
    }
    let texts = context::all_texts();
    let typed = texts.first().map_or("", String::as_str);
    !SETS.is_match(typed)
        && !texts.iter().any(|t| ELSEWHERE.is_match(t))
        && crate::permit::lists_nonprod_runs(file, runs, typed)
}

/// What `text` changes when a shell runs it.
pub(super) fn change(text: &str) -> Option<String> {
    let key = text_hash(text);
    if let Some(known) = SEEN.with(|s| s.borrow().get(&key).cloned()) {
        return known;
    }
    let found = in_text(text, 0);
    SEEN.with(|s| s.borrow_mut().insert(key, found.clone()));
    found
}

/// `change` for a file that is sourced: its functions count only when it or the command calls them.
pub(super) fn change_when_sourced(text: &str, command: &[Vec<String>]) -> Option<String> {
    static FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?ms)^[ \t]*(?:function[ \t]+([\w-]+)[ \t]*(?:\([ \t]*\))?|([\w-]+)[ \t]*\([ \t]*\))[ \t\n]*\{(.*?)(?:^[ \t]*\}|;[ \t]*\}[ \t]*$)",
        )
    });
    let rest = FUNCTION.replace_all(text, "");
    let own = lex_lines(&rest).map_or(Vec::new(), |tokens| raw_segments(&tokens));
    let called = |name: &str| {
        command
            .iter()
            .chain(&own)
            .any(|seg| seg.first().is_some_and(|verb| verb == name))
    };
    change(&rest).or_else(|| {
        FUNCTION
            .captures_iter(text)
            .filter(|c| c.get(1).or(c.get(2)).is_some_and(|n| called(n.as_str())))
            .find_map(|c| change(&c[3]))
    })
}

fn in_text(text: &str, nest: usize) -> Option<String> {
    if nest > MAX_NEST || super::past_deadline() {
        return None;
    }
    let (command, bodies, _) = split_heredocs(text, true);
    let direct = lex_lines(&command).ok().and_then(|tokens| {
        raw_segments(&tokens)
            .iter()
            .filter(|seg| !seg.is_empty())
            .find_map(|seg| in_command(seg, text, nest))
    });
    direct.or_else(|| {
        bodies
            .iter()
            .chain(&substitutions(&command))
            .find_map(|t| in_text(t, nest + 1))
    })
}

fn in_command(seg: &[String], around: &str, nest: usize) -> Option<String> {
    let mut seg = seg.to_vec();
    for _ in 0..8 {
        let found = change_of(&seg, around).or_else(|| {
            nested_commands(&seg)
                .iter()
                .find_map(|t| in_text(t, nest + 1))
        });
        if found.is_some() {
            return found;
        }
        seg = wrapped_writes::peel(&seg).filter(|inner| !inner.is_empty())?;
    }
    None
}

/// What one simple command deploys, writes to AWS or publishes. Not a push, which `git_rules` judges by its target, nor
/// a command sent through SSM, which `ssm` reads.
fn change_of(seg: &[String], around: &str) -> Option<String> {
    let verb = pyfs::basename(seg.first()?);
    let args = &seg[1..];
    if let Some(what) = release(verb, args) {
        return Some(what);
    }
    let what = wrapped_writes::write_of(seg).or_else(|| wrapped_writes::tf_script(seg))?;
    let words: Vec<&str> = what.split(' ').collect();
    let changes = match words.as_slice() {
        ["git", ..] => false,
        ["aws", service, op] => aws_changes(service, op, args, around) && !local(args, around),
        ["aws", ..] => false,
        [
            "terraform" | "tofu" | "terragrunt",
            "show" | "output" | "console",
        ] => false,
        ["terraform" | "tofu" | "terragrunt", "state"] => args
            .iter()
            .any(|a| matches!(a.as_str(), "mv" | "rm" | "push" | "replace-provider")),
        ["tf.sh", "output" | "console"] => false,
        // A build for production changes nothing there.
        ["npm" | "pnpm" | "yarn" | "bun", script] if script.starts_with("build") => false,
        ["sls" | "serverless", "invoke"] => !args.iter().any(|a| a == "local"),
        _ => !args.iter().any(|a| a == "--dry-run"),
    };
    changes.then_some(what)
}

/// Publishing a package, beside what `wrapped_writes` knows of `npm`, `pnpm`, `yarn` and `bun`.
fn release(verb: &str, args: &[String]) -> Option<String> {
    let words: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
        .take(2)
        .collect();
    let hit = matches!(
        (verb, words.as_slice()),
        ("cargo" | "uv" | "poetry", ["publish", ..])
            | ("twine", ["upload", ..])
            | ("gem", ["push", ..])
            | ("gh", ["release", "create"])
    );
    (hit && !args.iter().any(|a| a == "--dry-run"))
        .then(|| format!("{verb} {}", words.join(" ")).trim_end().to_string())
}

fn aws_changes(service: &str, op: &str, args: &[String], around: &str) -> bool {
    if service == "s3" {
        return match op {
            "presign" => false,
            // A download changes nothing in AWS.
            "cp" | "sync" => uploads(args, around),
            _ => true,
        };
    }
    let reads = op.starts_with("get-")
        || op.starts_with("batch-get-")
        || op.starts_with("decrypt")
        || op.starts_with("generate-data-key")
        || op.starts_with("assume-role")
        || matches!(
            (service, op),
            ("logs", "start-query" | "start-live-tail")
                | ("athena", "start-query-execution")
                | ("ssm", "send-command" | "start-session")
        );
    !reads
}

/// Whether `aws s3 cp|sync FROM TO` writes to a bucket. From a bucket to a variable is a download, unless the script or
/// the command around it sets the variable to a bucket.
fn uploads(args: &[String], around: &str) -> bool {
    const WITH_VALUE: &[&str] = &[
        "--acl",
        "--cache-control",
        "--content-disposition",
        "--content-encoding",
        "--content-language",
        "--content-type",
        "--copy-props",
        "--exclude",
        "--expected-size",
        "--expires",
        "--grants",
        "--include",
        "--metadata",
        "--metadata-directive",
        "--output",
        "--page-size",
        "--profile",
        "--region",
        "--endpoint-url",
        "--query",
        "--sse",
        "--sse-kms-key-id",
        "--source-region",
        "--storage-class",
        "--website-redirect",
    ];
    let mut paths: Vec<&str> = Vec::new();
    let from = args.iter().position(|a| a == "cp" || a == "sync");
    let mut words = args[from.map_or(0, |i| i + 1)..].iter().map(String::as_str);
    while let Some(word) = words.next() {
        if WITH_VALUE.contains(&word) {
            words.next();
        } else if word == "-" || !word.starts_with('-') {
            paths.push(word);
        }
    }
    let [from, to, ..] = paths.as_slice() else {
        return false;
    };
    if to.starts_with("s3://") {
        return true;
    }
    if !to.starts_with(['$', '`']) {
        return false;
    }
    !from.starts_with("s3://") || set_to_a_bucket(to, around)
}

/// Whether `$NAME`, `${NAME}` or `$NAME/…` starts with a variable something sets to `s3://…`.
fn set_to_a_bucket(word: &str, around: &str) -> bool {
    static BUCKET: LazyLock<Regex> = LazyLock::new(|| re(r"\b(\w+)=['\x22]?s3://"));
    let name: String = word
        .trim_start_matches(['$', '{'])
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    context::all_texts()
        .iter()
        .map(String::as_str)
        .chain([around])
        .any(|t| BUCKET.captures_iter(t).any(|c| c[1] == *name))
}

/// Whether the call goes to an emulator on this machine: by its own option, or by what the script or the command
/// around it sets.
fn local(args: &[String], around: &str) -> bool {
    static HERE: LazyLock<Regex> = LazyLock::new(|| {
        re(r"https?://(?:localhost|127\.0\.0\.1|host\.docker\.internal)(?:[:/}\s'\x22]|$)")
    });
    static SET: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"\b(\w+)=['\x22]?(?:\$\{\w+:[-=])?https?://(?:localhost|127\.0\.0\.1|host\.docker\.internal)\b",
        )
    });
    let at = args.iter().position(|a| a.starts_with("--endpoint-url"));
    let given = at.map(|i| match args[i].split_once('=') {
        Some((_, v)) => v.to_string(),
        None => args.get(i + 1).cloned().unwrap_or_default(),
    });
    let texts: Vec<String> = context::all_texts()
        .into_iter()
        .chain([around.to_string()])
        .collect();
    let set_here = |name: &dyn Fn(&str) -> bool| {
        texts
            .iter()
            .any(|t| SET.captures_iter(t).any(|c| name(&c[1])))
    };
    match given {
        Some(url) if HERE.is_match(&url) => true,
        Some(url) => {
            let name = url.trim_matches(|c| "${}\"'".contains(c)).to_string();
            url.starts_with('$') && set_here(&|n| n == name)
        }
        None => set_here(&|n| n.starts_with("AWS_ENDPOINT_URL")),
    }
}
