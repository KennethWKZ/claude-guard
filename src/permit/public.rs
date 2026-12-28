//! Text a `gh pr` or `gh issue` command posts in public, read by the person's own check first: `[public_text]` in
//! environments.local.toml names a program run as `CHECK --check-text -` with the text on stdin (exit 0 clean, 1 refused).
//! Repositories listed as private are left alone; one that can't be told counts as public.

use super::github::{Reader, Word, command_at, statements, word};
use super::map::{Map, names};
use crate::shell_cd::{self, Here};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const LIMIT: Duration = Duration::from_secs(3);
const POSTS: &[&str] = &[
    "create", "edit", "comment", "review", "close", "reopen", "merge",
];

pub enum Problem {
    /// The check refused the text: which part, and what it said.
    Refused(String),
    /// A part the hook can't see before it is posted.
    Unread(String),
    /// The check didn't run.
    Failed(String),
}

/// The first reason not to post what `command` posts.
pub fn problem(map: &Map, command: &str, cwd: &str) -> Option<Problem> {
    let public = map.public.as_ref()?;
    static POST: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\bgh\b[^;&|\n]*\b(?:pr|issue)\s").unwrap());
    if !POST.is_match(command) {
        return None;
    }
    let mut parts = Vec::new();
    if collect(map, command, Here::start(cwd), 0, &mut parts).is_err() {
        return Some(Problem::Unread("the command".into()));
    }
    parts.into_iter().find_map(|(name, text)| match text {
        None => Some(Problem::Unread(name)),
        Some(t) => match run(&public.check, &t) {
            Ok(None) => None,
            Ok(Some(said)) => Some(Problem::Refused(format!("{name}: {said}"))),
            Err(e) => Some(Problem::Failed(e)),
        },
    })
}

/// Each title, body or comment posted in public, by name; None for one that can't be read.
fn collect(
    map: &Map,
    command: &str,
    mut here: Option<Here>,
    depth: usize,
    out: &mut Vec<(String, Option<String>)>,
) -> Result<(), String> {
    let c: Vec<char> = command.chars().collect();
    let mut vars: HashMap<String, String> = HashMap::new();
    for s in statements(&c)? {
        let words = s
            .words
            .iter()
            .map(|w| word(&c, w.start, &vars))
            .collect::<Result<Vec<Word>, String>>()?;
        // `URL=$(gh issue create …)`
        for w in words.iter().filter(|_| depth < 4) {
            for inner in crate::shell_words::substitutions(&w.raw, "$`") {
                collect(map, &inner, here.clone(), depth + 1, out)?;
            }
        }
        for w in &words {
            if let (Some((name, _)), Some(text)) = (w.raw.split_once('='), &w.text) {
                let value = text.split_once('=').map_or("", |x| x.1);
                vars.insert(name.to_string(), value.to_string());
            }
        }
        let (_, at) = command_at(&words);
        let args = words.get(at + 1..).unwrap_or_default();
        match words.get(at).map(|w| w.raw.as_str()) {
            Some("cd") => {
                here = args
                    .first()
                    .and_then(|w| w.text.as_deref())
                    .and_then(|t| here.as_ref()?.cd(t).ok())
            }
            Some(
                "builtin" | "chdir" | "pushd" | "popd" | "set" | "setopt" | "shopt" | "eval"
                | "source" | ".",
            ) if moves(&words[at..]) => here = None,
            Some("gh") => {
                let before: String = c[..s.words[0].start].iter().collect();
                let dir = here.as_ref().and_then(|h| h.real().ok());
                post(map, args, dir.as_deref(), &before, out)
            }
            _ => {}
        }
    }
    Ok(())
}

/// Whether a shell command other than `cd` can leave the shell in a folder this doesn't follow.
fn moves(words: &[Word]) -> bool {
    let mut args = words.iter().map(|w| w.raw.as_str());
    match args.next() {
        Some("set") => shell_cd::follows_links(args),
        Some("builtin") => args.next() == Some("cd"),
        _ => true,
    }
}

fn post(
    map: &Map,
    args: &[Word],
    dir: Option<&Path>,
    before: &str,
    out: &mut Vec<(String, Option<String>)>,
) {
    let raw = |i: usize| args.get(i).map_or("", |w| w.raw.as_str());
    let Some(at) = (0..args.len().min(4)).find(|i| matches!(raw(*i), "pr" | "issue")) else {
        return;
    };
    let verb = raw(at + 1);
    if !POSTS.contains(&verb) {
        return;
    }
    let (mut repo, mut parts) = (None, Vec::new());
    let mut i = 0;
    while i < args.len() {
        let w = &args[i];
        i += 1;
        let (option, inline) = match w.raw.split_once('=') {
            Some((o, _)) if o.starts_with("--") => (o.to_string(), true),
            _ if w.raw.starts_with('-') && !w.raw.starts_with("--") && w.raw.len() > 2 => {
                (w.raw.chars().take(2).collect(), true)
            }
            _ => (w.raw.clone(), false),
        };
        let kind = match option.as_str() {
            "-R" | "--repo" => "repo",
            "-t" | "--title" | "--subject" => "title",
            "-b" | "--body" => "body",
            "-c" | "--comment" if matches!(verb, "close" | "reopen") => "comment",
            "-F" | "--body-file" => "file",
            _ => continue,
        };
        let value = if inline {
            let text = w.text.as_ref().map(|t| {
                let skip = if option.len() == 2 {
                    2
                } else {
                    option.len() + 1
                };
                t.chars().skip(skip).collect::<String>()
            });
            (text, w.raw.clone())
        } else {
            i += 1;
            let Some(v) = args.get(i - 1) else { break };
            (v.text.clone(), v.raw.clone())
        };
        match (kind, value) {
            ("repo", (text, _)) => repo = text,
            ("file", (path, _)) => {
                let text = path
                    .filter(|p| p != "-" && !written_before(p, before))
                    .and_then(|p| {
                        std::fs::read_to_string(dir.unwrap_or(Path::new("/nonexistent")).join(p))
                            .ok()
                    });
                parts.push(("the body file".to_string(), text));
            }
            // `"$(cat <<'EOF' … EOF)"` holds its text; a variable or another command's output doesn't.
            (_, (text, raw)) => parts.push((
                format!("the {kind}"),
                text.or_else(|| raw.contains("<<").then_some(raw)),
            )),
        }
    }
    let repo = repo.or_else(|| Reader::new(map).repo_of(dir).ok());
    let private = map
        .public
        .iter()
        .flat_map(|p| &p.private)
        .any(|rule| repo.as_deref().is_some_and(|r| names(rule, r)));
    if !private {
        out.extend(parts);
    }
}

/// The file may be written earlier in the same command, after the hook has read it.
fn written_before(path: &str, before: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    before.contains(name)
}

/// What the check said when it refused `text`.
fn run(check: &str, text: &str) -> Result<Option<String>, String> {
    let path = match check.strip_prefix("~/") {
        Some(rest) => format!(
            "{}/{rest}",
            crate::pwd::own_home().unwrap_or_else(crate::home)
        ),
        None => check.to_string(),
    };
    let failed = |e: String| format!("{path} didn't run: {e}");
    let mut child = Command::new(&path)
        .args(["--check-text", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| failed(e.to_string()))?;
    let mut stdin = child.stdin.take();
    let text = text.to_string();
    let feed = std::thread::spawn(move || {
        if let Some(s) = stdin.as_mut() {
            let _ = s.write_all(text.as_bytes());
        }
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if started.elapsed() < LIMIT => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed("it took too long".into()));
            }
        }
    };
    let _ = feed.join();
    match status.code() {
        Some(0) => Ok(None),
        Some(1) => {
            let mut said = String::new();
            if let Some(mut e) = child.stderr.take() {
                let _ = std::io::Read::read_to_string(&mut e, &mut said);
            }
            let said = said
                .lines()
                .map(|l| l.trim_start_matches("pre-push: ").trim_start_matches("-: "))
                .collect::<Vec<_>>()
                .join("; ");
            Ok(Some(said.chars().take(300).collect()))
        }
        code => Err(failed(format!("exit code {code:?}"))),
    }
}
