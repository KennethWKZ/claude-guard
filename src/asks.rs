//! `claude-guard asks [--days N] [--list] [--log F] [--projects DIR] [--policy F]...`: the approval prompts of the
//! last N days and what raised them. Claude Code's transcripts record every prompt the person answered with its
//! cause (`permissionDecision.reasonCode`: a hook, the managed policy, project settings, a built-in safety check);
//! the bash decision log adds which claude-guard rule asked or blocked. Managed-policy prompts are matched to the
//! policy's `Bash(…)` ask rules (`matched_rules`). Commands are shown as the decision log keeps them (`redact::command`).

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

const MANAGED: &str = "/Library/Application Support/ClaudeCode/managed-settings.json";
const MANAGED_DIR: &str = "/Library/Application Support/ClaudeCode/managed-settings.d";
const LIST_CHARS: usize = 160;
const TOP: usize = 15;

/// Shell words that start a command without being part of it (`then git push`, `do gh run cancel`).
const KEYWORDS: &[&str] = &[
    "if", "then", "elif", "else", "while", "until", "do", "!", "{",
];
static ASSIGN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*\+?=").unwrap());
static DURATION_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9.]+[smhd]?$").unwrap());
static OP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(aws|gh|git|terraform|terragrunt|kubectl|docker|pnpm|npm|node|ssm|mysql|psql)((?:\s+[a-z0-9][\w.:-]*){1,2})").unwrap()
});
static AWS_OPTS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\baws\s+(?:--?[a-z-]+(?:[ =]\S+)?\s+)*([a-z0-9-]+)\s+([a-z0-9-]+)").unwrap()
});

struct Options {
    days: i64,
    list: bool,
    log: String,
    projects: String,
    policies: Vec<String>,
}

struct Prompt {
    time: String,
    cause: String,
    rejected: bool,
    tool: String,
    command: String,
    rules: Vec<String>,
}

fn usage() -> i32 {
    eprintln!(
        "usage: claude-guard asks [--days N] [--list] [--log F] [--projects DIR] [--policy F]...\n  The approval prompts answered in Claude Code over the last N days (default 30) and what raised them."
    );
    64
}

fn parse(args: &[String]) -> Option<Options> {
    let home = crate::home();
    let config = std::env::var("CLAUDE_CONFIG_DIR").unwrap_or_else(|_| format!("{home}/.claude"));
    let mut o = Options {
        days: 30,
        list: false,
        log: format!("{home}/.local/state/claude-guard/bash.log"),
        projects: format!("{config}/projects"),
        policies: Vec::new(),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--list" => o.list = true,
            "--days" => o.days = it.next()?.parse().ok().filter(|d| *d > 0)?,
            "--log" => o.log = it.next()?.clone(),
            "--projects" => o.projects = it.next()?.clone(),
            "--policy" => o.policies.push(it.next()?.clone()),
            _ => return None,
        }
    }
    if o.policies.is_empty() {
        o.policies = managed_files();
    }
    Some(o)
}

/// The managed policy's files.
pub(crate) fn managed_files() -> Vec<String> {
    let mut files = vec![MANAGED.to_string()];
    if let Ok(rd) = fs::read_dir(MANAGED_DIR) {
        let mut v: Vec<String> = rd
            .flatten()
            .map(|e| e.path().to_string_lossy().into_owned())
            .filter(|p| p.ends_with(".json"))
            .collect();
        v.sort();
        files.extend(v);
    }
    files
}

/// The first `Bash(…)` ask rule in `files` that `command` may match. Wider than `matched_rules`, since a miss here would
/// skip a prompt: a rule also counts when it matches from the middle of a piece between separators, quoted or not.
pub(crate) fn rule_for(files: &[String], command: &str) -> Result<Option<String>, String> {
    for f in files {
        let read = fs::read(f);
        if !matches!(&read, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            && read.ok().and_then(|b| crate::hookio::parse(&b)).is_none()
        {
            return Err(format!("{f} can't be read, so its ask rules are unknown"));
        }
    }
    let rules = policy_rules(files);
    if let Some(r) = matched_rules(command, &rules).into_iter().next() {
        return Ok(Some(r));
    }
    let within = |p: &str| {
        let glob = p
            .strip_suffix(":*")
            .map_or_else(|| p.to_string(), |s| format!("{s}*"));
        let body = regex::escape(glob.trim_end_matches('*')).replace(r"\*", ".*");
        // A rule that doesn't end in `*` has to reach the end of the command, a redirection or a closing quote.
        let end = if glob.ends_with('*') {
            ""
        } else {
            r#"["']?\s*(?:$|[)`}]|[0-9]*[<>])"#
        };
        Regex::new(&format!(r"(?:^|[^\w./-]){body}{end}")).is_ok_and(|rx| {
            command
                .split(['\n', ';', '&', '|'])
                .any(|piece| rx.is_match(piece))
        })
    };
    Ok(rules.into_iter().map(|(p, _)| p).find(|p| within(p)))
}

/// `Bash(…)` ask rules of the managed policy files, as glob patterns (`:*` read as a trailing `*`).
fn policy_rules(files: &[String]) -> Vec<(String, Regex)> {
    let mut out = Vec::new();
    for f in files {
        let Some(v) = fs::read(f).ok().and_then(|b| crate::hookio::parse(&b)) else {
            continue;
        };
        let Some(ask) = v.pointer("/permissions/ask").and_then(Value::as_array) else {
            continue;
        };
        for r in ask.iter().filter_map(Value::as_str) {
            let Some(p) = r.strip_prefix("Bash(").and_then(|r| r.strip_suffix(')')) else {
                continue;
            };
            let glob = p
                .strip_suffix(":*")
                .map_or_else(|| p.to_string(), |s| format!("{s}*"));
            let rx = format!("^{}$", regex::escape(&glob).replace(r"\*", ".*"));
            if let Ok(rx) = Regex::new(&format!("(?s){rx}")) {
                out.push((p.to_string(), rx));
            }
        }
    }
    out
}

/// `words` from the command a policy rule names: without the shell keywords, `VAR=value` assignments and
/// `time`/`nice`/`timeout` wrappers before it. An assignment is one word whatever its value holds (`T="$(gh auth token)"`).
fn command_words(words: &[String]) -> &[String] {
    let mut w = words;
    while let Some(first) = w.first() {
        let word = |i: usize| w.get(i).map_or("", String::as_str);
        let skip = match first.as_str() {
            k if KEYWORDS.contains(&k) || ASSIGN_RE.is_match(k) => 1,
            "time" => 1,
            "nice" if word(1) == "-n" => 3,
            "nice" => 1,
            "timeout" if DURATION_RE.is_match(word(1)) => 2,
            _ => break,
        };
        w = &w[skip.min(w.len())..];
    }
    w
}

/// The simple commands in `command` (heredoc bodies already removed) as Claude Code splits them for rule matching:
/// quoting honoured, split at operators, commands inside `$(…)`, backticks and process substitutions included.
fn simple_commands(command: &str, depth: usize, out: &mut Vec<String>) {
    use crate::shell_words;
    if depth > 8 {
        return;
    }
    for inner in shell_words::substitutions(command, "$`<>") {
        simple_commands(&inner, depth + 1, out);
    }
    let words = shell_words::words(command);
    out.extend(
        words
            .split(|w| shell_words::is_operator(w) || w == "\n")
            .map(|c| command_words(c).join(" "))
            .filter(|c| !c.is_empty()),
    );
}

/// The rules `command` matches as Claude Code matches them (seen in transcripts, not documented): one that starts with
/// `*` against the whole command without heredoc bodies, any other against each simple command.
fn matched_rules(command: &str, rules: &[(String, Regex)]) -> Vec<String> {
    use crate::shell_words;
    let mut bodies = Vec::new();
    let whole = shell_words::heredocs(command, Some(&mut bodies), &|_| true);
    let mut parts = Vec::new();
    simple_commands(&whole, 0, &mut parts);
    // The shell runs the substitutions in a body unless its delimiter is quoted (`<<'EOF'`).
    let quoted = whole.lines().flat_map(|line| {
        shell_words::heredoc_marks(line)
            .into_iter()
            .map(|(start, end, ..)| line[start..end].contains(['\'', '"', '\\']))
    });
    for (body, _) in bodies.iter().zip(quoted).filter(|(_, quoted)| !quoted) {
        for inner in shell_words::substitutions(body, "$`") {
            simple_commands(&inner, 1, &mut parts);
        }
    }
    rules
        .iter()
        .filter(|(p, rx)| {
            if p.starts_with('*') {
                rx.is_match(&whole)
            } else {
                parts.iter().any(|c| rx.is_match(c))
            }
        })
        .map(|(p, _)| p.clone())
        .collect()
}

fn cause_of(code: &str) -> String {
    if code.contains("policySettings") {
        "intune policy"
    } else if code == "hook:PreToolUse" {
        "hook (claude-guard)"
    } else if code.contains("projectSettings") {
        "project settings"
    } else if code.contains("localSettings") {
        "local settings"
    } else if code.contains("userSettings") {
        "user settings"
    } else if code.contains("safetyCheck") {
        "claude code safety check"
    } else if code.is_empty() {
        "other"
    } else {
        return code.to_string();
    }
    .to_string()
}

fn jsonl_files(
    dir: &std::path::Path,
    since: std::time::SystemTime,
    out: &mut Vec<std::path::PathBuf>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else {
            continue;
        };
        let p = e.path();
        if ft.is_dir() {
            jsonl_files(&p, since, out);
        } else if ft.is_file()
            && p.extension().is_some_and(|x| x == "jsonl")
            && e.metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t >= since)
        {
            out.push(p);
        }
    }
}

fn prompts(o: &Options, cutoff: &str, rules: &[(String, Regex)]) -> Vec<Prompt> {
    let since =
        std::time::SystemTime::now() - std::time::Duration::from_secs(o.days as u64 * 86_400);
    let mut files = Vec::new();
    jsonl_files(std::path::Path::new(&o.projects), since, &mut files);
    let mut out = Vec::new();
    for f in files {
        let Ok(text) = fs::read_to_string(&f) else {
            continue;
        };
        let mut calls: HashMap<String, (String, String)> = HashMap::new();
        for line in text.lines() {
            if !line.contains("\"tool_use\"") && !line.contains("permissionDecision") {
                continue;
            }
            let Ok(d) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            let Some(content) = d.pointer("/message/content").and_then(Value::as_array) else {
                continue;
            };
            for b in content {
                if b.get("type").and_then(Value::as_str) == Some("tool_use")
                    && let Some(id) = b.get("id").and_then(Value::as_str)
                {
                    let tool = b
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let cmd = b
                        .pointer("/input/command")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    calls.insert(id.to_string(), (tool, cmd));
                }
            }
            let Some(pd) = d.get("permissionDecision") else {
                continue;
            };
            let source = pd.get("source").and_then(Value::as_str).unwrap_or("");
            if !source.starts_with("user") {
                continue;
            }
            let time = d
                .get("timestamp")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if time.get(..10).is_some_and(|t| t < cutoff) {
                continue;
            }
            let id = content
                .iter()
                .find(|b| b.get("type").and_then(Value::as_str) == Some("tool_result"))
                .and_then(|b| b.get("tool_use_id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let (tool, cmd) = calls.get(id).cloned().unwrap_or_default();
            let cause = cause_of(pd.get("reasonCode").and_then(Value::as_str).unwrap_or(""));
            let mut matched = if cause == "intune policy" && tool == "Bash" {
                matched_rules(&cmd, rules)
            } else {
                Vec::new()
            };
            if cause == "intune policy" && matched.is_empty() && tool == "Bash" {
                matched.push(
                    "(no rule in today's policy matches: the policy may have changed since, or Claude Code read the command differently)".into(),
                );
            }
            out.push(Prompt {
                time,
                cause,
                rejected: source == "user_reject",
                tool: if tool.is_empty() { "?".into() } else { tool },
                command: crate::redact::command(&cmd),
                rules: matched,
            });
        }
    }
    out.sort_by(|a, b| a.time.cmp(&b.time));
    out
}

/// The decision log's lines since `cutoff`, as (verdict, rule, command or "") keyed for the join by
/// (session, logged command).
fn guard_log(path: &str, cutoff: &str) -> Vec<(String, String, String)> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| {
            v.get("time")
                .and_then(Value::as_str)
                .and_then(|t| t.get(..10))
                .is_some_and(|t| t >= cutoff)
        })
        .map(|v| {
            let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            (s("verdict"), s("rule"), s("command"))
        })
        .collect()
}

fn op_of(command: &str) -> String {
    if let Some(c) = AWS_OPTS_RE.captures(command) {
        return format!("aws {} {}", &c[1], &c[2]);
    }
    OP_RE
        .captures(command)
        .map(|c| {
            format!(
                "{}{}",
                &c[1],
                c[2].split_whitespace()
                    .fold(String::new(), |a, w| a + " " + w)
            )
        })
        .unwrap_or_else(|| {
            command
                .split_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        })
}

fn top<K: Ord + Clone>(counts: &BTreeMap<K, usize>, n: usize) -> Vec<(K, usize)> {
    let mut v: Vec<(K, usize)> = counts.iter().map(|(k, c)| (k.clone(), *c)).collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

fn cut(s: &str, n: usize) -> String {
    match s.char_indices().nth(n) {
        Some((i, _)) => format!("{}…", &s[..i]),
        None => s.to_string(),
    }
}

pub fn main(args: &[String]) -> i32 {
    let Some(o) = parse(args) else {
        return usage();
    };
    let cutoff = crate::utc_at(crate::now_secs() - o.days * 86_400)[..10].to_string();
    let rules = policy_rules(&o.policies);
    let ps = prompts(&o, &cutoff, &rules);
    let log = guard_log(&o.log, &cutoff);

    println!(
        "Approval prompts answered since {cutoff} ({} days), from {}",
        o.days, o.projects
    );
    let mut by_cause: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for p in &ps {
        let e = by_cause.entry(p.cause.clone()).or_default();
        e.0 += 1;
        e.1 += p.rejected as usize;
    }
    let mut causes: Vec<_> = by_cause.into_iter().collect();
    causes.sort_by_key(|c| std::cmp::Reverse(c.1.0));
    println!("\n  {:<26} {:>7} {:>9}", "cause", "prompts", "rejected");
    for (c, (n, r)) in &causes {
        println!("  {c:<26} {n:>7} {r:>9}");
    }
    println!("  {:<26} {:>7}", "total", ps.len());

    for (cause, _) in &causes {
        let sel: Vec<&Prompt> = ps.iter().filter(|p| &p.cause == cause).collect();
        let mut days: BTreeMap<String, usize> = BTreeMap::new();
        let mut ops: BTreeMap<String, usize> = BTreeMap::new();
        for p in &sel {
            *days
                .entry(p.time.get(..10).unwrap_or("?").to_string())
                .or_default() += 1;
            let op = if p.tool == "Bash" {
                op_of(&p.command)
            } else {
                p.tool.clone()
            };
            *ops.entry(op).or_default() += 1;
        }
        println!("\n{cause}: {} prompts", sel.len());
        let recent: Vec<String> = days
            .iter()
            .rev()
            .take(10)
            .map(|(d, n)| format!("{} {n}", &d[5..]))
            .collect();
        println!("  by day (newest first): {}", recent.join(", "));
        println!("  top commands:");
        for (op, n) in top(&ops, TOP) {
            println!("    {n:>5}  {op}");
        }
        if cause == "intune policy" {
            let mut rc: BTreeMap<String, usize> = BTreeMap::new();
            for p in &sel {
                for r in &p.rules {
                    *rc.entry(r.clone()).or_default() += 1;
                }
            }
            println!("  policy ask rules that matched:");
            for (r, n) in top(&rc, TOP) {
                println!("    {n:>5}  {r}");
            }
        }
    }

    println!(
        "\nclaude-guard decision log ({}): {} asks and blocks since {cutoff}",
        o.log,
        log.len()
    );
    let mut lr: BTreeMap<(String, String), usize> = BTreeMap::new();
    for (v, r, _) in &log {
        *lr.entry((v.clone(), r.clone())).or_default() += 1;
    }
    for ((v, r), n) in top(&lr, 25) {
        println!("    {n:>5}  {v:<13} {r}");
    }
    if log.is_empty() {
        println!(
            "    (empty: the log starts with this version, so older guard prompts show only above)"
        );
    }

    if o.list {
        let guard_rule: HashMap<&str, &str> = log
            .iter()
            .filter(|(_, _, c)| !c.is_empty())
            .map(|(_, r, c)| (c.as_str(), r.as_str()))
            .collect();
        println!("\nEvery prompt (oldest first):");
        for p in &ps {
            let why = if p.cause == "hook (claude-guard)" {
                guard_rule
                    .get(p.command.as_str())
                    .map_or(String::new(), |r| format!(" [{r}]"))
            } else if p.rules.is_empty() {
                String::new()
            } else {
                format!(" [{}]", p.rules.join(" | "))
            };
            println!(
                "  {} {}{} {}{}: {}",
                p.time.get(..16).unwrap_or(&p.time),
                p.cause,
                why,
                p.tool,
                if p.rejected { " (rejected)" } else { "" },
                cut(&p.command, LIST_CHARS)
            );
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_globs_match_parts_of_compound_commands() {
        let d = std::env::temp_dir().join(format!("claude-guard-asks-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let f = d.join("p.json");
        fs::write(
            &f,
            r#"{"permissions":{"ask":["Bash(aws * send*)","Bash(git push:*)","Read(x)"]}}"#,
        )
        .unwrap();
        let rules = policy_rules(&[f.to_string_lossy().into_owned()]);
        assert_eq!(rules.len(), 2);
        let m = matched_rules(
            "cd x && id=$(aws ssm send-command --instance-ids i-1) ; git push origin b",
            &rules,
        );
        assert_eq!(m, vec!["aws * send*".to_string(), "git push:*".to_string()]);
        assert!(matched_rules("aws s3 ls", &rules).is_empty());
        assert_eq!(
            matched_rules("B=x nice -n 10 git push origin b", &rules),
            vec!["git push:*".to_string()]
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn leading_star_rules_match_the_whole_command_without_heredoc_bodies() {
        let rule = |p: &str| {
            let rx = regex::escape(p).replace(r"\*", ".*");
            (p.to_string(), Regex::new(&format!("(?s)^{rx}$")).unwrap())
        };
        let rules = [rule("aws * set*"), rule("*aws * set*")];
        let star = vec!["*aws * set*".to_string()];
        for c in [
            // The words sit in two commands, so only the rule that starts with `*` sees both.
            "aws s3 ls s3://b | jq .x; echo set",
            "aws sts get-caller-identity\nnode x.js set-up",
            "cat > n.md <<EOF\nbody\nEOF\naws s3 ls; echo set",
        ] {
            assert_eq!(matched_rules(c, &rules), star, "{c}");
        }
        assert_eq!(matched_rules("aws x set-y", &rules).len(), 2);
        for c in [
            "aws s3 ls; cat > n.md <<'EOF'\necho set\nEOF",
            "cat > n.md <<-EOF\n\taws s3 ls set\n\tEOF\ngit status",
            "aws s3 ls; echo reset",
        ] {
            assert!(!matched_rules(c, &rules).contains(&star[0]), "{c}");
        }
    }

    /// The rules without a leading `*` that `command` matches, out of three.
    fn matches(command: &str) -> Vec<String> {
        let rules: Vec<(String, Regex)> = ["git push *:master", "gh run cancel*", "gh auth token*"]
            .iter()
            .map(|p| {
                let rx = regex::escape(p).replace(r"\*", ".*");
                (p.to_string(), Regex::new(&format!("(?s)^{rx}$")).unwrap())
            })
            .collect();
        matched_rules(command, &rules)
    }

    #[test]
    fn heredoc_bodies_are_dropped_before_the_command_is_split() {
        // The apostrophe in the body would open a quote that swallows the command after it.
        assert_eq!(
            matches("cat > n.md <<'E'\nit's here\nE\ngh run cancel 1"),
            ["gh run cancel*"]
        );
        assert!(matches("cat > n.md <<'E'\ngh run cancel 1\nE\nls").is_empty());
        // The shell runs a substitution in a body whose delimiter isn't quoted.
        assert_eq!(
            matches("cat <<'A' <<B\n$(gh auth token)\nA\n$(gh run cancel 1)\nB"),
            ["gh run cancel*"]
        );
    }

    #[test]
    fn shell_words_before_a_command_are_skipped() {
        for c in [
            "if true; then gh run cancel 1; fi",
            "if gh run cancel 1; then ls; fi",
            "if a; then b; elif ! gh run cancel 1; then c; fi",
            "if a; then b; else gh run cancel 1; fi",
            "for i in 1 2; do gh run cancel $i; done",
            "until gh run cancel 1; do sleep 1; done",
            "f() { gh run cancel 1; }",
            "if true; then X=1 timeout 9 gh run cancel 1; fi",
        ] {
            assert_eq!(matches(c), ["gh run cancel*"], "{c}");
        }
        for c in ["echo then gh run cancel 1", "rg do gh run cancel 1"] {
            assert!(matches(c).is_empty(), "{c}");
        }
    }

    #[test]
    fn an_assignment_from_a_substitution_is_one_piece() {
        for c in [
            r#"GH_TOKEN="$(gh auth token --user x)" gh run cancel 1"#,
            "GH_TOKEN=$(gh auth token --user x) gh run cancel 1",
            r#"A=1 GH_TOKEN="$(gh auth token --user x)" B='c d' nice -n 10 gh run cancel 1"#,
        ] {
            assert_eq!(matches(c), ["gh run cancel*", "gh auth token*"], "{c}");
        }
        assert_eq!(
            matches(r#"T="$(gh auth token --user x)"; ls"#),
            ["gh auth token*"]
        );
    }

    #[test]
    fn transcripts_give_prompts_with_cause() {
        let d = std::env::temp_dir().join(format!("claude-guard-asks-t-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("proj")).unwrap();
        let now = crate::utc_at(crate::now_secs());
        let lines = [
            r#"{"type":"assistant","message":{"content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"aws ssm send-command --instance-ids i-0abc12345678 --parameters commands=uptime"}}]}}"#.to_string(),
            format!(
                r#"{{"type":"user","timestamp":"{now}","message":{{"content":[{{"type":"tool_result","tool_use_id":"t1"}}]}},"permissionDecision":{{"decision":"accept","source":"user_temporary","reasonCode":"rule:policySettings"}}}}"#
            ),
            r#"{"type":"assistant","message":{"content":[{"type":"tool_use","id":"t2","name":"Bash","input":{"command":"git push origin main"}}]}}"#.to_string(),
            format!(
                r#"{{"type":"user","timestamp":"{now}","message":{{"content":[{{"type":"tool_result","tool_use_id":"t2"}}]}},"permissionDecision":{{"decision":"reject","source":"user_reject","reasonCode":"hook:PreToolUse"}}}}"#
            ),
            format!(
                r#"{{"type":"user","timestamp":"{now}","message":{{"content":[{{"type":"tool_result","tool_use_id":"t9"}}]}},"permissionDecision":{{"decision":"accept","source":"config","reasonType":"mode"}}}}"#
            ),
        ];
        fs::write(d.join("proj/s.jsonl"), lines.join("\n")).unwrap();
        let o = Options {
            days: 30,
            list: false,
            log: String::new(),
            projects: d.to_string_lossy().into_owned(),
            policies: Vec::new(),
        };
        let rules = vec![(
            "aws * send*".to_string(),
            Regex::new("(?s)^aws .* send.*$").unwrap(),
        )];
        let ps = prompts(&o, "2000-01-01", &rules);
        assert_eq!(ps.len(), 2);
        assert_eq!(ps[0].cause, "intune policy");
        assert_eq!(ps[0].rules, vec!["aws * send*".to_string()]);
        assert!(
            ps.iter()
                .any(|p| p.cause == "hook (claude-guard)" && p.rejected)
        );
        assert_eq!(op_of(&ps[0].command), "aws ssm send-command");
        let _ = fs::remove_dir_all(&d);
    }
}
