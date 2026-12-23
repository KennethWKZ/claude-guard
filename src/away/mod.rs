//! `claude-guard away`: while the person is away, every prompt nobody could answer is refused as "queued" and written
//! to a waiting list, so the session goes on with other work. docs/adr/0005-away-mode.md has the reasoning.
//!
//! It only ever makes the guard stricter, with one exception: pushes named at the start, which need Touch ID and the
//! person's own safe list (`push`). Anything it can't read or prove is queued.

mod push;
mod state;
mod touch_id;

use crate::bash::Verdict;
use crate::{hookio, prompt, quiet_panic, redact};
use serde_json::{Map, Value, json};
use state::{Lease, State};

pub use state::on;

const USAGE: &str = "usage: claude-guard away start LIMIT [--push OWNER/REPO:BRANCH]... | away status | away list | away off | away hook
  LIMIT: 90m, 8h, 1h30m, 2d, or `until 07:30`";

/// PermissionRequest's refusal when the check itself failed while the person is away.
pub const FAILED: &str = r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"claude-guard away: the check failed while the user is away, so this waits."}}}"#;

fn log_path() -> String {
    format!("{}/away.log", state::dir())
}

fn text(obj: &Map<String, Value>, key: &str) -> String {
    obj.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// One line in the log, which is also the waiting list.
fn record(input: &[u8], outcome: &str, why: &str, what: &str) {
    let obj = match hookio::parse(input) {
        Some(Value::Object(o)) => o,
        _ => Map::new(),
    };
    let line = json!({
        "time": prompt::local_time(),
        "outcome": outcome,
        "session_id": text(&obj, "session_id"),
        "cwd": text(&obj, "cwd"),
        "why": why,
        "what": redact::command(what),
    });
    crate::logfile::append_retained(&log_path(), &line.to_string());
}

fn when(state: &State) -> String {
    match state {
        State::On(l) => format!("until {}", state::clock(l.ends)),
        _ => "(the away record is damaged, so everything waits)".into(),
    }
}

fn queued(state: &State, reason: &str) -> String {
    format!(
        "Queued, not run: the user is away {} and can't approve it. It's on their waiting list (`claude-guard away list`). Go on with other work; don't retry it or reword it to get it through. Only if the reason below names a form the guard can read may you send that form instead. Why it needs them: {reason}",
        when(state)
    )
}

fn command_of(input: &[u8]) -> (String, String, bool) {
    let Some(Value::Object(o)) = hookio::parse(input) else {
        return Default::default();
    };
    let command = o
        .get("tool_input")
        .and_then(|t| t.get("command"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let subagent = o
        .get("agent_id")
        .is_some_and(|a| a.as_str() != Some("") && !a.is_null());
    (command, text(&o, "cwd"), subagent)
}

/// The push the command makes, when the person named it at the start and nothing else in the command needs them.
fn named_push(state: &State, input: &[u8]) -> Result<String, String> {
    let State::On(lease) = state else {
        return Err("no readable lease".into());
    };
    if lease.pushes.is_empty() {
        return Err("no push was named at the start".into());
    }
    let (command, cwd, subagent) = command_of(input);
    if subagent {
        return Err("a subagent's push".into());
    }
    push::covered(&lease.pushes, &command, &cwd)
}

/// The bash hook's verdict while the person is away: an ask becomes a refusal, or passes when it is a named push.
pub fn instead_of_asking(verdict: Verdict, input: &[u8]) -> Verdict {
    let Some(reason) = crate::bash::needs_the_person(&verdict) else {
        return verdict;
    };
    let state = state::now();
    if matches!(state, State::Off) {
        return verdict;
    }
    let (command, _, _) = command_of(input);
    let why = match named_push(&state, input) {
        Ok(target) => {
            record(input, "allowed", &format!("named push {target}"), &command);
            return Verdict::Allow;
        }
        Err(why) => why,
    };
    let rule = verdict.rule();
    record(input, "queued", rule, &command);
    let note =
        if rule == "git-deploy-push" && matches!(&state, State::On(l) if !l.pushes.is_empty()) {
            format!(" (not covered by the pushes named at the start: {why})")
        } else {
            String::new()
        };
    Verdict::Deny {
        reason: format!(
            "claude-guard away: {}",
            queued(&state, &format!("{reason}{note}"))
        ),
        crash: false,
    }
}

/// The PermissionRequest answer while the person is away, for a prompt nothing else approved: a JSON line, or None
/// when they are here.
pub fn instead_of_a_dialog(input: &[u8], why: &str) -> Option<String> {
    let state = state::now();
    if matches!(state, State::Off) {
        return None;
    }
    let (command, _, _) = command_of(input);
    let decision = match named_push(&state, input) {
        Ok(target) => {
            record(input, "allowed", &format!("named push {target}"), &command);
            json!({"behavior": "allow"})
        }
        Err(_) => {
            let tool = match hookio::parse(input) {
                Some(Value::Object(o)) => text(&o, "tool_name"),
                _ => String::new(),
            };
            let what = if command.is_empty() { &tool } else { &command };
            record(input, "queued", "permission rule", what);
            json!({"behavior": "deny", "message": format!("claude-guard away: {}", queued(&state, &format!("a permission rule asks before this {tool} call ({why})")))})
        }
    };
    Some(
        json!({"hookSpecificOutput": {"hookEventName": "PermissionRequest", "decision": decision}})
            .to_string(),
    )
}

/// What Claude wanted to ask, for the waiting list.
fn questions(o: &Map<String, Value>) -> Option<String> {
    let all = o.get("tool_input")?.get("questions")?.as_array()?;
    let texts: Vec<&str> = all.iter().filter_map(|q| q["question"].as_str()).collect();
    (!texts.is_empty()).then(|| texts.join(" / "))
}

/// PreToolUse on the tools that change files or wait for an answer. The away files are the person's alone at any
/// time; the guard's own files, any Claude Code settings file, and questions wait while they are away.
fn hook(input: &[u8]) -> Option<String> {
    let Some(Value::Object(o)) = hookio::parse(input) else {
        return None;
    };
    let tool = text(&o, "tool_name");
    let path = ["file_path", "notebook_path"]
        .iter()
        .find_map(|k| o.get("tool_input")?.get(k)?.as_str())
        .map(|p| crate::pyfs::normpath(&crate::pyfs::join(&text(&o, "cwd"), p)));
    if let Some(p) = &path {
        if crate::bash::is_away_file(p) {
            return Some(format!(
                "claude-guard away: {p} decides what may run while the user is away, so only they change it. Give them the change to make."
            ));
        }
    }
    let state = state::now();
    if matches!(state, State::Off) {
        return None;
    }
    let (what, reason) = match (&path, tool.as_str()) {
        (Some(p), _) if crate::bash::is_guard_file(p) => (
            p.clone(),
            format!("{p} can switch the guard off, so it never changes while they are away"),
        ),
        (_, "AskUserQuestion") => (
            questions(&o).unwrap_or_else(|| tool.clone()),
            "nobody can answer. Make the choice yourself if it can be undone, and note why; if it can't, leave it for them".into(),
        ),
        (_, "ExitPlanMode") => (
            tool.clone(),
            "nobody can approve the plan. Leave it for them; don't start on it".into(),
        ),
        _ => return None,
    };
    record(input, "queued", &tool, &what);
    Some(format!("claude-guard away: {}", queued(&state, &reason)))
}

/// What the settings lack for away mode to hold: each hook, as the settings line to add.
fn missing_hooks(settings: &str) -> Vec<&'static str> {
    let v: Value = serde_json::from_str(settings).unwrap_or(Value::Null);
    if v["disableAllHooks"] == Value::Bool(true) {
        return vec!["`disableAllHooks` is on: turn it off"];
    }
    let has = |event: &str, end: &str, tools: &[&str]| {
        v["hooks"][event].as_array().is_some_and(|groups| {
            tools.iter().all(|tool| {
                groups.iter().any(|g| {
                    let m = g["matcher"].as_str().unwrap_or("");
                    let fits = m.is_empty() || m == "*" || m.split('|').any(|x| x == *tool);
                    fits && g["hooks"].as_array().is_some_and(|hs| {
                        hs.iter().any(|h| {
                            h["command"]
                                .as_str()
                                .is_some_and(|c| c.trim_end().ends_with(end))
                        })
                    })
                })
            })
        })
    };
    let mut out = Vec::new();
    if !has("PreToolUse", "claude-guard bash", &["Bash"]) {
        out.push("PreToolUse, matcher `Bash`: `claude-guard bash`");
    }
    if !has("PermissionRequest", "claude-guard permit", &["Bash"]) {
        out.push("PermissionRequest, matcher `*`: `claude-guard permit`");
    }
    if !has(
        "PreToolUse",
        "claude-guard away hook",
        &[
            "Edit",
            "Write",
            "NotebookEdit",
            "AskUserQuestion",
            "ExitPlanMode",
        ],
    ) {
        out.push("PreToolUse, matcher `Edit|Write|NotebookEdit|AskUserQuestion|ExitPlanMode`: `claude-guard away hook`");
    }
    out
}

fn start(args: &[String]) -> Result<String, String> {
    let now = crate::now_secs();
    let mut limit: Vec<&str> = Vec::new();
    let mut pushes: Vec<(String, String)> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--push" {
            let named = it.next().ok_or("--push needs OWNER/REPO:BRANCH")?;
            let pair = named
                .rsplit_once(':')
                .map(|(r, b)| (r.to_string(), b.to_string()))
                .ok_or_else(|| format!("{named} isn't OWNER/REPO:BRANCH"))?;
            if !pushes.contains(&pair) {
                pushes.push(pair);
            }
        } else if a.starts_with('-') {
            return Err(format!("unknown option {a}\n{USAGE}"));
        } else {
            limit.push(a);
        }
    }
    let ends = state::limit(&limit.join(" "), now).ok_or_else(|| {
        format!("say how long you're away, for example 8h or `until 07:30`\n{USAGE}")
    })?;
    let settings = std::fs::read_to_string(format!("{}/.claude/settings.json", crate::home()))
        .map_err(|e| format!("can't read ~/.claude/settings.json: {e}"))?;
    let missing = missing_hooks(&settings);
    if !missing.is_empty() {
        return Err(format!(
            "not started: without these in ~/.claude/settings.json a prompt could still stop the session:\n  {}",
            missing.join("\n  ")
        ));
    }
    let named = push::check_named(&pushes)?;
    if !pushes.is_empty() {
        touch_id::ask(&format!(
            "let Claude push to {named} without asking until {}",
            state::clock(ends)
        ))
        .map_err(|e| format!("not started: {e}"))?;
    }
    state::save(&Lease {
        started: now,
        ends,
        pushes: pushes.clone(),
    })
    .map_err(|e| format!("not started: {e}"))?;
    let mut out = format!(
        "Away until {} ({}). Every prompt waits on the list instead of stopping the session.",
        state::clock(ends),
        state::span(ends - now)
    );
    if !pushes.is_empty() {
        out.push_str(&format!("\nPushes that run: {named}."));
    }
    out.push_str("\nBack early: claude-guard away off");
    Ok(out)
}

/// The log's lines since `from`, newest last, each distinct request once with how often it came.
fn entries(from: i64) -> Vec<(Value, usize)> {
    let mut out: Vec<(Value, usize)> = Vec::new();
    let since = prompt::local_time_at(from);
    for line in std::fs::read_to_string(log_path())
        .unwrap_or_default()
        .lines()
    {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if v["time"].as_str().unwrap_or_default() < since.as_str() {
            continue;
        }
        let same = |o: &Value| {
            ["outcome", "session_id", "cwd", "what"]
                .iter()
                .all(|k| o[k] == v[k])
        };
        match out.iter_mut().find(|(o, _)| same(o)) {
            Some((_, n)) => *n += 1,
            None => out.push((v, 1)),
        }
    }
    out
}

fn list() -> String {
    let Some(from) = state::last_start() else {
        return "Nothing is waiting: away mode hasn't been used yet.".into();
    };
    let all = entries(from);
    let show = |outcome: &str| -> Vec<String> {
        all.iter()
            .filter(|(v, _)| v["outcome"] == outcome)
            .map(|(v, n)| {
                let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
                let times = if *n > 1 {
                    format!(", {n} times")
                } else {
                    String::new()
                };
                format!(
                    "- {} [{}{times}] in {}\n    {}",
                    s("time").get(11..16).unwrap_or_default(),
                    s("why"),
                    s("cwd"),
                    s("what")
                )
            })
            .collect()
    };
    let (waiting, ran) = (show("queued"), show("allowed"));
    let mut out = if waiting.is_empty() {
        "Nothing is waiting.".to_string()
    } else {
        format!(
            "Waiting for you ({}):\n{}",
            waiting.len(),
            waiting.join("\n")
        )
    };
    if !ran.is_empty() {
        out.push_str(&format!(
            "\nRan without asking ({}):\n{}",
            ran.len(),
            ran.join("\n")
        ));
    }
    out
}

fn status() -> (String, i32) {
    let waiting = state::last_start().map_or(0, |from| {
        entries(from)
            .iter()
            .filter(|(v, _)| v["outcome"] == "queued")
            .count()
    });
    match state::now() {
        State::Off => ("Away mode is off.".into(), 1),
        State::Doubt(why) => (
            format!(
                "Away mode can't be read ({why}), so every prompt waits. {waiting} waiting. Clear it: claude-guard away off"
            ),
            2,
        ),
        State::On(l) => {
            let pushes: Vec<String> = l.pushes.iter().map(|(r, b)| format!("{r}:{b}")).collect();
            (
                format!(
                    "Away until {} ({} left). Pushes that run: {}. {waiting} waiting.",
                    state::clock(l.ends),
                    state::span(l.ends - crate::now_secs()),
                    if pushes.is_empty() {
                        "none".into()
                    } else {
                        pushes.join(", ")
                    }
                ),
                0,
            )
        }
    }
}

pub fn main(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("start") => match start(&args[1..]) {
            Ok(m) => {
                println!("{m}");
                0
            }
            Err(e) => {
                eprintln!("claude-guard away: {e}");
                1
            }
        },
        Some("status") if args.len() == 1 => {
            let (m, code) = status();
            println!("{m}");
            code
        }
        Some("list") if args.len() == 1 => {
            println!("{}", list());
            0
        }
        Some("off") if args.len() == 1 => match state::clear() {
            Ok(()) => {
                println!("Away mode is off: prompts ask you again.\n{}", list());
                0
            }
            Err(e) => {
                eprintln!("claude-guard away: couldn't turn it off: {e}");
                1
            }
        },
        Some("hook") if args.len() == 1 => {
            let input = hookio::read_stdin();
            let refusal = quiet_panic::guarded(|| hook(&input)).unwrap_or_else(|()| {
                on().then(|| {
                    "claude-guard away: the check failed while the user is away, so this waits."
                        .into()
                })
            });
            if let Some(r) = refusal {
                println!("{}", hookio::deny_line(&r));
            }
            0
        }
        _ => {
            eprintln!("{USAGE}");
            64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_that_must_be_on() {
        let group =
            |m: &str, c: &str| json!({"matcher": m, "hooks": [{"type": "command", "command": c}]});
        let full = json!({"hooks": {
            "PreToolUse": [group("Bash", "/x/claude-guard bash"), group("Edit|Write|NotebookEdit|AskUserQuestion|ExitPlanMode", "/x/claude-guard away hook")],
            "PermissionRequest": [group("*", "/x/claude-guard permit")]}});
        assert!(missing_hooks(&full.to_string()).is_empty());
        for (event, i) in [
            ("PreToolUse", 0),
            ("PreToolUse", 1),
            ("PermissionRequest", 0),
        ] {
            let mut less = full.clone();
            less["hooks"][event].as_array_mut().unwrap().remove(i);
            assert_eq!(missing_hooks(&less.to_string()).len(), 1, "{event} {i}");
        }
        let mut narrow = full.clone();
        narrow["hooks"]["PreToolUse"][1]["matcher"] = "Edit|Write".into();
        assert_eq!(missing_hooks(&narrow.to_string()).len(), 1);
        let mut off = full;
        off["disableAllHooks"] = true.into();
        assert_eq!(missing_hooks(&off.to_string()).len(), 1);
        assert_eq!(missing_hooks("not json").len(), 3);
    }
}
