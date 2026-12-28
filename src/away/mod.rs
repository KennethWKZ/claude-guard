//! `claude-guard away`: while the person is away, every prompt nobody could answer is refused as "queued" and written
//! to a waiting list, so the session goes on with other work. docs/adr/0005-away-mode.md has the reasoning.
//!
//! It starts only with the person's finger on Touch ID. It only ever makes the guard stricter, with one exception: the
//! pushes chosen at the start, all on the person's own safe list (`push`). Anything it can't read or prove is queued.

mod push;
mod session;
mod state;
mod touch_id;

use crate::bash::Verdict;
use crate::{hookio, prompt, quiet_panic, redact};
use push::Asked;
use serde_json::{Map, Value, json};
use state::{Lease, State};

pub(crate) use push::is_pipeline_file;
pub use session::rules;
pub use state::on;

const USAGE: &str = "usage: claude-guard away start LIMIT [--push OWNER/REPO:BRANCH ... | --no-push] | away status | away list | away off | away hook
  LIMIT: 90m, 8h, 1h30m, 2d, or `until 07:30`
  Pushes that may run: the branches marked `default = true` in ~/.config/claude-guard/away-pushes.toml, or the ones
  named with --push instead; with either, `away/` branches in every repository on that list. --no-push: none.
  Every start needs Touch ID.";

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
    record_push(input, outcome, why, what, &[]);
}

/// `record`, with where the command pushes (`OWNER/REPO:BRANCH`).
fn record_push(input: &[u8], outcome: &str, why: &str, what: &str, to: &[String]) {
    let obj = match hookio::parse(input) {
        Some(Value::Object(o)) => o,
        _ => Map::new(),
    };
    let mut line = json!({
        "time": prompt::local_time(),
        "outcome": outcome,
        "session_id": text(&obj, "session_id"),
        "cwd": text(&obj, "cwd"),
        "why": why,
        "what": redact::command(what),
    });
    if !to.is_empty() {
        line["to"] = json!(to);
    }
    crate::logfile::append_retained(&log_path(), &line.to_string());
}

fn when(state: &State) -> String {
    match state {
        State::On(l) => format!("until {}", state::clock(l.ends)),
        _ => "(the away record is damaged, so everything waits)".into(),
    }
}

/// The form that passes for an ask that has one the refusal can give.
fn way_through(rule: &str) -> &'static str {
    match rule {
        "git-discard" => {
            " A form the guard can read: save the work first in the same command, `git stash push -u && ...`, then keep that stash and note it for them."
        }
        _ => "",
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
fn named_push(state: &State, input: &[u8]) -> Result<Vec<String>, String> {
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

fn let_through(input: &[u8], command: &str, to: &[String]) {
    let why = format!("named push {}", to.join(", "));
    record_push(input, "allowed", &why, command, to);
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
        Ok(to) => {
            let_through(input, &command, &to);
            return Verdict::Allow;
        }
        Err(why) => why,
    };
    let rule = verdict.rule();
    let opened_push = ["git-deploy-push", "git-away-push"].contains(&rule)
        && matches!(&state, State::On(l) if !l.pushes.is_empty());
    if opened_push && let Some(reason) = commit_first(input) {
        return Verdict::Deny {
            reason,
            crash: false,
        };
    }
    record(input, "queued", rule, &command);
    let note = if opened_push {
        format!(
            " (not one of the pushes opened at the start: {why}). A form that runs when the repository is one they opened: git push --no-follow-tags origin HEAD:away/<short-name>"
        )
    } else {
        String::new()
    };
    Verdict::Deny {
        reason: format!(
            "claude-guard away: {}",
            queued(&state, &format!("{reason}{note}{}", way_through(rule)))
        ),
        crash: false,
    }
}

/// A commit and a push in one command: sent back to be split, as the push can't be checked before its commit exists.
/// Nothing waits for the person, since the push alone is judged when it comes.
fn commit_first(input: &[u8]) -> Option<String> {
    let (command, cwd, subagent) = command_of(input);
    if subagent || !push::commits_too(&command) {
        return None;
    }
    let to = push::targets(&command, &cwd);
    record_push(input, "sent back", "a commit and a push", &command, &to);
    Some("claude-guard away: Not run, and not on the waiting list: a push is checked before the command starts, when its commit doesn't exist yet. Commit first, then send the push by itself as a second command: git push --no-follow-tags origin HEAD:away/<short-name>".into())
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
        Ok(to) => {
            let_through(input, &command, &to);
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
    if tool == "AskUserQuestion" {
        let what = questions(&o).unwrap_or_else(|| tool.clone());
        record(input, "asked", &tool, &what);
        return Some(format!(
            "claude-guard away: nobody can answer, the user is away {}. If the choice can be undone, take the option you'd recommend, carry on with it, and note why and how to undo it. If it can't, note it as waiting for them and go on with other work. Don't ask again.",
            when(&state)
        ));
    }
    let (what, reason) = match (&path, tool.as_str()) {
        (Some(p), _) if crate::bash::is_guard_file(p) => (
            p.clone(),
            format!("{p} can switch the guard off, so it never changes while they are away"),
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

/// Whether the settings run the command ending in `end` on `event`, for each of `tools`.
fn has_hook(settings: &Value, event: &str, end: &str, tools: &[&str]) -> bool {
    settings["hooks"][event].as_array().is_some_and(|groups| {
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
}

/// What the settings lack for sessions to carry on by themselves. Prompts are queued without these too, so a start
/// only mentions them.
fn missing_guidance(settings: &str) -> Vec<&'static str> {
    let v: Value = serde_json::from_str(settings).unwrap_or(Value::Null);
    let mut out = Vec::new();
    if !has_hook(&v, "SessionStart", "claude-guard husky", &["startup"])
        || !has_hook(&v, "PostToolUse", "claude-guard husky", &["Bash"])
    {
        out.push("SessionStart, and PostToolUse with matcher `Bash|EnterWorktree`: `claude-guard husky` (tells each session the rules)");
    }
    if !has_hook(&v, "Stop", "claude-guard away hook", &["Stop"]) {
        out.push(
            "Stop: `claude-guard away hook` (checks once that a session has nothing left to do)",
        );
    }
    out
}

/// What the settings lack for away mode to hold: each hook, as the settings line to add.
fn missing_hooks(settings: &str) -> Vec<&'static str> {
    let v: Value = serde_json::from_str(settings).unwrap_or(Value::Null);
    if v["disableAllHooks"] == Value::Bool(true) {
        return vec!["`disableAllHooks` is on: turn it off"];
    }
    let has = |event: &str, end: &str, tools: &[&str]| has_hook(&v, event, end, tools);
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

fn names(pushes: &[(String, String)]) -> String {
    let (own, named): (Vec<_>, Vec<_>) = pushes.iter().partition(|(_, b)| b == push::OWN_BRANCHES);
    let mut names: Vec<String> = named.iter().map(|(r, b)| format!("{r}:{b}")).collect();
    if !own.is_empty() {
        let repos: Vec<&str> = own.iter().map(|(r, _)| r.as_str()).collect();
        names.push(format!("away/ branches in {}", repos.join(", ")));
    }
    names.join(", ")
}

fn read_settings() -> Result<String, String> {
    std::fs::read_to_string(format!("{}/.claude/settings.json", crate::home()))
        .map_err(|e| format!("can't read ~/.claude/settings.json: {e}"))
}

/// The lease `args` ask for, checked as far as it goes without the person.
fn plan(args: &[String], now: i64) -> Result<Lease, String> {
    let mut limit: Vec<&str> = Vec::new();
    let mut named: Vec<(String, String)> = Vec::new();
    let mut none = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--push" {
            let push = it.next().ok_or("--push needs OWNER/REPO:BRANCH")?;
            let pair = push
                .rsplit_once(':')
                .map(|(r, b)| (r.to_string(), b.to_string()))
                .ok_or_else(|| format!("{push} isn't OWNER/REPO:BRANCH"))?;
            if !named.contains(&pair) {
                named.push(pair);
            }
        } else if a == "--no-push" {
            none = true;
        } else if a.starts_with('-') {
            return Err(format!("unknown option {a}\n{USAGE}"));
        } else {
            limit.push(a);
        }
    }
    let asked = match (none, named.is_empty()) {
        (true, false) => return Err("--push and --no-push don't go together".into()),
        (true, true) => Asked::None,
        (false, true) => Asked::Usual,
        (false, false) => Asked::Named(named),
    };
    let ends = state::limit(&limit.join(" "), now).ok_or_else(|| {
        format!("say how long you're away, for example 8h or `until 07:30`\n{USAGE}")
    })?;
    let missing = missing_hooks(&read_settings()?);
    if !missing.is_empty() {
        return Err(format!(
            "without these in ~/.claude/settings.json a prompt could still stop the session:\n  {}",
            missing.join("\n  ")
        ));
    }
    Ok(Lease {
        started: now,
        ends,
        pushes: push::chosen(asked)?,
    })
}

/// `finger` asks the person, with what they agree to; its error is a refusal.
fn start(
    args: &[String],
    finger: impl FnOnce(&str) -> Result<(), String>,
) -> Result<String, String> {
    let lease = plan(args, crate::now_secs())?;
    let (until, pushes) = (state::clock(lease.ends), names(&lease.pushes));
    finger(&if pushes.is_empty() {
        format!("turn on away mode until {until}, with no pushes")
    } else {
        format!("turn on away mode until {until} and let Claude push to {pushes} without asking")
    })?;
    session::forget();
    state::save(&lease).map_err(|e| e.to_string())?;
    let gaps = missing_guidance(&read_settings()?);
    Ok(format!(
        "Away until {until} ({}). Every prompt waits on the list instead of stopping the session.\n\
         Pushes that run: {}.\nBack early: claude-guard away off{}",
        state::span(lease.ends - lease.started),
        if pushes.is_empty() { "none" } else { &pushes },
        if gaps.is_empty() {
            String::new()
        } else {
            format!(
                "\nA session may still stop by itself, because ~/.claude/settings.json lacks:\n  {}",
                gaps.join("\n  ")
            )
        }
    ))
}

/// A request in the log: its first line, how often it came, and the place and time of its last line.
struct Entry {
    line: Value,
    times: usize,
    last: usize,
    last_clock: String,
}

impl Entry {
    fn is(&self, outcome: &str) -> bool {
        self.line["outcome"] == outcome
    }

    fn text(&self, key: &str) -> &str {
        self.line[key].as_str().unwrap_or_default()
    }

    /// Where it pushes, as (`OWNER/REPO`, `BRANCH`).
    fn pushes(&self) -> Vec<(&str, &str)> {
        let to = self.line["to"].as_array().map_or(&[][..], Vec::as_slice);
        to.iter()
            .filter_map(|t| t.as_str()?.split_once(':'))
            .collect()
    }

    fn shown(&self, mark: &str) -> String {
        format!(
            "- {} [{mark}] in {}\n    {}",
            clock_of(&self.line),
            self.text("cwd"),
            self.text("what")
        )
    }
}

/// `HH:MM` of a log line.
fn clock_of(line: &Value) -> &str {
    let time = line["time"].as_str().unwrap_or_default();
    time.get(11..16).unwrap_or_default()
}

/// The log's lines since `from`, newest last, each distinct request once.
fn entries(from: i64) -> Vec<Entry> {
    let mut out: Vec<Entry> = Vec::new();
    let since = prompt::local_time_at(from);
    for (at, line) in std::fs::read_to_string(log_path())
        .unwrap_or_default()
        .lines()
        .enumerate()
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
        match out.iter_mut().find(|e| same(&e.line)) {
            Some(e) => {
                e.times += 1;
                e.last = at;
                e.last_clock = clock_of(&v).to_string();
            }
            None => out.push(Entry {
                last_clock: clock_of(&v).to_string(),
                line: v,
                times: 1,
                last: at,
            }),
        }
    }
    out
}

/// What became of a push that was sent back, from what its session was let push after it. Let through isn't arrived:
/// the push can still fail.
enum Later<'a> {
    /// Every branch it names.
    Same(&'a Entry),
    OtherBranch(&'a Entry),
    Nothing,
}

fn later<'a>(sent: &Entry, all: &'a [Entry]) -> Later<'a> {
    let session = sent.text("session_id");
    let wanted = sent.pushes();
    let after: Vec<&Entry> = all
        .iter()
        .filter(|e| e.is("allowed") && e.last > sent.last)
        .filter(|e| !session.is_empty() && e.text("session_id") == session)
        .collect();
    let last = |fits: &dyn Fn(&(&str, &str)) -> bool| {
        let hits = after.iter().filter(|e| e.pushes().iter().any(fits));
        hits.max_by_key(|e| e.last).copied()
    };
    let same: Option<Vec<&Entry>> = wanted.iter().map(|w| last(&|p| p == w)).collect();
    if let Some(e) = same.and_then(|s| s.into_iter().max_by_key(|e| e.last)) {
        return Later::Same(e);
    }
    match last(&|p| wanted.iter().any(|w| w.0 == p.0)) {
        Some(e) => Later::OtherBranch(e),
        None => Later::Nothing,
    }
}

/// The sent-back part of the list, the ones to check first.
fn sent_back(all: &[Entry]) -> Option<String> {
    let branches = |e: &Entry| -> String {
        let names: Vec<&str> = e.pushes().iter().map(|p| p.1).collect();
        names.join(", ")
    };
    let (mut check, mut pushed) = (Vec::new(), Vec::new());
    for sent in all.iter().filter(|e| e.is("sent back")) {
        match later(sent, all) {
            Later::Same(e) => {
                let mark = format!("✓ {} let through at {}", branches(sent), e.last_clock);
                pushed.push(sent.shown(&mark));
            }
            Later::OtherBranch(e) => {
                let (to, time) = (branches(e), &e.last_clock);
                check.push(sent.shown(&format!("? same repo, other branch: {to} at {time}")));
            }
            Later::Nothing => check.push(sent.shown("no later push found")),
        }
    }
    let state = match check.len() {
        0 => "all pushed later".to_string(),
        n => format!("{n} to check"),
    };
    let lines = [check, pushed].concat();
    (!lines.is_empty()).then(|| {
        format!(
            "Sent back to be split ({}), {state}:\n{}",
            lines.len(),
            lines.join("\n")
        )
    })
}

fn list() -> String {
    let Some(from) = state::last_start() else {
        return "Nothing is waiting: away mode hasn't been used yet.".into();
    };
    let all = entries(from);
    let show = |outcome: &str| -> Vec<String> {
        all.iter()
            .filter(|e| e.is(outcome))
            .map(|e| match e.times {
                1 => e.shown(e.text("why")),
                n => e.shown(&format!("{}, {n} times", e.text("why"))),
            })
            .collect()
    };
    let (waiting, asked, ran) = (show("queued"), show("asked"), show("allowed"));
    let mut out = if waiting.is_empty() {
        "Nothing is waiting.".to_string()
    } else {
        format!(
            "Waiting for you ({}):\n{}",
            waiting.len(),
            waiting.join("\n")
        )
    };
    if let Some(part) = sent_back(&all) {
        out.push_str(&format!("\n{part}"));
    }
    if !asked.is_empty() {
        out.push_str(&format!(
            "\nAsked while you were away ({}); the session chose, or noted it as waiting:\n{}",
            asked.len(),
            asked.join("\n")
        ));
    }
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
        entries(from).iter().filter(|e| e.is("queued")).count()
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
            let pushes = names(&l.pushes);
            (
                format!(
                    "Away until {} ({} left). Pushes that run: {}. {waiting} waiting.",
                    state::clock(l.ends),
                    state::span(l.ends - crate::now_secs()),
                    if pushes.is_empty() { "none" } else { &pushes }
                ),
                0,
            )
        }
    }
}

pub fn main(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("start") => match start(&args[1..], touch_id::ask) {
            Ok(m) => {
                println!("{m}");
                0
            }
            Err(e) => {
                eprintln!("claude-guard away: not started: {e}");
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
            if session::is_stop(&input) {
                if let Ok(Some(line)) = quiet_panic::guarded(|| session::stop_check(&input)) {
                    println!("{line}");
                }
                return 0;
            }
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

    fn full_settings() -> Value {
        let group =
            |m: &str, c: &str| json!({"matcher": m, "hooks": [{"type": "command", "command": c}]});
        json!({"hooks": {
            "PreToolUse": [group("Bash", "/x/claude-guard bash"), group("Edit|Write|NotebookEdit|AskUserQuestion|ExitPlanMode", "/x/claude-guard away hook")],
            "PermissionRequest": [group("*", "/x/claude-guard permit")]}})
    }

    #[test]
    fn hooks_that_must_be_on() {
        let full = full_settings();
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

    #[test]
    fn hooks_a_start_only_mentions() {
        let group = |m: &str, c: &str| json!([{"matcher": m, "hooks": [{"type": "command", "command": c}]}]);
        let full = json!({"hooks": {
            "SessionStart": group("*", "/x/claude-guard husky"),
            "PostToolUse": group("Bash|EnterWorktree", "/x/claude-guard husky"),
            "Stop": [{"hooks": [{"type": "command", "command": "/x/claude-guard away hook"}]}]}});
        assert!(missing_guidance(&full.to_string()).is_empty());
        for event in ["SessionStart", "PostToolUse", "Stop"] {
            let mut less = full.clone();
            less["hooks"].as_object_mut().unwrap().remove(event);
            assert_eq!(missing_guidance(&less.to_string()).len(), 1, "{event}");
        }
    }

    const HOME_TEST: &str = "away::tests::start_in_a_home_of_its_own";

    /// `HOME` is the whole process's, so a start that gets its finger runs in a copy of this test program.
    #[test]
    #[ignore = "run by `a_start_needs_the_finger_and_opens_only_what_it_showed`"]
    fn start_in_a_home_of_its_own() {
        let (Ok(args), Ok(finger)) = (std::env::var("AWAY_ARGS"), std::env::var("AWAY_FINGER"))
        else {
            return;
        };
        let args: Vec<String> = args.split_whitespace().map(String::from).collect();
        let result = start(&args, |shown| {
            println!("\nasked: {shown}");
            match finger.as_str() {
                "yes" => Ok(()),
                _ => Err("no finger".into()),
            }
        });
        println!("\nresult: {result:?}");
    }

    struct Started {
        asked: Option<String>,
        ok: bool,
        text: String,
        lease: Option<Value>,
    }

    fn start_with(home: &str, args: &str, finger: &str) -> Started {
        let o = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", HOME_TEST, "--ignored", "--nocapture"])
            .env("HOME", home)
            .env("AWAY_ARGS", args)
            .env("AWAY_FINGER", finger)
            .output()
            .unwrap();
        let out = String::from_utf8_lossy(&o.stdout).into_owned();
        let line = |start: &str| {
            out.lines()
                .find_map(|l| l.strip_prefix(start).map(String::from))
        };
        let text = line("result: ").unwrap_or_else(|| panic!("{args}: {o:?}"));
        Started {
            asked: line("asked: "),
            ok: text.starts_with("Ok("),
            text,
            lease: std::fs::read_to_string(format!("{home}/.local/state/claude-guard/away.json"))
                .ok()
                .map(|t| serde_json::from_str(&t).unwrap()),
        }
    }

    #[test]
    fn a_start_needs_the_finger_and_opens_only_what_it_showed() {
        use std::os::unix::fs::PermissionsExt;
        let home = format!(
            "{}/claude-guard-away-start-{}",
            std::env::temp_dir().display(),
            std::process::id()
        );
        let put = |rel: &str, text: &str| {
            let path = format!("{home}/{rel}");
            std::fs::create_dir_all(std::path::Path::new(&path).parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        let _ = std::fs::remove_dir_all(&home);
        put(".claude/settings.json", &full_settings().to_string());
        const LIST: &str = ".config/claude-guard/away-pushes.toml";
        const LEASE: &str = ".local/state/claude-guard/away.json";
        let list = "schema = 1\n\
            [[push]]\nrepo = \"o/usual\"\nbranches = [\"main\"]\ndefault = true\n\
            [[push]]\nrepo = \"o/other\"\nbranches = [\"main\", \"dev\"]\n";
        let pushes = |s: &Started| -> Vec<String> {
            let lease = s.lease.as_ref().unwrap();
            let all = lease["pushes"].as_array().unwrap().iter();
            all.map(|p| {
                format!(
                    "{}:{}",
                    p["repo"].as_str().unwrap(),
                    p["branch"].as_str().unwrap()
                )
            })
            .collect()
        };

        let s = start_with(&home, "8h", "yes");
        assert!(s.ok && pushes(&s).is_empty(), "no safe list: {}", s.text);
        assert!(s.asked.unwrap().ends_with(", with no pushes"));

        put(LIST, list);
        const OWN: [&str; 2] = ["o/usual:away/*", "o/other:away/*"];
        for (args, named) in [
            ("1h30m", &["o/usual:main"][..]),
            ("until 07:30", &["o/usual:main"]),
            ("8h --push o/other:dev", &["o/other:dev"]),
            (
                "8h --push o/other:dev --push o/usual:main --push o/other:dev",
                &["o/other:dev", "o/usual:main"],
            ),
            ("8h --no-push", &[]),
        ] {
            std::fs::remove_file(format!("{home}/{LEASE}")).unwrap();
            let no = start_with(&home, args, "no");
            assert!(!no.ok && no.lease.is_none(), "{args}: {}", no.text);
            let s = start_with(&home, args, "yes");
            assert!(s.ok, "{args}: {}", s.text);
            let own = if named.is_empty() { &[][..] } else { &OWN };
            assert_eq!(pushes(&s), [named, own].concat(), "{args}");
            let said = if named.is_empty() {
                "none".to_string()
            } else {
                format!("{}, away/ branches in o/usual, o/other", named.join(", "))
            };
            let shown = match said.as_str() {
                "none" => ", with no pushes".to_string(),
                o => format!(" and let Claude push to {o} without asking"),
            };
            assert_eq!(s.asked, no.asked, "{args}");
            assert!(s.asked.unwrap().ends_with(&shown), "{args}");
            assert!(
                s.text.contains(&format!("Pushes that run: {said}.")),
                "{}",
                s.text
            );
        }
        let mode = std::fs::metadata(format!("{home}/{LEASE}"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);

        // Refused before anyone is asked, and what was running goes on as it was.
        let before = std::fs::read_to_string(format!("{home}/{LEASE}")).unwrap();
        let refused = |args: &str, why: &str| {
            let s = start_with(&home, args, "yes");
            assert!(!s.ok && s.asked.is_none(), "{args}: {}", s.text);
            assert!(s.text.contains(why), "{args}: {}", s.text);
        };
        refused("8h --push o/new:main", "isn't on your safe list");
        refused("8h --no-push --push o/usual:main", "don't go together");
        put(LIST, &list.replace("default = true", "default = \"yes\""));
        refused("8h", "start with --no-push");
        refused("8h --push o/usual:main", "push.default");
        assert_eq!(
            std::fs::read_to_string(format!("{home}/{LEASE}")).unwrap(),
            before
        );
        let s = start_with(&home, "8h --no-push", "yes");
        assert!(s.ok && pushes(&s).is_empty(), "{}", s.text);
        std::fs::remove_dir_all(&home).unwrap();
    }
}
