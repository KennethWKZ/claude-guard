//! `claude-guard permit`: a PermissionRequest hook for Bash that answers "allow" only when it can prove every
//! target of the command is non-prod, from the environment map (`~/.config/claude-guard/environments.toml`).
//! Anything else prints nothing, so the normal prompt shows. It never denies.
//!
//! Fails towards the prompt: bad input, a missing or invalid map, a panic or any error prints nothing, exit 0.
//!
//!   claude-guard permit [--map F] [--log F | --no-log] [--crash-log F]
//!   claude-guard permit --dry-run --command CMD --cwd DIR [--map F] [--crash-log F]   (never writes the log)

mod branch_delete;
pub(crate) mod command;
mod deploy;
pub mod github;
pub mod map;
mod public;
mod server;
mod words;

use crate::{hookio, quiet_panic};
use serde_json::Value;

pub const ALLOW: &str = r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}"#;

pub struct Options {
    pub map: String,
    pub log: Option<String>,
    pub crash_log: String,
    pub dry_run: bool,
    pub command: Option<String>,
    pub cwd: Option<String>,
    /// Settings files whose ask rules count, instead of the session's own (tests).
    pub settings: Option<Vec<String>>,
}

impl Options {
    /// The map lives in the real home folder from the user database, not `$HOME`: it widens what runs without a
    /// prompt, so a session started with another HOME (a repository's settings can set it) must not bring its own.
    fn defaults() -> Options {
        let home = crate::pwd::own_home().unwrap_or_else(crate::home);
        Options {
            map: format!("{home}/.config/claude-guard/environments.toml"),
            log: Some(format!(
                "{}/.local/state/claude-guard/permit.log",
                crate::home()
            )),
            crash_log: crate::bash::default_crash_log(),
            dry_run: false,
            command: None,
            cwd: None,
            settings: None,
        }
    }

    pub fn parse(args: &[String]) -> Option<Options> {
        let mut o = Options::defaults();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--map" => o.map = it.next()?.clone(),
                "--log" => o.log = Some(it.next()?.clone()),
                "--no-log" => o.log = None,
                "--crash-log" => o.crash_log = it.next()?.clone(),
                "--settings" => o.settings.get_or_insert_default().push(it.next()?.clone()),
                "--dry-run" => o.dry_run = true,
                "--command" => o.command = Some(it.next()?.clone()),
                "--cwd" => o.cwd = Some(it.next()?.clone()),
                _ => return None,
            }
        }
        if o.dry_run != (o.command.is_some() && o.cwd.is_some()) {
            return None;
        }
        if o.dry_run {
            o.log = None;
        }
        Some(o)
    }
}

#[derive(Debug, Default)]
pub struct Outcome {
    pub allow: bool,
    pub reason: String,
    pub rule: String,
    pub target: String,
    session: String,
    agent: String,
    cwd: String,
    command: String,
    /// claude-guard bash would ask or block: log only the command's hash.
    flagged: bool,
    /// No map: permit is off and writes nothing.
    quiet: bool,
}

impl Outcome {
    fn prompt(reason: impl Into<String>) -> Outcome {
        Outcome {
            reason: reason.into(),
            ..Outcome::default()
        }
    }
}

fn str_field(obj: &serde_json::Map<String, Value>, k: &str) -> String {
    obj.get(k)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// The decision for one hook input.
pub fn decide(input: &[u8], opts: &Options) -> Outcome {
    use_map(&opts.map);
    let Some(Value::Object(obj)) = hookio::parse(input) else {
        return Outcome::prompt("input isn't a JSON object");
    };
    let ids = |mut o: Outcome| {
        o.session = str_field(&obj, "session_id");
        o.agent = str_field(&obj, "agent_id");
        o.cwd = str_field(&obj, "cwd");
        o
    };
    if obj.get("hook_event_name").and_then(Value::as_str) != Some("PermissionRequest") {
        return ids(Outcome::prompt("not a PermissionRequest"));
    }
    if obj.get("tool_name").and_then(Value::as_str) != Some("Bash") {
        let mut o = Outcome::prompt("not a Bash call");
        o.quiet = true;
        return ids(o);
    }
    let command = obj
        .get("tool_input")
        .and_then(|t| t.get("command"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let cwd = obj.get("cwd").and_then(Value::as_str).unwrap_or_default();
    let mut out = ids(decide_command(command, cwd, input, opts));
    out.command = command.to_string();
    out
}

thread_local! {
    /// The map in use when it isn't the installed one.
    static MAP: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

pub fn use_map(path: &str) {
    MAP.with(|m| *m.borrow_mut() = Some(path.to_string()));
}

/// Whether the map lists the script at `file` (canonical) and every one of `runs` (the arguments of each) is for a
/// non-prod environment, in a `command` that doesn't name prod: then a run of it is permit's to judge. Never with permit
/// off.
pub fn lists_nonprod_runs(file: &std::path::Path, runs: &[Vec<String>], command: &str) -> bool {
    if std::env::var("CLAUDE_GUARD_PERMIT").is_ok_and(|v| v == "off") {
        return false;
    }
    let path = MAP
        .with(|m| m.borrow().clone())
        .unwrap_or_else(|| Options::defaults().map);
    match map::load(&path) {
        map::Load::Ready(map) if map.enabled && !map.scripts.is_empty() => {
            command::names_prod(command).is_ok()
                && command::listed_for_nonprod(&mut command::Ctx::new(&map), file, runs)
        }
        _ => false,
    }
}

fn decide_command(command: &str, cwd: &str, input: &[u8], opts: &Options) -> Outcome {
    if command.trim().is_empty() {
        return Outcome::prompt("no command");
    }
    if std::env::var("CLAUDE_GUARD_PERMIT").is_ok_and(|v| v == "off") {
        return Outcome::prompt("CLAUDE_GUARD_PERMIT=off");
    }
    if !cwd.starts_with('/') {
        return Outcome::prompt("no absolute cwd");
    }
    let map = match map::load(&opts.map) {
        map::Load::Missing => {
            let mut o = Outcome::prompt("no map");
            o.quiet = true;
            return o;
        }
        map::Load::Invalid(e) => {
            if let Some(log) = &opts.log {
                log_map_error(log, &e);
            }
            return Outcome::prompt(format!("the map is invalid: {e}"));
        }
        map::Load::Ready(m) => m,
    };
    if !map.enabled {
        return Outcome::prompt("enabled = false in the map");
    }
    if is_subagent(input) {
        let deleted = merged_deletes(command, cwd, input, &map, opts);
        if let Ok(found) = deleted {
            return allowed("a merged branch the map lets a subagent delete", &found);
        }
        return match github_writes(command, cwd, input, &map, opts) {
            Ok(found) => allowed("GitHub writes the map lets a subagent make", &found),
            Err(why) => Outcome::prompt(deleted.err().flatten().or(why).unwrap_or_else(|| {
                "a subagent's call (only GitHub writes the map names are approved)".into()
            })),
        };
    }
    let mut ctx = command::Ctx::new(&map);
    let found = match command::analyse(&mut ctx, command, std::path::Path::new(cwd)) {
        Ok(f) => f,
        Err(e) => {
            let listed = listed_deploys(command, cwd, input, &map, opts);
            if let Ok(found) = listed {
                return allowed("listed deploy scripts, from a current checkout", &found);
            }
            let deleted = merged_deletes(command, cwd, input, &map, opts);
            if let Ok(found) = deleted {
                return allowed("a branch origin has merged", &found);
            }
            let why = |l: Result<_, Option<String>>| l.err().flatten();
            let listed = why(listed).or(why(deleted));
            return match github_writes(command, cwd, input, &map, opts) {
                Ok(found) => allowed("GitHub writes the map lets through", &found),
                // About a listed deploy, else a GitHub write, else something the first reason says more about.
                Err(why) => Outcome::prompt(listed.or(why).unwrap_or(e)),
            };
        }
    };
    let mut v = crate::bash::decide(input, &opts.crash_log);
    let plain = command::without_rtk(command);
    if v.rule() == "wrapped-write" && plain != command {
        if let Some(mut payload) = hookio::parse(input) {
            payload["tool_input"]["command"] = Value::String(plain);
            v = crate::bash::decide(payload.to_string().as_bytes(), &opts.crash_log);
        }
    }
    if v != crate::bash::Verdict::Allow {
        let mut o = Outcome::prompt(format!(
            "claude-guard bash would not let it through ({})",
            v.rule()
        ));
        o.flagged = true;
        return o;
    }
    allowed(
        "every target is non-prod, or a listed server it only reads",
        &found,
    )
}

fn allowed(reason: &str, found: &[command::Found]) -> Outcome {
    let join = |f: &dyn Fn(&command::Found) -> &str| {
        let mut v: Vec<&str> = found.iter().map(f).collect();
        v.dedup();
        v.join("; ")
    };
    Outcome {
        allow: true,
        reason: reason.into(),
        rule: join(&|f| &f.rule),
        target: join(&|f| &f.target),
        ..Outcome::default()
    }
}

fn is_subagent(input: &[u8]) -> bool {
    hookio::parse(input).is_none_or(|v| v.get("agent_id").is_some_and(|a| !a.is_null()))
}

fn with_command(input: &[u8], command: &str) -> Option<Vec<u8>> {
    let mut payload = hookio::parse(input)?;
    payload["tool_input"]["command"] = Value::String(command.to_string());
    Some(payload.to_string().into_bytes())
}

/// The GitHub writes behind a permission dialog, when the map lets each through and nothing else in the command would
/// have asked: not claude-guard, and no ask rule in the settings the session obeys. Only under `bypassPermissions`,
/// where a dialog can come from nothing but a rule; in other modes it may be about any part of the command.
/// Err holds the reason, or None when the command has no GitHub write the map covers.
fn github_writes(
    command: &str,
    cwd: &str,
    input: &[u8],
    map: &map::Map,
    opts: &Options,
) -> Result<Vec<command::Found>, Option<String>> {
    let settled = github::settle(map, command, cwd, is_subagent(input))?;
    nothing_else_asks(
        "GitHub write",
        &settled.rest,
        command,
        cwd,
        input,
        map,
        opts,
    )?;
    Ok(settled.found)
}

/// The deploys behind a permission dialog, when each is a script the map lists and proves, nothing else in the command
/// would have asked, and the checkout is clean and current. Err as in `github_writes`.
fn listed_deploys(
    command: &str,
    cwd: &str,
    input: &[u8],
    map: &map::Map,
    opts: &Options,
) -> Result<Vec<command::Found>, Option<String>> {
    let (settled, checkout) = deploy::settle(map, command, cwd)?;
    nothing_else_asks("deploy", &settled.rest, command, cwd, input, map, opts)?;
    deploy::current(&checkout).map_err(Some)?;
    Ok(settled.found)
}

/// The branch delete behind a permission dialog, when the map covers the repository, nothing else in the command would have
/// asked, and origin has the branch's commits elsewhere. Err as in `github_writes`.
fn merged_deletes(
    command: &str,
    cwd: &str,
    input: &[u8],
    map: &map::Map,
    opts: &Options,
) -> Result<Vec<command::Found>, Option<String>> {
    let (settled, delete) = branch_delete::settle(map, command, cwd, is_subagent(input))?;
    nothing_else_asks(
        "branch delete",
        &settled.rest,
        command,
        cwd,
        input,
        map,
        opts,
    )?;
    Ok(vec![branch_delete::merged(&delete).map_err(Some)?])
}

/// Whether the dialog was only about the `what` taken out of the command to leave `rest`.
fn nothing_else_asks(
    what: &str,
    rest: &str,
    command: &str,
    cwd: &str,
    input: &[u8],
    map: &map::Map,
    opts: &Options,
) -> Result<(), Option<String>> {
    let no = |why: &str| Some(why.to_string());
    if crate::away::on() {
        return Err(no("the person is away, so only the pushes they named run"));
    }
    let mode = hookio::parse(input)
        .and_then(|v| Some(v.get("permission_mode")?.as_str()? == "bypassPermissions"));
    if mode != Some(true) {
        return Err(Some(format!(
            "a {what}, but the session isn't in bypassPermissions mode"
        )));
    }
    let v = crate::bash::decide(input, &opts.crash_log);
    // A subagent's ask comes as a block: that one is what the entries answer.
    if matches!(v, crate::bash::Verdict::Deny { .. }) && crate::bash::needs_the_person(&v).is_none()
    {
        return Err(no("claude-guard bash would not let it through"));
    }
    let left = with_command(input, rest).ok_or_else(|| no("input isn't a JSON object"))?;
    let v = crate::bash::decide(&left, &opts.crash_log);
    if v != crate::bash::Verdict::Allow {
        return Err(Some(format!(
            "besides the {what}, claude-guard bash would stop it ({})",
            v.rule()
        )));
    }
    if public::problem(map, command, cwd).is_some() {
        return Err(no("the text it posts needs a look first"));
    }
    let files = opts
        .settings
        .clone()
        .unwrap_or_else(|| github::settings_files(cwd));
    match crate::asks::rule_for(&files, rest) {
        Ok(None) => Ok(()),
        Ok(Some(r)) => Err(Some(format!(
            "besides the {what}, the ask rule {r} matches"
        ))),
        Err(e) => Err(Some(e)),
    }
}

/// For the bash hook: the ask `v` with the GitHub writes the map lets through taken out of it. Allow when it was about
/// nothing else; a block with the form to send when only `push.followTags` stands in the way. Where an entry lets
/// subagents push, their push of a pipeline file is blocked, to any branch.
pub fn settled(
    v: crate::bash::Verdict,
    input: &[u8],
    map: Option<&str>,
    crash_log: &str,
) -> crate::bash::Verdict {
    use crate::bash::Verdict;
    let push = matches!(
        v.rule(),
        "git-deploy-push" | "git-push-unknown" | "wrapped-write"
    );
    let off = std::env::var("CLAUDE_GUARD_PERMIT").is_ok_and(|v| v == "off");
    let subagent = is_subagent(input);
    let asks = push && crate::bash::needs_the_person(&v).is_some();
    if off || !(asks || subagent && v == Verdict::Allow) || crate::away::on() {
        return v;
    }
    let path = map.map_or_else(|| Options::defaults().map, str::to_string);
    let (map::Load::Ready(map), Some(Value::Object(obj))) =
        (map::load(&path), hookio::parse(input))
    else {
        return v;
    };
    if !map.enabled {
        return v;
    }
    let command = obj
        .get("tool_input")
        .and_then(|t| t.get("command"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    match github::settle(&map, command, &str_field(&obj, "cwd"), subagent) {
        Err(Some(e)) if e.ends_with(github::STARTS_PIPELINES) => Verdict::Deny {
            reason: format!(
                "claude-guard bash: {e}. A subagent doesn't push that: report it, and the main session pushes it."
            ),
            crash: false,
        },
        Err(Some(e)) if e == github::ON_ITS_OWN => Verdict::Deny {
            reason: format!(
                "claude-guard bash: {e}. Do the rest first, then send the push by itself."
            ),
            crash: false,
        },
        _ if !asks => v,
        Ok(s) => match with_command(input, &s.rest) {
            Some(rest) if crate::bash::decide(&rest, crash_log) == Verdict::Allow => Verdict::Allow,
            _ => v,
        },
        Err(Some(e)) if e == github::FOLLOWS_TAGS => Verdict::Deny {
            reason: format!(
                "claude-guard bash: {e}, and a tag can start a release. Send the same push with --no-follow-tags: git push --no-follow-tags REMOTE BRANCH. It then runs without asking."
            ),
            crash: false,
        },
        Err(_) => v,
    }
}

/// How the block of a listed deploy in the wrong shape starts.
pub const OWN_COMMAND: &str = "nothing ran: a listed deploy goes in a command of its own";

/// For the bash hook: `v`, or a block with the command to send instead when the command runs a listed deploy in a shape
/// permit doesn't approve. The agent sends that one, and no dialog shows. In any doubt `v`, so the person is asked.
pub fn deploy_shape(
    v: crate::bash::Verdict,
    input: &[u8],
    map: Option<&str>,
) -> crate::bash::Verdict {
    use crate::bash::Verdict;
    let off = std::env::var("CLAUDE_GUARD_PERMIT").is_ok_and(|v| v == "off");
    if off || matches!(v, Verdict::Deny { .. } | Verdict::Pip) || is_subagent(input) {
        return v;
    }
    let path = map.map_or_else(|| Options::defaults().map, str::to_string);
    let (map::Load::Ready(map), Some(Value::Object(obj))) =
        (map::load(&path), hookio::parse(input))
    else {
        return v;
    };
    // Only where permit would answer for the command it gives back.
    let answers = obj.get("permission_mode").and_then(Value::as_str) == Some("bypassPermissions");
    if !map.enabled || map.deploys.is_empty() || !answers || crate::away::on() {
        return v;
    }
    let command = obj
        .get("tool_input")
        .and_then(|t| t.get("command"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let send = deploy::instead(
        &map,
        command,
        &str_field(&obj, "cwd"),
        &str_field(&obj, "session_id"),
    );
    let how = match send.as_slice() {
        [] => return v,
        [one] => format!("Send exactly this:\n\n{one}\n\n"),
        many => format!(
            "Send these one at a time, each only after the one before printed \"exit 0\":\n\n{}\n\n",
            many.join("\n\n")
        ),
    };
    Verdict::Deny {
        reason: format!(
            "claude-guard bash: {OWN_COMMAND}, and then runs without asking. {how}First run what stood before it (checks, git pull) in commands of their own; run what stood after it once it has finished."
        ),
        crash: false,
    }
}

/// For the bash hook: `v`, or what the person's check says about the text the command posts in public.
pub fn public_text(
    v: crate::bash::Verdict,
    input: &[u8],
    map: Option<&str>,
) -> crate::bash::Verdict {
    use crate::bash::Verdict;
    let path = map.map_or_else(|| Options::defaults().map, str::to_string);
    let (map::Load::Ready(map), Some(Value::Object(obj))) =
        (map::load(&path), hookio::parse(input))
    else {
        return v;
    };
    let command = obj
        .get("tool_input")
        .and_then(|t| t.get("command"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    if matches!(v, Verdict::Deny { .. } | Verdict::Pip) {
        return v;
    }
    let block = |why: String| Verdict::Deny {
        reason: format!("claude-guard bash: {PUBLIC_TEXT}: {why}"),
        crash: false,
    };
    let cwd = str_field(&obj, "cwd");
    let problem = std::iter::once(command.to_string())
        .chain(crate::bash::readings(command))
        .find_map(|c| public::problem(&map, &c, &cwd));
    match problem {
        None => v,
        Some(public::Problem::Refused(said)) => block(format!(
            "{said}. Reword it. If the repository is private, name it with -R owner/repo or have the user add it to [public_text]."
        )),
        Some(public::Problem::Unread(what)) => block(format!(
            "{what} can't be read before it is posted. Write the text to a file first, then post it with --body-file in a second command."
        )),
        Some(public::Problem::Failed(e)) if is_subagent(input) => {
            block(format!("{e}. Report it; the main session posts it."))
        }
        Some(public::Problem::Failed(e)) => Verdict::Ask {
            reason: format!(
                "claude-guard bash: {PUBLIC_TEXT}: {e}. Read the text before you approve."
            ),
        },
    }
}

/// Dependencies in a temp folder outside `[temp_deps]`: blocked, or logged to `log`.
pub fn temp_deps(
    v: crate::bash::Verdict,
    input: &[u8],
    found: &[crate::bash::temp_deps::Found],
    map: Option<&str>,
    log: Option<&str>,
) -> crate::bash::Verdict {
    use crate::bash::{Verdict, temp_deps::REASON};
    if found.is_empty() || matches!(v, Verdict::Deny { .. } | Verdict::Pip) {
        return v;
    }
    let path = map.map_or_else(|| Options::defaults().map, str::to_string);
    let map::Load::Ready(map) = map::load(&path) else {
        return v;
    };
    let Some(rule) = &map.temp_deps else {
        return v;
    };
    let Some(hit) = found.iter().find(|f| !rule.allows(&f.folder)) else {
        return v;
    };
    let reason = format!(
        "{REASON}: {} in {}. Use a folder of this shape instead: {}. A repository's own checkout or .claude/worktrees/<name> is fine too.",
        hit.what,
        hit.folder,
        rule.folders.join(", ").replace('*', "<name>")
    );
    if rule.block {
        return Verdict::Deny {
            reason: format!("claude-guard bash: {reason}"),
            crash: false,
        };
    }
    if let Some(log) = log {
        crate::bash::log_noted(log, input, &reason);
    }
    v
}

pub const PUBLIC_TEXT: &str = "text for a public GitHub page";

/// The map error once per distinct message (a stamp file next to the log), so a broken map doesn't fill the log.
fn log_map_error(log: &str, error: &str) {
    let stamp = format!("{log}.map-error");
    if std::fs::read_to_string(&stamp).is_ok_and(|s| s == error) {
        return;
    }
    let mut line = serde_json::Map::new();
    line.insert("time".into(), crate::prompt::local_time().into());
    line.insert("outcome".into(), "off".into());
    line.insert(
        "reason".into(),
        format!("the map is invalid: {error}").into(),
    );
    crate::logfile::append_retained(log, &Value::Object(line).to_string());
    let _ = std::fs::write(&stamp, error);
}

fn log_outcome(log: &str, o: &Outcome) {
    let mut line = serde_json::Map::new();
    line.insert("time".into(), crate::prompt::local_time().into());
    line.insert("session_id".into(), o.session.clone().into());
    if !o.agent.is_empty() {
        line.insert("agent_id".into(), o.agent.clone().into());
    }
    line.insert("cwd".into(), o.cwd.clone().into());
    line.insert(
        "outcome".into(),
        if o.allow { "allow" } else { "prompt" }.into(),
    );
    line.insert("reason".into(), crate::redact::command(&o.reason).into());
    if o.allow {
        line.insert("rule".into(), o.rule.clone().into());
        line.insert("target".into(), crate::redact::command(&o.target).into());
    }
    if o.flagged || crate::redact::has_secret(&o.command) {
        line.insert(
            "command_sha256".into(),
            crate::repo_read::sha256_hex(o.command.as_bytes()).into(),
        );
    } else {
        line.insert("command".into(), crate::redact::command(&o.command).into());
    }
    crate::logfile::append_retained(log, &Value::Object(line).to_string());
}

fn usage() -> i32 {
    eprintln!(
        "usage: claude-guard permit [--map F] [--log F | --no-log] [--crash-log F] | permit --dry-run --command CMD --cwd DIR [--map F] [--crash-log F]"
    );
    64
}

pub fn main(args: &[String]) -> i32 {
    let Some(opts) = Options::parse(args) else {
        return usage();
    };
    if opts.dry_run {
        // INFALLIBLE: parse requires both with --dry-run.
        let (cmd, cwd) = (opts.command.clone().unwrap(), opts.cwd.clone().unwrap());
        let input = serde_json::json!({
            "hook_event_name": "PermissionRequest",
            "tool_name": "Bash",
            "permission_mode": "bypassPermissions",
            "tool_input": {"command": cmd},
            "cwd": cwd,
        })
        .to_string();
        let o = quiet_panic::guarded(|| decide(input.as_bytes(), &opts))
            .unwrap_or_else(|()| Outcome::prompt(quiet_panic::panic_error()));
        if o.allow {
            println!("allow: {} -> {}", o.rule, o.target);
        } else {
            println!("prompt: {}", o.reason);
        }
        return 0;
    }
    let input = hookio::read_stdin();
    let o = quiet_panic::guarded(|| decide(&input, &opts))
        .unwrap_or_else(|()| Outcome::prompt(quiet_panic::panic_error()));
    if o.allow {
        println!("{ALLOW}");
    } else {
        // Nothing approved it: while the person is away the dialog would wait for hours.
        let answer = quiet_panic::guarded(|| crate::away::instead_of_a_dialog(&input, &o.reason));
        if let Some(line) =
            answer.unwrap_or_else(|()| crate::away::on().then(|| crate::away::FAILED.into()))
        {
            println!("{line}");
        }
    }
    if let (Some(log), false) = (&opts.log, o.quiet) {
        let _ = quiet_panic::guarded(|| log_outcome(log, &o));
    }
    0
}
