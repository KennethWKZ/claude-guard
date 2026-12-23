//! `claude-guard permit`: a PermissionRequest hook for Bash that answers "allow" only when it can prove every
//! target of the command is non-prod, from the environment map (`~/.config/claude-guard/environments.toml`).
//! Anything else prints nothing, so the normal prompt shows. It never denies.
//!
//! Fails towards the prompt: bad input, a missing or invalid map, a panic or any error prints nothing, exit 0.
//!
//!   claude-guard permit [--map F] [--log F | --no-log] [--crash-log F]
//!   claude-guard permit --dry-run --command CMD --cwd DIR [--map F] [--crash-log F]   (never writes the log)

pub(crate) mod command;
pub mod map;
mod server;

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
    if obj.get("agent_id").is_some_and(|a| a != &Value::Null) {
        return ids(Outcome::prompt(
            "a subagent's call (only the main session's are approved)",
        ));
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
    let mut ctx = command::Ctx::new(&map);
    let found = match command::analyse(&mut ctx, command, std::path::Path::new(cwd)) {
        Ok(f) => f,
        Err(e) => return Outcome::prompt(e),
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
    let join = |f: &dyn Fn(&command::Found) -> &str| {
        let mut v: Vec<&str> = found.iter().map(f).collect();
        v.dedup();
        v.join("; ")
    };
    Outcome {
        allow: true,
        reason: "every target is non-prod, or a listed server it only reads".into(),
        rule: join(&|f| &f.rule),
        target: join(&|f| &f.target),
        ..Outcome::default()
    }
}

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
