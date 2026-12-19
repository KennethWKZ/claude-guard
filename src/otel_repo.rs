//! Opt-in repository tag for Claude Code's OpenTelemetry export (`CLAUDE_GUARD_OTEL_REPO=1`).
//!
//! Claude Code's own events don't say which git repository a session works in. With the variable set to `1`, the
//! `session-name` hook also sends one `repo_context` log event: the session id, the trigger, and the `owner/name` of
//! the `origin` remote of the repository holding the hook's `cwd` (`other` for an owner outside
//! `CLAUDE_GUARD_OTEL_REPO_OWNERS`, every owner when that is unset, or a remote with no owner; `none` outside a
//! repository or without an `origin`). Nothing about prompts, files, branches or paths. It sends on SessionStart, and
//! on UserPromptSubmit only when the label differs from the last one sent for that session (the sender records the
//! label in `~/.local/state/claude-guard/otel-repo/` once the collector took it, so a failed send is retried on the
//! next prompt), so the headers helper doesn't run on every prompt. Only while
//! Claude Code's own log export is on (`CLAUDE_CODE_ENABLE_TELEMETRY=1`, `otlp` in `OTEL_LOGS_EXPORTER`, the SDK not
//! disabled), and only over https or to a loopback http endpoint, since the request carries auth headers.
//!
//! Claude Code doesn't pass `OTEL_*` variables to hooks, so an `OTEL_*` setting missing from the environment is read
//! from the `env` blocks of Claude Code's user settings and IT's managed settings (managed wins), never from a
//! project's own settings.
//!
//! The hook only reads a few files, then starts `claude-guard otel-repo-send` in its own session and returns: it
//! never waits on the network, and what it prints doesn't change. The sender posts OTLP/HTTP JSON through
//! `/usr/bin/curl` (its URL, headers and body fed on stdin, so none of them shows in the process list), at most 5 s,
//! no retries; the headers helper gets 20 s. Every failure, in the hook or the sender, is silent: nothing printed, nothing logged (a log line could
//! end up holding a header value), exit 0.

use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The hidden subcommand the hook starts detached.
pub const SEND_SUBCOMMAND: &str = "otel-repo-send";

/// An absolute path: a repository's settings can change `PATH` for hooks, and the request carries auth headers.
const CURL: &str = "/usr/bin/curl";
const POST_TIMEOUT_SECS: u64 = 5;
/// Generous: the sender is detached, and a sign-in helper that fetches a fresh token can take seconds on a cold start.
const HELPER_TIMEOUT: Duration = Duration::from_secs(20);
const HELPER_MAX_OUTPUT: u64 = 64 * 1024;
const PAYLOAD_MAX: u64 = 64 * 1024;
/// Files the hook reads (git config, `.git` files, its own state): anything else, a FIFO included, is skipped.
const FILE_MAX: u64 = 64 * 1024;
const STATE_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 3600);
const SETTINGS_MAX: u64 = 1024 * 1024;
/// IT's managed Claude Code settings on macOS: `managed-settings.json`, then the `managed-settings.d` drop-ins.
const MANAGED_DIR: &str = "/Library/Application Support/ClaudeCode";

/// Environment lookup, so tests can hand in their own.
type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

fn real_env(key: &str) -> Option<String> {
    std::env::var(key).ok()
}

/// The process environment, then, for `OTEL_*` keys only, Claude Code's user and managed settings: the keys Claude
/// Code leaves out of a hook's environment. Every other key comes from the environment alone, where Claude Code has
/// already applied the managed value.
fn hook_env() -> impl Fn(&str) -> Option<String> {
    let config = nonempty(real_env("CLAUDE_CONFIG_DIR"))
        .map(PathBuf::from)
        .or_else(|| nonempty(real_env("HOME")).map(|h| PathBuf::from(h).join(".claude")));
    let settings = settings_env(config.as_deref(), &managed_dir());
    move |k: &str| {
        nonempty(real_env(k)).or_else(|| {
            k.starts_with("OTEL_")
                .then(|| settings.get(k).cloned())
                .flatten()
        })
    }
}

/// Release builds always read the fixed path: a variable a repository's settings could set must never choose where
/// the endpoint, and so the auth headers, go. Debug builds (the tests) can point it at a test folder.
fn managed_dir() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(d) = nonempty(real_env("CLAUDE_GUARD_TEST_MANAGED_DIR")) {
        return PathBuf::from(d);
    }
    PathBuf::from(MANAGED_DIR)
}

/// The string values of the `env` blocks of `<config>/settings.json`, then `<managed>/managed-settings.json`, then
/// `<managed>/managed-settings.d/*.json` in name order; a later file wins. Unreadable or oversized files are skipped.
fn settings_env(config: Option<&Path>, managed: &Path) -> HashMap<String, String> {
    let mut files: Vec<PathBuf> = config
        .map(|c| c.join("settings.json"))
        .into_iter()
        .collect();
    files.push(managed.join("managed-settings.json"));
    let mut dropins: Vec<PathBuf> = std::fs::read_dir(managed.join("managed-settings.d"))
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .collect()
        })
        .unwrap_or_default();
    dropins.sort();
    files.extend(dropins);
    let mut env = HashMap::new();
    for f in files {
        let Ok(m) = std::fs::metadata(&f) else {
            continue;
        };
        if !m.is_file() || m.len() > SETTINGS_MAX {
            continue;
        }
        let Some(v) = std::fs::read(&f)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        else {
            continue;
        };
        if let Some(obj) = v.get("env").and_then(Value::as_object) {
            for (k, val) in obj {
                if let Some(s) = val.as_str() {
                    env.insert(k.clone(), s.to_string());
                }
            }
        }
    }
    env
}

/// An unset or blank variable counts as unset, as the OpenTelemetry SDKs read theirs.
fn nonempty(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.trim().is_empty())
}

/// `CLAUDE_GUARD_OTEL_REPO` is exactly `1`.
pub fn enabled() -> bool {
    std::env::var_os("CLAUDE_GUARD_OTEL_REPO").is_some_and(|v| v == "1")
}

/// Claude Code's own switches: telemetry on, logs exported over OTLP, the SDK not disabled.
fn telemetry_on(env: Env) -> bool {
    env("CLAUDE_CODE_ENABLE_TELEMETRY").is_some_and(|v| v.trim() == "1")
        && env("OTEL_LOGS_EXPORTER")
            .is_some_and(|v| v.split(',').any(|e| e.trim().eq_ignore_ascii_case("otlp")))
        && !env("OTEL_SDK_DISABLED").is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

/// Claude Code's session ids are UUIDs; this also makes the id safe as a file name.
fn valid_session(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A regular file of at most 64 KB, else None, so a FIFO or a huge file can't stall the hook.
fn read_small(p: &Path) -> Option<String> {
    let m = std::fs::metadata(p).ok()?;
    if !m.is_file() || m.len() > FILE_MAX {
        return None;
    }
    let mut buf = Vec::new();
    std::fs::File::open(p)
        .ok()?
        .take(FILE_MAX)
        .read_to_end(&mut buf)
        .ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn now_nanos() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
        .to_string()
}

// ---- The hook side: work out the repository, hand off, return. ----

/// Runs after `session-name` has printed its own line.
pub fn hook(input: &[u8]) {
    let Some(v) = crate::hookio::parse(input) else {
        return;
    };
    let field = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
    let trigger = field("hook_event_name");
    if !matches!(trigger.as_str(), "SessionStart" | "UserPromptSubmit") {
        return;
    }
    let session = field("session_id");
    let env = hook_env();
    if !valid_session(&session) || !telemetry_on(&env) || logs_endpoint(&env).is_none() {
        return;
    }
    // Taken before anything else, so the event carries the time of the prompt, not of the send.
    let time = now_nanos();
    let cwd = match field("cwd") {
        c if !c.is_empty() => PathBuf::from(c),
        _ => match std::env::current_dir() {
            Ok(d) => d,
            Err(_) => return,
        },
    };
    let owners = parse_owners(env("CLAUDE_GUARD_OTEL_REPO_OWNERS").as_deref());
    let repo = repo_label(&cwd, owners.as_deref());
    if !should_send(&trigger, &session, &repo, state_dir(&env).as_deref()) {
        return;
    }
    let payload = json!({
        "session_id": session,
        "repo": repo,
        "trigger": trigger,
        "time_unix_nano": time,
    });
    spawn_sender(payload.to_string().as_bytes());
}

fn state_dir(env: Env) -> Option<PathBuf> {
    nonempty(env("HOME")).map(|h| PathBuf::from(h).join(".local/state/claude-guard/otel-repo"))
}

/// SessionStart always sends; a prompt only when the label differs from the last one the collector took for the
/// session (without a state folder, never). SessionStart also drops records older than 7 days.
fn should_send(trigger: &str, session: &str, repo: &str, state: Option<&Path>) -> bool {
    let Some(dir) = state else {
        return trigger == "SessionStart";
    };
    if trigger == "SessionStart" {
        prune(dir);
        return true;
    }
    read_small(&dir.join(session)).is_none_or(|last| last != repo)
}

/// The sender's record of what the collector took, for `should_send`.
fn record(dir: &Path, session: &str, repo: &str) {
    let _ = std::fs::create_dir_all(dir);
    let _ = std::fs::write(dir.join(session), repo);
}

fn prune(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let old = e
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > STATE_MAX_AGE);
        if old {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Start the sender in a new session (no controlling terminal, its own process group), stdio away from the hook's
/// pipes, and don't wait for it: Claude Code waits for the hook's stdout to close.
fn spawn_sender(payload: &[u8]) {
    use std::os::unix::process::CommandExt;
    unsafe extern "C" {
        fn setsid() -> i32;
    }
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut cmd = Command::new(exe);
    cmd.arg(SEND_SUBCOMMAND)
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: runs in the forked child before exec; setsid is async-signal-safe and touches no parent state. It
    // can only fail if the child already leads a process group, which a fresh fork never does.
    unsafe {
        cmd.pre_exec(|| {
            setsid();
            Ok(())
        });
    }
    if let Ok(mut child) = cmd.spawn()
        && let Some(mut stdin) = child.stdin.take()
    {
        // A few hundred bytes: fits the pipe buffer, so this never blocks on the child.
        let _ = stdin.write_all(payload);
    }
}

// ---- Which repository: the `origin` remote of the repository holding `cwd`. ----

/// `owner/name`, `other` or `none`.
pub fn repo_label(cwd: &Path, owners: Option<&[String]>) -> String {
    let Some(url) = origin_url_for(cwd) else {
        return "none".into();
    };
    match normalise(&url) {
        Some((owner, name)) if owners.is_none_or(|list| list.contains(&owner)) => {
            format!("{owner}/{name}")
        }
        _ => "other".into(),
    }
}

/// `CLAUDE_GUARD_OTEL_REPO_OWNERS`: a comma list, lowercased. Unset or blank names no owner (every repository
/// `other`); `*` names every owner (None).
pub fn parse_owners(v: Option<&str>) -> Option<Vec<String>> {
    let list: Vec<String> = v
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    (!list.iter().any(|o| o == "*")).then_some(list)
}

fn origin_url_for(cwd: &Path) -> Option<String> {
    let git_dir = find_git_dir(cwd)?;
    origin_url(&read_small(&common_dir(&git_dir).join("config"))?)
}

/// The nearest `.git` from `start` up: a folder, or a file `gitdir: <path>` (linked worktrees, submodules).
fn find_git_dir(start: &Path) -> Option<PathBuf> {
    for dir in start.ancestors() {
        let dotgit = dir.join(".git");
        let Ok(meta) = std::fs::metadata(&dotgit) else {
            continue;
        };
        if meta.is_dir() {
            return Some(dotgit);
        }
        let text = read_small(&dotgit)?;
        let target = text.lines().next()?.strip_prefix("gitdir:")?.trim();
        return (!target.is_empty()).then(|| dir.join(target));
    }
    None
}

/// A linked worktree's git dir names the main repository's in `commondir`; its config lives there.
fn common_dir(git_dir: &Path) -> PathBuf {
    match read_small(&git_dir.join("commondir")) {
        Some(t) if !t.trim().is_empty() => git_dir.join(t.trim_end_matches(['\n', '\r'])),
        _ => git_dir.to_path_buf(),
    }
}

/// The last `url` under `[remote "origin"]` (or the old `[remote.origin]`), as `git config --get` reads it.
fn origin_url(config: &str) -> Option<String> {
    let mut in_origin = false;
    let mut url = None;
    for raw in config.lines() {
        let line = raw.trim_start();
        if let Some(header) = line.strip_prefix('[') {
            in_origin = section_is_origin(header);
            continue;
        }
        if !in_origin {
            continue;
        }
        let key_end = line
            .find(|c: char| c == '=' || c.is_whitespace())
            .unwrap_or(line.len());
        if !line[..key_end].eq_ignore_ascii_case("url") {
            continue;
        }
        if let Some(value) = line[key_end..].trim_start().strip_prefix('=') {
            url = Some(config_value(value));
        }
    }
    url.filter(|u| !u.is_empty())
}

/// The section header after `[`: `remote "origin"]` (section name in any case, subsection exact) or `remote.origin]`.
fn section_is_origin(header: &str) -> bool {
    let h = header.trim_start();
    let Some(after) = h
        .get(..6)
        .filter(|s| s.eq_ignore_ascii_case("remote"))
        .map(|_| &h[6..])
    else {
        return false;
    };
    if let Some(quoted) = after.trim_start().strip_prefix('"') {
        let mut sub = String::new();
        let mut chars = quoted.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => sub.extend(chars.next()),
                '"' => return sub == "origin" && chars.as_str().trim_start().starts_with(']'),
                c => sub.push(c),
            }
        }
        return false;
    }
    after
        .strip_prefix('.')
        .and_then(|rest| rest.split(']').next())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("origin"))
}

/// A git config value: quotes removed, escapes read, a `#` or `;` outside quotes starts a comment.
fn config_value(v: &str) -> String {
    let mut out = String::new();
    let mut quoted = false;
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => quoted = !quoted,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('b') => {
                    out.pop();
                }
                Some(c) => out.push(c),
                None => {}
            },
            '#' | ';' if !quoted => break,
            c => out.push(c),
        }
    }
    out.trim().to_string()
}

/// `(owner, name)`, lowercase, from `https://host/owner/name.git`, `ssh://git@host:22/owner/name`,
/// `git@host:owner/name.git`, `alias:owner/name` and the like. The owner is the first path segment and the name
/// the last (`group/sub/name` gives `group`, `name`). None for local paths, `file://` and anything else.
pub fn normalise(url: &str) -> Option<(String, String)> {
    let u = url.trim();
    let path = if let Some((scheme, rest)) = u.split_once("://") {
        if scheme.is_empty() || scheme.eq_ignore_ascii_case("file") {
            return None;
        }
        rest.split_once('/')?.1
    } else {
        // scp-like `[user@]host:path`; a colon after a slash is a local path, as git reads it.
        let colon = u.find(':')?;
        if colon == 0 || u[..colon].contains('/') {
            return None;
        }
        &u[colon + 1..]
    };
    let path = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_matches('/');
    let path = match path.len().checked_sub(4).and_then(|i| path.get(i..)) {
        Some(ext) if ext.eq_ignore_ascii_case(".git") => &path[..path.len() - 4],
        _ => path,
    };
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let (first, last) = (segments.first()?, segments.last()?);
    if segments.len() < 2 {
        return None;
    }
    let owner = first.trim_start_matches('~').to_ascii_lowercase();
    let name = last.to_ascii_lowercase();
    (segment_ok(&owner) && segment_ok(&name)).then_some((owner, name))
}

fn segment_ok(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// What `repo_label` can produce: `other`, `none` or a lowercase `owner/name`.
fn valid_repo(r: &str) -> bool {
    matches!(r, "other" | "none")
        || r.split_once('/').is_some_and(|(o, n)| {
            segment_ok(o) && segment_ok(n) && !r.bytes().any(|b| b.is_ascii_uppercase())
        })
}

// ---- The sender: a detached process, quiet whatever happens. ----

/// `claude-guard otel-repo-send`: the payload on stdin, always exit 0.
pub fn send_main() -> i32 {
    let mut payload = Vec::new();
    let _ = std::io::stdin().take(PAYLOAD_MAX).read_to_end(&mut payload);
    let _ = crate::quiet_panic::guarded(|| send(&payload, &hook_env()));
    0
}

struct Event {
    session_id: String,
    repo: String,
    trigger: String,
    time_unix_nano: String,
}

fn send(payload: &[u8], env: Env) -> Option<()> {
    let p: Value = serde_json::from_slice(payload).ok()?;
    let s = |k: &str| p.get(k).and_then(Value::as_str).map(str::to_string);
    let event = Event {
        session_id: s("session_id")?,
        repo: s("repo")?,
        trigger: s("trigger")?,
        time_unix_nano: s("time_unix_nano")
            .filter(|t| !t.is_empty() && t.len() <= 20 && t.bytes().all(|b| b.is_ascii_digit()))?,
    };
    // The subcommand is reachable by anything running as the user: send only what the hook could have built.
    if !valid_session(&event.session_id)
        || !valid_repo(&event.repo)
        || !matches!(event.trigger.as_str(), "SessionStart" | "UserPromptSubmit")
    {
        return None;
    }
    let url = logs_endpoint(env)?;
    let mut headers = parse_headers(env("OTEL_EXPORTER_OTLP_HEADERS").as_deref());
    merge_headers(
        &mut headers,
        parse_headers(env("OTEL_EXPORTER_OTLP_LOGS_HEADERS").as_deref()),
    );
    if let Some(helper) = nonempty(env("CLAUDE_GUARD_OTEL_HEADERS_HELPER")) {
        merge_headers(
            &mut headers,
            // A configured helper that fails means no auth: don't send an unauthenticated request.
            helper_headers(&helper, env("HOME").as_deref())?,
        );
    }
    let body = otlp_body(&event, &resource_attributes(env), &now_nanos());
    post(&curl_config(&url, &headers, &body))?;
    if let Some(dir) = state_dir(env) {
        record(&dir, &event.session_id, &event.repo);
    }
    Some(())
}

/// `OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` as given, else `OTEL_EXPORTER_OTLP_ENDPOINT` + `/v1/logs`; None when neither
/// is set, the URL isn't https or loopback http (the request carries auth headers), or the logs protocol is gRPC (this
/// sender speaks OTLP/HTTP only).
fn logs_endpoint(env: Env) -> Option<String> {
    let protocol = nonempty(env("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL"))
        .or_else(|| nonempty(env("OTEL_EXPORTER_OTLP_PROTOCOL")));
    if protocol.is_some_and(|p| p.trim().eq_ignore_ascii_case("grpc")) {
        return None;
    }
    let url = match nonempty(env("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT")) {
        Some(u) => u.trim().to_string(),
        None => format!(
            "{}/v1/logs",
            nonempty(env("OTEL_EXPORTER_OTLP_ENDPOINT"))?
                .trim()
                .trim_end_matches('/')
        ),
    };
    let lower = url.to_ascii_lowercase();
    let ok = lower.starts_with("https://")
        || lower
            .strip_prefix("http://")
            .is_some_and(loopback_authority);
    (ok && !url.chars().any(|c| c.is_control() || c.is_whitespace())).then_some(url)
}

/// The host of `rest` (a URL after its scheme, lowercased) is `localhost`, `127.0.0.1` or `[::1]`.
fn loopback_authority(rest: &str) -> bool {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = match host_port.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((h, after)) if after.is_empty() || after.starts_with(':') => h,
            _ => "",
        },
        None => host_port.split(':').next().unwrap_or(""),
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// `%XX` sequences decoded; anything else, a malformed `%` included, kept as is.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push((h * 16 + l) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The OpenTelemetry list format of `OTEL_EXPORTER_OTLP_HEADERS` and `OTEL_RESOURCE_ATTRIBUTES`: comma-separated
/// `key=value`, both trimmed, the value percent-decoded; an item without `=` or with an empty key is skipped.
fn parse_kv_list(s: &str) -> Vec<(String, String)> {
    s.split(',')
        .filter_map(|item| {
            let (k, v) = item.split_once('=')?;
            let k = k.trim();
            (!k.is_empty()).then(|| (k.to_string(), percent_decode(v.trim())))
        })
        .collect()
}

/// An HTTP token for the name, no control characters in the value; `Content-Type` stays ours.
fn valid_header(name: &str, value: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        && !name.eq_ignore_ascii_case("content-type")
        && !value.chars().any(char::is_control)
}

fn parse_headers(v: Option<&str>) -> Vec<(String, String)> {
    parse_kv_list(v.unwrap_or(""))
        .into_iter()
        .filter(|(k, v)| valid_header(k, v))
        .collect()
}

/// Later headers replace earlier ones of the same name (any case).
fn merge_headers(into: &mut Vec<(String, String)>, from: Vec<(String, String)>) {
    for (k, v) in from {
        into.retain(|(old, _)| !old.eq_ignore_ascii_case(&k));
        into.push((k, v));
    }
}

/// `service.name` is always `claude-code`, so the event joins Claude Code's own; then every pair from
/// `OTEL_RESOURCE_ATTRIBUTES` (a later key replaces an earlier one).
fn resource_attributes(env: Env) -> Vec<(String, String)> {
    let mut attrs = vec![("service.name".to_string(), "claude-code".to_string())];
    for (k, v) in parse_kv_list(env("OTEL_RESOURCE_ATTRIBUTES").as_deref().unwrap_or("")) {
        if k == "service.name" {
            continue;
        }
        attrs.retain(|(old, _)| *old != k);
        attrs.push((k, v));
    }
    attrs
}

fn expand_tilde(p: &str, home: Option<&str>) -> Option<PathBuf> {
    let path = if p == "~" {
        PathBuf::from(home?)
    } else if let Some(rest) = p.strip_prefix("~/") {
        Path::new(home?).join(rest)
    } else {
        PathBuf::from(p)
    };
    // Only absolute paths: a relative one would resolve inside whatever repository the session is in.
    path.is_absolute().then_some(path)
}

/// Run the headers helper (no shell, no arguments, 20 s at most) and take the string values of the JSON object it
/// prints. Nothing it prints is ever logged or echoed.
fn helper_headers(spec: &str, home: Option<&str>) -> Option<Vec<(String, String)>> {
    let path = expand_tilde(spec.trim(), home)?;
    let started = Instant::now();
    let mut child = Command::new(path)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let out = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    // A thread, so a helper whose own child keeps the pipe open can't hold the sender past the timeout.
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out.take(HELPER_MAX_OUTPUT).read_to_end(&mut buf);
        let _ = tx.send(buf);
    });
    if !wait_timeout(&mut child, HELPER_TIMEOUT)?.success() {
        return None;
    }
    let left = HELPER_TIMEOUT
        .saturating_sub(started.elapsed())
        .max(Duration::from_millis(100));
    let buf = rx.recv_timeout(left).ok()?;
    let v: Value = serde_json::from_slice(&buf).ok()?;
    Some(
        v.as_object()?
            .iter()
            .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
            .filter(|(k, v)| valid_header(k, v))
            .collect(),
    )
}

/// None (after a kill) when `limit` passes first.
fn wait_timeout(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

fn otlp_body(e: &Event, resource: &[(String, String)], observed: &str) -> String {
    let attr = |k: &str, v: &str| json!({"key": k, "value": {"stringValue": v}});
    json!({
        "resourceLogs": [{
            "resource": {
                "attributes": resource.iter().map(|(k, v)| attr(k, v)).collect::<Vec<_>>(),
            },
            "scopeLogs": [{
                "scope": {"name": "claude-guard", "version": env!("CARGO_PKG_VERSION")},
                "logRecords": [{
                    "timeUnixNano": e.time_unix_nano,
                    "observedTimeUnixNano": observed,
                    "severityNumber": 9,
                    "body": {"stringValue": ""},
                    "attributes": [
                        attr("event.name", "repo_context"),
                        attr("session.id", &e.session_id),
                        attr("vcs.repository.name", &e.repo),
                        attr("claude_guard.trigger", &e.trigger),
                    ],
                }],
            }],
        }],
    })
    .to_string()
}

/// A double-quoted curl config value: curl reads `\\`, `\"`, `\n`, `\r` and `\t` there.
fn curl_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// curl's `--config -` text for one POST: no redirects, no retries, `Expect:` off (no 100-continue wait), an HTTP
/// error status counts as a failure.
fn curl_config(url: &str, headers: &[(String, String)], body: &str) -> String {
    let mut c = format!(
        "silent\nfail\nurl = {}\nproto = \"=http,https\"\nmax-time = {POST_TIMEOUT_SECS}\noutput = \"/dev/null\"\n\
         header = \"Content-Type: application/json\"\nheader = \"Expect:\"\n",
        curl_quote(url)
    );
    for (k, v) in headers {
        // `Name:` with nothing after it would remove the header in curl; `Name;` sends it empty.
        let line = if v.is_empty() {
            format!("{k};")
        } else {
            format!("{k}: {v}")
        };
        c.push_str(&format!("header = {}\n", curl_quote(&line)));
    }
    c.push_str(&format!("data-binary = {}\n", curl_quote(body)));
    c
}

/// `-q` first: no `~/.curlrc`. Everything else, the URL and headers included, goes through stdin.
fn post(config: &str) -> Option<()> {
    let mut child = Command::new(CURL)
        .args(["-q", "--config", "-"])
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    {
        let mut stdin = child.stdin.take()?;
        let _ = stdin.write_all(config.as_bytes());
    }
    wait_timeout(&mut child, Duration::from_secs(POST_TIMEOUT_SECS + 2))?
        .success()
        .then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    fn fresh(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("claude-guard-otel-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn origin_config(url: &str) -> String {
        format!(
            "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://example.com/up/stream.git\n\
             [remote \"origin\"]\n\turl = {url}\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        )
    }

    #[test]
    fn normalises_every_url_form() {
        let want = Some(("example-org".to_string(), "widget".to_string()));
        for url in [
            "https://github.com/Example-Org/Widget.git",
            "https://github.com/Example-Org/Widget",
            "https://github.com/Example-Org/Widget/",
            "https://github.com/Example-Org/Widget.git/",
            "HTTPS://user@github.com:8443/Example-Org/Widget.GIT",
            "http://git.example.com/example-org/widget",
            "ssh://git@github.com/Example-Org/Widget.git",
            "ssh://git@github.com:2222/Example-Org/Widget.git",
            "ssh://github.com/~Example-Org/Widget",
            "git+ssh://git@github.com/example-org/widget.git",
            "git://github.com/Example-Org/Widget.git",
            "git@github.com:Example-Org/Widget.git",
            "git@github.com:/Example-Org/Widget.git",
            "github-work:Example-Org/Widget.git",
            "  git@bitbucket.org:example-org/widget  ",
            "https://github.com/Example-Org/Widget.git?ref=x#frag",
            "https://gitlab.example.com/example-org/sub/group/widget.git",
        ] {
            assert_eq!(normalise(url), want, "{url}");
        }
        for url in [
            "",
            "/srv/git/widget.git",
            "../widget",
            "./a:b/c",
            "file:///srv/git/example-org/widget.git",
            "https://github.com/widget.git",
            "https://github.com/",
            "https://github.com",
            "git@github.com:widget.git",
            ":owner/name",
            "https://github.com/Exämple/widget",
            "https://github.com/owner/wid get",
            "https://github.com/../widget",
        ] {
            assert_eq!(normalise(url), None, "{url}");
        }
        assert_eq!(
            normalise("git@github.com:a.b/c_d.e.git"),
            Some(("a.b".into(), "c_d.e".into()))
        );
    }

    #[test]
    fn reads_origin_from_git_config() {
        let cfg = |s: &str| origin_url(s);
        assert_eq!(
            cfg(&origin_config("git@github.com:o/n.git")).as_deref(),
            Some("git@github.com:o/n.git")
        );
        assert_eq!(cfg("[remote \"upstream\"]\nurl = x:o/n\n"), None);
        assert_eq!(
            cfg("[REMOTE \"origin\"]\n  URL = \"x:o/n\" # comment\n").as_deref(),
            Some("x:o/n")
        );
        assert_eq!(cfg("[remote \"Origin\"]\nurl = x:o/n\n"), None);
        assert_eq!(
            cfg("[remote.ORIGIN]\nurl=x:o/n ; comment\n").as_deref(),
            Some("x:o/n")
        );
        assert_eq!(
            cfg("[remote \"origin\"]\nurl = x:o/first\nurl = x:o/last\n").as_deref(),
            Some("x:o/last")
        );
        assert_eq!(
            cfg("[remote \"origin\"]\nurlx = x:o/n\npushurl = y:o/n\n"),
            None
        );
        assert_eq!(cfg("[remote \"origin\"]\nurl =\n"), None);
        assert_eq!(
            cfg("[remote \"or\\\"igin\"]\nurl = x:o/n\n[remote \"origin\"]\nurl = y:o/n\n")
                .as_deref(),
            Some("y:o/n")
        );
    }

    #[test]
    fn finds_the_repository_from_any_folder() {
        let d = fresh("layout");
        // A plain repository, cwd two levels down.
        let main = d.join("main");
        std::fs::create_dir_all(main.join(".git/worktrees/wt")).unwrap();
        std::fs::create_dir_all(main.join("src/deep")).unwrap();
        std::fs::write(
            main.join(".git/config"),
            origin_config("git@github.com:Example-Org/Widget.git"),
        )
        .unwrap();
        assert_eq!(
            repo_label(&main.join("src/deep"), None),
            "example-org/widget"
        );
        // A linked worktree: `.git` file to its git dir, `commondir` back to the main one (relative, as git writes it).
        let wt = d.join("wt");
        std::fs::create_dir_all(wt.join("pkg")).unwrap();
        std::fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", main.join(".git/worktrees/wt").display()),
        )
        .unwrap();
        std::fs::write(main.join(".git/worktrees/wt/commondir"), "../..\n").unwrap();
        assert_eq!(repo_label(&wt.join("pkg"), None), "example-org/widget");
        // A submodule: a relative `gitdir:` to its own git dir with its own config, no commondir.
        let sm = main.join("vendor/lib");
        std::fs::create_dir_all(&sm).unwrap();
        std::fs::create_dir_all(main.join(".git/modules/lib")).unwrap();
        std::fs::write(sm.join(".git"), "gitdir: ../../.git/modules/lib\n").unwrap();
        std::fs::write(
            main.join(".git/modules/lib/config"),
            origin_config("https://github.com/Other-Org/Lib.git"),
        )
        .unwrap();
        assert_eq!(repo_label(&sm, None), "other-org/lib");
        // No origin, a local origin, no repository.
        let bare = d.join("noorigin");
        std::fs::create_dir_all(bare.join(".git")).unwrap();
        std::fs::write(bare.join(".git/config"), "[core]\n\tbare = false\n").unwrap();
        assert_eq!(repo_label(&bare, None), "none");
        let local = d.join("local");
        std::fs::create_dir_all(local.join(".git")).unwrap();
        std::fs::write(local.join(".git/config"), origin_config("/srv/git/x.git")).unwrap();
        assert_eq!(repo_label(&local, None), "other");
        let outside = d.join("plain/folder");
        std::fs::create_dir_all(&outside).unwrap();
        // The temp dir may itself sit inside a repository on some machines; only check when it doesn't.
        if find_git_dir(&d).is_none() {
            assert_eq!(repo_label(&outside, None), "none");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn real_git_worktree() {
        let git = |dir: &Path, args: &[&str]| {
            Command::new("git")
                .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
                .args([
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .current_dir(dir)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };
        let d = fresh("realgit");
        if !git(&d, &["init", "-q", "main"]) {
            return; // no git on this machine
        }
        let main = d.join("main");
        assert!(git(
            &main,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/Example-Org/Gadget.git"
            ]
        ));
        assert!(git(&main, &["commit", "-q", "--allow-empty", "-m", "init"]));
        assert!(git(&main, &["worktree", "add", "-q", "-b", "wt", "../wt"]));
        std::fs::create_dir_all(d.join("wt/sub")).unwrap();
        assert_eq!(repo_label(&d.join("wt/sub"), None), "example-org/gadget");
        assert_eq!(repo_label(&main, None), "example-org/gadget");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn owners_allowlist() {
        // Unset or blank names nobody; `*` names everyone.
        assert_eq!(parse_owners(None), Some(vec![]));
        assert_eq!(parse_owners(Some("")), Some(vec![]));
        assert_eq!(parse_owners(Some(" , ,")), Some(vec![]));
        assert_eq!(parse_owners(Some("acme, *")), None);
        let owners = parse_owners(Some(" Example-Org ,acme,,")).unwrap();
        assert_eq!(owners, vec!["example-org".to_string(), "acme".to_string()]);
        let d = fresh("owners");
        std::fs::create_dir_all(d.join("a/.git")).unwrap();
        std::fs::write(
            d.join("a/.git/config"),
            origin_config("git@github.com:EXAMPLE-ORG/Widget.git"),
        )
        .unwrap();
        std::fs::create_dir_all(d.join("b/.git")).unwrap();
        std::fs::write(
            d.join("b/.git/config"),
            origin_config("git@github.com:someone/dotfiles.git"),
        )
        .unwrap();
        assert_eq!(
            repo_label(&d.join("a"), Some(&owners)),
            "example-org/widget"
        );
        assert_eq!(repo_label(&d.join("b"), Some(&owners)), "other");
        assert_eq!(repo_label(&d.join("b"), None), "someone/dotfiles");
        let nobody = parse_owners(None).unwrap();
        assert_eq!(repo_label(&d.join("a"), Some(&nobody)), "other");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn otel_list_parsing() {
        assert_eq!(
            parse_kv_list(" a = 1 ,b=x%20y%2Cz, =skip,novalue, c=%zz%4, d==e"),
            vec![
                ("a".into(), "1".into()),
                ("b".into(), "x y,z".into()),
                ("c".into(), "%zz%4".into()),
                ("d".into(), "=e".into()),
            ]
        );
        assert_eq!(percent_decode("%e2%9c%93%"), "\u{2713}%");
        let h = parse_headers(Some(
            "x-team=core%20infra,bad name=1,x-nl=a%0Ab,Content-Type=text/plain,x-empty=",
        ));
        assert_eq!(
            h,
            vec![
                ("x-team".into(), "core infra".into()),
                ("x-empty".into(), String::new())
            ]
        );
        let mut merged = parse_headers(Some("X-Over=generic,x-keep=1"));
        merge_headers(&mut merged, parse_headers(Some("x-over=logs")));
        assert_eq!(
            merged,
            vec![
                ("x-keep".into(), "1".into()),
                ("x-over".into(), "logs".into())
            ]
        );
        let env = env_of(&[(
            "OTEL_RESOURCE_ATTRIBUTES",
            "service.name=other,deployment.environment=dev,team=a%2Cb,team=c",
        )]);
        assert_eq!(
            resource_attributes(&env),
            vec![
                ("service.name".into(), "claude-code".into()),
                ("deployment.environment".into(), "dev".into()),
                ("team".into(), "c".into()),
            ]
        );
    }

    #[test]
    fn endpoint_choice() {
        let ep = |pairs: &[(&str, &str)]| logs_endpoint(&env_of(pairs));
        assert_eq!(ep(&[]), None);
        assert_eq!(
            ep(&[(
                "OTEL_EXPORTER_OTLP_ENDPOINT",
                "https://otel.example.com:4318/"
            )])
            .as_deref(),
            Some("https://otel.example.com:4318/v1/logs")
        );
        assert_eq!(
            ep(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://a.example.com"),
                (
                    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
                    "https://b.example.com/custom"
                ),
            ])
            .as_deref(),
            Some("https://b.example.com/custom")
        );
        assert_eq!(
            ep(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://a.example.com"),
                ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
            ]),
            None
        );
        assert!(
            ep(&[
                ("OTEL_EXPORTER_OTLP_ENDPOINT", "https://a.example.com"),
                ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc"),
                ("OTEL_EXPORTER_OTLP_LOGS_PROTOCOL", "http/json"),
            ])
            .is_some()
        );
        assert_eq!(
            ep(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "ftp://a.example.com")]),
            None
        );
        assert_eq!(ep(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "  ")]), None);
        // Plain http only to this machine: the request carries auth headers.
        for url in [
            "http://127.0.0.1:4318",
            "HTTP://LOCALHOST:4318/",
            "http://[::1]:4318",
            "http://user@localhost",
        ] {
            assert!(
                ep(&[("OTEL_EXPORTER_OTLP_ENDPOINT", url)]).is_some(),
                "{url}"
            );
        }
        for url in [
            "http://otel.example.com",
            "http://127.0.0.1.example.com",
            "http://127.0.0.1@example.com",
            "http://localhost:4318@example.com/",
            "http://[::1].example.com",
            "http://10.0.0.1:4318",
        ] {
            assert_eq!(ep(&[("OTEL_EXPORTER_OTLP_ENDPOINT", url)]), None, "{url}");
            assert_eq!(
                ep(&[("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", url)]),
                None,
                "{url}"
            );
        }
        assert_eq!(
            ep(&[(
                "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
                "https://a.example.com/x\ny"
            )]),
            None
        );
    }

    #[test]
    fn helper_path_expansion() {
        assert_eq!(
            expand_tilde("~/bin/h", Some("/srv/home")),
            Some(PathBuf::from("/srv/home/bin/h"))
        );
        assert_eq!(
            expand_tilde("~", Some("/srv/home")),
            Some(PathBuf::from("/srv/home"))
        );
        assert_eq!(expand_tilde("/opt/h", None), Some(PathBuf::from("/opt/h")));
        assert_eq!(expand_tilde("~/h", None), None);
        assert_eq!(expand_tilde("~/h", Some("")), None);
        assert_eq!(expand_tilde("bin/h", Some("/srv/home")), None);
        assert_eq!(expand_tilde("~other/h", Some("/srv/home")), None);
    }

    #[test]
    fn curl_config_quotes_everything() {
        let c = curl_config(
            "https://otel.example.com/v1/logs",
            &[
                ("x-a".into(), "q\"b\\s".into()),
                ("x-e".into(), String::new()),
            ],
            "{\"k\":\"v\\n\"}",
        );
        assert!(c.contains("url = \"https://otel.example.com/v1/logs\"\n"));
        assert!(c.contains("header = \"x-a: q\\\"b\\\\s\"\n"));
        assert!(c.contains("header = \"x-e;\"\n"));
        assert!(c.contains("data-binary = \"{\\\"k\\\":\\\"v\\\\n\\\"}\"\n"));
        assert_eq!(c.lines().filter(|l| l.starts_with("url")).count(), 1);
    }

    #[test]
    fn body_shape() {
        let e = Event {
            session_id: "s-1".into(),
            repo: "example-org/widget".into(),
            trigger: "SessionStart".into(),
            time_unix_nano: "1700000000000000000".into(),
        };
        let v: Value = serde_json::from_str(&otlp_body(
            &e,
            &[("service.name".into(), "claude-code".into())],
            "1700000000000000001",
        ))
        .unwrap();
        let rl = &v["resourceLogs"][0];
        assert_eq!(rl["resource"]["attributes"][0]["key"], "service.name");
        let sl = &rl["scopeLogs"][0];
        assert_eq!(sl["scope"]["name"], "claude-guard");
        assert_eq!(sl["scope"]["version"], env!("CARGO_PKG_VERSION"));
        let rec = &sl["logRecords"][0];
        assert_eq!(rec["timeUnixNano"], "1700000000000000000");
        assert_eq!(rec["observedTimeUnixNano"], "1700000000000000001");
        assert_eq!(rec["severityNumber"], 9);
        assert_eq!(rec["body"]["stringValue"], "");
        let attrs: Vec<(String, String)> = rec["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| {
                (
                    a["key"].as_str().unwrap().into(),
                    a["value"]["stringValue"].as_str().unwrap().into(),
                )
            })
            .collect();
        assert_eq!(
            attrs,
            vec![
                ("event.name".into(), "repo_context".into()),
                ("session.id".into(), "s-1".into()),
                ("vcs.repository.name".into(), "example-org/widget".into()),
                ("claude_guard.trigger".into(), "SessionStart".into()),
            ]
        );
    }

    #[test]
    fn reads_otel_settings_from_user_then_managed_files() {
        let d = fresh("settings");
        let (config, managed) = (d.join("cfg"), d.join("managed"));
        std::fs::create_dir_all(&config).unwrap();
        std::fs::create_dir_all(managed.join("managed-settings.d")).unwrap();
        std::fs::write(
            config.join("settings.json"),
            r#"{"env":{"OTEL_A":"user","OTEL_B":"user","OTEL_N":1},"x":1}"#,
        )
        .unwrap();
        std::fs::write(
            managed.join("managed-settings.json"),
            r#"{"env":{"OTEL_B":"base","OTEL_C":"base"}}"#,
        )
        .unwrap();
        std::fs::write(
            managed.join("managed-settings.d/20-a.json"),
            r#"{"env":{"OTEL_C":"20"}}"#,
        )
        .unwrap();
        std::fs::write(
            managed.join("managed-settings.d/30-b.json"),
            r#"{"env":{"OTEL_C":"30"}}"#,
        )
        .unwrap();
        std::fs::write(managed.join("managed-settings.d/40-c.json"), "{ broken").unwrap();
        std::fs::write(
            managed.join("managed-settings.d/50-d.txt"),
            r#"{"env":{"OTEL_C":"txt"}}"#,
        )
        .unwrap();
        let env = settings_env(Some(&config), &managed);
        assert_eq!(env.get("OTEL_A").map(String::as_str), Some("user"));
        assert_eq!(env.get("OTEL_B").map(String::as_str), Some("base"));
        assert_eq!(env.get("OTEL_C").map(String::as_str), Some("30"));
        assert_eq!(env.get("OTEL_N"), None, "string values only");
        assert!(settings_env(None, &d.join("nothing")).is_empty());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn follows_claude_codes_telemetry_switches() {
        let on = [
            ("CLAUDE_CODE_ENABLE_TELEMETRY", "1"),
            ("OTEL_LOGS_EXPORTER", "console, OTLP"),
        ];
        assert!(telemetry_on(&env_of(&on)));
        for (k, v) in [
            ("CLAUDE_CODE_ENABLE_TELEMETRY", "0"),
            ("CLAUDE_CODE_ENABLE_TELEMETRY", ""),
            ("OTEL_LOGS_EXPORTER", "none"),
            ("OTEL_LOGS_EXPORTER", "console"),
        ] {
            let mut e = on.to_vec();
            e.retain(|(key, _)| *key != k);
            e.push((k, v));
            assert!(!telemetry_on(&env_of(&e)), "{k}={v}");
        }
        assert!(!telemetry_on(&env_of(&on[..1])));
        let mut e = on.to_vec();
        e.push(("OTEL_SDK_DISABLED", "TRUE"));
        assert!(!telemetry_on(&env_of(&e)));
    }

    #[test]
    fn sends_on_start_and_on_a_new_repository_only() {
        let d = fresh("state");
        let state = d.join("state");
        // What the sender does after the collector took the event.
        let send = |t: &str, s: &str, r: &str| {
            let yes = should_send(t, s, r, Some(&state));
            if yes {
                record(&state, s, r);
            }
            yes
        };
        assert!(send("SessionStart", "s1", "acme/widget"));
        assert!(!send("UserPromptSubmit", "s1", "acme/widget"));
        assert!(send("UserPromptSubmit", "s1", "other"));
        assert!(!send("UserPromptSubmit", "s1", "other"));
        assert!(send("UserPromptSubmit", "s1", "acme/widget"));
        // A send that failed records nothing, so the next prompt tries again.
        assert!(should_send("UserPromptSubmit", "s1", "none", Some(&state)));
        assert!(should_send("UserPromptSubmit", "s1", "none", Some(&state)));
        // A session first seen on a prompt (started before the feature was on) sends once.
        assert!(send("UserPromptSubmit", "s2", "acme/widget"));
        assert!(!send("UserPromptSubmit", "s2", "acme/widget"));
        // SessionStart (resume, /clear) always sends, and clears records older than a week.
        assert!(send("SessionStart", "s2", "acme/widget"));
        let old = state.join("s-old");
        std::fs::write(&old, "x").unwrap();
        let week_ago = SystemTime::now() - STATE_MAX_AGE - Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(week_ago)
            .unwrap();
        assert!(send("SessionStart", "s3", "none"));
        assert!(!old.exists());
        assert!(state.join("s1").exists());
        // No state folder: only SessionStart.
        assert!(should_send("SessionStart", "s4", "none", None));
        assert!(!should_send("UserPromptSubmit", "s4", "none", None));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn hook_reads_skip_fifos_and_big_files() {
        let d = fresh("reads");
        let fifo = d.join("fifo");
        let made = Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status()
            .is_ok_and(|s| s.success());
        if made {
            assert_eq!(read_small(&fifo), None);
            // A `.git` that is a FIFO: no repository, and no hang.
            let repo = d.join("r");
            std::fs::create_dir_all(&repo).unwrap();
            assert!(
                Command::new("/usr/bin/mkfifo")
                    .arg(repo.join(".git"))
                    .status()
                    .unwrap()
                    .success()
            );
            assert_eq!(find_git_dir(&repo), None);
        }
        let big = d.join("big");
        std::fs::write(&big, vec![b'x'; FILE_MAX as usize + 1]).unwrap();
        assert_eq!(read_small(&big), None);
        std::fs::write(&big, "ok").unwrap();
        assert_eq!(read_small(&big).as_deref(), Some("ok"));
        assert_eq!(read_small(&d), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn sender_rejects_bad_payloads_without_sending() {
        // No endpoint: returns before building anything; a bad time is refused before the endpoint is read.
        let env = env_of(&[]);
        let ok =
            br#"{"session_id":"s","repo":"none","trigger":"SessionStart","time_unix_nano":"1"}"#;
        assert_eq!(send(ok, &env), None);
        let env = env_of(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:9")]);
        for bad in [
            &b"not json"[..],
            br#"{"session_id":"s","repo":"none","trigger":"SessionStart"}"#,
            br#"{"session_id":"s","repo":"none","trigger":"SessionStart","time_unix_nano":"12a"}"#,
            br#"{"session_id":"s","repo":"none","trigger":"SessionStart","time_unix_nano":""}"#,
            // Only what the hook could have built.
            br#"{"session_id":"s","repo":"Acme/Widget","trigger":"SessionStart","time_unix_nano":"1"}"#,
            br#"{"session_id":"s","repo":"acme/wid get","trigger":"SessionStart","time_unix_nano":"1"}"#,
            br#"{"session_id":"s","repo":"acme","trigger":"SessionStart","time_unix_nano":"1"}"#,
            br#"{"session_id":"s","repo":"a/b/c","trigger":"SessionStart","time_unix_nano":"1"}"#,
            br#"{"session_id":"s","repo":"none","trigger":"Stop","time_unix_nano":"1"}"#,
            br#"{"session_id":"s/../x","repo":"none","trigger":"SessionStart","time_unix_nano":"1"}"#,
            br#"{"session_id":"","repo":"none","trigger":"SessionStart","time_unix_nano":"1"}"#,
        ] {
            assert_eq!(send(bad, &env), None);
        }
    }
}
