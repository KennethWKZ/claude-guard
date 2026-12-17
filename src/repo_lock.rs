//! `claude-guard repo edit-lock pre|post`: Claude's Edit and Write tools take the same per-file lock a repo's
//! scripts take, so an edit never lands between a script's read and its save in a working tree many sessions share.
//! Ported from a repo's Python hook pair; the code is generic and every folder, timing and message comes from the
//! `edit_lock` section of the repo's `.claude/repo-guard.json` (folders from its top-level `locked_dirs`):
//!
//! `{"lock_dir": "out/locks", "skip_dirs": ["notes/log"], "ledger_dir": "out/ledger",
//!   "tools": ["Edit", "MultiEdit", "Write"], "lease_seconds": 15, "wait_seconds": 20, "wait_env": "X_WAIT_S",
//!   "empty_stale_seconds": 5, "guard_stale_seconds": 10, "blocked": "... {holder} ... {lock} ...",
//!   "holder_lease": "...", "holder_pid": "... {pid} ...", "holder_unknown": "..."}`
//!
//! The lock of `<dir>/<path>` is `<lock_dir>/<repo-relative path, % as %25 and / as %2F>.lock`, a file holding a
//! script's pid, or `lease <session> <until-ms>` for an edit. A hook can't hold a lock while the tool writes, so an
//! edit takes a lease:
//! - `pre`: create the lock exclusively as a lease of `lease_seconds`; renew our own lease; take over a stale lock
//!   (a lease past its time, a dead pid, an empty or unreadable lock older than `empty_stale_seconds`) one taker at a
//!   time under `<lock>.takeover` (dropped when older than `guard_stale_seconds`); otherwise poll every 50 ms for
//!   `wait_seconds` (the `wait_env` variable overrides it), then exit 2 with `blocked` on stderr. Never forced.
//! - `post`: record the written content in the write ledger (an empty file in `ledger_dir` named
//!   sha256(`<path>` NUL `<sha256 hex of content>`)), give our lease back, then put the content in the session's
//!   `post_read` record, as `claude-guard repo post-read` writes it, so that hook never reports our own write.
//!
//! Failure behaviour: fails open, as the Python hooks did. A crash lets the edit through and appends one line to the
//! repo's error log; a ledger or record failure is logged on its own and the rest goes on. A missing or invalid
//! config prints a `systemMessage` warning. `--shadow` runs no lock at all: it checks, read-only, that the live hook
//! left what this one would have, and logs `agree`/`disagree` to the shadow log (ids only, never paths).
//!
//! Overrides are arguments: `--crash-log F` (tests) replaces the config's error log.

use crate::hookio::{self, py_truthy};
use crate::repo_read::{self, ReadConfig, Res};
use crate::{logfile, pyfs};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const LOG_CAP: u64 = 256 * 1024;
const POLL: Duration = Duration::from_millis(50);

pub struct LockConfig {
    pub error_log: String,
    pub locked_dirs: Vec<String>,
    pub skip_dirs: Vec<String>,
    pub lock_dir: String,
    pub ledger_dir: String,
    pub tools: Vec<String>,
    pub lease_s: f64,
    pub wait_s: f64,
    pub wait_env: Option<String>,
    pub empty_stale_s: f64,
    pub guard_stale_s: f64,
    pub blocked: String,
    pub holder_lease: String,
    pub holder_pid: String,
    pub holder_unknown: String,
    /// The `post_read` section, for the own-write record; None when the repo has no post-read.
    pub record: Option<ReadConfig>,
}

fn strings(v: &Value, key: &str, at: &str) -> Res<Vec<String>> {
    let a = v
        .get(key)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{at}.{key} is not a list"))?;
    a.iter()
        .map(|s| {
            s.as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .ok_or_else(|| format!("{at}.{key} holds a value that is not a non-empty string"))
        })
        .collect()
}

fn text(v: &Value, key: &str, at: &str) -> Res<String> {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("{at}.{key} is not a non-empty string"))
}

fn seconds(v: &Value, key: &str, at: &str) -> Res<f64> {
    v.get(key)
        .and_then(Value::as_f64)
        .filter(|s| s.is_finite() && *s >= 0.0)
        .ok_or_else(|| format!("{at}.{key} is not a number of seconds"))
}

pub fn load_config(project: &str) -> Res<LockConfig> {
    let path = format!("{}/.claude/repo-guard.json", project.trim_end_matches('/'));
    let raw = fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("{path}: {e}"))?;
    if v.get("version").and_then(Value::as_i64) != Some(1) {
        return Err(format!("{path}: version is not 1"));
    }
    let error_log = text(&v, "error_log", &path)?;
    let error_log = if error_log.starts_with('/') {
        error_log
    } else {
        format!("{project}/{error_log}")
    };
    let locked_dirs = strings(&v, "locked_dirs", &path)?;
    let e = v
        .get("edit_lock")
        .filter(|e| e.is_object())
        .ok_or_else(|| format!("{path}: no edit_lock section"))?;
    let at = format!("{path}: edit_lock");
    let record = if v.get("post_read").is_some() {
        Some(repo_read::load_config(project)?.1)
    } else {
        None
    };
    Ok(LockConfig {
        error_log,
        locked_dirs,
        skip_dirs: strings(e, "skip_dirs", &at)?,
        lock_dir: text(e, "lock_dir", &at)?,
        ledger_dir: text(e, "ledger_dir", &at)?,
        tools: strings(e, "tools", &at)?,
        lease_s: seconds(e, "lease_seconds", &at)?,
        wait_s: seconds(e, "wait_seconds", &at)?,
        wait_env: e
            .get("wait_env")
            .and_then(Value::as_str)
            .map(str::to_string),
        empty_stale_s: seconds(e, "empty_stale_seconds", &at)?,
        guard_stale_s: seconds(e, "guard_stale_seconds", &at)?,
        blocked: text(e, "blocked", &at)?,
        holder_lease: text(e, "holder_lease", &at)?,
        holder_pid: text(e, "holder_pid", &at)?,
        holder_unknown: text(e, "holder_unknown", &at)?,
        record,
    })
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Seconds since the file last changed, None when it can't be read.
fn age(path: &str) -> Option<f64> {
    let m = fs::metadata(path).ok()?.modified().ok()?;
    let t = m.duration_since(UNIX_EPOCH).ok()?.as_secs_f64();
    Some(now() - t)
}

/// The lock file of a target, or None when the scripts don't lock it.
pub fn lock_path(cfg: &LockConfig, repo: &str, file_path: &str) -> Res<Option<String>> {
    let full = pyfs::realpath(file_path)?;
    let rel = pyfs::relpath(&full, repo)?;
    let top = rel.split('/').next().unwrap_or("");
    if rel.starts_with("..") || !cfg.locked_dirs.iter().any(|d| d == top) {
        return Ok(None);
    }
    if cfg
        .skip_dirs
        .iter()
        .any(|d| rel.starts_with(&format!("{}/", d.trim_end_matches('/'))))
    {
        return Ok(None);
    }
    let name = rel.replace('%', "%25").replace('/', "%2F");
    Ok(Some(pyfs::join(
        &pyfs::join(repo, &cfg.lock_dir),
        &format!("{name}.lock"),
    )))
}

/// The lock's text; None when it can't be opened. Err for content that isn't UTF-8 (Python raised there).
fn read(path: &str) -> Res<Option<String>> {
    match fs::read(path) {
        Ok(b) => String::from_utf8(b)
            .map(Some)
            .map_err(|_| "UnicodeDecodeError: lock is not UTF-8".to_string()),
        Err(_) => Ok(None),
    }
}

enum Lease {
    /// `lease <session> <until-ms>`: the session and the time it runs out, in seconds.
    Of(String, f64),
    /// Starts with `lease ` but doesn't parse: held by nobody, already run out.
    Broken,
}

fn lease_of(text: Option<&str>) -> Option<Lease> {
    let t = text.filter(|t| t.starts_with("lease "))?;
    let parts = words(t);
    match (parts.get(1), parts.get(2).and_then(|n| py_int(n))) {
        (Some(s), Some(Int::Small(ms))) => Some(Lease::Of(s.to_string(), ms as f64 / 1000.0)),
        (Some(s), Some(Int::Huge(neg))) => Some(Lease::Of(
            s.to_string(),
            if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            },
        )),
        _ => Some(Lease::Broken),
    }
}

/// Python's `str.split()`.
fn words(t: &str) -> Vec<&str> {
    t.split(pyfs::py_isspace)
        .filter(|w| !w.is_empty())
        .collect()
}

enum Int {
    Small(i64),
    /// Outside i64; the flag says negative.
    Huge(bool),
}

/// Python's `int(word)` for an ASCII word: optional sign, digits with single underscores between them.
fn py_int(w: &str) -> Option<Int> {
    let (neg, digits) = match w.as_bytes().first() {
        Some(b'-') => (true, &w[1..]),
        Some(b'+') => (false, &w[1..]),
        _ => (false, w),
    };
    if digits.is_empty()
        || digits.starts_with('_')
        || digits.ends_with('_')
        || digits.contains("__")
        || !digits.bytes().all(|b| b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    let clean: String = digits.chars().filter(|c| *c != '_').collect();
    match clean.parse::<i64>() {
        Ok(n) => Some(Int::Small(if neg { -n } else { n })),
        Err(_) => Some(Int::Huge(neg)),
    }
}

/// `os.kill(pid, 0)`: Ok(true) alive (or not ours to signal), Ok(false) gone, Err where Python raised.
fn alive(pid: &Int) -> Res<bool> {
    let Int::Small(p) = pid else {
        return Err("OverflowError: pid too large".into());
    };
    let p = i32::try_from(*p).map_err(|_| "OverflowError: pid too large".to_string())?;
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: kill(2) with signal 0 only checks that the process exists; nothing is sent.
    if unsafe { kill(p, 0) } == 0 {
        return Ok(true);
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(3) => Ok(false), // ESRCH
        Some(1) => Ok(true),  // EPERM
        e => Err(format!("OSError: kill {e:?}")),
    }
}

fn stale(cfg: &LockConfig, path: &str, text: Option<&str>) -> Res<bool> {
    match lease_of(text) {
        Some(Lease::Of(_, until)) => return Ok(now() > until),
        Some(Lease::Broken) => return Ok(now() > 0.0),
        None => {}
    }
    let pid = words(text.unwrap_or("")).first().and_then(|w| py_int(w));
    match pid {
        Some(Int::Small(0)) | None => {}
        Some(p) => return Ok(!alive(&p)?),
    }
    Ok(age(path).is_some_and(|a| a > cfg.empty_stale_s))
}

/// One takeover at a time under `<lock>.takeover`, as the scripts' lock does it.
fn take_over(cfg: &LockConfig, path: &str) -> Res<()> {
    let guard = format!("{path}.takeover");
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&guard)
    {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if age(&guard).is_some_and(|a| a > cfg.guard_stale_s) {
                let _ = fs::remove_file(&guard);
            }
            return Ok(());
        }
        Err(e) => return Err(format!("OSError: {e}")),
    }
    let r = (|| {
        if stale(cfg, path, read(path)?.as_deref())? {
            let _ = fs::remove_file(path);
        }
        Ok(())
    })();
    let _ = fs::remove_file(&guard);
    r
}

/// Write our lease: created exclusively (Err(AlreadyExists) when someone holds it), or replaced through a temp file
/// when renewing our own.
fn write_lease(
    cfg: &LockConfig,
    path: &str,
    session: &str,
    exclusive: bool,
) -> std::io::Result<()> {
    let data = format!(
        "lease {session} {}\n",
        ((now() + cfg.lease_s) * 1000.0) as i64
    );
    if exclusive {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(path)?;
        f.write_all(data.as_bytes())
    } else {
        let tmp = format!("{path}.{}.tmp", std::process::id());
        fs::write(&tmp, data)?;
        fs::rename(&tmp, path)
    }
}

fn describe(cfg: &LockConfig, text: Option<&str>) -> String {
    if lease_of(text).is_some() {
        return cfg.holder_lease.clone();
    }
    match words(text.unwrap_or("")).first() {
        Some(w) => cfg.holder_pid.replace("{pid}", w),
        None => cfg.holder_unknown.clone(),
    }
}

/// Take the lease. Ok(None) taken, Ok(Some(message)) blocked after the wait.
fn pre(cfg: &LockConfig, path: &str, session: &str) -> Res<Option<String>> {
    fs::create_dir_all(pyfs::dirname(path)).map_err(|e| format!("OSError: {e}"))?;
    let wait = cfg
        .wait_env
        .as_deref()
        .and_then(|n| std::env::var(n).ok())
        .and_then(|v| pyfs::py_strip(&v).parse::<f64>().ok())
        .unwrap_or(cfg.wait_s); // NaN waits for ever, as Python's float("nan") deadline did
    let deadline = now() + wait;
    loop {
        match write_lease(cfg, path, session, true) {
            Ok(()) => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("OSError: {e}")),
        }
        let text = read(path)?;
        if let Some(Lease::Of(s, _)) = lease_of(text.as_deref())
            && s == session
        {
            write_lease(cfg, path, session, false).map_err(|e| format!("OSError: {e}"))?;
            return Ok(None);
        }
        if stale(cfg, path, text.as_deref())? {
            take_over(cfg, path)?;
            continue;
        }
        if now() > deadline {
            return Ok(Some(
                cfg.blocked
                    .replace("{holder}", &describe(cfg, text.as_deref()))
                    .replace("{lock}", path),
            ));
        }
        std::thread::sleep(POLL);
    }
}

/// Give our lease back.
fn release(path: &str, session: &str) -> Res<()> {
    if let Some(Lease::Of(s, _)) = lease_of(read(path)?.as_deref())
        && s == session
    {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

/// The ledger entry's path for the file's current content, or None when the file isn't in a locked folder.
fn ledger_entry(cfg: &LockConfig, repo: &str, file_path: &str) -> Res<Option<String>> {
    let full = pyfs::realpath(file_path)?;
    let rel = pyfs::relpath(&full, repo)?;
    let top = rel.split('/').next().unwrap_or("");
    if rel.starts_with("..") || !cfg.locked_dirs.iter().any(|d| d == top) {
        return Ok(None);
    }
    let data = fs::read(&full).map_err(|e| format!("OSError: {e}"))?;
    let digest = repo_read::sha256_hex(&data);
    let mut key = rel.into_bytes();
    key.push(0);
    key.extend_from_slice(digest.as_bytes());
    Ok(Some(pyfs::join(
        &pyfs::join(repo, &cfg.ledger_dir),
        &repo_read::sha256_hex(&key),
    )))
}

fn record_ledger(cfg: &LockConfig, repo: &str, file_path: &str) -> Res<()> {
    let Some(entry) = ledger_entry(cfg, repo, file_path)? else {
        return Ok(());
    };
    fs::create_dir_all(pyfs::dirname(&entry)).map_err(|e| format!("OSError: {e}"))?;
    // Truncating an existing entry refreshes its mtime (the gate prunes old ones).
    fs::File::create(&entry).map_err(|e| format!("OSError: {e}"))?;
    Ok(())
}

/// The session's record file, the file's repo-relative path and its `{m, s, h}` now; None when post-read doesn't
/// track it or it is gone.
fn own_write(
    cfg: &LockConfig,
    repo: &str,
    session_id: Option<&Value>,
    file_path: &str,
) -> Res<Option<(String, String, Value)>> {
    let Some(rc) = &cfg.record else {
        return Ok(None);
    };
    let Some(record) = repo_read::record_path(rc, repo, session_id) else {
        return Ok(None);
    };
    let Some(rel) = repo_read::tracked_str(rc, repo, file_path)? else {
        return Ok(None);
    };
    let Some(snap) = repo_read::snapshot(&pyfs::join(repo, &rel))? else {
        return Ok(None);
    };
    Ok(Some((record, rel, snap)))
}

fn record_own_write(
    cfg: &LockConfig,
    repo: &str,
    session_id: Option<&Value>,
    file_path: &str,
) -> Res<()> {
    let Some((record, rel, snap)) = own_write(cfg, repo, session_id, file_path)? else {
        return Ok(());
    };
    let _held = repo_read::lock(&record)?;
    let mut state = match repo_read::load(&record)? {
        Value::Object(m) => m,
        other => {
            return Err(format!(
                "AttributeError: '{}' object has no attribute 'pop'",
                hookio::py_type_name(&other)
            ));
        }
    };
    state.shift_remove(&rel);
    state.insert(rel, snap);
    repo_read::save(&record, &state)
}

/// The fields one call uses: Ok(None) when the hook has nothing to do.
struct Call {
    file_path: String,
    session_id: Option<Value>,
    lock: String,
}

fn parse(cfg: &LockConfig, input: &[u8], repo: &str) -> Res<Option<Call>> {
    let data = match hookio::parse_py(input) {
        Ok(Value::Object(d)) => d,
        Ok(other) => {
            return Err(format!(
                "AttributeError: '{}' object has no attribute 'get'",
                hookio::py_type_name(&other)
            ));
        }
        Err(e) => return Err(format!("{e:?}")),
    };
    match data.get("tool_name") {
        Some(Value::String(t)) if cfg.tools.iter().any(|x| x == t) => {}
        Some(v @ (Value::Array(_) | Value::Object(_))) => {
            return Err(format!(
                "TypeError: unhashable type: '{}'",
                hookio::py_type_name(v)
            ));
        }
        _ => return Ok(None),
    }
    let empty = serde_json::Map::new();
    let tool_input = match data.get("tool_input") {
        Some(v) if py_truthy(v) => match v {
            Value::Object(o) => o,
            other => {
                return Err(format!(
                    "AttributeError: '{}' object has no attribute 'get'",
                    hookio::py_type_name(other)
                ));
            }
        },
        _ => &empty,
    };
    let file_path = match tool_input.get("file_path") {
        Some(v) if py_truthy(v) => match v {
            Value::String(s) => s.clone(),
            other => {
                return Err(format!(
                    "TypeError: expected str, bytes or os.PathLike object, not {}",
                    hookio::py_type_name(other)
                ));
            }
        },
        _ => return Ok(None),
    };
    let Some(lock) = lock_path(cfg, repo, &file_path)? else {
        return Ok(None);
    };
    Ok(Some(Call {
        file_path,
        session_id: data.get("session_id").cloned(),
        lock,
    }))
}

/// `str(session_id or "unknown").replace(" ", "_")`: the name a lease carries.
fn lease_session(id: Option<&Value>) -> String {
    match id {
        Some(v) if py_truthy(v) => repo_read::py_str_of(v),
        _ => "unknown".into(),
    }
    .replace(' ', "_")
}

/// What one call printed and its exit code, plus the log lines it owes.
pub struct Outcome {
    pub stderr: Option<String>,
    pub logs: Vec<String>,
}

pub fn run(cfg: &LockConfig, mode: &str, input: &[u8], repo: &str) -> Outcome {
    let mut out = Outcome {
        stderr: None,
        logs: Vec::new(),
    };
    let call = match parse(cfg, input, repo) {
        Ok(Some(c)) => c,
        Ok(None) => return out,
        Err(e) => {
            out.logs.push(format!("repo-edit-lock {e}"));
            return out;
        }
    };
    let session = lease_session(call.session_id.as_ref());
    if mode == "pre" {
        match pre(cfg, &call.lock, &session) {
            Ok(blocked) => out.stderr = blocked,
            Err(e) => out.logs.push(format!("repo-edit-lock {e}")),
        }
        return out;
    }
    // Under our lease still, so no script write lands between the write and its ledger entry.
    if let Err(e) = record_ledger(cfg, repo, &call.file_path) {
        out.logs.push(format!("repo-edit-lock record_ledger {e}"));
    }
    if let Err(e) = release(&call.lock, &session) {
        out.logs.push(format!("repo-edit-lock {e}"));
        return out;
    }
    if let Err(e) = record_own_write(cfg, repo, call.session_id.as_ref(), &call.file_path) {
        out.logs.push(format!("repo-edit-lock note_own_write {e}"));
    }
    out
}

// ------------------------------------------------------------------------------------------------ shadow

/// Wait up to `limit` for `ok()`; true as soon as it holds.
fn within(limit: Duration, mut ok: impl FnMut() -> bool) -> bool {
    let end = std::time::Instant::now() + limit;
    loop {
        if ok() {
            return true;
        }
        if std::time::Instant::now() >= end {
            return false;
        }
        std::thread::sleep(POLL);
    }
}

/// Shadow one call next to the live hook, which runs at the same time: never take a lock or write a ledger entry or
/// record, only check what the live hook leaves. `pre`: our lease appears at the lock this hook computes (or the lock
/// is held by someone else: `held`). `post`: the ledger entry for the content exists, our lease is gone, and the
/// record holds the content (`raced` when the file changed meanwhile). Returns the shadow log's words.
pub fn shadow(cfg: &LockConfig, mode: &str, input: &[u8], repo: &str) -> String {
    let call = match parse(cfg, input, repo) {
        Ok(Some(c)) => c,
        Ok(None) => return "agree untracked".into(),
        Err(_) => return "agree input-error".into(),
    };
    let session = lease_session(call.session_id.as_ref());
    let ours = || matches!(lease_of(read(&call.lock).ok().flatten().as_deref()), Some(Lease::Of(s, _)) if s == session);
    if mode == "pre" {
        if within(Duration::from_secs(3), ours) {
            return "agree lease".into();
        }
        let text = read(&call.lock).ok().flatten();
        return if text.is_some() {
            "agree held".into()
        } else {
            "disagree no-lease".into()
        };
    }
    let before = own_write(cfg, repo, call.session_id.as_ref(), &call.file_path)
        .ok()
        .flatten();
    let ledger = within(
        Duration::from_secs(3),
        || matches!(ledger_entry(cfg, repo, &call.file_path), Ok(Some(e)) if pyfs::lexists(&e)),
    );
    let released = within(Duration::from_secs(3), || !ours());
    let record = match &before {
        None => true,
        Some((path, rel, snap)) => within(
            Duration::from_secs(3),
            || matches!(repo_read::load(path), Ok(Value::Object(m)) if m.get(rel) == Some(snap)),
        ),
    };
    let after = own_write(cfg, repo, call.session_id.as_ref(), &call.file_path)
        .ok()
        .flatten();
    let raced = before.as_ref().map(|b| &b.2) != after.as_ref().map(|a| &a.2);
    let mut words = Vec::new();
    if !ledger {
        words.push("ledger");
    }
    if !released {
        words.push("lease");
    }
    if !record {
        words.push("record");
    }
    let verdict = if words.is_empty() {
        "agree"
    } else {
        "disagree"
    };
    format!(
        "{verdict}{}{}",
        words.iter().map(|w| format!(" {w}")).collect::<String>(),
        if raced { " raced" } else { "" }
    )
}

// ------------------------------------------------------------------------------------------------ the hook

pub fn main(mode: &str, crash_log: Option<&str>, shadow_log: Option<&str>) -> i32 {
    let project = crate::hookio::project_dir();
    let warn = |why: String| {
        if shadow_log.is_some() {
            return 0;
        }
        let msg = format!(
            "claude-guard repo edit-lock: no usable config ({why}); this repo's edit lock is off for this call."
        );
        println!(
            "{}",
            hookio::py_dumps(&serde_json::json!({ "systemMessage": msg }))
        );
        0
    };
    if project.is_empty() {
        return warn("CLAUDE_PROJECT_DIR is not set and no --project-dir was given".into());
    }
    let repo = match pyfs::realpath(&project) {
        Ok(r) => r,
        Err(e) => return warn(e),
    };
    let cfg = match load_config(&project) {
        Ok(c) => c,
        Err(e) => return warn(e),
    };
    let input = hookio::read_stdin();
    if let Some(log) = shadow_log {
        let words = crate::quiet_panic::guarded(|| shadow(&cfg, mode, &input, &repo))
            .unwrap_or_else(|()| "disagree panic".into());
        logfile::append(
            log,
            &format!("{} repo-edit-lock {mode} {words}", crate::now_utc()),
            LOG_CAP,
        );
        return 0;
    }
    let out = crate::quiet_panic::guarded(|| run(&cfg, mode, &input, &repo)).unwrap_or_else(|()| {
        Outcome {
            stderr: None,
            logs: vec!["repo-edit-lock panic".into()],
        }
    });
    for l in &out.logs {
        let first = l.lines().next().unwrap_or("");
        logfile::append(
            crash_log.unwrap_or(&cfg.error_log),
            &format!("{} {first}", crate::now_utc()),
            LOG_CAP,
        );
    }
    match out.stderr {
        Some(msg) => {
            eprintln!("{msg}");
            2
        }
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn py_int_follows_python() {
        assert!(matches!(py_int("42"), Some(Int::Small(42))));
        assert!(matches!(py_int("+4_2"), Some(Int::Small(42))));
        assert!(matches!(py_int("-7"), Some(Int::Small(-7))));
        assert!(py_int("4__2").is_none());
        assert!(py_int("_4").is_none());
        assert!(py_int("x").is_none());
        assert!(py_int("").is_none());
        assert!(matches!(
            py_int("99999999999999999999"),
            Some(Int::Huge(false))
        ));
    }

    #[test]
    fn broken_lease_is_stale_and_held_by_nobody() {
        assert!(matches!(
            lease_of(Some("lease s1 abc")),
            Some(Lease::Broken)
        ));
        assert!(lease_of(Some("lease")).is_none());
        assert!(
            matches!(lease_of(Some("lease s1 1000\n")), Some(Lease::Of(s, t)) if s == "s1" && t == 1.0)
        );
    }
}
