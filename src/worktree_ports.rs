//! Port ranges for checkouts: each one gets 10 ports of its own (`base` to `base + 9`, from 20000 to 29999) for dev
//! servers, so agents in parallel worktrees never fight over a port. The registry is
//! `~/.local/state/claude-guard/worktree-ports.json` (canonical checkout path -> base), changed under a lock; every
//! change drops entries whose folder is gone. A new range is one that's free in the registry and on 127.0.0.1 now.

use serde_json::{Map, Value};
use std::fs;
use std::net::TcpListener;
use std::time::{Duration, Instant};

pub const SIZE: u16 = 10;
const FIRST: u16 = 20_000;
const SLOTS: u16 = 1_000;
const LOCK_WAIT: Duration = Duration::from_secs(10);

type R<T> = Result<T, String>;

fn state_dir() -> String {
    format!("{}/.local/state/claude-guard", crate::home())
}

fn registry_path() -> String {
    format!("{}/worktree-ports.json", state_dir())
}

/// The key for a checkout: its canonical path, so `/tmp/...` and `/private/tmp/...` are one entry.
fn key(path: &str) -> String {
    fs::canonicalize(path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.trim_end_matches('/').to_string())
}

fn read_registry() -> Map<String, Value> {
    fs::read_to_string(registry_path())
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn write_registry(m: &Map<String, Value>) -> R<()> {
    fs::create_dir_all(state_dir()).map_err(|e| e.to_string())?;
    let tmp = format!("{}.{}", registry_path(), std::process::id());
    let text =
        serde_json::to_string_pretty(&Value::Object(m.clone())).map_err(|e| e.to_string())?;
    fs::write(&tmp, text + "\n").map_err(|e| e.to_string())?;
    fs::rename(&tmp, registry_path()).map_err(|e| e.to_string())
}

/// Run `f` on the registry under the lock, dropping entries whose folder is gone, and save it.
fn with_registry<T>(f: impl FnOnce(&mut Map<String, Value>) -> R<T>) -> R<T> {
    let _lock = Lock::acquire(&format!("{}/worktree-ports.lock", state_dir()))?;
    let mut m = read_registry();
    m.retain(|path, _| std::path::Path::new(path).is_dir());
    let out = f(&mut m)?;
    write_registry(&m)?;
    Ok(out)
}

fn base_of(v: &Value) -> Option<u16> {
    v.as_u64().and_then(|n| u16::try_from(n).ok())
}

/// The checkout's range, if it has one.
pub fn lookup(path: &str) -> Option<u16> {
    read_registry().get(&key(path)).and_then(base_of)
}

/// The checkout's range: the one it has, or a new free one.
pub fn allocate(path: &str) -> R<u16> {
    let k = key(path);
    with_registry(|m| {
        if let Some(b) = m.get(&k).and_then(base_of) {
            return Ok(b);
        }
        let taken: Vec<u16> = m.values().filter_map(base_of).collect();
        // Start at a slot derived from the path, so a checkout tends to get the same range again.
        let start = (crate::worktree::fnv1a(&k) % u64::from(SLOTS)) as u16;
        for i in 0..SLOTS {
            let base = FIRST + ((start + i) % SLOTS) * SIZE;
            if !taken.contains(&base) && range_free(base) {
                m.insert(k.clone(), Value::from(base));
                return Ok(base);
            }
        }
        Err("no free port range between 20000 and 29999".into())
    })
}

/// Give the checkout's range back.
pub fn release(path: &str) {
    let k = key(path);
    let _ = with_registry(|m| {
        m.remove(&k);
        Ok(())
    });
}

fn range_free(base: u16) -> bool {
    (base..base + SIZE).all(|p| TcpListener::bind(("127.0.0.1", p)).is_ok())
}

/// A lock folder; a holder that died is cleared by the next waiter.
struct Lock(String);

impl Lock {
    fn acquire(path: &str) -> R<Lock> {
        if let Some(parent) = std::path::Path::new(path).parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let start = Instant::now();
        loop {
            if fs::create_dir(path).is_ok() {
                let _ = fs::write(format!("{path}/pid"), std::process::id().to_string());
                return Ok(Lock(path.to_string()));
            }
            let holder = fs::read_to_string(format!("{path}/pid")).unwrap_or_default();
            if !holder.trim().is_empty() && !crate::worktree::pid_alive(holder.trim()) {
                let _ = fs::remove_dir_all(path);
                continue;
            }
            if start.elapsed() > LOCK_WAIT {
                return Err(format!("port registry lock {path} still held"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
