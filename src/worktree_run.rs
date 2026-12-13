//! `claude-guard worktree run -- <command>`: start a dev server (or any long command) tied to the checkout it runs
//! in. It gets the checkout's ports in `PORT` (the range's first port), `PORT_RANGE` (`first-last`) and
//! `CLAUDE_WORKTREE_PORT_BASE` (and, in a worktree, its own `DB_DATABASE`), runs in its own process group, and is recorded under the checkout's git folder
//! (`<git dir>/claude-guard-tether/<pid>`). Removing the worktree (`worktree remove`, `worktree rm`, the sweep) stops
//! every recorded group first: TERM, then KILL after 5 seconds. INT, TERM and HUP sent to `run` reach the group too.

use crate::worktree::{git, pid_alive};
use crate::worktree_ports;
use std::fs;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

const STOP_GRACE: Duration = Duration::from_secs(5);

type R<T> = Result<T, String>;

static SIGNALLED: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(sig: std::ffi::c_int) {
    SIGNALLED.store(sig, Ordering::SeqCst);
}

fn catch_signals() {
    unsafe extern "C" {
        fn signal(sig: std::ffi::c_int, handler: extern "C" fn(std::ffi::c_int)) -> usize;
    }
    for sig in [1, 2, 15] {
        // SAFETY: the handler only stores into an atomic, which is async-signal-safe.
        unsafe {
            signal(sig, on_signal);
        }
    }
}

fn tether_dir(git_dir: &str) -> String {
    format!("{git_dir}/claude-guard-tether")
}

/// The ports a checkout's commands get, as `KEY=value` pairs.
pub fn port_env(base: u16) -> Vec<(String, String)> {
    let last = base + worktree_ports::SIZE - 1;
    vec![
        ("PORT".into(), base.to_string()),
        ("PORT_RANGE".into(), format!("{base}-{last}")),
        ("CLAUDE_WORKTREE_PORT_BASE".into(), base.to_string()),
    ]
}

/// Run `argv` tied to the checkout of the current folder; returns its exit code.
pub fn run(argv: &[String]) -> i32 {
    match run_inner(argv) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("claude-guard worktree run: {e}");
            1
        }
    }
}

fn run_inner(argv: &[String]) -> R<i32> {
    let Some((prog, args)) = argv.split_first() else {
        return Err("usage: claude-guard worktree run -- <command> [args...]".into());
    };
    let top = git(".", &["rev-parse", "--show-toplevel"])?;
    let git_dir = git(".", &["rev-parse", "--absolute-git-dir"])?;
    let env = crate::worktree::checkout_env(&top)?;
    let base: u16 = env
        .iter()
        .find(|(k, _)| k == "PORT")
        .and_then(|(_, v)| v.parse().ok())
        .ok_or("no port range")?;
    catch_signals();
    let mut child = Command::new(prog)
        .args(args)
        .envs(env)
        .stdin(Stdio::inherit())
        .process_group(0)
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    let pid = child.id();
    let dir = tether_dir(&git_dir);
    let record = format!("{dir}/{pid}");
    let _ = fs::create_dir_all(&dir);
    let _ = fs::write(&record, argv.join(" ") + "\n");
    eprintln!(
        "claude-guard worktree run: {prog} on ports {base}-{} (PORT={base}), stopped when this worktree is removed",
        base + worktree_ports::SIZE - 1
    );
    let mut stop_sent: Option<Instant> = None;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {}
            Err(e) => {
                let _ = fs::remove_file(&record);
                return Err(e.to_string());
            }
        }
        let sig = SIGNALLED.load(Ordering::SeqCst);
        match stop_sent {
            None if sig != 0 => {
                signal_group(pid, "TERM");
                stop_sent = Some(Instant::now());
            }
            Some(t) if t.elapsed() > STOP_GRACE => {
                signal_group(pid, "KILL");
                stop_sent = Some(Instant::now() + Duration::from_secs(3600));
            }
            _ => {}
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let _ = fs::remove_file(&record);
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)))
}

fn signal_group(pgid: u32, sig: &str) {
    let _ = Command::new("kill")
        .args([&format!("-{sig}"), "--", &format!("-{pgid}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn group_alive(pgid: &str) -> bool {
    Command::new("kill")
        .args(["-0", "--", &format!("-{pgid}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// The recorded process groups still running for the checkout whose git folder is `git_dir`.
pub fn running(git_dir: &str) -> Vec<(String, String)> {
    let Ok(rd) = fs::read_dir(tether_dir(git_dir)) else {
        return Vec::new();
    };
    rd.flatten()
        .filter_map(|e| {
            let pid = e.file_name().to_string_lossy().into_owned();
            let cmd = fs::read_to_string(e.path()).unwrap_or_default();
            (pid.chars().all(|c| c.is_ascii_digit()) && group_alive(&pid))
                .then(|| (pid, cmd.trim().to_string()))
        })
        .collect()
}

/// Stop every recorded group of the checkout: TERM, then KILL after the grace time. Returns problems.
pub fn stop_all(git_dir: &str) -> Vec<String> {
    let groups = running(git_dir);
    for (pid, _) in &groups {
        signal_group(pid.parse().unwrap_or(0), "TERM");
    }
    let start = Instant::now();
    while groups.iter().any(|(p, _)| group_alive(p)) && start.elapsed() < STOP_GRACE {
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut problems = Vec::new();
    for (pid, cmd) in &groups {
        if group_alive(pid) {
            signal_group(pid.parse().unwrap_or(0), "KILL");
            std::thread::sleep(Duration::from_millis(200));
            if group_alive(pid) || pid_alive(pid) {
                problems.push(format!("couldn't stop {cmd} (process group {pid})"));
            }
        }
    }
    let _ = fs::remove_dir_all(tether_dir(git_dir));
    problems
}
