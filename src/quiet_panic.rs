//! Quiet panics for the hooks. Every rule set a hook runs goes through `guarded`: a panic there is caught, records
//! only its source location (`panic_error`), and prints nothing. Its message can quote the command or a file, and a
//! hook's stderr can reach the transcript. A hook process also calls `quiet_everywhere` first, so a panic outside
//! `guarded` (startup, reading stdin, printing the verdict) prints nothing either; it still ends the process with exit
//! code 101. Other processes (the dns commands, tests) keep the previous panic hook.

use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicBool, Ordering};

/// Set by `quiet_everywhere`: every panic in this process is quiet, inside `guarded` or not.
static QUIET_ALL: AtomicBool = AtomicBool::new(false);

thread_local! {
    /// Where the last panic inside `guarded` on this thread happened.
    static PANIC_AT: RefCell<Option<String>> = const { RefCell::new(None) };
    /// True while this thread runs inside `guarded`.
    static IN_GUARD: Cell<bool> = const { Cell::new(false) };
}

/// Install once per process: quiet inside `guarded` (or everywhere after `quiet_everywhere`), else the previous hook.
fn install() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if IN_GUARD.with(Cell::get) || QUIET_ALL.load(Ordering::Relaxed) {
                let at = info
                    .location()
                    .map(|l| format!("{}:{}", l.file(), l.line()));
                PANIC_AT.with(|p| *p.borrow_mut() = at);
            } else {
                previous(info);
            }
        }));
    });
}

/// For hook processes: no panic prints anything from here on. An uncaught one still exits with code 101.
pub fn quiet_everywhere() {
    QUIET_ALL.store(true, Ordering::Relaxed);
    install();
}

/// Run `f`, catching a panic quietly; `Err` means it panicked (details from `panic_error`).
pub fn guarded<T>(f: impl FnOnce() -> T) -> Result<T, ()> {
    install();
    let outer = IN_GUARD.with(|g| g.replace(true));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    IN_GUARD.with(|g| g.set(outer));
    r.map_err(|_| ())
}

/// The error for the last caught panic: where it happened, never its message, which can quote the command (a
/// formatted `panic!`, `expect` or `assert!` message, or a library's).
pub fn panic_error() -> String {
    match PANIC_AT.with(|p| p.borrow_mut().take()) {
        Some(at) => format!("panic at {at}"),
        None => "panic".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A panic whose message holds command text, as a formatted `panic!`, `expect` or `assert!` message can.
    fn command_panic(marker: &str) {
        panic!("echo {marker}");
    }

    fn marker() -> String {
        ["never", "logged", "panic"].join("-")
    }

    #[test]
    fn panic_error_names_the_location_not_the_message() {
        let m = marker();
        assert!(guarded(|| command_panic(&m)).is_err());
        let e = panic_error();
        assert!(e.starts_with("panic at src/quiet_panic.rs:"), "{e}");
        assert!(!e.contains(&m), "{e}");
        // Taken once: a second read without a new panic gives plain "panic".
        assert_eq!(panic_error(), "panic");
        assert_eq!(guarded(|| 7), Ok(7));
    }

    /// Run one ignored test below in a child test process, stderr not captured; returns its stderr.
    fn child_stderr(test: &str) -> String {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                test,
                "--exact",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CLAUDE_GUARD_PANIC_CHILD", "1")
            .output()
            .unwrap();
        assert!(out.status.success(), "child {test} failed");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    #[test]
    fn guarded_panic_prints_nothing_to_stderr() {
        let err = child_stderr("quiet_panic::tests::child_guarded_panic");
        assert!(!err.contains(&marker()), "{err}");
        assert!(!err.contains("panicked"), "{err}");
        // Control: the same panic outside `guarded` still reaches the previous hook, so the check above can fail.
        let err = child_stderr("quiet_panic::tests::child_unguarded_panic");
        assert!(err.contains("panicked") && err.contains(&marker()), "{err}");
        // After `quiet_everywhere` (hook processes), a panic outside `guarded` is quiet too.
        let err = child_stderr("quiet_panic::tests::child_quiet_everywhere_panic");
        assert!(
            !err.contains(&marker()) && !err.contains("panicked"),
            "{err}"
        );
    }

    #[test]
    #[ignore = "run by guarded_panic_prints_nothing_to_stderr in a child process"]
    fn child_guarded_panic() {
        if std::env::var_os("CLAUDE_GUARD_PANIC_CHILD").is_none() {
            return;
        }
        let m = marker();
        assert!(guarded(|| command_panic(&m)).is_err());
        // Nested: the inner call leaves the outer one quiet.
        assert!(
            guarded(|| {
                let _ = guarded(|| 1);
                command_panic(&m);
            })
            .is_err()
        );
        assert!(panic_error().starts_with("panic at "));
    }

    #[test]
    #[ignore = "run by guarded_panic_prints_nothing_to_stderr in a child process"]
    fn child_unguarded_panic() {
        if std::env::var_os("CLAUDE_GUARD_PANIC_CHILD").is_none() {
            return;
        }
        install();
        let m = marker();
        assert!(std::panic::catch_unwind(|| command_panic(&m)).is_err());
    }

    #[test]
    #[ignore = "run by guarded_panic_prints_nothing_to_stderr in a child process"]
    fn child_quiet_everywhere_panic() {
        if std::env::var_os("CLAUDE_GUARD_PANIC_CHILD").is_none() {
            return;
        }
        quiet_everywhere();
        let m = marker();
        assert!(std::panic::catch_unwind(|| command_panic(&m)).is_err());
    }

    /// Every hook catches panics through `guarded`, so none can print a message: no other `catch_unwind` in src/.
    #[test]
    fn hooks_catch_panics_only_through_guarded() {
        let mut found = Vec::new();
        let mut dirs = vec![std::path::PathBuf::from(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src"
        ))];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") && !p.ends_with("quiet_panic.rs")
                {
                    let text = std::fs::read_to_string(&p).unwrap();
                    for (i, line) in text.lines().enumerate() {
                        if line.contains("catch_unwind(") {
                            found.push(format!("{}:{}", p.display(), i + 1));
                        }
                    }
                }
            }
        }
        assert!(
            found.is_empty(),
            "use quiet_panic::guarded instead: {found:?}"
        );
    }
}
