//! Hook subcommands print nothing on a panic, even outside their guarded checks (startup, stdin, printing the
//! verdict), and still exit non-zero. Other subcommands keep Rust's usual panic message (the controls).

use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_claude-guard");

/// Run with stdout a pipe whose reader is already closed, so printing anything fails and panics.
fn run_with_closed_stdout(args: &[&str], input: &str) -> (Option<i32>, String) {
    // The stdin pipe of a `true` process that has already exited: no reader is left (Rust 1.85, no std::io::pipe).
    let mut sink = Command::new("/usr/bin/true")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let writer = sink.stdin.take().unwrap();
    sink.wait().unwrap();
    let log = std::env::temp_dir().join(format!("claude-guard-quiet-{}.log", std::process::id()));
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    if args == ["bash"] {
        cmd.arg("--crash-log").arg(&log);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(writer)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let out = child.wait_with_output().unwrap();
    let _ = std::fs::remove_file(&log);
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn a_panic_while_printing_the_verdict_is_quiet() {
    // A blocked command: the hook prints its verdict, which fails on the closed pipe.
    let input = r#"{"tool_name": "Bash", "tool_input": {"command": "sudo ls"}}"#;
    let (code, err) = run_with_closed_stdout(&["bash"], input);
    assert_eq!(code, Some(101), "stderr: {err}");
    assert_eq!(err, "");
    // Control: --version isn't a hook, so the same failure still prints Rust's message.
    let (code, err) = run_with_closed_stdout(&["--version"], "");
    assert_eq!(code, Some(101));
    assert!(err.contains("panicked"), "{err}");
}

#[test]
fn a_panic_at_startup_is_quiet_and_never_shows_the_argument() {
    // An argument that isn't UTF-8 makes std::env::args panic, quoting the argument in its message.
    let mut bad = b"marker-".to_vec();
    bad.push(0xff);
    let bad = OsStr::from_bytes(&bad);
    for hook in [
        "bash",
        "read",
        "husky",
        "prompt",
        "web",
        "session-name",
        "repo",
        "permit",
    ] {
        let out = Command::new(BIN)
            .arg(hook)
            .arg(bad)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(101), "{hook}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), "", "{hook}");
    }
    // Control: `dns` isn't a hook; its panic prints, argument included.
    let out = Command::new(BIN).arg("dns").arg(bad).output().unwrap();
    assert_eq!(out.status.code(), Some(101));
    assert!(String::from_utf8_lossy(&out.stderr).contains("marker-"));
}
