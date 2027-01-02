//! The guard's answer to a command, and what the real shells do with one.

use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_claude-guard");

/// A temp folder to judge commands in, with a home of its own.
pub struct Place(pub String);

impl Place {
    pub fn new(name: &str) -> Place {
        let d = format!(
            "{}/claude-guard-{name}-{}",
            std::env::temp_dir().to_string_lossy().trim_end_matches('/'),
            std::process::id()
        );
        std::fs::create_dir_all(format!("{d}/home/.local/state/claude-guard")).unwrap();
        // Not every macOS has `timeout`: `prints` finds this one first.
        std::fs::create_dir_all(format!("{d}/bin")).unwrap();
        let timeout = format!("{d}/bin/timeout");
        std::fs::write(&timeout, "#!/bin/sh\nshift\nexec \"$@\"\n").unwrap();
        std::fs::set_permissions(&timeout, std::fs::Permissions::from_mode(0o755)).unwrap();
        Place(d)
    }

    pub fn answer(&self, command: &str) -> String {
        self.answer_with_path(command, "/nowhere")
    }

    /// The answer with `first` ahead of the other folders in PATH.
    pub fn answer_with_path(&self, command: &str, first: &str) -> String {
        self.answer_from(command, first, &self.0)
    }

    /// The answer in `folder`, which needn't exist.
    #[allow(dead_code)]
    pub fn answer_in(&self, command: &str, folder: &str) -> String {
        self.answer_from(command, "/nowhere", folder)
    }

    fn answer_from(&self, command: &str, first: &str, folder: &str) -> String {
        let path = std::env::var("PATH").unwrap_or_default();
        let input = json!({"session_id": "s", "cwd": folder, "hook_event_name": "PreToolUse",
            "permission_mode": "bypassPermissions", "tool_name": "Bash", "tool_input": {"command": command}});
        let mut child = Command::new(BIN)
            .args(["bash", "--no-log"])
            .env("HOME", format!("{}/home", self.0))
            .env("CLAUDE_GUARD_PERMIT", "off")
            .env("PATH", format!("{first}:{path}"))
            .env_remove("PWD")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        // The pip rule answers with an exit code.
        if out.status.code() == Some(2) {
            return "deny".into();
        }
        assert!(out.status.success(), "{command}");
        if out.stdout.is_empty() {
            return "pass".into();
        }
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        v["hookSpecificOutput"]["permissionDecision"]
            .as_str()
            .unwrap_or("pass")
            .to_string()
    }

    /// Whether bash or zsh runs what comes after `before` on its line.
    #[allow(dead_code)]
    pub fn shell_goes_on(&self, before: &str) -> bool {
        ["zsh", "bash"].iter().any(|sh| {
            self.prints(sh, &format!("{before}; echo MA\"\"RK"))
                .lines()
                .any(|l| l == "MARK")
        })
    }

    /// What `sh` prints for `command`, with programs in the folder's `bin` found first.
    pub fn prints(&self, sh: &str, command: &str) -> String {
        let path = std::env::var("PATH").unwrap_or_default();
        let mut c = Command::new(sh);
        if sh == "zsh" {
            c.arg("-f");
        }
        let out = c
            .args(["-c", command])
            .current_dir(&self.0)
            .env("HOME", format!("{}/home", self.0))
            .env("PATH", format!("{}/bin:{path}", self.0))
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        out.map_or(String::new(), |o| {
            String::from_utf8_lossy(&o.stdout).into_owned()
        })
    }
}

/// `form` with `command` for its `@`, except where the `@` is the shell's own (`$@`, `${a[@]}`).
#[allow(dead_code)]
pub fn filled(form: &str, command: &str) -> String {
    form.replace("$@", "$\u{1}")
        .replace("[@]", "[\u{1}]")
        .replace('@', command)
        .replace('\u{1}', "@")
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
