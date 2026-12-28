//! `cd LINK/..` through the built program, for every rule that follows a `cd`. The shell drops LINK by name and stays
//! in the folder that holds it; the parent of what LINK points at is another folder, and must not be the one judged.
//! docs/adr/0016-cd-is-followed-by-name.md has the reasoning.

mod common;

use common::BIN;
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::symlink;
use std::process::{Command, Stdio};

const MAP: &str = r#"schema = 1
enabled = true
[[stacks]]
repo = "example-org/infra"
path = "stacks/staging/**"
env = "nonprod"
[[stacks]]
repo = "example-org/infra"
path = "stacks/live/**"
env = "prod"
[serverless]
nonprod_stages = ["stg"]
"#;

const POLICY: &str = r#"{"permissions":{"ask":["Bash(git push * main*)","Bash(gh pr merge*)","Bash(gh pr create*)"]}}"#;

/// Work a person keeps (`work`, not in temp) with links into other folders, and a temp folder the guard lets go.
struct Places {
    work: String,
    temp: String,
}

impl Drop for Places {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.work);
        let _ = std::fs::remove_dir_all(&self.temp);
    }
}

fn git(dir: &str, args: &[&str]) {
    let o = Command::new("git")
        .args([
            "-C",
            dir,
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.com",
        ])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(o.status.success(), "git {args:?}: {o:?}");
}

impl Places {
    fn new(name: &str) -> Places {
        let work = format!(
            "{}/.cache/claude-guard-tests/links-{name}-{}",
            std::env::var("HOME").unwrap().trim_end_matches('/'),
            std::process::id()
        );
        let _ = std::fs::remove_dir_all(&work);
        std::fs::create_dir_all(&work).unwrap();
        let real = |p: String| {
            std::fs::canonicalize(p)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        };
        let p = Places {
            work: real(work),
            temp: real(common::fresh_dir(&format!("links-{name}"))),
        };
        for (rel, text) in [
            ("map/environments.toml", MAP),
            ("map/policy.json", POLICY),
            ("home/.aws/x", ""),
        ] {
            p.write(rel, text);
        }
        p
    }

    fn write(&self, rel: &str, text: &str) {
        put(&format!("{}/{rel}", self.work), text);
    }

    fn repo(&self, rel: &str, origin: &str) {
        let d = format!("{}/{rel}", self.work);
        std::fs::create_dir_all(&d).unwrap();
        git(&d, &["init", "-q", "-b", "main"]);
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-q", "--allow-empty", "-m", "x"]);
        git(
            &d,
            &[
                "remote",
                "add",
                "origin",
                &format!("git@github.com:{origin}.git"),
            ],
        );
    }

    /// `work/<at>` -> `to` (below `work`, or absolute).
    fn link(&self, at: &str, to: &str) {
        let to = if to.starts_with('/') {
            to.into()
        } else {
            format!("{}/{to}", self.work)
        };
        std::fs::create_dir_all(&to).unwrap();
        symlink(to, format!("{}/{at}", self.work)).unwrap();
    }

    /// A hook's answer to `command` in `dir` (`@W`, `@T`: the work and the temp folder), as Claude Code calls it.
    fn hook(&self, args: &[&str], event: &str, dir: &str, command: &str, pwd: &str) -> Value {
        let full = |s: &str| s.replace("@W", &self.work).replace("@T", &self.temp);
        let input = json!({
            "session_id": "s", "cwd": full(dir), "permission_mode": "bypassPermissions",
            "hook_event_name": event, "tool_name": "Bash", "tool_input": {"command": full(command)},
        });
        let map = format!("{}/map/environments.toml", self.work);
        let crash = format!("{}/crash.log", self.work);
        let mut child = Command::new(BIN)
            .args(args)
            .args(["--map", &map, "--no-log", "--crash-log", &crash])
            .env("HOME", format!("{}/home", self.work))
            .env("PWD", full(pwd))
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env_remove("CLAUDE_GUARD_PERMIT")
            .env_remove("GH_REPO")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child
            .stdin
            .take()
            .unwrap()
            .write_all(input.to_string().as_bytes());
        let o = child.wait_with_output().unwrap();
        assert!(
            o.stderr.is_empty(),
            "{command}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        serde_json::from_slice(&o.stdout).unwrap_or(Value::Null)
    }

    /// What the dialog hook says: "allow", or "prompt" when the person is asked.
    fn dialog(&self, dir: &str, command: &str) -> &'static str {
        self.dialog_from(dir, dir, command)
    }

    fn dialog_from(&self, dir: &str, pwd: &str, command: &str) -> &'static str {
        let policy = format!("{}/map/policy.json", self.work);
        let v = self.hook(
            &["permit", "--settings", &policy],
            "PermissionRequest",
            dir,
            command,
            pwd,
        );
        match v["hookSpecificOutput"]["decision"]["behavior"].as_str() {
            Some("allow") => "allow",
            _ => "prompt",
        }
    }

    /// What the bash hook says: "pass", "ask" or "deny".
    fn guard(&self, dir: &str, command: &str) -> String {
        self.guard_from(dir, dir, command)
    }

    fn guard_from(&self, dir: &str, pwd: &str, command: &str) -> String {
        let v = self.hook(&["bash"], "PreToolUse", dir, command, pwd);
        v["hookSpecificOutput"]["permissionDecision"]
            .as_str()
            .unwrap_or("pass")
            .into()
    }
}

fn put(path: &str, text: &str) {
    std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

/// Every row that differs, so one run shows them all.
fn check(rows: &[(&str, &str, &str)], answer: impl Fn(&str, &str) -> String) {
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|(want, dir, command)| {
            let got = answer(dir, command);
            (got != *want).then(|| format!("{command:?} in {dir}: want {want}, got {got}"))
        })
        .collect();
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn staging_deploys() {
    let p = Places::new("deploy");
    for s in ["stacks/staging/api", "stacks/live/api"] {
        p.write(&format!("infra/{s}/stack.tm.hcl"), "stack {}\n");
    }
    p.write(
        "svc/stg/package.json",
        r#"{"scripts":{"ship":"sls deploy -s stg"}}"#,
    );
    p.write(
        "svc/live/package.json",
        r#"{"scripts":{"ship":"sls deploy -s prod"}}"#,
    );
    p.repo("infra", "example-org/infra");
    p.repo("svc", "example-org/svc");
    p.link("infra/stacks/live/api/link", "infra/stacks/staging/api/mod");
    p.link(
        "infra/stacks/staging/api/tolive",
        "infra/stacks/live/api/mod",
    );
    p.link("svc/live/link", "svc/stg/sub");
    let run = "terramate run --no-recursive -- tofu apply tf.plan";
    let rows = [
        (
            "prompt",
            "@W/infra",
            "cd stacks/live/api && tofu apply tf.plan".to_string(),
        ),
        (
            "allow",
            "@W/infra",
            "cd stacks/staging/api && tofu apply tf.plan".into(),
        ),
        (
            "prompt",
            "@W/infra",
            "cd stacks/live/api/link/.. && tofu apply tf.plan".into(),
        ),
        (
            "prompt",
            "@W/infra",
            "cd stacks/live/api/link/../ && tofu apply tf.plan".into(),
        ),
        (
            "prompt",
            "@W/infra",
            "cd stacks/live/api/link && cd .. && tofu apply tf.plan".into(),
        ),
        (
            "prompt",
            "@W/infra",
            format!("cd stacks/live/api/link/.. && {run}"),
        ),
        (
            "prompt",
            "@W/svc",
            "cd live/link/.. && pnpm run ship".into(),
        ),
        (
            "prompt",
            "@W/svc",
            "cd live/link && cd .. && pnpm run ship".into(),
        ),
        // The tool follows the link itself, and `..` without a link is what it looks like.
        (
            "allow",
            "@W/infra",
            "tofu -chdir=stacks/live/api/link/.. apply tf.plan".into(),
        ),
        (
            "prompt",
            "@W/infra",
            "tofu -chdir=stacks/staging/api/tolive/.. apply tf.plan".into(),
        ),
        (
            "allow",
            "@W/infra",
            "cd stacks/live/../staging/api && tofu apply tf.plan".into(),
        ),
        (
            "allow",
            "@W/infra",
            "cd stacks/staging/api/tolive/.. && tofu apply tf.plan".into(),
        ),
        ("allow", "@W/svc", "cd stg/sub/.. && pnpm run ship".into()),
    ];
    let rows: Vec<_> = rows.iter().map(|(w, d, c)| (*w, *d, c.as_str())).collect();
    check(&rows, |d, c| p.dialog(d, c).into());
    // Claude started in the linked folder: the shell still knows it by the link's name.
    let (real, by_name) = (
        "@W/infra/stacks/staging/api/mod",
        "@W/infra/stacks/live/api/link",
    );
    assert_eq!(
        p.dialog_from(real, by_name, "cd .. && tofu apply tf.plan"),
        "prompt"
    );
    assert_eq!(
        p.dialog_from(real, real, "cd .. && tofu apply tf.plan"),
        "allow"
    );
}

fn github(name: &str) -> Places {
    let p = Places::new(name);
    p.write(
        "map/environments.local.toml",
        "[[github]]\nrepo = \"example-me/careful\"\nallow = []\n[[github]]\nrepo = \"example-me/*\"\nallow = [\"push\", \"pr\", \"merge\"]\n",
    );
    p.repo("mine", "example-me/mine");
    p.repo("theirs", "someone-else/lib");
    p.repo("careful", "example-me/careful");
    p.link("theirs/link", "mine/sub");
    p.link("careful/link", "mine/sub");
    p.link("mine/out", "theirs/sub");
    p
}

#[test]
fn github_writes() {
    let p = github("github");
    let push = "git push --no-follow-tags origin main";
    let rows = [
        ("allow", "@W/mine", push.to_string()),
        ("prompt", "@W/theirs", push.into()),
        ("prompt", "@W/theirs", format!("cd link/.. && {push}")),
        (
            "prompt",
            "@W/theirs",
            format!("cd ../theirs/link/.. && {push}"),
        ),
        ("prompt", "@W/theirs", format!("cd link && cd .. && {push}")),
        (
            "prompt",
            "@W/theirs",
            "cd link/.. && gh pr merge 3 --squash".into(),
        ),
        (
            "prompt",
            "@W/theirs",
            "cd link/.. && gh pr create --title x --body y".into(),
        ),
        ("prompt", "@W/careful", format!("cd link/.. && {push}")),
        (
            "prompt",
            "@W/careful",
            "cd link/.. && gh pr merge 3 --squash".into(),
        ),
        // git follows the link itself, and a `cd` that stays at home still runs.
        (
            "allow",
            "@W/theirs",
            "git -C link/.. push --no-follow-tags origin main".into(),
        ),
        ("allow", "@W/mine", format!("cd out/.. && {push}")),
        ("allow", "@W/mine", format!("cd sub/.. && {push}")),
    ];
    let rows: Vec<_> = rows.iter().map(|(w, d, c)| (*w, *d, c.as_str())).collect();
    check(&rows, |d, c| p.dialog(d, c).into());
    check(
        &[
            (
                "ask",
                "@W/theirs",
                "cd link/.. && git push --no-follow-tags origin main",
            ),
            (
                "pass",
                "@W/mine",
                "cd out/.. && git push --no-follow-tags origin main",
            ),
        ],
        |d, c| p.guard(d, c),
    );
}

#[test]
fn text_posted_in_public() {
    let p = github("public");
    let checker = format!("{}/check.sh", p.work);
    p.write("check.sh", "#!/bin/sh\ncat >/dev/null\necho no\nexit 1\n");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&checker, std::fs::Permissions::from_mode(0o755)).unwrap();
    p.write(
        "map/environments.local.toml",
        &format!("[public_text]\ncheck = \"{checker}\"\nprivate = [\"example-me/*\"]\n"),
    );
    check(
        &[
            ("deny", "@W/theirs", "gh pr comment 3 --body hello"),
            (
                "deny",
                "@W/theirs",
                "cd link/.. && gh pr comment 3 --body hello",
            ),
            (
                "deny",
                "@W/theirs",
                "cd link && cd .. && gh pr comment 3 --body hello",
            ),
            ("pass", "@W/mine", "gh pr comment 3 --body hello"),
            (
                "pass",
                "@W/mine",
                "cd out/.. && gh pr comment 3 --body hello",
            ),
        ],
        |d, c| p.guard(d, c),
    );
}

/// `work/app` holds unsaved work, `link` and `clean` lead to a temp folder and a clean repository there.
fn app(name: &str) -> Places {
    let p = Places::new(name);
    p.write("app/src/a.txt", "one\n");
    p.repo("app", "example-org/app");
    p.write("app/src/a.txt", "two\n");
    let clean = format!("{}/clean", p.temp);
    std::fs::create_dir_all(&clean).unwrap();
    git(&clean, &["init", "-q", "-b", "main"]);
    git(&clean, &["commit", "-q", "--allow-empty", "-m", "x"]);
    for d in ["out", "safe/src", "safe/fixtures"] {
        std::fs::create_dir_all(format!("{}/{d}", p.temp)).unwrap();
    }
    p.link("app/link", &format!("{}/safe/sub", p.temp));
    p.link("app/clean", &format!("{clean}/sub"));
    p.link("home/.aws/link", &format!("{}/safe/sub", p.temp));
    p
}

#[test]
fn deletes() {
    let p = app("delete");
    check(
        &[
            ("deny", "@T/out", "cd @W/app && rm -rf src"),
            ("deny", "@T/out", "cd @W/app/link/.. && rm -rf src"),
            ("deny", "@T/out", "cd @W/app/link && cd .. && rm -rf src"),
            ("deny", "@T/out", "pushd @W/app/link/.. && rm -rf src"),
            ("deny", "@T/out", "(cd @W/app/link/.. && rm -rf src)"),
            ("deny", "@T/out", "cd @W/app/link/.. && rm -rf *"),
            ("deny", "@T/out", "cd @W/app/link/.. && find . -delete"),
            ("deny", "@W/app", "cd link/.. && rm -rf src"),
            ("deny", "@W/app", "cd link && rm -rf ../src/../../../app"),
            // Temp stays free, also through `..`.
            ("pass", "@T/out", "cd @T/safe && rm -rf src"),
            ("pass", "@T/out", "cd @T/safe/src/.. && rm -rf src"),
            (
                "pass",
                "@T/out",
                "cd ../safe && cd src && cd .. && rm -rf src",
            ),
            ("pass", "@W/app", "rm -rf link/../src"),
        ],
        |d, c| p.guard(d, c),
    );
    assert_eq!(
        p.guard_from("@T/safe/sub", "@W/app/link", "cd .. && rm -rf src"),
        "deny"
    );
}

#[test]
fn unsaved_changes() {
    let p = app("discard");
    check(
        &[
            ("ask", "@W/app", "git reset --hard"),
            ("ask", "@W/app", "cd clean/.. && git reset --hard"),
            ("ask", "@W/app", "cd clean && cd .. && git reset --hard"),
            ("ask", "@W/app", "cd clean/.. && git checkout -- ."),
            ("ask", "@W/app", "cd clean/.. && git clean -fd"),
            ("ask", "@T/out", "cd @W/app/clean/.. && git reset --hard"),
            (
                "ask",
                "@T/out",
                "cd @W/app/clean && cd .. && git reset --hard",
            ),
            ("pass", "@W/app", "cd clean && git reset --hard"),
            ("pass", "@W/app", "git -C clean/.. reset --hard"),
        ],
        |d, c| p.guard(d, c),
    );
    assert_eq!(
        p.guard_from("@T/clean/sub", "@W/app/clean", "cd .. && git reset --hard"),
        "ask"
    );
}

#[test]
fn secret_files() {
    let p = app("secret");
    check(
        &[
            ("deny", "@T/out", "cd @W/home/.aws && cat credentials"),
            (
                "deny",
                "@T/out",
                "cd @W/home/.aws/link/.. && cat credentials",
            ),
            (
                "deny",
                "@T/out",
                "cd @W/home/.aws/link && cd .. && cat credentials",
            ),
            ("deny", "@T/out", "cd ~/.aws/link/.. && cat credentials"),
            ("deny", "@W/app", "cd link/.. && cat .env"),
            ("pass", "@T/out", "cd @T/safe/src/.. && cat notes"),
        ],
        |d, c| p.guard(d, c),
    );
}

/// The guard reads a script inside the session's project, so the link and what it leads to are both in it.
#[test]
fn scripts() {
    let p = Places::new("script");
    for (name, here) in [("print.sh", "cat .env\n"), ("clean.sh", "rm -rf src\n")] {
        p.write(&format!("app/{name}"), here);
        p.write(&format!("other/{name}"), "echo hello\n");
    }
    p.link("app/link", "other/sub");
    p.link("other/back", "app/sub");
    check(
        &[
            ("deny", "@W", "cd app && bash print.sh"),
            ("deny", "@W", "cd app/link/.. && bash print.sh"),
            ("deny", "@W", "cd app/link/.. && bash clean.sh"),
            ("deny", "@W", "cd app/link && cd .. && bash print.sh"),
            ("deny", "@W", "cd @W/app/link/.. && bash clean.sh"),
            ("pass", "@W", "cd other && bash print.sh"),
            ("pass", "@W", "cd other/back/.. && bash print.sh"),
        ],
        |d, c| p.guard(d, c),
    );
}

/// Other ways to move, or to make `cd` follow links: `mine/out/..` is `theirs` then.
#[test]
fn other_ways_to_move() {
    let p = github("moves");
    let push = "git push --no-follow-tags origin main";
    let rows: Vec<(&str, &str, String)> = [
        "pushd ../theirs &&",
        "builtin cd ../theirs &&",
        "command cd ../theirs &&",
        "chdir ../theirs;",
        "cd -P out/.. &&",
        "set -P; cd out/..;",
        "set -eP; cd out/..;",
        "set -w; cd out/..;",
        "set -o physical; cd out/..;",
        "setopt chaselinks; cd out/..;",
        "set -o CHASE_LINKS; cd out/..;",
        "emulate ksh; cd out/..;",
        "(cd ../theirs;",
    ]
    .iter()
    .map(|m| {
        let end = if m.starts_with('(') { ")" } else { "" };
        ("prompt", "@W/mine", format!("{m} {push}{end}"))
    })
    .chain([
        ("allow", "@W/mine", format!("set -e; cd sub/..; {push}")),
        ("allow", "@W/mine", format!("cd out/..; {push}")),
    ])
    .collect();
    let rows: Vec<_> = rows.iter().map(|(w, d, c)| (*w, *d, c.as_str())).collect();
    check(&rows, |d, c| p.dialog(d, c).into());

    let q = app("moves2");
    check(
        &[
            ("ask", "@T/clean", "builtin cd @W/app && git reset --hard"),
            ("ask", "@T/clean", "chdir @W/app && git reset --hard"),
            ("ask", "@T/clean", "cd @W/app/src; cd ..; git reset --hard"),
            ("deny", "@T/out", "chdir @W/app && rm -rf src"),
            ("deny", "@T/out", "builtin cd @W/app/link/.. && rm -rf src"),
        ],
        |d, c| q.guard(d, c),
    );
    let many: String = (0..40).map(|i| format!("cd /tmp/x{i}; cd ..; ")).collect();
    let started = std::time::Instant::now();
    assert_eq!(q.guard("@W/app", &format!("{many} rm -rf src")), "deny");
    assert_eq!(
        q.guard("@W/app", &format!("{many} git reset --hard")),
        "ask"
    );
    assert!(started.elapsed().as_secs() < 10, "{:?}", started.elapsed());
}
