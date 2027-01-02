//! Deletes of merged branches without a prompt (`[[branch_delete]]` in environments.local.toml): real checkouts of
//! local remotes that look like GitHub, one row per command or per state of the branch.

mod common;

use common::BIN;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const LOCAL: &str = r#"
[github_ssh]
hosts = ["work-github.com"]

[[github]]
repo = "example-me/*"
allow = ["push", "pr", "run"]

[[branch_delete]]
repo = "example-me/app"
merged_into = ["develop", "main"]
keep = ["release/**", "demo"]

[[branch_delete]]
repo = "example-me/none"
merged_into = ["trunk"]

[[branch_delete]]
repo = "example-bot/*"
merged_into = ["main"]
subagents = true

[[branch_delete]]
repo = "example-me/*"
merged_into = ["develop"]
"#;

const POLICY: &str = r#"{"permissions":{"ask":["Bash(git push --delete*)","Bash(git push * --delete*)","Bash(git push -d*)",
"Bash(git push * -d*)","Bash(git -C * push * --delete*)","Bash(rtk git push * --delete*)","Bash(git push * develop*)","Bash(git branch -D*)"]}}"#;

fn root() -> &'static str {
    static R: OnceLock<String> = OnceLock::new();
    R.get_or_init(|| {
        let r = std::fs::canonicalize(common::fresh_dir("permit-delete")).unwrap();
        let r = r.to_string_lossy().into_owned();
        std::fs::create_dir_all(format!("{r}/home")).unwrap();
        // Stands in for ssh: runs what git asks of the host in the folder that holds the remotes.
        let ssh = format!("{r}/ssh.sh");
        std::fs::write(
            &ssh,
            format!("#!/bin/sh\nfor last; do :; done\ncd {r}/remote && eval \"$last\"\n"),
        )
        .unwrap();
        Command::new("chmod").args(["+x", &ssh]).status().unwrap();
        r
    })
}

fn envs() -> [(&'static str, String); 9] {
    let r = root();
    [
        ("HOME", format!("{r}/home")),
        ("GIT_CONFIG_GLOBAL", "/dev/null".into()),
        ("GIT_CONFIG_NOSYSTEM", "1".into()),
        ("GIT_SSH_COMMAND", format!("{r}/ssh.sh")),
        ("GIT_SSH_VARIANT", "ssh".into()),
        ("GIT_AUTHOR_NAME", "t".into()),
        ("GIT_AUTHOR_EMAIL", "t@example.invalid".into()),
        ("GIT_COMMITTER_NAME", "t".into()),
        ("GIT_COMMITTER_EMAIL", "t@example.invalid".into()),
    ]
}

fn git(dir: &str, args: &[&str]) {
    let o = Command::new("git")
        .args(["-C", dir])
        .args(args)
        .envs(envs())
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "git {args:?} in {dir}: {said}");
}

fn commit(dir: &str, message: &str) {
    git(dir, &["commit", "-q", "--allow-empty", "-m", message]);
}

/// A remote `repo` and a clone of it, with the branches the tests need.
fn repository(dir: &str, repo: &str, host: &str) {
    let r = root();
    let (bare, d) = (format!("{r}/remote/{repo}.git"), format!("{r}/{dir}"));
    std::fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "-q", "--bare", "-b", "main"]);
    std::fs::create_dir_all(&d).unwrap();
    git(&d, &["init", "-q", "-b", "main"]);
    git(
        &d,
        &["remote", "add", "origin", &format!("git@{host}:{repo}.git")],
    );
    commit(&d, "one");
    git(&d, &["checkout", "-q", "-b", "develop"]);
    for b in [
        "fix/merged",
        "fix/second",
        "release/1",
        "demo",
        "staging",
        "tagged",
        "feature/Upper",
    ] {
        git(&d, &["checkout", "-q", "-b", b, "develop"]);
        commit(&d, b);
        git(&d, &["checkout", "-q", "develop"]);
        git(&d, &["merge", "-q", "--no-ff", "-m", "merge", b]);
    }
    git(&d, &["checkout", "-q", "-b", "fix/open", "develop"]);
    commit(&d, "not merged");
    // All in main, not in develop.
    git(&d, &["checkout", "-q", "-b", "hotfix", "main"]);
    commit(&d, "hotfix");
    git(&d, &["checkout", "-q", "main"]);
    git(&d, &["merge", "-q", "--ff-only", "hotfix"]);
    git(&d, &["tag", "tagged-too"]);
    git(&d, &["branch", "tagged-too", "develop"]);
    git(&d, &["push", "-q", "origin", "--all"]);
    git(&d, &["push", "-q", "origin", "refs/tags/tagged-too"]);
    git(&d, &["fetch", "-q", "origin"]);
}

fn fixture() -> &'static str {
    static F: OnceLock<()> = OnceLock::new();
    F.get_or_init(|| {
        let r = root();
        repository("app", "example-me/app", "github.com");
        repository("other", "example-me/other", "work-github.com");
        repository("none", "example-me/none", "github.com");
        repository("bot", "example-bot/tool", "github.com");
        repository("theirs", "someone-else/lib", "github.com");
        repository("bucket", "example-me/bucket", "bitbucket.org");
        repository("moved", "example-me/moved", "github.com");
        repository("split", "example-me/split", "github.com");
        repository("mirror", "example-me/mirror", "github.com");
        repository("slow", "example-me/slow", "github.com");
        for name in [
            "follows", "group", "pack", "alias", "linka", "linkb", "partial",
        ] {
            repository(name, &format!("example-me/{name}"), "github.com");
        }
        // An annotated tag origin lacks, which a followed push would send.
        let follows = format!("{r}/follows");
        git(&follows, &["tag", "-a", "v1", "-m", "x", "develop"]);
        git(&follows, &["config", "push.followTags", "true"]);
        let evil = "git@github.com:example-me/linkb.git";
        git(&format!("{r}/group"), &["remote", "add", "evil", evil]);
        git(&format!("{r}/group"), &["config", "remotes.origin", "evil"]);
        git(
            &format!("{r}/pack"),
            &["config", "remote.origin.receivepack", "git-receive-pack /x"],
        );
        let alias = format!("{r}/remote/example-me/alias.git");
        git(
            &alias,
            &["symbolic-ref", "refs/heads/alias", "refs/heads/develop"],
        );
        // `linka/lnk/..` is linka by name, and linkb for a program that follows the link.
        std::fs::create_dir_all(format!("{r}/linkb/sub")).unwrap();
        std::os::unix::fs::symlink(format!("{r}/linkb/sub"), format!("{r}/linka/lnk")).unwrap();
        let linkb = format!("{r}/linkb");
        git(&linkb, &["checkout", "-q", "fix/merged"]);
        commit(&linkb, "only here");
        git(&linkb, &["push", "-q", "origin", "fix/merged"]);
        git(
            &format!("{r}/remote/example-me/partial.git"),
            &["config", "uploadpack.allowFilter", "true"],
        );
        let other = format!("{r}/moved-writer");
        let url = "git@github.com:example-me/moved.git";
        git(r, &["clone", "-q", url, &other]);
        // Since the last fetch: a commit on a merged branch, and develop wound back past another.
        git(&other, &["checkout", "-q", "fix/merged"]);
        commit(&other, "late");
        git(&other, &["push", "-q", "origin", "fix/merged"]);
        git(
            &other,
            &["push", "-q", "--force", "origin", "origin/main:develop"],
        );
        let split = format!("{r}/split");
        git(
            &split,
            &[
                "config",
                "remote.origin.pushurl",
                "git@github.com:example-me/app.git",
            ],
        );
        git(
            &format!("{r}/mirror"),
            &["config", "remote.origin.mirror", "true"],
        );
        let app = format!("{r}/app");
        git(
            &app,
            &[
                "worktree",
                "add",
                "-q",
                "--detach",
                &format!("{r}/linked"),
                "develop",
            ],
        );
        for (f, text) in [
            ("environments.toml", "schema = 1\n"),
            ("environments.local.toml", LOCAL),
            ("policy.json", POLICY),
        ] {
            std::fs::write(format!("{r}/{f}"), text).unwrap();
        }
    });
    root()
}

fn run(args: &[&str], input: &serde_json::Value, env: &[(&str, &str)]) -> String {
    let mut child = Command::new(BIN)
        .args(args)
        .envs(envs())
        .env_remove("CLAUDE_GUARD_PERMIT")
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes());
    String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
}

/// "allow", or why the dialog shows.
fn asked(dir: &str, command: &str, env: &[(&str, &str)], extra: serde_json::Value) -> String {
    let r = fixture();
    let at = format!("{:?}", std::thread::current().id()).replace(['(', ')'], "");
    let log = format!("{r}/log-{at}");
    let _ = std::fs::remove_file(&log);
    let mut input = serde_json::json!({
        "session_id": "s", "cwd": format!("{r}/{dir}"), "permission_mode": "bypassPermissions",
        "hook_event_name": "PermissionRequest", "tool_name": "Bash", "tool_input": {"command": command},
    });
    for (k, v) in extra.as_object().unwrap() {
        input[k] = v.clone();
    }
    let (map, policy) = (format!("{r}/environments.toml"), format!("{r}/policy.json"));
    let crash = format!("{r}/crash.log");
    let args = [
        "permit",
        "--map",
        &map,
        "--settings",
        &policy,
        "--log",
        &log,
        "--crash-log",
        &crash,
    ];
    let out = run(&args, &input, env);
    let line = std::fs::read_to_string(&log).unwrap_or_default();
    let line: serde_json::Value = serde_json::from_str(line.trim()).unwrap_or_default();
    if out.contains(r#""behavior":"allow""#) {
        let target = line["target"].as_str().unwrap_or_default();
        assert!(
            target.contains(" delete "),
            "allowed as something else: {line}"
        );
        return "allow".into();
    }
    line["reason"].as_str().unwrap_or("no reason").to_string()
}

fn why(dir: &str, command: &str) -> String {
    asked(dir, command, &[], serde_json::json!({}))
}

/// Each row: folder, command, and a part of the answer ("allow", or the reason it asks; "" for any).
fn check(rows: &[(&str, &str, &str)]) {
    let fails: Vec<String> = rows
        .iter()
        .filter_map(|(dir, cmd, want)| {
            let got = why(dir, cmd);
            let ok = match *want {
                "allow" => got == "allow",
                w => got != "allow" && got.contains(w),
            };
            (!ok).then(|| format!("{cmd:?} in {dir}:\n    want {want}\n    got  {got}"))
        })
        .collect();
    assert!(fails.is_empty(), "\n{}", fails.join("\n"));
}

const D: &str = "git push origin --delete fix/merged";

#[test]
fn a_merged_branch_goes() {
    let r = fixture();
    check(&[
        ("app", D, "allow"),
        ("app", "git push --delete origin fix/second", "allow"),
        ("app", "git push -q origin -d fix/merged", "allow"),
        (
            "app",
            "git push --no-follow-tags origin --delete fix/merged 2>&1 | tail -2",
            "allow",
        ),
        ("app", "git push origin --delete 'feature/Upper'", "allow"),
        ("app", "git push origin --delete hotfix", "allow"),
        ("app", "rtk git push origin --delete fix/merged", "allow"),
        (
            "app",
            &format!("{D}; git fetch -q --prune origin; echo \"deleted $?\""),
            "allow",
        ),
        ("app", &format!("{D} && git branch -d fix/merged"), "allow"),
        ("theirs", &format!("cd {r}/app && {D}"), "allow"),
        (
            "theirs",
            &format!("git -C {r}/app push origin --delete fix/merged"),
            "allow",
        ),
        ("linked", D, "allow"),
        ("other", D, "allow"),
    ]);
}

#[test]
fn anything_not_merged_on_origin_asks() {
    check(&[
        (
            "app",
            "git push origin --delete fix/open",
            "has commits that aren't in develop or main",
        ),
        // Only the entry's own branches count: this one is in main.
        (
            "other",
            "git push origin --delete hotfix",
            "has commits that aren't in develop",
        ),
        ("none", D, "has commits that aren't in trunk"),
        (
            "app",
            "git push origin --delete no-such-branch",
            "origin has no branch",
        ),
        // The last fetch says merged; origin doesn't any more.
        ("moved", D, "has commits this checkout doesn't"),
        (
            "moved",
            "git push origin --delete fix/second",
            "has commits that aren't in develop",
        ),
        (
            "app",
            "git push origin --delete tagged-too",
            "also the name of a tag",
        ),
    ]);
}

#[test]
fn kept_and_protected_branches_ask() {
    let r = fixture();
    check(&[
        (
            "app",
            "git push origin --delete release/1",
            "keeps release/1",
        ),
        ("app", "git push origin --delete demo", "keeps demo"),
        (
            "app",
            "git push origin --delete develop",
            "others are merged into",
        ),
        (
            "app",
            "git push origin --delete main",
            "others are merged into",
        ),
        (
            "app",
            "git push origin --delete staging",
            "others are merged into",
        ),
        (
            "app",
            "git push origin --delete Develop",
            "others are merged into",
        ),
    ]);
    // The bash guard blocks those itself.
    let input = serde_json::json!({
        "session_id": "s", "cwd": format!("{r}/app"), "permission_mode": "bypassPermissions",
        "hook_event_name": "PreToolUse", "tool_name": "Bash",
        "tool_input": {"command": "git push origin --delete develop"},
    });
    let (map, crash) = (format!("{r}/environments.toml"), format!("{r}/crash.log"));
    let out = run(
        &["bash", "--no-log", "--crash-log", &crash, "--map", &map],
        &input,
        &[],
    );
    assert!(out.contains(r#""deny""#), "{out}");
}

#[test]
fn only_one_written_shape_is_read() {
    let r = fixture();
    let rows = [
        "git push origin --delete fix/merged fix/second",
        "git push origin --delete $B",
        "B=fix/merged; git push origin --delete $B",
        "B=fix/merged; git push origin --delete \"$B\"",
        "for b in fix/merged; do git push origin --delete fix/merged; done",
        "git push origin --delete $(echo fix/merged)",
        "git push origin :fix/merged",
        "git push origin --delete refs/heads/fix/merged",
        "git push origin --delete heads/fix/merged",
        "git push origin --delete fix/merged --force",
        "git push origin --delete fix/merged --no-verify",
        "git push origin --delete --tags fix/merged",
        "git push origin -fd fix/merged",
        "git push --del origin fix/merged",
        "git push --delete fix/merged",
        "git push git@github.com:example-me/app.git --delete fix/merged",
        "git push --repo=origin --delete fix/merged",
        "git -c alias.x=y push origin --delete fix/merged",
        "git --git-dir=.git push origin --delete fix/merged",
        "git push origin main && git push origin --delete fix/merged",
        "git merge fix/open; git push origin --delete fix/merged",
        "git fetch -q origin; git push origin --delete fix/merged",
        "echo hi; git push origin --delete fix/merged",
        "git push origin --delete fix/merged; git push origin --delete fix/open",
        "git push origin --delete fix/merged; git push origin --delete fix/second",
        "git push origin --delete fix/merged & git push origin fix/open:fix/merged",
        "git push origin --delete fix/merged; git branch -D fix/open",
        "git push origin --delete fix/merged; rm -rf /tmp/x",
        "git push origin --delete fix/merged | sh",
        "git push origin --delete fix/merged > out.txt",
        "git push origin --delete fix/merged; git fetch origin main:develop",
        "git push origin --delete fix/merged; git fetch --upload-pack=x origin",
        "GIT_DIR=/x git push origin --delete fix/merged",
        "(git push origin --delete fix/merged)",
        "if true; then git push origin --delete fix/merged; fi",
        "git push origin --delete fix/merged \\\n fix/open",
        "git push origin --delete fix/merged # x",
        "git push origin --delete fix/merged\r",
        "git push origin --delete fix/merged\u{a0}x",
        "git push origin --delete fix/merge?",
        "git push origin --delete fix/{merged,open}",
        "git push origin --delete ~/x",
        "git push origin --delete -- fix/merged",
        "git push origin --delete ''",
        "git push origin --delete HEAD",
        "git push origin --delete @",
        "git push origin --delete fix/merged^",
        "git push origin --delete fix//merged",
        "git push origin --delete fix/../fix/merged",
        "git push origin --delete +fix/merged",
        "git push -d -d origin fix/merged",
        "&& git push origin --delete fix/merged",
        "git push origin --delete fix/merged &&",
        "git() { true; }; git push origin --delete fix/merged",
        "echo git push origin --delete fix/merged",
    ];
    let fails: Vec<&&str> = rows.iter().filter(|c| why("app", c) == "allow").collect();
    assert!(fails.is_empty(), "{fails:#?}");
    check(&[
        ("theirs", &format!("cd {r}/app; {D}"), ""),
        ("app", &format!("cd app && {D}"), ""),
        ("app", &format!("cd {r}/app && cd {r}/theirs && {D}"), ""),
        ("app", &format!("cd {r}/theirs && {D}"), ""),
    ]);
}

#[test]
fn other_repositories_and_odd_remotes_ask() {
    check(&[
        ("theirs", D, ""),
        ("bucket", D, ""),
        ("split", D, "read from another place"),
        ("mirror", D, "mirror"),
        ("remote", D, ""),
    ]);
}

#[test]
fn a_subagent_only_where_the_entry_says() {
    let sub = || serde_json::json!({"agent_id": "a1"});
    assert_ne!(asked("app", D, &[], sub()), "allow");
    let hotfix = "git push origin --delete hotfix";
    assert_eq!(asked("bot", hotfix, &[], sub()), "allow");
    assert_eq!(why("bot", hotfix), "allow");
    assert!(asked("bot", D, &[], sub()).contains("aren't in main"));
    for mode in ["default", "plan", "acceptEdits"] {
        let got = asked("app", D, &[], serde_json::json!({"permission_mode": mode}));
        assert!(got.contains("bypassPermissions"), "{got}");
    }
    let off = [("CLAUDE_GUARD_PERMIT", "off")];
    assert_ne!(asked("app", D, &off, serde_json::json!({})), "allow");
}

#[test]
fn a_remote_that_does_not_answer_asks_in_time() {
    let r = fixture();
    let hang = format!("{r}/hang.sh");
    std::fs::write(&hang, "#!/bin/sh\nsleep 60\n").unwrap();
    Command::new("chmod").args(["+x", &hang]).status().unwrap();
    let start = std::time::Instant::now();
    let got = asked(
        "slow",
        D,
        &[("GIT_SSH_COMMAND", &hang)],
        serde_json::json!({}),
    );
    assert!(got.contains("couldn't be read in time"), "{got}");
    let took = start.elapsed().as_secs_f32();
    assert!((5.5..9.0).contains(&took), "{took}");
}

/// Real pushes: what was allowed deletes that branch and nothing else.
#[test]
fn what_runs_is_what_was_checked() {
    let r = fixture();
    repository("real", "example-me/real", "github.com");
    let heads = || {
        let o = Command::new("git")
            .args(["-C", &format!("{r}/remote/example-me/real.git")])
            .args(["for-each-ref", "--format=%(refname)"])
            .output()
            .unwrap();
        String::from_utf8(o.stdout).unwrap()
    };
    let before = heads();
    let cmd =
        "git push origin --delete fix/merged 2>&1 | tail -2; git fetch -q --prune origin; echo $?";
    assert_eq!(why("real", cmd), "allow");
    let o = Command::new("zsh")
        .args(["-fc", cmd])
        .current_dir(format!("{r}/real"))
        .envs(envs())
        .output()
        .unwrap();
    assert!(o.status.success());
    assert_eq!(heads(), before.replace("refs/heads/fix/merged\n", ""));
}

#[test]
fn an_entry_with_a_mistake_turns_the_map_off() {
    let r = fixture();
    let good = "[[branch_delete]]\nrepo = \"a/*\"\nmerged_into = [\"develop\"]\nkeep = [\"x/**\"]\nsubagents = false\n";
    let invalid = |name: &str, team: &str, local: &str| {
        std::fs::write(format!("{r}/{name}.toml"), team).unwrap();
        std::fs::write(format!("{r}/{name}.local.toml"), local).unwrap();
        let o = Command::new(BIN)
            .args(["permit", "--dry-run", "--map", &format!("{r}/{name}.toml")])
            .args(["--command", "ls", "--cwd", r])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).contains("the map is invalid")
    };
    let team = "schema = 1\n";
    assert!(!invalid("b0", team, good));
    assert!(!invalid(
        "b1",
        team,
        "[[branch_delete]]\nrepo = \"a/b\"\nmerged_into = [\"main\"]\n"
    ));
    for (n, (from, to)) in [
        ("repo = \"a/*\"\n", ""),
        ("\"a/*\"", "\"*\""),
        ("\"a/*\"", "\"a\""),
        ("merged_into = [\"develop\"]\n", ""),
        ("[\"develop\"]", "[]"),
        ("[\"develop\"]", "\"develop\""),
        ("[\"develop\"]", "[\"*\"]"),
        ("[\"develop\"]", "[\"--upload-pack=x\"]"),
        ("[\"develop\"]", "[\"refs/heads/develop\"]"),
        ("[\"x/**\"]", "[\"/x\"]"),
        ("subagents = false", "subagents = \"no\""),
        ("keep =", "keeps ="),
    ]
    .iter()
    .enumerate()
    {
        assert_ne!(good.replace(from, to), good);
        assert!(
            invalid(&format!("b2{n}"), team, &good.replace(from, to)),
            "{from} -> {to}"
        );
    }
    assert!(invalid("b3", &format!("{team}{good}"), ""), "team map");
}

/// Found by a review: each of these was allowed, and did something else or took too long.
#[test]
fn a_delete_sends_nothing_else_and_reaches_the_repository_it_names() {
    let r = fixture();
    check(&[
        ("follows", D, "push.followTags"),
        (
            "follows",
            "git push --no-follow-tags origin --delete fix/merged",
            "allow",
        ),
        ("group", D, "remotes.origin"),
        ("pack", D, "receivepack"),
        (
            "alias",
            "git push origin --delete alias",
            "stands for another branch",
        ),
        ("linkb", D, "has commits that aren't in develop"),
        ("linka", D, "allow"),
        (
            "linka",
            "git -C lnk/.. push origin --delete fix/merged",
            "has commits that aren't in develop",
        ),
        (
            "theirs",
            &format!("git -C {r}/linka/lnk/.. push origin --delete fix/merged"),
            "has commits that aren't in develop",
        ),
        (
            "theirs",
            &format!("cd {r}/linka/lnk && git -C .. push origin --delete fix/merged"),
            "has commits that aren't in develop",
        ),
        ("app", "git push origin --delete tag", ""),
        ("app", &format!("{D};; echo x"), ""),
        ("app", &format!(";{D}"), ""),
        ("app", &format!("{D};"), "allow"),
    ]);
    // Ordinary pushes go the same way, so they have the same limits.
    let push = |dir: &str| why(dir, "git push --no-follow-tags origin develop");
    assert!(push("group").contains("remotes.origin") && push("pack").contains("receivepack"));
}

/// Every lookup shares one limit, also where git would fetch a missing commit by itself.
#[test]
fn a_partial_clone_on_a_slow_host_asks_in_time() {
    let r = fixture();
    let d = format!("{r}/partial-clone");
    let url = "git@github.com:example-me/partial.git";
    git(
        r,
        &[
            "clone",
            "-q",
            "--filter=tree:0",
            "--no-checkout",
            "--depth=1",
            url,
            &d,
        ],
    );
    let slow = format!("{r}/slow.sh");
    let text =
        format!("#!/bin/sh\nsleep 3\nfor last; do :; done\ncd {r}/remote && eval \"$last\"\n");
    std::fs::write(&slow, text).unwrap();
    Command::new("chmod").args(["+x", &slow]).status().unwrap();
    let start = std::time::Instant::now();
    let got = asked(
        "partial-clone",
        D,
        &[("GIT_SSH_COMMAND", &slow)],
        serde_json::json!({}),
    );
    assert_ne!(got, "allow");
    let took = start.elapsed().as_secs_f32();
    assert!(took < 5.0, "{took}: {got}");
}
