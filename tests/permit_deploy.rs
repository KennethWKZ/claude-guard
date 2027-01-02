//! Listed deploy scripts without a prompt (`[[deploy_script]]` in environments.local.toml): real checkouts of a local
//! remote in a temp folder, one row per command or per state of the checkout.

mod common;

use common::BIN;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const LOCAL: &str = r#"
[[deploy_script]]
repo = "example-me/api"
script = "deploy:stg"
aws_profile = "shop"
aws_region = "ap-southeast-1"
up_to_date_with = "develop"
runs = [
  "pnpm run check:stg && NODE_ENV=staging sls deploy -s stg",
  "pnpm tsx --env-file=.env.stg scripts/check.ts",
]

[[deploy_script]]
repo = "example-me/api"
script = "deploy:admin:stg"
aws_profile = "shop"
aws_region = "ap-southeast-1"
up_to_date_with = "develop"
runs = [
  "pnpm run check:stg && pnpm run build:stg && sls deploy -c admin.mjs -s stg -p .out",
  "pnpm tsx --env-file=.env.stg scripts/check.ts",
  "sls package -c admin.mjs -s stg -p .out",
]
"#;

const POLICY: &str = r#"{"permissions":{"ask":["Bash(pnpm deploy*)","Bash(pnpm --silent deploy*)","Bash(pnpm run deploy*)",
"Bash(rtk pnpm deploy*)","Bash(sls deploy*)","Bash(aws * delete-*)","Bash(aws * start-*)","Bash(git push * develop*)"]}}"#;

const PACKAGE: &str = r#"{"name":"api","scripts":{
"deploy:stg":"pnpm run check:stg && NODE_ENV=staging sls deploy -s stg",
"deploy:admin:stg":"pnpm run check:stg && pnpm run build:stg && sls deploy -c admin.mjs -s stg -p .out",
"deploy:prod":"NODE_ENV=production sls deploy -s prod",
"deploy:other:stg":"sls deploy -s stg",
"check:stg":"pnpm tsx --env-file=.env.stg scripts/check.ts",
"build:stg":"sls package -c admin.mjs -s stg -p .out"}}"#;

const D: &str = "AWS_PROFILE=shop pnpm deploy:stg";

struct Fixture {
    root: String,
}

fn git(dir: &str, args: &[&str]) -> bool {
    Command::new("git")
        .args(["-C", dir])
        .args(args)
        .env("GIT_CONFIG_GLOBAL", format!("{}/gitconfig", root()))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap()
        .status
        .success()
}

fn must(dir: &str, args: &[&str]) {
    assert!(git(dir, args), "git {args:?} in {dir}");
}

fn root() -> &'static str {
    static R: OnceLock<String> = OnceLock::new();
    R.get_or_init(|| {
        let r = std::fs::canonicalize(common::fresh_dir("permit-deploy")).unwrap();
        let r = r.to_string_lossy().into_owned();
        std::fs::write(
            format!("{r}/gitconfig"),
            format!(
                "[user]\nname = t\nemail = t@example.invalid\n[url \"file://{r}/remote/\"]\ninsteadOf = git@github.com:example-me/\n"
            ),
        )
        .unwrap();
        r
    })
}

fn write(path: String, text: &str) {
    std::fs::write(path, text).unwrap();
}

/// `name`: a clone of the remote with develop checked out.
fn checkout(name: &str) -> String {
    let d = format!("{}/{name}", root());
    must(
        root(),
        &[
            "clone",
            "-q",
            "-b",
            "develop",
            "git@github.com:example-me/api.git",
            &d,
        ],
    );
    d
}

fn commit(dir: &str, file: &str, text: &str) {
    write(format!("{dir}/{file}"), text);
    must(dir, &["add", "-A"]);
    must(dir, &["commit", "-q", "-m", file]);
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let r = root();
        let seed = format!("{r}/seed");
        std::fs::create_dir_all(format!("{seed}/src")).unwrap();
        must(&seed, &["init", "-q", "-b", "develop"]);
        write(format!("{seed}/package.json"), PACKAGE);
        write(format!("{seed}/.gitignore"), ".env.stg\n*.log\n");
        write(format!("{seed}/src/a.ts"), "1\n");
        commit(&seed, "one", "1\n");
        commit(&seed, "two", "2\n");
        std::fs::create_dir_all(format!("{r}/remote")).unwrap();
        must(
            r,
            &[
                "clone",
                "-q",
                "--bare",
                &seed,
                &format!("{r}/remote/api.git"),
            ],
        );

        checkout("clean");
        commit(&checkout("ahead"), "mine", "x\n");
        must(&checkout("behind"), &["reset", "-q", "--hard", "HEAD~1"]);
        let split = checkout("split");
        must(&split, &["reset", "-q", "--hard", "HEAD~1"]);
        commit(&split, "mine", "x\n");
        write(format!("{}/src/a.ts", checkout("edited")), "2\n");
        let staged = checkout("staged");
        write(format!("{staged}/src/a.ts"), "2\n");
        must(&staged, &["add", "-A"]);
        std::fs::remove_file(format!("{}/src/a.ts", checkout("deleted"))).unwrap();
        write(format!("{}/src/new.ts", checkout("new-file")), "1\n");
        write(format!("{}/out.log", checkout("ignored-only")), "1\n");
        let hidden = checkout("hidden");
        must(&hidden, &["update-index", "--skip-worktree", "src/a.ts"]);
        write(format!("{hidden}/src/a.ts"), "2\n");
        let conflict = checkout("conflict");
        must(&conflict, &["checkout", "-q", "-b", "other", "HEAD~1"]);
        commit(&conflict, "two", "other\n");
        assert!(!git(&conflict, &["merge", "-q", "develop"]));
        let quiet = checkout("quiet-config");
        must(&quiet, &["config", "status.showUntrackedFiles", "no"]);
        write(format!("{quiet}/src/new.ts"), "1\n");

        for (name, from, to) in [
            (
                "script-edited",
                "sls deploy -s stg\",\n\"deploy:admin",
                "sls deploy -s stg --force\",\n\"deploy:admin",
            ),
            ("called-edited", "scripts/check.ts", "scripts/other.ts"),
            (
                "pre-script",
                "\"deploy:prod\"",
                "\"predeploy:stg\":\"true\",\"deploy:prod\"",
            ),
            (
                "called-post",
                "\"deploy:prod\"",
                "\"postcheck:stg\":\"true\",\"deploy:prod\"",
            ),
        ] {
            let text = PACKAGE.replace(from, to);
            assert_ne!(text, PACKAGE, "{name}");
            commit(&checkout(name), "package.json", &text);
        }
        let clean = format!("{r}/clean");
        must(
            &clean,
            &[
                "worktree",
                "add",
                "-q",
                "--detach",
                &format!("{r}/linked"),
                "develop",
            ],
        );
        std::os::unix::fs::symlink(format!("{r}/linked"), format!("{r}/by-link")).unwrap();

        // Another repository with the same script name, one without the branch, and ones that don't answer.
        for (name, url) in [
            ("elsewhere", "git@github.com:someone-else/api.git"),
            ("no-remote", "git@unreachable.invalid:example-me/api.git"),
            ("slow", "git@slow.invalid:example-me/api.git"),
        ] {
            must(&checkout(name), &["remote", "set-url", "origin", url]);
        }
        // Behind by a commit it never fetched. Last, and on a remote of its own.
        let late = format!("{r}/late");
        must(
            r,
            &["clone", "-q", "--bare", &seed, &format!("{r}/late.git")],
        );
        must(
            r,
            &[
                "clone",
                "-q",
                "-b",
                "develop",
                &format!("{r}/late.git"),
                &late,
            ],
        );
        must(
            &late,
            &[
                "remote",
                "set-url",
                "origin",
                "git@late.invalid:example-me/api.git",
            ],
        );
        let other = format!("{r}/late-writer");
        must(
            r,
            &[
                "clone",
                "-q",
                "-b",
                "develop",
                &format!("{r}/late.git"),
                &other,
            ],
        );
        commit(&other, "three", "3\n");
        must(&other, &["push", "-q", "origin", "develop"]);
        let gone = format!("{r}/gone");
        must(
            r,
            &["clone", "-q", "--bare", &seed, &format!("{r}/gone.git")],
        );
        must(
            r,
            &[
                "clone",
                "-q",
                "-b",
                "develop",
                &format!("{r}/gone.git"),
                &gone,
            ],
        );
        must(
            &format!("{r}/gone.git"),
            &["branch", "-m", "develop", "main"],
        );
        must(
            &gone,
            &[
                "remote",
                "set-url",
                "origin",
                "git@gone.invalid:example-me/api.git",
            ],
        );
        let config = std::fs::read_to_string(format!("{r}/gitconfig")).unwrap();
        let more = ["late", "gone"].map(|n| {
            format!(
                "[url \"file://{r}/{n}.git\"]\ninsteadOf = git@{n}.invalid:example-me/api.git\n"
            )
        });
        write(format!("{r}/gitconfig"), &(config + &more.concat()));

        std::fs::create_dir_all(format!("{r}/home")).unwrap();
        write(
            format!("{r}/environments.toml"),
            "schema = 1\n[serverless]\nnonprod_stages = [\"stg\"]\n",
        );
        write(format!("{r}/environments.local.toml"), LOCAL);
        write(format!("{r}/policy.json"), POLICY);
        Fixture { root: r.into() }
    })
}

/// "allow", or why it prompts.
fn asked(dir: &str, command: &str, env: &[(&str, &str)], extra: serde_json::Value) -> String {
    let r = &fixture().root;
    let log = format!(
        "{r}/log-{:?}-{}",
        std::thread::current().id(),
        dir.replace('/', "-")
    )
    .replace(['(', ')'], "");
    let _ = std::fs::remove_file(&log);
    let mut input = serde_json::json!({
        "session_id": "s", "cwd": format!("{r}/{dir}"), "permission_mode": "bypassPermissions",
        "hook_event_name": "PermissionRequest", "tool_name": "Bash", "tool_input": {"command": command},
    });
    for (k, v) in extra.as_object().unwrap() {
        input[k] = v.clone();
    }
    let map = format!("{r}/environments.toml");
    let policy = format!("{r}/policy.json");
    let crash = format!("{r}/crash.log");
    let mut child = Command::new(BIN)
        .args([
            "permit",
            "--map",
            &map,
            "--settings",
            &policy,
            "--log",
            &log,
            "--crash-log",
            &crash,
        ])
        .env("HOME", format!("{r}/home"))
        .env("GIT_CONFIG_GLOBAL", format!("{r}/gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_SSH_COMMAND", "false")
        .env_remove("CLAUDE_GUARD_PERMIT")
        .env_remove("AWS_PROFILE")
        .env_remove("AWS_ACCESS_KEY_ID")
        .env_remove("AWS_SECRET_ACCESS_KEY")
        .env_remove("AWS_SESSION_TOKEN")
        .envs(env.iter().copied())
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
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    if String::from_utf8_lossy(&o.stdout).contains(r#""behavior":"allow""#) {
        return "allow".into();
    }
    let line = std::fs::read_to_string(&log).unwrap_or_default();
    let line: serde_json::Value = serde_json::from_str(line.trim()).unwrap_or_default();
    line["reason"].as_str().unwrap_or("no reason").to_string()
}

fn why(dir: &str, command: &str) -> String {
    asked(dir, command, &[], serde_json::json!({}))
}

/// Each row: folder, command, and a part of the answer ("allow", or the reason it asks).
fn check(rows: &[(&str, &str, &str)]) {
    let fails: Vec<String> = rows
        .iter()
        .filter_map(|(dir, cmd, want)| {
            let got = why(dir, cmd);
            let ok = if *want == "allow" {
                got == "allow"
            } else {
                got != "allow" && got.contains(want)
            };
            (!ok).then(|| format!("{cmd:?} in {dir}:\n    want {want}\n    got  {got}"))
        })
        .collect();
    assert!(fails.is_empty(), "\n{}", fails.join("\n"));
}

#[test]
fn a_current_checkout_deploys() {
    check(&[
        ("clean", D, "allow"),
        (
            "clean",
            "AWS_PROFILE=shop pnpm run deploy:admin:stg",
            "allow",
        ),
        (
            "clean",
            "AWS_PROFILE=shop pnpm run --silent deploy:stg 2>&1 | tail -5",
            "allow",
        ),
        (
            "clean",
            "AWS_PROFILE=shop pnpm deploy:stg 2>&1 | tail -20 | cut -c1-200",
            "allow",
        ),
        (
            "clean",
            "AWS_PROFILE=shop pnpm deploy:stg > /tmp/cg.log 2>&1",
            "allow",
        ),
        ("clean", "export AWS_PROFILE=shop; pnpm deploy:stg", "allow"),
        (
            "clean",
            "export AWS_PROFILE=shop AWS_PAGER= && pnpm deploy:stg && pnpm deploy:admin:stg",
            "allow",
        ),
        (
            "clean",
            "export AWS_PROFILE=shop\n\ndate\npnpm deploy:stg\ndate +%H:%M:%S\n",
            "allow",
        ),
        (
            "clean",
            "AWS_PROFILE=shop pnpm deploy:stg > /tmp/cg.log 2>&1; echo \"deploy exit $?\"; tail -5 /tmp/cg.log | cut -c1-200",
            "allow",
        ),
        (
            "clean",
            "AWS_PROFILE=shop nice -n 5 timeout 900 pnpm deploy:stg; echo 'done: all'; echo $?",
            "allow",
        ),
        (
            "clean",
            "export AWS_PROFILE=shop; nice -n \"$(test-workers --nice)\" pnpm deploy:stg",
            "allow",
        ),
        ("clean/src", D, "top of the repository"),
        (
            "elsewhere",
            "cd ../clean && AWS_PROFILE=shop pnpm deploy:stg",
            "allow",
        ),
        (
            "elsewhere",
            "cd ../clean; AWS_PROFILE=shop pnpm deploy:stg",
            "join cd and the deploy with &&",
        ),
        ("linked", D, "allow"),
        ("by-link", D, "allow"),
        ("ahead", D, "allow"),
        ("ignored-only", D, "allow"),
    ]);
    let job = "/tmp/claude-guard-job";
    std::fs::create_dir_all(job).unwrap();
    for c in [
        "AWS_PROFILE=shop pnpm deploy:stg > $CLAUDE_JOB_DIR/a.log 2>&1",
        "AWS_PROFILE=shop pnpm deploy:stg > \"$CLAUDE_JOB_DIR/a.log\" 2>&1; tail -5 $CLAUDE_JOB_DIR/a.log",
    ] {
        let none = serde_json::json!({});
        assert_eq!(
            asked("clean", c, &[("CLAUDE_JOB_DIR", job)], none.clone()),
            "allow"
        );
        let src = format!("{}/clean/src", fixture().root);
        assert_ne!(
            asked("clean", c, &[("CLAUDE_JOB_DIR", &src)], none),
            "allow"
        );
        assert_ne!(why("clean", c), "allow");
    }
}

/// A log that is a link could lead into the checkout, also when nothing is there yet.
#[test]
fn a_log_that_is_a_link_asks() {
    let r = &fixture().root;
    let d = format!("/tmp/claude-guard-links-{}", std::process::id());
    std::fs::create_dir_all(&d).unwrap();
    for (name, to) in [
        ("file", "src/a.ts"),
        ("dangling", "src/later.ts"),
        ("folder", "src"),
    ] {
        let _ = std::os::unix::fs::symlink(format!("{r}/clean/{to}"), format!("{d}/{name}"));
    }
    for log in ["file", "dangling", "folder", "folder/a.log"] {
        let got = why("clean", &format!("{D} > {d}/{log} 2>&1"));
        assert!(got.contains("not a temp or job folder"), "{log}: {got}");
    }
    assert_eq!(why("clean", &format!("{D} > {d}/new.log 2>&1")), "allow");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_checkout_that_is_behind_asks() {
    check(&[
        ("behind", D, "behind origin/develop"),
        ("split", D, "behind origin/develop"),
        ("late", D, "behind origin/develop"),
        ("gone", D, "origin has no branch develop"),
        ("no-remote", D, "origin/develop couldn't be read"),
        (
            "elsewhere",
            "cd ../behind && AWS_PROFILE=shop pnpm deploy:stg",
            "behind origin/develop",
        ),
    ]);
}

#[test]
fn a_slow_remote_asks_before_the_hook_runs_out() {
    fixture();
    let start = std::time::Instant::now();
    let got = asked(
        "slow",
        D,
        &[("GIT_SSH_COMMAND", "sleep 60;:")],
        serde_json::json!({}),
    );
    assert!(got.contains("origin/develop couldn't be read"), "{got}");
    let took = start.elapsed().as_secs_f32();
    assert!((7.5..9.8).contains(&took), "{took}");
}

#[test]
fn uncommitted_changes_ask() {
    check(&[
        ("edited", D, "uncommitted changes (1)"),
        ("staged", D, "uncommitted changes (1)"),
        ("deleted", D, "uncommitted changes (1)"),
        ("new-file", D, "uncommitted changes (1)"),
        ("hidden", D, "uncommitted changes (1)"),
        ("conflict", D, "uncommitted changes"),
        ("quiet-config", D, "uncommitted changes (1)"),
    ]);
}

/// Everything outside the grammar asks, before a deploy, between two and after one.
#[test]
fn anything_else_in_the_command_asks() {
    let others = [
        "git pull",
        "git checkout develop",
        "git -C . reset --hard origin/develop",
        "git -c alias.status='!touch x' status",
        "git log --output=src/a.ts",
        "git fetch origin develop:develop",
        "git stash pop",
        "echo x > src/a.ts",
        "echo x >> $OUT",
        "echo x > /tmp/../etc/x",
        "sed -i '' s/a/b/ src/a.ts",
        "cp a b",
        "node gen.js",
        "aws sts get-caller-identity",
        "rg --pre ./x a",
        "echo \"$(node gen.js)\"",
        "echo \"$(echo x > src/a.ts)\"",
        "echo `node gen.js`",
        "X=$(node gen.js)",
        "sleep 1 & node gen.js",
        "eval \"$X\"",
        "alias pnpm=x",
        "pnpm() { sls deploy; }",
        "PATH=/tmp/x:$PATH",
        "export NODE_OPTIONS=--require=/tmp/x.js",
        "export SERVICE_NAME=x",
        "export AWS_SECRET_ACCESS_KEY=x",
        "NODE_ENV=production",
        "SERVICE_NAME=x; export SERVICE_NAME",
        "cat <<EOF\n$(node gen.js)\nEOF\ntrue",
        "cat <<< \"$(node gen.js)\"",
        "cat < \"$(node gen.js)\"",
        "cd . > src/a.ts",
        "X='$(node gen.js)'; echo \"${(e)X}\"",
        ": ${AWS_PROFILE::=main}",
        "echo $((X=1))",
        "path=/tmp/x",
        "> src/a.ts",
        ": > src/a.ts",
        "echo \"$(> src/a.ts)\"",
        "echo \"$(cat <<< \"$(node gen.js)\")\"",
        "echo \"${X:=1}\"",
        "echo \"$X[Y=1]\"",
        "echo *(e:'node gen.js':)",
        "printf \"-v\" X y",
        "printf \"$F\" X",
        "cd \"$(node gen.js)\"",
        "git log --ext-diff",
        "git ls-remote --upload-pack=./x .",
        "git ls-remote \"ext::sh -c x\"",
        "git status --short",
        "git push origin x",
        "export AWS_PROFILE=shop AWS_REGION=x",
        "echo a || true",
        "echo a |& cat",
        "c=$?",
        "date 01020304",
        "echo =ls",
        "echo x 2>&12",
        "cd -",
        "cd src",
        "echo \"$HOME\"",
        "echo a;; echo b",
        "tail -f /tmp/x",
        "tail -5 x | sh",
    ];
    let fails: Vec<String> = others
        .iter()
        .flat_map(|o| {
            [
                format!("{o}; {D}"),
                format!("{o}\n{D}"),
                format!("{D}; {o}"),
                format!("{D}\n{o}\n{D}"),
            ]
        })
        .filter(|c| why("clean", c) == "allow")
        .collect();
    assert!(fails.is_empty(), "{}", fails.join("\n"));
}

#[test]
fn the_call_and_the_profile_are_read_strictly() {
    check(&[
        ("clean", "pnpm deploy:stg", "AWS_PROFILE=shop"),
        (
            "clean",
            "AWS_PROFILE=default pnpm deploy:stg",
            "AWS_PROFILE=shop",
        ),
        ("clean", "AWS_PROFILE=$P pnpm deploy:stg", ""),
        ("clean", "AWS_PROFILE=shop; pnpm deploy:stg", ""),
        (
            "clean",
            "export AWS_PROFILE=shop; AWS_PROFILE=main pnpm deploy:stg",
            "AWS_PROFILE=shop",
        ),
        (
            "clean",
            "export AWS_PROFILE=shop; export AWS_PROFILE=main; pnpm deploy:stg",
            "AWS_PROFILE=shop",
        ),
        (
            "clean",
            &format!("{D}; pnpm deploy:admin:stg"),
            "AWS_PROFILE=shop",
        ),
        (
            "clean",
            "false && export AWS_PROFILE=shop; pnpm deploy:stg",
            "",
        ),
        ("clean", "(export AWS_PROFILE=shop); pnpm deploy:stg", ""),
        (
            "clean",
            "AWS_PROFILE=shop NODE_ENV=production pnpm deploy:stg",
            "",
        ),
        ("clean", "AWS_PROFILE=shop REGION=x pnpm deploy:stg", ""),
        (
            "clean",
            "export AWS_PROFILE=shop; timeout $X pnpm deploy:stg",
            "",
        ),
        (
            "clean",
            "export AWS_PROFILE=shop; nice -n $(test-workers --nice) pnpm deploy:stg",
            "",
        ),
        ("clean", "AWS_PROFILE=shop pnpm deploy:stg --force", ""),
        ("clean", "AWS_PROFILE=shop pnpm -C ../behind deploy:stg", ""),
        ("clean", "AWS_PROFILE=shop pnpm --filter x deploy:stg", ""),
        (
            "clean",
            "AWS_PROFILE=shop ./node_modules/.bin/pnpm deploy:stg",
            "",
        ),
        ("clean", "AWS_PROFILE=shop pnpm deploy:stg &", ""),
        (
            "clean",
            "AWS_PROFILE=shop pnpm deploy:stg & sed -i '' s/a/b/ src/a.ts",
            "",
        ),
        ("clean", "AWS_PROFILE=shop pnpm deploy:stg | sh", ""),
        (
            "clean",
            "AWS_PROFILE=shop pnpm deploy:stg | tee src/a.ts",
            "",
        ),
        (
            "clean",
            "while sleep 1; do AWS_PROFILE=shop pnpm deploy:stg; done",
            "",
        ),
        (
            "clean",
            "until false; do echo x; AWS_PROFILE=shop pnpm deploy:stg; done",
            "",
        ),
        (
            "clean",
            "while true; do { AWS_PROFILE=shop pnpm deploy:stg; }; done",
            "",
        ),
        (
            "clean",
            "{ AWS_PROFILE=shop pnpm deploy:stg; } & sed -i '' s/a/b/ src/a.ts",
            "",
        ),
        ("clean", "{ AWS_PROFILE=shop pnpm deploy:stg; } | sh", ""),
        ("clean", "true | { AWS_PROFILE=shop pnpm deploy:stg; }", ""),
        (
            "clean",
            "(AWS_PROFILE=shop pnpm deploy:stg) & node gen.js",
            "",
        ),
        (
            "clean",
            "if AWS_PROFILE=shop pnpm deploy:stg; then echo ok; fi",
            "",
        ),
        (
            "clean",
            "if node gen.js; then AWS_PROFILE=shop pnpm deploy:stg; fi",
            "",
        ),
        (
            "clean",
            "if true; then cd ../behind; AWS_PROFILE=shop pnpm deploy:stg; fi",
            "",
        ),
        (
            "clean",
            "if true; then export AWS_PROFILE=shop; pnpm deploy:stg; fi",
            "",
        ),
        (
            "clean",
            "for i in 1 2; do AWS_PROFILE=shop pnpm deploy:stg; done",
            "",
        ),
        ("clean", "yes | AWS_PROFILE=shop pnpm deploy:stg", ""),
        ("clean", "cd \"$D\" && AWS_PROFILE=shop pnpm deploy:stg", ""),
        (
            "clean",
            "false && cd ../elsewhere; AWS_PROFILE=shop pnpm deploy:stg",
            "",
        ),
    ]);
}

#[test]
fn a_changed_script_or_another_repository_asks() {
    check(&[
        ("script-edited", D, "isn't the text in"),
        (
            "script-edited",
            "AWS_PROFILE=shop pnpm deploy:admin:stg",
            "allow",
        ),
        ("called-edited", D, "check:stg isn't the text in"),
        ("pre-script", D, "also runs predeploy:stg"),
        ("called-post", D, "also runs postcheck:stg"),
        ("elsewhere", D, ""),
        ("clean", "AWS_PROFILE=shop pnpm deploy:prod", ""),
        ("clean", "AWS_PROFILE=shop pnpm deploy:other:stg", ""),
        (
            "clean",
            &format!("{D}; AWS_PROFILE=shop pnpm deploy:prod"),
            "",
        ),
        (
            "clean",
            &format!("{D}; AWS_PROFILE=shop pnpm deploy:other:stg"),
            "",
        ),
        ("clean", &format!("{D}; bash -c 'pnpm deploy:stg'"), ""),
        (
            "clean",
            &format!("{D}; aws s3api delete-bucket --bucket x"),
            "",
        ),
        ("clean", &format!("{D}; git push origin develop"), ""),
    ]);
}

#[test]
fn only_the_main_session_with_prompts_bypassed() {
    let j = |v: serde_json::Value| asked("clean", D, &[], v);
    assert_eq!(j(serde_json::json!({})), "allow");
    assert!(j(serde_json::json!({"agent_id": "a1"})).contains("subagent"));
    for mode in ["default", "acceptEdits", "plan"] {
        assert!(j(serde_json::json!({"permission_mode": mode})).contains("bypassPermissions"));
    }
    for (k, v) in [
        ("AWS_ACCESS_KEY_ID", "x"),
        ("GIT_DIR", "/tmp/x"),
        ("GIT_WORK_TREE", "/tmp/x"),
    ] {
        let got = asked("clean", D, &[(k, v)], serde_json::json!({}));
        assert!(got.contains(&format!("{k} is set in the session")), "{got}");
    }
    assert_ne!(
        asked(
            "clean",
            D,
            &[("CLAUDE_GUARD_PERMIT", "off")],
            serde_json::json!({})
        ),
        "allow"
    );
}

/// A script whose whole text permit could follow by itself still needs a current checkout once it is listed.
#[test]
fn listing_a_script_never_loosens_its_conditions() {
    let r = &fixture().root;
    let map = format!("{r}/plain.toml");
    write(
        map.clone(),
        "schema = 1\n[serverless]\nnonprod_stages = [\"stg\"]\n",
    );
    write(
        format!("{r}/plain.local.toml"),
        "[[deploy_script]]\nrepo = \"example-me/api\"\nscript = \"deploy:other:stg\"\naws_profile = \"shop\"\nup_to_date_with = \"develop\"\nruns = [\"sls deploy -s stg\"]\n",
    );
    let dry = |map: &str, dir: &str| {
        let o = Command::new(BIN)
            .args([
                "permit",
                "--dry-run",
                "--map",
                map,
                "--settings",
                &format!("{r}/policy.json"),
            ])
            .args([
                "--command",
                "pnpm deploy:other:stg",
                "--cwd",
                &format!("{r}/{dir}"),
            ])
            .env("HOME", format!("{r}/home"))
            .env("GIT_CONFIG_GLOBAL", format!("{r}/gitconfig"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    assert!(dry(&format!("{r}/environments.toml"), "behind").starts_with("allow"));
    let got = dry(&map, "behind");
    assert!(
        got.starts_with("prompt") && got.contains("AWS_PROFILE"),
        "{got}"
    );
}

#[test]
fn an_entry_that_leaves_something_out_turns_the_map_off() {
    let r = &fixture().root;
    let good = "[[deploy_script]]\nrepo = \"a/b\"\nscript = \"deploy:stg\"\naws_profile = \"x\"\nup_to_date_with = \"develop\"\nruns = [\"sls deploy -s stg\"]\n";
    let invalid = |name: &str, team: &str, local: &str| {
        write(format!("{r}/{name}.toml"), team);
        write(format!("{r}/{name}.local.toml"), local);
        let o = Command::new(BIN)
            .args([
                "permit",
                "--dry-run",
                "--map",
                &format!("{r}/{name}.toml"),
                "--command",
                "ls",
                "--cwd",
                r,
            ])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).contains("the map is invalid")
    };
    let team = "schema = 1\n";
    assert!(!invalid("m0", team, good));
    for (n, line) in good.lines().enumerate().skip(1) {
        assert!(
            invalid(
                &format!("m1{n}"),
                team,
                &good.replace(&format!("{line}\n"), "")
            ),
            "{line}"
        );
    }
    for (n, (from, to)) in [
        ("\"a/b\"", "\"*\""),
        ("\"a/b\"", "\"a/*\""),
        ("script = \"deploy:stg\"", "script = \"deploy:prod\""),
        ("-s stg", "-s prod"),
        ("-s stg", "-s stg && run-s build:*"),
        ("\"x\"", "\"prod\""),
        ("\"x\"", "\"\""),
        ("\"develop\"", "\"--upload-pack=x\""),
        ("[\"sls deploy -s stg\"]", "[]"),
        ("aws_profile", "profile"),
    ]
    .iter()
    .enumerate()
    {
        assert_ne!(good.replace(from, to), good);
        assert!(
            invalid(&format!("m2{n}"), team, &good.replace(from, to)),
            "{from} -> {to}"
        );
    }
    assert!(invalid("m3", team, &format!("{good}{good}")), "twice");
    assert!(invalid("m4", &format!("{team}{good}"), ""), "team map");
}

/// Commands an earlier reader approved although the deploy ran with other files, another profile or another checkout.
#[test]
fn shapes_a_review_got_past_the_first_reader() {
    let edit = "sed -i '' s/1/2/ src/a.ts";
    let rows: Vec<String> = vec![
        format!("{{ {D}; echo \"exit $?\"; }} > deploy.txt 2>&1"),
        format!("({D}; echo x) > deploy.txt"),
        format!("if true; then {D}; fi > deploy.txt"),
        format!(
            "{D} 2>&1 | tail -20 > /tmp/cg.log &\nsleep 0.3\necho started; git checkout -q HEAD~1"
        ),
        format!("(sleep 0; {D}; echo done) > /tmp/cg.log &\necho started\n{edit}"),
        format!("{{ {D}; echo x }} &\necho started\n{edit}"),
        "P=main; [ -n \"$CI\" ] && P=shop; export AWS_PROFILE=$P; pnpm deploy:stg".into(),
        format!("L=src; [ -d /nope ] && L=/tmp; echo x > $L/a.ts; {D}"),
        format!("false && cd ../clean/src; cd ..; {D}"),
        format!("git diff HEAD~1 --output=\"$PWD/src/a.ts\"; {D}"),
        format!("{D} | {{ true; {edit}; }}"),
        format!("uniq src/b src/a.ts; {D}"),
        format!("{{ true; }} always {{ {edit}; }}; {D}"),
        format!("if (false) {{ true; }} else {{ {edit}; }}; {D}"),
        format!("if {{ true }} {{ {edit} }}; {D}"),
        format!("rtk test {edit}; {D}"),
        format!("echo $(GIT_EXTERNAL_DIFF=evil git diff HEAD~1); {D}"),
        format!("echo \"$(GIT_TRACE=$PWD/src/trace git status)\"; {D}"),
        format!("echo '\"'\"'$(cp src/b src/a.ts)'\"; {D}"),
        format!("echo $((cp src/b src/c) ); {D}"),
        "export AWS_PROFILE=shop; printf '%d' 'AWS_PROFILE=1'; pnpm deploy:stg".into(),
        "export AWS_PROFILE=shop; echo \"$@[AWS_PROFILE=1]\"; pnpm deploy:stg".into(),
        "export AWS_PROFILE=shop; echo \"$#X[AWS_PROFILE=1]\"; pnpm deploy:stg".into(),
        "export AWS_PROFILE=shop; X='AWS_PROFILE=1'; echo $((X)); pnpm deploy:stg".into(),
        format!("X=--output=src/a.ts; git log $=X; {D}"),
        format!("git ls-remote --u=evil .; {D}"),
        format!("git -C ../behind status; {D}"),
        format!("echo x >&! 2; {D}"),
        format!("echo x >>&2; {D}"),
        format!("echo cd\"\" () {{ true; }}; cd ../clean; {D}"),
        format!("L=/tmp/; echo x > $L\u{e9}\"src/a.ts\"; {D}"),
        format!("echo \\r# ; {edit}\n{D}"),
        format!("echo x \r# ; {edit}\n{D}"),
        "export AWS_PROFILE=shop\r\npnpm deploy:stg".into(),
        format!("{D}; X=pnpm; $X deploy:prod"),
        "AWS_PROFILE=shop AWS_REGION=us-east-1 pnpm deploy:stg".into(),
        format!("echo a\u{a0}b; {D}"),
        format!("echo a\u{c}b; {D}"),
    ];
    let fails: Vec<String> = rows
        .iter()
        .filter(|c| why("clean", c) == "allow")
        .map(|c| format!("{c:?}"))
        .collect();
    assert!(
        fails.is_empty(),
        "allowed {} of {}:\n{}",
        fails.len(),
        rows.len(),
        fails.join("\n")
    );
}

/// The folder and the profile are read once for the whole command, so neither may change after a step.
#[test]
fn the_folder_and_profile_are_fixed_before_the_first_step() {
    check(&[
        ("behind", &format!("{D}; cd ../clean; {D}"), ""),
        ("behind", &format!("{D} && cd ../clean && {D}"), ""),
        ("behind", &format!("echo x; cd ../clean; {D}"), ""),
        ("clean", "pnpm deploy:stg; export AWS_PROFILE=shop", ""),
        (
            "clean",
            "pnpm deploy:stg; export AWS_PROFILE=shop; pnpm deploy:admin:stg",
            "",
        ),
        ("clean", &format!("echo 'caf\u{e9}'; {D}"), "in the command"),
        ("clean", &format!("echo 'a\rb'; {D}"), "in the command"),
    ]);
}

/// What the PreToolUse hook says: "pass", "ask", or the reason of a block.
fn hook(dir: &str, command: &str, env: &[(&str, &str)], extra: serde_json::Value) -> String {
    let r = &fixture().root;
    let mut input = serde_json::json!({
        "session_id": "0a7416b8-6dd8", "cwd": format!("{r}/{dir}"), "permission_mode": "bypassPermissions",
        "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command},
    });
    for (k, v) in extra.as_object().unwrap() {
        input[k] = v.clone();
    }
    let mut child = Command::new(BIN)
        .args(["bash", "--no-log", "--crash-log", &format!("{r}/crash.log")])
        .args(["--map", &format!("{r}/environments.toml")])
        .env("HOME", format!("{r}/home"))
        .env("GIT_CONFIG_GLOBAL", format!("{r}/gitconfig"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("CLAUDE_GUARD_PERMIT")
        .env_remove("AWS_ACCESS_KEY_ID")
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
    let out = child.wait_with_output().unwrap().stdout;
    let out: serde_json::Value = serde_json::from_slice(&out).unwrap_or_default();
    let out = &out["hookSpecificOutput"];
    match out["permissionDecision"].as_str() {
        Some("deny") => out["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .to_string(),
        Some(other) => other.to_string(),
        None => "pass".into(),
    }
}

fn hooked(dir: &str, command: &str) -> String {
    hook(dir, command, &[], serde_json::json!({}))
}

/// The commands a block tells the agent to send.
fn sent(reason: &str) -> Vec<String> {
    if !reason.contains("a listed deploy goes in a command of its own") {
        return Vec::new();
    }
    reason
        .lines()
        .filter(|l| l.starts_with("cd "))
        .map(str::to_string)
        .collect()
}

#[test]
fn a_deploy_in_another_shape_comes_back_with_the_command_to_send() {
    let r = &fixture().root;
    let stg = |dir: &str| {
        format!(
            "cd {r}/{dir} && AWS_PROFILE=shop AWS_REGION=ap-southeast-1 pnpm run deploy:stg > /tmp/deploy-stg-0a7416b8.log 2>&1; echo \"exit $?\"; tail -20 /tmp/deploy-stg-0a7416b8.log"
        )
    };
    let admin = stg("clean")
        .replace("deploy:stg", "deploy:admin:stg")
        .replace("deploy-stg", "deploy-admin-stg");
    let one = vec![stg("clean")];
    for (dir, cmd, want) in [
        ("clean", "pnpm deploy:stg".to_string(), one.clone()),
        ("clean", "AWS_PROFILE=shop; pnpm --silent deploy:stg".into(), one.clone()),
        ("clean", format!("git pull; {D}"), one.clone()),
        ("clean", format!("[ -z \"$(git status --short)\" ] && {D}"), one.clone()),
        ("clean", format!("{D} > deploy.log"), one.clone()),
        ("clean", format!("{D} 2>&1 | tee /tmp/x.log"), one.clone()),
        ("clean", "L=$CLAUDE_JOB_DIR/tmp; nice -n 5 pnpm run --silent deploy:stg > $L/a.log 2>&1; c=$?; echo $c".into(), one.clone()),
        ("clean", format!("if true; then {D}; fi"), one.clone()),
        ("clean", format!("{D}; {D} | cat"), one.clone()),
        ("clean/src", format!("date; git log -1; {D}"), one.clone()),
        ("elsewhere", "cd ../clean; git log -1; pnpm deploy:stg".into(), one.clone()),
        ("elsewhere", "cd ../clean && git pull && pnpm deploy:stg".into(), one),
        ("linked", "git log -1; pnpm deploy:stg".into(), vec![stg("linked")]),
        ("clean", "export AWS_PROFILE=shop; pnpm deploy:stg; c=$?; [ $c = 0 ] && { pnpm deploy:admin:stg; }".into(), vec![stg("clean"), admin]),
    ] {
        let got = hooked(dir, &cmd);
        assert_eq!(sent(&got), want, "{cmd:?} in {dir}: {got}");
        // What it sends passes the same hook and permit: it can't go round.
        for c in want {
            assert_eq!(hooked(dir, &c), "pass", "{c}");
            assert_eq!(why(dir, &c), "allow", "{c}");
        }
    }
}

/// A block can't be approved, so a command that only names a deploy, or that can't be followed, never gets one.
#[test]
fn in_any_doubt_nothing_is_sent_back() {
    for (dir, cmd) in [
        ("clean", D),
        (
            "clean",
            "AWS_PROFILE=shop pnpm deploy:stg > /tmp/cg.log 2>&1; tail -5 /tmp/cg.log",
        ),
        // The shape is right: what is wrong is for the person.
        ("edited", D),
        ("behind", D),
        ("script-edited", D),
        ("script-edited", "git log -1; pnpm deploy:stg"),
        // Only named.
        ("clean", "rg -n 'pnpm deploy:stg' ."),
        ("clean", "echo pnpm deploy:stg"),
        ("clean", "echo run: pnpm deploy:stg; git log -1"),
        (
            "clean",
            "git commit --allow-empty -m 'docs: pnpm deploy:stg; pnpm deploy:admin:stg'",
        ),
        ("clean", "git log --grep \"pnpm deploy:stg\" | head"),
        ("clean", "pgrep -f 'pnpm deploy:stg' || echo none"),
        (
            "clean",
            "cat > /tmp/cg-notes.md <<'E'\nRun:\npnpm deploy:stg\nE",
        ),
        ("clean", "python3 - <<'E'\nprint('x')\n# pnpm deploy:stg\nE"),
        ("clean", "# pnpm deploy:stg\ngit log -1"),
        (
            "clean",
            "jq -r '.scripts[\"deploy:stg\"]' package.json # pnpm",
        ),
        ("clean", "pnpm why deploy:stg"),
        ("clean", "pnpm infra:deploy:stg; git log -1"),
        ("clean", "git log -1; pnpm deploy:other:stg"),
        ("clean", "git log -1; pnpm deploy:stg --verbose"),
        ("clean", "git log -1; pnpm deploy:prod"),
        // Another repository, or a folder it can't be sure of.
        ("elsewhere", "git log -1; pnpm deploy:stg"),
        ("clean", "cd \"$D\"; pnpm deploy:stg"),
        ("clean", "[ -d ../behind ] && cd ../behind; pnpm deploy:stg"),
        ("clean", "false && cd ../behind; pnpm deploy:stg"),
        ("clean", "if true; then cd ../behind; fi; pnpm deploy:stg"),
        ("clean", "(cd ../behind; git log -1); pnpm deploy:stg"),
        ("clean", "cd ../no-such-folder; pnpm deploy:stg"),
        ("clean", "pushd ../behind; pnpm deploy:stg"),
        ("clean", "cd - ; pnpm deploy:stg"),
        ("clean", "eval \"$X\"; pnpm deploy:stg"),
        ("clean", "diff <(date) <(date); pnpm deploy:stg"),
    ] {
        let got = hooked(dir, cmd);
        assert!(
            sent(&got).is_empty() && !got.contains("listed deploy"),
            "{cmd:?} in {dir}: {got}"
        );
    }
    let cmd = "git log -1; pnpm deploy:stg";
    let none = serde_json::json!({});
    assert!(!sent(&hooked("clean", cmd)).is_empty());
    for extra in [
        serde_json::json!({"agent_id": "a1"}),
        serde_json::json!({"permission_mode": "default"}),
        serde_json::json!({"permission_mode": "plan"}),
    ] {
        assert!(sent(&hook("clean", cmd, &[], extra)).is_empty());
    }
    assert!(
        sent(&hook(
            "clean",
            cmd,
            &[("CLAUDE_GUARD_PERMIT", "off")],
            none.clone()
        ))
        .is_empty()
    );
    assert!(sent(&hook("clean", cmd, &[("AWS_ACCESS_KEY_ID", "x")], none)).is_empty());
}

/// Found by a second review: each of these was allowed, and deployed something else.
#[test]
fn the_grammar_has_no_way_round_it() {
    let r = &fixture().root;
    check(&[
        (
            "clean",
            "export AWS_PROFILE=shop; echo \"$?[AWS_PROFILE=1]\"; pnpm deploy:stg",
            "",
        ),
        (
            "clean",
            "export AWS_PROFILE=shop; echo $?[AWS_PROFILE=1]; pnpm deploy:stg",
            "",
        ),
        ("clean", "cd src && AWS_PROFILE=shop pnpm deploy:stg", ""),
        (
            "elsewhere",
            "cd .wt && AWS_PROFILE=shop pnpm deploy:stg",
            "",
        ),
        (
            "clean",
            "cd ../clean && echo x; AWS_PROFILE=shop pnpm deploy:stg",
            "",
        ),
        (
            "clean",
            "cd ../clean && export AWS_PROFILE=shop; pnpm deploy:stg",
            "",
        ),
        ("clean", &format!("cd ../clean && {D}; {D}"), ""),
        (
            "clean",
            "AWS_REGION=us-east-1 AWS_PROFILE=shop pnpm deploy:stg",
            "",
        ),
        (
            "clean",
            "export AWS_PROFILE=shop AWS_REGION=us-east-1; pnpm deploy:stg",
            "",
        ),
        ("clean", &format!("{D}; {D}; {D}; {D}; {D}"), ""),
        (
            "clean",
            "export AWS_PROFILE=shop AWS_REGION=ap-southeast-1; pnpm deploy:stg",
            "allow",
        ),
        (
            "clean",
            "AWS_REGION=ap-southeast-1 AWS_PROFILE=shop pnpm deploy:stg",
            "allow",
        ),
        (
            "clean",
            &format!("cd ../clean && {D} && {D}; echo $?"),
            "allow",
        ),
        (
            "clean",
            "echo \"exit $?.\" \"($?)\"; AWS_PROFILE=shop pnpm deploy:stg",
            "allow",
        ),
    ]);
    // A log that is the same file as one in the checkout, by another name.
    let d = format!("/tmp/claude-guard-hard-{}", std::process::id());
    std::fs::create_dir_all(&d).unwrap();
    let linked = checkout("hard-link");
    std::fs::hard_link(format!("{linked}/src/a.ts"), format!("{d}/a.log")).unwrap();
    assert!(why("hard-link", &format!("{D} > {d}/a.log")).contains("not a temp or job folder"));
    std::fs::remove_dir_all(&d).unwrap();
    // The same folder by macOS's other name for its data volume.
    let firm = format!("/System/Volumes/Data{r}/clean");
    if std::path::Path::new(&firm).is_dir() && r.starts_with("/private/tmp/") {
        let got = why("clean", &format!("cd {firm} && {D} > {r}/clean/src/a.ts"));
        assert!(got.contains("not a temp or job folder"), "{got}");
    }
}

/// States in which git would judge another checkout than the one the deploy reads.
#[test]
fn git_must_judge_the_folder_that_deploys() {
    let r = &fixture().root;
    let moved = checkout("moved-worktree");
    write(format!("{moved}/src/a.ts"), "2\n");
    must(&moved, &["config", "core.worktree", &format!("{r}/clean")]);
    let stale = checkout("stale-copy");
    std::fs::create_dir_all(format!("{stale}/old.log/.git")).unwrap();
    write(format!("{stale}/old.log/package.json"), PACKAGE);
    let graft = checkout("graft");
    must(&graft, &["reset", "-q", "--hard", "HEAD~1"]);
    must(&graft, &["replace", "--graft", "HEAD", "origin/develop"]);
    let yaml = checkout("package-yaml");
    std::fs::create_dir_all(format!("{yaml}/out.log")).unwrap();
    write(
        format!("{yaml}/out.log/package.yaml"),
        "scripts:\n  deploy:stg: echo other\n",
    );
    check(&[
        ("moved-worktree", D, "git looks at another checkout"),
        ("stale-copy/old.log", D, ""),
        ("graft", D, "behind origin/develop"),
        ("package-yaml/out.log", D, "top of the repository"),
    ]);
}

/// Found by the second review: a block here named another checkout, lost a setting, or stopped no deploy at all.
#[test]
fn nothing_is_sent_back_that_would_deploy_something_else() {
    for (dir, cmd) in [
        (
            "clean",
            "test -d /nope && cd ../behind; cd ./src; pnpm deploy:stg",
        ),
        ("clean", "command cd ../behind; pnpm deploy:stg"),
        ("clean", "nice -n 5 cd ../behind; pnpm deploy:stg"),
        ("clean", "rtk cd ../behind; pnpm deploy:stg"),
        (
            "clean",
            "repeat 1 { true; }; if false; then cd ../behind; fi; pnpm deploy:stg",
        ),
        ("clean", "coproc { true; }; cd ../behind; pnpm deploy:stg"),
        (
            "clean",
            "{ true; } always { true; }; cd ../behind; pnpm deploy:stg",
        ),
        ("clean", "CDPATH=/two; cd src; pnpm deploy:stg"),
        (
            "clean",
            "AWS_REGION=us-east-1 AWS_PROFILE=shop pnpm deploy:stg",
        ),
        (
            "clean",
            "export AWS_REGION=us-east-1; AWS_PROFILE=shop pnpm deploy:stg",
        ),
        (
            "clean",
            "STAGE=x SKIP_CHECK=1 AWS_PROFILE=shop pnpm deploy:stg",
        ),
        (
            "clean",
            "export SKIP_CHECK=1; AWS_PROFILE=shop pnpm deploy:stg",
        ),
        (
            "clean",
            "SKIP_CHECK=1; export SKIP_CHECK; AWS_PROFILE=shop pnpm deploy:stg",
        ),
        (
            "clean",
            "set -a; SKIP_CHECK=1; AWS_PROFILE=shop pnpm deploy:stg",
        ),
        (
            "clean",
            "typeset -x SKIP_CHECK=1; AWS_PROFILE=shop pnpm deploy:stg",
        ),
        ("clean", "HOME=/tmp/x; AWS_PROFILE=shop pnpm deploy:stg"),
        ("clean", "env SKIP_CHECK=1 pnpm deploy:stg"),
        ("clean", "cmds=(pnpm deploy:stg); echo ${#cmds}"),
        ("clean", "f() { pnpm deploy:stg; }; echo defined"),
        ("clean", "function f { pnpm deploy:stg; }; echo defined"),
        ("clean", "[[ x == (pnpm deploy:stg) ]] && echo y"),
    ] {
        let got = hooked(dir, cmd);
        assert!(
            sent(&got).is_empty() && !got.contains("listed deploy"),
            "{cmd:?}: {got}"
        );
    }
    let got = hooked(
        "clean",
        "set -euo pipefail; git log -1; AWS_REGION=ap-southeast-1 AWS_PROFILE=shop pnpm deploy:stg",
    );
    assert!(sent(&got).len() == 1, "{got}");
    for other in [
        "AWS_PROFILE=other pnpm deploy:stg",
        "export AWS_PROFILE=$P; pnpm deploy:stg",
    ] {
        assert!(sent(&hooked("clean", other)).is_empty(), "{other}");
    }
}

#[test]
fn a_very_long_command_is_answered_at_once() {
    for cmd in [
        "pnpm deploy:stg\n".repeat(600),
        "git log -1; pnpm deploy:stg\n".repeat(3000),
        format!("pnpm deploy:stg {}", "\"$(".repeat(100_000)),
        format!("{}git log -1; pnpm deploy:stg", "date\n".repeat(1000)),
    ] {
        let start = std::time::Instant::now();
        assert!(sent(&hooked("clean", &cmd)).is_empty());
        assert_ne!(why("clean", &cmd), "allow");
        assert!(start.elapsed().as_secs_f32() < 6.0, "{:?}", start.elapsed());
    }
}
