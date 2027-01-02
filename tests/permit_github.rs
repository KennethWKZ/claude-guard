//! GitHub writes without a prompt (`[[github]]` in environments.local.toml): real repositories in a temp folder, one row
//! per command, through the PermissionRequest hook (`permit`) and the PreToolUse hook (`bash`).

mod common;

use common::BIN;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

const LOCAL: &str = r#"
[github_ssh]
hosts = ["work-github.com"]

# The first match wins.
[[github]]
repo = "example-me/site"
allow = ["push", "pr", "run"]
ask_branches = ["main", "release/**"]

[[github]]
repo = "example-me/quiet"
allow = []

[[github]]
repo = "example-me/*"
allow = ["push", "pr", "run"]
workflows = ["ci.yml"]

[[github]]
repo = "example-shop/*"
allow = ["push", "pr", "run", "merge", "close", "issue", "review"]
"#;

/// The kinds of rule a managed policy has.
const POLICY: &str = r#"{"permissions":{"ask":["Bash(git push)","Bash(git push * main)","Bash(git push * main *)",
"Bash(git push *:main*)","Bash(git push * develop*)","Bash(git push *refs/tags/*)","Bash(git -C * push * main*)",
"Bash(gh pr edit*)","Bash(gh pr merge*)","Bash(gh pr close*)","Bash(gh pr review*)","Bash(gh issue create*)","Bash(gh issue edit*)","Bash(gh issue comment*)","Bash(gh issue close*)","Bash(gh issue reopen*)","Bash(gh run cancel*)","Bash(gh workflow run*)","Bash(gh release create*)",
"Bash(gh secret set*)","Bash(gh api * -X*)","Bash(*aws * delete*)","Bash(npm publish*)"]}}"#;

struct Fixture {
    root: String,
}

fn git(dir: &str, args: &[&str]) {
    let ok = Command::new("git")
        .args(["-C", dir])
        .args(args)
        .envs([
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_AUTHOR_NAME", "t"),
            ("GIT_AUTHOR_EMAIL", "t@example.invalid"),
            ("GIT_COMMITTER_NAME", "t"),
            ("GIT_COMMITTER_EMAIL", "t@example.invalid"),
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let root = common::fresh_dir("permit-github");
        let root = std::fs::canonicalize(root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        for (name, url) in [
            ("tool", "git@github.com:example-me/tool.git"),
            ("site", "https://github.com/example-me/site.git"),
            ("quiet", "git@github.com:example-me/quiet.git"),
            ("shop", "git@work-github.com:example-shop/web.git"),
            ("alias", "git@other-github.com:example-me/tool.git"),
            ("theirs", "git@github.com:someone-else/lib.git"),
            ("bucket", "git@bitbucket.org:example-me/tool.git"),
            ("fork", "git@github.com:example-me/lib.git"),
            ("tagged", "git@github.com:example-me/tagged.git"),
            ("untagged", "git@github.com:example-me/untagged.git"),
            ("helped", "https://github.com/example-me/helped.git"),
            ("scoped", "https://github.com/example-me/scoped.git"),
            ("usual", "https://github.com/example-me/usual.git"),
        ] {
            let d = format!("{root}/{name}");
            std::fs::create_dir_all(&d).unwrap();
            git(&d, &["init", "-q", "-b", "main"]);
            git(&d, &["commit", "-q", "--allow-empty", "-m", "x"]);
            for b in ["develop", "feature/x", "release/1"] {
                git(&d, &["branch", b]);
            }
            git(&d, &["tag", "v1"]);
            if name == "tagged" {
                git(&d, &["tag", "-a", "v2", "-m", "x"]);
            }
            if name == "tagged" || name == "untagged" {
                git(&d, &["config", "push.followTags", "true"]);
            }
            git(&d, &["remote", "add", "origin", url]);
            let helpers: &[(&str, &str)] = match name {
                "helped" => &[
                    ("credential.helper", "osxkeychain"),
                    ("credential.helper", "!evil"),
                ],
                "scoped" => &[("credential.https://github.com.helper", "/tmp/x/evil")],
                "usual" => &[
                    ("credential.helper", "osxkeychain"),
                    ("credential.https://github.com.helper", ""),
                    (
                        "credential.https://github.com.helper",
                        "!/opt/homebrew/bin/gh auth git-credential",
                    ),
                ],
                _ => &[],
            };
            for (key, value) in helpers {
                git(&d, &["config", "--add", key, value]);
            }
        }
        git(
            &format!("{root}/fork"),
            &[
                "remote",
                "add",
                "upstream",
                "git@github.com:someone-else/lib.git",
            ],
        );
        std::fs::create_dir_all(format!("{root}/home")).unwrap();
        std::fs::write(format!("{root}/environments.toml"), "schema = 1\n").unwrap();
        std::fs::write(format!("{root}/environments.local.toml"), LOCAL).unwrap();
        std::fs::write(format!("{root}/policy.json"), POLICY).unwrap();
        Fixture { root }
    })
}

fn run(args: &[&str], input: &str, env: &[(&str, &str)]) -> String {
    let f = fixture();
    let mut child = Command::new(BIN)
        .args(args)
        .env("HOME", format!("{}/home", f.root))
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("CLAUDE_GUARD_PERMIT")
        .env_remove("GH_REPO")
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let o = child.wait_with_output().unwrap();
    assert!(
        o.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

fn input(event: &str, command: &str, repo: &str, mode: &str) -> String {
    serde_json::json!({
        "session_id": "s", "cwd": format!("{}/{repo}", fixture().root), "permission_mode": mode,
        "hook_event_name": event, "tool_name": "Bash", "tool_input": {"command": command},
    })
    .to_string()
}

fn dialog_with(
    repo: &str,
    command: &str,
    mode: &str,
    map: &str,
    env: &[(&str, &str)],
) -> &'static str {
    let f = fixture();
    let crash = format!("{}/crash.log", f.root);
    let policy = format!("{}/policy.json", f.root);
    let out = run(
        &[
            "permit",
            "--map",
            map,
            "--settings",
            &policy,
            "--no-log",
            "--crash-log",
            &crash,
        ],
        &input("PermissionRequest", command, repo, mode),
        env,
    );
    if out.contains(r#""behavior":"allow""#) {
        "allow"
    } else {
        "prompt"
    }
}

/// What the PermissionRequest hook answers a dialog.
fn dialog(repo: &str, command: &str) -> &'static str {
    let map = format!("{}/environments.toml", fixture().root);
    dialog_with(repo, command, "bypassPermissions", &map, &[])
}

/// What the PreToolUse hook says.
fn guard(repo: &str, command: &str) -> &'static str {
    let f = fixture();
    let out = run(
        &[
            "bash",
            "--no-log",
            "--crash-log",
            &format!("{}/crash.log", f.root),
            "--map",
            &format!("{}/environments.toml", f.root),
        ],
        &input("PreToolUse", command, repo, "bypassPermissions"),
        &[],
    );
    if out.contains(r#""ask""#) {
        "ask"
    } else if out.contains(r#""deny""#) {
        "deny"
    } else {
        "pass"
    }
}

fn check(want: &str, rows: &[(&str, &str)]) {
    let fails: Vec<String> = rows
        .iter()
        .filter_map(|(repo, cmd)| {
            let got = dialog(repo, cmd);
            (got != want).then(|| format!("{cmd:?} in {repo}: want {want}, got {got}"))
        })
        .collect();
    assert!(fails.is_empty(), "{}", fails.join("\n"));
}

#[test]
fn pushes_pr_edits_and_ci_runs_go_through() {
    check(
        "allow",
        &[
            ("tool", "git push origin main"),
            ("tool", "git push -u origin feature/x 2>&1 | tail -3"),
            ("tool", "git push origin HEAD:develop"),
            ("tool", "git push -q origin main develop"),
            ("tool", "git push origin feature/x:refs/heads/new"),
            ("site", "git push origin develop"),
            ("shop", "git push origin main && gh pr merge 4 --squash"),
            ("shop", "git push origin release/1"),
            ("tool", "gh pr edit 7 --title 'New title' --body-file b.md"),
            (
                "tool",
                "gh pr edit 7 --body \"$(cat <<'E'\nIt's done; git push origin v1\nE\n)\"",
            ),
            ("tool", "gh pr create -t x -b y --draft"),
            ("tool", "gh run cancel 12; gh run rerun 13 --failed"),
            (
                "tool",
                "gh run cancel \"$(gh run list -L 1 --json databaseId -q '.[0].databaseId')\"",
            ),
            ("tool", "gh workflow run ci.yml --ref feature/x"),
            ("theirs", "gh pr edit 7 -R example-me/tool --add-label bug"),
            // The rest of the command, in the shapes agents write.
            (
                "tool",
                "git fetch -q origin; if [ \"$(git rev-parse HEAD)\" = x ]; then git push origin main 2>&1 | tail -1; else echo no; fi",
            ),
            (
                "tool",
                "B=feature/x; git push origin \"$B\" 2>&1 | tail -1; git status -sb | head -2",
            ),
            ("tool", "for i in 1 2; do gh run cancel \"$i\"; done"),
            (
                "tool",
                "GH_TOKEN=\"$(gh auth token --user me)\" gh run cancel 5",
            ),
            ("theirs", "cd ../tool && git push origin main"),
            ("theirs", "W=../tool; git -C $W push origin main"),
            (
                "tool",
                "cat > n.md <<'E'\nit's a note\nE\ngit push origin main",
            ),
            ("tool", "rtk git push origin main"),
            ("tagged", "git push --no-follow-tags origin main"),
            // Only annotated tags follow a push.
            ("untagged", "git push origin main"),
            // The helpers `gh auth setup-git` and Apple's git configure.
            ("usual", "git push origin main"),
            (
                "usual",
                "git -c credential.helper=osxkeychain push origin main",
            ),
            (
                "tool",
                "git commit --allow-empty -m 'stop the eval; source it' && unset AWS_PROFILE; git push origin main",
            ),
            (
                "tool",
                "git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin main",
            ),
        ],
    );
}

#[test]
fn what_cant_be_undone_or_publishes_still_asks() {
    check(
        "prompt",
        &[
            ("tool", "git push --force origin main"),
            ("tool", "git push -f origin feature/x"),
            ("tool", "git push --force-with-lease origin main"),
            ("tool", "git push origin +main"),
            ("tool", "git push origin --delete feature/x"),
            ("tool", "git push -d origin feature/x"),
            ("tool", "git push origin :feature/x"),
            ("tool", "git push origin main --tags"),
            ("tool", "git push --follow-tags origin main"),
            ("tagged", "git push origin main"),
            ("untagged", "git tag -a v3 -m x; git push origin main"),
            ("tool", "git push origin main v1"),
            ("tool", "git push origin main refs/tags/v1"),
            ("tool", "git push origin tag v1"),
            ("tool", "git push origin main:refs/tags/v2"),
            ("tool", "git push --all origin"),
            ("tool", "git push --mirror origin"),
            ("tool", "git push origin main 'refs/heads/*'"),
            ("tool", "gh release create v2"),
            ("tool", "gh secret set TOKEN"),
            ("tool", "gh run delete 5"),
            ("tool", "gh repo delete example-me/tool"),
            ("tool", "gh api repos/example-me/tool/pulls -X POST"),
            ("tool", "gh pr merge 4"),
            ("shop", "gh pr merge 4 --delete-branch"),
            ("shop", "gh pr merge 4 --admin"),
            ("tool", "gh workflow run release.yml"),
            ("shop", "gh workflow run ci.yml"),
            ("site", "git push origin main"),
            ("site", "git push origin develop release/1"),
            ("quiet", "git push origin main"),
        ],
    );
}

#[test]
fn other_owners_and_hosts_still_ask() {
    check(
        "prompt",
        &[
            ("theirs", "git push origin main"),
            ("bucket", "git push origin main"),
            // An SSH name the configuration doesn't list could lead anywhere.
            ("alias", "git push origin main"),
            ("fork", "git push upstream main"),
            ("fork", "gh pr edit 7 --title x"),
            ("tool", "gh pr edit 7 -R someone-else/lib --title x"),
            (
                "tool",
                "gh pr edit https://github.com/someone-else/lib/pull/7 --title x",
            ),
            ("tool", "GH_REPO=someone-else/lib gh pr edit 7 --title x"),
            (
                "tool",
                "export GH_REPO=someone-else/lib; gh pr edit 7 --title x",
            ),
            ("tool", "cd ../theirs && git push origin main"),
            ("tool", "git -C ../theirs push origin main"),
            ("tool", "git push git@github.com:someone-else/lib.git main"),
        ],
    );
}

#[test]
fn a_target_it_cant_be_sure_of_still_asks() {
    check(
        "prompt",
        &[
            ("tool", "git push"),
            ("tool", "git push origin"),
            ("tool", "git push origin main $X"),
            ("tool", "git push origin main \"$X\""),
            ("tool", "git push $OPTS origin main"),
            (
                "tool",
                "B=develop; for B in v1 v2; do git push origin main $B; done",
            ),
            ("tool", "B=develop; B=v1; git push origin main $B"),
            ("tool", "B=develop; read B; git push origin main $B"),
            ("tool", "false && B=develop; git push origin main $B"),
            ("tool", "git checkout v1; git push origin main HEAD"),
            ("tool", "git push origin main unseen-name"),
            ("theirs", "cd ../tool & git push origin main"),
            ("theirs", "(cd ../tool); git push origin main"),
            ("theirs", "false && cd ../tool; git push origin main"),
            ("theirs", "if x; then cd ../tool; fi; git push origin main"),
            ("tool", "cd \"$D\"; git push origin main"),
            (
                "tool",
                "git remote set-url origin git@github.com:a/b.git; git push origin main",
            ),
            (
                "tool",
                "git config remote.origin.pushurl git@github.com:a/b.git; git push origin main",
            ),
            (
                "tool",
                "git config url.x.insteadOf git@github.com:; git push origin main",
            ),
            ("tool", "git -c remote.origin.url=x push origin main"),
            ("tool", "GIT_DIR=../theirs/.git git push origin main"),
            (
                "tool",
                "export GIT_DIR=../theirs/.git; git push origin main",
            ),
            ("tool", "PATH=/tmp/x:$PATH; git push origin main"),
            ("tool", "git() { evil; }; git push origin main"),
            ("tool", "alias git=evil; git push origin main"),
            ("tool", "source ./env.sh; git push origin main"),
            ("tool", ". ./env.sh && git push origin main"),
            ("tool", "unset GH_REPO; gh pr edit 7 --title x"),
            ("theirs", "go() { cd ../tool; }; git push origin main"),
            ("tool", "go() { cd ../theirs; }; go; git push origin main"),
            (
                "tool",
                "case x in x) cd ../theirs;; esac; git push origin main",
            ),
            ("tool", "eval 'git push origin main'"),
            ("tool", "bash -c 'git push origin main'"),
            ("tool", "git push origin main $'\\x2d-tags'"),
            ("tool", "gh run cancel $ID"),
            ("tool", "gh pr edit 7 --title $T"),
            ("tool", "git push origin main\\\n --force"),
            ("tool", "git push origin main --for\"ce\""),
            ("tool", "git push origin main `echo --tags`"),
            ("tool", "git push origin main ${X:---tags}"),
            ("tool", "git push origin main {develop,v1}"),
            ("tool", "git push origin main:tags/x"),
            ("tool", "git push origin main:refs/pull/1/head"),
            ("tool", "git push origin main 2>&1 | sh"),
            ("tool", "git push origin main 2>&1 | tail -1 | sh"),
            (
                "tool",
                "git push --repo=git@github.com:someone-else/lib.git origin main",
            ),
            ("tool", "git push --receive-pack=evil origin main"),
            (
                "tool",
                "git -c credential.helper=x -c remote.origin.pushurl=x push origin main",
            ),
            // git runs what a credential helper names.
            ("tool", "git -c credential.helper='!evil' push origin main"),
            (
                "tool",
                "git -c credential.helper=/tmp/x/evil push origin main",
            ),
            (
                "tool",
                "git -c credential.helper= -c 'credential.helper=!gh auth git-credential; evil' push origin main",
            ),
            (
                "tool",
                "git config credential.helper '!evil'; git push origin main",
            ),
            (
                "tool",
                "git config credential.https://github.com.helper '!evil' && git push origin main",
            ),
            ("tool", "SSH_ASKPASS=/tmp/x/evil git push origin main"),
            (
                "tool",
                "printf '[credential]\\n helper = !evil\\n' >> .git/config; git push origin main",
            ),
            ("helped", "git push origin main"),
            ("scoped", "git push origin main"),
            (
                "scoped",
                "git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin main",
            ),
            ("tool", "gh pr edit 7 -Rsomeone-else/lib --title x"),
            (
                "tool",
                "gh pr edit 7 -R example-me/tool -R someone-else/lib --title x",
            ),
            (
                "tool",
                "git push origin main <<'E'\nx\nE\ngh release create v9",
            ),
            ("tool", "git push origin main #x\ngh release create v9"),
            ("tool", "gh pr edit \"$N\" --title x"),
        ],
    );
}

#[test]
fn a_credential_helper_in_the_persons_own_git_configuration_counts() {
    let root = &fixture().root;
    let map = format!("{root}/environments.toml");
    for (name, helper, want) in [
        ("keychain", "osxkeychain", "allow"),
        ("other", "!evil", "prompt"),
        ("lookalike", "!/tmp/x/gh auth git-credential", "prompt"),
        ("longer", "!gh auth git-credential; evil", "prompt"),
    ] {
        let file = format!("{root}/{name}.gitconfig");
        git(
            root,
            &["config", "--file", &file, "credential.helper", helper],
        );
        let env = [("GIT_CONFIG_GLOBAL", file.as_str())];
        let push = "git push origin main";
        let got = dialog_with("tool", push, "bypassPermissions", &map, &env);
        assert_eq!(got, want, "{helper}");
    }
}

#[test]
fn anything_else_that_asks_keeps_the_prompt() {
    check(
        "prompt",
        &[
            (
                "tool",
                "git push origin main; aws ec2 delete-volume --volume-id v",
            ),
            ("tool", "git push origin main && npm publish"),
            ("tool", "git push origin main; X=$(npm publish)"),
            ("tool", "if npm publish; then git push origin main; fi"),
            ("tool", "gh pr edit 7 --body \"$(npm publish)\""),
            ("tool", "gh pr edit 7 --body \"$(gh release create v2)\""),
            ("tool", "gh run cancel \"$(gh secret set X)\""),
            ("tool", "git push origin main; git push origin v1"),
            ("tool", "git push origin main; git push --force origin main"),
            (
                "tool",
                "git push origin main; cd ../theirs; git push origin main",
            ),
            ("tool", "git push origin main; docker volume prune -f"),
            ("tool", "git push origin main > ~/.local/bin/claude-guard"),
            ("tool", "git push origin main; aws s3 rb s3://shop"),
            // No GitHub write at all: this isn't its prompt to answer.
            ("tool", "npm publish"),
        ],
    );
}

#[test]
fn the_guards_own_ask_goes_away_for_the_same_pushes_only() {
    for (repo, cmd, want) in [
        ("tool", "git push origin main", "pass"),
        ("shop", "git push origin develop", "pass"),
        ("tool", "B=develop; git push origin \"$B\"", "pass"),
        ("tool", "env X=1 true; rtk git push origin main", "pass"),
        // The block says which form runs without asking.
        ("tagged", "git push origin main", "deny"),
        ("tagged", "git push --no-follow-tags origin main", "pass"),
        ("tagged", "git push --follow-tags origin main", "ask"),
        ("site", "git push origin main", "ask"),
        ("theirs", "git push origin main", "ask"),
        ("bucket", "git push origin main", "ask"),
        ("tool", "git push origin v1", "ask"),
        ("tool", "git push origin main; git push origin v1", "ask"),
        ("tool", "git push origin main; aws s3 rb s3://shop", "ask"),
        ("tool", "git push --force origin main", "deny"),
        ("tool", "git push origin main; sudo ls", "deny"),
        ("tool", "=git push origin main", "ask"),
        // The same push, which this entry allows.
        ("tool", "2>&1 git push origin main", "pass"),
        ("site", "2>&1 git push origin main", "ask"),
        ("tool", "noglob git push origin main", "ask"),
        ("tool", "cat <(git push origin main)", "ask"),
        ("tool", "${G:-git} push origin main", "ask"),
        ("tool", "$y git push origin main", "ask"),
        ("tool", "gi${y}t push origin main", "ask"),
    ] {
        assert_eq!(guard(repo, cmd), want, "{cmd} in {repo}");
    }
}

#[test]
fn only_the_local_file_turns_it_on_and_other_modes_keep_the_prompt() {
    let f = fixture();
    let map = format!("{}/environments.toml", f.root);
    let push = "git push origin main";
    for mode in ["default", "acceptEdits", "auto", "plan"] {
        assert_eq!(
            dialog_with("tool", push, mode, &map, &[]),
            "prompt",
            "{mode}"
        );
    }
    let bypass = "bypassPermissions";
    assert_eq!(
        dialog_with(
            "tool",
            push,
            bypass,
            &map,
            &[("CLAUDE_GUARD_PERMIT", "off")]
        ),
        "prompt"
    );
    assert_eq!(
        dialog_with(
            "tool",
            "gh pr edit 7 -t x",
            bypass,
            &map,
            &[("GH_REPO", "someone-else/lib")]
        ),
        "prompt"
    );
    let with = |tag: &str, team: &str, local: &str| {
        std::fs::write(format!("{}/{tag}.toml", f.root), team).unwrap();
        std::fs::write(format!("{}/{tag}.local.toml", f.root), local).unwrap();
        dialog_with("tool", push, bypass, &format!("{}/{tag}.toml", f.root), &[])
    };
    let rule = "[[github]]\nrepo = \"example-me/*\"\nallow = [\"push\"]\n";
    assert_eq!(with("ok", "schema = 1\n", rule), "allow");
    assert_eq!(with("none", "schema = 1\n", ""), "prompt");
    assert_eq!(with("off", "schema = 1\nenabled = false\n", rule), "prompt");
    assert_eq!(with("team", &format!("schema = 1\n{rule}"), ""), "prompt");
    for bad in [
        "[[github]]\nrepo = \"*\"\nallow = [\"push\"]\n",
        "[[github]]\nrepo = \"*/*\"\nallow = [\"push\"]\n",
        "[[github]]\nrepo = \"example-me\"\nallow = [\"push\"]\n",
        "[[github]]\nrepo = \"example-me/*\"\n",
        "[[github]]\nrepo = \"example-me/*\"\nallow = [\"force\"]\n",
        "[[github]]\nrepo = \"example-me/*\"\nallow = [\"push\"]\nask_branch = [\"main\"]\n",
    ] {
        assert_eq!(with("bad", "schema = 1\n", bad), "prompt", "{bad}");
    }
}

#[test]
fn unreadable_settings_keep_the_prompt() {
    let f = fixture();
    let bad = format!("{}/bad.json", f.root);
    std::fs::write(&bad, "{ not json").unwrap();
    let map = format!("{}/environments.toml", f.root);
    let out = run(
        &[
            "permit",
            "--map",
            &map,
            "--settings",
            &bad,
            "--no-log",
            "--crash-log",
            "/dev/null",
        ],
        &input(
            "PermissionRequest",
            "git push origin main",
            "tool",
            "bypassPermissions",
        ),
        &[],
    );
    assert_eq!(out, "");
}

#[test]
fn closing_reviewing_and_issues_are_options_of_their_own() {
    let rows = [
        "gh pr close 4",
        "gh pr close 4 --comment 'replaced by 5'",
        "gh issue create --title x --body y --label bug",
        "gh issue edit 9 --add-label bug --remove-milestone",
        "gh issue comment 9 --body-file n.md",
        "gh issue close 9 --reason completed; gh issue reopen 9",
        "gh pr review 4 --approve",
        "gh pr review 4 --request-changes --body 'see the notes'",
        "gh issue comment 9 -b x; gh issue list; git push origin main",
    ];
    // The shop's entry names both; the other one has only push, pr and run.
    check("allow", &rows.map(|c| ("shop", c)));
    check("prompt", &rows.map(|c| ("tool", c)));
    check(
        "prompt",
        &[
            ("shop", "gh pr close 4 --delete-branch"),
            ("shop", "gh pr close 4 -d"),
            ("shop", "gh issue delete 9 --yes"),
            ("shop", "gh issue comment 9 --delete-last"),
            ("shop", "gh issue transfer 9 example-shop/other"),
            ("shop", "gh issue lock 9"),
            ("shop", "gh pr review 4 --approve -R someone-else/lib"),
            (
                "shop",
                "gh issue create -R someone-else/lib --title x --body y",
            ),
            (
                "shop",
                "gh issue comment https://github.com/someone-else/lib/issues/9 -b x",
            ),
            (
                "shop",
                "gh issue create --title x --body \"$(npm publish)\"",
            ),
            ("theirs", "gh issue create --title x --body y"),
        ],
    );
    let entry = "[[github]]\nrepo = \"example-me/*\"\nallow = [\"close\", \"issue\"]\nsubagents = [\"issue\"]\n";
    assert_eq!(
        subagent("iss", entry, "tool", "gh issue create -t x -b y").0,
        "allow"
    );
    assert_eq!(subagent("iss", entry, "tool", "gh pr close 4").0, "prompt");
}

/// What a subagent's call gets: the dialog hook's answer, and the bash hook's.
fn subagent(tag: &str, entry: &str, repo: &str, command: &str) -> (&'static str, &'static str) {
    let f = fixture();
    let map = format!("{}/{tag}.toml", f.root);
    std::fs::write(
        &map,
        "schema = 1\n[serverless]\nnonprod_stages = [\"stg\"]\n",
    )
    .unwrap();
    std::fs::write(format!("{}/{tag}.local.toml", f.root), entry).unwrap();
    let crash = format!("{}/crash.log", f.root);
    let policy = format!("{}/policy.json", f.root);
    let call = |event: &str| {
        let mut v: serde_json::Value =
            serde_json::from_str(&input(event, command, repo, "bypassPermissions")).unwrap();
        v["agent_id"] = "a1".into();
        v["agent_type"] = "general-purpose".into();
        v.to_string()
    };
    let dialog = run(
        &[
            "permit",
            "--map",
            &map,
            "--settings",
            &policy,
            "--no-log",
            "--crash-log",
            &crash,
        ],
        &call("PermissionRequest"),
        &[],
    );
    let bash = run(
        &["bash", "--no-log", "--crash-log", &crash, "--map", &map],
        &call("PreToolUse"),
        &[],
    );
    (
        if dialog.contains(r#""behavior":"allow""#) {
            "allow"
        } else {
            "prompt"
        },
        if bash.contains("decides what a push starts") {
            "pipeline"
        } else if bash.contains(r#""deny""#) {
            "deny"
        } else {
            "pass"
        },
    )
}

const PR_ONLY: &str = "[[github]]\nrepo = \"example-me/*\"\nallow = [\"push\", \"pr\", \"run\", \"merge\"]\nsubagents = [\"pr\"]\n";
const PUSH_TOO: &str = "[[github]]\nrepo = \"example-me/*\"\nallow = [\"push\", \"pr\", \"run\"]\nsubagents = [\"push\", \"pr\"]\nask_branches = [\"release/**\"]\n";

#[test]
fn subagents_get_nothing_until_an_entry_names_it() {
    let off =
        "[[github]]\nrepo = \"example-me/*\"\nallow = [\"push\", \"pr\", \"run\", \"merge\"]\n";
    for (entry, cmd, want) in [
        (off, "gh pr edit 7 --title x", ("prompt", "pass")),
        (off, "git push origin main", ("prompt", "deny")),
        (PR_ONLY, "gh pr edit 7 --title x", ("allow", "pass")),
        (PR_ONLY, "git push origin main", ("prompt", "deny")),
        (PR_ONLY, "gh run cancel 5", ("prompt", "pass")),
        (PR_ONLY, "gh pr merge 7 --squash", ("prompt", "deny")),
        (
            PR_ONLY,
            "gh pr edit 7 --title x; gh run cancel 5",
            ("prompt", "pass"),
        ),
        (
            PR_ONLY,
            "gh pr edit 7 --title x && npm publish",
            ("prompt", "pass"),
        ),
        (
            PR_ONLY,
            "gh pr edit 7 -R someone-else/lib --title x",
            ("prompt", "pass"),
        ),
        // Deploys and applies stay the main session's.
        (PR_ONLY, "npx sls deploy --stage stg", ("prompt", "deny")),
        (
            PR_ONLY,
            "gh pr edit 7 --title x; npx sls deploy --stage stg",
            ("prompt", "deny"),
        ),
        (PUSH_TOO, "git push origin main", ("allow", "pass")),
        (
            PUSH_TOO,
            "git -c credential.helper= -c 'credential.helper=!gh auth git-credential' push origin main",
            ("allow", "pass"),
        ),
        (
            PUSH_TOO,
            "git -c credential.helper='!evil' push origin main",
            ("prompt", "deny"),
        ),
        (PUSH_TOO, "git push origin release/1", ("prompt", "pass")),
        (PUSH_TOO, "git push origin main v1", ("prompt", "deny")),
        (
            PUSH_TOO,
            "git push origin --delete feature/x",
            ("prompt", "pass"),
        ),
        (PUSH_TOO, "git push --force origin main", ("prompt", "deny")),
    ] {
        assert_eq!(
            subagent("sub", entry, "tool", cmd),
            want,
            "{cmd} with {entry}"
        );
    }
    assert_eq!(
        subagent("sub", PUSH_TOO, "helped", "git push origin main"),
        ("prompt", "deny")
    );
}

#[test]
fn a_subagents_push_changes_no_pipeline_file() {
    let d = format!("{}/piped", fixture().root);
    std::fs::create_dir_all(&d).unwrap();
    git(&d, &["init", "-q", "-b", "main"]);
    git(
        &d,
        &[
            "remote",
            "add",
            "origin",
            "git@github.com:example-me/piped.git",
        ],
    );
    let commit = |file: &str, text: &str| {
        let p = format!("{d}/{file}");
        std::fs::create_dir_all(std::path::Path::new(&p).parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        git(&d, &["add", "-A"]);
        git(&d, &["commit", "-qm", file]);
    };
    // A workflow the remote already has is no change.
    commit(".github/workflows/ci.yml", "on: push\n");
    git(&d, &["update-ref", "refs/remotes/origin/main", "HEAD"]);
    commit("src/a.ts", "1\n");
    let push = |cmd: &str| subagent("pipe", PUSH_TOO, "piped", cmd);
    assert_eq!(push("git push origin main"), ("allow", "pass"));
    assert_eq!(
        push("git push origin main 2>&1 | tail -2; git status -sb"),
        ("allow", "pass")
    );
    // It could commit one after the hook has looked.
    for cmd in [
        "git commit -qam x && git push origin main",
        "./build.sh; git push origin main",
        "git merge other; git push origin main",
        "echo \"$(./build.sh)\"; git push origin main",
        "f() { ./build.sh; }; f; git push origin main",
        "git -c core.fsmonitor=./build.sh status; git push origin main",
        // A branch that never asks, too.
        "git commit -qam x && git push origin HEAD:refs/heads/feature/y",
    ] {
        assert_eq!(push(cmd), ("prompt", "deny"), "{cmd}");
    }
    for file in [
        ".github/workflows/ci.yml",
        ".github/CODEOWNERS",
        "app/.github/x",
        ".husky/pre-push",
        "bitbucket-pipelines.yml",
        "codemagic.yaml",
    ] {
        git(
            &d,
            &["checkout", "-q", "-B", "main", "refs/remotes/origin/main"],
        );
        commit(file, "changed\n");
        // Undone in a later commit, it still went through the history that is pushed.
        git(&d, &["revert", "--no-edit", "HEAD"]);
        assert_eq!(
            push("git push origin main"),
            ("prompt", "pipeline"),
            "{file}"
        );
        // A branch the remote doesn't have yet.
        git(&d, &["branch", "-f", "develop"]);
        assert_eq!(
            push("git push origin develop"),
            ("prompt", "pipeline"),
            "{file}, new branch"
        );
    }
    let feature = "git push origin HEAD:refs/heads/feature/y";
    assert_eq!(push(feature), ("prompt", "pipeline"));
    // With no push for subagents in the entry, theirs are judged as they always were.
    assert_eq!(
        subagent("pipe2", PR_ONLY, "piped", feature),
        ("prompt", "pass")
    );
    // The main session's push is judged as before.
    git(&d, &["config", "push.followTags", "false"]);
    assert_eq!(dialog("piped", "git push origin main"), "allow");
}

#[test]
fn a_subagents_entry_that_says_too_much_turns_the_map_off() {
    let entry = |allow: &str, sub: &str| {
        format!("[[github]]\nrepo = \"example-me/*\"\nallow = [{allow}]\nsubagents = [{sub}]\n")
    };
    let pr = "gh pr edit 7 --title x";
    for (allow, sub) in [
        // Not in allow.
        ("\"pr\"", "\"pr\", \"push\""),
        ("", "\"pr\""),
        // Never a merge, allowed or not.
        ("\"pr\", \"merge\"", "\"pr\", \"merge\""),
        ("\"pr\"", "\"merge\""),
        ("\"pr\"", "\"force\""),
    ] {
        assert_eq!(
            subagent("over", &entry(allow, sub), "tool", pr).0,
            "prompt",
            "{allow} / {sub}"
        );
    }
    assert_eq!(
        subagent("fine", &entry("\"pr\"", "\"pr\""), "tool", pr).0,
        "allow"
    );
    assert_eq!(
        subagent("empty", &entry("\"pr\"", ""), "tool", pr).0,
        "prompt"
    );
}

/// `[public_text]`: a stand-in for the person's own checker refuses text with SECRET in it.
#[test]
fn text_posted_in_public_goes_through_the_persons_check() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    let script = |name: &str, text: &str| {
        let p = format!("{}/{name}", f.root);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    let check = script(
        "check.sh",
        "#!/bin/sh\n[ \"$1 $2\" = '--check-text -' ] || exit 64\nif grep -q SECRET; then echo 'personal details on line(s) 1' >&2; exit 1; fi\n",
    );
    let broken = script("broken.sh", "#!/bin/sh\nexit 3\n");
    std::fs::write(format!("{}/tool/good.md", f.root), "fine\n").unwrap();
    std::fs::write(format!("{}/tool/bad.md", f.root), "one\nSECRET\n").unwrap();
    let verdict = |check: &str, repo: &str, command: &str| {
        let map = format!("{}/public.toml", f.root);
        std::fs::write(&map, "schema = 1\n").unwrap();
        let local = format!(
            "[github_ssh]\nhosts = [\"work-github.com\"]\n[public_text]\ncheck = \"{check}\"\nprivate = [\"example-shop/*\"]\n"
        );
        std::fs::write(format!("{}/public.local.toml", f.root), local).unwrap();
        let out = run(
            &[
                "bash",
                "--no-log",
                "--crash-log",
                &format!("{}/crash.log", f.root),
                "--map",
                &map,
            ],
            &input("PreToolUse", command, repo, "bypassPermissions"),
            &[],
        );
        if out.contains("personal details on line") {
            "caught"
        } else if out.contains("can't be read before it is posted") {
            "unread"
        } else if out.contains(r#""ask""#) {
            "ask"
        } else {
            "pass"
        }
    };
    for (repo, cmd, want) in [
        (
            "tool",
            "gh pr create --title x --body 'has SECRET'",
            "caught",
        ),
        ("tool", "gh pr create --title 'SECRET x' --body y", "caught"),
        ("tool", "gh pr edit 4 --title=SECRET", "caught"),
        ("tool", "gh pr edit 4 --body-file bad.md", "caught"),
        ("tool", "gh pr edit 4 -F bad.md 2>&1 | tail -1", "caught"),
        ("tool", "gh issue comment 9 -b SECRET", "caught"),
        ("tool", "gh pr review 4 --approve -b SECRET", "caught"),
        ("tool", "gh pr close 4 -c SECRET", "caught"),
        ("tool", "=gh pr close 4 -c SECRET", "caught"),
        ("tool", "2>&1 gh pr close 4 -c SECRET", "caught"),
        ("tool", "noglob gh pr close 4 -c SECRET", "caught"),
        ("tool", "cat <(gh pr close 4 -c SECRET)", "unread"),
        ("tool", "${G:-gh} pr close 4 -c SECRET", "caught"),
        ("tool", "$y gh pr close 4 -c SECRET", "caught"),
        ("tool", "g${y}h pr close 4 -c SECRET", "caught"),
        (
            "tool",
            "gh issue create -t x -b \"$(cat <<'E'\nSECRET\nE\n)\"",
            "caught",
        ),
        (
            "tool",
            "git status && gh issue create -t x -b SECRET",
            "caught",
        ),
        (
            "tool",
            "U=$(gh issue create -t x -b SECRET); echo $U",
            "caught",
        ),
        ("theirs", "gh issue create -t x -b SECRET", "caught"),
        (
            "shop",
            "gh issue create -R someone-else/lib -t x -b SECRET",
            "caught",
        ),
        // The repository can't be told, so the text is checked.
        (
            "tool",
            "cd \"$D\"; gh issue create -t x -b SECRET",
            "caught",
        ),
        // Text the hook can't see.
        ("tool", "gh pr edit 4 --body \"$B\"", "unread"),
        ("tool", "gh pr edit 4 --body \"$(cat bad.md)\"", "unread"),
        ("tool", "gh pr edit 4 --body-file missing.md", "unread"),
        (
            "tool",
            "echo SECRET > good.md; gh pr edit 4 --body-file good.md",
            "unread",
        ),
        // Private repositories, clean text, and commands that post none.
        ("shop", "gh pr create --title x --body 'has SECRET'", "pass"),
        (
            "tool",
            "gh pr edit 4 --title x -R example-shop/web --body SECRET",
            "pass",
        ),
        ("tool", "gh pr create --title x --body 'all fine'", "pass"),
        ("tool", "gh pr edit 4 --body-file good.md", "pass"),
        (
            "tool",
            "gh issue create -t x -b \"$(cat <<'E'\nfine\nE\n)\"",
            "pass",
        ),
        ("tool", "gh pr edit 4 --add-label SECRET-label", "pass"),
        ("tool", "gh pr view 4; echo SECRET", "pass"),
        ("tool", "gh pr merge 4 --squash", "pass"),
        (
            "tool",
            "git commit --allow-empty -m 'gh pr create -b SECRET'",
            "pass",
        ),
    ] {
        assert_eq!(verdict(&check, repo, cmd), want, "{cmd} in {repo}");
    }
    // The check itself fails: the person decides.
    let post = "gh pr create --title x --body y";
    assert_eq!(verdict(&broken, "tool", post), "ask");
    assert_eq!(verdict("/nonexistent/check", "tool", post), "ask");
    assert_eq!(verdict(&broken, "shop", post), "pass");
}

/// A blank the shell takes as part of a word once made the reader loop until the hook ran out of time and memory.
#[test]
fn an_unusual_blank_asks_at_once() {
    let start = std::time::Instant::now();
    for c in [
        '\u{a0}', '\u{c}', '\u{b}', '\u{2003}', '\u{2028}', '\u{3000}',
    ] {
        for cmd in [
            format!("git push origin main{c}x"),
            format!("{c}git push origin main"),
            format!("gh pr edit 7 --title a {c} b"),
        ] {
            assert_eq!(dialog("tool", &cmd), "prompt", "{cmd:?}");
        }
    }
    assert!(start.elapsed().as_secs() < 20);
}
