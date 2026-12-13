//! Tests for `claude-guard worktree create|remove` on real git repositories in a temp folder.
//!
//! Each test builds an `origin` repository and a clone, then feeds the hook the JSON Claude Code sends. Git runs
//! with no global or system config, and the installs run fake `pnpm`, `composer` and `php` scripts from `bin/`.

mod common;
use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const GIT_ENV: [(&str, &str); 6] = [
    ("GIT_CONFIG_GLOBAL", "/dev/null"),
    ("GIT_CONFIG_NOSYSTEM", "1"),
    ("GIT_AUTHOR_NAME", "t"),
    ("GIT_AUTHOR_EMAIL", "t@example.invalid"),
    ("GIT_COMMITTER_NAME", "t"),
    ("GIT_COMMITTER_EMAIL", "t@example.invalid"),
];

fn git(dir: &str, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .envs(GIT_ENV)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

struct Repo {
    root: String,
    main: String,
    bin: String,
    settings: String,
}

/// origin (one commit, `pushed`), main = its clone plus one unpushed commit (`local`), an empty settings file and
/// fake installers that log their arguments to `<root>/calls` and print to stdout.
fn repo(tag: &str) -> Repo {
    let root = fresh_dir(&format!("worktree-{tag}"));
    let root = fs::canonicalize(&root)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let (origin, main, bin) = (
        format!("{root}/origin"),
        format!("{root}/main"),
        format!("{root}/bin"),
    );
    fs::create_dir_all(&origin).unwrap();
    git(&origin, &["init", "-q", "-b", "main"]);
    fs::write(
        format!("{origin}/.gitignore"),
        ".claude/worktrees/\n*.local\nignored-dir/\nvendor/\nnode_modules/\n",
    )
    .unwrap();
    fs::write(format!("{origin}/f"), "pushed\n").unwrap();
    git(&origin, &["add", "-A"]);
    git(&origin, &["commit", "-qm", "pushed"]);
    git(&root, &["clone", "-q", &origin, &main]);
    fs::write(format!("{main}/f"), "local\n").unwrap();
    git(&main, &["commit", "-qam", "local"]);
    fs::create_dir_all(&bin).unwrap();
    for tool in ["pnpm", "composer", "php"] {
        let p = format!("{bin}/{tool}");
        fs::write(
            &p,
            format!("#!/bin/sh\necho \"{tool} $*\" >> {root}/calls\necho {tool}-STDOUT\n"),
        )
        .unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let settings = format!("{root}/settings.json");
    fs::write(&settings, "{}").unwrap();
    Repo {
        root,
        main,
        bin,
        settings,
    }
}

fn hook(r: &Repo, mode: &str, input: &str, deps: bool) -> Out {
    let path = format!("{}:{}", r.bin, env_or("PATH", "/usr/bin:/bin"));
    let log = format!("{}/worktree.log", r.root);
    let mut cmd = vec![
        BIN,
        "worktree",
        mode,
        "--settings",
        &r.settings,
        "--log",
        &log,
    ];
    if !deps {
        cmd.push("--no-deps");
    }
    let mut env: Vec<(&str, &str)> = GIT_ENV.to_vec();
    env.push(("PATH", &path));
    run_in(&cmd, input, &env, None)
}

fn create(r: &Repo, name: &str, deps: bool) -> Out {
    let input = format!(
        r#"{{"hook_event_name":"WorktreeCreate","name":"{name}","cwd":"{}"}}"#,
        r.main
    );
    hook(r, "create", &input, deps)
}

fn remove(r: &Repo, path: &str) -> Out {
    let input = format!(r#"{{"hook_event_name":"WorktreeRemove","worktree_path":"{path}"}}"#);
    hook(r, "remove", &input, false)
}

fn last_line(s: &str) -> &str {
    s.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("")
}

#[test]
fn create_uses_claude_layout_and_fresh_base() {
    let r = repo("fresh");
    let o = create(&r, "agent-a1b2", false);
    let dir = format!("{}/.claude/worktrees/agent-a1b2", r.main);
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stdout.trim(), dir, "stdout holds only the path");
    assert_eq!(
        git(&dir, &["branch", "--show-current"]),
        "worktree-agent-a1b2"
    );
    assert_eq!(
        fs::read_to_string(format!("{dir}/f")).unwrap(),
        "pushed\n",
        "fresh = origin/HEAD"
    );
    // No upstream: the branch doesn't track origin/main.
    assert!(
        Command::new("git")
            .args(["-C", &dir, "rev-parse", "@{u}"])
            .envs(GIT_ENV)
            .output()
            .unwrap()
            .status
            .code()
            != Some(0)
    );
}

#[test]
fn base_ref_head_branches_from_local_head() {
    let r = repo("head");
    fs::write(&r.settings, r#"{"worktree":{"baseRef":"head"}}"#).unwrap();
    assert_eq!(create(&r, "h", false).code, 0);
    let dir = format!("{}/.claude/worktrees/h", r.main);
    assert_eq!(fs::read_to_string(format!("{dir}/f")).unwrap(), "local\n");
}

#[test]
fn no_remote_falls_back_to_head() {
    let r = repo("noremote");
    git(&r.main, &["remote", "remove", "origin"]);
    assert_eq!(create(&r, "n", false).code, 0);
    let dir = format!("{}/.claude/worktrees/n", r.main);
    assert_eq!(fs::read_to_string(format!("{dir}/f")).unwrap(), "local\n");
}

#[test]
fn reopening_an_existing_worktree_returns_its_path() {
    let r = repo("reopen");
    let first = create(&r, "again", false);
    let second = create(&r, "again", false);
    assert_eq!(second.code, 0, "{second:?}");
    assert_eq!(second.stdout, first.stdout);
}

#[test]
fn existing_branch_is_checked_out_not_recreated() {
    let r = repo("branch");
    git(&r.main, &["branch", "worktree-old", "HEAD"]);
    assert_eq!(create(&r, "old", false).code, 0);
    let dir = format!("{}/.claude/worktrees/old", r.main);
    assert_eq!(fs::read_to_string(format!("{dir}/f")).unwrap(), "local\n");
}

#[test]
fn bad_names_are_refused() {
    let r = repo("names");
    for name in ["../escape", "-x", "a/../b", "/abs", "a b"] {
        let o = create(&r, name, false);
        assert_eq!(o.code, 1, "{name}: {o:?}");
        assert!(o.stdout.is_empty());
    }
    assert!(!Path::new(&format!("{}/escape", r.root)).exists());
}

#[test]
fn bad_input_fails_without_a_path() {
    let r = repo("input");
    for input in ["", "not json", "[]", r#"{"cwd":"/tmp"}"#] {
        let o = hook(&r, "create", input, false);
        assert_eq!(o.code, 1, "{input}: {o:?}");
        assert!(o.stdout.is_empty());
    }
}

#[test]
fn symlink_directories_from_settings() {
    let r = repo("symlinks");
    fs::create_dir_all(format!("{}/.cache-a", r.main)).unwrap();
    fs::write(
        &r.settings,
        r#"{"worktree":{"symlinkDirectories":[".cache-a",".missing","../out","/abs"]}}"#,
    )
    .unwrap();
    let o = create(&r, "s", false);
    assert_eq!(o.code, 0, "{o:?}");
    let dir = format!("{}/.claude/worktrees/s", r.main);
    assert_eq!(
        fs::read_link(format!("{dir}/.cache-a"))
            .unwrap()
            .to_string_lossy(),
        format!("{}/.cache-a", r.main)
    );
    assert!(!Path::new(&format!("{dir}/.missing")).exists());
    assert!(o.stderr.contains("skipped \"../out\""), "{}", o.stderr);
}

#[test]
fn worktreeinclude_copies_only_ignored_matches() {
    let r = repo("include");
    let m = &r.main;
    fs::write(
        format!("{m}/.worktreeinclude"),
        "conf.local\nignored-dir/\nuntracked.txt\n",
    )
    .unwrap();
    fs::write(format!("{m}/conf.local"), "secret-ish\n").unwrap();
    fs::write(format!("{m}/other.local"), "not listed\n").unwrap();
    fs::write(format!("{m}/untracked.txt"), "listed but not ignored\n").unwrap();
    fs::create_dir_all(format!("{m}/ignored-dir/sub")).unwrap();
    fs::write(format!("{m}/ignored-dir/sub/x"), "x\n").unwrap();
    let o = create(&r, "inc", false);
    assert_eq!(o.code, 0, "{o:?}");
    let dir = format!("{m}/.claude/worktrees/inc");
    assert_eq!(
        fs::read_to_string(format!("{dir}/conf.local")).unwrap(),
        "secret-ish\n"
    );
    assert_eq!(
        fs::read_to_string(format!("{dir}/ignored-dir/sub/x")).unwrap(),
        "x\n"
    );
    assert!(!Path::new(&format!("{dir}/other.local")).exists());
    assert!(!Path::new(&format!("{dir}/untracked.txt")).exists());
}

#[test]
fn husky_hooks_are_copied() {
    let r = repo("husky");
    let m = &r.main;
    fs::create_dir_all(format!("{m}/.husky/_")).unwrap();
    fs::write(format!("{m}/.husky/pre-commit"), "#!/bin/sh\n").unwrap();
    git(m, &["add", ".husky/pre-commit"]);
    git(m, &["commit", "-qm", "husky"]);
    fs::write(format!("{m}/.husky/_/h"), "#!/bin/sh\n").unwrap();
    fs::write(format!("{m}/.husky/_/.gitignore"), "*\n").unwrap();
    fs::write(&r.settings, r#"{"worktree":{"baseRef":"head"}}"#).unwrap();
    assert_eq!(create(&r, "hk", false).code, 0);
    assert!(Path::new(&format!("{m}/.claude/worktrees/hk/.husky/_/h")).is_file());
}

#[test]
fn pnpm_repo_runs_frozen_install_with_output_on_stderr() {
    let r = repo("pnpm");
    fs::write(
        format!("{}/pnpm-lock.yaml", r.main),
        "lockfileVersion: '9.0'\n",
    )
    .unwrap();
    git(&r.main, &["add", "pnpm-lock.yaml"]);
    git(&r.main, &["commit", "-qm", "lock"]);
    fs::write(&r.settings, r#"{"worktree":{"baseRef":"head"}}"#).unwrap();
    let o = create(&r, "p", true);
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stdout.trim(), format!("{}/.claude/worktrees/p", r.main));
    assert!(o.stderr.contains("pnpm-STDOUT"), "{}", o.stderr);
    let calls = fs::read_to_string(format!("{}/calls", r.root)).unwrap();
    assert_eq!(calls, "pnpm install --frozen-lockfile --prefer-offline\n");
}

#[test]
fn composer_repo_clones_vendor_then_installs_and_discovers() {
    let r = repo("composer");
    let m = &r.main;
    fs::write(format!("{m}/composer.lock"), "{}\n").unwrap();
    fs::write(format!("{m}/artisan"), "<?php\n").unwrap();
    fs::create_dir_all(format!("{m}/bootstrap/cache")).unwrap();
    fs::write(
        format!("{m}/bootstrap/cache/.gitignore"),
        "*\n!.gitignore\n",
    )
    .unwrap();
    git(m, &["add", "-A"]);
    git(m, &["commit", "-qm", "php app"]);
    fs::create_dir_all(format!("{m}/vendor/pkg")).unwrap();
    fs::write(format!("{m}/vendor/pkg/a.php"), "<?php\n").unwrap();
    fs::write(&r.settings, r#"{"worktree":{"baseRef":"head"}}"#).unwrap();
    let dir = format!("{m}/.claude/worktrees/c");
    let o = create(&r, "c", true);
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(last_line(&o.stdout), dir);
    assert_eq!(
        fs::read_to_string(format!("{dir}/vendor/pkg/a.php")).unwrap(),
        "<?php\n"
    );
    // The clone is a copy, not a link: writing in the worktree leaves the main checkout alone.
    assert!(
        !fs::symlink_metadata(format!("{dir}/vendor"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    fs::write(format!("{dir}/vendor/pkg/a.php"), "changed\n").unwrap();
    assert_eq!(
        fs::read_to_string(format!("{m}/vendor/pkg/a.php")).unwrap(),
        "<?php\n"
    );
    let calls = fs::read_to_string(format!("{}/calls", r.root)).unwrap();
    assert_eq!(
        calls,
        "composer install --no-scripts --prefer-dist --no-interaction --no-progress\nphp artisan package:discover\n"
    );
    assert!(!o.stdout.contains("STDOUT"));
}

#[test]
fn failed_install_still_returns_the_worktree() {
    let r = repo("failing");
    fs::write(format!("{}/pnpm", r.bin), "#!/bin/sh\nexit 3\n").unwrap();
    fs::write(format!("{}/pnpm-lock.yaml", r.main), "x\n").unwrap();
    git(&r.main, &["add", "pnpm-lock.yaml"]);
    git(&r.main, &["commit", "-qm", "lock"]);
    fs::write(&r.settings, r#"{"worktree":{"baseRef":"head"}}"#).unwrap();
    let o = create(&r, "f", true);
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(o.stdout.trim(), format!("{}/.claude/worktrees/f", r.main));
    assert!(
        o.stderr.contains("pnpm install: exited with"),
        "{}",
        o.stderr
    );
    assert!(
        fs::read_to_string(format!("{}/worktree.log", r.root))
            .unwrap()
            .contains("pnpm install")
    );
}

#[test]
fn remove_clean_worktree_and_its_branch() {
    let r = repo("rm-clean");
    let dir = create(&r, "gone", false).stdout.trim().to_string();
    fs::create_dir_all(format!("{dir}/node_modules/x")).unwrap();
    let o = remove(&r, &dir);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!Path::new(&dir).exists());
    assert!(!git(&r.main, &["branch", "--list", "worktree-gone"]).contains("worktree-gone"));
}

#[test]
fn remove_keeps_a_dirty_worktree() {
    let r = repo("rm-dirty");
    let dir = create(&r, "dirty", false).stdout.trim().to_string();
    fs::write(format!("{dir}/new.txt"), "work\n").unwrap();
    let o = remove(&r, &dir);
    assert_eq!(o.code, 1, "{o:?}");
    assert!(Path::new(&format!("{dir}/new.txt")).exists());
}

#[test]
fn remove_keeps_a_branch_with_unique_commits() {
    let r = repo("rm-commits");
    let dir = create(&r, "work", false).stdout.trim().to_string();
    fs::write(format!("{dir}/f"), "agent work\n").unwrap();
    git(&dir, &["commit", "-qam", "agent work"]);
    let o = remove(&r, &dir);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!Path::new(&dir).exists());
    assert!(git(&r.main, &["branch", "--list", "worktree-work"]).contains("worktree-work"));
    assert!(o.stderr.contains("kept branch worktree-work"));
}

#[test]
fn remove_refuses_paths_outside_claude_worktrees() {
    let r = repo("rm-outside");
    let o = remove(&r, &r.main);
    assert_eq!(o.code, 1, "{o:?}");
    assert!(Path::new(&r.main).exists());
    let gone = remove(&r, &format!("{}/.claude/worktrees/never", r.main));
    assert_eq!(gone.code, 0, "a missing path is already removed: {gone:?}");
}

#[test]
fn remove_ignores_its_own_symlink_directories_only() {
    let r = repo("rm-links");
    fs::create_dir_all(format!("{}/.cache-a", r.main)).unwrap();
    fs::write(
        &r.settings,
        r#"{"worktree":{"symlinkDirectories":[".cache-a"]}}"#,
    )
    .unwrap();
    let dir = create(&r, "linked", false).stdout.trim().to_string();
    assert!(
        fs::symlink_metadata(format!("{dir}/.cache-a"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let o = remove(&r, &dir);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!Path::new(&dir).exists());
    assert!(
        Path::new(&format!("{}/.cache-a", r.main)).is_dir(),
        "the main checkout's folder stays"
    );

    // A link the agent made to somewhere else is work: kept.
    let dir = create(&r, "other-link", false).stdout.trim().to_string();
    std::os::unix::fs::symlink("/tmp", format!("{dir}/mine")).unwrap();
    assert_eq!(remove(&r, &dir).code, 1);
    assert!(Path::new(&dir).exists());
}

/// Make a worktree look created two days ago.
fn age(dir: &str) {
    let st = Command::new("touch")
        .args(["-h", "-t", "202001010000", &format!("{dir}/.git")])
        .status()
        .unwrap();
    assert!(st.success());
}

#[test]
fn create_sweeps_stale_clean_agent_worktrees_only() {
    let r = repo("sweep");
    let wt = |n: &str| format!("{}/.claude/worktrees/{n}", r.main);
    for n in [
        "agent-old",
        "agent-dirty",
        "agent-commits",
        "agent-new",
        "agent-locked",
        "named",
    ] {
        assert_eq!(create(&r, n, false).code, 0);
    }
    fs::write(format!("{}/new.txt", wt("agent-dirty")), "work\n").unwrap();
    fs::write(format!("{}/f", wt("agent-commits")), "agent work\n").unwrap();
    git(&wt("agent-commits"), &["commit", "-qam", "agent work"]);
    git(&r.main, &["worktree", "lock", &wt("agent-locked")]);
    for n in [
        "agent-old",
        "agent-dirty",
        "agent-commits",
        "agent-locked",
        "named",
    ] {
        age(&wt(n));
    }
    let o = create(&r, "agent-next", false);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(
        !Path::new(&wt("agent-old")).exists(),
        "stale clean agent worktree removed"
    );
    assert!(!git(&r.main, &["branch", "--list", "worktree-agent-old"]).contains("agent-old"));
    for kept in [
        "agent-dirty",
        "agent-commits",
        "agent-new",
        "agent-locked",
        "named",
        "agent-next",
    ] {
        assert!(Path::new(&wt(kept)).exists(), "{kept} kept");
    }
}
