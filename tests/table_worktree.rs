//! Tests for `claude-guard worktree create|remove` on real git repositories in a temp folder, with no global or system
//! git config and fake `pnpm`, `composer`, `php` and `docker` scripts from `bin/`.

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

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// origin (one commit, `pushed`), main = its clone plus one unpushed commit (`local`), an empty settings file and
/// fake installers that log their arguments to `<root>/calls` and print to stdout.
fn repo(tag: &str) -> Repo {
    let root = fresh_deps_dir(&format!("worktree-{tag}"));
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
    // A fake docker for the shared MySQL container, so no test reaches a real one: databases live as lines in
    // <root>/dbs, `port` answers from <root>/docker-port (127.0.0.1:3307 by default, "none" = no container), and
    // open connections per database come from <root>/busy-<name>.
    let docker = format!("{bin}/docker");
    fs::write(
        &docker,
        format!(
            r#"#!/bin/sh
R={root}
echo "docker $*" >> $R/docker-calls
if [ "$1" = port ]; then p=$(cat $R/docker-port 2>/dev/null || echo 127.0.0.1:3307); [ "$p" = none ] && exit 1; echo "$p"; exit 0; fi
for sql; do :; done
touch $R/dbs
case "$sql" in
  "CREATE DATABASE IF NOT EXISTS"*) n=$(echo "$sql" | cut -d'`' -f2); grep -qx "$n" $R/dbs || echo "$n" >> $R/dbs ;;
  "DROP DATABASE IF EXISTS"*) n=$(echo "$sql" | cut -d'`' -f2); grep -vx "$n" $R/dbs > $R/dbs.new; mv $R/dbs.new $R/dbs ;;
  *SCHEMATA*) n=$(echo "$sql" | cut -d"'" -f2); grep -cx "$n" $R/dbs ;;
  *PROCESSLIST*) n=$(echo "$sql" | cut -d"'" -f2); cat $R/busy-$n 2>/dev/null || echo 0 ;;
esac
"#
        ),
    )
    .unwrap();
    fs::set_permissions(&docker, fs::Permissions::from_mode(0o755)).unwrap();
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
    env.push(("HOME", &r.root));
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

/// `main` with a file behind git-crypt's filters. The fake reads its key as git-crypt 0.8 does, from the git folder of
/// the checkout it runs in, and fails without it. The key is only in the main checkout's git folder.
fn git_crypt_repo(tag: &str) -> Repo {
    let r = repo(tag);
    let tool = format!("{}/git-crypt", r.bin);
    fs::write(
        &tool,
        "#!/bin/sh\nkey=$(cat \"$(git rev-parse --git-dir)/git-crypt/keys/default\") || { echo 'Unable to open key file' >&2; exit 1; }\n\
         case $1 in clean) sed \"s/^/$key:/\" ;; smudge) sed \"s/^$key://\" ;; esac\n",
    )
    .unwrap();
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(format!("{}/.git/git-crypt/keys", r.main)).unwrap();
    fs::write(format!("{}/.git/git-crypt/keys/default", r.main), "k1").unwrap();
    for (k, v) in [
        ("smudge", format!("{tool} smudge")),
        ("clean", format!("{tool} clean")),
        ("required", "true".to_string()),
    ] {
        git(&r.main, &["config", &format!("filter.git-crypt.{k}"), &v]);
    }
    fs::write(
        format!("{}/.gitattributes", r.main),
        "private filter=git-crypt\n",
    )
    .unwrap();
    fs::write(format!("{}/private", r.main), "plans\n").unwrap();
    git(&r.main, &["add", "-A"]);
    git(&r.main, &["commit", "-qm", "private"]);
    assert_eq!(git(&r.main, &["show", "HEAD:private"]), "k1:plans");
    fs::write(&r.settings, r#"{"worktree":{"baseRef":"head"}}"#).unwrap();
    r
}

#[test]
fn git_crypt_files_are_decrypted_and_the_key_outlives_the_worktree() {
    let r = git_crypt_repo("crypt");
    git(&r.main, &["branch", "worktree-old", "HEAD"]);
    let hook = format!("{}/.git/hooks/post-checkout", r.main);
    fs::create_dir_all(format!("{}/.git/hooks", r.main)).unwrap();
    fs::write(&hook, format!("#!/bin/sh\necho x >> {}/hooked\n", r.root)).unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    let key = format!("{}/.git/git-crypt/keys/default", r.main);
    for (i, name) in ["new", "old"].iter().enumerate() {
        let o = create(&r, name, false);
        let dir = format!("{}/.claude/worktrees/{name}", r.main);
        assert_eq!((o.code, o.stdout.trim()), (0, dir.as_str()), "{o:?}");
        assert_eq!(
            fs::read_to_string(format!("{dir}/private")).unwrap(),
            "plans\n"
        );
        assert_eq!(git(&dir, &["status", "--porcelain"]), "");
        assert_eq!(
            git(&dir, &["branch", "--show-current"]),
            format!("worktree-{name}")
        );
        let hooked = fs::read_to_string(format!("{}/hooked", r.root)).unwrap_or_default();
        assert_eq!(hooked.lines().count(), i + 1, "post-checkout runs once");
        // A change committed there is encrypted with the same key.
        fs::write(format!("{dir}/private"), "more\n").unwrap();
        git(&dir, &["add", "private"]);
        assert_eq!(git(&dir, &["show", ":private"]), "k1:more");
        git(&dir, &["reset", "-q", "--hard"]);
        let o = remove(&r, &dir);
        assert_eq!(o.code, 0, "{o:?}");
        assert!(!Path::new(&dir).exists());
        assert_eq!(fs::read_to_string(&key).unwrap(), "k1", "the key stays");
    }
}

#[test]
fn a_failed_checkout_leaves_no_worktree_or_new_branch() {
    let r = git_crypt_repo("crypt-fail");
    git(&r.main, &["branch", "worktree-mine", "HEAD"]);
    let keys = format!("{}/.git/git-crypt/keys", r.main);
    let fails = |name: &str| {
        let o = create(&r, name, false);
        assert_eq!((o.code, o.stdout.as_str()), (1, ""), "{o:?}");
        assert!(o.stderr.contains("Unable to open key file"), "{o:?}");
        assert!(!Path::new(&format!("{}/.claude/worktrees/{name}", r.main)).exists());
        assert_eq!(git(&r.main, &["worktree", "list"]).lines().count(), 1);
    };
    // The key folder is there without the key, then not there at all.
    fs::rename(format!("{keys}/default"), format!("{}/kept", r.root)).unwrap();
    fails("a");
    fails("mine");
    fs::remove_dir_all(format!("{}/.git/git-crypt", r.main)).unwrap();
    fails("b");
    assert_eq!(
        git(
            &r.main,
            &[
                "branch",
                "--list",
                "worktree-*",
                "--format=%(refname:short)"
            ]
        ),
        "worktree-mine",
        "a branch that was there before stays"
    );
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

/// Folders under `dir`, links followed, that hold `dir` itself: a scan that follows links goes round through each.
fn ways_back(dir: &str) -> Vec<String> {
    let me = fs::canonicalize(dir).unwrap();
    let mut found = Vec::new();
    let mut todo = vec![Path::new(dir).to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            let Ok(real) = fs::canonicalize(&p) else {
                continue;
            };
            if me.starts_with(&real) {
                found.push(p.to_string_lossy().into_owned());
            } else if real.is_dir() {
                todo.push(p);
            }
        }
    }
    found
}

fn link_settings(r: &Repo, dirs: &str) {
    fs::write(
        &r.settings,
        format!(r#"{{"worktree":{{"symlinkDirectories":{dirs}}}}}"#),
    )
    .unwrap();
}

/// The main checkout's own `.claude` files, beside the `worktrees` folder claude-guard makes there.
fn claude_files(r: &Repo) {
    let c = format!("{}/.claude", r.main);
    fs::create_dir_all(format!("{c}/skills/x")).unwrap();
    fs::write(format!("{c}/skills/x/SKILL.md"), "skill\n").unwrap();
    fs::write(format!("{c}/settings.local.json"), "{}\n").unwrap();
}

fn assert_claude_files(r: &Repo) {
    let c = format!("{}/.claude", r.main);
    for (f, text) in [
        ("skills/x/SKILL.md", "skill\n"),
        ("settings.local.json", "{}\n"),
    ] {
        assert_eq!(fs::read_to_string(format!("{c}/{f}")).unwrap(), text, "{f}");
    }
}

#[test]
fn a_claude_folder_with_only_worktrees_is_not_linked() {
    let r = repo("claude-only-worktrees");
    link_settings(&r, r#"[".claude"]"#);
    for n in ["one", "two"] {
        assert_eq!(create(&r, n, false).code, 0);
        let dir = format!("{}/.claude/worktrees/{n}", r.main);
        assert_eq!(ways_back(&dir), [""; 0]);
        assert_eq!(git(&dir, &["status", "--porcelain"]), "");
    }
}

#[test]
fn an_untracked_claude_folder_reaches_the_worktree_without_its_worktrees() {
    let r = repo("claude-untracked");
    claude_files(&r);
    std::os::unix::fs::symlink("..", format!("{}/.claude/checkout", r.main)).unwrap();
    link_settings(&r, r#"[".claude"]"#);
    let o = create(&r, "u", false);
    assert_eq!(
        (o.code, o.stderr.contains("symlinkDirectories")),
        (0, false),
        "{o:?}"
    );
    let dir = format!("{}/.claude/worktrees/u", r.main);
    assert_eq!(ways_back(&dir), [""; 0]);
    assert_eq!(
        fs::read_to_string(format!("{dir}/.claude/skills/x/SKILL.md")).unwrap(),
        "skill\n"
    );
    assert!(Path::new(&format!("{dir}/.claude/settings.local.json")).exists());
    assert!(!Path::new(&format!("{dir}/.claude/worktrees")).exists());
    assert_eq!(git(&dir, &["status", "--porcelain"]), "?? .claude/");
    let list = wt(&r, &r.main, &["list"]);
    assert!(list.stdout.contains("clean"), "{}", list.stdout);

    // A file of the worktree's own beside the links is work: kept, links and all.
    let own = format!("{dir}/.claude/notes.md");
    fs::write(&own, "work\n").unwrap();
    let list = wt(&r, &r.main, &["list"]);
    assert!(list.stdout.contains("changes"), "{}", list.stdout);
    assert_eq!(remove(&r, &dir).code, 1);
    assert!(Path::new(&format!("{dir}/.claude/skills/x/SKILL.md")).exists());
    fs::remove_file(&own).unwrap();

    let o = remove(&r, &dir);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!Path::new(&dir).exists());
    assert_claude_files(&r);
}

#[test]
fn removing_a_worktree_with_ignored_links_keeps_their_targets() {
    let r = repo("claude-ignored");
    fs::write(format!("{}/.gitignore", r.main), ".claude/\n").unwrap();
    git(&r.main, &["commit", "-qam", "ignore .claude"]);
    claude_files(&r);
    fs::write(
        &r.settings,
        r#"{"worktree":{"baseRef":"head","symlinkDirectories":[".claude"]}}"#,
    )
    .unwrap();
    let dir = create(&r, "i", false).stdout.trim().to_string();
    assert!(Path::new(&format!("{dir}/.claude/skills/x/SKILL.md")).exists());
    assert_eq!(git(&dir, &["status", "--porcelain"]), "");
    let o = remove(&r, &dir);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!Path::new(&dir).exists());
    assert_claude_files(&r);
}

#[test]
fn a_tracked_claude_folder_gets_no_links() {
    let r = repo("claude-tracked");
    fs::create_dir_all(format!("{}/.claude", r.main)).unwrap();
    fs::write(format!("{}/.claude/settings.json", r.main), "{}\n").unwrap();
    git(&r.main, &["add", ".claude/settings.json"]);
    git(&r.main, &["commit", "-qm", "track .claude"]);
    claude_files(&r);
    fs::write(
        &r.settings,
        r#"{"worktree":{"baseRef":"head","symlinkDirectories":[".claude"]}}"#,
    )
    .unwrap();
    assert_eq!(create(&r, "t", false).code, 0);
    let dir = format!("{}/.claude/worktrees/t", r.main);
    let names: Vec<String> = fs::read_dir(format!("{dir}/.claude"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["settings.json"]);
    assert_eq!(git(&dir, &["status", "--porcelain"]), "");
}

#[test]
fn no_configured_folder_leads_back_to_the_worktree() {
    let r = repo("links-general");
    claude_files(&r);
    let first = create(&r, "first", false).stdout.trim().to_string();
    std::os::unix::fs::symlink(".claude", format!("{}/shared", r.main)).unwrap();
    std::os::unix::fs::symlink(format!("{}/.claude", r.main), format!("{first}/.claude")).unwrap();
    link_settings(&r, r#"["shared",".claude/worktrees"]"#);
    assert_eq!(create(&r, "g", false).code, 0);
    let dir = format!("{}/.claude/worktrees/g", r.main);
    assert_eq!(ways_back(&dir), [""; 0]);
    assert!(Path::new(&format!("{dir}/shared/skills/x/SKILL.md")).exists());
    assert!(!Path::new(&format!("{dir}/.claude")).exists());

    // A worktree from before this rule still has the whole-folder link: it goes, the files stay.
    let o = remove(&r, &first);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!Path::new(&first).exists());
    assert_claude_files(&r);
}

#[test]
fn a_worktrees_folder_that_is_a_link_is_left_out_too() {
    let r = repo("links-worktrees-elsewhere");
    claude_files(&r);
    let elsewhere = format!("{}/elsewhere", r.root);
    fs::create_dir_all(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, format!("{}/.claude/worktrees", r.main)).unwrap();
    link_settings(&r, r#"[".claude"]"#);
    assert_eq!(create(&r, "e", false).code, 0);
    let dir = format!("{elsewhere}/e");
    assert_eq!(ways_back(&dir), [""; 0]);
    assert!(Path::new(&format!("{dir}/.claude/skills/x/SKILL.md")).exists());
    assert!(!Path::new(&format!("{dir}/.claude/worktrees")).exists());
}

#[test]
fn worktreeinclude_leaves_a_claude_folder_the_branch_tracks_alone() {
    let r = repo("include-claude-tracked");
    let origin = format!("{}/origin", r.root);
    fs::create_dir_all(format!("{origin}/.claude")).unwrap();
    fs::write(format!("{origin}/.claude/settings.json"), "{}\n").unwrap();
    git(&origin, &["add", ".claude/settings.json"]);
    git(&origin, &["commit", "-qm", "track .claude"]);
    git(&r.main, &["fetch", "-q"]);
    fs::write(format!("{}/.gitignore", r.main), ".claude/\n").unwrap();
    fs::write(format!("{}/.worktreeinclude", r.main), ".claude/\n").unwrap();
    claude_files(&r);
    assert_eq!(create(&r, "ct", false).code, 0);
    let dir = format!("{}/.claude/worktrees/ct", r.main);
    assert!(Path::new(&format!("{dir}/.claude/settings.json")).exists());
    assert!(!Path::new(&format!("{dir}/.claude/skills")).exists());
}

#[test]
fn worktreeinclude_copies_an_ignored_claude_folder_without_its_worktrees() {
    let r = repo("include-claude");
    fs::write(format!("{}/.gitignore", r.main), ".claude/\n").unwrap();
    fs::write(format!("{}/.worktreeinclude", r.main), ".claude/\n").unwrap();
    claude_files(&r);
    let o = create(&r, "c", false);
    assert_eq!(
        (o.code, o.stderr.contains(".worktreeinclude")),
        (0, false),
        "{o:?}"
    );
    let dir = format!("{}/.claude/worktrees/c", r.main);
    let copy = format!("{dir}/.claude/skills/x/SKILL.md");
    assert_eq!(fs::read_to_string(&copy).unwrap(), "skill\n");
    assert!(!Path::new(&format!("{dir}/.claude/worktrees")).exists());
    fs::write(&copy, "changed\n").unwrap();
    assert_claude_files(&r);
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

/// Replace a fake installer with one that logs its call, then runs `body` in the folder it was started in.
fn installer(r: &Repo, tool: &str, body: &str) {
    fs::write(
        format!("{}/{tool}", r.bin),
        format!(
            "#!/bin/sh\necho \"{tool} $*\" >> {}/calls\n{body}\n",
            r.root
        ),
    )
    .unwrap();
}

/// Writes into the dependency folders of the root and the workspace package `web`, as pnpm does.
const PNPM_WRITES: &str =
    "for d in node_modules web/node_modules; do mkdir -p $d && echo worktree > $d/owner; done";

/// A pnpm workspace (root and `web`) beside `api`, a project of its own with its own lockfile. The main checkout has
/// all three `node_modules` installed and links them into worktrees.
fn linked_pnpm_repo(tag: &str) -> Repo {
    let r = repo(tag);
    for d in ["web", "api"] {
        fs::create_dir_all(format!("{}/{d}", r.main)).unwrap();
        fs::write(format!("{}/{d}/package.json", r.main), "{}\n").unwrap();
    }
    for lock in ["pnpm-lock.yaml", "api/pnpm-lock.yaml"] {
        fs::write(format!("{}/{lock}", r.main), "lockfileVersion: '9.0'\n").unwrap();
    }
    git(&r.main, &["add", "-A"]);
    git(&r.main, &["commit", "-qm", "workspace"]);
    for d in LINKED {
        fs::create_dir_all(format!("{}/{d}", r.main)).unwrap();
        fs::write(format!("{}/{d}/owner", r.main), "main\n").unwrap();
    }
    fs::write(
        &r.settings,
        r#"{"worktree":{"baseRef":"head","symlinkDirectories":["node_modules","web/node_modules/","api/node_modules"]}}"#,
    )
    .unwrap();
    installer(&r, "pnpm", PNPM_WRITES);
    r
}

const LINKED: [&str; 3] = ["node_modules", "web/node_modules", "api/node_modules"];

fn owner(checkout: &str, d: &str) -> String {
    fs::read_to_string(format!("{checkout}/{d}/owner")).unwrap_or_default()
}

fn is_link(p: &str) -> bool {
    fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink())
}

#[test]
fn pnpm_install_never_writes_through_a_linked_node_modules() {
    let r = linked_pnpm_repo("pnpm-linked");
    let dir = format!("{}/.claude/worktrees/l", r.main);
    let o = create(&r, "l", true);
    assert_eq!(o.code, 0, "{o:?}");
    for d in LINKED {
        assert_eq!(
            owner(&r.main, d),
            "main\n",
            "the main checkout's {d} changed"
        );
    }
    for d in ["node_modules", "web/node_modules"] {
        assert!(!is_link(&format!("{dir}/{d}")), "{d} is still a link");
        assert_eq!(owner(&dir, d), "worktree\n", "{d}");
    }
    // The install doesn't cover `api`, so it keeps its link.
    assert!(is_link(&format!("{dir}/api/node_modules")));
    assert_eq!(owner(&dir, "api/node_modules"), "main\n");
    let o = remove(&r, &dir);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!Path::new(&dir).exists());
    for d in LINKED {
        assert_eq!(owner(&r.main, d), "main\n", "removing changed {d}");
    }
}

#[test]
fn without_an_install_linked_node_modules_stay_linked() {
    let r = linked_pnpm_repo("pnpm-linked-no-deps");
    let o = create(&r, "n", false);
    assert_eq!(o.code, 0, "{o:?}");
    for d in LINKED {
        assert!(
            is_link(&format!("{}/.claude/worktrees/n/{d}", r.main)),
            "{d}"
        );
    }
    assert!(!Path::new(&format!("{}/calls", r.root)).exists());
}

#[test]
fn a_failed_pnpm_install_leaves_no_link_to_install_through_later() {
    let r = linked_pnpm_repo("pnpm-linked-fails");
    installer(&r, "pnpm", "exit 1");
    let o = create(&r, "x", true);
    assert_eq!(o.code, 0, "{o:?}");
    for d in LINKED {
        let p = format!("{}/.claude/worktrees/x/{d}", r.main);
        assert!(fs::symlink_metadata(&p).is_err(), "{p} exists");
        assert_eq!(owner(&r.main, d), "main\n");
        assert!(
            o.stderr.contains(&format!("{d} is missing")),
            "{}",
            o.stderr
        );
    }
    assert!(o.stderr.contains("pnpm install: exited"), "{}", o.stderr);
}

#[test]
fn no_install_through_a_link_the_branch_tracks_to_a_folder_outside_the_worktree() {
    let r = repo("pnpm-tracked-link");
    let shared = format!("{}/shared", r.root);
    fs::create_dir_all(&shared).unwrap();
    fs::write(
        format!("{}/pnpm-lock.yaml", r.main),
        "lockfileVersion: '9.0'\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&shared, format!("{}/node_modules", r.main)).unwrap();
    git(&r.main, &["add", "-A"]);
    git(&r.main, &["commit", "-qm", "tracked link"]);
    fs::write(&r.settings, r#"{"worktree":{"baseRef":"head"}}"#).unwrap();
    installer(&r, "pnpm", PNPM_WRITES);
    let o = create(&r, "t", true);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!Path::new(&format!("{shared}/owner")).exists());
    assert!(o.stderr.contains("pnpm install: not run"), "{}", o.stderr);
}

#[test]
fn composer_install_never_writes_through_a_linked_vendor() {
    let r = repo("composer-linked");
    let m = &r.main;
    fs::write(format!("{m}/composer.lock"), "{}\n").unwrap();
    git(m, &["add", "-A"]);
    git(m, &["commit", "-qm", "php app"]);
    fs::create_dir_all(format!("{m}/vendor")).unwrap();
    fs::write(format!("{m}/vendor/owner"), "main\n").unwrap();
    fs::write(format!("{m}/vendor/cloned"), "yes\n").unwrap();
    fs::write(
        &r.settings,
        r#"{"worktree":{"baseRef":"head","symlinkDirectories":["vendor"]}}"#,
    )
    .unwrap();
    installer(
        &r,
        "composer",
        "mkdir -p vendor && echo worktree > vendor/owner",
    );
    let dir = format!("{m}/.claude/worktrees/v");
    let o = create(&r, "v", true);
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(
        owner(m, "vendor"),
        "main\n",
        "the main checkout's vendor changed"
    );
    assert!(!is_link(&format!("{dir}/vendor")));
    assert_eq!(owner(&dir, "vendor"), "worktree\n");
    assert!(Path::new(&format!("{dir}/vendor/cloned")).exists());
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

// ---------- ports, run and the terminal commands ----------

/// Run `claude-guard worktree <args>` in `cwd` with the repo's HOME (its own port registry).
fn wt(r: &Repo, cwd: &str, args: &[&str]) -> Out {
    let mut cmd = vec![BIN, "worktree"];
    cmd.extend_from_slice(args);
    let path = format!("{}:{}", r.bin, env_or("PATH", "/usr/bin:/bin"));
    let mut env: Vec<(&str, &str)> = GIT_ENV.to_vec();
    env.push(("HOME", &r.root));
    env.push(("PATH", &path));
    run_in(&cmd, "", &env, Some(cwd))
}

fn registry(r: &Repo) -> serde_json::Value {
    let text = fs::read_to_string(format!(
        "{}/.local/state/claude-guard/worktree-ports.json",
        r.root
    ))
    .unwrap_or_else(|_| "{}".into());
    serde_json::from_str(&text).unwrap()
}

fn base_for(r: &Repo, dir: &str) -> u64 {
    let key = fs::canonicalize(dir)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    registry(r)[&key]
        .as_u64()
        .unwrap_or_else(|| panic!("no range for {key}: {}", registry(r)))
}

#[test]
fn create_gives_each_worktree_its_own_port_range_and_remove_frees_it() {
    let r = repo("ports");
    let a = create(&r, "pa", false);
    let b = create(&r, "pb", false);
    let (da, db) = (a.stdout.trim().to_string(), b.stdout.trim().to_string());
    let (ba, bb) = (base_for(&r, &da), base_for(&r, &db));
    assert!((20_000..=29_990).contains(&ba) && ba % 10 == 0, "{ba}");
    assert!(ba.abs_diff(bb) >= 10, "ranges overlap: {ba} {bb}");
    assert!(
        a.stderr.contains(&format!("ports {ba}-{}", ba + 9)),
        "{}",
        a.stderr
    );
    assert_eq!(remove(&r, &da).code, 0);
    let key = fs::canonicalize(&db)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let reg = registry(&r);
    assert_eq!(reg.as_object().unwrap().len(), 1, "{reg}");
    assert!(reg.get(&key).is_some());
}

#[test]
fn ports_command_prints_the_checkouts_range() {
    let r = repo("ports-cmd");
    let dir = create(&r, "pc", false).stdout.trim().to_string();
    let base = base_for(&r, &dir);
    let o = wt(&r, &format!("{dir}/"), &["ports"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert_eq!(
        o.stdout,
        format!(
            "PORT={base}\nPORT_RANGE={base}-{}\nCLAUDE_WORKTREE_PORT_BASE={base}\nDB_DATABASE=main_wt_pc_test\n",
            base + 9
        )
    );
    // The main checkout gets a range on first ask, and the same one again.
    let m1 = wt(&r, &r.main, &["ports"]);
    let m2 = wt(&r, &r.main, &["ports"]);
    assert_eq!(m1.code, 0, "{m1:?}");
    assert_eq!(m1.stdout, m2.stdout);
    assert_ne!(m1.stdout, o.stdout);
    assert!(
        !m1.stdout.contains("DB_DATABASE"),
        "the main checkout keeps the shared database"
    );
}

#[test]
fn run_passes_ports_and_exit_code_and_clears_its_record() {
    let r = repo("run");
    let dir = create(&r, "rn", false).stdout.trim().to_string();
    let base = base_for(&r, &dir);
    let out = format!("{}/run-env", r.root);
    let o = wt(
        &r,
        &dir,
        &[
            "run",
            "--",
            "sh",
            "-c",
            &format!("echo \"$PORT $PORT_RANGE\" > {out}; exit 3"),
        ],
    );
    assert_eq!(o.code, 3, "{o:?}");
    assert_eq!(
        fs::read_to_string(&out).unwrap(),
        format!("{base} {base}-{}\n", base + 9)
    );
    let git_dir = git(&dir, &["rev-parse", "--absolute-git-dir"]);
    let left = fs::read_dir(format!("{git_dir}/claude-guard-tether"))
        .map(|d| d.count())
        .unwrap_or(0);
    assert_eq!(left, 0, "record left behind");
    assert_eq!(
        wt(&r, &dir, &["run"]).code,
        1,
        "no command is a usage error"
    );
}

fn alive(pid: &str) -> bool {
    Command::new("kill")
        .args(["-0", pid])
        .status()
        .unwrap()
        .success()
}

fn wait_for(path: &str) -> String {
    for _ in 0..100 {
        if let Ok(s) = fs::read_to_string(path) {
            if !s.trim().is_empty() {
                return s.trim().to_string();
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    panic!("{path} never written");
}

/// Start `worktree run -- sh -c 'echo $$ > pidfile; sleep 60'` in the background; returns (run's child, server pid).
fn start_server(r: &Repo, dir: &str, tag: &str) -> (std::process::Child, String) {
    let pidfile = format!("{}/{tag}.pid", r.root);
    let child = Command::new(BIN)
        .args([
            "worktree",
            "run",
            "--",
            "sh",
            "-c",
            &format!("echo $$ > {pidfile}; exec sleep 60"),
        ])
        .current_dir(dir)
        .envs(GIT_ENV)
        .env("HOME", &r.root)
        .env(
            "PATH",
            format!("{}:{}", r.bin, env_or("PATH", "/usr/bin:/bin")),
        )
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let pid = wait_for(&pidfile);
    (child, pid)
}

#[test]
fn removing_a_worktree_stops_its_dev_server() {
    let r = repo("tether");
    let dir = create(&r, "tt", false).stdout.trim().to_string();
    let (mut child, pid) = start_server(&r, &dir, "tt");
    assert!(alive(&pid));
    let listed = wt(&r, &r.main, &["list"]);
    assert!(listed.stdout.contains("sh -c echo"), "{listed:?}");
    let o = wt(&r, &r.main, &["rm", "tt"]);
    assert_eq!(o.code, 0, "{o:?}");
    assert!(!Path::new(&dir).exists());
    let _ = child.wait();
    assert!(!alive(&pid), "server still running after rm");
}

#[test]
fn run_forwards_term_to_the_server() {
    let r = repo("term");
    let dir = create(&r, "tm", false).stdout.trim().to_string();
    let (mut child, pid) = start_server(&r, &dir, "tm");
    Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    let st = child.wait().unwrap();
    assert_eq!(st.code(), Some(143), "{st:?}");
    assert!(!alive(&pid));
}

#[test]
fn terminal_new_list_rm() {
    let r = repo("cli");
    let made = wt(
        &r,
        &r.main,
        &[
            "new",
            "from-terminal",
            "--no-deps",
            "--settings",
            &r.settings,
        ],
    );
    assert_eq!(made.code, 0, "{made:?}");
    let dir = format!("{}/.claude/worktrees/from-terminal", r.main);
    assert_eq!(made.stdout.trim(), dir);
    assert_eq!(
        fs::read_to_string(format!("{dir}/f")).unwrap(),
        "pushed\n",
        "default base is fresh"
    );
    let head = wt(
        &r,
        &r.main,
        &[
            "new",
            "from-head",
            "--head",
            "--no-deps",
            "--settings",
            &r.settings,
        ],
    );
    assert_eq!(head.code, 0, "{head:?}");
    assert_eq!(
        fs::read_to_string(format!("{}/.claude/worktrees/from-head/f", r.main)).unwrap(),
        "local\n"
    );
    let list = wt(&r, &r.main, &["list"]);
    assert_eq!(list.code, 0, "{list:?}");
    assert!(list.stdout.starts_with("NAME"), "{}", list.stdout);
    assert!(
        list.stdout
            .contains("from-terminal  worktree-from-terminal  clean"),
        "{}",
        list.stdout
    );
    assert_eq!(wt(&r, &r.main, &["rm", "../escape"]).code, 1);
    let rm = wt(&r, &r.main, &["rm", "from-terminal"]);
    assert_eq!(rm.code, 0, "{rm:?}");
    assert!(rm.stdout.starts_with("removed "));
    assert!(!Path::new(&dir).exists());
}

#[test]
fn sweep_leaves_an_agent_worktree_with_a_running_server() {
    let r = repo("sweep-serving");
    let dir = create(&r, "agent-serving", false).stdout.trim().to_string();
    let (mut child, pid) = start_server(&r, &dir, "sv");
    age(&dir);
    assert_eq!(create(&r, "agent-next", false).code, 0);
    assert!(
        Path::new(&dir).exists(),
        "swept a worktree whose server runs"
    );
    assert!(alive(&pid));
    Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    let _ = child.wait();
}

#[test]
fn list_counts_its_own_links_as_clean() {
    let r = repo("list-links");
    fs::create_dir_all(format!("{}/.cache-a", r.main)).unwrap();
    fs::write(
        &r.settings,
        r#"{"worktree":{"symlinkDirectories":[".cache-a"]}}"#,
    )
    .unwrap();
    assert_eq!(create(&r, "lk", false).code, 0);
    let list = wt(&r, &r.main, &["list"]);
    assert!(
        list.stdout.contains("lk    worktree-lk  clean"),
        "{}",
        list.stdout
    );
    fs::write(format!("{}/.claude/worktrees/lk/new.txt", r.main), "x\n").unwrap();
    let list = wt(&r, &r.main, &["list"]);
    assert!(list.stdout.contains("changes"), "{}", list.stdout);
}

// ---------- a database per worktree ----------

fn dbs(r: &Repo) -> Vec<String> {
    fs::read_to_string(format!("{}/dbs", r.root))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn ports_and_run_create_the_worktrees_database_and_rm_drops_it() {
    let r = repo("db");
    let dir = create(&r, "agent-db1", false).stdout.trim().to_string();
    assert!(dbs(&r).is_empty(), "create alone makes no database");
    let o = wt(&r, &dir, &["ports"]);
    assert!(
        o.stdout.contains("DB_DATABASE=main_wt_agent_db1_test\n"),
        "{o:?}"
    );
    assert_eq!(dbs(&r), ["main_wt_agent_db1_test"]);
    let out = format!("{}/db-env", r.root);
    let run = wt(
        &r,
        &dir,
        &[
            "run",
            "--",
            "sh",
            "-c",
            &format!("echo $DB_DATABASE > {out}"),
        ],
    );
    assert_eq!(run.code, 0, "{run:?}");
    assert_eq!(
        fs::read_to_string(&out).unwrap(),
        "main_wt_agent_db1_test\n"
    );
    // A second worktree's database is its own and survives the first one's removal.
    let other = create(&r, "agent-db2", false).stdout.trim().to_string();
    wt(&r, &other, &["ports"]);
    assert_eq!(dbs(&r).len(), 2);
    let rm = wt(&r, &r.main, &["rm", "agent-db1"]);
    assert_eq!(rm.code, 0, "{rm:?}");
    assert!(
        rm.stderr
            .contains("dropped database main_wt_agent_db1_test"),
        "{}",
        rm.stderr
    );
    assert_eq!(dbs(&r), ["main_wt_agent_db2_test"]);
}

#[test]
fn a_database_still_in_use_is_kept() {
    let r = repo("db-busy");
    let dir = create(&r, "busy", false).stdout.trim().to_string();
    wt(&r, &dir, &["ports"]);
    fs::write(format!("{}/busy-main_wt_busy_test", r.root), "2\n").unwrap();
    let rm = wt(&r, &r.main, &["rm", "busy"]);
    assert_eq!(rm.code, 0, "the worktree still goes: {rm:?}");
    assert!(!Path::new(&dir).exists());
    assert!(
        rm.stderr.contains("2 open connection(s); kept"),
        "{}",
        rm.stderr
    );
    assert_eq!(dbs(&r), ["main_wt_busy_test"]);
}

#[test]
fn the_sweep_drops_a_stale_agent_worktrees_database() {
    let r = repo("db-sweep");
    let dir = create(&r, "agent-old", false).stdout.trim().to_string();
    wt(&r, &dir, &["ports"]);
    age(&dir);
    assert_eq!(create(&r, "agent-new", false).code, 0);
    assert!(!Path::new(&dir).exists());
    assert!(dbs(&r).is_empty(), "{:?}", dbs(&r));
}

#[test]
fn a_container_published_elsewhere_is_never_touched() {
    let r = repo("db-elsewhere");
    let dir = create(&r, "w", false).stdout.trim().to_string();
    fs::write(format!("{}/docker-port", r.root), "0.0.0.0:3306\n").unwrap();
    let o = wt(&r, &dir, &["ports"]);
    assert!(o.stdout.contains("DB_DATABASE=main_wt_w_test"), "{o:?}");
    assert!(
        o.stderr.contains("isn't published on 127.0.0.1:3307"),
        "{}",
        o.stderr
    );
    let calls = fs::read_to_string(format!("{}/docker-calls", r.root)).unwrap();
    assert!(!calls.contains("exec"), "{calls}");
    let rm = wt(&r, &r.main, &["rm", "w"]);
    assert_eq!(rm.code, 0);
    assert!(
        !fs::read_to_string(format!("{}/docker-calls", r.root))
            .unwrap()
            .contains("exec")
    );
}

#[test]
fn no_container_means_quiet_removal() {
    let r = repo("db-none");
    fs::write(format!("{}/docker-port", r.root), "none").unwrap();
    let dir = create(&r, "q", false).stdout.trim().to_string();
    let rm = wt(&r, &r.main, &["rm", "q"]);
    assert_eq!(rm.code, 0, "{rm:?}");
    assert!(!rm.stderr.contains("database"), "{}", rm.stderr);
    assert!(!Path::new(&dir).exists());
}
