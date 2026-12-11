//! Table tests for `claude-guard repo edit-lock pre|post` (Edit/Write take a repo's per-file script lock as a lease,
//! then record the write in the ledger and the session's post-read record), with a generic fixture config.

mod common;
use common::*;
use serde_json::{Value, json};
use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CONFIG: &str = r#"{
  "version": 1,
  "repo_label": "fixture",
  "error_log": "out/errors.log",
  "locked_dirs": ["notes", "data"],
  "output_dirs": ["out"],
  "edit_lock": {
    "lock_dir": "out/locks",
    "skip_dirs": ["notes/log"],
    "ledger_dir": "out/ledger",
    "tools": ["Edit", "Write"],
    "lease_seconds": 15,
    "wait_seconds": 20,
    "wait_env": "FIXTURE_WAIT_S",
    "empty_stale_seconds": 5,
    "guard_stale_seconds": 10,
    "blocked": "Held by {holder} ({lock}).",
    "holder_lease": "an edit",
    "holder_pid": "script {pid}",
    "holder_unknown": "a script"
  },
  "post_read": {
    "tracked_dirs": ["notes", "data"],
    "untracked_dirs": ["notes/log"],
    "generated": ["notes/index.md"],
    "record_dir": "out/reads",
    "layer_suffixes": [".md"],
    "entity_command": {"runner": "run", "command": "show", "schema_dir": "schemas", "folder_key": "folder"},
    "read_only_runner_commands": ["show"],
    "messages": {"changed_elsewhere": "e {files}", "during_command": "d {files}", "stale": "s"}
  }
}"#;

fn world(tag: &str) -> String {
    let d = fresh_dir(&format!("edit-lock-{tag}"));
    let d = fs::canonicalize(&d).unwrap().to_string_lossy().into_owned();
    for sub in [".claude", "notes/log", "data", "src"] {
        fs::create_dir_all(format!("{d}/{sub}")).unwrap();
    }
    fs::write(format!("{d}/.claude/repo-guard.json"), CONFIG).unwrap();
    for f in [
        "notes/a.md",
        "notes/b.md",
        "notes/index.md",
        "notes/log/x.md",
        "data/v.yaml",
        "src/m.rs",
    ] {
        fs::write(format!("{d}/{f}"), "x\n").unwrap();
    }
    d
}

fn input(d: &str, rel: &str, session: &str, tool: &str) -> String {
    json!({"tool_name": tool, "session_id": session, "tool_input": {"file_path": format!("{d}/{rel}")}}).to_string()
}

fn hook(d: &str, mode: &str, stdin: &str) -> Out {
    run_in(
        &[BIN, "repo", "edit-lock", mode],
        stdin,
        &[("CLAUDE_PROJECT_DIR", d), ("FIXTURE_WAIT_S", "0.2")],
        Some(d),
    )
}

fn lock(d: &str, rel: &str) -> String {
    format!(
        "{d}/out/locks/{}.lock",
        rel.replace('%', "%25").replace('/', "%2F")
    )
}

fn log(d: &str) -> String {
    fs::read_to_string(format!("{d}/out/errors.log")).unwrap_or_default()
}

fn sha256(data: &[u8]) -> String {
    let f = format!("{}/sha-{}", tmp(), std::process::id());
    fs::write(&f, data).unwrap();
    let o = std::process::Command::new("/usr/bin/shasum")
        .args(["-a", "256", &f])
        .output()
        .unwrap();
    let _ = fs::remove_file(&f);
    String::from_utf8(o.stdout).unwrap()[..64].to_string()
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
}

#[test]
fn an_edit_takes_a_lease_and_post_gives_it_back_with_ledger_and_record() {
    let d = world("cycle");
    let o = hook(&d, "pre", &input(&d, "notes/a.md", "s 1", "Edit"));
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""));
    let lease = fs::read_to_string(lock(&d, "notes/a.md")).unwrap();
    let parts: Vec<&str> = lease.trim_end().split(' ').collect();
    assert_eq!(
        (parts[0], parts[1], lease.ends_with('\n')),
        ("lease", "s_1", true),
        "{lease:?}"
    );
    let until: u128 = parts[2].parse().unwrap();
    assert!(
        until > now_ms() + 14_000 && until <= now_ms() + 15_000,
        "a 15 s lease"
    );

    fs::write(format!("{d}/notes/a.md"), "edited\n").unwrap();
    let o = hook(&d, "post", &input(&d, "notes/a.md", "s 1", "Edit"));
    assert_eq!((o.code, o.stdout.as_str(), o.stderr.as_str()), (0, "", ""));
    assert!(
        !fs::exists(lock(&d, "notes/a.md")).unwrap(),
        "lease given back"
    );
    let mut key = b"notes/a.md\0".to_vec();
    key.extend_from_slice(sha256(b"edited\n").as_bytes());
    assert!(
        fs::exists(format!("{d}/out/ledger/{}", sha256(&key))).unwrap(),
        "ledger entry"
    );
    let rec = fs::read_to_string(format!("{d}/out/reads/s_1.json")).unwrap();
    let v: Value = serde_json::from_str(&rec).unwrap();
    assert_eq!(v["notes/a.md"]["s"], 7);
    assert_eq!(v["notes/a.md"]["h"], sha256(b"edited\n"));
    assert!(
        rec.starts_with("{\"notes/a.md\": {\"m\": "),
        "json.dump format: {rec}"
    );
    assert_eq!(log(&d), "");
}

#[test]
fn the_record_moves_a_rewritten_file_last_and_skips_untracked_files() {
    let d = world("record");
    for rel in ["notes/a.md", "data/v.yaml", "notes/a.md", "notes/index.md"] {
        assert_eq!(hook(&d, "post", &input(&d, rel, "s1", "Write")).code, 0);
    }
    let rec = fs::read_to_string(format!("{d}/out/reads/s1.json")).unwrap();
    let keys: Vec<String> = serde_json::from_str::<serde_json::Map<String, Value>>(&rec)
        .unwrap()
        .keys()
        .cloned()
        .collect();
    assert_eq!(
        keys,
        ["data/v.yaml", "notes/a.md"],
        "generated file skipped, rewrite moved last"
    );
    assert!(fs::exists(format!("{d}/out/ledger")).unwrap());
}

#[test]
fn another_sessions_live_lease_refuses_after_the_wait_and_ours_renews() {
    let d = world("other");
    assert_eq!(
        hook(&d, "pre", &input(&d, "notes/a.md", "s1", "Edit")).code,
        0
    );
    let o = hook(&d, "pre", &input(&d, "notes/a.md", "s2", "Edit"));
    assert_eq!(o.code, 2);
    assert_eq!(
        o.stderr,
        format!("Held by an edit ({}).\n", lock(&d, "notes/a.md"))
    );
    assert_eq!(
        hook(&d, "pre", &input(&d, "notes/a.md", "s1", "Edit")).code,
        0,
        "own lease renews"
    );
    assert_eq!(
        hook(&d, "post", &input(&d, "notes/a.md", "s2", "Edit")).code,
        0
    );
    assert!(
        fs::exists(lock(&d, "notes/a.md")).unwrap(),
        "not s2's lease: left alone"
    );
    assert_eq!(
        hook(&d, "post", &input(&d, "notes/a.md", "s1", "Edit")).code,
        0
    );
    assert!(!fs::exists(lock(&d, "notes/a.md")).unwrap());
}

#[test]
fn stale_locks_are_taken_over_and_live_scripts_block() {
    let d = world("stale");
    let l = lock(&d, "data/v.yaml");
    fs::create_dir_all(format!("{d}/out/locks")).unwrap();
    let me = std::process::id();
    let mut dead = std::process::Command::new("/usr/bin/true").spawn().unwrap();
    let dead_pid = dead.id();
    dead.wait().unwrap();
    // (lock content, made a minute ago, the expected refusal)
    let cases: Vec<(String, bool, Option<String>)> = vec![
        (format!("lease gone {}\n", now_ms() - 1000), false, None),
        ("lease broken x\n".into(), false, None),
        (format!("{dead_pid}\n"), false, None),
        (String::new(), true, None),
        (
            format!("{me} 123\n"),
            false,
            Some(format!("Held by script {me} ({l}).\n")),
        ),
        (
            String::new(),
            false,
            Some(format!("Held by a script ({l}).\n")),
        ),
    ];
    for (content, old, want) in cases {
        fs::write(&l, &content).unwrap();
        if old {
            let f = fs::File::options().write(true).open(&l).unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(60))
                .unwrap();
        }
        let o = hook(&d, "pre", &input(&d, "data/v.yaml", "s9", "Edit"));
        match want {
            None => {
                assert_eq!((o.code, o.stderr.as_str()), (0, ""), "{content:?}");
                assert!(fs::read_to_string(&l).unwrap().starts_with("lease s9 "));
            }
            Some(msg) => assert_eq!((o.code, o.stderr), (2, msg), "{content:?}"),
        }
        let _ = fs::remove_file(&l);
    }
    assert_eq!(log(&d), "");
}

#[test]
fn untracked_files_other_tools_and_the_skip_folder_take_no_lock() {
    let d = world("untracked");
    for (rel, tool) in [
        ("src/m.rs", "Edit"),
        ("notes/log/x.md", "Edit"),
        ("notes/a.md", "Read"),
        ("notes/a.md", "MultiEdit"),
    ] {
        for mode in ["pre", "post"] {
            let o = hook(&d, mode, &input(&d, rel, "s1", tool));
            assert_eq!(
                (o.code, o.stdout.as_str(), o.stderr.as_str()),
                (0, "", ""),
                "{rel} {tool} {mode}"
            );
        }
    }
    assert!(!fs::exists(format!("{d}/out")).unwrap(), "nothing written");
}

#[test]
fn bad_input_fails_open_with_one_log_line() {
    let d = world("bad");
    for stdin in [
        "not json",
        "[1]",
        r#"{"tool_name": ["Edit"]}"#,
        r#"{"tool_name": "Edit", "tool_input": {"file_path": 5}}"#,
    ] {
        let o = hook(&d, "pre", stdin);
        assert_eq!(
            (o.code, o.stdout.as_str(), o.stderr.as_str()),
            (0, "", ""),
            "{stdin}"
        );
    }
    assert_eq!(log(&d).lines().count(), 4, "{}", log(&d));
    assert!(log(&d).lines().all(|l| l.contains(" repo-edit-lock ")));
}

#[test]
fn no_config_section_warns_and_lets_the_edit_through() {
    let d = world("noconf");
    fs::write(
        format!("{d}/.claude/repo-guard.json"),
        r#"{"version": 1, "error_log": "e.log", "locked_dirs": ["notes"]}"#,
    )
    .unwrap();
    let o = hook(&d, "pre", &input(&d, "notes/a.md", "s1", "Edit"));
    assert_eq!(o.code, 0);
    assert!(
        o.stdout.contains("systemMessage") && o.stdout.contains("no edit_lock section"),
        "{}",
        o.stdout
    );
}

#[test]
fn shadow_checks_the_live_hook_read_only() {
    let d = world("shadow");
    let slog = format!("{d}/shadow.log");
    let shadow = |mode: &str, rel: &str| {
        run_in(
            &[BIN, "repo", "edit-lock", mode, "--shadow", "--log", &slog],
            &input(&d, rel, "s1", "Edit"),
            &[("CLAUDE_PROJECT_DIR", &d)],
            Some(&d),
        )
    };
    assert_eq!(
        hook(&d, "pre", &input(&d, "notes/b.md", "s1", "Edit")).code,
        0
    );
    assert_eq!(shadow("pre", "notes/b.md").code, 0);
    fs::write(format!("{d}/notes/b.md"), "new\n").unwrap();
    assert_eq!(
        hook(&d, "post", &input(&d, "notes/b.md", "s1", "Edit")).code,
        0
    );
    assert_eq!(shadow("post", "notes/b.md").code, 0);
    assert_eq!(shadow("pre", "src/m.rs").code, 0);
    let words: Vec<String> = fs::read_to_string(&slog)
        .unwrap()
        .lines()
        .map(|l| l.split_once(" repo-edit-lock ").unwrap().1.to_string())
        .collect();
    assert_eq!(
        words,
        ["pre agree lease", "post agree", "pre agree untracked"]
    );
    let locks: Vec<_> = fs::read_dir(format!("{d}/out/locks")).unwrap().collect();
    assert!(locks.is_empty(), "the shadow took no lock");
}
