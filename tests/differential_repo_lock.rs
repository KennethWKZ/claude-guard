//! Differential test: `claude-guard repo edit-lock pre|post` against a repo's Python edit-lock hook. Each case
//! builds two identical fixture repos (one per side) with a lock already in place or not (live, expired, broken or
//! our own lease, a live or dead pid, empty locks young and old, unreadable bytes), an existing or broken session
//! record, and runs one generated input (targets inside, outside and around the locked folders, symlinks, files not
//! written yet, odd names, other tools and session ids, JSON shapes the hook raises on). Exit code, stderr, every
//! file the hook leaves under the output folder (locks, ledger, records) and the number of error-log lines must
//! match. Fresh lease times are compared as "now"; the fixture files' mtimes are pinned so records compare exactly.
//!
//! The reference hook and its config belong to a private repo, so nothing of theirs is in this one: the test runs
//! only when both paths are given, and skips otherwise.
//! Env (test only): CLAUDE_GUARD_REF_REPO_LOCK (the Python hook), CLAUDE_GUARD_REF_REPO_CONFIG (that repo's
//! .claude/repo-guard.json), CLAUDE_GUARD_DIFF_CASES (default 1500), CLAUDE_GUARD_DIFF_SEED,
//! CLAUDE_GUARD_DIFF_WORKERS (default 2; pass "$(test-workers)").

mod common;
use common::*;
use serde_json::{Value, json};
use std::fs;
use std::time::{Duration, SystemTime};

struct Cfg {
    locked: Vec<String>,
    skip: String,
    lock_dir: String,
    ledger_dir: String,
    record_dir: String,
    out_dir: String,
    log: String,
    generated: String,
    wait_env: String,
}

fn cfg(config: &str) -> Cfg {
    let v: Value = serde_json::from_str(config).unwrap();
    let s = |p: &Value| p.as_str().unwrap().to_string();
    Cfg {
        locked: v["locked_dirs"].as_array().unwrap().iter().map(s).collect(),
        skip: s(&v["edit_lock"]["skip_dirs"][0]),
        lock_dir: s(&v["edit_lock"]["lock_dir"]),
        ledger_dir: s(&v["edit_lock"]["ledger_dir"]),
        record_dir: s(&v["post_read"]["record_dir"]),
        out_dir: s(&v["output_dirs"][0]),
        log: s(&v["error_log"]),
        generated: s(&v["post_read"]["generated"][0]),
        wait_env: s(&v["edit_lock"]["wait_env"]),
    }
}

/// One generated case: what to put in place, then the input to run.
struct Case {
    mode: &'static str,
    input: String,
    /// The target's repo-relative path whose lock gets `lock` (when the target is locked).
    lock_rel: Option<String>,
    lock: Option<Vec<u8>>,
    lock_old: bool,
    record: Option<&'static str>,
    ledger_is_file: bool,
}

fn targets(c: &Cfg) -> Vec<String> {
    let (a, b, d) = (
        &c.locked[0],
        &c.locked[1 % c.locked.len()],
        &c.locked[c.locked.len() - 1],
    );
    vec![
        format!("{a}/people/a.md"),
        format!("{a}/people/new.md"),
        format!("{a}/odd %2F 100%.md"),
        format!("{}/2026/x.md", c.skip),
        c.generated.clone(),
        format!("{b}/f.yaml"),
        format!("{d}/2026-01-01/cycle.yaml"),
        format!("{a}/../{b}/f.yaml"),
        format!("./{a}/people/a.md"),
        "docs/x.md".into(),
        a.clone(),
        "link-in/a.md".into(),
        format!("{a}/people/link-out.md"),
        "../outside.md".into(),
        format!("{a}/people"),
    ]
}

/// The lease name Python's `str(session_id or "unknown").replace(" ", "_")` gives, for the ids that have one.
fn lease_name(s: &Value) -> Option<String> {
    match s {
        Value::String(t) if !t.is_empty() => Some(t.replace(' ', "_")),
        Value::Number(n) if n.as_i64() != Some(0) => Some(n.to_string()),
        Value::String(_) | Value::Null | Value::Bool(false) => Some("unknown".into()),
        _ => None,
    }
}

fn gen_case(rng: &mut Rng, c: &Cfg, root_marker: &str, dead_pid: u32) -> Case {
    let mode = *rng.pick(&["pre", "post"]);
    let ts = targets(c);
    let rel = rng.pick(&ts).clone();
    let path = if rng.chance(50) {
        format!("{root_marker}/{rel}")
    } else {
        rel.clone()
    };
    let tool = rng
        .pick(&[
            json!("Edit"),
            json!("Write"),
            json!("Edit"),
            json!("MultiEdit"),
            json!("Read"),
            json!("NotebookEdit"),
            json!(null),
            json!(["Edit"]),
            json!(5),
        ])
        .clone();
    let session = rng
        .pick(&[
            json!("s1"),
            json!("s1"),
            json!("s 2"),
            json!(123),
            json!(null),
            json!(""),
            json!("ünï"),
            json!(true),
            json!(["x"]),
        ])
        .clone();
    let file_path = if rng.chance(92) {
        json!(path)
    } else {
        rng.pick(&[json!(5), json!(""), json!(null), json!(["a"])])
            .clone()
    };
    let tool_input = if rng.chance(95) {
        json!({"file_path": file_path})
    } else {
        rng.pick(&[json!([1]), json!("x"), json!({}), json!(null)])
            .clone()
    };
    let input = if rng.chance(97) {
        json!({"tool_name": tool, "session_id": session, "tool_input": tool_input}).to_string()
    } else {
        rng.pick(&["not json", "[]", "{}", "5"]).to_string()
    };
    let me = std::process::id();
    let own = lease_name(&session).unwrap_or_else(|| "nobody".into());
    let locks: Vec<Vec<u8>> = vec![
        format!("lease {own} 9999999999999\n").into_bytes(),
        b"lease other 9999999999999\n".to_vec(),
        b"lease gone 1000\n".to_vec(),
        b"lease broken x\n".to_vec(),
        b"lease \n".to_vec(),
        b"lease".to_vec(),
        format!("{dead_pid}\n").into_bytes(),
        format!("{me} 1\n").into_bytes(),
        b"0\n".to_vec(),
        Vec::new(),
        b"abc\n".to_vec(),
        vec![0xff, 0xfe, b'\n'],
        b"99999999999\n".to_vec(),
        format!("+{me}\n").into_bytes(),
    ];
    let lock = rng.chance(60).then(|| rng.pick(&locks).clone());
    Case {
        mode,
        input,
        lock_rel: Some(rel),
        lock,
        lock_old: rng.chance(50),
        record: rng.chance(40).then(|| {
            *rng.pick(&[
                r#"{"x/y.md": {"m": 1, "s": 2, "h": "ab"}}"#,
                "not json",
                "[1]",
                "{}",
            ])
        }),
        ledger_is_file: rng.chance(3),
    }
}

const PINNED: u64 = 1_700_000_000;

/// One side's fixture repo, with the case's lock, record and ledger state in place.
fn build(root: &str, outside: &str, config: &str, c: &Cfg, case: &Case) {
    for d in [".claude", "docs"] {
        fs::create_dir_all(format!("{root}/{d}")).unwrap();
    }
    fs::write(format!("{root}/.claude/repo-guard.json"), config).unwrap();
    let (a, b, d) = (
        &c.locked[0],
        &c.locked[1 % c.locked.len()],
        &c.locked[c.locked.len() - 1],
    );
    let mut files = vec![
        format!("{a}/people/a.md"),
        format!("{a}/odd %2F 100%.md"),
        format!("{}/2026/x.md", c.skip),
        c.generated.clone(),
        format!("{b}/f.yaml"),
        format!("{d}/2026-01-01/cycle.yaml"),
        "docs/x.md".into(),
    ];
    files.dedup();
    for f in &files {
        let p = format!("{root}/{f}");
        fs::create_dir_all(std::path::Path::new(&p).parent().unwrap()).unwrap();
        fs::write(&p, format!("content of {f}\n")).unwrap();
        let h = fs::File::options().write(true).open(&p).unwrap();
        h.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(PINNED))
            .unwrap();
    }
    fs::write(format!("{outside}/o.md"), "out\n").unwrap();
    std::os::unix::fs::symlink(format!("{root}/{a}/people"), format!("{root}/link-in")).unwrap();
    std::os::unix::fs::symlink(
        format!("{outside}/o.md"),
        format!("{root}/{a}/people/link-out.md"),
    )
    .unwrap();
    if let (Some(rel), Some(content)) = (&case.lock_rel, &case.lock) {
        let name = rel
            .trim_start_matches("./")
            .replace('%', "%25")
            .replace('/', "%2F");
        let dir = format!("{root}/{}", c.lock_dir);
        fs::create_dir_all(&dir).unwrap();
        let p = format!("{dir}/{name}.lock");
        fs::write(&p, content).unwrap();
        if case.lock_old {
            let h = fs::File::options().write(true).open(&p).unwrap();
            h.set_modified(SystemTime::now() - Duration::from_secs(60))
                .unwrap();
        }
    }
    if let Some(r) = case.record {
        fs::create_dir_all(format!("{root}/{}", c.record_dir)).unwrap();
        for s in ["s1", "s_2", "123"] {
            fs::write(format!("{root}/{}/{s}.json", c.record_dir), r).unwrap();
        }
    }
    if case.ledger_is_file {
        let p = format!("{root}/{}", c.ledger_dir);
        fs::create_dir_all(std::path::Path::new(&p).parent().unwrap()).unwrap();
        fs::write(&p, "").unwrap();
    }
}

/// Every file under the output folder (path, content), fresh lease times as NOW, plus the error log's line count.
fn state(root: &str, c: &Cfg) -> (Vec<(String, String)>, usize) {
    fn walk(base: &str, dir: &str, out: &mut Vec<(String, String)>, skip: &str) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path().to_string_lossy().into_owned();
            if p == skip {
                continue;
            }
            if e.file_type().unwrap().is_dir() {
                out.push((p[base.len()..].to_string() + "/", String::new()));
                walk(base, &p, out, skip);
            } else {
                let mut t = String::from_utf8_lossy(&fs::read(&p).unwrap_or_default()).into_owned();
                if let Some(rest) = t.strip_prefix("lease ")
                    && let Some((s, n)) = rest.trim_end().rsplit_once(' ')
                    && n.len() == 13
                    && n != "9999999999999"
                {
                    t = format!("lease {s} NOW\n");
                }
                out.push((p[base.len()..].to_string(), t));
            }
        }
    }
    let log = format!("{root}/{}", c.log);
    let mut out = Vec::new();
    walk(root, &format!("{root}/{}", c.out_dir), &mut out, &log);
    out.sort();
    let lines = fs::read_to_string(&log).map_or(0, |t| t.lines().count());
    (out, lines)
}

#[test]
fn differential_repo_lock() {
    let (Ok(reference), Ok(config_path)) = (
        std::env::var("CLAUDE_GUARD_REF_REPO_LOCK"),
        std::env::var("CLAUDE_GUARD_REF_REPO_CONFIG"),
    ) else {
        eprintln!(
            "differential repo lock: skipped (CLAUDE_GUARD_REF_REPO_LOCK / CLAUDE_GUARD_REF_REPO_CONFIG unset)"
        );
        return;
    };
    let config = fs::read_to_string(&config_path).unwrap();
    let c = cfg(&config);
    let n: usize = env_or("CLAUDE_GUARD_DIFF_CASES", "1500").parse().unwrap();
    let seed: u64 = env_or("CLAUDE_GUARD_DIFF_SEED", "20261211")
        .parse()
        .unwrap();
    let workers: usize = env_or("CLAUDE_GUARD_DIFF_WORKERS", "2").parse().unwrap();
    let base = fresh_dir(&format!("edit-lock-diff-{seed}"));
    let base = fs::canonicalize(&base)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let mut dead = std::process::Command::new("/usr/bin/true").spawn().unwrap();
    let dead_pid = dead.id();
    dead.wait().unwrap();
    let mut rng = Rng(seed | 1);
    let cases: Vec<Case> = (0..n)
        .map(|_| gen_case(&mut rng, &c, "@ROOT@", dead_pid))
        .collect();
    let results = parallel(&cases, workers, |i, case| {
        let side = |name: &str, cmd: &[&str]| {
            let root = format!("{base}/{i}/{name}/repo");
            let outside = format!("{base}/{i}/{name}/out");
            fs::create_dir_all(&root).unwrap();
            fs::create_dir_all(&outside).unwrap();
            build(&root, &outside, &config, &c, case);
            let input = case.input.replace("@ROOT@", &root);
            let o = run_in(
                cmd,
                &input,
                &[
                    ("CLAUDE_PROJECT_DIR", root.as_str()),
                    (c.wait_env.as_str(), "0.1"),
                ],
                Some(&root),
            );
            let (files, logs) = state(&root, &c);
            (
                o.code,
                o.stdout,
                o.stderr.replace(&root, "@ROOT@"),
                files,
                logs,
            )
        };
        let py = side("py", &["/usr/bin/python3", "-I", &reference, case.mode]);
        let rs = side("rs", &[BIN, "repo", "edit-lock", case.mode]);
        let _ = fs::remove_dir_all(format!("{base}/{i}"));
        (py, rs)
    });
    let (mut blocked, mut crashed, mut leased, mut bad) = (0, 0, 0, Vec::new());
    for (case, (py, rs)) in cases.iter().zip(&results) {
        blocked += usize::from(py.0 == 2);
        crashed += usize::from(py.4 > 0);
        leased += usize::from(py.3.iter().any(|(_, t)| t.ends_with("NOW\n")));
        if py != rs {
            bad.push(format!(
                "{} {} lock={:?} old={} record={:?} ledger_file={}\n  python: {py:?}\n  rust:   {rs:?}",
                case.mode,
                case.input,
                case.lock.as_ref().map(|l| String::from_utf8_lossy(l).into_owned()),
                case.lock_old,
                case.record,
                case.ledger_is_file
            ));
        }
    }
    eprintln!(
        "differential repo lock: {n} cases, {leased} leased, {blocked} blocked, {crashed} logged, {} unexpected",
        bad.len()
    );
    let _ = fs::remove_dir_all(&base);
    assert!(
        bad.is_empty(),
        "{} different (first 6):\n{}",
        bad.len(),
        bad.iter().take(6).cloned().collect::<Vec<_>>().join("\n")
    );
    assert!(
        leased > n / 20 && blocked > n / 100 && crashed > n / 50,
        "the cases reach leases, refusals and logged failures"
    );
}
