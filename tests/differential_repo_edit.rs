//! Differential test: `claude-guard repo pre-edit` against a repo's Python generated-file hook, on generated
//! Edit/Write inputs in one fixture repo: paths built from the config's patterns (and near misses), other case,
//! `..`, symlinks into and out of the repo, files that don't exist yet, odd characters, and JSON shapes the hook
//! raises on. Exit code, stdout and stderr must match exactly (both fail open on a crash: Python silently, Rust with
//! a line in the error log, which isn't compared).
//!
//! The reference hook and its config belong to a private repo, so nothing of theirs is in this one: the test runs
//! only when both paths are given, and skips otherwise.
//! Env (test only): CLAUDE_GUARD_REF_REPO_EDIT (the Python hook), CLAUDE_GUARD_REF_REPO_CONFIG (that repo's
//! .claude/repo-guard.json), CLAUDE_GUARD_DIFF_CASES (default 3000), CLAUDE_GUARD_DIFF_SEED,
//! CLAUDE_GUARD_DIFF_WORKERS (default 2; pass "$(test-workers)").

mod common;
use common::*;
use serde_json::{Value, json};
use std::fs;

/// A sample path for a simple anchored pattern (`^dir/`, `^dir/file\.md$`, `^dir(/|$)`), or None.
fn sample(p: &str) -> Option<String> {
    let s = p
        .strip_prefix('^')?
        .replace("(/|$)", "/")
        .replace("\\.", ".");
    let s = s.strip_suffix('$').unwrap_or(&s).to_string();
    if s.chars().any(|c| "\\()[]{}*+?|^$".contains(c)) {
        return None;
    }
    Some(if s.ends_with('/') {
        format!("{s}x.md")
    } else {
        s
    })
}

struct World {
    root: String,
    outside: String,
    /// Repo-relative paths a rule matches.
    hits: Vec<String>,
}

fn world(config: &str, tag: &str) -> World {
    let root = fresh_dir(&format!("pre-edit-diff-{tag}"));
    let root = fs::canonicalize(&root)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    let outside = fresh_dir(&format!("pre-edit-diff-out-{tag}"));
    let outside = fs::canonicalize(&outside)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    fs::create_dir_all(format!("{root}/.claude")).unwrap();
    fs::write(format!("{root}/.claude/repo-guard.json"), config).unwrap();
    let v: Value = serde_json::from_str(config).unwrap();
    let mut hits = Vec::new();
    for rule in v["pre_edit"]["rules"].as_array().unwrap() {
        for p in rule["patterns"].as_array().unwrap() {
            if let Some(s) = sample(p.as_str().unwrap()) {
                hits.push(s);
            }
        }
    }
    // Half the hits exist (some with their folder), the rest are new files.
    for (i, h) in hits.iter().enumerate() {
        let full = format!("{root}/{h}");
        fs::create_dir_all(std::path::Path::new(&full).parent().unwrap()).unwrap();
        if i % 2 == 0 {
            fs::write(&full, "x\n").unwrap();
        }
    }
    for f in ["src/main.rs", "notes/a.md", "README.md"] {
        let full = format!("{root}/{f}");
        fs::create_dir_all(std::path::Path::new(&full).parent().unwrap()).unwrap();
        fs::write(&full, "x\n").unwrap();
    }
    let first_dir = hits
        .iter()
        .find_map(|h| h.split_once('/').map(|(d, _)| d.to_string()))
        .unwrap_or_else(|| "src".into());
    let link = |target: &str, at: &str| {
        let _ = std::os::unix::fs::symlink(target, at);
    };
    link(&format!("{root}/{first_dir}"), &format!("{root}/src/into"));
    link(
        &format!("{root}/{first_dir}"),
        &format!("{outside}/into-repo"),
    );
    link(&outside, &format!("{root}/out-link"));
    link(&format!("{root}/missing"), &format!("{root}/dangling"));
    World {
        root,
        outside,
        hits,
    }
}

fn shout(s: &str, rng: &mut Rng) -> String {
    s.chars()
        .map(|c| {
            if rng.chance(40) {
                c.to_uppercase().collect::<String>()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn target(rng: &mut Rng, w: &World) -> String {
    let near = [
        "src/main.rs",
        "notes/a.md",
        "README.md",
        "src/into/x.md",
        "src/into/new/deep.md",
        "out-link/x.md",
        "dangling/x.md",
        "notes/../src/main.rs",
        "./README.md",
    ];
    let mut rel = if rng.chance(55) && !w.hits.is_empty() {
        rng.pick(&w.hits).clone()
    } else {
        rng.pick(&near).to_string()
    };
    match rng.below(14) {
        0 => rel = format!("{rel}.bak"),
        1 => rel = format!("x{rel}"),
        2 => rel = format!("{rel}\n"),
        3 => rel = format!("{rel}\nx"),
        4 => rel = rel.replacen('/', "//", 1),
        5 => rel = format!("{rel}/"),
        6 => rel = format!("src/../{rel}"),
        7 => rel = shout(&rel, rng),
        8 => rel = format!("{rel}\u{0}x"),
        9 => rel = format!("{}{rel}", rng.pick(&["İ", "ß", "Σ", "é", "\u{1c}", " "])),
        10 => rel = rel.replace(".md", "Σ.md"),
        _ => {}
    }
    match rng.below(10) {
        0..=4 => format!("{}/{rel}", w.root),
        5..=6 => rel,
        7 => format!(
            "{}/into-repo/{}",
            w.outside,
            rel.rsplit('/').next().unwrap_or("")
        ),
        8 => format!("{}/{rel}", w.outside),
        _ => format!("../{rel}"),
    }
}

fn input(rng: &mut Rng, w: &World) -> String {
    let t = target(rng, w);
    let odd = [
        json!(5),
        json!(1.5),
        json!(true),
        json!(["a"]),
        json!({"a": 1}),
        Value::Null,
        json!(""),
        json!(0),
    ];
    let value = if rng.chance(8) {
        rng.pick(&odd).clone()
    } else {
        json!(t)
    };
    let tool_input = match rng.below(10) {
        0 => json!({"notebook_path": value}),
        1 => json!({"file_path": "", "notebook_path": value}),
        2 => json!({"file_path": value, "notebook_path": "x"}),
        3 => rng
            .pick(&[json!([]), json!("x"), json!(3), Value::Null, json!({})])
            .clone(),
        _ => json!({"file_path": value, "content": "x"}),
    };
    let tool = rng
        .pick(&["Edit", "Write", "MultiEdit", "NotebookEdit", "Read"])
        .to_string();
    let mut v =
        json!({"tool_name": tool, "tool_input": tool_input, "session_id": "s", "cwd": w.root});
    if rng.chance(5) {
        v.as_object_mut().unwrap().remove("tool_input");
    }
    if rng.chance(3) {
        v["cwd"] = json!(7);
    }
    match rng.below(40) {
        0 => "[]".into(),
        1 => "{".into(),
        2 => "\"x\"".into(),
        _ => v.to_string(),
    }
}

#[test]
fn differential_repo_edit() {
    let (Ok(reference), Ok(config_path)) = (
        std::env::var("CLAUDE_GUARD_REF_REPO_EDIT"),
        std::env::var("CLAUDE_GUARD_REF_REPO_CONFIG"),
    ) else {
        eprintln!(
            "differential repo edit: skipped (CLAUDE_GUARD_REF_REPO_EDIT / CLAUDE_GUARD_REF_REPO_CONFIG unset)"
        );
        return;
    };
    let config = fs::read_to_string(&config_path).unwrap();
    let n: usize = env_or("CLAUDE_GUARD_DIFF_CASES", "3000").parse().unwrap();
    let seed: u64 = env_or("CLAUDE_GUARD_DIFF_SEED", "20261211")
        .parse()
        .unwrap();
    let workers: usize = env_or("CLAUDE_GUARD_DIFF_WORKERS", "2").parse().unwrap();
    let w = world(&config, &seed.to_string());
    assert!(
        !w.hits.is_empty(),
        "the config's patterns give sample paths"
    );
    let mut rng = Rng(seed | 1);
    let inputs: Vec<String> = (0..n).map(|_| input(&mut rng, &w)).collect();
    let crash_log = format!("{}/rs-crash.log", w.outside);
    let results = parallel(&inputs, workers, |_, inp| {
        let env = [("CLAUDE_PROJECT_DIR", w.root.as_str())];
        let py = run_in(
            &["/usr/bin/python3", "-I", &reference],
            inp,
            &env,
            Some(&w.root),
        );
        let rs = run_in(
            &[BIN, "repo", "pre-edit", "--crash-log", &crash_log],
            inp,
            &env,
            Some(&w.root),
        );
        (py, rs)
    });
    let (mut denied, mut bad) = (0, Vec::new());
    for (inp, (py, rs)) in inputs.iter().zip(&results) {
        denied += usize::from(py.stdout.contains("\"deny\""));
        if py != rs {
            bad.push(format!("{inp}\n  python: {py:?}\n  rust:   {rs:?}"));
        }
    }
    let crashed = fs::read_to_string(&crash_log).map_or(0, |t| t.lines().count());
    eprintln!(
        "differential repo edit: {n} inputs, {denied} denied, {crashed} crashed (Rust log), {} unexpected",
        bad.len()
    );
    let _ = fs::remove_dir_all(&w.root);
    let _ = fs::remove_dir_all(&w.outside);
    assert!(
        bad.is_empty(),
        "{} different (first 8):\n{}",
        bad.len(),
        bad.iter().take(8).cloned().collect::<Vec<_>>().join("\n")
    );
    assert!(
        denied > n / 10 && denied < n * 4 / 5 && crashed > 10,
        "the inputs reach denies, passes and crashes"
    );
}
