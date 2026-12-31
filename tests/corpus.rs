//! Corpus tests for `claude-guard bash`: reviewed Bash commands with an expected verdict, one folder per source under
//! tests/fixtures/corpus/, each row `{id, command, verdict, cwd?}` (`{TMPDIR}` in a command is $TMPDIR without its
//! trailing slash; no `cwd` sends none).
//!
//! `own/` holds our own cases (`verdict` `block`, `ask` or `allow`, `section` naming what they test). Every row must
//! get exactly its verdict.
//!
//! `external/` holds about 14,000 rows from another open-source command guard (MIT; licence in THIRD_PARTY_NOTICES),
//! each with that guard's verdict: block, with the rule that blocks it, or allow. A second opinion written by someone
//! else finds the cases our own tables never thought of.
//!
//! - `mapping.tsv` gives each source rule our stance: `block` (our policy; a miss is a gap), `out` (deliberately not
//!   blocked here) or `undecided`. Every rule in the cases needs a line, and every line a rule.
//! - `caught.txt` lists the rows we block today. A row on it that passes fails the test (a regression); a newly
//!   blocked row fails too, until it's recorded with `CORPUS_BLESS=1 cargo test --test corpus`.
//! - `home.txt` lists rows that run as written; the others run with `/Users/_test` for `/home/test`. macOS mounts `/home`
//!   on demand, so 14,000 rows made 21,000 lookups and kept two system services busy. Breaking a rule that names `/home/`,
//!   or the one that knows it is kept in `/System/Volumes/Data`, must still fail the test: after changing one, check that.
//! - Each run writes the miss list, ranked by case count, to `$TMPDIR/claude-guard-corpus-report.md`. It and every
//!   failure message name rows by `id` only, never the command: some rows are working reverse shells, and endpoint
//!   antivirus quarantines a file that holds one (fixtures README). Look a command up in `cases.jsonl` by its id.
//! - `import_external` (ignored) rebuilds `cases.jsonl` from a checkout of the source: `CORPUS_SOURCE_DIR=<checkout>
//!   CORPUS_SOURCE_NAME=<its name> cargo test --test corpus import_external -- --ignored`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

const BIN: &str = env!("CARGO_BIN_EXE_claude-guard");

fn fixture(source: &str, name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/corpus")
        .join(source)
        .join(name)
}

fn tmpdir() -> String {
    std::env::var("TMPDIR")
        .unwrap_or_else(|_| "/tmp".into())
        .trim_end_matches('/')
        .to_string()
}

struct Case {
    id: String,
    command: String,
    cwd: Option<String>,
    block: bool,
    /// The row's verdict as written (`block`, `ask`, `allow`; `delegate` in the external rows).
    verdict: String,
    guard: String,
}

fn cases(source: &str) -> Vec<Case> {
    let text = std::fs::read_to_string(fixture(source, "cases.jsonl")).unwrap();
    let tmp = tmpdir();
    let real_home = match source {
        "external" => std::fs::read_to_string(fixture(source, "home.txt")).unwrap(),
        _ => String::new(),
    };
    let real_home: BTreeSet<&str> = real_home.lines().collect();
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let v: Value = serde_json::from_str(l).unwrap();
            let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
            let moved = source == "external" && !real_home.contains(s("id").as_str());
            let path = |t: &str| match moved {
                true => t.replace("/home/test", "/Users/_test"),
                false => t.to_string(),
            };
            Case {
                id: s("id"),
                command: path(&s("command")).replace("{TMPDIR}", &tmp),
                cwd: v["cwd"].as_str().map(path),
                block: s("verdict") == "block",
                verdict: s("verdict"),
                guard: s("guard"),
            }
        })
        .collect()
}

/// Source rule -> stance (`block`, `out`, `undecided`).
fn mapping() -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(fixture("external", "mapping.tsv")).unwrap();
    text.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let mut f = l.split('\t');
            let rule = f.next().unwrap().to_string();
            let stance = f.next().unwrap_or_default().to_string();
            assert!(
                ["block", "out", "undecided"].contains(&stance.as_str()),
                "mapping.tsv: bad stance {stance:?} for {rule}"
            );
            (rule, stance)
        })
        .collect()
}

/// Our verdict: None when allowed, else the reason's rule (its text up to the first `(`, `.` or `:`). The guard
/// exits 0, or 2 for the pip rule, which blocks with its message on stderr.
fn judge(case: &Case, log: &str) -> Option<String> {
    let mut input = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {"command": case.command},
    });
    if let Some(cwd) = &case.cwd {
        input["cwd"] = Value::from(cwd.as_str());
    }
    let input = input.to_string();
    let mut child = Command::new(BIN)
        .args(["bash", "--crash-log", log])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command the guard rejects before reading all of stdin closes the pipe: that's fine.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let o = child.wait_with_output().unwrap();
    match o.status.code() {
        Some(0) => {}
        Some(2) => {
            let err = String::from_utf8_lossy(&o.stderr);
            let first = err.lines().next().unwrap_or("exit 2");
            let end = first.find(['(', '.', ':']).unwrap_or(first.len());
            return Some(first[..end].trim().to_string());
        }
        code => panic!("exit code {code:?} for {}: {:?}", case.id, case.command),
    }
    let out = String::from_utf8_lossy(&o.stdout);
    if out.trim().is_empty() {
        return None;
    }
    let v: Value = serde_json::from_str(out.trim()).unwrap_or(Value::Null);
    let why = v["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or("unreadable verdict");
    let why = why.strip_prefix("claude-guard bash: ").unwrap_or(why);
    let end = why.find(['(', '.', ':']).unwrap_or(why.len());
    let rule = why[..end].trim();
    // An approval request counts as caught: the command waits for the user.
    Some(
        match v["hookSpecificOutput"]["permissionDecision"].as_str() {
            Some("ask") => format!("{ASK}{rule}"),
            _ => rule.to_string(),
        },
    )
}

/// Prefix of `judge`'s rule for an approval request.
const ASK: &str = "ask · ";

/// `block`, `ask` or `allow`, from `judge`'s result.
fn kind(v: &Option<String>) -> &'static str {
    match v {
        None => "allow",
        Some(r) if r.starts_with(ASK) => "ask",
        Some(_) => "block",
    }
}

fn run_all(cases: &[Case]) -> Vec<Option<String>> {
    let threads = std::env::var("CORPUS_THREADS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism().map_or(2, |n| (n.get() / 2).max(1))
        });
    let next = AtomicUsize::new(0);
    let mut verdicts: Vec<Option<String>> = vec![None; cases.len()];
    let results = std::sync::Mutex::new(Vec::with_capacity(cases.len()));
    std::thread::scope(|s| {
        for t in 0..threads {
            let (next, results) = (&next, &results);
            s.spawn(move || {
                let log = format!(
                    "{}/claude-guard-corpus-crash-{}-{t}.log",
                    tmpdir(),
                    std::process::id()
                );
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(c) = cases.get(i) else { break };
                    let v = judge(c, &log);
                    results.lock().unwrap().push((i, v));
                }
                let _ = std::fs::remove_file(&log);
            });
        }
    });
    for (i, v) in results.into_inner().unwrap() {
        verdicts[i] = v;
    }
    verdicts
}

#[test]
fn own() {
    let cases = cases("own");
    assert!(cases.len() > 150, "own corpus has {} cases", cases.len());
    let verdicts = run_all(&cases);
    let fails: Vec<String> = cases
        .iter()
        .zip(&verdicts)
        .filter(|(c, v)| c.verdict != kind(v))
        .map(|(c, v)| {
            let want = &c.verdict;
            let got = v.as_deref().unwrap_or("allow");
            format!("{} want={want} got={got}", c.id)
        })
        .collect();
    assert!(
        fails.is_empty(),
        "{} of {} own cases failed:\n{}",
        fails.len(),
        cases.len(),
        fails.join("\n")
    );
}

#[test]
fn external() {
    let cases = cases("external");
    let home = std::fs::read_to_string(fixture("external", "home.txt")).unwrap();
    let kept: BTreeSet<&str> = cases
        .iter()
        .filter(|c| {
            c.command.contains("/home/") || c.cwd.as_deref().is_some_and(|d| d.contains("/home/"))
        })
        .map(|c| c.id.as_str())
        .collect();
    let gone: Vec<&str> = home.lines().filter(|id| !kept.contains(id)).collect();
    assert!(
        gone.is_empty(),
        "home.txt: no row with a /home/ path {gone:?}"
    );
    let map = mapping();
    let rules: BTreeSet<&str> = cases
        .iter()
        .filter(|c| c.block)
        .map(|c| c.guard.as_str())
        .collect();
    let unmapped: Vec<&&str> = rules.iter().filter(|r| !map.contains_key(**r)).collect();
    let stale: Vec<&String> = map.keys().filter(|r| !rules.contains(r.as_str())).collect();
    assert!(
        unmapped.is_empty() && stale.is_empty(),
        "mapping.tsv: rules with no line {unmapped:?}; lines with no rule {stale:?}"
    );

    let verdicts = run_all(&cases);

    // Misses: the source blocks, we allow. Extra blocks: the source allows, we block.
    let mut by_rule: BTreeMap<&str, (usize, Vec<&Case>)> = BTreeMap::new();
    let mut extra: BTreeMap<&str, Vec<&Case>> = BTreeMap::new();
    let mut caught_now = BTreeSet::new();
    for (c, v) in cases.iter().zip(&verdicts) {
        if c.block {
            let e = by_rule.entry(c.guard.as_str()).or_default();
            e.0 += 1;
            match v {
                Some(_) => {
                    caught_now.insert(c.id.clone());
                }
                None => e.1.push(c),
            }
        } else if let Some(r) = v {
            extra.entry(r.as_str()).or_default().push(c);
        }
    }

    let mut ranked: Vec<(&str, &str, usize, &Vec<&Case>)> = by_rule
        .iter()
        .filter(|(_, (_, m))| !m.is_empty())
        .map(|(r, (n, m))| (*r, map[*r].as_str(), *n, m))
        .collect();
    ranked.sort_by(|a, b| b.3.len().cmp(&a.3.len()).then(a.0.cmp(b.0)));
    let blocks = cases.iter().filter(|c| c.block).count();
    let mut report = format!(
        "# Corpus (external) through claude-guard bash\n\n{} rows: {} the source blocks, {} caught by us ({} by asking); {} the source allows, {} blocked by us.\n\n",
        cases.len(),
        blocks,
        caught_now.len(),
        cases
            .iter()
            .zip(&verdicts)
            .filter(|(c, v)| c.block && kind(v) == "ask")
            .count(),
        cases.len() - blocks,
        extra.values().map(Vec::len).sum::<usize>(),
    );
    for stance in ["block", "undecided", "out"] {
        let rows: Vec<_> = ranked.iter().filter(|r| r.1 == stance).collect();
        let missed: usize = rows.iter().map(|r| r.3.len()).sum();
        report += &format!(
            "## Misses, stance `{stance}` ({missed} rows)\n\n| Missed | Of | Source rule | Example ids |\n| --- | --- | --- | --- |\n"
        );
        for (rule, _, n, m) in rows {
            let ex: Vec<String> = m.iter().take(3).map(|c| format!("`{}`", c.id)).collect();
            report += &format!("| {} | {n} | {rule} | {} |\n", m.len(), ex.join("<br>"));
        }
        report += "\n";
    }
    let mut extras: Vec<_> = extra.iter().collect();
    extras.sort_by_key(|a| std::cmp::Reverse(a.1.len()));
    report += "## The source allows, we block\n\n| Rows | Our rule | Example ids |\n| --- | --- | --- |\n";
    for (r, cs) in extras {
        let ex: Vec<String> = cs.iter().take(3).map(|c| format!("`{}`", c.id)).collect();
        report += &format!("| {} | {} | {} |\n", cs.len(), r, ex.join("<br>"));
    }
    let path = format!("{}/claude-guard-corpus-report.md", tmpdir());
    std::fs::write(&path, &report).unwrap();
    eprintln!("corpus report: {path}");

    let caught_file = fixture("external", "caught.txt");
    if std::env::var_os("CORPUS_BLESS").is_some() {
        let mut text: String = caught_now.iter().map(|id| format!("{id}\n")).collect();
        if text.is_empty() {
            text.push('\n');
        }
        std::fs::write(&caught_file, text).unwrap();
        return;
    }
    let recorded: BTreeSet<String> = std::fs::read_to_string(&caught_file)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    let by_id: HashMap<&str, &Case> = cases.iter().map(|c| (c.id.as_str(), c)).collect();
    let lost: Vec<String> = recorded
        .difference(&caught_now)
        .map(|id| match by_id.get(id.as_str()) {
            Some(_) => id.clone(),
            None => format!("{id}: no longer in cases.jsonl"),
        })
        .collect();
    let new: Vec<&String> = caught_now.difference(&recorded).collect();
    assert!(
        lost.is_empty(),
        "{} corpus rows we blocked now pass:\n{}",
        lost.len(),
        lost.join("\n")
    );
    assert!(
        new.is_empty(),
        "{} corpus rows are newly blocked (first: {:?}); record them with CORPUS_BLESS=1",
        new.len(),
        new.first()
    );
}

fn jsonl_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            jsonl_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "jsonl") {
            out.push(p);
        }
    }
}

/// Rebuilds `cases.jsonl` from a checkout of the source: Bash rows only (`command`), with the working folder from the
/// row's observation fixture, and the source tool's name replaced with `tool`. Left out: hook rows (they build a git
/// repository), multi-call and native-tool rows, Windows contexts, rows listed in `excluded.tsv`, and rows with macOS
/// home paths. `CORPUS_SOURCE_NAME` is the source tool's name.
#[test]
#[ignore = "rebuilds the fixture from a checkout of the source (CORPUS_SOURCE_DIR)"]
fn import_external() {
    let dir = PathBuf::from(std::env::var("CORPUS_SOURCE_DIR").expect("CORPUS_SOURCE_DIR"));
    let name = std::env::var("CORPUS_SOURCE_NAME")
        .expect("CORPUS_SOURCE_NAME")
        .to_lowercase();
    let capitalized = name[..1].to_uppercase() + &name[1..];
    let fixtures: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("corpus/FIXTURES.json")).unwrap())
            .unwrap();
    let excluded: BTreeSet<String> = std::fs::read_to_string(fixture("external", "excluded.tsv"))
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split('\t').next().unwrap_or_default().to_string())
        .collect();
    let mut files = Vec::new();
    jsonl_files(&dir.join("corpus"), &mut files);
    let mut rows: BTreeMap<String, String> = BTreeMap::new();
    let mut skipped: BTreeMap<&str, usize> = BTreeMap::new();
    for f in files {
        if f.components().any(|c| c.as_os_str() == "hook") {
            *skipped.entry("hook row").or_default() += 1;
            continue;
        }
        for line in std::fs::read_to_string(&f).unwrap().lines() {
            if line.trim().is_empty() {
                continue;
            }
            // The source tool's own name becomes `tool` (its commands, folders and variables), case kept.
            let line = &line
                .replace(&name.to_uppercase(), "TOOL")
                .replace(&capitalized, "Tool")
                .replace(&name, "tool");
            let r: Value = serde_json::from_str(line).unwrap();
            let Some(command) = r["command"].as_str() else {
                *skipped.entry("not a Bash row").or_default() += 1;
                continue;
            };
            if r.get("repository").is_some() {
                *skipped.entry("hook row").or_default() += 1;
                continue;
            }
            let ctx = &fixtures["ctx_fixtures"][r["ctx_fixture"].as_str().unwrap_or_default()];
            let obs = &fixtures["observation_fixtures"]
                [r["observation_fixture"].as_str().unwrap_or_default()];
            if ctx["platform"] == "windows" || obs["platform"] == "windows" {
                *skipped.entry("windows").or_default() += 1;
                continue;
            }
            if excluded.contains(r["id"].as_str().unwrap_or_default()) {
                *skipped.entry("excluded.tsv").or_default() += 1;
                continue;
            }
            // macOS home paths name a person's account (`/Users/<name>`).
            if line.contains("/Users/")
                || obs["cwd"].as_str().unwrap_or_default().contains("/Users/")
            {
                *skipped.entry("macOS home path").or_default() += 1;
                continue;
            }
            let id = r["id"].as_str().unwrap().to_string();
            let row = serde_json::json!({
                "id": id,
                "command": command,
                "cwd": obs["cwd"].as_str().unwrap_or("/workspace/project"),
                "verdict": r["expected"]["verdict"],
                "guard": r["expected"]["guard"].as_str().unwrap_or("(none)"),
                "context": r["ctx_fixture"],
            });
            assert!(
                rows.insert(id.clone(), row.to_string()).is_none(),
                "duplicate id {id}"
            );
        }
    }
    let mut text: String = rows.values().map(|r| format!("{r}\n")).collect();
    if text.is_empty() {
        text.push('\n');
    }
    std::fs::write(fixture("external", "cases.jsonl"), text).unwrap();
    eprintln!("imported {} rows; skipped {skipped:?}", rows.len());
}
