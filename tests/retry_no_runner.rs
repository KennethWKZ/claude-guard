//! Runs the script inside `.github/workflows/retry-no-runner.yml` against a fake `gh` that answers with GitHub's JSON,
//! so the workflow's own `--jq` filters run too (needs `jq`, part of macOS 15).

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};

const WORKFLOW: &str = include_str!("../.github/workflows/retry-no-runner.yml");
const NO_RUNNER: &str =
    "The job was not acquired by Runner of type hosted even after multiple attempts";
const CANCELLED_BY_HAND: &str = "The run was canceled by @someone.";
const TEST_FAILED: &str = "Process completed with exit code 100.";
const MAX_ATTEMPTS: usize = 4;
const LIMIT_SECONDS: u32 = 30;
const SIGALRM: i32 = 14;

const FAKE_GH: &str = r#"#!/bin/sh
cd "$FAKE" || exit 2
filter=. prev=
for arg; do [ "$prev" = --jq ] && filter=$arg; prev=$arg; done
restarts=$(wc -l < restarts | tr -d ' ')
case "$*" in
  *"--method POST"*"/runs/77/rerun-failed-jobs"*) kind=restart ;;
  *"/check-runs/"*"/annotations"*) kind=annotations; id=${2#*check-runs/}; answer=annotations-${id%%/*}.json ;;
  *"--paginate"*"/runs/77/jobs?"*) kind=jobs; answer=jobs-$(cat shown).json ;;
  *"--method GET"*"/workflows/5/runs"*"branch=v1"*"event=push"*) kind=newest; answer=newest.json ;;
  "api repos/o/r/actions/runs/77 "*) kind=run ;;
  *) echo "unexpected call: $*" | tee -a unexpected >&2; exit 1 ;;
esac
if [ -e flaky ] && mkdir "failed-$kind" 2>/dev/null; then echo "gh: HTTP 502" >&2; exit 1; fi
if [ "$kind" = restart ]; then echo >> restarts; exit; fi
if [ "$kind" = run ]; then
  echo >> "polls-$restarts"
  poll=$(wc -l < "polls-$restarts" | tr -d ' ')
  while [ "$poll" -gt 1 ] && [ ! -e "run-$restarts-$poll.json" ]; do poll=$((poll - 1)); done
  answer=run-$restarts-$poll.json
  jq -r .run_attempt "$answer" > shown || exit 1
fi
exec jq -r "$filter" "$answer"
"#;

/// What GitHub shows for the run: its state, and why each unsuccessful job of that attempt ended.
#[derive(Clone)]
struct Shown {
    attempt: usize,
    status: &'static str,
    conclusion: Option<&'static str>,
    reasons: Vec<&'static str>,
}

fn failed(attempt: usize, reasons: &[&'static str]) -> Shown {
    Shown {
        attempt,
        status: "completed",
        conclusion: Some("failure"),
        reasons: reasons.to_vec(),
    }
}

fn ended(attempt: usize, conclusion: &'static str) -> Shown {
    Shown {
        conclusion: Some(conclusion),
        ..failed(attempt, &[])
    }
}

fn running(attempt: usize) -> Shown {
    Shown {
        status: "in_progress",
        conclusion: None,
        ..failed(attempt, &[])
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "claude-guard-retry-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, content: impl ToString) {
        std::fs::write(self.0.join(name), content.to_string()).unwrap();
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Github {
    dir: TempDir,
}

impl Github {
    /// `timeline[n]` is what GitHub shows, poll after poll, once the run was restarted n times; the last state stays.
    fn new(timeline: &[Vec<Shown>]) -> Self {
        let dir = TempDir::new();
        dir.write("gh", FAKE_GH);
        std::fs::set_permissions(dir.0.join("gh"), PermissionsExt::from_mode(0o755)).unwrap();
        dir.write("restarts", "");
        for (restarts, states) in timeline.iter().enumerate() {
            for (poll, shown) in states.iter().enumerate() {
                let run = json!({
                    "id": 77,
                    "status": shown.status,
                    "conclusion": shown.conclusion,
                    "run_attempt": shown.attempt,
                });
                dir.write(&format!("run-{restarts}-{}.json", poll + 1), run);
                write_jobs(&dir, shown);
            }
        }
        let github = Self { dir };
        github.newest_run(77);
        github
    }

    fn newest_run(&self, id: u32) {
        let runs = json!({"total_count": 1, "workflow_runs": [{"id": id}]});
        self.dir.write("newest.json", runs);
    }

    fn each_kind_of_call_fails_once(&self) {
        self.dir.write("flaky", "");
    }

    /// Runs the workflow's script to its end; gives its exit code, how often it restarted the run, and its output.
    fn follow(&self) -> (i32, usize, String) {
        let out = run_limited(&workflow_script(), &self.dir.0, LIMIT_SECONDS);
        let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        let restarts = std::fs::read_to_string(self.dir.0.join("restarts"))
            .unwrap()
            .lines()
            .count();
        assert!(!self.dir.0.join("unexpected").exists(), "{text}");
        let code = out.status.code().unwrap_or_else(|| {
            panic!("still looping after {LIMIT_SECONDS} s and {restarts} restarts:\n{text}")
        });
        (code, restarts, text)
    }
}

fn write_jobs(dir: &TempDir, shown: &Shown) {
    let mut jobs = vec![
        json!({"id": 1, "conclusion": "success"}),
        json!({"id": 2, "conclusion": "skipped"}),
    ];
    for (n, reason) in shown.reasons.iter().enumerate() {
        let id = shown.attempt * 100 + n;
        jobs.push(json!({"id": id, "conclusion": "cancelled"}));
        let mut annotations = vec![json!({"annotation_level": "warning", "message": "Unrelated."})];
        if !reason.is_empty() {
            annotations.push(json!({"annotation_level": "failure", "message": reason}));
        }
        dir.write(&format!("annotations-{id}.json"), Value::from(annotations));
    }
    let jobs = json!({"total_count": jobs.len(), "jobs": jobs});
    dir.write(&format!("jobs-{}.json", shown.attempt), jobs);
}

fn workflow_script() -> String {
    let (_, block) = WORKFLOW
        .split_once("        run: |\n")
        .expect("the workflow has a run block");
    block
        .lines()
        .take_while(|line| line.is_empty() || line.starts_with("          "))
        .map(|line| line.get(10..).unwrap_or("").to_owned() + "\n")
        .collect()
}

/// The script loops until GitHub's answer ends it, so the kernel holds the limit: an alarm set before exec stays with
/// bash and ends it even when this test process was killed.
fn run_limited(script: &str, dir: &Path, seconds: u32) -> Output {
    unsafe extern "C" {
        fn alarm(seconds: u32) -> u32;
    }
    let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap());
    let mut bash = Command::new("bash");
    bash.args(["-c", script])
        .env("PATH", path)
        .env("FAKE", dir)
        .env("GITHUB_REPOSITORY", "o/r")
        .env("RUN", "77")
        .env("WORKFLOW", "5")
        .env("BRANCH", "v1")
        .env("EVENT", "push")
        .env("MAX_ATTEMPTS", MAX_ATTEMPTS.to_string())
        .env("POLL", "0.01");
    // SAFETY: alarm(2) is async-signal-safe, so it may run between fork and exec.
    unsafe {
        bash.pre_exec(move || {
            alarm(seconds);
            io::Result::Ok(())
        });
    }
    bash.output().unwrap()
}

#[test]
fn restarts_until_the_jobs_get_a_runner() {
    let github = Github::new(&[
        vec![failed(1, &[NO_RUNNER, NO_RUNNER])],
        vec![running(2), failed(2, &[NO_RUNNER])],
        vec![running(3), ended(3, "success")],
    ]);

    let (code, restarts, text) = github.follow();

    assert_eq!((code, restarts), (0, 2), "{text}");
}

#[test]
fn never_restarts_a_run_with_a_job_that_ended_for_another_reason() {
    for reasons in [
        &[TEST_FAILED][..],
        &[NO_RUNNER, TEST_FAILED],
        &[NO_RUNNER, CANCELLED_BY_HAND],
        &[""],
    ] {
        let github = Github::new(&[vec![failed(1, reasons)]]);

        let (code, restarts, text) = github.follow();

        assert_eq!((code, restarts), (0, 0), "{reasons:?}: {text}");
    }
}

#[test]
fn stops_when_a_restarted_run_fails_a_test_or_is_cancelled() {
    for second in [failed(2, &[TEST_FAILED]), ended(2, "cancelled")] {
        let github = Github::new(&[vec![failed(1, &[NO_RUNNER])], vec![second]]);

        let (code, restarts, text) = github.follow();

        assert_eq!((code, restarts), (0, 1), "{text}");
    }
}

#[test]
fn leaves_the_run_alone_when_a_newer_one_exists() {
    let github = Github::new(&[vec![failed(1, &[NO_RUNNER])]]);
    github.newest_run(999);

    let (code, restarts, text) = github.follow();

    assert_eq!((code, restarts), (0, 0), "{text}");
}

#[test]
fn gives_up_with_an_error_after_the_last_attempt() {
    let timeline: Vec<_> = (1..=MAX_ATTEMPTS + 2)
        .map(|attempt| vec![failed(attempt, &[NO_RUNNER])])
        .collect();

    let (code, restarts, text) = Github::new(&timeline).follow();

    assert_eq!((code, restarts), (1, MAX_ATTEMPTS - 1), "{text}");
    assert!(text.contains("::error::"), "{text}");
}

#[test]
fn a_github_error_on_any_call_is_tried_again() {
    let github = Github::new(&[vec![failed(1, &[NO_RUNNER])], vec![ended(2, "success")]]);
    github.each_kind_of_call_fails_once();

    let (code, restarts, text) = github.follow();

    assert_eq!((code, restarts), (0, 1), "{text}");
    assert_eq!(text.matches("HTTP 502").count(), 5, "{text}");
}

#[test]
fn does_not_restart_twice_while_github_still_shows_the_old_attempt() {
    let old = failed(1, &[NO_RUNNER]);
    let github = Github::new(&[
        vec![old.clone()],
        vec![old.clone(), old, running(2), ended(2, "success")],
        vec![ended(3, "success")],
    ]);

    let (code, restarts, text) = github.follow();

    assert_eq!((code, restarts), (0, 1), "{text}");
}

#[test]
fn the_time_limit_ends_a_script_that_never_stops() {
    let dir = TempDir::new();

    let out = run_limited("while :; do sleep 0.05; done", &dir.0, 1);

    assert_eq!(out.status.signal(), Some(SIGALRM));
}
