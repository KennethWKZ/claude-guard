//! Table tests for `claude-guard repo pre-bash` with a generic fixture config (no real repo's wording).

mod common;
use common::*;
use serde_json::json;

const CONFIG: &str = r#"{
  "version": 1,
  "repo_label": "fixture",
  "error_log": "private/errors.log",
  "pre_bash": {
    "logs_insights": {
      "guard_module": "cost_guard",
      "raw_cli_reason": "raw query: use the wrapper",
      "script_reason": "{path} queries without the guard",
      "inline_reason": "inline Python queries without the guard",
      "block_message": "Blocked: {why}. Route queries through the guard."
    }
  }
}"#;

const UNGUARDED: &str = "import boto3\nboto3.client('logs').start_query(logGroupName='g')\n";

fn world(tag: &str) -> String {
    let d = fresh_dir(tag);
    for sub in ["sub", "home", "other", ".claude"] {
        std::fs::create_dir_all(format!("{d}/{sub}")).unwrap();
    }
    let w = |p: &str, s: &str| std::fs::write(format!("{d}/{p}"), s).unwrap();
    w(".claude/repo-guard.json", CONFIG);
    w("sub/old.py", UNGUARDED);
    w("sub/new.py", &format!("import cost_guard\n{UNGUARDED}"));
    w("home/h.py", UNGUARDED);
    w("x.py", UNGUARDED);
    w(
        "shell.py",
        "import os\nos.system('aws logs start-query --x 1')\n",
    );
    w(
        "argv.py",
        "import subprocess\nsubprocess.run(['aws', 'logs', 'start-query'])\n",
    );
    d
}

fn hook(d: &str, input: &str) -> Out {
    run_in(
        &[BIN, "repo", "pre-bash"],
        input,
        &[("CLAUDE_PROJECT_DIR", d), ("HOME", &format!("{d}/home"))],
        Some(d),
    )
}

fn bash(d: &str, command: &str) -> Out {
    hook(
        d,
        &json!({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": d}).to_string(),
    )
}

#[test]
fn blocks_unguarded_queries_wherever_they_run() {
    let d = world("repo-block");
    for (command, why) in [
        (
            "aws logs start-query --query-string x",
            "raw query: use the wrapper",
        ),
        (
            "aws --profile p logs start-query",
            "raw query: use the wrapper",
        ),
        (
            "echo \"$(aws logs start-query)\"",
            "raw query: use the wrapper",
        ),
        (
            "bash -c 'aws logs start-query'",
            "raw query: use the wrapper",
        ),
        (
            "bash <<EOF\naws logs start-query\nEOF",
            "raw query: use the wrapper",
        ),
        ("python3 sub/old.py", "sub/old.py queries without the guard"),
        (
            "cd sub && python3 old.py",
            "old.py queries without the guard",
        ),
        ("cd sub\npython3 old.py", "old.py queries without the guard"),
        (
            "pushd sub >/dev/null && uv run python old.py",
            "old.py queries without the guard",
        ),
        ("python3 ~/h.py", "~/h.py queries without the guard"),
        (
            "python3 $CLAUDE_PROJECT_DIR/x.py",
            "$CLAUDE_PROJECT_DIR/x.py queries without the guard",
        ),
        ("python3 x.py; echo done", "x.py queries without the guard"),
        ("python3 shell.py", "shell.py queries without the guard"),
        ("python3 argv.py", "argv.py queries without the guard"),
        (
            "(cd other && ls); python3 x.py",
            "x.py queries without the guard",
        ),
        (
            "python3 -c \"import boto3; boto3.client('logs').start_query()\"",
            "inline Python queries without the guard",
        ),
        (
            "python3 - <<'EOF'\nimport boto3\nboto3.client('logs').start_query()\nEOF",
            "inline Python queries without the guard",
        ),
        // Only the code Python runs counts: a notes heredoc naming the guard doesn't excuse an unguarded one.
        (
            "cat > notes.md <<'EOF'\nuse cost_guard\nEOF\npython3 - <<'PY'\nimport boto3\nboto3.client('logs').start_query()\nPY",
            "inline Python queries without the guard",
        ),
        (
            "cat <<'EOF' | python3 -\nimport boto3\nboto3.client('logs').start_query()\nEOF",
            "inline Python queries without the guard",
        ),
        (
            "cat <<'EOF' > s.py\nimport boto3\nboto3.client('logs').start_query()\nEOF\npython3 s.py",
            "s.py queries without the guard",
        ),
        (
            "bash -c \"python3 -c \\\"import boto3; boto3.client('logs').start_query()\\\"\"",
            "inline Python queries without the guard",
        ),
        (
            "bash <<'SH'\npython3 - <<'PY'\nimport boto3\nboto3.client('logs').start_query()\nPY\nSH",
            "inline Python queries without the guard",
        ),
        (
            "uv run --with boto3 python - <<'PY'\nimport boto3\nboto3.client('logs').start_query()\nPY",
            "inline Python queries without the guard",
        ),
        // Stdin code: `uv run -`, a heredoc piped to a shell, here-strings (direct or piped).
        (
            "uv run - <<'PY'\nx.start_query()\nPY",
            "inline Python queries without the guard",
        ),
        (
            "cat <<'PY' | uv run -\nx.start_query()\nPY",
            "inline Python queries without the guard",
        ),
        (
            "cat <<'SH' | bash\npython3 -c 'x.start_query()'\nSH",
            "inline Python queries without the guard",
        ),
        (
            "python3 <<< 'x.start_query()'",
            "inline Python queries without the guard",
        ),
        (
            "cat <<< 'x.start_query()' | python3 -",
            "inline Python queries without the guard",
        ),
        (
            "bash <<< \"python3 -c 'x.start_query()'\"",
            "inline Python queries without the guard",
        ),
        // -c in an option cluster, with code attached, or after long shell options.
        (
            "bash -lc \"python3 -c 'x.start_query()'\"",
            "inline Python queries without the guard",
        ),
        (
            "sh -xc \"python3 -c 'x.start_query()'\"",
            "inline Python queries without the guard",
        ),
        (
            "bash --norc --noprofile -c \"python3 -c 'x.start_query()'\"",
            "inline Python queries without the guard",
        ),
        (
            "bash -o pipefail -c \"python3 -c 'x.start_query()'\"",
            "inline Python queries without the guard",
        ),
        (
            "python3 -Ic 'x.start_query()'",
            "inline Python queries without the guard",
        ),
        (
            "python3 -c'x.start_query()'",
            "inline Python queries without the guard",
        ),
        (
            "bash -lc 'aws logs start-query --query-string x'",
            "raw query: use the wrapper",
        ),
        (
            "cat <<'SH' | bash\naws logs start-query --query-string x\nSH",
            "raw query: use the wrapper",
        ),
        (
            "bash <<< 'aws logs start-query --query-string x'",
            "raw query: use the wrapper",
        ),
        // eval runs its arguments; echo/printf output piped in is the next command's stdin.
        (
            "eval \"python3 -c 'x.start_query()'\"",
            "inline Python queries without the guard",
        ),
        (
            "echo 'x.start_query()' | python3 -",
            "inline Python queries without the guard",
        ),
        (
            "printf '%s\\n' 'x.start_query()' | python3",
            "inline Python queries without the guard",
        ),
        (
            "echo \"python3 -c 'x.start_query()'\" | bash",
            "inline Python queries without the guard",
        ),
        (
            "eval 'aws logs start-query --query-string x'",
            "raw query: use the wrapper",
        ),
        (
            "echo 'aws logs start-query --query-string x' | sh",
            "raw query: use the wrapper",
        ),
        // A printf escape at the end of the last word (`start-query\n`) ends the word.
        (
            "printf 'aws logs start-query\\n' | bash",
            "raw query: use the wrapper",
        ),
        (
            "printf 'aws logs\\tstart-query\\n' | sh",
            "raw query: use the wrapper",
        ),
        (
            "printf 'import boto3\\nx.start_query()\\n' | python3",
            "inline Python queries without the guard",
        ),
        // \xHH and octal \NNN spell the word as printf prints it.
        (
            r"printf '\x61ws logs start-query' | bash",
            "raw query: use the wrapper",
        ),
        (
            r"printf 'aws logs \x73tart-query' | sh",
            "raw query: use the wrapper",
        ),
        (
            r"printf 'aws logs \163tart-query' | bash",
            "raw query: use the wrapper",
        ),
        (
            r"printf 'x.\x73tart_query()' | python3",
            "inline Python queries without the guard",
        ),
    ] {
        let o = bash(&d, command);
        assert_eq!(
            (o.code, o.stderr.as_str(), o.stdout.as_str()),
            (
                2,
                format!("Blocked: {why}. Route queries through the guard.\n").as_str(),
                ""
            ),
            "{command}"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn allows_guarded_missing_unknown_and_data() {
    let d = world("repo-allow");
    for command in [
        "cd sub && python3 new.py",
        "cd other && python3 old.py",
        "(cd sub && ls); python3 old.py",
        "python3 $NOT_SET_ANYWHERE/x.py",
        "python3 \"$(ls sub/*.py | head -1)\"",
        "cat sub/old.py",
        "git commit -m 'aws logs start-query'",
        "cat <<EOF\naws logs start-query\nEOF",
        "aws logs describe-queries",
        "python3 - <<'EOF'\nimport cost_guard, boto3\nboto3.client('logs').start_query()\nEOF",
        // A heredoc that is only data (notes, a script written but not run) is not Python, whatever it mentions.
        "cat > docs/notes.md <<'EOF'\nthe old pull called .start_query( directly\nEOF\npython3 sub/new.py",
        "cat > docs/notes.md <<'EOF'\nthe old pull called .start_query( directly\nEOF\npython3 --version",
        "cat <<'EOF' > s.py\nimport boto3\nboto3.client('logs').start_query()\nEOF",
        "echo .start_query\\(; python3 -c 'import cost_guard'",
        "python3 <<< 'import cost_guard; x.start_query()'",
        "bash -lc \"python3 -c 'import cost_guard; x.start_query()'\"",
        // -c after a script name belongs to the script, not to bash.
        "bash run.sh -c \"python3 -c 'x.start_query()'\"",
        "cat <<'EOF' | grep start_query\n.start_query(\nEOF",
        "echo 'x.start_query()' | grep start_query",
        "echo 'import cost_guard; x.start_query()' | python3 -",
        "eval \"python3 -c 'import cost_guard; x.start_query()'\"",
        "echo 'aws logs start-query' > notes.txt",
        // `\\` prints one backslash, and the text after it stays literal: printf prints `\x73tart-query`.
        r"printf 'aws logs \\x73tart-query' | bash",
    ] {
        let o = bash(&d, command);
        assert_eq!(
            (o.code, o.stderr.as_str(), o.stdout.as_str()),
            (0, "", ""),
            "{command}"
        );
    }
    let o = hook(
        &d,
        &json!({"tool_name": "Read", "tool_input": {"command": "aws logs start-query"}})
            .to_string(),
    );
    assert_eq!(o.code, 0, "only Bash is checked");
    assert!(
        !std::path::Path::new(&format!("{d}/private/errors.log")).exists(),
        "no crash on any of these"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn crashes_allow_and_log_one_line() {
    let d = world("repo-crash");
    let log = format!("{d}/private/errors.log");
    for (i, input) in [
        "not json".to_string(),
        "[]".to_string(),
        json!({"tool_name": "Bash", "tool_input": ["x"]}).to_string(),
        json!({"tool_name": "Bash", "tool_input": {"command": 5}}).to_string(),
        json!({"tool_name": "Bash", "tool_input": {"command": "python3 x.py"}, "cwd": 5})
            .to_string(),
        format!("{}{}", "[".repeat(1000), "]".repeat(1000)),
    ]
    .iter()
    .enumerate()
    {
        let o = hook(&d, input);
        assert_eq!((o.code, o.stderr.as_str()), (0, ""), "{input}");
        let lines = std::fs::read_to_string(&log)
            .unwrap_or_default()
            .lines()
            .count();
        assert_eq!(lines, i + 1, "one log line per crash: {input}");
    }
    let o = run_in(
        &[
            BIN,
            "repo",
            "pre-bash",
            "--crash-log",
            &format!("{d}/other/c.log"),
        ],
        "not json",
        &[("CLAUDE_PROJECT_DIR", &d)],
        Some(&d),
    );
    assert_eq!(o.code, 0);
    assert!(
        std::path::Path::new(&format!("{d}/other/c.log")).exists(),
        "--crash-log overrides the config"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn project_dir_flag_stands_in_for_the_environment() {
    let d = world("repo-project-dir");
    let input = |command: &str| {
        json!({"tool_name": "Bash", "tool_input": {"command": command}, "cwd": d}).to_string()
    };
    let with_flag = |command: &str, env_dir: &str| {
        run_in(
            &[BIN, "repo", "pre-bash", "--project-dir", &d],
            &input(command),
            &[
                ("CLAUDE_PROJECT_DIR", env_dir),
                ("HOME", &format!("{d}/home")),
            ],
            Some(&d),
        )
    };
    let other = format!("{d}/other");
    for env_dir in ["", other.as_str()] {
        let o = with_flag("aws logs start-query --query-string x", env_dir);
        assert_eq!(o.code, 2, "flag with env {env_dir:?}: {}", o.stdout);
        assert!(
            o.stderr.contains("raw query: use the wrapper"),
            "{}",
            o.stderr
        );
        let o = with_flag("python3 $CLAUDE_PROJECT_DIR/x.py", env_dir);
        assert_eq!(o.code, 2, "$CLAUDE_PROJECT_DIR expands to the flag's dir");
        assert_eq!(with_flag("pnpm logs:query", env_dir).code, 0);
    }
    let o = run_in(
        &[
            BIN,
            "repo",
            "pre-bash",
            "--crash-log",
            &format!("{d}/other/c.log"),
            "--project-dir",
            &d,
        ],
        &input("aws logs start-query"),
        &[("CLAUDE_PROJECT_DIR", "")],
        Some(&d),
    );
    assert_eq!(
        o.code, 2,
        "the flag combines with --crash-log in either order"
    );
    let o = run_in(
        &[BIN, "repo", "pre-bash"],
        &input("aws logs start-query"),
        &[("CLAUDE_PROJECT_DIR", "")],
        Some(&d),
    );
    assert_eq!(o.code, 0);
    assert!(
        o.stdout.contains("no --project-dir was given"),
        "{}",
        o.stdout
    );
    for bad in [vec!["--project-dir"], vec!["--project-dir", ""]] {
        let mut args = vec![BIN, "repo", "pre-bash"];
        args.extend(bad.iter());
        let o = run_in(&args, &input("ls"), &[("CLAUDE_PROJECT_DIR", "")], Some(&d));
        assert_eq!(o.code, 64, "{bad:?} is a usage error");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn missing_or_bad_config_allows_with_a_warning() {
    let d = fresh_dir("repo-noconfig");
    let input =
        json!({"tool_name": "Bash", "tool_input": {"command": "aws logs start-query"}}).to_string();
    let o = run_in(
        &[BIN, "repo", "pre-bash"],
        &input,
        &[("CLAUDE_PROJECT_DIR", &d)],
        Some(&d),
    );
    assert_eq!(o.code, 0);
    assert!(
        o.stdout
            .starts_with("{\"systemMessage\": \"claude-guard repo pre-bash: no usable config"),
        "{}",
        o.stdout
    );
    std::fs::create_dir_all(format!("{d}/.claude")).unwrap();
    std::fs::write(format!("{d}/.claude/repo-guard.json"), "{\"version\": 2}").unwrap();
    let o = run_in(
        &[BIN, "repo", "pre-bash"],
        &input,
        &[("CLAUDE_PROJECT_DIR", &d)],
        Some(&d),
    );
    assert!(o.stdout.contains("version is not 1"), "{}", o.stdout);
    std::fs::write(
        format!("{d}/.claude/repo-guard.json"),
        "{\"version\": 1, \"error_log\": \"e.log\"}",
    )
    .unwrap();
    let o = run_in(
        &[BIN, "repo", "pre-bash"],
        &input,
        &[("CLAUDE_PROJECT_DIR", &d)],
        Some(&d),
    );
    assert!(
        o.stdout
            .contains("no rules (pre_bash.logs_insights or pre_bash.git)"),
        "{}",
        o.stdout
    );
    std::fs::write(
        format!("{d}/.claude/repo-guard.json"),
        "{\"version\": 1, \"error_log\": \"e.log\", \"pre_bash\": {\"logs_insights\": {}}}",
    )
    .unwrap();
    let o = run_in(
        &[BIN, "repo", "pre-bash"],
        &input,
        &[("CLAUDE_PROJECT_DIR", &d)],
        Some(&d),
    );
    assert!(
        o.stdout
            .contains("pre_bash.logs_insights.raw_cli_reason is missing"),
        "a section that is there must be complete: {}",
        o.stdout
    );
    let o = run_in(&[BIN, "repo", "pre-bash", "--bogus"], &input, &[], Some(&d));
    assert_eq!(o.code, 64, "unknown arguments are a usage error");
    let _ = std::fs::remove_dir_all(&d);
}

/// The edge-case probes from the review of the inline check: each one blocks or passes as listed. Several
/// fooled an earlier version: here-strings, `uv run -`, heredocs piped to a shell, clustered `-c`, eval, echo pipes.
#[test]
fn logs_insights_review_probes() {
    let d = world("repo-probes");
    for (command, blocks) in [
        (
            "bash -lc \"python3 -c 'import boto3; boto3.client(\\\"logs\\\").start_query()'\"",
            true,
        ), // lc
        ("sh -xc \"python3 -c 'x.start_query()'\"", true), // sh-xc
        ("eval \"python3 -c 'x.start_query()'\"", true),   // eval
        ("out=$(python3 - <<'PY'\nx.start_query()\nPY\n)", true), // subst-heredoc
        ("(python3 - <<'PY'\nx.start_query()\nPY\n)", true), // subshell-heredoc
        ("python3 <<< 'x.start_query()'", true),           // herestring
        ("uv run - <<'PY'\nx.start_query()\nPY", true),    // uv-run-stdin
        ("python3 -Ic 'x.start_query()'", true),           // Ic
        ("python3 -c'x.start_query()'", true),             // c-attached
        ("echo 'x.start_query()' | python3 -", true),      // echo-pipe
        (
            "echo 1 | xargs -I{} sh -c \"python3 -c 'x.start_query()'\"",
            true,
        ), // xargs-shc
        ("env FOO=1 python3 - <<'PY'\nx.start_query()\nPY", true), // env-python-heredoc
        ("sudo -u x python3 - <<'PY'\nx.start_query()\nPY", true), // sudo-heredoc
        ("/usr/bin/python3 - <<'PY'\nx.start_query()\nPY", true), // abs-python
        (
            "tee -a s.py <<'EOF' >/dev/null\nx.start_query()\nEOF\npython3 s.py",
            true,
        ), // tee-append
        (
            "cat > s.py <<'EOF'\nx.start_query()\nEOF\npython3 ./s.py",
            true,
        ), // written-dot
        (
            "cat > sub2.py <<'EOF'\nx.start_query()\nEOF\npython3 sub2.py",
            true,
        ), // written-then-guard-on-disk
        (
            "cat > notes.md <<'A'; python3 - <<'B'\ncost_guard\nA\nx.start_query()\nB",
            true,
        ), // two-heredocs-one-line
        ("cat <<'SH' | bash\npython3 -c 'x.start_query()'\nSH", true), // heredoc-then-pipe-bash
        (
            "python3 - <<'PY'\nimport cost_guard\nx.start_query()\nPY",
            false,
        ), // guarded-inline
        (
            "cat > n.md <<'EOF'\n.start_query(\nEOF\npython3 --version",
            false,
        ), // notes-only
        (
            "git commit -F - <<'EOF'\nfix: python3 x.start_query()\nEOF",
            false,
        ), // gitcommit
    ] {
        let o = bash(&d, command);
        assert_eq!(
            o.code,
            if blocks { 2 } else { 0 },
            "{command}\n{}",
            o.stderr
        );
        assert_eq!(o.stdout, "", "{command}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Without `guard_module`, no Python may start a query, not even one that names a module: the repo sends
/// every query through its own command. An empty name is a config error, never a pass.
#[test]
fn without_a_guard_module_every_python_query_blocks() {
    let d = world("repo-no-module");
    let cfg = format!("{d}/.claude/repo-guard.json");
    std::fs::write(
        &cfg,
        CONFIG.replace("      \"guard_module\": \"cost_guard\",\n", ""),
    )
    .unwrap();
    for (command, blocks) in [
        ("python3 sub/new.py", true),
        ("python3 sub/old.py", true),
        ("python3 shell.py", true),
        (
            "python3 -c \"import cost_guard, boto3; boto3.client('logs').start_query()\"",
            true,
        ),
        ("python3 -c 'print(1)'", false),
        ("aws logs tail /g --follow", false),
    ] {
        let o = bash(&d, command);
        assert_eq!(
            o.code,
            if blocks { 2 } else { 0 },
            "{command}\n{}",
            o.stderr
        );
    }
    std::fs::write(&cfg, CONFIG.replace("\"cost_guard\"", "\"\"")).unwrap();
    let o = bash(&d, "python3 sub/new.py");
    assert!(
        o.stdout.contains("guard_module is not a non-empty string"),
        "{}",
        o.stdout
    );
    let _ = std::fs::remove_dir_all(&d);
}
