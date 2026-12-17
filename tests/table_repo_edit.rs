//! Table tests for `claude-guard repo pre-edit` (Edit/Write on files a repo's scripts own), with a generic fixture
//! config (no real repo's wording).

mod common;
use common::*;
use serde_json::json;
use std::fs;

const CONFIG: &str = r#"{
  "version": 1,
  "repo_label": "fixture",
  "error_log": "out/errors.log",
  "pre_edit": {
    "rules": [
      {"patterns": ["^state/\\.ledger(/|$)"], "reason": "state/.ledger/ is written by the tools only."},
      {"patterns": ["^site/", "^notes/index\\.md$", "^data/all\\.yaml$"], "reason": "{path} is generated: run its script."}
    ]
  }
}"#;

fn world(tag: &str) -> String {
    let d = fresh_dir(&format!("pre-edit-{tag}"));
    let d = fs::canonicalize(&d).unwrap().to_string_lossy().into_owned();
    for sub in [
        ".claude",
        "site",
        "notes/deep",
        "data",
        "state/.ledger",
        "src",
    ] {
        fs::create_dir_all(format!("{d}/{sub}")).unwrap();
    }
    fs::write(format!("{d}/.claude/repo-guard.json"), CONFIG).unwrap();
    for f in [
        "site/a.html",
        "notes/index.md",
        "notes/deep/x.md",
        "data/all.yaml",
        "src/main.rs",
    ] {
        fs::write(format!("{d}/{f}"), "x\n").unwrap();
    }
    d
}

fn hook(d: &str, input: &str) -> Out {
    run_in(
        &[BIN, "repo", "pre-edit"],
        input,
        &[("CLAUDE_PROJECT_DIR", d)],
        Some(d),
    )
}

fn edit(d: &str, path: &str) -> Out {
    hook(
        d,
        &json!({"tool_name": "Edit", "tool_input": {"file_path": path}, "cwd": d}).to_string(),
    )
}

fn deny(reason: &str) -> String {
    format!(
        "{{\"hookSpecificOutput\": {{\"hookEventName\": \"PreToolUse\", \"permissionDecision\": \"deny\", \"permissionDecisionReason\": {}}}}}",
        serde_json::to_string(reason).unwrap()
    )
}

fn log(d: &str) -> String {
    fs::read_to_string(format!("{d}/out/errors.log")).unwrap_or_default()
}

#[test]
fn refuses_generated_files_and_the_ledger() {
    let d = world("deny");
    for (path, why) in [
        (
            format!("{d}/site/a.html"),
            "site/a.html is generated: run its script.",
        ),
        (
            "site/new/page.html".into(),
            "site/new/page.html is generated: run its script.",
        ),
        (
            format!("{d}/notes/index.md"),
            "notes/index.md is generated: run its script.",
        ),
        // Case-insensitive, reported in lower case.
        (
            format!("{d}/Notes/INDEX.md"),
            "notes/index.md is generated: run its script.",
        ),
        (
            format!("{d}/data/all.yaml"),
            "data/all.yaml is generated: run its script.",
        ),
        // `$` also matches before a final newline, as in Python.
        (
            format!("{d}/data/all.yaml\n"),
            "data/all.yaml\n is generated: run its script.",
        ),
        // The ledger rule comes first and has no {path}.
        (
            format!("{d}/state/.ledger/abc"),
            "state/.ledger/ is written by the tools only.",
        ),
        (
            format!("{d}/state/.ledger"),
            "state/.ledger/ is written by the tools only.",
        ),
        // Through `..` and a path that doesn't exist yet.
        (
            format!("{d}/src/../site/z/y.css"),
            "site/z/y.css is generated: run its script.",
        ),
    ] {
        let o = edit(&d, &path);
        assert_eq!(
            (o.code, o.stdout.as_str(), o.stderr.as_str()),
            (0, deny(why).as_str(), ""),
            "{path:?}"
        );
    }
    assert_eq!(log(&d), "", "no crash");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn symlinks_resolve_to_where_the_write_lands() {
    let d = world("links");
    let out = fresh_dir("pre-edit-outside");
    std::os::unix::fs::symlink(format!("{d}/site"), format!("{d}/src/site-link")).unwrap();
    std::os::unix::fs::symlink(format!("{d}/site"), format!("{out}/into-site")).unwrap();
    std::os::unix::fs::symlink(&out, format!("{d}/site-out")).unwrap();
    for (path, want) in [
        (
            format!("{d}/src/site-link/a.html"),
            deny("site/a.html is generated: run its script."),
        ),
        (
            format!("{out}/into-site/b.html"),
            deny("site/b.html is generated: run its script."),
        ),
        // A repo path that leads outside the repo passes.
        (format!("{d}/site-out/c.html"), String::new()),
    ] {
        let o = edit(&d, &path);
        assert_eq!((o.code, o.stdout), (0, want), "{path}");
    }
    let _ = fs::remove_dir_all(&d);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn passes_other_files_and_inputs_without_a_target() {
    let d = world("pass");
    for path in [
        format!("{d}/src/main.rs"),
        format!("{d}/notes/deep/x.md"),
        format!("{d}/notes/index.md.bak"),
        format!("{d}/sites/a.html"),
        "/tmp/site/a.html".into(),
        "../site/a.html".into(),
    ] {
        let o = edit(&d, &path);
        assert_eq!(
            (o.code, o.stdout.as_str(), o.stderr.as_str()),
            (0, "", ""),
            "{path}"
        );
    }
    for input in [
        json!({"tool_name": "Write", "tool_input": {}}),
        json!({"tool_name": "Write", "tool_input": {"file_path": ""}}),
        json!({"tool_name": "Write", "tool_input": null}),
        json!({"tool_name": "Write"}),
    ] {
        let o = hook(&d, &input.to_string());
        assert_eq!((o.code, o.stdout.as_str()), (0, ""), "{input}");
    }
    // notebook_path when file_path is empty.
    let o = hook(
        &d,
        &json!({"tool_name": "NotebookEdit", "tool_input": {"file_path": "", "notebook_path": format!("{d}/site/n.ipynb")}}).to_string(),
    );
    assert_eq!(o.stdout, deny("site/n.ipynb is generated: run its script."));
    assert_eq!(log(&d), "", "no crash");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn crashes_allow_and_log_one_line() {
    let d = world("crash");
    for (input, logged) in [
        ("[]".to_string(), "AttributeError"),
        ("{".to_string(), ""),
        (
            json!({"tool_input": {"file_path": 5}}).to_string(),
            "TypeError",
        ),
        (
            json!({"tool_input": ["site/a.html"]}).to_string(),
            "AttributeError",
        ),
    ] {
        let before = log(&d).lines().count();
        let o = hook(&d, &input);
        assert_eq!(
            (o.code, o.stdout.as_str(), o.stderr.as_str()),
            (0, "", ""),
            "{input}"
        );
        let text = log(&d);
        assert_eq!(text.lines().count(), before + 1, "{input}: one line");
        assert!(
            text.lines()
                .last()
                .unwrap()
                .contains(&format!(" repo-pre-edit {logged}")),
            "{text}"
        );
    }
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_missing_or_bad_config_allows_with_a_warning() {
    let d = world("config");
    let cfg = format!("{d}/.claude/repo-guard.json");
    let warned = |d: &str| {
        let o = edit(d, &format!("{d}/site/a.html"));
        assert_eq!(o.code, 0);
        let v: serde_json::Value = serde_json::from_str(o.stdout.trim()).unwrap();
        v["systemMessage"].as_str().unwrap().to_string()
    };
    for (text, why) in [
        (
            r#"{"version": 1, "error_log": "out/e.log"}"#,
            "no pre_edit section",
        ),
        (
            r#"{"version": 1, "error_log": "out/e.log", "pre_edit": {"rules": []}}"#,
            "pre_edit.rules is not a non-empty list",
        ),
        (
            r#"{"version": 1, "error_log": "out/e.log", "pre_edit": {"rules": [{"patterns": ["(?<=a)b"], "reason": "x"}]}}"#,
            "pre_edit.rules[0].pattern",
        ),
        (
            r#"{"version": 2, "error_log": "out/e.log"}"#,
            "version is not 1",
        ),
    ] {
        fs::write(&cfg, text).unwrap();
        let m = warned(&d);
        assert!(
            m.starts_with("claude-guard repo pre-edit: no usable config ("),
            "{m}"
        );
        assert!(m.contains(why), "{why}: {m}");
    }
    fs::remove_file(&cfg).unwrap();
    assert!(warned(&d).contains("repo-guard.json"));
    let o = run_in(
        &[BIN, "repo", "pre-edit"],
        "{}",
        &[("CLAUDE_PROJECT_DIR", "")],
        Some(&d),
    );
    assert!(o.stdout.contains("CLAUDE_PROJECT_DIR is not set"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn project_dir_flag_gives_the_same_verdict_as_the_environment() {
    let d = world("project-dir");
    for f in ["site/a.html", "src/main.rs"] {
        let input =
            json!({"tool_name": "Edit", "tool_input": {"file_path": format!("{d}/{f}")}, "cwd": d})
                .to_string();
        let flag = run_in(
            &[BIN, "repo", "pre-edit", "--project-dir", &d],
            &input,
            &[("CLAUDE_PROJECT_DIR", "")],
            Some(&d),
        );
        assert_eq!(flag.stdout, hook(&d, &input).stdout, "{f}");
        assert!(
            !flag.stdout.contains("no usable config"),
            "{f}: {}",
            flag.stdout
        );
    }
    let _ = fs::remove_dir_all(&d);
}
