//! `CLAUDE_GUARD_OTEL_REPO=1`: the `session-name` hook's repo event and its detached sender, end to end against a
//! one-shot HTTP listener on 127.0.0.1 (port 0). Each run gets a cleared environment, so the OpenTelemetry settings
//! of whoever runs the tests never leak in; header values are built at run time.

mod common;
use common::*;
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct Request {
    path: String,
    headers: Vec<(String, String)>,
    body: Value,
}

impl Request {
    fn header(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

fn listener() -> (TcpListener, u16) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    (l, port)
}

/// A port nothing listens on: bound, then let go.
fn closed_port() -> u16 {
    listener().1
}

/// The next request within `wait`, answered with 200; None if none came.
fn next_request(l: &TcpListener, wait: Duration) -> Option<Request> {
    let start = Instant::now();
    let stream = loop {
        match l.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if start.elapsed() > wait {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("accept: {e}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut r = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    r.read_line(&mut line).unwrap();
    let path = line.split(' ').nth(1).unwrap_or("").to_string();
    assert!(line.starts_with("POST "), "{line:?}");
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        r.read_line(&mut h).unwrap();
        let h = h.trim_end_matches(['\r', '\n']);
        if h.is_empty() {
            break;
        }
        let (k, v) = h.split_once(':').unwrap();
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    let len: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.parse().unwrap())
        .unwrap();
    let mut body = vec![0; len];
    r.read_exact(&mut body).unwrap();
    let mut w = stream;
    let _ = w.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    Some(Request {
        path,
        headers,
        body: serde_json::from_slice(&body).unwrap(),
    })
}

/// `cmd` with only `env` (plus a minimal PATH, HOME and TMPDIR) in its environment.
fn command(args: &[&str], env: &[(&str, &str)]) -> Command {
    let mut c = Command::new(BIN);
    c.args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home())
        .env("TMPDIR", tmp())
        // Never this Mac's real managed settings (debug builds only read this).
        .env(
            "CLAUDE_GUARD_TEST_MANAGED_DIR",
            "/nonexistent/claude-guard-test-managed",
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        c.env(k, v);
    }
    c
}

fn run_hook(input: &str, env: &[(&str, &str)]) -> (Out, Duration) {
    let t = Instant::now();
    let mut child = command(&["session-name"], env).spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    // Waits for stdout and stderr to close too, as Claude Code does: a sender holding them would show here.
    let o = child.wait_with_output().unwrap();
    (
        Out {
            code: o.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&o.stdout).into(),
            stderr: String::from_utf8_lossy(&o.stderr).into(),
        },
        t.elapsed(),
    )
}

fn start_sender(payload: &str, env: &[(&str, &str)]) -> Child {
    let mut child = command(&["otel-repo-send"], env).spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(payload.as_bytes());
    child
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos()
}

/// A value nobody could mistake for a credential, different on every run.
fn runtime_value(tag: &str) -> String {
    format!("{tag}-{}-{}", std::process::id(), now_nanos() % 1_000_000)
}

fn attrs(list: &Value) -> Vec<(String, String)> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["key"].as_str().unwrap().to_string(),
                a["value"]["stringValue"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn write_exe(path: &str, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A folder with a fake repository (`.git/config` only) and a session registry; returns (root, cwd inside the repo).
fn fake_repo(tag: &str, origin: &str) -> (String, String) {
    let d = fresh_dir(&format!("otel-{tag}"));
    std::fs::create_dir_all(format!("{d}/repo/.git")).unwrap();
    std::fs::create_dir_all(format!("{d}/repo/src/deep")).unwrap();
    std::fs::create_dir_all(format!("{d}/cfg/sessions")).unwrap();
    std::fs::write(
        format!("{d}/repo/.git/config"),
        format!("[core]\n\tbare = false\n[remote \"origin\"]\n\turl = {origin}\n"),
    )
    .unwrap();
    std::fs::write(
        format!("{d}/tr.jsonl"),
        "{\"type\":\"user\"}\n{\"type\":\"ai-title\",\"aiTitle\":\"Repo tag telemetry\"}\n",
    )
    .unwrap();
    let cwd = format!("{d}/repo/src/deep");
    (d, cwd)
}

/// Claude Code's own log export, which the repo event follows.
const TELEMETRY: [(&str, &str); 2] = [
    ("CLAUDE_CODE_ENABLE_TELEMETRY", "1"),
    ("OTEL_LOGS_EXPORTER", "otlp"),
];

fn hook_input(event: &str, session: &str, cwd: &str, transcript: &str) -> String {
    serde_json::json!({
        "hook_event_name": event,
        "session_id": session,
        "cwd": cwd,
        "transcript_path": transcript,
        "prompt": "never sent anywhere",
    })
    .to_string()
}

#[test]
fn hook_output_is_unchanged_and_the_hook_does_not_wait() {
    let (d, cwd) = fake_repo("stdout", "git@github.com:Example-Org/Widget.git");
    let cfg = format!("{d}/cfg");
    let endpoint = format!("http://127.0.0.1:{}", closed_port());
    // A helper that outlives the hook: if the sender held the hook's pipes, the run would take 3 s or more.
    let helper = format!("{d}/slow-helper.sh");
    write_exe(&helper, "#!/bin/sh\nsleep 4\n");
    let mut base = vec![
        ("HOME", d.as_str()),
        ("CLAUDE_CONFIG_DIR", cfg.as_str()),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str()),
        ("CLAUDE_GUARD_OTEL_HEADERS_HELPER", helper.as_str()),
    ];
    base.extend(TELEMETRY);
    let mut on = base.clone();
    on.push(("CLAUDE_GUARD_OTEL_REPO", "1"));
    let mut named = 0;
    for event in ["SessionStart", "UserPromptSubmit"] {
        for transcript in [format!("{d}/tr.jsonl"), format!("{d}/missing.jsonl")] {
            let input = hook_input(event, "sess-stdout", &cwd, &transcript);
            let (off_out, _) = run_hook(&input, &base);
            let (on_out, took) = run_hook(&input, &on);
            assert_eq!(on_out, off_out, "{event} {transcript}");
            assert_eq!(on_out.code, 0);
            assert!(on_out.stderr.is_empty());
            assert!(took < Duration::from_millis(2500), "hook took {took:?}");
            if !on_out.stdout.is_empty() {
                named += 1;
                assert!(
                    on_out
                        .stdout
                        .contains("\"sessionTitle\":\"repo-tag-telemetry\"")
                );
            }
        }
    }
    assert_eq!(
        named, 2,
        "the title case should print a name for both events"
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn hook_sends_on_start_and_on_a_repository_change_only_when_enabled() {
    let (d, cwd) = fake_repo("e2e", "git@github.com:Example-Org/Widget.git");
    let (l, port) = listener();
    let endpoint = format!("http://127.0.0.1:{port}");
    let marker = format!("{d}/helper-ran");
    let helper = format!("{d}/helper.sh");
    write_exe(
        &helper,
        &format!("#!/bin/sh\n: > '{marker}'\necho '{{}}'\n"),
    );
    let cfg = format!("{d}/cfg");
    let mut env = vec![
        ("HOME", d.as_str()),
        ("CLAUDE_CONFIG_DIR", cfg.as_str()),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str()),
        ("CLAUDE_GUARD_OTEL_HEADERS_HELPER", helper.as_str()),
        ("CLAUDE_GUARD_OTEL_REPO_OWNERS", "example-org,acme"),
    ];
    env.extend(TELEMETRY);
    let transcript = format!("{d}/tr.jsonl");

    // Unset, or set to anything but 1, or Claude Code's own log export off: nothing is started, sent or written.
    let off: [(&str, &str); 7] = [
        ("X", ""),
        ("CLAUDE_GUARD_OTEL_REPO", "0"),
        ("CLAUDE_GUARD_OTEL_REPO", "true"),
        ("CLAUDE_CODE_ENABLE_TELEMETRY", "0"),
        ("OTEL_LOGS_EXPORTER", "none"),
        ("OTEL_SDK_DISABLED", "true"),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel.example.com"),
    ];
    for (i, (k, v)) in off.into_iter().enumerate() {
        let mut e: Vec<(&str, &str)> = env.iter().copied().filter(|(key, _)| *key != k).collect();
        if !k.starts_with("CLAUDE_GUARD_OTEL_REPO") && k != "X" {
            e.push(("CLAUDE_GUARD_OTEL_REPO", "1"));
        }
        e.push((k, v));
        let session = format!("s-off-{i}");
        let (o, _) = run_hook(&hook_input("SessionStart", &session, &cwd, &transcript), &e);
        assert_eq!(o.code, 0);
        assert!(
            next_request(&l, Duration::from_secs(3)).is_none(),
            "{k}={v}"
        );
        assert!(!std::path::Path::new(&marker).exists(), "{k}={v}");
    }
    // On: SessionStart sends; a prompt sends only when the repository changed since the last event of the session.
    let mut on = env.clone();
    on.push(("CLAUDE_GUARD_OTEL_REPO", "1"));
    let config = format!("{d}/repo/.git/config");
    for (event, origin, sent) in [
        ("SessionStart", None, Some("example-org/widget")),
        ("UserPromptSubmit", None, None),
        (
            "UserPromptSubmit",
            Some("git@github.com:Acme/Gadget.git"),
            Some("acme/gadget"),
        ),
        ("UserPromptSubmit", None, None),
        ("SessionStart", None, Some("acme/gadget")),
    ] {
        if let Some(url) = origin {
            std::fs::write(&config, format!("[remote \"origin\"]\n\turl = {url}\n")).unwrap();
        }
        let before = now_nanos();
        let (o, _) = run_hook(&hook_input(event, "s-on", &cwd, &transcript), &on);
        let after = now_nanos();
        assert_eq!(o.code, 0);
        let Some(repo) = sent else {
            assert!(
                next_request(&l, Duration::from_secs(3)).is_none(),
                "{event} {origin:?}"
            );
            continue;
        };
        let req = next_request(&l, Duration::from_secs(30)).expect("an event");
        // The sender records the label once curl is done; wait for it so the next run sees it.
        let state = format!("{d}/.local/state/claude-guard/otel-repo/s-on");
        let t = Instant::now();
        while std::fs::read_to_string(&state).ok().as_deref() != Some(repo) {
            assert!(t.elapsed() < Duration::from_secs(15), "no record of {repo}");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(req.path, "/v1/logs");
        assert_eq!(req.header("content-type"), vec!["application/json"]);
        let rec = &req.body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        assert_eq!(
            attrs(&rec["attributes"]),
            vec![
                ("event.name".to_string(), "repo_context".to_string()),
                ("session.id".to_string(), "s-on".to_string()),
                ("vcs.repository.name".to_string(), repo.to_string()),
                ("claude_guard.trigger".to_string(), event.to_string()),
            ]
        );
        // The time is the hook's, taken before the sender ran the helper.
        let time: u128 = rec["timeUnixNano"].as_str().unwrap().parse().unwrap();
        let observed: u128 = rec["observedTimeUnixNano"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(before <= time && time <= after, "{before} {time} {after}");
        assert!(observed >= time);
        assert!(std::path::Path::new(&marker).exists());
    }
    // An event other than the two it is registered for sends nothing.
    let (o, _) = run_hook(&hook_input("Stop", "s-on", &cwd, &transcript), &on);
    assert_eq!(o.code, 0);
    assert!(next_request(&l, Duration::from_secs(3)).is_none());
    let _ = std::fs::remove_dir_all(&d);
}

/// Claude Code leaves `OTEL_*` out of a hook's environment: the endpoint and log-export settings then come from its
/// user settings file, and the managed settings win over it. Only debug builds can point the managed settings at a
/// test folder, so a release build (CI) checks the user file alone, and skips on a Mac with a real managed policy
/// rather than send a test event to it. The merge order itself is covered by the unit test.
#[test]
fn hook_reads_otel_settings_from_claude_codes_settings_files() {
    let managed_testable = cfg!(debug_assertions);
    if !managed_testable && std::path::Path::new("/Library/Application Support/ClaudeCode").exists()
    {
        eprintln!("skipped: release build on a Mac with a managed Claude Code policy");
        return;
    }
    let (d, cwd) = fake_repo("settings", "git@github.com:Example-Org/Widget.git");
    let (l, port) = listener();
    let (decoy, decoy_port) = listener();
    let cfg = format!("{d}/cfg");
    let managed = format!("{d}/managed");
    std::fs::create_dir_all(format!("{managed}/managed-settings.d")).unwrap();
    // With a testable managed folder the user file names the decoy and the managed file the real listener.
    let user_port = if managed_testable { decoy_port } else { port };
    std::fs::write(
        format!("{cfg}/settings.json"),
        serde_json::json!({"env": {
            "OTEL_LOGS_EXPORTER": "otlp",
            "OTEL_EXPORTER_OTLP_ENDPOINT": format!("http://127.0.0.1:{user_port}"),
            "OTEL_RESOURCE_ATTRIBUTES": "team.id=user",
        }})
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        format!("{managed}/managed-settings.d/20-policy.json"),
        serde_json::json!({"env": {
            "OTEL_EXPORTER_OTLP_ENDPOINT": format!("http://127.0.0.1:{port}"),
        }})
        .to_string(),
    )
    .unwrap();
    let env = [
        ("HOME", d.as_str()),
        ("CLAUDE_CONFIG_DIR", cfg.as_str()),
        ("CLAUDE_GUARD_TEST_MANAGED_DIR", managed.as_str()),
        ("CLAUDE_CODE_ENABLE_TELEMETRY", "1"),
        ("CLAUDE_GUARD_OTEL_REPO", "1"),
        ("CLAUDE_GUARD_OTEL_REPO_OWNERS", "example-org"),
    ];
    let (o, _) = run_hook(
        &hook_input("SessionStart", "s-files", &cwd, "/nonexistent"),
        &env,
    );
    assert_eq!(o.code, 0);
    let req = next_request(&l, Duration::from_secs(30)).expect("an event from the settings files");
    assert_eq!(req.path, "/v1/logs");
    let rl = &req.body["resourceLogs"][0];
    assert!(
        attrs(&rl["resource"]["attributes"]).contains(&("team.id".to_string(), "user".to_string()))
    );
    if managed_testable {
        assert!(
            next_request(&decoy, Duration::from_millis(500)).is_none(),
            "the managed endpoint wins"
        );
    }
    // Without the log exporter in any of them, nothing is sent.
    std::fs::write(format!("{cfg}/settings.json"), "{}").unwrap();
    let (o, _) = run_hook(
        &hook_input("SessionStart", "s-files2", &cwd, "/nonexistent"),
        &env,
    );
    assert_eq!(o.code, 0);
    assert!(next_request(&l, Duration::from_secs(3)).is_none());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn hook_reports_other_and_none() {
    let (d, cwd) = fake_repo("labels", "git@github.com:someone/dotfiles.git");
    let (l, port) = listener();
    let endpoint = format!("http://127.0.0.1:{port}");
    let cfg = format!("{d}/cfg");
    let outside = format!("{d}/cfg");
    let mut env = vec![
        ("HOME", d.as_str()),
        ("CLAUDE_CONFIG_DIR", cfg.as_str()),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str()),
        ("CLAUDE_GUARD_OTEL_REPO", "1"),
        ("CLAUDE_GUARD_OTEL_REPO_OWNERS", "Example-Org, someone-else"),
    ];
    env.extend(TELEMETRY);
    let repo_of = |cwd: &str, env: &[(&str, &str)]| {
        let (o, _) = run_hook(
            &hook_input("SessionStart", "s-labels", cwd, "/nonexistent"),
            env,
        );
        assert_eq!(o.code, 0);
        let req = next_request(&l, Duration::from_secs(30)).expect("an event");
        let rec = &req.body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
        attrs(&rec["attributes"])
            .into_iter()
            .find(|(k, _)| k == "vcs.repository.name")
            .unwrap()
            .1
    };
    assert_eq!(repo_of(&cwd, &env), "other");
    // $TMPDIR is outside any repository on a normal machine; skip the check where it isn't.
    let in_repo = std::path::Path::new(&outside)
        .ancestors()
        .any(|a| a.join(".git").exists());
    if !in_repo {
        assert_eq!(repo_of(&outside, &env), "none");
    }
    // No allowlist names nobody; `*` names everyone.
    let mut unset = env.clone();
    unset.retain(|(k, _)| *k != "CLAUDE_GUARD_OTEL_REPO_OWNERS");
    assert_eq!(repo_of(&cwd, &unset), "other");
    unset.push(("CLAUDE_GUARD_OTEL_REPO_OWNERS", "*"));
    assert_eq!(repo_of(&cwd, &unset), "someone/dotfiles");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn sender_posts_otlp_json_with_helper_and_env_headers() {
    let d = fresh_dir("otel-sender");
    let (l, port) = listener();
    let endpoint = format!("http://127.0.0.1:{port}/");
    let secret = runtime_value("helper");
    // `~` expansion: the helper sits in HOME and is named through `~/`.
    write_exe(
        &format!("{d}/helper.sh"),
        &format!(
            "#!/bin/sh\nprintf '%s' '{{\"x-test-auth\":\"{secret}\",\"content-type\":\"text/plain\",\"bad name\":\"x\",\"x-num\":1}}'\n"
        ),
    );
    let env = [
        ("HOME", d.as_str()),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", endpoint.as_str()),
        ("OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
        (
            "OTEL_EXPORTER_OTLP_HEADERS",
            "x-team=core%20infra,x-over=generic,x-test-auth=from-env",
        ),
        ("OTEL_EXPORTER_OTLP_LOGS_HEADERS", "x-over=logs"),
        (
            "OTEL_RESOURCE_ATTRIBUTES",
            "deployment.environment=test,team.name=a%2Cb,service.name=ignored",
        ),
        ("CLAUDE_GUARD_OTEL_HEADERS_HELPER", "~/helper.sh"),
    ];
    let payload = r#"{"session_id":"s-send","repo":"example-org/widget","trigger":"SessionStart","time_unix_nano":"1700000000000000000"}"#;
    let child = start_sender(payload, &env);
    let req = next_request(&l, Duration::from_secs(30)).expect("a request");
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty() && out.stderr.is_empty());

    assert_eq!(req.path, "/v1/logs");
    assert_eq!(req.header("content-type"), vec!["application/json"]);
    assert_eq!(req.header("x-test-auth"), vec![secret.as_str()]);
    assert_eq!(req.header("x-team"), vec!["core infra"]);
    assert_eq!(req.header("x-over"), vec!["logs"]);
    assert!(req.header("bad name").is_empty() && req.header("x-num").is_empty());
    assert!(req.header("expect").is_empty());

    let rl = &req.body["resourceLogs"];
    assert_eq!(rl.as_array().unwrap().len(), 1);
    assert_eq!(
        attrs(&rl[0]["resource"]["attributes"]),
        vec![
            ("service.name".to_string(), "claude-code".to_string()),
            ("deployment.environment".to_string(), "test".to_string()),
            ("team.name".to_string(), "a,b".to_string()),
        ]
    );
    let sl = &rl[0]["scopeLogs"];
    assert_eq!(sl.as_array().unwrap().len(), 1);
    assert_eq!(sl[0]["scope"]["name"], "claude-guard");
    assert!(
        sl[0]["scope"]["version"]
            .as_str()
            .is_some_and(|v| !v.is_empty())
    );
    let recs = sl[0]["logRecords"].as_array().unwrap();
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0]["timeUnixNano"], "1700000000000000000");
    assert!(recs[0]["observedTimeUnixNano"].as_str().unwrap().len() >= 19);
    assert_eq!(recs[0]["severityNumber"], 9);
    assert_eq!(recs[0]["body"]["stringValue"], "");
    assert_eq!(
        attrs(&recs[0]["attributes"]),
        vec![
            ("event.name".to_string(), "repo_context".to_string()),
            ("session.id".to_string(), "s-send".to_string()),
            (
                "vcs.repository.name".to_string(),
                "example-org/widget".to_string()
            ),
            (
                "claude_guard.trigger".to_string(),
                "SessionStart".to_string()
            ),
        ]
    );
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn sender_uses_the_logs_endpoint_and_skips_the_send_when_the_helper_fails() {
    let d = fresh_dir("otel-sender-logs");
    let (l, port) = listener();
    let logs = format!("http://127.0.0.1:{port}/custom/logs");
    let generic = format!("http://127.0.0.1:{}", closed_port());
    let helper = format!("{d}/helper.sh");
    write_exe(&helper, "#!/bin/sh\necho 'not json'\nexit 3\n");
    // HOME is the test folder: a successful send writes the sender's record under it.
    let env = [
        ("HOME", d.as_str()),
        ("OTEL_EXPORTER_OTLP_ENDPOINT", generic.as_str()),
        ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", logs.as_str()),
    ];
    let payload =
        r#"{"session_id":"s","repo":"none","trigger":"UserPromptSubmit","time_unix_nano":"1"}"#;
    let mut child = start_sender(payload, &env);
    let req = next_request(&l, Duration::from_secs(30)).expect("a request");
    assert_eq!(child.wait().unwrap().code(), Some(0));
    assert_eq!(req.path, "/custom/logs");
    let rec = &req.body["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0];
    assert_eq!(rec["timeUnixNano"], "1");
    let record = format!("{d}/.local/state/claude-guard/otel-repo/s");
    let t = Instant::now();
    while std::fs::read_to_string(&record).ok().as_deref() != Some("none") {
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "no record under the test HOME"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    // A failing helper (no auth, so no request), nothing listening, a gRPC protocol, bad payloads: quiet, exit 0.
    for (payload, extra) in [
        (
            payload,
            ("CLAUDE_GUARD_OTEL_HEADERS_HELPER", helper.as_str()),
        ),
        (
            payload,
            ("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", generic.as_str()),
        ),
        (payload, ("OTEL_EXPORTER_OTLP_PROTOCOL", "grpc")),
        ("{", ("X", "")),
        ("", ("X", "")),
    ] {
        let mut e = env.to_vec();
        e.push(extra);
        let out = start_sender(payload, &e).wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stdout.is_empty() && out.stderr.is_empty());
    }
    assert!(next_request(&l, Duration::from_millis(500)).is_none());
    let _ = std::fs::remove_dir_all(&d);
}
