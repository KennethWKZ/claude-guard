//! Table tests for `claude-guard permit`: a fixture map and repositories in a temp folder, one row per command with
//! the expected outcome (`allow` or `prompt`), plus the map's validation, the local file's add-only merge, the hook's
//! input and output, and the own corpus (no reviewed block or ask row may be approved).

mod common;

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use common::BIN;

const ALLOW_LINE: &str = r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}"#;

const MAP: &str = r#"schema = 1
enabled = true

# Specific before general: the first match wins.
[[stacks]]
repo = "example-org/infra"
path = "stacks/staging/{shared,accounts}/**"
env = "shared"

[[stacks]]
repo = "example-org/infra"
path = "**/*-role/**"
env = "shared"

[[stacks]]
repo = "example-org/infra"
path = "stacks/staging/**"
env = "nonprod"

[[stacks]]
repo = "example-org/infra"
path = "stacks/live/**"
env = "prod"

[[stacks]]
repo = "example-org/infra"
path = "stacks/mixed/a/**"
env = "nonprod"

[[stacks]]
repo = "example-org/infra"
path = "stacks/mixed/b/**"
env = "prod"

[[stacks]]
repo = "*"
path = "infrastructure/**/staging/**"
env = "nonprod"

[[scripts]]
path = "infrastructure/scripts/tf.sh"
arg = 1
nonprod = ["*/staging", "staging/*"]

[[scripts]]
repo = "example-org/infra"
path = "auth/scripts/tf.sh"
arg = 1
nonprod = ["staging"]

[[scripts]]
repo = "example-org/infra"
path = "tools/ship.sh"
arg = 1
nonprod = ["staging"]

[[scripts]]
repo = "example-org/infra"
path = "tools/ship.py"
arg = 1
nonprod = ["staging"]

[serverless]
nonprod_stages = ["stg"]
"#;

const PACKAGE: &str = r#"{
  "name": "service",
  "scripts": {
    "deploy:staging": "sls deploy --stage stg",
    "deploy:live": "sls deploy --stage prod",
    "deploy": "sls deploy -s stg",
    "chain2": "pnpm run deploy:staging",
    "chain3": "pnpm run chain2",
    "chain4": "pnpm run chain3",
    "deploy:pre": "./pre_deploy.sh && sls deploy -s stg",
    "deploy:cd": "cd services/api && sls deploy -s stg",
    "deploy:other-stage": "sls deploy -s stg && sls deploy -s qa",
    "deploy:remove": "sls remove -s stg",
    "build": "tsc",
    "deploy:built": "pnpm run build && sls deploy -s stg",
    "deploy:var": "sls deploy -s $STAGE",
    "deploy:hooked": "sls deploy -s stg",
    "predeploy:hooked": "echo before",
    "deploy:npx": "npx sls deploy function -f api --stage=stg",
    "deploy:go": "sls deploy -s stg --prod-go",
    "lint": "eslint ."
  }
}
"#;

struct Fixture {
    root: String,
    map: String,
    crash: String,
}

impl Fixture {
    fn infra(&self) -> String {
        format!("{}/infra", self.root)
    }
    fn svc(&self) -> String {
        format!("{}/svc", self.root)
    }
}

fn git(dir: &str, args: &[&str]) {
    let ok = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?} in {dir}");
}

fn repo(dir: &str, origin: Option<&str>) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-q"]);
    if let Some(o) = origin {
        git(dir, &["remote", "add", "origin", o]);
    }
}

fn mkdirs(base: &str, dirs: &[&str]) {
    for d in dirs {
        std::fs::create_dir_all(format!("{base}/{d}")).unwrap();
    }
}

fn script(path: &str) {
    std::fs::create_dir_all(Path::new(path).parent().unwrap()).unwrap();
    std::fs::write(path, "#!/bin/sh\necho \"$@\"\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let root = common::fresh_dir("permit");
        let root = std::fs::canonicalize(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let map = format!("{root}/environments.toml");
        std::fs::write(&map, MAP).unwrap();
        let infra = format!("{root}/infra");
        repo(&infra, Some("git@github.com:example-org/infra.git"));
        mkdirs(
            &infra,
            &[
                "stacks/staging/api",
                "stacks/staging/svc/app",
                "stacks/staging/svc/edge-role",
                "stacks/staging/shared/net",
                "stacks/staging/web-role",
                "stacks/live/api",
                "stacks/production/api",
                "stacks/mixed/a/one",
                "stacks/mixed/a/two",
                "stacks/mixed/b/one",
                "stacks/unmapped",
                "stacks/ws",
                "infrastructure/svc/staging/x",
            ],
        );
        for stack in [
            "stacks/staging/svc/app",
            "stacks/staging/svc/edge-role",
            "stacks/mixed/a/one",
        ] {
            std::fs::write(format!("{infra}/{stack}/stack.tm.hcl"), "stack {}\n").unwrap();
        }
        std::os::unix::fs::symlink("../live/api", format!("{infra}/stacks/staging/link")).unwrap();
        std::fs::create_dir_all(format!("{infra}/stacks/ws/.terraform")).unwrap();
        std::fs::write(format!("{infra}/stacks/ws/.terraform/environment"), "other").unwrap();
        script(&format!("{infra}/infrastructure/scripts/tf.sh"));
        script(&format!("{infra}/auth/scripts/tf.sh"));
        script(&format!("{infra}/tools/other.sh"));
        for name in ["ship", "unlisted"] {
            script(&format!("{infra}/tools/{name}.sh"));
            let deploys = "#!/bin/sh\ncd \"stacks/$1\" && tofu apply plan.tfplan\n";
            std::fs::write(format!("{infra}/tools/{name}.sh"), deploys).unwrap();
        }
        script(&format!("{infra}/tools/ship.py"));
        let python = "#!/usr/bin/env python3\nimport os\nos.system('tofu apply plan.tfplan')\n";
        std::fs::write(format!("{infra}/tools/ship.py"), python).unwrap();
        for (name, text) in [
            (
                "both-staging",
                "tools/ship.sh staging plan\ntools/ship.sh staging apply\n",
            ),
            (
                "both",
                "for e in staging live; do tools/ship.sh $e apply; done\n",
            ),
            ("passes-on", "tools/ship.sh \"$1\" apply\n"),
        ] {
            script(&format!("{infra}/tools/{name}.sh"));
            std::fs::write(format!("{infra}/tools/{name}.sh"), text).unwrap();
        }
        let svc = format!("{root}/svc");
        repo(&svc, Some("https://github.com/example-org/service.git"));
        std::fs::write(format!("{svc}/package.json"), PACKAGE).unwrap();
        mkdirs(&svc, &["services/api"]);
        script(&format!("{svc}/pre_deploy.sh"));
        // Same layout, other origins: one the map doesn't name, one with no origin at all.
        for (name, origin) in [
            ("other", Some("git@github.com:example-org/other.git")),
            ("noorigin", None),
        ] {
            let d = format!("{root}/{name}");
            repo(&d, origin);
            mkdirs(&d, &["stacks/staging/api"]);
        }
        mkdirs(&root, &["norepo/stacks/staging/api"]);
        Fixture {
            crash: format!("{root}/crash.log"),
            map,
            root,
        }
    })
}

/// Every run gets its own HOME, so a default log or state path never lands in the real home folder.
fn fake_home() -> &'static str {
    static H: OnceLock<String> = OnceLock::new();
    H.get_or_init(|| common::fresh_dir("permit-home"))
}

#[test]
fn dry_run_never_writes_the_log() {
    let home = fake_home();
    let log = format!("{home}/.local/state/claude-guard/permit.log");
    let bad = format!("{home}/bad-map.toml");
    std::fs::write(
        &bad,
        "schema = 1\n[[stacks]]\nrepo = \"x/y\"\npath = \"[\"\nenv = \"nonprod\"\n",
    )
    .unwrap();
    let (verdict, _) = dry_with(&bad, "tofu plan", "/", &[]);
    assert_eq!(verdict, "prompt");
    let (verdict, _) = dry("tofu plan", "/");
    assert_eq!(verdict, "prompt");
    assert!(
        !std::path::Path::new(&log).exists(),
        "a dry run wrote {log}"
    );
}

fn clean_env(c: &mut Command) {
    c.env("HOME", fake_home());
    c.env_remove("CLAUDE_GUARD_PERMIT");
    for (k, _) in std::env::vars() {
        if k.starts_with("TF_") {
            c.env_remove(k);
        }
    }
}

/// `permit --dry-run`: ("allow" | "prompt", the rest of the line).
fn dry_with(map: &str, cmd: &str, cwd: &str, env: &[(&str, &str)]) -> (String, String) {
    let f = fixture();
    let mut c = Command::new(BIN);
    c.args([
        "permit",
        "--dry-run",
        "--command",
        cmd,
        "--cwd",
        cwd,
        "--map",
        map,
        "--crash-log",
        &f.crash,
    ]);
    clean_env(&mut c);
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    assert_eq!(o.status.code(), Some(0), "{cmd}");
    let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
    let (verdict, rest) = out.split_once(": ").unwrap_or((&out, ""));
    (verdict.to_string(), rest.to_string())
}

fn dry(cmd: &str, cwd: &str) -> (String, String) {
    dry_with(&fixture().map, cmd, cwd, &[])
}

fn check(rows: &[(&str, &str, &str)]) {
    let f = fixture();
    let mut fails = Vec::new();
    for (want, cwd, cmd) in rows {
        let dir = match *cwd {
            "infra" => f.infra(),
            "svc" => f.svc(),
            other => format!("{}/{other}", f.root),
        };
        let (got, why) = dry(cmd, &dir);
        if got != *want {
            fails.push(format!("{cmd:?} in {cwd}: want {want}, got {got}: {why}"));
        }
    }
    assert!(fails.is_empty(), "{}", fails.join("\n"));
}

#[test]
fn tofu_and_terraform() {
    check(&[
        // zsh runs whatever `=tofu` finds first.
        (
            "prompt",
            "infra",
            "=tofu -chdir=stacks/staging/api apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "cd stacks/staging/api && tofu apply =plan.tfplan",
        ),
        (
            "allow",
            "infra",
            "tofu -chdir=stacks/staging/api apply plan.tfplan",
        ),
        (
            "allow",
            "infra",
            "terraform -chdir=stacks/staging/api apply plan.tfplan",
        ),
        (
            "allow",
            "infra",
            "cd stacks/staging/api && tofu apply plan.tfplan",
        ),
        (
            "allow",
            "infra/stacks/staging/api",
            "tofu apply plan.tfplan",
        ),
        (
            "allow",
            "infra",
            "cd stacks/staging/api && tofu plan -out=plan.tfplan && tofu apply plan.tfplan",
        ),
        (
            "allow",
            "infra",
            "tofu -chdir=stacks/staging/api apply -input=false -no-color plan.tfplan 2>&1 | tail -20",
        ),
        (
            "allow",
            "infra",
            "rtk tofu -chdir=stacks/staging/api apply plan.tfplan",
        ),
        (
            "allow",
            "infra",
            "tofu -chdir=infrastructure/svc/staging/x apply plan.tfplan",
        ),
        // `x/**` matches the folder x itself.
        (
            "allow",
            "infra",
            "tofu -chdir=stacks/staging apply plan.tfplan",
        ),
        (
            "allow",
            "infra",
            "tofu -chdir=infrastructure/svc/staging apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=infrastructure/svc apply plan.tfplan",
        ),
        // Never a bare apply, never the always-ask verbs and options.
        ("prompt", "infra", "tofu -chdir=stacks/staging/api apply"),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply -auto-approve",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply -auto-approve plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply -destroy plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api plan -destroy -out=p.tfplan",
        ),
        ("prompt", "infra", "tofu -chdir=stacks/staging/api destroy"),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api state rm aws_s3_bucket.x",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api state mv a b",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api state pull",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api state show a",
        ),
        ("prompt", "infra", "tofu -chdir=stacks/staging/api output"),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api import a b",
        ),
        ("prompt", "infra", "tofu -chdir=stacks/staging/api taint a"),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api untaint a",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api force-unlock 1",
        ),
        ("prompt", "infra", "tofu -chdir=stacks/staging/api console"),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api workspace select x",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api workspace delete x",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply -var-file=staging.tfvars plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api plan -var=env=x",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply -target=a plan.tfplan",
        ),
        ("prompt", "infra", "tofu -chdir=stacks/staging/api init"),
        (
            "prompt",
            "infra",
            "TF_WORKSPACE=x tofu -chdir=stacks/staging/api apply plan.tfplan",
        ),
        ("prompt", "infra", "tofu -chdir=stacks/ws apply plan.tfplan"),
        // Prod, shared, unmapped, symlinks into prod.
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/live/api apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/production/api apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/shared/net apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/web-role apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/unmapped apply plan.tfplan",
        ),
        ("prompt", "infra", "tofu apply plan.tfplan"),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/link apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "cd stacks/staging/link && tofu apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/../live/api apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/missing apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/live/api apply prod.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply ../../live/api/plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "cd stacks/staging/api && tofu apply /tmp/plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply -lock=false plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply plan.tfplan other.tfplan",
        ),
        // Repositories the map doesn't name, or can't name.
        (
            "prompt",
            "other",
            "tofu -chdir=stacks/staging/api apply plan.tfplan",
        ),
        (
            "prompt",
            "noorigin",
            "tofu -chdir=stacks/staging/api apply plan.tfplan",
        ),
        (
            "prompt",
            "norepo",
            "tofu -chdir=stacks/staging/api apply plan.tfplan",
        ),
        // cd that might not take effect, compound commands with one segment out of scope.
        (
            "prompt",
            "infra",
            "cd stacks/staging/api; tofu apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "cd stacks/staging/api | tofu apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "cd stacks/staging/api || tofu apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply plan.tfplan && aws s3 rm s3://bucket/key",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply plan.tfplan && tofu -chdir=stacks/live/api apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply plan.tfplan > out.log",
        ),
        (
            "prompt",
            "infra",
            "tofu -chdir=stacks/staging/api apply plan.tfplan &",
        ),
        (
            "prompt",
            "infra",
            "echo yes | tofu -chdir=stacks/staging/api apply plan.tfplan",
        ),
    ]);
}

#[test]
fn terramate() {
    check(&[
        (
            "allow",
            "infra",
            "terramate run -C stacks/mixed/a -- tofu apply plan.tfplan",
        ),
        (
            "allow",
            "infra",
            "terramate run --chdir=stacks/mixed/a --no-recursive -- terraform plan -out=plan.tfplan",
        ),
        (
            "allow",
            "infra",
            "terramate -C stacks/mixed/a run tofu apply plan.tfplan",
        ),
        (
            "allow",
            "infra/stacks/mixed/a",
            "terramate run -- tofu apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "terramate run -C stacks -- tofu apply plan.tfplan",
        ),
        // A shared stack below a non-prod service folder keeps the whole run asking.
        (
            "prompt",
            "infra",
            "terramate run -C stacks/staging/svc -- tofu apply plan.tfplan",
        ),
        (
            "allow",
            "infra",
            "terramate run -C stacks/staging/svc/app -- tofu apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "terramate run -C stacks/mixed -- tofu apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "terramate run -C stacks/staging -- tofu apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "terramate run -C stacks/mixed/b -- tofu apply plan.tfplan",
        ),
        (
            "prompt",
            "infra",
            "terramate run -C stacks/mixed/a -- tofu apply",
        ),
        (
            "prompt",
            "infra",
            "terramate run -C stacks/mixed/a -- tofu apply -auto-approve",
        ),
        (
            "prompt",
            "infra",
            "terramate run -C stacks/mixed/a -- tofu destroy",
        ),
        (
            "prompt",
            "infra",
            "terramate run -C stacks/mixed/a -- sh -c true",
        ),
        (
            "prompt",
            "infra",
            "terramate run -C stacks/mixed/a --parallel 4 -- tofu apply plan.tfplan",
        ),
        ("prompt", "infra", "terramate fmt"),
    ]);
}

/// What the hook (not permit) answers in the infra repository with the map at `map`.
fn hook_answer(command: &str, map: &str, permit: &str) -> String {
    let f = fixture();
    let input = serde_json::json!({"session_id": "s", "cwd": f.infra(), "hook_event_name": "PreToolUse",
        "permission_mode": "bypassPermissions", "tool_name": "Bash", "tool_input": {"command": command}});
    let mut c = Command::new(BIN);
    c.args(["bash", "--no-log", "--map", map, "--crash-log", &f.crash]);
    clean_env(&mut c);
    c.env("CLAUDE_GUARD_PERMIT", permit)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
    let mut child = c.spawn().unwrap();
    let mut to = child.stdin.take().unwrap();
    to.write_all(input.to_string().as_bytes()).unwrap();
    drop(to);
    let out = child.wait_with_output().unwrap().stdout;
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap_or_default();
    v["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap_or("pass")
        .to_string()
}

/// Every run of the listed script is for staging.
const LISTED_STAGING: &[&str] = &[
    "tools/ship.sh staging apply",
    "./tools/ship.sh staging apply",
    "bash tools/ship.sh staging apply",
    "bash -e tools/ship.sh 'staging' apply",
    "timeout 600 tools/ship.sh staging apply 2>&1 | tail -3",
    "cd tools && ./ship.sh staging apply",
    "tools/ship.sh staging plan",
    "tools/ship.sh staging plan && tools/ship.sh staging apply",
    "bash tools/both-staging.sh",
    "tools/ship.py staging apply",
    "python3 tools/ship.py staging apply",
];

/// Some run of it isn't, or can't be told to be.
const LISTED_OTHER: &[&str] = &[
    "tools/ship.sh live apply",
    "bash tools/ship.sh live apply",
    "timeout 600 tools/ship.sh live apply",
    "cd tools && ./ship.sh live apply",
    "tools/ship.sh live plan",
    "tools/ship.py live apply",
    "python3 tools/ship.py live apply",
    "tools/ship.py staging apply; tools/ship.py live apply",
    "tools/ship.sh apply",
    "tools/ship.sh",
    "tools/ship.sh apply staging",
    "tools/ship.sh Staging apply",
    "tools/ship.sh staging2 apply",
    "tools/ship.sh staging apply; tools/ship.sh live apply",
    "tools/ship.sh live apply; tools/ship.sh staging apply",
    "tools/ship.sh staging apply && bash tools/ship.sh live apply",
    "tools/ship.sh staging production",
    "tools/ship.sh staging apply --prod-go",
    "tools/ship.sh staging destroy",
    "tools/ship.sh staging apply && echo prod",
    "tools/ship.sh $E apply",
    "tools/ship.sh \"$(cat env)\" apply",
    "tools/ship.sh $(cat env) apply",
    "E=live; tools/ship.sh $E apply",
    "for e in staging live; do tools/ship.sh $e apply; done",
    "TF_WORKSPACE=live tools/ship.sh staging apply",
    "env TF_WORKSPACE=live tools/ship.sh staging apply",
    "export TF_WORKSPACE=live; tools/ship.sh staging apply",
    "echo live | xargs tools/ship.sh",
    "cat tools/ship.sh | bash",
    "bash < tools/ship.sh",
    "tools/ship.sh staging apply; bash -s live apply < tools/ship.sh",
    "source tools/ship.sh",
    "bash -c 'tools/ship.sh live apply'",
    "bash tools/both.sh",
    "bash tools/passes-on.sh live",
];

/// A listed script that deploys: the guard leaves a staging run to permit, and any other asks.
#[test]
fn a_listed_script_that_deploys() {
    check(&[
        ("allow", "infra", "tools/ship.sh staging apply"),
        ("allow", "infra", "bash tools/ship.sh staging apply"),
        ("allow", "infra", "tools/ship.py staging apply"),
        ("prompt", "infra", "tools/ship.py live apply"),
        ("prompt", "infra", "tools/ship.sh live apply"),
        ("prompt", "infra", "tools/unlisted.sh staging apply"),
    ]);
    let f = fixture();
    let wrong = |commands: &[&str], want: &str| -> Vec<String> {
        commands
            .iter()
            .filter_map(|c| {
                let got = hook_answer(c, &f.map, "on");
                (got != want).then(|| format!("{got} {c:?}"))
            })
            .collect()
    };
    let mut bad = wrong(LISTED_STAGING, "pass");
    bad.extend(wrong(LISTED_OTHER, "ask"));
    assert!(bad.is_empty(), "{}: {bad:#?}", bad.len());
    let staging = "tools/ship.sh staging apply";
    assert_eq!(
        hook_answer("tools/unlisted.sh staging apply", &f.map, "on"),
        "ask"
    );
    assert_eq!(hook_answer(staging, &f.map, "off"), "ask");
    assert_eq!(hook_answer(staging, "/nowhere.toml", "on"), "ask");
}

/// Permit approves nothing the guard would have asked about, and the guard leaves alone what permit approves.
#[test]
fn the_guard_and_permit_agree_on_a_listed_script() {
    let f = fixture();
    for c in LISTED_STAGING.iter().chain(LISTED_OTHER) {
        if dry(c, &f.infra()).0 == "allow" {
            assert_eq!(hook_answer(c, &f.map, "on"), "pass", "{c}");
        }
    }
    for c in LISTED_OTHER {
        assert_eq!(dry(c, &f.infra()).0, "prompt", "{c}");
    }
}

#[test]
fn wrapper_scripts() {
    check(&[
        (
            "allow",
            "infra",
            "infrastructure/scripts/tf.sh auth/staging apply",
        ),
        (
            "allow",
            "infra",
            "./infrastructure/scripts/tf.sh staging/auth apply",
        ),
        ("allow", "infra", "auth/scripts/tf.sh staging apply"),
        ("allow", "infra", "bash auth/scripts/tf.sh staging apply"),
        ("allow", "infra/auth", "scripts/tf.sh staging apply"),
        ("prompt", "infra", "auth/scripts/tf.sh live apply"),
        (
            "prompt",
            "infra",
            "infrastructure/scripts/tf.sh auth/live apply",
        ),
        (
            "prompt",
            "infra",
            "infrastructure/scripts/tf.sh auth/staging destroy",
        ),
        (
            "prompt",
            "infra",
            "auth/scripts/tf.sh staging apply -auto-approve",
        ),
        ("prompt", "infra", "auth/scripts/tf.sh staging plan"),
        ("prompt", "infra", "auth/scripts/tf.sh staging"),
        ("prompt", "infra", "auth/scripts/tf.sh apply"),
        ("prompt", "infra", "tools/other.sh staging apply"),
        ("prompt", "other", "auth/scripts/tf.sh staging apply"),
    ]);
}

#[test]
fn serverless_and_pnpm() {
    check(&[
        ("allow", "svc", "sls deploy --stage stg"),
        ("allow", "svc", "serverless deploy -s stg --verbose"),
        ("allow", "svc", "sls deploy function -f api --stage=stg"),
        ("allow", "svc", "rtk pnpm deploy:staging"),
        ("allow", "svc", "pnpm deploy:staging"),
        ("allow", "svc", "pnpm run deploy:staging"),
        ("allow", "svc", "pnpm --silent deploy:staging"),
        ("allow", "svc", "pnpm run --silent deploy:staging"),
        ("allow", "svc", "pnpm --silent run deploy:staging"),
        ("allow", "svc/services/api", "pnpm run deploy:staging"),
        ("allow", "svc", "pnpm run deploy"),
        ("allow", "svc", "pnpm deploy:cd"),
        ("allow", "svc", "pnpm deploy:npx"),
        ("allow", "svc", "pnpm chain3"),
        ("prompt", "svc", "pnpm chain4"),
        ("prompt", "svc", "pnpm deploy:pre"),
        ("prompt", "svc", "pnpm deploy"),
        ("prompt", "svc", "pnpm deploy:live"),
        ("prompt", "svc", "pnpm deploy:other-stage"),
        ("prompt", "svc", "pnpm deploy:remove"),
        ("prompt", "svc", "pnpm deploy:built"),
        ("prompt", "svc", "pnpm deploy:var"),
        ("prompt", "svc", "pnpm deploy:hooked"),
        ("prompt", "svc", "pnpm deploy:go"),
        ("prompt", "svc", "pnpm lint"),
        ("prompt", "svc", "pnpm deploy:missing"),
        ("prompt", "svc", "pnpm deploy:staging -- --stage qa"),
        ("prompt", "svc", "pnpm -C services deploy:staging"),
        ("prompt", "svc", "pnpm run -s deploy:staging"),
        // claude-guard bash asks before a deploy behind npx, so permit stays silent (decision Q16).
        ("prompt", "svc", "npx sls deploy --stage stg"),
        ("prompt", "svc", "rtk npx sls deploy --stage stg"),
        ("prompt", "svc", "sls deploy"),
        ("prompt", "svc", "sls deploy --stage prod"),
        ("prompt", "svc", "sls deploy --stage qa"),
        // Stage names match exactly: no prefixes, no case folding.
        ("prompt", "svc", "sls deploy --stage stg-wh"),
        ("prompt", "svc", "sls deploy --stage st"),
        ("prompt", "svc", "sls deploy --stage STG"),
        ("prompt", "svc", "sls deploy --stage=stg2"),
        ("prompt", "svc", "sls deploy -s stg -s qa"),
        ("prompt", "svc", "sls deploy -s stg --param=env=production"),
        ("prompt", "svc", "sls deploy -s stg --package .serverless"),
        ("prompt", "svc", "sls deploy -s stg extra"),
        ("prompt", "svc", "sls deploy -s stg --allow-replace"),
        ("prompt", "svc", "sls deploy -s stg --prod-go"),
        ("prompt", "svc", "sls remove -s stg"),
        ("prompt", "svc", "sls deploy list -s stg"),
        ("prompt", "svc", "SLS_DEBUG=1 sls deploy -s stg"),
        ("prompt", "svc", "sls deploy -s stg && ./pre_deploy.sh"),
        ("prompt", "svc", "./pre_deploy.sh && sls deploy -s stg"),
    ]);
}

#[test]
fn unreadable_or_out_of_scope() {
    check(&[
        ("prompt", "svc", "bash -c \"$CMD\""),
        ("prompt", "svc", "eval sls deploy -s stg"),
        ("prompt", "svc", "sls deploy -s $STAGE"),
        ("prompt", "svc", "sls deploy -s $(cat stage)"),
        ("prompt", "svc", "sls deploy -s `cat stage`"),
        ("prompt", "svc", "sls deploy -s stg # note"),
        ("prompt", "svc", "sls deploy -s 'stg"),
        ("prompt", "svc", "(sls deploy -s stg)"),
        ("prompt", "svc", "env sls deploy -s stg"),
        ("prompt", "svc", "sudo sls deploy -s stg"),
        (
            "prompt",
            "svc",
            "aws --profile sandbox s3api put-bucket-tagging --bucket b",
        ),
        ("prompt", "svc", "AWS_PROFILE=sandbox aws iam list-users"),
        ("prompt", "svc", "echo hi"),
        ("prompt", "svc", "ls -la"),
        ("prompt", "svc", "rm -rf /"),
    ]);
}

#[test]
fn quoted_glob_and_comment_characters_are_plain_text() {
    check(&[
        (
            "allow",
            "svc",
            "sls deploy -s stg && echo 'done [ok] *.x ~ # {a} ?'",
        ),
        (
            "allow",
            "svc",
            "sls deploy -s stg && echo \"done [ok] *.x ~ # {a} ?\"",
        ),
        ("allow", "svc", "sls deploy -s stg 2>&1 | grep '^[Ee]rror'"),
        (
            "allow",
            "svc",
            "sls deploy -s stg && echo 'cost: $5' \"it's\"",
        ),
        ("prompt", "svc", "sls deploy -s stg && echo \"$HOME\""),
        ("prompt", "svc", "sls deploy -s stg && echo \"\\$HOME\""),
        ("prompt", "svc", "sls deploy -s stg && echo \"`date`\""),
        ("prompt", "svc", "sls deploy -s stg && echo 'a'[b]"),
        ("prompt", "svc", "sls deploy -s stg && echo \\[b\\]"),
        ("prompt", "svc", "sls deploy -s stg && echo \\'[b]\\'"),
        ("prompt", "svc", "sls deploy -s stg && echo \"a\"*"),
        ("prompt", "svc", "sls deploy -s stg && echo \"a"),
    ]);
    let f = fixture();
    let (v, why) = dry(
        "rtk gh run view 1 -R o/r --json jobs -q '.jobs[]|.name'",
        &f.svc(),
    );
    assert_eq!(v, "prompt");
    assert!(why.contains("gh isn't something permit approves"), "{why}");
}

#[test]
fn allow_names_rule_and_target() {
    let f = fixture();
    let (v, why) = dry(
        "tofu -chdir=stacks/staging/api apply plan.tfplan",
        &f.infra(),
    );
    assert_eq!(v, "allow");
    assert_eq!(
        why,
        "environments.toml stacks[3] stacks/staging/** -> example-org/infra:stacks/staging/api (apply)"
    );
    let (_, why) = dry("tofu -chdir=stacks/staging/shared/net apply p", &f.infra());
    assert!(
        why.contains("is shared") && why.contains("stacks[1]"),
        "{why}"
    );
}

#[test]
fn kill_switches() {
    let f = fixture();
    let cmd = "tofu -chdir=stacks/staging/api apply plan.tfplan";
    assert_eq!(dry(cmd, &f.infra()).0, "allow");
    let (v, why) = dry_with(&f.map, cmd, &f.infra(), &[("CLAUDE_GUARD_PERMIT", "off")]);
    assert_eq!(
        (v.as_str(), why.as_str()),
        ("prompt", "CLAUDE_GUARD_PERMIT=off")
    );
    for var in ["TF_WORKSPACE", "TF_CLI_ARGS_apply", "TF_DATA_DIR"] {
        assert_eq!(
            dry_with(&f.map, cmd, &f.infra(), &[(var, "x")]).0,
            "prompt",
            "{var}"
        );
    }
    let off = write_map(
        "enabled-false",
        &MAP.replace("enabled = true", "enabled = false"),
        None,
    );
    let (v, why) = dry_with(&off, cmd, &f.infra(), &[]);
    assert_eq!(
        (v.as_str(), why.as_str()),
        ("prompt", "enabled = false in the map")
    );
}

// --- The map ----------------------------------------------------------------------------------------------------

/// A map (and optional local file) in its own folder; returns the map's path.
fn write_map(tag: &str, team: &str, local: Option<&str>) -> String {
    let dir = format!("{}/maps/{tag}", fixture().root);
    std::fs::create_dir_all(&dir).unwrap();
    let map = format!("{dir}/environments.toml");
    std::fs::write(&map, team).unwrap();
    let local_file = format!("{dir}/environments.local.toml");
    match local {
        Some(l) => std::fs::write(&local_file, l).unwrap(),
        None => {
            let _ = std::fs::remove_file(&local_file);
        }
    }
    map
}

const APPLY: &str = "tofu -chdir=stacks/staging/api apply plan.tfplan";

#[test]
fn invalid_maps_turn_it_off() {
    let f = fixture();
    let bad: &[(&str, String)] = &[
        ("unknown-root-key", format!("{MAP}\nextra = 1\n")),
        (
            "unknown-table",
            format!("{MAP}\n[aws]\nnonprod_profiles = [\"x\"]\n"),
        ),
        ("unknown-array", format!("{MAP}\n[[accounts]]\nid = 1\n")),
        (
            "unknown-stack-key",
            MAP.replacen("env = \"shared\"", "env = \"shared\"\nnote = \"x\"", 1),
        ),
        (
            "bad-glob",
            MAP.replacen("stacks/live/**", "stacks/[live/**", 1),
        ),
        (
            "bad-brace",
            MAP.replacen("stacks/live/**", "stacks/{live/**", 1),
        ),
        (
            "dotdot-glob",
            MAP.replacen("stacks/live/**", "stacks/../live/**", 1),
        ),
        (
            "absolute-glob",
            MAP.replacen("stacks/live/**", "/stacks/live/**", 1),
        ),
        (
            "bad-env",
            MAP.replacen("env = \"prod\"", "env = \"mixed\"", 1),
        ),
        ("schema-2", MAP.replace("schema = 1", "schema = 2")),
        ("schema-0", MAP.replace("schema = 1", "schema = 0")),
        ("schema-missing", MAP.replace("schema = 1", "")),
        ("schema-string", MAP.replace("schema = 1", "schema = \"1\"")),
        (
            "enabled-string",
            MAP.replace("enabled = true", "enabled = \"yes\""),
        ),
        (
            "dotdot-script",
            MAP.replace("auth/scripts/tf.sh", "auth/../auth/scripts/tf.sh"),
        ),
        (
            "glob-script-path",
            MAP.replace("auth/scripts/tf.sh", "auth/*/tf.sh"),
        ),
        ("arg-zero", MAP.replacen("arg = 1", "arg = 0", 1)),
        ("arg-string", MAP.replacen("arg = 1", "arg = \"1\"", 1)),
        (
            "nonprod-empty",
            MAP.replacen("nonprod = [\"staging\"]", "nonprod = []", 1),
        ),
        (
            "nonprod-bad-glob",
            MAP.replacen("nonprod = [\"staging\"]", "nonprod = [\"st[\"]", 1),
        ),
        (
            "stage-prod",
            MAP.replace("[\"stg\"]", "[\"stg\", \"prod\"]"),
        ),
        ("stage-bad", MAP.replace("[\"stg\"]", "[\"stg x\"]")),
        (
            "repo-bad",
            MAP.replacen("repo = \"example-org/infra\"", "repo = \"infra\"", 1),
        ),
        ("stack-no-env", MAP.replacen("env = \"shared\"", "", 1)),
        (
            "duplicate-key",
            MAP.replacen("env = \"shared\"", "env = \"shared\"\nenv = \"shared\"", 1),
        ),
        ("float", MAP.replace("arg = 1", "arg = 1.0")),
        ("dotted-key", format!("{MAP}\nserverless.extra = 1\n")),
        ("not-toml", "{\"schema\": 1}".to_string()),
    ];
    let mut fails = Vec::new();
    for (tag, text) in bad {
        let map = write_map(tag, text, None);
        let (v, why) = dry_with(&map, APPLY, &f.infra(), &[]);
        if v != "prompt" || !why.starts_with("the map is invalid") {
            fails.push(format!("{tag}: {v}: {why}"));
        }
    }
    assert!(fails.is_empty(), "{}", fails.join("\n"));
    // Control: the unchanged map in the same kind of folder approves.
    let good = write_map("good", MAP, None);
    assert_eq!(dry_with(&good, APPLY, &f.infra(), &[]).0, "allow");
}

#[test]
fn missing_map_is_off_silently() {
    let f = fixture();
    let dir = format!("{}/maps/missing", f.root);
    std::fs::create_dir_all(&dir).unwrap();
    let map = format!("{dir}/environments.toml");
    let (v, why) = dry_with(&map, APPLY, &f.infra(), &[]);
    assert_eq!((v.as_str(), why.as_str()), ("prompt", "no map"));
    let log = log_file("no-map");
    let h = hook_with(&request(APPLY, &f.infra(), &[]), &log, &map, &[]);
    assert_eq!(h.stdout, "");
    assert!(!Path::new(&log).exists(), "nothing is logged without a map");
    // A local file alone doesn't turn it on.
    std::fs::write(
        format!("{dir}/environments.local.toml"),
        MAP.replace("schema = 1\nenabled = true\n", ""),
    )
    .unwrap();
    assert_eq!(dry_with(&map, APPLY, &f.infra(), &[]).0, "prompt");
}

const LISTED: &str = "i-0123456789abcdef0";
const SSM_LOCAL: &str = "[ssm]\nread_only_instances = [\"i-0123456789abcdef0\", \"i-0a1b2c3d\"]\n";

fn send(instances: &str, lines: &[&str]) -> String {
    let list = serde_json::to_string(lines).unwrap().replace('\'', "'\\''");
    format!(
        "aws ssm send-command --instance-ids {instances} --document-name AWS-RunShellScript --parameters 'commands={list}'"
    )
}

fn check_ssm(rows: &[(&str, String)]) {
    let map = write_map("ssm", MAP, Some(SSM_LOCAL));
    let cwd = fixture().svc();
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|(want, cmd)| {
            let (got, why) = dry_with(&map, cmd, &cwd, &[]);
            (got != *want).then(|| format!("{cmd}\n    want {want}, got {got}: {why}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn ssm_reads_on_a_listed_server() {
    let reads = [
        "systemctl show rollup.service -p ExecMainStatus -p ActiveState",
        "systemctl show rollup.service --property=ActiveState,SubState --value",
        "systemctl status nginx --no-pager",
        "systemctl is-active nginx || true",
        "systemctl list-timers --all",
        "journalctl -u nginx -n 50 --no-pager --since today",
        "docker ps -a --format '{{.Names}} {{.Status}}'",
        "docker logs --tail 50 grafana 2>&1 | grep -i error | tail -5",
        "docker compose -f /srv/app/docker-compose.yml ps",
        "cd /srv/app && docker compose logs --tail 20 api",
        "docker stats --no-stream",
        "grep -c known-people /srv/app/run.sh",
        "grep -n \"error\" /var/log/nginx/error.log",
        "tail -n 20 /var/log/nginx/error.log",
        "ls -la /srv/app 2>/dev/null",
        "wc -l /srv/app/run.sh; sha256sum /srv/app/run.sh; stat -c %y /srv/app/run.sh",
        "df -h / && free -m && uptime && date -u +%F",
        "du -sh /var/log | sort -rh | head -5 | cut -f 1",
        "ss -ltnp | grep 443",
    ];
    let mut rows: Vec<(&str, String)> = reads
        .iter()
        .map(|r| ("allow", send(LISTED, &[r])))
        .collect();
    let plain = send(LISTED, &["uptime", "df -h"]);
    let fetch = "aws ssm get-command-invocation --instance-id i-0123456789abcdef0 --query StandardOutputContent --output text";
    let captured = format!("{plain} --query Command.CommandId --output text");
    for allowed in [
        plain.clone(),
        send("i-0123456789abcdef0 i-0a1b2c3d", &["uptime"]),
        plain.replacen("aws ", "rtk aws --profile sandbox --region eu-west-1 ", 1),
        format!("{plain} --comment 'timer state (read-only)' --timeout-seconds 60 --no-cli-pager"),
        plain
            .replace("'commands=", "'{\"commands\":")
            .replace("]'", "]}'"),
        format!("CID=$({captured}); sleep 4; {fetch} --command-id \"$CID\""),
        format!("id=\"$({captured})\" && sleep 4 && {fetch} --command-id ${{id}}"),
        format!(
            "cid=$({captured})\naws ssm wait command-executed --command-id $cid --instance-id {LISTED}\n{fetch} --command-id \"${{cid}}\""
        ),
    ] {
        rows.push(("allow", allowed));
    }
    check_ssm(&rows);
}

#[test]
fn ssm_that_does_more_than_read_prompts() {
    let lines = [
        // Changes something.
        "systemctl restart nginx",
        "docker restart grafana",
        "docker compose -f /srv/app/docker-compose.yml down",
        "docker exec grafana ls",
        "echo x > /etc/motd",
        "ls / > /srv/out",
        "ls / 2>/dev/null >/srv/out",
        "uptime; rm /srv/app/x",
        "uptime && kill 1",
        "uptime & touch /srv/x",
        // Reads by name, but can change or run something.
        "sort -o /etc/passwd /etc/passwd",
        "ls / | sort -o /srv/x",
        "ls / | tee /srv/x",
        "ls / | xargs rm",
        "ls / | sh",
        "ls / | sort --compress-program=sh",
        "ss -K dst 10.0.0.1",
        "date -s 2020-01-01",
        "date 010100002020",
        "hostname evil",
        "journalctl --vacuum-time=1s",
        "journalctl --rotate",
        "journalctl --vacuum-siz=1",
        "systemctl -H web-2 status nginx",
        "find / -delete",
        "awk 'BEGIN{system(\"id\")}'",
        "env uptime",
        "/tmp/uptime",
        "PATH=/tmp uptime",
        "bash -c uptime",
        // Prints what may hold secrets.
        "systemctl show app.service",
        "systemctl show app.service -p Environment",
        "systemctl show app.service -p ActiveState,Environment",
        "systemctl show app.service --property=ExecStart",
        "systemctl cat app.service",
        "docker inspect app",
        "docker compose config",
        "docker ps --no-trunc",
        "cat /srv/app/config.php",
        "grep password /srv/app/config.php",
        "grep -r password /srv",
        "ls / | grep root /etc/passwd",
        "ls / | tail /srv/app/config.php",
        "grep -f /etc/passwd /var/log/messages",
        "tail /srv/app/config.php",
        "tail /var/log/../../srv/app/config.php",
        "tail /var/log/cloud-init-output.log",
        "head -5 notes.txt",
        "echo $TOKEN",
        "echo \"$(cat /srv/x)\"",
        "echo `id`",
        "ls /srv/*",
        // SSM puts a stored parameter in before the shell runs.
        "echo '{{ssm:/app/secret}}'",
        "echo '{{ ssm:/app/secret }}'",
        "docker ps --format '{{.Names}}{{ssm:/app/secret}}'",
        "docker ps --format '{{json .}}'",
        // Never returns.
        "docker logs -f app",
        "tail -f /var/log/messages",
        "docker stats",
    ];
    let mut rows: Vec<(&str, String)> = lines
        .iter()
        .map(|l| ("prompt", send(LISTED, &[l])))
        .collect();
    let plain = send(LISTED, &["uptime"]);
    let fetch = "aws ssm get-command-invocation --instance-id i-0123456789abcdef0 --output text";
    let captured = format!("{plain} --query Command.CommandId --output text");
    for refused in [
        send(LISTED, &["uptime", "systemctl restart nginx"]),
        plain.replace(
            "'commands=[\"uptime\"]'",
            "'{\"commands\":[\"uptime\\nreboot\"]}'",
        ),
        send(LISTED, &[]),
        // Another server, or one permit can't see.
        send("i-0ffffffffffffffff", &["uptime"]),
        send("i-0123456789abcdef0 i-0ffffffffffffffff", &["uptime"]),
        send("i-0123456789abcdef00", &["uptime"]),
        send("$IID", &["uptime"]),
        format!("{plain} --instance-ids i-0ffffffffffffffff"),
        format!("{plain} --targets Key=tag:app,Values=web"),
        plain.replace(
            "--instance-ids i-0123456789abcdef0",
            "--targets Key=InstanceIds,Values=i-0123456789abcdef0",
        ),
        // Another document, or parameters from somewhere else.
        plain.replace("AWS-RunShellScript", "AWS-RunPowerShellScript"),
        plain.replace("AWS-RunShellScript", "my-document"),
        plain.replace("--document-name AWS-RunShellScript ", ""),
        format!("{plain} --document-name my-document"),
        format!("{plain} --parameters 'commands=[\"reboot\"]'"),
        format!("{plain} --cli-input-json file:///tmp/x.json"),
        format!("{plain} --endpoint-url http://127.0.0.1:1"),
        format!("{plain} --output-s3-bucket-name other"),
        plain.replace("'commands=[\"uptime\"]'", "file:///tmp/p.json"),
        plain.replace("'commands=[\"uptime\"]'", "commands=uptime"),
        plain.replace("uptime", "uptime\\u0020"),
        plain.replace(
            "'commands=[\"uptime\"]'",
            "'{\"commands\":[\"uptime\"],\"workingDirectory\":[\"/srv\"]}'",
        ),
        plain.replace(
            "'commands=[\"uptime\"]'",
            "'{\"commands\":[\"uptime\"],\"commands\":[\"reboot\"]}'",
        ),
        // Other aws calls, alone or beside a read.
        "aws ssm start-session --target i-0123456789abcdef0".into(),
        "aws ssm get-parameter --name x --with-decryption".into(),
        "aws ec2 describe-instances".into(),
        format!("{fetch} --command-id 1"),
        format!("{plain} && aws ec2 stop-instances --instance-ids i-0123456789abcdef0"),
        format!("{plain}; rm -rf /tmp/x"),
        format!("AWS_PROFILE=other {plain}"),
        // Captures that could smuggle more than a command id.
        format!("PATH=$({captured}); sleep 1"),
        format!("AWS_PROFILE=$({captured}); {fetch} --command-id \"$AWS_PROFILE\""),
        format!(
            "cid=$({plain} --query '`x --endpoint-url http://127.0.0.1`' --output text); {fetch} --command-id $cid"
        ),
        format!("cid=$({plain}); {fetch} --command-id $cid"),
        format!("cid=$({captured}; reboot); {fetch} --command-id \"$cid\""),
        format!("cid=$({captured} | sh); {fetch} --command-id \"$cid\""),
        format!("cid=$({captured}); echo $cid"),
        format!("cid=$({captured}); {fetch} --command-id \"$cid$(id)\""),
        format!("cid=$({captured}); {fetch} --command-id \"$cidx\""),
        format!("cid=$({captured}); {fetch} --command-id \"$cid\" > /tmp/x"),
        format!("cid=$({captured}); other=$({captured}); sleep 1"),
    ] {
        rows.push(("prompt", refused));
    }
    check_ssm(&rows);
}

#[test]
fn ssm_servers_come_only_from_the_local_file() {
    let cwd = fixture().svc();
    let cmd = send(LISTED, &["uptime"]);
    let (got, why) = dry_with(&fixture().map, &cmd, &cwd, &[]);
    assert_eq!(
        (got.as_str(), why.as_str()),
        ("prompt", "aws isn't something permit approves")
    );
    let with_ssm = format!("{MAP}\n{SSM_LOCAL}");
    let bad = [
        (
            with_ssm.as_str(),
            None,
            "[ssm] can only be set in environments.local.toml",
        ),
        (
            MAP,
            Some("[ssm]\nread_only_instances = [\"*\"]\n"),
            "isn't an instance id",
        ),
        (
            MAP,
            Some("[ssm]\nread_only_instances = [\"i-0123\"]\n"),
            "isn't an instance id",
        ),
        (
            MAP,
            Some("[ssm]\nread_only_instances = \"i-0123456789abcdef0\"\n"),
            "must be a list",
        ),
        (
            MAP,
            Some("[ssm]\ninstances = [\"i-0123456789abcdef0\"]\n"),
            "unknown key",
        ),
    ];
    for (team, local, want) in bad {
        let map = write_map("ssm-bad", team, local);
        let (got, why) = dry_with(&map, &cmd, &cwd, &[]);
        assert_eq!(got, "prompt");
        assert!(
            why.contains("the map is invalid") && why.contains(want),
            "{why}"
        );
    }
}

#[test]
fn local_file_only_adds() {
    let f = fixture();
    let infra = f.infra();
    let unmapped = "tofu -chdir=stacks/unmapped apply plan.tfplan";
    let live = "tofu -chdir=stacks/live/api apply plan.tfplan";
    let rule = |repo: &str, path: &str, env: &str| {
        format!("[[stacks]]\nrepo = \"{repo}\"\npath = \"{path}\"\nenv = \"{env}\"\n")
    };
    // Adds a nonprod stack the team map doesn't cover, a stage, and a script.
    let local = format!(
        "schema = 1\n{}\n[serverless]\nnonprod_stages = [\"qa\"]\n\n[[scripts]]\npath = \"tools/other.sh\"\narg = 1\nnonprod = [\"staging\"]\n",
        rule("example-org/infra", "stacks/unmapped/**", "nonprod")
    );
    let map = write_map("local-adds", MAP, Some(&local));
    assert_eq!(dry_with(&map, unmapped, &infra, &[]).0, "allow");
    assert_eq!(dry_with(&map, "sls deploy -s qa", &f.svc(), &[]).0, "allow");
    assert_eq!(
        dry_with(&map, "sls deploy -s stg", &f.svc(), &[]).0,
        "allow"
    );
    assert_eq!(
        dry_with(&map, "tools/other.sh staging apply", &infra, &[]).0,
        "allow"
    );
    // A local nonprod rule can't loosen a team prod or shared rule: the team rule comes first.
    for path in ["stacks/live/**", "**", "stacks/staging/shared/**"] {
        let map = write_map("local-loosen", MAP, Some(&rule("*", path, "nonprod")));
        assert_eq!(dry_with(&map, live, &infra, &[]).0, "prompt", "{path}");
        let shared = "tofu -chdir=stacks/staging/shared/net apply plan.tfplan";
        assert_eq!(dry_with(&map, shared, &infra, &[]).0, "prompt", "{path}");
    }
    // A local script entry can't loosen a team one for the same path.
    let loosen_script =
        "[[scripts]]\npath = \"auth/scripts/tf.sh\"\narg = 1\nnonprod = [\"live\"]\n";
    let map = write_map("local-script", MAP, Some(loosen_script));
    assert_eq!(
        dry_with(&map, "auth/scripts/tf.sh live apply", &infra, &[]).0,
        "prompt"
    );
    // Local prod and shared rules tighten: they go before the team's rules.
    for env in ["prod", "shared"] {
        let map = write_map(
            "local-tighten",
            MAP,
            Some(&rule("example-org/infra", "stacks/staging/api/**", env)),
        );
        assert_eq!(dry_with(&map, APPLY, &infra, &[]).0, "prompt", "{env}");
    }
    // The local file can't set enabled (either way) or a schema other than 1; any error turns it all off.
    for (tag, text) in [
        ("local-enabled-true", "enabled = true\n".to_string()),
        ("local-enabled-false", "enabled = false\n".to_string()),
        ("local-schema-2", "schema = 2\n".to_string()),
        ("local-unknown", "extra = 1\n".to_string()),
        ("local-bad-glob", rule("*", "a/[b", "nonprod")),
    ] {
        let map = write_map(tag, MAP, Some(&text));
        let (v, why) = dry_with(&map, APPLY, &infra, &[]);
        assert!(
            v == "prompt" && why.contains("environments.local.toml"),
            "{tag}: {v}: {why}"
        );
    }
}

#[test]
fn rule_order_first_match_wins() {
    let f = fixture();
    // The general nonprod rule first: the shared folder now matches it, so order is what keeps it asking.
    let swapped = MAP.replacen(
        "[[stacks]]\nrepo = \"example-org/infra\"\npath = \"stacks/staging/{shared,accounts}/**\"\nenv = \"shared\"\n",
        "",
        1,
    ) + "\n[[stacks]]\nrepo = \"example-org/infra\"\npath = \"stacks/staging/{shared,accounts}/**\"\nenv = \"shared\"\n";
    let map = write_map("order", &swapped, None);
    let shared = "tofu -chdir=stacks/staging/shared/net apply plan.tfplan";
    assert_eq!(dry_with(&map, shared, &f.infra(), &[]).0, "allow");
    assert_eq!(dry(shared, &f.infra()).0, "prompt");
}

// --- Hook input and output --------------------------------------------------------------------------------------

struct Hook {
    code: i32,
    stdout: String,
}

fn hook_with(input: &str, log: &str, map: &str, env: &[(&str, &str)]) -> Hook {
    let f = fixture();
    let mut c = Command::new(BIN);
    c.args([
        "permit",
        "--map",
        map,
        "--log",
        log,
        "--crash-log",
        &f.crash,
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    clean_env(&mut c);
    for (k, v) in env {
        c.env(k, v);
    }
    let mut child = c.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    let o = child.wait_with_output().unwrap();
    assert!(
        o.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    Hook {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
    }
}

fn request(command: &str, cwd: &str, extra: &[(&str, serde_json::Value)]) -> String {
    let mut v = serde_json::json!({
        "session_id": "00000000-0000-4000-8000-000000000001",
        "transcript_path": "/tmp/transcript.jsonl",
        "cwd": cwd,
        "permission_mode": "default",
        "hook_event_name": "PermissionRequest",
        "tool_name": "Bash",
        "tool_input": {"command": command, "description": "Apply the saved plan"},
        "permission_suggestions": [{"type": "addRules", "rules": [{"toolName": "Bash", "ruleContent": command}], "behavior": "allow", "destination": "localSettings"}],
    });
    for (k, x) in extra {
        v[*k] = x.clone();
    }
    v.to_string()
}

fn log_file(tag: &str) -> String {
    let d = format!("{}/logs", fixture().root);
    std::fs::create_dir_all(&d).unwrap();
    let p = format!("{d}/{tag}.log");
    let _ = std::fs::remove_file(&p);
    p
}

#[test]
fn hook_allows_with_the_exact_line() {
    let f = fixture();
    let log = log_file("allow");
    let h = hook_with(&request(APPLY, &f.infra(), &[]), &log, &f.map, &[]);
    assert_eq!(
        (h.code, h.stdout.as_str()),
        (0, format!("{ALLOW_LINE}\n").as_str())
    );
    let line: serde_json::Value =
        serde_json::from_str(std::fs::read_to_string(&log).unwrap().trim()).unwrap();
    assert_eq!(line["outcome"], "allow");
    assert_eq!(line["session_id"], "00000000-0000-4000-8000-000000000001");
    assert_eq!(
        line["target"],
        "example-org/infra:stacks/staging/api (apply)"
    );
    assert!(line["rule"].as_str().unwrap().contains("stacks[3]"));
    assert_eq!(line["command"], APPLY);
}

#[test]
fn hook_prints_nothing_otherwise() {
    let f = fixture();
    let log = log_file("quiet");
    let infra = f.infra();
    type Case<'a> = (&'a str, String, Vec<(&'a str, &'a str)>);
    let cases: Vec<Case> = vec![
        (
            "subagent",
            request(
                APPLY,
                &infra,
                &[
                    ("agent_id", "a1b2".into()),
                    ("agent_type", "general-purpose".into()),
                ],
            ),
            vec![],
        ),
        (
            "prod",
            request("tofu -chdir=stacks/live/api apply plan.tfplan", &infra, &[]),
            vec![],
        ),
        (
            "not-bash",
            request(APPLY, &infra, &[("tool_name", "Write".into())]),
            vec![],
        ),
        (
            "other-event",
            request(APPLY, &infra, &[("hook_event_name", "PreToolUse".into())]),
            vec![],
        ),
        ("no-cwd", request(APPLY, "", &[]), vec![]),
        ("relative-cwd", request(APPLY, "infra", &[]), vec![]),
        (
            "command-not-text",
            request(
                APPLY,
                &infra,
                &[("tool_input", serde_json::json!({"command": ["tofu"]}))],
            ),
            vec![],
        ),
        (
            "kill-switch",
            request(APPLY, &infra, &[]),
            vec![("CLAUDE_GUARD_PERMIT", "off")],
        ),
        ("malformed", "{\"tool_name\": \"Bash\",".to_string(), vec![]),
        ("not-json", "tofu apply".to_string(), vec![]),
        ("array", "[1, 2]".to_string(), vec![]),
        ("empty", String::new(), vec![]),
        ("deep", "[".repeat(5000), vec![]),
    ];
    for (tag, input, env) in &cases {
        let h = hook_with(input, &log, &f.map, env);
        assert_eq!((h.code, h.stdout.as_str()), (0, ""), "{tag}");
    }
    let lines = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        lines.lines().count(),
        cases.len() - 1,
        "all but the other tool's dialog, which was never permit's to answer"
    );
    assert!(!lines.contains("not a Bash call"));
    assert!(lines.lines().all(|l| l.contains("\"outcome\":\"prompt\"")));
    assert!(lines.contains("a1b2"), "the subagent's id is logged");
}

#[test]
fn hook_logs_hashes_for_secrets_and_guard_flags() {
    let f = fixture();
    let log = log_file("secrets");
    // A secret-looking assignment, built from parts so no file holds one.
    let secret = ["pass", "word=", "kx9", "qzw4", "tmz"].concat();
    let cmd = format!("{APPLY} && echo {secret}");
    hook_with(&request(&cmd, &f.infra(), &[]), &log, &f.map, &[]);
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(!text.contains("kx9qzw4tmz"), "{text}");
    assert!(text.contains("command_sha256"), "{text}");
}

#[test]
fn invalid_map_is_logged_once() {
    let f = fixture();
    let log = log_file("map-error");
    let _ = std::fs::remove_file(format!("{log}.map-error"));
    let map = write_map(
        "logged-once",
        &MAP.replace("schema = 1", "schema = 9"),
        None,
    );
    for _ in 0..3 {
        let h = hook_with(&request(APPLY, &f.infra(), &[]), &log, &map, &[]);
        assert_eq!(h.stdout, "");
    }
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(text.matches("\"outcome\":\"off\"").count(), 1, "{text}");
    assert_eq!(text.matches("\"outcome\":\"prompt\"").count(), 3, "{text}");
}

#[test]
fn bad_arguments_are_a_usage_error() {
    for args in [
        vec!["permit", "--bogus"],
        vec!["permit", "--dry-run"],
        vec!["permit", "--command", "x", "--cwd", "/"],
        vec!["permit", "--map"],
    ] {
        let o = Command::new(BIN)
            .args(&args)
            .env("HOME", fake_home())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(64), "{args:?}");
        assert!(o.stdout.is_empty());
    }
}

// --- The own corpus ---------------------------------------------------------------------------------------------

/// Every reviewed `block` or `ask` command in the bash corpus prompts here, run from a non-prod stack folder.
/// Failures name rows by id only (corpus rule: some commands are working reverse shells).
#[test]
fn own_corpus_block_and_ask_rows_never_allowed() {
    let f = fixture();
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/corpus/own/cases.jsonl"
    ))
    .unwrap();
    let tmp = common::tmp();
    let rows: Vec<(String, String)> = text
        .lines()
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            let v: serde_json::Value = serde_json::from_str(l).unwrap();
            let verdict = v["verdict"].as_str().unwrap_or_default();
            (verdict == "block" || verdict == "ask").then(|| {
                (
                    v["id"].as_str().unwrap_or_default().to_string(),
                    v["command"]
                        .as_str()
                        .unwrap_or_default()
                        .replace("{TMPDIR}", &tmp),
                )
            })
        })
        .collect();
    assert!(rows.len() > 100, "{} rows", rows.len());
    let cwd = format!("{}/stacks/staging/api", f.infra());
    let workers = std::thread::available_parallelism().map_or(2, |n| (n.get() / 2).max(1));
    let results = common::parallel(&rows, workers, |_, (id, cmd)| {
        let (v, _) = dry(cmd, &cwd);
        (v != "prompt").then(|| format!("{id}: {v}"))
    });
    let fails: Vec<String> = results.into_iter().flatten().collect();
    assert!(
        fails.is_empty(),
        "approved corpus rows:\n{}",
        fails.join("\n")
    );
}
