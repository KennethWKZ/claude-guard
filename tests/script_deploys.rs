//! A script file that deploys, writes to AWS or publishes a package asks when it runs.
//! docs/adr/0027-a-script-that-deploys-asks.md has the reasoning.

#[path = "common/place.rs"]
mod place;

use place::Place;

/// Each is a script's text that must ask, in a file and written in the same command.
const ASK: &[&str] = &[
    "tofu apply",
    "set -e\ncd infra\nterraform apply plan.tfplan",
    "terragrunt run-all destroy",
    "tofu state rm x",
    "sls deploy --stage prod",
    "npx serverless remove",
    "eb deploy prod-env",
    "docker push a/b:1",
    "cdk deploy --all",
    "NODE_ENV=staging nice -n 5 sls deploy",
    "case \"$1\" in up) tofu apply;; esac",
    "deploy() {\n  tofu apply\n}\ndeploy",
    "if true; then\n  docker push a/b\nfi",
    "bash -c 'tofu apply'",
    "./scripts/tf.sh prod apply",
    "aws s3 rm s3://b/k",
    "aws s3 cp a.txt s3://b/k",
    "aws s3 sync dist \"s3://$BUCKET\" --delete",
    "aws s3 cp a.txt \"$TO\"",
    "aws s3 cp --only-show-errors --content-type text/html a.txt s3://b/k",
    "tar c d | aws s3 cp - s3://b/k",
    "aws s3 cp s3://a/k s3://b/k",
    "aws s3 sync s3://a \"s3://$TO\"",
    "TO=s3://b/k\naws s3 cp s3://a/k \"$TO\"",
    "OUT=\"s3://b\"\naws s3 sync s3://a/ \"${OUT}/x\"",
    "aws s3 cp \"$FROM\" \"$TO\"",
    "aws s3 mv s3://b/k .",
    "aws s3 cp s3://b/k .\naws s3 cp k s3://b/k2",
    "aws dynamodb put-item --table-name t --item file://i",
    "aws lambda update-function-code --function-name f --zip-file x",
    "aws batch submit-job --job-name j",
    "id=$(aws ec2 run-instances --count 1)",
    "echo \"$(aws sqs send-message --queue-url q --message-body b)\"",
    // A read or a server command first, then the write.
    "aws logs start-query --log-group-name g\naws logs put-metric-filter --filter-name f",
    "aws ssm send-command --instance-ids i-1 --document-name d --parameters commands=uptime\naws iam attach-role-policy --role-name r --policy-arn p",
    "npm publish",
    "pnpm publish --access public",
    "pnpm release",
    "cargo publish",
    "uv publish",
    "gh release create v1",
];

/// Copies out of a bucket.
const DOWNLOADS: &[&str] = &[
    "aws s3 cp s3://b/k .",
    "aws s3 cp s3://b/k out/k --quiet",
    "aws s3 cp s3://b/k -",
    "aws s3 cp s3://b/k - | jq .",
    "aws s3 cp s3://b/k \"$OUT\"",
    "aws s3 cp \"s3://$B/$K\" \"$D/k\"",
    "aws s3 cp \"$FROM\" ./k",
    "aws s3 cp --recursive s3://b/p out --exclude '*' --include '*.gz'",
    "aws --profile p --region r s3 cp s3://b/k /tmp/k",
    "aws s3 sync s3://b/p/ out/",
    "aws s3 sync s3://$B/$P/$m/ $d/ --only-show-errors",
    "aws s3 sync \"s3://b/logs/$DAY/\" \"$D/$DAY\" --only-show-errors",
    "D=$(mktemp -d)\naws s3 sync s3://b/p \"$D\"",
    "for m in 1 2; do d=s3/$m; mkdir -p $d; aws s3 sync s3://b/$m/ $d/; done",
];

const PASS: &[&str] = &[
    "ls -l",
    "tofu plan\ntofu show plan.tfplan\ntofu output\ntofu state list",
    "sls print\nsls invoke local -f fn",
    "docker build -t a/b .",
    "aws s3 ls\naws s3 cp s3://b/k .\naws s3 sync s3://b/k out\naws s3 presign s3://b/k",
    "aws s3api get-object --bucket b --key k out",
    "aws logs start-query --log-group-name g",
    "aws dynamodb batch-get-item --request-items file://r",
    "aws ecr get-login-password | docker login --password-stdin r",
    "aws ssm send-command --instance-ids i-1 --document-name d --parameters commands=uptime",
    "npm publish --dry-run\ncargo publish --dry-run",
    "npm test\npnpm build\npnpm run build:prod",
    "# tofu apply\necho 'run tofu apply'",
    "cat > notes.md <<'N'\naws s3 rm s3://b/k\ntofu apply\nN",
    "grep -n 'sls deploy' f",
    // An emulator on this machine.
    "aws --endpoint-url http://localhost:4566 s3 mb s3://x",
    "export AWS_ENDPOINT_URL=http://127.0.0.1:4566\naws dynamodb create-table --table-name t",
    "EP=${EP:-http://localhost:4566}\naws --endpoint-url \"$EP\" sqs create-queue --queue-name q",
];

/// How a script with the text in `d.sh` runs.
const WAYS: &[&str] = &[
    "bash d.sh",
    "bash -e d.sh",
    "./d.sh",
    "sh d.sh a b",
    "source d.sh",
    "cd . && bash d.sh",
    "timeout 9 bash d.sh",
    "cat d.sh | bash",
    "bash < d.sh",
    "bash outer.sh",
];

/// Python with the call `@`, in `d.py`.
const PYTHON: &[(&str, &str)] = &[
    ("os.system('tofu apply')", "ask"),
    ("subprocess.run(['aws', 's3', 'rm', 's3://b/k'])", "ask"),
    ("subprocess.run('sls deploy --stage prod'.split())", "ask"),
    ("subprocess.run(['npm', 'publish'])", "ask"),
    ("os.system('tofu plan')", "pass"),
    ("subprocess.run(['aws', 's3', 'ls'])", "pass"),
    (
        "subprocess.run(['aws', 's3', 'cp', 's3://b/' + k, '-'], capture_output=True)",
        "pass",
    ),
    (
        "subprocess.run(['aws', 's3', 'sync', f's3://{b}/p', out])",
        "pass",
    ),
    (
        "subprocess.run(['aws', 's3', 'cp', '-', f's3://{b}/{k}'], input=x)",
        "ask",
    ),
    ("print('tofu apply')", "pass"),
];

fn put(p: &Place, name: &str, text: &str) {
    let path = format!("{}/{name}", p.0);
    std::fs::write(&path, text).unwrap();
    let run = std::os::unix::fs::PermissionsExt::from_mode(0o755);
    std::fs::set_permissions(&path, run).unwrap();
}

#[test]
fn a_script_file_asks() {
    let p = Place::new("script-file");
    put(&p, "outer.sh", "cd .\nbash d.sh\n");
    let mut bad = Vec::new();
    for (texts, want) in [(ASK, "ask"), (DOWNLOADS, "pass"), (PASS, "pass")] {
        for text in texts {
            put(&p, "d.sh", &format!("#!/bin/bash\n{text}\n"));
            for way in WAYS {
                let got = p.answer(way);
                if got != want {
                    bad.push(format!("{got} {way:?} {text:?}"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}: {bad:#?}", bad.len());
}

#[test]
fn a_script_written_in_the_command_asks() {
    let p = Place::new("script-written");
    let mut bad = Vec::new();
    for (texts, want) in [(ASK, "ask"), (DOWNLOADS, "pass"), (PASS, "pass")] {
        for text in texts {
            let c = format!("cat > w.sh <<'END_W'\n{text}\nEND_W\nbash w.sh");
            let got = p.answer(&c);
            if got != want {
                bad.push(format!("{got} {c:?}"));
            }
        }
    }
    assert!(bad.is_empty(), "{}: {bad:#?}", bad.len());
}

#[test]
fn an_argument_is_filled_in() {
    let p = Place::new("script-argument");
    put(&p, "v.sh", "tofu -chdir=x \"$1\"\n");
    assert_eq!(p.answer("bash v.sh apply"), "ask");
    assert_eq!(p.answer("bash v.sh plan"), "pass");
}

#[test]
fn a_python_file_asks() {
    let p = Place::new("script-python");
    let mut bad = Vec::new();
    for (call, want) in PYTHON {
        put(&p, "d.py", &format!("import os, subprocess\n{call}\n"));
        for way in [
            "python3 d.py",
            "uv run python d.py",
            "timeout 9 python3 d.py x",
        ] {
            let got = p.answer(way);
            if got != *want {
                bad.push(format!("{got} {way:?} {call:?}"));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// A sourced file only defines its functions; a call runs one.
#[test]
fn a_sourced_function_counts_when_called() {
    let p = Place::new("script-sourced");
    put(
        &p,
        "lib.sh",
        "V=1\nship() {\n  tofu apply\n}\nlook() { tofu plan; }\n",
    );
    assert_eq!(p.answer("source ./lib.sh"), "pass");
    assert_eq!(p.answer(". ./lib.sh; look"), "pass");
    assert_eq!(p.answer(". ./lib.sh; ship"), "ask");
}

/// The ask rules judge `tf.sh` by its arguments, so its text says nothing here.
#[test]
fn tf_sh_is_left_to_the_ask_rules() {
    let p = Place::new("script-tf");
    put(
        &p,
        "tf.sh",
        "tofu -chdir=\"$1\" init\ntofu apply plan.tfplan\n",
    );
    for c in ["bash tf.sh staging plan", "./tf.sh staging apply"] {
        assert_eq!(p.answer(c), "pass", "{c}");
    }
    assert_eq!(p.answer("bash -c './tf.sh prod apply'"), "ask");
}

/// Only reading, checking or editing a script isn't running it.
#[test]
fn a_script_that_is_not_run_passes() {
    let p = Place::new("script-not-run");
    put(&p, "d.sh", "tofu apply\n");
    for c in [
        "cat d.sh",
        "bash -n d.sh",
        "wc -l d.sh",
        "chmod +x d.sh",
        "rg tofu d.sh",
    ] {
        assert_eq!(p.answer(c), "pass", "{c}");
    }
}
