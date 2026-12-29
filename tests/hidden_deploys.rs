//! A deploy or cloud write asks wherever it hides: on another machine, in a container, in code or in a string.
//! docs/adr/0026-hidden-deploys-ask.md has the reasoning.

#[path = "common/place.rs"]
mod place;

use place::Place;

/// `@` runs somewhere Claude Code's own ask rules don't look.
const PLACES: &[&str] = &[
    "ssh h '@'",
    "ssh -i k -p 22 u%h \"cd app && @\"",
    "ssh h 'timeout 9 @'",
    "ssh h \"bash -c '@'\"",
    "timeout 9 ssh h '@'",
    "docker run --rm img @",
    "docker run --rm -e A=b -v /x:/x img sh -c '@'",
    "docker exec c @",
    "docker exec -it c bash -c 'cd app && @'",
    "docker compose exec -T app @",
    "docker compose run --rm app @",
    "podman run img @",
    "kubectl exec p -- @",
    "su -c '@' u",
    "find . -name x -exec @ ';'",
    "python3 -c \"import os; os.system('@')\"",
    "python3 -c \"import subprocess; subprocess.run('@', shell=True)\"",
    "python3 -c \"import subprocess as s; s.check_call('@'.split())\"",
    "python3 - <<'E'\nimport os\nos.system('@')\nE",
    "echo \"import os; os.system('@')\" | python3 -",
    "uv run python -c \"import os; os.system('@')\"",
    "node -e \"require('child_process').execSync('@')\"",
    "ruby -e \"system('@')\"",
    "bash -c '@'",
    "eval '@'",
    "sh <<'E'\n@\nE",
    "caffeinate -i @",
    "pnpm exec @",
    "rtk bypass @",
    "f() { @; }; ssh h '@'",
];

const DEPLOYS: &[&str] = &[
    "tofu apply",
    "terraform destroy -auto-approve",
    "sls deploy --stage prod",
    "npx sls deploy --stage prod",
    "eb deploy prod-env",
    "docker push a/b:1",
    "aws s3 rm s3://b/k",
    "aws lambda update-function-code --function-name f --zip-file x",
    "aws s3 website s3://b --index-document i.html",
    "aws deploy push --application-name a --s3-location s3://b/k",
    "aws --profile p batch submit-job --job-name j",
    "scripts/tf.sh prod apply",
    "bash infra/scripts/tf.sh prod apply",
];

/// Each deletes `/opt/data/keep`, from words the code splits or joins.
const DELETES: &[&str] = &[
    "import subprocess; subprocess.run('rm -rf /opt/data/keep'.split())",
    "import subprocess; subprocess.run('rm -rf /opt/data/keep'.split(' '), check=True)",
    "import subprocess; subprocess.run('rm -rf /opt/data/keep'.split(None))",
    "import subprocess; c = 'rm -rf /opt/data/keep'.split(); subprocess.run(c)",
    "import subprocess; c = 'rm -rf /opt/data/keep'; subprocess.run(c.split())",
    "import subprocess; subprocess.run([*'rm -rf /opt/data/keep'.split()])",
    "import subprocess; subprocess.run('rm -rf'.split() + ['/opt/data/keep'])",
    "import subprocess; subprocess.run(['rm', '-rf'] + ['/opt/data/keep'])",
    "import subprocess, shlex; subprocess.run(shlex.split('rm -rf /opt/data/keep'))",
    "import subprocess; p = '/opt/data/keep'; subprocess.run(f'rm -rf {p}'.split())",
];

/// The same shapes, harmless.
const KEEPS: &[&str] = &[
    "import subprocess; subprocess.run('ls -l /opt/data/keep'.split())",
    "import subprocess; subprocess.run('rm -rf /tmp/x-keep'.split())",
    "import subprocess; subprocess.run(['ls'] + ['/opt/data/keep'])",
    "print('rm -rf /opt/data/keep'.split())",
    "print(['rm', '-rf'] + ['/opt/data/keep'])",
    "a = 'x,y'.split(','); print(a)",
];

/// Runs whole, wrapped or not.
const ASK: &[&str] = &[
    "docker run --rm hashicorp/terraform:1.9 apply -auto-approve",
    "docker run --rm -v $PWD:/w -w /w ghcr.io/opentofu/opentofu destroy",
    "docker run amazon/aws-cli s3 rm s3://b/k",
    "docker run --entrypoint tofu img apply",
    "docker run --entrypoint aws amazon/aws-cli:2 --region r ec2 terminate-instances --instance-ids i-1",
    "python3 -c \"import subprocess; subprocess.run(['aws', 's3', 'rm', 's3://b/k'])\"",
    "python3 -c \"import subprocess; subprocess.run(['./scripts/tf.sh', 'prod', 'apply'])\"",
    "bash -c './scripts/tf.sh prod state rm x'",
    "bash -c 'infra/tf.sh prod workspace select x'",
    "caffeinate -i ./scripts/tf.sh prod apply",
    "timeout 9 aws deploy uninstall",
    "timeout 9 aws deploy install --config-file c",
    "timeout 9 aws ds setup-x",
    "timeout 9 aws cloudformation continue-update-rollback --stack-name s",
    "timeout 9 aws deploy skip-wait-time-for-instance-termination",
];

const PASS: &[&str] = &[
    // Reads, in every place.
    "ssh h 'tofu plan'",
    "ssh h 'aws s3 ls'",
    "ssh h 'docker ps'",
    "ssh h",
    "docker run --rm img tofu plan",
    "docker run --rm hashicorp/terraform:1.9 validate",
    "docker run --rm amazon/aws-cli s3 ls",
    "docker run --rm terraform-docs apply",
    "docker exec c aws ec2 describe-instances",
    "docker exec c aws dynamodb batch-get-item --request-items file://x",
    "python3 -c \"import os; os.system('tofu plan')\"",
    "python3 -c \"import subprocess; subprocess.run(['aws', 's3', 'ls'])\"",
    "bash -c './scripts/tf.sh prod plan'",
    "bash -c './scripts/tf.sh prod show'",
    "timeout 9 aws batch list-jobs",
    "timeout 9 aws deploy list-deployments",
    // Only words.
    "rg -n 'tofu apply|sls deploy' f",
    "python3 -c \"print('tofu apply')\"",
    "ssh h 'grep -n \"sls deploy\" pipelines.yml'",
    "docker run --rm img echo tofu apply",
    "bash -c 'cat scripts/tf.sh; echo apply'",
    "python3 - <<'E'\ntext = 'sls deploy'\nprint(text)\nE",
    // An emulator on this machine.
    "docker exec c aws --endpoint-url http://localhost:4566 s3 mb s3://x",
    "python3 -c \"import os; os.system('aws --endpoint-url=http://127.0.0.1:4566 s3 mb s3://x')\"",
    // Claude Code's own rules see these, and `permit` answers them.
    "tofu apply",
    "sls deploy --stage stg",
    "scripts/tf.sh staging apply",
    "bash scripts/tf.sh staging apply",
    "timeout 600 scripts/tf.sh staging apply",
    "env A=1 nice bash scripts/tf.sh staging apply",
    // A push is judged by its target, wherever it runs.
    "python3 -c \"import subprocess; subprocess.run(['git', 'push', 'origin', 'feature/x'])\"",
];

fn wrong(p: &Place, commands: impl Iterator<Item = String>, want: &str) -> Vec<String> {
    commands
        .filter_map(|c| {
            let got = p.answer(&c);
            (got != want).then(|| format!("{got} {c:?}"))
        })
        .collect()
}

#[test]
fn a_deploy_asks_wherever_it_runs() {
    let p = Place::new("deploys-places");
    let all = PLACES.iter().flat_map(|at| {
        DEPLOYS
            .iter()
            .map(|d| at.replace('@', d).replace("u%h", "u@h"))
    });
    let bad = wrong(&p, all, "ask");
    assert!(bad.is_empty(), "{}: {bad:#?}", bad.len());
}

#[test]
fn whole_forms_ask() {
    let p = Place::new("deploys-whole");
    let bad = wrong(&p, ASK.iter().map(|c| c.to_string()), "ask");
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn reads_words_and_plain_forms_pass() {
    let p = Place::new("deploys-pass");
    let bad = wrong(&p, PASS.iter().map(|c| c.to_string()), "pass");
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn words_split_or_joined_in_code_are_read() {
    let p = Place::new("deploys-split");
    let python = |c: &&str| format!("python3 -c \"{c}\"");
    let bad = wrong(&p, DELETES.iter().map(python), "deny");
    assert!(bad.is_empty(), "{bad:#?}");
    let bad = wrong(&p, KEEPS.iter().map(python), "pass");
    assert!(bad.is_empty(), "{bad:#?}");
    let others = [
        "node -e \"require('child_process').spawnSync('rm', '-rf /opt/data/keep'.split(' '))\"",
        "node -e \"require('child_process').spawnSync('rm', ['-rf', ...'/opt/data/keep'.split(' ')])\"",
        "ruby -e \"system(*'rm -rf /opt/data/keep'.split)\"",
        "ruby -e \"system(*(%w(rm -rf) + ['/opt/data/keep']))\"",
    ];
    let bad = wrong(&p, others.iter().map(|c| c.to_string()), "deny");
    assert!(bad.is_empty(), "{bad:#?}");
}
