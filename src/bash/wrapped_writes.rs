//! Pushes, cloud writes and deploys behind a wrapper ask (Rust only): `timeout 60 git push`, `nice aws s3 rm …`,
//! `aws-vault exec prod -- aws ec2 terminate-instances …`, `npx sls deploy`, `pnpm exec terraform apply`,
//! `bash -c "git push"`. Claude Code's own ask rules (`Bash(git push *)`, `Bash(aws * delete*)`, …) match only the
//! command a line starts with, so these forms slip past them; the plain forms are left to those rules.
//!
//! What counts as a write: `git push` (also after `-C DIR`, `-c k=v`, `--git-dir=…`); `aws SERVICE OP` where OP starts
//! with a write verb (create, delete, put, update, terminate, start, run, send, invoke, …), the data and secret reads
//! the managed policy also asks for (get-object, get-secret-value, get-parameter, assume-role,
//! get-login, decrypt, generate-data-key), `aws s3 cp|mv|rm|sync|mb|rb|presign` and `aws configure`; Terraform,
//! Terragrunt and OpenTofu apply, destroy, import, state, taint, untaint, force-unlock, show, output, console and
//! `workspace delete` (also under `run-all`/`run`); Serverless deploy, remove, invoke, rollback, create-cert,
//! create_domain and delete_domain; `eb` deploy, terminate, swap, restore, setenv, scale, abort and upgrade; `docker
//! push`; cdk, sam, pulumi and copilot deploys and deletes; and `npm`/`pnpm`/`yarn`/`bun` publish and scripts named
//! deploy*, release*, *:prod or *-prod.
//!
//! Claude Code strips `timeout`, `time`, `nice`, `nohup`, `stdbuf`, leading `VAR=…` and flagless `xargs` itself before
//! matching its ask rules, so those forms already prompt there; this rule asks for them too, so the prompt doesn't
//! depend on that list, and covers what it leaves: `env …`, `xargs` with flags, `aws-vault exec`, package runners and
//! strings run by `bash -c`, `sh -c` or `eval`.
//!
//! Also a write or deploy (not a push, which `git_rules` judges by its target) that `ssh HOST`, `docker run|exec`,
//! `kubectl exec`, `su -c`, `find -exec` or interpreter code runs (`hidden`). docs/adr/0026-hidden-deploys-ask.md has
//! the reasoning.

use super::{
    arguments, files_and_arguments, is_assignment, lex_lines, nested_commands, pyfs, raw_segments,
    wrappers,
};

pub(crate) const REASON: &str = "runs a push, cloud write or deploy behind a wrapper";

const AWS_VERBS: &[&str] = &[
    "create",
    "delete",
    "put",
    "update",
    "modify",
    "remove",
    "add",
    "attach",
    "detach",
    "associate",
    "disassociate",
    "tag",
    "untag",
    "set",
    "enable",
    "disable",
    "register",
    "deregister",
    "authorize",
    "revoke",
    "import",
    "restore",
    "copy",
    "publish",
    "upload",
    "reset",
    "rotate",
    "cancel",
    "failover",
    "promote",
    "apply",
    "change",
    "replace",
    "release",
    "allocate",
    "accept",
    "reject",
    "purge",
    "terminate",
    "reboot",
    "start",
    "stop",
    "run",
    "send",
    "execute",
    "invoke",
    "deploy",
    "batch",
    "submit",
    "setup",
    "continue",
    "skip",
    "assume-role",
    "get-login",
    "decrypt",
    "generate-data-key",
    "get-secret-value",
    "get-parameter",
    "get-object",
];
const AWS_S3: &[&str] = &["cp", "mv", "rm", "sync", "mb", "rb", "presign", "website"];
/// `aws deploy` operations that are one word.
const AWS_DEPLOY: &[&str] = &["push", "install", "uninstall"];
/// AWS CLI global options that take a value.
const AWS_OPT_VALUES: &[&str] = &[
    "--profile",
    "--region",
    "--output",
    "--endpoint-url",
    "--query",
    "--color",
    "--ca-bundle",
    "--cli-read-timeout",
    "--cli-connect-timeout",
    "--cli-binary-format",
];
const IAC: &[&str] = &["terraform", "terragrunt", "tofu"];
const IAC_SUBS: &[&str] = &[
    "apply",
    "destroy",
    "import",
    "state",
    "taint",
    "untaint",
    "force-unlock",
    "show",
    "output",
    "console",
];
const SLS: &[&str] = &["sls", "serverless"];
const SLS_SUBS: &[&str] = &[
    "deploy",
    "remove",
    "invoke",
    "rollback",
    "create-cert",
    "create_domain",
    "delete_domain",
];

const EB_SUBS: &[&str] = &[
    "deploy",
    "terminate",
    "swap",
    "restore",
    "setenv",
    "scale",
    "abort",
    "upgrade",
];
/// Tools whose deploying verbs can come after other words (`copilot svc deploy`).
const DEPLOY_TOOLS: &[(&str, &[&str])] = &[
    ("cdk", &["deploy", "destroy", "bootstrap"]),
    ("sam", &["deploy", "delete", "sync"]),
    (
        "pulumi",
        &["up", "update", "destroy", "import", "refresh", "cancel"],
    ),
    ("copilot", &["deploy", "delete"]),
];

/// The first word that isn't an option, skipping the values of `with_value` options (`--profile p`).
fn first_word<'a>(args: &'a [String], with_value: &[&str]) -> Option<(usize, &'a str)> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if with_value.contains(&a) {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            return Some((i, a));
        }
    }
    None
}

/// What `seg` writes, named for the reason (`git push`, `aws s3 rm`, `terraform apply`), if it's one of the writes.
pub(super) fn write_of(seg: &[String]) -> Option<String> {
    let verb = pyfs::basename(seg.first()?);
    let args = &seg[1..];
    if verb == "git" {
        let (_, sub) = first_word(
            args,
            &[
                "-C",
                "-c",
                "--git-dir",
                "--work-tree",
                "--namespace",
                "--exec-path",
                "--config-env",
            ],
        )?;
        return (sub == "push").then(|| "git push".to_string());
    }
    if verb == "aws" {
        let (i, service) = first_word(args, AWS_OPT_VALUES)?;
        if service == "configure" {
            return Some("aws configure".into());
        }
        let (_, op) = first_word(&args[i + 1..], AWS_OPT_VALUES)?;
        let hit = if service == "s3" {
            AWS_S3.contains(&op)
        } else if service == "deploy" && AWS_DEPLOY.contains(&op) {
            true
        } else {
            AWS_VERBS
                .iter()
                .any(|v| op == *v || op.starts_with(&format!("{v}-")))
        };
        return hit.then(|| format!("aws {service} {op}"));
    }
    if IAC.contains(&verb) {
        let (i, mut sub) = first_word(args, &[])?;
        let mut rest = &args[i + 1..];
        if verb == "terragrunt" && matches!(sub, "run-all" | "run") {
            let (j, s) = first_word(rest, &[])?;
            sub = s;
            rest = &rest[j + 1..];
        }
        let hit = IAC_SUBS.contains(&sub)
            || (sub == "workspace" && first_word(rest, &[]).is_some_and(|(_, w)| w == "delete"));
        return hit.then(|| format!("{verb} {sub}"));
    }
    if verb == "eb" {
        let (_, sub) = first_word(args, &["--profile", "--region", "-r"])?;
        return EB_SUBS.contains(&sub).then(|| format!("eb {sub}"));
    }
    if verb == "docker" || verb == "podman" {
        let (_, sub) = first_word(args, &["--context", "-c", "--host", "-H", "--config"])?;
        return (sub == "push").then(|| format!("{verb} push"));
    }
    if let Some((_, subs)) = DEPLOY_TOOLS.iter().find(|(t, _)| *t == verb) {
        // `copilot svc deploy`, `cdk deploy`, `pulumi up`: the verb anywhere among the words.
        return args
            .iter()
            .find(|a| subs.contains(&a.as_str()))
            .map(|a| format!("{verb} {a}"));
    }
    if let Some((script, _)) = pm_script(seg) {
        return Some(format!("{verb} {script}"));
    }
    if SLS.contains(&verb) {
        let (_, sub) = first_word(
            args,
            &[
                "--stage",
                "-s",
                "--region",
                "-r",
                "--config",
                "-c",
                "--aws-profile",
            ],
        )?;
        return SLS_SUBS.contains(&sub).then(|| format!("{verb} {sub}"));
    }
    None
}

/// What a call of the infrastructure wrapper script `tf.sh` changes or prints (`scripts/tf.sh prod apply`, also
/// `bash scripts/tf.sh …`): it runs OpenTofu, and takes the subcommand anywhere among its words.
pub(super) fn tf_script(seg: &[String]) -> Option<String> {
    files_and_arguments(seg)
        .into_iter()
        .filter(|(file, ..)| pyfs::basename(file) == "tf.sh")
        .find_map(|(_, _, args)| {
            args.iter()
                .find(|a| *a == "workspace" || (*a != "show" && IAC_SUBS.contains(&a.as_str())))
                .map(|a| format!("tf.sh {a}"))
        })
}

/// Wrappers Claude Code reads past when it matches its ask rules.
const SEEN_THROUGH: &[&str] = &[
    "timeout", "time", "nice", "nohup", "stdbuf", "env", "xargs", "command",
];

/// Script names that deploy, release or change production, from the team's package.json files.
const DEPLOY_SCRIPT_PREFIXES: &[&str] = &[
    "deploy",
    "sls-deploy",
    "sls-update",
    "sls-remove",
    "release",
    "publish",
    "remove:prod",
    "remove-domain:prod",
    "remove-cert:prod",
    "create-cert:prod",
    "create-domain:prod",
    "db:sync:prod",
    "init:prod",
    "update:api:prod",
    "update-api:prod",
];

fn deploys(script: &str) -> bool {
    DEPLOY_SCRIPT_PREFIXES.iter().any(|p| script.starts_with(p))
        || script.contains(":config:prod")
        || script.ends_with(":prod")
        || script.ends_with("-prod")
}

/// A deploying script (or `publish`) that `npm`/`pnpm`/`yarn`/`bun` runs, and whether an option or a workspace sits
/// before its name (`pnpm -C dir deploy`, `npm -w ws run release`, `yarn workspace ws deploy`), where ask rules
/// anchored on `pnpm [run] [--silent] <script>` can't see it. Only the parsed script name counts, never its arguments.
fn pm_script(seg: &[String]) -> Option<(String, bool)> {
    let verb = pyfs::basename(seg.first()?);
    let with_value: &[&str] = match verb {
        "pnpm" => &["--filter", "-F", "-C", "--dir", "--filter-prod"],
        "npm" => &["--prefix", "-w", "--workspace"],
        "yarn" => &["--cwd"],
        "bun" => &["--cwd", "--filter", "-F"],
        _ => return None,
    };
    let args = &seg[1..];
    let (mut i, mut sub) = first_word(args, with_value)?;
    let mut moved = args[..i].iter().any(|a| a != "--silent");
    if verb == "yarn" && sub == "workspace" {
        let (j, _) = first_word(&args[i + 1..], &[])?;
        let (k, s) = first_word(&args[i + 1 + j + 1..], &[])?;
        i += 1 + j + 1 + k;
        sub = s;
        moved = true;
    }
    let script = if matches!(sub, "run" | "run-script") {
        let rest = &args[i + 1..];
        let (j, s) = first_word(rest, with_value)?;
        moved |= rest[..j].iter().any(|a| a != "--silent");
        s
    } else {
        sub
    };
    deploys(script).then(|| (script.to_string(), moved))
}

/// The command a package runner starts: `npx [-y] [-p pkg] X`, `bunx X`, `pnpm exec|dlx X`, `yarn [exec|dlx] X`,
/// `npm exec [--] X`.
fn runner_inner(seg: &[String]) -> Option<Vec<String>> {
    let verb = pyfs::basename(seg.first()?);
    let skip_opts = |from: usize| -> Option<usize> {
        let mut i = from;
        while i < seg.len() {
            let a = seg[i].as_str();
            if matches!(a, "-p" | "--package" | "-c" | "--call") {
                i += 2;
            } else if a == "--" {
                return Some(i + 1);
            } else if a.starts_with('-') {
                i += 1;
            } else {
                return Some(i);
            }
        }
        None
    };
    let start = match verb {
        "npx" | "pnpx" | "bunx" => skip_opts(1)?,
        "pnpm" | "npm" => match seg.get(1).map(String::as_str) {
            Some("exec" | "dlx" | "x") => skip_opts(2)?,
            _ => return None,
        },
        "yarn" => match seg.get(1).map(String::as_str) {
            Some("exec" | "dlx") => skip_opts(2)?,
            Some(w) if !w.starts_with('-') => 1,
            _ => return None,
        },
        _ => return None,
    };
    (start < seg.len()).then(|| seg[start..].to_vec())
}

/// `aws-vault exec PROFILE [options] [--] CMD…`: CMD.
fn aws_vault_inner(seg: &[String]) -> Option<Vec<String>> {
    if pyfs::basename(seg.first()?) != "aws-vault" || seg.get(1).map(String::as_str) != Some("exec")
    {
        return None;
    }
    let mut i = 2;
    let mut profile = false;
    while i < seg.len() {
        let a = seg[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a.starts_with('-') {
            i += if a.contains('=')
                || matches!(
                    a,
                    "--no-session" | "-n" | "--json" | "--server" | "--ecs-server"
                ) {
                1
            } else {
                2
            };
        } else if !profile {
            profile = true;
            i += 1;
        } else {
            break;
        }
    }
    (i < seg.len()).then(|| seg[i..].to_vec())
}

/// One wrapper layer off `seg`, if it has one.
pub(super) fn peel(seg: &[String]) -> Option<Vec<String>> {
    let inner = wrappers::argv_wrapper_inner(seg)
        .or_else(|| aws_vault_inner(seg))
        .or_else(|| runner_inner(seg))?;
    // `env VAR=x git push`: the assignments `env` sets aren't the command.
    Some(inner.into_iter().skip_while(|w| is_assignment(w)).collect())
}

/// The reason to ask for a simple command (as written, wrappers kept) that runs a write behind a wrapper or in a
/// string it runs, if it does.
pub(super) fn ask(raw: &[String]) -> Option<String> {
    let mut seg = raw.to_vec();
    let mut layers = 0;
    // Every layer peeled so far was rtk, which rewrites Claude's commands without changing what they do.
    let mut rtk_only = true;
    // Claude Code's rules for the script see past every layer peeled so far, and `permit` may answer them.
    let mut seen = true;
    for _ in 0..8 {
        if layers > 0 {
            // A push rtk passes on is judged by its target (`git_rules::push_target`), as the plain push is.
            if let Some(w) = write_of(&seg).filter(|w| !(rtk_only && w == "git push")) {
                return Some(reason(&w));
            }
            if let Some(w) = tf_script(&seg).filter(|_| !seen) {
                return Some(reason(&w));
            }
        } else if let Some((script, true)) = pm_script(&seg) {
            return Some(format!(
                "{REASON} ({} {script} with an option or workspace before the script name), where Claude Code's own ask rules can't see it. Approve if you meant to; otherwise run it from the package's folder.",
                pyfs::basename(&seg[0])
            ));
        }
        // Strings it runs (`bash -c "git push"`, `eval "aws s3 rm …"`): their commands, wrapped or not.
        for text in nested_commands(&seg) {
            let Ok(tokens) = lex_lines(&text) else {
                continue;
            };
            for inner in raw_segments(&tokens) {
                if inner.is_empty() {
                    continue;
                }
                if let Some(w) = write_of(&inner).or_else(|| tf_script(&inner)) {
                    return Some(reason(&w));
                }
                if let Some(r) = ask(&inner) {
                    return Some(r);
                }
            }
        }
        match peel(&seg) {
            Some(inner) if !inner.is_empty() => {
                let verb = seg.first().map_or("", |v| pyfs::basename(v));
                rtk_only &= verb == "rtk";
                seen &= SEEN_THROUGH.contains(&verb);
                seg = inner;
                layers += 1;
            }
            _ => return None,
        }
    }
    None
}

/// The reason to ask for text a shell runs from its stdin (`echo 'git push' | sh`), checked like a `bash -c` string.
pub(super) fn ask_text(text: &str) -> Option<String> {
    let tokens = lex_lines(text).ok()?;
    raw_segments(&tokens)
        .into_iter()
        .filter(|inner| !inner.is_empty())
        .find_map(|inner| {
            write_of(&inner)
                .or_else(|| tf_script(&inner))
                .map(|w| reason(&w))
                .or_else(|| ask(&inner))
        })
}

/// The reason to ask for a simple command that runs a write or deploy on another machine, in a container or from
/// code, if it does. `runs`: the command lines it runs (`wrappers::wrapped_commands`).
pub(super) fn hidden(seg: &[String], runs: &[String]) -> Option<String> {
    let through = seg
        .first()
        .is_some_and(|v| SEEN_THROUGH.contains(&pyfs::basename(v)));
    let write = |words: &[String]| {
        write_of(words)
            .filter(|w| w != "git push" && !w.contains(" batch-get-"))
            .or_else(|| tf_script(words).filter(|_| !through))
    };
    let in_text = |text: &String| {
        if arguments::only_local(text) {
            return None;
        }
        raw_segments(&lex_lines(text).ok()?)
            .iter()
            .filter(|words| !words.is_empty())
            .find_map(|words| write(words))
    };
    runs.iter()
        .find_map(in_text)
        .or_else(|| write_of(&wrappers::image_command(seg)?))
        .map(|w| reason(&w))
}

fn reason(what: &str) -> String {
    format!(
        "{REASON} ({what}), where Claude Code's own ask rules can't see it. Approve if you meant to; otherwise run it without the wrapper."
    )
}

#[cfg(test)]
mod tests {
    use super::ask;

    fn words(s: &str) -> Vec<String> {
        super::super::raw_segments(&super::super::lex_lines(s).unwrap()).remove(0)
    }

    #[test]
    fn wrapped_writes_ask() {
        for c in [
            "timeout 60 git push origin main",
            "nice -n 10 git -C repo push",
            "env GIT_SSH_COMMAND=x git push",
            "aws-vault exec prod -- aws ec2 terminate-instances --instance-ids i-1",
            "aws-vault exec prod aws s3 rm s3://b/k",
            "timeout 9 aws --profile p --region r s3 sync . s3://b",
            "nohup aws lambda invoke --function-name f out.json",
            "npx sls deploy --stage prod",
            "npx -y serverless remove",
            "pnpm exec terraform apply -auto-approve",
            "pnpm dlx tofu destroy",
            "yarn sls deploy",
            "timeout 600 terragrunt run-all apply",
            "nice terraform workspace delete old",
            "bash -c 'git push --force-with-lease'",
            "sh -c \"aws s3 cp x s3://b/\"",
            "bash -c 'timeout 5 git push'",
            "xargs -I{} aws ssm send-command --instance-ids {}",
            "env AWS_PROFILE=x eb deploy prod-env",
            "bash -c 'sls deploy'",
            "timeout 60 docker push repo/img:1",
            "npx cdk deploy --all",
            "npx copilot svc deploy --env prod",
            "pnpm exec pulumi up --yes",
            "timeout 600 pnpm publish",
            "nice pnpm run deploy:staging",
            "timeout 60 npm run release",
            "env FOO=1 yarn build:prod",
            // An option or workspace before the script name, no wrapper.
            "pnpm -C services/api deploy:prod",
            "pnpm --dir api run sls-deploy",
            "pnpm --filter api deploy",
            "pnpm -F api run release",
            "pnpm --filter=api remove:prod:all",
            "pnpm -r publish",
            "pnpm --recursive run deploy",
            "npm --prefix api run deploy",
            "npm -w api run db:sync:prod",
            "npm --workspace api run create-cert:prod",
            "yarn --cwd api deploy",
            "yarn workspace api deploy",
            "yarn workspace api run sls-remove",
            "pnpm -C api run app:config:prod",
            "pnpm -C api update-api:prod-eu",
        ] {
            assert!(ask(&words(c)).is_some(), "{c}");
        }
    }

    #[test]
    fn text_a_shell_reads_from_stdin() {
        assert!(super::ask_text("git push origin main").is_some());
        assert!(super::ask_text("cd x && timeout 5 aws s3 rm s3://b/k").is_some());
        assert!(super::ask_text("git status").is_none());
    }

    #[test]
    fn reads_and_plain_forms_pass() {
        for c in [
            // Plain forms: Claude Code's own ask rules see these.
            "git push origin main",
            "aws s3 rm s3://b/k",
            "terraform apply",
            // Reads behind a wrapper.
            "timeout 9 git status",
            "nice git -C repo log --oneline",
            "aws-vault exec prod -- aws s3 ls",
            "timeout 9 aws ec2 describe-instances",
            "timeout 9 aws logs filter-log-events --log-group-name g",
            "rtk bypass aws dynamodb query --table-name t",
            "env AWS_PROFILE=x aws dynamodb scan --table-name t",
            "bash -c 'aws dynamodb scan --table-name t'",
            "npx sls print",
            "npx sls invoke local -f fn",
            "pnpm exec terraform plan",
            "pnpm exec tofu validate",
            "timeout 9 terragrunt run-all plan",
            "bash -c 'git fetch origin'",
            "sh -c 'aws sts get-caller-identity'",
            "yarn test",
            "pnpm install",
            "timeout 9 eb status",
            "timeout 9 docker build -t x .",
            "npx cdk diff",
            "pnpm exec pulumi preview",
            "nice pnpm run build",
            "timeout 60 pnpm test --filter api",
            // Anchored forms the managed rules match, and script names only: never quoted arguments.
            "pnpm deploy:prod",
            "pnpm run deploy",
            "pnpm --silent run release",
            "pnpm run --silent deploy",
            "npm run deploy",
            "yarn deploy",
            "pnpm commit -m \"feat: deploys the api\"",
            "pnpm observe logs \"release notes\"",
            "pnpm -C api commit -m \"deploys\"",
            "pnpm --filter api observe \"release\"",
            "yarn workspace api test",
            "npm -w api run build",
            "pnpm -C api run init:staging",
        ] {
            let got = ask(&words(c));
            if c == "npx sls invoke local -f fn" {
                // `invoke local` runs the function on this Mac; the managed rule asks for every invoke, so this does too.
                assert!(got.is_some(), "{c}");
            } else {
                assert!(got.is_none(), "{c}: {got:?}");
            }
        }
    }
}
