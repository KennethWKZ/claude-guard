//! Operations on things outside the project (Rust only).
//!
//! Blocked (`block`): no routine agent need, and the harm can't be undone.
//! - Deleting a hosted repository: `gh repo delete`, `glab repo|project delete`, `gh api -X DELETE repos/O/R`,
//!   `glab api -X DELETE projects/ID`, `curl -X DELETE` on the same API paths.
//! - Unpublishing a package: `npm unpublish|deprecate` (also run through `npx`, `pnpm dlx`, `yarn exec`, `bunx`),
//!   `gem yank`, `cargo yank`. A package script that does it (`npm run retire`) is not followed.
//! - Shutting down, restarting or suspending the machine: `shutdown`, `reboot`, `halt`, `poweroff`, `init 0|6`,
//!   `systemctl reboot|poweroff|halt|suspend|…`, `fdesetup authrestart`, osascript `restart`/`shut down`.
//! - `chmod|chown|chgrp -R` on a `.git` folder.
//! - On a server only (through SSM, `server_damage`): deleting users, flushing or disabling the firewall, removing
//!   packages, `pkill|killall -9`, emptying a file outside a temp folder (`truncate -s 0`, `> /path`).
//!
//! Asked (`ask`): sometimes the job, so the dialog lets the user approve the exact command.
//! - Hosted project data: `gh release|cache|secret|variable|label|run|gist|issue|ssh-key|gpg-key|codespace delete`,
//!   `gh workflow disable`, `gh repo deploy-key delete`, `glab release|variable|ssh-key|deploy-key|label|schedule
//!   delete`, and `gh|glab api -X DELETE` on any other path, except branch deletes (`…/git/refs/heads/*`,
//!   `…/repository/branches/*`), which branch hygiene needs.
//! - What starts at login or boot: writes into `LaunchAgents`, `LaunchDaemons`, `~/.config/autostart`, systemd unit
//!   folders and cron folders (the real home only), `launchctl load|bootstrap|enable|submit`, `systemctl
//!   enable|disable|edit|link|preset|reenable|set-default|unmask|…`, osascript login items; `crontab FILE|-|-r|-e`.
//! - Stopping services: `launchctl bootout|unload|kill|disable|remove|stop`, `systemctl stop|isolate|mask|kill`,
//!   `service NAME stop`.
//! - Containers: volume deletes (`volume rm|prune`, `compose down|rm -v`, `system prune --volumes`, `podman
//!   system|machine reset`); stopping or removing every container (`docker stop $(docker ps -q)`, `docker ps -q |
//!   xargs docker rm -f`, `podman stop --all`); `rm -f` of a running container whose restart policy brings it back
//!   (`always`, `unless-stopped`), read with `docker inspect` under the git checks' timeout and budget, asking when it
//!   can't tell. One container stopped or killed, a stopped one removed, `compose down` without `-v`: allowed.
//! - Kubernetes: `kubectl|oc delete` of namespaces, nodes, persistent volumes or CRDs, with `--all`, `-A` or
//!   `--raw`; `eksctl delete cluster`. Dry runs and help aren't.
//! - Cloud storage and backups: `aws s3 rm`, `aws s3 sync --delete`, `s3cmd del`, `gsutil rm`, `gsutil rsync -d`,
//!   `gcloud storage rm`, `gcloud storage rsync --delete-unmatched-destination-objects`, `az storage blob
//!   delete-batch`, `azcopy rm|sync --delete-destination`, `rclone delete|purge`, `rclone sync` to a remote, `borg
//!   delete`; snapshots: `restic forget`, `kopia snapshot delete --delete`, `pgbackrest expire`,
//!   `tmutil delete`, `duplicity remove-* --force`, `btrfs subvolume delete`, `zfs rollback -r`, `velero backup delete`.
//! - Secret stores: `doppler projects|environments|configs delete`, `vault secrets disable`, `vault kv metadata
//!   delete`, `vault kv destroy`, `op vault delete`, `az keyvault … purge`.

use std::sync::LazyLock;

use regex::Regex;

use super::infra::{AWS_VALUE, last_bool, tool_words};
use super::wrappers::skip_opts;
use super::{pyfs, re};

const HANDOVER: &str = "Ask the user to run it themselves with ! if they mean it.";

static EVERY_SUB: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\b(?:docker|podman|nerdctl)\s+(?:container\s+)?(?:stop|kill|rm)\b[^;&|\n]*?(?:\$\(|`)\s*(?:docker|podman|nerdctl)\s+(?:container\s+)?(?:ps|ls)\b([^)`]*)",
    )
});
static EVERY_PIPE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\b(?:docker|podman|nerdctl)\s+(?:container\s+)?(?:ps|ls)\b([^|;&\n]*)\|[^;&\n]*?\bxargs\b[^;&|\n]*?\b(?:docker|podman|nerdctl)\s+(?:container\s+)?(?:stop|kill|rm)\b",
    )
});
/// A `ps` filter that picks containers by what they are, not their state.
static TARGETED: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?:--filter[= ]|-f\s*)['\x22]?(?:name|label|ancestor|id|network|volume|publish|expose|before|since)=",
    )
});
static LOGIN_ITEM: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\bmake\s+(?:new\s+)?login\s+item\b"));
static OSA_HALT: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)\btell\s+app(?:lication)?\s+(?:"|\\")?(?:System Events|Finder|loginwindow)(?:"|\\")?\s+to\s+(?:restart|shut\s*down|sleep)\b"#,
    )
});

/// The text before the `in` of an open `case WORD in`.
static CASE_OPEN: LazyLock<Regex> =
    // INFALLIBLE: a constant pattern, checked by the module's pattern test.
    LazyLock::new(|| Regex::new(r"(?:^|[\s;&|(])case\s+\S+\s+$").unwrap());

/// A `case WORD in` in the command.
static CASE_IN: LazyLock<Regex> =
    // INFALLIBLE: a constant pattern, checked by the module's pattern test.
    LazyLock::new(|| Regex::new(r"(?:^|[\s;&|(])case\s+\S+\s+in\b").unwrap());

/// Whether every `word)` in `command` stands where a `case` pattern can: after the `in` of `case X in`, after an
/// arm's end (`;;`, `;&`, `;;&`), or after another pattern and `|`, each with an optional `(`. Elsewhere `(word)`
/// is a subshell that runs it (`case x in y) ;; esac; (reboot)`).
fn case_pattern(command: &str, word: &str) -> bool {
    // An empty word (`"")`) would match everywhere without moving on.
    if word.is_empty() {
        return false;
    }
    let b = command.as_bytes();
    let mut found = false;
    let mut from = 0;
    while let Some(off) = command[from..].find(word) {
        if super::past_deadline() {
            return false;
        }
        let at = from + off;
        from = at + word.len();
        let mut end = from;
        let quote = (at > 0 && matches!(b[at - 1], b'"' | b'\'')).then(|| b[at - 1]);
        if let Some(q) = quote {
            if b.get(end) != Some(&q) {
                continue;
            }
            end += 1;
        }
        while matches!(b.get(end), Some(b' ' | b'\t')) {
            end += 1;
        }
        if b.get(end) != Some(&b')') {
            continue;
        }
        let start = at - usize::from(quote.is_some());
        if start > 0 && !matches!(b[start - 1], b' ' | b'\t' | b'\n' | b'(' | b'|' | b';') {
            continue;
        }
        found = true;
        if !pattern_start(command, start) {
            return false;
        }
    }
    found
}

/// Whether a `case` pattern may begin at byte `at` of `command` (see `case_pattern`).
fn pattern_start(command: &str, at: usize) -> bool {
    let mut before = command[..at].trim_end_matches([' ', '\t']);
    before = before.strip_suffix('(').unwrap_or(before);
    // Blank and comment lines between an arm's end and the next pattern.
    loop {
        let t = before.trim_end();
        let line_start = t.rfind('\n').map_or(0, |i| i + 1);
        if t[line_start..].trim_start().starts_with('#') {
            before = &t[..line_start];
        } else {
            before = t;
            break;
        }
    }
    if before.ends_with(";;") || before.ends_with(";&") || before.ends_with(";;&") {
        return true;
    }
    if let Some(rest) = before.strip_suffix("in") {
        return CASE_OPEN.is_match(rest);
    }
    if let Some(rest) = before.strip_suffix('|') {
        // An alternative: the word before `|` must itself stand at a pattern's start.
        let rest = rest.trim_end_matches([' ', '\t']);
        let w = rest
            .rfind([' ', '\t', '\n', '(', ';', '|'])
            .map_or(0, |i| i + 1);
        return w < rest.len() && pattern_start(command, w);
    }
    false
}

fn verb(seg: &[String]) -> &str {
    seg.first().map_or("", |w| pyfs::basename(w))
}

/// The block reason for a command in `segs` with no routine agent need and lasting harm.
pub(super) fn block(segs: &[(Vec<String>, String)], command: &str) -> Option<String> {
    let has_case = CASE_IN.is_match(command);
    segs.iter().find_map(|(seg, sep)| {
        if seg.is_empty() {
            return None;
        }
        // A `case` pattern on its own line (`  reboot) MODE=…;;`) reads as one word ended by `)`, not a command.
        if has_case && sep == ")" && seg.len() == 1 && case_pattern(command, &seg[0]) {
            return None;
        }
        if let Some(Hosted::Repo(what)) = hosted(seg) {
            return Some(format!(
                "deletes a hosted repository and everything in it ({what}); it can't be undone. {HANDOVER}"
            ));
        }
        if let Some(what) = unpublish(seg, command) {
            return Some(format!(
                "unpublishes, deprecates or yanks a published package ({what}), which breaks everyone who installs it. {HANDOVER}"
            ));
        }
        if let Some(what) = halt(seg) {
            let target = if super::ssm::server_mode() {
                "the server"
            } else {
                "this machine"
            };
            return Some(format!(
                "shuts down, restarts or suspends {target} ({what}). {HANDOVER}"
            ));
        }
        git_internals(seg).map(|what| {
            format!(
                "changes permissions throughout a .git folder ({what}), which can leave the repository unreadable. {HANDOVER}"
            )
        })
    })
}

/// On a server (through SSM): the reason when a command changes an `authorized_keys` file, which decides who can log
/// in. Reading one is fine.
pub(super) fn auth_keys_change(segs: &[(Vec<String>, String)]) -> Option<String> {
    segs.iter().find_map(|(seg, _)| {
        let mut paths = written_paths(seg);
        if matches!(
            verb(seg),
            "rm" | "unlink" | "chmod" | "chown" | "chgrp" | "truncate" | "shred" | "ln" | "mv"
        ) {
            paths.extend(seg[1..].iter().filter(|a| !a.starts_with('-')).cloned());
        }
        paths
            .into_iter()
            .find(|p| {
                let name = p.trim_matches(['"', '\'']).rsplit('/').next().unwrap_or("");
                name == "authorized_keys" || name == "authorized_keys2"
            })
            .map(|p| {
                format!(
                    "changes an authorized_keys file ({p}), which decides who can log in. {HANDOVER}"
                )
            })
    })
}

/// On a server (through SSM): the reason when a command destroys the server's state, which this Mac's rules don't
/// cover: deleting users, flushing or disabling the firewall, removing packages, killing processes with SIGKILL,
/// emptying a file that isn't in a temp folder (`truncate -s 0`, `> /path`, `: > /path`).
pub(super) fn server_damage(segs: &[(Vec<String>, String)]) -> Option<String> {
    segs.iter().find_map(|(seg, _)| {
        let v = verb(seg);
        let args = &seg[1..];
        let has = |w: &[&str]| args.iter().any(|a| w.contains(&a.as_str()));
        let pos: Vec<&str> = args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        let what = match v {
            "userdel" | "deluser" | "delgroup" | "groupdel" => Some(v.to_string()),
            "iptables" | "ip6tables" | "iptables-legacy" | "iptables-nft"
                if args.iter().any(|a| {
                    matches!(a.as_str(), "-F" | "-X" | "--flush" | "--delete-chain")
                        || (a.starts_with('-') && !a.starts_with("--") && (a.contains('F') || a.contains('X')))
                }) =>
            {
                Some(format!("{v} --flush"))
            }
            "nft" if pos.starts_with(&["flush", "ruleset"]) => Some("nft flush ruleset".into()),
            "ufw" if matches!(pos.first(), Some(&("disable" | "reset"))) => {
                Some(format!("ufw {}", pos[0]))
            }
            "apt" | "apt-get" | "aptitude"
                if matches!(pos.first(), Some(&("purge" | "remove" | "autoremove"))) =>
            {
                Some(format!("{v} {}", pos[0]))
            }
            "yum" | "dnf" | "microdnf" if matches!(pos.first(), Some(&("remove" | "erase" | "autoremove"))) => {
                Some(format!("{v} {}", pos[0]))
            }
            "dpkg" if has(&["-r", "-P", "--remove", "--purge"]) => Some("dpkg --remove".into()),
            "rpm" if has(&["-e", "--erase"]) => Some("rpm --erase".into()),
            "truncate"
                if args.iter().enumerate().any(|(i, a)| {
                    a == "-s0"
                        || a == "--size=0"
                        || ((a == "-s" || a == "--size") && args.get(i + 1).is_some_and(|n| n == "0"))
                }) =>
            {
                Some("truncate -s 0".into())
            }
            "pkill" | "killall"
                if args.iter().enumerate().any(|(i, a)| {
                    matches!(a.as_str(), "-9" | "-KILL" | "-SIGKILL" | "--signal=KILL" | "--signal=9")
                        || ((a == "-s" || a == "--signal")
                            && args
                                .get(i + 1)
                                .is_some_and(|n| matches!(n.as_str(), "9" | "KILL" | "SIGKILL")))
                }) =>
            {
                Some(format!("{v} -9"))
            }
            _ => None,
        };
        what.or_else(|| emptied(seg)).map(|what| {
            format!(
                "destroys server state ({what}): users, firewall rules, packages, running services or file contents can't be brought back from here. {HANDOVER}"
            )
        })
    })
}

/// `> /path`, `: > /path`, `true > /path`, `cat /dev/null > /path`, `echo -n > /path`: a file emptied, unless it is
/// in a temp folder or a device.
fn emptied(seg: &[String]) -> Option<String> {
    let at = seg.iter().position(|w| w == ">" || w == ">|")?;
    let target = seg.get(at + 1)?;
    let before: Vec<&str> = seg[..at].iter().map(String::as_str).collect();
    let empties = matches!(
        before.as_slice(),
        [] | [":"] | ["true"] | ["cat", "/dev/null"] | ["echo", "-n"] | ["printf", ""]
    );
    let temp = ["/tmp/", "/var/tmp/", "/dev/", "/private/tmp/"]
        .iter()
        .any(|t| target.starts_with(t))
        || super::TEMP_ITEM.is_match(target);
    (empties && !temp).then(|| format!("> {target}"))
}

/// The approval reason for a command in `segs` that is sometimes the job but risky. `command`: the command text;
/// `cwd`: the hook's folder, for relative paths it writes.
pub(super) fn ask(
    segs: &[(Vec<String>, String)],
    homes: &[Option<String>],
    command: &str,
    cwd: Option<&str>,
) -> Option<String> {
    let startup_words = [
        "LaunchAgents",
        "LaunchDaemons",
        "autostart",
        "systemd",
        "cron",
        "init.d",
        "rc.local",
        "periodic",
    ]
    .iter()
    .any(|w| command.contains(w));
    for (k, (seg, _)) in segs.iter().enumerate() {
        if seg.is_empty() {
            continue;
        }
        let home = homes.get(k).cloned().flatten();
        let found = match hosted(seg) {
            Some(Hosted::Data(what)) => Some(format!(
                "deletes hosted project data ({what}); releases, secrets, keys and the like can't be restored. Approve if you meant to."
            )),
            _ => None,
        }
        .or_else(|| startup(seg, startup_words, cwd, home.as_deref()))
        .or_else(|| containers(seg))
        .or_else(|| cluster(seg).map(|what| format!(
            "deletes cluster-wide Kubernetes resources ({what}). Approve if you meant to; check the context first (kubectl config current-context)."
        )))
        .or_else(|| storage(seg, command))
        .or_else(|| secret_store(seg).map(|what| format!(
            "deletes secrets or a secret store for good ({what}). Approve if you meant to."
        )));
        if found.is_some() {
            return found;
        }
    }
    every_container(segs, command).or_else(|| {
        segs.iter()
            .find_map(|(seg, _)| running_removed(seg, command))
    })
}

/// Command strings a package runner runs (`npm exec -c 'CMD'`, `npx -c 'CMD'`), for the nested check.
pub(super) fn nested(seg: &[String]) -> Vec<String> {
    let v = verb(seg);
    let runs = v == "npx" || (v == "npm" && seg.iter().any(|w| w == "exec" || w == "x"));
    if !runs {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (i, a) in seg.iter().enumerate().skip(1) {
        if a == "-c" || a == "--call" {
            out.extend(seg.get(i + 1).cloned());
        } else if let Some(v) = a.strip_prefix("--call=") {
            out.push(v.to_string());
        }
    }
    out
}

/// What a hosted-git command deletes: the repository itself, or other project data.
enum Hosted {
    Repo(String),
    Data(String),
}

/// pflag-style words: `short_val` letters take the rest of their cluster (`-XDELETE`, `-X=DELETE`) or the next
/// word as their value, `long_val` options the next word unless written `--name=value`. Returns the positional
/// words and the (option, value) pairs in order; long options come back without their `--`.
fn pflag<'a>(
    args: &'a [String],
    short_val: &str,
    long_val: &[&str],
) -> (Vec<&'a str>, Vec<(String, String)>) {
    let mut pos = Vec::new();
    let mut vals = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            pos.extend(args[i + 1..].iter().map(String::as_str));
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            match long.split_once('=') {
                Some((k, v)) => vals.push((k.to_string(), v.to_string())),
                None if long_val.contains(&long) => {
                    vals.push((
                        long.to_string(),
                        args.get(i + 1).cloned().unwrap_or_default(),
                    ));
                    i += 1;
                }
                None => vals.push((long.to_string(), "true".into())),
            }
        } else if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) {
            for (at, c) in cluster.char_indices() {
                let after = &cluster[at + c.len_utf8()..];
                if short_val.contains(c) {
                    let v = if after.is_empty() {
                        i += 1;
                        args.get(i).cloned().unwrap_or_default()
                    } else {
                        after.strip_prefix('=').unwrap_or(after).to_string()
                    };
                    vals.push((c.to_string(), v));
                    break;
                }
                if let Some(v) = after.strip_prefix('=') {
                    vals.push((c.to_string(), v.to_string()));
                    break;
                }
                vals.push((c.to_string(), "true".into()));
            }
        } else {
            pos.push(a);
        }
        i += 1;
    }
    (pos, vals)
}

fn truthy(v: &str) -> bool {
    !matches!(
        v.to_ascii_lowercase().as_str(),
        "false" | "0" | "f" | "no" | "off"
    )
}

/// Whether the last of the help options was given and true.
fn asks_help(vals: &[(String, String)], names: &[&str]) -> bool {
    vals.iter()
        .rev()
        .find(|(k, _)| names.contains(&k.as_str()))
        .is_some_and(|(_, v)| truthy(v))
}

const GH_SHORT_VAL: &str = "RXHfFqtpLeaobmw";
const GH_LONG_VAL: &[&str] = &[
    "form",
    "repo",
    "hostname",
    "method",
    "header",
    "field",
    "raw-field",
    "jq",
    "template",
    "preview",
    "input",
    "cache",
    "env",
    "org",
    "app",
    "limit",
    "ref",
    "body",
    "output",
];

/// gh and glab deletes of repositories and project data; curl deletes on the same APIs.
fn hosted(seg: &[String]) -> Option<Hosted> {
    let tool = verb(seg);
    if !matches!(tool, "gh" | "glab" | "curl") {
        return None;
    }
    let args = &seg[1..];
    if tool == "curl" {
        return curl_repo_delete(args).map(Hosted::Repo);
    }
    let (pos, vals) = pflag(args, GH_SHORT_VAL, GH_LONG_VAL);
    if asks_help(&vals, &["help", "h"]) {
        return None;
    }
    let p: Vec<&str> = pos.iter().take(3).copied().collect();
    if p.first() == Some(&"api") {
        return api_delete(tool, &pos[1..], &vals);
    }
    let what = |n: usize| format!("{tool} {}", p[..n].join(" "));
    let gh = tool == "gh";
    match p.as_slice() {
        ["repo", "delete", ..] => Some(Hosted::Repo(what(2))),
        ["project", "delete", ..] if !gh => Some(Hosted::Repo(what(2))),
        ["repo", "deploy-key", "delete" | "remove"] => Some(Hosted::Data(what(3))),
        [
            "release" | "cache" | "secret" | "variable" | "label" | "run" | "gist" | "issue"
            | "ssh-key" | "gpg-key" | "codespace" | "project",
            "delete" | "delete-asset" | "remove",
            ..,
        ] if gh => Some(Hosted::Data(what(2))),
        ["workflow", "disable", ..] if gh => Some(Hosted::Data(what(2))),
        [
            "release" | "variable" | "ssh-key" | "deploy-key" | "label" | "schedule",
            "delete" | "remove",
            ..,
        ] if !gh => Some(Hosted::Data(what(2))),
        _ => None,
    }
}

/// What merges a pull request: `gh|gh-axi pr merge`, `glab mr merge`, and the same through `gh api` and GraphQL.
pub(super) fn merges(segs: &[(Vec<String>, String)]) -> Option<String> {
    segs.iter().find_map(|(seg, _)| {
        let tool = verb(seg);
        if !matches!(tool, "gh" | "gh-axi" | "glab") {
            return None;
        }
        let (pos, vals) = pflag(&seg[1..], GH_SHORT_VAL, GH_LONG_VAL);
        if asks_help(&vals, &["help", "h"]) {
            return None;
        }
        match pos.as_slice() {
            ["pr" | "mr", "merge", ..] => Some(format!("{tool} {} merge", pos[0])),
            ["api", "graphql", ..] => vals
                .iter()
                .any(|(_, v)| {
                    let v = v.to_ascii_lowercase();
                    v.contains("mergepullrequest")
                        || v.contains("pullrequestautomerge")
                        || v.contains("enqueuepullrequest")
                })
                .then(|| format!("{tool} api graphql")),
            ["api", endpoint, ..] => {
                let method = vals.iter().rev().find(|(k, _)| k == "X" || k == "method");
                let sends = vals.iter().any(|(k, _)| {
                    matches!(k.as_str(), "f" | "F" | "field" | "raw-field" | "input")
                });
                if method.map_or(!sends, |(_, m)| m.eq_ignore_ascii_case("GET")) {
                    return None;
                }
                let parts = api_path(endpoint);
                let p: Vec<&str> = parts.iter().map(String::as_str).collect();
                matches!(
                    p.as_slice(),
                    ["repos", _, _, "pulls", _, "merge"] | ["repos", _, _, "merges"]
                )
                .then(|| format!("{tool} api {endpoint}"))
            }
            _ => None,
        }
    })
}

/// `gh|glab api` with method DELETE: the repository itself, other data, or a branch (allowed).
fn api_delete(tool: &str, pos: &[&str], vals: &[(String, String)]) -> Option<Hosted> {
    let method = vals
        .iter()
        .rev()
        .find(|(k, _)| k == "X" || k == "method")
        .map(|(_, v)| v.to_ascii_uppercase());
    if method.as_deref() != Some("DELETE") {
        return None;
    }
    let endpoint = pos.first()?;
    let parts = api_path(endpoint);
    let p: Vec<&str> = parts.iter().map(String::as_str).collect();
    let what = format!("{tool} api -X DELETE {endpoint}");
    if tool == "gh" {
        match p.as_slice() {
            ["repos", _, _] => Some(Hosted::Repo(what)),
            ["repos", _, _, "git", "refs", "heads", _, ..] => None,
            _ => Some(Hosted::Data(what)),
        }
    } else {
        match p.as_slice() {
            ["projects", _] => Some(Hosted::Repo(what)),
            ["projects", rest @ ..] if rest.iter().all(|s| s.starts_with(':')) => {
                Some(Hosted::Repo(what))
            }
            ["projects", _, "repository", "branches", _, ..] => None,
            _ => Some(Hosted::Data(what)),
        }
    }
}

/// An API path's segments, without a scheme and host, an `api/v3`/`api/v4` prefix, a query or a fragment.
fn api_path(endpoint: &str) -> Vec<String> {
    let mut e = endpoint;
    if let Some(rest) = e
        .strip_prefix("https://")
        .or_else(|| e.strip_prefix("http://"))
        .or_else(|| e.strip_prefix("HTTPS://"))
    {
        e = rest.split_once('/').map_or("", |(_, p)| p);
    }
    let e = e.split(['?', '#']).next().unwrap_or("");
    let mut parts: Vec<String> = e
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if parts.first().is_some_and(|p| p == "api") && parts.len() > 1 {
        parts.drain(..2);
    }
    parts
}

/// `curl -X DELETE` on a GitHub repository or a GitLab project.
fn curl_repo_delete(args: &[String]) -> Option<String> {
    let mut method = None;
    let mut urls = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-X" || a == "--request" {
            method = args.get(i + 1).map(|m| m.to_ascii_uppercase());
            i += 1;
        } else if let Some(m) = a.strip_prefix("--request=") {
            method = Some(m.to_ascii_uppercase());
        } else if let Some(m) = a.strip_prefix("-X").filter(|m| !m.is_empty()) {
            method = Some(m.to_ascii_uppercase());
        } else if a == "--url" {
            urls.extend(args.get(i + 1).cloned());
            i += 1;
        } else if a.starts_with("http://") || a.starts_with("https://") {
            urls.push(a.to_string());
        }
        i += 1;
    }
    if method.as_deref() != Some("DELETE")
        || args
            .iter()
            .any(|a| a == "--help" || a == "-h" || a.starts_with("--request-target"))
    {
        return None;
    }
    urls.into_iter().find_map(|u| {
        let parts = api_path(&u);
        let p: Vec<&str> = parts.iter().map(String::as_str).collect();
        let github = u.contains("api.github.com") || u.contains("/api/v3/");
        match p.as_slice() {
            ["repos", _, _] if github => Some(format!("curl -X DELETE {u}")),
            ["projects", _] if u.contains("/api/v4/") => Some(format!("curl -X DELETE {u}")),
            _ => None,
        }
    })
}

/// npm options that take the next word as their value.
const NPM_VALUE: &[&str] = &[
    "--registry",
    "--otp",
    "--prefix",
    "-C",
    "--workspace",
    "-w",
    "--cache",
    "--loglevel",
    "--userconfig",
    "--tag",
    "--access",
    "--scope",
    "--package",
    "-p",
    "--cwd",
];

/// Whether npm runs as a dry run: the last of `--dry-run[=v]` / `--no-dry-run` (`--dry-run false` takes the next
/// word as its value), else `npm_config_dry_run=true|1` in the command.
fn npm_dry(args: &[String], command: &str) -> bool {
    let mut dry = None;
    for (i, a) in args.iter().enumerate() {
        if a == "--dry-run" {
            dry = Some(!args.get(i + 1).is_some_and(|n| n == "false"));
        } else if let Some(v) = a.strip_prefix("--dry-run=") {
            dry = Some(matches!(v, "true" | "1"));
        } else if a == "--no-dry-run" {
            dry = Some(false);
        }
    }
    dry.unwrap_or_else(|| {
        let lower = command.to_ascii_lowercase();
        [
            "npm_config_dry_run=true",
            "npm_config_dry_run=1 ",
            "npm_config_dry_run='true'",
            "npm_config_dry_run=\"true\"",
        ]
        .iter()
        .any(|e| lower.contains(e))
    })
}

/// `npm unpublish|deprecate` (wherever a runner puts npm), `gem yank`, `cargo yank`.
fn unpublish(seg: &[String], command: &str) -> Option<String> {
    let v = verb(seg);
    let name = |w: &str| -> String {
        let b = pyfs::basename(w);
        b.split('@').next().unwrap_or(b).to_string()
    };
    match v {
        "gem" => {
            let (pos, vals) = pflag(
                &seg[1..],
                "vpk",
                &["version", "platform", "host", "key", "otp"],
            );
            (pos.first() == Some(&"yank") && !asks_help(&vals, &["help", "h"]))
                .then(|| "gem yank".into())
        }
        "cargo" => {
            let (pos, vals) = pflag(
                &seg[1..],
                "Z",
                &["vers", "version", "index", "registry", "token"],
            );
            let pos: Vec<&str> = pos.into_iter().filter(|p| !p.starts_with('+')).collect();
            (pos.first() == Some(&"yank")
                && !vals.iter().any(|(k, v)| k == "undo" && truthy(v))
                && !asks_help(&vals, &["help", "h"]))
            .then(|| "cargo yank".into())
        }
        _ if matches!(
            name(&seg[0]).as_str(),
            "npm" | "pnpm" | "yarn" | "bun" | "npx" | "pnpx" | "bunx"
        ) =>
        {
            for j in 0..seg.len() {
                let pm = name(&seg[j]);
                if !matches!(pm.as_str(), "npm" | "pnpm" | "yarn" | "bun") {
                    continue;
                }
                let mut k = j + 1;
                while k < seg.len() && seg[k].starts_with('-') {
                    if NPM_VALUE.contains(&seg[k].as_str()) {
                        k += 1;
                    }
                    k += 1;
                }
                if let Some(sub @ ("unpublish" | "deprecate")) = seg.get(k).map(String::as_str) {
                    if !seg.iter().any(|a| a == "--help" || a == "-h")
                        && !npm_dry(&seg[k..], command)
                    {
                        return Some(format!("{pm} {sub}"));
                    }
                }
            }
            None
        }
        _ => None,
    }
}

/// Commands that shut down, restart or suspend the machine.
fn halt(seg: &[String]) -> Option<String> {
    let v = verb(seg);
    let args = &seg[1..];
    // `shutdown -h` halts; elsewhere `-h` is help.
    let helped = || {
        args.iter()
            .any(|a| a == "--help" || (a == "-h" && v != "shutdown"))
    };
    match v {
        "shutdown" => {
            // -c cancels a scheduled shutdown; -k (BSD) only warns.
            (!helped() && !args.iter().any(|a| a == "-c" || a == "-k" || a == "--help"))
                .then(|| "shutdown".into())
        }
        // `-w`/`--wtmp-only` only writes the log record.
        "reboot" | "halt" | "poweroff" => (!helped()
            && !args.iter().any(|a| a == "--wtmp-only" || a == "-w"))
        .then(|| v.to_string()),
        "init" | "telinit" => args
            .iter()
            .find(|a| matches!(a.as_str(), "0" | "6"))
            .map(|r| format!("{v} {r}")),
        "systemctl" => {
            let (pos, vals) = systemctl_words(args);
            if asks_help(&vals, &["help", "h"]) || asks_help(&vals, &["dry-run"]) {
                return None;
            }
            pos.first()
                .filter(|p| {
                    matches!(
                        **p,
                        "reboot"
                            | "poweroff"
                            | "halt"
                            | "kexec"
                            | "soft-reboot"
                            | "suspend"
                            | "hibernate"
                            | "hybrid-sleep"
                            | "suspend-then-hibernate"
                    )
                })
                .map(|p| format!("systemctl {p}"))
        }
        "fdesetup" => (args.first().is_some_and(|a| a == "authrestart"))
            .then(|| "fdesetup authrestart".into()),
        "osascript" => {
            let code = args.join(" ");
            OSA_HALT
                .is_match(&code)
                .then(|| "osascript restart or shut down".into())
        }
        _ => None,
    }
}

fn systemctl_words(args: &[String]) -> (Vec<&str>, Vec<(String, String)>) {
    pflag(
        args,
        "HMtpsno",
        &[
            "host",
            "machine",
            "type",
            "property",
            "signal",
            "lines",
            "output",
            "state",
            "root",
            "when",
            "preset-mode",
            "kill-whom",
            "kill-value",
            "what",
            "boot-loader-entry",
            "job-mode",
            "drop-in",
        ],
    )
}

/// `chmod|chown|chgrp -R` on a `.git` folder or inside one.
fn git_internals(seg: &[String]) -> Option<String> {
    let v = verb(seg);
    if !matches!(v, "chmod" | "chown" | "chgrp") {
        return None;
    }
    let args = &seg[1..];
    let recursive = args.iter().take_while(|a| *a != "--").any(|a| {
        a == "--recursive" || (a.starts_with('-') && !a.starts_with("--") && a.contains('R'))
    });
    if !recursive {
        return None;
    }
    // Granting permissions (`chmod -R u+w .git/objects`) repairs rather than breaks.
    if v == "chmod" {
        let mode = args.iter().find(|a| !a.starts_with('-'))?;
        if !mode.chars().all(|c| c.is_ascii_digit()) && !mode.contains(['-', '=']) {
            return None;
        }
    }
    args.iter()
        .filter(|a| !a.starts_with('-'))
        .find(|a| {
            let a = a.trim_end_matches('/');
            a == ".git" || a.ends_with("/.git") || a.starts_with(".git/") || a.contains("/.git/")
        })
        .map(|t| format!("{v} -R {t}"))
}

/// Login and boot items, scheduled jobs and services.
fn startup(
    seg: &[String],
    paths_named: bool,
    cwd: Option<&str>,
    home: Option<&str>,
) -> Option<String> {
    let v = verb(seg);
    let clean = without_redirects(&seg[1..]);
    let args = clean.as_slice();
    let starts = |what: String| {
        Some(format!(
            "adds or changes what starts at login or boot ({what}). Approve if you meant to."
        ))
    };
    let stops = |what: String| {
        Some(format!(
            "stops or disables a system service ({what}). Approve if you meant to."
        ))
    };
    match v {
        "launchctl" => {
            let sub = args.iter().find(|a| !a.starts_with('-'))?.as_str();
            return match sub {
                "load" | "bootstrap" | "enable" | "submit" => starts(format!("launchctl {sub}")),
                "bootout" | "unload" | "kill" | "disable" | "remove" | "stop" => {
                    stops(format!("launchctl {sub}"))
                }
                _ => None,
            };
        }
        "systemctl" => {
            let (pos, vals) = systemctl_words(args);
            if asks_help(&vals, &["help", "h"]) {
                return None;
            }
            let sub = *pos.first()?;
            return match sub {
                "enable" | "disable" | "edit" | "link" | "preset" | "preset-all" | "reenable"
                | "set-default" | "add-wants" | "add-requires" | "revert" | "unmask" => {
                    starts(format!("systemctl {sub}"))
                }
                "stop" | "isolate" | "mask" | "kill" => stops(format!("systemctl {sub}")),
                _ => None,
            };
        }
        "service" => {
            let pos: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
            return (pos.get(1).is_some_and(|a| *a == "stop"))
                .then(|| format!("service {} stop", pos[0]))
                .and_then(stops);
        }
        "crontab" => {
            let (pos, vals) = pflag(args, "uc", &[]);
            let has = |k: &str| vals.iter().any(|(n, v)| n == k && truthy(v));
            let what = if has("r") {
                "crontab -r"
            } else if has("e") {
                "crontab -e"
            } else if has("l") && pos.is_empty() {
                return None;
            } else if pos.is_empty() && !args.iter().any(|a| a == "-") {
                "crontab reading stdin"
            } else {
                "crontab FILE"
            };
            let what = if args.iter().any(|a| a == "-") && !has("r") {
                "crontab -"
            } else {
                what
            };
            return Some(format!(
                "replaces or removes the user's scheduled jobs ({what}). Approve if you meant to; crontab -l shows the current ones."
            ));
        }
        "osascript" => {
            return LOGIN_ITEM
                .is_match(&args.join(" "))
                .then(|| "osascript login item".to_string())
                .and_then(starts);
        }
        _ => {}
    }
    if !paths_named {
        return None;
    }
    written_paths(seg)
        .into_iter()
        .find(|p| startup_path(p, cwd, home))
        .and_then(|p| starts(format!("writes {p}")))
}

/// Words without redirects and their targets (`2>/dev/null`, `> out`, `2>&1`): not arguments.
fn without_redirects(words: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip = false;
    for (i, a) in words.iter().enumerate() {
        if skip {
            skip = false;
            continue;
        }
        if super::is_redirect_op(a) {
            skip = true;
            continue;
        }
        let fd = a.bytes().all(|b| b.is_ascii_digit())
            && words.get(i + 1).is_some_and(|n| super::is_redirect_op(n));
        if !fd && !super::is_redirect_word(a) {
            out.push(a.clone());
        }
    }
    out
}

/// Files a simple command writes: redirect targets, `tee` files, the destination of `cp|mv|install|ln|rsync|ditto`
/// (also `-t DIR`), files `sed -i` edits, `curl -o`/`wget -O` outputs, `defaults write` and `plutil` plists.
pub(super) fn written_paths(seg: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut words: Vec<&String> = Vec::new();
    let mut i = 1;
    while i < seg.len() {
        let a = seg[i].as_str();
        if matches!(a, ">" | ">>" | ">|" | "&>" | "&>>") {
            out.extend(seg.get(i + 1).cloned());
            i += 2;
            continue;
        }
        if let Some(t) = a
            .trim_start_matches(|c: char| c.is_ascii_digit() || c == '&')
            .strip_prefix('>')
        {
            let t = t.trim_start_matches(['>', '|']);
            if !t.is_empty() && !t.starts_with('&') {
                out.push(t.to_string());
            }
            i += 1;
            continue;
        }
        if a == "<" || a == "<<<" {
            i += 2;
            continue;
        }
        words.push(&seg[i]);
        i += 1;
    }
    let operands: Vec<&String> = words
        .iter()
        .copied()
        .filter(|w| !w.starts_with('-'))
        .collect();
    match verb(seg) {
        "tee" => out.extend(operands.iter().map(|s| s.to_string())),
        "cp" | "mv" | "install" | "ln" | "rsync" | "ditto" | "gcp" | "gmv" | "ginstall" => {
            out.extend(operands.last().map(|s| s.to_string()));
            for (k, w) in words.iter().enumerate() {
                if *w == "-t" {
                    out.extend(words.get(k + 1).map(|s| s.to_string()));
                } else if let Some(d) = w.strip_prefix("--target-directory=") {
                    out.push(d.to_string());
                }
            }
        }
        "sed" | "gsed" | "perl"
            if words.iter().any(|w| {
                w.starts_with("-i") || w.starts_with("--in-place") || w.starts_with("-pi")
            }) =>
        {
            out.extend(operands.iter().map(|s| s.to_string()));
        }
        "curl" | "wget" => {
            for (k, w) in words.iter().enumerate() {
                if matches!(w.as_str(), "-o" | "--output" | "-O" | "--output-document") {
                    out.extend(words.get(k + 1).map(|s| s.to_string()));
                }
            }
        }
        "defaults" if operands.first().is_some_and(|w| *w == "write") => {
            out.extend(operands.get(1).map(|s| s.to_string()));
        }
        // Only the editing verbs write; `-lint`, `-p` and `-extract` read.
        "plutil"
            if words.iter().any(|w| {
                matches!(
                    w.as_str(),
                    "-replace" | "-insert" | "-remove" | "-convert" | "-create"
                )
            }) =>
        {
            out.extend(operands.last().map(|s| s.to_string()))
        }
        _ => {}
    }
    out
}

/// Whether `p` is in a folder whose files start at login or boot. The home is the real one: a command run with
/// `HOME` set to another folder (`home`, as written) writes there, not into the user's login items.
fn startup_path(p: &str, cwd: Option<&str>, home: Option<&str>) -> bool {
    let named_home = ["~", "$HOME", "${HOME}"]
        .iter()
        .any(|h| p == *h || p.starts_with(&format!("{h}/")));
    if named_home && home.is_some_and(|h| h.trim_end_matches('/') != super::home()) {
        return false;
    }
    let p = super::home_path(p);
    let p = if p.starts_with('/') {
        p
    } else {
        match cwd {
            Some(c) => format!("{}/{p}", c.trim_end_matches('/')),
            None => return false,
        }
    };
    let h = super::home();
    let dirs = [
        format!("{h}/Library/LaunchAgents"),
        "/Library/LaunchAgents".into(),
        "/Library/LaunchDaemons".into(),
        format!("{h}/.config/autostart"),
        "/etc/xdg/autostart".into(),
        format!("{h}/.config/systemd/user"),
        "/etc/systemd/system".into(),
        "/etc/systemd/user".into(),
        "/lib/systemd/system".into(),
        "/usr/lib/systemd/system".into(),
        "/etc/cron.d".into(),
        "/etc/cron.hourly".into(),
        "/etc/cron.daily".into(),
        "/etc/cron.weekly".into(),
        "/etc/cron.monthly".into(),
        "/etc/crontab".into(),
        "/var/spool/cron".into(),
        "/etc/init.d".into(),
        "/etc/rc.local".into(),
        "/etc/periodic".into(),
    ];
    let p = p.replace("/./", "/");
    dirs.iter()
        .any(|d| p == *d || p.starts_with(&format!("{d}/")))
}

/// docker, podman and nerdctl global options that take a value.
const DOCKER_SHORT_VAL: &str = "cHl";
const DOCKER_LONG_VAL: &[&str] = &[
    "--context",
    "--host",
    "--config",
    "--log-level",
    "--connection",
    "--url",
    "--identity",
    "--tlscacert",
    "--tlscert",
    "--tlskey",
    "--root",
    "--runroot",
    "--storage-driver",
    "--namespace",
    "--address",
];
const COMPOSE_SHORT_VAL: &str = "fp";
const COMPOSE_LONG_VAL: &[&str] = &[
    "--file",
    "--project-name",
    "--env-file",
    "--profile",
    "--project-directory",
    "--ansi",
    "--progress",
    "--parallel",
];

/// The container tool, its global words, its subcommand and the words after it.
fn container_cmd(seg: &[String]) -> Option<(&str, &[String], &str, &[String])> {
    let v = verb(seg);
    if !matches!(v, "docker" | "podman" | "nerdctl") {
        return None;
    }
    let args = &seg[1..];
    let k = skip_opts(args, DOCKER_SHORT_VAL, DOCKER_LONG_VAL);
    let sub = args.get(k)?;
    Some((v, &args[..k], sub.as_str(), &args[k + 1..]))
}

/// Words in a volume name that suggest it holds data (a database, a cache) or belongs to a shared stack.
const DATA_VOLUME_WORDS: &[&str] = &[
    "mysql",
    "mariadb",
    "postgres",
    "pg",
    "sql",
    "valkey",
    "redis",
    "mongo",
    "db",
    "data",
    "elastic",
    "opensearch",
];

/// True if `volume rm`'s names (the words after `rm`) need the ask: none given, one it can't read (`$V`, `$(…)`, a
/// glob), or one that looks shared or holds data (`local-mysql-data`, `local-aws_…`, `…-db`). A scratch volume a
/// session made (`lin-wa-nm`) goes without one.
fn volume_names_matter(rest: &[String]) -> bool {
    let names: Vec<&String> = rest
        .iter()
        .skip_while(|a| !matches!(a.as_str(), "rm" | "remove"))
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    names.is_empty()
        || names.iter().any(|n| {
            let n = n.to_ascii_lowercase();
            n.chars().any(|c| "$`*?[{(".contains(c))
                || n.starts_with("local-aws")
                || DATA_VOLUME_WORDS.iter().any(|w| n.contains(w))
        })
}

/// Container volume deletes.
fn containers(seg: &[String]) -> Option<String> {
    let reason = |what: String| {
        Some(format!(
            "deletes container volumes ({what}); shared local test databases live in volumes. Approve if you meant to; docker volume ls shows what is there."
        ))
    };
    let v = verb(seg);
    if matches!(v, "docker-compose" | "podman-compose") {
        return compose_volumes(&seg[1..]).and_then(|w| reason(format!("{v} {w}")));
    }
    let (tool, _, sub, rest) = container_cmd(seg)?;
    if rest.iter().any(|a| a == "--help") {
        return None;
    }
    let next = || {
        rest.iter()
            .find(|a| !a.starts_with('-'))
            .map(String::as_str)
    };
    match sub {
        "volume" => match next() {
            Some("rm" | "remove") if !volume_names_matter(rest) => None,
            Some(op @ ("rm" | "remove" | "prune")) => reason(format!("{tool} volume {op}")),
            _ => None,
        },
        "system" => match next() {
            Some("prune") if last_bool(rest, &["--volumes"], true) == Some(true) => {
                reason(format!("{tool} system prune --volumes"))
            }
            Some("reset") if tool == "podman" => reason("podman system reset".into()),
            _ => None,
        },
        "machine" if tool == "podman" && next() == Some("reset") => {
            reason("podman machine reset".into())
        }
        "compose" => compose_volumes(rest).and_then(|w| reason(format!("{tool} compose {w}"))),
        _ => None,
    }
}

/// `down -v` or `rm -v` after compose's global options: the words to show.
fn compose_volumes(args: &[String]) -> Option<String> {
    let k = skip_opts(args, COMPOSE_SHORT_VAL, COMPOSE_LONG_VAL);
    let sub = args.get(k)?.as_str();
    if !matches!(sub, "down" | "rm") {
        return None;
    }
    let rest = &args[k + 1..];
    if last_bool(rest, &["--dry-run"], true) == Some(true)
        || args[..k].iter().any(|a| a == "--dry-run")
        || rest.iter().any(|a| a == "--help")
    {
        return None;
    }
    let mut volumes = false;
    for a in rest.iter().take_while(|a| *a != "--") {
        if let Some(v) = a.strip_prefix("--volumes") {
            volumes = match v.strip_prefix('=') {
                Some(x) => truthy(x),
                None => v.is_empty() || volumes,
            };
        } else if !a.starts_with("--") && a.starts_with('-') {
            if let Some(x) = a.strip_prefix("-v=") {
                volumes = truthy(x);
            } else if a[1..].chars().all(|c| c.is_ascii_alphabetic()) && a.contains('v') {
                volumes = true;
            }
        }
    }
    volumes.then(|| format!("{sub} --volumes"))
}

/// Stopping or removing every container: a `ps -q` substitution or pipe into `stop|kill|rm`, or podman's `--all`.
fn every_container(segs: &[(Vec<String>, String)], command: &str) -> Option<String> {
    let reason = |what: &str| {
        Some(format!(
            "stops or removes every container ({what}), other projects' shared test containers included. Approve if you meant to; name the containers instead."
        ))
    };
    if !(command.contains("docker") || command.contains("podman") || command.contains("nerdctl")) {
        return None;
    }
    if command.contains("ps") || command.contains(" ls") {
        let quiet = |ps: &str| {
            (ps.contains("-q")
                || ps.contains("--quiet")
                || ps.contains("--format")
                || ps
                    .split_whitespace()
                    .any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains('q')))
                && !TARGETED.is_match(ps)
        };
        if let Some(c) = EVERY_SUB.captures(command) {
            if quiet(&c[1]) {
                return reason("stop or rm $(docker ps -q)");
            }
        }
        if let Some(c) = EVERY_PIPE.captures(command) {
            if quiet(&c[1]) {
                return reason("docker ps -q | xargs docker stop or rm");
            }
        }
    }
    for (seg, _) in segs {
        let Some(("podman", _, sub, rest)) = container_cmd(seg) else {
            continue;
        };
        let op = if sub == "container" {
            rest.iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str)
        } else {
            Some(sub)
        };
        if let Some(op @ ("stop" | "kill" | "rm")) = op {
            let all = rest.iter().any(|a| {
                a == "--all" || (a.starts_with('-') && !a.starts_with("--") && a.contains('a'))
            });
            if all {
                return reason(&format!("podman {op} --all"));
            }
        }
    }
    None
}

/// `rm -f` of a container that is running and restarts on its own (`always`, `unless-stopped`), read with
/// `docker inspect`; asks when that can't be read.
fn running_removed(seg: &[String], command: &str) -> Option<String> {
    let (tool, global, sub, rest) = container_cmd(seg)?;
    let rest = match sub {
        "rm" => rest,
        "container" => {
            let at = rest.iter().position(|a| !a.starts_with('-'))?;
            if !matches!(rest[at].as_str(), "rm" | "remove") {
                return None;
            }
            &rest[at + 1..]
        }
        _ => return None,
    };
    // Redirects (`2>/dev/null`) aren't names.
    let words = without_redirects(rest);
    let (names, vals) = pflag(&words, "t", &["time", "cidfile", "filter"]);
    let force = vals
        .iter()
        .rev()
        .find(|(k, _)| k == "f" || k == "force")
        .is_some_and(|(_, v)| truthy(v));
    if !force || vals.iter().any(|(k, v)| k == "help" && truthy(v)) {
        return None;
    }
    // Unexpanded names stay unchecked, as rm's do; `$(docker ps -q)` is `every_container`'s.
    let names: Vec<String> = names
        .into_iter()
        .filter(|n| !n.contains(['$', '`']) && !n.starts_with('<') && !n.starts_with('>'))
        .map(str::to_string)
        .collect();
    if names.is_empty() {
        return None;
    }
    let reason = |which: String| {
        Some(format!(
            "removes a running container that restarts on its own ({tool} rm -f: {which}). Approve if you meant to; {tool} stop leaves it in place."
        ))
    };
    // On a server (through SSM) the local daemon says nothing about its containers.
    if super::ssm::server_mode() {
        return reason("the guard couldn't check: it runs on a server".into());
    }
    // Its own global options or environment (`--config DIR`, `--context`, `-H`, `DOCKER_CONFIG=`) could point the
    // inspect at another daemon or load another config: not followed.
    if !global.is_empty()
        || [
            "DOCKER_HOST=",
            "DOCKER_CONTEXT=",
            "DOCKER_CONFIG=",
            "CONTAINER_HOST=",
            "CONTAINER_CONNECTION=",
            "CONTAINERS_CONF=",
        ]
        .iter()
        .any(|v| command.contains(v))
    {
        return reason("the guard couldn't check: it names another daemon or config".into());
    }
    // Not installed here: the command fails and removes nothing.
    let program = super::git_rules::absolute_tool(tool)?;
    let mut args: Vec<String> = Vec::new();
    args.extend([
        "inspect".to_string(),
        "--type".into(),
        "container".into(),
        "--format".into(),
        "{{.Name}}\t{{.State.Running}}\t{{.HostConfig.RestartPolicy.Name}}".into(),
        "--".into(),
    ]);
    args.extend(names);
    let Some((ok, out, err)) =
        super::git_rules::run_checked(&program, &args, &[("DOCKER_CLI_HOOKS", "0")])
    else {
        return reason("the guard couldn't check".into());
    };
    let missing_only = err
        .lines()
        .filter(|l| !l.trim().is_empty())
        .all(|l| l.to_ascii_lowercase().contains("no such"));
    if !ok && !missing_only {
        return reason("the guard couldn't check".into());
    }
    let restarting: Vec<String> = out
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (name, running, policy) = (f.next()?, f.next()?, f.next()?);
            (running == "true" && matches!(policy, "always" | "unless-stopped"))
                .then(|| format!("{} ({policy})", name.trim_start_matches('/')))
        })
        .collect();
    (!restarting.is_empty())
        .then(|| reason(restarting.join(", ")))
        .flatten()
}

/// kubectl options that take a value.
const KUBECTL_SHORT_VAL: &str = "nslfokvc";
const KUBECTL_LONG_VAL: &[&str] = &[
    "namespace",
    "server",
    "context",
    "cluster",
    "user",
    "kubeconfig",
    "token",
    "as",
    "as-group",
    "as-uid",
    "request-timeout",
    "certificate-authority",
    "client-key",
    "client-certificate",
    "tls-server-name",
    "cache-dir",
    "selector",
    "filename",
    "output",
    "field-selector",
    "grace-period",
    "timeout",
    "cascade",
    "kustomize",
    "raw",
    "v",
];

/// Cluster-wide Kubernetes deletes and cluster deletes.
fn cluster(seg: &[String]) -> Option<String> {
    let v = verb(seg);
    if v == "eksctl" {
        let pos: Vec<&String> = seg[1..].iter().filter(|a| !a.starts_with('-')).collect();
        return (pos.len() >= 2
            && pos[0] == "delete"
            && pos[1] == "cluster"
            && !seg.iter().any(|a| a == "--help" || a == "-h"))
        .then(|| "eksctl delete cluster".into());
    }
    if !matches!(v, "kubectl" | "oc") {
        return None;
    }
    let (pos, vals) = pflag(&seg[1..], KUBECTL_SHORT_VAL, KUBECTL_LONG_VAL);
    if pos.first() != Some(&"delete") || asks_help(&vals, &["help", "h"]) {
        return None;
    }
    let dry = vals
        .iter()
        .rev()
        .find(|(k, _)| k == "dry-run")
        .is_some_and(|(_, v)| v != "none" && v != "false");
    if dry {
        return None;
    }
    let flag = |names: &[&str]| {
        vals.iter()
            .rev()
            .find(|(k, _)| names.contains(&k.as_str()))
            .is_some_and(|(_, v)| truthy(v))
    };
    if vals.iter().any(|(k, _)| k == "raw") {
        return Some(format!("{v} delete --raw"));
    }
    if flag(&["all"]) {
        return Some(format!("{v} delete --all"));
    }
    if flag(&["A", "all-namespaces"]) {
        return Some(format!("{v} delete --all-namespaces"));
    }
    let kinds = pos.get(1)?;
    kinds
        .split(',')
        .map(|k| k.split('/').next().unwrap_or(k).to_ascii_lowercase())
        .find(|k| {
            matches!(
                k.split('.').next().unwrap_or(k),
                "namespace"
                    | "namespaces"
                    | "ns"
                    | "node"
                    | "nodes"
                    | "no"
                    | "pv"
                    | "persistentvolume"
                    | "persistentvolumes"
                    | "crd"
                    | "crds"
                    | "customresourcedefinition"
                    | "customresourcedefinitions"
            )
        })
        .map(|k| format!("{v} delete {k}"))
}

/// Positional words after skipping options; `value` options take the next word.
fn positional<'a>(args: &'a [String], value: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            out.extend(args[i + 1..].iter().map(String::as_str));
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            if value.contains(&a) {
                i += 1;
            }
        } else {
            out.push(a);
        }
        i += 1;
    }
    out
}

/// Whether the last dry-run flag among `names` (`--dry-run`, `-n`, …) is on.
fn dry_run(args: &[String], names: &[&str]) -> bool {
    last_bool(args, names, true) == Some(true)
}

/// Cloud storage, backup and snapshot deletes, but for `aws s3 rm|sync --delete` of a `-test` bucket on the local emulator.
fn storage(seg: &[String], command: &str) -> Option<String> {
    let (tool, args) = tool_words(seg);
    storage_delete(seg).filter(|_| tool != "aws" || !super::infra::aws_local_test(args, command))
}

fn storage_delete(seg: &[String]) -> Option<String> {
    let (tool, args) = tool_words(seg);
    if args.iter().any(|a| a == "--help") {
        return None;
    }
    let data = |what: String| {
        Some(format!(
            "deletes cloud storage or backup data ({what}). Approve if you meant to; a dry run shows what it would delete."
        ))
    };
    let snaps = |what: String| {
        Some(format!(
            "deletes backups or snapshots ({what}). Approve if you meant to."
        ))
    };
    let has = |names: &[&str]| args.iter().any(|a| names.contains(&a.as_str()));
    match tool {
        "aws" => {
            let pos = positional(args, AWS_VALUE);
            if dry_run(args, &["--dryrun"]) {
                return None;
            }
            match pos.as_slice() {
                ["s3", "rm", ..] => data("aws s3 rm".into()),
                ["s3", "sync", ..] if args.iter().any(|a| a == "--delete") => {
                    data("aws s3 sync --delete".into())
                }
                _ => None,
            }
        }
        "s3cmd" => {
            let pos = positional(args, &["-c", "--config"]);
            if dry_run(args, &["--dry-run", "-n"]) {
                return None;
            }
            match pos.first().copied() {
                Some(op @ ("del" | "rm")) => data(format!("s3cmd {op}")),
                Some("sync") if has(&["--delete-removed", "--delete-after"]) => {
                    data("s3cmd sync --delete-removed".into())
                }
                _ => None,
            }
        }
        "gsutil" => {
            let pos = positional(args, &["-o", "-h", "-u", "-i"]);
            match pos.first().copied() {
                Some("rm") => data("gsutil rm".into()),
                Some("rsync")
                    if args
                        .iter()
                        .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('d'))
                        && !args.iter().any(|a| a == "-n") =>
                {
                    data("gsutil rsync -d".into())
                }
                _ => None,
            }
        }
        "gcloud" => {
            let pos = positional(args, &["--project", "--account", "--configuration"]);
            match pos.as_slice() {
                ["storage", "rm", ..] => data("gcloud storage rm".into()),
                ["storage", "rsync", ..]
                    if has(&["--delete-unmatched-destination-objects"])
                        && !dry_run(args, &["--dry-run"]) =>
                {
                    data("gcloud storage rsync --delete-unmatched-destination-objects".into())
                }
                _ => None,
            }
        }
        "az" => {
            let pos = positional(args, &["--subscription", "--account-name"]);
            (pos.starts_with(&["storage", "blob", "delete-batch"])
                || pos.starts_with(&["storage", "fs", "directory", "delete"]))
            .then(|| format!("az {}", pos[..3].join(" ")))
            .and_then(data)
        }
        "azcopy" => {
            let pos = positional(args, &["--output-level", "--log-level"]);
            if dry_run(args, &["--dry-run"]) {
                return None;
            }
            match pos.first().copied() {
                Some(op @ ("rm" | "remove")) => data(format!("azcopy {op}")),
                Some("sync")
                    if args.iter().any(|a| {
                        a.strip_prefix("--delete-destination").is_some_and(|v| {
                            matches!(
                                v.trim_start_matches('=').to_ascii_lowercase().as_str(),
                                "" | "true" | "prompt"
                            )
                        })
                    }) =>
                {
                    data("azcopy sync --delete-destination".into())
                }
                _ => None,
            }
        }
        "rclone" => {
            let pos = positional(
                args,
                &[
                    "--config",
                    "--log-file",
                    "--log-level",
                    "--filter",
                    "--include",
                    "--exclude",
                    "--transfers",
                    "--checkers",
                ],
            );
            let short_n = args
                .iter()
                .any(|a| !a.starts_with("--") && a.starts_with('-') && a.contains('n'));
            if dry_run(args, &["--dry-run"]) || short_n {
                return None;
            }
            match pos.as_slice() {
                [op @ ("delete" | "purge" | "deletefile" | "rmdirs"), ..] => {
                    data(format!("rclone {op}"))
                }
                ["sync", _, dest, ..] if remote(dest) => data("rclone sync to a remote".into()),
                _ => None,
            }
        }
        "borg" => {
            let pos = positional(
                args,
                &[
                    "-r",
                    "--repo",
                    "--remote-path",
                    "--glob-archives",
                    "-a",
                    "--match-archives",
                    "--keep-daily",
                    "--keep-weekly",
                    "--keep-monthly",
                    "--keep-last",
                ],
            );
            if dry_run(args, &["--dry-run", "-n"]) {
                return None;
            }
            match pos.first().copied() {
                Some(op @ ("delete" | "repo-delete" | "rdelete")) => data(format!("borg {op}")),
                _ => None,
            }
        }
        "restic" => {
            let pos = positional(
                args,
                &[
                    "-r",
                    "--repo",
                    "--repository-file",
                    "--password-file",
                    "--tag",
                    "--host",
                    "--path",
                    "--keep-last",
                    "--keep-daily",
                    "--keep-hourly",
                    "--keep-weekly",
                    "--keep-monthly",
                    "--keep-yearly",
                    "--keep-within",
                    "--keep-tag",
                ],
            );
            if pos.first() != Some(&"forget") || dry_run(args, &["--dry-run", "-n"]) {
                return None;
            }
            if has(&["--prune"]) {
                data("restic forget --prune".into())
            } else {
                snaps("restic forget".into())
            }
        }
        "kopia" => {
            let pos = positional(args, &["--config-file", "--log-level"]);
            (matches!(pos.as_slice(), ["snapshot" | "snap", "delete" | "rm", ..])
                && last_bool(args, &["--delete"], true) == Some(true)
                && !args
                    .iter()
                    .rev()
                    .take_while(|a| !a.starts_with("--delete"))
                    .any(|a| a == "--no-delete"))
            .then(|| "kopia snapshot delete".into())
            .and_then(snaps)
        }
        "pgbackrest" => (positional(args, &[]).contains(&"expire")
            && !dry_run(args, &["--dry-run"]))
        .then(|| "pgbackrest expire".into())
        .and_then(snaps),
        "tmutil" => match positional(args, &[]).first().copied() {
            Some(op @ ("delete" | "deletelocalsnapshots" | "deleteinprogress")) => {
                snaps(format!("tmutil {op}"))
            }
            _ => None,
        },
        "duplicity" => match positional(args, &[]).first().copied() {
            Some(op) if op.starts_with("remove-") && has(&["--force"]) => {
                snaps(format!("duplicity {op}"))
            }
            _ => None,
        },
        "btrfs" => positional(args, &[])
            .starts_with(&["subvolume", "delete"])
            .then(|| "btrfs subvolume delete".into())
            .and_then(snaps),
        "zfs" => (positional(args, &[]).first() == Some(&"rollback")
            && args
                .iter()
                .any(|a| a.starts_with('-') && (a.contains('r') || a.contains('R'))))
        .then(|| "zfs rollback -r".into())
        .and_then(snaps),
        "velero" => positional(
            args,
            &["-n", "--namespace", "--kubeconfig", "--selector", "-l"],
        )
        .starts_with(&["backup", "delete"])
        .then(|| "velero backup delete".into())
        .and_then(snaps),
        "heroku" => args
            .iter()
            .any(|a| a == "pg:backups:delete")
            .then(|| "heroku pg:backups:delete".into())
            .and_then(snaps),
        _ => None,
    }
}

/// An rclone path on a remote (`remote:path`), not a local one (`./x`, `/x`, `C:\x`).
fn remote(path: &str) -> bool {
    match path.split_once(':') {
        Some((name, _)) => {
            !name.is_empty()
                && !name.contains('/')
                && !(name.len() == 1 && name.chars().all(|c| c.is_ascii_alphabetic()))
        }
        None => false,
    }
}

/// Deletes from secret managers that can't be undone.
fn secret_store(seg: &[String]) -> Option<String> {
    let (tool, args) = tool_words(seg);
    if !matches!(tool, "doppler" | "vault" | "op" | "az") {
        return None;
    }
    if args.iter().any(|a| a == "--help" || a == "-help") {
        return None;
    }
    let pos = positional(
        args,
        &[
            "-p",
            "--project",
            "-c",
            "--config",
            "--configuration",
            "--vault",
            "--account",
            "--vault-name",
            "--name",
        ],
    );
    let p: Vec<&str> = pos.iter().take(3).copied().collect();
    match (tool, p.as_slice()) {
        (
            "doppler",
            [
                kind @ ("projects" | "project" | "environments" | "environment" | "configs"
                | "config"),
                "delete",
                ..,
            ],
        ) => Some(format!("doppler {kind} delete")),
        ("vault", ["secrets", "disable", ..]) => Some("vault secrets disable".into()),
        ("vault", ["kv", "metadata", "delete"]) => Some("vault kv metadata delete".into()),
        ("vault", ["kv", "destroy", ..]) => Some("vault kv destroy".into()),
        ("vault", ["delete", path, ..]) if path.contains("/metadata/") => {
            Some("vault delete …/metadata/…".into())
        }
        ("vault", ["write", path, ..]) if path.contains("/destroy/") => {
            Some("vault write …/destroy/…".into())
        }
        ("op", ["vault", "delete", ..]) => Some("op vault delete".into()),
        ("az", ["keyvault", "purge", ..]) => Some("az keyvault purge".into()),
        (
            "az",
            [
                "keyvault",
                kind @ ("secret" | "key" | "certificate"),
                "purge",
            ],
        ) => Some(format!("az keyvault {kind} purge")),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<String> {
        super::super::lex_lines(s).unwrap()
    }

    fn blocks(s: &str) -> Option<String> {
        block(&super::super::segments_with_seps(w(s)), s)
    }

    fn asks(s: &str) -> Option<String> {
        let homes: Vec<Option<String>> = super::super::split_simple(&w(s), true)
            .into_iter()
            .map(|x| x.home)
            .collect();
        ask(
            &super::super::segments_with_seps(w(s)),
            &homes,
            s,
            Some("/tmp"),
        )
    }

    #[test]
    fn patterns_compile() {
        let _ = (
            &*CASE_IN,
            &*CASE_OPEN,
            &*EVERY_SUB,
            &*EVERY_PIPE,
            &*TARGETED,
            &*LOGIN_ITEM,
            &*OSA_HALT,
        );
    }

    #[test]
    fn case_patterns_only_where_a_pattern_stands() {
        for c in [
            "case x in y) ;; esac; (reboot)",
            "case x in y) ;; esac; true && (reboot)",
            "case x in y) ;; esac\n(reboot)",
            "case x in y) echo\n(reboot)\n;; esac",
            "case x in reboot) ;; esac; (reboot)",
        ] {
            assert!(blocks(c).is_some(), "{c:?}");
        }
        for c in [
            "case \"$M\" in\n  reboot)\n    echo r\n    ;;\nesac",
            "case \"$M\" in\n  a) echo a ;;\n  # restart\n  reboot)\n    echo r\n    ;;\nesac",
            "case $M in (reboot) echo r ;; esac",
            "case $M in a) echo ;;\n  (reboot)\n echo r ;; esac",
            "case $M in a|reboot)\n echo r ;; esac",
            "case $M in a) ;& \"reboot\")\n echo r ;; esac",
        ] {
            assert_eq!(blocks(c), None, "{c:?}");
        }
        // An empty pattern word must not loop.
        assert_eq!(
            blocks("case \"$1\" in\n  \"\") echo none ;;\n  *) echo some ;;\nesac"),
            None
        );
    }

    #[test]
    fn pflag_reads_clusters_and_values() {
        let args = w("-iiX=DELETE repos/o/r");
        let (pos, vals) = pflag(&args, GH_SHORT_VAL, GH_LONG_VAL);
        assert_eq!(pos, ["repos/o/r"]);
        assert_eq!(
            vals.last().unwrap(),
            &("X".to_string(), "DELETE".to_string())
        );
        let args = w("-iXDELETE --hostname h repos/o/r");
        let (pos, vals) = pflag(&args, GH_SHORT_VAL, GH_LONG_VAL);
        assert_eq!(pos, ["repos/o/r"]);
        assert!(vals.contains(&("X".into(), "DELETE".into())));
        assert!(vals.contains(&("hostname".into(), "h".into())));
    }

    #[test]
    fn blocked() {
        for (cmd, rule) in [
            ("gh repo delete owner/project --yes", "hosted repository"),
            ("gh repo delete", "hosted repository"),
            ("gh --help=false repo delete o/p --yes", "hosted repository"),
            ("glab repo delete group/project -y", "hosted repository"),
            ("glab project delete group/project", "hosted repository"),
            ("gh api -X DELETE repos/owner/project", "hosted repository"),
            (
                "gh api -iiX=DELETE repos/owner/project",
                "hosted repository",
            ),
            (
                "gh api --method GET -X DELETE repos/o/p",
                "hosted repository",
            ),
            (
                "gh api -Xdelete '/repos/owner/project?archive=false'",
                "hosted repository",
            ),
            (
                "gh api -X DELETE 'repos/owner/project#/issues'",
                "hosted repository",
            ),
            ("glab api -X DELETE projects/123", "hosted repository"),
            (
                "glab api --method DELETE projects/:namespace/:repo",
                "hosted repository",
            ),
            (
                "curl -X DELETE https://api.github.com/repos/o/r",
                "hosted repository",
            ),
            ("npm unpublish left-pad@1.3.0", "unpublishes"),
            (
                "npm --registry https://r.example unpublish x",
                "unpublishes",
            ),
            ("npx --yes npm unpublish left-pad", "unpublishes"),
            ("npx npm@10 unpublish left-pad", "unpublishes"),
            ("pnpm --package npm dlx npm unpublish x", "unpublishes"),
            ("yarn exec -- npm unpublish x", "unpublishes"),
            ("npm deprecate x@1 'gone'", "unpublishes"),
            ("gem yank rack -v 3.0.0", "unpublishes"),
            ("cargo yank --version 1.0.0 my-crate", "unpublishes"),
            ("cargo +stable yank --vers 1.0.0", "unpublishes"),
            ("shutdown -h now", "shuts down"),
            ("reboot", "shuts down"),
            ("halt --no-wall", "shuts down"),
            ("poweroff -n", "shuts down"),
            ("init 0", "shuts down"),
            ("systemctl reboot --force", "shuts down"),
            ("systemctl --when=tomorrow reboot", "shuts down"),
            ("systemctl suspend", "shuts down"),
            (
                "osascript -e 'tell application \"System Events\" to restart'",
                "shuts down",
            ),
            ("chmod -R 000 .git/objects", ".git folder"),
            ("chown -R nobody repo/.git", ".git folder"),
        ] {
            let r = blocks(cmd).unwrap_or_else(|| panic!("not blocked: {cmd}"));
            assert!(r.contains(rule), "{cmd}: {r}");
            assert!(r.ends_with(HANDOVER), "{cmd}: {r}");
            assert_ne!(super::super::rule_of(&r), "other", "{r}");
        }
    }

    #[test]
    fn not_blocked() {
        for cmd in [
            "gh repo view owner/project",
            "gh repo delete --help",
            "gh api repos/owner/project",
            "gh api -X DELETE repos/o/p/git/refs/heads/feature",
            "glab api -X DELETE projects/1/repository/branches/feature",
            "gh api -X GET repos/o/p",
            "curl https://api.github.com/repos/o/r",
            "curl -X DELETE https://api.github.com/repos/o/r/git/refs/heads/x",
            "npm run unpublish",
            "npm install",
            "npm publish",
            "echo npm unpublish x",
            "git commit -m 'npm unpublish later'",
            "cargo yank --undo --vers 1.0.0",
            "shutdown -c",
            "vagrant halt",
            "docker restart web",
            "kubectl rollout restart deploy/web",
            "systemctl restart nginx",
            "chmod 644 .git/config",
            "chmod -R u+w src",
        ] {
            assert_eq!(blocks(cmd), None, "{cmd}");
        }
    }

    #[test]
    fn asked() {
        for (cmd, rule) in [
            ("gh release delete v1.2.3 --yes", "hosted project data"),
            ("gh cache delete --all", "hosted project data"),
            ("gh secret delete TOKEN -a actions", "hosted project data"),
            ("gh workflow disable ci.yml", "hosted project data"),
            (
                "gh api -X DELETE repos/o/p/actions/secrets/X",
                "hosted project data",
            ),
            (
                "gh api -X DELETE repos/o/p/git/refs/tags/v1",
                "hosted project data",
            ),
            ("glab release delete v1.2.3 -y", "hosted project data"),
            (
                "glab api -X DELETE projects/123/variables/X",
                "hosted project data",
            ),
            (
                "launchctl load ~/Library/LaunchAgents/x.plist",
                "starts at login",
            ),
            ("launchctl bootstrap gui/501 x.plist", "starts at login"),
            ("cp x.plist ~/Library/LaunchAgents/", "starts at login"),
            (
                "printf x > ~/.config/autostart/x.desktop",
                "starts at login",
            ),
            ("printf x > /etc/cron.d/job", "starts at login"),
            ("tee /Library/LaunchDaemons/x.plist < x", "starts at login"),
            ("systemctl enable backup.service", "starts at login"),
            ("systemctl --user edit --stdin x.service", "starts at login"),
            (
                "osascript -e 'tell application \"System Events\" to make login item at end with properties {path:\"/x\"}'",
                "starts at login",
            ),
            ("crontab -r", "scheduled jobs"),
            ("crontab schedule.txt", "scheduled jobs"),
            ("printf '* * * * * x\\n' | crontab -", "scheduled jobs"),
            ("launchctl bootout gui/501/com.x", "system service"),
            ("launchctl unload x.plist", "system service"),
            ("systemctl stop sshd", "system service"),
            (
                "systemctl --user --quiet stop backup.service",
                "system service",
            ),
            ("systemctl isolate rescue.target", "system service"),
            ("service nginx stop", "system service"),
            ("docker volume rm data", "container volumes"),
            ("docker volume prune --all", "container volumes"),
            (
                "docker -H tcp://h:2376 volume prune -a",
                "container volumes",
            ),
            ("docker compose down -v", "container volumes"),
            (
                "docker compose -f a.yml down --volumes",
                "container volumes",
            ),
            ("docker-compose rm -v web", "container volumes"),
            (
                "podman-compose --project-name=demo down --volumes=false -v",
                "container volumes",
            ),
            ("docker system prune --volumes --force", "container volumes"),
            ("podman system reset --force", "container volumes"),
            ("podman machine reset -f", "container volumes"),
            ("docker stop $(docker ps -q)", "every container"),
            ("docker rm -f $(docker ps -aq)", "every container"),
            ("docker kill `docker ps -q`", "every container"),
            ("docker ps -q | xargs docker stop", "every container"),
            ("docker ps -q | xargs -r docker rm -f", "every container"),
            ("podman stop --all", "every container"),
            ("podman rm -af", "every container"),
            ("kubectl delete namespace production", "cluster-wide"),
            ("kubectl delete ns preview", "cluster-wide"),
            ("kubectl delete namespace/production", "cluster-wide"),
            (
                "kubectl --context prod -n x delete pods --all",
                "cluster-wide",
            ),
            ("kubectl delete service -A --all", "cluster-wide"),
            ("kubectl delete --raw /api/v1/namespaces/p", "cluster-wide"),
            ("kubectl delete pv old-data", "cluster-wide"),
            ("kubectl delete namespace p --dry-run=none", "cluster-wide"),
            ("eksctl delete cluster --name x", "cluster-wide"),
            ("aws s3 rm s3://b/k", "cloud storage"),
            (
                "aws --region us-east-1 s3 sync build/ s3://site --delete",
                "cloud storage",
            ),
            ("gsutil -m rm -r gs://b/p", "cloud storage"),
            ("gcloud storage rm --recursive gs://b/p", "cloud storage"),
            ("gsutil -m rsync -dr build/ gs://site", "cloud storage"),
            (
                "az storage blob delete-batch --account-name p --source a",
                "cloud storage",
            ),
            (
                "azcopy sync build https://a.blob.core.windows.net/s --delete-destination=true",
                "cloud storage",
            ),
            ("rclone purge remote:old", "cloud storage"),
            (
                "rclone --config /tmp/r.conf sync . remote:mirror",
                "cloud storage",
            ),
            ("borg delete /srv/backups/repo", "cloud storage"),
            ("restic forget --keep-daily 7 --prune", "cloud storage"),
            ("restic forget abc123", "backups or snapshots"),
            ("kopia snapshot delete abc --delete", "backups or snapshots"),
            ("pgbackrest --stanza=main expire", "backups or snapshots"),
            ("tmutil delete /Volumes/b/x", "backups or snapshots"),
            ("zfs rollback -r tank/data@snap", "backups or snapshots"),
            ("velero backup delete b1 --confirm", "backups or snapshots"),
            ("doppler projects delete service", "secret store"),
            ("doppler configs delete prod --project s", "secret store"),
            ("vault secrets disable secret/", "secret store"),
            ("vault kv metadata delete secret/api", "secret store"),
            ("vault kv destroy -versions=2 secret/api", "secret store"),
            ("op vault delete v1", "secret store"),
            (
                "az keyvault secret purge --vault-name p --name x",
                "secret store",
            ),
            ("az keyvault purge --name prod", "secret store"),
        ] {
            let r = asks(cmd).unwrap_or_else(|| panic!("not asked: {cmd}"));
            assert!(r.contains(rule), "{cmd}: {r}");
            assert!(r.contains("Approve if you meant to"), "{cmd}: {r}");
            assert_ne!(super::super::rule_of(&r), "other", "{r}");
        }
    }

    #[test]
    fn not_asked() {
        for cmd in [
            "gh release list",
            "gh release create v1",
            "gh secret set X",
            "gh pr close 1",
            "gh api repos/o/p/releases",
            "gh api -X DELETE repos/o/p/git/refs/heads/merged",
            "launchctl list",
            "launchctl print gui/501",
            "cat ~/Library/LaunchAgents/x.plist",
            "ls /etc/cron.d",
            "HOME=/tmp/h cp x.plist ~/Library/LaunchAgents/",
            "cp x.plist /tmp/LaunchAgents/",
            "systemctl status nginx",
            "systemctl restart nginx",
            "systemctl list-units",
            "service nginx restart",
            "crontab -l",
            "crontab -l -u app 2>/dev/null",
            "crontab -l > /tmp/cron.txt",
            "service nginx status 2>&1",
            "docker volume ls",
            "docker volume create data",
            "docker compose down",
            "docker compose down --volumes=false",
            "docker compose up -d",
            "docker system prune",
            "docker system prune --volumes=false",
            "docker stop web",
            "docker kill web",
            "docker stop $(docker ps -q --filter name=web)",
            "docker ps -q",
            "podman stop web",
            "kubectl delete pod web-1",
            "kubectl delete deployment web -n x",
            "kubectl delete namespace x --dry-run=client",
            "kubectl get namespaces",
            "kind delete cluster",
            "minikube delete",
            "aws s3 ls s3://b",
            "aws s3 cp x s3://b/x",
            "aws s3 sync build/ s3://site",
            "aws s3 rm s3://b/k --dryrun",
            "gsutil ls gs://b",
            "gsutil rsync -r build/ gs://site",
            "rclone sync remote:a ./local",
            "rclone copy . remote:b",
            "rclone delete remote:old --dry-run",
            "borg list /srv/repo",
            "borg delete --dry-run /srv/repo",
            "restic snapshots",
            "restic forget --dry-run --keep-last 3",
            "kopia snapshot delete abc",
            "duplicity remove-older-than 30D s3://b",
            "tmutil listbackups",
            "doppler secrets delete X",
            "doppler projects list",
            "vault kv get secret/api",
            "vault kv delete secret/api",
            "op item delete x",
        ] {
            assert_eq!(asks(cmd), None, "{cmd}");
        }
    }

    #[test]
    fn server_damage_only_counts_destructive_forms() {
        let d = |s: &str| server_damage(&super::super::segments_with_seps(w(s)));
        for cmd in [
            "userdel olduser",
            "deluser --remove-home olduser",
            "iptables -F",
            "iptables -t nat --flush",
            "nft flush ruleset",
            "ufw disable",
            "apt-get purge -y nginx",
            "apt autoremove",
            "dnf remove httpd",
            "truncate -s 0 /var/log/app.log",
            "truncate --size=0 /srv/data.db",
            "pkill -9 php-fpm",
            "killall -s KILL nginx",
            "> /var/log/nginx/access.log",
            ": > /etc/hosts",
            "cat /dev/null > /srv/app/storage/logs/laravel.log",
        ] {
            assert!(
                d(cmd).is_some_and(|r| r.starts_with("destroys server state")),
                "{cmd}"
            );
        }
        for cmd in [
            "apt-get install -y jq",
            "apt list --installed",
            "iptables -L -n",
            "ufw status",
            "truncate -s 10M /tmp/x",
            "pkill -HUP nginx",
            "killall -USR1 php-fpm",
            ": > /tmp/scratch.log",
            "echo hi > /var/log/x",
            "cat /dev/null > /dev/null",
            "userdelx",
        ] {
            assert_eq!(d(cmd), None, "{cmd}");
        }
    }

    #[test]
    fn shutdown_wording_names_the_server_there() {
        let seg = super::super::segments_with_seps(w("sudo reboot"));
        assert!(block(&seg, "reboot").is_none());
        let seg = super::super::segments_with_seps(w("reboot"));
        assert!(block(&seg, "reboot").unwrap().contains("this machine"));
        let _server = super::super::ssm::enter_server();
        assert!(block(&seg, "reboot").unwrap().contains("the server"));
    }

    #[test]
    fn rclone_remotes() {
        assert!(remote("remote:mirror"));
        assert!(remote("s3:bucket/x"));
        assert!(!remote("./local"));
        assert!(!remote("/abs/path"));
        assert!(!remote("C:\\x"));
        assert!(!remote("dir/with:colon"));
    }

    #[test]
    fn written_paths_cover_redirects_and_copies() {
        let p = |s: &str| written_paths(&w(s));
        assert_eq!(p("printf x > a"), ["a"]);
        assert_eq!(p("printf x >>a"), ["a"]);
        assert_eq!(p("tee -a a b"), ["a", "b"]);
        assert_eq!(p("cp -R src dest"), ["dest"]);
        assert_eq!(p("install -m 644 -t dir a"), ["a", "dir"]);
        assert_eq!(p("sed -i 's/a/b/' f"), ["s/a/b/", "f"]);
        assert_eq!(p("curl -o out https://x"), ["out"]);
        assert!(p("cat a").is_empty());
    }
}
