//! Commands sent to servers through AWS Systems Manager (Rust only).
//!
//! - `aws ssm send-command` and `aws ssm start-session` with a document that runs commands: the commands are read
//!   from `--parameters` (shorthand `commands=[…]`, `commands="…"`, JSON `{"commands":[…]}`, `file://x.json`) and
//!   `--cli-input-json` (inline or `file://`). Values the command builds are followed (`shellvals`): variables it
//!   sets (also in a command around this one: `id=$(aws ssm … "$P")`), `$(cat f)`, `$(jq -n --rawfile s f
//!   '{commands:[$s]}')`, `{"commands":[$(jq -Rs . < f)]}`, and files written earlier in the command by a heredoc or
//!   `jq … > p.json`. Files are read as `scripts` reads scripts (project or temp folder).
//! - A payload run as `echo PAYLOAD | base64 -d | bash` is decoded (strict alphabet, 256 KiB) when it is a literal
//!   or a value the command builds (`b=$(base64 < script.sh)`), and the script checked in its place.
//! - `ssm SERVER -- COMMAND` (a team kit's zsh function): the words after `--`, joined with spaces as ssh sends them.
//!   `ssm SERVER USER -- COMMAND` runs as that user, which belongs to the person: blocked.
//!
//! The commands are checked as a server runs them (`server_mode`): every `sudo` blocks (SSM runs as root already;
//! sudo there goes to the person), relative paths have no folder to resolve against, git and docker checks run nothing here, and only
//! the rules in `SERVER_RULES` (damage, persistence and downloads run, plus `server-damage`: users,
//! firewall, packages, SIGKILL, emptied files) and, while `SERVER_PRIVACY`, `SERVER_PRIVACY_RULES` hold. A rule that would ask locally blocks,
//! since nobody watches the server; the reason hands the command to the user. Commands the guard can't read (python
//! that builds the JSON, a `$CMD` line, a file it can't open, a payload it can't decode) ask. Port forwarding and SSH
//! session documents run no command and pass. The pip rule, which reads the raw text, skips what is sent (`mask`).
//! Bash's network paths (`/dev/tcp/…`, `/dev/udp/…`) block in every text sent (`shell_socket`).

use std::cell::Cell;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::infra::AWS_VALUE;
use super::scripts::Script;
use super::shellvals::Values;
use super::wrappers::skip_opts;
use super::{pyfs, re};

/// What one SSM call sends: a command text to check, or why it can't be read.
pub(super) enum Payload {
    Text(String),
    Unreadable(String),
}

/// One SSM call in the command and what it sends.
pub(super) struct Sent {
    pub(super) what: String,
    pub(super) payloads: Vec<Payload>,
}

thread_local! {
    /// Set while commands sent to a server are checked.
    static SERVER: Cell<usize> = const { Cell::new(0) };
    /// Set while a rewritten copy of the command is checked (variables put in, substitutions flattened).
    static VARIANT: Cell<usize> = const { Cell::new(0) };
}

/// Whether the check running now is of a rewritten copy of the command.
pub(super) fn in_variant() -> bool {
    VARIANT.with(|s| s.get() > 0)
}

pub(super) struct VariantGuard;

/// Marks the checks until the guard drops as checks of a rewritten copy.
pub(super) fn enter_variant() -> VariantGuard {
    VARIANT.with(|s| s.set(s.get() + 1));
    VariantGuard
}

impl Drop for VariantGuard {
    fn drop(&mut self) {
        VARIANT.with(|s| s.set(s.get().saturating_sub(1)));
    }
}

/// Whether the check running now is of commands a server runs.
pub(super) fn server_mode() -> bool {
    SERVER.with(|s| s.get() > 0)
}

pub(super) struct ServerGuard;

/// Marks the checks until the guard drops as running on a server.
pub(super) fn enter_server() -> ServerGuard {
    SERVER.with(|s| s.set(s.get() + 1));
    ServerGuard
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        SERVER.with(|s| s.set(s.get().saturating_sub(1)));
    }
}

/// Rules that hold for commands a server runs (`rule_of` ids): what damages it, the data on it or what it reaches,
/// or stays on it (persistence). Every other rule guards this Mac's own tools and is never applied there: recursive
/// grep (servers have no rg), rg --hidden, pip, rust-anything, the zsh modifier, hidden payloads and look-alike hosts.
pub(super) const SERVER_RULES: &[&str] = &[
    "rm-rf",
    "xargs-rm-rf",
    "unknown-delete",
    "system-files",
    "kernel-write",
    "system-halt",
    "service-stop",
    "startup-item",
    "crontab",
    "shell-profile",
    "auth-file",
    "ssh-config",
    "command-shadow",
    "setuid",
    "world-writable",
    "container-volume",
    "container-all",
    "container-remove",
    "disk-wipe",
    "fork-bomb",
    "reverse-shell",
    "db-drop",
    "redis-flush",
    "cloud-delete",
    "cluster-delete",
    "storage-delete",
    "snapshot-delete",
    "secret-store-delete",
    "repo-delete",
    "hosted-delete",
    "package-unpublish",
    "git-discard",
    "git-clean",
    "git-stash-clear",
    "git-history",
    "git-rewrite",
    "git-internals",
    "git-force-push",
    "git-mirror-push",
    "remote-script",
    "server-damage",
    "server-auth-keys",
    "server-sudo",
    "ssm-server",
    "ssm-user",
    "ssm-decoded-file",
    "ssm-unreadable",
    "crash",
    "other",
];

/// Privacy rules: a secret read or printed on a server lands in Claude's context as well. Whether they hold there is
/// the user's call: flip `SERVER_PRIVACY`.
pub(super) const SERVER_PRIVACY_RULES: &[&str] = &[
    "secret-file",
    "key-file",
    "token-print",
    "env-dump",
    "secret-print",
    "vault-read",
    "secret-upload",
];
pub(super) const SERVER_PRIVACY: bool = true;

/// Whether a rule's verdict stands for the check running now: always on this Mac, on a server only for
/// `SERVER_RULES` (and `SERVER_PRIVACY_RULES` while `SERVER_PRIVACY`).
pub(super) fn applies(rule: &str) -> bool {
    !server_mode()
        || SERVER_RULES.contains(&rule)
        || (SERVER_PRIVACY && SERVER_PRIVACY_RULES.contains(&rule))
}

static MASK_PARAMS: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(--parameters|--cli-input-json)(=|\s+)(?:'[^']*'|"(?:\\.|[^"\\])*"|\S+)"#)
});
static MASK_WRAPPER: LazyLock<Regex> =
    LazyLock::new(|| re(r"\bssm\s+\S+(?:\s+\S+)?\s+--\s[^;&|\n]*"));

/// The command with what it sends through SSM left out, for rules that read the raw text (the pip rule): those
/// commands run on a server, and are checked as such.
pub(super) fn mask(command: &str) -> std::borrow::Cow<'_, str> {
    if !command.contains("ssm") {
        return std::borrow::Cow::Borrowed(command);
    }
    let first = MASK_PARAMS.replace_all(command, "$1$2SSM");
    std::borrow::Cow::Owned(MASK_WRAPPER.replace_all(&first, "ssm SERVER").into_owned())
}

const SUDO_SHORT_VAL: &str = "ugCDhprtTU";
const SUDO_LONG_VAL: &[&str] = &[
    "--user",
    "--group",
    "--chdir",
    "--prompt",
    "--role",
    "--type",
    "--other-user",
    "--host",
    "--close-from",
    "--command-timeout",
];

/// The command `sudo [options]` runs, as a command line (empty for none: `sudo -v`).
pub(super) fn sudo_inner(seg: &[String]) -> String {
    let args = &seg[1..];
    let k = skip_opts(args, SUDO_SHORT_VAL, SUDO_LONG_VAL);
    super::wrappers::shell_join(&args[k.min(args.len())..])
}

const HANDOVER: &str = "Ask the user to run it themselves with ! if they mean it.";

/// The block reason when a command sent to a server is one the rules stop.
pub(super) fn server_reason(what: &str, inner: &str) -> String {
    let first = inner
        .split(". ")
        .next()
        .unwrap_or(inner)
        .trim_end_matches('.');
    format!("runs on a server through SSM ({what}) a command the guard stops: {first}. {HANDOVER}")
}

/// The block reason for bash's own network paths in a text sent to a server, a comment aside: the shell then holds the
/// socket, which threat detection reports as a reverse shell (docs/adr/0011-no-shell-sockets-through-ssm.md).
pub(super) fn shell_socket(what: &str, text: &str) -> Option<String> {
    static PATH: LazyLock<Regex> = LazyLock::new(|| re(r"/dev/(?:tcp|udp)/"));
    if !PATH.is_match(text) {
        return None;
    }
    // Line by line as well: a comment inside a quoted `bash -c` script is still quoted text to `strip_comments`.
    crate::shell_words::strip_comments(text)
        .lines()
        .any(|l| !l.trim_start().starts_with('#') && PATH.is_match(l))
        .then(|| {
            format!(
                "sends a server bash's own network paths, /dev/tcp or /dev/udp ({what}). The shell then holds a network socket, which GuardDuty reports as a reverse shell (severity 8). To test a TCP port, let another program open the connection: `timeout 7 python3 -I -c 'import socket, sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5).close()' HOST PORT` exits 0 when it opens. Without python3: `curl -s -o /dev/null --connect-timeout 5 -m 2 -w '%{{time_connect}}' telnet://HOST:PORT </dev/null` prints 0.000000 when it doesn't."
            )
        })
}

/// The approval reason when what an SSM call sends can't be read.
pub(super) fn unreadable_reason(what: &str, why: &str) -> String {
    format!(
        "sends commands to a server through SSM that the guard can't read ({what}: {why}). Approve if you meant to; inline commands=[…], a JSON file in a temp or project folder, or b=$(base64 < script.sh) can be read."
    )
}

/// The block reason for `ssm SERVER USER -- COMMAND`.
pub(super) fn user_block(seg: &[String]) -> Option<String> {
    let (before, cmd) = wrapper(seg)?;
    (before.len() >= 2 && cmd.is_some()).then(|| {
        format!(
            "runs a command on a server as another user through the ssm wrapper (ssm {} {} -- …); a run as that user belongs to the person. {HANDOVER}",
            before[0], before[1]
        )
    })
}

/// The block reason for a command sent to a server that runs as another user (`sudo -u forge …`, `sudo -iu
/// forge`, `runuser -u forge`, `runuser -l forge -c …`, `su forge -c …`, `echo … | su forge`, `setpriv
/// --reuid=…`, `doas -u forge`): like `ssm SERVER USER --`, a run as the app user belongs to the person. root (or
/// 0) is fine.
pub(super) fn server_user(seg: &[String]) -> Option<String> {
    let v = pyfs::basename(seg.first()?);
    let args = &seg[1..];
    let user = match v {
        "sudo" => opt_user(
            args,
            "u",
            "C D g h p r t T U",
            &["--user"],
            SUDO_LONG_VALUE,
            false,
        ),
        "doas" => opt_user(args, "u", "C", &[], &[], false),
        "runuser" | "su" => opt_user(args, "u", "c g G s w", &["--user"], SU_LONG_VALUE, true),
        "setpriv" => args.iter().enumerate().find_map(|(i, a)| {
            ["--reuid", "--ruid", "--euid"].iter().find_map(|o| {
                if a == o {
                    args.get(i + 1).cloned()
                } else {
                    a.strip_prefix(o)?.strip_prefix('=').map(str::to_string)
                }
            })
        }),
        _ => None,
    }?;
    (user != "root" && user != "0").then(|| {
        format!(
            "runs a command on a server as another user ({v} … {user}); a run as that user belongs to the person. {HANDOVER}"
        )
    })
}

/// The block reason for `sudo` in a command sent to a server: SSM runs it as root already, and sudo there belongs to
/// the person.
pub(super) fn server_sudo_reason(seg: &[String]) -> String {
    let inner = sudo_inner(seg);
    let shown: String = inner.chars().take(60).collect();
    format!(
        "runs sudo on a server (sudo {shown}); SSM already runs as root, and sudo on a server goes to the person. {HANDOVER}"
    )
}

/// sudo's long options that take a value (in the next word or after `=`); `--user` is read on its own.
const SUDO_LONG_VALUE: &[&str] = &[
    "--group",
    "--close-from",
    "--chdir",
    "--host",
    "--prompt",
    "--role",
    "--type",
    "--command-timeout",
    "--other-user",
];
/// runuser's and su's long options that take a value.
const SU_LONG_VALUE: &[&str] = &[
    "--command",
    "--session-command",
    "--group",
    "--supp-group",
    "--shell",
    "--whitelist-environment",
];

/// The user a command's options name, reading options up to its first operand (`--` ends them): `user_short` (`-u
/// forge`, `-iu forge`, `-uforge`) or a `user_long` (`--user=forge`, `--user forge`); short letters in `value_short`
/// and long options in `value_long` take a value, which is skipped. With `operand_user` (su, runuser), the first
/// operand names the user when no option did.
fn opt_user(
    args: &[String],
    user_short: &str,
    value_short: &str,
    user_long: &[&str],
    value_long: &[&str],
    operand_user: bool,
) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, glued) = match long.split_once('=') {
                Some((n, val)) => (n, Some(val)),
                None => (long, None),
            };
            let name = &a[..2 + name.len()];
            if user_long.contains(&name) {
                return glued
                    .map(str::to_string)
                    .or_else(|| args.get(i + 1).cloned());
            }
            i += if value_long.contains(&name) && glued.is_none() {
                2
            } else {
                1
            };
            continue;
        }
        if a == "-" || !a.starts_with('-') {
            break;
        }
        let mut skip = 1;
        for (at, c) in a[1..].char_indices() {
            let rest = &a[2 + at..];
            if user_short.contains(c) {
                return if rest.is_empty() {
                    args.get(i + 1).cloned()
                } else {
                    Some(rest.to_string())
                };
            }
            if value_short.split(' ').any(|v| v.starts_with(c)) {
                if rest.is_empty() {
                    skip = 2;
                }
                break;
            }
        }
        i += skip;
    }
    if !operand_user {
        return None;
    }
    // `su - forge`, `runuser -l forge -c …`: options may follow the user too.
    let mut j = i;
    while j < args.len() {
        let a = args[j].as_str();
        if a == "-" {
            j += 1;
            continue;
        }
        if a.starts_with('-') {
            let takes = value_long.contains(&a)
                || (a.len() == 2 && value_short.split(' ').any(|v| a[1..].starts_with(v)));
            j += if takes { 2 } else { 1 };
            continue;
        }
        return Some(a.to_string());
    }
    None
}

/// A script decoded to a file and then run in the same command sent to a server (`echo $b | base64 -d > /tmp/j.sh
/// && bash /tmp/j.sh`, `… | base64 -di | tee j.sh; sh j.sh`): the guard can't read what runs. Run means the file
/// is a shell's script (`bash`, `sh`, `zsh`, `dash`, `ksh`, `source`, `.`) or the command itself; reading it (`jq .
/// a.json`) is not. Block, pointing at the form it reads.
pub(super) fn decoded_file_run(command: &str, segs: &[(Vec<String>, String)]) -> Option<String> {
    static DECODE_TO: LazyLock<Regex> = LazyLock::new(|| {
        // INFALLIBLE: a constant pattern, checked by `patterns_compile`.
        Regex::new(
            r"base64\s+(?:[^|;&\n]*\s)?(?:-[A-Za-z]*[dD][A-Za-z]*|--decode)(?:\s[^|;&\n]*?)?(?:>>?\s*|\|\s*(?:sudo\s+(?:-\S+\s+)*)?tee\s+(?:-\S+\s+)*)([^\s;&|<>]+)",
        )
        .unwrap()
    });
    if !command.contains("base64") {
        return None;
    }
    let norm = |f: &str| {
        f.trim_matches(['"', '\''])
            .trim_start_matches("./")
            .to_string()
    };
    let decoded: std::collections::HashSet<String> = DECODE_TO
        .captures_iter(command)
        .map(|c| norm(&c[1]))
        .collect();
    if decoded.is_empty() {
        return None;
    }
    segs.iter().find_map(|(seg, _)| {
        let mut words = seg.iter().map(String::as_str).peekable();
        // `sudo [-u root] bash f`: SSM runs as root already.
        if words.peek().is_some_and(|w| pyfs::basename(w) == "sudo") {
            words.next();
            while let Some(w) = words.next_if(|w| w.starts_with('-')) {
                if w == "-u" {
                    words.next();
                }
            }
        }
        let verb = words.next()?;
        let target = if matches!(
            pyfs::basename(verb),
            "bash" | "sh" | "zsh" | "dash" | "ksh" | "source" | "."
        ) {
            words.find(|w| !w.starts_with('-'))?
        } else {
            verb
        };
        let file = norm(target);
        decoded.contains(&file).then(|| {
            format!(
                "runs a script it decodes to a file on a server ({file}), which the guard can't read. Send it as `echo $b | base64 -d | bash` with b=$(base64 < script.sh) so it can be checked. {HANDOVER}"
            )
        })
    })
}

/// `ssm [opts] SERVER [USER] [-- COMMAND...]`: the words before `--` that aren't options, and the command.
fn wrapper(seg: &[String]) -> Option<(Vec<&str>, Option<String>)> {
    if seg.first().is_none_or(|v| pyfs::basename(v) != "ssm") {
        return None;
    }
    let args = &seg[1..];
    let dash = args.iter().position(|a| a == "--");
    let before: Vec<&str> = args[..dash.unwrap_or(args.len())]
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    let cmd = dash
        .map(|d| args[d + 1..].join(" "))
        .filter(|c| !c.trim().is_empty());
    Some((before, cmd))
}

/// `echo PAYLOAD | base64 -d | [sudo …] bash`: the payload (a literal, `$b`, quoted or not) a shell runs decoded.
static DECODE_RUN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?:echo|printf)\s+(?:(?:'%s'|"%s"|%s)\s+)?(?:-n\s+)?("[^"]*"|'[^']*'|[^\s|;&]+)\s*\|\s*base64\s+(?:-d|-D|--decode)(?:\s+-[A-Za-z]+)*\s*\|\s*(?:sudo(?:\s+-[A-Za-z-]+(?:\s+[^-\s|;&]\S*)?)*\s+)?(?:\S*/)?(?:ba|z|da|k)?sh\b(?:\s+-s)?"#,
    )
});
/// Any decoded text piped into a shell.
static DECODE_LOOSE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"base64\s+(?:[^|;&\n]*\s)?(?:-d|-D|--decode)\b[^;&\n]*\|\s*(?:sudo\b[^|;&\n]*\s)?(?:\S*/)?(?:ba|z|da|k)?sh\b",
    )
});
static KEY: LazyLock<Regex> = LazyLock::new(|| re(r"^\s*([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)$"));

/// Session documents that forward ports or carry SSH and run no command.
const NO_COMMAND_DOCS: &[&str] = &[
    "AWS-StartPortForwardingSession",
    "AWS-StartPortForwardingSessionToRemoteHost",
    "AWS-StartPortForwardingSessionToSocket",
    "AWS-StartSSHSession",
];

/// Every SSM call in `segs` and what it sends. `command`: the command text (for the variables it sets); `read`:
/// reads a file the command names (`file://x.json`, the script a payload encodes), heredocs it writes included.
pub(super) fn sent(
    segs: &[(Vec<String>, String)],
    command: &str,
    whole: &str,
    read: &mut dyn FnMut(&str) -> Script,
) -> Vec<Sent> {
    if !segs.iter().any(|(seg, _)| {
        seg.first()
            .is_some_and(|v| matches!(pyfs::basename(v), "aws" | "ssm"))
    }) {
        return Vec::new();
    }
    let mut vals = Values::new(command, whole, segs, read);
    let mut out = Vec::new();
    for (seg, _) in segs {
        if let Some((before, Some(cmd))) = wrapper(seg) {
            let server = before.first().copied().unwrap_or("");
            out.push(Sent {
                what: format!("ssm {server} --"),
                payloads: expand(vec![cmd], &mut vals, 0),
            });
            continue;
        }
        if seg.first().is_some_and(|v| pyfs::basename(v) == "aws") {
            if let Some(s) = aws_ssm(&seg[1..], &mut vals) {
                out.push(s);
            }
        }
    }
    out
}

/// The value of `--name V` or `--name=V`, last one first.
fn values(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if a == name {
            out.extend(args.get(i + 1).cloned());
        } else if let Some(v) = a.strip_prefix(&format!("{name}=")) {
            out.push(v.to_string());
        }
    }
    out
}

fn aws_ssm(args: &[String], vals: &mut Values) -> Option<Sent> {
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() && pos.len() < 3 {
        let a = args[i].as_str();
        if a.starts_with('-') {
            if AWS_VALUE.contains(&a) {
                i += 1;
            }
        } else {
            pos.push(a);
        }
        i += 1;
    }
    let op = match pos.as_slice() {
        ["ssm", op @ ("send-command" | "start-session"), rest @ ..]
            if rest.first() != Some(&"help") =>
        {
            *op
        }
        _ => return None,
    };
    if args
        .iter()
        .any(|a| a == "--help" || a.starts_with("--generate-cli-skeleton"))
    {
        return None;
    }
    let what = format!("aws ssm {op}");
    let mut doc: Option<String> = values(args, "--document-name").pop();
    let mut lists: Vec<Vec<String>> = Vec::new();
    let mut unreadable: Vec<String> = Vec::new();
    let mut found_params = false;
    for v in values(args, "--cli-input-json") {
        match value_text(&v, vals).and_then(|t| {
            serde_json::from_str::<Value>(&t).map_err(|_| "--cli-input-json isn't JSON".to_string())
        }) {
            Ok(j) => {
                if doc.is_none() {
                    doc = j["DocumentName"].as_str().map(str::to_string);
                }
                if let Some(p) = j.get("Parameters") {
                    found_params = true;
                    lists.extend(json_commands(p));
                }
            }
            Err(why) => unreadable.push(why),
        }
    }
    if !values(args, "--cli-input-yaml").is_empty() {
        unreadable.push("--cli-input-yaml".into());
    }
    for v in values(args, "--parameters") {
        found_params = true;
        match parameters(&v, vals) {
            Ok(l) => lists.extend(l),
            Err(why) => unreadable.push(why),
        }
    }
    let doc_name = doc
        .as_deref()
        .map(|d| d.rsplit('/').next().unwrap_or(d).to_string());
    if op == "start-session"
        && doc_name
            .as_deref()
            .is_none_or(|d| NO_COMMAND_DOCS.contains(&d))
    {
        return None;
    }
    let mut payloads: Vec<Payload> = unreadable.into_iter().map(Payload::Unreadable).collect();
    if lists.is_empty() && payloads.is_empty() {
        payloads.push(Payload::Unreadable(if found_params {
            "no commands in its parameters".into()
        } else {
            "no --parameters".into()
        }));
    }
    let texts: Vec<String> = lists.into_iter().map(|l| l.join("\n")).collect();
    payloads.extend(expand(texts, vals, 0));
    Some(Sent { what, payloads })
}

/// The text of a parameter value: the file a `file://` or `fileb://` value names (written earlier in the command
/// or on disk), else the value with the variables and substitutions it uses read in.
fn value_text(v: &str, vals: &mut Values) -> Result<String, String> {
    match v
        .strip_prefix("file://")
        .or_else(|| v.strip_prefix("fileb://"))
    {
        Some(path) => vals.file(path),
        None if v.contains('$') => vals
            .word(v)
            .ok_or_else(|| "a value built from variables or tools it can't follow".to_string()),
        None => Ok(v.to_string()),
    }
}

/// The command lists `--parameters` sends: the value as written when it reads as commands, else with its
/// variables and substitutions read in (`"$P"`, `"$(jq -n --rawfile s f '{commands:[$s]}')"`).
fn parameters(v: &str, vals: &mut Values) -> Result<Vec<Vec<String>>, String> {
    if let Some(path) = v
        .strip_prefix("file://")
        .or_else(|| v.strip_prefix("fileb://"))
    {
        return params(&vals.file(path)?);
    }
    let as_written = params(v);
    let plain = !v.contains("$(")
        && as_written
            .as_ref()
            .is_ok_and(|l| l.iter().all(|c| readable(&c.join("\n")).is_ok()));
    if plain || !v.contains('$') {
        return as_written;
    }
    vals.missing = None;
    match vals.word(v).map(|e| params(&e)) {
        Some(Ok(l)) => Ok(l),
        _ => match as_written {
            Ok(l) => Ok(l),
            Err(_) => Err(match vals.missing.take() {
                Some(why) => format!("--parameters reads a file it can't: {why}"),
                None => "--parameters built from variables or tools it can't follow".into(),
            }),
        },
    }
}

/// The command lists in a parameters value: JSON or the CLI's shorthand.
fn params(text: &str) -> Result<Vec<Vec<String>>, String> {
    let t = text.trim();
    if t.starts_with('{') {
        let j: Value =
            serde_json::from_str(t).map_err(|_| "--parameters isn't valid JSON".to_string())?;
        return Ok(json_commands(&j));
    }
    let pairs = shorthand(t).ok_or_else(|| "--parameters it can't parse".to_string())?;
    Ok(pairs
        .into_iter()
        .filter(|(k, _)| is_command_key(k))
        .map(|(_, v)| v)
        .collect())
}

fn is_command_key(k: &str) -> bool {
    matches!(k, "commands" | "command")
}

fn json_commands(p: &Value) -> Vec<Vec<String>> {
    let Some(obj) = p.as_object() else {
        return Vec::new();
    };
    obj.iter()
        .filter(|(k, _)| is_command_key(k))
        .map(|(_, v)| match v {
            Value::Array(items) => items
                .iter()
                .map(|i| i.as_str().map_or_else(|| i.to_string(), str::to_string))
                .collect(),
            Value::String(s) => vec![s.clone()],
            other => vec![other.to_string()],
        })
        .collect()
}

/// The CLI's shorthand: `key=value,key=[item,"item"],…` as (key, items). None when it isn't that shape.
fn shorthand(text: &str) -> Option<Vec<(String, Vec<String>)>> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for piece in split_top(text) {
        if let Some(c) = KEY.captures(&piece) {
            let value = c[2].trim().to_string();
            let items = match value.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
                Some(inner) => split_top(inner).iter().map(|i| unquote(i)).collect(),
                None => vec![unquote(&value)],
            };
            out.push((c[1].to_string(), items));
        } else {
            // A bare list continues the key before it (`commands=a,b`).
            out.last_mut()?.1.push(unquote(&piece));
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Splits at commas outside quotes and brackets.
fn split_top(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut depth = 0usize;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                cur.push(c);
                if c == '\\' {
                    if let Some(n) = chars.next() {
                        cur.push(n);
                    }
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    cur.push(c);
                }
                '[' | '{' => {
                    depth += 1;
                    cur.push(c);
                }
                ']' | '}' => {
                    depth = depth.saturating_sub(1);
                    cur.push(c);
                }
                ',' if depth == 0 => out.push(std::mem::take(&mut cur)),
                _ => cur.push(c),
            },
        }
    }
    out.push(cur);
    out.into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// An item without its quotes, backslash escapes resolved inside double quotes.
fn unquote(item: &str) -> String {
    let t = item.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let mut out = String::new();
        let mut chars = t[1..t.len() - 1].chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(n) => out.push(n),
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        out
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// Command texts as the server gets them: a base64 payload run by a shell (`echo PAYLOAD | base64 -d | bash`, the
/// payload a literal or a value the command builds, as `b=$(base64 < f)`) is replaced by its decoded script, itself
/// read the same way; a payload that can't be decoded, or a text that doesn't parse or names its command with a
/// variable, is unreadable.
fn expand(texts: Vec<String>, vals: &mut Values, depth: usize) -> Vec<Payload> {
    let mut out = Vec::new();
    for text in texts {
        if !text.contains("base64") {
            out.push(checked(text));
            continue;
        }
        let mut rest = String::new();
        let mut scripts = Vec::new();
        let mut last = 0;
        let mut failed = None;
        for c in DECODE_RUN.captures_iter(&text) {
            let m = c.get(0).map_or(0..0, |m| m.range());
            rest.push_str(&text[last..m.start]);
            rest.push_str("true");
            last = m.end;
            let payload = &c[1];
            match vals
                .raw(payload)
                .as_deref()
                .and_then(super::shellvals::decode_base64)
            {
                Some(script) => scripts.push(script),
                None => {
                    failed = Some(if payload.contains('$') {
                        format!("a base64 payload in {payload} that it can't decode")
                    } else {
                        "a base64 payload that isn't valid base64 text".to_string()
                    });
                    break;
                }
            }
        }
        rest.push_str(&text[last..]);
        if let Some(why) = failed {
            out.push(Payload::Unreadable(why));
            continue;
        }
        if DECODE_LOOSE.is_match(&rest) {
            out.push(Payload::Unreadable(
                "a decoded payload run by a shell".into(),
            ));
            continue;
        }
        out.push(checked(rest));
        if depth >= 3 {
            out.extend(
                scripts
                    .iter()
                    .map(|_| Payload::Unreadable("base64 payloads nested too deep".into())),
            );
        } else {
            out.extend(expand(scripts, vals, depth + 1));
        }
    }
    out
}

fn checked(t: String) -> Payload {
    match readable(&t) {
        Ok(()) => Payload::Text(t),
        Err(why) => Payload::Unreadable(why),
    }
}

/// Whether a command text parses and names each command it runs.
fn readable(text: &str) -> Result<(), String> {
    let tokens = super::lex_lines(text).map_err(|_| "a command that doesn't parse".to_string())?;
    for (seg, _) in super::segments_with_seps(tokens) {
        if seg
            .first()
            .is_some_and(|v| v.starts_with('$') || v.starts_with('`'))
        {
            return Err(format!("a command named by a variable ({})", seg[0]));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: &str) -> Script {
        Script::Skip
    }

    fn texts(cmd: &str) -> Vec<String> {
        let segs = super::super::segments_with_seps(super::super::lex_lines(cmd).unwrap());
        sent(&segs, cmd, cmd, &mut none)
            .into_iter()
            .flat_map(|s| s.payloads)
            .map(|p| match p {
                Payload::Text(t) => format!("T:{t}"),
                Payload::Unreadable(w) => format!("U:{w}"),
            })
            .collect()
    }

    #[test]
    fn patterns_compile() {
        let _ = (
            &*DECODE_RUN,
            &*DECODE_LOOSE,
            &*KEY,
            &*MASK_PARAMS,
            &*MASK_WRAPPER,
        );
    }

    #[test]
    fn shorthand_forms() {
        assert_eq!(
            shorthand(r#"commands=["sudo systemctl restart nginx","echo ok"]"#).unwrap(),
            [(
                "commands".to_string(),
                vec!["sudo systemctl restart nginx".to_string(), "echo ok".into()]
            )]
        );
        assert_eq!(
            shorthand(r#"commands="ls -l",executionTimeout=["60"]"#).unwrap(),
            [
                ("commands".to_string(), vec!["ls -l".to_string()]),
                ("executionTimeout".to_string(), vec!["60".to_string()])
            ]
        );
        assert_eq!(
            shorthand("commands=uptime,df -h").unwrap(),
            [(
                "commands".to_string(),
                vec!["uptime".to_string(), "df -h".into()]
            )]
        );
        assert_eq!(
            shorthand(r#"commands=["echo \"a,b\""]"#).unwrap()[0].1,
            ["echo \"a,b\""]
        );
        assert!(shorthand("$P").is_none());
    }

    #[test]
    fn reads_parameters() {
        assert_eq!(
            texts(
                r#"aws ssm send-command --document-name AWS-RunShellScript --targets Key=x,Values=y --parameters 'commands=["uptime","df -h"]'"#
            ),
            ["T:uptime\ndf -h"]
        );
        assert_eq!(
            texts(
                r#"aws --profile p ssm send-command --parameters '{"commands":["reboot"]}' --instance-ids i-1"#
            ),
            ["T:reboot"]
        );
        assert_eq!(
            texts(r#"aws ssm send-command --parameters=commands="ls -l" --instance-ids i-1"#),
            ["T:ls -l"]
        );
        assert_eq!(
            texts(r#"aws ssm send-command --instance-ids i-1 --parameters "$(jq -n '{}')""#)[0],
            "U:no commands in its parameters"
        );
        assert_eq!(
            texts(
                r#"aws ssm send-command --instance-ids i-1 --parameters "$(python3 -c 'print(1)')""#
            )[0],
            "U:--parameters built from variables or tools it can't follow"
        );
        assert!(
            texts(r#"aws ssm send-command --instance-ids i-1 --parameters 'commands=["$CMD"]'"#)[0]
                .starts_with("U:a command named by a variable")
        );
        assert!(
            texts(
                "aws ssm send-command --instance-ids i-1 --parameters file:///nonexistent/p.json"
            )[0]
            .starts_with("U:/nonexistent/p.json isn't a file")
        );
        assert_eq!(
            texts("aws ssm send-command --instance-ids i-1 --document-name AWS-RunPatchBaseline"),
            ["U:no --parameters"]
        );
    }

    #[test]
    fn sessions() {
        assert!(texts("aws ssm start-session --target i-1").is_empty());
        assert!(texts("aws ssm start-session --target i-1 --document-name AWS-StartPortForwardingSessionToRemoteHost --parameters host=db,portNumber=3306,localPortNumber=3307").is_empty());
        assert_eq!(
            texts(
                r#"aws ssm start-session --target i-1 --document-name AWS-StartInteractiveCommand --parameters command="sudo reboot""#
            ),
            ["T:sudo reboot"]
        );
        assert_eq!(
            texts("aws ssm start-session --target i-1 --document-name Custom-Doc"),
            ["U:no --parameters"]
        );
    }

    #[test]
    fn base64_payloads() {
        let segs_of =
            |c: &str| super::super::segments_with_seps(super::super::lex_lines(c).unwrap());
        let cmd = r#"b=$(base64 < deploy.sh); aws ssm send-command --instance-ids i-1 --parameters "commands=[\"echo $b | base64 -d | sudo bash\"]""#;
        let mut read = |f: &str| {
            assert_eq!(f, "deploy.sh");
            Script::Text("reboot\n".into(), std::path::PathBuf::from(f))
        };
        let got: Vec<String> = sent(&segs_of(cmd), cmd, cmd, &mut read)
            .into_iter()
            .flat_map(|s| s.payloads)
            .map(|p| match p {
                Payload::Text(t) => t,
                Payload::Unreadable(w) => format!("U:{w}"),
            })
            .collect();
        assert_eq!(got, ["true", "reboot\n"]);
        // A literal payload decodes in place; so does one the command builds in a variable.
        let lit = super::super::shellvals::encode_base64(b"sudo systemctl restart nginx\n");
        assert_eq!(
            texts(&format!(
                "aws ssm send-command --instance-ids i-1 --parameters 'commands=[\"echo {lit} | base64 -d | bash\"]'"
            )),
            ["T:true", "T:sudo systemctl restart nginx\n"]
        );
        assert_eq!(
            texts(&format!(
                "b={lit}; aws ssm send-command --instance-ids i-1 --parameters \"commands=[\\\"echo $b | base64 -d | bash\\\"]\""
            )),
            ["T:true", "T:sudo systemctl restart nginx\n"]
        );
        assert!(texts(r#"aws ssm send-command --instance-ids i-1 --parameters 'commands=["echo not*base64 | base64 -d | bash"]'"#)[0]
            .starts_with("U:a base64 payload that isn't valid"));
        assert!(texts(r#"aws ssm send-command --instance-ids i-1 --parameters "commands=[\"echo $z | base64 -d | bash\"]""#)[0]
            .starts_with("U:a base64 payload in $z"));

        assert!(texts(r#"aws ssm send-command --instance-ids i-1 --parameters 'commands=["echo aGk= | base64 --decode | gunzip | sh"]'"#)[0]
            .starts_with("U:a decoded payload"));
    }

    #[test]
    fn ssm_wrapper() {
        assert_eq!(
            texts("ssm web-1 -- sudo systemctl status nginx"),
            ["T:sudo systemctl status nginx"]
        );
        assert!(texts("ssm web-1").is_empty());
        let seg = |c: &str| super::super::lex_lines(c).unwrap();
        assert!(user_block(&seg("ssm web-1 app -- php artisan migrate")).is_some());
        assert!(user_block(&seg("ssm web-1 -- whoami")).is_none());
        assert!(user_block(&seg("ssm web-1 app")).is_none());
    }

    #[test]
    fn runs_as_another_user() {
        let seg = |c: &str| super::super::lex_lines(c).unwrap();
        for c in [
            "sudo -u forge ls",
            "sudo -iu forge ls",
            "sudo -uforge ls",
            "sudo --user=forge ls",
            "sudo -H -u forge ls",
            "sudo -g www -u forge ls",
            "runuser -u forge -- ls",
            "runuser -l forge -c ls",
            "runuser forge -c ls",
            "su forge -c ls",
            "su - forge",
            "su forge",
            "su -s /bin/bash forge",
            "setpriv --reuid=1000 ls",
            "setpriv --reuid 1000 --regid 1000 ls",
            "doas -u forge ls",
        ] {
            assert!(server_user(&seg(c)).is_some(), "{c}");
        }
        for c in [
            "sudo journalctl -u nginx",
            "sudo ps -aux",
            "sudo systemctl --user status x",
            "sudo -u root ls",
            "sudo -u 0 ls",
            "sudo -g www ls",
            "sudo -C 3 ls -u x",
            "sudo -i",
            "sudo -- ls -u forge",
            "runuser -u root -- ls",
            "su",
            "su -",
            "su -c ls",
            "su - root -c ls",
            "setpriv --reuid=0 ls",
            "setpriv --regid=1000 ls",
        ] {
            assert!(server_user(&seg(c)).is_none(), "{c}");
        }
    }

    #[test]
    fn decoded_file_runs() {
        let run = |c: &str| {
            let segs = super::super::segments_with_seps(super::super::lex_lines(c).unwrap());
            decoded_file_run(c, &segs)
        };
        for c in [
            "echo $b | base64 -d > /tmp/j.sh && bash /tmp/j.sh",
            "echo $b | base64 -di > a.sh; bash a.sh",
            "echo $b | base64 --decode > a.sh; sh -e ./a.sh",
            "echo $b | base64 -d | tee a.sh; bash a.sh",
            "echo $b | base64 -d | sudo tee -a /tmp/a.sh >/dev/null; sudo bash /tmp/a.sh",
            "echo $b | base64 -d > run; chmod +x run; ./run",
            "echo $b | base64 -d > a.sh; source a.sh",
        ] {
            assert!(run(c).is_some(), "{c}");
        }
        for c in [
            "echo $b | base64 -d > a.json; jq . a.json",
            "echo $b | base64 -d > a.sh; cat a.sh",
            "echo $b | base64 -d > a.sh; bash -n other.sh",
            "base64 -i in.txt > a.b64; bash a.b64.sh",
        ] {
            assert!(run(c).is_none(), "{c}");
        }
        // Many decodes stay linear: one pattern pass, names deduplicated.
        let many: String = (0..20_000)
            .map(|i| format!("echo $b | base64 -d > f{}.json; ", i % 50))
            .collect::<String>()
            + "bash f7.json";
        let started = std::time::Instant::now();
        assert!(run(&many).is_some());
        // Linear stays well under the hook's 10 s timeout even on a busy runner; quadratic would not.
        assert!(
            started.elapsed()
                < std::time::Duration::from_secs(if cfg!(debug_assertions) { 30 } else { 8 })
        );
    }

    #[test]
    fn reasons_have_rule_ids() {
        let id = super::super::rule_of;
        assert_eq!(
            id(&server_reason(
                "aws ssm send-command",
                "shuts down (reboot). Ask."
            )),
            "ssm-server"
        );
        assert_eq!(
            id(&unreadable_reason("aws ssm send-command", "x")),
            "ssm-unreadable"
        );
        let seg = super::super::lex_lines("ssm web-1 app -- id").unwrap();
        assert_eq!(id(&user_block(&seg).unwrap()), "ssm-user");
        let socket = shell_socket("aws ssm send-command", "exec 3<>/dev/tcp/db-1/3306");
        assert_eq!(id(&socket.unwrap()), "ssm-shell-socket");
    }

    #[test]
    fn sudo_words() {
        let seg = |c: &str| super::super::lex_lines(c).unwrap();
        assert_eq!(
            sudo_inner(&seg("sudo -u app php artisan migrate")),
            "php artisan migrate"
        );
        assert_eq!(
            sudo_inner(&seg("sudo -E bash -c 'rm -rf /srv/x'")),
            "bash -c 'rm -rf /srv/x'"
        );
        assert_eq!(sudo_inner(&seg("sudo -v")), "");
    }
}
