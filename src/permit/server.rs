//! `aws ssm send-command` to a server the person listed (`[ssm] read_only_instances`, local file only), when every
//! command it sends only reads. Programs, their options and the files they print are allowlists: anything else is an
//! error, so the prompt shows.

use super::command::{Found, Op, R, Segment, segments, text_checks};
use super::map::Map;
use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

const AWS_VALUE_FLAGS: &[&str] = &[
    "--region",
    "--profile",
    "--output",
    "--query",
    "--comment",
    "--timeout-seconds",
    "--document-name",
    "--parameters",
    "--command-id",
    "--instance-id",
];
const RUN_SHELL: &str = "AWS-RunShellScript";
/// Properties `systemctl show` may print. Without `-p`, and with `Environment` or `ExecStart`, it prints secrets.
const UNIT_PROPERTIES: &[&str] = &[
    "ActiveState",
    "SubState",
    "LoadState",
    "UnitFileState",
    "Result",
    "MainPID",
    "NRestarts",
    "ExecMainCode",
    "ExecMainStatus",
    "ExecMainPID",
    "ExecMainStartTimestamp",
    "ExecMainExitTimestamp",
    "ActiveEnterTimestamp",
    "ActiveExitTimestamp",
    "InactiveEnterTimestamp",
    "InactiveExitTimestamp",
    "StateChangeTimestamp",
    "LastTriggerUSec",
    "NextElapseUSecRealtime",
    "NextElapseUSecMonotonic",
    "MemoryCurrent",
    "MemoryPeak",
    "CPUUsageNSec",
    "TasksCurrent",
    "Id",
    "Description",
    "FragmentPath",
];

/// Go template fields as docker's `--format` takes them (`{{.Names}}`): the only `{{…}}` SSM doesn't fill in itself.
static DOCKER_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{\.[A-Za-z.]+\}\}").unwrap());

/// `id=$(aws …)` opening a command, one simple command inside, nothing the shell expands.
static CAPTURED_SEND: LazyLock<Regex> = LazyLock::new(|| {
    let send =
        r#"((?:rtk\s+)?aws\s(?:[^()'"$`\\;&|<>\n]|\\['\n]|'[^']*'|"(?:[^"\\$`]|\\["\\])*")*)"#;
    Regex::new(&format!(
        r#"^\s*((?i:cid|cmd|id|cmd_?id|command_?id))=(?:\$\({send}\)|"\$\({send}\)")(\s*(?:;|&&|\n))"#
    ))
    .unwrap()
});
/// The captured value is then SSM's own id, which can't add an option or a program to what follows.
static COMMAND_ID_QUERY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\s--query[= ]['"]?Command\.CommandId['"]?(?:\s|$)"#).unwrap());

/// The options a program may be given; everything that isn't an option is an operand.
struct Options {
    /// Options that take a value (`-n 5`, `-n5`, `--lines 5`, `--lines=5`).
    values: &'static [&'static str],
    words: &'static [&'static str],
    /// Single letters that can be combined (`-la`).
    letters: &'static str,
}

struct Given<'a> {
    operands: Vec<&'a str>,
    options: Vec<(&'a str, &'a str)>,
    letters: String,
}

impl Given<'_> {
    fn has(&self, option: &str) -> bool {
        self.options.iter().any(|(o, _)| *o == option)
    }
    fn no_operands(&self, name: &str) -> R<()> {
        match self.operands.first() {
            Some(o) => Err(format!("{name} with {o}")),
            None => Ok(()),
        }
    }
}

impl Options {
    fn read<'a>(&self, name: &str, args: &'a [String]) -> R<Given<'a>> {
        let mut given = Given {
            operands: Vec::new(),
            options: Vec::new(),
            letters: String::new(),
        };
        let mut rest = args.iter().map(String::as_str);
        while let Some(a) = rest.next() {
            let refused = || format!("{name} {a} isn't a read permit knows");
            let Some(body) = a.strip_prefix('-').filter(|b| !b.is_empty()) else {
                given.operands.push(a);
                continue;
            };
            if self.values.contains(&a) {
                let v = rest.next().ok_or_else(|| format!("{a} without a value"))?;
                given.options.push((a, v));
            } else if let Some(long) = body.strip_prefix('-') {
                match a.split_once('=') {
                    Some((o, v)) if self.values.contains(&o) => given.options.push((o, v)),
                    None if !long.is_empty() && self.words.contains(&a) => {
                        given.options.push((a, ""))
                    }
                    _ => return Err(refused()),
                }
            } else if body.chars().all(|c| self.letters.contains(c)) {
                given.letters.push_str(body);
            } else if let Some((o, v)) = a.split_at_checked(2)
                && self.values.contains(&o)
            {
                given.options.push((o, v));
            } else if self.values.contains(&"-n") && body.chars().all(|c| c.is_ascii_digit()) {
                given.options.push(("-n", body));
            } else {
                return Err(refused());
            }
        }
        Ok(given)
    }
}

/// `id=$(aws ssm send-command …); …; aws ssm get-command-invocation --command-id "$id"` with the id written out, so
/// the rest of permit reads it as separate commands. Any other text comes back as it is.
pub(super) fn send_and_fetch(command: &str) -> Cow<'_, str> {
    let Some(c) = CAPTURED_SEND.captures(command) else {
        return command.into();
    };
    let send = c.get(2).or(c.get(3)).map_or("", |m| m.as_str());
    if !COMMAND_ID_QUERY.is_match(send) {
        return command.into();
    }
    let (name, rest) = (&c[1], &command[c.get(0).unwrap().end()..]);
    let used = Regex::new(&format!(
        r#"(--command-id[= ])(?:"\${name}"|"\$\{{{name}\}}"|\${name}\b|\$\{{{name}\}})"#
    ))
    .unwrap();
    let rest = used.replace_all(rest, "${1}captured-id");
    format!("{send}{}{rest}", &c[4]).into()
}

/// `args`: everything after `aws`. None for fetching a command's result, which nothing needs approving for.
pub(super) fn aws(map: &Map, args: &[String]) -> R<Option<Found>> {
    if map.ssm_read.is_empty() {
        return Err("aws isn't something permit approves".into());
    }
    let mut verbs: Vec<&str> = Vec::new();
    let mut given: Vec<(&str, &str)> = Vec::new();
    let mut instances: Vec<&str> = Vec::new();
    let mut i = 0;
    while let Some(a) = args.get(i).map(String::as_str) {
        i += 1;
        if a == "--instance-ids" {
            if !instances.is_empty() {
                return Err("--instance-ids given twice".into());
            }
            while let Some(id) = args.get(i).filter(|v| !v.starts_with('-')) {
                instances.push(id);
                i += 1;
            }
            continue;
        }
        if a == "--no-cli-pager" {
            continue;
        }
        if !a.starts_with('-') {
            verbs.push(a);
            continue;
        }
        let (flag, value) = match a.split_once('=') {
            Some((f, v)) => (f, v),
            None => {
                i += 1;
                let v = args
                    .get(i - 1)
                    .ok_or_else(|| format!("{a} without a value"))?;
                (a, v.as_str())
            }
        };
        if !AWS_VALUE_FLAGS.contains(&flag) {
            return Err(format!("the aws option {flag} isn't one permit knows"));
        }
        if given.iter().any(|(f, _)| *f == flag) {
            return Err(format!("{flag} given twice"));
        }
        given.push((flag, value));
    }
    match verbs[..] {
        ["ssm", "get-command-invocation"] | ["ssm", "wait", "command-executed"] => return Ok(None),
        ["ssm", "send-command"] => {}
        _ => return Err("aws: only ssm send-command to a listed server is approved".into()),
    }
    let value = |flag: &str| given.iter().find(|(f, _)| *f == flag).map(|(_, v)| *v);
    if value("--document-name") != Some(RUN_SHELL) {
        return Err(format!("the SSM document isn't {RUN_SHELL}"));
    }
    if instances.is_empty() {
        return Err("no --instance-ids".into());
    }
    if let Some(id) = instances
        .iter()
        .find(|i| !map.ssm_read.iter().any(|m| m == *i))
    {
        return Err(format!("{id} isn't in ssm.read_only_instances"));
    }
    let mut programs: Vec<String> = Vec::new();
    for line in sent_commands(value("--parameters").ok_or("no --parameters")?)? {
        for p in only_reads(&line)? {
            if !programs.contains(&p) {
                programs.push(p);
            }
        }
    }
    if programs.is_empty() {
        return Err("it sends no command".into());
    }
    Ok(Some(Found {
        rule: "environments.local.toml ssm.read_only_instances".into(),
        target: format!("{} (reads: {})", instances.join(" "), programs.join(", ")),
    }))
}

/// The commands in `--parameters`: `commands=["…","…"]` or `{"commands":["…"]}`, inline and nothing else.
fn sent_commands(parameters: &str) -> R<Vec<String>> {
    if DOCKER_FIELD.replace_all(parameters, "").contains("{{") {
        return Err("SSM fills in {{…}} itself, so what runs can't be read".into());
    }
    let list = match parameters.trim().strip_prefix("commands=") {
        // The AWS CLI's shorthand has its own escapes; with none but `\"` its list reads as JSON.
        Some(l) if !l.replace("\\\"", "").contains('\\') => serde_json::from_str(l).ok(),
        Some(_) => None,
        None => match serde_json::from_str(parameters) {
            Ok(serde_json::Value::Object(mut o)) if o.len() == 1 => o.remove("commands"),
            _ => None,
        },
    };
    list.and_then(|v: serde_json::Value| serde_json::from_value(v).ok())
        .ok_or_else(|| "--parameters isn't a plain list of commands".into())
}

/// The programs a server command runs, when each only reads.
fn only_reads(line: &str) -> R<Vec<String>> {
    text_checks(line)?;
    segments(line, true)?
        .iter()
        .map(|s| read_only(s).map(|()| s.words[0].clone()))
        .collect()
}

fn read_only(seg: &Segment) -> R<()> {
    let name = seg.words[0].as_str();
    let args = &seg.words[1..];
    if seg.before == Op::Pipe {
        return filter(name, args);
    }
    let opts = |values, words, letters| {
        Options {
            values,
            words,
            letters,
        }
        .read(name, args)
    };
    match name {
        "systemctl" => systemctl(args),
        "docker" => docker(args),
        "journalctl" => opts(
            &[
                "-u",
                "--unit",
                "-n",
                "--lines",
                "-S",
                "--since",
                "-U",
                "--until",
                "-o",
                "--output",
                "-p",
                "--priority",
                "-g",
                "--grep",
                "-t",
                "--identifier",
            ],
            &["--no-pager", "--utc", "--reverse", "--quiet", "--dmesg"],
            "qrkxb",
        )?
        .no_operands(name),
        "grep" => {
            let given = grep(args)?;
            let files = &given.operands;
            let counts = given.letters.contains(['c', 'l', 'L', 'q']);
            if files.is_empty() {
                return Err("grep with no file".into());
            }
            files
                .iter()
                .try_for_each(|f| if counts { server_path(f) } else { log_path(f) })
        }
        "head" | "tail" => {
            let given = opts(&["-n", "--lines", "-c", "--bytes"], &[], "qv")?;
            if given.operands.is_empty() {
                return Err(format!("{name} with no file"));
            }
            given.operands.iter().try_for_each(|f| log_path(f))
        }
        "wc" => paths(&opts(&[], &[], "lcwm")?),
        "ls" => paths(&opts(
            &["--time-style", "--sort"],
            &["--all", "--full-time", "--human-readable"],
            "laAhtrR1dSinsFgopkcu",
        )?),
        "stat" => paths(&opts(&["-c", "--format"], &[], "L")?),
        "sha256sum" => paths(&opts(&[], &[], "")?),
        "df" => paths(&opts(&[], &[], "hTiPka")?),
        "du" => paths(&opts(&["-d", "--max-depth"], &[], "shxackm")?),
        "free" => opts(&[], &[], "hmgbkt")?.no_operands(name),
        "ss" => opts(&[], &[], "ltunpaH46")?.no_operands(name),
        "uname" => opts(&[], &[], "asnrvmpio")?.no_operands(name),
        "uptime" | "whoami" | "id" | "nproc" | "hostname" | "true" => {
            opts(&[], &[], "")?.no_operands(name)
        }
        "date" => match opts(&[], &[], "u")?
            .operands
            .iter()
            .find(|o| !o.starts_with('+'))
        {
            Some(o) => Err(format!("date with {o}")),
            None => Ok(()),
        },
        "sleep" => match args {
            [n] if n.len() <= 3 && n.chars().all(|c| c.is_ascii_digit()) => Ok(()),
            _ => Err("sleep permit doesn't read".into()),
        },
        "echo" => Ok(()),
        "cd" => match args {
            [dir] if seg.after != Op::Pipe => server_path(dir),
            _ => Err("a cd permit can't follow".into()),
        },
        _ => Err(format!("{name} on a server isn't a read permit knows")),
    }
}

/// A program after `|`: it reads the pipe, never a file.
fn filter(name: &str, args: &[String]) -> R<()> {
    let opts = |values, letters| {
        Options {
            values,
            words: &[],
            letters,
        }
        .read(name, args)
    };
    match name {
        "grep" => grep(args)?.no_operands(name),
        "head" | "tail" => opts(&["-n", "--lines", "-c", "--bytes"], "")?.no_operands(name),
        "wc" => opts(&[], "lcwm")?.no_operands(name),
        "cut" => opts(&["-d", "-f", "-c"], "s")?.no_operands(name),
        "sort" => opts(&["-k", "-t"], "nrhukV")?.no_operands(name),
        "uniq" => opts(&[], "cdui")?.no_operands(name),
        "tr" => opts(&[], "dsc").map(|_| ()),
        _ => Err(format!("{name} reads another command's output")),
    }
}

/// grep's options and files: the pattern is taken out of the operands unless `-e` gave it.
fn grep(args: &[String]) -> R<Given<'_>> {
    let mut given = Options {
        values: &["-e", "-A", "-B", "-C", "-m", "--max-count"],
        words: &["--count", "--ignore-case", "--invert-match"],
        letters: "cilLqvnwxEFoHhs",
    }
    .read("grep", args)?;
    if !given.has("-e") {
        if given.operands.is_empty() {
            return Err("grep with no pattern".into());
        }
        given.operands.remove(0);
    }
    Ok(given)
}

fn systemctl(args: &[String]) -> R<()> {
    let (verb, rest) = args.split_first().ok_or("systemctl with no verb")?;
    match verb.as_str() {
        "show" => {
            let given = Options {
                values: &["-p", "--property"],
                words: &["--value", "--no-pager"],
                letters: "",
            }
            .read("systemctl show", rest)?;
            let mut asked = given
                .options
                .iter()
                .filter(|(o, _)| matches!(*o, "-p" | "--property"))
                .flat_map(|(_, v)| v.split(','))
                .peekable();
            if asked.peek().is_none() {
                return Err("systemctl show without -p prints the unit's environment".into());
            }
            match asked.find(|p| !UNIT_PROPERTIES.contains(p)) {
                Some(p) => Err(format!("systemctl show -p {p}")),
                None => Ok(()),
            }
        }
        "status" | "is-active" | "is-enabled" | "is-failed" | "list-units" | "list-timers"
        | "list-unit-files" => Options {
            values: &["-n", "--lines", "-t", "--type", "--state"],
            words: &[
                "--no-pager",
                "--all",
                "--full",
                "--failed",
                "--no-legend",
                "--plain",
            ],
            letters: "alq",
        }
        .read("systemctl", rest)
        .map(|_| ()),
        v => Err(format!("systemctl {v} on a server")),
    }
}

fn docker(args: &[String]) -> R<()> {
    let (verb, rest) = args.split_first().ok_or("docker with no command")?;
    let logs = Options {
        values: &["-n", "--tail", "--since", "--until"],
        words: &["--timestamps", "--no-color", "--no-log-prefix"],
        letters: "t",
    };
    let list = Options {
        values: &["-f", "--filter", "--format"],
        words: &["--all", "--quiet", "--services"],
        letters: "aq",
    };
    match verb.as_str() {
        "ps" | "images" => list.read("docker", rest).map(|_| ()),
        "logs" => logs.read("docker logs", rest).map(|_| ()),
        "stats" => {
            let given = Options {
                values: &["--format"],
                words: &["--no-stream", "--all"],
                letters: "a",
            }
            .read("docker stats", rest)?;
            if !given.has("--no-stream") {
                return Err("docker stats without --no-stream never ends".into());
            }
            Ok(())
        }
        "compose" => {
            let mut rest = rest;
            while let [flag, _, after @ ..] = rest
                && matches!(
                    flag.as_str(),
                    "-f" | "--file" | "-p" | "--project-name" | "--project-directory"
                )
            {
                rest = after;
            }
            match rest.split_first() {
                Some((v, r)) if v == "ps" || v == "images" => {
                    list.read("docker compose", r).map(|_| ())
                }
                Some((v, r)) if v == "logs" => logs.read("docker compose logs", r).map(|_| ()),
                _ => Err("docker compose with a command permit doesn't approve".into()),
            }
        }
        v => Err(format!("docker {v} on a server")),
    }
}

fn paths(given: &Given) -> R<()> {
    given.operands.iter().try_for_each(|p| server_path(p))
}

fn server_path(p: &str) -> R<()> {
    if !p.starts_with('/') || p.split('/').any(|s| s == "..") {
        return Err(format!("{p} isn't a full path on the server"));
    }
    Ok(())
}

/// Files whose text may be printed. cloud-init logs hold what the user-data script printed, secrets included.
fn log_path(p: &str) -> R<()> {
    server_path(p)?;
    if !p.starts_with("/var/log/") || p.contains("cloud-init") {
        return Err(format!("{p} isn't a log file permit prints"));
    }
    Ok(())
}
