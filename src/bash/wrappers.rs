//! What a wrapper runs, so every rule holds inside it (Rust only; the Python guard saw only the wrapper):
//! - argv wrappers with their options: `timeout -s KILL 9 CMD`, `nice -n 5 CMD`, `env -i X=1 CMD`, `xargs -I{} CMD`,
//!   `caffeinate -i`, `stdbuf -oL`, `setsid`, `ionice -c3`, `arch -arm64`, `chroot DIR`, `taskset MASK`, `chrt PRIO`,
//!   `unbuffer`, `sandbox-exec -p PROFILE`, `doas`, `pkexec`;
//! - remote and container commands: `ssh [opts] HOST CMD...` (joined with spaces, as ssh sends them),
//!   `docker|podman|nerdctl exec|run [opts] NAME CMD...` (`--entrypoint` included), `docker compose exec|run`,
//!   `docker-compose`, `kubectl|oc exec ... -- CMD...`;
//! - user switches: `su -c STRING`, `runuser -c STRING`, `runuser -u USER -- CMD...`, `sg GROUP -c STRING`;
//! - `find ... -exec|-execdir|-ok|-okdir CMD... {} +|;`, with `{}` read as each start path;
//! - string runners: `watch [opts] CMD...` (run by sh -c), `script -c STRING` and macOS `script FILE CMD...`,
//!   `flock FILE -c STRING` and `flock FILE CMD...`, `env -S STRING`;
//! - commands sed and awk run themselves (`sed 'e CMD'`, `s///e`, awk `system("CMD")`; see `filters::executed`);
//! - more argv wrappers (`firejail`, `dbus-run-session`, `systemd-run`, `busybox`, `chronic`, `fakeroot`, `setpriv`,
//!   `prlimit`, `strace`, `ltrace`, `unshare`, `coproc`), `env X=1` and `arch -e X=1` kept in front of the command;
//! - terminals and string runners: `tmux new-session|new-window|split-window|run-shell|…` and `send-keys`, `screen
//!   [-dm] CMD` and `-X stuff`, `trap ACTION SIG`, `parallel CMD ::: ARGS`, `mapfile -C`, `ash|mksh|fish -c`;
//! - commands other tools start: `ssh -o LocalCommand|ProxyCommand=`, `rsync -e`, `tar --use-compress-program`/`-I`/
//!   `--to-command`, database-client shell escapes (`psql -c '\! CMD'`, `sqlite3 DB '.shell CMD'`, ...);
//! - tool managers and package runners: `rustup run`, `asdf exec`, `mise exec`, `uv run`, `uvx`, `npx`, `bunx`,
//!   `npm exec`, `pnpm dlx|exec`, `yarn dlx`, `bun x` (and their `-c STRING`); `rimraf` runs as `rm -rf`.
//!
//! Each comes back as a command line for the nested check. `runs_stdin_through` says whether the wrapper hands its
//! stdin to a shell that runs it (`ssh HOST`, `docker exec -i C sh`, `timeout 9 bash`), for heredocs, here-strings
//! and pipes.

use super::command_start::{Scan, is_name, unquoted};
use super::{dash_letters_contain, runs_stdin, segments_with_seps};
use crate::pyfs;
use regex::Regex;
use std::sync::LazyLock;

/// One word of a command line: as is when it needs no quoting, else in single quotes.
pub(super) fn shell_quote(w: &str) -> String {
    if !w.is_empty()
        && w.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:,+@%^".contains(c))
    {
        w.to_string()
    } else {
        format!("'{}'", w.replace('\'', "'\\''"))
    }
}

pub(super) fn shell_join(words: &[String]) -> String {
    words
        .iter()
        .map(|w| shell_quote(w))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Index of the first argument that isn't an option (after a `--`, the one after it). `short_val`: letters whose
/// value is the rest of their cluster or the next argument; `long_val`: whole options (`--signal`, `-arch`) whose
/// value is the next argument (`--signal=KILL` is one argument anyway).
pub(super) fn skip_opts(args: &[String], short_val: &str, long_val: &[&str]) -> usize {
    let mut k = 0;
    while k < args.len() {
        let a = args[k].as_str();
        if a == "--" {
            return k + 1;
        }
        if !a.starts_with('-') || a == "-" {
            return k;
        }
        if long_val.contains(&a) {
            k += 2;
            continue;
        }
        if !a.starts_with("--") {
            let letters: Vec<char> = a[1..].chars().collect();
            if let Some(li) = letters.iter().position(|c| short_val.contains(*c)) {
                if li + 1 == letters.len() {
                    k += 1; // the value is the next argument
                }
            }
        }
        k += 1;
    }
    k
}

/// The value of option `-L` (in a cluster, attached or the next argument) or `--long VALUE` / `--long=VALUE`.
fn opt_value(args: &[String], letter: char, long: &str) -> Option<(usize, String)> {
    for (k, a) in args.iter().enumerate() {
        if a == "--" {
            return None;
        }
        if !long.is_empty() {
            if a == long {
                return args.get(k + 1).map(|v| (k + 1, v.clone()));
            }
            if let Some(v) = a.strip_prefix(&format!("{long}=")) {
                return Some((k, v.to_string()));
            }
        }
        if a.starts_with('-') && !a.starts_with("--") && dash_letters_contain(a, &[letter]) {
            let at = a.find(letter).unwrap_or(a.len());
            let attached = &a[at + 1..];
            return if attached.is_empty() {
                args.get(k + 1).map(|v| (k + 1, v.clone()))
            } else {
                Some((k, attached.to_string()))
            };
        }
    }
    None
}

/// (name, letters with a value, whole options with a value, positional arguments before the command)
const ARGV_WRAPPERS: &[(&str, &str, &[&str], usize)] = &[
    ("timeout", "sk", &["--signal", "--kill-after"], 1),
    ("gtimeout", "sk", &["--signal", "--kill-after"], 1),
    ("caffeinate", "tw", &[], 0),
    ("stdbuf", "ioe", &["--input", "--output", "--error"], 0),
    ("arch", "", &["-arch", "-e", "-d"], 0),
    ("nice", "n", &["--adjustment"], 0),
    ("env", "uCSP", &["--unset", "--chdir", "--split-string"], 0),
    (
        "xargs",
        "InPLsdEa",
        &[
            "--max-args",
            "--max-procs",
            "--max-lines",
            "--max-chars",
            "--delimiter",
            "--eof",
            "--arg-file",
            "--replace",
        ],
        0,
    ),
    ("nohup", "", &[], 0),
    ("time", "", &[], 0),
    ("command", "", &[], 0),
    ("builtin", "", &[], 0),
    ("exec", "a", &[], 0),
    ("setsid", "", &[], 0),
    ("ionice", "cnp", &["--class", "--classdata", "--pid"], 0),
    ("chrt", "", &[], 1),
    ("taskset", "", &[], 1),
    ("unbuffer", "", &[], 0),
    ("chroot", "", &["--userspec", "--groups"], 1),
    ("sandbox-exec", "fnpD", &[], 0),
    ("doas", "uC", &[], 0),
    ("pkexec", "", &["--user"], 0),
    ("firejail", "", &[], 0),
    (
        "dbus-run-session",
        "",
        &["--config-file", "--dbus-daemon"],
        0,
    ),
    (
        "systemd-run",
        "upEMH",
        &[
            "--unit",
            "--property",
            "--description",
            "--slice",
            "--uid",
            "--gid",
            "--nice",
            "--working-directory",
            "--setenv",
            "--machine",
            "--host",
            "--on-active",
            "--on-boot",
            "--on-startup",
            "--on-unit-active",
            "--on-unit-inactive",
            "--on-calendar",
            "--timer-property",
            "--path-property",
            "--socket-property",
            "--service-type",
        ],
        0,
    ),
    ("busybox", "", &[], 0),
    ("chronic", "", &[], 0),
    ("fakeroot", "lfisb", &[], 0),
    (
        "setpriv",
        "",
        &[
            "--reuid",
            "--regid",
            "--ruid",
            "--euid",
            "--rgid",
            "--egid",
            "--groups",
            "--inh-caps",
            "--ambient-caps",
            "--bounding-set",
            "--securebits",
            "--pdeathsig",
            "--selinux-label",
            "--apparmor-profile",
            "--landlock-access",
            "--landlock-rule",
        ],
        0,
    ),
    ("prlimit", "p", &["--pid", "--output"], 0),
    ("strace", "aeEIopPsSuUX", &[], 0),
    ("ltrace", "aeEnopsSuxl", &[], 0),
    (
        "unshare",
        "RSGw",
        &["--root", "--wd", "--setuid", "--setgid", "--propagation"],
        0,
    ),
    ("coproc", "", &[], 0),
];

/// rtk subcommands that run a whole command after them (`rtk err cargo build`, `rtk bypass git push`).
const RTK_RUNNERS: &[&str] = &["err", "test", "summary", "run", "bypass"];
/// rtk subcommands that read the files they name (`rtk read .env`): checked as `cat`.
const RTK_READERS: &[&str] = &["read", "json", "log", "smart"];
/// rtk's own commands, which run nothing else.
const RTK_OWN: &[&str] = &[
    "gain",
    "pipeline",
    "methods",
    "plugins",
    "tasks",
    "cc-economics",
    "config",
    "discover",
    "session",
    "telemetry",
    "llm-proxy",
    "learn",
    "recall",
    "pipe",
    "trust",
    "untrust",
    "verify",
    "hook-audit",
    "rewrite",
    "hook",
    "help",
    "init",
    "deps",
    "env",
];

/// The command `rtk` runs: `rtk git push …` -> `git push …` (most subcommands run the tool of the same name),
/// `rtk err CMD` -> `CMD`, `rtk read F` -> `cat F`; None for rtk's own commands. Options before the subcommand
/// (`-v`, `--skip-env`) are skipped.
pub(super) fn rtk_inner(seg: &[String]) -> Option<Vec<String>> {
    if pyfs::basename(seg.first()?) != "rtk" {
        return None;
    }
    let at = seg[1..].iter().position(|a| !a.starts_with('-'))? + 1;
    let sub = seg[at].as_str();
    let rest = &seg[at + 1..];
    if RTK_OWN.contains(&sub) {
        return None;
    }
    if RTK_RUNNERS.contains(&sub) {
        let k = rest.iter().position(|a| !a.starts_with('-') || a == "--")?;
        let k = if rest[k] == "--" { k + 1 } else { k };
        return (k < rest.len()).then(|| rest[k..].to_vec());
    }
    let verb = if RTK_READERS.contains(&sub) {
        "cat"
    } else {
        sub
    };
    Some(
        std::iter::once(verb.to_string())
            .chain(rest.iter().cloned())
            .collect(),
    )
}

/// The command an argv wrapper runs (`timeout 9 sudo ls` -> `sudo ls`), if any.
pub(super) fn argv_wrapper_inner(seg: &[String]) -> Option<Vec<String>> {
    let verb = pyfs::basename(&seg[0]);
    if verb == "rtk" {
        return rtk_inner(seg);
    }
    if LOADERS.contains(&verb) {
        let (_, inner) = loader_inner(seg)?;
        return (!inner.is_empty()).then_some(inner);
    }
    let &(_, short_val, long_val, positional) = ARGV_WRAPPERS.iter().find(|w| w.0 == verb)?;
    let args = &seg[1..];
    // `command -v X` only looks X up; `env -S STRING` is a string runner (`string_runs`).
    if verb == "command" && args.iter().any(|a| a == "-v" || a == "-V") {
        return None;
    }
    if verb == "env" && opt_value(args, 'S', "--split-string").is_some() {
        return None;
    }
    let k = skip_opts(args, short_val, long_val) + positional;
    // `env X=1 CMD` and `arch -e X=1 CMD` run CMD with X set: kept in front of it, so `"$X"` in it is read.
    let mut assigns: Vec<String> = Vec::new();
    if verb == "arch" {
        for (i, a) in args[..k.min(args.len())].iter().enumerate() {
            if a == "-e" {
                assigns.extend(args.get(i + 1).filter(|v| super::is_assignment(v)).cloned());
            }
        }
    }
    let mut j = k;
    if verb == "env" {
        while args.get(j).is_some_and(|a| super::is_assignment(a)) {
            j += 1;
        }
    }
    let cmd = args.get(j..)?;
    if cmd.is_empty() {
        return None;
    }
    assigns.extend(args.get(k..j).unwrap_or_default().iter().cloned());
    assigns.extend(cmd.iter().cloned());
    Some(assigns)
}

/// Tools that load a dotenv file into the environment of the command they run.
pub(super) const LOADERS: &[&str] = &["dotenv", "dotenv-cli", "env-cmd", "dotenvx"];

/// For a dotenv loader (`LOADERS`): the files it loads, none when it uses its default `.env`, and the command it runs
/// (empty when it runs none: `dotenv -p VAR`, `dotenvx get`). `dotenv [-e FILE]… [-v K=V] [-c [ENV]] -- CMD`,
/// `env-cmd [-f FILE] [-e ENVS] [-r RC] CMD`, `dotenvx run [-f FILE]… [-e K=V] -- CMD`. An rc file or named
/// environment (`env-cmd -e`, `dotenv -c`) loads files the guard doesn't name: read as the default. Rust only.
pub(super) fn loader_inner(seg: &[String]) -> Option<(Vec<String>, Vec<String>)> {
    let verb = pyfs::basename(seg.first()?);
    if !LOADERS.contains(&verb) {
        return None;
    }
    let mut args = &seg[1..];
    if verb == "dotenvx" {
        match args.first().map(String::as_str) {
            Some("run") => args = &args[1..],
            // `get`, `decrypt` and the like print or change values instead of running a command.
            Some(_) => return Some((Vec::new(), Vec::new())),
            None => return None,
        }
    }
    let (file_opts, valued): (&[&str], &[&str]) = match verb {
        "env-cmd" => (
            &["-f", "--file"],
            &["-e", "--environments", "-r", "--rc-file"],
        ),
        "dotenvx" => (
            &["-f", "--env-file"],
            &[
                "-e",
                "--env",
                "--convention",
                "--ignore",
                "-fk",
                "--env-keys-file",
            ],
        ),
        _ => (&["-e"], &["-v", "-p", "-c"]),
    };
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if let Some((k, v)) = a.split_once('=').filter(|_| a.starts_with("--")) {
            if file_opts.contains(&k) {
                files.push(v.to_string());
            }
            i += 1;
            continue;
        }
        if file_opts.contains(&a) {
            files.extend(args.get(i + 1).cloned());
            i += 2;
            continue;
        }
        if valued.contains(&a) {
            // A print (`dotenv -p VAR`) runs nothing.
            if verb.starts_with("dotenv") && a == "-p" {
                return Some((files, Vec::new()));
            }
            i += 2;
            continue;
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    Some((files, args.get(i..).unwrap_or_default().to_vec()))
}

/// What a tool manager or package runner runs: `rustup run TOOLCHAIN CMD...`, `asdf exec CMD...`, `mise exec|x
/// [TOOL...] -- CMD...` (or `-c STRING`), `uv run [opts] CMD...`, and `npx`, `bunx`, `pnpx`, `npm exec|x`, `pnpm
/// dlx|exec`, `yarn dlx|exec`, `bun x` with their `-c STRING`. A package named `rimraf` (any version) runs as
/// `rm -rf` of its arguments. `pnpm -C DIR` and `npm --prefix DIR` run it in DIR.
fn runner_inner(seg: &[String]) -> Vec<String> {
    let verb = pyfs::basename(&seg[0]);
    let args = &seg[1..];
    let mut out = Vec::new();
    let argv = |words: &[String], dir: Option<&String>| -> String {
        let mut words = words.to_vec();
        if let Some(first) = words.first() {
            let name = pyfs::basename(first);
            let bare = name
                .rsplit_once('@')
                .map_or(name, |(n, _)| if n.is_empty() { name } else { n });
            if bare == "rimraf" {
                words = std::iter::once("rm".to_string())
                    .chain(std::iter::once("-rf".to_string()))
                    .chain(words[1..].iter().filter(|w| !w.starts_with('-')).cloned())
                    .collect();
            }
        }
        let line = shell_join(&words);
        match dir {
            Some(d) => format!("cd {} && {line}", shell_quote(d)),
            None => line,
        }
    };
    match verb {
        "rustup" => {
            if let Some(i) = args.iter().position(|a| a == "run") {
                let rest = &args[i + 1..];
                let k = skip_opts(rest, "", &[]);
                if rest.len() > k + 1 {
                    out.push(shell_join(&rest[k + 1..]));
                }
            }
        }
        "asdf" if args.first().is_some_and(|a| a == "exec") && args.len() > 1 => {
            out.push(shell_join(&args[1..]));
        }
        "mise" | "rtx" if args.first().is_some_and(|a| a == "exec" || a == "x") => {
            let rest = &args[1..];
            if let Some((_, c)) = opt_value(rest, 'c', "--command") {
                out.push(c);
            } else if let Some(d) = rest.iter().position(|a| a == "--") {
                if rest.len() > d + 1 {
                    out.push(shell_join(&rest[d + 1..]));
                }
            }
        }
        // `uvx [opts] CMD...` and `uv tool run`: a tool from a package, run with its arguments.
        "uvx" => {
            let k = skip_opts(
                args,
                "pw",
                &["--from", "--with", "--python", "--index", "--index-url"],
            );
            if args.len() > k {
                out.push(shell_join(&args[k..]));
            }
        }
        "uv" if args.first().is_some_and(|a| a == "run") => {
            let rest = &args[1..];
            let k = skip_opts(
                rest,
                "pw",
                &[
                    "--with",
                    "--with-editable",
                    "--with-requirements",
                    "--python",
                    "--project",
                    "--directory",
                    "--env-file",
                    "--extra",
                    "--group",
                    "--only-group",
                    "--no-group",
                    "--package",
                    "--index",
                    "--default-index",
                    "--index-url",
                    "--extra-index-url",
                    "--find-links",
                    "--config-file",
                    "--cache-dir",
                    "--color",
                    "--refresh-package",
                    "--reinstall-package",
                    "--upgrade-package",
                    "--prerelease",
                    "--resolution",
                    "--index-strategy",
                    "--keyring-provider",
                    "--link-mode",
                    "--exclude-newer",
                    "--python-platform",
                ],
            );
            if rest.get(k).is_some_and(|a| a != "-m") && rest.len() > k {
                out.push(shell_join(&rest[k..]));
            }
        }
        "npx" | "bunx" | "pnpx" | "npm" | "pnpm" | "yarn" | "bun" => {
            // (subcommands that run a package or command; options with a value)
            let subs: &[&str] = match verb {
                "npm" => &["exec", "x"],
                "pnpm" => &["dlx", "exec"],
                "yarn" => &["dlx", "exec"],
                "bun" => &["x"],
                _ => &[],
            };
            let valued: &[&str] = &[
                "-p",
                "--package",
                "-C",
                "--dir",
                "--prefix",
                "--workspace",
                "-w",
                "--filter",
                "-F",
                "--cwd",
                "--registry",
                "--userconfig",
            ];
            let mut dir: Option<&String> = None;
            // pnpm's `-c` (shell mode) is a flag: the command is then one shell string.
            let mut shell_mode = false;
            let mut sub_seen = subs.is_empty();
            let mut k = 0;
            while k < args.len() {
                let a = &args[k];
                if a == "--" {
                    k += 1;
                    break;
                }
                if !sub_seen && subs.contains(&a.as_str()) {
                    sub_seen = true;
                    k += 1;
                    continue;
                }
                if a == "-c" || a == "--call" || a == "--shell-mode" {
                    if verb == "pnpm" {
                        shell_mode = true;
                        k += 1;
                    } else {
                        out.extend(args.get(k + 1).cloned());
                        k += 2;
                    }
                    continue;
                }
                if let Some(v) = a.strip_prefix("--call=") {
                    out.push(v.to_string());
                    k += 1;
                    continue;
                }
                if valued.contains(&a.as_str()) {
                    if matches!(a.as_str(), "-C" | "--dir" | "--prefix" | "--cwd") {
                        dir = args.get(k + 1);
                    }
                    k += 2;
                    continue;
                }
                if a.starts_with('-') {
                    k += 1;
                    continue;
                }
                if !sub_seen {
                    return out; // another subcommand (`npm install`, `pnpm test`)
                }
                break;
            }
            if sub_seen && args.len() > k {
                if shell_mode {
                    out.push(args[k..].join(" "));
                } else {
                    out.push(argv(&args[k..], dir));
                }
            }
        }
        _ => {}
    }
    out
}

const SSH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";

/// `ssh [opts] HOST CMD...`: Some(CMD words) (empty: a remote shell reading stdin).
fn ssh_remote(seg: &[String]) -> Option<Vec<String>> {
    if pyfs::basename(&seg[0]) != "ssh" {
        return None;
    }
    let args = &seg[1..];
    let k = skip_opts(args, SSH_VALUE, &[]);
    args.get(k)?;
    Some(args[k + 1..].to_vec())
}

const DOCKER_GLOBAL_VALUE: (&str, &[&str]) =
    ("cHl", &["--context", "--host", "--config", "--log-level"]);
const COMPOSE_GLOBAL_VALUE: (&str, &[&str]) = (
    "fp",
    &[
        "--file",
        "--project-name",
        "--env-file",
        "--profile",
        "--project-directory",
        "--ansi",
        "--progress",
        "--parallel",
    ],
);
const EXEC_VALUE: (&str, &[&str]) = (
    "ewu",
    &[
        "--env",
        "--env-file",
        "--user",
        "--workdir",
        "--detach-keys",
        "--index",
    ],
);
const RUN_VALUE: (&str, &[&str]) = (
    "acehlmpuvw",
    &[
        "--add-host",
        "--annotation",
        "--attach",
        "--blkio-weight",
        "--cap-add",
        "--cap-drop",
        "--cgroup-parent",
        "--cgroupns",
        "--cidfile",
        "--cpu-period",
        "--cpu-quota",
        "--cpu-shares",
        "--cpus",
        "--cpuset-cpus",
        "--cpuset-mems",
        "--device",
        "--dns",
        "--dns-option",
        "--dns-search",
        "--domainname",
        "--entrypoint",
        "--env",
        "--env-file",
        "--expose",
        "--gpus",
        "--group-add",
        "--health-cmd",
        "--health-interval",
        "--health-retries",
        "--health-start-period",
        "--health-timeout",
        "--hostname",
        "--ip",
        "--ip6",
        "--ipc",
        "--isolation",
        "--label",
        "--label-file",
        "--link",
        "--log-driver",
        "--log-opt",
        "--mac-address",
        "--memory",
        "--memory-reservation",
        "--memory-swap",
        "--mount",
        "--name",
        "--network",
        "--network-alias",
        "--pid",
        "--platform",
        "--publish",
        "--pull",
        "--restart",
        "--runtime",
        "--security-opt",
        "--shm-size",
        "--stop-signal",
        "--stop-timeout",
        "--storage-opt",
        "--sysctl",
        "--tmpfs",
        "--ulimit",
        "--user",
        "--userns",
        "--uts",
        "--volume",
        "--volumes-from",
        "--workdir",
    ],
);

/// The `NAME=value` pairs a `docker|podman|nerdctl exec|run` (or compose) passes with `-e` / `--env`; none for
/// anything else, `-e NAME` (the host's value) and `--env-file`. Rust only.
fn container_env(seg: &[String]) -> Vec<String> {
    let verb = pyfs::basename(&seg[0]);
    if !matches!(verb, "docker" | "podman" | "nerdctl" | "docker-compose") {
        return Vec::new();
    }
    let args = &seg[1..];
    let Some(sub) = args.iter().position(|a| a == "exec" || a == "run") else {
        return Vec::new();
    };
    let mut env = Vec::new();
    let mut o = sub + 1;
    while o < args.len() {
        let w = args[o].as_str();
        if !w.starts_with('-') {
            break;
        }
        let val = match w {
            "-e" | "--env" => {
                o += 1;
                args.get(o).map(String::as_str)
            }
            _ => w
                .strip_prefix("--env=")
                .or_else(|| w.strip_prefix("-e").filter(|r| r.contains('='))),
        };
        if let Some((n, v)) = val.and_then(|v| v.split_once('=')) {
            if !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                env.push(format!("{n}={v}"));
            }
        }
        o += 1;
    }
    env
}

/// Whether docker is told to use another machine's containers, by its options, the command around it or the environment.
fn on_other_docker(options: &[String]) -> bool {
    static SET: LazyLock<Regex> = LazyLock::new(|| {
        super::re(r"\bDOCKER_(?:HOST|CONTEXT)=['\x22]?([^\s;&|)'\x22]*)|\bdocker\s+context\s+use\b")
    });
    let local = |v: &str| v.is_empty() || v.starts_with("unix://");
    let option = options.iter().any(|o| {
        ["-H", "-c", "--host", "--context"]
            .iter()
            .any(|n| o == n || o.starts_with(&format!("{n}=")))
    });
    option
        || super::context::any_text(|t| {
            SET.captures_iter(t)
                .any(|c| c.get(1).is_none_or(|v| !local(v.as_str())))
        })
        || ["DOCKER_HOST", "DOCKER_CONTEXT"]
            .iter()
            .any(|n| std::env::var(n).is_ok_and(|v| !local(&v)))
}

/// The command a container runs: `docker exec -it C CMD...`, `docker run [opts] IMAGE CMD...` (with
/// `--entrypoint`), `docker compose exec|run SVC CMD...`, `kubectl exec POD -- CMD...`.
fn container_inner(seg: &[String]) -> Option<Vec<String>> {
    let verb = pyfs::basename(&seg[0]);
    let args = &seg[1..];
    match verb {
        "kubectl" | "oc" => {
            let i = args.iter().position(|a| a == "exec")?;
            let d = args[i..].iter().position(|a| a == "--")?;
            let inner = args[i + d + 1..].to_vec();
            (!inner.is_empty()).then_some(inner)
        }
        "docker" | "podman" | "nerdctl" | "docker-compose" => {
            let mut k = if verb == "docker-compose" {
                skip_opts(args, COMPOSE_GLOBAL_VALUE.0, COMPOSE_GLOBAL_VALUE.1)
            } else {
                skip_opts(args, DOCKER_GLOBAL_VALUE.0, DOCKER_GLOBAL_VALUE.1)
            };
            if verb != "docker-compose" && args.get(k)? == "compose" {
                k += 1;
                k += skip_opts(&args[k..], COMPOSE_GLOBAL_VALUE.0, COMPOSE_GLOBAL_VALUE.1);
            }
            if args.get(k)? == "container" {
                k += 1;
            }
            let sub = args.get(k)?.as_str();
            let (short_val, long_val) = match sub {
                "exec" => EXEC_VALUE,
                "run" => RUN_VALUE,
                _ => return None,
            };
            let rest = &args[k + 1..];
            let j = skip_opts(rest, short_val, long_val);
            let target = rest.get(j)?; // container, image or service
            let mut inner = rest[j + 1..].to_vec();
            // The shared local test MySQL container: its own client reaches the same server as
            // 127.0.0.1:3307 from the Mac, so it is read that way (a host or port the command gives itself, later,
            // still wins). Rust only.
            let here = target == "local-mysql" && !on_other_docker(&args[..k]);
            if sub == "exec"
                && verb != "docker-compose"
                && here
                && inner.first().is_some_and(|c| {
                    matches!(pyfs::basename(c), "mysql" | "mariadb" | "mysqladmin")
                })
            {
                inner.splice(1..1, ["-h127.0.0.1".to_string(), "-P3307".to_string()]);
            } else if sub == "exec"
                && verb != "docker-compose"
                && here
                && inner.len() >= 3
                && matches!(pyfs::basename(&inner[0]), "sh" | "bash" | "dash" | "zsh")
                && inner[1] == "-c"
            {
                // `sh -c '… mysql …'` in the same container: each client call in the string reaches it too.
                if let Some(s) = local_mysql_string(&inner[2]) {
                    inner[2] = s;
                }
            }
            if sub == "run" {
                if let Some((_, ep)) = opt_value(&rest[..j], '\0', "--entrypoint") {
                    inner.insert(0, ep);
                }
            }
            (!inner.is_empty()).then_some(inner)
        }
        _ => None,
    }
}

/// What an image whose program is a cloud or infrastructure tool runs: `docker run hashicorp/terraform:1.9 apply` runs
/// `terraform apply`. Not with `--entrypoint`, which `container_inner` reads.
pub(super) fn image_command(seg: &[String]) -> Option<Vec<String>> {
    const TOOLS: &[(&str, &str)] = &[
        ("aws-cli", "aws"),
        ("terraform", "terraform"),
        ("opentofu", "tofu"),
        ("terragrunt", "terragrunt"),
        ("pulumi", "pulumi"),
    ];
    if !matches!(
        pyfs::basename(seg.first()?),
        "docker" | "podman" | "nerdctl"
    ) {
        return None;
    }
    let args = &seg[1..];
    let mut k = skip_opts(args, DOCKER_GLOBAL_VALUE.0, DOCKER_GLOBAL_VALUE.1);
    if args.get(k)? == "container" {
        k += 1;
    }
    if args.get(k)? != "run" {
        return None;
    }
    let rest = &args[k + 1..];
    let j = skip_opts(rest, RUN_VALUE.0, RUN_VALUE.1);
    if opt_value(&rest[..j], '\0', "--entrypoint").is_some() {
        return None;
    }
    let name = pyfs::basename(rest.get(j)?).split([':', '@']).next()?;
    let (_, tool) = TOOLS.iter().find(|(image, _)| *image == name)?;
    let mut words = vec![tool.to_string()];
    words.extend_from_slice(&rest[j + 1..]);
    Some(words)
}

/// The words of each `-exec`/`-execdir`/`-ok`/`-okdir` command of a `find`, `{}` left in (`moved_in`). Rust only.
pub(super) fn find_exec_words(seg: &[String]) -> Vec<Vec<String>> {
    if seg.first().is_none_or(|v| pyfs::basename(v) != "find") {
        return Vec::new();
    }
    let args = &seg[1..];
    args.iter()
        .enumerate()
        .filter(|(_, a)| ["-exec", "-execdir", "-ok", "-okdir"].contains(&a.as_str()))
        .map(|(i, _)| {
            args[i + 1..]
                .iter()
                .take_while(|w| *w != "+" && *w != ";")
                .cloned()
                .collect::<Vec<String>>()
        })
        .filter(|w| !w.is_empty())
        .collect()
}

/// `find ... -exec CMD... {} +`: each command, `{}` read as each start path.
fn find_execs(seg: &[String]) -> Vec<String> {
    if pyfs::basename(&seg[0]) != "find" {
        return Vec::new();
    }
    let args = &seg[1..];
    // Options before the starting points: -H, -L, -P, -E, -X, -d, -s, -x, -f PATH (BSD), -D DEBUG, -O LEVEL (GNU).
    let mut starts: Vec<&String> = Vec::new();
    let mut k = 0;
    while k < args.len() {
        match args[k].as_str() {
            "-H" | "-L" | "-P" | "-E" | "-X" | "-d" | "-s" | "-x" => k += 1,
            "-D" | "-O" => k += 2,
            "-f" => {
                starts.extend(args.get(k + 1));
                k += 2;
            }
            a if a.starts_with('-') || a == "(" || a == "!" => break,
            _ => {
                starts.push(&args[k]);
                k += 1;
            }
        }
    }
    let mut out = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if !["-exec", "-execdir", "-ok", "-okdir"].contains(&a.as_str()) {
            continue;
        }
        let words: Vec<String> = args[i + 1..]
            .iter()
            .take_while(|w| *w != "+" && *w != ";")
            .cloned()
            .collect();
        if words.is_empty() {
            continue;
        }
        if starts.is_empty() || !words.iter().any(|w| w.contains("{}")) {
            out.push(shell_join(&words));
            continue;
        }
        for s in &starts {
            let w: Vec<String> = words.iter().map(|w| w.replace("{}", s)).collect();
            out.push(shell_join(&w));
        }
    }
    out
}

/// Command strings a user switch or string runner runs, and the argv of `runuser -u`, macOS `script`, `flock`.
fn string_runs(seg: &[String]) -> Vec<String> {
    let verb = pyfs::basename(&seg[0]);
    let args = &seg[1..];
    let mut out = Vec::new();
    match verb {
        "su" | "runuser" => {
            if let Some((_, v)) = opt_value(args, 'c', "--command") {
                out.push(v);
            } else if verb == "runuser" {
                let k = skip_opts(args, "ugGw", &["--user", "--group", "--supp-group"]);
                if args.len() > k {
                    out.push(shell_join(&args[k..]));
                }
            }
        }
        "sg" => {
            let rest: Vec<&String> = args.iter().filter(|a| *a != "-").collect();
            match rest.as_slice() {
                [_group, c, cmd, ..] if c.as_str() == "-c" => out.push((*cmd).clone()),
                [_group, cmd @ ..] if !cmd.is_empty() => {
                    out.push(cmd.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" "))
                }
                _ => {}
            }
        }
        "watch" => {
            let k = skip_opts(args, "n", &["--interval"]);
            if args.len() > k {
                out.push(args[k..].join(" "));
            }
        }
        "script" => {
            if let Some((_, v)) = opt_value(args, 'c', "--command") {
                out.push(v);
            } else {
                let k = skip_opts(args, "FtT", &[]);
                if args.len() > k + 1 {
                    out.push(shell_join(&args[k + 1..]));
                }
            }
        }
        "flock" => {
            if let Some((_, v)) = opt_value(args, 'c', "--command") {
                out.push(v);
            } else {
                let k = skip_opts(args, "wE", &["--timeout", "--conflict-exit-code"]);
                if args.len() > k + 1 {
                    out.push(shell_join(&args[k + 1..]));
                }
            }
        }
        "tmux" => out.extend(tmux_runs(args)),
        // Shells the bash rules know no `-c` of: their command strings.
        "ash" | "mksh" | "yash" | "posh" | "fish" => {
            out.extend(opt_value(args, 'c', "--command").map(|(_, v)| v));
            if verb == "fish" {
                out.extend(opt_value(args, 'C', "--init-command").map(|(_, v)| v));
            }
        }
        // The rimraf command deletes its arguments recursively.
        "rimraf" => {
            let paths: Vec<String> = args
                .iter()
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .collect();
            if !paths.is_empty() {
                let mut line = vec!["rm".to_string(), "-rf".to_string(), "--".to_string()];
                line.extend(paths);
                out.push(shell_join(&line));
            }
        }
        "screen" => {
            let k = skip_opts(args, "cehpsStTX", &["-Logfile"]);
            // `screen -S NAME -X stuff 'CMD\n'` types into a session's shell.
            if let Some(i) = args[..k.min(args.len())].iter().position(|a| a == "-X") {
                if args.get(i + 1).is_some_and(|c| c == "stuff") {
                    out.extend(args.get(i + 2).map(|t| typed(t)));
                }
            } else if args.len() > k {
                out.push(shell_join(&args[k..]));
            }
        }
        "ssh" | "scp" | "sftp" => {
            // `-o LocalCommand=CMD`, `-oProxyCommand=CMD`: run on this machine.
            for (k, a) in args.iter().enumerate() {
                // `-o OPT`, `-oOPT`, or `o` last-but-glued in a cluster (`-voProxyCommand=…`).
                let opt = match a.strip_prefix('-').filter(|r| !r.starts_with('-')) {
                    Some(r) => match r.find('o') {
                        Some(i) if r[..i].chars().all(|c| c.is_ascii_alphanumeric()) => {
                            if r.len() == i + 1 {
                                args.get(k + 1).map(String::as_str)
                            } else {
                                Some(&r[i + 1..])
                            }
                        }
                        _ => None,
                    },
                    None => None,
                };
                let Some(opt) = opt else { continue };
                let (key, val) = match opt.split_once(['=', ' ']) {
                    Some((key, val)) => (key.trim().to_ascii_lowercase(), val.trim()),
                    None => continue,
                };
                if matches!(
                    key.as_str(),
                    "localcommand" | "proxycommand" | "knownhostscommand"
                ) && !val.is_empty()
                    && val != "none"
                {
                    out.push(val.to_string());
                }
            }
        }
        "rsync" => {
            if let Some((_, v)) = opt_value(args, 'e', "--rsh") {
                out.push(v);
            }
        }
        "tar" | "gtar" | "bsdtar" => {
            // GNU `-I CMD` (also in a cluster: `-cI CMD`); bsdtar reads `-I` as a file list, which is no command.
            if let Some((_, v)) = opt_value(args, 'I', "") {
                out.push(v);
            }
            for (k, a) in args.iter().enumerate() {
                let Some(long) = a.strip_prefix("--") else {
                    continue;
                };
                let (name, glued) = match long.split_once('=') {
                    Some((n, v)) => (n, Some(v.to_string())),
                    None => (long, None),
                };
                let runs = (name.len() >= 3 && "use-compress-program".starts_with(name))
                    || (name.len() >= 4 && "to-command".starts_with(name))
                    || (name.len() >= 4 && "info-script".starts_with(name))
                    || (name.len() >= 5 && "new-volume-script".starts_with(name));
                let value = glued.or_else(|| args.get(k + 1).cloned());
                if runs {
                    out.extend(value);
                } else if name == "checkpoint-action" {
                    out.extend(value.and_then(|v| v.strip_prefix("exec=").map(str::to_string)));
                }
            }
        }
        // `trap ACTION SIGNAL...`: ACTION runs later, in this shell.
        "trap" => {
            let rest: Vec<&String> = args.iter().skip_while(|a| *a == "--").collect();
            if rest.len() > 1 && !rest[0].starts_with('-') {
                out.push(rest[0].clone());
            }
        }
        // `parallel [opts] CMD ::: ARGS`: CMD with `{}` (or appended) for each ARG; with no CMD, each ARG is one.
        "parallel" => {
            let k = skip_opts(
                args,
                "jSnNLlaIEdsC",
                &[
                    "--halt",
                    "--jobs",
                    "--delay",
                    "--timeout",
                    "--joblog",
                    "--results",
                    "--retries",
                    "--tmpdir",
                    "--workdir",
                    "--sshlogin",
                    "--arg-file",
                    "--colsep",
                    "--memfree",
                    "--load",
                ],
            );
            let rest = &args[k.min(args.len())..];
            if let Some(sep) = rest.iter().position(|a| a == ":::" || a == ":::+") {
                let cmd = &rest[..sep];
                let items: Vec<&String> = rest[sep + 1..]
                    .iter()
                    .filter(|a| !a.starts_with(":::"))
                    .take(8)
                    .collect();
                for it in items {
                    if cmd.is_empty() {
                        out.push(it.clone());
                    } else if cmd.iter().any(|w| w.contains("{}")) {
                        out.push(
                            cmd.iter()
                                .map(|w| w.replace("{}", it))
                                .collect::<Vec<_>>()
                                .join(" "),
                        );
                    } else {
                        out.push(format!("{} {}", cmd.join(" "), shell_quote(it)));
                    }
                }
            }
        }
        "mapfile" | "readarray" => {
            if let Some((_, v)) = opt_value(args, 'C', "") {
                out.push(v);
            }
        }
        "psql" | "mysql" | "mariadb" | "sqlite3" | "duckdb" | "sqlcmd" | "snowsql" => {
            out.extend(db_shell_escapes(verb, args));
        }
        "env" => {
            if let Some((at, v)) = opt_value(args, 'S', "--split-string") {
                let mut line = v;
                for a in &args[at + 1..] {
                    line.push(' ');
                    line.push_str(&shell_quote(a));
                }
                out.push(line);
            }
        }
        _ => {}
    }
    out
}

/// Keys typed into a terminal (`tmux send-keys`, `screen -X stuff`) as the text a shell there reads: `Enter`,
/// `C-m`, `\n` and `^M` end a line, `Space` is a blank.
fn typed(keys: &str) -> String {
    keys.replace("\\n", "\n")
        .replace("\\r", "\n")
        .replace("^M", "\n")
}

/// The shell commands a tmux command line starts: `new-session`, `new-window`, `split-window`, `respawn-*`,
/// `run-shell`, `display-popup` and `pipe-pane` run their command arguments with the shell; `send-keys` types them
/// into one.
fn tmux_runs(args: &[String]) -> Vec<String> {
    let k = skip_opts(args, "LSfcT", &[]);
    let mut out = Vec::new();
    // `tmux -c CMD` runs CMD like `sh -c`.
    if let Some((_, c)) = opt_value(&args[..k.min(args.len())], 'c', "") {
        out.push(c);
    }
    let Some(sub) = args.get(k) else { return out };
    let rest = &args[k + 1..];
    let value_letters = match sub.as_str() {
        "new-session" | "new" => "cefFnstxy",
        "new-window" | "neww" => "ceFnt",
        "split-window" | "splitw" => "ceFlt",
        "respawn-pane" | "respawnp" | "respawn-window" | "respawnw" => "cet",
        "run-shell" | "run" => "dct",
        "display-popup" | "popup" => "bcdehsStTwxy",
        "pipe-pane" | "pipep" => "t",
        "send-keys" | "send" => {
            let j = skip_opts(rest, "Nt", &[]);
            let text: String = rest[j.min(rest.len())..]
                .iter()
                .map(|key| match key.as_str() {
                    "Enter" | "C-m" | "KPEnter" | "C-j" => "\n".to_string(),
                    "Space" => " ".to_string(),
                    "Tab" => "\t".to_string(),
                    k => typed(k),
                })
                .collect();
            if !text.trim().is_empty() {
                out.push(text);
            }
            return out;
        }
        _ => return out,
    };
    let j = skip_opts(rest, value_letters, &[]);
    if rest.len() > j {
        out.push(rest[j..].join(" "));
    }
    out
}

/// Shell commands a database client runs from the SQL it is given on the command line: psql and mysql `\! CMD`,
/// mysql `system CMD`, psql backquotes in a meta-command (`\set x `CMD``) and `\o |CMD`, sqlite3 and duckdb
/// `.shell`/`.system` (any prefix down to `.sh`/`.sy`), sqlcmd `!! CMD`, snowsql `!system CMD`.
fn db_shell_escapes(verb: &str, args: &[String]) -> Vec<String> {
    let mut texts: Vec<String> = Vec::new();
    let value_of = |names: &[&str]| -> Vec<String> {
        let mut v = Vec::new();
        for (k, a) in args.iter().enumerate() {
            for n in names {
                if a == n {
                    v.extend(args.get(k + 1).cloned());
                } else if let Some(x) = a.strip_prefix(&format!("{n}=")) {
                    v.push(x.to_string());
                } else if n.len() == 2 && !n.starts_with("--") && a.starts_with(n) && a.len() > 2 {
                    v.push(a[2..].to_string());
                }
            }
        }
        v
    };
    match verb {
        "psql" => texts.extend(value_of(&["-c", "--command"])),
        "mysql" | "mariadb" => texts.extend(value_of(&["-e", "--execute"])),
        "sqlcmd" => texts.extend(value_of(&["-Q", "-q"])),
        "snowsql" => texts.extend(value_of(&["-q", "--query"])),
        _ => {
            // sqlite3 / duckdb: SQL after the database file, and `-cmd`/`-c` values.
            texts.extend(value_of(&["-cmd", "-c"]));
            let pos: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
            texts.extend(pos.iter().skip(1).map(|s| (*s).clone()));
        }
    }
    let mut out = Vec::new();
    for t in texts {
        for line in t.lines() {
            let l = line.trim_start();
            let rest = match verb {
                "psql" | "mysql" | "mariadb" => l
                    .strip_prefix("\\!")
                    .or_else(|| {
                        (verb != "psql")
                            .then(|| l.strip_prefix("system "))
                            .flatten()
                    })
                    .or_else(|| {
                        (verb == "psql")
                            .then(|| {
                                l.strip_prefix("\\o")
                                    .or_else(|| l.strip_prefix("\\g"))
                                    .and_then(|r| r.trim_start().strip_prefix('|'))
                            })
                            .flatten()
                    }),
                "sqlcmd" => l.strip_prefix("!!"),
                "snowsql" => l.strip_prefix("!system"),
                _ => l.strip_prefix('.').and_then(|r| {
                    let (word, after) = r.split_once(char::is_whitespace)?;
                    ((word.len() >= 2 && ("shell".starts_with(word) || "system".starts_with(word)))
                        && word != "s")
                        .then_some(after)
                }),
            };
            if let Some(r) = rest {
                // sqlite3 and duckdb unquote a dot-command's arguments and join them with blanks before the shell
                // reads them (`.shell echo 'a;rm' -rf ~` runs `echo a;rm -rf ~`).
                let r = if matches!(verb, "sqlite3" | "duckdb") {
                    crate::shlex::split_words(r).map_or(r.to_string(), |w| w.join(" "))
                } else {
                    r.to_string()
                };
                if !r.trim().is_empty() {
                    out.push(r.trim().to_string());
                }
            } else if verb == "psql" && l.starts_with('\\') {
                // Backquotes in a meta-command run their text.
                let mut parts = l.split('`');
                parts.next();
                while let (Some(cmd), Some(_)) = (parts.next(), parts.next()) {
                    out.push(cmd.to_string());
                }
            }
        }
    }
    out
}

/// Whether this simple command runs another program with words the shell has already expanded here (`timeout 9
/// CMD`, `nice CMD`, `docker exec C CMD`): the command's own variables reach those words. Rust only.
pub(super) fn expands_on_host(seg: &[String]) -> bool {
    container_inner(seg).is_some() || argv_wrapper_inner(seg).is_some()
}

/// A shell string run inside the local-mysql container with `-h127.0.0.1 -P3307` put after each `mysql`, `mariadb`
/// or `mysqladmin` that starts a command, so it reads as the local test container (a host or port it gives later
/// still wins). The rest stays as written, so the values it sets can be followed. None when it doesn't lex. Rust only.
fn local_mysql_string(text: &str) -> Option<String> {
    let mut s = Scan::of(text);
    let mut out = String::new();
    let mut copied = 0;
    while s.i < s.c.len() {
        let command = s.i;
        let mut starts = true;
        loop {
            s.blanks();
            let from = s.i;
            if s.arithmetic() || s.redirect()? {
                continue;
            }
            if s.ends() {
                break;
            }
            s.word(false, 0)?;
            let word = unquoted(&s.text(from));
            if s.i == from {
                return None;
            }
            if starts && matches!(pyfs::basename(&word), "mysql" | "mariadb" | "mysqladmin") {
                out.push_str(&s.text(copied));
                out.push_str(" -h127.0.0.1 -P3307");
                copied = s.i;
            }
            // An assignment or a keyword in front (`MYSQL_PWD=x mysql …`, `do mysql …`) keeps the command position.
            starts &= super::contains(super::KEYWORDS, &word)
                || word.split_once('=').is_some_and(|(n, _)| is_name(n));
        }
        // The first pass reads `);` as one word, and the command after it as more words of the one before.
        out.push_str(&s.text(copied));
        out.push(' ');
        copied = s.i;
        s.separator()?;
        if s.i == command {
            return None;
        }
    }
    out.push_str(&s.text(copied));
    Some(out)
}

/// Every command line a wrapper in this simple command runs.
pub(super) fn wrapped_commands(seg: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    out.extend(runner_inner(seg));
    // A dotenv loader's command is added by the check itself, with the safe files' database keys in front.
    if let Some(inner) =
        argv_wrapper_inner(seg).filter(|_| !LOADERS.contains(&pyfs::basename(&seg[0])))
    {
        out.push(shell_join(&inner));
    }
    if let Some(cmd) = ssh_remote(seg) {
        if !cmd.is_empty() {
            out.push(cmd.join(" "));
        }
    }
    if let Some(inner) = container_inner(seg) {
        // `-e NAME=value` / `--env NAME=value` set the inner command's environment: kept as assignments in front of
        // its string, so rules that read the command's own values see them (`DB_PORT=3307 php artisan …`). Only
        // here: the argv form (`runs_stdin_through`) needs the program first. Rust only.
        let mut words = container_env(seg);
        words.extend(inner);
        out.push(shell_join(&words));
    }
    out.extend(find_execs(seg));
    out.extend(string_runs(seg));
    // sed `e COMMAND` / `s///e`, awk `system(...)`: with no known input, from the program alone.
    out.extend(super::filters::executed(seg, None));
    out
}

/// True if the wrapper hands its stdin to a shell that runs it: `ssh HOST` (no command, or `bash -s`),
/// `docker exec -i C sh`, `kubectl exec -i P -- bash`, `timeout 9 bash`, macOS `script -q FILE` with no command.
pub(super) fn runs_stdin_through(seg: &[String]) -> bool {
    if let Some(cmd) = ssh_remote(seg) {
        if cmd.is_empty() {
            return true;
        }
        let Ok(tokens) = super::lex_lines(&cmd.join(" ")) else {
            return false;
        };
        return segments_with_seps(tokens)
            .first()
            .is_some_and(|(s, _)| runs_stdin(s));
    }
    if let Some(inner) = container_inner(seg).or_else(|| argv_wrapper_inner(seg)) {
        return runs_stdin(&inner);
    }
    if pyfs::basename(&seg[0]) == "script" {
        let args = &seg[1..];
        return opt_value(args, 'c', "--command").is_none()
            && args.len() == skip_opts(args, "FtT", &[]) + 1;
    }
    false
}
