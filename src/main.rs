//! claude-guard: Claude Code hooks in Rust, one binary with one subcommand per hook.
//!
//!   claude-guard bash [--crash-log F]  PreToolUse Bash guard (was guard-bash.py + block-pip.sh)
//!   claude-guard read     PreToolUse Read guard (was guard-read-keys.py)
//!   claude-guard husky    PostToolUse Bash|EnterWorktree and SessionStart hook (was husky-worktree-hooks.py)
//!   claude-guard worktree create|remove [--settings F ...] [--no-deps] [--log F]
//!                         WorktreeCreate/WorktreeRemove hooks: Claude Code's worktree layout, then husky hooks,
//!                         dependency installs (pnpm, Composer) and a port range; --settings and --no-deps are for tests
//!   claude-guard worktree new <name> [--head] | rm <name|path> | list | ports | run -- <command>
//!                         the same worktrees from a terminal; ports prints the checkout's range (and a worktree's
//!                         own test database); run starts a dev server on it, stopped when the worktree is removed
//!   claude-guard prompt [--strict] [--terms F] [--log F]
//!                         UserPromptSubmit guard (was guard-prompt.py; --strict for GraphMind's prompt hook)
//!   claude-guard web pre|post [--policy F] [--log F] [--guard F] [--terms F]
//!                         PreToolUse/PostToolUse web guard (was web-guard.sh + web-guard.py)
//!   claude-guard session-name   UserPromptSubmit/SessionStart naming hook (was session-name-from-title.sh)
//!   claude-guard repo pre-bash [--crash-log F]
//!                         PreToolUse Bash guards a repo configures in .claude/repo-guard.json (was a repo's Python hooks)
//!   claude-guard repo pre-bash --shadow --reference F [--reference F ...] [--log F]
//!                         shadow mode against the repo's Python hooks, given in its settings' order
//!   claude-guard repo pre-edit [--crash-log F]
//!                         PreToolUse Edit|Write: refuses files the repo's scripts own (generated files), as configured
//!   claude-guard repo post-read [--crash-log F]
//!                         PostToolUse Read|Bash: tells a session a file it read was changed by someone else since
//!   claude-guard repo post-read --shadow --reference F [--records DIR] [--log F]
//!                         shadow mode against the repo's Python hook, each side with its own records under DIR
//!   claude-guard repo <subcommand> ... --project-dir DIR
//!                         any repo subcommand guards DIR instead of $CLAUDE_PROJECT_DIR (for probes from a shell)
//!   claude-guard dns-nxdomain [--port N] [--log F]
//!                         launchd daemon: NXDOMAIN for every DNS query on 127.0.0.1:10053 (was dns-nxdomain.py)
//!   claude-guard dns list|install|agent|check|status|remove|diagnose|help
//!                         the DNS blocklist: /etc/resolver files and the responder agent (was dns-blocklist)
//!   claude-guard <hook> --shadow [pre|post] [--reference F] [--pip-reference F] [--terms F] [--policy F] [--log F]
//!                         run next to the old hook: never blocks or copies, logs agreement
//!                         (starts `<hook> --shadow-compare` detached and returns at once). Default reference:
//!                         tests/reference/ in the build's checkout, or $CLAUDE_GUARD_REFERENCE_DIR
//!   claude-guard permit [--map F] [--settings F ...] [--log F | --no-log] [--crash-log F]
//!                         PermissionRequest Bash hook: allows a deploy or apply it can prove non-prod from the map
//!   claude-guard permit --dry-run --command CMD --cwd DIR [--map F]
//!                         prints allow or prompt and the reason
//!   claude-guard --version
//!
//! Overrides are arguments, never environment variables: a repo's settings `env` reaches hooks and could
//! switch a check off.

mod asks;
mod away;
mod bash;
mod dns;
mod dns_blocklist;
mod hookio;
mod husky;
mod jqlite;
mod keyfiles;
mod logfile;
mod permit;
mod prompt;
mod pwd;
mod pyfs;
mod pyre;
mod quiet_panic;
mod read;
mod redact;
mod repo;
mod repo_edit;
mod repo_lock;
mod repo_read;
mod repo_tree;
mod session_name;
mod shadow;
mod shell_cd;
mod shell_comments;
mod shell_words;
mod shlex;
mod web;
mod worktree;
mod worktree_db;
mod worktree_ports;
mod worktree_run;

use std::time::{SystemTime, UNIX_EPOCH};

/// UTC time as `YYYY-MM-DDTHH:MM:SSZ` (no date crate).
pub fn now_utc() -> String {
    utc_at(now_secs())
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// `secs` since the epoch as UTC `YYYY-MM-DDTHH:MM:SSZ`.
pub fn utc_at(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

pub fn home() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/".into())
}

fn usage() -> ! {
    eprintln!(
        "usage: claude-guard bash [--crash-log F] [--map F] [--log F | --no-log] | away start LIMIT [--push OWNER/REPO:BRANCH ... | --no-push] | away status|list|off|hook | asks [--days N] [--list] [--log F] [--projects DIR] [--policy F] | read | husky | worktree create|remove [--settings F ...] [--no-deps] [--log F] | worktree new <name> [--head] | worktree rm <name|path> | worktree list | worktree ports | worktree run -- <command> | prompt [--strict] [--terms F] [--log F] | web pre|post [--policy F] [--log F] [--guard F] [--terms F] | web --list-hosts | session-name | permit [--map F] [--settings F ...] [--log F | --no-log] [--crash-log F] | permit --dry-run --command CMD --cwd DIR [--map F] | repo pre-bash [--crash-log F] | repo pre-bash --shadow --reference F [--reference F ...] [--log F] | repo pre-edit [--crash-log F] | repo edit-lock pre|post [--crash-log F] [--shadow [--log F]] | repo post-read [--crash-log F] | repo post-read --shadow --reference F [--records DIR] [--log F] | repo <subcommand> ... --project-dir DIR | dns-nxdomain [--port N] [--log F] | dns list|install|agent|check|status|remove|diagnose|help | <hook> --shadow [pre|post] [--reference F] [--pip-reference F] [--terms F] [--policy F] [--log F] | --version"
    );
    std::process::exit(64);
}

/// Subcommands Claude Code runs as hooks: their panics print nothing (`quiet_panic::quiet_everywhere`).
const HOOKS: [&str; 9] = [
    "bash",
    "permit",
    "read",
    "husky",
    "prompt",
    "web",
    "session-name",
    "repo",
    "worktree",
];

fn main() {
    // Before anything that can panic, `std::env::args` included (it panics on an argument that isn't UTF-8).
    if std::env::args_os()
        .nth(1)
        .is_some_and(|c| c.to_str().is_some_and(|c| HOOKS.contains(&c)))
    {
        quiet_panic::quiet_everywhere();
    }
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|c| c == "repo")
        && let Some(i) = args.iter().position(|a| a == "--project-dir")
    {
        let Some(dir) = args.get(i + 1).filter(|d| !d.is_empty()).cloned() else {
            usage()
        };
        args.drain(i..=i + 1);
        hookio::set_project_dir(dir);
    }
    let Some(cmd) = args.first().map(String::as_str) else {
        usage()
    };
    if cmd == "dns" {
        std::process::exit(dns_blocklist::run(&args[1..]));
    }
    if cmd == "dns-nxdomain" {
        std::process::exit(dns::serve(&args[1..]));
    }
    if cmd == "--version" {
        println!(
            "claude-guard {} ({})",
            env!("CARGO_PKG_VERSION"),
            option_env!("CLAUDE_GUARD_COMMIT").unwrap_or("unknown commit")
        );
        return;
    }
    if cmd == "repo"
        && matches!(
            args.get(2).map(String::as_str),
            Some("--shadow" | "--shadow-compare")
        )
    {
        // `repo pre-bash --shadow --reference <hook> [--reference <hook> ...] [--log F]`, or
        // `repo post-read --shadow --reference <hook> [--records DIR] [--log F]`.
        let post = args[1] == "post-read";
        if args[1] != "pre-bash" && !post {
            usage();
        }
        let mut opts = shadow::Options {
            hook: if post { "repo-post-read" } else { "repo" }.into(),
            reference: String::new(),
            references: Vec::new(),
            pip_reference: String::new(),
            terms: None,
            policy: None,
            web_mode: None,
            records: None,
            log: format!("{}/.local/state/claude-guard/shadow.log", home()),
        };
        let mut it = args[3..].iter();
        while let Some(a) = it.next() {
            let v = it.next().cloned().unwrap_or_else(|| usage());
            match a.as_str() {
                "--reference" if post && opts.reference.is_empty() => opts.reference = v,
                "--reference" if !post => opts.references.push(v),
                "--records" if post => opts.records = Some(v),
                "--log" => opts.log = v,
                _ => usage(),
            }
        }
        if opts.references.is_empty() && opts.reference.is_empty() {
            usage();
        }
        let compare = args[2] == "--shadow-compare";
        let _ = quiet_panic::guarded(|| {
            if compare {
                shadow::compare(&opts)
            } else {
                shadow::start(&opts)
            }
        });
        std::process::exit(0);
    }
    if cmd == "repo" && args.get(1).map(String::as_str) == Some("pre-edit") {
        // `repo pre-edit [--crash-log <file>]`: the generated-file guard; always exits 0.
        let crash_log = match &args[2..] {
            [] => None,
            [flag, path] if flag == "--crash-log" => Some(path.clone()),
            _ => usage(),
        };
        std::process::exit(repo_edit::main(crash_log.as_deref()));
    }
    if cmd == "repo" && args.get(1).map(String::as_str) == Some("edit-lock") {
        // `repo edit-lock pre|post [--crash-log <file>] [--shadow [--log <file>]]`: the edit lock; exits 2 only when
        // `pre` waited out a held lock. `--shadow` checks the live hook read-only and logs to the shadow log.
        let mode = match args.get(2).map(String::as_str) {
            Some(m @ ("pre" | "post")) => m.to_string(),
            _ => usage(),
        };
        let (mut crash_log, mut shadow_log) = (None, None);
        let mut it = args[3..].iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--crash-log" => crash_log = Some(it.next().cloned().unwrap_or_else(|| usage())),
                "--shadow" => {
                    shadow_log.get_or_insert_with(|| {
                        format!("{}/.local/state/claude-guard/shadow.log", home())
                    });
                }
                "--log" if shadow_log.is_some() => {
                    shadow_log = Some(it.next().cloned().unwrap_or_else(|| usage()));
                }
                _ => usage(),
            }
        }
        std::process::exit(repo_lock::main(
            &mode,
            crash_log.as_deref(),
            shadow_log.as_deref(),
        ));
    }
    if cmd == "repo" && args.get(1).map(String::as_str) == Some("post-read") {
        // `repo post-read [--crash-log <file>]`: the stale-read notice; always exits 0.
        let crash_log = match &args[2..] {
            [] => None,
            [flag, path] if flag == "--crash-log" => Some(path.clone()),
            _ => usage(),
        };
        std::process::exit(repo_read::main(crash_log.as_deref()));
    }
    if cmd == "repo" {
        // `repo pre-bash [--crash-log <file>]`: the log override is for tests; the default comes from the config.
        let crash_log = match &args[1..] {
            [m] if m == "pre-bash" => None,
            [m, flag, path] if m == "pre-bash" && flag == "--crash-log" => Some(path.clone()),
            _ => usage(),
        };
        let input = hookio::read_stdin();
        std::process::exit(repo::emit(&repo::decide(&input, crash_log.as_deref())));
    }
    if cmd == "worktree" {
        // `worktree create|remove [--settings F ...] [--no-deps] [--log F]`: the overrides are for tests.
        let mode = match args.get(1).map(String::as_str) {
            Some(m @ ("create" | "remove" | "new" | "rm" | "list" | "ports" | "run")) => {
                m.to_string()
            }
            _ => usage(),
        };
        if mode == "run" {
            // `worktree run [--] <command> [args...]`: everything after it is the command.
            let rest = &args[2..];
            let rest = rest.strip_prefix(&["--".to_string()]).unwrap_or(rest);
            std::process::exit(worktree_run::run(rest));
        }
        let mut opts = worktree::Options {
            settings: None,
            no_deps: false,
            base_ref: None,
            log: worktree::Options::default_log(),
        };
        let mut positional = Vec::new();
        let mut it = args[2..].iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--settings" => opts
                    .settings
                    .get_or_insert_with(Vec::new)
                    .push(it.next().cloned().unwrap_or_else(|| usage())),
                "--no-deps" => opts.no_deps = true,
                "--head" if mode == "new" => opts.base_ref = Some("head".into()),
                "--log" => opts.log = it.next().cloned().unwrap_or_else(|| usage()),
                p if !p.starts_with('-') && matches!(mode.as_str(), "new" | "rm") => {
                    positional.push(p.to_string())
                }
                _ => usage(),
            }
        }
        if matches!(mode.as_str(), "create" | "remove") {
            std::process::exit(worktree::main(&mode, &opts));
        }
        std::process::exit(worktree::cli(&mode, &positional, &opts));
    }
    if cmd == "web" && args[1..] == ["--list-hosts"] {
        // The built-in block list for dns-blocklist; reads no stdin.
        print!("{}", web::list_hosts());
        return;
    }
    if cmd == "permit" {
        std::process::exit(permit::main(&args[1..]));
    }
    if cmd == "away" {
        std::process::exit(away::main(&args[1..]));
    }
    if cmd == "asks" {
        std::process::exit(asks::main(&args[1..]));
    }
    if !["bash", "read", "husky", "prompt", "web", "session-name"].contains(&cmd) {
        usage();
    }
    let rest = &args[1..];
    let mode = rest.first().map(String::as_str);
    if mode == Some("--shadow") || mode == Some("--shadow-compare") {
        let h = home();
        let dir =
            shadow::reference_dir(std::env::var("CLAUDE_GUARD_REFERENCE_DIR").ok().as_deref());
        let (reference, pip_reference) = shadow::default_references(cmd, &dir);
        let mut opts = shadow::Options {
            hook: cmd.to_string(),
            references: Vec::new(),
            reference,
            pip_reference,
            terms: None,
            policy: None,
            web_mode: None,
            records: None,
            log: format!("{h}/.local/state/claude-guard/shadow.log"),
        };
        let mut flags = &rest[1..];
        if cmd == "web" {
            // `web --shadow pre|post ...`: the mode comes first.
            match flags.first().map(String::as_str) {
                Some(m @ ("pre" | "post")) => opts.web_mode = Some(m.to_string()),
                _ => usage(),
            }
            flags = &flags[1..];
        }
        let mut it = flags.iter();
        while let Some(a) = it.next() {
            let v = it.next().cloned().unwrap_or_else(|| usage());
            match a.as_str() {
                "--reference" => opts.reference = v,
                "--pip-reference" => opts.pip_reference = v,
                "--terms" if cmd == "prompt" || cmd == "web" => opts.terms = Some(v),
                "--policy" if cmd == "web" => opts.policy = Some(v),
                "--log" => opts.log = v,
                _ => usage(),
            }
        }
        // Shadow never blocks and never fails the hook: whatever happens, exit 0 with no output.
        let _ = quiet_panic::guarded(|| {
            if mode == Some("--shadow") {
                shadow::start(&opts)
            } else {
                shadow::compare(&opts)
            }
        });
        std::process::exit(0);
    }
    if cmd == "session-name" && rest.is_empty() {
        let input = hookio::read_stdin();
        let line = session_name::decide(&input, &session_name::registry_dir());
        std::process::exit(session_name::emit(&line));
    }
    if cmd == "web" {
        let opts = web::Options::parse(rest);
        let input = hookio::read_stdin();
        std::process::exit(web::emit(&web::decide(&input, &opts), &opts));
    }
    if cmd == "prompt" {
        // guard-prompt.py's own options; anything after an unknown argument is ignored, as Python did.
        let opts = prompt::Options::parse(rest);
        let input = hookio::read_stdin();
        std::process::exit(prompt::emit(&prompt::decide(&input, &opts)));
    }
    // `bash [--crash-log F] [--log F | --no-log]`: where crashes and asks/blocks are logged. The hook as installed
    // (no flags) always logs to ~/.local/state/claude-guard/bash.log; a `--crash-log` without `--log` (the test
    // suites) logs no decisions, so corpus commands never land in a file.
    let mut crash_log = bash::default_crash_log();
    let mut log: Option<Option<String>> = None;
    let mut map: Option<String> = None;
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        match flag.as_str() {
            "--crash-log" if cmd == "bash" => {
                crash_log = it.next().cloned().unwrap_or_else(|| usage())
            }
            "--log" if cmd == "bash" => {
                log = Some(Some(it.next().cloned().unwrap_or_else(|| usage())))
            }
            "--no-log" if cmd == "bash" => log = Some(None),
            "--map" if cmd == "bash" => map = Some(it.next().cloned().unwrap_or_else(|| usage())),
            _ => usage(),
        }
    }
    let input = hookio::read_stdin();
    let code = match cmd {
        "bash" => {
            if crash_log == bash::default_crash_log() && away::on() {
                bash::ask_every_push();
            }
            if let Some(map) = &map {
                permit::use_map(map);
            }
            let v = bash::decide(&input, &crash_log);
            let temp = bash::temp_deps::found();
            let default =
                (crash_log == bash::default_crash_log()).then(|| bash::default_log(&crash_log));
            let log = log.unwrap_or(default);
            // As installed, or with a map named: the test suites must not read the person's own.
            let v = if map.is_some() || crash_log == bash::default_crash_log() {
                quiet_panic::guarded(|| {
                    let v = permit::settled(v.clone(), &input, map.as_deref(), &crash_log);
                    let v = permit::public_text(v, &input, map.as_deref());
                    let v = permit::deploy_shape(v, &input, map.as_deref());
                    permit::temp_deps(v, &input, &temp, map.as_deref(), log.as_deref())
                })
                .unwrap_or(v)
            } else {
                v
            };
            if let Some(path) = log {
                bash::log_verdict(&path, &input, &v);
            }
            // As installed only: the test suites pass --crash-log and must not read whether the person is away.
            let v = if crash_log == bash::default_crash_log() {
                let asked = bash::needs_the_person(&v).is_some();
                quiet_panic::guarded(|| away::instead_of_asking(v.clone(), &input)).unwrap_or_else(
                    |()| match asked && away::on() {
                        true => bash::Verdict::Deny {
                            reason: "claude-guard away: the check failed while the user is away, so this waits.".into(),
                            crash: true,
                        },
                        false => v,
                    },
                )
            } else {
                v
            };
            bash::emit(&v)
        }
        "read" => read::emit(&read::decide(&input)),
        _ => {
            let outcome = husky::decide(&input, false);
            // One JSON line per hook call: copies are reported now, and the away rules wait for the next call.
            if !matches!(outcome, husky::Outcome::Copied(..)) {
                if let Ok(Some(line)) = quiet_panic::guarded(|| away::rules(&input)) {
                    println!("{line}");
                }
            }
            husky::emit(&outcome)
        }
    };
    std::process::exit(code);
}
