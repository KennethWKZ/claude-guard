//! `claude-guard bash`: the PreToolUse guard for Bash commands, ported from guard-bash.py (and block-pip.sh).
//!
//! Blocks, before the command runs:
//!   1. rm with recursive+force flags, or a find that deletes (`-delete`, `-exec rm -rf`), on any path not inside
//!      $TMPDIR or /tmp: absolute, `~`, or relative to the hook's cwd and the command's `cd`s (`.`, `*`, `../..`,
//!      `src`). Rebuildable folders under the cwd (`node_modules`, `dist`, `build`, ...) stay allowed.
//!   2. Commands that name a secrets env file (.env, .env.local, .env.production, prod.env, direnv's .envrc, ...)
//!      directly or through a glob or brace expansion; recursive grep; rg --hidden/--no-ignore without
//!      excluding .env files. Templates (.env.example, ...) stay readable; jq/yq filters are not files.
//!   3. git push with --force or -f (also a `+` refspec, a prefix of --force, --mirror; Rust only for those).
//!   4. sudo.
//!   5. `pip install` (from block-pip.sh): exit 2 with a message on stderr, after the rules above.
//!   6. rust-anything subcommands other than the read-only ones (analyze, map, doctor, help): the rest build or
//!      run the code being ported, or edit its sources, and its MCP tools for them are denied, so the CLI must not
//!      be the way round. Rust only (the Python guard never had it); also through wrappers.
//!   7. An unbraced `$name:` followed by a zsh history modifier (`$h:refs/heads/main` is `$h` without its extension,
//!      then `efs/heads/main`): Claude Code's Bash tool runs zsh, which applies the modifier where bash reads text.
//!      Only text a zsh parses counts: the command (also in `$(...)`, backticks, double quotes and unquoted heredoc
//!      bodies) and what zsh runs (`zsh -c`, eval, heredocs and pipes into zsh, `source`, zsh-shebang scripts), never
//!      what bash, sh, dash or ksh run. Rust only; checked last, after the pip rule (`zsh_modifier`).
//!   8. Printing every environment variable (`env`, `printenv`, `export -p`, `set`, `print(os.environ)`, ...): Rust
//!      only (`fetch_env`).
//!   9. Wiping a disk, partition or volume (`mkfs`, `diskutil erase*`, `dd of=/dev/…`, `zpool destroy`, ...) and fork
//!      bombs: Rust only (`disk_wipe`).
//!  10. Reading a private key or credential file (`cat ~/.ssh/id_rsa`, `base64 server.pem`, `cat ~/.aws/credentials`,
//!      `tar czf k.tgz ~/.ssh`, `open("~/.ssh/id_rsa")` in inline or stdin interpreter code). Using a key stays
//!      allowed (`ssh -i`, `ssh-add`, `git`, `curl --key`), and so do `ls`, `stat`, `chmod` and public keys and
//!      certificates. Rust only (`key_files`).
//!  11. Redis and Valkey `FLUSHALL`/`FLUSHDB`, on any host: Rust only (`infra::flush_block`).
//!  12. Requests to a look-alike host, one of whose labels mixes Latin with Cyrillic or Greek letters (plain,
//!      percent-encoded or punycode): Rust only (`lookalike`).
//!  13. A secret manager value or auth token printed straight through; captured or used it is allowed (`secrets`).
//!  14. A secret source feeding a network sink in one command (`secrets::upload_reason`).
//!  15. Interpreter code printing the whole environment, and `xargs -a .env` (`env_code`).
//!  16. A privileged-command shadow in a PATH folder, a setuid/setgid mode, a login file change (`persist`).
//!  17. Deleting a hosted repository, unpublishing a package, shutting down or restarting the machine, `chmod -R` on a
//!      `.git` folder: Rust only (`ops::block`).
//!  18. Commands sent to a server through SSM (`aws ssm send-command|start-session`, `ssm SERVER -- CMD`) that a
//!      damage, persistence or privacy rule stops or asks about (`ssm::SERVER_RULES`; rule sites use `block!`), and
//!      `ssm SERVER USER -- CMD`: Rust only (`ssm`, `shellvals`, `check_server`).
//!  19. Recursive deletes from interpreter code (`fs.rmSync(…, {recursive: true})`, `shutil.rmtree`,
//!      `FileUtils.rm_rf`, perl `remove_tree`/`File::Find` unlinks, julia and R recursive deletes, PowerShell
//!      `Remove-Item -Recurse`, `npx rimraf`), checked as `rm -rf` of each target (`deletes::code_deletes`), and
//!      `… | xargs rm -rf` on input the guard can't see unless every path is in a temp folder (`deletes`). Rust only.
//!  20. Recursive delete, move, `chmod -R`, `chown -R` (also `rsync --delete`, `find -exec chmod`) of `/`, `/etc`,
//!      `/usr`, `/bin`, `/sbin`, `/System`, `/Library`, `/private` or anything in them (`deletes::system_files_reason`).
//!      Writes to kernel memory or the sysrq trigger (`disk_wipe`). Rust only.
//!  21. A reverse shell: a shell wired to a network connection (`/dev/tcp`, `nc -e`, `socat EXEC:`, an
//!      interactive shell piped to a network client, interpreter code handing a socket to a shell): Rust only
//!      (`revshell`).
//!  22. `>/dev/null` on a command that is also piped onward (`cmd 2>&1 >/dev/null | head`), any command: zsh's
//!      MULTIOS writes stdout to /dev/null and into the pipe, so it isn't dropped. Text zsh runs only (the command
//!      and its `$(...)` bodies); a leading `unsetopt multios` turns it off. Rust only; checked last, after rule 7
//!      (`secrets::multios_discard_reason`).
//!  23. `ok <6-hex id>` (heeler-kit's runner for a line saved for the person to approve), also after a wrapper or in
//!      `bash -c`: the guard can't see what the saved line runs. `ok`, `ok --save …` and `ok --help` pass. Rust only
//!      (`ok_run_reason`).
//!  24. The skills CLI (`npx skills`) taking a skill that isn't on GitHub at a full commit or version tag, or one named
//!      `security-audit`, and its `update` and `find`: Rust only (`skills_cli`).
//!
//! Asks for approval instead (Claude Code shows a dialog), when no rule above blocks; Rust only:
//!   - git commands that would lose work: discards and cleans only when `git status` shows something to lose,
//!     `stash clear`, `reflog expire` and `gc --prune` to now always (`git_rules`);
//!   - code downloaded and run in the same command (`curl … | sh`, saved, unpacked or captured and then run,
//!     `fetch().then(eval)`), decoded or clipboard content run (`base64 -d | sh`, `eval "$(pbpaste)"`), and hidden
//!     Unicode characters (bidi controls; zero-width ones outside quotes) (`unseen`); printing a secret-looking
//!     variable (`fetch_env`); a script on disk that writes another with sed, awk, cp, tee, `git show` or `sed -i`
//!     and then runs it (`unread_script`; a command that does so itself is blocked, with the way to split it); a push, cloud write or deploy behind a
//!     wrapper or in a string it runs, which Claude Code's own ask rules miss (`wrapped_writes`);
//!   - database commands that lose data: SQL `DROP`, `TRUNCATE`, `DELETE` with no or an always-true `WHERE` and
//!     `ALTER TABLE … DROP COLUMN` read from a client's arguments, stdin and `.sql` files, Mongo `dropDatabase()` and
//!     `deleteMany({})`, `dropdb`, `migrate:fresh`, `rails db:drop`, cloud database deletes; not
//!     MySQL on the local test container (127.0.0.1:3307, a `_test` database) (`infra`);
//!   - cloud resource deletes: `terraform destroy`, `apply -destroy` (also through `TF_CLI_ARGS`), `pulumi destroy`,
//!     `aws … delete-*|terminate-*`, `gcloud|az … delete`; not plans, dry runs or help (`infra`);
//!   - interpreter code printing a secret-looking variable (`env_code`);
//!   - a world-writable mode, a shell startup file write in the real home, a `~/.ssh/config` change (`persist`);
//!   - hosted project data deletes, startup items and crontab changes, service stops, container volume deletes and
//!     removing every (or a self-restarting running) container, cluster-wide Kubernetes deletes, cloud storage,
//!     backup, snapshot and secret store deletes (`ops::ask`);
//!   - git history rewrites (`filter-branch`, `filter-repo`) and prunes to now in any option form (`git_rules`);
//!   - SSM calls whose commands the guard can't read (`ssm`);
//!   - a recursive delete in interpreter code given inline or on stdin whose target the guard can't work out
//!     (`shutil.rmtree(input())`; `deletes`).
//!
//! A subagent's call (hook input with `agent_id`) blocks where the main loop would ask: its dialog pops up in the main
//! screen with Yes preselected, so it can take a keystroke meant for something else.
//!
//! Every rule also holds inside strings run as commands, nested or not: `bash -c STRING` (sh, zsh, dash, ksh; `-lc`,
//! `-ec` too; after env, timeout or xargs options), `eval ARG...`, here-strings fed to a shell, `source` or `.`, and
//! `source <(echo STRING)`, and echo or printf output piped into a shell or `source /dev/stdin` (line by line). Rust only: the Python guard read the string as one word. Those strings are checked
//! after the rest of the command passed, so a command the Python guard blocked gets the same reason. Heredocs fed
//! to a shell, `source`, `.` or eval were already checked by the Python guard.
//!
//! A newline outside quotes and heredoc bodies ends a command, as `;` does (`cd x⏎sudo ls`); backslash-newline
//! continues the line. Rust only: the Python guard's shlex read a newline as a space, so a verb on a later line was
//! an argument of the first line's command.
//!
//! In that newline pass a heredoc starts only where bash starts one: outside quotes and comments, or inside `$(...)`
//! and backticks. A heredoc inside a quoted `bash -c '...'` string stays in the string and is checked with it; the
//! Python guard's reading cut the "body" out of the string, which then failed to parse and was allowed.
//! A heredoc whose command's output is piped into a shell that runs its stdin (`cat <<EOF | bash`, `sed ... <<EOF |
//! sh`, `cat <<EOF |` with `bash` on the line after the body) has its body checked too, as written and as sed, awk
//! or `perl -pe` filters on the way would turn it (`filters`); the Python guard read it as data. Heredocs behind a wrapper (`timeout 9 bash <<EOF`, `ssh host <<EOF`) or whose output is run
//! (`eval "$(cat <<EOF`, `bash <(cat <<EOF`) count as fed to a shell; a `case` pattern's `)` doesn't end `$(...)`.
//!
//! The rules also hold for what a wrapper runs (`wrappers`: argv wrappers with options, ssh, containers, su/runuser/
//! sg, find -exec, watch/script/flock/env -S), for the command again with the values of variables it sets put in
//! (`c='sudo ls'; bash -c "$c"`), for scripts it writes and then runs (`cat > run.sh <<EOF ...; bash run.sh`), and
//! for script files on disk it runs inside the project or a temp folder (`scripts`: `bash scripts/x.sh`,
//! `cat x | bash`, `bash -c "$(cat x)"`, `source <(cat x)`, 256 KiB cap). Rust only, all checked after the rest of
//! the command passed.
//!
//! Commands run by interpreter code (perl, python, ipython, node/bun/deno/tsx, ruby, php, lua, osascript, julia, R,
//! PowerShell; also versioned, `.exe` and upper-case names, and `$(asdf|mise which X)`), inline, on stdin or in a
//! script file, are checked too (`interp`). Loop words are checked one by one (`for p in /tmp/a ~; do rm -rf "$p";
//! done`, `printf … | while read p`; `loop_variants`), and so is what an `xargs` runs with input it can see.
//!
//! Command substitutions inside double quotes and backticks are checked too (`substitutions`); `[[ ... ]]`,
//! `[ ! ... ]` and `test ! ...` stay one test command (`test_word`), so naming a `.env` there only tests it; pip is
//! also matched per simple command (`then pip install`). Rust only.
//!
//! Same contract as the Python guard: a parse error allows the command (a quoting mistake never locks the
//! shell); any other failure blocks it (fail closed) and is logged. Besides the command text, it reads only the
//! script files the command runs (see `scripts`).

mod arguments;
mod command_start;
mod context;
mod deletes;
mod disk_wipe;
mod empty_words;
mod env_code;
mod fetch_env;
mod filters;
mod git_rules;
mod held_values;
mod infra;
mod interp;
mod key_files;
mod lookalike;
mod lookups;
mod ops;
mod own_files;
mod persist;
mod revshell;
mod script_writes;
mod scripts;
mod secrets;
mod shell_options;
mod shellvals;
mod skills_cli;
mod ssm;
pub mod temp_deps;
mod unseen;
mod values;
mod waiter;
mod wrapped_writes;
mod wrappers;
mod zsh_equals;
mod zsh_modifier;

use crate::hookio::{self, py_truthy, py_type_name};
use crate::shell_comments::Comments;
use crate::{pyfs, quiet_panic, shell_cd, shlex};
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::LazyLock;

const SEPARATORS: &[&str] = &[";", "&&", "||", "|", "|&", "&", "(", ")", "!"];

/// `|` or `|&` (zsh and bash: stdout and stderr into the pipe).
pub(super) fn is_pipe(sep: &str) -> bool {
    matches!(sep, "|" | "|&")
}
const PREFIXES: &[&str] = &[
    "command", "builtin", "exec", "nohup", "time", "env", "xargs", "nice",
];
const KEYWORDS: &[&str] = &[
    "do", "then", "else", "elif", "if", "while", "until", "{", "}",
];
const ENV_SAFE_VERBS: &[&str] = &[
    "ls", "test", "[", "[[", "stat", "touch", "rm", "chmod", "mkdir", "echo", "printf", "ln",
    // Print a path, change an owner, or delete, without reading the file (Rust only). `mv` stays out: a moved file
    // loses its .env name, so a later read of the new name would pass.
    "readlink", "realpath", "chown", "chgrp", "unlink", "trash",
];

/// The block reason for a command that reads a secrets env file (`files`: the names, comma-separated). It names the
/// verbs that work on the file, so an agent deletes it with `rm` instead of claiming the file can't be named.
pub(super) fn env_read_reason(files: &str) -> String {
    format!(
        "reading a secrets file ({files}) would put its values in Claude's context. Naming it without reading it is allowed: plain rm, unlink, trash, ls, stat and chmod work on it. Templates like .env.example are fine; read the real file yourself."
    )
}
const GREP_VERBS: &[&str] = &["grep", "egrep", "fgrep"];
/// Options that take a value in the next word (or glued: `-m1`, `--max-count=1`), so the word after isn't the
/// pattern. `e`/`regexp` give a pattern and `f`/`file` a pattern file; both are handled on their own.
const GREP_VALUE_SHORT: &str = "efmABCdD";
const GREP_VALUE_LONG: &[&str] = &[
    "regexp",
    "file",
    "max-count",
    "after-context",
    "before-context",
    "context",
    "directories",
    "devices",
    "label",
    "include",
    "exclude",
    "exclude-dir",
    "exclude-from",
    "binary-files",
    "group-separator",
];
const RG_VALUE_SHORT: &str = "efgtTmABCjMErd";
const RG_VALUE_LONG: &[&str] = &[
    "regexp",
    "file",
    "glob",
    "iglob",
    "type",
    "type-not",
    "type-add",
    "type-clear",
    "max-count",
    "after-context",
    "before-context",
    "context",
    "threads",
    "max-columns",
    "encoding",
    "replace",
    "max-depth",
    "maxdepth",
    "max-filesize",
    "pre",
    "pre-glob",
    "sort",
    "sortr",
    "path-separator",
    "colors",
    "color",
    "context-separator",
    "field-context-separator",
    "field-match-separator",
    "engine",
    "dfa-size-limit",
    "regex-size-limit",
    "ignore-file",
    "hyperlink-format",
    "hostname-bin",
    "generate",
];
const WRITE_REDIRECTS: &[&str] = &[">", ">>", ">|", "&>", "&>>"];
const JQ_VERBS: &[&str] = &["jq", "gojq", "jaq", "yq"];
const JQ_VALUE_OPTS: &[(&str, usize)] = &[
    ("--arg", 2),
    ("--argjson", 2),
    ("--slurpfile", 2),
    ("--rawfile", 2),
    ("--indent", 1),
    ("-L", 1),
    ("--library-path", 1),
];
const YQ_VALUE_OPTS: &[(&str, usize)] = &[
    ("-o", 1),
    ("--output-format", 1),
    ("-p", 1),
    ("--input-format", 1),
    ("-I", 1),
    ("--front-matter", 1),
    ("--expression", 1),
];
const SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh", "eval", "source", "."];
const ENV_PROBES: &[&str] = &[
    ".env",
    ".env.local",
    ".env.production",
    ".env.staging",
    ".envrc",
    "prod.env",
];
const ENV_EXCLUDES: &[&str] = &["!.env*", "!*.env*", "!**/.env*", "!**/*.env*"];
/// rust-anything subcommands that only read (the MCP tools left allowed are analyze and map). Anything else,
/// including subcommands added later, is blocked.
const RUST_ANYTHING_READ_ONLY: &[&str] = &["analyze", "map", "doctor", "help"];
/// Commands that run the command after their own options. `segments_with_seps` already drops a leading
/// env/xargs/nice/nohup/time/command/builtin/exec, but their options (`nice -n 5`) stay behind as the verb.
const RUN_WRAPPERS: &[&str] = &[
    "timeout",
    "gtimeout",
    "caffeinate",
    "stdbuf",
    "arch",
    "nice",
    "env",
    "xargs",
    "nohup",
    "time",
    "command",
    "builtin",
    "exec",
];
/// Shells whose `-c` string is a command to check.
const C_SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh"];
/// What runs a here-string or process substitution fed to it as commands.
const STDIN_SHELLS: &[&str] = &["bash", "sh", "zsh", "dash", "ksh", "source", "."];

// Python's `$` (no MULTILINE) also matches just before a final newline: `\n?\z` here.
static ENV_FILE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:^|/)(?:\.env(?:\.[^/]+)?|\.envrc|[^/]*[^/\s\x1C-\x1F]\.env)\n?\z"));
static ENV_TEMPLATE: LazyLock<Regex> =
    LazyLock::new(|| re(r"\.(?:example|sample|template|dist|defaults)\n?\z"));
static TEMP_ITEM: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(?:/private/tmp/[^/]+|/private/var/folders/[^/]+/[^/]+/T/[^/]+)"));
// block-pip.sh: grep -E '(^|[;&|][[:space:]]*)(python3? -m )?pip3? install' on each line of the command.
static PIP: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?m)(?:^|[;&|][ \t\x0B\x0C\r]*)(?:python3? -m )?pip3? install"));

pub const NOT_TEXT: &str =
    "claude-guard bash: couldn't check this command (input not text); allowed.";
pub const PIP_MESSAGE: &str = "Do not use pip. Use uv instead. Example: uv add <packages>";
/// Appended when an ask comes from a subagent's call, which blocks instead.
const SUBAGENT_ASK: &str = "A subagent can't get approval: don't run it another way; report the exact command to the main session, which runs it where the person sees the approval dialog.";
/// Python's recursion limit made deep nesting a RecursionError (a crash: blocked). Rust would overflow its stack
/// and abort, which Claude Code treats as a non-blocking error, so deep nesting is a crash here too.
const MAX_DEPTH: usize = 400;
/// The most pieces (the command, nested strings, heredoc bodies, scripts) one check reads before it blocks.
const MAX_CHECKS: usize = 20_000;
/// The most wall-clock time one check spends before it blocks (above the git and docker subprocess budget): a hook
/// past Claude Code's timeout lets the command run.
const MAX_CHECK_TIME: std::time::Duration = std::time::Duration::from_secs(10);

thread_local! {
    /// The first approval reason a rule noted in this hook call (`note_ask`): the verdict is "ask" when no rule blocks.
    static ASK: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    /// A script the command writes unread and runs, which it can do in two commands (`unread_script`): blocked with that
    /// advice, unless `FOREIGN`.
    static SPLIT: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    /// What in the command merges a pull request (`ops::merges`): blocked for a subagent.
    static MERGES: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    /// A rule noted that the command runs code from outside it (downloaded, decoded or clipboard content). Splitting such
    /// a command would lose the approval, so it asks.
    static FOREIGN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static CHECKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static STARTED: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
    /// What any piece of this check moved or linked into temp from outside it (`moved_in`), for deletes in every
    /// other piece: the outer command, strings it runs, interpreter code and script files.
    static MOVED: std::cell::RefCell<Vec<MovedIn>> = const { std::cell::RefCell::new(Vec::new()) };
    /// Script texts already checked clean in this hook call (file, text hash, cwd, home, mode, context): the variants
    /// of one command (loop values, flattened substitutions) would otherwise re-check the same script at every level.
    /// The value is the ask the script raised, if it was the first one, so a cache hit raises it again.
    static SCRIPTS_CLEAN: std::cell::RefCell<ScriptCache> = std::cell::RefCell::new(ScriptCache::new());
}

/// A checked script: (file, text hash, cwd, home, mode, variables and written files) → the ask it raised.
type ScriptKey = (String, u64, String, Option<String>, String, u64);
type ScriptCache = std::collections::HashMap<ScriptKey, Option<String>>;

fn text_hash(t: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    t.hash(&mut h);
    h.finish()
}

/// A failure that blocks the command (Python: any exception other than the parse error).
#[derive(Debug)]
pub struct Crash(pub String);

/// The `cwd` field, as guard-bash used it: only its truthiness and, when it is a string, its value.
pub enum Cwd {
    Falsy,
    Path(String),
    NotStr(&'static str),
}

impl Cwd {
    pub fn from_value(v: Option<&Value>) -> Cwd {
        match v {
            Some(v) if py_truthy(v) => match v {
                Value::String(s) => Cwd::Path(s.clone()),
                other => Cwd::NotStr(py_type_name(other)),
            },
            _ => Cwd::Falsy,
        }
    }
}

/// A guard regex, compiled once per process and shared (one check compiles the same patterns many times).
pub(super) fn re(pattern: &str) -> Regex {
    // INFALLIBLE: every pattern given here is a literal in this crate or built with `regex::escape`; the table tests
    // compile each of them.
    re_try(pattern).expect("guard regex")
}

/// A regex from text the command supplies (a sed script's pattern), cached like `re`; None if it doesn't compile.
pub(super) fn re_try(pattern: &str) -> Option<Regex> {
    thread_local! {
        static CACHE: std::cell::RefCell<std::collections::HashMap<String, Option<Regex>>> =
            std::cell::RefCell::new(std::collections::HashMap::new());
    }
    CACHE.with(|c| {
        if let Some(r) = c.borrow().get(pattern) {
            return r.clone();
        }
        let r = Regex::new(pattern).ok();
        let mut c = c.borrow_mut();
        if c.len() < 4096 {
            c.insert(pattern.to_string(), r.clone());
        }
        r
    })
}

fn contains(set: &[&str], s: &str) -> bool {
    set.contains(&s)
}

use crate::pyfs::py_isspace;

fn is_assignment(t: &str) -> bool {
    // ^[A-Za-z_][A-Za-z0-9_]*=
    let mut it = t.chars();
    match it.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    for c in it {
        if c == '=' {
            return true;
        }
        if !(c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
    }
    false
}

/// re.match(r"^-[a-zA-Z]*<one of `wanted`>", a)
fn dash_letters_contain(a: &str, wanted: &[char]) -> bool {
    let mut it = a.chars();
    if it.next() != Some('-') {
        return false;
    }
    it.take_while(|c| c.is_ascii_alphabetic())
        .any(|c| wanted.contains(&c))
}

/// Which arguments of a grep or rg call are search patterns, not files it reads (Rust only): each `-e`/`--regexp`
/// value, else the first argument that isn't an option or an option's value (also after `--`). A pattern file
/// (`-f F`, `--file F`) is read, so it isn't one; with `-f`, or `rg --files`, no plain argument is a pattern.
fn search_pattern_indices(verb: &str, args: &[String]) -> Vec<usize> {
    let (short_val, long_val) = if contains(GREP_VERBS, verb) {
        (GREP_VALUE_SHORT, GREP_VALUE_LONG)
    } else if verb == "rg" {
        (RG_VALUE_SHORT, RG_VALUE_LONG)
    } else {
        return Vec::new();
    };
    let mut pats = Vec::new();
    let mut given = verb == "rg" && args.iter().any(|a| a == "--files" || a == "--type-list");
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            if !given && i + 1 < args.len() {
                pats.push(i + 1);
            }
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, glued) = match long.split_once('=') {
                Some((n, _)) => (n, true),
                None => (long, false),
            };
            match name {
                "regexp" => {
                    given = true;
                    pats.push(if glued { i } else { i + 1 });
                }
                "file" => given = true,
                _ => {}
            }
            if !glued && contains(long_val, name) {
                i += 1;
            }
        } else if a.len() > 1 && a.starts_with('-') {
            let letters: Vec<char> = a[1..].chars().collect();
            if let Some(k) = letters.iter().position(|c| short_val.contains(*c)) {
                let glued = k + 1 < letters.len();
                match letters[k] {
                    'e' => {
                        given = true;
                        pats.push(if glued { i } else { i + 1 });
                    }
                    'f' => given = true,
                    _ => {}
                }
                if !glued {
                    i += 1;
                }
            }
        } else {
            if !given {
                pats.push(i);
            }
            break;
        }
        i += 1;
    }
    // A glob or brace word is expanded by the shell first (`grep .env* x` is `grep .env .env.local x`, which reads
    // .env.local), so it stays checked like any other argument.
    pats.retain(|&p| {
        args.get(p)
            .is_some_and(|a| !a.contains(['*', '?', '[', '{']))
    });
    pats
}

/// Words a substitution's body only prints, for the command around it (Rust only): `$(readlink -f .env)`,
/// `$(echo .env)`, `$(ls x)`, `$(realpath x)`, `$(printf %s x)` read as those words (`cat $(readlink -f .env)`
/// reads .env). None for anything else, or a body that prints no arguments.
fn printed_words(body: &str) -> Option<String> {
    const PRINTERS: &[&str] = &["echo", "printf", "ls", "readlink", "realpath"];
    let tokens = lex_lines(body).ok()?;
    let segs = segments_with_seps(tokens);
    let [(seg, _)] = segs.as_slice() else {
        return None;
    };
    if let Some(w) = located_program(seg) {
        return Some(w);
    }
    if !contains(PRINTERS, pyfs::basename(&seg[0])) {
        return None;
    }
    let mut words: Vec<String> = strip_redirs(&seg[1..])
        .into_iter()
        .filter(|a| !a.starts_with('-'))
        .collect();
    // printf's format isn't printed when it only places its arguments (`printf %s .env`, `printf '%s\n' x`):
    // the words are the arguments. Any other format stays in, as text.
    if pyfs::basename(&seg[0]) == "printf" && words.len() > 1 {
        let rest = words[0]
            .replace("%s", "")
            .replace("%b", "")
            .replace("\\n", "")
            .replace('\n', "");
        if rest.is_empty() {
            words.remove(0);
        }
    }
    (!words.is_empty()).then(|| words.join(" "))
}

/// The program a lookup prints the path of, as its name (Rust only): `asdf|mise|pyenv|rbenv|nodenv|goenv which X`,
/// `xcrun --find X` (`-f`, also with `--sdk S`), `which X`, `command -v X`, `type -P X`; and `pwd` as `.`. So
/// `$(asdf which python3) -c CODE` runs python3 code and `rm -rf "$(pwd)"` deletes the current folder.
fn located_program(seg: &[String]) -> Option<String> {
    let verb = pyfs::basename(&seg[0]);
    let args = strip_redirs(&seg[1..]);
    let named = |w: &String| (!w.starts_with('-')).then(|| pyfs::basename(w).to_string());
    match verb {
        "pwd" if args.iter().all(|a| a.starts_with('-')) => Some(".".into()),
        "asdf" | "mise" | "rtx" | "pyenv" | "rbenv" | "nodenv" | "goenv" | "jenv" | "plenv" => {
            match args.as_slice() {
                [sub, name, ..] if sub == "which" => named(name),
                _ => None,
            }
        }
        "xcrun" => {
            let at = args.iter().position(|a| a == "--find" || a == "-f")?;
            args.get(at + 1).and_then(named)
        }
        "which" => match args.as_slice() {
            [name] => named(name),
            _ => None,
        },
        "command" | "type" if args.len() == 2 && matches!(args[0].as_str(), "-v" | "-P" | "-p") => {
            named(&args[1])
        }
        // `command -v X` without its first word, which `segments_with_seps` drops.
        "-v" if args.len() == 1 => named(&args[0]),
        _ => None,
    }
}

fn jq_filter_index(verb: &str, args: &[String]) -> Option<usize> {
    if !contains(JQ_VERBS, verb) {
        return None;
    }
    let value_opt = |a: &str| -> Option<usize> {
        let mut n = JQ_VALUE_OPTS.iter().find(|(o, _)| *o == a).map(|(_, n)| *n);
        if verb == "yq" {
            if let Some((_, m)) = YQ_VALUE_OPTS.iter().find(|(o, _)| *o == a) {
                n = Some(*m);
            }
        }
        n
    };
    let mut i = if verb == "yq"
        && args
            .first()
            .is_some_and(|a| ["eval", "e", "eval-all", "ea"].contains(&a.as_str()))
    {
        1
    } else {
        0
    };
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-f" || a == "--from-file" || a.starts_with("--from-file=") {
            return None;
        }
        if a == "--" {
            return if i + 1 < args.len() {
                Some(i + 1)
            } else {
                None
            };
        }
        if let Some(n) = value_opt(a) {
            i += 1 + n;
            continue;
        }
        if a.starts_with('-') && a != "-" {
            i += 1;
            continue;
        }
        return Some(i);
    }
    None
}

/// Heredoc starts on one line: (char index of `<<`, `<<-`?, delimiter), like guard-bash's regex
/// `(?<!<)<<(-?)[ \t]*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\2` with finditer.
fn heredoc_starts(line: &[char]) -> Vec<(usize, bool, String)> {
    let n = line.len();
    let mut out = Vec::new();
    let mut pos = 0;
    while pos + 1 < n {
        if line[pos] == '<' && line[pos + 1] == '<' && (pos == 0 || line[pos - 1] != '<') {
            let mut k = pos + 2;
            let tabs = k < n && line[k] == '-';
            if tabs {
                k += 1;
            }
            while k < n && (line[k] == ' ' || line[k] == '\t') {
                k += 1;
            }
            let quote = if k < n && (line[k] == '\'' || line[k] == '"') {
                k += 1;
                Some(line[k - 1])
            } else {
                None
            };
            if k < n && (line[k].is_ascii_alphabetic() || line[k] == '_') {
                let start = k;
                while k < n && (line[k].is_ascii_alphanumeric() || line[k] == '_') {
                    k += 1;
                }
                let ident: String = line[start..k].iter().collect();
                let closed = match quote {
                    None => true,
                    Some(q) => {
                        if k < n && line[k] == q {
                            k += 1;
                            true
                        } else {
                            false
                        }
                    }
                };
                if closed {
                    out.push((pos, tabs, ident));
                    pos = k;
                    continue;
                }
            }
        }
        pos += 1;
    }
    out
}

/// Where the scanner is, for `split_heredocs`' quote-aware reading: code (top level, inside `$(...)`, or inside
/// backticks), or inside '...', "...", $'...'. A code frame counts its open `(` and `case ... esac` blocks, so a
/// `)` that closes either (`$(case $x in a) ...;; esac)`) doesn't end the substitution, and knows whether the
/// next word is in command position (where `case` and `esac` are keywords).
#[derive(Clone, Copy, PartialEq)]
enum Ctx {
    Code { parens: u32, cases: u32, cmd: bool },
    Backtick,
    Single,
    Double,
    AnsiC,
}

const CODE: Ctx = Ctx::Code {
    parens: 0,
    cases: 0,
    cmd: true,
};

/// Keywords after which the next word is a command again.
const LEAD_KEYWORDS: &[&str] = &[
    "do", "then", "else", "elif", "if", "while", "until", "!", "{", "time",
];

/// Which chars of one line are code (outside quotes and comments), given the contexts open at its start; updates
/// them for the next line. Also returns whether the line ends in a backslash continuation.
fn code_mask(line: &[char], stack: &mut Vec<Ctx>) -> (Vec<bool>, bool) {
    let n = line.len();
    let mut mask = vec![false; n];
    // A new line starts a command (unless the last one ended in `|`, `&&`: still command position).
    if let Some(Ctx::Code { cmd, .. }) = stack.last_mut() {
        *cmd = true;
    }
    let set_cmd = |stack: &mut Vec<Ctx>, v: bool| {
        if let Some(Ctx::Code { cmd, .. }) = stack.last_mut() {
            *cmd = v;
        }
    };
    let mut comments = Comments::default();
    let mut i = 0;
    while i < n {
        let c = line[i];
        let next = line.get(i + 1).copied();
        match *stack.last().unwrap_or(&CODE) {
            Ctx::Single => {
                if c == '\'' {
                    stack.pop();
                }
            }
            Ctx::AnsiC => {
                if c == '\\' {
                    i += 1;
                } else if c == '\'' {
                    stack.pop();
                }
            }
            Ctx::Double => {
                if c == '\\' {
                    i += 1;
                } else if c == '"' {
                    stack.pop();
                } else if c == '$' && next == Some('(') {
                    stack.push(CODE);
                    i += 1;
                } else if c == '`' {
                    stack.push(Ctx::Backtick);
                }
            }
            top @ (Ctx::Code { .. } | Ctx::Backtick) => {
                mask[i] = true;
                let word_start =
                    i == 0 || line[i - 1].is_whitespace() || ";&|()<>".contains(line[i - 1]);
                match c {
                    '\\' if i + 1 == n => return (mask, true),
                    '\\' => {
                        set_cmd(stack, false);
                        i += 1;
                    }
                    _ if comments.starts(line, i) => break,
                    '\'' => {
                        set_cmd(stack, false);
                        stack.push(Ctx::Single);
                    }
                    '"' => {
                        set_cmd(stack, false);
                        stack.push(Ctx::Double);
                    }
                    '$' if next == Some('\'') => {
                        set_cmd(stack, false);
                        stack.push(Ctx::AnsiC);
                        i += 1;
                    }
                    '$' if next == Some('(') => {
                        set_cmd(stack, false);
                        stack.push(CODE);
                        i += 1;
                    }
                    '`' if top == Ctx::Backtick => {
                        stack.pop();
                    }
                    '`' => stack.push(Ctx::Backtick),
                    ';' | '&' | '|' => set_cmd(stack, true),
                    '(' => {
                        if let Some(Ctx::Code { parens, cmd, .. }) = stack.last_mut() {
                            *parens += 1;
                            *cmd = true;
                        }
                    }
                    ')' => {
                        let depth = stack.len();
                        match stack.last_mut() {
                            Some(Ctx::Code { parens, cmd, .. }) if *parens > 0 => {
                                *parens -= 1;
                                *cmd = true;
                            }
                            // A case pattern's `)`: the arm's command follows.
                            Some(Ctx::Code { cases, cmd, .. }) if *cases > 0 => *cmd = true,
                            Some(Ctx::Code { .. }) if depth > 1 => {
                                stack.pop();
                            }
                            _ => {}
                        }
                    }
                    c if word_start && !c.is_whitespace() && !"<>".contains(c) => {
                        // A plain word: `case`/`esac` in command position open and close a case block.
                        let end = (i + 1..n)
                            .find(|&k| {
                                line[k].is_whitespace() || ";&|()<>'\"`$\\".contains(line[k])
                            })
                            .unwrap_or(n);
                        let word: String = line[i..end].iter().collect();
                        let boundary = end == n || !"'\"`$\\".contains(line[end]);
                        if let Some(Ctx::Code { cases, cmd, .. }) = stack.last_mut() {
                            if *cmd && boundary && word == "case" {
                                *cases += 1;
                                *cmd = false;
                            } else if *cmd && boundary && word == "esac" && *cases > 0 {
                                *cases -= 1;
                                *cmd = false;
                            } else if !(*cmd && boundary && contains(LEAD_KEYWORDS, &word)) {
                                *cmd = false;
                            }
                        }
                        for m in mask.iter_mut().take(end).skip(i) {
                            *m = true;
                        }
                        i = end;
                        continue;
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }
    (mask, false)
}

/// Where a pipeline carrying a heredoc's body ends up: in a shell that runs its stdin, somewhere else, or not yet
/// known because the line ends in `|` and the pipeline goes on after the heredoc bodies.
#[derive(PartialEq)]
enum Pipe {
    /// Reaches a shell, through these filters.
    Shell(Vec<Vec<String>>),
    /// Ends elsewhere, after these filters.
    Data(Vec<Vec<String>>),
    /// Goes on after the bodies, through these filters so far.
    NextLine(Vec<Vec<String>>),
}

/// Follows a pipeline through its segments: any filter on the way (`sed`, `grep`, `tr`) passes the body on.
/// `from_first`: the first segment is already a pipe target (a line continuing a pipeline), not the producer.
fn pipe_walk(text: &str, from_first: bool) -> Pipe {
    let Ok(tokens) = lex_lines(text) else {
        return Pipe::Data(Vec::new());
    };
    let segs = segments_with_seps(tokens);
    let mut chain: Vec<Vec<String>> = Vec::new();
    for (k, (seg, sep)) in segs.iter().enumerate() {
        if (k > 0 || from_first) && runs_stdin(seg) {
            return Pipe::Shell(chain);
        }
        if k > 0 || from_first {
            chain.push(seg.clone());
        }
        if !is_pipe(sep) {
            return Pipe::Data(chain);
        }
    }
    // Ended in `|`, or a blank or comment-only line: the pipeline goes on.
    Pipe::NextLine(chain)
}

/// Remove heredoc bodies (data for the command that reads them); bodies a shell reads come back to be checked.
///
/// `quoted` false reads `<<WORD` anywhere, as the Python guard's regex did. `quoted` true (the newline pass) reads
/// it only as code, outside quotes and comments, and starts the bodies after the first line that ends outside
/// quotes, as bash does: a heredoc written inside a quoted `bash -c '...'` string stays in that string, which is
/// then checked on its own, and a quoted `<<WORD` no longer hides the lines after it.
/// It also counts a heredoc whose command's output is piped into a shell that runs its stdin as fed to that shell
/// (`cat <<EOF | bash`, `sed s/a/b/ <<EOF | sh`, or `cat <<EOF |` with `bash` on the line after the bodies). Heredocs inside `"$(...)"`
/// and backticks are code, so `git commit -m "$(cat <<'EOF' ...)"` still drops its message.
fn split_heredocs(command: &str, quoted: bool) -> (String, Vec<String>, Vec<(String, String)>) {
    let lines: Vec<&str> = command.split('\n').collect();
    let mut out: Vec<&str> = Vec::new();
    let mut run_as_shell = Vec::new();
    let mut stack = vec![CODE];
    // Bodies written to a file (`cat > run.sh <<EOF`): (file, body), for a later `bash run.sh` in the command.
    let mut written: Vec<(String, String)> = Vec::new();
    // (strip leading tabs, delimiter, fed to a shell through these filters, pipeline goes on after the bodies
    // through these filters, file written)
    type Chain = Vec<Vec<String>>;
    // ... and the commands reading it on the way (sed `e`, awk `system`).
    type Pending = (
        bool,
        String,
        Option<Chain>,
        Option<Chain>,
        Option<String>,
        Chain,
    );
    let mut pending: Vec<Pending> = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        out.push(line);
        i += 1;
        let chars: Vec<char> = line.chars().collect();
        let (mask, continued) = if quoted {
            code_mask(&chars, &mut stack)
        } else {
            (vec![true; chars.len()], false)
        };
        for (start, tabs, delim) in heredoc_starts(&chars) {
            if !mask[start] {
                continue;
            }
            let before: String = chars[..start].iter().collect();
            let last = before.rsplit([';', '&', '|', '(']).next().unwrap_or("");
            let mut first_word = last.split(py_isspace).find(|w| !w.is_empty());
            // The newline pass also ends a command at `)` (a case pattern, `(a) bash <<EOF`) and skips keywords
            // and assignments (`then bash <<EOF`, `X=1 bash <<EOF`).
            if quoted {
                let last = before
                    .rsplit([';', '&', '|', '(', ')'])
                    .next()
                    .unwrap_or("");
                first_word = last
                    .split(py_isspace)
                    .find(|w| !w.is_empty() && !contains(KEYWORDS, w) && !is_assignment(w));
            }
            let mut shell_reads = first_word.is_some_and(|w| contains(SHELLS, pyfs::basename(w)));
            let mut target = None;
            // The command reading the heredoc, a filter itself when its output goes on (`sed ... <<EOF | bash`).
            let mut producer: Vec<String> = Vec::new();
            if quoted {
                let piece = before
                    .rsplit([';', '&', '|', '(', ')'])
                    .next()
                    .unwrap_or("");
                // Behind a wrapper: `timeout 9 bash <<EOF`, `ssh host <<EOF`, `docker exec -i c sh <<EOF`.
                // Lexed whole first, so quoted `;`, `&` or `(` in its arguments (`sed 's/.*/x &/'`) stay in them;
                // the split piece when the line doesn't lex alone (`x="$(cat <<EOF`).
                let tokens = lex_lines(&before).or_else(|_| lex_lines(piece));
                if let Ok(tokens) = tokens {
                    if let Some(seg) = raw_segments(&tokens).pop() {
                        shell_reads |= runs_stdin(&seg);
                        producer = seg;
                    }
                }
                // Its output run as commands: `eval "$(cat <<EOF`, `bash <(cat <<EOF`.
                shell_reads |= output_runs(&before);
                let rest: String = chars[start..].iter().collect();
                target = heredoc_target(&format!("{piece}{rest}"));
            }
            // The newline pass also follows the command's output: piped into a shell that runs its stdin (on this
            // line, or on the line after the bodies when this one ends in `|`), the body is checked as written.
            let pipe = if quoted && !shell_reads && first_word.is_some() {
                let rest: String = chars[start..].iter().collect();
                pipe_walk(&rest, false)
            } else {
                Pipe::Data(Vec::new())
            };
            let with_producer = |mut filters: Chain| {
                if !producer.is_empty() {
                    filters.insert(0, producer.clone());
                }
                filters
            };
            let readers = match &pipe {
                Pipe::Shell(f) | Pipe::Data(f) | Pipe::NextLine(f) => with_producer(f.clone()),
            };
            let (feed, next) = match pipe {
                _ if shell_reads => (Some(Vec::new()), None),
                Pipe::Shell(filters) => (Some(with_producer(filters)), None),
                Pipe::NextLine(filters) => (None, Some(with_producer(filters))),
                Pipe::Data(_) => (None, None),
            };
            pending.push((tabs, delim, feed, next, target, readers));
        }
        let ready = !quoted
            || (!continued && matches!(stack.last(), Some(Ctx::Code { .. } | Ctx::Backtick)));
        if !ready {
            continue;
        }
        let mut pipe_next: Vec<(String, Chain)> = Vec::new();
        for (tabs, delim, feed, next, target, readers) in pending.drain(..) {
            let mut body: Vec<&str> = Vec::new();
            while i < lines.len() {
                let body_line = lines[i];
                i += 1;
                let cmp = if tabs {
                    body_line.trim_start_matches('\t')
                } else {
                    body_line
                };
                if cmp == delim {
                    break;
                }
                body.push(body_line);
            }
            if let Some(f) = target {
                written.push((f, body.join("\n")));
            }
            let body = body.join("\n");
            // Commands sed or awk run on the way (`sed 's/^/sudo /e' <<EOF`), shell or not at the end.
            for stage in &readers {
                run_as_shell.extend(filters::executed(stage, Some(&body)));
            }
            if let Some(chain) = feed {
                run_as_shell.extend(filters::outputs(&chain, &body));
            } else if let Some(chain) = next {
                pipe_next.push((body, chain));
            }
        }
        // `cat <<EOF |`: the pipeline goes on at the first command line after the bodies.
        if !pipe_next.is_empty() {
            for later in &lines[i..] {
                match pipe_walk(later, true) {
                    Pipe::Shell(more) => {
                        for (body, mut chain) in pipe_next.drain(..) {
                            chain.extend(more.iter().cloned());
                            run_as_shell.extend(filters::outputs(&chain, &body));
                        }
                        break;
                    }
                    Pipe::Data(_) => break,
                    Pipe::NextLine(more) => {
                        for (_, chain) in pipe_next.iter_mut() {
                            chain.extend(more.iter().cloned());
                        }
                    }
                }
            }
        }
    }
    (out.join("\n"), run_as_shell, written)
}

/// True if the heredoc whose line runs up to `before` (ending just before `<<`) has its output run as commands:
/// `$(cat <<EOF ...)` as a command, `eval "$(cat <<EOF`, `bash -c "$(cat <<EOF`, `bash <(cat <<EOF`,
/// `source <(cat <<EOF`. An assignment or argument (`x=$(cat <<EOF`, `echo "$(cat <<EOF`) is data.
fn output_runs(before: &str) -> bool {
    let Some(cut) = before.rfind('(') else {
        return false;
    };
    let (opener, inside) = (&before[..cut], &before[cut + 1..]);
    if inside.contains([')', ';', '&', '|']) {
        return false;
    }
    let dollar = opener.ends_with('$');
    if !dollar && !opener.ends_with('<') {
        return false;
    }
    let consumer = &opener[..opener.len() - 1];
    let consumer = consumer.strip_suffix('"').unwrap_or(consumer);
    if consumer
        .chars()
        .last()
        .is_some_and(|c| !c.is_whitespace() && !";&|()".contains(c))
    {
        return false; // part of a word: `x=$(`, `--opt=$(`
    }
    let piece = consumer
        .rsplit([';', '&', '|', '(', ')'])
        .next()
        .unwrap_or("");
    let Ok(tokens) = lex_lines(piece) else {
        return false;
    };
    match raw_segments(&tokens).into_iter().next() {
        None => dollar,
        Some(seg) if !dollar => stdin_shell_at(&seg).is_some(),
        Some(seg) => {
            seg[0] == "eval"
                || (contains(C_SHELLS, pyfs::basename(&seg[0]))
                    && (seg.last().is_some_and(|a| dash_letters_contain(a, &['c']))
                        || shell_options::read(&seg[0], &seg[1..]).wants_string()))
        }
    }
}

/// Commands run by the code of interpreter scripts these simple commands run from disk: `python3 x.py`,
/// `node x.js`, `ruby x.rb`, `perl x.pl`, `php x.php`, `lua x.lua`, `osascript x.applescript`, or `./x` with such a
/// shebang (also behind argv wrappers). Same reading rules as shell scripts, except that a file over the size cap
/// is skipped rather than blocked (built bundles such as `node dist/server.js` are often that big).
fn interp_file_commands(raw_segs: &[Vec<String>], cwd: &Cwd) -> Vec<String> {
    let mut out = Vec::new();
    for rs in raw_segs {
        let mut seg = rs.clone();
        while let Some(inner) = wrappers::argv_wrapper_inner(&seg) {
            seg = inner;
        }
        let seg = strip_redirs(&seg);
        let Some(first) = seg.first() else { continue };
        let (lang, file) = match interp::source(&seg) {
            Some((lang, interp::Source::File(f))) => (Some(lang), f),
            Some(_) => continue,
            None if first.contains('/') => (None, first.clone()),
            None => continue,
        };
        if let Some(body) = context::written(&file) {
            out.extend(own_files::script_commands(&body));
        }
        let scripts::Script::Text(text, canon) = scripts::read_script(&file, cwd_str(cwd), true)
        else {
            continue;
        };
        // Run as the command: the shebang names the interpreter.
        let lang = lang.or_else(|| {
            let line = text.lines().next()?.strip_prefix("#!")?;
            let mut words = line.split_whitespace();
            let mut prog = words.next()?;
            if pyfs::basename(prog) == "env" {
                prog = words.find(|w| !w.starts_with('-'))?;
            }
            interp::lang_of(prog)
        });
        let Some(lang) = lang else { continue };
        if scripts::enter(&canon) {
            out.extend(interp::code_commands(lang, &text));
            out.extend(deletes::code_deletes(lang, &text, false));
            out.extend(own_files::script_commands(&text));
            scripts::leave(&canon);
        }
    }
    out
}

/// The script file an interpreter runs in a simple command, and its arguments.
fn interp_file(rs: &[String]) -> Option<(String, Vec<String>)> {
    let seg = strip_redirs(&unwrapped(rs));
    let file = match interp::source(&seg) {
        Some((_, interp::Source::File(f))) => f,
        _ => seg.first()?.clone(),
    };
    let at = seg.iter().position(|w| *w == file)?;
    Some((file, seg[at + 1..].to_vec()))
}

/// Notes the ask for a script file the command runs whose text (in any of `texts`) deploys, writes to AWS or publishes.
fn note_script_write<'a>(
    raw_segs: &[Vec<String>],
    file: &str,
    texts: impl Iterator<Item = &'a String>,
) {
    let verbs: Vec<&str> = raw_segs
        .iter()
        .filter(|rs| runs_files(rs).iter().any(|(f, _)| same_path(f, file)))
        .map(|rs| pyfs::basename(&rs[0]))
        .collect();
    let sourced = !verbs.is_empty() && verbs.iter().all(|v| matches!(*v, "source" | "."));
    let mut texts = texts;
    let what = texts.find_map(|t| match sourced {
        true => script_writes::change_when_sourced(t, raw_segs),
        false => script_writes::change(t),
    });
    if let Some(what) = what {
        note_ask(script_writes::reason(&what, file));
    }
}

/// The file a heredoc's command writes its body to: `cat > f <<EOF`, `cat <<EOF >> f`, `tee [-a] f <<EOF`.
fn heredoc_target(command: &str) -> Option<String> {
    let tokens = lex_lines(command).ok()?;
    let seg = raw_segments(&tokens).into_iter().next()?;
    if pyfs::basename(&seg[0]) == "tee" {
        let args = strip_redirs(&seg[1..]);
        return args.get(wrappers::skip_opts(&args, "", &[])).cloned();
    }
    let i = seg
        .iter()
        .position(|w| w == ">" || w == ">>" || w == ">|")?;
    seg.get(i + 1).cloned()
}

/// bash's control and redirection operators (and process substitution's `<(` / `>(`), longest first.
const OPERATORS: &[&str] = &[
    "<(", ">(", ";;&", "&>>", "<<<", "<<-", "&&", "||", ";;", ";&", "|&", ">>", ">|", ">&", "<&",
    "<<", "<>", "&>", ";", "&", "|", "(", ")", "!", "<", ">",
];

/// `shlex::split_lines`, then each run of punctuation the lexer kept as one token (`);`, `)&&`, `))|`) split into
/// bash's operators, as bash reads it: `x=$(date); sudo ls` is two commands. The Python guard's shlex (and the first
/// pass) read `);` as one word, so the command after it was an argument. A case arm's end (`;;`) reads as `;`.
/// Newline pass only.
fn lex_lines(text: &str) -> Result<Vec<String>, shlex::LexError> {
    let tokens = shlex::split_lines(&quote_refspec_substs(text))?;
    let mut out = Vec::with_capacity(tokens.len());
    for t in tokens {
        if t.len() < 2
            || OPERATORS.contains(&t.as_str())
            || !t.chars().all(|c| ";&|()!<>".contains(c))
        {
            out.push(t);
            continue;
        }
        let mut rest = t.as_str();
        while !rest.is_empty() {
            let op = OPERATORS
                .iter()
                .find(|op| rest.starts_with(**op))
                .copied()
                .unwrap_or(&rest[..1]);
            out.push(op.to_string());
            rest = &rest[op.len()..];
        }
    }
    // A case arm's end (`;;`, `;&`, `;;&`) ends the command before it, as `;` does.
    for t in out.iter_mut() {
        if matches!(t.as_str(), ";;" | ";&" | ";;&") {
            *t = ";".to_string();
        }
    }
    Ok(out)
}

/// `$(git rev-parse HEAD):refs/heads/x` → `"$(git rev-parse HEAD)":refs/heads/x`: an unquoted substitution right
/// before a `:` stays in its word, as bash reads it, so a refspec is one word (the lexer splits an unquoted `$(` at
/// its parentheses). Only a simple body (no quotes, parentheses, backticks or operators); `substitutions` still
/// reads the body from the raw command. Rust only.
fn quote_refspec_substs(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.contains("$(") || !text.contains("):") {
        return std::borrow::Cow::Borrowed(text);
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len() + 8);
    let (mut single, mut double) = (false, false);
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if single {
            single = c != '\'';
        } else if c == '\\' {
            out.push(c);
            if let Some(&n) = chars.get(i + 1) {
                out.push(n);
            }
            i += 2;
            continue;
        } else if c == '"' {
            double = !double;
        } else if c == '\'' && !double {
            single = true;
        } else if !double && c == '$' && chars.get(i + 1) == Some(&'(') {
            let close = chars[i + 2..]
                .iter()
                .position(|&x| x == ')')
                .map(|p| i + 2 + p);
            if let Some(close) = close.filter(|&e| {
                chars.get(e + 1) == Some(&':')
                    && !chars[i + 2..e]
                        .iter()
                        .any(|x| "\"'`$()\\;&|<>\n".contains(*x))
            }) {
                out.push('"');
                out.extend(&chars[i..=close]);
                out.push('"');
                i = close + 1;
                continue;
            }
        }
        out.push(c);
        i += 1;
    }
    std::borrow::Cow::Owned(out)
}

/// True if separator token `t` is a word of the test command being collected in `cur`: inside `[[ ... ]]`,
/// `&&`, `||`, `|`, `!`, `(` and `)` are its operators; in `[ ... ]` and `test ...`, `!`, `(` and `)` are (Rust only:
/// the Python guard split `[[ -f .env && -s .env ]]` and `[ ! -f .env ]` there and read the rest as a command).
fn test_word(cur: &[String], t: &str) -> bool {
    let Some(at) = cur
        .iter()
        .position(|w| !(contains(PREFIXES, w) || contains(KEYWORDS, w) || is_assignment(w)))
    else {
        return false;
    };
    let rest = &cur[at + 1..];
    match cur[at].as_str() {
        "[[" => !rest.iter().any(|w| w == "]]") && ["&&", "||", "|", "!", "(", ")"].contains(&t),
        "[" => !rest.iter().any(|w| w == "]") && ["!", "(", ")"].contains(&t),
        "test" => ["!", "(", ")"].contains(&t),
        _ => false,
    }
}

/// Split into simple commands: [verb, args...], skipping prefixes like `env`, `xargs`, keywords, VAR=value; each
/// with the separator that ended it (`;` for the last).
/// For each simple command of `segments_with_seps`, the index of the one a piped group it sits in sends its output
/// to (`{ op read …; } | hdiutil …`).
pub(super) fn segment_groups(tokens: &[String]) -> Vec<Option<usize>> {
    split_simple(tokens, true)
        .into_iter()
        .map(|s| s.group_to)
        .collect()
}

fn segments_with_seps(tokens: Vec<String>) -> Vec<(Vec<String>, String)> {
    split_simple(&tokens, true)
        .into_iter()
        .map(|s| (s.words, s.sep))
        .collect()
}

/// A simple command from `split_simple`: its words, the separator that ended it, and the value of a `HOME=` it was
/// run with (`HOME=/tmp/h bash -c ...`, `env HOME=/tmp/h bash x.sh`), as written.
struct Simple {
    words: Vec<String>,
    sep: String,
    home: Option<String>,
    /// The folder a `cd DIR &&` right before it moved to, when that `cd` surely ran first (`gated_cd`).
    cd_dir: Option<String>,
    /// Inside a `{ …; }` or `( … )` group piped onward: the index of the simple command the group's output goes to.
    group_to: Option<usize>,
}

/// Split at separators and newlines (`;` ends the last), dropping leading keywords and assignments, and wrappers
/// too when `drop_wrappers` (`segments_with_seps`; `raw_segments` keeps them).
fn split_simple(tokens: &[String], drop_wrappers: bool) -> Vec<Simple> {
    let mut out = Vec::new();
    let mut cur: Vec<String> = Vec::new();
    let mut last_sep: Option<String> = None;
    let mut gated: Option<String> = None;
    // Where each open `{` or `(` group's simple commands start, and the groups that just closed.
    let mut open: Vec<usize> = Vec::new();
    let mut closed: Vec<usize> = Vec::new();
    // Each open `(` separator: `None` for a group, or for a `<(…)`/`>(…)` whose inner command a separator split,
    // the outer command's words up to that `<(` (`comm <(sort a | uniq) f`: `comm <(`).
    let mut parens: Vec<Option<Vec<String>>> = Vec::new();
    // The outer command's words put back after such a `)`; dropped unless more words follow.
    let mut resumed: Option<usize> = None;
    for t in tokens.iter().chain(std::iter::once(&";".to_string())) {
        let is_sep = (contains(SEPARATORS, t) || t == "\n") && !test_word(&cur, t);
        // `comm -23 <(sort b) f`: the `)` closes the substitution and `f` is still an argument of `comm`.
        if is_sep && t == ")" && open_proc_sub(&cur).is_some() {
            cur.push(t.clone());
            resumed = None;
            continue;
        }
        if is_sep && resumed == Some(cur.len()) {
            cur.clear();
        }
        resumed = None;
        if is_sep && t != ")" {
            if let Some(at) = open_proc_sub(&cur) {
                parens.push(Some(cur[..=at].to_vec()));
            }
        }
        if is_sep {
            for w in cur.iter().take_while(|w| contains(KEYWORDS, w)) {
                match w.as_str() {
                    "{" => open.push(out.len()),
                    "}" => closed.extend(open.pop()),
                    _ => {}
                }
            }
            let home = home_prefix(&cur);
            let cd_dir = gated.take();
            gated = gated_cd(&cur, last_sep.as_deref(), t);
            last_sep = Some(t.clone());
            let skip = cur
                .iter()
                .take_while(|w| {
                    (drop_wrappers && contains(PREFIXES, w))
                        || contains(KEYWORDS, w)
                        || is_assignment(w)
                })
                .count();
            cur.drain(..skip);
            // `{ …; } | cmd`, `( … ) | cmd`: the group's commands write into the pipe.
            if cur.is_empty() && matches!(t.as_str(), "|" | "|&") {
                let to = out.len();
                for &s in &closed {
                    for o in out[s..]
                        .iter_mut()
                        .filter(|o: &&mut Simple| o.group_to.is_none())
                    {
                        o.group_to = Some(to);
                    }
                }
            }
            if !(cur.is_empty() && t == ")") {
                closed.clear();
            }
            if !cur.is_empty() {
                out.push(Simple {
                    words: std::mem::take(&mut cur),
                    sep: t.clone(),
                    home,
                    cd_dir,
                    group_to: None,
                });
            }
            cur.clear();
            match t.as_str() {
                "(" => {
                    open.push(out.len());
                    parens.push(None);
                }
                ")" => match parens.pop() {
                    Some(Some(mut outer)) => {
                        outer.push(t.clone());
                        resumed = Some(outer.len());
                        cur = outer;
                    }
                    _ => closed.extend(open.pop()),
                },
                _ => {}
            }
        } else {
            cur.push(t.clone());
        }
    }
    out
}

/// Index of the last `<(` or `>(` in `words` that no `)` after it closes yet.
fn open_proc_sub(words: &[String]) -> Option<usize> {
    let mut opens: Vec<usize> = Vec::new();
    for (i, w) in words.iter().enumerate() {
        match w.as_str() {
            "<(" | ">(" => opens.push(i),
            ")" => {
                opens.pop();
            }
            _ => {}
        }
    }
    opens.pop()
}

/// The folder `words` moves to when it is exactly `cd DIR` (or `cd -- DIR`, after keywords such as `then`) ended by
/// `&&`, and the command before it ended with `;`, `&`, `&&`, `(`, a newline or nothing: then the next command runs
/// only after that `cd` worked, so it runs in DIR. `||`, `|` and `!` before it, wrappers (`nice cd` runs
/// /usr/bin/cd, which changes nothing), options and a second word leave it out. DIR must be an absolute path with no
/// `..` (cd follows `..` by name, realpath through symlinks), variable, substitution, glob or `~`. Rust only.
fn gated_cd(words: &[String], before: Option<&str>, sep: &str) -> Option<String> {
    if sep != "&&" || before.is_some_and(|b| !matches!(b, ";" | "&" | "&&" | "(" | "\n")) {
        return None;
    }
    let w: Vec<&str> = words
        .iter()
        .map(String::as_str)
        .skip_while(|w| contains(KEYWORDS, w))
        .collect();
    let dir = match w.as_slice() {
        ["cd", d] | ["cd", "--", d] => *d,
        _ => return None,
    };
    let plain = dir.starts_with('/')
        && !dir.contains(['$', '`', '*', '?', '[', '{', '~', '\n'])
        && !dir.split('/').any(|c| c == "..");
    plain.then(|| dir.to_string())
}

/// Whether a simple command can share a command line with a gating `cd` (`gated_cd`): it only moves around, lists,
/// prints, makes folders or deletes. Anything that can move, link, copy, unpack or run other code
/// (`mv ~/src/r /tmp/r`, `ln -s ~ /tmp/r`, `tar -x`, `python3`) could put a folder from outside temp under DIR first,
/// so with one present the hook's cwd counts too. Rust only.
fn gated_cd_companion(words: &[String]) -> bool {
    const PLAIN: &[&str] = &[
        "cd", "rm", "rmdir", "trash", "unlink", "ls", "pwd", "echo", "printf", "true", ":", "test",
        "[", "mkdir", "touch", "sleep",
    ];
    let Some(verb) = words.first() else {
        return true;
    };
    let verb = pyfs::basename(verb);
    contains(PLAIN, verb)
        || (verb == "find"
            && !words
                .iter()
                .any(|w| w.starts_with("-exec") || w.starts_with("-ok")))
}

/// The value of the last `HOME=` among a simple command's leading keywords, assignments and wrappers (`env`, `nice`,
/// ...: `env HOME=x cmd`), as written.
fn home_prefix(words: &[String]) -> Option<String> {
    words
        .iter()
        .take_while(|w| contains(PREFIXES, w) || contains(KEYWORDS, w) || is_assignment(w))
        .filter_map(|w| w.strip_prefix("HOME="))
        .last()
        .map(str::to_string)
}

/// Whether `text` names the home: `$HOME`/`${HOME}`, and `~` at the start of a word.
fn names_home(text: &str) -> (bool, bool) {
    static VAR: LazyLock<Regex> = LazyLock::new(|| re(r"\$HOME\b|\$\{HOME\}"));
    static TILDE: LazyLock<Regex> = LazyLock::new(|| re(r#"(?:^|[\s=:;&|('"])~(?:/|$|\s)"#));
    (VAR.is_match(text), TILDE.is_match(text))
}

/// Whether string `s`, which `command` runs (`bash -c S`, `eval S`), may take the `HOME=` its simple command set.
/// Where `command`'s own shell expands `$HOME` or `~` in it, before the prefix applies (`HOME=/tmp/h bash -c "rm -rf
/// $HOME/x"`, `HOME=/tmp/h eval rm -rf ~/x`), they mean the real home. So `$HOME` must sit in single quotes and `~` in
/// quotes: `s` found inside such a span of `command`. Without either, it may.
fn home_applies(command: &str, s: &str) -> bool {
    let (var, tilde) = names_home(s);
    if !var && !tilde {
        return true;
    }
    let chars: Vec<char> = command.chars().collect();
    let (mut single, mut double) = (Vec::new(), Vec::new());
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '\\' => i += 1,
            q @ ('\'' | '"') => {
                let start = i + 1;
                let mut j = start;
                while j < chars.len() && chars[j] != q {
                    if q == '"' && chars[j] == '\\' {
                        j += 1;
                    }
                    j += 1;
                }
                let span: String = chars[start..j.min(chars.len())].iter().collect();
                if q == '\'' {
                    single.push(span);
                } else {
                    double.push(span);
                }
                i = j;
            }
            _ => {}
        }
        i += 1;
    }
    let inside = |spans: &[String]| spans.iter().any(|sp| sp.contains(s));
    if var {
        inside(&single)
    } else {
        inside(&single) || inside(&double)
    }
}

/// How a nested check gets its home (Rust only).
enum RunHome {
    /// Run with `HOME` set to this (resolved): `~` and `$HOME` in it mean it.
    Set(String),
    /// A wrapper's command line, rebuilt from its words (`timeout 9 bash -c ...`), which lost their quoting: its own
    /// words keep the home around them (that shell expanded them). What it runs takes `home` (or a `HOME=` among its
    /// words), judged against `command`, the text as first written.
    Rebuilt {
        home: Option<String>,
        command: String,
    },
}

thread_local! {
    /// Handed from a check to the one it starts on a rebuilt wrapper line: (inherited home, text as first written).
    static REBUILT: std::cell::RefCell<Option<(Option<String>, String)>> =
        const { std::cell::RefCell::new(None) };
}

/// The home a command run with `HOME=raw` sees, for `~` and `$HOME` in what it runs (Rust only): `raw` with a
/// leading `~`/`$HOME` or a variable the command sets resolved. A value built by a substitution (`$(mktemp -d)`)
/// can't be known here, so None: the real home stays, and a delete there stays blocked. A value naming a variable the
/// command doesn't set stays as written, read like any unknown variable (`rm -rf "$x/y"` isn't blocked either).
fn resolve_home(raw: &str) -> Option<String> {
    if raw.contains("$(") || raw.contains('`') || raw.contains("__substitution__") {
        return None;
    }
    let mut v = home_path(raw);
    if let Some(rest) = v.strip_prefix('$') {
        let (name, after) = match rest.strip_prefix('{') {
            Some(r) => match r.split_once('}') {
                Some((n, a)) => (n.to_string(), a.to_string()),
                None => (String::new(), String::new()),
            },
            None => {
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .unwrap_or(rest.len());
                (rest[..end].to_string(), rest[end..].to_string())
            }
        };
        if let Some(val) = (!name.is_empty()).then(|| context::var(&name)).flatten() {
            v = home_path(&val) + &after;
        }
    }
    // `HOME=/` stays `/` (`rm -rf ~` is then `rm -rf /`); an empty HOME stays empty, as bash expands `~` then.
    let trimmed = v.trim_end_matches('/');
    Some(if trimmed.is_empty() && !v.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    })
}

/// Where a shell, `source` or `.` sits in a simple command: the verb, or after a wrapper and its options.
fn stdin_shell_at(seg: &[String]) -> Option<usize> {
    let verb = pyfs::basename(&seg[0]);
    if contains(STDIN_SHELLS, verb) {
        Some(0)
    } else if contains(RUN_WRAPPERS, verb) || verb.starts_with('-') {
        seg.iter()
            .position(|a| contains(STDIN_SHELLS, pyfs::basename(a)))
    } else {
        None
    }
}

/// True if the simple command runs its standard input as a script: `bash`, `sh -s`, `bash -x /dev/stdin`,
/// `source /dev/stdin`, `. /dev/fd/0`. Not with `-c` (stdin is then data) or a script file.
/// True if a simple command runs its stdin as commands: a shell with no script (or `-s`, `/dev/stdin`), `source` or
/// `.` of `/dev/stdin`, also behind wrappers (`timeout 9 bash`, `ssh HOST`, `docker exec -i C sh`). Redirections
/// (`< file`, `> out`, `<<<`, `<<EOF`) are left out first.
fn runs_stdin(seg: &[String]) -> bool {
    let seg = strip_redirs(seg);
    !seg.is_empty() && (shell_runs_stdin(&seg) || wrappers::runs_stdin_through(&seg))
}

/// Redirection operators (`<`, `>`, `>>`, `<<<`, `<<`, `>&`, `&>`) and the word each takes.
fn strip_redirs(seg: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip = false;
    for w in seg {
        if skip {
            skip = false;
            continue;
        }
        if !w.is_empty() && w.chars().all(|c| "<>&".contains(c)) {
            skip = true;
            continue;
        }
        out.push(w.clone());
    }
    out
}

/// `seg` with the folders git's `-C`, `--git-dir` and `--work-tree` name filled in from the command's own values
/// where they use a variable (`W=.claude/worktrees/x; git -C $W reset --hard`); unknown ones stay as written.
fn git_dirs_resolved(seg: &[String], vals: &mut shellvals::Values) -> Vec<String> {
    if seg.first().map(|v| pyfs::basename(v)) != Some("git") {
        return seg.to_vec();
    }
    let mut out = seg.to_vec();
    for i in 1..out.len() {
        let prev = out[i - 1].as_str();
        let a = out[i].clone();
        if matches!(prev, "-C" | "--git-dir" | "--work-tree") && a.contains('$') {
            if let Some(p) = vals.path(&a) {
                out[i] = p;
            }
        } else if let Some((opt, v)) = a.split_once('=') {
            if matches!(opt, "--git-dir" | "--work-tree") && v.contains('$') {
                if let Some(p) = vals.path(v) {
                    out[i] = format!("{opt}={p}");
                }
            }
        }
    }
    out
}

/// Simple commands as written: split at separators and newlines, leading keywords and assignments dropped, but
/// wrappers (`env`, `nice`, `xargs`) kept with their options, unlike `segments_with_seps`.
fn raw_segments(tokens: &[String]) -> Vec<Vec<String>> {
    split_simple(tokens, false)
        .into_iter()
        .map(|s| s.words)
        .collect()
}

fn shell_runs_stdin(seg: &[String]) -> bool {
    let Some(at) = stdin_shell_at(seg) else {
        return false;
    };
    let rest = &seg[at + 1..];
    let stdin_file = |a: &String| a == "/dev/stdin" || a == "/dev/fd/0";
    if !contains(C_SHELLS, pyfs::basename(&seg[at])) {
        return after_dashes(rest).first().is_some_and(stdin_file); // source, .
    }
    if shell_options::read(&seg[at], rest).runs_input() {
        return true;
    }
    let short = |a: &&String| !a.starts_with("--") && a.starts_with('-');
    if rest
        .iter()
        .filter(short)
        .any(|a| dash_letters_contain(a, &['c']))
    {
        return false;
    }
    if rest
        .iter()
        .filter(short)
        .any(|a| dash_letters_contain(a, &['s']))
    {
        return true;
    }
    match rest.iter().find(|a| !a.starts_with('-')) {
        None => true,
        Some(a) => stdin_file(a),
    }
}

/// The script echo or printf writes, line by line: its arguments joined with spaces (echo's -n/-e/-E dropped, a
/// printf format with `%` dropped when arguments follow it), with `\n` read as a newline for printf and echo -e.
/// Lines, because the guard reads a newline as a space, and a script's lines are separate commands.
fn printed_lines(seg: &[String]) -> Option<Vec<String>> {
    let verb = pyfs::basename(&seg[0]);
    let args = &seg[1..];
    let (text, escapes) = match verb {
        "echo" => {
            let flags = args
                .iter()
                .take_while(|a| {
                    a.len() > 1 && a.starts_with('-') && a[1..].chars().all(|c| "neE".contains(c))
                })
                .count();
            let escapes = args[..flags].iter().any(|a| a.contains('e'));
            (args[flags..].join(" "), escapes)
        }
        "printf" => {
            let args = match args.first() {
                Some(a) if a == "--" => &args[1..],
                _ => args,
            };
            let args = match args.first() {
                Some(f) if f.contains('%') && args.len() > 1 => &args[1..],
                _ => args,
            };
            (args.join(" "), true)
        }
        _ => return None,
    };
    let text = if escapes {
        text.replace("\\n", "\n")
    } else {
        text
    };
    Some(
        text.split('\n')
            .filter(|l| !l.trim().is_empty())
            .map(str::to_string)
            .collect(),
    )
}

/// Scripts piped into something that runs stdin: `echo 'sudo ls' | bash`, `printf ... | source /dev/stdin`.
fn piped_scripts(segs: &[(Vec<String>, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for (i, (seg, sep)) in segs.iter().enumerate() {
        if !is_pipe(sep) {
            continue;
        }
        let Some(lines) = printed_lines(seg) else {
            continue;
        };
        // Through filters (`echo ls | sed 's/^/sudo /' | bash`) to a shell that runs its stdin; sed `e` and awk
        // `system` on the way run commands themselves.
        let mut chain: Vec<Vec<String>> = Vec::new();
        for (next, next_sep) in &segs[i + 1..] {
            // A stage that prints its own lines ignores its input, and its own walk starts there.
            if printed_lines(next).is_some() || past_deadline() {
                break;
            }
            out.extend(filters::executed(next, Some(&lines.join("\n"))));
            if runs_stdin(next) {
                for text in filters::outputs(&chain, &lines.join("\n")) {
                    out.extend(
                        text.split('\n')
                            .filter(|l| !l.trim().is_empty())
                            .map(str::to_string),
                    );
                }
                break;
            }
            if !is_pipe(next_sep) {
                break;
            }
            chain.push(next.clone());
        }
    }
    out.dedup();
    out
}

/// Arguments of a simple command that aren't files it reads: write redirect targets, a jq/yq filter, search
/// patterns (`rg 'process\.env' src`; Rust only), and what follows a case arm's end (Rust only).
/// The index and name of git's subcommand: the first word after its global options (`git -C dir commit`).
fn git_subcommand(args: &[String]) -> Option<(usize, &str)> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if matches!(
            a,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
        ) {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            return Some((i, a));
        }
    }
    None
}

/// Words that are text, never a file: a jq or yq `--arg`/`--argjson` name and value, and a `git commit` or
/// `git tag` message (`-m MSG`, `-am MSG`, `-mMSG`, `--message MSG`, `--message=MSG`).
fn text_arg_indices(verb: &str, args: &[String]) -> Vec<usize> {
    let mut out = Vec::new();
    if contains(JQ_VERBS, verb) {
        for (i, a) in args.iter().enumerate() {
            if a == "--arg" || a == "--argjson" {
                out.extend([i + 1, i + 2]);
            }
        }
    } else if verb == "git" {
        if let Some((s, "commit" | "tag")) = git_subcommand(args) {
            for (i, a) in args.iter().enumerate().skip(s + 1) {
                if a == "--message" {
                    out.push(i + 1);
                } else if a.starts_with("--message=") {
                    out.push(i);
                } else if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.starts_with('-')) {
                    match cluster.find('m') {
                        Some(p) if p + 1 == cluster.len() => out.push(i + 1),
                        Some(_) => out.push(i),
                        None => {}
                    }
                }
            }
        }
    }
    out
}

fn not_read_indices(verb: &str, args: &[String]) -> HashSet<usize> {
    let mut written: HashSet<usize> = args
        .iter()
        .enumerate()
        .filter(|(_, a)| contains(WRITE_REDIRECTS, a))
        .map(|(i, _)| i + 1)
        .collect();
    if let Some(f) = jq_filter_index(verb, args) {
        written.insert(f);
    }
    written.extend(search_pattern_indices(verb, args));
    written.extend(text_arg_indices(verb, args));
    // `ssm SERVER -- COMMAND`: the command runs on the server and is checked there.
    if verb == "ssm" {
        if let Some(dash) = args.iter().position(|a| a == "--") {
            written.extend(dash + 1..args.len());
        }
    }
    // The first pass reads a case arm's end (`;;`) as a word: what follows it, up to the `)`, is the next arm's
    // pattern.
    if let Some(end) = args
        .iter()
        .position(|a| matches!(a.as_str(), ";;" | ";&" | ";;&"))
    {
        written.extend(end..args.len());
    }
    written
}

fn is_secret_env(token: &str) -> bool {
    let path = if token.starts_with("--") && token.contains('=') {
        token.split_once('=').unwrap().1
    } else {
        token
    };
    if path.contains(['*', '?', '[']) {
        return false; // globs are judged by what they expand to (glob_hits_secret)
    }
    ENV_FILE.is_match(path) && !ENV_TEMPLATE.is_match(path)
}

/// Split on commas that are not inside nested braces.
fn split_top(text: &[char]) -> Vec<Vec<char>> {
    let mut parts = Vec::new();
    let mut depth: i64 = 0;
    let mut cur = Vec::new();
    for &c in text {
        if c == ',' && depth == 0 {
            parts.push(std::mem::take(&mut cur));
            continue;
        }
        depth += (c == '{') as i64 - (c == '}') as i64;
        cur.push(c);
    }
    parts.push(cur);
    parts
}

/// Shell brace expansion for comma lists, nested included; a group without a comma stays literal.
fn expand_braces(word: &[char], limit: usize, depth: usize) -> Result<Vec<Vec<char>>, Crash> {
    if depth > MAX_DEPTH {
        return Err(Crash(
            "RecursionError: maximum recursion depth exceeded".into(),
        ));
    }
    let mut level = 0usize;
    let mut start = 0usize;
    for (i, &c) in word.iter().enumerate() {
        if c == '{' {
            if level == 0 {
                start = i;
            }
            level += 1;
        } else if c == '}' && level > 0 {
            level -= 1;
            if level == 0 {
                let parts = split_top(&word[start + 1..i]);
                if parts.len() > 1 {
                    let mut out = Vec::new();
                    for p in parts {
                        let mut w = word[..start].to_vec();
                        w.extend_from_slice(&p);
                        w.extend_from_slice(&word[i + 1..]);
                        out.extend(expand_braces(&w, limit, depth + 1)?);
                        if out.len() >= limit {
                            out.truncate(limit);
                            return Ok(out);
                        }
                    }
                    return Ok(out);
                }
            }
        }
    }
    Ok(vec![word.to_vec()])
}

fn s(chars: &[char]) -> String {
    chars.iter().collect()
}

/// True if a shell glob or brace expansion in `token` would produce a secrets env file.
fn glob_hits_secret(token: &str, cwd: &Cwd, depth: usize) -> Result<bool, Crash> {
    if depth > MAX_DEPTH {
        return Err(Crash(
            "RecursionError: maximum recursion depth exceeded".into(),
        ));
    }
    let chars: Vec<char> = token.chars().collect();
    let words = expand_braces(&chars, 256, depth + 1)?;
    if words.len() > 1 {
        for w in &words {
            let w = s(w);
            if is_secret_env(&w) || glob_hits_secret(&w, cwd, depth + 1)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if !token.contains(['*', '?', '[']) {
        return Ok(false);
    }
    let fallback = || is_secret_env(&token.replace(['[', ']'], ""));
    let is_abs = token.starts_with('/');
    let has_cwd = !matches!(cwd, Cwd::Falsy);
    if has_cwd || is_abs {
        let pattern = if is_abs {
            token.to_string()
        } else {
            match cwd {
                Cwd::Path(c) => pyfs::join(c, token),
                // os.path.join(<int>, token): TypeError, which guard-bash didn't catch.
                Cwd::NotStr(t) => {
                    return Err(Crash(format!(
                        "TypeError: expected str, bytes or os.PathLike object, not {t}"
                    )));
                }
                Cwd::Falsy => unreachable!(),
            }
        };
        return Ok(match pyfs::glob(&pattern) {
            Ok(hits) => hits.iter().take(500).any(|m| is_secret_env(m)),
            Err(_) => fallback(),
        });
    }
    let base = pyfs::basename(token);
    for p in ENV_PROBES {
        match pyfs::fnmatchcase(p, base) {
            Ok(true) if is_secret_env(p) => return Ok(true),
            Ok(_) => {}
            Err(_) => return Ok(fallback()),
        }
    }
    Ok(false)
}

fn rg_excludes_env(args: &[String]) -> bool {
    let mut globs: Vec<String> = Vec::new();
    for (i, a) in args.iter().enumerate() {
        if ["-g", "--glob", "--iglob"].contains(&a.as_str()) && i + 1 < args.len() {
            globs.push(args[i + 1].clone());
        } else if a.starts_with("--glob=") || a.starts_with("--iglob=") {
            globs.push(a.split_once('=').unwrap().1.to_string());
        } else if a.starts_with("-g") && a.chars().count() > 2 {
            globs.push(a.chars().skip(2).collect());
        }
    }
    globs.iter().any(|g| contains(ENV_EXCLUDES, g))
}

/// os.path.expanduser("~"): $HOME (trailing slashes removed), else the account's home.
fn home() -> String {
    let h = std::env::var("HOME")
        .ok()
        .or_else(|| std::env::home_dir().map(|p| p.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let h = h.trim_end_matches('/').to_string();
    if h.is_empty() { "/".into() } else { h }
}

/// True for a redirection operator token (`>`, `>>`, `>|`, `<`, `&>`, `&>>`, `>&`, `<&`): the next token is the file
/// or descriptor it redirects to. `2>` lexes as `2` then `>`.
fn is_redirect_op(t: &str) -> bool {
    matches!(
        t,
        ">" | ">>" | ">|" | "<" | "&>" | "&>>" | ">&" | "<&" | "<>"
    )
}

/// A redirect written as one word (`2>/dev/null`, `>out.log`, `2>&1`, `&>log`): not an rm operand.
fn is_redirect_word(t: &str) -> bool {
    let rest = t.trim_start_matches(|c: char| c.is_ascii_digit());
    rest.starts_with('>') || rest.starts_with('<') || rest.starts_with("&>")
}

/// Build output and caches a build recreates: a plain relative path ending in one of these may be deleted.
pub(super) const REBUILDABLE: [&str; 9] = [
    "node_modules",
    "dist",
    "build",
    "target",
    "coverage",
    ".next",
    ".turbo",
    "__pycache__",
    ".pytest_cache",
];

/// Whether deleting `arg` recursively could lose work: true unless it resolves inside $TMPDIR or /tmp or below an agent
/// worktree's root (`below_agent_root`), or is a rebuildable folder (`REBUILDABLE`) under the folder it runs in. A
/// relative path is resolved against the hook's `cwd` and every folder the command `cd`s to (which `cd` ran first
/// isn't tracked; a gating `cd DIR &&` right before the delete is passed alone as `cwd` instead, see `gated_cd`), and
/// must be safe from each; with none to resolve against it is unsafe. Unexpanded variables (`"$dir"`), substitutions
/// (`$(mktemp -d)/x`) and find's `{}` stay unchecked, as before.
fn delete_target_unsafe(arg: &str, cwd: &Cwd, cds: &[String]) -> Result<bool, Crash> {
    // `{/tmp/a,/srv/b}` is two targets, each with a folder of its own (Rust only).
    if arg.contains('{') {
        const MOST: usize = 256;
        let chars: Vec<char> = arg.chars().collect();
        let each = expand_braces(&chars, MOST, 0)?;
        if each.len() > 1 {
            let mut bad = each.len() >= MOST;
            for a in &each {
                bad = bad || delete_target_unsafe(&s(a), cwd, cds)?;
            }
            return Ok(bad);
        }
    }
    // `$PWD` is the folder the command runs in (Rust only).
    let arg = match ["$PWD", "${PWD}"].iter().find_map(|v| {
        arg.strip_prefix(v)
            .filter(|r| r.is_empty() || r.starts_with('/'))
    }) {
        Some(rest) => format!(".{rest}"),
        None => arg.to_string(),
    };
    let p = home_path(&arg);
    if p.starts_with('/') {
        return Ok(!disposable(&pyfs::realpath(&p).map_err(Crash)?));
    }
    // A tilde the home didn't expand is the shell's folder stack (`~-` is the previous folder, `~+`, `~2`) or another
    // account's home (`~bob`): not a name under the folder it runs in (Rust only).
    if p.starts_with('~') {
        return Ok(true);
    }
    if p.starts_with('$') || p.starts_with('`') || p.starts_with("__substitution__") || p == "{}" {
        return Ok(false);
    }
    let bases: Vec<&str> = cwd_str(cwd)
        .into_iter()
        .chain(cds.iter().map(String::as_str))
        .collect();
    let rel = p.trim_end_matches('/');
    let rebuildable = !rel.is_empty()
        && rel
            .split('/')
            .all(|c| !c.is_empty() && c != ".." && !c.contains(['*', '?', '[', '{']))
        && rel
            .rsplit('/')
            .next()
            .is_some_and(|last| REBUILDABLE.contains(&last));
    for base in &bases {
        let base = base.trim_end_matches('/');
        let real = pyfs::realpath(&format!("{base}/{rel}")).map_err(Crash)?;
        if disposable(&real) {
            continue;
        }
        let root = pyfs::realpath(base).map_err(Crash)?;
        // A rebuildable name must stay under the folder after symlinks (`build -> ~/Documents` is not build output).
        if rebuildable && real.starts_with(&format!("{}/", root.trim_end_matches('/'))) {
            continue;
        }
        return Ok(true);
    }
    Ok(bases.is_empty() && !rebuildable)
}

/// What a command put at a temp path from outside temp (`moved_in`).
#[derive(Clone, Copy, PartialEq)]
enum MovedKind {
    /// Content moved in: deleting it, anything under it or a folder holding it deletes the original.
    Moved,
    /// A symlink to the outside: only a delete that goes through it reaches the target.
    Link,
    /// A folder an archive the guard couldn't read was unpacked into: any entry may be such a link.
    LinksBelow,
}

/// A temp path this command fills from outside temp: the real path and what is there.
#[derive(Clone, PartialEq)]
struct MovedIn {
    path: String,
    kind: MovedKind,
}

/// The words of a simple command after its verb with redirections (`2>/dev/null`, `> log`) taken out.
fn words_without_redirs(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let fd = a.bytes().all(|b| b.is_ascii_digit())
            && args.get(i + 1).is_some_and(|n| is_redirect_op(n));
        if fd {
            i += 1;
            continue;
        }
        if is_redirect_op(a) {
            i += 2;
            continue;
        }
        if !is_redirect_word(a) {
            out.push(a.clone());
        }
        i += 1;
    }
    out
}

/// The real paths `arg` names: an absolute one (`~` and `$HOME` expanded) as it is, a relative one under each of
/// `bases`. None when the guard can't tell (a variable, a substitution, a stack tilde).
fn real_paths(arg: &str, bases: &[&str]) -> Result<Option<Vec<String>>, Crash> {
    let p = home_path(arg);
    if p.starts_with(['$', '`', '~']) || p.starts_with("__substitution__") {
        return Ok(None);
    }
    if p.starts_with('/') {
        return Ok(Some(vec![pyfs::realpath(&p).map_err(Crash)?]));
    }
    let mut out = Vec::new();
    for b in bases {
        out.push(pyfs::realpath(&format!("{}/{p}", b.trim_end_matches('/'))).map_err(Crash)?);
    }
    Ok(Some(out))
}

/// What this command moves, links or unpacks into a temp folder or an agent worktree from outside it, so a delete
/// there reaches the original: `mv ~/src/r /tmp/r` (or `rsync --remove-source-files`) puts the work itself in temp,
/// `ln -s ~/src/r /tmp/r` makes a way into it, and unpacking an archive (`tar -x`, `unzip`, `ditto -x`, `7z x`,
/// `cpio -i`, `pax -r`) can make such links (`archive_links`). The destination counts, or the moved name under it when
/// it is a temp folder itself (`mv ~/r /tmp/`). A source the guard can't read (`"$f"`, find's `{}`, xargs input)
/// counts as outside; rebuildable folders (`mv node_modules /tmp/nm`) and sources already in temp or below an agent
/// worktree's root don't. Every simple command counts, also after the delete (a loop runs it again), in strings it
/// runs (`bash -c 'mv ...'`) and in what wrappers run (`find -exec mv`, `xargs mv`). Rust only.
fn moved_in(
    segs: &[(Vec<String>, String)],
    raw: &[Vec<String>],
    cwd: &Cwd,
    cds: &[String],
    depth: usize,
) -> Result<Vec<MovedIn>, Crash> {
    let bases: Vec<&str> = cwd_str(cwd)
        .into_iter()
        .chain(cds.iter().map(String::as_str))
        .collect();
    let mut out = Vec::new();
    if depth < 3 {
        let inner: Vec<String> = segs
            .iter()
            .flat_map(|(seg, _)| nested_commands(seg))
            .chain(raw.iter().flat_map(|rs| {
                let mut seg = rs.clone();
                while let Some(inner) = wrappers::argv_wrapper_inner(&seg) {
                    seg = inner;
                }
                if seg.first().is_some_and(|v| pyfs::basename(v) == "find") {
                    // `{}` is under a start: in temp only when every start is and find doesn't follow links.
                    let each = find_temp_start(&seg, &bases).unwrap_or_else(|| "$unknown".into());
                    return wrappers::find_exec_words(&seg)
                        .into_iter()
                        .map(|w| {
                            let w: Vec<String> = w.iter().map(|x| x.replace("{}", &each)).collect();
                            wrappers::shell_join(&w)
                        })
                        .collect::<Vec<String>>();
                }
                wrappers::wrapped_commands(rs)
            }))
            .collect();
        for text in inner {
            if let Ok(tokens) = lex_lines(&text) {
                let raw_inner = raw_segments(&tokens);
                out.extend(moved_in(
                    &segments_with_seps(tokens),
                    &raw_inner,
                    cwd,
                    cds,
                    depth + 1,
                )?);
            }
        }
    }
    let in_temp = |d: &String| TEMP_ITEM.is_match(d) || is_temp_root(d) || in_agent_worktree(d);
    for (k, (seg, _)) in segs.iter().enumerate() {
        let verb = pyfs::basename(&seg[0]);
        let words = words_without_redirs(&seg[1..]);
        if let Some(found) = mount_point(verb, &words) {
            for d in real_paths(&found, &bases)?
                .unwrap_or_default()
                .into_iter()
                .filter(|d| in_temp(d))
            {
                out.push(MovedIn {
                    path: d,
                    kind: MovedKind::Moved,
                });
            }
            continue;
        }
        if let Some((links, dest)) = git_checkout_links(verb, &words, &bases) {
            let Some(dirs) = real_paths(&dest, &bases)? else {
                continue;
            };
            for d in dirs.iter().filter(|d| in_temp(d)) {
                match &links {
                    Some(paths) => out.extend(paths.iter().map(|rel| MovedIn {
                        path: format!("{}/{rel}", d.trim_end_matches('/')),
                        kind: MovedKind::Link,
                    })),
                    None => out.push(MovedIn {
                        path: d.clone(),
                        kind: MovedKind::LinksBelow,
                    }),
                }
            }
            continue;
        }
        if let Some(names) = package_links(verb, &words) {
            for base in &bases {
                let Some(dirs) = real_paths(base, &[])? else {
                    continue;
                };
                for d in dirs.iter().filter(|d| in_temp(d)) {
                    let nm = format!("{}/node_modules", d.trim_end_matches('/'));
                    match &names {
                        Some(list) => out.extend(list.iter().map(|n| MovedIn {
                            path: format!("{nm}/{n}"),
                            kind: MovedKind::Link,
                        })),
                        None => out.push(MovedIn {
                            path: nm.clone(),
                            kind: MovedKind::LinksBelow,
                        }),
                    }
                }
            }
            continue;
        }
        if let Some((archive, dest)) = extraction(verb, &words) {
            let Some(dirs) = real_paths(&dest, &bases)? else {
                continue;
            };
            // An archive another command on the line writes is read as unknown: what's on disk now isn't it.
            let links = archive.as_deref().and_then(|a| {
                let found = real_paths(a, &bases).ok()??;
                if found.iter().any(|f| touched_by_others(f, segs, k, &bases)) {
                    return None;
                }
                found.iter().find_map(|f| archive_links(f, &words))
            });
            for d in dirs.iter().filter(|d| in_temp(d)) {
                let Some(links) = &links else {
                    out.push(MovedIn {
                        path: d.clone(),
                        kind: MovedKind::LinksBelow,
                    });
                    continue;
                };
                for (name, target) in links {
                    let at = format!("{}/{}", d.trim_end_matches('/'), name.trim_end_matches('/'));
                    let outside = match real_paths(target, &[pyfs::dirname(&at).as_str()])? {
                        Some(r) => r.iter().any(|r| !disposable(r)),
                        None => true,
                    };
                    if outside {
                        out.push(MovedIn {
                            path: at,
                            kind: MovedKind::Link,
                        });
                    }
                }
            }
            continue;
        }
        // A copy that keeps symlinks: the links in the source tree land in temp, still pointing where they did.
        if !seg.iter().any(|w| w == "--remove-source-files") {
            if let Some((srcs, dst)) = link_copy(verb, &words) {
                let Some(dirs) = real_paths(&dst, &bases)? else {
                    continue;
                };
                for d in dirs.iter().filter(|d| in_temp(d)) {
                    let d = d.trim_end_matches('/');
                    for (src, suffixes) in &srcs {
                        // A source another command on the line writes into or links: unknown, as for archives.
                        let found = match real_paths(src, &bases)? {
                            Some(r) if !r.iter().any(|r| touched_by_others(r, segs, k, &bases)) => {
                                r.iter()
                                    .map(|r| tree_links(r.trim_end_matches('/')))
                                    .collect::<Option<Vec<_>>>()
                            }
                            _ => None,
                        };
                        let Some(found) = found else {
                            out.push(MovedIn {
                                path: d.to_string(),
                                kind: MovedKind::LinksBelow,
                            });
                            continue;
                        };
                        let roots: Vec<String> = suffixes
                            .iter()
                            .map(|x| {
                                if x.is_empty() {
                                    d.to_string()
                                } else {
                                    format!("{d}/{x}")
                                }
                            })
                            .collect();
                        for (rel, target) in found.iter().flatten() {
                            for root in &roots {
                                let at = if rel.is_empty() {
                                    root.clone()
                                } else {
                                    format!("{root}/{rel}")
                                };
                                if link_leads_out(&at, target)? {
                                    out.push(MovedIn {
                                        path: at,
                                        kind: MovedKind::Link,
                                    });
                                }
                            }
                        }
                    }
                }
                continue;
            }
        }
        let link = match verb {
            "mv" => false,
            "rsync" if seg.iter().any(|w| w == "--remove-source-files") => false,
            "ln" => {
                let symbolic = seg[1..].iter().take_while(|w| w.as_str() != "--").any(|w| {
                    w == "--symbolic"
                        || (w.starts_with('-') && !w.starts_with("--") && w.contains('s'))
                });
                if !symbolic {
                    continue;
                }
                true
            }
            _ => continue,
        };
        let mut operands = Vec::new();
        let mut target_dir: Option<String> = None;
        let mut ends = false;
        let mut i = 0;
        while i < words.len() {
            let w = &words[i];
            if !ends && w == "--" {
                ends = true;
            } else if !ends && (w == "-t" || w == "--target-directory") {
                target_dir = words.get(i + 1).cloned();
                i += 1;
            } else if let Some(d) = w.strip_prefix("--target-directory=").filter(|_| !ends) {
                target_dir = Some(d.to_string());
            } else if !ends && w.starts_with('-') && w.len() > 1 {
                // `-S SUFFIX` (ln) and rsync's options with values are written `--x=v`; others take none.
                if verb == "ln" && w == "-S" {
                    i += 1;
                }
            } else {
                operands.push(w.clone());
            }
            i += 1;
        }
        let (mut srcs, dst): (Vec<String>, String) = match target_dir {
            Some(d) => (operands, d),
            None if operands.len() >= 2 => {
                let d = operands.pop().unwrap_or_default();
                (operands, d)
            }
            // `ln -s /far/r`: a link named r in the folder it runs in.
            None if link && operands.len() == 1 => (operands, ".".to_string()),
            None => continue,
        };
        // `xargs mv -t /tmp/r`: the sources come from input the guard can't see.
        if srcs.is_empty() {
            srcs.push("$unknown".to_string());
        }
        let dirs = match real_paths(&dst, &bases)? {
            Some(d) => d,
            None => continue,
        };
        for d in dirs.iter().filter(|d| in_temp(d)) {
            for src in &srcs {
                let unreadable = {
                    let p = home_path(src);
                    p.starts_with(['$', '`', '~'])
                        || p.starts_with("__substitution__")
                        || p.contains("{}")
                };
                let outside = if unreadable {
                    true
                } else if link {
                    // A relative link target is read from the link's folder.
                    let from = if is_temp_root(d) || dst.ends_with('/') || dst == "." {
                        d.clone()
                    } else {
                        pyfs::dirname(d)
                    };
                    match real_paths(src, &[from.as_str()])? {
                        Some(r) => r.iter().any(|r| !disposable(r)),
                        None => true,
                    }
                } else {
                    delete_target_unsafe(src, cwd, cds)?
                };
                if !outside {
                    continue;
                }
                let name = pyfs::basename(src.trim_end_matches('/'));
                let path = if (is_temp_root(d) || dst == ".") && !unreadable {
                    format!("{}/{name}", d.trim_end_matches('/'))
                } else if is_temp_root(d) || dst == "." {
                    // An unknown name under a temp folder itself: whatever lands there.
                    out.push(MovedIn {
                        path: d.clone(),
                        kind: MovedKind::LinksBelow,
                    });
                    continue;
                } else {
                    d.clone()
                };
                out.push(MovedIn {
                    path,
                    kind: if link {
                        MovedKind::Link
                    } else {
                        MovedKind::Moved
                    },
                });
            }
        }
    }
    Ok(out)
}

/// For a `find` whose every starting folder resolves into temp, and that doesn't follow symlinks (`-L`, `-follow`),
/// one of those folders: what its `-exec` gets as `{}` is under it. None for anything else. Rust only.
fn find_temp_start(raw: &[String], bases: &[&str]) -> Option<String> {
    let mut seg = raw.to_vec();
    while let Some(inner) = wrappers::argv_wrapper_inner(&seg) {
        seg = inner;
    }
    if pyfs::basename(seg.first()?) != "find" {
        return None;
    }
    let args = &seg[1..];
    if args.iter().any(|a| a == "-L" || a == "-follow") {
        return None;
    }
    let mut i = 0;
    // Options before the starting points: -H, -P, -E, -X, -d, -s, -x, -f PATH (BSD), -D DEBUG, -O LEVEL (GNU).
    let mut starts = Vec::new();
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-H" | "-P" | "-E" | "-X" | "-d" | "-s" | "-x" => i += 1,
            "-D" | "-O" => i += 2,
            "-f" => {
                starts.extend(args.get(i + 1).cloned());
                i += 2;
            }
            _ if a.starts_with('-') || a == "(" || a == "!" => break,
            _ => {
                starts.push(a.to_string());
                i += 1;
            }
        }
    }
    if starts.is_empty() {
        starts.push(".".into());
    }
    let mut first = None;
    for s in &starts {
        let reals = real_paths(s, bases).ok()??;
        if reals.is_empty()
            || !reals
                .iter()
                .all(|r| TEMP_ITEM.is_match(r) || is_temp_root(r) || in_agent_worktree(r))
        {
            return None;
        }
        first.get_or_insert_with(|| reals[0].clone());
    }
    first
}

/// The symlinks under `root` on disk, as (path relative to `root`, target as written), without following any; `root`
/// itself counts when it is one (relative path ""). None when the walk can't finish: more than 200,000 entries, more than
/// 1.5 s, or the check's own deadline. A missing `root` has none. Rust only.
fn tree_links(root: &str) -> Option<Vec<(String, String)>> {
    const MAX_ENTRIES: usize = 200_000;
    let limit = std::time::Duration::from_millis(1500);
    let start = std::time::Instant::now();
    let Ok(meta) = std::fs::symlink_metadata(root) else {
        return Some(Vec::new());
    };
    if meta.file_type().is_symlink() {
        let t = std::fs::read_link(root).ok()?;
        return Some(vec![(String::new(), t.to_string_lossy().into_owned())]);
    }
    if !meta.is_dir() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut seen = 0usize;
    let mut stack = vec![std::path::PathBuf::from(root)];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES || start.elapsed() > limit || past_deadline() {
                return None;
            }
            let Ok(ft) = e.file_type() else { continue };
            let path = e.path();
            if ft.is_symlink() {
                let rel = path.strip_prefix(root).ok()?.to_string_lossy().into_owned();
                let t = std::fs::read_link(&path).ok()?;
                out.push((rel, t.to_string_lossy().into_owned()));
            } else if ft.is_dir() {
                stack.push(path);
            }
        }
    }
    Some(out)
}

/// Whether a symlink at real path `at` with `target` as written leads outside temp and agent worktrees (a relative
/// target is read from the link's folder).
fn link_leads_out(at: &str, target: &str) -> Result<bool, Crash> {
    Ok(match real_paths(target, &[pyfs::dirname(at).as_str()])? {
        Some(r) => r.iter().any(|r| !disposable(r)),
        None => true,
    })
}

/// Each source with the suffixes under the destination its tree lands at (`link_copy`).
type CopySources = Vec<(String, Vec<String>)>;

/// For a copy that keeps symlinks as symlinks into a temp folder, the sources and the destination: `cp -R|-r|-a`
/// without `-L` (BSD and GNU copy links as links), `rsync` with `-a` or `-l` and none of `-L`, `--copy-links`,
/// `--copy-unsafe-links`, `--safe-links`, `pax -rw` without `-L`, and `ditto` (not `-x`/`-c`, which unpack or make an
/// archive). Each source with where its tree lands under the destination, as suffixes ("" is the destination itself):
/// cp into the destination or a folder named after the source (both, as it depends on what exists), rsync by its
/// trailing slash, pax under the source's path as written, ditto a folder's contents into the destination. Rust only.
fn link_copy(verb: &str, words: &[String]) -> Option<(CopySources, String)> {
    let short = |w: &String, c: char| w.starts_with('-') && !w.starts_with("--") && w.contains(c);
    let has = |long: &str| words.iter().any(|w| w == long);
    let keeps = match verb {
        "cp" | "gcp" => {
            let rec = words
                .iter()
                .any(|w| short(w, 'R') || short(w, 'r') || short(w, 'a'))
                || has("--recursive")
                || has("--archive");
            let deref = words.iter().any(|w| short(w, 'L')) || has("--dereference");
            rec && !deref
        }
        "rsync" => {
            let links = words.iter().any(|w| short(w, 'a') || short(w, 'l'))
                || has("--archive")
                || has("--links");
            let follow = words.iter().any(|w| short(w, 'L'))
                || has("--copy-links")
                || has("--copy-unsafe-links")
                || has("--safe-links");
            links && !follow
        }
        "pax" => {
            let flags: String = words
                .iter()
                .filter(|w| w.starts_with('-') && !w.starts_with("--"))
                .map(|w| w[1..].to_string())
                .collect();
            flags.contains('r') && flags.contains('w') && !flags.contains('L')
        }
        "ditto" => !words.iter().any(|w| short(w, 'x') || short(w, 'c')),
        _ => return None,
    };
    if !keeps {
        return None;
    }
    // Options whose value is the next word.
    let valued: &[&str] = match verb {
        "rsync" => &["-e", "--rsh", "-f", "--filter"],
        "pax" => &["-s", "-f", "-o", "-p", "-x", "-b", "-B", "-T", "-U", "-G"],
        "ditto" => &["--arch", "--bom"],
        _ => &[],
    };
    let mut operands = Vec::new();
    let mut target = None;
    let mut ends = false;
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        if !ends && w == "--" {
            ends = true;
        } else if !ends && matches!(verb, "cp" | "gcp") && (w == "-t" || w == "--target-directory")
        {
            target = words.get(i + 1).cloned();
            i += 1;
        } else if let Some(t) = w.strip_prefix("--target-directory=").filter(|_| !ends) {
            target = Some(t.to_string());
        } else if !ends && w.starts_with('-') {
            if valued.contains(&w.as_str()) {
                i += 1;
            }
        } else {
            operands.push(w.clone());
        }
        i += 1;
    }
    let dst = match target {
        Some(t) => t,
        None if operands.len() >= 2 => operands.pop()?,
        None => return None,
    };
    let srcs = operands
        .into_iter()
        .map(|s| {
            let name = pyfs::basename(s.trim_end_matches('/')).to_string();
            let suffixes = match verb {
                "rsync" if s.ends_with('/') => vec![String::new()],
                "rsync" => vec![name],
                "pax" => vec![
                    s.trim_start_matches("./")
                        .trim_start_matches('/')
                        .trim_end_matches('/')
                        .to_string(),
                ],
                "ditto" => vec![String::new()],
                _ => vec![name, String::new()],
            };
            (s, suffixes)
        })
        .collect();
    Some((srcs, dst))
}

/// Whether a simple command other than `segs[k]` names `path` or something under it, except commands that only read,
/// print or delete (`ls`, `cat`, `rm`, ...): one that may write it (`tar -czf`, `ln -s`, `cp`, `> file`) makes what's
/// on disk now unreliable. Rust only.
fn touched_by_others(path: &str, segs: &[(Vec<String>, String)], k: usize, bases: &[&str]) -> bool {
    const CANT_WRITE: &[&str] = &[
        "ls",
        "cat",
        "echo",
        "printf",
        "test",
        "[",
        "stat",
        "du",
        "wc",
        "head",
        "tail",
        "grep",
        "rg",
        "file",
        "less",
        "true",
        "sleep",
        "cd",
        "pwd",
        "rm",
        "rmdir",
        "trash",
        "unlink",
        "shasum",
        "sha256sum",
        "md5",
        "md5sum",
    ];
    let path = path.trim_end_matches('/');
    segs.iter().enumerate().any(|(j, (s, _))| {
        j != k
            && !CANT_WRITE.contains(&pyfs::basename(&s[0]))
            && s[1..].iter().any(|w| {
                real_paths(w, bases).ok().flatten().is_some_and(|rs| {
                    rs.iter().any(|r| {
                        r.trim_end_matches('/') == path || r.starts_with(&format!("{path}/"))
                    })
                })
            })
    })
}

/// The mount point a command mounts something on, which then holds content from outside temp: `bindfs`, `sshfs`,
/// `rclone mount|nfsmount`, `archivemount`, `squashfuse`, `fuse-zip`, `mount`, `mount_smbfs|nfs|afp|webdav`
/// (the last word), and `hdiutil attach -mountpoint DIR`. Rust only.
fn mount_point(verb: &str, words: &[String]) -> Option<String> {
    let operands = |valued: &[&str]| -> Vec<String> {
        let mut out = Vec::new();
        let mut i = 0;
        while i < words.len() {
            let w = &words[i];
            if valued.contains(&w.as_str()) {
                i += 2;
                continue;
            }
            if !w.starts_with('-') {
                out.push(w.clone());
            }
            i += 1;
        }
        out
    };
    match verb {
        "bindfs" | "sshfs" | "archivemount" | "squashfuse" | "fuse-zip" | "mount_smbfs"
        | "mount_nfs" | "mount_afp" | "mount_webdav" | "mount_9p" => {
            operands(&["-o", "-p", "-u", "-g", "-M", "-F"]).pop()
        }
        "mount" => {
            let ops = operands(&["-o", "-t", "-F"]);
            (ops.len() >= 2).then(|| ops.last().cloned()).flatten()
        }
        "rclone" => {
            let ops = operands(&["--config", "--vfs-cache-mode", "--cache-dir", "--log-file"]);
            matches!(ops.first().map(String::as_str), Some("mount" | "nfsmount"))
                .then(|| ops.get(2).cloned())
                .flatten()
        }
        "hdiutil" => {
            (words.first().map(String::as_str) == Some("attach")).then_some(())?;
            words
                .iter()
                .position(|w| w == "-mountpoint")
                .and_then(|i| words.get(i + 1).cloned())
        }
        _ => None,
    }
}

/// For `git clone [opts] REPO [DIR]` and `git worktree add [opts] PATH [COMMIT]`: the symlinks the checkout makes, as
/// paths under it (every one counts: the guard doesn't read where they point), and the checkout folder. The links of
/// a local repository come from `git ls-tree -r` of the branch or commit (read-only, under the guard's git budget);
/// None (unknown) for a remote, unreadable or `--recurse-submodules` checkout, or one with more than 500 links.
/// Rust only.
fn git_checkout_links(
    verb: &str,
    words: &[String],
    bases: &[&str],
) -> Option<(Option<Vec<String>>, String)> {
    if verb != "git" {
        return None;
    }
    // Global options before the subcommand: -C DIR, -c NAME=VALUE, --git-dir=..., --work-tree=...
    let mut i = 0;
    let mut repo_dir: Option<String> = None;
    while i < words.len() && words[i].starts_with('-') {
        match words[i].as_str() {
            "-C" => {
                repo_dir = words.get(i + 1).cloned();
                i += 2;
            }
            "-c" | "--git-dir" | "--work-tree" | "--namespace" => i += 2,
            _ => i += 1,
        }
    }
    let sub = words.get(i)?.as_str();
    let rest = &words[i + 1..];
    let positional = |valued: &[&str]| -> (Vec<String>, Vec<(String, String)>, Vec<String>) {
        let (mut pos, mut vals, mut flags) = (Vec::new(), Vec::new(), Vec::new());
        let mut j = 0;
        while j < rest.len() {
            let w = &rest[j];
            if let Some((k, v)) = w.split_once('=').filter(|_| w.starts_with("--")) {
                vals.push((k.to_string(), v.to_string()));
            } else if valued.contains(&w.as_str()) {
                vals.push((w.clone(), rest.get(j + 1).cloned().unwrap_or_default()));
                j += 1;
            } else if w.starts_with('-') {
                flags.push(w.clone());
            } else {
                pos.push(w.clone());
            }
            j += 1;
        }
        (pos, vals, flags)
    };
    let (repo, dest, reference) = match sub {
        "clone" => {
            let (pos, vals, flags) = positional(&[
                "-b",
                "--branch",
                "-o",
                "--origin",
                "-u",
                "--upload-pack",
                "--depth",
                "--reference",
                "--reference-if-able",
                "--separate-git-dir",
                "-c",
                "--config",
                "--template",
                "-j",
                "--jobs",
                "--filter",
                "--shallow-since",
                "--shallow-exclude",
                "--bundle-uri",
                "--server-option",
            ]);
            let src = pos.first()?.clone();
            let dest = pos.get(1).cloned().unwrap_or_else(|| {
                pyfs::basename(src.trim_end_matches('/').trim_end_matches(".git")).to_string()
            });
            if flags
                .iter()
                .any(|f| f == "--recurse-submodules" || f == "--recursive")
                || vals.iter().any(|(k, _)| k == "--recurse-submodules")
            {
                return Some((None, dest));
            }
            let branch = vals
                .iter()
                .find(|(k, _)| k == "-b" || k == "--branch")
                .map(|(_, v)| v.clone())
                .unwrap_or_else(|| "HEAD".into());
            let local = src.strip_prefix("file://").map(str::to_string).or_else(|| {
                let scp = src.split_once(':').is_some_and(|(h, _)| !h.contains('/'));
                (!src.contains("://") && !scp).then(|| src.clone())
            });
            (local, dest, branch)
        }
        "worktree" => {
            if rest.first().map(String::as_str) != Some("add") {
                return None;
            }
            let rest2 = &rest[1..];
            let mut pos = Vec::new();
            let mut j = 0;
            while j < rest2.len() {
                let w = &rest2[j];
                if matches!(w.as_str(), "-b" | "-B" | "--reason") {
                    j += 2;
                    continue;
                }
                if !w.starts_with('-') {
                    pos.push(w.clone());
                }
                j += 1;
            }
            let dest = pos.first()?.clone();
            let commit = pos.get(1).cloned().unwrap_or_else(|| "HEAD".into());
            (
                Some(repo_dir.clone().unwrap_or_else(|| ".".into())),
                dest,
                commit,
            )
        }
        _ => return None,
    };
    let links = repo.and_then(|r| {
        let dir = real_paths(&r, bases).ok()??.into_iter().next()?;
        let tree = git_rules::git_read(&dir, &["ls-tree", "-r", "--full-tree", &reference])?;
        let mut out = Vec::new();
        for line in tree.lines() {
            let (meta, path) = line.split_once('\t')?;
            if meta.starts_with("160000") {
                // A submodule: what it checks out isn't read.
                return None;
            }
            if meta.starts_with("120000") {
                out.push(path.to_string());
            }
        }
        (out.len() <= 500).then_some(out)
    });
    Some((links, dest))
}

/// The packages a link command puts into the project's `node_modules` as symlinks to elsewhere: `npm|pnpm|yarn|bun
/// link|ln NAME...`; Some(None) when one is a path (`pnpm link ../lib`), whose package name isn't read. None for no
/// names (`npm link` in a package links it globally, not into this project) and other commands. Rust only.
fn package_links(verb: &str, words: &[String]) -> Option<Option<Vec<String>>> {
    if !matches!(verb, "npm" | "pnpm" | "yarn" | "bun") {
        return None;
    }
    let pos: Vec<&String> = words.iter().filter(|w| !w.starts_with('-')).collect();
    if !matches!(pos.first().map(|s| s.as_str()), Some("link" | "ln")) || pos.len() < 2 {
        return None;
    }
    let names: Vec<String> = pos[1..].iter().map(|s| s.to_string()).collect();
    if names
        .iter()
        .any(|n| n.starts_with(['.', '/', '~']) || n.starts_with("file:") || n.starts_with("link:"))
    {
        return Some(None);
    }
    Some(Some(names))
}

/// The archive (None when it comes from stdin or the guard can't tell) and the folder a command unpacks it into:
/// `tar`/`bsdtar`/`gtar` with `-x` (`-f FILE`, `-C DIR`, also bundled: `xzf FILE`), `unzip FILE [-d DIR]`,
/// `ditto -x[k] ARCHIVE DIR`, `7z|7za|7zz x|e ARCHIVE [-oDIR]`, `cpio -i [-D DIR]` and `pax -r [-f FILE]`.
fn extraction(verb: &str, words: &[String]) -> Option<(Option<String>, String)> {
    let word = |i: usize| words.get(i).cloned();
    match verb {
        "tar" | "bsdtar" | "gtar" => {
            let (mut extract, mut file, mut dir) = (false, None, None);
            // Letters whose value is the next word (or the rest of a dashed bundle).
            const VALUED: &str = "fCbTXINVgHKs";
            let mut i = 0;
            while i < words.len() {
                let w = &words[i];
                if let Some(long) = w.strip_prefix("--") {
                    let (name, val) = match long.split_once('=') {
                        Some((n, v)) => (n, Some(v.to_string())),
                        None => (long, None),
                    };
                    let mut take = || {
                        val.clone().or_else(|| {
                            i += 1;
                            word(i)
                        })
                    };
                    match name {
                        "extract" | "get" => extract = true,
                        "file" => file = take(),
                        "directory" | "cd" => dir = take(),
                        "strip-components" | "exclude" | "include" | "transform" | "xform" => {
                            take();
                        }
                        _ => {}
                    }
                } else if i == 0
                    && !w.starts_with('-')
                    && w.chars().all(|c| c.is_ascii_alphabetic())
                {
                    // Old style: `tar xzf FILE -C DIR`, values in the letters' order.
                    for c in w.chars() {
                        if c == 'x' {
                            extract = true;
                        } else if VALUED.contains(c) {
                            i += 1;
                            match c {
                                'f' => file = word(i),
                                'C' => dir = word(i),
                                _ => {}
                            }
                        }
                    }
                } else if let Some(bundle) = w.strip_prefix('-').filter(|b| !b.is_empty()) {
                    for (k, c) in bundle.char_indices() {
                        if c == 'x' {
                            extract = true;
                        } else if VALUED.contains(c) {
                            let rest = &bundle[k + 1..];
                            let val = if rest.is_empty() {
                                i += 1;
                                word(i)
                            } else {
                                Some(rest.to_string())
                            };
                            match c {
                                'f' => file = val,
                                'C' => dir = val,
                                _ => {}
                            }
                            break;
                        }
                    }
                }
                i += 1;
            }
            extract.then(|| (file.filter(|f| f != "-"), dir.unwrap_or_else(|| ".".into())))
        }
        "unzip" => {
            let (mut file, mut dir, mut listing) = (None, None, false);
            let mut i = 0;
            while i < words.len() {
                let w = &words[i];
                if w == "-d" {
                    i += 1;
                    dir = word(i);
                } else if let Some(d) = w.strip_prefix("-d").filter(|d| !d.is_empty()) {
                    dir = Some(d.to_string());
                } else if w == "-x" {
                    break;
                } else if w.starts_with('-') {
                    listing |= w.contains(['l', 't', 'v', 'Z', 'p', 'c', 'z']);
                } else if file.is_none() {
                    file = Some(w.clone());
                }
                i += 1;
            }
            // `-d` may come after the exclude list too.
            if let Some(k) = words.iter().rposition(|w| w == "-d") {
                dir = word(k + 1).or(dir);
            }
            (!listing).then(|| (file, dir.unwrap_or_else(|| ".".into())))
        }
        "ditto" => {
            let flags: Vec<&String> = words.iter().filter(|w| w.starts_with('-')).collect();
            if !flags.iter().any(|f| {
                f.as_str() == "-x" || (f.len() > 1 && !f.starts_with("--") && f.contains('x'))
            }) {
                return None;
            }
            let ops: Vec<&String> = words.iter().filter(|w| !w.starts_with('-')).collect();
            match ops.as_slice() {
                [a, d] => Some((Some((*a).clone()), (*d).clone())),
                [.., d] => Some((None, (*d).clone())),
                [] => None,
            }
        }
        "7z" | "7za" | "7zz" => {
            if !matches!(words.first().map(String::as_str), Some("x" | "e")) {
                return None;
            }
            let dir = words
                .iter()
                .find_map(|w| w.strip_prefix("-o").map(str::to_string))
                .unwrap_or_else(|| ".".into());
            let file = words[1..].iter().find(|w| !w.starts_with('-')).cloned();
            Some((file, dir))
        }
        "cpio" => {
            let extract = words.iter().any(|w| {
                w == "--extract"
                    || w == "--pass-through"
                    || (w.starts_with('-') && !w.starts_with("--") && w.contains(['i', 'p']))
            });
            // `-L` / `--dereference` copies what links point to, not the links.
            let deref = words.iter().any(|w| {
                w == "--dereference"
                    || (w.starts_with('-') && !w.starts_with("--") && w.contains('L'))
            });
            if !extract || deref {
                return None;
            }
            let ops: Vec<&String> = words.iter().filter(|w| !w.starts_with('-')).collect();
            let dir = words
                .iter()
                .position(|w| w == "-D" || w == "--directory")
                .and_then(|k| word(k + 1))
                .or_else(|| ops.last().map(|d| (*d).clone()))
                .unwrap_or_else(|| ".".into());
            Some((None, dir))
        }
        "pax" => {
            let flags: String = words
                .iter()
                .filter(|w| w.starts_with('-') && !w.starts_with("--"))
                .map(|w| w[1..].to_string())
                .collect();
            if !flags.contains('r') {
                return None;
            }
            // `pax -rw` copies a tree (`link_copy`).
            if flags.contains('w') {
                return None;
            }
            let file = words
                .iter()
                .position(|w| w == "-f")
                .and_then(|k| word(k + 1));
            Some((file, ".".into()))
        }
        _ => None,
    }
}

/// The symlinks an archive on disk holds, as (entry name after `--strip-components`, target), read with
/// `tar -tvf` (bsdtar reads zip too) under the guard's subprocess budget. None when it can't be read: too big
/// (over 64 MiB), not there yet, or not a format tar lists.
fn archive_links(file: &str, words: &[String]) -> Option<Vec<(String, String)>> {
    const TAR: &str = "/usr/bin/tar";
    let meta = std::fs::metadata(file).ok()?;
    if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
        return None;
    }
    let (ok, names, _) = git_rules::run_checked(TAR, &["-tf".into(), file.into()], &[])?;
    let (ok2, long, _) = git_rules::run_checked(TAR, &["-tvf".into(), file.into()], &[])?;
    if !ok || !ok2 {
        return None;
    }
    let strip: usize = words
        .iter()
        .enumerate()
        .find_map(|(k, w)| {
            w.strip_prefix("--strip-components=")
                .map(str::to_string)
                .or_else(|| {
                    (w == "--strip-components")
                        .then(|| words.get(k + 1).cloned())
                        .flatten()
                })
        })
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let junk = words.iter().any(|w| {
        w == "-j"
            || (w.starts_with('-') && !w.starts_with("--") && w.contains('j') && !w.contains('x'))
    });
    let names: Vec<&str> = names.lines().collect();
    let mut out = Vec::new();
    for line in long.lines().filter(|l| l.starts_with('l')) {
        let Some((left, target)) = line.rsplit_once(" -> ") else {
            continue;
        };
        let Some(name) = names
            .iter()
            .filter(|n| left.ends_with(&format!(" {n}")))
            .max_by_key(|n| n.len())
        else {
            // A name the plain listing doesn't show the same way: can't tell which entry it is.
            return None;
        };
        let parts: Vec<&str> = name.split('/').filter(|c| !c.is_empty()).collect();
        let parts = if junk {
            parts.last().map(|l| vec![*l]).unwrap_or_default()
        } else {
            parts
        };
        if parts.len() <= strip {
            continue;
        }
        out.push((parts[strip..].join("/"), target.to_string()));
    }
    Some(out)
}

/// The plain values and `for` word lists the command gives (`vars`, `loops`) for the names `inner` uses, as shell text to put in front of it
/// (`d=a_test; for t in x y; do :; done; `), so rules that read a command's own values see them in a wrapped command
/// the shell expanded here. HOME and PATH stay out: the home has its own handling. Rust only.
/// The command's plain values and `for` word lists (`infra::plain_vars`, `infra::loop_lists`).
type OuterValues = (Vec<(String, String)>, Vec<(String, Vec<String>)>);

fn outer_values(vars: &[(String, String)], loops: &[(String, Vec<String>)], inner: &str) -> String {
    static NAME: LazyLock<Regex> = LazyLock::new(|| re(r"\$\{?([A-Za-z_]\w*)"));
    let used: Vec<String> = NAME
        .captures_iter(inner)
        .map(|c| c[1].to_string())
        .filter(|n| n != "HOME" && n != "PATH")
        .collect();
    if used.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for (n, v) in vars {
        if used.contains(n)
            && !v.is_empty()
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.-/:@".contains(c))
        {
            out.push_str(&format!("{n}={v}; "));
        }
    }
    for (n, words) in loops {
        if used.contains(n) && !vars.iter().any(|(v, _)| v == n) {
            out.push_str(&format!("for {n} in {}; do :; done; ", words.join(" ")));
        }
    }
    out
}

/// $TMPDIR or /tmp itself, after symlinks.
fn is_temp_root(real: &str) -> bool {
    let real = real.trim_end_matches('/');
    real == "/private/tmp" || TEMP_ROOT.is_match(real)
}

static TEMP_ROOT: LazyLock<Regex> = LazyLock::new(|| re(r"^/private/var/folders/[^/]+/[^/]+/T$"));

/// The agent worktree a real path is in or is: `<repo>/.claude/worktrees/<name>`, when git registered that folder as
/// a worktree of `<repo>` (its `.git` file names a folder under `<repo>/.git/worktrees/` whose `gitdir` points back).
/// A folder that is only named so doesn't count. Rust only.
pub(super) fn agent_worktree_root(real: &str) -> Option<String> {
    const MARK: &str = "/.claude/worktrees/";
    let mut from = 0;
    while let Some(i) = real[from..].find(MARK) {
        let at = from + i;
        let repo = &real[..at];
        let name = real[at + MARK.len()..].split('/').next().unwrap_or("");
        if !repo.is_empty() && !matches!(name, "" | "." | "..") {
            let root = format!("{repo}{MARK}{name}");
            if registered_worktree(&root, repo) {
                return Some(root);
            }
        }
        from = at + 1;
    }
    None
}

fn registered_worktree(root: &str, repo: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(format!("{root}/.git")) else {
        return false;
    };
    let Some(gitdir) = text.lines().next().and_then(|l| l.strip_prefix("gitdir: ")) else {
        return false;
    };
    let gitdir = gitdir.trim();
    let gitdir = if gitdir.starts_with('/') {
        gitdir.to_string()
    } else {
        format!("{root}/{gitdir}")
    };
    let (Ok(g), Ok(r)) = (
        pyfs::realpath(&gitdir),
        pyfs::realpath(&format!("{repo}/.git")),
    ) else {
        return false;
    };
    if !std::path::Path::new(&r).is_dir()
        || !g.starts_with(&format!("{}/worktrees/", r.trim_end_matches('/')))
    {
        return false;
    }
    let Ok(back) = std::fs::read_to_string(format!("{g}/gitdir")) else {
        return false;
    };
    let back = back.trim();
    let back = if back.starts_with('/') {
        back.to_string()
    } else {
        format!("{g}/{back}")
    };
    pyfs::realpath(&back).is_ok_and(|b| Some(b) == pyfs::realpath(&format!("{root}/.git")).ok())
}

/// Whether a real path lies inside an agent worktree, below its root and not its `.git` link (a glob that could
/// match `.git` counts as it): there a delete only drops the agent's own checkout. Rust only.
pub(super) fn below_agent_root(real: &str) -> bool {
    let Some(root) = agent_worktree_root(real) else {
        return false;
    };
    let Some(rest) = real.strip_prefix(&format!("{root}/")) else {
        return false;
    };
    let first = rest.split('/').next().unwrap_or("");
    let globbed_dot = first.starts_with('.') && first.contains(['*', '?', '[']);
    !first.is_empty() && first != ".git" && !globbed_dot && !first.contains('{')
}

/// Whether a real path is an agent worktree's root or lies inside it. Rust only.
pub(super) fn in_agent_worktree(real: &str) -> bool {
    agent_worktree_root(real).is_some()
}

/// A real path a delete there can't take work from: inside a temp folder, or below an agent worktree's root.
pub(super) fn disposable(real: &str) -> bool {
    TEMP_ITEM.is_match(real) || below_agent_root(real)
}

/// Whether deleting `arg` (resolved against `bases`) reaches something `moved` put in temp from outside: moved
/// content when the delete is it, under it or above it; a link only when the delete goes through it (`/tmp/r/src`,
/// `/tmp/r/`), since removing the link itself or a folder holding it leaves the target alone.
fn reaches_moved_in(arg: &str, bases: &[&str], moved: &[MovedIn]) -> Result<bool, Crash> {
    if moved.is_empty() {
        return Ok(false);
    }
    let Some(paths) = real_paths(arg, bases)? else {
        return Ok(false);
    };
    let through = arg.ends_with('/');
    Ok(paths.iter().any(|r| {
        moved.iter().any(|m| {
            let below = r.strip_prefix(&format!("{}/", m.path.trim_end_matches('/')));
            match m.kind {
                MovedKind::Moved => {
                    below.is_some()
                        || *r == m.path
                        || m.path.starts_with(&format!("{}/", r.trim_end_matches('/')))
                }
                MovedKind::Link => below.is_some() || (through && *r == m.path),
                // Through an entry: below one (`/tmp/x/pkg/src`), or into one (`/tmp/x/pkg/`).
                MovedKind::LinksBelow => below.is_some_and(|b| b.contains('/') || through),
            }
        })
    }))
}

/// The reason to block a recursive delete of what the same command moved or linked into temp from outside it.
fn moved_in_reason(paths: &[String]) -> String {
    format!(
        "recursive force delete outside temp dirs ({}): this command first moves or links it in from outside temp, so the delete reaches the original. Move it to the Trash instead (`trash <path>`, recoverable); delete only what you made in temp. If it must be deleted for good, ask the user to run it after checking the path.",
        paths.join(", ")
    )
}

/// The starting folders of a `find` that deletes what it matches (`-delete`, or `-exec`/`-execdir`/`-ok`/`-okdir`
/// running `rm` with recursive and force flags); `.` when it names none. None for a find that deletes nothing.
fn find_delete_starts(args: &[String]) -> Option<Vec<String>> {
    let mut i = 0;
    // Options before the starting points: -H, -L, -P, -E, -X, -d, -s, -x, -f PATH (BSD), -D DEBUG, -O LEVEL (GNU).
    let mut starts = Vec::new();
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-H" | "-L" | "-P" | "-E" | "-X" | "-d" | "-s" | "-x" => i += 1,
            "-D" => i += 2,
            "-f" => {
                if let Some(s) = args.get(i + 1) {
                    starts.push(s.clone());
                }
                i += 2;
            }
            _ if a.starts_with("-O") && a.len() > 2 => i += 1,
            _ => break,
        }
    }
    while i < args.len() {
        let a = args[i].as_str();
        let fd = a.bytes().all(|b| b.is_ascii_digit())
            && args.get(i + 1).is_some_and(|n| is_redirect_op(n));
        if a.starts_with('-')
            || a == "("
            || a == "!"
            || a == ")"
            || is_redirect_word(a)
            || is_redirect_op(a)
            || fd
        {
            break;
        }
        starts.push(args[i].clone());
        i += 1;
    }
    let expr = &args[i.min(args.len())..];
    let deletes = expr.iter().enumerate().any(|(k, a)| {
        a == "-delete"
            || (matches!(a.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                && expr.get(k + 1).is_some_and(|c| pyfs::basename(c) == "rm")
                && {
                    let flags: String = expr[k + 2..]
                        .iter()
                        .take_while(|f| *f != ";" && *f != "+" && *f != "\\;")
                        .filter(|f| f.starts_with('-') && !f.starts_with("--"))
                        .map(|f| f[1..].to_string())
                        .collect();
                    let long = |l: &str| {
                        expr[k + 2..]
                            .iter()
                            .take_while(|f| *f != ";" && *f != "+")
                            .any(|f| f == l)
                    };
                    (flags.contains('r') || flags.contains('R') || long("--recursive"))
                        && (flags.contains('f') || long("--force"))
                })
    });
    if !deletes {
        return None;
    }
    if starts.is_empty() {
        starts.push(".".into());
    }
    Some(starts)
}

/// arg with a leading ~, $HOME or ${HOME} replaced by the home folder; other args unchanged.
fn home_path(arg: &str) -> String {
    // `${HOME:?}`, `${HOME?}`, `${HOME:-x}`, `${HOME=x}`: the home whenever it is set (Rust only).
    static GUARDED: LazyLock<Regex> = LazyLock::new(|| re(r"^\$\{HOME:?[?=-][^}]*\}"));
    if arg.starts_with("${HOME") {
        if let Some(m) = GUARDED.find(arg) {
            return home_path(&format!("$HOME{}", &arg[m.end()..]));
        }
    }
    for start in ["~", "$HOME", "${HOME}"] {
        if arg == start || arg.starts_with(&format!("{start}/")) {
            // The `HOME=` the command around this one ran it with (Rust only), else the real home.
            return context::home().unwrap_or_else(home) + &arg[start.len()..];
        }
    }
    arg.to_string()
}

fn is_rust_anything(token: &str) -> bool {
    pyfs::basename(token.trim_start_matches('`')) == "rust-anything"
}

/// The command lines a simple command runs from strings:
/// - `bash -c STRING` (also `sh -lc`, `zsh -ec`, `bash -o pipefail -c`): the argument after the first short option
///   that holds a `c`, and the first one after all its options (`bash -c -e STRING`).
/// - A here-string fed to a shell, `source` or `.`: `bash <<< STRING`, `source /dev/stdin <<< STRING`.
/// - echo or printf output fed to one through process substitution: `source <(echo STRING)`, `bash <(printf ...)`:
///   the arguments joined with spaces (echo's -n/-e/-E dropped; printf's format is taken as text).
/// - `eval ARG...`: its arguments joined with spaces, as eval joins them (a leading `--` dropped). eval is a shell
///   builtin, so it only counts as the verb (`command eval` and `builtin eval` reach it through `segments_with_seps`).
///
/// The shell may sit after a wrapper (`/usr/bin/env bash -c`, `timeout 9 sh -c`, `xargs -I{} sh -c`: `segments_with_seps`
/// drops a leading xargs and leaves its options as the verb). Heredocs fed to these are `split_heredocs`' job.
fn nested_commands(seg: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    if seg[0] == "eval" {
        let args = match seg.get(1) {
            Some(a) if a == "--" => &seg[2..],
            _ => &seg[1..],
        };
        if !args.is_empty() {
            out.push(args.join(" "));
        }
        return out;
    }
    let Some(shell) = stdin_shell_at(seg) else {
        // A here-string fed through a wrapper that hands stdin to a shell (`ssh HOST <<< STRING`).
        if runs_stdin(seg) {
            for w in seg.windows(2) {
                if w[0] == "<<<" {
                    out.push(w[1].clone());
                }
            }
        }
        return out;
    };
    let rest = &seg[shell + 1..];
    if contains(C_SHELLS, pyfs::basename(&seg[shell])) {
        if let Some(i) = rest
            .iter()
            .position(|a| !a.starts_with("--") && dash_letters_contain(a, &['c']))
        {
            out.extend(rest.get(i + 1).cloned());
        }
        let args = strip_redirs(rest);
        for i in shell_options::read(&seg[shell], &args).strings() {
            if !out.contains(&args[i]) {
                out.push(args[i].clone());
            }
        }
    }
    for w in rest.windows(2) {
        if w[0] == "<<<" {
            out.push(w[1].clone());
        }
    }
    if let Some(i) = rest.iter().position(|a| a == "<(") {
        if let Some(producer) = rest.get(i + 1) {
            let producer = pyfs::basename(producer);
            if producer == "echo" || producer == "printf" {
                let args: Vec<&str> = rest[i + 2..]
                    .iter()
                    .map(String::as_str)
                    .skip_while(|a| {
                        producer == "echo" && ["-n", "-e", "-E", "-ne", "-en"].contains(a)
                    })
                    .collect();
                if !args.is_empty() {
                    out.push(args.join(" "));
                }
            }
        }
    }
    out
}

/// True if a string `nested_commands` finds in `command`, at any depth, holds a `pip install` (block-pip's rule
/// only read the command's own lines).
fn pip_in_nested(command: &str, cwd: &Cwd, depth: usize) -> bool {
    pip_in_nested_mode(command, cwd, depth, true, false)
}

/// Without either, no call written out gets a `pip install`: the word, or a file whose functions the command may call.
static MAY_CALL_PIP: LazyLock<Regex> =
    LazyLock::new(|| re(r"\bpip3?\b|(?:^|[\s;&|({])(?:source|\.)\s+\S"));

fn pip_in_nested_mode(
    command: &str,
    cwd: &Cwd,
    depth: usize,
    expand: bool,
    written_out: bool,
) -> bool {
    if depth > MAX_DEPTH {
        return false; // check() already crashed (blocked) at this depth
    }
    // What it sends through SSM runs on a server: not this Mac's pip.
    let masked = ssm::mask(command);
    let command: &str = &masked;
    let whole = command;
    let _frame = context::push(command, cwd_str(cwd), false);
    let (command, bodies, mut written) = split_heredocs(command, true);
    context::add_written(&written);
    if bodies.iter().any(|b| pip_in_nested(b, cwd, depth + 1)) {
        return true;
    }
    // Written out from its first word, and what stands in `<(...)` (as check_mode does).
    if expand {
        let Readings {
            processes, others, ..
        } = if written_out {
            Readings {
                processes: command_start::read(whole).processes,
                ..Default::default()
            }
        } else {
            every_reading(whole, depth == 0, MAY_CALL_PIP.is_match(whole))
        };
        let pip =
            |x: &str, read| PIP.is_match(x) || pip_in_nested_mode(x, cwd, depth + 1, true, read);
        if processes.iter().any(|p| pip(&p.body, false)) || others.iter().any(|(x, _)| pip(x, true))
        {
            return true;
        }
    }
    // Its substitutions as single words (as check_mode does).
    if let Some(flat) = flatten_substitutions(&command) {
        if pip_in_nested_mode(&flat, cwd, depth + 1, expand, written_out) {
            return true;
        }
    }
    let Ok(raw) = lex_lines(&command) else {
        return false;
    };
    // Variables set in the command, once (as check_mode does).
    if expand {
        if let Some(x) = expand_vars(&command, &raw) {
            if PIP.is_match(&x) || pip_in_nested_mode(&x, cwd, depth + 1, false, false) {
                return true;
            }
        }
    }
    let raw_segs = raw_segments(&raw);
    for rs in &raw_segs {
        if let Some(w) = printed_to_file(rs) {
            context::add_written(&[w]);
        }
    }
    let mut more: Vec<String> = raw_segs
        .iter()
        .flat_map(|s| wrappers::wrapped_commands(s))
        .collect();
    // pip doesn't depend on HOME: no homes.
    more.extend(
        scripts_run(&raw_segs, &[], &mut written)
            .into_iter()
            .map(|(s, _)| s),
    );
    more.extend(substitutions(&command));
    more.extend(interp_file_commands(&raw_segs, cwd));
    let segs = segments_with_seps(raw);
    let mut disk = files_run(&raw_segs, &[], &segs, &[], &written);
    for f in scripts::built_from_files(&command) {
        let body = written
            .iter()
            .find(|(w, _)| same_path(w, &f))
            .map(|(_, body)| body.clone())
            .or_else(|| context::written(&f));
        match body {
            Some(body) => more.push(body),
            None => disk.push((f, true, Vec::new(), None)),
        }
    }
    // Each simple command with its keywords, wrappers and assignments dropped (`then pip install`, `X=1 pip
    // install`, `{ pip install`): block-pip's pattern only matched at a line start or after ; & |.
    if segs.iter().any(|(s, _)| PIP.is_match(&s.join(" "))) {
        return true;
    }
    if segs
        .iter()
        .flat_map(|(s, _)| nested_commands(s))
        .chain(piped_scripts(&segs))
        .chain(more)
        .any(|inner| PIP.is_match(&inner) || pip_in_nested(&inner, cwd, depth + 1))
    {
        return true;
    }
    let cds = cd_targets(&segs, cwd);
    disk.iter().any(|(file, explicit, chain, _)| {
        let script = match context::written(file) {
            Some(text) => scripts::Script::Text(text, std::path::PathBuf::from(file)),
            None => read_script_cd(file, cwd, *explicit, &cds),
        };
        let scripts::Script::Text(text, canon) = script else {
            return false;
        };
        if !scripts::enter(&canon) {
            return false;
        }
        let hit = filters::outputs(chain, &text)
            .iter()
            .any(|t| PIP.is_match(t) || pip_in_nested(t, cwd, depth + 1));
        scripts::leave(&canon);
        hit
    })
}

/// The reason to block the rust-anything run in one simple command, if it runs one that isn't read-only.
/// Finds it as the verb and after a wrapper (`timeout 60 rust-anything go`); `bash -c '...'` strings go
/// through `check` like every other rule.
fn rust_anything_reason(seg: &[String]) -> Option<String> {
    let verb = pyfs::basename(&seg[0]);
    let args: &[String] = if is_rust_anything(&seg[0]) {
        &seg[1..]
    } else if contains(RUN_WRAPPERS, verb) || verb.starts_with('-') {
        let i = seg.iter().position(|a| is_rust_anything(a))?;
        &seg[i + 1..]
    } else {
        // Backtick substitution: `echo `rust-anything build x``.
        let i = seg
            .iter()
            .position(|a| a.starts_with('`') && is_rust_anything(a))?;
        &seg[i + 1..]
    };
    // `rust-anything build --help` only prints help; a --help after `--` belongs to the workload instead.
    if args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "-h" || a == "--help")
    {
        return None;
    }
    let sub = args.iter().find(|a| !a.starts_with('-'));
    let what = match sub {
        Some(s) if contains(RUST_ANYTHING_READ_ONLY, s) => return None,
        Some(s) => format!("rust-anything {s}"),
        // The version flag stops before any subcommand. Without it, the subcommand may come from elsewhere
        // (`... | xargs rust-anything`), so a bare run is blocked too.
        None if args.iter().any(|a| a == "-V" || a == "--version") => return None,
        None => "rust-anything without a subcommand".to_string(),
    };
    Some(format!(
        "{what} can build, run or edit the code being ported, and its MCP tool is denied. Claude may run only rust-anything analyze, map, doctor and help; run the rest yourself with !."
    ))
}

/// The reason to block `ok <id>`, heeler-kit's runner for a command a script saved for the person to approve
/// (docs/adr/0004-ok-saved-lines-are-for-the-person.md). As the verb or after a wrapper; `ok`, `ok --save …` pass.
fn ok_run_reason(seg: &[String]) -> Option<String> {
    let verb = pyfs::basename(&seg[0]);
    let args: &[String] = if verb == "ok" {
        &seg[1..]
    } else if contains(RUN_WRAPPERS, verb) || verb.starts_with('-') {
        let i = seg.iter().position(|a| pyfs::basename(a) == "ok")?;
        &seg[i + 1..]
    } else {
        return None;
    };
    match args {
        [id] if id.len() == 6 && id.bytes().all(|b| b.is_ascii_hexdigit()) => Some(format!(
            "Running a saved `ok` line is for the person: `ok {id}` runs a command a script saved for them to \
             approve, and the guard can't see what it runs. Show them `! ok {id}` to type instead."
        )),
        _ => None,
    }
}

/// `echo ... > FILE` / `printf ... >> FILE`: (FILE, the lines written).
fn printed_to_file(seg: &[String]) -> Option<(String, String)> {
    let i = seg
        .iter()
        .position(|w| w == ">" || w == ">>" || w == ">|")?;
    let file = seg.get(i + 1)?.clone();
    let words = strip_redirs(seg);
    if words.is_empty() {
        return None; // only a redirection: `> file`
    }
    let text = printed_lines(&words)?.join("\n");
    Some((file, text))
}

/// The script files a simple command runs: `bash FILE`, `sh -x FILE`, `source FILE`, `. FILE`, `./FILE` or
/// `/path/FILE` as the verb, also behind argv wrappers (`timeout 9 bash FILE`). More than one when it can't be told
/// which (`bash "$(echo -x)" FILE`).
fn runs_files(seg: &[String]) -> Vec<(String, bool)> {
    files_and_arguments(seg)
        .into_iter()
        .map(|(file, explicit, _)| (file, explicit))
        .collect()
}

/// `runs_files`, and the arguments each script gets.
fn files_and_arguments(seg: &[String]) -> Vec<(String, bool, Vec<String>)> {
    let seg = strip_redirs(&unwrapped(seg));
    let Some(first) = seg.first() else {
        return Vec::new();
    };
    let args = &seg[1..];
    let verb = pyfs::basename(first);
    if contains(C_SHELLS, verb) {
        return shell_options::read(verb, args)
            .files()
            .into_iter()
            .map(|at| (args[at].clone(), true, args[at + 1..].to_vec()))
            .collect();
    }
    if verb == "source" || verb == "." {
        return after_dashes(args)
            .split_first()
            .map(|(f, rest)| (f.clone(), true, rest.to_vec()))
            .into_iter()
            .collect();
    }
    if first.contains('/') {
        return vec![(first.clone(), false, args.to_vec())];
    }
    Vec::new()
}

/// `args` without a leading `--`.
fn after_dashes(args: &[String]) -> &[String] {
    args.strip_prefix(&["--".to_string()]).unwrap_or(args)
}

/// The command an argv wrapper runs (`timeout 9 bash x.sh`: `bash x.sh`).
fn unwrapped(seg: &[String]) -> Vec<String> {
    let mut seg = seg.to_vec();
    while let Some(inner) = wrappers::argv_wrapper_inner(&seg) {
        seg = inner;
    }
    seg
}

/// The arguments of a shell that runs its input (`bash -s -- a b < f`).
fn input_arguments(seg: &[String]) -> Option<Vec<String>> {
    let seg = strip_redirs(&unwrapped(seg));
    let verb = pyfs::basename(seg.first()?);
    if !contains(C_SHELLS, verb) {
        return None;
    }
    let at = shell_options::read(verb, &seg[1..]).input_arguments()?;
    Some(seg[1 + at..].to_vec())
}

/// Every way script `file` reads `text` with the arguments the command gives it, and whether each run of it has some.
/// Nothing for a file only fed to a shell (`bash -s -- a < f`): `input` has its arguments.
fn with_arguments(
    raw_segs: &[Vec<String>],
    file: &str,
    text: &str,
    input: &[Vec<String>],
) -> (Vec<String>, bool) {
    if as_written() {
        return (Vec::new(), false);
    }
    let runs: Vec<Vec<String>> = raw_segs
        .iter()
        .flat_map(|s| files_and_arguments(s))
        .filter(|(f, ..)| same_path(f, file))
        .map(|(_, _, args)| args)
        .collect();
    let runs = if runs.is_empty() { input } else { &runs };
    let mut out: Vec<String> = Vec::new();
    for args in runs.iter().filter(|a| !a.is_empty()) {
        let args: Vec<String> = args.iter().map(|a| arguments::quoted(a)).collect();
        for way in arguments::script(text, &args, &arguments::quoted(file)) {
            if !out.contains(&way) {
                out.push(way);
            }
        }
    }
    let every = !out.is_empty() && runs.iter().all(|a| !a.is_empty());
    (out, every)
}

/// Bodies of scripts written in this command (heredocs in `written`, plus `echo`/`printf` to a file) that a later
/// simple command runs.
/// Each with the `HOME=` its simple command ran it with (`homes`, one per simple command; empty: none).
fn scripts_run(
    raw_segs: &[Vec<String>],
    homes: &[Option<String>],
    written: &mut Vec<(String, String)>,
) -> Vec<(String, Option<String>)> {
    for rs in raw_segs {
        if let Some(w) = printed_to_file(rs) {
            written.push(w);
        }
    }
    let mut out = Vec::new();
    for (i, rs) in raw_segs.iter().enumerate() {
        for (f, _) in runs_files(rs) {
            for (w, body) in written.iter() {
                if same_path(w, &f) {
                    out.push((body.clone(), homes.get(i).cloned().flatten()));
                }
            }
        }
    }
    out
}

pub(crate) const UNREAD_SCRIPT_REASON: &str =
    "runs a script it writes in a way the guard can't follow";

pub(crate) const MERGE_REASON: &str = "a subagent doesn't merge pull requests";
const SPLIT_ADVICE: &str = "Write it first and run it in a second command, so the guard can read it, or write it with a heredoc.";
const UNSPLIT_ADVICE: &str = "Approve if you know what it will hold.";

/// A script the command runs after writing it with something other than `echo`/`printf` or a heredoc (`sed -n
/// 1,9p doc.md > x.sh`, `awk … > x.sh`, `cp a x.sh`, `sed -i`, `tee`): the guard can't know what it will hold, and
/// a copy already on disk may be stale. `runs`: the files the command runs (as written). `heredocs`: the files its
/// heredocs write. Also whether the command can be split in two, so it's blocked with that advice instead of asking:
/// not inside a script already on disk, nor when the writer is a bare redirect (conflict markers in a quoted search
/// pattern read as one). Rust only.
fn unread_script(
    raw_segs: &[Vec<String>],
    heredocs: &[(String, String)],
    runs: &[String],
) -> Option<(String, bool)> {
    let mut unread: Vec<(String, String)> = Vec::new();
    for rs in raw_segs {
        if printed_to_file(rs).is_some() {
            continue;
        }
        let heredoc = rs.iter().any(|w| w == "<<" || w == "<<-");
        for p in ops::written_paths(rs) {
            if heredoc && heredocs.iter().any(|(w, _)| same_path(w, &p)) {
                continue;
            }
            unread.push((p, pyfs::basename(&rs[0]).to_string()));
        }
    }
    let (file, writer) = runs.iter().find_map(|f| {
        unread
            .iter()
            .find(|(w, _)| same_path(w, f))
            .map(|(_, v)| (f.clone(), v.clone()))
    })?;
    let splits = !scripts::inside() && !ssm::server_mode() && !writer.starts_with(['<', '>', '&']);
    let advice = if splits { SPLIT_ADVICE } else { UNSPLIT_ADVICE };
    Some((
        format!("{UNREAD_SCRIPT_REASON} ({file}, written by {writer}). {advice}"),
        splits,
    ))
}

/// Script files on disk a command runs: (path as written, fed to a shell explicitly). `bash FILE`, `source FILE`,
/// `./FILE` (`runs_files`), `cat FILE... | bash`, `bash < FILE`; files written in the same command are left to
/// `scripts_run`.
/// (path as written, fed to a shell explicitly, filters on the way: `cat x | sed ... | bash`)
/// And the `HOME=` the simple command that runs it set (`HOME=/tmp/h bash x.sh`), as written.
type FileRun = (String, bool, Vec<Vec<String>>, Option<String>);

fn files_run(
    raw_segs: &[Vec<String>],
    raw_homes: &[Option<String>],
    segs: &[(Vec<String>, String)],
    seg_homes: &[Option<String>],
    written: &[(String, String)],
) -> Vec<FileRun> {
    let home = |homes: &[Option<String>], i: usize| homes.get(i).cloned().flatten();
    let mut out: Vec<FileRun> = raw_segs
        .iter()
        .enumerate()
        .flat_map(|(i, s)| {
            let h = home(raw_homes, i);
            runs_files(s)
                .into_iter()
                .map(move |(f, e)| (f, e, Vec::new(), h.clone()))
        })
        .collect();
    // `cat FILE | [filters |] bash`. The first stage after each that runs its input, within its pipeline, found in
    // one pass from the end (a long pipeline is linear, not quadratic).
    let mut runner: Vec<Option<usize>> = vec![None; segs.len()];
    let mut next: Option<usize> = None;
    for (j, (seg, sep)) in segs.iter().enumerate().rev() {
        if !is_pipe(sep) {
            next = None;
        }
        runner[j] = next;
        if runs_stdin(seg) {
            next = Some(j);
        }
    }
    for (i, (seg, sep)) in segs.iter().enumerate() {
        if !is_pipe(sep) || pyfs::basename(&seg[0]) != "cat" {
            continue;
        }
        let Some(j) = runner[i] else { continue };
        let chain: Vec<Vec<String>> = segs[i + 1..j].iter().map(|(s, _)| s.clone()).collect();
        let h = home(seg_homes, j);
        out.extend(
            strip_redirs(&seg[1..])
                .into_iter()
                .filter(|a| !a.starts_with('-'))
                .map(|a| (a, true, chain.clone(), h.clone())),
        );
        if past_deadline() {
            break;
        }
    }
    for (k, rs) in raw_segs.iter().enumerate() {
        if let Some(i) = rs.iter().position(|w| w == "<") {
            if runs_stdin(rs) {
                if let Some(f) = rs.get(i + 1) {
                    out.push((f.clone(), true, Vec::new(), home(raw_homes, k)));
                }
            }
        }
    }
    out.retain(|(f, ..)| !written.iter().any(|(w, _)| same_path(w, f)));
    out
}

/// What moves the shell to a folder it names; `chdir` is zsh's other name for `cd`.
const MOVES: &[&str] = &["cd", "chdir", "pushd"];

/// The folders `cd DIR` moves to in this command (`cd sub && bash x.sh`): absolute, `~`/`$HOME` expanded, a relative
/// one joined to the hook's `cwd` and to where the `cd`s before it may have led. `cd -` and a bare `cd` are left out.
/// Rust only.
fn cd_targets(segs: &[(Vec<String>, String)], cwd: &Cwd) -> Vec<String> {
    /// Each `cd` that may fail doubles where the next one can start; the first ones are those where none did.
    const MOST: usize = 64;
    let mut out: Vec<String> = Vec::new();
    let start = cwd_str(cwd).map(shell_cd::start).unwrap_or_default();
    let mut here = start.clone();
    for (s, sep) in segs {
        let Some(at) = s.iter().position(|w| MOVES.contains(&w.as_str())) else {
            continue;
        };
        let Some(dir) = s[at + 1..].iter().find(|a| !a.starts_with('-')) else {
            continue;
        };
        let p = home_path(dir);
        let bases = if p.starts_with('/') {
            vec!["/".to_string()]
        } else {
            here.clone()
        };
        let mut to: Vec<String> = Vec::new();
        for f in bases
            .iter()
            .chain(&start)
            .flat_map(|b| shell_cd::all(b, &p))
        {
            if !to.contains(&f) {
                to.push(f);
            }
        }
        for f in &to {
            if !out.contains(f) {
                out.push(f.clone());
            }
        }
        if sep != "&&" {
            to.extend(here);
        }
        to.truncate(MOST);
        here = to;
    }
    out
}

/// `scripts::read_script`, and for a relative path the hook's `cwd` doesn't hold, the same path under each folder
/// the command `cd`s to: `cd sub && bash x.sh` runs `sub/x.sh`. Which `cd` came first isn't tracked, so every
/// target is tried (a script is checked rather than missed). The project root stays the hook's `cwd`. Rust only.
fn read_script_cd(file: &str, cwd: &Cwd, explicit: bool, cds: &[String]) -> scripts::Script {
    let first = scripts::read_script(file, cwd_str(cwd), explicit);
    let relative = !(file.starts_with('/')
        || file.starts_with('~')
        || file.starts_with("$HOME")
        || file.starts_with("${HOME}"));
    if !matches!(first, scripts::Script::Skip) || !relative {
        return first;
    }
    for d in cds {
        let r = scripts::read_script(&format!("{d}/{file}"), cwd_str(cwd), explicit);
        if !matches!(r, scripts::Script::Skip) {
            return r;
        }
    }
    first
}

fn cwd_str(cwd: &Cwd) -> Option<&str> {
    match cwd {
        Cwd::Path(c) => Some(c.as_str()),
        _ => None,
    }
}

fn same_path(a: &str, b: &str) -> bool {
    a.trim_start_matches("./") == b.trim_start_matches("./")
}

/// The command with the values of variables it assigns (`NAME=value` in command position, also after export,
/// local, declare, readonly, typeset) put in for `$NAME` and `${NAME}`; None if nothing changes.
fn expand_vars(command: &str, tokens: &[String]) -> Option<String> {
    const DECLARE: &[&str] = &["export", "local", "declare", "readonly", "typeset"];
    let mut vars: Vec<(String, String)> = Vec::new();
    let mut at_cmd = true;
    let mut after_declare = false;
    let mut skip = 0;
    for (k, t) in tokens.iter().enumerate() {
        if skip > 0 {
            skip -= 1;
            continue;
        }
        // `for NAME in WORDS` (also select): NAME takes the word the body would read, so `for f in .env; do cat
        // "$f"; done` reads .env. The first word that names a secrets file, else a glob shaped like one (a server path
        // such as `/home/*/*/.env`, read as that file whatever exists here), else any glob, else the first word; a
        // `$VAR` word the command set earlier is expanded first (Rust only).
        if at_cmd && (t == "for" || t == "select") && tokens.get(k + 2).is_some_and(|w| w == "in") {
            let name = &tokens[k + 1];
            let words: Vec<String> = tokens[k + 3..]
                .iter()
                .take_while(|w| !(contains(SEPARATORS, w) || *w == "\n" || *w == "do"))
                .flat_map(|w| {
                    let var = w
                        .strip_prefix("${")
                        .and_then(|r| r.strip_suffix('}'))
                        .or_else(|| w.strip_prefix('$'));
                    match var.and_then(|v| vars.iter().find(|(n, _)| n == v)) {
                        Some((_, val)) => val.split_whitespace().map(str::to_string).collect(),
                        None => vec![w.clone()],
                    }
                })
                .collect();
            skip = 2 + tokens[k + 3..]
                .iter()
                .take_while(|w| !(contains(SEPARATORS, w) || *w == "\n" || *w == "do"))
                .count();
            if is_assignment(&format!("{name}=")) {
                let v = words
                    .iter()
                    .find(|w| is_secret_env(w))
                    .cloned()
                    .or_else(|| words.iter().find_map(|w| secret_glob_word(w)))
                    .or_else(|| words.iter().find(|w| w.contains(['*', '?', '['])).cloned())
                    .or_else(|| words.first().cloned());
                if let Some(v) = v {
                    vars.retain(|(n, _)| n != name);
                    vars.push((name.clone(), v));
                }
            }
            at_cmd = false;
            continue;
        }
        if contains(SEPARATORS, t) || t == "\n" {
            at_cmd = true;
            after_declare = false;
            continue;
        }
        if at_cmd && (contains(KEYWORDS, t) || contains(DECLARE, t)) {
            after_declare = contains(DECLARE, t);
            continue;
        }
        if at_cmd && after_declare && t.starts_with('-') {
            continue;
        }
        if at_cmd && is_assignment(t) {
            if let Some((name, value)) = t.split_once('=') {
                // With the values of variables set before it (`ENV=$e` after `for e in ...`), so a copy reads as
                // the file too (Rust only).
                // A value a substitution builds (`okd=$(mktemp -d)`) isn't known, so it isn't copied in.
                let known: Vec<(String, String)> = vars
                    .iter()
                    .filter(|(_, v)| {
                        !(v.contains("$(")
                            || v.contains('`')
                            || v.contains("__substitution__")
                            || v == "$")
                    })
                    .cloned()
                    .collect();
                let value = substitute_vars(value, &known);
                vars.retain(|(k, _)| k != name);
                vars.push((name.to_string(), value));
            }
            continue;
        }
        at_cmd = false;
    }
    if vars.is_empty() {
        return None;
    }
    let out = substitute_vars(command, &vars);
    (out != command).then_some(out)
}

/// The most loop words and command variants `loop_variants` makes.
const MAX_LOOP_WORDS: usize = 8;
const MAX_LOOP_VARIANTS: usize = 16;

/// The command once per word of each loop, with the loop's variable set to that word (Rust only): `for NAME in
/// WORDS` (also select; `"${ARR[@]}"` read from an `ARR=(...)` set before it, `$VAR` from an assignment), and
/// `echo|printf WORDS | while read NAME`. `expand_vars` picks one word for the secrets rule; a delete or a key read
/// can hide behind any of them (`for p in /tmp/a ~; do rm -rf "$p"; done`).
fn loop_variants(command: &str, tokens: &[String]) -> Vec<String> {
    if !tokens
        .iter()
        .any(|t| t == "for" || t == "select" || t == "while")
    {
        return Vec::new();
    }
    let ends = |w: &String| contains(SEPARATORS, w) || w == "\n" || w == "do";
    let mut scalars: Vec<(String, String)> = Vec::new();
    let mut arrays: Vec<(String, Vec<String>)> = Vec::new();
    let mut loops: Vec<(String, Vec<String>)> = Vec::new();
    let mut at_cmd = true;
    let mut k = 0;
    while k < tokens.len() {
        let t = &tokens[k];
        if contains(SEPARATORS, t) || t == "\n" {
            at_cmd = true;
            k += 1;
            continue;
        }
        if at_cmd && (t == "for" || t == "select") && tokens.get(k + 2).is_some_and(|w| w == "in") {
            let name = tokens[k + 1].clone();
            let mut words = Vec::new();
            for w in tokens[k + 3..].iter().take_while(|w| !ends(w)) {
                let inner = w
                    .strip_prefix("${")
                    .and_then(|r| r.strip_suffix('}'))
                    .or_else(|| w.strip_prefix('$'));
                if let Some(arr) =
                    inner.and_then(|i| i.strip_suffix("[@]").or(i.strip_suffix("[*]")))
                {
                    if let Some((_, items)) = arrays.iter().find(|(n, _)| n == arr) {
                        words.extend(items.iter().cloned());
                        continue;
                    }
                }
                match inner.and_then(|v| scalars.iter().find(|(n, _)| n == v)) {
                    Some((_, val)) => words.extend(val.split_whitespace().map(str::to_string)),
                    None => words.push(w.clone()),
                }
            }
            loops.push((name, words));
            at_cmd = false;
            k += 1;
            continue;
        }
        if at_cmd && t == "while" && k > 0 && is_pipe(&tokens[k - 1]) {
            // `PRODUCER | while [VAR=..] read [-opts] NAME...; do`
            let mut j = k + 1;
            while tokens.get(j).is_some_and(|w| is_assignment(w)) {
                j += 1;
            }
            if tokens.get(j).is_some_and(|w| w == "read") {
                let names: Vec<&String> = tokens[j + 1..]
                    .iter()
                    .take_while(|w| !ends(w))
                    .filter(|w| !w.starts_with('-'))
                    .collect();
                let start = tokens[..k - 1]
                    .iter()
                    .rposition(|w| contains(SEPARATORS, w) || w == "\n")
                    .map_or(0, |p| p + 1);
                let producer: Vec<String> = tokens[start..k - 1].to_vec();
                if let (Some(name), Some((words, false))) =
                    (names.last(), deletes::producer_words(&producer))
                {
                    let words = words.iter().map(|w| substitute_vars(w, &scalars)).collect();
                    loops.push(((*name).clone(), words));
                }
            }
            at_cmd = false;
            k += 1;
            continue;
        }
        if at_cmd && is_assignment(t) {
            if let Some((name, value)) = t.split_once('=') {
                if value.is_empty() && tokens.get(k + 1).is_some_and(|w| w == "(") {
                    let items: Vec<String> = tokens[k + 2..]
                        .iter()
                        .take_while(|w| *w != ")")
                        .map(|w| substitute_vars(w, &scalars))
                        .collect();
                    k += 2 + items.len();
                    arrays.retain(|(n, _)| n != name);
                    arrays.push((name.to_string(), items));
                    continue;
                }
                let value = substitute_vars(value, &scalars);
                scalars.retain(|(n, _)| n != name);
                scalars.push((name.to_string(), value));
            }
            k += 1;
            continue;
        }
        if !(at_cmd && contains(KEYWORDS, t)) {
            at_cmd = false;
        }
        k += 1;
    }
    let mut out: Vec<String> = Vec::new();
    for (name, words) in loops {
        if words.len() < 2
            && !words
                .iter()
                .any(|w| w.starts_with('$') || w.starts_with('~'))
        {
            continue; // one plain word: `expand_vars` already put it in
        }
        for w in words.iter().take(MAX_LOOP_WORDS) {
            if w.contains("$(") || w.contains('`') || w.contains("__substitution__") {
                continue;
            }
            let v = substitute_vars(command, &[(name.clone(), w.clone())]);
            if v != command && !out.contains(&v) && out.len() < MAX_LOOP_VARIANTS {
                out.push(v);
            }
        }
    }
    out
}

/// `text` with `$NAME` and `${NAME}` replaced by the values in `vars` (others left as written).
fn substitute_vars(text: &str, vars: &[(String, String)]) -> String {
    let chars: Vec<char> = text.chars().collect();
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' {
            let (name, end) = if chars.get(i + 1) == Some(&'{') {
                let close = (i + 2..chars.len()).find(|&k| chars[k] == '}');
                match close {
                    Some(c) => (chars[i + 2..c].iter().collect::<String>(), c + 1),
                    None => (String::new(), i + 1),
                }
            } else {
                let e = (i + 1..chars.len())
                    .find(|&k| !ident(chars[k]))
                    .unwrap_or(chars.len());
                (chars[i + 1..e].iter().collect::<String>(), e)
            };
            if let Some((_, v)) = vars.iter().find(|(k, _)| *k == name) {
                out.push_str(v);
                i = end;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// A for-list word as the body would see it, for the secrets check: a glob shaped like a secrets file
/// (`/home/*/*/.env`, a server path that matches nothing here) reads as that file whatever exists on this machine,
/// written with `<any>` for each wildcard. None for any other glob.
fn secret_glob_word(w: &str) -> Option<String> {
    if !w.contains(['*', '?', '[']) {
        return None;
    }
    let mut out = String::new();
    let mut chars = w.chars();
    while let Some(c) = chars.next() {
        match c {
            '*' | '?' => out.push_str("<any>"),
            '[' => {
                for d in chars.by_ref() {
                    if d == ']' {
                        break;
                    }
                }
                out.push_str("<any>");
            }
            _ => out.push(c),
        }
    }
    is_secret_env(&out).then_some(out)
}

/// The bodies of `$(...)` and backtick substitutions, also inside double quotes, where the lexer reads
/// `"$(cat .env)"` as one word (the Python guard never checked them). Single quotes, `$'...'` and comments hold none.
fn substitutions(command: &str) -> Vec<String> {
    let chars: Vec<char> = command.chars().collect();
    let mut out: Vec<String> = substitution_spans(&chars)
        .into_iter()
        .map(|s| chars[s.body.clone()].iter().collect())
        .collect();
    out.retain(|b: &String| !b.trim().is_empty());
    out.dedup();
    out
}

/// The command with each outermost substitution (`$(...)`, backticks) replaced by one placeholder word, or None
/// when it has none. The lexers read an unquoted `$(` ... `)` as words and operators, so the simple command around
/// it ended at the `)`: `cat $(true) .env` and `rm -rf $(true) /srv/x` left their last arguments unchecked (in the
/// Python guard too). Its bodies are checked on their own (`substitutions`). A body that only prints words
/// (`printed_words`) is replaced by them instead. Newline pass only.
fn flatten_substitutions(command: &str) -> Option<String> {
    let chars: Vec<char> = command.chars().collect();
    let spans = substitution_spans(&chars);
    if spans.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(command.len());
    let mut at = 0;
    for s in spans {
        out.extend(&chars[at..s.whole.start]);
        let body: String = chars[s.body.clone()].iter().collect();
        match printed_words(&body) {
            Some(words) => out.push_str(&words),
            None => out.push_str("__substitution__"),
        }
        at = s.whole.end;
    }
    out.extend(&chars[at..]);
    Some(out)
}

/// Where an outermost substitution sits: the whole `$(...)` or `` `...` ``, and its body (char indices).
struct SubSpan {
    whole: std::ops::Range<usize>,
    body: std::ops::Range<usize>,
}

/// The outermost substitutions in `chars`, in order (see `substitutions`). An unclosed one is left out.
fn substitution_spans(chars: &[char]) -> Vec<SubSpan> {
    #[derive(Clone, Copy, PartialEq)]
    enum F {
        Code,
        /// Start, open `(` count, open `case` count.
        Sub(usize, u32, u32),
        Tick(usize),
        Single,
        Double,
        AnsiC,
    }
    // Only the outermost substitutions: checking one finds those nested in it, so returning every level would check
    // each nested body once per level around it (work doubling per level).
    let outermost = |stack: &[F]| !stack.iter().any(|f| matches!(f, F::Sub(..) | F::Tick(_)));
    let mut stack = vec![F::Code];
    let mut out: Vec<SubSpan> = Vec::new();
    let mut comments = Comments::default();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match *stack.last().unwrap_or(&F::Code) {
            F::Single => {
                if c == '\'' {
                    stack.pop();
                }
            }
            F::AnsiC => {
                if c == '\\' {
                    i += 1;
                } else if c == '\'' {
                    stack.pop();
                }
            }
            F::Double => {
                if c == '\\' {
                    i += 1;
                } else if c == '"' {
                    stack.pop();
                } else if c == '$' && next == Some('(') {
                    stack.push(F::Sub(i + 2, 0, 0));
                    i += 1;
                } else if c == '`' {
                    stack.push(F::Tick(i + 1));
                }
            }
            top => {
                match c {
                    '\\' => i += 1,
                    _ if comments.starts(chars, i) => {
                        while i < chars.len() && chars[i] != '\n' {
                            i += 1;
                        }
                        continue;
                    }
                    '\'' => stack.push(F::Single),
                    '"' => stack.push(F::Double),
                    '$' if next == Some('\'') => {
                        stack.push(F::AnsiC);
                        i += 1;
                    }
                    '$' if next == Some('(') => {
                        stack.push(F::Sub(i + 2, 0, 0));
                        i += 1;
                    }
                    '`' => {
                        if let F::Tick(start) = top {
                            stack.pop();
                            if outermost(&stack) {
                                out.push(SubSpan {
                                    whole: start - 1..i + 1,
                                    body: start..i,
                                });
                            }
                        } else {
                            stack.push(F::Tick(i + 1));
                        }
                    }
                    '(' => {
                        if let Some(F::Sub(_, depth, _)) = stack.last_mut() {
                            *depth += 1;
                        }
                    }
                    ')' => match stack.last_mut() {
                        Some(F::Sub(_, depth, _)) if *depth > 0 => *depth -= 1,
                        // A case pattern's `)` (`$(case $x in a) ...;; esac)`), not the end of the substitution.
                        Some(F::Sub(_, _, cases)) if *cases > 0 => {}
                        Some(F::Sub(start, _, _)) => {
                            let start = *start;
                            stack.pop();
                            if outermost(&stack) {
                                out.push(SubSpan {
                                    whole: start - 2..i + 1,
                                    body: start..i,
                                });
                            }
                        }
                        _ => {}
                    },
                    c if c.is_ascii_alphabetic()
                        && (i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_')) =>
                    {
                        // `case` and `esac` words inside a `$(...)`: a pattern's `)` doesn't close it.
                        let end = (i..chars.len())
                            .find(|&k| !(chars[k].is_alphanumeric() || chars[k] == '_'))
                            .unwrap_or(chars.len());
                        let word: String = chars[i..end].iter().collect();
                        if let Some(F::Sub(_, _, cases)) = stack.last_mut() {
                            if word == "case" {
                                *cases += 1;
                            } else if word == "esac" && *cases > 0 {
                                *cases -= 1;
                            }
                        }
                        i = end;
                        continue;
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }
    out
}

/// Returns the block reason from `check_mode`, unless the check is of a server's commands (through SSM) and the
/// rule doesn't hold there (`ssm::applies`): then the rest of the command is still checked.
macro_rules! block {
    ($r:expr) => {{
        let r: String = $r;
        if ssm::applies(rule_of(&r)) {
            return Ok(Some(r));
        }
    }};
}

/// The reason to block `command`, if any. Err is a crash (blocks).
///
/// Two passes over the whole command: first reading a newline as a space, as the Python guard did, so a command it
/// blocked keeps its reason; then, if that passed, with newlines as separators. Each pass recurses in its own mode,
/// and a work budget (`MAX_CHECKS`) bounds the whole check.
pub fn check(command: &str, cwd: &Cwd, depth: usize) -> Result<Option<String>, Crash> {
    if depth == 0 {
        STARTED.with(|t| t.set(Some(std::time::Instant::now())));
        MOVED.with(|m| m.borrow_mut().clear());
        let first = check_from_top(command, cwd)?;
        // A piece read later (a script file, interpreter code) may move something in that an earlier piece deletes:
        // with any move found, check once more knowing them all from the start, within the same deadline.
        if first.is_some() || MOVED.with(|m| m.borrow().is_empty()) {
            return Ok(first);
        }
        return check_from_top(command, cwd);
    }
    if let Some(r) = check_mode(command, cwd, depth, false, true)? {
        return Ok(Some(r));
    }
    check_mode(command, cwd, depth, true, true)
}

/// One whole check from the top: both passes, with the per-check state reset (but `MOVED` and the clock kept).
fn check_from_top(command: &str, cwd: &Cwd) -> Result<Option<String>, Crash> {
    let depth = 0;
    {
        CHECKS.with(|c| c.set(0));
        SCRIPTS_CLEAN.with(|c| c.borrow_mut().clear());
        empty_words::reset();
        shellvals::reset();
        key_files::reset();
        CALLS_TIME.with(|t| t.set(std::time::Duration::ZERO));
        ASK.with(|a| a.borrow_mut().take());
        SPLIT.with(|s| s.borrow_mut().take());
        FOREIGN.with(|f| f.set(false));
        MERGES.with(|m| m.borrow_mut().take());
        git_rules::reset();
        secrets::reset();
    }
    if let Some(r) = check_mode(command, cwd, depth, false, true)? {
        return Ok(Some(r));
    }
    check_mode(command, cwd, depth, true, true)
}

/// Whether this check has run past `MAX_CHECK_TIME`. Long loops over a command's pieces test it as they go, and
/// the check then blocks with `deadline_reason`: work cut short must never pass.
pub(super) fn past_deadline() -> bool {
    let own = UNTIL
        .with(std::cell::Cell::get)
        .is_some_and(|t| std::time::Instant::now() > t);
    own || STARTED
        .with(std::cell::Cell::get)
        .is_some_and(|t| t.elapsed() > MAX_CHECK_TIME)
}

fn checks_reason() -> String {
    format!(
        "the command holds more nested commands, strings and scripts than the guard checks ({MAX_CHECKS}). Run it yourself with ! after reading it."
    )
}

fn deadline_reason() -> String {
    format!(
        "the command took longer to check than the guard allows ({}s). Run it yourself with ! after reading it.",
        MAX_CHECK_TIME.as_secs()
    )
}

thread_local! {
    /// The text being checked may hold words of the next line (`JoinedLines`).
    static JOINED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// What a command runs (`timeout 5 rm -rf /tmp/x`) is built from its words, so when those may be the next line's, so may
/// the words of what it runs: docs/adr/0023-words-of-the-next-line.md
struct JoinedLines(bool);

impl JoinedLines {
    fn inside() -> bool {
        JOINED.with(std::cell::Cell::get)
    }

    fn enter(joined: bool) -> Self {
        Self(JOINED.with(|j| j.replace(joined)))
    }
}

impl Drop for JoinedLines {
    fn drop(&mut self) {
        JOINED.with(|j| j.set(self.0));
    }
}

thread_local! {
    /// The next check reads one of `every_reading`'s texts, whose other readings are checked beside it.
    static WRITTEN_OUT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The time spent on texts with arguments filled in (`OwnLimit`).
    static CALLS_TIME: std::cell::Cell<std::time::Duration> = const { std::cell::Cell::new(std::time::Duration::ZERO) };
    /// When the text being checked has to be done (`OwnLimit`).
    static UNTIL: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
    /// This check and all it leads to are read as written (`AsWritten`).
    static AS_WRITTEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// The next check reads the command being checked, written another way.
    static REWRITTEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The most other readings of one text.
const MAX_READINGS: usize = 12;

const CALLS_CUT_SHORT: &str = "hands functions or scripts more arguments than the guard can check in time. Approve it after reading what they run.";

fn as_written() -> bool {
    AS_WRITTEN.with(std::cell::Cell::get)
}

/// Reads what follows without filling in arguments, until dropped: a text beside it has them. Otherwise each script in a
/// chain (`a.sh` runs `b.sh` runs `c.sh`) would be read twice as often as the one before.
struct AsWritten(bool);

impl AsWritten {
    fn start() -> Self {
        AsWritten(AS_WRITTEN.with(|a| a.replace(true)))
    }
}

impl Drop for AsWritten {
    fn drop(&mut self) {
        AS_WRITTEN.with(|a| a.set(self.0));
    }
}

/// How long the texts with the arguments of functions filled in may take in all, so what a long script calls can't use
/// up the time the command itself needs.
const MAX_CALLS_TIME: std::time::Duration = std::time::Duration::from_secs(3);

/// That limit, from one of these texts to its end.
struct OwnLimit {
    start: std::time::Instant,
    /// The limits around it.
    until: Option<std::time::Instant>,
    checks: usize,
}

impl OwnLimit {
    fn start() -> Self {
        let start = std::time::Instant::now();
        let left = MAX_CALLS_TIME.saturating_sub(CALLS_TIME.with(std::cell::Cell::get));
        let until = UNTIL.with(std::cell::Cell::get);
        UNTIL.with(|u| u.set(until.or(Some(start + left))));
        OwnLimit {
            start,
            until,
            checks: CHECKS.with(std::cell::Cell::get),
        }
    }

    /// Whether `found`, the reason the check gave, is only that it was cut short.
    fn over(self, found: Option<&str>) -> bool {
        let many = CHECKS.with(std::cell::Cell::get) > MAX_CHECKS;
        // The command's own checks go on from where they were: this part has its time limit.
        CHECKS.with(|c| c.set(self.checks));
        found.is_some_and(|r| r == deadline_reason() || many && r == checks_reason())
    }
}

impl Drop for OwnLimit {
    fn drop(&mut self) {
        UNTIL.with(|u| u.set(self.until));
        if self.until.is_none() {
            CALLS_TIME.with(|t| t.set(t.get() + self.start.elapsed()));
        }
    }
}

/// How else a shell may read a text.
#[derive(Default)]
struct Readings {
    /// The commands in its `<(...)`.
    processes: Vec<command_start::Process>,
    /// It, written out, and whether with the arguments of its functions, where a `$1` left over isn't known.
    others: Vec<(String, bool)>,
    /// Why a call in it asks, whatever the rules say to the text.
    ask: Option<String>,
}

/// `whole` written the other ways the shell may read it, each once: from its first word, with defaults filled in, without
/// the words that turn out empty, with the arguments of its functions filled in, and any of these together. With the
/// commands in its `<(...)`.
fn every_reading(whole: &str, typed: bool, with_calls: bool) -> Readings {
    // The other readings leave out the header of `function f { "$@"; }`.
    let typed = typed && !whole.contains("function");
    let start = command_start::read(whole);
    let mut all = vec![whole.to_string()];
    let mut calls: Vec<bool> = vec![false];
    let mut next = start.plain.into_iter().chain(start.defaults).collect();
    let mut at = 0;
    let mut ask = None;
    loop {
        let mut found: Vec<String> = std::mem::take(&mut next);
        found.extend(empty_words::reading(&all[at], typed && !calls[at]));
        let call = with_calls.then(|| arguments::reading(&all[at])).flatten();
        if let Some((text, why)) = call {
            ask = ask.or(why);
            if all.len() <= MAX_READINGS && !all.contains(&text) {
                all.push(text);
                calls.push(true);
            }
        }
        for f in found {
            if all.len() <= MAX_READINGS && !all.contains(&f) {
                all.push(f);
                calls.push(calls[at]);
            }
        }
        at += 1;
        let Some(text) = all.get(at) else { break };
        let start = command_start::read(text);
        next = start.plain.into_iter().chain(start.defaults).collect();
    }
    all.remove(0);
    Readings {
        processes: start.processes,
        others: all.into_iter().zip(calls.into_iter().skip(1)).collect(),
        ask,
    }
}

fn check_mode(
    command: &str,
    cwd: &Cwd,
    depth: usize,
    lines: bool,
    expand: bool,
) -> Result<Option<String>, Crash> {
    // Set when this check runs a rebuilt wrapper line (`RunHome::Rebuilt`); taken first, so it reaches this check only.
    let rebuilt = REBUILT.with(|r| r.borrow_mut().take());
    let written_out = WRITTEN_OUT.with(std::cell::Cell::take);
    let rewritten = REWRITTEN.with(std::cell::Cell::take);
    if depth > MAX_DEPTH {
        return Err(Crash(
            "RecursionError: maximum recursion depth exceeded".into(),
        ));
    }
    // A work budget for the whole check, so no input can make it slow enough for the hook to time out (a timed-out
    // hook doesn't block).
    let checks = CHECKS.with(|c| {
        c.set(c.get() + 1);
        c.get()
    });
    if checks > MAX_CHECKS {
        return Ok(Some(checks_reason()));
    }
    if past_deadline() {
        return Ok(Some(deadline_reason()));
    }
    // The first pass keeps the text as written, so what it stops stays stopped.
    let named = lines.then(|| zsh_equals::written_out(command)).flatten();
    let command = named.as_deref().unwrap_or(command);
    // What interpreter code in this command can read: its variables, the cwd, files it writes.
    let _frame = context::push(command, cwd_str(cwd), rewritten);
    // The text with its heredoc bodies, for rules that read code fed to an interpreter (`python3 - <<EOF`).
    let whole = command;
    let (command, shell_bodies, mut written) = split_heredocs(command, lines);
    context::add_written(&written);
    // A push, cloud write or deploy in a heredoc a shell reads (`bash <<EOF`, `cat <<EOF | sh`).
    if !ssm::server_mode() {
        if let Some(r) = shell_bodies
            .iter()
            .find_map(|b| wrapped_writes::ask_text(b))
        {
            note_ask(r);
        }
    }
    let bodies = shell_bodies.clone();
    for body in shell_bodies {
        if let Some(r) = check_mode(&body, cwd, depth + 1, lines, true)? {
            return Ok(Some(r));
        }
    }
    let lexed = if lines {
        lex_lines(&command)
    } else {
        shlex::split_python(&quote_refspec_substs(&command))
    };
    let Ok(raw) = lexed else {
        return Ok(None);
    };
    // Strings run as commands (`bash -c`, eval, here-strings, `source <(echo ...)`, `echo ... | bash`), checked
    // with every rule once the whole command has passed: a command the Python guard blocked keeps its verdict and
    // reason.
    let raw_segs = raw_segments(&raw);
    if lines && depth == 0 && !ssm::server_mode() {
        let mut no_files = |_: &str| scripts::Script::Skip;
        let mut vals = shellvals::Values::new(&command, whole, &[], &mut no_files);
        temp_deps::note(&raw, cwd_str(cwd), &mut vals);
    }
    // Variables set in the command (`c='sudo ls'; bash -c "$c"`): the command once more with their values in,
    // checked without expanding again (newline pass).
    let expanded = if lines && expand {
        expand_vars(&command, &raw)
    } else {
        None
    };
    // Each loop's words in turn (`for p in /tmp/a ~; do rm -rf "$p"; done`), checked the same way.
    let loops = if lines && expand {
        loop_variants(&command, &raw)
    } else {
        Vec::new()
    };
    // The `HOME=` each simple command runs what it runs with (`HOME=/tmp/h bash -c ...`; Rust only), per raw
    // segment and per segment.
    let raw_simple = split_simple(&raw, false);
    let raw_homes: Vec<Option<String>> = raw_simple.iter().map(|s| s.home.clone()).collect();
    // Simple commands with wrappers kept, each with the separator that ended it (`unseen`, `lookalike`).
    let raw_seps: Vec<(Vec<String>, String)> =
        raw_simple.into_iter().map(|s| (s.words, s.sep)).collect();
    // The same simple commands, for `xargs` and what feeds it (`deletes`).
    let piped = raw_seps.clone();
    let seg_simple = split_simple(&raw, true);
    let seg_homes: Vec<Option<String>> = seg_simple.iter().map(|s| s.home.clone()).collect();
    // The folder a gating `cd DIR &&` right before each simple command moved to (`gated_cd`).
    let seg_cds: Vec<Option<String>> = seg_simple.into_iter().map(|s| s.cd_dir).collect();
    let without_lookups = lines.then(|| lookups::left_out(&raw)).flatten();
    let segs = segments_with_seps(raw);
    let gate_ok = segs.iter().all(|(s, _)| gated_cd_companion(s));
    // The home what a simple command runs takes: its own `HOME=` (resolved here), else the one a rebuilt wrapper line
    // inherited; and the text that tells where this shell expanded `$HOME` and `~` first (`home_applies`).
    let home_of = |raw_home: Option<String>| -> Option<String> {
        match raw_home {
            Some(r) => resolve_home(&r),
            None => rebuilt.as_ref().and_then(|(h, _)| h.clone()),
        }
    };
    let judged_by: String = rebuilt
        .as_ref()
        .map(|(_, c)| c.clone())
        .unwrap_or_else(|| command.clone());
    // A string from this command takes the home only where this shell left `$HOME` and `~` in it alone.
    let in_command = |s: String, raw_home: Option<String>| {
        let h = home_of(raw_home)
            .filter(|_| home_applies(&judged_by, &s))
            .map(RunHome::Set);
        (s, h)
    };
    let mut nested: Vec<(String, Option<RunHome>)> = piped_scripts(&segs)
        .into_iter()
        .map(|s| (s, None))
        .collect();
    // `$(...)` and backticks, also inside double quotes (`echo "$(cat .env)"`). They run before a `HOME=` prefix
    // applies. Each is checked with the sink its place gives its output (`secrets`).
    let subs_at = nested.len();
    nested.extend(substitutions(&command).into_iter().map(|s| (s, None)));
    let subs = subs_at..nested.len();
    // Files echo/printf write, for interpreter code that reads them later in the command.
    for rs in &raw_segs {
        if let Some(w) = printed_to_file(rs) {
            context::add_written(&[w]);
        }
    }
    // What wrappers run: `timeout 9 CMD`, `ssh HOST CMD`, `docker exec C CMD`, `su -c STRING`, `find -exec CMD`.
    // The command's own values for them, read once (`outer_values`).
    let mut outer: Option<OuterValues> = None;
    let mut held: Option<held_values::Held> = None;
    for (i, rs) in raw_segs.iter().enumerate() {
        let h = home_of(raw_homes.get(i).cloned().flatten());
        // A dotenv loader's command, with the database keys of the safe test files it loads in front, so the
        // local test database exemption sees them (Rust only). Values never reach a reason.
        if let Some((files, inner)) =
            wrappers::loader_inner(rs).filter(|(_, inner)| !inner.is_empty())
        {
            let mut words: Vec<String> = Vec::new();
            for f in &files {
                if let scripts::Script::Text(t, _) =
                    read_script_cd(f, cwd, true, &cd_targets(&segs, cwd))
                {
                    if infra::test_env_name(f) && infra::env_file_safe(&t) {
                        let (vars, _) = infra::env_file_db_keys(&t);
                        words.extend(vars.into_iter().map(|(k, v)| format!("{k}={v}")));
                    }
                }
            }
            words.extend(inner);
            let r = RunHome::Rebuilt {
                home: h.clone(),
                command: judged_by.clone(),
            };
            nested.push((wrappers::shell_join(&words), Some(r)));
        }
        let mut runs = wrappers::wrapped_commands(rs);
        // A database client behind a wrapper (`docker exec`, `timeout`, `sh -c`) gets its words as this shell writes them
        // out. What isn't known stays a name there, with no value in front that a rule could trust.
        let client = held_values::runs_client(rs) && runs.iter().any(|s| s.contains('$'));
        if client {
            let held = held.get_or_insert_with(|| {
                held_values::Held::of(whole, &mut |f| match written
                    .iter()
                    .find(|(w, _)| same_path(w, f))
                {
                    Some((_, body)) => scripts::Script::Text(body.clone(), f.into()),
                    None => read_script_cd(f, cwd, true, &cd_targets(&segs, cwd)),
                })
            });
            if let Some(ways) = held.written_out(rs) {
                runs = ways
                    .iter()
                    .flat_map(|w| wrappers::wrapped_commands(w))
                    .collect();
            }
        }
        if lines && !ssm::server_mode() {
            if let Some(r) = wrapped_writes::hidden(rs, &runs) {
                note_ask(r);
            }
        }
        nested.extend(runs.into_iter().map(|s| {
            let r = RunHome::Rebuilt {
                home: h.clone(),
                command: judged_by.clone(),
            };
            // Only a wrapped command that uses a variable needs the command's own values.
            let s = if !client && s.contains('$') && wrappers::expands_on_host(rs) {
                let (vars, loops) = outer.get_or_insert_with(|| {
                    (infra::plain_vars(&command), infra::loop_lists(&command))
                });
                outer_values(vars, loops, &s) + &s
            } else {
                s
            };
            (s, Some(r))
        }));
    }
    // Scripts written and run in the same command (newline pass): `cat > run.sh <<EOF ...; bash run.sh`,
    // `echo '...' > run.sh && ./run.sh`.
    let mut disk: Vec<FileRun> = Vec::new();
    // Those whose arguments are filled in in a text beside them.
    let mut filled_scripts: Vec<String> = Vec::new();
    let input: Vec<Vec<String>> = raw_segs.iter().filter_map(|s| input_arguments(s)).collect();
    for body in bodies.iter().chain(&piped_scripts(&segs)) {
        for args in &input {
            let args: Vec<String> = args.iter().map(|a| arguments::quoted(a)).collect();
            nested.extend(
                arguments::script(body, &args, "sh")
                    .into_iter()
                    .map(|w| (w, None)),
            );
        }
    }
    // Folders the command `cd`s to, for script paths relative to them (`cd sub && bash x.sh`).
    let cds = cd_targets(&segs, cwd);
    let mut moved = moved_in(&segs, &raw_segs, cwd, &cds, 0)?;
    MOVED.with(|m| {
        let mut all = m.borrow_mut();
        for x in &moved {
            if !all.contains(x) {
                all.push(x.clone());
            }
        }
        for x in all.iter() {
            if !moved.contains(x) {
                moved.push(x.clone());
            }
        }
    });
    if lines {
        let heredocs = written.clone();
        // A script written in this command may hold this shell's expansion of `$HOME` or `~` (an unquoted heredoc,
        // `printf ~/x`): the home only applies when it names neither.
        nested.extend(
            scripts_run(&raw_segs, &raw_homes, &mut written)
                .into_iter()
                .map(|(s, h)| {
                    let h = home_of(h)
                        .filter(|_| names_home(&s) == (false, false))
                        .map(RunHome::Set);
                    (s, h)
                }),
        );
        let mut written_ways: Vec<Vec<String>> = Vec::new();
        for (file, body) in &written {
            let (ways, every) = with_arguments(&raw_segs, file, body, &[]);
            if every {
                filled_scripts.push(body.clone());
            }
            written_ways.push(ways.clone());
            nested.extend(ways.into_iter().map(|w| (w, None)));
        }
        // Script files on disk it runs (`bash scripts/x.sh`, `cat x | bash`), checked last. Their text is the
        // running shell's to expand.
        disk = files_run(&raw_segs, &raw_homes, &segs, &seg_homes, &written)
            .into_iter()
            .map(|(f, e, c, h)| (f, e, c, home_of(h)))
            .collect();
        // Scripts built at run time from a file (`bash -c "$(cat f)"`, `source <(cat f)`): read `f` the same way,
        // from the text this command writes to it when it does.
        for f in scripts::built_from_files(&command) {
            let body = written
                .iter()
                .find(|(w, _)| same_path(w, &f))
                .map(|(_, body)| body.clone())
                .or_else(|| context::written(&f));
            match body {
                Some(body) => nested.push((body, None)),
                None => disk.push((f, true, Vec::new(), None)),
            }
        }
        // A script it runs that it also writes with sed, awk, cp and the like: its text is unknown until it runs.
        let run = match without_lookups {
            Some(tokens) => {
                let segs = segments_with_seps(tokens.clone());
                files_run(&raw_segments(&tokens), &[], &segs, &[], &[])
            }
            None => files_run(&raw_segs, &[], &segs, &[], &[]),
        };
        let runs: Vec<String> = run
            .into_iter()
            .map(|(f, ..)| f)
            .chain(scripts::built_from_files(&command))
            .collect();
        if !ssm::server_mode() {
            for ((file, body), ways) in written.iter().zip(&written_ways) {
                if runs.iter().any(|f| same_path(f, file)) {
                    note_script_write(&raw_segs, file, std::iter::once(body).chain(ways));
                }
            }
        }
        if let Some((r, splits)) = unread_script(&raw_segs, &heredocs, &runs) {
            if splits {
                SPLIT.with(|s| *s.borrow_mut() = Some(r.clone()));
            }
            note_ask(r);
        }
        // A push, cloud write or deploy behind a wrapper or in a string it runs: Claude Code's ask rules miss those.
        if !ssm::server_mode() {
            if let Some(r) = raw_segs
                .iter()
                .find_map(|rs| wrapped_writes::ask(rs))
                .or_else(|| {
                    piped_scripts(&segs)
                        .iter()
                        .find_map(|l| wrapped_writes::ask_text(l))
                })
            {
                note_ask(r);
            }
        }
        // Interpreter scripts on disk (`python3 x.py`, `node x.js`, `./x.rb`): the commands their code runs.
        for (i, rs) in raw_segs.iter().enumerate() {
            let h = home_of(raw_homes.get(i).cloned().flatten());
            let runs = interp_file_commands(std::slice::from_ref(rs), cwd);
            if !ssm::server_mode() {
                if let Some(what) = runs.iter().find_map(|s| script_writes::change(s)) {
                    let (file, args) = interp_file(rs).unwrap_or_default();
                    let left = script_writes::found(&file, cwd_str(cwd))
                        .is_some_and(|canon| script_writes::left_to_others(&canon, &[args]));
                    if !left {
                        note_ask(script_writes::reason(&what, &file));
                    }
                }
            }
            nested.extend(runs.into_iter().map(|s| (s, h.clone().map(RunHome::Set))));
        }
    }
    // The first pass joins the lines, so the next one's words look like this command's. A rule on a command's own arguments
    // waits for the second pass: docs/adr/0023-words-of-the-next-line.md
    let reads_lines = lines || lex_lines(&command).is_err();
    let own_words = reads_lines || (!command.contains('\n') && !JoinedLines::inside());
    let _joined = JoinedLines::enter(!own_words);
    let segs_seps = segs.clone();
    for (k, (seg, _)) in segs.into_iter().enumerate() {
        if past_deadline() {
            return Ok(Some(deadline_reason()));
        }
        let h = seg_homes.get(k).cloned().flatten();
        nested.extend(
            nested_commands(&seg)
                .into_iter()
                .chain(ops::nested(&seg))
                .map(|s| in_command(s, h.clone())),
        );
        if let Some(r) = deletes::unknown_delete_ask(&seg) {
            note_ask(r);
            continue;
        }
        let verb = pyfs::basename(&seg[0]).to_string();
        let args = &seg[1..];
        // After a gating `cd DIR &&` a relative path is resolved against DIR alone; otherwise against the hook's cwd
        // and every `cd` target.
        let gated = seg_cds.get(k).cloned().flatten().filter(|_| gate_ok);
        let unsafe_here = |a: &str| match &gated {
            Some(d) => delete_target_unsafe(a, &Cwd::Path(d.clone()), &[]),
            None => delete_target_unsafe(a, cwd, &cds),
        };
        // Deletes that reach what this command moved or linked in from outside temp.
        let into_moved = |a: &str| -> Result<bool, Crash> {
            let bases: Vec<&str> = match &gated {
                Some(d) => vec![d.as_str()],
                None => cwd_str(cwd)
                    .into_iter()
                    .chain(cds.iter().map(String::as_str))
                    .collect(),
            };
            reaches_moved_in(a, &bases, &moved)
        };
        if verb == "sudo" {
            if !ssm::server_mode() {
                return Ok(Some(
                    "sudo is blocked: Claude never needs admin rights. Run it yourself if you must."
                        .into(),
                ));
            }
            // On a server through SSM, which runs as root already, sudo goes to the person: named after the user it
            // switches to when it names one.
            return Ok(Some(
                ssm::server_user(&seg).unwrap_or_else(|| ssm::server_sudo_reason(&seg)),
            ));
        }
        if let Some(r) = rust_anything_reason(&seg) {
            block!(r);
        }
        if let Some(r) = ok_run_reason(&seg) {
            block!(r);
        }
        if !ssm::server_mode() {
            if let Some(r) = skills_cli::reason(&seg, lines) {
                block!(r);
            }
        }
        if own_words && verb == "rm" {
            let flags: Vec<&String> = args.iter().filter(|a| a.starts_with('-')).collect();
            let short: String = flags
                .iter()
                .filter(|f| !f.starts_with("--"))
                .map(|f| f.chars().skip(1).collect::<String>())
                .collect();
            let has = |f: &str| flags.iter().any(|x| x.as_str() == f);
            if (short.contains('r') || short.contains('R') || has("--recursive"))
                && (short.contains('f') || has("--force"))
            {
                let mut seen = HashSet::new();
                let mut bad = Vec::new();
                let mut moved_bad = Vec::new();
                let mut operands = false;
                for (i, a) in args.iter().enumerate() {
                    // A redirect's target (`2>/dev/null`, `> out.log`) is a file the shell opens, not one rm
                    // deletes (Rust only: the Python guard listed it as a path).
                    if i > 0 && is_redirect_op(&args[i - 1]) {
                        continue;
                    }
                    if !operands && a == "--" {
                        operands = true;
                        continue;
                    }
                    // `2>/dev/null` splits into `2`, `>`, `/dev/null`: the `2` is the redirect's fd.
                    let fd = a.bytes().all(|b| b.is_ascii_digit())
                        && args.get(i + 1).is_some_and(|n| is_redirect_op(n));
                    if (!operands && a.starts_with('-')) || is_redirect_word(a) || fd {
                        continue;
                    }
                    if !seen.insert(a.clone()) {
                        continue;
                    }
                    if unsafe_here(a)? {
                        bad.push(a.clone());
                    } else if into_moved(a)? {
                        moved_bad.push(a.clone());
                    }
                }
                if !moved_bad.is_empty() && bad.is_empty() {
                    block!(moved_in_reason(&moved_bad));
                }
                if !bad.is_empty() {
                    block!(format!(
                        "recursive force delete outside temp dirs ({}). Move it to the Trash instead (`trash <path>`, recoverable), or use an absolute path inside $TMPDIR or /tmp. If it must be deleted for good, ask the user to run it after checking the path.",
                        bad.join(", ")
                    ));
                }
            }
        }
        if verb == "find" {
            if let Some(starts) = find_delete_starts(args) {
                let mut bad = Vec::new();
                for s in &starts {
                    if unsafe_here(s)? && !bad.contains(s) {
                        bad.push(s.clone());
                    }
                }
                if bad.is_empty() {
                    let mut moved_bad = Vec::new();
                    for s in &starts {
                        if into_moved(s)? && !moved_bad.contains(s) {
                            moved_bad.push(s.clone());
                        }
                    }
                    if !moved_bad.is_empty() {
                        block!(moved_in_reason(&moved_bad));
                    }
                    // `find -L` / `-follow` walks through symlinks, so it deletes what they lead to.
                    if args.iter().any(|a| a == "-L" || a == "-follow") {
                        let bases: Vec<String> = match &gated {
                            Some(d) => vec![d.clone()],
                            None => cwd_str(cwd)
                                .into_iter()
                                .map(str::to_string)
                                .chain(cds.iter().cloned())
                                .collect(),
                        };
                        let bases: Vec<&str> = bases.iter().map(String::as_str).collect();
                        let mut follow_bad = Vec::new();
                        for st in &starts {
                            let Some(reals) = real_paths(st, &bases)? else {
                                follow_bad.push(st.clone());
                                continue;
                            };
                            for r in reals {
                                let r = r.trim_end_matches('/').to_string();
                                let made_here = moved
                                    .iter()
                                    .any(|m| m.path == r || m.path.starts_with(&format!("{r}/")));
                                let out = match tree_links(&r) {
                                    Some(links) => {
                                        let mut any = false;
                                        for (rel, t) in &links {
                                            let at = if rel.is_empty() {
                                                r.clone()
                                            } else {
                                                format!("{r}/{rel}")
                                            };
                                            any |= link_leads_out(&at, t)?;
                                        }
                                        any
                                    }
                                    None => true,
                                };
                                if (made_here || out) && !follow_bad.contains(st) {
                                    follow_bad.push(st.clone());
                                }
                            }
                        }
                        if !follow_bad.is_empty() {
                            block!(format!(
                                "recursive force delete by find -L outside temp dirs (from {}): find follows symlinks there that lead outside temp, or it can't tell, so the delete would reach what they point to. Drop -L / -follow (find then deletes the links, not their targets), or delete by absolute path.",
                                follow_bad.join(", ")
                            ));
                        }
                    }
                }
                if !bad.is_empty() {
                    block!(format!(
                        "recursive force delete by find outside temp dirs (from {}). Use `-exec trash {{}} +` instead of deleting (recoverable), or start from an absolute path inside $TMPDIR or /tmp. If it must be deleted for good, ask the user to run it after checking what it matches.",
                        bad.join(", ")
                    ));
                }
            }
        }
        if let Some(r) = git_rules::push_block(&seg).filter(|_| own_words) {
            block!(r);
        }
        if own_words
            && ["grep", "egrep", "fgrep"].contains(&verb.as_str())
            && args
                .iter()
                .filter(|a| {
                    a.starts_with('-') && !a.starts_with("--include") && !a.starts_with("--exclude")
                })
                .any(|a| {
                    ["-r", "-R", "--recursive", "--dereference-recursive"].contains(&a.as_str())
                        || dash_letters_contain(a, &['r', 'R'])
                })
        {
            block!("recursive grep also reads .env files. Use rg (skips hidden and gitignored files) or the Grep tool.".into());
        }
        if own_words
            && verb == "rg"
            && args.iter().any(|a| {
                ["--hidden", "--no-ignore", "-uu", "-uuu", "-."].contains(&a.as_str())
                    || a.starts_with("--no-ignore")
            })
            && !rg_excludes_env(args)
        {
            block!("rg with --hidden/--no-ignore also reads .env files. Run plain rg, or exclude them with -g '!.env*'.".into());
        }
        // `case WORD in PATTERN)`: the word and patterns are matched as text, not read; `for NAME in WORDS` (and
        // select) only names them, and what the body does with NAME is checked through `expand_vars` (Rust only).
        if !contains(ENV_SAFE_VERBS, &verb) && !matches!(verb.as_str(), "case" | "for" | "select") {
            let written = not_read_indices(&verb, args);
            let mut secret: Vec<String> = Vec::new();
            for (i, a) in args.iter().enumerate() {
                if written.contains(&i) {
                    continue;
                }
                let after_eq = a.split_once('=').map(|(_, v)| v).unwrap_or(a);
                if after_eq.starts_with('!') {
                    continue;
                }
                if is_secret_env(a) || glob_hits_secret(a, cwd, depth + 1)? {
                    secret.push(a.clone());
                }
            }
            // A dotenv loader (`dotenv -e F -- CMD`, also through npx): its default file is `.env`, a read; a test file
            // it names (`.env.test`, `.env.testing`, `.env.ci`) whose contents hold nothing secret-looking isn't
            // (`infra::env_file_safe`). Rust only.
            let (tool, targs) = infra::tool_words(&seg);
            if wrappers::LOADERS.contains(&tool) {
                let mut loader = vec![tool.to_string()];
                loader.extend(targs.iter().cloned());
                if let Some((files, _)) = wrappers::loader_inner(&loader) {
                    if files.is_empty() && !secret.iter().any(|f| f == ".env") {
                        secret.push(".env".into());
                    }
                    secret.retain(|f| {
                        !(files.contains(f)
                            && infra::test_env_name(f)
                            && matches!(
                                read_script_cd(f, cwd, true, &cds),
                                scripts::Script::Text(ref t, _) if infra::env_file_safe(t)
                            ))
                    });
                }
            }
            // `git add` of a test file (`.env.test`, `.env.testing`, `.env.ci`) whose contents hold nothing
            // secret-looking stages it without printing it; a real secrets file stays blocked (Rust only).
            if verb == "git" && git_subcommand(args).is_some_and(|(_, s)| s == "add") {
                let base = args
                    .windows(2)
                    .find(|w| w[0] == "-C")
                    .map(|w| w[1].as_str())
                    .filter(|d| !d.contains('$'));
                let in_c = args.iter().any(|a| a == "-C");
                secret.retain(|f| {
                    let path = match base {
                        _ if f.starts_with('/') => f.clone(),
                        Some(d) => format!("{}/{f}", d.trim_end_matches('/')),
                        None if in_c => return true,
                        None => f.clone(),
                    };
                    !(infra::test_env_name(f)
                        && matches!(
                            read_script_cd(&path, cwd, true, &cds),
                            scripts::Script::Text(ref t, _) if infra::env_file_safe(t)
                        ))
                });
            }
            // Creating a .env from a template (`cp .env.example .env`) writes it without reading it.
            if (verb == "cp" || verb == "install")
                && !args.is_empty()
                && secret.len() == 1
                && secret[0] == args[args.len() - 1]
            {
                let last: Vec<char> = args[args.len() - 1].chars().collect();
                if expand_braces(&last, 256, depth + 1)?.len() == 1 {
                    secret.clear();
                }
            }
            // On a server (through SSM), a read whose values never reach the output is allowed: the reader itself
            // keeps only names or counts (`cut -s -d= -f1 .env`, `wc -l .env`), or the pipeline after it reaches,
            // through pass-through stages only, a stage that does (`grep = .env | cut -d= -f1`, `… | sha256sum`;
            // `secrets::server_consumer`).
            let redacted = ssm::server_mode() && {
                let mut rest = segs_seps[k..].iter();
                let reader = rest.next();
                let mut consumed =
                    reader.is_some_and(|(seg, _)| secrets::server_consumer(seg, false));
                let mut eq = reader.is_some_and(|(seg, _)| secrets::eq_after(seg, false));
                let mut sep = reader.map_or("", |(_, s)| s.as_str()).to_string();
                while !consumed && (sep == "|" || sep == "|&") {
                    let Some((next, s)) = rest.next() else { break };
                    if secrets::server_consumer(next, eq) {
                        consumed = true;
                    } else if !secrets::passes_in(next, eq) {
                        break;
                    }
                    eq = secrets::eq_after(next, eq);
                    sep = s.clone();
                }
                consumed
            };
            if !secret.is_empty() && !redacted {
                block!(env_read_reason(&secret.join(", ")));
            }
        }
    }
    // Rust only: `… | xargs rm -rf` on input the guard can't see, and recursive changes to system folders
    // (`deletes`); what an xargs runs with input it can see is checked with the nested commands.
    if own_words && piped.iter().any(|(s, _)| pyfs::basename(&s[0]) == "xargs") {
        let (lines, block) = deletes::xargs_commands(&piped, cwd, &cds)?;
        if let Some(r) = block {
            block!(r);
        }
        nested.extend(lines.into_iter().map(|l| (l, None)));
    }
    if own_words {
        if let Some(r) = deletes::system_files_reason(&segs_seps, cwd, &cds)? {
            block!(r);
        }
    }
    // Rust only: key and credential files, and commands that print an auth token (`key_files`).
    if let Some(r) = key_files::key_file_reason(&segs_seps, &command, cwd, &cds, depth)? {
        block!(r);
    }
    // Rust only: secret manager values and auth tokens printed straight through, and secrets sent off the machine
    // (`secrets`).
    let sink = secrets::current();
    let level = secrets::Level::new(&command, whole, lines);
    if let Some(l) = &level {
        if let Some(r) = secrets::printer_reason(l, sink) {
            block!(r);
        }
        if let Some(r) = secrets::upload_reason(l, cwd, &cds, depth)? {
            block!(r);
        }
    }
    // Rust only: privileged-command shadows, setuid and setgid modes, and login file changes (`persist`).
    if let Some(r) = own_files::away_start(&segs_seps) {
        block!(r);
    }
    if let Some(r) = persist::block_reason(&segs_seps, &command, cwd, &cds)? {
        block!(r);
    }
    let mut sub_sinks = level
        .as_ref()
        .map(|l| l.substitution_sinks(sink))
        .unwrap_or_default();
    let used_wrapped = level
        .as_ref()
        .map(|l| secrets::used_wrapped(l, sink))
        .unwrap_or_default();
    sub_sinks.extend(used_wrapped);
    let captures = secrets::Captures::new(&command, &sub_sinks);
    let only_captured = |inner: &str| captures.as_ref().is_some_and(|c| c.holds_only(inner));
    // Rust only: environment dumps block; downloaded scripts, secret-looking prints and git commands that would lose
    // work ask, unless another rule blocks.
    if let Some(r) = fetch_env::env_dump(&segs_seps, &raw_segs, whole) {
        block!(r);
    }
    if let Some(r) =
        env_code::dump(&segs_seps, whole).or_else(|| env_code::xargs_env_file(&raw_segs))
    {
        block!(r);
    }
    if let Some(r) = disk_wipe::reason(&segs_seps, &command) {
        block!(r);
    }
    if let Some(r) = lookalike::reason(&raw_seps, &command) {
        block!(r);
    }
    if let Some(r) = revshell::reason_for(&segs_seps, &command, whole) {
        block!(r);
    }
    // Scripts decoded from base64 written in the command (`echo LIT | base64 -d | sh`) are checked with every rule
    // instead of asking.
    let (unseen_ask, decoded) = unseen::ask(&raw_seps, &command, whole);
    nested.extend(decoded.into_iter().map(|s| (s, None)));
    // A rule that stops early at the deadline found nothing; that must not pass.
    if past_deadline() {
        return Ok(Some(deadline_reason()));
    }
    for r in [
        unseen_ask,
        unseen::hidden_chars(&command),
        // Captured (`export MYSQL_PWD=$(docker exec db printenv MYSQL_ROOT_PASSWORD)`), the value isn't printed.
        (reads_lines && sink == secrets::Sink::Terminal)
            .then(|| {
                fetch_env::secret_print(&segs_seps, |_, seg| {
                    !only_captured(&wrappers::shell_join(seg))
                })
            })
            .flatten(),
        // Captured (`held=$(node -p process.env.X_TOKEN)`), the value isn't printed.
        (reads_lines && sink == secrets::Sink::Terminal)
            .then(|| {
                env_code::secret(&segs_seps, whole, |seg| {
                    !only_captured(&wrappers::shell_join(seg))
                })
            })
            .flatten(),
    ]
    .into_iter()
    .flatten()
    {
        note_ask(r);
    }
    // Database drops and cloud deletes ask; SQL files the command feeds a client are read as scripts are, or taken
    // from a heredoc this command writes them with.
    let mut read_sql = |f: &str| match written.iter().find(|(w, _)| same_path(w, f)) {
        Some((_, body)) => scripts::Script::Text(body.clone(), std::path::PathBuf::from(f)),
        None => read_script_cd(f, cwd, true, &cds),
    };
    if let Some(r) = infra::flush_block(&segs_seps, whole, &mut read_sql) {
        block!(r);
    }
    // Repository deletes, unpublishes, shutdowns (`ops`) and SSM commands with a user (`ssm`) block.
    if let Some(what) = ops::merges(&segs_seps) {
        MERGES.with(|m| *m.borrow_mut() = Some(what));
    }
    if let Some(r) = ops::block(&segs_seps, &command)
        .or_else(|| segs_seps.iter().find_map(|(seg, _)| ssm::user_block(seg)))
        .or_else(|| {
            ssm::server_mode()
                .then(|| {
                    ops::auth_keys_change(&segs_seps)
                        .or_else(|| ops::server_damage(&segs_seps))
                        .or_else(|| segs_seps.iter().find_map(|(seg, _)| ssm::server_user(seg)))
                        .or_else(|| ssm::decoded_file_run(&command, &segs_seps))
                })
                .flatten()
        })
    {
        block!(r);
    }
    for r in [
        reads_lines
            .then(|| infra::db_drop(&segs_seps, whole, &mut read_sql))
            .flatten(),
        infra::cloud_delete(&segs_seps, &command),
        own_files::ask_reason(&raw_seps, &command, cwd, &cds),
        persist::ask_reason(&segs_seps, &command, cwd, &cds),
        ops::ask(&segs_seps, &seg_homes, &command, cwd_str(cwd)),
    ]
    .into_iter()
    .flatten()
    {
        note_ask(r);
    }
    // git runs in the folder the `cd`s before it lead to: after `cd X && ...` only X; after `cd X; ...` (the cd may
    // fail) X or the folder before. `GIT_DIR=` and the like name another repository: then it can't be checked.
    let env_repo = [
        "GIT_DIR=",
        "GIT_WORK_TREE=",
        "GIT_INDEX_FILE=",
        "GIT_COMMON_DIR=",
    ]
    .iter()
    .any(|v| command.contains(v));
    let mut here: Vec<String> = cwd_str(cwd).map(shell_cd::start).unwrap_or_default();
    // `W=/abs/tree; cd $W && git …`: the folder from the command's own assignments (`shellvals`).
    let mut no_files = |_: &str| scripts::Script::Skip;
    let cd_var = segs_seps.iter().any(|(s, _)| {
        matches!(s.first().map(String::as_str), Some("cd" | "pushd" | "git"))
            && s.iter().any(|a| a.contains('$'))
    });
    let mut vals =
        cd_var.then(|| shellvals::Values::new(&command, whole, &segs_seps, &mut no_files));
    // A whole-tree `git stash` and the folders it ran in, when the next command follows it with `&&`.
    let mut stashed: Option<(git_rules::Stashed, Vec<String>)> = None;
    // A `git diff … > FILE` and the folders it ran in, when the next command follows it with `&&`.
    let mut diff_saved: Option<(git_rules::DiffSaved, Vec<String>)> = None;
    for (k, (seg, sep)) in segs_seps.iter().enumerate() {
        if past_deadline() {
            return Ok(Some(deadline_reason()));
        }
        let tee = is_pipe(sep)
            .then(|| segs_seps.get(k + 1).map(|(s, _)| s.as_slice()))
            .flatten();
        // On a server the folders are its own: nothing to run `git status` in here, so it can't be checked.
        let dirs: &[String] = if ssm::server_mode() { &[] } else { &here };
        if let Some(dest) = git_rules::created_tree(seg) {
            let dest = vals.as_mut().and_then(|v| v.path(&dest)).unwrap_or(dest);
            let dest = home_path(&dest);
            for h in here.iter().filter(|_| !dest.contains(['$', '`', '*', '?'])) {
                git_rules::note_created(if dest.starts_with('/') {
                    dest.clone()
                } else {
                    format!("{}/{dest}", h.trim_end_matches('/'))
                });
            }
        }
        // `claude-guard worktree new NAME`: a fresh checkout, like `git worktree add`.
        if let Some(name) = git_rules::guard_worktree_new(seg) {
            for h in &here {
                if let Some(root) = git_rules::main_root(h) {
                    git_rules::note_created(format!("{root}/.claude/worktrees/{name}"));
                }
            }
        }
        if let Some(dest) = git_rules::worktree_dest(seg) {
            let dest = vals.as_mut().and_then(|v| v.path(&dest)).unwrap_or(dest);
            match git_rules::worktree_place(seg, &home_path(&dest), dirs) {
                Some(git_rules::Place::Block(r)) => return Ok(Some(r)),
                Some(git_rules::Place::Ask(r)) => note_ask(r),
                None => {}
            }
        }
        let saved = stashed
            .as_ref()
            .filter(|(_, at)| !env_repo && *at == here)
            .map(|(s, _)| s);
        let diffed = diff_saved
            .as_ref()
            .filter(|(_, at)| !env_repo && *at == here)
            .map(|(s, _)| s);
        // `W=…; git -C $W …`: the folders from the command's own assignments.
        let resolved = vals.as_mut().map(|v| git_dirs_resolved(seg, v));
        let seg = resolved.as_deref().unwrap_or(seg);
        if let Some(r) = git_rules::ask(seg, tee, dirs, env_repo, &command, saved, diffed) {
            note_ask(r);
        }
        // A push to a deploy branch or a tag asks; deleting a protected branch blocks.
        if own_words && !ssm::server_mode() {
            let switches = segs_seps[..k].iter().any(|(s, _)| {
                s.first().is_some_and(|v| pyfs::basename(v) == "git")
                    && s.iter().any(|w| {
                        matches!(
                            w.as_str(),
                            "checkout" | "switch" | "rebase" | "worktree" | "stash"
                        )
                    })
            });
            match git_rules::push_target(seg, if env_repo { &[] } else { dirs }, switches) {
                Some(git_rules::PushRule::Block(r)) => return Ok(Some(r)),
                Some(git_rules::PushRule::Ask(r)) => note_ask(r),
                None => {}
            }
        }
        diff_saved = (sep == "&&")
            .then(|| git_rules::diff_saves(seg))
            .flatten()
            .map(|s| (s, here.clone()));
        stashed = (sep == "&&")
            .then(|| git_rules::stash_saves(seg))
            .flatten()
            .map(|s| (s, here.clone()));
        let seg = seg.strip_prefix(&["builtin".to_string()]).unwrap_or(seg);
        if seg.first().is_some_and(|w| MOVES.contains(&w.as_str())) {
            if let Some(dir) = seg[1..].iter().find(|a| !a.starts_with('-')) {
                let resolved = vals.as_mut().and_then(|v| v.path(dir));
                let p = home_path(resolved.as_deref().unwrap_or(dir));
                let mut to: Vec<String> = Vec::new();
                for f in here.iter().flat_map(|h| shell_cd::all(h, &p)) {
                    if !to.contains(&f) {
                        to.push(f);
                    }
                }
                if sep == "&&" {
                    here = to;
                } else {
                    here.extend(to);
                    here.dedup();
                }
            }
        }
    }
    // Commands sent to servers through SSM: every rule, as the server runs them (newline pass).
    if lines && command.contains("ssm") {
        for sent in ssm::sent(&segs_seps, &command, whole, &mut read_sql) {
            for p in sent.payloads {
                match p {
                    // A rewritten copy of the command (variables put in, substitutions flattened) loses what the
                    // payload was read from: only the command as written asks.
                    ssm::Payload::Unreadable(_) if ssm::in_variant() => {}
                    ssm::Payload::Unreadable(why) => {
                        note_ask(ssm::unreadable_reason(&sent.what, &why))
                    }
                    ssm::Payload::Text(t) => {
                        if let Some(r) = check_server(&t, depth)? {
                            return Ok(Some(ssm::server_reason(&sent.what, &r)));
                        }
                        if let Some(r) = ssm::shell_socket(&sent.what, &t) {
                            return Ok(Some(r));
                        }
                    }
                }
            }
        }
    }
    let Readings {
        processes,
        others,
        ask,
    } = match (lines && expand, written_out) {
        (false, _) => Default::default(),
        (true, true) => Readings {
            processes: command_start::read(whole).processes,
            ..Default::default()
        },
        (true, false) => every_reading(whole, depth == 0 && !scripts::inside(), !as_written()),
    };
    if let Some(r) = ask.filter(|_| !ssm::server_mode()) {
        note_ask(r);
    }
    for p in &processes {
        let _sink = secrets::enter(match &p.reader {
            Some(reader) => secrets::sink_behind(reader, sink),
            None => sink,
        });
        if let Some(r) = check_mode(&p.body, cwd, depth + 1, lines, true)? {
            return Ok(Some(r));
        }
    }
    let has_calls = others.iter().any(|(_, calls)| *calls);
    for (reading, calls) in others {
        WRITTEN_OUT.with(|w| w.set(true));
        REWRITTEN.with(|r| r.set(true));
        let _variant = ssm::enter_variant();
        let own_limit = calls.then(OwnLimit::start);
        let found = check_mode(&reading, cwd, depth + 1, lines, true)?;
        if own_limit.is_some_and(|l| l.over(found.as_deref())) {
            // The command itself was read whole; only its calls weren't.
            note_ask(CALLS_CUT_SHORT.into());
        } else if let Some(r) = found {
            return Ok(Some(r));
        }
    }
    let _as_written = has_calls.then(AsWritten::start);
    // A string that doesn't parse is allowed, as the whole command is.
    for (k, (inner, home)) in nested.into_iter().enumerate() {
        if past_deadline() {
            return Ok(Some(deadline_reason()));
        }
        let _sink = if subs.contains(&k) {
            let s = sub_sinks
                .iter()
                .find(|(b, _)| *b == inner)
                .map_or(sink, |(_, s)| *s);
            Some(secrets::enter(s))
        } else if sink == secrets::Sink::Terminal && only_captured(&inner) {
            Some(secrets::enter(secrets::Sink::Capture))
        } else {
            None
        };
        // `~` and `$HOME` in it mean the home its simple command set; a rebuilt wrapper line hands it on.
        let _home = match home {
            Some(RunHome::Set(h)) => Some(context::push_home(h)),
            Some(RunHome::Rebuilt { home, command }) => {
                REBUILT.with(|r| *r.borrow_mut() = Some((home, command)));
                None
            }
            None => None,
        };
        let _as_written = filled_scripts.contains(&inner).then(AsWritten::start);
        if let Some(r) = check_mode(&inner, cwd, depth + 1, lines, true)? {
            return Ok(Some(r));
        }
    }
    if let Some(x) = expanded {
        let _variant = ssm::enter_variant();
        REWRITTEN.with(|r| r.set(true));
        if let Some(r) = check_mode(&x, cwd, depth + 1, lines, false)? {
            return Ok(Some(r));
        }
    }
    for x in loops {
        REWRITTEN.with(|r| r.set(true));
        if let Some(r) = check_mode(&x, cwd, depth + 1, lines, false)? {
            return Ok(Some(r));
        }
    }
    // The command with its substitutions as single words, so the words after one stay in its simple command
    // (`cat $(true) .env`). Rust only.
    if lines {
        if let Some(flat) = flatten_substitutions(&command) {
            let _variant = ssm::enter_variant();
            WRITTEN_OUT.with(|w| w.set(written_out));
            REWRITTEN.with(|r| r.set(true));
            if let Some(r) = check_mode(&flat, cwd, depth + 1, lines, expand)? {
                return Ok(Some(r));
            }
        }
    }
    let times_run: Vec<String> = disk.iter().map(|(f, ..)| f.clone()).collect();
    for (file, explicit, chain, home) in disk {
        let _home = home.map(context::push_home);
        // A file the command around this one wrote is run as that text (`echo … > f; bash run.sh`, where run.sh
        // runs `bash f`), not as what is on disk.
        let script = match context::written(&file) {
            Some(text) => scripts::Script::Text(text, std::path::PathBuf::from(&file)),
            None => read_script_cd(&file, cwd, explicit, &cds),
        };
        match script {
            scripts::Script::Text(text, canon) => {
                if !scripts::enter(&canon) {
                    continue; // already being checked
                }
                // `cd "$(dirname "$0")"` and the like: relative paths after it are the script's folder's.
                let text = scripts::own_dir_cds(&text, &canon);
                let mut r = Ok(None);
                let mut texts: Vec<(String, bool, bool)> = Vec::new();
                for t in filters::outputs(&chain, &text) {
                    let (ways, every) = with_arguments(&raw_segs, &file, &t, &input);
                    texts.push((t, false, every));
                    texts.extend(ways.into_iter().map(|w| (w, true, false)));
                }
                // The arguments of each run by name. One on a shell's input (`cat x.sh | bash`) has none here.
                let runs: Vec<Vec<String>> = raw_segs
                    .iter()
                    .flat_map(|rs| files_and_arguments(rs))
                    .filter(|(f, ..)| same_path(f, &file))
                    .map(|(.., args)| args)
                    .collect();
                let by_name =
                    times_run.iter().filter(|f| same_path(f, &file)).count() == runs.len();
                let runs: &[Vec<String>] = if by_name { &runs } else { &[] };
                if !ssm::server_mode() && !script_writes::left_to_others(&canon, runs) {
                    note_script_write(&raw_segs, &file, texts.iter().map(|(t, ..)| t));
                }
                for (t, given, filled_beside) in texts {
                    let key = (
                        canon.to_string_lossy().into_owned(),
                        text_hash(&t),
                        cwd_str(cwd).unwrap_or_default().to_string(),
                        context::home(),
                        format!(
                            "{lines} {} {} {} {:?}",
                            ssm::in_variant(),
                            filled_beside || as_written(),
                            ssm::server_mode(),
                            secrets::current()
                        ),
                        context::fingerprint() ^ empty_words::fingerprint().rotate_left(1),
                    );
                    if let Some(ask) = SCRIPTS_CLEAN.with(|c| c.borrow().get(&key).cloned()) {
                        if let Some(reason) = ask {
                            note_ask(reason);
                        }
                        continue;
                    }
                    let before = ASK.with(|a| a.borrow().is_some());
                    let _as_written = filled_beside.then(AsWritten::start);
                    let own_limit = given.then(OwnLimit::start);
                    r = check_mode(&t, cwd, depth + 1, lines, true);
                    let found = r.as_ref().ok().and_then(|r| r.as_deref());
                    if own_limit.is_some_and(|l| l.over(found)) {
                        note_ask(CALLS_CUT_SHORT.into());
                        r = Ok(None);
                    }
                    if !matches!(r, Ok(None)) {
                        break;
                    }
                    let raised = if before {
                        None
                    } else {
                        ASK.with(|a| a.borrow().clone())
                    };
                    SCRIPTS_CLEAN.with(|c| c.borrow_mut().insert(key, raised));
                }
                scripts::leave(&canon);
                if let Some(r) = r? {
                    return Ok(Some(r));
                }
            }
            scripts::Script::TooBig(f, _) => return Ok(Some(scripts::too_big_reason(&f))),
            scripts::Script::Skip => {}
        }
    }
    if past_deadline() {
        return Ok(Some(deadline_reason()));
    }
    Ok(None)
}

/// The reason to stop a command a server runs through SSM: a block, or what would ask here (nobody watches a
/// server). The approval noted before stays the one shown.
fn check_server(text: &str, depth: usize) -> Result<Option<String>, Crash> {
    let before = ASK.with(|a| a.borrow_mut().take());
    let r = {
        let _server = ssm::enter_server();
        check_mode(text, &Cwd::Falsy, depth + 1, true, true)
    };
    let asked = ASK.with(|a| std::mem::replace(&mut *a.borrow_mut(), before));
    Ok(r?.or(asked))
}

/// What the hook does with one input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// guard-bash's deny (JSON on stdout, exit 0); `crash` marks the fail-closed case.
    Deny {
        reason: String,
        crash: bool,
    },
    /// block-pip's block (message on stderr, exit 2).
    Pip,
    /// Allowed with a warning (a command that isn't text).
    Warn(&'static str),
    /// Claude Code asks the user to approve (JSON on stdout, exit 0). Rust only.
    Ask {
        reason: String,
    },
}

/// Note an approval reason; the first one noted in a hook call is the one shown.
fn note_ask(reason: String) {
    if !ssm::applies(rule_of(&reason)) {
        return;
    }
    if matches!(rule_of(&reason), "remote-script" | "hidden-payload") {
        FOREIGN.with(|f| f.set(true));
    }
    ASK.with(|a| {
        let mut a = a.borrow_mut();
        if a.is_none() {
            *a = Some(reason);
        }
    });
}

/// The reason a verdict needs the person: an ask, or the refusal a subagent gets in its place.
pub fn needs_the_person(v: &Verdict) -> Option<String> {
    let reason = match v {
        Verdict::Ask { reason } => reason,
        Verdict::Deny { reason, .. } => reason.strip_suffix(SUBAGENT_ASK)?,
        _ => return None,
    };
    let reason = reason.strip_prefix("claude-guard bash: ").unwrap_or(reason);
    Some(reason.trim_end().to_string())
}

/// A file that keeps the guard running, for the tools that change files without a command.
pub fn is_guard_file(path: &str) -> bool {
    own_files::file(path).is_some()
}

pub(crate) use git_rules::{ask_every_push, git_within, uncommitted};

/// A file that says what may run while the person is away.
pub fn is_away_file(path: &str) -> bool {
    own_files::file(path).is_some_and(own_files::is_away)
}

impl Verdict {
    /// A short rule id for logs: never the command or a path.
    pub fn rule(&self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Pip => "pip",
            Verdict::Warn(_) => "warn-not-text",
            Verdict::Deny { crash: true, .. } => "crash",
            Verdict::Deny { reason, .. } | Verdict::Ask { reason } => rule_of(reason),
        }
    }
}

/// Rule id from a guard-bash reason text (works for the Python guard's output too).
pub fn rule_of(reason: &str) -> &'static str {
    let r = reason
        .strip_prefix("claude-guard bash: ")
        .or_else(|| reason.strip_prefix("guard-bash: "))
        .unwrap_or(reason);
    if r.starts_with("sudo is blocked") {
        "sudo"
    } else if r.starts_with(deletes::XARGS_REASON) {
        "xargs-rm-rf"
    } else if r.starts_with("recursive force delete") {
        "rm-rf"
    } else if r.starts_with(deletes::SYSTEM_REASON) {
        "system-files"
    } else if r.starts_with(deletes::UNKNOWN_REASON) {
        "unknown-delete"
    } else if r.starts_with(disk_wipe::KERNEL_REASON) {
        "kernel-write"
    } else if r.starts_with("git push --force") {
        "git-force-push"
    } else if r.starts_with("git push --mirror") {
        "git-mirror-push"
    } else if r.starts_with("uncommitted changes would be lost") {
        "git-discard"
    } else if r.starts_with("untracked files would be deleted") {
        "git-clean"
    } else if r.starts_with("git stash clear") {
        "git-stash-clear"
    } else if r.starts_with("git worktree ") {
        "git-worktree-place"
    } else if r.starts_with("lost commits would become unrecoverable") {
        "git-history"
    } else if r.starts_with("drops or empties database data") {
        "db-drop"
    } else if r.starts_with("deletes cloud resources") {
        "cloud-delete"
    } else if r.starts_with(unseen::REMOTE_REASON) {
        "remote-script"
    } else if r.starts_with(unseen::HIDDEN_REASON) {
        "hidden-payload"
    } else if r.starts_with(crate::permit::PUBLIC_TEXT) {
        "public-text"
    } else if r.starts_with(crate::permit::OWN_COMMAND) {
        "deploy-shape"
    } else if r.starts_with(MERGE_REASON) {
        "subagent-merge"
    } else if r.starts_with(UNREAD_SCRIPT_REASON) {
        "unread-script"
    } else if r.starts_with(git_rules::PUSH_DELETE_REASON) {
        "git-protected-delete"
    } else if r.starts_with(git_rules::PUSH_DEPLOY_REASON) {
        "git-deploy-push"
    } else if r.starts_with(git_rules::PUSH_AWAY_REASON) {
        "git-away-push"
    } else if r.starts_with(git_rules::PUSH_UNKNOWN_REASON) {
        "git-push-unknown"
    } else if r.starts_with(wrapped_writes::REASON) {
        "wrapped-write"
    } else if r.starts_with(script_writes::REASON) {
        "script-write"
    } else if r.starts_with(waiter::REASON) {
        "foreground-wait"
    } else if r.starts_with(waiter::PGREP_REASON) {
        "pgrep-wait"
    } else if r.starts_with(unseen::CHARS_REASON) {
        "hidden-chars"
    } else if r.starts_with(lookalike::REASON) {
        "lookalike-host"
    } else if r.starts_with(revshell::REASON) {
        "reverse-shell"
    } else if r.contains("wipes or reformats a disk") {
        "disk-wipe"
    } else if r.starts_with("a fork bomb") {
        "fork-bomb"
    } else if r.starts_with("deletes every key in a Redis") {
        "redis-flush"
    } else if r.contains("prints every environment variable") {
        "env-dump"
    } else if r.starts_with("prints a secret-looking variable") {
        "secret-print"
    } else if r.starts_with("recursive grep") {
        "grep-recursive"
    } else if r.starts_with("rg with --hidden") {
        "rg-hidden"
    } else if r.starts_with("reading a secrets file") {
        "secret-file"
    } else if r.starts_with(key_files::KEY_REASON) {
        "key-file"
    } else if r.starts_with(key_files::TOKEN_REASON) {
        "token-print"
    } else if r.starts_with(secrets::VAULT_REASON) {
        "vault-read"
    } else if r.starts_with(secrets::UPLOAD_REASON) {
        "secret-upload"
    } else if r.starts_with(own_files::AWAY_REASON) {
        "away-start"
    } else if r.starts_with(own_files::REASON) {
        "guard-file"
    } else if r.starts_with(persist::SHADOW_REASON) {
        "command-shadow"
    } else if r.starts_with(persist::SETUID_REASON) {
        "setuid"
    } else if r.starts_with(persist::WORLD_REASON) {
        "world-writable"
    } else if r.starts_with(persist::PROFILE_REASON) {
        "shell-profile"
    } else if r.starts_with(persist::AUTH_REASON) {
        "auth-file"
    } else if r.starts_with(persist::SSH_CONFIG_REASON) {
        "ssh-config"
    } else if r.starts_with("rewrites the history") {
        "git-rewrite"
    } else if r.starts_with("changes permissions throughout a .git") {
        "git-internals"
    } else if r.starts_with("deletes a hosted repository") {
        "repo-delete"
    } else if r.starts_with("unpublishes, deprecates or yanks") {
        "package-unpublish"
    } else if r.starts_with("shuts down, restarts or suspends") {
        "system-halt"
    } else if r.starts_with("deletes hosted project data") {
        "hosted-delete"
    } else if r.starts_with("adds or changes what starts at login") {
        "startup-item"
    } else if r.starts_with("replaces or removes the user's scheduled jobs") {
        "crontab"
    } else if r.starts_with("stops or disables a system service") {
        "service-stop"
    } else if r.starts_with("deletes container volumes") {
        "container-volume"
    } else if r.starts_with("stops or removes every container") {
        "container-all"
    } else if r.starts_with("removes a running container") {
        "container-remove"
    } else if r.starts_with("deletes cluster-wide Kubernetes") {
        "cluster-delete"
    } else if r.starts_with("deletes cloud storage or backup data") {
        "storage-delete"
    } else if r.starts_with("deletes backups or snapshots") {
        "snapshot-delete"
    } else if r.starts_with("deletes secrets or a secret store") {
        "secret-store-delete"
    } else if r.starts_with("destroys server state") {
        "server-damage"
    } else if r.starts_with("runs on a server through SSM") {
        "ssm-server"
    } else if r.starts_with("runs a script it decodes to a file on a server") {
        "ssm-decoded-file"
    } else if r.starts_with("sends a server bash's own network paths") {
        "ssm-shell-socket"
    } else if r.starts_with("runs a command on a server as another user") {
        "ssm-user"
    } else if r.starts_with("runs sudo on a server") {
        "server-sudo"
    } else if r.starts_with("changes an authorized_keys file") {
        "server-auth-keys"
    } else if r.starts_with("sends commands to a server through SSM") {
        "ssm-unreadable"
    } else if r.starts_with("rust-anything ") {
        "rust-anything"
    } else if r.starts_with(skills_cli::REASON) {
        "skills-cli"
    } else if r.starts_with(temp_deps::REASON) {
        "temp-deps"
    } else if r.starts_with("zsh reads ") {
        "zsh-modifier"
    } else if r.starts_with("claude-guard bash crashed") || r.starts_with("guard-bash crashed") {
        "crash"
    } else {
        "other"
    }
}

/// The default crash log (`--crash-log` overrides it; tests point it at a temp file).
pub fn default_crash_log() -> String {
    format!("{}/.local/state/claude-guard/bash-crash.log", home())
}

/// Append which rule set crashed and the error. Never the command: it can hold secrets.
fn log_crash(path: &str, rule: &str, error: &str) {
    let record = format!(
        "--- {} claude-guard {}\nrule: {rule}\n{error}\n",
        crate::now_utc(),
        env!("CARGO_PKG_VERSION"),
    );
    crate::logfile::append(path, &record, crate::logfile::CRASH_CAP);
}

fn crash_reason(path: &str, error: &str) -> String {
    format!(
        "claude-guard bash crashed ({error}); command blocked. Details in {path}. Report it so the guard can be fixed."
    )
}

/// What `command` runs, written the ways other checks can read: zsh's `=NAME` as the command, each command from its
/// first word, without the words that turn out empty, and what stands in `<(...)`. For checks that split a command on their own, besides the command itself.
pub(crate) fn readings(command: &str) -> Vec<String> {
    let mut out = zsh_equals::readings(command);
    let texts: Vec<String> = std::iter::once(command.to_string())
        .chain(out.iter().cloned())
        .collect();
    for text in &texts {
        let Readings {
            processes, others, ..
        } = every_reading(text, true, true);
        out.extend(others.into_iter().map(|(text, _)| text));
        for p in processes {
            out.extend(readings(&p.body));
            out.push(p.body);
        }
    }
    out.dedup();
    out
}

/// The verdict for one hook input (raw stdin bytes). Never panics: a panic inside the check is a crash.
pub fn decide(input: &[u8], crash_log: &str) -> Verdict {
    temp_deps::reset();
    quiet_panic::guarded(|| decide_every_reading(input, crash_log)).unwrap_or_else(|()| {
        let e = quiet_panic::panic_error();
        log_crash(crash_log, "readings", &e);
        Verdict::Deny {
            reason: format!("claude-guard bash: {}", crash_reason(crash_log, &e)),
            crash: true,
        }
    })
}

fn decide_every_reading(input: &[u8], crash_log: &str) -> Verdict {
    let mut verdict = decide_as_written(input, crash_log);
    let Ok(mut payload) = hookio::parse_py(input) else {
        return verdict;
    };
    let command = payload["tool_input"]["command"].as_str().unwrap_or("");
    for reading in zsh_equals::readings(command) {
        if verdict != Verdict::Allow && needs_the_person(&verdict).is_none() {
            break;
        }
        payload["tool_input"]["command"] = reading.into();
        let read = decide_as_written(payload.to_string().as_bytes(), crash_log);
        if verdict == Verdict::Allow || read != Verdict::Allow && needs_the_person(&read).is_none()
        {
            verdict = read;
        }
    }
    verdict
}

fn decide_as_written(input: &[u8], crash_log: &str) -> Verdict {
    let payload = match hookio::parse_py(input) {
        Ok(v) => v,
        Err(hookio::ParseError::Invalid) => return Verdict::Allow,
        // JSON nested too deep to read blocks, like a command too deep to check: anyone can pad input that way.
        Err(hookio::ParseError::TooDeep(kind)) => {
            let e = hookio::ParseError::too_deep_text(kind);
            log_crash(crash_log, "input", &e);
            return Verdict::Deny {
                reason: format!("claude-guard bash: {}", crash_reason(crash_log, &e)),
                crash: true,
            };
        }
    };
    let Value::Object(obj) = &payload else {
        return Verdict::Allow;
    };
    let empty = Value::Object(Default::default());
    let tool_input = obj.get("tool_input").unwrap_or(&empty);
    let Value::Object(ti) = tool_input else {
        return Verdict::Allow;
    };
    let command = ti
        .get("command")
        .cloned()
        .unwrap_or(Value::String(String::new()));
    let cwd = Cwd::from_value(obj.get("cwd"));

    let result: Result<Option<String>, Crash> = if !py_truthy(&command) {
        Ok(None)
    } else {
        match &command {
            Value::String(c) => {
                let c = c.clone();
                quiet_panic::guarded(|| check(&c, &cwd, 0))
                    .unwrap_or_else(|()| Err(Crash(quiet_panic::panic_error())))
            }
            // A command that isn't text (Claude Code always sends text) can't hide a shell command: allow it with a
            // warning. Too-deep input still blocks (a crash): anyone can pad a command that way.
            _ => return Verdict::Warn(NOT_TEXT),
        }
    };
    match result {
        Ok(Some(reason)) => {
            return Verdict::Deny {
                reason: format!("claude-guard bash: {reason}"),
                crash: false,
            };
        }
        Err(Crash(e)) => {
            log_crash(crash_log, "bash-rules", &e);
            return Verdict::Deny {
                reason: format!("claude-guard bash: {}", crash_reason(crash_log, &e)),
                crash: true,
            };
        }
        Ok(None) => {}
    }
    // block-pip.sh read `.tool_input.command` with jq -r; only a string can match.
    if let Value::String(c) = &command {
        // What a command sends through SSM runs on a server, where pip is the server's business.
        if PIP.is_match(&ssm::mask(c)) || pip_in_nested(c, &cwd, 0) {
            return Verdict::Pip;
        }
        // Last, so nothing here (a panic, a slow input) can cost another rule its verdict. A panic blocks.
        match quiet_panic::guarded(|| zsh_modifier::reason(c, &cwd)) {
            Ok(Some(reason)) => {
                return Verdict::Deny {
                    reason: format!("claude-guard bash: {reason}"),
                    crash: false,
                };
            }
            Ok(None) => {}
            Err(()) => {
                let e = format!("{} in the zsh modifier check", quiet_panic::panic_error());
                log_crash(crash_log, "zsh-modifier", &e);
                return Verdict::Deny {
                    reason: format!("claude-guard bash: {}", crash_reason(crash_log, &e)),
                    crash: true,
                };
            }
        }
        match quiet_panic::guarded(|| secrets::multios_discard_reason(c)) {
            Ok(Some(reason)) => {
                return Verdict::Deny {
                    reason: format!("claude-guard bash: {reason}"),
                    crash: false,
                };
            }
            Ok(None) => {}
            Err(()) => {
                let e = format!("{} in the zsh MULTIOS check", quiet_panic::panic_error());
                log_crash(crash_log, "zsh-multios", &e);
                return Verdict::Deny {
                    reason: format!("claude-guard bash: {}", crash_reason(crash_log, &e)),
                    crash: true,
                };
            }
        }
    }
    // A wait loop in the main session's foreground: once past the 10-minute limit it runs on in the background and
    // gets duplicated. Subagents are left alone. A loop on `pgrep -f` with no time limit is denied everywhere.
    let subagent = matches!(obj.get("agent_id"), Some(Value::String(id)) if !id.is_empty());
    let background = matches!(ti.get("run_in_background"), Some(Value::Bool(true)));
    if let Value::String(c) = &command {
        let wait = quiet_panic::guarded(|| {
            waiter::pgrep_reason(c, &cwd).or_else(|| {
                if subagent || background {
                    None
                } else {
                    waiter::reason(c)
                }
            })
        });
        if let Ok(Some(reason)) = wait {
            return Verdict::Deny {
                reason: format!("claude-guard bash: {reason}"),
                crash: false,
            };
        }
    }
    if let Some(what) = MERGES.with(|m| m.borrow_mut().take()).filter(|_| subagent) {
        return Verdict::Deny {
            reason: format!(
                "claude-guard bash: {MERGE_REASON} ({what}). Report that it's ready; the main session decides on the merge."
            ),
            crash: false,
        };
    }
    if let Some(reason) = SPLIT.with(|s| s.borrow_mut().take()) {
        if !FOREIGN.with(|f| f.get()) {
            return Verdict::Deny {
                reason: format!("claude-guard bash: {reason}"),
                crash: false,
            };
        }
    }
    // No rule blocked: a noted approval reason makes Claude Code ask. A subagent's call (`agent_id` set) blocks
    // instead: its dialog pops up in the main screen with Yes preselected and can take a keystroke meant elsewhere.
    if let Some(reason) = ASK.with(|a| a.borrow_mut().take()) {
        let reason = reason.replace(SPLIT_ADVICE, UNSPLIT_ADVICE);
        let subagent = matches!(obj.get("agent_id"), Some(Value::String(id)) if !id.is_empty());
        if subagent {
            return Verdict::Deny {
                reason: format!("claude-guard bash: {reason} {SUBAGENT_ASK}"),
                crash: false,
            };
        }
        return Verdict::Ask {
            reason: format!("claude-guard bash: {reason}"),
        };
    }
    Verdict::Allow
}

/// The decision log next to the crash log: ~/.local/state/claude-guard/bash.log.
pub fn default_log(crash_log: &str) -> String {
    let dir = std::path::Path::new(crash_log)
        .parent()
        .map_or_else(|| ".".into(), |p| p.to_string_lossy().into_owned());
    format!("{dir}/bash.log")
}

/// One line in the decision log for an ask or a block; nothing for an allow. An ask keeps the command
/// (`redact::command`); a block keeps only its SHA-256, since blocked commands are the ones malware scanners
/// quarantine a file for.
pub fn log_verdict(path: &str, input: &[u8], v: &Verdict) {
    let (verdict, reason) = match v {
        Verdict::Allow | Verdict::Warn(_) => return,
        Verdict::Ask { reason } => ("ask", Some(reason.as_str())),
        Verdict::Deny { reason, .. } if reason.ends_with(SUBAGENT_ASK) => {
            ("subagent-ask", Some(reason.as_str()))
        }
        Verdict::Deny { crash: true, .. } => ("crash", None),
        Verdict::Deny { .. } | Verdict::Pip => ("block", None),
    };
    log_line(path, input, verdict, v.rule(), reason);
}

/// A line for something the person asked only to have logged (`[temp_deps]` with `mode = "log"`).
pub fn log_noted(path: &str, input: &[u8], reason: &str) {
    log_line(path, input, "log", rule_of(reason), Some(reason));
}

fn log_line(path: &str, input: &[u8], verdict: &str, rule: &str, reason: Option<&str>) {
    let payload = hookio::parse(input).unwrap_or(Value::Null);
    let field = |k: &str| {
        payload
            .get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let command = payload
        .get("tool_input")
        .and_then(|t| t.get("command"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut line = serde_json::Map::new();
    line.insert("time".into(), crate::prompt::local_time().into());
    line.insert("session_id".into(), field("session_id").into());
    line.insert("cwd".into(), field("cwd").into());
    let agent = field("agent_id");
    if !agent.is_empty() {
        line.insert("agent_id".into(), agent.into());
    }
    line.insert("verdict".into(), verdict.into());
    line.insert("rule".into(), rule.into());
    match reason {
        Some(r) => {
            let r = r.strip_prefix("claude-guard bash: ").unwrap_or(r);
            let r = r.strip_suffix(SUBAGENT_ASK).unwrap_or(r).trim_end();
            line.insert("reason".into(), crate::redact::command(r).into());
            line.insert("command".into(), crate::redact::command(command).into());
        }
        None => {
            line.insert(
                "command_sha256".into(),
                crate::repo_read::sha256_hex(command.as_bytes()).into(),
            );
        }
    }
    crate::logfile::append_retained(path, &Value::Object(line).to_string());
}

/// Print the verdict the way the hooks did; returns the exit code.
pub fn emit(v: &Verdict) -> i32 {
    match v {
        Verdict::Allow => 0,
        Verdict::Deny { reason, .. } => {
            println!("{}", hookio::deny_line(reason));
            0
        }
        Verdict::Ask { reason } => {
            println!("{}", hookio::ask_line(reason));
            0
        }
        Verdict::Pip => {
            eprintln!("{PIP_MESSAGE}");
            2
        }
        Verdict::Warn(msg) => {
            println!("{{\"systemMessage\": {}}}", hookio::py_str(msg));
            0
        }
    }
}

#[cfg(test)]
mod work_budget_tests {
    use super::*;

    /// Start a check as `check` does at depth 0, with `done` pieces already read and the clock `ago` in the past.
    fn started(done: usize, ago: std::time::Duration) {
        CHECKS.with(|c| c.set(done));
        STARTED.with(|t| t.set(std::time::Instant::now().checked_sub(ago)));
    }

    #[test]
    fn piece_limit_blocks_with_its_reason() {
        started(MAX_CHECKS, std::time::Duration::ZERO);
        let r = check_mode("ls", &Cwd::Falsy, 1, false, true).unwrap();
        assert!(
            r.as_deref()
                .is_some_and(|r| r.contains("more nested commands, strings and scripts")),
            "{r:?}"
        );
    }

    #[test]
    fn deadline_blocks_with_its_reason() {
        started(0, MAX_CHECK_TIME + std::time::Duration::from_secs(1));
        let r = check_mode("ls", &Cwd::Falsy, 1, false, true).unwrap();
        assert_eq!(r, Some(deadline_reason()));
    }

    #[test]
    fn under_both_limits_a_plain_command_passes() {
        started(MAX_CHECKS - 10, std::time::Duration::ZERO);
        assert_eq!(check_mode("ls", &Cwd::Falsy, 1, false, true).unwrap(), None);
    }
}

#[cfg(test)]
mod crash_log_tests {
    use super::*;

    #[test]
    fn log_record_holds_rule_and_error_only() {
        let log = std::env::temp_dir()
            .join(format!(
                "claude-guard-crash-unit-record-{}.log",
                std::process::id()
            ))
            .to_string_lossy()
            .into_owned();
        let _ = std::fs::remove_file(&log);
        log_crash(
            &log,
            "bash-rules",
            "RecursionError: maximum recursion depth exceeded",
        );
        let text = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert!(lines[0].starts_with("--- ") && lines[0].contains(" claude-guard "));
        assert_eq!(lines[1], "rule: bash-rules");
        assert_eq!(lines[2], "RecursionError: maximum recursion depth exceeded");
        let _ = std::fs::remove_file(&log);
    }
}
