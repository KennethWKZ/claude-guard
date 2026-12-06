//! Downloaded scripts run in the same command, and environment dumps (Rust only):
//!
//! - A download piped into a shell or interpreter (`curl … | sh`, `wget -O- … | python3`), fed to one through a
//!   substitution (`bash <(curl …)`, `sh -c "$(curl …)"`, `eval "$(curl …)"`), or saved and run in the same command
//!   (`curl -o x.sh … && bash x.sh`) asks for approval: the guard can't read what it runs.
//! - Printing every environment variable (bare `env`, `printenv`, `export -p`, `declare -x`, `set`,
//!   `/proc/*/environ`, `print(os.environ)` and the like) is blocked: `printenv NAME` gets the one value needed.
//! - Printing a variable whose name looks secret (`printenv GITHUB_TOKEN`, `echo "$API_KEY"`) asks for approval.

use std::sync::LazyLock;

use regex::Regex;

use super::{is_assignment, pyfs};

const DOWNLOADERS: &[&str] = &["curl", "wget", "fetch", "xh", "http", "https", "aria2c"];
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish"];
/// Interpreters and the options that make them run code from an argument instead of stdin.
const INTERPRETERS: &[(&str, &[&str])] = &[
    ("python", &["-c", "-m"]),
    ("python3", &["-c", "-m"]),
    ("python2", &["-c", "-m"]),
    ("perl", &["-e", "-E"]),
    ("ruby", &["-e"]),
    ("node", &["-e", "--eval", "-p", "--print"]),
    ("nodejs", &["-e", "--eval", "-p", "--print"]),
    ("deno", &["eval"]),
    ("bun", &["-e", "--eval"]),
    ("php", &["-r"]),
    ("lua", &["-e"]),
    ("osascript", &["-e"]),
    ("pwsh", &["-c", "-Command"]),
];

fn re(p: &str) -> Regex {
    // INFALLIBLE: patterns are literals checked by the tests.
    Regex::new(p).expect("valid regex")
}

/// A runner at the start of a simple command, fed a download through `<(…)`, `$(…)` or backticks.
static SUBSTITUTED: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?:^|[;&|(\n])\s*(?:(?:sudo|env|exec|command|nohup|time)\s+)*(?:\S*/)?(?:bash|sh|zsh|dash|ksh|fish|python[0-9.]*|perl|ruby|node|php|source|\.|eval)\s[^;&|\n]*?(?:<\(|\$\(|`)\s*(?:\S*/)?(?:curl|wget|fetch|xh)\b",
    )
});
/// Interpreter code that prints the whole environment.
static CODE_DUMP: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"(?:print|pprint|repr|str|json\.dumps)\s*\(\s*(?:dict\s*\(\s*)?os\.environ\s*\)",
        r"|(?:console\.(?:log|dir|info|error|table)|JSON\.stringify|util\.inspect)\s*\(\s*process\.env\s*[,)]",
        r"|\b(?:p|pp|puts|print)[ (]\s*ENV(?:\.to_h|\.inspect|\.to_a)?\s*\)?\s*(?:$|[;\n'])",
        r"|\bprint\b[^;\n]*%ENV",
        r"|(?:print_r|var_dump|var_export|json_encode)\s*\(\s*(?:\$_ENV|\$_SERVER|getenv\(\s*\))",
    ))
});
static PROC_ENVIRON: LazyLock<Regex> = LazyLock::new(|| re(r"^/proc/[^/]+/environ$"));
static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(?:^|_)(?:tokens?|keys?|pat)(?:_|$)|secret|passw(?:or)?d|credential|api_?key|access_?key|private_?key",
    )
});

fn verb(seg: &[String]) -> &str {
    seg.first().map_or("", |w| pyfs::basename(w))
}

/// Whether `seg` runs a script it reads from stdin.
fn runs_stdin(seg: &[String]) -> bool {
    let v = verb(seg);
    let args = &seg[seg.len().min(1)..];
    if matches!(v, "source" | ".") {
        return args.first().is_some_and(|a| a == "/dev/stdin" || a == "-");
    }
    let code_opts: &[&str] = if SHELLS.contains(&v) {
        &["-c"]
    } else if let Some((_, o)) = INTERPRETERS.iter().find(|(n, _)| *n == v) {
        o
    } else {
        return false;
    };
    if args.iter().any(|a| a == "-s") {
        return true;
    }
    if args.iter().any(|a| {
        code_opts.contains(&a.as_str())
            || (SHELLS.contains(&v)
                && a.starts_with('-')
                && !a.starts_with("--")
                && a[1..].contains('c'))
    }) {
        return false;
    }
    // `+o`, `+n`: a shell turning an option off, not a script name.
    let option = |a: &String| a.starts_with('-') || (SHELLS.contains(&v) && a.starts_with('+'));
    match args.iter().find(|a| !option(a) || *a == "-") {
        None => true,
        Some(a) => a == "-" || a == "/dev/stdin",
    }
}

/// The file a download saves to (`curl -o F`, `wget -O F`, `curl -O URL` -> its last path part).
fn saved_file(seg: &[String]) -> Option<String> {
    let v = verb(seg);
    let args = &seg[1..];
    let url_name = || {
        args.iter()
            .rfind(|a| a.contains("://"))
            .and_then(|u| u.split(['?', '#']).next())
            .and_then(|u| u.rsplit('/').next())
            .filter(|n| !n.is_empty())
            .map(str::to_string)
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let out_opt = match v {
            "curl" => matches!(a, "-o" | "--output"),
            "wget" => matches!(a, "-O" | "--output-document"),
            _ => false,
        };
        if out_opt {
            return args.get(i + 1).filter(|f| *f != "-").cloned();
        }
        if let Some(f) = a
            .strip_prefix("--output=")
            .or_else(|| a.strip_prefix("--output-document="))
        {
            return (f != "-").then(|| f.to_string());
        }
        if v == "curl" && (a == "-O" || a == "--remote-name") {
            return url_name();
        }
        i += 1;
    }
    (v == "wget" && !args.iter().any(|a| a.starts_with("-O") || a == "--spider"))
        .then(url_name)
        .flatten()
}

/// Whether `seg` runs `file` (as the command, or as a shell's or interpreter's script).
fn runs_file(seg: &[String], file: &str) -> bool {
    let name = pyfs::basename(file);
    if pyfs::basename(seg.first().map_or("", String::as_str)) == name {
        return true;
    }
    let v = verb(seg);
    let runner = SHELLS.contains(&v)
        || INTERPRETERS.iter().any(|(n, _)| *n == v)
        || matches!(v, "source" | ".");
    runner
        && seg[1..]
            .iter()
            .find(|a| !a.starts_with('-'))
            .is_some_and(|a| pyfs::basename(a) == name)
}

/// The approval reason when the command runs a script it downloads. `segs`: simple commands with the separator
/// that ended each; `command`: the command text.
pub(super) fn remote_script(segs: &[(Vec<String>, String)], command: &str) -> Option<String> {
    let reason = |how: &str| {
        Some(format!(
            "runs a script it downloads in the same command ({how}). Approve only if you trust the source; otherwise download it to $TMPDIR, read it, then run it."
        ))
    };
    for (k, (seg, sep)) in segs.iter().enumerate() {
        if !DOWNLOADERS.contains(&verb(seg)) {
            continue;
        }
        // Piped: the simple commands after it while each one is piped on.
        let mut piped = matches!(sep.as_str(), "|" | "|&");
        let mut j = k + 1;
        while piped && j < segs.len() {
            if runs_stdin(&segs[j].0) {
                return reason(&format!("{} | {}", verb(seg), verb(&segs[j].0)));
            }
            piped = matches!(segs[j].1.as_str(), "|" | "|&");
            j += 1;
        }
        if let Some(file) = saved_file(seg) {
            if segs[k + 1..].iter().any(|(s, _)| runs_file(s, &file)) {
                return reason(&format!("{} saves {file}, then it runs", verb(seg)));
            }
        }
    }
    SUBSTITUTED
        .is_match(command)
        .then(|| reason("a download fed to a shell"))
        .flatten()
}

/// The block reason when the command prints every environment variable. `segs`: simple commands without wrappers;
/// `raw_segs`: the same with wrappers kept (for `env` itself).
pub(super) fn env_dump(
    segs: &[(Vec<String>, String)],
    raw_segs: &[Vec<String>],
    command: &str,
) -> Option<String> {
    let reason = |what: &str| {
        Some(format!(
            "{what} prints every environment variable, secrets included, into Claude's context. Use printenv NAME for the one you need."
        ))
    };
    for rs in raw_segs {
        if let Some(at) = rs.iter().position(|w| {
            !matches!(
                w.as_str(),
                "command" | "builtin" | "exec" | "nohup" | "time"
            )
        }) {
            if pyfs::basename(&rs[at]) == "env" && env_prints(&rs[at + 1..]) {
                return reason("env");
            }
        }
    }
    for (seg, _) in segs {
        let args = &seg[seg.len().min(1)..];
        let operands = args.iter().filter(|a| !a.starts_with('-')).count();
        let opts: String = args
            .iter()
            .filter(|a| a.starts_with('-') && !a.starts_with("--"))
            .flat_map(|a| a.chars().skip(1))
            .collect();
        let dump = match verb(seg) {
            "printenv" => operands == 0,
            "export" => operands == 0 && opts.chars().all(|c| c == 'p'),
            "declare" | "typeset" => {
                operands == 0 && (opts.is_empty() || opts.contains('x') || opts.contains('p'))
            }
            "set" => args.is_empty(),
            _ => false,
        };
        if dump {
            return reason(verb(seg));
        }
        if args.iter().any(|a| PROC_ENVIRON.is_match(a)) {
            return reason("reading /proc/*/environ");
        }
    }
    // Only code an interpreter in this command runs: its arguments, or the whole text when a heredoc feeds it.
    let interpreted = segs
        .iter()
        .filter(|(s, _)| INTERPRETERS.iter().any(|(n, _)| *n == verb(s)))
        .map(|(s, _)| {
            if command.contains("<<") {
                command.to_string()
            } else {
                s[1..].join(" ")
            }
        })
        .any(|code| CODE_DUMP.is_match(&code));
    interpreted.then(|| reason("the code")).flatten()
}

/// Whether `env ARGS` prints the environment: no command after its options and assignments, and not `-i`.
fn env_prints(args: &[String]) -> bool {
    let mut i = 0;
    let mut empty = false;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-i" | "--ignore-environment" | "-" => {
                empty = true;
                i += 1;
            }
            "-u" | "--unset" | "-C" | "--chdir" | "-P" => i += 2,
            "-S" | "--split-string" => return false,
            "--" => {
                i += 1;
                break;
            }
            _ if a.starts_with("-S") || a.starts_with("--split-string=") => return false,
            _ if a.starts_with('-') => i += 1,
            _ => break,
        }
    }
    while i < args.len() && is_assignment(&args[i]) {
        i += 1;
    }
    i >= args.len() && !empty
}

/// The approval reason when the command prints a variable whose name looks secret.
pub(super) fn secret_print(segs: &[(Vec<String>, String)]) -> Option<String> {
    for (seg, _) in segs {
        let args = &seg[seg.len().min(1)..];
        let name = match verb(seg) {
            "printenv" => args
                .iter()
                .find(|a| !a.starts_with('-') && SECRET_NAME.is_match(a))
                .cloned(),
            "echo" | "printf" | "print" => args.iter().find_map(|a| printed_secret(a)),
            _ => None,
        };
        if let Some(n) = name {
            return Some(format!(
                "prints a secret-looking variable ({n}) into Claude's context. Check it is set with [ -n \"${n}\" ] instead, or approve if the value is needed."
            ));
        }
    }
    None
}

/// A secret-looking variable whose value `word` expands to (`$API_KEY`, `${TOKEN}`, `${TOKEN:-x}`); not
/// `${#TOKEN}` (its length) or `${TOKEN:+set}` (a fixed word when set).
fn printed_secret(word: &str) -> Option<String> {
    let b = word.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        let braced = b.get(j) == Some(&b'{');
        if braced {
            j += 1;
        }
        let length = b.get(j) == Some(&b'#');
        let start = j;
        while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
            j += 1;
        }
        let name = &word[start..j];
        let alt = braced && (word[j..].starts_with(":+") || word[j..].starts_with('+'));
        if !name.is_empty() && !length && !alt && SECRET_NAME.is_match(name) {
            return Some(name.to_string());
        }
        i = j.max(i + 1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn patterns_compile() {
        let _ = (&*SUBSTITUTED, &*CODE_DUMP, &*PROC_ENVIRON, &*SECRET_NAME);
    }

    #[test]
    fn printed_secret_skips_length_and_alternate_forms() {
        assert_eq!(printed_secret("$GITHUB_TOKEN"), Some("GITHUB_TOKEN".into()));
        assert_eq!(
            printed_secret("key=${API_KEY:-none}"),
            Some("API_KEY".into())
        );
        assert_eq!(printed_secret("${#API_KEY}"), None);
        assert_eq!(printed_secret("${API_KEY:+set}"), None);
        assert_eq!(printed_secret("$HOME/$PWD"), None);
        assert_eq!(
            printed_secret("$STRIPE_KEY_LIVE"),
            Some("STRIPE_KEY_LIVE".into())
        );
        assert_eq!(printed_secret("$TOKENIZERS_PARALLELISM"), None);
    }

    #[test]
    fn env_prints_only_without_a_command() {
        assert!(env_prints(&w("")));
        assert!(env_prints(&w("-0")));
        assert!(env_prints(&w("FOO=1")));
        assert!(!env_prints(&w("FOO=1 make")));
        assert!(!env_prints(&w("-i")));
        assert!(!env_prints(&w("-S make\\ test")));
        assert!(!env_prints(&w("-u X cmd")));
    }

    #[test]
    fn runs_stdin_by_runner() {
        assert!(runs_stdin(&w("sh")));
        assert!(runs_stdin(&w("bash -s -- --flag")));
        assert!(runs_stdin(&w("python3 -")));
        assert!(!runs_stdin(&w("bash -c true")));
        assert!(!runs_stdin(&w("bash -lc true")));
        assert!(!runs_stdin(&w("python3 x.py")));
        assert!(!runs_stdin(&w("grep x")));
        assert!(runs_stdin(&w("source /dev/stdin")));
        assert!(runs_stdin(&w("bash -n +n")));
    }
}
