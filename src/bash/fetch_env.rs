//! Environment dumps and secret prints (Rust only; downloads run in the same command are `unseen`'s):
//!
//! - Printing every environment variable (bare `env`, `printenv`, `export -p`, `declare -x`, `set`,
//!   `/proc/*/environ`, `print(os.environ)` and the like) is blocked: `printenv NAME` gets the one value needed.
//! - Printing a variable whose name looks secret (`printenv GITHUB_TOKEN`, `echo "$API_KEY"`) asks for approval.

use std::sync::LazyLock;

use regex::Regex;

use super::interp::Source;
use super::{is_assignment, pyfs};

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

/// `MYSQL_PWD="$X" mysql …`: the value goes to that client only.
static CLIENT_LOGIN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?:^|[\s;&|({'])(?:MYSQL_PWD|PGPASSWORD|REDISCLI_AUTH)=(?:"(\$\w+|\$\{\w+\})"|(\$\w+|\$\{\w+\}))\s+(?:mysql|mysqladmin|mysqldump|mariadb|psql|pg_dump|redis-cli|valkey-cli)\s"#,
    )
});

/// Where in `word` a substitution hands a value to a client that way.
fn client_logins(word: &str) -> Vec<usize> {
    if !word.contains("$(") {
        return Vec::new();
    }
    // The word has lost its quotes, so a `#` in its text would look like a comment.
    let chars: Vec<char> = word.replace('#', "_").chars().collect();
    let spans = super::substitution_spans(&chars);
    CLIENT_LOGIN
        .captures_iter(word)
        .filter_map(|c| c.get(1).or(c.get(2)).map(|m| m.start()))
        .filter(|at| {
            let n = word[..*at].chars().count();
            spans.iter().any(|s| s.body.contains(&n))
        })
        .collect()
}

fn verb(seg: &[String]) -> &str {
    seg.first().map_or("", |w| pyfs::basename(w))
}

/// The block reason when the command prints every environment variable. `segs`: simple commands without wrappers;
/// `raw_segs`: the same with wrappers kept (for `env` itself).
/// `env` with no command, piped into the next stage (captured: that stage's text).
static ENV_PIPED: LazyLock<Regex> = LazyLock::new(|| {
    // INFALLIBLE: a constant pattern, checked by `patterns_compile`.
    Regex::new(r"(?:^|[\s;&(])env\s*\|\s*([^\n]+)").unwrap()
});

pub(super) fn env_dump(
    segs: &[(Vec<String>, String)],
    raw_segs: &[Vec<String>],
    command: &str,
) -> Option<String> {
    let reason = |what: &str| Some(dump_reason(what));
    // `env | sed -n 's/^\(NAME\)=.*/\1/p'`, `env | cut -d= -f1`: only the names reach the output. Read from the
    // text: a bare `env` is a wrapper with nothing to run, so the unwrapped segments don't hold it.
    let names_only = ENV_PIPED.captures_iter(command).any(|c| {
        crate::shlex::split_words(&c[1]).ok().is_some_and(|w| {
            // The stage's own words: up to the first operator word.
            let end = w
                .iter()
                .position(|x| matches!(x.as_str(), "|" | "|&" | "||" | "&&" | ";" | ")" | "&"))
                .unwrap_or(w.len());
            w.first()
                .is_some_and(|v| super::secrets::redacts(pyfs::basename(v), &w[1..end.max(1)]))
        })
    });
    for rs in raw_segs {
        if let Some(at) = rs.iter().position(|w| {
            !matches!(
                w.as_str(),
                "command" | "builtin" | "exec" | "nohup" | "time"
            )
        }) {
            if pyfs::basename(&rs[at]) == "env"
                && shown(&rs[at + 1..]).is_some_and(|args| env_prints(&args))
                && !names_only
            {
                return reason("env");
            }
        }
    }
    for (seg, _) in segs {
        let Some(seen) = shown(seg) else {
            continue;
        };
        let seg = &seen;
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
    // Only code an interpreter in this command runs: its arguments, or what a heredoc feeds it on stdin
    // (`interp::stdin_code`); text in other heredocs isn't its code.
    let interpreted = segs
        .iter()
        .filter(|(s, _)| INTERPRETERS.iter().any(|(n, _)| *n == verb(s)))
        .flat_map(|(s, _)| match super::interp::source(s) {
            Some((_, Source::Inline(_) | Source::File(_) | Source::None)) => vec![s[1..].join(" ")],
            _ if command.contains("<<") => super::interp::stdin_code(command, &s[0]),
            _ => vec![s[1..].join(" ")],
        })
        .any(|code| {
            CODE_DUMP
                .find_iter(&code)
                .any(|m| !in_plain_literal(&code, m.start(), m.end()))
        });
    interpreted.then(|| reason("the code")).flatten()
}

/// `words` without the redirects that leave its output in view (`2>&1`, `2>/dev/null`, `<f`); None when the output goes
/// to a file.
fn shown(words: &[String]) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = words.iter();
    while let Some(w) = rest.next() {
        if w.is_empty() || !w.chars().all(|c| "<>&|!".contains(c)) || !w.contains(['<', '>']) {
            out.push(w.clone());
            continue;
        }
        let numbered = out
            .last()
            .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
        let fd = if numbered { out.pop() } else { None };
        let target = rest.next().map_or("", String::as_str);
        let own_output = !w.contains('<') && fd.is_none_or(|n| n == "1");
        if own_output && !(w == ">&" && matches!(target, "1" | "2")) {
            return None;
        }
    }
    Some(out)
}

/// Whether `start..end` lies inside one single-line string literal with no `{` (text, not interpolated code).
/// A literal that spans lines isn't trusted: a stray quote in a comment could otherwise hide real code.
fn in_plain_literal(code: &str, start: usize, end: usize) -> bool {
    super::key_files::literals(code)
        .iter()
        .any(|(a, b, t)| *a <= start && end <= *b && !t.contains('{') && !t.contains('\n'))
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
/// `counts(k, seg)`: whether simple command `k`'s output reaches the terminal (not captured into a variable).
pub(super) fn secret_print(
    segs: &[(Vec<String>, String)],
    counts: impl Fn(usize, &[String]) -> bool,
) -> Option<String> {
    for (k, (seg, _)) in segs.iter().enumerate() {
        let args = &seg[seg.len().min(1)..];
        let name = match verb(seg) {
            "printenv" => args
                .iter()
                .find(|a| !a.starts_with('-') && secret_name(a))
                .cloned(),
            "echo" | "printf" | "print" => args.iter().find_map(|a| printed_secret(a)),
            _ => None,
        };
        if let Some(n) = name.filter(|_| counts(k, seg)) {
            return Some(secret_reason(&n));
        }
    }
    None
}

/// The env-dump block reason; `what` is what prints it (`env`, `the code`).
pub(super) fn dump_reason(what: &str) -> String {
    format!(
        "{what} prints every environment variable, secrets included, into Claude's context. Use printenv NAME for the one you need."
    )
}

/// The approval reason for printing variable `n`, whose name looks secret.
pub(super) fn secret_reason(n: &str) -> String {
    format!(
        "prints a secret-looking variable ({n}) into Claude's context. Check it is set with [ -n \"${n}\" ] instead, or approve if the value is needed."
    )
}

/// True if a variable name looks secret (`GITHUB_TOKEN`, `API_KEY`, `DB_PASSWORD`, `api_key`). A bare lowercase
/// word (`key`, `keys`, `pat`, `secret`) is a loop or local variable (`for key in …`), not an exported secret.
pub(super) fn secret_name(n: &str) -> bool {
    let bare = !n.contains('_') && !n.bytes().any(|b| b.is_ascii_uppercase());
    !bare && SECRET_NAME.is_match(n)
}

/// A secret-looking variable whose value `word` expands to (`$API_KEY`, `${TOKEN}`, `${TOKEN:-x}`); not
/// `${#TOKEN}` (its length) or `${TOKEN:+set}` (a fixed word when set).
fn printed_secret(word: &str) -> Option<String> {
    let b = word.as_bytes();
    let logins = client_logins(word);
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'$' || logins.contains(&i) {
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
        if !name.is_empty() && !length && !alt && secret_name(name) {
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
        let _ = (&*CODE_DUMP, &*PROC_ENVIRON, &*SECRET_NAME, &*ENV_PIPED);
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
        let login = "MYSQL_PWD=\"$DB_PASSWORD\" mysql -e x";
        assert_eq!(printed_secret(&format!("é $({login})")), None);
        assert_eq!(printed_secret(&format!("## a (b: $({login}))")), None);
        for printed in [
            login.to_string(),
            format!("$(date) {login}"),
            format!("$({login}) $DB_PASSWORD"),
            "$(MYSQL_PWD=$DB_PASSWORD; echo $MYSQL_PWD)".into(),
            "$(MYSQL_PWD=$DB_PASSWORD env)".into(),
            format!("## $({login}; echo $DB_PASSWORD)"),
        ] {
            assert_eq!(
                printed_secret(&printed),
                Some("DB_PASSWORD".into()),
                "{printed}"
            );
        }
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
}
