//! Environment values printed by interpreter code (Rust only), on top of `fetch_env`'s whole-environment patterns:
//!
//! - Inline or stdin code (python, node, ruby, perl, php, lua) that prints the whole environment, or something built
//!   from all of it (`console.log(Object.entries(process.env))`, `print([v for v in os.environ.values()])`, `puts
//!   ENV.to_a`, `print %ENV`, an alias `e = process.env` printed later, `node -p process.env`), is blocked with the
//!   env-dump reason. Not when only names, a count or a membership test are printed (`Object.keys(process.env)`,
//!   `len(os.environ)`, `"X" in os.environ`), nor an environment handed to a child process (`env={**os.environ}`).
//! - Code that prints one variable whose name looks secret (`console.log(process.env.GITHUB_TOKEN)`, `print $ENV{API_KEY}`,
//!   `puts ENV.fetch("GITHUB_TOKEN")`, `node -p process.env.X_TOKEN`, a destructured `const { GITHUB_TOKEN } =
//!   process.env`) asks, as `echo "$GITHUB_TOKEN"` does.
//! - `xargs -a .env` / `--arg-file=.env` reads the secrets file: blocked with the `.env` reason.

use std::sync::LazyLock;

use regex::Regex;

use super::interp::{self, Lang, Source};
use super::pyfs;

fn re(p: &str) -> Regex {
    // INFALLIBLE: patterns are literals checked by the tests.
    Regex::new(p).expect("valid regex")
}

/// Calls whose arguments are printed.
static PRINT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?:\bconsole\.(?:log|dir|info|error|warn|table|debug|trace)|\bprocess\.std(?:out|err)\.write|\bsys\.std(?:out|err)\.write|\b(?:print|pprint|pp|puts|p|printf|say|echo|print_r|var_dump|var_export|warn|die|io\.write))\s*\(",
    )
});
/// A print statement without parentheses (ruby, perl, php): its arguments run to the end of the statement.
static PRINT_BARE: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?m)(?:^|[;{}]|\bthen\b|\bdo\b)\s*(?:print|puts|pp|p|say|echo|printf)[ \t]+[^\s(=]")
});
/// The whole environment, by language.
static WHOLE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"\bprocess\s*(?:\.\s*env|\[\s*['"`]env['"`]\s*\])|\bos\.environ\b|%ENV\b|\$_ENV\b|\$_SERVER\b|\bgetenv\(\s*\)|\bENV\b"#,
    )
});
/// One variable read by name: the name is in the first group that matched.
static SINGLE: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r#"\bprocess\s*\.\s*env\s*\??\.\s*([A-Za-z_]\w*)"#,
        r#"|\bprocess\s*\.\s*env\s*\[\s*['"`]([^'"`]+)['"`]\s*\]"#,
        r#"|\benviron(?:\.get)?\s*[\[(]\s*['"]([^'"]+)['"]"#,
        r#"|\bgetenv\s*\(\s*['"]([^'"]+)['"]"#,
        r#"|\bENV(?:\.fetch\s*\(\s*|\[\s*)(?:['"]|%q\{)([^'"}]+)"#,
        r#"|\$ENV\{\s*['"]?(\w+)['"]?\s*\}"#,
        r#"|\$_(?:ENV|SERVER)\[\s*['"]([^'"]+)['"]"#,
    ))
});
/// `NAME = …`, `const NAME = …`, `my $NAME = …`, `global NAME` aside.
static ASSIGN: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:\b(?:const|let|var|my|our|local)\s+)?([$]?[A-Za-z_]\w*)\s*="));
/// `const { A, B: b, ...rest } = process.env`.
static DESTRUCTURE: LazyLock<Regex> =
    LazyLock::new(|| re(r"\{([^{}=]*)\}\s*=\s*process\s*\.\s*env\b"));
/// `for k, v in os.environ.items()`, `for e in os.environ.values()`.
static FOR_IN: LazyLock<Regex> = LazyLock::new(|| {
    re(r"\bfor\s+\(?\s*([A-Za-z_]\w*)(?:\s*,\s*([A-Za-z_]\w*))?\s*\)?\s+in\s+os\.environ\b")
});

/// `for x in` / `for k, v in` right before a reference: a loop over it, not a membership test.
static FOR_BEFORE_IN: LazyLock<Regex> = LazyLock::new(|| re(r"\bfor\s+\(?[\w\s,]+\)?\s+in$"));

/// What the code's environment reads are, for one piece of code.
#[derive(Debug, PartialEq)]
pub(super) enum Printed {
    /// The whole environment, or something built from all of it.
    All,
    /// One variable whose name looks secret.
    Secret(String),
}

/// Argument spans (byte ranges) of the code's print calls and statements; `whole` makes the entire code one span
/// (`node -p`).
fn print_spans(code: &str, whole: bool) -> Vec<(usize, usize)> {
    if whole {
        return vec![(0, code.len())];
    }
    let b = code.as_bytes();
    let mut out: Vec<(usize, usize)> = PRINT_CALL
        .find_iter(code)
        .map(|m| {
            let (mut depth, mut q, mut esc) = (1usize, 0u8, false);
            let mut k = m.end();
            while k < b.len() && depth > 0 {
                let c = b[k];
                if q != 0 {
                    if esc {
                        esc = false;
                    } else if c == b'\\' {
                        esc = true;
                    } else if c == q {
                        q = 0;
                    }
                } else if matches!(c, b'\'' | b'"' | b'`') {
                    q = c;
                } else if c == b'(' {
                    depth += 1;
                } else if c == b')' {
                    depth -= 1;
                }
                k += 1;
            }
            (m.end(), k)
        })
        .collect();
    out.extend(PRINT_BARE.find_iter(code).map(|m| {
        let start = m.end() - 1;
        let end = code[start..]
            .find([';', '\n'])
            .map_or(code.len(), |i| start + i);
        (start, end)
    }));
    out
}

/// A whole-environment reference at `at..end` that prints only names, a count or a membership test, or hands the
/// environment to a child process.
fn harmless_whole(code: &str, at: usize, end: usize, lang: Lang) -> bool {
    let before = code[..at].trim_end();
    let after = code[end..].trim_start();
    if lang != Lang::Ruby && code[at..end].trim() == "ENV" {
        return true;
    }
    // A single read (`process.env.X`, `os.environ["X"]`, `os.environ.get(...)`, `ENV["X"]`, `ENV.fetch`), judged
    // by `SINGLE`.
    if after.starts_with('[')
        || after.starts_with("?.")
        || (after.starts_with('.')
            && !after[1..].trim_start().starts_with("items")
            && !after[1..].trim_start().starts_with("values")
            && !after[1..].trim_start().starts_with("to_")
            && !after[1..].trim_start().starts_with("each")
            && !after[1..].trim_start().starts_with("inspect")
            && !after[1..].trim_start().starts_with("copy")
            && !after[1..].trim_start().starts_with("map")
            && !after[1..].trim_start().starts_with("entries"))
    {
        return true;
    }
    if code[at..end].starts_with("$_") && after.starts_with('[') {
        return true;
    }
    let tail: String = before
        .chars()
        .rev()
        .take(24)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let looped = FOR_BEFORE_IN.is_match(before);
    let membership = tail.ends_with(" in") && !looped;
    // `for k in os.environ`, `list(os.environ)`: the names only.
    let names_only = lang == Lang::Python
        && (looped || tail.ends_with("list(") || tail.ends_with("set("))
        && !after.starts_with('.');
    names_only
        || tail.ends_with("Object.keys(")
        || tail.ends_with("len(")
        || tail.ends_with("sorted(")
        || membership
        || tail.ends_with("dict(") && env_option(&tail[..tail.len() - 5])
        || env_option(&tail)
        || after.starts_with(".keys")
        || after.starts_with(".length")
}

/// Text before a value that makes it a child process's environment: an `env=` keyword argument or an `env:` key
/// (`run(cmd, env={**os.environ})`, `{ env: { ...process.env } }`), not a variable named env.
fn env_option(before: &str) -> bool {
    let t = before
        .trim_end()
        .trim_end_matches(['{', '(', '*', '.', ' '])
        .trim_end();
    let Some(key) = ["env=", "env:", "env =", "env :"]
        .iter()
        .find_map(|k| t.strip_suffix(k))
    else {
        return false;
    };
    key.trim_end().ends_with(['(', ',', '{'])
}

fn word_at(code: &str, name: &str) -> Vec<(usize, usize)> {
    let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == '$';
    code.match_indices(name)
        .filter(|(i, _)| {
            code[..*i]
                .chars()
                .next_back()
                .is_none_or(|c| !is_word(c) && c != '.')
                && code[i + name.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| !is_word(c))
        })
        .map(|(i, _)| (i, i + name.len()))
        .collect()
}

fn first_group(c: &regex::Captures) -> Option<String> {
    c.iter()
        .skip(1)
        .flatten()
        .next()
        .map(|m| m.as_str().to_string())
}

/// A single read at `at..end` used only to test whether the variable is set (`process.env.X ? "set" : "unset"`,
/// `"set" if os.environ.get("X") else "unset"`, `len(...)`, `!!x`).
fn presence_only(code: &str, at: usize, end: usize) -> bool {
    let before = code[..at].trim_end();
    let after = code[end..].trim_start();
    let after = after.strip_prefix(')').map_or(after, str::trim_start);
    (after.starts_with('?') && !after.starts_with("?.") && !after.starts_with("??"))
        || after.starts_with(".length")
        || after.starts_with("!=")
        || after.starts_with("==")
        || after.starts_with("is ")
        || after.starts_with("else")
        || before.ends_with(" if")
        || before.ends_with("bool(")
        || before.ends_with("Boolean(")
        || before.ends_with("len(")
        || before.ends_with("defined")
        || before.ends_with('!')
}

/// What a piece of interpreter code prints from the environment, if anything (see the module doc).
pub(super) fn printed(code: &str, lang: Lang, print_mode: bool) -> Option<Printed> {
    if !(code.contains("env") || code.contains("ENV") || code.contains("environ")) {
        return None;
    }
    // References inside a plain string literal are text (`node -p '"process.env"'`).
    let lits = super::key_files::literals(code);
    let in_text = |s: usize, e: usize| {
        lits.iter()
            .any(|(a, b, t)| *a <= s && e <= *b && !t.contains('{'))
    };
    let spans = print_spans(code, print_mode);
    if spans.is_empty() {
        return None;
    }
    let in_print = |s: usize, e: usize| spans.iter().any(|&(a, b)| a <= s && e <= b);
    // Aliases: names holding the whole environment, and names holding one variable (name -> variable).
    let mut whole_names: Vec<String> = Vec::new();
    let mut single_names: Vec<(String, String)> = Vec::new();
    for m in ASSIGN.captures_iter(code) {
        let all = m.get(0).expect("match");
        let next = code[all.end()..].chars().next();
        let prev = code[..all.start()].chars().next_back();
        if next == Some('=') || prev.is_some_and(|c| matches!(c, '=' | '!' | '<' | '>' | '.')) {
            continue;
        }
        let name = m[1].to_string();
        let stmt_end = code[all.end()..]
            .find([';', '\n'])
            .map_or(code.len(), |i| all.end() + i);
        let value = &code[all.end()..stmt_end];
        // A reference inside a string literal assigns text, not the environment (`note = "print(os.environ)"`).
        if let Some(w) = WHOLE.find(value) {
            let (s, e) = (all.end() + w.start(), all.end() + w.end());
            if !in_text(s, e) && !harmless_whole(code, s, e, lang) {
                whole_names.push(name.clone());
                continue;
            }
        }
        if let Some(c) = SINGLE.captures(value) {
            // INFALLIBLE: group 0 is the whole match.
            let m = c.get(0).expect("match");
            if let Some(v) =
                first_group(&c).filter(|_| !in_text(all.end() + m.start(), all.end() + m.end()))
            {
                single_names.push((name, v));
            }
        }
    }
    for c in DESTRUCTURE.captures_iter(code) {
        for part in c[1].split(',') {
            let part = part.trim();
            if let Some(rest) = part.strip_prefix("...") {
                whole_names.push(rest.trim().to_string());
            } else if !part.is_empty() {
                let (var, local) = part.split_once(':').unwrap_or((part, part));
                let local = local.split('=').next().unwrap_or(local).trim();
                single_names.push((local.to_string(), var.trim().to_string()));
            }
        }
    }
    for c in FOR_IN.captures_iter(code) {
        let over = code[c.get(0).expect("match").end()..].trim_start();
        // `for k in os.environ`: names only.
        if over.starts_with('.') {
            whole_names.push(
                c.get(2)
                    .unwrap_or_else(|| c.get(1).expect("group"))
                    .as_str()
                    .to_string(),
            );
        }
    }
    for w in WHOLE.find_iter(code) {
        if in_print(w.start(), w.end())
            && !in_text(w.start(), w.end())
            && !harmless_whole(code, w.start(), w.end(), lang)
        {
            return Some(Printed::All);
        }
    }
    for n in &whole_names {
        for (s, e) in word_at(code, n) {
            if !in_print(s, e) {
                continue;
            }
            let after = code[e..].trim_start();
            if after.starts_with('.') || after.starts_with('[') {
                let tail = &code[e..];
                if let Some(c) = SINGLE.captures(&format!("process.env{tail}")) {
                    if let Some(v) = first_group(&c).filter(|v| super::fetch_env::secret_name(v)) {
                        return Some(Printed::Secret(v));
                    }
                }
                continue;
            }
            return Some(Printed::All);
        }
    }
    for c in SINGLE.captures_iter(code) {
        let m = c.get(0).expect("match");
        if let Some(v) = first_group(&c) {
            if in_print(m.start(), m.end())
                && !in_text(m.start(), m.end())
                && !presence_only(code, m.start(), m.end())
                && super::fetch_env::secret_name(&v)
            {
                return Some(Printed::Secret(v));
            }
        }
    }
    for (local, var) in &single_names {
        if super::fetch_env::secret_name(var)
            && word_at(code, local).iter().any(|&(s, e)| in_print(s, e))
        {
            return Some(Printed::Secret(var.clone()));
        }
    }
    None
}

/// The code each interpreter in `segs` runs: inline, or the whole text when a heredoc feeds it; with whether it
/// prints its result (`node -p`).
pub(super) fn codes(segs: &[(Vec<String>, String)], whole: &str) -> Vec<(String, Lang, bool)> {
    let mut out = Vec::new();
    for (seg, _) in segs {
        let Some((lang, src)) = interp::source(seg) else {
            continue;
        };
        let print_mode = lang == Lang::Node
            && seg[1..].iter().any(|a| {
                a == "--print"
                    || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('p'))
            });
        match src {
            Source::Inline(code) => out.push((code, lang, print_mode)),
            Source::Stdin if whole.contains("<<") => {
                for code in interp::stdin_code(whole, &seg[0]) {
                    out.push((code, lang, false));
                }
            }
            _ => {}
        }
    }
    out
}

/// The env-dump block reason when interpreter code in the command prints the whole environment.
pub(super) fn dump(segs: &[(Vec<String>, String)], whole: &str) -> Option<String> {
    codes(segs, whole)
        .iter()
        .any(|(c, l, p)| printed(c, *l, *p) == Some(Printed::All))
        .then(|| super::fetch_env::dump_reason("the code"))
}

/// The secret-print approval reason when interpreter code prints a secret-looking variable; `counts` picks the
/// simple commands whose output reaches the terminal.
pub(super) fn secret(
    segs: &[(Vec<String>, String)],
    whole: &str,
    counts: impl Fn(&[String]) -> bool,
) -> Option<String> {
    let segs: Vec<(Vec<String>, String)> = segs
        .iter()
        .filter(|(s, _)| interp::source(s).is_some() && counts(s))
        .cloned()
        .collect();
    codes(&segs, whole)
        .iter()
        .find_map(|(c, l, p)| match printed(c, *l, *p) {
            Some(Printed::Secret(n)) => Some(n),
            _ => None,
        })
        .map(|n| super::fetch_env::secret_reason(&n))
}

/// The `.env` block reason for `xargs -a FILE` / `--arg-file=FILE` reading a secrets file (`raw_segs`: wrappers
/// kept).
pub(super) fn xargs_env_file(raw_segs: &[Vec<String>]) -> Option<String> {
    for rs in raw_segs {
        let Some(at) = rs.iter().position(|w| pyfs::basename(w) == "xargs") else {
            continue;
        };
        let args = &rs[at + 1..];
        for (i, a) in args.iter().enumerate() {
            let file = if a == "-a" || a == "--arg-file" {
                args.get(i + 1).map(String::as_str)
            } else {
                a.strip_prefix("--arg-file=")
                    .or_else(|| a.strip_prefix("-a").filter(|f| !f.is_empty()))
            };
            if let Some(f) = file.filter(|f| super::is_secret_env(f)) {
                return Some(super::env_read_reason(f));
            }
            if !a.starts_with('-') {
                break;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(code: &str, lang: Lang) -> Option<Printed> {
        printed(code, lang, false)
    }

    #[test]
    fn patterns_compile() {
        let _ = (
            &*PRINT_CALL,
            &*PRINT_BARE,
            &*WHOLE,
            &*SINGLE,
            &*ASSIGN,
            &*DESTRUCTURE,
            &*FOR_IN,
            &*FOR_BEFORE_IN,
        );
    }

    #[test]
    fn whole_environment() {
        for (code, lang) in [
            ("console.log(Object.entries(process.env))", Lang::Node),
            ("console.log({...process.env})", Lang::Node),
            ("console.log(true ? process.env : {})", Lang::Node),
            ("const e = process.env; console.log(e)", Lang::Node),
            (
                "const { CI, ...rest } = process.env; console.log(rest)",
                Lang::Node,
            ),
            (
                "console.log(Object.values(process.env).map(v => v.trim()))",
                Lang::Node,
            ),
            (
                "import os; print([e[1] for e in os.environ.items()])",
                Lang::Python,
            ),
            ("import os; print(os.environ or 'none')", Lang::Python),
            ("import os\ne = dict(os.environ)\nprint(e)", Lang::Python),
            (
                "import os\nfor k, v in os.environ.items():\n    print(k, v)",
                Lang::Python,
            ),
            ("puts ENV.to_a", Lang::Ruby),
            ("print %ENV", Lang::Perl),
        ] {
            assert_eq!(p(code, lang), Some(Printed::All), "{code}");
        }
        assert_eq!(printed("process.env", Lang::Node, true), Some(Printed::All));
    }

    #[test]
    fn names_counts_and_child_envs_pass() {
        for (code, lang) in [
            ("console.log(Object.keys(process.env))", Lang::Node),
            ("console.log(process.env.HOME)", Lang::Node),
            ("import os; print(len(os.environ))", Lang::Python),
            ("import os; print('CI' in os.environ)", Lang::Python),
            ("import os; print(os.environ.get('HOME'))", Lang::Python),
            (
                "import os, subprocess; r = subprocess.run(['ls'], env={**os.environ, 'A': '1'}, capture_output=True); print(r.stdout)",
                Lang::Python,
            ),
            (
                "const { spawnSync } = require('child_process'); const r = spawnSync('ls', { env: { ...process.env, A: '1' } }); console.log(r.status)",
                Lang::Node,
            ),
            (
                "import os; os.environ['A'] = '1'; print('done')",
                Lang::Python,
            ),
            ("print('ENV is set')", Lang::Python),
            ("console.log('ok')", Lang::Node),
            ("import os; print([k for k in os.environ])", Lang::Python),
            ("import os; print(sorted(os.environ))", Lang::Python),
            (
                "console.log(process.env.GITHUB_TOKEN ? 'set' : 'unset')",
                Lang::Node,
            ),
            (
                "import os; print('set' if os.environ.get('GITHUB_TOKEN') else 'unset')",
                Lang::Python,
            ),
            ("console.log(\"process.env.GITHUB_TOKEN\")", Lang::Node),
        ] {
            assert_eq!(p(code, lang), None, "{code}");
        }
    }

    #[test]
    fn secret_variables() {
        for (code, lang, name) in [
            (
                "console.log(process.env.GITHUB_TOKEN)",
                Lang::Node,
                "GITHUB_TOKEN",
            ),
            (
                "const { GITHUB_TOKEN } = process.env; console.log(GITHUB_TOKEN)",
                Lang::Node,
                "GITHUB_TOKEN",
            ),
            (
                "const env = process.env; console.log(env.GITHUB_TOKEN)",
                Lang::Node,
                "GITHUB_TOKEN",
            ),
            (
                "import os; print(os.environ['GITHUB_TOKEN'])",
                Lang::Python,
                "GITHUB_TOKEN",
            ),
            (
                "print \"token: $ENV{GITHUB_TOKEN}\"",
                Lang::Perl,
                "GITHUB_TOKEN",
            ),
            (
                "puts [\"a\", \"b\"].join(ENV.fetch(\"GITHUB_TOKEN\"))",
                Lang::Ruby,
                "GITHUB_TOKEN",
            ),
            ("puts ENV[%q{GITHUB_TOKEN}]", Lang::Ruby, "GITHUB_TOKEN"),
        ] {
            assert_eq!(p(code, lang), Some(Printed::Secret(name.into())), "{code}");
        }
        assert_eq!(
            printed("process.env.GITHUB_TOKEN", Lang::Node, true),
            Some(Printed::Secret("GITHUB_TOKEN".into()))
        );
        // Used, not printed.
        assert_eq!(
            p(
                "fetch(u, { headers: { a: process.env.GITHUB_TOKEN } }).then(r => console.log(r.status))",
                Lang::Node
            ),
            None
        );
    }

    #[test]
    fn xargs_reads() {
        let w = |s: &str| vec![s.split_whitespace().map(str::to_string).collect::<Vec<_>>()];
        assert!(xargs_env_file(&w("xargs --arg-file=.env printf %s")).is_some());
        assert!(xargs_env_file(&w("xargs -a .env.local echo")).is_some());
        assert!(xargs_env_file(&w("xargs -a .env.example echo")).is_none());
        assert!(xargs_env_file(&w("xargs -n1 echo")).is_none());
    }
}
