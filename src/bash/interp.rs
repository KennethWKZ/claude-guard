//! Commands run by code given to an interpreter, so every rule holds inside them (Rust only):
//!
//! | Interpreter | Code from | Commands |
//! | --- | --- | --- |
//! | perl | `-e`/`-E` (also `-ne`, `-lane`), stdin, a file | `system`, `exec`, `readpipe`, backticks, `qx`, pipe `open` |
//! | python (`python3.12`, pypy) | `-c`, stdin, a file | `os.system`, `os.popen`, `subprocess.*`, `os.exec*`, `os.spawn*` |
//! | node, bun, deno | `-e`/`--eval`/`-p`, `deno eval`, stdin, a file | `child_process` `exec*`/`spawn*`/`execFile*`, `Bun.spawn`, Bun `` $`...` ``, `Deno.Command`, `Deno.run` |
//! | ruby | `-e`, stdin, a file | `system`, `exec`, `spawn`, backticks, `%x{}`, `IO.popen`, `Open3.*` |
//! | php | `-r`/`-R`/`-B`/`-E`, stdin, a file | `exec`, `shell_exec`, `system`, `passthru`, `popen`, `proc_open`, backticks |
//! | lua | `-e`, stdin, a file | `os.execute`, `io.popen` |
//! | osascript | `-e`, stdin, a file | `do shell script` |
//! | julia | `-e`/`-E`, stdin, a file | backtick commands (`run(`cmd`)`) |
//! | R, Rscript | `-e`, stdin, a file | `system`, `system2`, `shell` |
//! | pwsh | `-Command` (and the words after it), `-File` | the code itself, `Remove-Item -Recurse` as `rm -rf` |
//!
//! Names are matched without case and without `.exe`, with a version after them (`python3.12`, `perl5.36`); ipython
//! and tsx/ts-node count as python and node. A long option before the code option may take a value
//! (`node --require x -e`). Python also: `asyncio.create_subprocess_*`, `os.posix_spawn`, `executable=`, and
//! IPython's `!cmd` lines and `%%bash` cells; php `popen`/`proc_open` (first argument), names in any case.
//!
//! Indirect calls count too (`indirect_calls`: getattr, aliases, bracket access, send, call_user_func, variable
//! functions), and environment lookups and file reads take what the command around the code gives them
//! (`context`).
//!
//! Arguments are evaluated with the code's variables (`values`), and built code run through eval/exec (python
//! `exec`/`eval`/`compile`, node `eval`/`new Function`/`vm.*`, ruby `eval`/`instance_eval`, perl string `eval`, php
//! `eval`, lua `load`) is read again as code, up to `MAX_CODE_DEPTH` levels.
//!
//! A call's argument is read from its string literals: one string is a command line; a list (`["git", "push"]`) or
//! several arguments are an argv. Literals joined with `.`, `+` or `&` count as one, and variables between them
//! drop out (`"rm -rf " . $dir` reads as `rm -rf `); interpolations (`${x}`, `#{x}`, f-string `{x}`) read as the word
//! `x`, so `/srv/${name}` stays absolute and `${dir}/build` stays relative. A heuristic: code that builds a command
//! any other way (eval, variables, ffi) isn't followed.

use super::values::{self, Env, Val};
use super::wrappers::shell_join;
use crate::pyfs;
use regex::Regex;
use std::sync::LazyLock;

static INTERP: LazyLock<Regex> = LazyLock::new(|| super::re(r"[$#]\{[^}]*\}"));

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Lang {
    Perl,
    Python,
    Node,
    Ruby,
    Php,
    Lua,
    Osa,
    Julia,
    R,
    Pwsh,
}

/// Where an interpreter takes its code from.
pub(super) enum Source {
    Inline(String),
    Stdin,
    File(String),
    None,
}

pub(super) fn lang_of(verb: &str) -> Option<Lang> {
    // macOS file systems ignore case (`NODE` runs node), and Windows builds end in `.exe` (`node.exe`).
    let lower = pyfs::basename(verb).to_ascii_lowercase();
    let b = lower.strip_suffix(".exe").unwrap_or(&lower);
    // A name with a version after it: `python3.12`, `perl5.36`, `ruby3.3`, `php8.3`, `lua5.4`.
    let versioned = |name: &str| {
        b.strip_prefix(name)
            .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
    };
    Some(match b {
        "node" | "nodejs" | "bun" | "deno" | "tsx" | "ts-node" | "ts-node-esm" => Lang::Node,
        "jruby" => Lang::Ruby,
        "osascript" => Lang::Osa,
        "julia" => Lang::Julia,
        "rscript" | "r" => Lang::R,
        "pwsh" | "powershell" | "pwsh-preview" => Lang::Pwsh,
        "pypy" | "pypy3" | "ipython" | "ipython3" => Lang::Python,
        "luajit" => Lang::Lua,
        _ if versioned("python") || versioned("pythonw") => Lang::Python,
        _ if versioned("perl") => Lang::Perl,
        _ if versioned("ruby") => Lang::Ruby,
        _ if versioned("php") => Lang::Php,
        _ if versioned("lua") => Lang::Lua,
        _ => return None,
    })
}

/// The code an interpreter command runs: inline options, stdin, or a file.
/// The code an interpreter called `verb` reads on stdin in `whole`: the bodies of heredocs fed to it directly
/// (`python3 - <<'EOF'`) or piped to it (`cat <<'EOF' | python3 -`). Text in other heredocs (`cat > notes.md <<'EOF'`)
/// isn't its code. With a here-string, or no body found that feeds it, the whole command: text the guard can't
/// place is still checked.
pub(super) fn stdin_code(whole: &str, verb: &str) -> Vec<String> {
    static OPEN: LazyLock<Regex> = LazyLock::new(|| {
        // INFALLIBLE: a literal pattern, compiled by the tests.
        Regex::new(r#"<<(-?)\s*['"]?([A-Za-z_][\w.-]*)['"]?"#).expect("heredoc opener")
    });
    if whole.contains("<<<") {
        return vec![whole.to_string()];
    }
    let name = pyfs::basename(verb);
    let is_verb = |w: &str| pyfs::basename(w.trim_matches(|x| x == '"' || x == '\'')) == name;
    let lines: Vec<&str> = whole.split('\n').collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        i += 1;
        let Some(c) = OPEN.captures(line) else {
            continue;
        };
        // INFALLIBLE: group 0 is the whole match.
        let m = c.get(0).expect("match");
        let cmd = line[..m.start()]
            .rsplit([';', '&', '|', '('])
            .next()
            .unwrap_or("");
        let direct = cmd.split_whitespace().any(is_verb);
        let piped = line[m.end()..]
            .split('|')
            .skip(1)
            .any(|stage| stage.split_whitespace().next().is_some_and(is_verb));
        let (tabs, delim) = (&c[1] == "-", c[2].to_string());
        let mut body = Vec::new();
        while i < lines.len() {
            let l = if tabs {
                lines[i].trim_start_matches('\t')
            } else {
                lines[i]
            };
            i += 1;
            if l == delim {
                break;
            }
            body.push(l);
        }
        if direct || piped {
            out.push(body.join("\n"));
        }
    }
    if out.iter().all(|b| b.trim().is_empty()) {
        return vec![whole.to_string()];
    }
    out
}

pub(super) fn source(seg: &[String]) -> Option<(Lang, Source)> {
    let lang = lang_of(seg.first()?)?;
    let mut args: &[String] = &seg[1..];
    let lower = pyfs::basename(&seg[0]).to_ascii_lowercase();
    let verb = lower.strip_suffix(".exe").unwrap_or(&lower);
    if lang == Lang::Pwsh {
        return Some((lang, pwsh_source(args)));
    }
    if verb == "deno" {
        match args.first().map(String::as_str) {
            Some("eval") => {
                let code = args[1..].iter().find(|a| !a.starts_with('-'))?;
                return Some((lang, Source::Inline(code.clone())));
            }
            Some("run") => args = &args[1..],
            _ => return Some((lang, Source::None)),
        }
    }
    if verb == "bun" && args.first().is_some_and(|a| a == "run") {
        args = &args[1..];
    }
    // (letters whose code follows, long forms, letters that take a value, letters whose value is the rest of their
    // cluster)
    let (code_letters, code_long, value_letters, rest_letters): (&str, &[&str], &str, &str) =
        match lang {
            // perl's -i, -x, -M, -m, -C, -F, -d and -D take the rest of their cluster (`-MFile::Path`, `-i.bak`); -l and
            // -0 only the digits after them (`-lne`, `-0777`); -I may take the next argument.
            Lang::Perl => ("eE", &[], "I", "CdDFimMx"),
            Lang::Python => ("c", &[], "WXQ", ""),
            Lang::Node => ("ep", &["--eval", "--print"], "rC", ""),
            Lang::Ruby => ("e", &[], "IrECFTxW", ""),
            Lang::Php => ("rRBE", &[], "cdzF", ""),
            Lang::Lua => ("e", &[], "l", ""),
            Lang::Osa => ("e", &[], "ls", ""),
            Lang::Julia => ("eE", &["--eval", "--print"], "LJCtp", "O"),
            Lang::R => ("e", &[], "", ""),
            Lang::Pwsh => ("", &[], "", ""),
        };
    // A code option later in the arguments: a long option before it may take the next word as its value
    // (`node --require ts-node/register -e CODE`), which is then not a script name.
    let code_at = |from: usize| {
        args[from..].iter().position(|a| {
            code_long.contains(&a.split_once('=').map_or(a.as_str(), |(o, _)| o))
                || (a.starts_with('-')
                    && !a.starts_with("--")
                    && a[1..]
                        .chars()
                        .take_while(|c| !value_letters.contains(*c) && !rest_letters.contains(*c))
                        .any(|c| code_letters.contains(c)))
        })
    };
    let mut inline: Vec<String> = Vec::new();
    let mut k = 0;
    while k < args.len() {
        let a = args[k].as_str();
        if a == "--" {
            k += 1;
            break;
        }
        if let Some((opt, v)) = a.split_once('=') {
            if code_long.contains(&opt) {
                inline.push(v.to_string());
                k += 1;
                continue;
            }
        }
        if code_long.contains(&a) {
            if let Some(v) = args.get(k + 1) {
                inline.push(v.clone());
            }
            k += 2;
            continue;
        }
        if lang == Lang::Python && a == "-m" {
            return Some((lang, Source::None)); // a module, not code
        }
        if a.starts_with("--") {
            let valued = !a.contains('=')
                && args.get(k + 1).is_some_and(|n| !n.starts_with('-'))
                && code_at(k + 1).is_some_and(|at| at > 0);
            k += if valued { 2 } else { 1 };
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            let letters: Vec<char> = a[1..].chars().collect();
            let mut took_next = false;
            let mut digits_of: Option<char> = None;
            for (li, c) in letters.iter().enumerate() {
                if digits_of.is_some() && c.is_ascii_hexdigit() && !code_letters.contains(*c) {
                    continue;
                }
                digits_of = (lang == Lang::Perl && matches!(c, 'l' | '0')).then_some(*c);
                if digits_of.is_some() {
                    continue;
                }
                if code_letters.contains(*c) {
                    let attached: String = letters[li + 1..].iter().collect();
                    if attached.is_empty() {
                        if let Some(v) = args.get(k + 1) {
                            inline.push(v.clone());
                        }
                        took_next = true;
                    } else {
                        inline.push(attached);
                    }
                    break;
                }
                if rest_letters.contains(*c) {
                    break;
                }
                if value_letters.contains(*c) {
                    if li + 1 == letters.len() {
                        took_next = true; // its value is the next argument
                    }
                    break;
                }
            }
            k += if took_next { 2 } else { 1 };
            continue;
        }
        break;
    }
    if !inline.is_empty() {
        return Some((lang, Source::Inline(inline.join("\n"))));
    }
    Some((
        lang,
        match args.get(k).map(String::as_str) {
            None | Some("-") => Source::Stdin,
            Some(f) => Source::File(f.to_string()),
        },
    ))
}

/// Where PowerShell takes its code: `-Command` (any prefix: `-c`, `-Co`) and every word after it, `-File FILE` (or
/// a first plain word), stdin with `-Command -`. Parameter names ignore case.
fn pwsh_source(args: &[String]) -> Source {
    const VALUED: &[&str] = &[
        "-executionpolicy",
        "-workingdirectory",
        "-windowstyle",
        "-inputformat",
        "-outputformat",
        "-configurationname",
        "-settingsfile",
        "-custompipename",
        "-encodedcommand",
        "-encodedarguments",
    ];
    let mut k = 0;
    while k < args.len() {
        let a = args[k].to_ascii_lowercase();
        let name = a.split_once(':').map_or(a.as_str(), |(n, _)| n);
        if !name.starts_with('-') || name.len() < 2 {
            return Source::File(args[k].clone());
        }
        if "-command".starts_with(name) {
            return match args.get(k + 1..) {
                Some([one]) if one == "-" => Source::Stdin,
                Some(rest) if !rest.is_empty() => Source::Inline(rest.join(" ")),
                _ => Source::None,
            };
        }
        if "-file".starts_with(name) {
            return args
                .get(k + 1)
                .map_or(Source::None, |f| Source::File(f.clone()));
        }
        // `-EncodedCommand` (`-e`, `-ec`) and the rest take a value; base64 code isn't read.
        let valued = VALUED.iter().any(|v| v.starts_with(name)) || name == "-ep";
        k += if valued { 2 } else { 1 };
    }
    Source::None
}

/// The commands an interpreter command runs, for its inline code, or for `input` when it reads its code from stdin
/// and the input is known (a heredoc or `echo` feeding it); also a `cat` of each key or credential file the code
/// names (`key_files::code_reads`).
pub(super) fn commands(seg: &[String], input: Option<&str>) -> Vec<String> {
    let (lang, code) = match source(seg) {
        Some((lang, Source::Inline(code))) => (lang, code),
        Some((lang, Source::Stdin)) => match input {
            Some(c) => (lang, c.to_string()),
            None => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    let mut out = code_commands(lang, &code);
    out.extend(super::key_files::code_reads(&code));
    out.extend(super::persist::code_commands(&code));
    out.extend(super::deletes::code_deletes(lang, &code, true));
    out
}

/// How a call's argument becomes a command line.
#[derive(Clone, Copy, PartialEq)]
enum Kind {
    /// One string is a command line; a list or several arguments are an argv.
    Cmd,
    /// The program, then an argv list (or more arguments): `spawn("git", ["push"])`, `os.execvp(...)`.
    ProgArgs,
    /// Python `os.spawn*`: a mode first, then the program and its argv.
    Spawn,
    /// eval/exec of a built string: the first argument is more code in the same language.
    Code,
    /// `new Function(..., body)`: the last argument is the code.
    CodeLast,
    /// Python `os.exec*`, `os.posix_spawn`: the program, then an argv whose first word only names the process.
    Exec,
    /// The first argument is a command line; the rest are options (php `popen(CMD, MODE)`).
    First,
}

/// How deep eval of built code is followed.
const MAX_CODE_DEPTH: usize = 4;

/// The commands in one piece of code.
pub(super) fn code_commands(lang: Lang, code: &str) -> Vec<String> {
    // The home, temp and current folders as the paths they are (`"rm -rf " + os.homedir()`).
    code_commands_at(lang, &super::deletes::normalize(code, lang), 0)
}

fn code_commands_at(lang: Lang, code: &str, depth: usize) -> Vec<String> {
    let env = values::env_of(code, lang);
    let in_str = string_mask(code, lang);
    let mut calls: Vec<(&str, Kind)> = match lang {
        Lang::Perl => vec![
            (r"\bsystem\b", Kind::Cmd),
            (r"\bexec\b", Kind::Cmd),
            (r"\breadpipe\b", Kind::Cmd),
            (r"\beval\b", Kind::Code),
        ],
        Lang::Python => vec![
            (r"\bos\.system\b", Kind::Cmd),
            (r"\bos\.popen\b", Kind::Cmd),
            (
                r"\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\b",
                Kind::Cmd,
            ),
            (r"\bcommands\.getoutput\b", Kind::Cmd),
            (
                r"\basyncio\.create_subprocess_(?:shell|exec)\b|\bget_ipython\(\s*\)\.(?:system|getoutput)\b",
                Kind::Cmd,
            ),
            (r"\bos\.(?:exec\w+|posix_spawnp?)\b", Kind::Exec),
            (r"\bos\.spawn\w+\b", Kind::Spawn),
            (
                r#"\b__import__\(\s*["'](?:os|subprocess)["']\s*\)\.(?:system|popen|run|call|check_call|check_output|Popen|getoutput)\b"#,
                Kind::Cmd,
            ),
            (r"(?:^|[^.\w])(?:exec|eval|compile)\b", Kind::Code),
        ],
        Lang::Node => vec![
            (r"\bBun\.spawn(?:Sync)?\b", Kind::Cmd),
            (r"\bDeno\.run\b", Kind::Cmd),
            (r"\bnew\s+Deno\.Command\b", Kind::ProgArgs),
            (r"(?:^|[^.\w])eval\b", Kind::Code),
            (r"\bnew\s+Function\b", Kind::CodeLast),
            (
                r"\bvm\.(?:runInNewContext|runInThisContext|runInContext)\b",
                Kind::Code,
            ),
            (r"\bnew\s+vm\.Script\b", Kind::Code),
        ],
        Lang::Ruby => vec![
            (r"\bsystem\b", Kind::Cmd),
            (r"\bexec\b", Kind::Cmd),
            (r"\bspawn\b", Kind::Cmd),
            (r"\bIO\.popen\b", Kind::Cmd),
            (
                r"\bOpen3\.(?:capture2e?|capture3|popen2e?|popen3|pipeline\w*)\b",
                Kind::Cmd,
            ),
            (
                r"\b(?:eval|instance_eval|class_eval|module_eval)\b",
                Kind::Code,
            ),
        ],
        // PHP function names ignore case (`SYSTEM(...)`).
        Lang::Php => vec![
            (r"(?i)\b(?:exec|shell_exec|system|passthru)\b", Kind::Cmd),
            (r"(?i)\b(?:popen|proc_open)\b", Kind::First),
            (r"(?i)\beval\b", Kind::Code),
        ],
        Lang::Lua => vec![
            (r"\bos\.execute\b", Kind::Cmd),
            (r"\bio\.popen\b", Kind::Cmd),
            (r"\b(?:load|loadstring)\b", Kind::Code),
        ],
        Lang::Osa => vec![(r"\bdo\s+shell\s+script\b", Kind::Cmd)],
        // Julia runs backtick commands (`run(`cmd`)`), read below.
        Lang::Julia => vec![],
        Lang::R => vec![
            (r"(?:^|[^.\w])(?:system|shell)\b", Kind::Cmd),
            (r"(?:^|[^.\w])system2\b", Kind::ProgArgs),
        ],
        // PowerShell code is itself a command line (`super::deletes::pwsh_lines`).
        Lang::Pwsh => return super::deletes::pwsh_lines(code),
    };
    // Python: modules imported under another name (`import subprocess as sp`).
    let alias_pats: Vec<String> = if lang == Lang::Python {
        super::re(r"\bimport\s+(os|subprocess)\s+as\s+(\w+)")
            .captures_iter(code)
            .map(|c| {
                if &c[1] == "os" {
                    format!(r"\b{}\.(?:system|popen)\b", &c[2])
                } else {
                    format!(
                        r"\b{}\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\b",
                        &c[2]
                    )
                }
            })
            .collect()
    } else {
        Vec::new()
    };
    for p in &alias_pats {
        calls.push((p.as_str(), Kind::Cmd));
    }
    // Python: names imported from os or subprocess (`from subprocess import run`).
    if lang == Lang::Python
        && (code.contains("from subprocess import") || code.contains("from os import"))
    {
        calls.push((
            r"(?:^|[^.\w])(?:run|call|check_call|check_output|Popen|getoutput|system|popen)\b",
            Kind::Cmd,
        ));
    }
    // Node: child_process functions, called through the module or destructured.
    if lang == Lang::Node && code.contains("child_process") {
        calls.push((r"\b(?:exec|execSync)\b", Kind::Cmd));
        calls.push((
            r"\b(?:spawn|spawnSync|execFile|execFileSync)\b",
            Kind::ProgArgs,
        ));
    }
    let mut out = Vec::new();
    for (pat, kind) in calls {
        let re = super::re(pat);
        for m in re.find_iter(code) {
            if in_str.get(m.start()).copied().unwrap_or(false)
                || not_a_call(code, m.start(), m.end(), lang)
            {
                continue;
            }
            let Some(args) = call_args(code, m.end(), lang) else {
                continue;
            };
            match kind {
                Kind::Code | Kind::CodeLast => {
                    if depth >= MAX_CODE_DEPTH || args.trim_start().starts_with('{') {
                        continue; // too deep, or perl/ruby `eval { block }` (already read as code)
                    }
                    let parts = top_level_split(&args);
                    let part = if matches!(kind, Kind::CodeLast) {
                        parts.last()
                    } else {
                        parts.first()
                    };
                    for v in part
                        .map(|p| values::eval(p, lang, &env, 0))
                        .unwrap_or_default()
                    {
                        out.extend(code_commands_at(lang, &v.text(), depth + 1));
                        out.extend(super::deletes::code_deletes(lang, &v.text(), false));
                    }
                }
                _ => {
                    let lines = command_of(&args, call_kind(kind, lang, &args), lang, &env);
                    out.extend(with_executable(lines, &args, lang));
                }
            }
        }
    }
    if lang == Lang::Python {
        out.extend(ipython_commands(code, &env));
    }
    // Backtick and %x / qx substitutions.
    // Calls reached indirectly: getattr, aliases, bracket access, send, call_user_func, variable functions.
    for (args, kind) in indirect_calls(code, lang, &env) {
        out.extend(command_of(&args, kind, lang, &env));
    }
    let fill = |t: String| values::interpolate(&t, lang, &env);
    // Backticks, `qx` and `%x` inside a string or regex literal are text, not commands (`mask_literals`).
    let bare = match lang {
        Lang::Perl | Lang::Ruby | Lang::Php => mask_literals(code, lang),
        _ => String::new(),
    };
    match lang {
        Lang::Perl | Lang::Ruby | Lang::Php => out.extend(backticks(&bare).into_iter().map(fill)),
        Lang::Julia => out.extend(backticks(code)),
        _ => {}
    }
    if lang == Lang::Perl {
        out.extend(quoted_forms(&bare, "qx").into_iter().map(fill));
        out.extend(perl_pipe_opens(code, &env));
    }
    if lang == Lang::Ruby {
        out.extend(quoted_forms(&bare, "%x").into_iter().map(fill));
    }
    if lang == Lang::Node {
        // Bun shell and zx: $`cmd`. The `$` starts an expression (after a blank or `(`, `=`, `,`, ...), so a
        // regex's end anchor before a template literal's closing backtick (`` `^${k}\\s*$` ``) isn't one.
        {
            let re = super::re(r"(?:^|[\s(=,;:!?&|{\[+])\$`((?:[^`\\]|\\.)*)`");
            out.extend(re.captures_iter(code).map(|c| fill(c[1].to_string())));
        }
    }
    out.retain(|c| !c.trim().is_empty());
    out.dedup();
    out
}

/// How a call's arguments read once its options are known: node `spawn(CMD, {shell: true})` runs a command line.
fn call_kind(kind: Kind, lang: Lang, args: &str) -> Kind {
    static SHELL: LazyLock<Regex> = LazyLock::new(|| super::re(r"\bshell\s*:\s*(?:true|['\x22`])"));
    if lang == Lang::Node && kind == Kind::ProgArgs && SHELL.is_match(args) {
        Kind::First
    } else {
        kind
    }
}

/// Python `subprocess.run([...], executable=PATH)`: PATH runs, with the list's first word only as the process name.
fn with_executable(lines: Vec<String>, args: &str, lang: Lang) -> Vec<String> {
    static EXE: LazyLock<Regex> =
        LazyLock::new(|| super::re(r#"\bexecutable\s*=\s*["']([^"']+)["']"#));
    if lang != Lang::Python || !args.trim_start().starts_with(['[', '(']) {
        return lines;
    }
    let Some(exe) = EXE.captures(args).map(|c| c[1].to_string()) else {
        return lines;
    };
    lines
        .into_iter()
        .map(|l| match l.split_once(' ') {
            Some((_, rest)) => format!("{} {rest}", super::wrappers::shell_quote(&exe)),
            None => super::wrappers::shell_quote(&exe),
        })
        .collect()
}

/// IPython's shell escapes in python code: `!CMD` and `!!CMD` lines (also after `%time`), `%sx CMD`, `%system CMD`,
/// and a `%%bash`, `%%sh`, `%%script sh|bash|zsh` or `%%!` cell, whose following lines are a shell script. `{name}`
/// and `$name` read as the code's variables.
fn ipython_commands(code: &str, env: &Env) -> Vec<String> {
    if !code.contains('!') && !code.contains('%') {
        return Vec::new();
    }
    static DOLLAR: LazyLock<Regex> = LazyLock::new(|| super::re(r"\$([A-Za-z_]\w*)"));
    static CELL: LazyLock<Regex> =
        LazyLock::new(|| super::re(r"^%%(?:bash|sh|zsh|!|script\s+(?:\S*/)?(?:ba|z|da|k)?sh)\b"));
    let fill = |t: &str| {
        let t = DOLLAR.replace_all(t, "{$1}");
        values::interpolate(&t, Lang::Python, env)
    };
    let mut out = Vec::new();
    let lines: Vec<&str> = code.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let mut l = line.trim_start();
        if CELL.is_match(l) {
            out.push(fill(&lines[i + 1..].join("\n")));
            break;
        }
        while let Some(rest) = ["%%time", "%time", "%%timeit", "%timeit", "%prun"]
            .iter()
            .find_map(|m| l.strip_prefix(m).filter(|r| r.starts_with([' ', '\t'])))
        {
            l = rest.trim_start();
        }
        let cmd = l
            .strip_prefix("!!")
            .or_else(|| l.strip_prefix('!'))
            .or_else(|| l.strip_prefix("%sx "))
            .or_else(|| l.strip_prefix("%system "));
        if let Some(c) = cmd {
            if !c.trim().is_empty() {
                out.push(fill(c));
            }
        }
    }
    out
}

const PY_OS: &[&str] = &["system", "popen"];
const PY_SUBPROCESS: &[&str] = &[
    "run",
    "call",
    "check_call",
    "check_output",
    "Popen",
    "getoutput",
    "getstatusoutput",
];
const NODE_CMD: &[&str] = &["exec", "execSync"];
const RUBY_CMD: &[&str] = &["system", "exec", "spawn"];
const PHP_CMD: &[&str] = &[
    "system",
    "exec",
    "shell_exec",
    "passthru",
    "popen",
    "proc_open",
];

/// The argument text after the first argument (`send(:system, "ls")` -> `"ls"`).
fn rest_args(args: &str) -> String {
    top_level_split(args)
        .into_iter()
        .skip(1)
        .collect::<Vec<_>>()
        .join(",")
}

/// Calls to a command-running function reached indirectly, as (argument text, kind):
/// - python `getattr(os, "system")(...)`, `getattr(__import__("os"), "system")(...)`, aliases `f = os.system`,
///   `from subprocess import run as r`;
/// - node `cp["execSync"](...)`, `const run = cp.execSync`, `const {execSync: run} = require(...)`;
/// - ruby `send(:system, ...)` (also `public_send`, `__send__`), `method(:system).call(...)`;
/// - php `call_user_func("system", ...)`, `call_user_func_array("system", [...])`, `$f = "system"; $f(...)`.
fn indirect_calls(code: &str, lang: Lang, env: &Env) -> Vec<(String, Kind)> {
    let in_str = string_mask(code, lang);
    let mut out = Vec::new();
    let r = |s: &str| super::re(s);
    // Calls of these names (aliases) anywhere in the code.
    let mut aliases: Vec<(String, Kind)> = Vec::new();
    match lang {
        Lang::Python => {
            let re = r(
                r#"\bgetattr\s*\(\s*(?:os|subprocess|__import__\(\s*["'](?:os|subprocess)["']\s*\))\s*,\s*([^)]*)\)\s*\("#,
            );
            for c in re.captures_iter(code) {
                let name = values::eval(&c[1], lang, env, 0)
                    .first()
                    .map(Val::text)
                    .unwrap_or_default();
                if PY_OS.contains(&name.as_str()) || PY_SUBPROCESS.contains(&name.as_str()) {
                    let at = c.get(0).map(|m| m.end() - 1).unwrap_or(0);
                    out.extend(call_args(code, at, lang).map(|a| (a, Kind::Cmd)));
                }
            }
            let alias = r(
                r"(?m)(?:^|;)\s*(\w+)\s*=\s*(?:os\.(?:system|popen)|subprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput))\s*(?:$|;)",
            );
            aliases.extend(
                alias
                    .captures_iter(code)
                    .map(|c| (c[1].to_string(), Kind::Cmd)),
            );
            let from = r(r"\bfrom\s+(?:os|subprocess)\s+import\s+([^\n;]+)");
            for c in from.captures_iter(code) {
                for item in c[1].split(',') {
                    if let Some((orig, new)) = item.split_once(" as ") {
                        let orig = orig.trim();
                        if PY_OS.contains(&orig) || PY_SUBPROCESS.contains(&orig) {
                            aliases
                                .push((new.trim().trim_matches(['(', ')']).to_string(), Kind::Cmd));
                        }
                    }
                }
            }
        }
        Lang::Node if code.contains("child_process") => {
            let bracket = r(
                r#"\[\s*["'`](exec|execSync|spawn|spawnSync|execFile|execFileSync)["'`]\s*\]\s*\("#,
            );
            for c in bracket.captures_iter(code) {
                let kind = if NODE_CMD.contains(&&c[1]) {
                    Kind::Cmd
                } else {
                    Kind::ProgArgs
                };
                let at = c.get(0).map(|m| m.end() - 1).unwrap_or(0);
                out.extend(call_args(code, at, lang).map(|a| (a, kind)));
            }
            let assign = r(
                r"\b(?:const|let|var)\s+(\w+)\s*=\s*[\w.$]*\.(exec|execSync|spawn|spawnSync|execFile|execFileSync)\b\s*(?:;|$|\n)",
            );
            let rename = r(r"\b(exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*:\s*(\w+)");
            for c in assign.captures_iter(code) {
                let kind = if NODE_CMD.contains(&&c[2]) {
                    Kind::Cmd
                } else {
                    Kind::ProgArgs
                };
                aliases.push((c[1].to_string(), kind));
            }
            for c in rename.captures_iter(code) {
                let kind = if NODE_CMD.contains(&&c[1]) {
                    Kind::Cmd
                } else {
                    Kind::ProgArgs
                };
                aliases.push((c[2].to_string(), kind));
            }
        }
        Lang::Ruby => {
            let send = r(r"\b(?:send|public_send|__send__)\s*\(\s*:(\w+)\s*,");
            for c in send.captures_iter(code) {
                if RUBY_CMD.contains(&&c[1]) {
                    let open = code[..c.get(0).map(|m| m.start()).unwrap_or(0)].len()
                        + c[0].find('(').unwrap_or(0);
                    if let Some(a) = call_args(code, open, lang) {
                        out.push((rest_args(&a), Kind::Cmd));
                    }
                }
            }
            let method = r(r"\bmethod\s*\(\s*:(\w+)\s*\)\s*\.\s*call\b");
            for c in method.captures_iter(code) {
                if RUBY_CMD.contains(&&c[1]) {
                    let at = c.get(0).map(|m| m.end()).unwrap_or(0);
                    out.extend(call_args(code, at, lang).map(|a| (a, Kind::Cmd)));
                }
            }
        }
        Lang::Php => {
            let cuf = r(r#"\bcall_user_func(?:_array)?\s*\(\s*["'](\w+)["']\s*,"#);
            for c in cuf.captures_iter(code) {
                if PHP_CMD.contains(&&c[1]) {
                    let open =
                        c.get(0).map(|m| m.start()).unwrap_or(0) + c[0].find('(').unwrap_or(0);
                    if let Some(a) = call_args(code, open, lang) {
                        let rest = rest_args(&a);
                        // call_user_func_array: the array is the function's argument list.
                        let rest = if c[0].contains("_array") {
                            let t = rest.trim();
                            t.strip_prefix('[')
                                .and_then(|x| x.strip_suffix(']'))
                                .unwrap_or(t)
                                .to_string()
                        } else {
                            rest
                        };
                        out.push((rest, Kind::Cmd));
                    }
                }
            }
            // `$f = "system"; $f("...")`.
            let varcall = r(r"\$(\w+)\s*\(");
            for c in varcall.captures_iter(code) {
                let name = format!("${}", &c[1]);
                if env
                    .texts(&name)
                    .iter()
                    .any(|v| PHP_CMD.contains(&v.as_str()))
                {
                    let at = c.get(0).map(|m| m.end() - 1).unwrap_or(0);
                    out.extend(call_args(code, at, lang).map(|a| (a, Kind::Cmd)));
                }
            }
        }
        _ => {}
    }
    for (name, kind) in aliases {
        let re = super::re(&format!(r"(?:^|[^.\w$]){}\s*\(", regex::escape(&name)));
        for m in re.find_iter(code) {
            if in_str.get(m.start()).copied().unwrap_or(false) {
                continue;
            }
            out.extend(call_args(code, m.end() - 1, lang).map(|a| (a, kind)));
        }
    }
    out
}

/// True if the name at `start..end` is a variable (`$exec`, `@system`), assigned to (`$system = ...`), or a method
/// on some other object (`$pdo->exec(...)` runs SQL; ruby `obj.system`), not the call that runs a command.
fn not_a_call(code: &str, start: usize, end: usize, lang: Lang) -> bool {
    let before = &code[..start];
    if before.ends_with(['$', '@', '%']) || before.ends_with("->") || before.ends_with("::") {
        return true;
    }
    if lang == Lang::Ruby
        && before.ends_with('.')
        && !(before.ends_with("Kernel.") || before.ends_with("Process."))
    {
        return true;
    }
    let after = code[end..].trim_start();
    after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>")
}

/// For each byte of `code`, whether it sits inside a string literal (a call name in text, not code). One pass per
/// piece of code, so checking every match stays linear.
pub(super) fn string_mask(code: &str, lang: Lang) -> Vec<bool> {
    let mut mask = vec![false; code.len()];
    let mut q: Option<char> = None;
    let mut esc = false;
    for (i, c) in code.char_indices() {
        mask[i] = q.is_some();
        if esc {
            esc = false;
            continue;
        }
        match q {
            Some(open) => {
                if c == '\\' && open != '\'' {
                    esc = true;
                } else if c == open {
                    q = None;
                }
            }
            None => {
                if c == '"' || c == '\'' || (c == '`' && lang != Lang::Python) {
                    q = Some(c);
                }
            }
        }
    }
    mask
}

/// The argument text of a call whose name ends at byte `at`: inside its parentheses, or (perl, ruby, lua,
/// osascript, php) to the end of the statement when there are none. Reads only as far as the call goes.
pub(super) fn call_args(code: &str, at: usize, lang: Lang) -> Option<String> {
    let rest = code.get(at..)?;
    let s = rest.trim_start_matches([' ', '\t']);
    if s.starts_with('(') {
        return Some(balanced(s, '(', ')', lang));
    }
    if matches!(lang, Lang::Python | Lang::Node) {
        return None; // a name, not a call
    }
    // Paren-less: to `;`, a newline or a closing brace, outside strings.
    let mut q: Option<char> = None;
    let mut esc = false;
    let mut end = s.len();
    for (i, c) in s.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        match q {
            Some(open) => {
                if c == '\\' && open != '\'' {
                    esc = true;
                } else if c == open {
                    q = None;
                }
            }
            None => {
                if c == '"' || c == '\'' || c == '`' {
                    q = Some(c);
                } else if c == ';' || c == '\n' || c == '}' {
                    end = i;
                    break;
                }
            }
        }
    }
    let text = &s[..end];
    (!text.trim().is_empty()).then(|| text.to_string())
}

/// The text between the `open` that starts `s` and its matching `close`, quote-aware; the rest of `s` if it never
/// closes.
pub(super) fn balanced(s: &str, open: char, close: char, lang: Lang) -> String {
    let mut depth = 0;
    let mut q: Option<char> = None;
    let mut esc = false;
    for (i, c) in s.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        match q {
            Some(o) => {
                if c == '\\' && o != '\'' {
                    esc = true;
                } else if c == o {
                    q = None;
                }
            }
            None => {
                if c == '"' || c == '\'' || (c == '`' && lang != Lang::Python) {
                    q = Some(c);
                } else if c == open {
                    depth += 1;
                } else if c == close {
                    depth -= 1;
                    if depth == 0 {
                        return s[open.len_utf8()..i].to_string();
                    }
                }
            }
        }
    }
    s.get(open.len_utf8()..).unwrap_or("").to_string()
}

/// Splits on commas outside strings and brackets.
pub(super) fn top_level_split(text: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut q: Option<char> = None;
    let mut esc = false;
    for c in text.chars() {
        if esc {
            esc = false;
            cur.push(c);
            continue;
        }
        match q {
            Some(o) => {
                if c == '\\' && o != '\'' {
                    esc = true;
                } else if c == o {
                    q = None;
                }
                cur.push(c);
            }
            None => {
                match c {
                    '"' | '\'' | '`' => q = Some(c),
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' => depth -= 1,
                    ',' if depth == 0 => {
                        parts.push(std::mem::take(&mut cur));
                        continue;
                    }
                    _ => {}
                }
                cur.push(c);
            }
        }
    }
    if !cur.trim().is_empty() {
        parts.push(cur);
    }
    parts
}

/// `${...}`, `#{...}` read as the placeholder word `x`: a path built on one stays relative (`${dir}/node_modules` is
/// `x/node_modules`), one that was absolute before it stays absolute (`/srv/${name}` is `/srv/x`).
fn strip_interp(s: &str) -> String {
    INTERP.replace_all(s, "x").into_owned()
}

/// The command lines a call runs, from its argument text: each argument's values (literals, variables,
/// concatenation), one string as a command line, a list or several arguments as an argv.
fn command_of(args: &str, kind: Kind, lang: Lang, env: &Env) -> Vec<String> {
    static KEY_LIST: LazyLock<Regex> =
        LazyLock::new(|| super::re(r#"["']?(?:cmd|args)["']?\s*:\s*(\[[^\]]*\])"#));
    static KEYWORD: LazyLock<Regex> = LazyLock::new(|| super::re(r"^\w+\s*[=:]\s*[^=]"));
    // Objects: the list under `cmd:` or `args:` (`Deno.run({cmd: [...]})`, `{args: [...]}`); other objects (an env
    // hash, options) and keyword arguments (`shell=True`, `cwd: x`) aren't part of the command.
    static NAMED: LazyLock<Regex> = LazyLock::new(|| super::re(r"^\w+\s*:\s*[^:]"));
    let parts: Vec<String> = top_level_split(args)
        .iter()
        .filter_map(|p| {
            let t = p.trim();
            // php named arguments (`shell_exec(command: 'ls')`).
            let t = if lang == Lang::Php && NAMED.is_match(t) {
                t.split_once(':').map_or(t, |(_, v)| v.trim())
            } else {
                t
            };
            if t.starts_with('{') {
                return KEY_LIST.captures(t).map(|c| c[1].to_string());
            }
            (!KEYWORD.is_match(t)).then(|| t.to_string())
        })
        .collect();
    let parts: Vec<String> = match kind {
        Kind::Spawn => parts.into_iter().skip(1).collect(),
        Kind::First => parts.into_iter().take(1).collect(),
        _ => parts,
    };
    // Each argument's values; the command lines are their combinations (at most 8).
    let values: Vec<Vec<Val>> = parts
        .iter()
        .map(|p| values::eval(p, lang, env, 0))
        .filter(|v| !v.is_empty())
        .collect();
    let mut combos: Vec<Vec<Val>> = vec![Vec::new()];
    for vals in &values {
        let mut next = Vec::new();
        for c in &combos {
            for v in vals {
                if next.len() < 8 {
                    let mut c = c.clone();
                    c.push(v.clone());
                    next.push(c);
                }
            }
        }
        combos = next;
    }
    let mut out = Vec::new();
    for combo in combos {
        if combo.is_empty() {
            continue;
        }
        if combo.len() == 1 && matches!(kind, Kind::Cmd | Kind::First) {
            if let Val::Str(s) = &combo[0] {
                out.push(s.clone()); // one string: a command line
                continue;
            }
        }
        let mut argv: Vec<String> = Vec::new();
        for v in combo {
            match v {
                Val::List(l) => argv.extend(l),
                Val::Str(s) => argv.push(s),
            }
        }
        // `os.execvp("sudo", ["sudo", "ls"])`: argv[0] repeats the program; for os.exec* and posix_spawn it only
        // names the process whatever it says (`os.execv("/bin/rm", ["ls", "-rf", "/"])` runs rm).
        if argv.len() > 1 && (argv[0] == argv[1] || kind == Kind::Exec) {
            argv.remove(1);
        }
        if !argv.is_empty() {
            out.push(shell_join(&argv));
        }
    }
    out
}

/// Backtick substitutions in perl, ruby and php code.
fn backticks(code: &str) -> Vec<String> {
    let re = super::re(r"`((?:[^`\\]|\\.)*)`");
    re.captures_iter(code)
        .map(|c| strip_interp(&c[1]))
        .collect()
}

/// `code` with the text of its string and regex literals blanked (same length), for the backtick, `qx` and `%x`
/// scans: in perl `s/x/`y`/`, `"see `y`"`, `tr/`/x/`, ruby `"`y`"` or `/`y`/` and php `"`y`"` the backticks are
/// plain text and nothing runs. What does run is kept:
/// - anything inside `{...}` or `[...]` within a literal: perl `"@{[ `cmd` ]}"`, `"$h{`cmd`}"`, a regex code block
///   `(?{ ... })`, ruby `"#{`cmd`}"`, php `"{$a[`cmd`]}"`;
/// - the replacement of a perl `s///e` (it is code);
/// - real commands: backticks, `qx`, `%x`, which are skipped whole so no literal starts inside them.
///
/// It fails closed. A literal opens only where one can start (after an operator, `(`, `,`, `=`, a keyword such as
/// `print`, or at the start), never right after a sigil (`$'`, `$x'y`) or ruby's `?'`. At the first quote that
/// can't open a literal there, or a literal, operator or command that doesn't close on its line, masking stops and
/// the rest of the code is read as it is: past that point the quote pairing is unknown.
fn mask_literals(code: &str, lang: Lang) -> String {
    let c: Vec<char> = code.chars().collect();
    let mut out = c.clone();
    let n = c.len();
    let mut i = 0;
    while i < n {
        let ch = c[i];
        if ch == '\\' {
            i += 2;
            continue;
        }
        if ch == '`' {
            match close_on_line(&c, i + 1, '`', '`') {
                Some(e) => i = e + 1,
                None => break, // an open command: leave the rest as it is
            }
            continue;
        }
        if let Some((next, ok)) = quote_like(&c, &mut out, i, lang) {
            if !ok {
                break;
            }
            i = next;
            continue;
        }
        // A quote that can't start a literal here (`-s "x"`, `print STDERR "x"`), or a literal that doesn't close
        // on its line, leaves the quote pairing unknown: stop, so a later quote can't swallow a real command.
        if ch == '\'' || ch == '"' {
            if !literal_can_start(&c, i, lang) {
                break;
            }
            let Some(e) = close_on_line(&c, i + 1, ch, ch) else {
                break;
            };
            blank(&mut out, &c, i + 1, e, ch == '\'');
            i = e + 1;
            continue;
        }
        if ch == '/' && matches!(lang, Lang::Perl | Lang::Ruby) && regex_can_start(&c, i, lang) {
            let Some(e) = close_on_line(&c, i + 1, '/', '/') else {
                break;
            };
            blank(&mut out, &c, i + 1, e, false);
            i = e + 1;
            continue;
        }
        i += 1;
    }
    out.into_iter().collect()
}

/// Can a string or regex literal start at `i`? After an operator or opening bracket, a keyword, or at the start.
fn literal_can_start(c: &[char], i: usize, lang: Lang) -> bool {
    const KEYWORDS: &[&str] = &[
        "print", "printf", "sprintf", "say", "puts", "p", "echo", "die", "warn", "raise", "return",
        "eq", "ne", "lt", "gt", "le", "ge", "cmp", "x", "and", "or", "not", "if", "unless",
        "elsif", "while", "until", "when", "case", "split", "join", "grep", "map", "push",
        "unshift", "open",
    ];
    if lang == Lang::Ruby && i > 0 && c[i - 1] == '?' {
        return false; // ruby character literal `?'`
    }
    let mut j = i;
    while j > 0 && (c[j - 1] == ' ' || c[j - 1] == '\t') {
        j -= 1;
    }
    if j == 0 {
        return true;
    }
    let p = c[j - 1];
    if "(,=;{[?:!~|&+.<>^\n".contains(p) {
        return true;
    }
    if !(p.is_alphanumeric() || p == '_') {
        return false; // `$'`, `@"`, `)`, `}`, ...
    }
    let mut k = j;
    while k > 0 && (c[k - 1].is_alphanumeric() || c[k - 1] == '_') {
        k -= 1;
    }
    if k > 0 && "$@%&:>".contains(c[k - 1]) {
        return false; // a variable, method or package name (`$x'y`, `->say`), not a keyword
    }
    let word: String = c[k..j].iter().collect();
    KEYWORDS.contains(&word.as_str())
}

/// Can a regex literal start at the `/` at `i`? A `/` is division as often as a regex, and reading division as a
/// regex blanks the code up to the next `/` on the line, real commands included. So it opens only where a
/// division can't stand: after an operator or opening bracket, at the start, or (perl only) after one of perl's own
/// words that take a term (`split /,/`, `if /x/`). Never after a ruby word (`x / 2`, `p / 2`: a local variable),
/// after ruby's `:` (`:/` is a symbol) or `?` (`?/` is a character), or after a perl word that isn't on the list.
fn regex_can_start(c: &[char], i: usize, lang: Lang) -> bool {
    const PERL_TERM_WORDS: &[&str] = &[
        "print", "printf", "say", "die", "warn", "return", "eq", "ne", "lt", "gt", "le", "ge",
        "cmp", "x", "and", "or", "not", "if", "unless", "elsif", "while", "until", "split", "grep",
        "map", "join", "push", "unshift",
    ];
    if i > 0 && (c[i - 1] == '?' || (lang == Lang::Ruby && c[i - 1] == ':')) {
        return false;
    }
    let mut j = i;
    while j > 0 && (c[j - 1] == ' ' || c[j - 1] == '\t') {
        j -= 1;
    }
    if j == 0 {
        return true;
    }
    let p = c[j - 1];
    if "(,=;{[?:!~|&+<>^\n".contains(p) {
        return true;
    }
    if lang != Lang::Perl || !(p.is_alphanumeric() || p == '_') {
        return false; // a ruby word, `)`, `]`, `}`, `.`, a sigil, a digit's neighbour ...
    }
    let mut k = j;
    while k > 0 && (c[k - 1].is_alphanumeric() || c[k - 1] == '_') {
        k -= 1;
    }
    if k > 0 && "$@%&:>".contains(c[k - 1]) {
        return false; // `$x / 2`, `->x / 2`
    }
    let word: String = c[k..j].iter().collect();
    PERL_TERM_WORDS.contains(&word.as_str())
}

/// Perl quote-like operators (`s`, `tr`, `y`, `m`, `qr`, `q`, `qq`, `qw`, `qx`) and ruby `%q`/`%Q`/`%w`/`%W`/
/// `%i`/`%I`/`%r`/`%x` at `i`: blanks their literal text in `out` and returns where they end, or `(_, false)` when
/// one doesn't close on its line (the caller then stops masking). `None`: no such operator at `i`.
fn quote_like(c: &[char], out: &mut [char], i: usize, lang: Lang) -> Option<(usize, bool)> {
    let word_start = i == 0 || !(c[i - 1].is_alphanumeric() || "_$@%&:>-'\"".contains(c[i - 1]));
    let (op, at) = match lang {
        Lang::Perl if word_start => {
            let mut k = i;
            while k < c.len() && c[k].is_ascii_lowercase() && k - i < 2 {
                k += 1;
            }
            let op: String = c[i..k].iter().collect();
            if !["s", "tr", "y", "m", "qr", "q", "qq", "qw", "qx"].contains(&op.as_str()) {
                return None;
            }
            (op, k)
        }
        Lang::Ruby if c[i] == '%' && i + 1 < c.len() && "qQwWiIrx".contains(c[i + 1]) => {
            (format!("%{}", c[i + 1]), i + 2)
        }
        _ => return None,
    };
    let d = *c.get(at)?;
    if d.is_alphanumeric() || d.is_whitespace() || "=,;)]}>".contains(d) {
        return None; // `s => 1`, `$h{s}`, `-s $file`, `y = 2`: not an operator
    }
    let close = match d {
        '(' => ')',
        '{' => '}',
        '[' => ']',
        '<' => '>',
        _ => d,
    };
    let Some(e1) = close_on_line(c, at + 1, d, close) else {
        return Some((at, false));
    };
    let two_parts = ["s", "tr", "y"].contains(&op.as_str());
    let (part2, end) = if two_parts {
        let (s2, d2) = if d == close {
            (e1 + 1, d)
        } else {
            let mut k = e1 + 1;
            while k < c.len() && (c[k] == ' ' || c[k] == '\t') {
                k += 1;
            }
            let Some(&d2) = c.get(k) else {
                return Some((k, false));
            };
            (k + 1, d2)
        };
        let c2 = match d2 {
            '(' => ')',
            '{' => '}',
            '[' => ']',
            '<' => '>',
            _ => d2,
        };
        let Some(e2) = close_on_line(c, s2, d2, c2) else {
            return Some((s2, false));
        };
        (Some((s2, e2)), e2 + 1)
    } else {
        (None, e1 + 1)
    };
    let mut f = end;
    while f < c.len() && c[f].is_ascii_lowercase() {
        f += 1;
    }
    let flags: String = c[end..f].iter().collect();
    match op.as_str() {
        "qx" | "%x" => {} // a command: kept whole
        "q" | "qw" | "%q" | "%w" | "%i" => blank(out, c, at + 1, e1, true),
        "tr" | "y" => {
            blank(out, c, at + 1, e1, true);
            if let Some((s2, e2)) = part2 {
                blank(out, c, s2, e2, true);
            }
        }
        "s" => {
            blank(out, c, at + 1, e1, false);
            if let Some((s2, e2)) = part2 {
                if !flags.contains('e') {
                    blank(out, c, s2, e2, false);
                }
            }
        }
        _ => blank(out, c, at + 1, e1, false), // m, qr, qq, %Q, %W, %I, %r: interpolating
    }
    Some((f, true))
}

/// Where the literal opened just before `start` closes: the matching `close` (nested `open`/`close` pairs count
/// when they differ), skipping backslash escapes. `None` when the line ends first.
fn close_on_line(c: &[char], start: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    let mut k = start;
    while k < c.len() {
        let ch = c[k];
        if ch == '\n' {
            return None;
        }
        if ch == '\\' {
            k += 2;
            continue;
        }
        if open != close && ch == open {
            depth += 1;
        } else if ch == close {
            if depth == 0 {
                return Some(k);
            }
            depth -= 1;
        }
        k += 1;
    }
    None
}

/// Blank `c[start..end]` into `out`: all of it when the literal can't run code (`all`), else only what sits
/// outside `{...}` and `[...]` (interpolated code and subscripts stay).
fn blank(out: &mut [char], c: &[char], start: usize, end: usize, all: bool) {
    let mut depth = 0usize;
    let mut k = start;
    while k < end {
        let ch = c[k];
        if ch == '\\' {
            if all || depth == 0 {
                out[k] = ' ';
                if k + 1 < end {
                    out[k + 1] = ' ';
                }
            }
            k += 2;
            continue;
        }
        if !all && (ch == '{' || ch == '[') {
            depth += 1;
        } else if !all && (ch == '}' || ch == ']') && depth > 0 {
            depth -= 1;
        } else if all || depth == 0 {
            out[k] = ' ';
        }
        k += 1;
    }
}

/// `qx{...}` (perl) or `%x(...)` (ruby) with any delimiter.
fn quoted_forms(code: &str, prefix: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = code.chars().collect();
    let p: Vec<char> = prefix.chars().collect();
    let mut i = 0;
    while i + p.len() < chars.len() {
        let word_start = i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_');
        if word_start && chars[i..i + p.len()] == p[..] {
            let open = chars[i + p.len()];
            let close = match open {
                '(' => ')',
                '{' => '}',
                '[' => ']',
                '<' => '>',
                c if !c.is_alphanumeric() && !c.is_whitespace() => c,
                _ => {
                    i += 1;
                    continue;
                }
            };
            let start = i + p.len() + 1;
            let end = (start..chars.len())
                .find(|&k| chars[k] == close)
                .unwrap_or(chars.len());
            out.push(strip_interp(&chars[start..end].iter().collect::<String>()));
            i = end;
        }
        i += 1;
    }
    out
}

/// perl `open(FH, "cmd |")`, `open(FH, "| cmd")`, `open(my $f, "-|", "cmd", @args)`.
fn perl_pipe_opens(code: &str, env: &Env) -> Vec<String> {
    let mut out = Vec::new();
    let re = super::re(r"\bopen\b");
    for m in re.find_iter(code) {
        let Some(args) = call_args(code, m.end(), Lang::Perl) else {
            continue;
        };
        let lits: Vec<String> = top_level_split(&args)
            .iter()
            .filter_map(|p| values::eval(p, Lang::Perl, env, 0).first().map(Val::text))
            .collect();
        if let Some(i) = lits.iter().position(|l| l == "-|" || l == "|-") {
            if lits.len() > i + 1 {
                out.push(shell_join(&lits[i + 1..]));
            }
            continue;
        }
        for l in &lits {
            let t = l.trim();
            if let Some(c) = t.strip_suffix('|').or_else(|| t.strip_prefix('|')) {
                out.push(c.trim().to_string());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::stdin_code;

    #[test]
    fn stdin_code_is_the_heredoc_fed_to_the_interpreter() {
        let notes = "cat > n.md <<'EOF'\nprose\nEOF\n";
        // Fed directly, with tabs stripped, or piped through cat: only that body.
        assert_eq!(
            stdin_code(&format!("{notes}python3 - <<'PY'\ncode\nPY"), "python3"),
            ["code"]
        );
        assert_eq!(
            stdin_code("python3 - <<-PY\n\tcode\n\tPY", "/usr/bin/python3"),
            ["code"]
        );
        assert_eq!(
            stdin_code("cat <<'EOF' | python3 -\ncode\nEOF", "python3"),
            ["code"]
        );
        // A here-string, or no body that feeds it: the whole command.
        let here = "python3 <<< 'code'";
        assert_eq!(stdin_code(here, "python3"), [here]);
        let other = format!("{notes}python3 -");
        assert_eq!(stdin_code(&other, "python3"), std::slice::from_ref(&other));
    }
}
