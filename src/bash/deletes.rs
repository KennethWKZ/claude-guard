//! Recursive deletes the shell rules can't see on their own (Rust only):
//!
//! - Interpreter code that deletes a folder tree (`code_deletes`): node `fs.rmSync`/`rmdirSync`/`rm` with
//!   `recursive: true`, `Deno.remove*`, fs-extra `remove*`/`emptyDir*`, `rimraf`; python `shutil.rmtree`; ruby
//!   `FileUtils.rm_rf`/`rm_r`/`rmtree`/`remove_dir`/`remove_entry`; perl `remove_tree`/`rmtree` and `File::Find` walks
//!   that unlink or rmdir; julia `rm(…, recursive=true)`; R `unlink(…, recursive=TRUE)`. Each target becomes an
//!   `rm -rf` line for the nested check, so the `rm -rf` path policy holds (temp and rebuildable folders allowed).
//!   The home (`os.homedir()`, `process.env.HOME`, `Path.home()`, `$ENV{HOME}`, `Dir.home`, ...), temp folders
//!   (`tempfile.mkdtemp()`, `os.tmpdir()`, ...) and the current folder (`os.getcwd()`, `process.cwd()`) read as
//!   those paths (`normalize`), also in the strings code runs as commands. A target the guard can't work out in
//!   code given inline or on stdin asks; in a script file on disk it is left alone.
//! - PowerShell `Remove-Item -Recurse` (and its aliases) as `rm -rf` (`pwsh_lines`).
//! - `… | xargs rm -rf` (`xargs_commands`): input the guard can see (echo or printf words, find or ls starting
//!   folders) is checked as `rm -rf` of it; input it can't see blocks unless every path is in a temp folder.
//! - System folders (`system_files_reason`): recursive delete, move, `chmod -R` or `chown -R` of `/`, `/etc`, `/usr`,
//!   `/bin`, `/sbin`, `/System`, `/Library`, `/private` or anything in them (temp folders excepted).

use std::sync::LazyLock;

use regex::Regex;

use super::interp::{Lang, balanced, call_args, string_mask, top_level_split};
use super::values::{self, UNKNOWN, Val};
use super::wrappers::{shell_join, shell_quote};
use super::{Crash, Cwd, TEMP_ITEM, home_path, pyfs};

pub(super) const UNKNOWN_REASON: &str = "deletes a folder tree at a path the guard can't work out";
/// The command word `code_deletes` hands the nested check for a delete whose target it can't work out; the check
/// turns it into an ask (`unknown_delete_ask`). Callers that only scan the lines (the pip rule) see a harmless word.
pub(super) const UNKNOWN_VERB: &str = "__claude_guard_unknown_delete__";
pub(super) const XARGS_REASON: &str = "recursive force delete by xargs";
pub(super) const SYSTEM_REASON: &str = "changes system files";

/// A temp folder made for the code (`tempfile.mkdtemp()`): a child of /tmp, safe to delete.
const TEMP_CHILD: &str = "/tmp/claude-guard-temp";

/// Cheap words one of which every delete call holds, so code without any pays nothing.
const DELETE_WORDS: &[&str] = &[
    "rmSync", "rmdir", "rm(", "rm (", "rmtree", "rm_r", "remove", "emptyDir", "rimraf", "find",
    "unlink",
];

fn re(p: &str) -> Regex {
    super::re(p)
}

/// How a delete call says it recurses.
#[derive(Clone, Copy, PartialEq)]
enum Rec {
    /// Always recursive (`shutil.rmtree`).
    Always,
    /// Only with a recursive option among its arguments (`fs.rmSync(p, {recursive: true})`).
    Option,
    /// A perl `File::Find` walk: the first argument deletes what it visits, the rest are the folders.
    Walk,
}

/// The delete calls of a language: (pattern ending at the name, how it recurses, every argument is a path).
fn calls(lang: Lang, code: &str) -> Vec<(&'static str, Rec, bool)> {
    match lang {
        Lang::Node => {
            let mut v = vec![
                (
                    r"(?:^|[^\w$])(?:rmSync|rmdirSync|rm|rmdir|removeSync|remove)\b",
                    Rec::Option,
                    false,
                ),
                (
                    r"\b(?:rimraf\s*\.\s*(?:sync|rimrafSync|rimraf|nativeSync|native|manualSync|manual)|rimrafSync|rimraf)\b",
                    Rec::Always,
                    false,
                ),
            ];
            if code.contains("fs-extra") {
                v.push((
                    r"(?:^|[^\w$])(?:removeSync|remove|emptyDirSync|emptyDir)\b",
                    Rec::Always,
                    false,
                ));
            }
            v
        }
        Lang::Python => vec![(r"(?:^|[^\w])(?:rmtree|remove_tree)\b", Rec::Always, false)],
        Lang::Ruby => vec![(
            r"(?:^|[^\w])(?:rm_rf|rm_r|rmtree|remove_dir|remove_entry_secure|remove_entry)\b",
            Rec::Always,
            false,
        )],
        Lang::Perl => vec![
            (
                r"(?:^|[^\w$@%&>:])(?:File::Path::)?(?:remove_tree|rmtree)\b",
                Rec::Always,
                true,
            ),
            (
                r"(?:^|[^\w$@%&>:])(?:File::Find::)?(?:finddepth|find)\b",
                Rec::Walk,
                false,
            ),
        ],
        Lang::Julia => vec![(r"(?:^|[^.\w])rm\b", Rec::Option, false)],
        Lang::R => vec![
            (r"(?:^|[^.\w])unlink\b", Rec::Option, false),
            (r"(?:^|[^.\w])(?:fs::)?dir_delete\b", Rec::Always, false),
        ],
        Lang::Php | Lang::Lua | Lang::Osa | Lang::Pwsh => Vec::new(),
    }
}

/// A recursive option among a call's arguments, as the language writes it.
fn recursive_opt(lang: Lang, args: &str) -> bool {
    static NODE: LazyLock<Regex> =
        LazyLock::new(|| re(r#"["']?\brecursive["']?\s*:\s*(?:true|!0|1)\b"#));
    static JULIA: LazyLock<Regex> = LazyLock::new(|| re(r"\brecursive\s*=\s*true\b"));
    static R: LazyLock<Regex> = LazyLock::new(|| re(r"\brecursive\s*=\s*(?:TRUE|T)\b"));
    match lang {
        Lang::Node => NODE.is_match(args),
        Lang::Julia => JULIA.is_match(args),
        Lang::R => R.is_match(args),
        _ => false,
    }
}

/// The `rm -rf` lines for the folder trees `code` deletes, so the nested check applies the `rm -rf` path policy.
/// A target it can't work out asks when `inline` (code given on the command line or stdin).
pub(super) fn code_deletes(lang: Lang, code: &str, inline: bool) -> Vec<String> {
    let mut out = code_moves(lang, code);
    if !DELETE_WORDS.iter().any(|w| code.contains(w)) {
        return out;
    }
    let calls = calls(lang, code);
    if calls.is_empty() {
        return out;
    }
    let code = normalize(code, lang);
    let in_str = string_mask(&code, lang);
    let env = values::strict(|| values::env_of(&code, lang));
    let mut unknown: Vec<String> = Vec::new();
    for (pat, rec, all_args) in calls {
        for m in super::re(pat).find_iter(&code) {
            // The name starts after the character the pattern may take before it.
            let name_start = m.start()
                + code[m.start()..]
                    .find(|c: char| c.is_alphabetic() || c == '_')
                    .unwrap_or(0);
            if in_str.get(name_start).copied().unwrap_or(false) {
                continue;
            }
            let Some(args) = call_args(&code, m.end(), lang) else {
                continue;
            };
            // A name only listed (`use File::Path qw(remove_tree);`), not called.
            if args.trim().is_empty() || args.trim_start().starts_with([')', ';', ',']) {
                continue;
            }
            if rec == Rec::Option && !recursive_opt(lang, &args) {
                continue;
            }
            let parts = top_level_split(&args);
            let targets: Vec<&String> = match rec {
                Rec::Walk => {
                    static DELETES: LazyLock<Regex> =
                        LazyLock::new(|| re(r"\b(?:unlink|rmdir|remove_tree|rmtree)\b"));
                    if !parts.first().is_some_and(|w| DELETES.is_match(w)) {
                        continue;
                    }
                    parts.iter().skip(1).collect()
                }
                _ if all_args => parts
                    .iter()
                    .filter(|p| !p.trim().starts_with('{'))
                    .collect(),
                _ => parts.iter().take(1).collect(),
            };
            for t in targets {
                let vals = values::strict(|| values::eval(t, lang, &env, 0));
                let mut known = !vals.is_empty();
                for v in &vals {
                    let paths = match v {
                        Val::Str(s) => vec![s.clone()],
                        Val::List(l) => l.clone(),
                    };
                    for p in paths {
                        if p.contains(UNKNOWN) {
                            known = false;
                        } else if !p.trim().is_empty() {
                            let line = format!("rm -rf -- {}", shell_quote(p.trim()));
                            if !out.contains(&line) {
                                out.push(line);
                            }
                        }
                    }
                }
                if !known {
                    unknown
                        .push(snippet(m.as_str().trim_start_matches(|c: char| {
                            !(c.is_alphabetic() || c == '_')
                        })));
                }
            }
        }
    }
    if inline && !unknown.is_empty() {
        unknown.dedup();
        out.push(shell_join(&[UNKNOWN_VERB.to_string(), unknown.join(", ")]));
    }
    out
}

/// What a call in code does to the file tree, for the moved-into-temp delete check (`moved_in`).
#[derive(Clone, Copy, PartialEq)]
enum TreeOp {
    /// `(src, dst)`: moves src to dst.
    Move,
    /// `(target, link)`: makes a symlink at link.
    Link,
    /// `(archive, dir)`: unpacks an archive into dir.
    Extract,
    /// `(src, dst)`: copies a tree keeping its symlinks, src's contents into dst.
    CopyContents,
    /// `(src, dst)`: copies a tree keeping its symlinks, into dst or a folder named after src under it.
    CopyNamed,
}

/// What a call's argument text must hold, or must not, for it to count (`copytree(..., symlinks=True)`).
#[derive(Clone, Copy)]
enum Cond {
    Always,
    Needs(&'static str),
    Lacks(&'static str),
    NeedsLacks(&'static str, &'static str),
}

impl Cond {
    fn holds(self, args: &str) -> bool {
        let has = |p: &str| re(p).is_match(args);
        match self {
            Cond::Always => true,
            Cond::Needs(n) => has(n),
            Cond::Lacks(l) => !has(l),
            Cond::NeedsLacks(n, l) => has(n) && !has(l),
        }
    }
}

/// The calls in a language's code that move, link or unpack, each with the order its first two arguments come in.
fn tree_calls(lang: Lang, code: &str) -> Vec<(&'static str, TreeOp, Cond)> {
    match lang {
        Lang::Python => {
            let mut v = vec![
                (
                    r"(?:^|[^\w.])(?:shutil\s*\.\s*move|os\s*\.\s*(?:renames|rename|replace))\b",
                    TreeOp::Move,
                    Cond::Always,
                ),
                (
                    r"(?:^|[^\w.])os\s*\.\s*symlink\b",
                    TreeOp::Link,
                    Cond::Always,
                ),
                (
                    r"(?:^|[^\w.])(?:shutil\s*\.\s*)?unpack_archive\b",
                    TreeOp::Extract,
                    Cond::Always,
                ),
                (
                    r"(?:^|[^\w.])(?:shutil\s*\.\s*)?copytree\b",
                    TreeOp::CopyContents,
                    Cond::Needs(r"\bsymlinks\s*=\s*True\b"),
                ),
            ];
            if re(r"\bfrom\s+shutil\s+import\b[^\n]*\bmove\b").is_match(code) {
                v.push((r"(?:^|[^\w.])move\b", TreeOp::Move, Cond::Always));
            }
            v
        }
        Lang::Node => {
            let mut v = vec![
                (
                    r"(?:^|[^\w$])(?:renameSync|rename)\b",
                    TreeOp::Move,
                    Cond::Always,
                ),
                (
                    r"(?:^|[^\w$])(?:symlinkSync|symlink)\b",
                    TreeOp::Link,
                    Cond::Always,
                ),
                (
                    r"(?:\.\s*(?:cpSync|cp)|(?:^|[^\w$.])cpSync)\b",
                    TreeOp::CopyContents,
                    Cond::NeedsLacks(r"\brecursive\b", r"\bdereference\s*:\s*true\b"),
                ),
            ];
            if code.contains("fs-extra") {
                v.push((
                    r"(?:^|[^\w$])(?:moveSync|move)\b",
                    TreeOp::Move,
                    Cond::Always,
                ));
                v.push((
                    r"(?:^|[^\w$])(?:copySync|copy)\b",
                    TreeOp::CopyContents,
                    Cond::Lacks(r"\bdereference\s*:\s*true\b"),
                ));
                v.push((
                    r"(?:^|[^\w$])(?:ensureSymlinkSync|ensureSymlink|createSymlinkSync|createSymlink)\b",
                    TreeOp::Link,
                Cond::Always,
                ));
            }
            v
        }
        Lang::Ruby => vec![
            (
                r"(?:^|[^\w])(?:FileUtils\s*(?:\.|::)\s*(?:mv|move)|File\s*(?:\.|::)\s*rename)\b",
                TreeOp::Move,
                Cond::Always,
            ),
            (
                r"(?:^|[^\w])(?:File\s*(?:\.|::)\s*symlink|FileUtils\s*(?:\.|::)\s*(?:ln_sf|ln_s|symlink))\b",
                TreeOp::Link,
                Cond::Always,
            ),
            (
                r"(?:^|[^\w])FileUtils\s*(?:\.|::)\s*cp_r\b",
                TreeOp::CopyNamed,
                Cond::Always,
            ),
            (
                r"(?:^|[^\w])FileUtils\s*(?:\.|::)\s*copy_entry\b",
                TreeOp::CopyContents,
                Cond::Always,
            ),
        ],
        // File::Copy may be loaded on the command line (`perl -MFile::Copy`), out of the code's sight; a
        // two-argument `move` is taken as its move either way.
        Lang::Perl => vec![
            (
                r"(?:^|[^\w$@%&>:])(?:CORE::)?rename\b",
                TreeOp::Move,
                Cond::Always,
            ),
            (
                r"(?:^|[^\w$@%&>:])(?:File::Copy::)?(?:move|mv)\b",
                TreeOp::Move,
                Cond::Always,
            ),
            (
                r"(?:^|[^\w$@%&>:])(?:CORE::)?symlink\b",
                TreeOp::Link,
                Cond::Always,
            ),
            (
                r"(?:^|[^\w$@%&>:])(?:File::Copy::Recursive::)?(?:dircopy|rcopy)\b",
                TreeOp::CopyContents,
                Cond::Always,
            ),
        ],
        Lang::Php => vec![
            (r"(?:^|[^\w$>:])rename\b", TreeOp::Move, Cond::Always),
            (r"(?:^|[^\w$>:])symlink\b", TreeOp::Link, Cond::Always),
        ],
        Lang::Lua => vec![(
            r"(?:^|[^\w.])os\s*\.\s*rename\b",
            TreeOp::Move,
            Cond::Always,
        )],
        Lang::R => vec![
            (r"(?:^|[^\w.])file\.rename\b", TreeOp::Move, Cond::Always),
            (r"(?:^|[^\w.])file\.symlink\b", TreeOp::Link, Cond::Always),
        ],
        Lang::Julia => vec![
            (r"(?:^|[^\w.])mv\b", TreeOp::Move, Cond::Always),
            (r"(?:^|[^\w.])symlink\b", TreeOp::Link, Cond::Always),
        ],
        Lang::Osa | Lang::Pwsh => Vec::new(),
    }
}

/// Moves, symlinks and unpacking in code as shell lines (`mv -- SRC DST`, `ln -s -- TARGET LINK`,
/// `tar -x -f ARCHIVE -C DIR`), so the shell rules see what the code puts into temp before a delete there
/// (`moved_in`). The calls per language are in `tree_calls`; Python adds pathlib's `Path(src).rename(dst)` /
/// `.replace(dst)` / `Path(link).symlink_to(target)` (also on a name assigned from `Path(...)`) and tarfile's
/// `extractall`. A source, target or archive the guard can't work out becomes `$unknown`, which counts as outside temp
/// or unreadable; an unknown destination, link or folder is left out. Rust only.
fn code_moves(lang: Lang, code: &str) -> Vec<String> {
    const WORDS: &[&str] = &[
        "move",
        "mv",
        "rename",
        "replace",
        "symlink",
        "ln_s",
        "unpack_archive",
        "extractall",
        "copytree",
        "cp",
        "copy",
        "dircopy",
        "extract",
        "decompress",
        "tar",
    ];
    if matches!(lang, Lang::Osa | Lang::Pwsh) || !WORDS.iter().any(|w| code.contains(w)) {
        return Vec::new();
    }
    static PY_PATH: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?:^|[^\w.])(?:pathlib\s*\.\s*)?Path\b"));
    static PY_NAMED: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?:^|[^\w.])([A-Za-z_]\w*)\s*\.\s*(rename|replace|symlink_to)\b"));
    static AFTER_CALL: LazyLock<Regex> =
        LazyLock::new(|| re(r"^\s*\.\s*(rename|replace|symlink_to)\b"));
    static METHOD: LazyLock<Regex> = LazyLock::new(|| re(r"\.\s*(?:rename|replace)\b"));
    static EXTRACTALL: LazyLock<Regex> = LazyLock::new(|| re(r"\.\s*extractall\b"));
    // `normalize` unwraps `Path(...)`, so the pathlib forms are found in the code as written.
    let raw = code;
    let raw_in_str = string_mask(raw, lang);
    let code = normalize(code, lang);
    let in_str = string_mask(&code, lang);
    let env = values::strict(|| values::env_of(&code, lang));
    let paths = |expr: &str| -> Option<Vec<String>> {
        let expr = expr.trim();
        let expr = expr
            .split_once('=')
            .filter(|(k, _)| {
                [
                    "src",
                    "dst",
                    "target",
                    "path",
                    "extract_dir",
                    "filename",
                    "from",
                    "to",
                    "dest",
                    "link",
                ]
                .contains(&k.trim())
            })
            .map_or(expr, |(_, v)| v);
        let expr = normalize(expr, lang);
        let vals = values::strict(|| values::eval(&expr, lang, &env, 0));
        let mut out = Vec::new();
        for v in vals {
            let l = match v {
                Val::Str(s) => vec![s],
                Val::List(l) => l,
            };
            for p in l {
                if p.contains(UNKNOWN) || p.trim().is_empty() {
                    return None;
                }
                out.push(p.trim().to_string());
            }
        }
        (!out.is_empty()).then_some(out)
    };
    let name_in_code = |text: &str, mask: &[bool], m: &regex::Match| {
        let name_start = m.start()
            + text[m.start()..]
                .find(|c: char| c.is_alphabetic() || c == '_')
                .unwrap_or(0);
        !mask.get(name_start).copied().unwrap_or(false)
    };
    let args_of = |text: &str, at: usize| -> Option<Vec<String>> {
        Some(top_level_split(&call_args(text, at, lang)?))
    };
    // (op, first argument or None when unreadable, second argument)
    let mut ops: Vec<(TreeOp, Option<String>, String)> = Vec::new();
    for (pat, op, cond) in tree_calls(lang, &code) {
        for m in re(pat)
            .find_iter(&code)
            .filter(|m| name_in_code(&code, &in_str, m))
        {
            let Some(text) = call_args(&code, m.end(), lang) else {
                continue;
            };
            if !cond.holds(&text) {
                continue;
            }
            let parts = top_level_split(&text);
            match (op, parts.first(), parts.get(1)) {
                (_, Some(a), Some(b)) => ops.push((op, Some(a.clone()), b.clone())),
                // `shutil.unpack_archive(f)`: into the folder it runs in.
                (TreeOp::Extract, Some(a), None) => ops.push((op, Some(a.clone()), ".".into())),
                _ => {}
            }
        }
    }
    if lang == Lang::Python {
        let mut handled: Vec<usize> = Vec::new();
        let receiver_op = |method: &str, receiver: Option<String>, arg: String| match method {
            // `Path(link).symlink_to(target)`
            "symlink_to" => receiver.map(|r| (TreeOp::Link, Some(arg), r)),
            _ => Some((TreeOp::Move, receiver, arg)),
        };
        let one_arg = |at: usize| -> Option<String> {
            let parts = args_of(raw, at)?;
            (parts.len() == 1).then(|| parts[0].clone())
        };
        // `Path(x).rename(dst)`: the receiver is the source (or the link).
        for m in PY_PATH
            .find_iter(raw)
            .filter(|m| name_in_code(raw, &raw_in_str, m))
        {
            let rest = &raw[m.end()..];
            let open = m.end() + (rest.len() - rest.trim_start_matches([' ', '\t']).len());
            let Some(inner) = call_args(raw, m.end(), lang) else {
                continue;
            };
            let close = open + 1 + inner.len();
            if raw.get(close..close + 1) != Some(")") {
                continue;
            }
            let Some(after) = AFTER_CALL.captures(&raw[close + 1..]) else {
                continue;
            };
            let (Some(all), Some(method)) = (after.get(0), after.get(1)) else {
                continue;
            };
            let at = close + 1 + all.end();
            if let Some(arg) = one_arg(at) {
                handled.push(at);
                ops.extend(receiver_op(method.as_str(), Some(inner), arg));
            }
        }
        // `p = Path(x)` ... `p.rename(dst)`.
        for c in PY_NAMED.captures_iter(raw) {
            let (Some(whole), Some(name), Some(method)) = (c.get(0), c.get(1), c.get(2)) else {
                continue;
            };
            if !name_in_code(raw, &raw_in_str, &whole)
                || ["os", "shutil", "self"].contains(&name.as_str())
            {
                continue;
            }
            let assigned = re(&format!(
                r"(?:^|[^\w.]){}\s*=\s*(?:pathlib\s*\.\s*)?Path\s*\(",
                regex::escape(name.as_str())
            ));
            let Some(a) = assigned.find(raw) else {
                continue;
            };
            let Some(arg) = one_arg(whole.end()) else {
                continue;
            };
            handled.push(whole.end());
            ops.extend(receiver_op(
                method.as_str(),
                call_args(raw, a.end() - 1, lang),
                arg,
            ));
        }
        // Any other one-argument `.rename(dst)` / `.replace(dst)` in a statement that uses `Path`
        // (`(Path.home() / "src").rename(dst)`): from a source the guard can't read.
        for m in METHOD.find_iter(raw) {
            if handled.contains(&m.end()) || raw_in_str.get(m.start()).copied().unwrap_or(false) {
                continue;
            }
            let stmt_start = raw[..m.start()].rfind([';', '\n']).map_or(0, |i| i + 1);
            if !raw[stmt_start..m.start()].contains("Path") {
                continue;
            }
            if let Some(dst) = one_arg(m.end()) {
                ops.push((TreeOp::Move, None, dst));
            }
        }
        // tarfile's `extractall(path)`: an archive the guard doesn't read, which may hold symlinks.
        if code.contains("tarfile") {
            for m in EXTRACTALL.find_iter(&code) {
                if in_str.get(m.start()).copied().unwrap_or(false) {
                    continue;
                }
                let dir = args_of(&code, m.end())
                    .unwrap_or_default()
                    .into_iter()
                    .find(|a| {
                        let a = a.trim();
                        !a.is_empty() && (!a.contains('=') || a.starts_with("path"))
                    })
                    .unwrap_or_else(|| ".".to_string());
                ops.push((TreeOp::Extract, None, dir));
            }
        }
    }
    // Archive libraries: node `tar.x({cwd})`/`tar.extract`, `extract-zip`, `adm-zip`'s `extractAllTo`, `decompress`;
    // PHP's `->extractTo()` (PharData, ZipArchive). The archive is read when its name is known.
    let obj_key = |text: &str, keys: &str| -> Option<String> {
        re(&format!(r"\b(?:{keys})\s*:\s*([^,}}\n]+)"))
            .captures(text)
            .map(|c| c[1].trim().to_string())
    };
    match lang {
        Lang::Node => {
            if re(r#"(?:require\s*\(\s*|from\s+)['"]tar['"]"#).is_match(&code) {
                for m in re(r"\.\s*(?:x|extract)\b").find_iter(&code) {
                    if let Some(text) = call_args(&code, m.end(), lang) {
                        let dir = obj_key(&text, "cwd|C").unwrap_or_else(|| ".".into());
                        ops.push((TreeOp::Extract, obj_key(&text, "file|f"), dir));
                    }
                }
            }
            if code.contains("extract-zip") {
                for m in re(r"(?:^|[^\w$.])extract\b").find_iter(&code) {
                    if let Some(text) = call_args(&code, m.end(), lang) {
                        let parts = top_level_split(&text);
                        if let (Some(f), Some(dir)) = (parts.first(), obj_key(&text, "dir")) {
                            ops.push((TreeOp::Extract, Some(f.clone()), dir));
                        }
                    }
                }
            }
            for m in re(r"\.\s*extractAllTo\b").find_iter(&code) {
                if let Some(dir) = args_of(&code, m.end()).and_then(|p| p.first().cloned()) {
                    ops.push((TreeOp::Extract, None, dir));
                }
            }
            if code.contains("decompress") {
                for m in re(r"(?:^|[^\w$.])decompress\b").find_iter(&code) {
                    if let Some(parts) = args_of(&code, m.end()) {
                        if let (Some(f), Some(dir)) = (parts.first(), parts.get(1)) {
                            ops.push((TreeOp::Extract, Some(f.clone()), dir.clone()));
                        }
                    }
                }
            }
        }
        Lang::Php => {
            for m in re(r"->\s*extractTo\b").find_iter(&code) {
                if let Some(dir) = args_of(&code, m.end()).and_then(|p| p.first().cloned()) {
                    ops.push((TreeOp::Extract, None, dir));
                }
            }
        }
        _ => {}
    }
    let mut out = Vec::new();
    for (op, first, second) in ops {
        let Some(seconds) = paths(&second) else {
            continue;
        };
        let firsts = first
            .and_then(|f| paths(&f))
            .unwrap_or_else(|| vec!["$unknown".to_string()]);
        for b in &seconds {
            for a in &firsts {
                let line = match op {
                    TreeOp::Move => shell_join(&["mv".into(), "--".into(), a.clone(), b.clone()]),
                    TreeOp::Link => {
                        shell_join(&["ln".into(), "-s".into(), "--".into(), a.clone(), b.clone()])
                    }
                    TreeOp::Extract => shell_join(&[
                        "tar".into(),
                        "-x".into(),
                        "-f".into(),
                        a.clone(),
                        "-C".into(),
                        b.clone(),
                    ]),
                    TreeOp::CopyContents => shell_join(&[
                        "rsync".into(),
                        "-a".into(),
                        "--".into(),
                        format!("{}/", a.trim_end_matches('/')),
                        b.clone(),
                    ]),
                    TreeOp::CopyNamed => {
                        shell_join(&["cp".into(), "-R".into(), "--".into(), a.clone(), b.clone()])
                    }
                };
                if !out.contains(&line) {
                    out.push(line);
                }
            }
        }
    }
    out
}

/// The ask for a simple command `code_deletes` made for a delete with an unknown target.
pub(super) fn unknown_delete_ask(seg: &[String]) -> Option<String> {
    (seg.first().map(String::as_str) == Some(UNKNOWN_VERB)).then(|| {
        format!(
            "{UNKNOWN_REASON} ({}). Approve it if you meant it; a fixed path inside the project or a temp folder doesn't ask.",
            seg[1..].join(" ")
        )
    })
}

fn snippet(s: &str) -> String {
    s.chars().take(40).collect()
}

/// Rewrites `code` so the values code builds paths from read as plain strings: the home as `"~"`, temp folders as
/// `/tmp` or a child of it, the current folder as `"."`, path joins as concatenation, and path wrappers
/// (`os.path.expanduser(x)`, `Path(x)`) as their argument. Inside a string literal the value goes in as text.
pub(super) fn normalize(code: &str, lang: Lang) -> String {
    static HOME_IN: LazyLock<Regex> = LazyLock::new(|| {
        re(concat!(
            r#"(?:require\(\s*["'](?:node:)?os["']\s*\)|\bos)\s*\.\s*homedir\s*\(\s*\)"#,
            r#"|(?:^|[^.\w$])homedir\s*\(\s*\)"#,
            r#"|\bprocess\s*\.\s*env\s*(?:\.\s*HOME\b|\[\s*["']HOME["']\s*\])"#,
            r#"|\b(?:Bun|Deno)\s*\.\s*env\s*(?:\.\s*HOME\b|\.\s*get\s*\(\s*["']HOME["']\s*\))"#,
            r#"|\bos\s*\.\s*environ\s*(?:\[\s*["']HOME["']\s*\]|\.\s*get\s*\(\s*["']HOME["']\s*\))"#,
            r#"|\b(?:os|Sys)\s*\.\s*getenv\s*\(\s*["']HOME["']\s*\)"#,
            r#"|(?:^|[^.\w$])getenv\s*\(\s*["']HOME["']\s*\)"#,
            r#"|\b(?:pathlib\s*\.\s*)?Path\s*\.\s*home\s*\(\s*\)"#,
            r#"|\bENV\s*(?:\[\s*["']HOME["']\s*\]|\.\s*fetch\s*\(\s*["']HOME["']\s*\))"#,
            r#"|\bDir\s*\.\s*home\b(?:\s*\(\s*\))?"#,
            r#"|\$ENV\s*\{\s*["']?HOME["']?\s*\}"#,
            r#"|\$_(?:SERVER|ENV)\s*\[\s*["']HOME["']\s*\]"#,
        ))
    });
    static TEMP_ROOT: LazyLock<Regex> = LazyLock::new(|| {
        re(concat!(
            r#"\btempfile\s*\.\s*gettempdir\s*\(\s*\)|(?:^|[^.\w])gettempdir\s*\(\s*\)"#,
            r#"|(?:require\(\s*["'](?:node:)?os["']\s*\)|\bos)\s*\.\s*tmpdir\s*\(\s*\)"#,
            r#"|\bDir\s*\.\s*tmpdir\b|\bFile::Spec\s*->\s*tmpdir\b|\bsys_get_temp_dir\s*\(\s*\)"#,
        ))
    });
    static TEMP_MAKE: LazyLock<Regex> = LazyLock::new(|| {
        re(concat!(
            r"\b(?:tempfile\s*\.\s*)?(?:mkdtemp|mkstemp|mktemp)\s*\(",
            r"|\b(?:fs\s*\.\s*)?mkdtempSync\s*\(|\bDeno\s*\.\s*makeTempDirSync\s*\(",
            r"|\bDir\s*\.\s*mktmpdir\b\s*\(?|\b(?:File::Temp::)?tempdir\s*\(|\bmktempdir\s*\(",
            r"|(?:^|[^.\w])tempfile\s*\(",
        ))
    });
    static CWD: LazyLock<Regex> = LazyLock::new(|| {
        re(concat!(
            r"\bos\s*\.\s*getcwd\s*\(\s*\)|\b(?:pathlib\s*\.\s*)?Path\s*\.\s*cwd\s*\(\s*\)",
            r"|\bprocess\s*\.\s*cwd\s*\(\s*\)|\b__dirname\b|\bDir\s*\.\s*(?:pwd|getwd)\b|\b__dir__\b",
            r"|(?:^|[^.\w$])(?:Cwd::)?(?:getcwd|cwd|getwd|pwd)\s*\(\s*\)|@__DIR__",
        ))
    });
    // `os.path.expanduser("~/x")` and the like: the argument as it is.
    static WRAPPERS: LazyLock<Regex> = LazyLock::new(|| {
        re(concat!(
            r"\b(?:os\s*\.\s*path\s*\.\s*(?:expanduser|abspath|realpath|normpath)|(?:pathlib\s*\.\s*)?Path",
            r"|path\s*\.\s*(?:resolve|normalize)|File\s*\.\s*(?:expand_path|absolute_path|realpath)",
            r"|expanduser|abspath|realpath|normpath|path\s*\.\s*expand|normalizePath|str|String)\s*\(",
        ))
    });
    // `os.path.join(a, b)` and the like: `a + "/" + b`.
    static JOINS: LazyLock<Regex> = LazyLock::new(|| {
        re(concat!(
            r"\b(?:os\s*\.\s*path\s*\.\s*join|path\s*\.\s*join|File\s*\.\s*join|joinpath",
            r"|File::Spec\s*->\s*cat(?:dir|file))\s*\(",
        ))
    });
    static NOOP_METHODS: LazyLock<Regex> = LazyLock::new(|| {
        re(r"\.\s*(?:expanduser|resolve|absolute|as_posix|toString|to_s|to_path|trim)\s*\(\s*\)")
    });
    static PERL_GLOB: LazyLock<Regex> =
        LazyLock::new(|| re(r#"\bglob\s*\(?\s*(["'][^"']*["'])\s*\)?"#));
    // Each rewrite only when a word it needs is there, so plain code pays a few substring scans.
    let has = |code: &str, words: &[&str]| words.iter().any(|w| code.contains(w));
    let mut code = code.to_string();
    let lit = |v: &str| format!("\"{v}\"");
    if has(&code, &["HOME", "homedir", "home"]) {
        code = replace_values(&code, lang, &HOME_IN, "~");
    }
    if has(&code, &["tmp", "temp"]) {
        code = replace_values(&code, lang, &TEMP_ROOT, "/tmp");
    }
    if has(&code, &["cwd", "dirname", "pwd", "getwd", "__dir", "__DIR"]) {
        code = replace_values(&code, lang, &CWD, ".");
    }
    if has(&code, &["emp", "mktmpdir"]) {
        code = replace_calls(&code, lang, &TEMP_MAKE, &|_| Some(lit(TEMP_CHILD)));
    }
    if lang == Lang::Python && code.contains("TemporaryDirectory") {
        // `with tempfile.TemporaryDirectory() as d:`: d is a temp folder.
        static WITH_TEMP: LazyLock<Regex> = LazyLock::new(|| {
            re(r"(?:tempfile\s*\.\s*)?TemporaryDirectory\s*\([^)]*\)\s+as\s+([A-Za-z_]\w*)")
        });
        let names: Vec<String> = WITH_TEMP
            .captures_iter(&code)
            .map(|c| format!("{} = \"{TEMP_CHILD}\"\n", &c[1]))
            .collect();
        code = names.concat() + &code;
    }
    if lang == Lang::Perl && code.contains("glob") {
        code = PERL_GLOB.replace_all(&code, "$1").into_owned();
    }
    if !has(
        &code,
        &["path", "Path", "str(", "String(", "join", "cat", "File"],
    ) {
        return NOOP_METHODS.replace_all(&code, "").into_owned();
    }
    let concat = match lang {
        Lang::Perl | Lang::Php => " . ",
        Lang::Julia => " * ",
        Lang::Lua => " .. ",
        _ => " + ",
    };
    code = replace_calls(&code, lang, &WRAPPERS, &|args| {
        let parts = top_level_split(args);
        (parts.len() == 1).then(|| format!("({})", parts[0].trim()))
    });
    if lang != Lang::R {
        code = replace_calls(&code, lang, &JOINS, &|args| {
            let parts: Vec<String> = top_level_split(args)
                .iter()
                .map(|p| p.trim().to_string())
                .collect();
            (!parts.is_empty())
                .then(|| format!("({})", parts.join(&format!("{concat}\"/\"{concat}"))))
        });
    }
    NOOP_METHODS.replace_all(&code, "").into_owned()
}

/// `code` with each match of `pat` that isn't part of a longer word replaced by `value`: as a string literal in code,
/// as text inside a string literal, as a literal again inside an interpolation (`${...}`, `#{...}`, f-string `{...}`).
fn replace_values(code: &str, lang: Lang, pat: &Regex, value: &str) -> String {
    if !pat.is_match(code) {
        return code.to_string();
    }
    let mask = string_mask(code, lang);
    let mut out = String::with_capacity(code.len());
    let mut at = 0;
    for m in pat.find_iter(code) {
        // A pattern may take one character before the name to rule out a longer word: keep it.
        let lead = m
            .as_str()
            .find(|c: char| c.is_alphabetic() || matches!(c, '_' | '$' | '@'))
            .unwrap_or(0);
        let start = m.start() + lead;
        out.push_str(&code[at..start]);
        let inside = mask.get(start).copied().unwrap_or(false);
        let interp = code[..start].ends_with('{');
        if inside && !interp {
            out.push_str(value);
        } else if inside {
            // In an interpolation inside a string: a literal with the other quote.
            let q = enclosing_quote(code, start, lang);
            if q == '\'' {
                out.push_str(&format!("\"{value}\""));
            } else {
                out.push_str(&format!("'{value}'"));
            }
        } else {
            out.push_str(&format!("\"{value}\""));
        }
        at = m.end();
    }
    out.push_str(&code[at..]);
    out
}

/// The quote character of the string literal that holds byte `at`.
fn enclosing_quote(code: &str, at: usize, lang: Lang) -> char {
    let mask = string_mask(code, lang);
    let mut i = at;
    while i > 0 && mask.get(i).copied().unwrap_or(false) {
        i -= 1;
    }
    code[i..].chars().next().unwrap_or('"')
}

/// `code` with each call matched by `pat` (the pattern ends at its `(`, or at the name for a paren-less call such as
/// ruby's `Dir.mktmpdir`) replaced by what `with` makes of its argument text; calls `with` declines stay.
fn replace_calls(
    code: &str,
    lang: Lang,
    pat: &Regex,
    with: &dyn Fn(&str) -> Option<String>,
) -> String {
    if !pat.is_match(code) {
        return code.to_string();
    }
    let mask = string_mask(code, lang);
    let mut out = String::with_capacity(code.len());
    let mut at = 0;
    for m in pat.find_iter(code) {
        if m.start() < at {
            continue;
        }
        let lead = m
            .as_str()
            .find(|c: char| c.is_alphabetic() || c == '_')
            .unwrap_or(0);
        let start = m.start() + lead;
        if mask.get(start).copied().unwrap_or(false) {
            continue;
        }
        let (args, end) = if m.as_str().ends_with('(') {
            let args = balanced(&code[m.end() - 1..], '(', ')', lang);
            (args.clone(), (m.end() + args.len() + 1).min(code.len()))
        } else {
            (String::new(), m.end())
        };
        let inner = replace_calls(&args, lang, pat, with);
        let Some(rep) = with(&inner) else { continue };
        out.push_str(&code[at..start]);
        out.push_str(&rep);
        at = end;
    }
    out.push_str(&code[at..]);
    out
}

/// PowerShell code as command lines: the code itself (native commands in it go through every rule), and each
/// `Remove-Item -Recurse` (also `rm`, `del`, `erase`, `rd`, `rmdir`, `ri`) as `rm -rf` of its paths, with `$HOME`,
/// `$env:HOME`, `$env:USERPROFILE` and `~` as the home, `$PWD` as the current folder.
pub(super) fn pwsh_lines(code: &str) -> Vec<String> {
    const REMOVERS: &[&str] = &["remove-item", "rm", "del", "erase", "rd", "rmdir", "ri"];
    const VALUED: &[&str] = &["-include", "-exclude", "-filter", "-credential", "-stream"];
    let mut out = vec![code.to_string()];
    let Ok(tokens) = super::lex_lines(code) else {
        return out;
    };
    for (seg, _) in super::segments_with_seps(tokens) {
        let verb = seg[0].to_ascii_lowercase();
        if ["move-item", "mv", "move", "mi"].contains(&verb.as_str()) {
            out.extend(pwsh_move(&seg[1..]));
            continue;
        }
        if !REMOVERS.contains(&verb.as_str()) {
            continue;
        }
        let args = &seg[1..];
        let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
        if !lower
            .iter()
            .any(|a| a.len() > 2 && "-recurse".starts_with(a.as_str()) || a == "-r")
        {
            continue;
        }
        let mut paths = Vec::new();
        let mut k = 0;
        while k < args.len() {
            let a = &lower[k];
            if a.starts_with('-') {
                let name = a.split(':').next().unwrap_or(a);
                if ["-path", "-literalpath"]
                    .iter()
                    .any(|p| name.len() > 2 && p.starts_with(name))
                    || name == "-lp"
                {
                    if let Some(p) = args.get(k + 1) {
                        paths.push(p.clone());
                    }
                    k += 2;
                    continue;
                }
                k += if VALUED.iter().any(|v| name.len() > 2 && v.starts_with(name)) {
                    2
                } else {
                    1
                };
                continue;
            }
            paths.extend(args[k].split(',').map(str::to_string));
            k += 1;
        }
        for p in paths {
            let p = pwsh_path(p.trim());
            if !p.is_empty() {
                out.push(shell_join(&["rm".into(), "-rf".into(), "--".into(), p]));
            }
        }
    }
    out
}

/// `Move-Item [-Path] SRC [-Destination] DST` as `mv -- SRC DST`, for the moved-into-temp delete check (Rust only).
fn pwsh_move(args: &[String]) -> Vec<String> {
    let (mut srcs, mut dst, mut positional) = (Vec::new(), None, Vec::new());
    let mut k = 0;
    while k < args.len() {
        let a = args[k].to_ascii_lowercase();
        let name = a.split(':').next().unwrap_or(&a).to_string();
        if name.starts_with('-') {
            let takes = |full: &str| name.len() > 2 && full.starts_with(name.as_str());
            if takes("-path") || takes("-literalpath") || name == "-lp" {
                if let Some(v) = args.get(k + 1) {
                    srcs.extend(v.split(',').map(str::to_string));
                }
                k += 2;
            } else if takes("-destination") {
                dst = args.get(k + 1).cloned();
                k += 2;
            } else {
                k += 1;
            }
            continue;
        }
        positional.push(args[k].clone());
        k += 1;
    }
    let mut positional = positional.into_iter();
    if srcs.is_empty() {
        srcs.extend(
            positional
                .next()
                .into_iter()
                .flat_map(|v| v.split(',').map(str::to_string).collect::<Vec<_>>()),
        );
    }
    let Some(dst) = dst.or_else(|| positional.next()) else {
        return Vec::new();
    };
    let dst = pwsh_path(dst.trim());
    srcs.iter()
        .map(|s| pwsh_path(s.trim()))
        .filter(|s| !s.is_empty() && !dst.is_empty())
        .map(|s| shell_join(&["mv".into(), "--".into(), s, dst.clone()]))
        .collect()
}

fn pwsh_path(p: &str) -> String {
    static HOME: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)^(?:\$HOME|\$\{?env:(?:HOME|USERPROFILE)\}?|\$\{HOME\})"));
    static PWD: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)^\$PWD\b"));
    let p = HOME.replace(p, "~");
    PWD.replace(&p, ".").replace('\\', "/")
}

/// Commands an `xargs` in a pipeline runs, read with the input the guard can see, and the block reason when it
/// deletes recursively from input it can't see (`… | xargs rm -rf`). `simples` are the simple commands with their
/// wrappers kept, each with the separator after it.
pub(super) fn xargs_commands(
    simples: &[(Vec<String>, String)],
    cwd: &Cwd,
    cds: &[String],
) -> Result<(Vec<String>, Option<String>), Crash> {
    let mut out = Vec::new();
    for (i, (seg, _)) in simples.iter().enumerate() {
        if pyfs::basename(&seg[0]) != "xargs" {
            continue;
        }
        let args = &seg[1..];
        let k = super::wrappers::skip_opts(
            args,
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
        );
        let mut cmd: Vec<String> = args[k..].to_vec();
        if cmd.is_empty() {
            cmd.push("echo".into());
        }
        let replace = xargs_replace(&args[..k]);
        let from_file = args[..k]
            .iter()
            .any(|a| a.starts_with("--arg-file") || (a.starts_with("-a") && !a.starts_with("--")))
            || seg
                .iter()
                .any(|w| w == "<" || (w.starts_with('<') && w.len() > 1));
        // The command that feeds the pipe, past filters that only pass some of its lines on (`ls | grep -v x`).
        let mut at = i;
        let producer = loop {
            if at == 0 || !super::is_pipe(&simples[at - 1].1) || from_file {
                break None;
            }
            let p = strip_wrappers(&simples[at - 1].0);
            if line_filter(&p) {
                at -= 1;
                continue;
            }
            break Some(p);
        };
        // Words the guard can't read (`echo "$dirs"`, `printf %s "$(cat list)"`) leave the input unseen.
        let words = producer
            .as_ref()
            .and_then(|p| producer_words(p))
            .filter(|(w, _)| {
                !w.iter()
                    .any(|w| w.contains('$') || w.contains('`') || w.contains("__substitution__"))
            });
        // Run the command with the words it would get (folders find or ls list from only stand in for an rm).
        if let Some((words, false)) = &words {
            for line in xargs_lines(&cmd, words, replace.as_deref()) {
                if !out.contains(&line) {
                    out.push(line);
                }
            }
        }
        let inner = strip_wrappers(&cmd);
        if !is_rm_rf(&inner) {
            continue;
        }
        match &words {
            Some((_, false)) => continue, // checked as `rm -rf WORDS` above
            Some((folders, true)) => {
                for line in xargs_lines(&cmd, folders, replace.as_deref()) {
                    if !out.contains(&line) {
                        out.push(line);
                    }
                }
                continue;
            }
            None => {}
        }
        // Input the guard can't see: safe only when every path it can make is in a temp folder (`-I{}` with a temp
        // path around the placeholder).
        let operands: Vec<&String> = inner[1..].iter().filter(|a| !a.starts_with('-')).collect();
        let all_temp = match &replace {
            Some(r) if !operands.is_empty() && operands.iter().all(|o| o.contains(r.as_str())) => {
                let mut ok = true;
                for o in &operands {
                    let p = home_path(&o.replace(r.as_str(), "x"));
                    let dotdot = o.contains("..");
                    ok &= p.starts_with('/')
                        && !dotdot
                        && super::disposable(&pyfs::realpath(&p).map_err(Crash)?)
                        && !super::delete_target_unsafe(&p, cwd, cds)?;
                }
                ok
            }
            _ => false,
        };
        if all_temp {
            continue;
        }
        let from = match producer {
            Some(p) => p.first().map_or("input", |v| pyfs::basename(v)).to_string(),
            None if from_file => "a file".into(),
            None => "stdin".into(),
        };
        return Ok((
            out,
            Some(format!(
                "{XARGS_REASON} of paths the guard can't see (from {from}). List them first and delete them by name with `trash`, or ask the user to run it with ! after checking the list."
            )),
        ));
    }
    Ok((out, None))
}

/// A filter that passes on some of its input lines unchanged, reading only its stdin: grep without `-o` (and no
/// files named), head, tail, sort, uniq.
fn line_filter(seg: &[String]) -> bool {
    let Some(v) = seg.first() else { return false };
    let args = &seg[1..];
    match pyfs::basename(v) {
        "grep" | "egrep" | "fgrep" => {
            let pos = args.iter().filter(|a| !a.starts_with('-')).count();
            !args.iter().any(|a| {
                a == "--only-matching"
                    || (a.starts_with('-') && !a.starts_with("--") && a.contains('o'))
            }) && pos <= 1
                && !args.iter().any(|a| a == "-e" || a == "-f")
        }
        "head" | "tail" | "sort" | "uniq" => args
            .iter()
            .all(|a| a.starts_with('-') || a.parse::<u64>().is_ok()),
        _ => false,
    }
}

/// xargs' replace string: `-I R`, `-IR`, `--replace[=R]`, `-i[R]` (default `{}`).
fn xargs_replace(opts: &[String]) -> Option<String> {
    for (k, a) in opts.iter().enumerate() {
        if a == "-I" {
            return opts.get(k + 1).cloned();
        }
        if let Some(r) = a.strip_prefix("-I") {
            return Some(r.to_string());
        }
        if a == "--replace" || a == "-i" {
            return Some("{}".into());
        }
        if let Some(r) = a
            .strip_prefix("--replace=")
            .or_else(|| a.strip_prefix("-i"))
        {
            return Some(r.to_string());
        }
    }
    None
}

/// The command lines `xargs CMD` runs with `words`: each word in place of the replace string, else all appended.
fn xargs_lines(cmd: &[String], words: &[String], replace: Option<&str>) -> Vec<String> {
    match replace {
        Some(r) => words
            .iter()
            .take(8)
            .map(|w| {
                let line: Vec<String> = cmd.iter().map(|a| a.replace(r, w)).collect();
                shell_join(&line)
            })
            .collect(),
        None => {
            let mut line = cmd.to_vec();
            line.extend(words.iter().cloned());
            vec![shell_join(&line)]
        }
    }
}

/// A command with argv wrappers (`timeout 9`, `nice`) taken off.
fn strip_wrappers(seg: &[String]) -> Vec<String> {
    let mut s = seg.to_vec();
    for _ in 0..8 {
        match super::wrappers::argv_wrapper_inner(&s) {
            Some(inner) if pyfs::basename(&s[0]) != "xargs" => s = inner,
            _ => break,
        }
    }
    s
}

/// `rm` with recursive and force flags.
fn is_rm_rf(seg: &[String]) -> bool {
    if seg.first().is_none_or(|v| pyfs::basename(v) != "rm") {
        return false;
    }
    let short: String = seg[1..]
        .iter()
        .filter(|a| a.starts_with('-') && !a.starts_with("--"))
        .map(|a| a[1..].to_string())
        .collect();
    let has = |l: &str| seg[1..].iter().any(|a| a == l);
    (short.contains('r') || short.contains('R') || has("--recursive"))
        && (short.contains('f') || has("--force"))
}

/// The words a producer feeds a pipe that the guard can read, and whether they are folders whose contents it
/// lists rather than the words themselves: echo and printf print their arguments; find, fd and ls list what is
/// inside their starting folders (deleting anything they list is as safe as deleting those folders).
pub(super) fn producer_words(seg: &[String]) -> Option<(Vec<String>, bool)> {
    let verb = pyfs::basename(seg.first()?);
    let args = super::strip_redirs(&seg[1..]);
    match verb {
        "echo" => {
            let words: Vec<String> = args
                .iter()
                .skip_while(|a| ["-n", "-e", "-E", "-ne", "-en"].contains(&a.as_str()))
                .flat_map(|a| a.split_whitespace().map(str::to_string).collect::<Vec<_>>())
                .collect();
            Some((words, false))
        }
        "printf" => {
            let (fmt, rest) = args.split_first()?;
            let words: Vec<String> = if rest.is_empty() {
                fmt.replace("\\0", "\\n")
                    .replace("\\t", "\\n")
                    .split("\\n")
                    .flat_map(|l| l.split_whitespace())
                    .map(str::to_string)
                    .collect()
            } else {
                rest.to_vec()
            };
            Some((words, false))
        }
        "find" => {
            let starts: Vec<String> = args
                .iter()
                .skip_while(|a| {
                    matches!(a.as_str(), "-H" | "-L" | "-P" | "-E" | "-X" | "-x" | "-s")
                })
                .take_while(|a| !a.starts_with('-') && *a != "(" && *a != "!")
                .cloned()
                .collect();
            Some((
                if starts.is_empty() {
                    vec![".".into()]
                } else {
                    starts
                },
                true,
            ))
        }
        "fd" | "fdfind" => {
            // `fd PATTERN [PATH...]`: the folders after the pattern.
            let pos: Vec<String> = args
                .iter()
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .collect();
            let starts: Vec<String> = pos.into_iter().skip(1).collect();
            Some((
                if starts.is_empty() {
                    vec![".".into()]
                } else {
                    starts
                },
                true,
            ))
        }
        "ls" => {
            let pos: Vec<String> = args
                .iter()
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .collect();
            Some((
                if pos.is_empty() {
                    vec![".".into()]
                } else {
                    pos
                },
                true,
            ))
        }
        _ => None,
    }
}

/// Folders a recursive delete, move, `chmod -R` or `chown -R` must not touch.
const SYSTEM_DIRS: &[&str] = &[
    "/etc", "/usr", "/bin", "/sbin", "/System", "/Library", "/private",
];

/// Whether `path` (absolute) is `/`, a system folder, or inside one, after symlinks; temp folders excepted.
fn system_path(path: &str) -> Result<bool, Crash> {
    let real = pyfs::realpath(path).map_err(Crash)?;
    // macOS's data volume (`/home` resolves to `/System/Volumes/Data/home`) holds user folders, not system ones.
    let real = match real.strip_prefix("/System/Volumes/Data") {
        Some(rest) if rest.starts_with('/') => rest.to_string(),
        _ => real,
    };
    for p in [path.to_string(), real] {
        let p = p.trim_end_matches('/');
        if p.is_empty() {
            return Ok(true); // `/`
        }
        if TEMP_ITEM.is_match(p)
            || p == "/private/tmp"
            || p.starts_with("/private/var/folders/")
            || p.starts_with("/tmp/")
            || p.starts_with("/var/folders/")
        {
            continue;
        }
        if SYSTEM_DIRS
            .iter()
            .any(|d| p == *d || p.starts_with(&format!("{d}/")))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The block reason when a simple command deletes recursively, moves, or recursively changes the mode or owner of
/// a system folder or something in it.
pub(super) fn system_files_reason(
    segs: &[(Vec<String>, String)],
    cwd: &Cwd,
    cds: &[String],
) -> Result<Option<String>, Crash> {
    for (seg, _) in segs {
        let verb = pyfs::basename(&seg[0]);
        let args = super::strip_redirs(&seg[1..]);
        // `-R`, `-r`, `--recursive` or a prefix of it (`--rec`).
        let long_rec = |a: &String| a.len() >= 5 && "--recursive".starts_with(a.as_str());
        let recursive = |letters: &[char]| {
            args.iter().any(|a| {
                long_rec(a)
                    || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains(letters))
            })
        };
        // chown and chgrp with `--reference=FILE` take no owner first; chmod with it takes no mode.
        let first = usize::from(!args.iter().any(|a| a.starts_with("--reference")));
        let targets: Vec<String> = match verb {
            "rm" if recursive(&['r', 'R']) => operands(&args, 0),
            "mv" => {
                let ops = operands(&args, 0);
                let to_dir = args.iter().any(|a| {
                    a.starts_with("--target-directory")
                        || (a.starts_with("-t") && !a.starts_with("--"))
                });
                if to_dir {
                    ops
                } else {
                    ops.split_last()
                        .map(|(_, s)| s.to_vec())
                        .unwrap_or_default()
                }
            }
            "chmod" | "chown" | "chgrp" if recursive(&['R']) => operands(&args, first),
            "setfacl" if recursive(&['R']) && !args.iter().any(|a| a == "--test") => {
                operands(&args, 0)
                    .into_iter()
                    .filter(|o| !o.contains(':'))
                    .collect()
            }
            // `rsync --delete SRC DEST`: deletes what DEST holds beyond SRC.
            "rsync"
                if args.iter().any(|a| a.starts_with("--del"))
                    && !args.iter().any(|a| {
                        a == "--dry-run"
                            || a == "--list-only"
                            || (a.starts_with('-') && !a.starts_with("--") && a.contains('n'))
                    }) =>
            {
                operands(&args, 0).last().cloned().into_iter().collect()
            }
            // `find START -exec chmod|chown|rm|shred …`: changes everything under START.
            "find"
                if args.windows(2).any(|w| {
                    matches!(w[0].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                        && matches!(
                            pyfs::basename(&w[1]),
                            "chmod"
                                | "chown"
                                | "chgrp"
                                | "setfacl"
                                | "rm"
                                | "shred"
                                | "truncate"
                                | "mv"
                        )
                }) =>
            {
                args.iter()
                    .skip_while(|a| matches!(a.as_str(), "-H" | "-L" | "-P"))
                    .take_while(|a| !a.starts_with('-') && *a != "(" && *a != "!")
                    .cloned()
                    .collect()
            }
            _ => continue,
        };
        let mut hits = Vec::new();
        for t in targets {
            let p = home_path(&t);
            if p.starts_with('$') || p.starts_with('`') || p.contains("__substitution__") {
                continue;
            }
            // A glob counts by the folder it lists (`/*` lists `/`, so it holds the system folders).
            let p = match p.find(['*', '?', '[']) {
                Some(i) => {
                    let dir = p[..i].rsplit_once('/').map_or("", |(d, _)| d);
                    if dir.is_empty() && p.starts_with('/') {
                        "/".to_string()
                    } else if dir.is_empty() {
                        ".".to_string()
                    } else {
                        dir.to_string()
                    }
                }
                None => p,
            };
            let abs: Vec<String> = if p.starts_with('/') {
                vec![p.clone()]
            } else {
                super::cwd_str(cwd)
                    .into_iter()
                    .chain(cds.iter().map(String::as_str))
                    .filter(|b| b.starts_with('/'))
                    .map(|b| format!("{}/{p}", b.trim_end_matches('/')))
                    .collect()
            };
            for a in abs {
                if system_path(&a)? && !hits.contains(&t) {
                    hits.push(t.clone());
                }
            }
        }
        if !hits.is_empty() {
            return Ok(Some(format!(
                "{SYSTEM_REASON} ({verb} {}): a recursive delete, move, or recursive chmod or chown of a system folder can leave the Mac unable to start. Hand the command to the user to run with ! if it is really needed.",
                hits.join(", ")
            )));
        }
    }
    Ok(None)
}

/// The arguments that aren't options (after `skip` leading ones, such as chmod's mode), up to and after `--`.
fn operands(args: &[String], skip: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut opts = true;
    for a in args {
        if opts && a == "--" {
            opts = false;
            continue;
        }
        if opts && a.starts_with('-') && a.len() > 1 {
            continue;
        }
        out.push(a.clone());
    }
    out.into_iter().skip(skip).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    fn deletes(lang: Lang, code: &str) -> Vec<String> {
        code_deletes(lang, code, false)
    }

    #[test]
    fn interpreter_deletes() {
        let cases: &[(Lang, &str, &str)] = &[
            (
                Lang::Node,
                r#"require("fs").rmSync(require("os").homedir(), {recursive: true})"#,
                "rm -rf -- '~'",
            ),
            (
                Lang::Node,
                r#"fs.rmSync(process.env.HOME + "/.ssh", {recursive: true, force: true})"#,
                "rm -rf -- '~/.ssh'",
            ),
            (
                Lang::Node,
                r#"const rm=fs.rmSync; rm(path.join(os.homedir(), "x"),{recursive:true})"#,
                "rm -rf -- '~/x'",
            ),
            (
                Lang::Node,
                r#"fs.rmSync(`${os.homedir()}/x`, {recursive: true})"#,
                "rm -rf -- '~/x'",
            ),
            (
                Lang::Node,
                r#"rimraf.sync("/srv/data")"#,
                "rm -rf -- /srv/data",
            ),
            (
                Lang::Node,
                r#"Deno.removeSync("/srv", { recursive: true })"#,
                "rm -rf -- /srv",
            ),
            (
                Lang::Python,
                r#"import shutil; shutil.rmtree("/home/test")"#,
                "rm -rf -- /home/test",
            ),
            (
                Lang::Python,
                r#"import shutil, os; shutil.rmtree(os.path.expanduser('~'))"#,
                "rm -rf -- '~'",
            ),
            (
                Lang::Python,
                r#"import shutil, os; shutil.rmtree(os.environ['HOME'])"#,
                "rm -rf -- '~'",
            ),
            (
                Lang::Python,
                r#"from shutil import rmtree; from pathlib import Path; rmtree(Path.home())"#,
                "rm -rf -- '~'",
            ),
            (
                Lang::Python,
                r#"import shutil,os; shutil.rmtree(os.getcwd())"#,
                "rm -rf -- .",
            ),
            (
                Lang::Ruby,
                r#"require 'fileutils'; FileUtils.rm_r('/home/test')"#,
                "rm -rf -- /home/test",
            ),
            (Lang::Ruby, r#"FileUtils.rm_rf Dir.home"#, "rm -rf -- '~'"),
            (
                Lang::Perl,
                r#"use File::Path qw(remove_tree); remove_tree($ENV{HOME})"#,
                "rm -rf -- '~'",
            ),
            (
                Lang::Perl,
                r#"finddepth(sub { unlink $_ }, "/home/test", "/tmp/staging")"#,
                "rm -rf -- /home/test",
            ),
            (Lang::Perl, r#"remove_tree(glob "~/*")"#, "rm -rf -- '~/*'"),
            (
                Lang::Julia,
                r#"rm("/home/test", recursive=true)"#,
                "rm -rf -- /home/test",
            ),
            (
                Lang::R,
                r#"unlink('/home/test', recursive=TRUE)"#,
                "rm -rf -- /home/test",
            ),
        ];
        for (lang, code, want) in cases {
            let got = deletes(*lang, code);
            assert!(got.iter().any(|g| g == want), "{code}: {got:?}");
        }
        // Temp folders, rebuildable output and non-recursive calls still give lines (allowed by the rm rule), or none.
        let temp = deletes(
            Lang::Python,
            "import shutil, tempfile; d = tempfile.mkdtemp(); shutil.rmtree(d)",
        );
        assert_eq!(temp, vec![format!("rm -rf -- {TEMP_CHILD}")]);
        let with = deletes(
            Lang::Python,
            "import shutil, tempfile\nwith tempfile.TemporaryDirectory() as d:\n    shutil.rmtree(d)",
        );
        assert_eq!(with, vec![format!("rm -rf -- {TEMP_CHILD}")]);
        for (lang, code) in [
            (Lang::Node, r#"fs.rmSync("x.txt")"#),
            (Lang::Node, r#"fs.rmSync("x.txt", {force: true})"#),
            (Lang::Python, r#"print("shutil.rmtree('/')")"#),
            (Lang::Python, r#"os.remove("/tmp/x")"#),
            (Lang::Julia, r#"rm("x.txt")"#),
            (Lang::R, r#"unlink("x.txt")"#),
            (Lang::Perl, r#"find(sub { print }, "/home/test")"#),
            (Lang::Ruby, r#"FileUtils.rm("x.txt")"#),
        ] {
            assert!(deletes(lang, code).is_empty(), "{code}");
        }
    }

    #[test]
    fn unknown_targets_have_no_line() {
        for (lang, code) in [
            (Lang::Python, "import shutil; shutil.rmtree(input())"),
            (
                Lang::Node,
                "fs.rmSync(process.env.BUILD_DIR, {recursive: true})",
            ),
            (Lang::Python, r#"shutil.rmtree(f"{args.out}/x")"#),
            (Lang::Perl, "while (my $d = <STDIN>) { remove_tree($d) }"),
        ] {
            assert!(deletes(lang, code).is_empty(), "{code}");
            let inline = code_deletes(lang, code, true);
            assert!(
                inline.len() == 1 && inline[0].starts_with(UNKNOWN_VERB),
                "{code}: {inline:?}"
            );
            let seg: Vec<String> = inline[0].split(' ').map(str::to_string).collect();
            assert!(unknown_delete_ask(&seg).is_some_and(|r| r.starts_with(UNKNOWN_REASON)));
        }
        assert!(unknown_delete_ask(&w("rm -rf x")).is_none());
    }

    #[test]
    fn normalized_commands() {
        let n = normalize(
            r#"require("child_process").execSync("rm -rf " + require("os").homedir())"#,
            Lang::Node,
        );
        assert!(n.contains(r#""rm -rf " + "~""#), "{n}");
        let n = normalize(r#"os.execute("rm -rf " .. os.getenv("HOME"))"#, Lang::Lua);
        assert!(n.contains(r#".. "~""#), "{n}");
        let n = normalize(r#"system("rm -rf $ENV{HOME}/x")"#, Lang::Perl);
        assert!(n.contains("rm -rf ~/x"), "{n}");
    }

    #[test]
    fn powershell() {
        let l = pwsh_lines("Remove-Item -Recurse -Force /home/test");
        assert!(l.contains(&"rm -rf -- /home/test".to_string()), "{l:?}");
        let l = pwsh_lines("rm -r -fo $env:USERPROFILE");
        assert!(l.contains(&"rm -rf -- '~'".to_string()), "{l:?}");
        let l = pwsh_lines("del -Recurse -Path C:\\Temp\\x");
        assert!(l.iter().any(|x| x.starts_with("rm -rf -- ")), "{l:?}");
        assert_eq!(pwsh_lines("Remove-Item x.txt").len(), 1);
        assert_eq!(pwsh_lines("Get-ChildItem -Recurse").len(), 1);
    }

    #[test]
    fn xargs_input() {
        let simple = |s: &str| -> Vec<(Vec<String>, String)> {
            s.split(" | ").map(|p| (w(p), "|".to_string())).collect()
        };
        let cwd = Cwd::Path("/tmp".into());
        let (lines, block) =
            xargs_commands(&simple("echo /dev/sdb | xargs mkfs.ext4"), &cwd, &[]).unwrap();
        assert!(block.is_none());
        assert_eq!(lines, vec!["mkfs.ext4 /dev/sdb"]);
        let (lines, _) = xargs_commands(
            &simple("printf %s\\n a.js b.js | xargs -I{} node {}"),
            &cwd,
            &[],
        )
        .unwrap();
        assert_eq!(lines, vec!["node a.js", "node b.js"]);
        let (lines, block) =
            xargs_commands(&simple("find /tmp/x -name y | xargs rm -rf"), &cwd, &[]).unwrap();
        assert!(block.is_none());
        assert_eq!(lines, vec!["rm -rf /tmp/x"]);
        for s in [
            "echo $dirs | xargs rm -rf",
            "cat dirs.txt | xargs rm -rf",
            "git ls-files | xargs -0 rm -rf",
            "jq -r .files[] package.json | xargs rm -rf",
        ] {
            let (_, block) = xargs_commands(&simple(s), &cwd, &[]).unwrap();
            assert!(block.is_some(), "{s}");
        }
        for s in [
            "cat dirs.txt | xargs rm -f",
            "cat ids | xargs -I{} rm -rf /tmp/build/{}",
            "cat ids | xargs docker rm",
        ] {
            let (_, block) = xargs_commands(&simple(s), &cwd, &[]).unwrap();
            assert!(block.is_none(), "{s}");
        }
    }

    #[test]
    fn system_files() {
        let cwd = Cwd::Path("/tmp".into());
        let reason = |s: &str| system_files_reason(&[(w(s), ";".into())], &cwd, &[]).unwrap();
        for s in [
            "rm -r /etc",
            "rm -rf /usr/local/lib",
            "mv /etc/hosts /tmp/hosts",
            "mv -t /tmp /usr/bin/git",
            "chmod -R 777 /",
            "chown -R me /usr/local",
            "chgrp -R staff /Library/Application Support",
            "mv /System/Library/x .",
            "rm -R /private/var/db",
        ] {
            assert!(reason(s).is_some(), "{s}");
        }
        for s in [
            "rm -rf /tmp/x",
            "mv build/out /usr/local/bin/tool",
            "chmod 644 /etc/hosts",
            "chmod -R 755 ./scripts",
            "rm /etc/x",
            "mv ~/Library/x ~/Desktop",
            "chown -R me ~/Library/Caches",
            "rm -rf /private/tmp/x",
        ] {
            assert!(reason(s).is_none(), "{s}");
        }
    }
}
