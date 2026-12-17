//! `claude-guard repo pre-edit`: Claude's Edit and Write tools must not touch the files a repo's scripts own
//! (generated files, a script-written ledger). Ported from a repo's Python PreToolUse hook; the code is generic and
//! every pattern and message comes from the `pre_edit` section of the repo's `.claude/repo-guard.json`:
//!
//! `{"rules": [{"patterns": ["^decks/", "^index\\.md$"], "reason": "{path} is generated: ..."}, ...]}`
//!
//! The target is the tool's `file_path` (else `notebook_path`), resolved as the Python hook resolved it: joined to
//! the project folder, real path of its nearest existing parent (a file not written yet still counts), and compared
//! with the project case-insensitively (macOS volumes are case-insensitive by default), as a repo-relative path in
//! lower case. A target outside the project passes. The first rule with a pattern that matches denies the call
//! with its reason, `{path}` replaced by that path. Patterns are Python regexes searched in the path (`^` anchors;
//! `$` also matches before a final newline, as in Python).
//!
//! Failure behaviour: fails open. Unreadable input and anything the Python hook raised on (a target that isn't a
//! string, input that isn't an object) let the call through and append one line to the repo's error log. A missing
//! or invalid config lets it through with a `systemMessage` warning. Bash file commands are not checked here.
//!
//! Overrides are arguments: `--crash-log F` (tests) replaces the config's error log.

use crate::hookio::{self, py_truthy};
use crate::pyre::PyText;
use crate::{logfile, pyfs};
use regex::Regex;
use serde_json::Value;
use std::fs;

/// The error log's cap (256 KiB, then one `.1`), as the other repo hooks keep it.
const LOG_CAP: u64 = 256 * 1024;

pub struct Rule {
    pub patterns: Vec<Regex>,
    pub reason: String,
}

/// A Python pattern for the `regex` crate: a bare `$` (outside a class, not escaped) becomes `(?:\n?\z)`, Python's
/// end-of-string anchor without MULTILINE. Other syntax passes as written; what the `regex` crate can't compile
/// (lookarounds, backreferences) is a config error.
fn py_pattern(pat: &str) -> Result<Regex, String> {
    let mut out = String::with_capacity(pat.len() + 8);
    let (mut esc, mut class) = (false, false);
    for c in pat.chars() {
        if esc {
            out.push(c);
            esc = false;
            continue;
        }
        match c {
            '\\' => {
                out.push(c);
                esc = true;
            }
            '[' if !class => {
                out.push(c);
                class = true;
            }
            ']' if class => {
                out.push(c);
                class = false;
            }
            '$' if !class => out.push_str(r"(?:\n?\z)"),
            _ => out.push(c),
        }
    }
    Regex::new(&out).map_err(|e| format!("pattern {pat:?}: {e}"))
}

/// The config's error log and its `pre_edit` rules.
pub fn load_config(project: &str) -> Result<(String, Vec<Rule>), String> {
    let path = format!("{}/.claude/repo-guard.json", project.trim_end_matches('/'));
    let raw = fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let v: Value = serde_json::from_str(&raw).map_err(|e| format!("{path}: {e}"))?;
    if v.get("version").and_then(Value::as_i64) != Some(1) {
        return Err(format!("{path}: version is not 1"));
    }
    let error_log = v
        .get("error_log")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{path}: error_log is not a non-empty string"))?;
    let error_log = if error_log.starts_with('/') {
        error_log.to_string()
    } else {
        format!("{project}/{error_log}")
    };
    let rules = v
        .get("pre_edit")
        .ok_or_else(|| format!("{path}: no pre_edit section"))?
        .get("rules")
        .and_then(Value::as_array)
        .filter(|r| !r.is_empty())
        .ok_or_else(|| format!("{path}: pre_edit.rules is not a non-empty list"))?;
    let mut out = Vec::new();
    for (i, r) in rules.iter().enumerate() {
        let at = |what: &str| format!("{path}: pre_edit.rules[{i}].{what}");
        let reason = r
            .get("reason")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| at("reason is not a non-empty string"))?;
        let pats = r
            .get("patterns")
            .and_then(Value::as_array)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| at("patterns is not a non-empty list"))?;
        let mut patterns = Vec::new();
        for p in pats {
            let p = p
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| at("patterns holds a value that is not a non-empty string"))?;
            patterns.push(py_pattern(p).map_err(|e| at(&e))?);
        }
        out.push(Rule {
            patterns,
            reason: reason.to_string(),
        });
    }
    Ok((error_log, out))
}

/// `os.path.exists`: follows symlinks; False on any error (a null byte included).
fn exists(p: &str) -> bool {
    fs::metadata(p).is_ok()
}

/// The Python hook's `resolved(path)`: the real path of `path`, resolving its nearest existing parent when the file
/// doesn't exist yet.
fn resolved(path: &str) -> Result<String, String> {
    let mut path = pyfs::abspath(path)?;
    let mut tail = Vec::new();
    while !exists(&path) {
        let parent = pyfs::dirname(&path);
        if parent == path {
            break;
        }
        tail.push(pyfs::basename(&path).to_string());
        path = parent;
    }
    let mut out = pyfs::realpath(&path)?;
    for t in tail.iter().rev() {
        out = pyfs::join(&out, t);
    }
    Ok(out)
}

/// One call: the deny line, None to let it through, Err where the Python hook raised (also lets it through).
pub fn run(input: &[u8], project: &str, rules: &[Rule]) -> Result<Option<String>, String> {
    let data = match hookio::parse_py(input) {
        Ok(Value::Object(d)) => d,
        Ok(other) => {
            return Err(format!(
                "AttributeError: '{}' object has no attribute 'get'",
                hookio::py_type_name(&other)
            ));
        }
        Err(e) => return Err(format!("{e:?}")),
    };
    let empty = serde_json::Map::new();
    let tool_input = match data.get("tool_input") {
        Some(v) if py_truthy(v) => match v {
            Value::Object(o) => o,
            other => {
                return Err(format!(
                    "AttributeError: '{}' object has no attribute 'get'",
                    hookio::py_type_name(other)
                ));
            }
        },
        _ => &empty,
    };
    let target = match tool_input.get("file_path") {
        Some(v) if py_truthy(v) => v,
        _ => match tool_input.get("notebook_path") {
            Some(v) if py_truthy(v) => v,
            _ => return Ok(None),
        },
    };
    let root = resolved(project)?;
    let Value::String(target) = target else {
        return Err(format!(
            "TypeError: expected str, bytes or os.PathLike object, not {}",
            hookio::py_type_name(target)
        ));
    };
    let full = resolved(&pyfs::join(&root, target))?;
    let rel = pyfs::relpath(&full.to_lowercase(), &root.to_lowercase())?;
    if rel == ".." || rel.starts_with("../") {
        return Ok(None); // outside this repo
    }
    let text = PyText::new(&rel, false);
    for rule in rules {
        if rule.patterns.iter().any(|p| p.is_match(&text.t)) {
            return Ok(Some(hookio::deny_line(
                &rule.reason.replace("{path}", &rel),
            )));
        }
    }
    Ok(None)
}

/// The hook: read stdin, print the deny (no newline, as `json.dump` wrote it); always exit 0.
pub fn main(crash_log: Option<&str>) -> i32 {
    let project = crate::hookio::project_dir();
    let warn = |why: String| {
        let msg = format!(
            "claude-guard repo pre-edit: no usable config ({why}); this repo's generated-file guard is off for this call."
        );
        println!(
            "{}",
            hookio::py_dumps(&serde_json::json!({ "systemMessage": msg }))
        );
        0
    };
    if project.is_empty() {
        return warn("CLAUDE_PROJECT_DIR is not set and no --project-dir was given".into());
    }
    let (error_log, rules) = match load_config(&project) {
        Ok(c) => c,
        Err(e) => return warn(e),
    };
    let input = hookio::read_stdin();
    let result = crate::quiet_panic::guarded(|| run(&input, &project, &rules))
        .unwrap_or_else(|()| Err("panic".into()));
    match result {
        Ok(Some(out)) => print!("{out}"),
        Ok(None) => {}
        Err(e) => {
            let first = e.lines().next().unwrap_or("");
            logfile::append(
                crash_log.unwrap_or(&error_log),
                &format!("{} repo-pre-edit {first}", crate::now_utc()),
                LOG_CAP,
            );
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dollar_also_matches_before_a_final_newline() {
        let p = py_pattern(r"^a\.md$").unwrap();
        assert!(p.is_match("a.md"));
        assert!(p.is_match("a.md\n"));
        assert!(!p.is_match("a.md\nx"));
        assert!(!p.is_match("a.mdx"));
        let lit = py_pattern(r"^a\$[$]$").unwrap();
        assert!(
            lit.is_match("a$$"),
            "escaped and class dollars stay literal"
        );
        assert!(
            py_pattern("(?<=a)b").is_err(),
            "lookbehind is a config error"
        );
    }
}
