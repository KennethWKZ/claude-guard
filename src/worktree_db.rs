//! A MySQL test database per worktree, in the shared `local-mysql` container (published on 127.0.0.1:3307), so
//! checkouts whose migrations differ never share a schema. The name is `<repo>_wt_<worktree>_test` (lower case,
//! `[a-z0-9_]`, at most 64 characters). `worktree ports` and `worktree run` hand it out as `DB_DATABASE` and create
//! it if missing; removing the worktree drops it, unless a connection still uses it. Every statement runs inside the container
//! (`docker exec local-mysql`, root password from the container's own environment, never on a command line), and
//! only after `docker port local-mysql 3306/tcp` shows 127.0.0.1:3307 and the name is exactly this worktree's.

use std::process::{Command, Stdio};

const CONTAINER: &str = "local-mysql";
const PUBLISHED: &str = "127.0.0.1:3307";
const MAX_LEN: usize = 64;

type R<T> = Result<T, String>;

fn ident(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let c = c.to_ascii_lowercase();
        let c = if c.is_ascii_alphanumeric() { c } else { '_' };
        if !(c == '_' && out.ends_with('_')) {
            out.push(c);
        }
    }
    out.trim_matches('_').to_string()
}

/// The database for worktree `wt` of the repository whose main checkout is `main`; None outside
/// `<main>/.claude/worktrees/`.
pub fn name_for(main: &str, wt: &str) -> Option<String> {
    let rel = wt
        .trim_end_matches('/')
        .strip_prefix(&format!("{main}/.claude/worktrees/"))?;
    let repo = ident(main.rsplit('/').next().unwrap_or("repo"));
    let name = ident(rel);
    if repo.is_empty() || name.is_empty() {
        return None;
    }
    let full = format!("{repo}_wt_{name}_test");
    if full.len() <= MAX_LEN {
        return Some(full);
    }
    // Too long for MySQL: shorten both parts and keep them apart with a hash of the full name.
    let hash = format!("{:08x}", crate::worktree::fnv1a(&full) as u32);
    let short = |s: &str, n: usize| {
        s.chars()
            .take(n)
            .collect::<String>()
            .trim_end_matches('_')
            .to_string()
    };
    Some(format!(
        "{}_wt_{}_{hash}_test",
        short(&repo, 20),
        short(&name, 24)
    ))
}

/// A name `name_for` could have made: checked again before any statement uses it.
fn well_formed(name: &str) -> bool {
    name.len() <= MAX_LEN
        && name.contains("_wt_")
        && name.ends_with("_test")
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

fn docker(args: &[&str]) -> R<String> {
    let out = Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("docker: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "docker {}: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Ok(true): the shared container runs and is the one on 127.0.0.1:3307. Ok(false): no Docker or no such
/// container here. Err: a `local-mysql` published somewhere else, which this never touches.
fn container_ok() -> R<bool> {
    let ports = match docker(&["port", CONTAINER, "3306/tcp"]) {
        Ok(p) => p,
        Err(_) => return Ok(false),
    };
    if ports.lines().any(|l| l.trim() == PUBLISHED) {
        Ok(true)
    } else {
        Err(format!(
            "{CONTAINER} isn't published on {PUBLISHED} ({ports}); not touching it"
        ))
    }
}

/// Run one statement as root inside the container; the SQL goes in as an argument, the password stays in there.
fn mysql(sql: &str) -> R<String> {
    docker(&[
        "exec",
        CONTAINER,
        "sh",
        "-c",
        "MYSQL_PWD=\"$MYSQL_ROOT_PASSWORD\" mysql -uroot -N -B -e \"$1\"",
        "sh",
        sql,
    ])
}

/// Create the database if it's missing.
pub fn ensure(name: &str) -> R<()> {
    if !well_formed(name) {
        return Err(format!("refusing database name {name:?}"));
    }
    if !container_ok()? {
        return Err(format!(
            "no running {CONTAINER} container on {PUBLISHED} to create {name} in"
        ));
    }
    mysql(&format!(
        "CREATE DATABASE IF NOT EXISTS `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
    ))
    .map(|_| ())
}

/// Drop the database if it exists; true when there was one.
pub fn drop(name: &str) -> R<bool> {
    if !well_formed(name) {
        return Err(format!("refusing database name {name:?}"));
    }
    if !container_ok()? {
        return Ok(false);
    }
    let found = mysql(&format!(
        "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = '{name}'"
    ))?;
    if found.trim() == "0" {
        return Ok(false);
    }
    // Another session may still be using it (a test run in the same worktree): keep it then.
    let busy = mysql(&format!(
        "SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE DB = '{name}'"
    ))?;
    if busy.trim() != "0" {
        return Err(format!(
            "{name} has {} open connection(s); kept",
            busy.trim()
        ));
    }
    mysql(&format!("DROP DATABASE IF EXISTS `{name}`")).map(|_| true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let m = "/srv/checkouts/my-App";
        assert_eq!(
            name_for(m, &format!("{m}/.claude/worktrees/agent-a1B2")).as_deref(),
            Some("my_app_wt_agent_a1b2_test")
        );
        assert_eq!(
            name_for(m, &format!("{m}/.claude/worktrees/feature/x.y/")).as_deref(),
            Some("my_app_wt_feature_x_y_test")
        );
        assert_eq!(name_for(m, m), None);
        assert_eq!(name_for(m, "/elsewhere/.claude/worktrees/a"), None);
        let long = name_for(m, &format!("{m}/.claude/worktrees/{}", "n".repeat(80))).unwrap();
        assert!(long.len() <= 64 && well_formed(&long), "{long}");
        let other = name_for(m, &format!("{m}/.claude/worktrees/{}x", "n".repeat(80))).unwrap();
        assert_ne!(long, other, "shortened names stay distinct");
    }

    #[test]
    fn only_our_pattern() {
        assert!(well_formed("accounts_wt_agent_a1_test"));
        for bad in [
            "accounts_test",
            "mysql",
            "a_wt_b`; DROP DATABASE x; --_test",
            "A_wt_b_test",
            "x_wt_y_tes",
        ] {
            assert!(!well_formed(bad), "{bad}");
        }
    }
}
