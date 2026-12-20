//! Append-only logs (crash logs, the husky error log, the shadow log, and with 30-day retention the bash decision, web, prompt and worktree logs): one `write` per record, so records from
//! parallel hooks never run together, and a size cap, so a crash loop can't grow a log without limit. At the cap the log moves to `<path>.1` (replacing the previous one) and starts again.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

pub const CRASH_CAP: u64 = 1_000_000;
pub const SHADOW_CAP: u64 = 50_000_000;
/// The decision, web, prompt and worktree logs: lines older than this go, and the file rotates at `LOG_CAP`.
pub const RETAIN_DAYS: i64 = 30;
pub const LOG_CAP: u64 = 5_000_000;

/// A line's date: the first `YYYY-MM-DD` in its first 40 bytes (every log here starts its lines with a time).
static DATE_RE: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"[0-9]{4}-[0-9]{2}-[0-9]{2}").unwrap());

fn line_date(line: &str) -> Option<&str> {
    let mut end = line.len().min(40);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    let head = &line[..end];
    DATE_RE.find(head).map(|m| m.as_str())
}

/// Append to a kept log: prune it (once a day), rotate it at `LOG_CAP`, append. Never fails the caller.
pub fn append_retained(path: &str, record: &str) {
    retain(path);
    append(path, record, LOG_CAP);
}

/// Drop lines dated before `RETAIN_DAYS` ago from `path` and `path.1`, at most once a day (a `path.pruned` stamp),
/// and rotate `path` at `LOG_CAP`. For logs written elsewhere (web, prompt). Never fails the caller.
pub fn retain(path: &str) {
    prune_at(path, crate::now_secs(), false);
    if fs::metadata(path).is_ok_and(|m| m.len() >= LOG_CAP) {
        let _ = fs::rename(path, format!("{path}.1"));
    }
}

fn prune_at(path: &str, now: i64, force: bool) {
    let stamp = format!("{path}.pruned");
    let fresh = fs::metadata(&stamp)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age.as_secs() < 86_400);
    if (fresh && !force)
        || fs::metadata(path).is_err() && fs::metadata(format!("{path}.1")).is_err()
    {
        return;
    }
    let _ = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&stamp);
    let cutoff = crate::utc_at(now - RETAIN_DAYS * 86_400);
    let cutoff = &cutoff[..10];
    trim(&format!("{path}.1"), cutoff);
    trim(path, cutoff);
}

/// Keep `file` from its first line dated on or after `cutoff`; delete it when every dated line is older. A file
/// with no dated line is left alone. A line appended between the read and the rename is lost (once a day at most).
fn trim(file: &str, cutoff: &str) {
    let Ok(text) = fs::read_to_string(file) else {
        return;
    };
    let mut dated = false;
    let mut keep_from = None;
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        if let Some(d) = line_date(line) {
            dated = true;
            if d >= cutoff {
                keep_from = Some(at);
                break;
            }
        }
        at += line.len();
    }
    match keep_from {
        Some(0) => {}
        Some(i) => {
            let tmp = format!("{file}.tmp");
            let written = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .and_then(|mut f| f.write_all(&text.as_bytes()[i..]));
            if written.is_ok() {
                let _ = fs::rename(&tmp, file);
            } else {
                let _ = fs::remove_file(&tmp);
            }
        }
        None if dated => {
            let _ = fs::remove_file(file);
        }
        None => {}
    }
}

/// Append `record` (a trailing newline is added if missing). Never fails the caller.
pub fn append(path: &str, record: &str, cap: u64) {
    if let Some(dir) = std::path::Path::new(path).parent() {
        let _ = fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir);
    }
    if fs::metadata(path).is_ok_and(|m| m.len() >= cap) {
        let _ = fs::rename(path, format!("{path}.1"));
    }
    let mut buf = record.to_string();
    if !buf.ends_with('\n') {
        buf.push('\n');
    }
    if let Ok(mut f) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
    {
        let _ = f.write_all(buf.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn prune_drops_old_lines_and_old_rotations() {
        let d = std::env::temp_dir().join(format!("claude-guard-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("x.log").to_string_lossy().into_owned();
        let now = 1_800_000_000; // 2027-01-15
        std::fs::write(
            &p,
            "{\"time\": \"2026-11-01T10:00:00+0800\", \"a\": 1}\n  detail of the old record\n2026-12-20T00:00:00Z new\nundated tail\n",
        )
        .unwrap();
        std::fs::write(format!("{p}.1"), "2026-10-01T00:00:00Z old\n").unwrap();
        std::fs::write(d.join("y.log"), "no dates here\n").unwrap();
        super::prune_at(&p, now, false);
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            "2026-12-20T00:00:00Z new\nundated tail\n"
        );
        assert!(std::fs::metadata(format!("{p}.1")).is_err());
        let y = d.join("y.log").to_string_lossy().into_owned();
        super::prune_at(&y, now, true);
        assert_eq!(std::fs::read_to_string(&y).unwrap(), "no dates here\n");
        std::fs::write(&p, "2026-01-01T00:00:00Z old\n").unwrap();
        super::prune_at(&p, now, false);
        assert!(
            std::fs::metadata(&p).is_ok(),
            "the stamp holds pruning to once a day"
        );
        super::prune_at(&p, now, true);
        assert!(std::fs::metadata(&p).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn one_record_per_write_and_rotation() {
        let d = std::env::temp_dir().join(format!("claude-guard-logfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let p = d.join("x.log").to_string_lossy().into_owned();
        for i in 0..5 {
            super::append(&p, &format!("record {i}"), 30);
        }
        let cur = std::fs::read_to_string(&p).unwrap();
        let old = std::fs::read_to_string(format!("{p}.1")).unwrap();
        assert!(
            cur.lines().count() <= 3 && old.lines().count() >= 1,
            "{cur:?} {old:?}"
        );
        assert!(cur.ends_with("record 4\n"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
