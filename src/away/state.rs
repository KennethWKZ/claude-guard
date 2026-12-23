//! Whether the person is away. Two files say so, the lease and a marker with the same times: when one is missing,
//! damaged or different the answer is "in doubt", which queues everything and honours no named push.

use crate::prompt;
use serde_json::{Value, json};
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub started: i64,
    pub ends: i64,
    pub pushes: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Off,
    On(Lease),
    Doubt(&'static str),
}

/// A start this far in the future means the clock was set back.
const CLOCK_SLACK: i64 = 120;

pub fn dir() -> String {
    format!("{}/.local/state/claude-guard", crate::home())
}

fn lease_path() -> String {
    format!("{}/away.json", dir())
}

fn marker_path() -> String {
    format!("{}/away.on", dir())
}

fn parse_lease(text: &str) -> Option<Lease> {
    let v: Value = serde_json::from_str(text).ok()?;
    let pushes = v["pushes"]
        .as_array()?
        .iter()
        .map(|p| {
            Some((
                p["repo"].as_str()?.to_string(),
                p["branch"].as_str()?.to_string(),
            ))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Lease {
        started: v["started"].as_i64()?,
        ends: v["ends"].as_i64()?,
        pushes,
    })
}

fn parse_marker(text: &str) -> Option<(i64, i64)> {
    let (s, e) = text.trim().split_once(' ')?;
    Some((s.parse().ok()?, e.parse().ok()?))
}

/// `lease` and `marker`: each file's text, None when it doesn't exist, Err when it can't be read.
fn judge(lease: Result<Option<String>, ()>, marker: Result<Option<String>, ()>, now: i64) -> State {
    let (Ok(lease), Ok(marker)) = (lease, marker) else {
        return State::Doubt("a file can't be read");
    };
    match (lease, marker) {
        (None, None) => State::Off,
        (Some(l), None) => match parse_lease(&l) {
            Some(l) if l.ends <= now => State::Off,
            _ => State::Doubt("its marker is missing"),
        },
        (None, Some(m)) => match parse_marker(&m) {
            Some((_, ends)) if ends <= now => State::Off,
            _ => State::Doubt("the lease is missing"),
        },
        (Some(l), Some(m)) => match (parse_lease(&l), parse_marker(&m)) {
            (Some(l), Some(times)) if (l.started, l.ends) == times => {
                if l.ends <= now {
                    State::Off
                } else if l.started > now + CLOCK_SLACK {
                    State::Doubt("the clock was set back")
                } else {
                    State::On(l)
                }
            }
            _ => State::Doubt("the lease was changed"),
        },
    }
}

fn read(path: &str) -> Result<Option<String>, ()> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
    }
}

pub fn now() -> State {
    judge(read(&lease_path()), read(&marker_path()), crate::now_secs())
}

/// Whether prompts are being queued, looked up once per hook call.
pub fn on() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| now() != State::Off)
}

fn write(path: &str, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let new = format!("{path}.new");
    let _ = std::fs::remove_file(&new);
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?
        .write_all(text.as_bytes())?;
    std::fs::rename(&new, path)
}

pub fn save(l: &Lease) -> std::io::Result<()> {
    std::fs::create_dir_all(dir())?;
    let pushes: Vec<Value> = l
        .pushes
        .iter()
        .map(|(r, b)| json!({"repo": r, "branch": b}))
        .collect();
    // The marker goes first: a stop in between leaves "in doubt", never a lease that looks whole.
    write(&marker_path(), &format!("{} {}\n", l.started, l.ends))?;
    write(
        &lease_path(),
        &json!({"started": l.started, "ends": l.ends, "pushes": pushes}).to_string(),
    )?;
    write(&format!("{}/away.last", dir()), &format!("{}\n", l.started))
}

pub fn clear() -> std::io::Result<()> {
    for p in [lease_path(), marker_path()] {
        match std::fs::remove_file(&p) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
    }
    Ok(())
}

/// When away mode last started: what the waiting list counts from.
pub fn last_start() -> Option<i64> {
    read(&format!("{}/away.last", dir()))
        .ok()??
        .trim()
        .parse()
        .ok()
}

/// `90m`, `8h`, `1h30m`, `2d` or `until 07:30` (the next time the clock shows it), as the end in epoch seconds.
pub fn limit(text: &str, now: i64) -> Option<i64> {
    let text = text.trim();
    if let Some(at) = text.strip_prefix("until ") {
        let (h, m) = at.trim().split_once(':')?;
        let (h, m): (i64, i64) = (h.parse().ok()?, m.parse().ok()?);
        if !(0..24).contains(&h) || !(0..60).contains(&m) || at.trim().len() > 5 {
            return None;
        }
        let local = prompt::local_time_at(now);
        let part = |r: std::ops::Range<usize>| local.get(r)?.parse::<i64>().ok();
        let today = part(11..13)? * 3600 + part(14..16)? * 60 + part(17..19)?;
        let wait = (h * 3600 + m * 60 - today).rem_euclid(86_400);
        return Some(now + if wait == 0 { 86_400 } else { wait });
    }
    let (mut total, mut digits) = (0i64, String::new());
    for c in text.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
            continue;
        }
        let unit = match c {
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            _ => return None,
        };
        total = total.checked_add(digits.parse::<i64>().ok()?.checked_mul(unit)?)?;
        digits.clear();
    }
    (digits.is_empty() && total > 0).then(|| now.checked_add(total))?
}

/// `2026-12-24 07:30` in local time.
pub fn clock(secs: i64) -> String {
    let t = prompt::local_time_at(secs);
    format!(
        "{} {}",
        t.get(..10).unwrap_or_default(),
        t.get(11..16).unwrap_or_default()
    )
}

pub fn span(secs: i64) -> String {
    let m = (secs.max(0) + 59) / 60;
    match (m / 1440, m % 1440 / 60, m % 60) {
        (0, 0, m) => format!("{m}m"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: &str = r#"{"started":1000,"ends":5000,"pushes":[{"repo":"o/r","branch":"main"}]}"#;
    const M: &str = "1000 5000\n";

    fn at(l: Option<&str>, m: Option<&str>, now: i64) -> State {
        judge(Ok(l.map(String::from)), Ok(m.map(String::from)), now)
    }

    #[test]
    fn on_only_when_both_files_agree() {
        assert!(matches!(at(Some(L), Some(M), 2000), State::On(l) if l.pushes.len() == 1));
        assert_eq!(at(None, None, 2000), State::Off);
        for now in [5000, 9000] {
            assert_eq!(at(Some(L), Some(M), now), State::Off);
            assert_eq!(at(Some(L), None, now), State::Off);
            assert_eq!(at(None, Some(M), now), State::Off);
        }
        let longer = L.replace("5000", "9000");
        for (l, m, now) in [
            (Some(L), None, 2000),
            (None, Some(M), 2000),
            (Some(longer.as_str()), Some(M), 2000),
            (Some(longer.as_str()), Some(M), 6000),
            (Some(L), Some("1000 9000"), 6000),
            (Some("{"), Some(M), 9000),
            (Some(""), Some(M), 2000),
            (Some(L), Some("x"), 9000),
            (Some(r#"{"started":1000,"ends":5000}"#), Some(M), 2000),
            (Some(L), Some(M), 100),
        ] {
            assert!(
                matches!(at(l, m, now), State::Doubt(_)),
                "{l:?} {m:?} {now}"
            );
        }
        assert!(matches!(judge(Err(()), Ok(None), 1), State::Doubt(_)));
        assert!(matches!(judge(Ok(None), Err(()), 1), State::Doubt(_)));
    }

    #[test]
    fn limits() {
        for (t, secs) in [
            ("90m", 5400),
            ("8h", 28_800),
            ("1h30m", 5400),
            ("2d", 172_800),
            ("400d", 34_560_000),
        ] {
            assert_eq!(limit(t, 1000), Some(1000 + secs), "{t}");
        }
        for t in [
            "",
            "8",
            "h",
            "0h",
            "-8h",
            "8 h",
            "8x",
            "until",
            "until 25:00",
            "until 7",
            "until 07:60",
            "99999999999999999999h",
            "9223372036854775807d",
        ] {
            assert_eq!(limit(t, 1000), None, "{t}");
        }
        let now = 1_766_000_000;
        let end = limit("until 07:30", now).unwrap();
        assert!(end > now && end <= now + 86_400);
        assert!(clock(end).ends_with(" 07:30"), "{}", clock(end));
        assert_eq!(
            limit(&format!("until {}", &clock(end)[11..]), end),
            Some(end + 86_400)
        );
    }
}
