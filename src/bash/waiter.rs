//! A wait loop (`until …; do sleep N; done`, `while …; do …; sleep N; done`) run in the foreground is denied (Rust
//! only). A foreground call stops after 10 minutes and moves to the background with the loop still running; the
//! session then often starts another waiter for the same job, and the copies pile up. Run once in the background,
//! the loop reports back by itself. Lock waits (`until mkdir LOCK`) and `while read` loops stay allowed: the first
//! is the shared e2e lock (skill test-load), the second reads input.
//!
//! A wait loop that polls `pgrep -f` with no time limit is denied everywhere, subagents and the background included.
//! `-f` matches any command line that holds the text, so two such loops keep each other running after the job ends,
//! and a time limit on a background call doesn't stop it. Script files the command runs are read for one too
//! (docs/adr/0007-pgrep-wait-loops-need-a-limit.md).

use super::{
    Cwd, cd_targets, context, cwd_str, expand_vars, files_run, filters, is_assignment, lex_lines,
    nested_commands, past_deadline, printed_to_file, pyfs, raw_segments, read_script_cd, runs_file,
    same_path, scripts, segments_with_seps, split_heredocs, wrappers,
};

pub(crate) const REASON: &str = "a wait loop (until/while with sleep) runs in the foreground";

pub(crate) const PGREP_REASON: &str = "a wait loop polls pgrep -f with no time limit";

/// Shells inside shells (`bash -c "zsh -c …"`) read before giving up.
const MAX_DEPTH: usize = 4;

/// Tokens after which a word is a command name.
const STARTS: &[&str] = &[
    ";", "\n", "&&", "||", "|", "|&", "&", "(", ")", "!", "{", "}", "do", "then", "else", "elif",
];

fn at_command(tokens: &[String], i: usize) -> bool {
    i == 0 || STARTS.contains(&tokens[i - 1].as_str())
}

/// Where the loop that starts at `tokens[i]` ends: its own `done`, or the end of the text.
fn loop_end(tokens: &[String], i: usize) -> usize {
    let mut depth = 0usize;
    for (j, w) in tokens.iter().enumerate().skip(i + 1) {
        if !at_command(tokens, j) {
            continue;
        }
        match w.as_str() {
            "until" | "while" | "for" | "select" => depth += 1,
            "done" if depth == 0 => return j,
            "done" => depth -= 1,
            _ => {}
        }
    }
    tokens.len()
}

/// True if `tokens` hold an `until`/`while` loop whose body sleeps, other than a lock wait or a `while read` loop.
fn waits(tokens: &[String]) -> bool {
    for (i, t) in tokens.iter().enumerate() {
        if !matches!(t.as_str(), "until" | "while") || !at_command(tokens, i) {
            continue;
        }
        let cond = tokens[i + 1..]
            .iter()
            .find(|w| w.as_str() != "!" && !is_assignment(w))
            .map(|w| pyfs::basename(w));
        if matches!(cond, Some("mkdir" | "read")) {
            continue;
        }
        if (i + 1..loop_end(tokens, i))
            .any(|j| at_command(tokens, j) && pyfs::basename(&tokens[j]) == "sleep")
        {
            return true;
        }
    }
    false
}

/// True if `words` run `pgrep` with `-f`, also inside a quoted `$(…)` or backticks.
fn runs_pgrep_f(words: &[String], depth: usize) -> bool {
    words.iter().enumerate().any(|(j, w)| {
        if pyfs::basename(w) == "pgrep" {
            return words[j + 1..]
                .iter()
                .take_while(|a| !STARTS.contains(&a.as_str()))
                .any(|a| {
                    a == "--full"
                        || a.strip_prefix('-')
                            .is_some_and(|o| !o.starts_with('-') && o.contains('f'))
                });
        }
        depth < MAX_DEPTH
            && w.contains("pgrep")
            && w.find("$(")
                .map(|at| at + 2)
                .or_else(|| w.find('`').map(|at| at + 1))
                .and_then(|at| lex_lines(&w[at..]).ok())
                .is_some_and(|inner| runs_pgrep_f(&inner, depth + 1))
    })
}

/// True if a loop compares a clock or a counter: `(( SECONDS > 1800 ))`, `[ $n -lt 60 ]` with `n=$((n+1))`. Neither
/// half is a limit alone: `[ $(pgrep -f x | wc -l) -gt 0 ]` compares, and a pattern can hold a date.
fn has_limit(words: &[String]) -> bool {
    let mut rest: Vec<&str> = Vec::with_capacity(words.len());
    let mut in_pgrep = false;
    for w in words {
        in_pgrep = pyfs::basename(w) == "pgrep" || in_pgrep && !STARTS.contains(&w.as_str());
        if !in_pgrep && !w.contains("pgrep") {
            rest.push(w);
        }
    }
    let arithmetic = rest.windows(2).position(|p| p == ["(", "("]);
    let compares = rest
        .iter()
        .any(|w| matches!(*w, "-lt" | "-le" | "-gt" | "-ge" | "-eq" | "-ne"))
        || arithmetic.is_some_and(|at| {
            rest[at + 2..]
                .iter()
                .take_while(|w| **w != ")")
                .any(|w| w.contains(['<', '>']))
        });
    let counts = rest.iter().any(|w| {
        w.contains("SECONDS")
            || w.contains("++")
            || w.contains("+=")
            || w.contains("-=")
            || w.contains("+%s")
            || (w.len() > 2 && w.ends_with("--"))
            || is_step(w)
    }) || rest.windows(3).any(|p| is_step(&p.concat()));
    compares && counts
}

/// `n+1`, `n-1`: a variable moved by a number.
fn is_step(w: &str) -> bool {
    w.split_once(['+', '-']).is_some_and(|(name, by)| {
        name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !by.is_empty()
            && by.bytes().all(|b| b.is_ascii_digit())
    })
}

/// True if `words[j]` runs `sleep`, or is interpreter code that sleeps (`python3 -c 'import time; time.sleep(9)'`).
fn pauses(words: &[String], j: usize) -> bool {
    let w = words[j].as_str();
    at_command(words, j) && pyfs::basename(w) == "sleep"
        || j > 0
            && matches!(words[j - 1].as_str(), "-c" | "-e")
            && (w.contains("sleep(") || w.contains("sleep "))
}

/// True if `tokens` run an `until`/`while` loop that sleeps and polls `pgrep -f` with no limit, also in the text of a
/// `bash -c` or `eval` that no `timeout` wraps.
fn pgrep_waits(tokens: &[String], depth: usize) -> bool {
    for (i, t) in tokens.iter().enumerate() {
        if matches!(t.as_str(), "until" | "while") && at_command(tokens, i) {
            let words = &tokens[i + 1..loop_end(tokens, i)];
            let sleeps = (0..words.len()).any(|j| pauses(words, j));
            if sleeps && runs_pgrep_f(words, 0) && !has_limit(words) {
                return true;
            }
        }
        if depth == MAX_DEPTH || !t.contains("pgrep") {
            continue;
        }
        let start = (0..=i).rev().find(|&j| at_command(tokens, j)).unwrap_or(0);
        let before = &tokens[start..i];
        let runs_text = before.iter().enumerate().any(|(j, w)| {
            matches!(pyfs::basename(w), "bash" | "zsh" | "sh" | "dash")
                && before[j + 1..]
                    .iter()
                    .any(|o| o.starts_with('-') && !o.starts_with("--") && o.contains('c'))
        }) || before.first().is_some_and(|w| w == "eval");
        if runs_text
            && !times_out(before)
            && lex_lines(t).is_ok_and(|inner| pgrep_waits(&inner, depth + 1))
        {
            return true;
        }
    }
    false
}

fn times_out(tokens: &[String]) -> bool {
    tokens
        .iter()
        .any(|w| matches!(pyfs::basename(w), "timeout" | "gtimeout"))
}

/// Where a wait loop on `pgrep -f` with no time limit sits in what `command` runs.
enum Found {
    InCommand,
    /// The script file that holds it, as written where it is run.
    InScript(String),
}

/// Looks in the command, the text of shells it starts, and the script files it runs, at any depth. A simple command
/// under `timeout` ends by itself, so nothing it runs is followed; nor is anything `ssh` or a container runs, whose
/// files aren't this Mac's.
fn find_pgrep_wait(command: &str, cwd: &Cwd, depth: usize, expand: bool) -> Option<Found> {
    if depth > MAX_DEPTH || past_deadline() {
        return None;
    }
    let _frame = context::push(command, cwd_str(cwd), false);
    let (text, shell_bodies, mut written) = split_heredocs(command, true);
    context::add_written(&written);
    let tokens = lex_lines(&text).ok()?;
    if pgrep_waits(&tokens, 0) {
        return Some(Found::InCommand);
    }
    if !times_out(&tokens) {
        let in_body = shell_bodies
            .iter()
            .find_map(|b| find_pgrep_wait(b, cwd, depth + 1, true));
        if in_body.is_some() {
            return in_body;
        }
    }
    if expand {
        if let Some(x) = expand_vars(&text, &tokens) {
            let found = find_pgrep_wait(&x, cwd, depth + 1, false);
            if found.is_some() {
                return found;
            }
        }
    }
    let raw: Vec<Vec<String>> = raw_segments(&tokens)
        .into_iter()
        .filter(|s| !times_out(s) && !runs_elsewhere(s))
        .collect();
    let segs = segments_with_seps(tokens);
    let cds = cd_targets(&segs, cwd);
    for inner in raw
        .iter()
        .flat_map(|s| wrappers::wrapped_commands(s))
        .chain(raw.iter().flat_map(|s| nested_commands(s)))
    {
        let found = find_pgrep_wait(&inner, cwd, depth + 1, true);
        if found.is_some() {
            return found;
        }
    }
    written.extend(raw.iter().filter_map(|s| printed_to_file(s)));
    for rs in &raw {
        let Some((file, _)) = runs_file(rs) else {
            continue;
        };
        let body = written.iter().rev().find(|(w, _)| same_path(w, &file));
        if let Some((_, body)) = body {
            let found = find_pgrep_wait(body, cwd, depth + 1, true);
            if found.is_some() {
                return found.map(|f| in_script(f, &file));
            }
        }
    }
    let piped: &[(Vec<String>, String)] = if segs.iter().any(|(s, _)| times_out(s)) {
        &[]
    } else {
        &segs
    };
    for (file, explicit, chain, _) in files_run(&raw, &[], piped, &[], &written) {
        let scripts::Script::Text(text, canon) = read_script_cd(&file, cwd, explicit, &cds) else {
            continue;
        };
        if !scripts::enter(&canon) {
            continue;
        }
        let text = scripts::own_dir_cds(&text, &canon);
        let found = filters::outputs(&chain, &text)
            .iter()
            .find_map(|t| find_pgrep_wait(t, cwd, depth + 1, true));
        scripts::leave(&canon);
        if let Some(f) = found {
            return Some(in_script(f, &file));
        }
    }
    None
}

/// The innermost script keeps its name: that is the file to change.
fn in_script(found: Found, file: &str) -> Found {
    match found {
        Found::InCommand => Found::InScript(file.to_string()),
        inner => inner,
    }
}

fn runs_elsewhere(seg: &[String]) -> bool {
    seg.iter().any(|w| {
        matches!(
            pyfs::basename(w),
            "ssh" | "docker" | "podman" | "kubectl" | "orb"
        )
    })
}

/// The reason to deny `command`, in any session and in the background too, if a loop it runs waits on `pgrep -f` with
/// no time limit.
pub(super) fn pgrep_reason(command: &str, cwd: &Cwd) -> Option<String> {
    let place = match find_pgrep_wait(command, cwd, 0, true)? {
        Found::InCommand => String::new(),
        Found::InScript(file) => format!(" (in {file}: change it there)"),
    };
    Some(format!(
        "{PGREP_REASON}{place}. -f also matches every other command line that holds the same text, a second waiter included, so the loop can run for hours after the job ends. Run the job itself with run_in_background: true, which reports when it ends, or wait on its process ID in the background: `while kill -0 <pid> 2>/dev/null; do sleep 5; done`. To wait by name, add a limit: `SECONDS=0; until ! pgrep -f '<text>' >/dev/null || (( SECONDS > 1800 )); do sleep 10; done`"
    ))
}

/// The reason to deny `command`, sent with `run_in_background` false or unset, if it runs a wait loop.
pub(super) fn reason(command: &str) -> Option<String> {
    let (text, shell_bodies, _) = split_heredocs(command, true);
    let found = std::iter::once(text)
        .chain(shell_bodies)
        .any(|t| lex_lines(&t).is_ok_and(|tokens| waits(&tokens)));
    found.then(|| {
        format!(
            "{REASON}. A foreground call stops after 10 minutes and moves to the background with the loop still running, and starting another waiter then runs two. Run it once with run_in_background: true and wait for its completion notification; don't start a second copy or poll its output file."
        )
    })
}

#[cfg(test)]
mod tests {
    use super::reason;

    #[test]
    fn foreground_wait_loops() {
        for c in [
            "until gh run view 1 --json status | grep -q completed; do sleep 30; done",
            "until s=$(gh run view 1 -q .status) && [ \"$s\" = completed ]; do sleep 20; done; echo \"$s\"",
            "while true; do curl -fs localhost:3000 && break; sleep 2; done",
            "while ! grep -q '^exit' /tmp/x.log; do sleep 5; done",
            "cd repo && until [ -f out.txt ]; do /bin/sleep 1; done",
            "until rg -q done log\ndo\n  sleep 5\ndone",
            "bash <<'EOF'\nuntil [ -f x ]; do sleep 1; done\nEOF",
        ] {
            assert!(reason(c).is_some(), "{c}");
        }
    }

    #[test]
    fn other_loops_and_sleeps_pass() {
        for c in [
            "L=/tmp/claude-502/e2e.lock; until mkdir \"$L\" 2>/dev/null; do sleep 20; done; pnpm test",
            "while read -r f; do sleep 1; echo \"$f\"; done < list.txt",
            "while IFS= read -r l; do echo \"$l\"; sleep 0.2; done < x",
            "for i in 1 2 3; do sleep 1; done",
            "while [ -f x ]; do rm x; done",
            "sleep 5; echo done",
            "echo 'until x; do sleep 1; done'",
            "git commit -m \"while waiting, sleep\"",
            "cat > w.sh <<'EOF'\nuntil [ -f x ]; do sleep 1; done\nEOF",
        ] {
            assert!(reason(c).is_none(), "{c}");
        }
    }
}
