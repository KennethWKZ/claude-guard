//! A wait loop (`until …; do sleep N; done`, `while …; do …; sleep N; done`) run in the foreground is denied (Rust
//! only). A foreground call stops after 10 minutes and moves to the background with the loop still running; the
//! session then often starts another waiter for the same job, and the copies pile up. Run once in the background,
//! the loop reports back by itself. Lock waits (`until mkdir LOCK`) and `while read` loops stay allowed: the first
//! is the shared e2e lock (skill test-load), the second reads input.

use super::{is_assignment, lex_lines, pyfs, split_heredocs};

pub(crate) const REASON: &str = "a wait loop (until/while with sleep) runs in the foreground";

/// Tokens after which a word is a command name.
const STARTS: &[&str] = &[
    ";", "\n", "&&", "||", "|", "|&", "&", "(", ")", "!", "{", "}", "do", "then", "else", "elif",
];

fn at_command(tokens: &[String], i: usize) -> bool {
    i == 0 || STARTS.contains(&tokens[i - 1].as_str())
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
        let mut depth = 0usize;
        for (j, w) in tokens.iter().enumerate().skip(i + 1) {
            if !at_command(tokens, j) {
                continue;
            }
            match w.as_str() {
                "until" | "while" | "for" | "select" => depth += 1,
                "done" if depth == 0 => break,
                "done" => depth -= 1,
                _ if pyfs::basename(w) == "sleep" => return true,
                _ => {}
            }
        }
    }
    false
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
