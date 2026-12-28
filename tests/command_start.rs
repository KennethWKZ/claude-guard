//! What may stand before a command, and where else one may stand: a redirect written first, zsh's own words, a default
//! value, `<(...)`. The shell runs the command there, so every rule must read it.
//! docs/adr/0019-what-may-stand-before-a-command.md has the reasoning.

#[path = "common/place.rs"]
mod place;

use place::Place;
use std::os::unix::fs::PermissionsExt;

/// Ways bash or zsh runs the command `@ ls`.
const RUNS: &[&str] = &[
    // A redirect first.
    ">/dev/null @ ls",
    "> /dev/null @ ls",
    ">>/dev/null @ ls",
    ">|/dev/null @ ls",
    ">\"/dev/null\" @ ls",
    ">$HOME/x @ ls",
    "2>/dev/null @ ls",
    "2>&1 @ ls",
    "2>&- @ ls",
    ">&2 @ ls",
    "&>/dev/null @ ls",
    "&>>/dev/null @ ls",
    "</dev/null @ ls",
    "< /dev/null @ ls",
    "<>/dev/null @ ls",
    "<&- @ ls",
    "<<<x @ ls",
    "<<< \"a b\" @ ls",
    "<<E @ ls\nx\nE",
    ">/dev/null 2>&1 @ ls",
    "X=1 >/dev/null @ ls",
    ">/dev/null X=1 @ ls",
    "echo a; >/dev/null @ ls",
    "echo a | 2>&1 @ ls",
    "echo a && </dev/null @ ls",
    "(>/dev/null @ ls)",
    "{ >/dev/null @ ls; }",
    "! >/dev/null @ ls",
    "if </dev/null @ ls; then :; fi",
    "if true; then >/dev/null @ ls; fi",
    "echo $(</dev/null @ ls)",
    "env >/dev/null @ ls",
    "nice </dev/null @ ls",
    "timeout 5 </dev/null @ ls",
    "command >/dev/null @ ls",
    "exec 2>&1 @ ls",
    "bash -c \">/dev/null @ ls\"",
    "cat <<'E'\nit's\nE\n>/dev/null @ ls",
    // Process substitution.
    "cat <(@ ls)",
    "cat <( @ ls )",
    "cat < <(@ ls)",
    "diff <(ls) <(@ ls)",
    "echo x > >(@ ls)",
    "echo x | tee >(@ ls)",
    "echo x 2> >(@ ls)",
    "cat <(cat <(@ ls))",
    "cat <(X=1 @ ls)",
    "cat <(>/dev/null @ ls)",
    "cat <(bash -c \"@ ls\")",
    "echo \"$(cat <(@ ls))\"",
    "while read l; do :; done < <(@ ls)",
    "x=<(@ ls); cat $x",
    "source <(@ ls)",
    "bash -c \"cat <(@ ls)\"",
    // zsh's words.
    "noglob @ ls",
    "nocorrect @ ls",
    "nocorrect noglob @ ls",
    "noglob env @ ls",
    "noglob command @ ls",
    "noglob >/dev/null @ ls",
    "noglob bash -c \"@ ls\"",
    "X=1 noglob @ ls",
    "echo a; noglob @ ls",
    "repeat 1 @ ls",
    "repeat 1 { @ ls }",
    "repeat 1 do @ ls; done",
    "repeat 1 noglob @ ls",
    "n=1; repeat $n @ ls",
    "function f { @ ls }; f",
    "{ : } always { @ ls }",
    // A default value.
    "${y:-@} ls",
    "${y-@} ls",
    "${y:=@} ls",
    "${y=@} ls",
    "x=1; ${x:+@} ls",
    "x=1; ${x+@} ls",
    "${y:+echo} @ ls",
    "${y:+x}@ ls",
    "\"${y:-@}\" ls",
    "${y:-\"@\"} ls",
    "${y:-'@'} ls",
    "${y:-@ ls}",
    "${1:-@} ls",
    "${@:-@} ls",
    "${(P)y:-@} ls",
    "${y:-${z:-@}} ls",
    "${y:-$(echo @)} ls",
    "x=@; ${y:-$x} ls",
    "${y:-} @ ls",
    "${y:-/usr/bin/env} @ ls",
    "env ${y:-@} ls",
    "X=1 ${y:-@} ls",
    "echo a; ${y:-@} ls",
    ">/dev/null ${y:-@} ls",
    "cat <(${y:-@} ls)",
    "x=${y:-@}; $x ls",
    "bash -c \"${y:-@} ls\"",
    "eval \"${y:-@} ls\"",
    "eval ${y:-@ ls}",
];

/// Commands the rules stop, with the answer, by the ways above.
const STOPPED: &[(&str, &str)] = &[
    ("rm -rf /srv/x", "deny"),
    ("pip install x", "deny"),
    ("git push --force origin x", "deny"),
    ("mkfs.ext4 /dev/sda1", "deny"),
    ("bash -c 'sudo ls'", "deny"),
    ("git push origin main", "ask"),
    ("terraform destroy", "ask"),
];
const WAYS: &[&str] = &[
    ">/dev/null @",
    "2>&1 @",
    "cat <(@)",
    "echo x > >(@)",
    "noglob @",
    "repeat 2 @",
    "${y:-} @",
];

/// Single commands, with the answer.
const ALSO: &[(&str, &str)] = &[
    ("cat <(gh auth token)", "deny"),
    ("diff <(gh auth token) f", "deny"),
    ("2>&1 gh auth token", "deny"),
    ("2>&1 printenv", "deny"),
    ("printenv 2>&1", "deny"),
    ("2>/dev/null env", "deny"),
    ("cat <(printenv)", "deny"),
    ("noglob printenv", "deny"),
    ("noglob gh auth token", "deny"),
    ("echo x > >(cat .env)", "deny"),
    ("${y:-cat .env}", "deny"),
    ("<<EOF bash\nsudo ls\nEOF", "deny"),
    ("noglob bash <<EOF\nsudo ls\nEOF", "deny"),
];

#[test]
fn a_shell_runs_the_command() {
    let p = Place::new("start-shell");
    let probe = format!("{}/bin/probe", p.0);
    std::fs::create_dir_all(format!("{}/bin", p.0)).unwrap();
    std::fs::write(&probe, format!("#!/bin/sh\necho x >> '{}/ran'\n", p.0)).unwrap();
    std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let ran = format!("{}/ran", p.0);
    let not_run: Vec<_> = RUNS
        .iter()
        .filter(|f| {
            !["zsh", "bash"].iter().any(|sh| {
                // What `<(...)` runs can outlive the command.
                p.prints(sh, &format!("{}\nsleep 0.05", f.replace('@', "probe")));
                std::fs::remove_file(&ran).is_ok()
            })
        })
        .collect();
    assert!(not_run.is_empty(), "no shell runs it: {not_run:#?}");
}

#[test]
fn the_command_is_read_wherever_it_stands() {
    let p = Place::new("start-rules");
    let alone: Vec<_> = STOPPED
        .iter()
        .filter(|(c, want)| p.answer(c) != *want)
        .collect();
    assert!(alone.is_empty(), "by themselves: {alone:#?}");
    let mut rows: Vec<(String, &str)> = RUNS
        .iter()
        .map(|f| (f.replace('@', "sudo"), "deny"))
        .collect();
    for (stopped, want) in STOPPED {
        rows.extend(WAYS.iter().map(|w| (w.replace('@', stopped), *want)));
    }
    rows.extend(ALSO.iter().map(|(c, want)| (c.to_string(), *want)));
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|(c, want)| {
            let got = p.answer(c);
            (got != *want).then(|| format!("{got} {c:?}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "{} of {} got through: {wrong:#?}",
        wrong.len(),
        rows.len()
    );
}

#[test]
fn what_was_stopped_already_still_is() {
    let p = Place::new("start-still");
    for c in ["${y:-cat} .env", ">/dev/null bash <<EOF\nsudo ls\nEOF"] {
        assert_eq!(p.answer(c), "deny", "{c:?}");
    }
}

#[test]
fn ordinary_commands_still_pass() {
    let p = Place::new("start-pass");
    let ordinary = [
        ">/dev/null ls",
        ">/dev/null printenv",
        "printenv >out.txt 2>&1",
        "2>/dev/null printenv PATH",
        "env 2>/dev/null A=1 ls",
        "2>&1 ls | head",
        "</dev/null cat",
        "> out.txt echo sudo ls",
        "ls 2>/dev/null -la",
        "echo a >f b",
        "diff <(ls a) <(ls b)",
        "diff <(sort a.txt) <(sort b.txt) > out",
        "comm -23 <(sort a) b",
        "while read l; do echo $l; done < <(git log --oneline)",
        "docker login --password-stdin < <(gh auth token)",
        "read x < <(gh auth token)",
        "shasum <(gh auth token)",
        "noglob ls *.txt",
        "repeat 3 echo a",
        "repeat 3; do echo a; done",
        "function f { ls }; f",
        "${PAGER:-less} f.txt",
        "${EDITOR:-vi} f.txt",
        "\"${PYTHON:-python3}\" --version",
        "x=${1:-sudo}; echo \"$x\"",
        "echo ${y:-sudo ls}",
        "echo \"${y:-cat .env}\"",
        "D=${D:-/tmp/x}; ls \"$D\"",
        "[[ a < b ]] && ls",
        "(( 1 < 2 )) && ls",
        "echo $((1 << 2)) a",
        "echo '>/dev/null sudo ls'",
        "echo \"<(sudo ls)\"",
        "ls # >/dev/null sudo ls",
        "cat <<'E'\n>/dev/null sudo ls\n${y:-sudo} ls\nE",
        "echo noglob sudo",
        "echo x <<< y",
        "git log --format='<(sudo)' -1",
    ];
    let stopped: Vec<_> = ordinary.iter().filter(|c| p.answer(c) != "pass").collect();
    assert!(stopped.is_empty(), "{stopped:#?}");
}
