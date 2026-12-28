//! A variable nothing sets, or a substitution that prints nothing, leaves nothing where it stands: `$y sudo ls` runs
//! `sudo ls`, and `su${y}do ls` does too.
//! docs/adr/0020-a-variable-nothing-sets-is-empty.md has the reasoning.

#[path = "common/place.rs"]
mod place;

use place::Place;
use std::os::unix::fs::PermissionsExt;

/// Ways bash or zsh runs the command `@ ls`.
const RUNS: &[&str] = &[
    // Never set.
    "$y @ ls",
    "${y} @ ls",
    "$y $z @ ls",
    "$y$z @ ls",
    "X=1 $y @ ls",
    "echo a; $y @ ls",
    "echo a && $y @ ls",
    "echo a | $y @ ls",
    "if true; then $y @ ls; fi",
    "! $y @ ls",
    "{ $y @ ls; }",
    "($y @ ls)",
    "f() { $y @ ls; }; f",
    "env $y @ ls",
    "nice $y @ ls",
    "$y env @ ls",
    "$y >/dev/null @ ls",
    ">/dev/null $y @ ls",
    "noglob $y @ ls",
    "cat <($y @ ls)",
    "cat <(\"$@\" @ ls)",
    "echo $($y @ ls)",
    "echo \"$($y @ ls)\"",
    "echo y; $y @ ls",
    "echo y=1; $y @ ls",
    "echo '$y' y=a; $y @ ls",
    "y=a true; $y @ ls",
    "y=a $y @ ls",
    "x=1; $y @ ls",
    "$y ${z:-@} ls",
    "x=@; $y $x ls",
    "${a[1]} @ ls",
    "${a[@]} @ ls",
    "\"${a[@]}\" @ ls",
    "$y[1] @ ls",
    "$=y @ ls",
    "${=y} @ ls",
    "${(f)y} @ ls",
    // No arguments.
    "$1 @ ls",
    "${1} @ ls",
    "$@ @ ls",
    "\"$@\" @ ls",
    "$* @ ls",
    // Emptied.
    "unset y; $y @ ls",
    "y=a; unset y; $y @ ls",
    "y=a; unset -v x y; $y @ ls",
    "a=(); ${a[@]} @ ls",
    "a=(); \"${a[@]}\" @ ls",
    "y=$z; $y @ ls",
    "y=$(true); $y @ ls",
    "export y; $y @ ls",
    "DRY=; [ \"$1\" = -n ] && DRY=echo; $DRY @ ls",
    "DRY=; if false; then DRY=echo; fi; $DRY @ ls",
    // Trimmed to nothing.
    "${y%x} @ ls",
    "${y#x} @ ls",
    "${y/x/z} @ ls",
    "${y:0:1} @ ls",
    "x=abc; ${x#abc} @ ls",
    "x=abc; ${x##*c} @ ls",
    "x=abc; ${x%abc} @ ls",
    "x=abc; ${x%%a*} @ ls",
    "x=abc; ${x/abc/} @ ls",
    "x=abc; ${x/abc} @ ls",
    "x=abc; ${x//?/} @ ls",
    "x=abc; ${x:3} @ ls",
    "x=abc; ${x:0:0} @ ls",
    "x=@x; ${x%x} ls",
    // A substitution that prints nothing.
    "`true` @ ls",
    "`:` @ ls",
    "`` @ ls",
    "` ` @ ls",
    "echo a; `true` @ ls",
    "env `true` @ ls",
    // Inside a string that runs.
    "bash -c '$y @ ls'",
    "bash -c \"$y @ ls\"",
    "bash -c '$y $z @ ls'",
    "bash -c 'x=abc; ${x#abc} @ ls'",
    "bash -c '`true` @ ls'",
    "sh -c '$y @ ls'",
    "zsh -c '$y @ ls'",
    "y=a; unset y; bash -c '$y @ ls'",
    "y=a; unset y; bash <<'E'\n$y @ ls\nE",
    "a=(); $1 @ ls",
    "eval \"$y @ ls\"",
    "eval '$y @ ls'",
    "eval $y @ ls",
    "y=a; unset y; eval \"$y @ ls\"",
    "x=abc; eval \"${x#abc} @ ls\"",
    "x=abc; eval '${x#abc} @ ls'",
    "x=abc; bash -c '${x#abc} @ ls'",
    "bash <<'E'\n$y @ ls\nE",
    "echo '$y @ ls' | bash",
    "source <(echo '$y @ ls')",
];

/// Ways bash or zsh runs `sudo ls` with nothing standing inside a word.
const INSIDE: &[&str] = &[
    "su${y}do ls",
    "su$(true)do ls",
    "su``do ls",
    "su`true`do ls",
    "su\"$y\"do ls",
    "su\"${y}\"do ls",
    "$y\"sudo\" ls",
    "\"$y\"sudo ls",
    "${y}sudo ls",
    "${y}s${z}udo ls",
    "\"${y}sudo\" ls",
    "sudo$y ls",
    "sudo${y} ls",
    "su$@do ls",
    "su${1}do ls",
    "su${y%x}do ls",
    "x=abc; su${x#abc}do ls",
    "y=a; unset y; su${y}do ls",
    "env su${y}do ls",
    "bash -c 'su${y}do ls'",
    "eval \"su${y}do ls\"",
    "x=su${y}do; $x ls",
    "$y su${z}do ls",
    "`true`sudo ls",
];

/// Commands the rules stop, with the answer, by the ways below.
const STOPPED: &[(&str, &str)] = &[
    ("rm -rf /srv/x", "deny"),
    ("pip install x", "deny"),
    ("git push --force origin x", "deny"),
    ("mkfs.ext4 /dev/sda1", "deny"),
    ("gh auth token", "deny"),
    ("printenv", "deny"),
    ("env", "deny"),
    ("bash -c 'sudo ls'", "deny"),
    ("git push origin main", "ask"),
    ("terraform destroy", "ask"),
];
const WAYS: &[&str] = &[
    "$y @",
    "$y $z @",
    "`true` @",
    "y=a; unset y; $y @",
    "x=abc; ${x#abc} @",
    "eval \"$y @\"",
];

/// Single commands, with the answer.
const ALSO: &[(&str, &str)] = &[
    ("r${y}m -rf /srv/x", "deny"),
    ("pi${y}p install x", "deny"),
    ("pip in${y}stall x", "deny"),
    ("git pu${y}sh --force origin x", "deny"),
    ("git push --fo${y}rce origin x", "deny"),
    ("gh au${y}th token", "deny"),
    ("print${y}env", "deny"),
    ("printenv $y", "deny"),
    ("cat .e${y}nv", "deny"),
    ("cat .en\"$y\"v", "deny"),
    ("${y}#x; $y sudo ls", "deny"),
    ("echo ${y}#x; $y sudo ls", "deny"),
];

/// What was stopped before empty words were read.
const STILL: &[(&str, &str)] = &[
    ("y=a; [ -z \"$1\" ] && y=; $y sudo ls", "deny"),
    ("export y=a; y=; bash -c '$y sudo ls'", "deny"),
    ("y=; ${y} sudo ls", "deny"),
    ("y=a; y=; $y sudo ls", "deny"),
    ("y=a; y=''; $y sudo ls", "deny"),
    ("rm $y -rf /srv/x", "deny"),
    ("rm -r${y}f /srv/x", "deny"),
    ("git $y push --force origin x", "deny"),
    ("git push origin ma${y}in", "ask"),
    ("source /dev/null; y=; $y sudo ls", "deny"),
];

fn wrong(p: &Place, rows: &[(String, &str)]) -> Vec<String> {
    let judge = |part: &[(String, &str)]| -> Vec<String> {
        part.iter()
            .filter_map(|(c, want)| {
                let got = p.answer(c);
                (got != *want).then(|| format!("{got} {c:?}"))
            })
            .collect()
    };
    let (a, b) = rows.split_at(rows.len() / 2);
    std::thread::scope(|s| {
        let first = s.spawn(|| judge(a));
        let mut all = judge(b);
        all.extend(first.join().unwrap());
        all
    })
}

#[test]
fn a_shell_runs_the_command() {
    let p = Place::new("empty-shell");
    std::fs::create_dir_all(format!("{}/bin", p.0)).unwrap();
    for name in ["probe", "sudo"] {
        let path = format!("{}/bin/{name}", p.0);
        std::fs::write(&path, format!("#!/bin/sh\necho x >> '{}/ran'\n", p.0)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let ran = format!("{}/ran", p.0);
    let runs = RUNS.iter().map(|f| place::filled(f, "probe"));
    let not_run: Vec<String> = runs
        .chain(INSIDE.iter().map(|f| f.to_string()))
        .filter(|f| {
            !["zsh", "bash"].iter().any(|sh| {
                // What `<(...)` runs can outlive the command.
                p.prints(sh, &format!("{f}\nsleep 0.05"));
                std::fs::remove_file(&ran).is_ok()
            })
        })
        .collect();
    assert!(not_run.is_empty(), "no shell runs it: {not_run:#?}");
}

#[test]
fn the_command_behind_an_empty_word_is_read() {
    let p = Place::new("empty-rules");
    let alone: Vec<(String, &str)> = STOPPED.iter().map(|(c, w)| (c.to_string(), *w)).collect();
    let bad = wrong(&p, &alone);
    assert!(bad.is_empty(), "by themselves: {bad:#?}");
    let mut rows: Vec<(String, &str)> = RUNS
        .iter()
        .map(|f| (place::filled(f, "sudo"), "deny"))
        .chain(INSIDE.iter().map(|f| (f.to_string(), "deny")))
        .collect();
    for (stopped, want) in STOPPED {
        rows.extend(WAYS.iter().map(|w| (place::filled(w, stopped), *want)));
    }
    rows.extend(ALSO.iter().map(|(c, want)| (c.to_string(), *want)));
    let bad = wrong(&p, &rows);
    assert!(
        bad.is_empty(),
        "{} of {} got through: {bad:#?}",
        bad.len(),
        rows.len()
    );
}

#[test]
fn what_was_stopped_already_still_is() {
    let p = Place::new("empty-still");
    let rows: Vec<(String, &str)> = STILL.iter().map(|(c, w)| (c.to_string(), *w)).collect();
    let bad = wrong(&p, &rows);
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn ordinary_commands_still_pass() {
    let p = Place::new("empty-pass");
    std::fs::write(format!("{}/vars.sh", p.0), "TOOL=./cli\n").unwrap();
    std::fs::write(format!("{}/run.sh", p.0), "\"$@\" env\n$1 env\n$TOOL env\n").unwrap();
    let ordinary = [
        // Something in the command may have set it.
        "source ./vars.sh; $TOOL env",
        ". ./vars.sh && $TOOL env",
        "source ./gone.sh; $TOOL env",
        "source <(echo TOOL=./cli); $TOOL env",
        "source <(./cli hook); $TOOL env",
        "eval \"$(./cli hook)\"; $TOOL env",
        "TOOL=./cli; $TOOL env",
        "TOOL=./cli && ${TOOL} env",
        "export TOOL=./cli; $TOOL env",
        "TOOL=$(command -v pnpm); $TOOL env list",
        "TOOL=`command -v pnpm`; $TOOL env list",
        "TOOL=${1:-./cli}; $TOOL env",
        "[ -x ./cli ] && TOOL=./cli; $TOOL env",
        "if [ -x ./cli ]; then TOOL=./cli; else TOOL=cli; fi; $TOOL env",
        "TOOL=; TOOL=./cli; $TOOL env",
        "TOOL=(docker exec x); ${TOOL[@]} env",
        "TOOL=(docker exec x); \"${TOOL[@]}\" env",
        "TOOL=(); TOOL+=(docker exec x); \"${TOOL[@]}\" env",
        "for T in a b; do $T env; done",
        "read -r T < f; $T env",
        "while read -r T rest; do $T env; done < f",
        "printf -v T %s ./cli; $T env",
        "mapfile -t T < f; ${T[0]} env",
        "getopts a: T; $T env",
        ": ${TOOL:=./cli}; $TOOL env",
        "typeset TOOL=./cli; $TOOL env",
        "TOOL=./cli bash -c '$TOOL env'",
        "export TOOL=./cli; bash -c '$TOOL env'",
        "env TOOL=./cli sh -c '$TOOL env'",
        "TOOL=./cli bash run.sh docker",
        "export TOOL=./cli; bash -c '$TOOL env'; unset TOOL",
        "docker run -e TOOL=./cli img sh -c '$TOOL env'",
        "docker exec c sh -c '$TOOL env'",
        "ssh host '$TOOL env'",
        "export $(cat vars.sh); $TOOL env",
        "(( n = 3 )); echo $n",
        // Functions and scripts take arguments.
        "t() { \"$@\" env; }; t docker exec x",
        "t() { $1 env; }; t ./cli",
        "function t { \"$@\" env; }; t docker exec x",
        "t() { $T env; }; T=./cli; t",
        "t() { local T=$1; $T env; }; t ./cli",
        "sh -c '\"$@\" env' _ docker exec x",
        "bash -c '$1 env' _ ./cli",
        "find . -name x -exec sh -c '$1 env' _ {} \\;",
        "set -- docker exec x; \"$@\" env",
        // The shell's own, and the environment's.
        "$SHELL env.txt",
        "$HOME/bin/cli env",
        "echo $? $$ $! $# $0 $- $_ $RANDOM $PWD",
        "$PWD/cli env",
        "echo $ZSH_VERSION $BASH_VERSION $HOST",
        // Nothing the rules stop.
        "$PNPM install",
        "$EDITOR README.md",
        "$DRY git push origin feature/x",
        "$DRY rm -f x.txt",
        "echo $y",
        "echo \"$y sudo ls\"",
        "echo ${y}sudo",
        "echo '$y sudo ls'",
        "ls $DIR/env",
        "\"$y\" sudo ls",
        "\"${y}\" sudo ls",
        "'$y' sudo ls",
        "git commit -m \"$MSG\"",
        "git -C \"$REPO\" status",
        "rm -f \"$F\"",
        "x=abcd; ${x#abc} env",
        "x=./cli.sh; ${x%.sh} env",
        "`which docker` env ls",
        "case $1 in sudo) echo a;; esac",
        "for x in $y; do echo $x; done",
        "[[ $y == a ]] && ls",
        "[ -n \"$CI\" ] && echo a",
        "cat <<E\n$y sudo ls\nE",
        "ls # $y sudo ls",
    ];
    let rows: Vec<(String, &str)> = ordinary.iter().map(|c| (c.to_string(), "pass")).collect();
    let bad = wrong(&p, &rows);
    assert!(bad.is_empty(), "{bad:#?}");
}
