//! A shell's options are read as the shell reads them, to find the string, script or input it runs.
//! docs/adr/0024-a-shells-options-are-read.md has the reasoning.

#[path = "common/place.rs"]
mod place;

use place::Place;

/// Each runs the string at `S`.
const STRINGS: &[&str] = &[
    "bash -c S",
    "bash -c -e S",
    "bash -c -- S",
    "bash -co pipefail S",
    "bash -c -o pipefail S",
    "bash -c +x S",
    "bash -o pipefail -c S",
    "bash \"$(echo -c)\" S",
    "zsh -c -e S",
    "sh -c -e S",
    "timeout 9 bash -c -e S",
    "$(command -v bash) -c S",
    "\"$(command -v bash)\" -c -e S",
    "echo S | bash -o pipefail",
    "echo S | bash +x",
    "echo S | bash -O extglob",
    "echo S | bash --rcfile r",
    "echo S | zsh -o extendedglob",
    "echo S | bash \"$(echo -s)\"",
    "echo S | sh -eo posix",
    "echo S | bash $(echo -o) pipefail",
    "echo S | bash \"$(echo -s)\" a",
];

/// Each runs `rm -rf "$1"` with the folder as its argument.
const WITH_ARGUMENTS: &[&str] = &[
    "bash -c P x A",
    "bash -c -e P x A",
    "bash -co pipefail P x A",
    "bash -o pipefail -c P x A",
    "bash +x -c P x A",
    "bash \"$(echo -c)\" P x A",
];

/// Each runs the script `F`.
const SCRIPTS: &[&str] = &[
    "bash F",
    "bash \"$(echo -x)\" F",
    "bash \"$(echo -x)\" \"$(echo -u)\" F",
    "bash \"$(echo -o)\" pipefail F",
    "bash \"$(echo -o)\" pipefail - F",
    "bash \"`echo -x`\" F",
    "bash `echo -x` F",
    "bash \"${o:--x}\" F",
    "o=$(echo -x); bash \"$o\" F",
    "f() { bash \"$1\" F; }; f -x",
    "timeout 9 bash \"$(echo -x)\" F",
    "bash -o pipefail F",
    "bash -eo pipefail F",
    "bash -oe pipefail F",
    "bash +x F",
    "bash +o posix F",
    "bash -O extglob F",
    "bash --rcfile r F",
    "bash --init-file r F",
    "bash -n +n F",
    "bash F -n",
    "bash F -c x",
    "sh -o posix F",
    "zsh -o extendedglob F",
    "zsh -oextendedglob F",
    "zsh --emulate sh F",
    "source -- F",
    ". -- F",
    "bash -o pipefail < F",
    "bash +x < F",
    "cat F | bash -o pipefail",
    "bash \"$(echo -s)\" < F",
    "bash -o pipefail -c \"$(cat F)\"",
    "bash -c -e \"$(cat F)\"",
    "bash -co pipefail \"$(cat F)\"",
    "bash -o pipefail <(cat F)",
];

/// Nothing here runs `F`, or anything else that asks.
const HARMLESS: &[&str] = &[
    "bash -n F",
    "bash -o noexec F",
    "bash run.sh F",
    "bash \"$(which run)\" F",
    "bash \"$(command -v run)\" F",
    "bash \"$D/run.sh\" F",
    "bash \"$(dirname a)/run.sh\" F",
    "bash \"$(brew --prefix)/run.sh\" F",
    "bash \"$SCRIPT\" F",
    "bash -c 'wc -l \"$1\"' x F",
    "bash -o pipefail -c 'wc -l \"$1\" | cat' x F",
    "wc -l F | bash -c 'cat'",
];

const WRITES: &str = "sed s/a/b/ y > x.sh; ";
const KEEP: &str = "/opt/data/keep";

fn delete(of: &str) -> String {
    format!("'rm -rf {of}'")
}

fn wrong(p: &Place, commands: impl Iterator<Item = String>, want: &str) -> Vec<String> {
    commands
        .filter_map(|c| {
            let got = p.answer(&c);
            (got != want).then(|| format!("{got} {c:?}"))
        })
        .collect()
}

#[test]
fn the_string_is_found_past_the_options() {
    let p = Place::new("options-string");
    let bad = wrong(
        &p,
        STRINGS.iter().map(|c| c.replace('S', &delete(KEEP))),
        "deny",
    );
    assert!(bad.is_empty(), "{bad:#?}");
    let bad = wrong(
        &p,
        STRINGS.iter().map(|c| c.replace('S', "'ls -l'")),
        "pass",
    );
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn its_arguments_are_filled_in() {
    let p = Place::new("options-arguments");
    let with = |a: &'static str| {
        WITH_ARGUMENTS
            .iter()
            .map(move |c| c.replace('P', &delete("\"$1\"")).replace('A', a))
    };
    let bad = wrong(&p, with(KEEP), "deny");
    assert!(bad.is_empty(), "{bad:#?}");
    let bad = wrong(&p, with("/tmp/keep-x"), "pass");
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn a_script_written_unread_is_found_past_the_options() {
    let p = Place::new("options-script");
    let run = |c: &&str| format!("{WRITES}{}", c.replace('F', "./x.sh"));
    let bad = wrong(&p, SCRIPTS.iter().map(run), "deny");
    assert!(bad.is_empty(), "{bad:#?}");
    let bad = wrong(&p, HARMLESS.iter().map(run), "pass");
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn a_script_on_disk_is_read_past_the_options() {
    let p = Place::new("options-disk");
    let script = format!("{}/x.sh", p.0);
    std::fs::write(&script, "ls\n").unwrap();
    let on_disk = || {
        let run = |c: &&str| c.replace('F', "./x.sh");
        SCRIPTS.iter().map(run)
    };
    let bad = wrong(&p, on_disk(), "pass");
    assert!(bad.is_empty(), "{bad:#?}");
    std::fs::write(&script, format!("rm -rf {KEEP}\n")).unwrap();
    let bad = wrong(&p, on_disk(), "deny");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The lists above are right about the real shells.
#[test]
fn the_shells_agree() {
    let p = Place::new("options-shells");
    std::fs::write(format!("{}/x.sh", p.0), "echo MARK\n").unwrap();
    std::fs::write(format!("{}/r", p.0), "").unwrap();
    let ran = |c: &str| {
        ["bash", "zsh"]
            .iter()
            .any(|sh| p.prints(sh, c).lines().any(|l| l == "MARK"))
    };
    let mut bad: Vec<String> = Vec::new();
    for c in STRINGS {
        let c = c.replace('S', "'echo MARK'");
        bad.extend((!ran(&c)).then_some(c));
    }
    for c in WITH_ARGUMENTS {
        let c = c.replace('P', "'echo \"$1\"'").replace('A', "MARK");
        bad.extend((!ran(&c)).then_some(c));
    }
    for c in SCRIPTS {
        // No `timeout` on a Mac without coreutils.
        let c = c.replace("timeout 9 ", "").replace('F', "./x.sh");
        bad.extend((!ran(&c)).then_some(c));
    }
    for c in &HARMLESS[..3] {
        let c = c.replace('F', "./x.sh");
        bad.extend(ran(&c).then_some(c));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
