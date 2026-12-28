//! A plain lookup among a file command's arguments (`cp $K/$(basename d/x.go) d/x.go`) doesn't end the command.
//! docs/adr/0025-a-lookup-is-an-argument.md has the reasoning.

#[path = "common/place.rs"]
mod place;

use place::Place;

const EDIT: &str = "sed -i '' s/a/b/ d/x.sh; ";

/// Nothing here runs `d/x.sh`.
const ONLY_NAMED: &[&str] = &[
    "cp $K/$(basename d/x.sh) d/x.sh",
    "cp k/$(basename d/x.sh) d/x.sh && go test ./d",
    "cp k/$(basename d/x.sh).bak ./d/x.sh",
    "cp k$(dirname ./d/x.sh)/$(basename ./d/x.sh) ./d/x.sh",
    "f=d/x.sh; cp k/$(basename $f) $f",
    "for f in d/x.sh; do cp k/$(basename $f) $f; done",
    "back() { cp k/$(basename $1) $1; }; back d/x.sh",
    "chmod $(stat -f %Lp k/x.sh) d/x.sh",
    "chmod --reference=k d/x.sh 2>/dev/null || chmod $(stat -f %Lp k/x.sh) d/x.sh",
    "mv k/$(date +%F).sh d/x.sh",
    "diff k/$(basename d/x.sh) d/x.sh",
    "if cmp -s k/$(basename d/x.sh) d/x.sh; then echo same; fi",
    "cat $(basename k) d/x.sh | wc -l",
    "wc -l k/$(basename d/x.sh) d/x.sh",
    "ls -l $(dirname k/a) d/x.sh",
];

/// Each runs `d/x.sh`, or may.
const RUN: &[&str] = &[
    "cp k/$(basename d/x.sh) d/x.sh; d/x.sh",
    "cp k/$(basename d/x.sh) d/x.sh\nd/x.sh",
    "cp k/$(basename d/x.sh) d/x.sh && ./d/x.sh",
    "cp k/$(basename d/x.sh) d/x.sh && bash d/x.sh",
    "cp k/$(basename d/x.sh) d/x.sh & d/x.sh",
    "cp k/$(basename d/x.sh) y | d/x.sh",
    "cat $(basename d) d/x.sh | bash",
    "cp $(basename k; d/x.sh) y",
    "cp $(basename k\nd/x.sh) y",
    "cp $(basename k && d/x.sh) y",
    "cp $(basename k | d/x.sh) y",
    "cp $(basename k # )\nd/x.sh) y",
    "cp $(d/x.sh) y",
    "cp $(basename $(d/x.sh)) y",
    "cp $(case a in a) d/x.sh;; esac) y",
    "cp $(cat <<E\n)\nE\nd/x.sh) y",
    "cp $(echo k) d/x.sh",
    "$(echo bash) d/x.sh",
    "$(basename /bin/bash) d/x.sh",
    "timeout $(basename 5) d/x.sh",
    "nice $(basename bash) d/x.sh",
    "env $(basename bash) d/x.sh",
    "xargs $(basename bash) d/x.sh",
    "bash $(basename -x) d/x.sh",
    "a=$(basename k) d/x.sh",
    "K=k cp $(basename k) y; d/x.sh",
    "nice 'A=; cp ' $(basename bash) d/x.sh",
    "cp() { shift; \"$@\"; }; cp k/$(basename a) d/x.sh",
    "function cp { shift; \"$@\"; }; cp k/$(basename a) d/x.sh",
    "basename() { d/x.sh; }; cp $(basename a) d/x.sh",
    "source ./lib.sh; cp k/$(basename a) d/x.sh",
    "! $(basename true) d/x.sh",
];

fn wrong(p: &Place, commands: &[&str], want: &str) -> Vec<String> {
    commands
        .iter()
        .map(|c| format!("{EDIT}{c}"))
        .filter_map(|c| {
            let got = p.answer(&c);
            (got != want).then(|| format!("{got} {c:?}"))
        })
        .collect()
}

#[test]
fn an_edited_file_named_after_a_lookup_is_not_run() {
    let p = Place::new("lookups-named");
    let bad = wrong(&p, ONLY_NAMED, "pass");
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn an_edited_file_that_runs_is_still_blocked() {
    let p = Place::new("lookups-run");
    let bad = wrong(&p, RUN, "deny");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// A file printed and then edited is as unread as any other.
#[test]
fn a_printed_script_edited_before_it_runs_is_blocked() {
    let p = Place::new("lookups-printed");
    for c in [
        "d/x.sh",
        "bash d/x.sh",
        "cat d/x.sh | bash",
        "bash < d/x.sh",
    ] {
        let c = format!("echo ls > d/x.sh; {EDIT}{c}");
        assert_eq!(p.answer(&c), "deny", "{c}");
    }
}

#[test]
fn the_shells_agree() {
    let p = Place::new("lookups-shells");
    for d in ["d", "k"] {
        std::fs::create_dir_all(format!("{}/{d}", p.0)).unwrap();
    }
    let script = format!("{}/d/x.sh", p.0);
    let mark = format!("{}/mark", p.0);
    let mut bad: Vec<String> = Vec::new();
    for c in ONLY_NAMED {
        for sh in ["bash", "zsh"] {
            for f in [&script, &format!("{}/k/x.sh", p.0)] {
                std::fs::write(f, format!("#!/bin/sh\ntouch {mark}\n")).unwrap();
                let run = std::os::unix::fs::PermissionsExt::from_mode(0o755);
                std::fs::set_permissions(f, run).unwrap();
            }
            p.prints(sh, c);
            if std::fs::remove_file(&mark).is_ok() {
                bad.push(format!("{sh} {c:?}"));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
