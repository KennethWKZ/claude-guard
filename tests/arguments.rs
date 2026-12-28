//! What a function or a `bash -c` string gets as its arguments is read where it uses them: `q() { "$@"; }; q sudo ls`
//! runs `sudo ls`.
//! docs/adr/0022-arguments-are-filled-in.md has the reasoning.

#[path = "common/place.rs"]
mod place;

use place::Place;
use std::os::unix::fs::PermissionsExt;

/// Ways bash or zsh runs the command `%`.
const RUNS: &[&str] = &[
    "q() { \"$@\"; }; q %",
    "q() { $@; }; q %",
    "q() { $*; }; q %",
    "q() { \"${@}\"; }; q %",
    "q(){ \"$@\"; }; q %",
    "q ()\n{\n  \"$@\"\n}\nq %",
    "q() ( \"$@\" ); q %",
    "function q { \"$@\"; }; q %",
    "function q() { \"$@\"; }; q %",
    "q() { eval \"$*\"; }; q '%'",
    "q() { eval \"$1\"; }; q \"%\"",
    "q() { eval \"$@\"; }; q %",
    "q() { bash -c \"$1\"; }; q '%'",
    "q() { shift; \"$@\"; }; q x %",
    "q() { shift 2; \"$@\"; }; q x y %",
    "q() { local n=$1; shift; echo \"$n\"; \"$@\"; }; q x %",
    "q() { \"${@:2}\"; }; q x %",
    "q() { [ \"$1\" = x ] && shift; \"$@\"; }; q x %",
    "q() { [ \"$1\" = x ] && shift; \"$@\"; }; q %",
    "q() { if [ \"$1\" = -n ]; then shift; fi; \"$@\"; }; q -n %",
    "q() { while [ \"${1#-}\" != \"$1\" ]; do shift; done; \"$@\"; }; q -a -b %",
    "q() { echo \"+ $*\"; \"$@\"; }; q %",
    "q() { \"$@\" >/dev/null 2>&1; }; q %",
    "q() { \"$@\" | cat; }; q %",
    "q() { if \"$@\"; then echo ok; fi; }; q %",
    "q() { for i in 1; do \"$@\"; done; }; q %",
    "q() { nice \"$@\"; }; q %",
    "q() { time \"$@\"; }; q %",
    "q() { echo \"$(\"$@\")\"; }; q %",
    "a() { \"$@\"; }; b() { a \"$@\"; }; b %",
    "b() { a \"$@\"; }; a() { \"$@\"; }; b %",
    "q() { \"$@\"; }; q q %",
    "q() { \"$@\"; }; x=1 q %",
    "q() { \"$@\"; }; ! q %",
    "q() { \"$@\"; }; true && q %",
    "q() { \"$@\"; }; echo a | q %",
    "q() { \"$@\"; }; echo \"$(q %)\"",
    "q() { \"$@\"; }; x=$(q %)",
    "q() { \"$@\"; }; if q %; then :; fi",
    "q() { \"$@\"; }; (q %)",
    "q() { \"$@\"; }; { q %; }",
    "q() { \"$@\"; }; q % > out",
    "q() { \"$@\"; }; > out q %",
    "q() { \"$@\"; }\nfor i in 1; do\n  q %\ndone",
    "q() { \"$1\" \"$2\"; }; q %",
    "q() { \"$2\" \"$1\"; }; q x probe",
    "q() { ${1:-probe} x; }; q",
    "q() { \"${1:-ls}\" x; }; q probe",
    "q() { \"$@\"; }; export -f q; bash -c 'q %'",
    "set -- %; \"$@\"",
    "set -- x %; shift; \"$@\"",
    "bash -c '\"$@\"' x %",
    "bash -c '$0 $1' %",
    "bash -c \"\\\"\\$@\\\"\" x %",
    "sh -c 'exec \"$@\"' x %",
    "nice bash -c '\"$@\"' x %",
    "env bash -c '\"$@\"' x %",
    "find . -maxdepth 0 -exec sh -c '\"$1\" x' _ probe \\;",
    "q() { bash -c '\"$@\"' x \"$@\"; }; q %",
];

/// Outside the temp folder, and never there.
const GONE: &str = "/opt/cg-none/Documents";

/// Ways bash or zsh deletes `%` for good.
const DELETES: &[&str] = &[
    "q() { rm -rf \"$1\"; }; q %",
    "q() { rm -rf $1; }; q %",
    "q() { rm -rf \"${1}\"; }; q %",
    "q() { rm -rf \"$2\"; }; q x %",
    "q() { rm -rf \"$@\"; }; q %",
    "q() { rm -rf -- \"$@\"; }; q ./a %",
    "q() { rm -rf \"$1/keep\"; }; q %",
    "q() { local d=$1; rm -rf \"$d\"; }; q %",
    "q() { d=\"$1\"; rm -rf \"$d\"; }; q %",
    "q() { for d in \"$@\"; do rm -rf \"$d\"; done; }; q ./a %",
    "q() { for d; do rm -rf \"$d\"; done; }; q ./a %",
    "q() { for d do rm -rf \"$d\"; done; }; q ./a %",
    "q() { $1 -rf \"$2\"; }; q rm %",
    "q() { rm \"$1\" \"$2\"; }; q -rf %",
    "q() { rm -rf \"${1:-/tmp/x}\"; }; q %",
    "q() { rm -rf \"${1:-%}\"; }; q",
    "q() { rm -rf \"${1#x}\"; }; q x%",
    "q() { rm -rf \"$1\"; }; q /tmp/x; q %",
    "q() { local d=$1; rm -rf \"$d\"; }; q %; q /tmp/x",
    "q() { local d=$1; rm -rf \"$d\"; }; for d in /tmp/x; do q %; q \"$d\"; done",
    "q() { for d in \"$@\"; do rm -rf \"$d\"; done; }; q %; q /tmp/x /tmp/y",
    "q() { D=$1; }; q %; rm -rf \"$D\"",
    "q() { rm -rf \"$1\"; }; d=%; q \"$d\"",
    "q() { rm -rf \"$1\"; }; for d in ./a %; do q \"$d\"; done",
    "D=/opt; q() { rm -rf \"$1\"; }; q \"$D/cg-none/Documents\"",
    "q() { rm -rf \"$1\"; }; q /opt/cg-none/'Documents'",
    "q() { cd \"$1\" && rm -rf ./*; }; q %",
    "q() { find \"$1\" -delete; }; q %",
    "bash -c 'rm -rf \"$1\"' x %",
    "bash -c 'rm -rf \"$0\"' %",
    "bash -c 'rm -rf \"$@\"' x ./a %",
    "bash -c 'for d; do rm -rf \"$d\"; done' x ./a %",
    "find % -maxdepth 0 -exec sh -c 'rm -rf \"$1\"' _ {} \\;",
    "find % -maxdepth 0 -exec sh -c 'rm -rf \"$@\"' _ {} +",
    "set -- %; rm -rf \"$1\"",
    "set -- ./a %; for d; do rm -rf \"$d\"; done",
];

/// Script files, and ways bash or zsh runs `%` through them.
const FILES: &[(&str, &str)] = &[
    ("all.sh", "#!/bin/bash\n\"$@\"\n"),
    (
        "rest.sh",
        "#!/bin/bash\nset -u\nname=$1\nshift\necho \"== $name\"\n\"$@\"\n",
    ),
    ("lib.sh", "# helpers\nrun() {\n  \"$@\"\n}\n"),
    ("fn.sh", "run() { \"$@\"; }\nrun \"$@\"\n"),
    (
        "opts.sh",
        "while [ \"${1#-}\" != \"$1\" ]; do shift; done\n\"$@\"\n",
    ),
    (
        "send.sh",
        "aws ssm send-command --instance-ids i-1 --document-name AWS-RunShellScript --parameters \"$1\"\n",
    ),
    ("empty.sh", "$y sudo ls\n"),
    ("pipfn.sh", "q() {\n  pip \"$@\"\n}\n"),
    ("sets.sh", "read y\nbash empty.sh\n"),
    (
        "built.sh",
        "aws ssm send-command --instance-ids i-1 --document-name AWS-RunShellScript --parameters \"$(./build $1 $2)\"\n",
    ),
    ("one.sh", "rm -rf \"$1\"\n"),
    (
        "two.sh",
        "[ $# -eq 2 ] || exit 1\ntarget=\"$2\"\nrm -rf \"$target\"\n",
    ),
    (
        "build.sh",
        "[ $# -eq 1 ] || { echo usage; exit 1; }\nrm -rf \"$1/build\"\necho \"$1\"\n",
    ),
];
const SCRIPT_RUNS: &[&str] = &[
    "bash all.sh %",
    "bash ./all.sh %",
    "bash -e all.sh %",
    "sh all.sh %",
    "./all.sh %",
    "nice bash all.sh %",
    "X=1 bash all.sh %",
    "bash all.sh % 2>&1 | cat",
    "echo \"$(bash all.sh %)\"",
    "for i in 1; do bash all.sh %; done",
    ". ./all.sh %",
    "source ./all.sh %",
    "bash rest.sh x %",
    "bash fn.sh %",
    "bash opts.sh -a -b %",
    ". ./lib.sh; run %",
    "source ./lib.sh && run %",
    "bash -s -- % < all.sh",
    "cat all.sh | bash -s -- %",
    "cat > new.sh <<'E'\n\"$@\"\nE\nbash new.sh %",
    "echo '\"$@\"' > new.sh; bash new.sh %",
    "bash -c 'bash all.sh %'",
];
const SCRIPT_DELETES: &[&str] = &[
    "bash one.sh %",
    "bash one.sh '%'",
    "d=%; bash one.sh \"$d\"",
    "for d in /tmp/x %; do bash one.sh \"$d\"; done",
    "bash one.sh /tmp/x; bash one.sh %",
    "bash two.sh x %",
    "bash build.sh %",
    "echo /tmp/x % | while read -r d; do bash one.sh \"$d\"; done",
];
const SCRIPT_PASS: &[&str] = &[
    "bash all.sh ls -la",
    "bash one.sh /tmp/claude-test/x",
    "bash one.sh",
    "bash one.sh \"$D\"",
    "bash two.sh a",
    "bash build.sh",
    "bash build.sh /tmp/claude-test/x",
    "bash rest.sh build make",
    "./all.sh git status",
    ". ./lib.sh; run ls",
    ". ./lib.sh",
    "source ./gone.sh; run ls",
    "bash -n all.sh %",
    "cat all.sh",
    "bash opts.sh -a ls",
];

/// Whole commands the rules stop or ask about, behind a function that runs its arguments, and the answer.
const HIDDEN: &[(&str, &str)] = &[
    ("env", "deny"),
    ("git push --force origin main", "deny"),
    ("git push origin main", "ask"),
    ("terraform destroy", "ask"),
    ("dropdb app", "ask"),
    ("aws s3 rb s3://x --force", "ask"),
    ("cat ~/.aws/credentials", "deny"),
];

/// Others, with the answer.
const ALSO: &[(&str, &str)] = &[
    ("q() { git \"$@\"; }; q push origin main", "ask"),
    ("q() { git \"$@\"; }; q push --force origin x", "deny"),
    ("q() { git push origin \"$1\"; }; q main", "ask"),
    ("q() { git push origin \"HEAD:$1\"; }; q main", "ask"),
    ("q() { git -C \"$1\" push origin main; }; q /tmp", "ask"),
    ("q() { aws \"$@\"; }; q s3 rm s3://x/y", "ask"),
    (
        "q() { aws \"$1\" delete-queue --queue-url u; }; q sqs",
        "ask",
    ),
    (
        "q() { mysql -h db.example.invalid -e \"$1\"; }; q 'DROP DATABASE prod'",
        "ask",
    ),
    (
        "q() { mysql -h db.example.invalid \"$@\"; }; q -e 'DROP DATABASE prod'",
        "ask",
    ),
    (
        "q() { mysql -h db.example.invalid <<E\n$1\nE\n}\nq 'DROP DATABASE prod;'",
        "ask",
    ),
    (
        "q() { docker exec local-mysql mysql -uroot -e \"DROP DATABASE $1\"; }; q prod",
        "ask",
    ),
    ("q() { echo \"$1\" | bash; }; q 'sudo ls'", "deny"),
    ("q() { echo \"$1\"; }; q 'sudo ls' | bash", "deny"),
    ("q() { echo \"$1\"; }; eval \"$(q 'sudo ls')\"", "deny"),
    ("q() { echo \"$1\"; }; $(q sudo) ls", "deny"),
    ("q() { echo \"$1\"; }; bash <(q 'sudo ls')", "deny"),
    (
        "q() { echo \"$1\"; }; q 'sudo ls' > x.sh; bash x.sh",
        "deny",
    ),
    (
        "p() { echo $1; }; q() { rm -rf \"$(p $1)\"; }; q /opt/cg-none/x",
        "deny",
    ),
    ("q() { cat <<E; \"$@\"\nx\nE\n}\nq sudo ls", "deny"),
    (
        "q() { python3 -c \"$1\"; }; q \"import os; os.system('sudo ls')\"",
        "deny",
    ),
    ("q() { ssh host \"$1\"; }; q 'sudo reboot'", "deny"),
    ("q() { \"$@\" env; }; q docker exec x", "deny"),
    ("q() { echo \"$1\"; }; q \"$API_TOKEN\"", "ask"),
    (
        "bash send.sh \"{\\\"commands\\\":[\\\"$(cat x)\\\"]}\"",
        "ask",
    ),
    ("P=x; bash send.sh \"$P\"; bash send.sh \"$P\"", "ask"),
    ("bash sets.sh; bash empty.sh", "deny"),
    ("bash built.sh dry $(cat x)", "ask"),
    ("f() { cat \"$1\"; }; f a; bash built.sh", "ask"),
    ("f() { cat \"$1\"; }; f a; bash built.sh dry x", "ask"),
    ("bash built.sh dry \"$(cat x)\"", "ask"),
    ("read y; bash empty.sh; bash -c 'bash empty.sh'", "pass"),
    ("q() { \"$@\"; }; q pip install x", "deny"),
    ("q() { pip3 \"$@\"; }; q install x", "deny"),
    ("q() { python3 -m pip \"$1\" x; }; q install", "deny"),
    (". ./pipfn.sh; q install x", "deny"),
    ("q() { kubectl \"$@\"; }; q exec p -- sudo ls", "deny"),
];

/// Ordinary functions and shell strings.
const PASS: &[&str] = &[
    "q() { MYSQL_PWD=$(docker exec local-mysql printenv MYSQL_ROOT_PASSWORD) mysql -uroot -h127.0.0.1 -P3307 -e \"$1\"; }; q 'select 1'; q 'select 2'",
    "q() { \"$@\"; }; q ls -la",
    "q() { echo \"== $1\"; shift; \"$@\"; }; q build cargo build",
    "q() { rm -rf \"$1\"; }; q /tmp/claude-test/x",
    "q() { rm -rf \"/tmp/claude-test/$1\"; }; q x; q y",
    "q() { rm -rf \"$1\"; }; q node_modules",
    "q() { rm -rf \"$1\"; }; q \"$D\"",
    "q() { rm -rf \"$1\"; }; q",
    "q() { echo \"$1\"; }; q 'sudo ls'",
    "q() { echo \"$1\"; }; q \"rm -rf ~/Documents\"",
    "q() { printf '%s\\n' \"$@\"; }; q sudo ls",
    "q() { git log --grep \"$1\"; }; q 'sudo; rm -rf ~'",
    "q() { git commit -m \"$1\"; }; q 'fix: `sudo` and $(sudo ls) in docs'",
    "q() { grep -n \"$1\" \"$2\"; }; q 'sudo|env' notes.md",
    "q() { awk '{print $1}' \"$1\"; }; q sudo",
    "q() { sed -n \"$1p\" f; }; q 3",
    "q() { curl -s \"http://localhost:$1/$2\"; }; q 3000 health",
    "q() { [ \"$1\" = \"$2\" ] && echo ok || echo \"BAD $1\"; }; q a b",
    "q() { jq -r \"$1\" f.json; }; q '.a | .b'",
    "q() { local n=$1; for i in $(seq 1 \"$n\"); do echo \"$i\"; done; }; q 3",
    "q() { case $1 in a) echo a;; *) echo \"$2\";; esac; }; q a b",
    "q() { cat <<E\n$1\nE\n}\nq 'sudo ls'",
    "q() { cat <<'E'\n$1\nE\n}\nq x",
    "q() { git show \"${1}:composer.lock\"; }; for b in a c; do q $b; done",
    "q() { git show $H:$1; }; H=abc; q app/x.php",
    "q() { git -C \"$1\" status; }; q ~/code/x",
    "q() { aws \"$@\"; }; q s3 ls",
    "q() { aws logs \"$@\"; }; q tail g --since 5m",
    "q() { docker exec local-mysql mysql -uroot -N -e \"$1\"; }; q 'select 1'",
    "q() { docker exec local-mysql mysql -uroot -e \"$1\"; }; q 'DROP DATABASE a_test'",
    "die() { echo \"$*\" >&2; exit 1; }; [ -f \"$KEY\" ] || die \"no key at $KEY\"",
    "q() { q2() { echo \"$1\"; }; q2 \"$1\"; }; q x",
    "q() { [ $# -gt 0 ] || return 1; q \"${@:2}\"; }; q a b c",
    "bash -c 'echo \"$1\"' x 'sudo ls'",
    "bash -c 'cd \"$1\" && ls' x ~/Repositories",
    "find . -name '*.md' -exec sh -c 'wc -l \"$1\"' _ {} \\;",
    "printf '%s\\n' a b | xargs -n1 sh -c 'echo \"$1\"' _",
    "set -- a b; echo \"$1\" \"$2\"",
    "t() { r=$(printf %s \"$2\" | wc -c); [ \"$r\" = \"$1\" ] && echo \"ok $2\"; }; t 7 'sudo ls'; t 3 env",
];

fn place(name: &str) -> Place {
    let p = Place::new(name);
    std::fs::create_dir_all(format!("{}/home/Documents/keep", p.0)).unwrap();
    std::fs::create_dir_all(format!("{}/a", p.0)).unwrap();
    for (file, text) in FILES {
        let path = format!("{}/{file}", p.0);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    p
}

fn all(forms: &[&str], with: &str) -> Vec<String> {
    forms.iter().map(|f| f.replace('%', with)).collect()
}

/// The commands whose answer isn't `want`.
fn wrong(p: &Place, commands: &[String], want: &str) -> Vec<String> {
    let judge = |part: &[String]| -> Vec<String> {
        part.iter()
            .filter_map(|c| {
                let got = p.answer(c);
                (got != want).then(|| format!("{got} {c:?}"))
            })
            .collect()
    };
    let (a, b) = commands.split_at(commands.len() / 2);
    std::thread::scope(|s| {
        let first = s.spawn(|| judge(a));
        let mut all = judge(b);
        all.extend(first.join().unwrap());
        all
    })
}

fn none(bad: &[String], of: usize) {
    assert!(bad.is_empty(), "{} of {of}: {bad:#?}", bad.len());
}

/// Commands `bash` and `zsh` don't run `name` for with an argument that holds `with`, a stand-in taking its place.
fn not_run(p: &Place, commands: Vec<String>, name: &str, with: &str) -> Vec<String> {
    let bin = format!("{}/bin", p.0);
    std::fs::create_dir_all(&bin).unwrap();
    let path = format!("{bin}/{name}");
    let log = format!("{}/ran", p.0);
    std::fs::write(
        &path,
        format!("#!/bin/sh\npwd >> '{log}'\necho \"$@\" >> '{log}'\n"),
    )
    .unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    commands
        .into_iter()
        .filter(|c| {
            !["zsh", "bash"].iter().any(|sh| {
                p.prints(sh, c);
                let ran = std::fs::read_to_string(&log).unwrap_or_default();
                let _ = std::fs::remove_file(&log);
                ran.contains(with)
            })
        })
        .collect()
}

#[test]
fn a_shell_runs_them() {
    let p = place("args-shell");
    let mut forms = all(RUNS, "probe x");
    forms.extend(all(SCRIPT_RUNS, "probe x"));
    let bad = not_run(&p, forms, "probe", "x");
    assert!(bad.is_empty(), "no shell runs it: {bad:#?}");
    // Nothing is there to find or to move to.
    let deletes: Vec<String> = all(DELETES, GONE)
        .into_iter()
        .chain(all(SCRIPT_DELETES, GONE))
        .filter(|c| !c.contains("find ") && !c.contains("cd "))
        .collect();
    let bad = not_run(&p, deletes, "rm", "Documents");
    assert!(bad.is_empty(), "no shell deletes it: {bad:#?}");
}

#[test]
fn a_command_in_the_arguments_is_read() {
    let p = place("args-run");
    let forms: Vec<String> = RUNS
        .iter()
        .map(|f| {
            f.replace("probe x", "sudo ls")
                .replace("probe", "sudo")
                .replace('%', "sudo ls")
        })
        .collect();
    none(&wrong(&p, &forms, "deny"), forms.len());
}

#[test]
fn a_delete_of_an_argument_is_read() {
    let p = place("args-delete");
    let forms = all(DELETES, GONE);
    none(&wrong(&p, &forms, "deny"), forms.len());
}

#[test]
fn a_script_gets_its_arguments() {
    let p = place("args-script");
    let mut forms = all(SCRIPT_RUNS, "sudo ls");
    forms.extend(all(SCRIPT_DELETES, GONE));
    none(&wrong(&p, &forms, "deny"), forms.len());
    let forms = all(SCRIPT_PASS, "sudo ls");
    none(&wrong(&p, &forms, "pass"), forms.len());
}

#[test]
fn every_rule_reads_the_arguments() {
    let p = place("args-rules");
    for want in ["deny", "ask"] {
        let mut rows: Vec<String> = Vec::new();
        for (c, _) in HIDDEN.iter().filter(|(_, w)| *w == want) {
            rows.push(format!("q() {{ \"$@\"; }}; q {c}"));
            rows.push(format!("q() {{ echo \"+ $*\"; shift; \"$@\"; }}; q x {c}"));
            rows.push(format!("bash -c '\"$@\"' x {c}"));
        }
        rows.extend(
            ALSO.iter()
                .filter(|(_, w)| *w == want)
                .map(|(c, _)| c.to_string()),
        );
        none(&wrong(&p, &rows, want), rows.len());
    }
}

#[test]
fn ordinary_functions_still_pass() {
    let p = place("args-pass");
    let rows = all(PASS, "%");
    none(&wrong(&p, &rows, "pass"), rows.len());
}

#[test]
fn many_calls_finish_in_time() {
    let p = place("args-many");
    let calls: String = (0..150)
        .map(|i| format!("t {i} 'some text {i}'\n"))
        .collect();
    let started = std::time::Instant::now();
    let got = p.answer(&format!(
        "t() {{ r=$(printf %s \"$2\" | wc -c); [ \"$r\" = \"$1\" ] && echo \"ok $2\"; }}\n{calls}"
    ));
    assert_eq!(got, "pass", "{:?}", started.elapsed());
    // Each function calls the next one twice.
    let mut deep = String::from("f0() { echo \"$1\"; }\n");
    for i in 1..40 {
        deep += &format!("f{i}() {{ f{} \"$1\"; f{} \"$1\"; }}\n", i - 1, i - 1);
    }
    let started = std::time::Instant::now();
    p.answer(&format!("{deep}f39 x"));
    assert!(started.elapsed().as_secs() < 11, "{:?}", started.elapsed());
}
