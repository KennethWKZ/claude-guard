//! A command takes its words from its own line: the next line's aren't arguments of the one before.
//! docs/adr/0023-words-of-the-next-line.md has the reasoning.

#[path = "common/place.rs"]
mod place;

use place::Place;

/// Asked or blocked when the next line's words counted as this one's.
const NOW_PASS: &[&str] = &[
    "ls | grep -E 'x'\nmysql -uroot -e 'select 1'",
    "grep x f\nmysql -uroot -h127.0.0.1 -P3307 -e 'select 1'",
    "ls | grep -c x\ncp -r a b",
    "if grep -q x f\nthen cp -R a b\nfi",
    "q() { grep x \"$1\"\n  cp -r a b\n}\nq f",
    "bash -c 'grep x f\ncp -r a b'",
    "P=$(docker exec local-mysql printenv MYSQL_ROOT_PASSWORD) mysql -uroot -e 'select 1'\nP=$(docker exec local-mysql printenv MYSQL_ROOT_PASSWORD) mysql -uroot -e 'select 2'",
    "MYSQL_PWD=$(docker exec local-mysql printenv MYSQL_ROOT_PASSWORD) mysql -uroot -e 'select 1'\nMYSQL_PWD=$(docker exec local-mysql printenv MYSQL_ROOT_PASSWORD) mysql -uroot -e 'select 2'",
    "echo start\nMYSQL_PWD=$(docker exec local-mysql printenv MYSQL_ROOT_PASSWORD) mysql -uroot -e 'select 1'",
    "q() { MYSQL_PWD=$(docker exec local-mysql printenv MYSQL_ROOT_PASSWORD) mysql -uroot -e \"$1\"; }\nq 'select 1'\nq 'select 2'",
    "echo \"n $(docker exec local-mysql sh -c 'MYSQL_PWD=\"$MYSQL_ROOT_PASSWORD\" mysql -uroot -Ne \"$1\"' _ 'select 1')\"",
    "Q() { docker exec local-mysql sh -c 'MYSQL_PWD=\"$MYSQL_ROOT_PASSWORD\" mysql -uroot -Ne \"$1\"' _ \"$1\"; }; echo \"$(Q 'select 1') $(Q 'select 2')\"",
    "Q() { docker exec local-mysql sh -c 'MYSQL_PWD=\"$MYSQL_ROOT_PASSWORD\" mysql -uroot -Ne \"$1\"' _ \"$1\"; }; echo \"## as is (rows: $(Q 'select count(*) from a'))\"",
    "T=$(node -p process.env.X_TOKEN) ./run a\nT=$(node -p process.env.X_TOKEN) ./run b",
];

/// Really recursive, however the lines fall.
const GREPS: &[&str] = &[
    "grep -r x .",
    "ls\ngrep -r x .",
    "grep x f\ngrep -r x .",
    "grep \\\n  -r x .",
    "grep x \\\n  . \\\n  -r",
    "grep 'a\nb' -r .",
    "grep \"a\nb\" . -R",
    "grep -e $(echo x\necho y) -r .",
    "ls |\ngrep -r x .",
    "ls &&\ngrep -rn x .",
    "(ls\ngrep -r x .)",
    "for i in 1; do\ngrep -r x .\ndone",
    "q() {\n  grep \"$@\"\n}\nq -r x .",
    "bash -c 'ls\ngrep -r x .'",
    "cat <<E\nx\nE\ngrep -r x .",
    "bash <<E\nls\ngrep -r x .\nE",
    "x=1 \\\ngrep -r x .",
    "grep x f # it's\ngrep -r x .",
    "echo \"$(grep x f\ngrep -r x .)\"",
    "echo 'it\nis'; grep -r x .",
    "find . -exec grep x {} \\;\ngrep -r x .",
];

/// Really printed, however the lines fall.
const PRINTS: &[&str] = &[
    "echo $API_TOKEN",
    "ls\necho $API_TOKEN",
    "echo a \\\n  $API_TOKEN",
    "echo 'a\nb' $API_TOKEN",
    "echo \"a\n$API_TOKEN\"",
    "printenv API_TOKEN",
    "ls\nprintenv API_TOKEN",
    "echo $(printenv API_TOKEN)",
    "T=$(printenv API_TOKEN) ls; T=$(printenv API_TOKEN) ls; printenv API_TOKEN",
    "T=$(printenv API_TOKEN) ls; echo $(printenv API_TOKEN)",
    "echo $(printenv API_TOKEN); T=$(printenv API_TOKEN) ls; T=$(printenv API_TOKEN) ls",
    "T=$(printenv API_TOKEN) ls; T=$(printenv API_TOKEN) ls; echo $(printenv API_TOKEN)",
    "T=$(printenv API_TOKEN); T=$(printenv API_TOKEN); docker exec x printenv API_TOKEN",
    "set -x; T=$(printenv API_TOKEN) ls; T=$(printenv API_TOKEN) ls",
    "echo a\necho $(printenv API_TOKEN)",
    "T=$(printenv API_TOKEN) ls\nprintenv API_TOKEN",
    "T=$(printenv API_TOKEN) ls\necho $(printenv API_TOKEN)",
    "echo \"$(echo $DB_PASSWORD)\"",
    "echo \"$(echo \"MYSQL_PWD=$DB_PASSWORD mysql x\")\"",
    "echo \"$(MYSQL_PWD=$DB_PASSWORD; echo $MYSQL_PWD)\"",
    "echo \"$(MYSQL_PWD=$DB_PASSWORD mysql x) $DB_PASSWORD\"",
    "echo \"$(MYSQL_PWD=$DB_PASSWORD mysql x; echo $DB_PASSWORD)\"",
    "echo \"MYSQL_PWD=$DB_PASSWORD mysql x\"",
    "echo x \\\n T=$(printenv API_TOKEN)",
    "docker exec local-mysql printenv MYSQL_ROOT_PASSWORD",
    "ls\ndocker exec local-mysql printenv MYSQL_ROOT_PASSWORD",
    "bash -c 'ls\necho $API_TOKEN'",
    "q() {\n  echo \"$1\"\n}\nq \"$API_TOKEN\"",
    "node -p process.env.X_TOKEN",
    "ls\nnode -p process.env.X_TOKEN",
    "T=$(node -p process.env.X_TOKEN) ls\nnode -p process.env.X_TOKEN",
    "echo $(node -p process.env.X_TOKEN)",
    "cat <<E\nx\nE\necho $API_TOKEN",
    "echo it # it's\necho $API_TOKEN",
];

fn wrong(p: &Place, commands: &[&str], want: &str) -> Vec<String> {
    commands
        .iter()
        .filter_map(|c| {
            let got = p.answer(c);
            (got != want).then(|| format!("{got} {c:?}"))
        })
        .collect()
}

fn none(bad: &[String], of: usize) {
    assert!(bad.is_empty(), "{} of {of}: {bad:#?}", bad.len());
}

#[test]
fn the_next_line_is_not_an_argument() {
    let p = Place::new("lines-pass");
    none(&wrong(&p, NOW_PASS, "pass"), NOW_PASS.len());
}

#[test]
fn a_recursive_grep_is_still_blocked() {
    let p = Place::new("lines-grep");
    none(&wrong(&p, GREPS, "deny"), GREPS.len());
}

#[test]
fn a_printed_secret_still_asks() {
    let p = Place::new("lines-print");
    none(&wrong(&p, PRINTS, "ask"), PRINTS.len());
}
