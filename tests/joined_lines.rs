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

/// A folder outside temp.
const PROJECT: &str = "/opt/example/repo";

/// Were blocked although each line by itself passes.
const DELETES_NOW_PASS: &[&str] = &[
    "rm -rf /tmp/x\nT=/tmp/y; mkdir -p $T",
    "rm -rf /tmp/x\nT=/tmp/y",
    "rm -rf /tmp/x\nls",
    "rm -rf /tmp/x\n\nls /etc",
    "rm -rf /tmp/x # done\nexport T=/tmp/y",
    "rm -rf \"/tmp/x\" 2>/dev/null\ncd src",
    "wait; cat a; rm -rf /tmp/x /tmp/z\necho done",
    "rm -rf /tmp/x\nrm -rf /tmp/y\nls",
    "timeout 5 rm -rf /tmp/x\nls",
    "command rm -rf /tmp/x\nls",
    "A=1 rm -rf /tmp/x\nls",
    "env A=1 rm -rf /tmp/x\nls",
    "echo /tmp/a | xargs rm -rf\nls /etc",
    "ls a | xargs rm -rf /tmp/x\nls /etc",
    "if true; then rm -rf /tmp/x\nls\nfi",
    "{ rm -rf /tmp/x\nls\n}",
    "(rm -rf /tmp/x\nls)",
    "q() {\n  rm -rf /tmp/x\n  ls\n}\nq",
    "bash -c 'rm -rf /tmp/x\nls'",
    "bash <<E\nrm -rf /tmp/x\nls\nE",
    "rm -f /tmp/x\ncp -r a b",
    "rm -rf {/tmp/a,/tmp/b} /tmp/{c,d} {e,f}\nls",
    "chmod -R 755 /tmp/x\nls /etc",
    "chmod 644 a\nls -R /",
    "git push --no-follow-tags origin fix/a\ngit checkout main",
    "git push --no-follow-tags origin fix/a\necho --force",
    "git push --no-follow-tags origin fix/a\nrm -f /tmp/x",
];

/// Still blocked, however the lines fall.
const DELETES: &[&str] = &[
    "rm -rf /srv/x",
    "rm -rf /srv/x\nls",
    "ls\nrm -rf /srv/x",
    "rm -rf /tmp/x\nrm -rf /srv/x",
    "rm -rf /tmp/x \\\n  /srv/x",
    "rm \\\n  -rf \\\n  /srv/x",
    "rm -rf '/srv/a\nb'",
    "rm -rf \"/tmp/x\" '/srv/a\nb'",
    "rm -rf `echo /srv/x\n`",
    "rm /srv/x \\\n  -rf",
    "T=/srv/x\nrm -rf $T",
    "T=/srv/x\nrm -rf \"$T\"\nls",
    "cd /srv\nrm -rf x",
    "ls &&\nrm -rf /srv/x",
    "echo /srv/x | xargs rm -rf\nls",
    "if true\nthen rm -rf /srv/x\nfi",
    "for i in 1; do\nrm -rf /srv/x\ndone",
    "(ls\nrm -rf /srv/x)",
    "q() {\n  rm -rf \"$1\"\n}\nq /srv/x",
    "bash -c 'ls\nrm -rf /srv/x'",
    "bash <<E\nls\nrm -rf /srv/x\nE",
    "cat <<E\nx\nE\nrm -rf /srv/x",
    "echo it # it's\nrm -rf /srv/x",
    "echo 'it\nis'; rm -rf /srv/x",
    "echo \"$(ls\nrm -rf /srv/x)\"",
    "timeout 5 rm -rf /srv/x\nls",
    "rm -rf /tmp/x\r\nrm -rf /srv/x",
    "rm -rf {/tmp/x,/srv/x}\nls",
    "rm -rf {/srv/a,/srv/b}",
    "rm -rf {a,../../../../../../../../srv/b}",
    "rm -rf /tmp/{a,../../srv/b}",
    "rm -rf {/tmp/a,{/tmp/b,/srv/c}}",
    "rm -rf {~root/a,/tmp/a}",
    "timeout 5 rm -rf /tmp/x /srv/x\nls",
    "ls\ntimeout 5 nice rm -rf /srv/x",
    "timeout 5 bash -c 'rm -rf /tmp/x\nrm -rf /srv/x'",
    "timeout 5 rm -rf \\\n/srv/x",
    "rm -rf -- {/tmp/a,/srv/b}",
    "find /tmp/x -exec rm -rf /srv/x \\;\nls",
    "chmod -R 777 \\\n  /etc",
    "ls\nchmod -R 777 /etc",
    "git push origin \\\n  --force x",
    "ls\ngit push --force origin x",
    "git push origin x\ngit push --force origin y",
];

/// Still asks, however the lines fall.
const PUSHES: &[&str] = &[
    "git push --no-follow-tags origin \\\n  main",
    "git push --no-follow-tags origin fix/a\ngit push --no-follow-tags origin main",
    "ls\ngit push --no-follow-tags origin main\nls",
    "bash -c 'ls\ngit push origin main'",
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

#[test]
fn a_delete_takes_no_words_from_the_next_line() {
    let p = Place::new("lines-rm-pass");
    none(&wrong(&p, DELETES_NOW_PASS, "pass"), DELETES_NOW_PASS.len());
}

#[test]
fn a_delete_or_a_forced_push_is_still_blocked() {
    let p = Place::new("lines-rm");
    none(&wrong(&p, DELETES, "deny"), DELETES.len());
    none(&wrong(&p, PUSHES, "ask"), PUSHES.len());
}

/// Outside temp every word of the next line looked like a folder to delete, `ls` included.
#[test]
fn a_delete_in_a_project_folder_takes_no_words_from_the_next_line() {
    let p = Place::new("lines-rm-project");
    let bad = |commands: &[&str], want: &str| -> Vec<String> {
        commands
            .iter()
            .filter_map(|c| {
                let got = p.answer_in(c, PROJECT);
                (got != want).then(|| format!("{got} {c:?}"))
            })
            .collect()
    };
    let pass = [
        "rm -rf /tmp/x\nT=/tmp/y",
        "rm -rf /tmp/x\nT=/tmp/y; mkdir -p \"$T\"; ls \"$T\"",
        "rm -rf /tmp/x /tmp/y\nls",
        "rm -rf /tmp/x\ncargo test",
        "timeout 5 rm -rf /tmp/x\nls src",
        "echo /tmp/a | xargs rm -rf\nls src",
        "{ rm -rf /tmp/x\nls src\n}",
        "if true; then rm -rf /tmp/x\nls src\nfi",
        "rm -rf node_modules\npnpm install",
        "rm -rf {/tmp/a,/tmp/b}\nls src",
        "rm -rf {node_modules,dist}",
        "bash -c 'rm -rf /tmp/x\nls src'",
    ];
    none(&bad(&pass, "pass"), pass.len());
    let deny = [
        "rm -rf src\nT=/tmp/y",
        "T=/tmp/y\nrm -rf src",
        "rm -rf /tmp/x\nrm -rf src",
        "rm -rf /tmp/x \\\nsrc",
        "rm -rf /tmp/x src\nls",
        "timeout 5 rm -rf src\nls",
        "ls\ntimeout 5 rm -rf /tmp/x src",
        "echo src | xargs rm -rf\nls",
        "rm -rf {/tmp/x,src}\nls",
        "rm -rf {node_modules,src}",
        "bash -c 'rm -rf /tmp/x\nrm -rf src'",
        "bash <<'EOF'\nrm -rf /tmp/x\nrm -rf src\nEOF",
    ];
    none(&bad(&deny, "deny"), deny.len());
}

/// A line break separates two commands as `;` does, so the answer is the same.
#[test]
fn a_line_break_answers_as_a_semicolon() {
    line_break_is_semicolon(None);
}

#[test]
fn a_line_break_answers_as_a_semicolon_in_a_project_folder() {
    line_break_is_semicolon(Some(PROJECT));
}

fn line_break_is_semicolon(folder: Option<&str>) {
    let p = Place::new(if folder.is_some() {
        "lines-pairs-project"
    } else {
        "lines-pairs"
    });
    let answer = |c: &str| match folder {
        Some(f) => p.answer_in(c, f),
        None => p.answer(c),
    };
    let first = [
        "rm -rf /tmp/x",
        "rm -rf /srv/x",
        "rm -f /tmp/x",
        "rm -r /tmp/x",
        "timeout 5 rm -rf /tmp/x",
        "echo /tmp/a | xargs rm -rf",
        "ls a | xargs rm -rf /tmp/x",
        "chmod -R 755 /tmp/x",
        "chmod 644 a",
        "chown -R me /tmp/x",
        "git push --no-follow-tags origin fix/a",
        "git push --no-follow-tags origin main",
        "git push --force origin x",
    ];
    let next = [
        "ls /etc",
        "T=/etc",
        "T=/tmp/y",
        "main",
        "git checkout main",
        "-f",
        "rm f -r",
        "rm -rf /tmp/z",
        "rm -rf /srv/z",
        "ls -R /",
        "echo --force",
        "cd /srv",
        "sh x.sh",
        "export A=/usr",
        "git push --no-follow-tags origin main",
    ];
    let mut bad = Vec::new();
    for a in first {
        for b in next {
            let (line, semicolon) = (answer(&format!("{a}\n{b}")), answer(&format!("{a}; {b}")));
            if line != semicolon {
                bad.push(format!(
                    "{line}, but {semicolon} with a semicolon: {a:?} then {b:?}"
                ));
            }
        }
    }
    none(&bad, first.len() * next.len());
}
