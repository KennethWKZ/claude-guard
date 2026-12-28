//! A database drop on the local test server needs no approval when every name it can hold ends `_test`, followed in the
//! order the shell runs the command.
//! docs/adr/0021-database-names-are-followed-in-order.md has the reasoning.

#[path = "common/place.rs"]
mod place;

use place::Place;
use std::os::unix::fs::PermissionsExt;

/// `@` in a form: a drop of `$d` through each of these.
const CLIENTS: &[&str] = &[
    "docker exec local-mysql mysql -uroot -e \"DROP DATABASE $d\"",
    "mysql -h127.0.0.1 -P3307 -uroot -e \"DROP DATABASE IF EXISTS $d; CREATE DATABASE $d\"",
];

/// The name looks like a test one, and bash or zsh drops `prod`. `f` holds `prod`, `v.sh` holds `d=prod`.
const DROPS_PROD: &[&str] = &[
    "R=read; d=a_test; $R d < f; @",
    "R='read -r'; d=a_test; ${=R} d < f; @",
    "d=a_test; repeat 1 read d < f; @",
    "d=a_test; repeat 1 d=prod; @",
    "d=a_test; echo d=prod > w.sh; . ./w.sh; @",
    "d=a_test; printf 'd=prod' > new.sh; . ./new.sh; @",
    "d=a_test; cat > w.sh <<'E'\nd=prod\nE\n. ./w.sh; @",
    "d=a_test; . ./w.sh; . /dev/stdin <<< d=prod; @",
    "d=a_test; . ./arg.sh prod; @",
    "d=a_test; [[ -n x ]] && command read d < f; @",
    "d=a_test; echo x | while read x; do d=prod; done; @",
    "d=a_test; for i in 1; do d=prod; break; done; @",
    "d=a_test; @; d=$(cat f); @",
    "d=a_test; @; read d < f; @",
    "d=a_test; [ -f f ] && read d < f; @",
    "d=a_test; if [ -f f ]; then read d < f; fi; @",
    "d=a_test; until read d < f; do :; done; @",
    "d=a_test; case x in x) d=$(cat f);; esac; @",
    "d=a_test; { read d < f; }; @",
    "d=a_test; false || d=prod; @",
    "d=a_test; true && d=prod; @",
    "true || d=a_test; d=${d:-prod}; @",
    "false && d=a_test; d=${d:-prod}; @",
    "for d in a_test; do d=${d%a_test}prod; @; done",
    "d=a_test; : ${e:=prod}; d=$e; @",
    "f() { @; }; d=a_test; f; d=prod; f",
    "f() { @; }; d=prod; f; d=a_test; f",
    "f() { local d=prod; @; }; d=a_test; f",
    "e=a_test; typeset d=$e; typeset d=prod; @",
    "d=a_test; read d < f; @",
    "d=a_test; read -r d <<< prod; @",
    "d=a_test; IFS= read -r d < f && @",
    "d=a_test; read -r x d <<< 'a prod'; @",
    "d=a_test; echo prod | read d; @",
    "d=a_test; n=d; read $n < f; @",
    "d=a_test; printf -v d prod; @",
    "d=a_test; eval d=prod; @",
    "d=a_test; eval \"$(cat v.sh)\"; @",
    "d=a_test; source ./v.sh; @",
    "d=a_test; . ./v.sh; @",
    "d=a_test && . ./v.sh && @",
    "d=a_test; [ -f v.sh ] && . ./v.sh; @",
    "d=a_test; source <(cat v.sh); @",
    "d=a_test; . ./calls.sh; @",
    "d=a_test; set_it() { read d < f; }; set_it; @",
    "d=a_test; for i in 1 2; do @; read d < f; done",
    "d=a_test; n=0; while [ $n -lt 2 ]; do @; n=$((n+1)); read d < f; done",
    "for d in a_test; do :; done; while read -r d; do @; done < f",
    "for d in a_test; do read d < f; @; done",
    "for p in a_test:prod; do d=${p##*:}; @; done",
    "for p in a:x_test b:prod; do d=${p##*:}; @; done",
    "for p in a_test:prod; do d=${p#*:}; @; done",
];

/// What sets the name can't be seen here: a file that is gone, a builtin only newer shells have.
const UNSEEN: &[&str] = &[
    "d=a_test; . ./w.sh; echo d=prod > w.sh; . ./w.sh; @",
    "echo d=prod > new.sh; echo d=a_test > new.sh; . ./new.sh; @",
    "d=a_test; typeset -n r=d; r=prod; @",
    "d=a_test; . ./gone.sh; @",
    "d=a_test; mapfile -t d < f; @",
    "d=a_test; source \"$(ls *.sh | head -1)\"; @",
];

/// Asked before and still asked.
const STILL_ASKED: &[&str] = &[
    "docker exec local-mysql sh -c 'for d in $(mysql -uroot -Ne \"SHOW DATABASES\" | grep -E \"^a\"); do mysql -uroot -e \"DROP DATABASE $d\"; done'",
    "docker exec local-mysql sh -c 'for d in a_test prod; do mysql -uroot -e \"DROP DATABASE $d\"; done'",
    "docker exec local-mysql sh -c 'd=a_test; read d < f; mysql -uroot -e \"DROP DATABASE $d\"'",
    "docker exec local-mysql sh -c 'if true; then mysql -h far -uroot -e \"DROP DATABASE a_test\"; fi'",
    "e=a_test; docker exec local-mysql sh -c \"d=a_test; mysql -uroot -e 'DROP DATABASE $d'\"",
    "docker exec local-mysql mysql -uroot -e \"DROP DATABASE \\`prod\\`\"",
    "ls\nd=prod\n@\nls",
    "ls\nmysql -uroot -e 'DROP DATABASE prod'\nls",
    "mysql -uroot app \\\n  -e 'DROP TABLE users'\nls",
    "d=prod; @",
    "@",
    "d=$(cat f); @",
    "read d < f; @",
    "d=a_test; d=prod; @",
    "d=a_test; d=$(cat f); @",
    "for d in a_test prod; do @; done",
    "for d in *_test; do @; done",
    "for d in $(cat f); do @; done",
    "for d in {a,b}_test; do @; done",
    "for d in \"$@\"; do @; done",
    "for p in a_test; do d=${p%_test}; @; done",
    "for p in a:x_test; do d=${p##$q}; @; done",
    "p=$(cat f); d=${p##*:}_test; @",
    "if [ -f f ]; then d=prod; else d=a_test; fi; @",
    "case $1 in a) d=a_test;; *) d=prod;; esac; @",
    ". ./v.sh; @",
    "p=x; d=a_${p}; @",
    "d=a_test; x=prod; docker exec local-mysql mysql -uroot -e \"DROP DATABASE $e $x\"",
    "x=prod; docker exec local-mysql mysql -uroot $e $x -e 'DROP TABLE users'",
    "d=a_test; docker exec other mysql -uroot -e \"DROP DATABASE $d\"",
    "d=a_test; docker exec local-mysql sh -c \"mysql -h db.example.invalid -uroot -e 'DROP DATABASE $d'\"",
    "d=prod; docker exec local-mysql sh -c \"mysql -uroot -e 'DROP DATABASE $d'\"",
    "d=a_test; read d < f; docker exec local-mysql sh -c \"mysql -uroot -e 'DROP DATABASE $d'\"",
    "for d in a_test prod; do docker exec local-mysql sh -c \"mysql -uroot -e 'DROP DATABASE $d'\"; done",
    // The container's own variable.
    "d=a_test; docker exec -e d=prod local-mysql sh -c 'mysql -uroot -e \"DROP DATABASE $d\"'",
    "d=a_test; docker exec local-mysql sh -c 'mysql -uroot -e \"DROP DATABASE $d\"'",
    "d=a_test; docker exec local-mysql sh -c \"mysql -uroot -e \\\"DROP DATABASE \\$d\\\"\"",
    "d=a_test; echo $d; docker exec local-mysql sh -c 'mysql -uroot -e \"DROP DATABASE $d\"'",
    "MYSQL_DATABASE=a_test; docker exec local-mysql sh -c 'mysql -uroot -e \"DROP DATABASE $MYSQL_DATABASE\"'",
];

/// A server that isn't surely the local one.
const OTHER_SERVER: &[&str] = &[
    "mysql -h127.0.0.1 -P3307 -uroot -Nhfar a_test -e 'DROP TABLE users'",
    "mysql -h127.0.0.1 -P3307 -uroot -Bh far a_test -e 'DROP TABLE users'",
    "mysql -h127.0.0.1 -P3307 -uroot -NP3306 a_test -e 'DROP TABLE users'",
    "mysql -h127.0.0.1 -P3307 -uroot -Ne 'DROP DATABASE prod'",
    "mysql -h127.0.0.1 -P3307 -uroot -ND prod -e 'DROP TABLE users'",
    "docker exec local-mysql mysql -uroot -Nhfar -e 'DROP DATABASE a_test'",
    "docker exec local-mysql mysql -uroot -Ne 'DROP DATABASE prod'",
    "M='-h far'; mysql -h127.0.0.1 -P3307 -uroot -D a_test $M -e 'DROP TABLE users'",
    "M=-hfar; mysql -h127.0.0.1 -P3307 -uroot -D a_test $M -e 'DROP TABLE users'",
    "M=$(cat f); mysql -h127.0.0.1 -P3307 -uroot -D a_test $M -e 'DROP TABLE users'",
    "M='-h far'; docker exec local-mysql mysql -uroot $M -e 'DROP DATABASE a_test'",
    "DOCKER_HOST=ssh://far docker exec local-mysql mysql -uroot -e 'DROP DATABASE a_test'",
    "export DOCKER_HOST=tcp://far:2375; docker exec local-mysql mysql -uroot -e 'DROP DATABASE a_test'",
    "export DOCKER_CONTEXT=far; docker exec local-mysql sh -c 'mysql -uroot -e \"DROP DATABASE a_test\"'",
    "docker --context far exec local-mysql mysql -uroot -e 'DROP DATABASE a_test'",
    "docker -H ssh://far exec local-mysql mysql -uroot -e 'DROP DATABASE a_test'",
    "docker context use far; docker exec local-mysql mysql -uroot -e 'DROP DATABASE a_test'",
    "H=127.0.0.1; read H < f; mysql -h \"$H\" -P3307 -uroot -e 'DROP DATABASE a_test'",
    "H=127.0.0.1; . ./host.sh; mysql -h \"$H\" -P3307 -uroot -e 'DROP DATABASE a_test'",
    "P=3307; read P < f; mysql -h127.0.0.1 -P \"$P\" -uroot -e 'DROP DATABASE a_test'",
    "export MYSQL_HOST=127.0.0.1 MYSQL_TCP_PORT=3307; . ./host.sh; mysql -uroot -e 'DROP DATABASE a_test'",
];

/// Asked before; every name ends `_test`.
const NOW_PASS: &[&str] = &[
    "docker exec local-mysql mysql -uroot -Ne 'DROP DATABASE a_test'",
    "docker exec local-mysql mysql -uroot -BNe \"DROP DATABASE IF EXISTS a_test; CREATE DATABASE a_test\"",
    "docker exec local-mysql mysql -uroot -Nse'DROP DATABASE a_test'",
    "docker exec local-mysql sh -c 'mysql -uroot -p\"$MYSQL_ROOT_PASSWORD\" -Ne \"DROP DATABASE a_test\"'",
    "mysql -Nh127.0.0.1 -NP3307 -uroot -Ne 'DROP DATABASE a_test'",
    "mysql -Nh 127.0.0.1 -BP 3307 -Nuroot -ND a_test -Ne 'DROP TABLE users'",
    "cat > new.sh <<'E'\nd=n_test\nE\n. ./new.sh; @",
    "docker exec local-mysql mysql -uroot -e \"DROP DATABASE \\`a_test\\`\"",
    "for p in a:x_test; do d=${p#*:}; docker exec local-mysql mysql -uroot -e \"DROP DATABASE IF EXISTS \\`$d\\`; CREATE DATABASE \\`$d\\`;\"; done",
    "docker exec local-mysql sh -c 'for p in a:x_test b:y_test; do d=m_${p##*:}; mysql -uroot -e \"DROP DATABASE IF EXISTS $d; CREATE DATABASE $d\"; done'",
    "docker exec -i local-mysql sh -c '\n  s=1\n  for p in a:x_test; do d=m_${p##*:}; mysql -uroot -e \"DROP DATABASE $d\"; done\n'",
    "d=a_test; @\necho done",
    "docker exec local-mysql mysql -uroot -e 'DROP DATABASE a_test'\necho done",
    ". ./t.sh; @",
    ". ./t.sh && @ && echo done",
    "export PW=$(cat w.sh) && d=a_test && @\n@",
    "for p in test:test mmt_test:mmt_test; do d=mmc_cardblock_${p##*:}; @; done",
    "for p in a:x_test b:y_test; do d=${p#*:}; @; done",
    "for p in 'a:x_test' \"b:y_test\"; do d=\"${p##*:}\"; @; done",
    "p=x_test.sql; d=${p%.sql}; @",
    "p=x; d=a_${p}_test; @",
    "p=x_test; d=$p; @",
    "for s in \"\" _auth; do d=a${s}_test; @; done",
    "for a in x y; do for b in 1 2; do d=${a}_${b}_test; @; done; done",
    "if [ -f f ]; then d=a_test; else d=b_test; fi; @",
    "d=a_test; @; d=b_test; @",
    "for d in a_test; do @; done; for d in b_test c_test; do @; done",
    "d=prod; for d in a_test; do @; done",
    "l=x; d=${l:-y}_test; @",
    "d=a_test; docker exec local-mysql mysqladmin -uroot -f drop $d",
    "d=a_test; docker exec local-mysql sh -c \"mysql -uroot -e 'DROP DATABASE $d'\"",
    "for d in a_test b_test; do docker exec local-mysql sh -c \"mysql -uroot -e 'DROP DATABASE $d'\"; done",
    "for p in a:x_test b:y_test; do d=m_${p##*:}; docker exec -i local-mysql sh -c \"MYSQL_PWD=\\\"\\$MYSQL_ROOT_PASSWORD\\\" mysql -uroot -e 'DROP DATABASE IF EXISTS $d'\"; done",
    "for p in a:x_test; do docker exec local-mysql mysql -uroot -e \"DROP DATABASE m_${p##*:}\"; done",
    "p=a:x_test; mysql -h127.0.0.1 -P3307 -uroot <<E\nDROP DATABASE m_${p##*:};\nE",
];

/// Passed before and still pass.
const STILL_PASS: &[&str] = &[
    "cat > new.sh <<'E'\nexport OTHER=1\nE\nd=a_test; . ./new.sh; @",
    "d=a_test; $TOOL run; @",
    "d=a_test; p(){ echo \"$1\"; }; p x; @",
    "d=a_test; @",
    "export d=a_test; @",
    "d='a_test'; @ 2>&1 | tail -1",
    "for d in a_test b_test; do @; done",
    "for d in a_test b_test; do @ || break; done",
    "for d in a_test b_test\ndo\n  @\ndone",
    ". ./w.sh; d=a_test; @",
    ". ./gone.sh; d=a_test; @",
    "d=a_test; . ./w.sh; @",
    "export PW=$(cat w.sh) && d=a_test && @ && echo made; @",
    "[ -f f ] && d=a_test; @",
    "f() { read x < f; }; d=a_test; f; @",
    "d=a_test; while read -r l; do echo \"$l\"; done < f; @",
    "d=a_test; echo \"$(read d < f; echo $d)\"; @",
    "d=a_test; (cd /tmp && ls); @",
    "d=a_test; n=$(( 1 + 2 )); [[ $n -gt 2 ]] && @",
    "d=a_test; case $1 in a) echo x;; esac; @",
    "d=a_test; mysql -h127.0.0.1 -P3307 -uroot $d -e 'DROP TABLE users'",
    "d=a_test; mysql -h127.0.0.1 -P3307 -uroot -D \"$d\" -e 'TRUNCATE users'",
    "H=127.0.0.1; P=3307; mysql -h \"$H\" -P \"$P\" -uroot -e 'DROP DATABASE a_test'",
    "docker exec local-mysql sh -c 'mysql -uroot -p\"$MYSQL_ROOT_PASSWORD\" -e \"DROP DATABASE a_test\"'",
];

/// Other tools that take the test server or the local emulator from the command's own values, which then change.
const TOOLS_ASK: &[&str] = &[
    "export DB_HOST=127.0.0.1 DB_PORT=3307 DB_DATABASE=a_test; read DB_DATABASE < f; php artisan migrate:fresh",
    "export DB_HOST=127.0.0.1 DB_PORT=3307 DB_DATABASE=a_test; . ./app.sh; php artisan migrate:fresh",
    "export DB_HOST=127.0.0.1 DB_PORT=3307 DB_DATABASE=a_test; eval DB_HOST=far; php artisan migrate:fresh",
    "E=http://localhost:4566; read E < f; aws --endpoint-url $E dynamodb delete-table --table-name a_test",
    "T=a_test; read T < f; aws --endpoint-url http://localhost:4566 dynamodb delete-table --table-name $T",
];
const TOOLS_PASS: &[&str] = &[
    "export DB_HOST=127.0.0.1 DB_PORT=3307 DB_DATABASE=a_test; php artisan migrate:fresh",
    "true && export DB_HOST=127.0.0.1 DB_PORT=3307 DB_DATABASE=a_test && php artisan migrate:fresh",
    ". ./w.sh; DB_HOST=127.0.0.1 DB_PORT=3307 DB_DATABASE=a_test php artisan migrate:fresh",
    ". ./gone.sh; DB_HOST=127.0.0.1 DB_PORT=3307 DB_DATABASE=a_test php artisan migrate:fresh",
    "E=http://localhost:4566; aws --endpoint-url $E dynamodb delete-table --table-name a_test",
];

fn place(name: &str) -> Place {
    let p = Place::new(name);
    write_files(&p);
    p
}

fn write_files(p: &Place) {
    for (file, text) in [
        ("f", "prod\n"),
        ("v.sh", "d=prod\n"),
        ("calls.sh", "go() {\n  d=prod\n}\ngo\n"),
        ("w.sh", "# notes\nexport OTHER=1\n"),
        ("t.sh", "d=t_test\n"),
        ("arg.sh", "d=$1\n"),
        ("app.sh", "export DB_DATABASE=prod\n"),
        ("host.sh", "H=far\nexport MYSQL_HOST=far\n"),
    ] {
        std::fs::write(format!("{}/{file}", p.0), text).unwrap();
    }
    let _ = std::fs::remove_file(format!("{}/new.sh", p.0));
}

fn drops(forms: &[&str]) -> Vec<String> {
    let mut all = Vec::new();
    for f in forms {
        if place::filled(f, "") == *f {
            all.push(f.to_string());
        } else {
            all.extend(CLIENTS.iter().map(|c| place::filled(f, c)));
        }
    }
    all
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

/// Every database the real shells drop, with stand-ins for `docker` and `mysql` that only print.
fn dropped(p: &Place, command: &str) -> Vec<String> {
    let mut names = Vec::new();
    for sh in ["zsh", "bash"] {
        write_files(p);
        for line in p.prints(sh, command).lines() {
            for part in line.split("DROP DATABASE ").skip(1) {
                let part = part.trim_start_matches("IF EXISTS ");
                let end = part.find([';', ' ', '\'', '"']).unwrap_or(part.len());
                names.push(part[..end].trim_matches('`').to_string());
            }
        }
    }
    names
}

fn stand_ins(p: &Place) {
    std::fs::create_dir_all(format!("{}/bin", p.0)).unwrap();
    for (name, body) in [
        ("mysql", "echo \"$@\"; [ -t 0 ] || cat"),
        ("mysqladmin", "for a; do :; done; echo \"DROP DATABASE $a\""),
        (
            "docker",
            "while [ \"$1\" != local-mysql ]; do shift; done; shift; exec \"$@\" < /dev/null",
        ),
    ] {
        let path = format!("{}/bin/{name}", p.0);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn a_shell_drops_what_the_tests_say() {
    let p = place("db-shell");
    stand_ins(&p);
    let kept: Vec<String> = drops(DROPS_PROD)
        .into_iter()
        .filter(|c| !dropped(&p, c).iter().any(|n| n == "prod"))
        .collect();
    assert!(kept.is_empty(), "no shell drops prod: {kept:#?}");
    let lost: Vec<String> = drops(NOW_PASS)
        .into_iter()
        .chain(drops(STILL_PASS))
        .filter(|c| c.contains("DROP DATABASE") && !c.contains("$1"))
        .filter(|c| {
            let names = dropped(&p, c);
            names.is_empty() || !names.iter().all(|n| n.is_empty() || n.ends_with("_test"))
        })
        .collect();
    assert!(lost.is_empty(), "drops more than test ones: {lost:#?}");
}

#[test]
fn a_name_that_changed_asks() {
    let p = place("db-prod");
    let mut all = drops(DROPS_PROD);
    all.extend(drops(UNSEEN));
    none(&wrong(&p, &all, "ask"), all.len());
}

#[test]
fn a_server_that_changed_asks() {
    let p = place("db-server");
    let all = drops(OTHER_SERVER);
    none(&wrong(&p, &all, "ask"), all.len());
}

#[test]
fn other_tools_trust_only_values_that_hold() {
    let p = place("db-tools");
    let (ask, pass) = (drops(TOOLS_ASK), drops(TOOLS_PASS));
    none(&wrong(&p, &ask, "ask"), ask.len());
    none(&wrong(&p, &pass, "pass"), pass.len());
}

#[test]
fn what_asked_for_a_reason_still_asks() {
    let p = place("db-asked");
    let all = drops(STILL_ASKED);
    none(&wrong(&p, &all, "ask"), all.len());
}

#[test]
fn a_name_worked_out_to_a_test_one_passes() {
    let p = place("db-now");
    let all = drops(NOW_PASS);
    none(&wrong(&p, &all, "pass"), all.len());
}

#[test]
fn what_passed_still_passes() {
    let p = place("db-pass");
    let all = drops(STILL_PASS);
    none(&wrong(&p, &all, "pass"), all.len());
}
