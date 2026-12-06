//! Database drops and cloud resource deletes ask for approval (Rust only): they are sometimes the job (a migration,
//! a staging teardown), so the dialog lets the user approve the exact command.
//!
//! - Database (`db_drop`): SQL that loses data (`DROP DATABASE|SCHEMA|TABLE|VIEW|COLLECTION|KEYSPACE`, `TRUNCATE`,
//!   `DELETE FROM` with no `WHERE` or an always-true one, `ALTER TABLE … DROP COLUMN|PARTITION`), Mongo calls that do
//!   the same (`dropDatabase()`, `.drop()`, `deleteMany({})`, `remove({})`). Read from
//!   a client's arguments, text piped, redirected or heredoc-fed into it, and SQL files it is given (`-f x.sql`,
//!   `< x.sql`, `source x.sql`), read as `scripts` reads scripts (project or temp folder, 256 KiB). Commands that wipe
//!   by design (`dropdb`, `mysqladmin drop`, `artisan migrate:fresh`, `rails db:drop`, `prisma migrate reset`, ...)
//!   and cloud database deletes (`aws rds delete-db-instance`, `gcloud sql instances delete`, `bq rm`) ask too.
//!   MySQL on the shared local test container (127.0.0.1, port 3307, a database ending `_test`) doesn't; `localhost`
//!   doesn't count, as mysql then uses its socket, not the container's port.
//! - Redis and Valkey `FLUSHALL`/`FLUSHDB` are blocked, not asked (`flush_block`): the shared local test containers
//!   hold other repositories' keys, and a production cache can't take it either.
//! - Cloud (`cloud_delete`): IaC destroys (`terraform|tofu|terragrunt destroy`, `apply -destroy`, also through
//!   `TF_CLI_ARGS`; `pulumi destroy`, `pulumi stack rm`, `cdk destroy`, `sst remove`, `serverless remove`) and
//!   provider deletes (`aws … delete-*|terminate-*|remove-*|deregister-*`, `aws s3 rb`, `gcloud|az … delete`,
//!   `wrangler … delete`, `fly … destroy`, `railway down`, `kamal remove`). Dry runs and help don't: `plan -destroy`,
//!   `pulumi destroy --preview-only`, `aws ec2 … --dry-run`, `--generate-cli-skeleton`, `--help`; later flags win.

use std::sync::LazyLock;

use regex::Regex;

use super::scripts::{MAX_SCRIPT, Script};
use super::{pyfs, re};

static DROP: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\bdrop\s+(?:materialized\s+|snapshot\s+)?(?:database|schema|table|view|collection|keyspace)\b(?:\s+if\s+exists)?(?:\s+[^\s;(]+)?",
    )
});
static TRUNCATE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\btruncate\s+(?:table\s+)?[\w`'\x22\[][^\s;(]*"));
static ALTER_DROP: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\balter\s+table\s+[^\s;]+[^;]*?\bdrop\s+(?:column|(?:detached\s+)?partition)\b(?:\s+[^\s;,]+)?",
    )
});
static DELETE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\bdelete\s+(?:\w+\s+)?from\s+[^\s;()]+"));
/// Statements that run SQL held in a string (`EXEC sp_executesql N'…'`, `EXECUTE IMMEDIATE '…'`, `PREPARE p FROM @s`).
static DYNAMIC: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(?:exec|execute|prepare|sp_executesql|immediate)\b"));
static TOKEN: LazyLock<Regex> = LazyLock::new(|| re(r"'[^']*'|[();=]|[^\s();=']+"));
/// Client commands that run another SQL file: mysql `source`/`\.`, psql `\i`/`\ir`/`\include`, sqlite3 and duckdb
/// `.read`, snowsql `!source`, cqlsh `SOURCE`.
static INCLUDE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?im)(?:^|[\s;])(?:source|\\\.|\\ir?|\\include(?:_relative)?|\.read|!source)\s+['\x22]?([^\s;'\x22]+)",
    )
});
static MONGO: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\.dropDatabase\s*\(|\.drop\s*\(\s*\)|\.(?:deleteMany|remove)\s*\(\s*\{\s*\}|deleteMany\s*:\s*\{\s*filter\s*:\s*\{\s*\}|runCommand\s*\(\s*\{\s*drop\s*:",
    )
});
static FLUSH: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bflush(?:all|db)\b"));
/// Databases a statement switches to or drops, for the local test container check.
static NAMES_DB: LazyLock<Regex> = LazyLock::new(|| {
    re(r"(?i)\b(?:use|connect|drop\s+(?:database|schema)(?:\s+if\s+exists)?)\s+[`'\x22]?([\w$-]+)")
});
static TF_ENV: LazyLock<Regex> =
    LazyLock::new(|| re(r"\bTF_CLI_ARGS(?:_apply)?=(?:'([^']*)'|\x22([^\x22]*)\x22|(\S*))"));
static PATH_WORD: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9-]*$"));

/// Words after which a `DELETE`'s own clauses have ended (T-SQL runs statements without `;`).
const STOP: &[&str] = &[
    "select", "insert", "update", "delete", "drop", "truncate", "alter", "create", "print", "set",
    "exec", "execute", "go", "begin", "end", "merge", "declare", "use", "grant", "revoke", "deny",
    "commit", "rollback",
];
/// Tokens read after a `DELETE` before giving up on finding its `WHERE` (bounds the work on hostile input).
const MAX_TOKENS: usize = 1024;
/// SQL files one client call reads, includes counted.
const MAX_FILES: usize = 16;
/// aws global options that take the next word as their value.
const AWS_VALUE: &[&str] = &[
    "--region",
    "--profile",
    "--output",
    "--query",
    "--endpoint-url",
    "--ca-bundle",
    "--cli-read-timeout",
    "--cli-connect-timeout",
    "--color",
    "--cli-binary-format",
];
/// mysql long options that take the next word as their value.
const MYSQL_VALUE: &[&str] = &[
    "host",
    "port",
    "database",
    "user",
    "execute",
    "socket",
    "init-command",
    "defaults-file",
    "defaults-extra-file",
    "protocol",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lang {
    Sql,
    Js,
    Redis,
}

fn verb(seg: &[String]) -> &str {
    seg.first().map_or("", |w| pyfs::basename(w))
}

/// The approval reason when the command drops or empties database data. `segs`: simple commands with the separator
/// that ended each; `whole`: the command with its heredoc bodies; `read`: reads a file the command feeds a client.
pub(super) fn db_drop(
    segs: &[(Vec<String>, String)],
    whole: &str,
    read: &mut dyn FnMut(&str) -> Script,
) -> Option<String> {
    (0..segs.len())
        .find_map(|k| segment_db(segs, k, whole, read))
        .map(|what| {
            format!(
                "drops or empties database data ({what}). Approve if you meant to; check which database the command points at first."
            )
        })
}

/// The approval reason when the command deletes cloud resources. `command`: the command text (for `TF_CLI_ARGS=`
/// assignments, which aren't words of the simple command).
pub(super) fn cloud_delete(segs: &[(Vec<String>, String)], command: &str) -> Option<String> {
    segs.iter()
        .find_map(|(seg, _)| {
            let (tool, args) = tool_words(seg);
            iac(tool, args, command).or_else(|| match provider(tool, args) {
                Some((what, false)) => Some(what),
                _ => None,
            })
        })
        .map(|what| {
            format!(
                "deletes cloud resources ({what}). Approve if you meant to; a plan or dry run shows what it would delete."
            )
        })
}

/// The block reason when the command flushes a Redis or Valkey database.
pub(super) fn flush_block(
    segs: &[(Vec<String>, String)],
    whole: &str,
    read: &mut dyn FnMut(&str) -> Script,
) -> Option<String> {
    (0..segs.len()).find_map(|k| {
        let (name, lang) = client(&segs[k].0)?;
        if lang != Lang::Redis {
            return None;
        }
        let (texts, _) = client_texts(segs, k, whole, lang, read);
        let found = texts
            .iter()
            .find_map(|t| FLUSH.find(t).map(|m| m.as_str().to_ascii_uppercase()))?;
        Some(format!(
            "deletes every key in a Redis or Valkey database ({name}: {found}); shared test containers hold other repositories' keys. Delete your own key prefix with SCAN and UNLINK, or run it yourself."
        ))
    })
}

/// What simple command `k` does to database data, as `client: what`.
fn segment_db(
    segs: &[(Vec<String>, String)],
    k: usize,
    whole: &str,
    read: &mut dyn FnMut(&str) -> Script,
) -> Option<String> {
    let seg = &segs[k].0;
    let (tool, args) = tool_words(seg);
    if let Some(w) = wipe_command(tool, args) {
        return Some(w);
    }
    if let Some((what, true)) = provider(tool, args) {
        return Some(what);
    }
    let (name, lang) = client(seg)?;
    let args = &seg[1..];
    if name == "bq" && last_bool(args, &["--dry_run", "--dryrun"], false) == Some(true) {
        return None;
    }
    let (texts, too_big) = client_texts(segs, k, whole, lang, read);
    if matches!(name, "mysql" | "mariadb")
        && local_test(name, args)
        && texts.iter().all(|t| names_test_dbs_only(t))
    {
        return None;
    }
    let found = texts.iter().find_map(|t| match lang {
        Lang::Sql => sql_loss(t),
        Lang::Js => js_loss(t),
        // Flushes are blocked by `flush_block`.
        Lang::Redis => None,
    });
    match (found, too_big) {
        (Some(f), _) => Some(format!("{name}: {f}")),
        (None, Some(f)) => Some(format!(
            "{name}: {f} is over {} KiB, too big to check",
            MAX_SCRIPT / 1024
        )),
        (None, None) => None,
    }
}

/// The database client `seg` runs and the language it reads (`psql`, `clickhouse client`, `bq query`).
fn client(seg: &[String]) -> Option<(&str, Lang)> {
    let v = verb(seg);
    let has = |w: &str| seg[1..].iter().any(|a| a == w);
    let lang = match v {
        "mysql" | "mariadb" | "psql" | "sqlcmd" | "snowsql" | "clickhouse-client" | "sqlite3"
        | "duckdb" | "cqlsh" => Lang::Sql,
        "clickhouse" if has("client") || has("local") => Lang::Sql,
        "snow" | "cockroach" | "dolt" if has("sql") => Lang::Sql,
        "bq" if has("query") => Lang::Sql,
        "turso" if has("shell") => Lang::Sql,
        // D1 runs on the local dev copy unless --remote.
        "wrangler"
            if has("execute")
                && last_bool(&seg[1..], &["--remote"], true) == Some(true)
                && !help(&seg[1..], &["--help", "-h"]) =>
        {
            Lang::Sql
        }
        "mongosh" | "mongo" => Lang::Js,
        "redis-cli" | "valkey-cli" => Lang::Redis,
        _ => return None,
    };
    Some((v, lang))
}

/// The texts a client call runs: its arguments, what reaches its stdin (a pipe from echo, printf or cat, a
/// redirect, a heredoc, a here-string), the files it names, and the files those include. Also the first file too
/// big to read.
fn client_texts(
    segs: &[(Vec<String>, String)],
    k: usize,
    whole: &str,
    lang: Lang,
    read: &mut dyn FnMut(&str) -> Script,
) -> (Vec<String>, Option<String>) {
    let seg = &segs[k].0;
    let mut texts: Vec<String> = seg[1..].to_vec();
    let mut files: Vec<String> = Vec::new();
    let heredoc = |s: &[String]| {
        s.iter()
            .any(|w| w.starts_with("<<") && !w.starts_with("<<<"))
    };
    for (i, a) in seg.iter().enumerate().skip(1) {
        if a == "<" {
            files.extend(seg.get(i + 1).cloned());
        } else if a == "<<<" {
            texts.extend(seg.get(i + 1).cloned());
        } else if let Some(s) = a.strip_prefix("<<<") {
            texts.push(s.to_string());
        } else {
            files.extend(named_files(a, lang));
        }
    }
    let mut fed = heredoc(seg);
    let mut j = k;
    while j > 0 && matches!(segs[j - 1].1.as_str(), "|" | "|&") {
        let up = &segs[j - 1].0;
        fed |= heredoc(up);
        match verb(up) {
            "echo" | "printf" | "print" => texts.push(up[1..].join(" ")),
            "cat" => files.extend(
                up[1..]
                    .iter()
                    .filter(|a| !a.starts_with('-') && !a.starts_with('<'))
                    .cloned(),
            ),
            _ => {}
        }
        j -= 1;
    }
    if fed {
        texts.push(whole.to_string());
    }
    let mut too_big = None;
    let mut read_count = 0;
    let mut next = 0;
    loop {
        while let Some(f) = files.pop() {
            if read_count >= MAX_FILES {
                break;
            }
            read_count += 1;
            match read(&f) {
                Script::Text(t, _) => texts.push(t),
                Script::TooBig(f) => {
                    too_big.get_or_insert(f);
                }
                Script::Skip => {}
            }
        }
        if next >= texts.len() || read_count >= MAX_FILES {
            break;
        }
        files.extend(
            INCLUDE
                .captures_iter(&texts[next])
                .map(|c| c[1].to_string()),
        );
        next += 1;
    }
    (texts, too_big)
}

/// Files an argument names that a client runs: `x.sql`, `--file=x.sql`, `-fx.sql`, `-i a.sql,b.sql`; `.js` for Mongo.
fn named_files(arg: &str, lang: Lang) -> Vec<String> {
    let value = match arg.rsplit_once('=') {
        Some((_, v)) if arg.starts_with('-') => v,
        _ if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 2 => {
            arg.get(2..).unwrap_or("")
        }
        _ => arg,
    };
    value
        .split(',')
        .filter(|f| {
            let f = f.to_ascii_lowercase();
            f.ends_with(".sql") || f.ends_with(".cql") || (lang == Lang::Js && f.ends_with(".js"))
        })
        .map(str::to_string)
        .collect()
}

/// Whether a mysql call points at the shared local test container: host 127.0.0.1, port 3307, and a database whose
/// name ends `_test` (`-D`, `--database`, else the first operand).
fn local_test(name: &str, args: &[String]) -> bool {
    let (host, port, operands, db) = mysql_options(args);
    let db = if name == "mysqladmin" {
        let at = operands.iter().position(|o| drop_word(o));
        at.and_then(|i| operands.get(i + 1)).cloned()
    } else {
        db.or_else(|| operands.first().cloned())
    };
    host.as_deref() == Some("127.0.0.1")
        && port.as_deref() == Some("3307")
        && db.is_some_and(|d| test_db(&d))
}

fn test_db(name: &str) -> bool {
    name.len() > "_test".len() && name.ends_with("_test")
}

/// Whether every database the text switches to or drops is a test one (`_test`).
fn names_test_dbs_only(text: &str) -> bool {
    let (code, _) = strip(text, false);
    NAMES_DB.captures_iter(&code).all(|c| test_db(&c[1]))
}

/// mysql's `-h`/`--host`, `-P`/`--port`, `-D`/`--database` values and its operands.
fn mysql_options(args: &[String]) -> (Option<String>, Option<String>, Vec<String>, Option<String>) {
    let (mut host, mut port, mut db) = (None, None, None);
    let mut operands = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut set = |key: &str, v: String| match key {
            "h" | "host" => host = Some(v),
            "P" | "port" => port = Some(v),
            "D" | "database" => db = Some(v),
            _ => {}
        };
        if a == "--" {
            operands.extend(args[i + 1..].iter().cloned());
            break;
        } else if let Some(long) = a.strip_prefix("--") {
            match long.split_once('=') {
                Some((k, v)) => set(k, v.to_string()),
                None if MYSQL_VALUE.contains(&long) => {
                    set(long, args.get(i + 1).cloned().unwrap_or_default());
                    i += 1;
                }
                None => {}
            }
        } else if let Some(short) = a.strip_prefix('-').filter(|s| !s.is_empty()) {
            let letter = &short[..short.chars().next().map_or(0, char::len_utf8)];
            if "hPDuSe".contains(letter) {
                let glued = &short[letter.len()..];
                if glued.is_empty() {
                    set(letter, args.get(i + 1).cloned().unwrap_or_default());
                    i += 1;
                } else {
                    set(letter, glued.to_string());
                }
            }
        } else {
            operands.push(a.to_string());
        }
        i += 1;
    }
    (host, port, operands, db)
}

/// mysqladmin's `drop` command, which it also takes abbreviated (`dr`, `dro`) and in any case.
fn drop_word(w: &str) -> bool {
    w.len() >= 2 && "drop".starts_with(&w.to_ascii_lowercase())
}

/// Commands that wipe a database by design, as `tool what`.
fn wipe_command(tool: &str, args: &[String]) -> Option<String> {
    let first_task = |tasks: &dyn Fn(&str) -> bool| {
        args.iter()
            .find(|a| tasks(a))
            .map(|t| format!("{tool} {t}"))
    };
    if args.iter().any(|a| a == "--help" || a == "--version") {
        return None;
    }
    match tool {
        "dropdb" => Some("dropdb".into()),
        "mysqladmin" => {
            let (_, _, operands, _) = mysql_options(args);
            (operands.iter().any(|o| drop_word(o)) && !local_test(tool, args))
                .then(|| "mysqladmin drop".into())
        }
        "artisan" => first_task(&|a| {
            matches!(
                a,
                "db:wipe" | "migrate:fresh" | "migrate:reset" | "migrate:refresh"
            )
        }),
        "rails" | "rake" => first_task(&|a| {
            a.starts_with("db:drop")
                || matches!(
                    a,
                    "db:reset"
                        | "db:migrate:reset"
                        | "db:schema:load"
                        | "db:purge"
                        | "db:truncate_all"
                        | "db:seed:replant"
                )
        }),
        "console" | "symfony" => {
            first_task(&|a| matches!(a, "doctrine:database:drop" | "doctrine:schema:drop"))
        }
        "prisma" => {
            let pos: Vec<&str> = positional(args);
            if pos.starts_with(&["migrate", "reset"]) {
                Some("prisma migrate reset".into())
            } else if pos.starts_with(&["db", "push"]) && args.iter().any(|a| a == "--force-reset")
            {
                Some("prisma db push --force-reset".into())
            } else {
                None
            }
        }
        "supabase" => positional(args)
            .starts_with(&["db", "reset"])
            .then(|| "supabase db reset".into()),
        "bq" => args.iter().any(|a| a == "rm").then(|| "bq rm".into()),
        _ => None,
    }
}

fn positional(args: &[String]) -> Vec<&str> {
    args.iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect()
}

/// The tool a simple command runs behind a package runner (`npx cdk`, `pnpm exec prisma`, `bundle exec rails`,
/// `php artisan`), and its arguments.
fn tool_words(seg: &[String]) -> (&str, &[String]) {
    let mut i = 0;
    while i < seg.len() {
        match pyfs::basename(&seg[i]) {
            "npx" | "pnpx" | "bunx" => i += 1,
            "pnpm" | "yarn" | "bun" => {
                i += 1;
                if seg
                    .get(i)
                    .is_some_and(|w| matches!(w.as_str(), "exec" | "dlx" | "x" | "run"))
                {
                    i += 1;
                }
            }
            "bundle" if seg.get(i + 1).is_some_and(|w| w == "exec") => i += 2,
            "php"
                if seg
                    .get(i + 1)
                    .is_some_and(|w| matches!(pyfs::basename(w), "artisan" | "console")) =>
            {
                i += 1
            }
            _ => break,
        }
        while seg.get(i).is_some_and(|w| w.starts_with('-')) {
            i += 1;
        }
    }
    match seg.get(i) {
        Some(t) => (pyfs::basename(t), &seg[i + 1..]),
        None => ("", &[]),
    }
}

/// The last value of a boolean flag: `NAME` alone is true, `NAME=v` as Go and Python CLIs parse it (`true`/`false`,
/// `1`/`0`, `t`/`f`, `yes`/`no`, any case); a value that doesn't parse counts as `unparsed`. None if absent.
fn last_bool(args: &[String], names: &[&str], unparsed: bool) -> Option<bool> {
    let mut v = None;
    for a in args {
        if a == "--" {
            break;
        }
        for n in names {
            if a == n {
                v = Some(true);
            } else if let Some(x) = a.strip_prefix(n).and_then(|r| r.strip_prefix('=')) {
                v = Some(match x.to_ascii_lowercase().as_str() {
                    "true" | "1" | "t" | "yes" => true,
                    "false" | "0" | "f" | "no" => false,
                    _ => unparsed,
                });
            }
        }
    }
    v
}

fn help(args: &[String], names: &[&str]) -> bool {
    last_bool(args, names, false) == Some(true)
}

/// The first operand (the subcommand) and the words after it; `value_opts` take the next word as their value.
fn subcommand<'a>(args: &'a [String], value_opts: &[&str]) -> (&'a str, &'a [String]) {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if value_opts.contains(&a) {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            return (a, &args[i + 1..]);
        }
        i += 1;
    }
    ("", &[])
}

/// Infrastructure-as-code destroys, as `tool what`.
fn iac(tool: &str, args: &[String], command: &str) -> Option<String> {
    match tool {
        "terraform" | "tofu" | "terragrunt" => {
            let (mut sub, mut rest) = subcommand(args, &["-chdir"]);
            if tool == "terragrunt" && matches!(sub, "run-all" | "run") {
                (sub, rest) = subcommand(rest, &[]);
            }
            if help(rest, &["-help", "--help", "-h"]) {
                return None;
            }
            match sub {
                "destroy" | "destroy-all" => Some(format!("{tool} destroy")),
                "apply" | "apply-all" => {
                    // TF_CLI_ARGS go before the command line's own flags, so those win.
                    let destroy = last_bool(rest, &["-destroy", "--destroy"], true)
                        .unwrap_or_else(|| env_destroy(command));
                    destroy.then(|| format!("{tool} apply -destroy"))
                }
                _ => None,
            }
        }
        "pulumi" => {
            let (sub, rest) = pulumi_subcommand(args);
            if help(args, &["--help", "-h"]) {
                return None;
            }
            match sub {
                "destroy" | "down" | "dn" => (last_bool(rest, &["--preview-only"], false)
                    != Some(true))
                .then(|| "pulumi destroy".into()),
                "stack" => matches!(subcommand(rest, &[]).0, "rm" | "remove")
                    .then(|| "pulumi stack rm".into()),
                _ => None,
            }
        }
        "cdk" | "sst" | "serverless" | "sls" => {
            let want = if tool == "cdk" { "destroy" } else { "remove" };
            (subcommand(args, &[]).0 == want && !help(args, &["--help", "-h"]))
                .then(|| format!("{tool} {want}"))
        }
        _ => None,
    }
}

/// Whether a `TF_CLI_ARGS=` or `TF_CLI_ARGS_apply=` assignment in the command turns `-destroy` on.
fn env_destroy(command: &str) -> bool {
    TF_ENV.captures_iter(command).any(|c| {
        let value = c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3));
        let words: Vec<String> = value
            .map_or("", |m| m.as_str())
            .split_whitespace()
            .map(str::to_string)
            .collect();
        last_bool(&words, &["-destroy", "--destroy"], true) == Some(true)
    })
}

/// pulumi's subcommand, skipping global options and their values (`-C dir`, `-v 3`, `-Qv3`, `--cwd=dir`).
fn pulumi_subcommand(args: &[String]) -> (&str, &[String]) {
    const LONG_VALUE: &[&str] = &[
        "--cwd",
        "--verbose",
        "--color",
        "--tracing",
        "--profiling",
        "--memprofilerate",
        "--otel-traces",
    ];
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a.starts_with("--") {
            if LONG_VALUE.contains(&a) {
                i += 1;
            }
        } else if let Some(short) = a.strip_prefix('-') {
            // A value letter takes the rest of the word, or the next word when it ends the word.
            if let Some(at) = short.find(['C', 'v']) {
                if at + 1 == short.len() {
                    i += 1;
                }
            }
        } else {
            return (a, &args[i + 1..]);
        }
        i += 1;
    }
    ("", &[])
}

/// Provider CLI deletes, as `tool what`, and whether they delete a database.
fn provider(tool: &str, args: &[String]) -> Option<(String, bool)> {
    match tool {
        "aws" => aws(args),
        "gcloud" | "az" => {
            if help(args, &["--help", "-h"]) {
                return None;
            }
            let path = command_path(args, &["delete", "help"])?;
            if path.last() == Some(&"help") {
                return None;
            }
            let db = tool == "gcloud"
                && path.contains(&"sql")
                && (path.contains(&"instances") || path.contains(&"databases"));
            Some((format!("{tool} {}", path.join(" ")), db))
        }
        "wrangler" | "fly" | "flyctl" | "railway" | "kamal" => {
            let (hits, helps): (&[&str], &[&str]) = match tool {
                "wrangler" => (&["delete"], &["--help", "-h"]),
                "fly" | "flyctl" => (&["destroy"], &["--help", "-h"]),
                "railway" => (&["down", "delete"], &["--help", "-h"]),
                _ => (&["remove"], &["--help"]),
            };
            if help(args, helps)
                || (tool == "wrangler" && last_bool(args, &["--dry-run"], false) == Some(true))
            {
                return None;
            }
            let path = command_path(args, hits)?;
            Some((format!("{tool} {}", path.join(" ")), false))
        }
        _ => None,
    }
}

/// The command words (`compute instances delete`) up to the first of `hits`, if one comes before the arguments.
fn command_path<'a>(args: &'a [String], hits: &[&str]) -> Option<Vec<&'a str>> {
    let mut path = Vec::new();
    for a in args {
        if a.starts_with('-') {
            continue;
        }
        if PATH_WORD.is_match(a) {
            path.push(a.as_str());
            if hits.contains(&a.as_str()) {
                return Some(path);
            }
            if path.len() >= 6 {
                return None;
            }
        } else if !path.is_empty() {
            return None;
        }
    }
    None
}

/// `aws SERVICE OPERATION` that deletes, as `aws service operation`, and whether it deletes a database.
fn aws(args: &[String]) -> Option<(String, bool)> {
    let mut pos: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() && pos.len() < 3 {
        let a = args[i].as_str();
        if a.starts_with('-') {
            if AWS_VALUE.contains(&a) {
                i += 1;
            }
        } else {
            pos.push(a);
        }
        i += 1;
    }
    let (service, op) = (*pos.first()?, *pos.get(1)?);
    if pos.get(2) == Some(&"help") {
        return None;
    }
    // It prints a request template and exits; a value it doesn't know is an error, which runs nothing either.
    if args.iter().any(|a| {
        a == "--generate-cli-skeleton"
            || a.strip_prefix("--generate-cli-skeleton=")
                .is_some_and(|v| matches!(v, "input" | "output" | "yaml-input"))
    }) {
        return None;
    }
    if service == "ec2" {
        let dry = args.iter().rev().find_map(|a| match a.as_str() {
            "--dry-run" => Some(true),
            "--no-dry-run" => Some(false),
            _ => None,
        });
        if dry == Some(true) {
            return None;
        }
    }
    let deletes = ["delete-", "terminate-", "remove-", "deregister-"]
        .iter()
        .any(|p| op.starts_with(p))
        || (service == "s3"
            && !args.iter().any(|a| a == "--dryrun")
            && (op == "rb" || (op == "rm" && args.iter().any(|a| a == "--recursive"))));
    if !deletes {
        return None;
    }
    let db = matches!(
        (service, op),
        ("rds", "delete-db-instance" | "delete-db-cluster") | ("dynamodb", "delete-table")
    ) || (service == "timestream-write" && op.starts_with("delete-"));
    Some((format!("aws {service} {op}"), db))
}

/// What a piece of SQL does that loses data, if anything.
fn sql_loss(sql: &str) -> Option<String> {
    let (code, strings) = strip(sql, false);
    if let Some(found) = statement_loss(&code) {
        return Some(found);
    }
    if DYNAMIC.is_match(&code) {
        return strings
            .iter()
            .find_map(|s| statement_loss(&strip(s, false).0));
    }
    None
}

fn statement_loss(code: &str) -> Option<String> {
    for r in [&*DROP, &*TRUNCATE, &*ALTER_DROP] {
        if let Some(m) = r.find(code) {
            return Some(snippet(m.as_str()));
        }
    }
    for m in DELETE.find_iter(code) {
        // EXPLAIN alone plans the statement; EXPLAIN ANALYZE runs it.
        if code[..m.start()]
            .trim_end()
            .to_ascii_lowercase()
            .ends_with("explain")
        {
            continue;
        }
        match where_state(&code[m.end()..]) {
            Where::Missing => return Some(format!("{} with no WHERE", snippet(m.as_str()))),
            Where::AlwaysTrue => {
                return Some(format!(
                    "{} with a WHERE that is always true",
                    snippet(m.as_str())
                ));
            }
            Where::Filters => {}
        }
    }
    None
}

#[derive(Debug, PartialEq, Eq)]
enum Where {
    Missing,
    AlwaysTrue,
    Filters,
}

/// The `WHERE` of the `DELETE` whose table ends just before `rest`: its clauses run to a `;`, a `)` that closes
/// beyond it (a CTE) or the next statement.
fn where_state(rest: &str) -> Where {
    let is = |t: &str, w: &str| t.eq_ignore_ascii_case(w);
    let mut depth = 0usize;
    // After WHERE: OR groups of AND atoms, each atom its tokens.
    let mut cond: Option<Vec<Vec<Vec<&str>>>> = None;
    for t in TOKEN.find_iter(rest).take(MAX_TOKENS).map(|m| m.as_str()) {
        let end = match t {
            "(" => {
                depth += 1;
                false
            }
            ")" if depth == 0 => true,
            ")" => {
                depth -= 1;
                false
            }
            _ => depth == 0 && (t == ";" || STOP.iter().any(|s| is(t, s))),
        };
        if end {
            break;
        }
        match cond.as_mut() {
            None => {
                if depth == 0 && is(t, "where") {
                    cond = Some(vec![vec![Vec::new()]]);
                }
            }
            Some(groups) => {
                if depth == 0 && is(t, "or") {
                    groups.push(vec![Vec::new()]);
                } else if let Some(group) = groups.last_mut() {
                    if depth == 0 && is(t, "and") {
                        group.push(Vec::new());
                    } else if let Some(atom) = group.last_mut() {
                        atom.push(t);
                    }
                }
            }
        }
    }
    match cond {
        None => Where::Missing,
        Some(groups) if groups.iter().any(|g| g.iter().all(|a| atom_true(a))) => Where::AlwaysTrue,
        Some(_) => Where::Filters,
    }
}

/// `true`, `NOT false`, a non-zero number, or `x = x`.
fn atom_true(atom: &[&str]) -> bool {
    let lower: Vec<String> = atom.iter().map(|t| t.to_ascii_lowercase()).collect();
    let words: Vec<&str> = lower.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["true"] | ["not", "false"] => true,
        [n] => n.parse::<i64>().is_ok_and(|v| v != 0),
        [l, "=", r] => l == r,
        _ => false,
    }
}

/// What a piece of Mongo shell code does that loses data, if anything.
fn js_loss(js: &str) -> Option<String> {
    let (code, _) = strip(js, true);
    let m = MONGO.find(&code)?;
    let s = m.as_str();
    Some(
        if s.contains("dropDatabase") {
            "dropDatabase()"
        } else if s.contains("deleteMany") {
            "deleteMany({})"
        } else if s.contains("remove") {
            "remove({})"
        } else if s.contains("runCommand") {
            "runCommand({drop})"
        } else {
            "drop()"
        }
        .to_string(),
    )
}

/// The code of `text` with comments removed and each quoted string replaced by a short hash of its contents (equal
/// strings stay equal), and the strings' contents. SQL drops `--` and `/* */` comments but keeps what MySQL runs
/// inside `/*! */` and MariaDB inside `/*M! */`; `js` drops `//` and `/* */`. A quote with no end is read as code,
/// and so is every later quote of that kind (keeps the scan linear).
fn strip(text: &str, js: bool) -> (String, Vec<String>) {
    let c: Vec<char> = text.chars().collect();
    let mut code = String::with_capacity(text.len());
    let mut strings = Vec::new();
    let mut open_ended: Vec<char> = Vec::new();
    let mut i = 0;
    while i < c.len() {
        let ch = c[i];
        let next = c.get(i + 1).copied();
        let line_comment = if js {
            ch == '/' && next == Some('/')
        } else {
            ch == '-' && next == Some('-')
        };
        if line_comment {
            while i < c.len() && c[i] != '\n' && !(js && c[i] == '\r') {
                i += 1;
            }
            code.push(' ');
            continue;
        }
        if ch == '/' && next == Some('*') {
            let mut j = i + 2;
            let bang = match (c.get(j), c.get(j + 1)) {
                (Some('!'), _) => 1,
                (Some('M'), Some('!')) => 2,
                _ => 0,
            };
            if !js && bang > 0 {
                j += bang;
                while j < c.len() && c[j].is_ascii_digit() {
                    j += 1;
                }
                i = j;
            } else {
                while j + 1 < c.len() && !(c[j] == '*' && c[j + 1] == '/') {
                    j += 1;
                }
                i = (j + 2).min(c.len());
            }
            code.push(' ');
            continue;
        }
        if matches!(ch, '\'' | '"' | '`') && !open_ended.contains(&ch) {
            let mut j = i + 1;
            let mut s = String::new();
            let mut closed = false;
            while j < c.len() {
                if c[j] == '\\' && ch != '`' && j + 1 < c.len() {
                    s.push(c[j + 1]);
                    j += 2;
                } else if c[j] == ch && c.get(j + 1) == Some(&ch) {
                    s.push(ch);
                    j += 2;
                } else if c[j] == ch {
                    closed = true;
                    break;
                } else {
                    s.push(c[j]);
                    j += 1;
                }
            }
            if closed {
                code.push_str(&format!("'h{:x}'", fnv(&s)));
                strings.push(s);
                i = j + 1;
                continue;
            }
            open_ended.push(ch);
        }
        code.push(ch);
        i += 1;
    }
    (code, strings)
}

fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// A matched statement for the reason: one line, at most 60 characters.
fn snippet(s: &str) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    match one.char_indices().nth(60) {
        Some((at, _)) => format!("{}…", &one[..at]),
        None => one,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn patterns_compile() {
        let _ = (
            &*DROP,
            &*TRUNCATE,
            &*ALTER_DROP,
            &*DELETE,
            &*DYNAMIC,
            &*TOKEN,
            &*INCLUDE,
            &*MONGO,
            &*FLUSH,
            &*NAMES_DB,
            &*TF_ENV,
            &*PATH_WORD,
        );
    }

    #[test]
    fn sql_statements_that_lose_data() {
        for (sql, want) in [
            ("DROP TABLE users", "DROP TABLE users"),
            ("drop table if exists users;", "drop table if exists users"),
            ("SELECT 1; DROP SCHEMA public CASCADE", "DROP SCHEMA public"),
            (
                "DROP MATERIALIZED VIEW summary",
                "DROP MATERIALIZED VIEW summary",
            ),
            ("TRUNCATE users, orders", "TRUNCATE users,"),
            ("truncate table ds.t", "truncate table ds.t"),
            (
                "ALTER TABLE users DROP COLUMN email",
                "ALTER TABLE users DROP COLUMN email",
            ),
            (
                "ALTER TABLE t DROP PARTITION p0, p1",
                "ALTER TABLE t DROP PARTITION p0",
            ),
            ("DELETE FROM users", "DELETE FROM users with no WHERE"),
            ("DELETE u FROM users u", "DELETE u FROM users with no WHERE"),
            (
                "delete from users where 1=1",
                "delete from users with a WHERE that is always true",
            ),
            (
                "DELETE FROM users WHERE id = 5 OR 1 = 1",
                "DELETE FROM users with a WHERE that is always true",
            ),
            (
                "DELETE FROM users WHERE 'a' = 'a'",
                "DELETE FROM users with a WHERE that is always true",
            ),
            (
                "DELETE FROM users WHERE true",
                "DELETE FROM users with a WHERE that is always true",
            ),
            (
                "DELETE FROM users WHERE NOT false",
                "DELETE FROM users with a WHERE that is always true",
            ),
            (
                "DELETE FROM users\nSELECT COUNT(*) FROM users WHERE loaded = 1",
                "DELETE FROM users with no WHERE",
            ),
            (
                "WITH d AS (DELETE FROM users RETURNING *) SELECT 1",
                "DELETE FROM users with no WHERE",
            ),
            ("/*! DROP TABLE users */", "DROP TABLE users"),
            ("/*M!100100 DROP TABLE users */", "DROP TABLE users"),
            ("SELECT 'a\\'' ; DROP TABLE users", "DROP TABLE users"),
            ("SELECT E'\\''; DROP TABLE users; --'", "DROP TABLE users"),
            ("SELECT 1#'\n; DROP TABLE users;", "DROP TABLE users"),
            ("DO $$ BEGIN DROP TABLE users; END $$", "DROP TABLE users"),
            ("EXEC sp_executesql N'DROP TABLE users'", "DROP TABLE users"),
            (
                "EXPLAIN ANALYZE DELETE FROM users",
                "DELETE FROM users with no WHERE",
            ),
            (
                "SET @s = 'DELETE FROM users'; PREPARE p FROM @s",
                "DELETE FROM users with no WHERE",
            ),
        ] {
            assert_eq!(sql_loss(sql).as_deref(), Some(want), "{sql}");
        }
    }

    #[test]
    fn sql_that_keeps_data() {
        for sql in [
            "SELECT * FROM users",
            "DELETE FROM t WHERE id = 1",
            "delete from t where id in (select id from old) and 1 = 1",
            "DELETE FROM users WHERE 1=1 AND id = 5",
            "SELECT 'DROP TABLE users'",
            "-- DROP TABLE users\nSELECT 1",
            "/* DROP TABLE users */ SELECT 1",
            "SELECT TRUNCATE(1.5, 0)",
            "SELECT drop_table FROM t",
            "EXPLAIN DELETE FROM users",
            "DROP TEMPORARY TABLE t",
            "UPDATE t SET a = 1 WHERE id = 2",
            "INSERT INTO t VALUES ('DELETE FROM x')",
        ] {
            assert_eq!(sql_loss(sql), None, "{sql}");
        }
    }

    #[test]
    fn strip_stays_linear_on_unclosed_quotes() {
        let hostile = "'\\".repeat(100_000);
        let (code, strings) = strip(&hostile, false);
        assert!(strings.is_empty());
        assert_eq!(code.chars().count(), hostile.chars().count());
    }

    #[test]
    fn mongo_calls_that_lose_data() {
        for (js, want) in [
            ("db.dropDatabase()", Some("dropDatabase()")),
            (
                "db.getSiblingDB(\"prod\").dropDatabase()",
                Some("dropDatabase()"),
            ),
            ("db.users.drop()", Some("drop()")),
            ("db.users.deleteMany({})", Some("deleteMany({})")),
            ("db.users.remove({ })", Some("remove({})")),
            (
                "db.users.bulkWrite([{deleteMany: {filter: {}}}])",
                Some("deleteMany({})"),
            ),
            (
                "db.runCommand({drop: \"users\"})",
                Some("runCommand({drop})"),
            ),
            ("// harmless\rdb.dropDatabase()", Some("dropDatabase()")),
            ("// db.dropDatabase()", None),
            ("print(\"db.dropDatabase()\")", None),
            ("db.users.deleteMany({a: 1})", None),
            ("db.users.dropIndex(\"email_1\")", None),
        ] {
            assert_eq!(js_loss(js).as_deref(), want, "{js}");
        }
    }

    #[test]
    fn later_flags_win() {
        assert_eq!(
            last_bool(&w("--preview-only"), &["--preview-only"], false),
            Some(true)
        );
        assert_eq!(
            last_bool(
                &w("--preview-only --preview-only=false"),
                &["--preview-only"],
                false
            ),
            Some(false)
        );
        assert_eq!(
            last_bool(&w("-destroy=true"), &["-destroy"], true),
            Some(true)
        );
        assert_eq!(
            last_bool(&w("-destroy=bogus"), &["-destroy"], true),
            Some(true)
        );
        assert_eq!(
            last_bool(&w("-destroy -destroy=0"), &["-destroy"], true),
            Some(false)
        );
        assert_eq!(last_bool(&w("-destroyer"), &["-destroy"], true), None);
        assert_eq!(last_bool(&w("-- -destroy"), &["-destroy"], true), None);
    }

    #[test]
    fn iac_destroys() {
        let tf = |s: &str, env: &str| iac(verb(&w(s)), &w(s)[1..], env);
        assert_eq!(
            tf("terraform destroy", ""),
            Some("terraform destroy".into())
        );
        assert_eq!(
            tf("terraform -chdir=x destroy -auto-approve", ""),
            Some("terraform destroy".into())
        );
        assert_eq!(
            tf("tofu -chdir envs/dev apply -destroy", ""),
            Some("tofu apply -destroy".into())
        );
        assert_eq!(
            tf("terraform apply -destroy=true", ""),
            Some("terraform apply -destroy".into())
        );
        assert_eq!(tf("terraform apply -destroy=false", ""), None);
        assert_eq!(tf("terraform apply", ""), None);
        assert_eq!(tf("terraform plan -destroy", ""), None);
        assert_eq!(tf("terraform destroy -help", ""), None);
        assert_eq!(
            tf("terragrunt run-all destroy", ""),
            Some("terragrunt destroy".into())
        );
        assert_eq!(
            tf(
                "terraform apply",
                "TF_CLI_ARGS_apply='--destroy --auto-approve' terraform apply"
            ),
            Some("terraform apply -destroy".into())
        );
        assert_eq!(
            tf(
                "terraform apply -destroy=false",
                "TF_CLI_ARGS=-destroy terraform apply -destroy=false"
            ),
            None
        );
        assert_eq!(
            tf(
                "terraform apply",
                "TF_CLI_ARGS_plan=-destroy terraform apply"
            ),
            None
        );
        assert_eq!(
            tf("pulumi destroy --yes", ""),
            Some("pulumi destroy".into())
        );
        assert_eq!(
            tf("pulumi -Qv 3 destroy", ""),
            Some("pulumi destroy".into())
        );
        assert_eq!(tf("pulumi -C/repo dn", ""), Some("pulumi destroy".into()));
        assert_eq!(tf("pulumi destroy --preview-only", ""), None);
        assert_eq!(
            tf("pulumi destroy --preview-only --preview-only=false", ""),
            Some("pulumi destroy".into())
        );
        assert_eq!(
            tf("pulumi destroy --help --help=false", ""),
            Some("pulumi destroy".into())
        );
        assert_eq!(tf("pulumi destroy --help", ""), None);
        assert_eq!(
            tf("pulumi stack rm dev", ""),
            Some("pulumi stack rm".into())
        );
        assert_eq!(tf("pulumi up", ""), None);
        assert_eq!(tf("cdk destroy", ""), Some("cdk destroy".into()));
        assert_eq!(
            tf("serverless remove --stage dev", ""),
            Some("serverless remove".into())
        );
    }

    #[test]
    fn provider_deletes() {
        let p = |s: &str| {
            let seg = w(s);
            let (tool, args) = tool_words(&seg);
            provider(tool, args)
        };
        let cloud = |s: &str| Some((s.to_string(), false));
        assert_eq!(
            p("aws ec2 terminate-instances --instance-ids i-1"),
            cloud("aws ec2 terminate-instances")
        );
        assert_eq!(
            p("aws --region us-east-1 ec2 delete-vpc --vpc-id v"),
            cloud("aws ec2 delete-vpc")
        );
        assert_eq!(
            p("aws ec2 terminate-instances --dry-run --instance-ids i-1"),
            None
        );
        assert_eq!(
            p("aws ec2 terminate-instances --dry-run --no-dry-run"),
            cloud("aws ec2 terminate-instances")
        );
        assert_eq!(
            p("aws rds delete-db-instance --dry-run"),
            Some(("aws rds delete-db-instance".into(), true))
        );
        assert_eq!(
            p("aws ec2 terminate-instances --generate-cli-skeleton"),
            None
        );
        assert_eq!(
            p("aws ec2 terminate-instances --generate-cli-skeleton=bogus"),
            cloud("aws ec2 terminate-instances")
        );
        assert_eq!(p("aws ec2 terminate-instances help"), None);
        assert_eq!(p("aws s3 ls s3://b"), None);
        assert_eq!(p("aws s3 rb s3://b --force"), cloud("aws s3 rb"));
        assert_eq!(p("aws s3 rm s3://b/key"), None);
        assert_eq!(p("aws s3 rm s3://b --recursive"), cloud("aws s3 rm"));
        assert_eq!(p("aws s3 rm s3://b --recursive --dryrun"), None);
        assert_eq!(
            p("aws dynamodb delete-table --table-name t"),
            Some(("aws dynamodb delete-table".into(), true))
        );
        assert_eq!(p("gcloud compute instances list"), None);
        assert_eq!(
            p("gcloud compute instances delete vm1 --zone z"),
            cloud("gcloud compute instances delete")
        );
        assert_eq!(
            p("gcloud --account a@b.c spanner instances delete prod"),
            cloud("gcloud spanner instances delete")
        );
        assert_eq!(p("gcloud sql instances delete prod --help"), None);
        assert_eq!(
            p("gcloud sql databases delete app"),
            Some(("gcloud sql databases delete".into(), true))
        );
        assert_eq!(p("az group delete -n prod -y"), cloud("az group delete"));
        assert_eq!(p("wrangler delete api"), cloud("wrangler delete"));
        assert_eq!(p("wrangler delete --dry-run"), None);
        assert_eq!(
            p("fly apps destroy my-app --yes"),
            cloud("fly apps destroy")
        );
        assert_eq!(p("railway down"), cloud("railway down"));
        assert_eq!(p("kamal remove -h web1"), cloud("kamal remove"));
    }

    #[test]
    fn wipe_commands() {
        let wipe = |s: &str| {
            let seg = w(s);
            let (tool, args) = tool_words(&seg);
            wipe_command(tool, args)
        };
        assert_eq!(wipe("dropdb app").as_deref(), Some("dropdb"));
        assert_eq!(wipe("dropdb --help"), None);
        assert_eq!(wipe("prisma migrate reset --help"), None);
        assert_eq!(
            wipe("mysqladmin -f dro app").as_deref(),
            Some("mysqladmin drop")
        );
        assert_eq!(wipe("mysqladmin -h127.0.0.1 -P3307 drop app_test"), None);
        assert_eq!(
            wipe("mysqladmin -h127.0.0.1 -P3307 drop app"),
            Some("mysqladmin drop".into())
        );
        assert_eq!(
            wipe("php artisan migrate:fresh --seed").as_deref(),
            Some("artisan migrate:fresh")
        );
        assert_eq!(wipe("php artisan migrate").as_deref(), None);
        assert_eq!(
            wipe("bundle exec rails db:drop:_unsafe").as_deref(),
            Some("rails db:drop:_unsafe")
        );
        assert_eq!(wipe("bin/rails db:migrate"), None);
        assert_eq!(
            wipe("php bin/console doctrine:database:drop --force").as_deref(),
            Some("console doctrine:database:drop")
        );
        assert_eq!(
            wipe("npx prisma migrate reset --force").as_deref(),
            Some("prisma migrate reset")
        );
        assert_eq!(wipe("pnpm prisma migrate dev"), None);
        assert_eq!(
            wipe("supabase db reset --linked").as_deref(),
            Some("supabase db reset")
        );
        assert_eq!(
            wipe("bq --project_id p rm -f -t ds.t").as_deref(),
            Some("bq rm")
        );
    }

    #[test]
    fn local_test_container() {
        assert!(local_test(
            "mysql",
            &w("-h127.0.0.1 -P3307 -uroot app_test")
        ));
        assert!(!local_test(
            "mysql",
            &w("--host=localhost --port 3307 -D app_test")
        ));
        assert!(local_test(
            "mysql",
            &w("-h 127.0.0.1 -P 3307 -u root app_feature_test -e x")
        ));
        assert!(!local_test("mysql", &w("-h127.0.0.1 -P3306 app_test")));
        assert!(!local_test("mysql", &w("-h127.0.0.1 -P3307 app")));
        assert!(!local_test("mysql", &w("-h10.0.0.5 -P3307 app_test")));
        assert!(!local_test("mysql", &w("-P3307 app_test")));
        assert!(!local_test("mysql", &w("-h127.0.0.1 -P3307 _test")));
        assert!(names_test_dbs_only("DROP DATABASE app_test; USE app_test"));
        assert!(!names_test_dbs_only("USE prod; DROP TABLE users"));
    }

    #[test]
    fn files_named_by_arguments() {
        assert_eq!(named_files("drop.sql", Lang::Sql), vec!["drop.sql"]);
        assert_eq!(
            named_files("--file=x/drop.SQL", Lang::Sql),
            vec!["x/drop.SQL"]
        );
        assert_eq!(named_files("-fdrop.sql", Lang::Sql), vec!["drop.sql"]);
        assert_eq!(
            named_files("seed.sql,drop.sql", Lang::Sql),
            vec!["seed.sql", "drop.sql"]
        );
        assert!(named_files("wipe.js", Lang::Sql).is_empty());
        assert_eq!(named_files("wipe.js", Lang::Js), vec!["wipe.js"]);
    }
}
