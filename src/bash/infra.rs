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
//!   and wipes by other tools (`manage.py flush`, `atlas clusters delete`, `atlas schema clean`, `dbmate drop`,
//!   `mix ecto.drop`, `flyway clean`, `liquibase drop-all`, `mongorestore --drop`, `pg_restore --clean`, `heroku
//!   pg:reset`, `neonctl|pscale|turso|supabase` project and database deletes) ask too.
//!   MySQL on the shared local test container (127.0.0.1, port 3307, a database ending `_test`) doesn't; `localhost`
//!   doesn't count, as mysql then uses its socket, not the container's port.
//! - Redis and Valkey `FLUSHALL`/`FLUSHDB` are blocked, not asked (`flush_block`): the shared local test containers
//!   hold other repositories' keys, and a production cache can't take it either.
//! - Cloud (`cloud_delete`): IaC destroys (`terraform|tofu|terragrunt destroy`, `apply -destroy`, also through
//!   `TF_CLI_ARGS`; `pulumi destroy`, `pulumi stack rm`, `cdk destroy`, `sst remove`, `serverless remove`) and
//!   provider deletes (`aws … delete-*|terminate-*|remove-*|deregister-*`, `aws s3 rb`, `gcloud|az … delete`,
//!   `az account subscription cancel`, `wrangler … delete`, `fly … destroy`, `railway down`, `kamal remove`,
//!   `doctl … delete`, `heroku apps:destroy`, `fastly|modal … delete`). Dry runs and help don't: `plan -destroy`,
//!   `pulumi destroy --preview-only`, `aws ec2 … --dry-run`, `--generate-cli-skeleton`, `--help`; later flags win.

use std::cell::OnceCell;
use std::sync::LazyLock;

use regex::Regex;

use super::held_values::{Held, NOTHING};
use super::scripts::{MAX_SCRIPT, Script};
use super::{context, pyfs, re};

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
    re(
        r"(?i)\b(?:use|connect|drop\s+(?:database|schema)(?:\s+if\s+exists)?)\s+[`'\x22]?((?:\$\{\w+\}|[\w$-])+)",
    )
});
/// A `for NAME in WORD…; do` loop: group 1 the name, group 2 its word list.
static FOR_LIST: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?:^|[;&|(\s])for\s+([A-Za-z_]\w*)\s+in\s+([^;\n]*?)\s*(?:;|\n)\s*do\b"));
/// A table named with its database (`FROM app.users`, `TRUNCATE TABLE `app`.`t``): group 1 is the database.
static QUALIFIED_DB: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(?:from|into|join|update|table|truncate)\s+(?:table\s+)?`?((?:\$\{\w+\}|[\w$])+)`?\.`?\w",
    )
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
pub(super) const AWS_VALUE: &[&str] = &[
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
    // Read once, and only when a client needs them.
    let names = OnceCell::new();
    (0..segs.len())
        .find_map(|k| segment_db(segs, k, whole, &names, read))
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
                Some(_) if tool == "aws" && aws_local_test(args, command) => None,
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
    names: &OnceCell<Names>,
    read: &mut dyn FnMut(&str) -> Script,
) -> Option<String> {
    let seg = &segs[k].0;
    let (tool, args) = tool_words(seg);
    if let Some(w) = wipe_command(tool, args) {
        if framework_on_local_test(tool, args, seg, whole, read)
            || tool == "mysqladmin"
                && local_test(tool, args, names.get_or_init(|| Names::of(whole, read)))
        {
            return None;
        }
        return Some(w);
    }
    if let Some((what, true)) = provider(tool, args) {
        if tool == "aws" && aws_local_test(args, whole) {
            return None;
        }
        return Some(what);
    }
    let (name, lang) = client(seg)?;
    let args = &seg[1..];
    if name == "bq" && last_bool(args, &["--dry_run", "--dryrun"], false) == Some(true) {
        return None;
    }
    let (texts, too_big) = client_texts(segs, k, whole, lang, read);
    if matches!(name, "mysql" | "mariadb") {
        let names = names.get_or_init(|| Names::of(whole, read));
        // Redirections (`< dump.sql`, `2>&1`, `2>/dev/null`) are the shell's, not the client's options or database:
        // the descriptor number the lexer leaves in front of the operator goes too.
        let no_fd: Vec<String> = args
            .iter()
            .enumerate()
            .filter(|(i, w)| {
                !(w.chars().all(|c| c.is_ascii_digit())
                    && args
                        .get(i + 1)
                        .is_some_and(|n| !n.is_empty() && n.chars().all(|c| "<>&".contains(c))))
            })
            .map(|(_, w)| w.clone())
            .collect();
        let args = &super::strip_redirs(&no_fd);
        let (_, _, operands, db) = mysql_options(args);
        let no_default = db.is_none() && operands.is_empty();
        // A file too big to read whole is scanned for the databases it names (`big_sql_names`).
        let big = match &too_big {
            None => Some((true, false)),
            Some((_, path)) => big_sql_names(path, names),
        };
        // With no default database, some text must name a test one.
        if let Some((big_test_only, big_named)) = big {
            if local_test(name, args, names)
                && big_test_only
                && texts.iter().all(|t| names_test_dbs_only(t, names, false))
                && (!no_default
                    || big_named
                    || texts.iter().any(|t| names_test_dbs_only(t, names, true)))
            {
                return None;
            }
        }
    }
    let found = texts.iter().find_map(|t| match lang {
        Lang::Sql => sql_loss(t),
        Lang::Js => js_loss(t),
        // Flushes are blocked by `flush_block`.
        Lang::Redis => None,
    });
    match (found, too_big) {
        (Some(f), _) => Some(format!("{name}: {f}")),
        (None, Some((f, _))) => Some(format!(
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
) -> (Vec<String>, Option<(String, std::path::PathBuf)>) {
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
                Script::TooBig(f, path) => {
                    too_big.get_or_insert((f, path));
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

/// Values the command gives a name once, as plain text (`S=app_test`, `export S='app_test'`); names given a value
/// twice, or one the shell builds (`$x`, `$(…)`, backticks), are left out.
pub(super) fn plain_vars(command: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, Option<String>)> = Vec::new();
    for (name, raw) in super::shellvals::assignments(command) {
        let v = raw
            .strip_prefix('\'')
            .and_then(|r| r.strip_suffix('\''))
            .or_else(|| raw.strip_prefix('"').and_then(|r| r.strip_suffix('"')))
            .unwrap_or(&raw);
        let v = (!v.contains(['$', '`', '"', '\'', '\\'])).then(|| v.to_string());
        match out.iter_mut().find(|(n, _)| *n == name) {
            Some(slot) if slot.1 != v => slot.1 = None,
            Some(_) => {}
            None => out.push((name, v)),
        }
    }
    out.into_iter().filter_map(|(n, v)| Some((n, v?))).collect()
}

/// The command's plain variables (`plain_vars`) plus the ones a container command passes in with `-e NAME=value` /
/// `--env NAME=value` (`docker exec -e DB_PORT=3307 app php artisan …`), and every name it assigns at all. A name given
/// two different values counts as assigned but unknown. Rust only.
pub(super) fn env_vars(command: &str) -> (Vec<(String, String)>, Vec<String>) {
    static ENV_FLAG: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r#"(?:^|\s)(?:-e|--env)(?:\s+|=)(['"]?)([A-Z_][A-Z0-9_]*)=([^\s'"$`\\]*)(['"]?)(?:\s|$)"#,
        )
    });
    let mut vars = plain_vars(command);
    let mut assigned: Vec<String> = super::shellvals::assignments(command)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    let containers = ["docker", "podman", "nerdctl", "compose", "sail"]
        .iter()
        .any(|w| command.contains(w));
    if containers {
        let mut bad: Vec<String> = Vec::new();
        for c in ENV_FLAG.captures_iter(command) {
            let (name, value) = (c[2].to_string(), c[3].to_string());
            if c[1] != c[4] {
                bad.push(name.clone());
            }
            assigned.push(name.clone());
            match vars.iter().find(|(n, _)| *n == name) {
                Some((_, v)) if *v != value => bad.push(name),
                Some(_) => {}
                None => vars.push((name, value)),
            }
        }
        vars.retain(|(n, _)| !bad.contains(n));
    }
    (vars, assigned)
}

/// The word lists of the command's `for NAME in WORD…; do` loops, as plain text; a list with a word the shell
/// expands (`$x`, `$(…)`, a glob, quotes inside) is left out, and so is a name looped over twice with different lists.
pub(super) fn loop_lists(command: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Option<Vec<String>>)> = Vec::new();
    for c in FOR_LIST.captures_iter(command) {
        let words: Option<Vec<String>> = c[2]
            .split_whitespace()
            .map(|w| {
                let w = w
                    .strip_prefix('\'')
                    .and_then(|r| r.strip_suffix('\''))
                    .or_else(|| w.strip_prefix('"').and_then(|r| r.strip_suffix('"')))
                    .unwrap_or(w);
                (!w.contains(['$', '`', '"', '\'', '\\', '*', '?', '[', '{']))
                    .then(|| w.to_string())
            })
            .collect();
        let words = words.filter(|w| !w.is_empty());
        // A name looped over again counts only when both lists are the same words (`for d in a b` to create, then
        // to drop).
        match out.iter_mut().find(|(n, _)| *n == c[1]) {
            Some(slot) if slot.1.is_some() && slot.1 == words => {}
            Some(slot) => slot.1 = None,
            None => out.push((c[1].to_string(), words)),
        }
    }
    out.into_iter().filter_map(|(n, w)| Some((n, w?))).collect()
}

/// Every value the names in a command may hold where they are used (`held_values`).
#[derive(Default)]
pub(super) struct Names(Held);

/// An expansion in text: a name, or what stands in the braces.
static EXPANSION: LazyLock<Regex> =
    LazyLock::new(|| re(r"\$(?:([A-Za-z_]\w*)|\{([^{}]*)\}|[\d@*#?!$-])?"));

impl Names {
    pub(super) fn of(command: &str, read: &mut dyn FnMut(&str) -> Script) -> Self {
        Names(Held::of(command, read))
    }

    /// Every value a word may take; None when one of its expansions isn't known, or there are too many.
    fn values(&self, word: &str) -> Option<Vec<String>> {
        const MAX: usize = 64;
        let mut all = vec![String::new()];
        let mut from = 0;
        for c in EXPANSION.captures_iter(word) {
            let at = c.get(0)?;
            let name = c.get(1).or_else(|| c.get(2))?.as_str();
            // A name the command never sets (`${P}_test`) is a mistake to look at, not an empty one.
            let values = self.0.values(name).filter(|v| {
                **v != [String::new()] || at.as_str() == NOTHING || self.0.given(name).is_some()
            })?;
            if all.len() * values.len() > MAX {
                return None;
            }
            let before = &word[from..at.start()];
            all = all
                .iter()
                .flat_map(|a| values.iter().map(move |v| format!("{a}{before}{v}")))
                .collect();
            from = at.end();
        }
        Some(all.into_iter().map(|a| a + &word[from..]).collect())
    }

    /// Whether every value the word may take is `value`.
    fn always(&self, word: &str, value: &str) -> bool {
        self.values(word)
            .is_some_and(|all| all.iter().all(|v| v == value))
    }

    /// Whether every value the word may take names a test database; `empty`: some may be nothing.
    fn test_db(&self, word: &str, empty: bool) -> bool {
        self.values(word).is_some_and(|all| {
            all.iter().all(|v| test_db(v) || empty && v.is_empty())
                && (word == NOTHING || all.iter().any(|v| test_db(v)))
        })
    }

    /// Whether `value`, the one the command's text gives `name`, is what `name` holds: nothing else the command runs
    /// (`read`, `eval`, a sourced file) may give it another. One test database for another is fine.
    fn keeps(&self, name: &str, value: &str) -> bool {
        self.0.given(name).is_none_or(|all| {
            all.is_some_and(|all| {
                all.iter()
                    .all(|v| v == value || test_db(v) && test_db(value))
            })
        })
    }

    /// The command's own values (`env_vars`) that hold.
    fn env_vars(&self, command: &str) -> (Vec<(String, String)>, Vec<String>) {
        let (mut vars, assigned) = env_vars(command);
        vars.retain(|(n, v)| self.keeps(n, v));
        (vars, assigned)
    }
}

/// Whether a mysql call points at the shared local test container: host 127.0.0.1, port 3307, and no default
/// database or one whose name ends `_test` (`-D`, `--database`, else the first operand; mysqladmin: the one it
/// drops). Values the command sets (`-D "$S"` after `S=app_test`, or each word of `for S in a_test b_test`) count.
fn local_test(name: &str, args: &[String], names: &Names) -> bool {
    let (host, port, operands, db) = mysql_options(args);
    // The client reads MYSQL_HOST and MYSQL_TCP_PORT when the command line gives none.
    let host = host.or_else(|| Some("$MYSQL_HOST".into()));
    let port = port.or_else(|| Some("$MYSQL_TCP_PORT".into()));
    // `localhost` means the socket, unless `--protocol=TCP` sends it to the port.
    let tcp = args.iter().enumerate().any(|(i, a)| {
        a.strip_prefix("--protocol=")
            .or_else(|| {
                (a == "--protocol")
                    .then(|| args.get(i + 1).map(String::as_str))
                    .flatten()
            })
            .is_some_and(|v| v.eq_ignore_ascii_case("tcp"))
    });
    let db = if name == "mysqladmin" {
        let at = operands.iter().position(|o| drop_word(o));
        match at.and_then(|i| operands.get(i + 1)) {
            Some(d) => Some(d.clone()),
            None => return false,
        }
    } else {
        db.or_else(|| operands.first().cloned())
    };
    // An unquoted `$M` may hold options, another host among them.
    let one_word = |o: &String| {
        !o.starts_with('$')
            || names.values(o).is_some_and(|all| {
                all.iter()
                    .all(|v| !v.starts_with('-') && !v.contains(char::is_whitespace))
            })
    };
    if !operands.iter().all(one_word) {
        return false;
    }
    let h = host.as_deref().unwrap_or("");
    (names.always(h, "127.0.0.1")
        || names.always(h, "host.docker.internal")
        || (tcp && names.always(h, "localhost")))
        && names.always(port.as_deref().unwrap_or(""), "3307")
        // An empty name is no database, unless the word after it takes its place.
        && db.is_none_or(|d| names.test_db(&d, operands.last() == Some(&d) || operands.is_empty()))
}

/// Whether a framework wipe (`artisan migrate:fresh`, `rails db:drop`, `prisma migrate reset`, ...) runs against the
/// shared local test container by settings the command itself gives, so it needn't ask. Either a `DATABASE_URL` (or
/// `--url`/`--database-url`) of `mysql://…@127.0.0.1:3307/<name>_test`, or, for artisan, the connection's variables:
/// `DB_PORT=3307` and `DB_DATABASE=<name>_test` (`<CONN>_…` for `--database=<conn>`), its `_HOST` unset or
/// `127.0.0.1`, no `_SOCKET` or `_URL` of its own, and every `…_DATABASE` the command sets ending `_test`. A variable
/// given two values counts as unknown. Cloud and Postgres wipes are not covered: the shared container is MySQL.
/// Rust only.
fn framework_on_local_test(
    tool: &str,
    args: &[String],
    seg: &[String],
    whole: &str,
    read: &mut dyn FnMut(&str) -> Script,
) -> bool {
    const FRAMEWORKS: &[&str] = &[
        "artisan",
        "rails",
        "rake",
        "console",
        "symfony",
        "prisma",
        "manage.py",
        "django-admin",
        "python",
        "python3",
        "dbmate",
        "mix",
        "flyway",
        "liquibase",
        "sequelize",
        "sequelize-cli",
        "typeorm",
        "typeorm-ts-node-commonjs",
        "typeorm-ts-node-esm",
    ];
    if !FRAMEWORKS.contains(&tool) {
        return false;
    }
    let (vars, assigned) = Names::of(whole, read).env_vars(whole);
    let flag = |names: &[&str]| -> Option<String> {
        args.iter().enumerate().find_map(|(i, a)| {
            names.iter().find_map(|n| {
                a.strip_prefix(&format!("{n}="))
                    .map(str::to_string)
                    .or_else(|| (a == n).then(|| args.get(i + 1).cloned()).flatten())
            })
        })
    };
    let cmd_var = |name: &str| vars.iter().find(|(n, _)| n == name).map(|(_, v)| v.clone());
    // Rails: the environment's entry in config/database.yml decides on its own (`rails_test_config`).
    if matches!(tool, "rails" | "rake") && !assigned.iter().any(|n| n == "DATABASE_URL") {
        let env = cmd_var("RAILS_ENV").or_else(|| {
            (tool == "rails")
                .then(|| flag(&["-e", "--environment"]))
                .flatten()
        });
        if let Some(env) = env {
            let root = seg
                .iter()
                .find(|w| pyfs::basename(w) == tool && w.contains('/'))
                .map(|w| pyfs::dirname(&pyfs::dirname(w)))
                .filter(|d| !d.is_empty())
                .unwrap_or_else(|| ".".into());
            return rails_test_config(&root, &env, &cmd_var, read);
        }
    }
    // Laravel: `--env=X` or `APP_ENV=X` loads `.env.X` next to artisan; its DB keys count after the command's own.
    let mut file_vars: Vec<(String, String)> = Vec::new();
    let mut file_unknown: Vec<String> = Vec::new();
    if tool == "artisan" {
        if let Some(env) = flag(&["--env"]).or_else(|| cmd_var("APP_ENV")) {
            let dir = seg
                .iter()
                .find(|w| pyfs::basename(w) == "artisan" && w.contains('/'))
                .map(|w| pyfs::dirname(w))
                .unwrap_or_else(|| ".".into());
            let file = if dir == "." {
                format!(".env.{env}")
            } else {
                format!("{dir}/.env.{env}")
            };
            match read(&file) {
                Script::Text(text, _) => (file_vars, file_unknown) = env_file_db_keys(&text),
                // Without it Laravel reads `.env`, which the guard doesn't read.
                _ => return false,
            }
        }
    }
    // A name assigned but not as one plain value (twice, or built by the shell): unknown.
    let value = |name: &str| -> Option<Option<String>> {
        match vars.iter().find(|(n, _)| n == name) {
            Some((_, v)) => Some(Some(v.clone())),
            None if assigned.iter().any(|n| n == name) => None,
            None if file_unknown.iter().any(|n| n == name) => None,
            None => Some(
                file_vars
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| v.clone()),
            ),
        }
    };
    // Every `…_DATABASE` set to a plain value is a test one; any set otherwise is unknown.
    let all_set_dbs_test = assigned
        .iter()
        .filter(|n| n.ends_with("_DATABASE"))
        .all(|n| value(n).flatten().is_some_and(|v| test_db(&v)));
    if !all_set_dbs_test {
        return false;
    }
    let url = flag(&["--url", "--database-url", "-u"]).or_else(|| value("DATABASE_URL").flatten());
    if let Some(u) = url {
        return local_test_url(&u);
    }
    if value("DATABASE_URL").is_none() {
        return false;
    }
    if tool != "artisan" {
        return false;
    }
    // The default connection reads DB_*; another driver (`DB_CONNECTION=sqlite`) can't be checked here, except an
    // in-memory sqlite database, which lives in the test process only.
    if flag(&["--database"]).is_none() {
        match value("DB_CONNECTION") {
            None => return false,
            Some(Some(c)) if c == "sqlite" => {
                return value("DB_DATABASE") == Some(Some(":memory:".into()));
            }
            Some(Some(c)) if !matches!(c.as_str(), "mysql" | "mariadb") => return false,
            _ => {}
        }
    }
    let conn = flag(&["--database"]).map_or_else(|| "DB".to_string(), |c| c.to_ascii_uppercase());
    let get = |suffix: &str| value(&format!("{conn}_{suffix}"));
    let (Some(port), Some(db), Some(host), Some(socket), Some(url)) = (
        get("PORT"),
        get("DATABASE"),
        get("HOST"),
        get("SOCKET"),
        get("URL"),
    ) else {
        return false;
    };
    port.as_deref() == Some("3307")
        && db.is_some_and(|d| test_db(&d))
        && host.is_none_or(|h| h == "127.0.0.1" || h == "host.docker.internal")
        && socket.is_none()
        && url.is_none_or(|u| local_test_url(&u))
}

/// The database keys of a dotenv file (`…_HOST`, `…_PORT`, `…_DATABASE`, `…_SOCKET`, `…_URL`, `DB_CONNECTION`), plain
/// values only, and the names of those whose value it builds (`${OTHER}`, `$X`): unknown. Nothing else is kept, and the
/// values never leave this check. Rust only.
pub(super) fn env_file_db_keys(text: &str) -> (Vec<(String, String)>, Vec<String>) {
    let (mut vars, mut unknown) = (Vec::new(), Vec::new());
    for line in text.lines() {
        let line = line.trim();
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let wanted = k == "DB_CONNECTION"
            || ["_HOST", "_PORT", "_DATABASE", "_SOCKET", "_URL"]
                .iter()
                .any(|s| k.ends_with(s));
        if !wanted
            || !k
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            continue;
        }
        let v = v.trim();
        let v = if let Some(q) = v
            .strip_prefix('"')
            .and_then(|r| r.split_once('"'))
            .map(|(a, _)| a)
        {
            q.to_string()
        } else if let Some(q) = v
            .strip_prefix('\'')
            .and_then(|r| r.split_once('\''))
            .map(|(a, _)| a)
        {
            q.to_string()
        } else {
            v.split(" #").next().unwrap_or("").trim().to_string()
        };
        if v.contains('$') {
            unknown.push(k.to_string());
        } else {
            vars.retain(|(n, _): &(String, String)| n != k);
            vars.push((k.to_string(), v));
        }
    }
    (vars, unknown)
}

/// Whether a test dotenv file holds nothing secret-looking, so loading it can't put a secret in Claude's context.
/// Fails closed: a line that isn't `KEY=value` (comments, blank lines and `export` aside), a value the loader expands
/// (`$X`), a non-empty value under a key named like a secret (`KEY`, `SECRET`, `TOKEN`, `PASSWORD`/`PASSWD`/`PWD`,
/// `PRIVATE`, `CREDENTIAL`, `AUTH`, `SALT`, `SIGNATURE`, `CERT`) unless it is a placeholder (`root`, `secret`,
/// `password`, `test`, ...), a known token shape (`sk_live_`, `AKIA`, `ghp_`, `xoxb-`, `-----BEGIN`, a JWT, ...), a URL
/// with a password in it, or a long random-looking value. Rust only.
pub(super) fn env_file_safe(text: &str) -> bool {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?:^|[^A-Za-z0-9])(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}|\b(?:AKIA|ASIA)[A-Z0-9]{12,}|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_|\bxox[abprs]-|\bAIza[0-9A-Za-z_-]{20,}|-----BEGIN|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.|\bglpat-|\bnpm_[A-Za-z0-9]{20,}|\bhf_[A-Za-z0-9]{20,}|\bSG\.[A-Za-z0-9_-]{16,}",
        )
    });
    static URL_PASSWORD: LazyLock<Regex> = LazyLock::new(|| re(r"://[^/@:\s]+:([^@/\s]+)@"));
    const SECRET_WORDS: &[&str] = &[
        "KEY",
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PWD",
        "PRIVATE",
        "CREDENTIAL",
        "AUTH",
        "SALT",
        "SIGNATURE",
        "CERT",
    ];
    const PLACEHOLDERS: &[&str] = &[
        "root", "secret", "password", "pass", "test", "testing", "null", "none", "changeme",
        "example", "dummy", "fake", "xxx",
    ];
    let placeholder = |v: &str| PLACEHOLDERS.contains(&v.to_ascii_lowercase().as_str());
    let random_looking = |v: &str| {
        if v.len() < 20 || v.contains(['/', ' ']) {
            return false;
        }
        let classes = [
            v.chars().any(|c| c.is_ascii_lowercase()),
            v.chars().any(|c| c.is_ascii_uppercase()),
            v.chars().any(|c| c.is_ascii_digit()),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        let mut counts = std::collections::HashMap::new();
        for c in v.chars() {
            *counts.entry(c).or_insert(0usize) += 1;
        }
        let n = v.chars().count() as f64;
        let entropy: f64 = counts
            .values()
            .map(|&k| {
                let p = k as f64 / n;
                -p * p.log2()
            })
            .sum();
        classes >= 2 && entropy >= 3.5
    };
    for line in text.lines() {
        let line = line.trim();
        let line = line.strip_prefix("export ").unwrap_or(line).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return false;
        };
        let k = k.trim();
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return false;
        }
        let v = v.trim();
        let v = if let Some(q) = v
            .strip_prefix('"')
            .and_then(|r| r.split_once('"'))
            .map(|(a, _)| a)
        {
            q
        } else if let Some(q) = v
            .strip_prefix('\'')
            .and_then(|r| r.split_once('\''))
            .map(|(a, _)| a)
        {
            q
        } else {
            v.split(" #").next().unwrap_or("").trim()
        };
        if v.is_empty() {
            continue;
        }
        if v.contains('$') || v.contains('`') {
            return false;
        }
        let upper = k.to_ascii_uppercase();
        if SECRET_WORDS.iter().any(|w| upper.contains(w)) && !placeholder(v) {
            return false;
        }
        if TOKEN.is_match(v) || random_looking(v) {
            return false;
        }
        if URL_PASSWORD
            .captures(v)
            .is_some_and(|c| !placeholder(&c[1]))
        {
            return false;
        }
    }
    true
}

/// Whether a file name is one of the test dotenv names a loader may load once its contents pass `env_file_safe`.
pub(super) fn test_env_name(file: &str) -> bool {
    matches!(
        pyfs::basename(file),
        ".env.test" | ".env.testing" | ".env.ci"
    )
}

/// A value in the YAML subset `config/database.yml` uses: a scalar, a mapping, or something the guard doesn't read.
#[derive(Clone)]
enum Yaml {
    Scalar(String),
    Map(Vec<(String, Yaml)>),
    Unknown,
}

impl Yaml {
    fn get(&self, key: &str) -> Option<&Yaml> {
        match self {
            Yaml::Map(m) => m.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

/// Parses the YAML subset a Rails `database.yml` uses: `key: value`, nested blocks by indent, `&anchor`, `*alias` and
/// `<<: *alias` merges (explicit keys win), comments, quoted scalars. Lists and flow collections read as `Unknown`.
/// Rust only.
fn parse_yaml_subset(text: &str) -> Yaml {
    let lines: Vec<(usize, &str)> = text
        .lines()
        .map(|l| (l.len() - l.trim_start().len(), l.trim_end()))
        .filter(|(_, l)| {
            let t = l.trim_start();
            !t.is_empty() && !t.starts_with('#') && t != "---"
        })
        .collect();
    let mut anchors: Vec<(String, Yaml)> = Vec::new();
    fn block(
        lines: &[(usize, &str)],
        i: &mut usize,
        indent: usize,
        anchors: &mut Vec<(String, Yaml)>,
    ) -> Yaml {
        let mut merged: Vec<(String, Yaml)> = Vec::new();
        let mut own: Vec<(String, Yaml)> = Vec::new();
        while *i < lines.len() {
            let (ind, raw) = lines[*i];
            if ind < indent {
                break;
            }
            if ind > indent {
                return Yaml::Unknown;
            }
            let t = raw.trim_start();
            if t.starts_with("- ") || t == "-" {
                return Yaml::Unknown;
            }
            let Some((k, v)) = t.split_once(':') else {
                return Yaml::Unknown;
            };
            let k = k.trim().trim_matches(['"', '\'']).to_string();
            let v = v.split(" #").next().unwrap_or("").trim();
            *i += 1;
            if k == "<<" {
                let Some(name) = v.strip_prefix('*') else {
                    return Yaml::Unknown;
                };
                match anchors
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, y)| y.clone())
                {
                    Some(Yaml::Map(m)) => merged.extend(m),
                    _ => return Yaml::Unknown,
                }
                continue;
            }
            let (anchor, v) = match v.strip_prefix('&') {
                Some(r) => {
                    let (name, rest) = r.split_once(' ').unwrap_or((r, ""));
                    (Some(name.to_string()), rest.trim())
                }
                None => (None, v),
            };
            let value = if v.is_empty() {
                let child = lines.get(*i).map(|(n, _)| *n).unwrap_or(0);
                if child > indent {
                    block(lines, i, child, anchors)
                } else {
                    Yaml::Scalar(String::new())
                }
            } else if let Some(name) = v.strip_prefix('*') {
                anchors
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, y)| y.clone())
                    .unwrap_or(Yaml::Unknown)
            } else if v.starts_with(['[', '{', '|', '>']) {
                Yaml::Unknown
            } else {
                let unq = v
                    .strip_prefix('"')
                    .and_then(|r| r.strip_suffix('"'))
                    .or_else(|| v.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')))
                    .unwrap_or(v);
                Yaml::Scalar(unq.to_string())
            };
            if let Some(a) = anchor {
                anchors.push((a, value.clone()));
            }
            own.push((k, value));
        }
        merged.extend(own);
        Yaml::Map(merged)
    }
    let mut i = 0;
    let first = lines.first().map(|(n, _)| *n).unwrap_or(0);
    block(&lines, &mut i, first, &mut anchors)
}

/// A `database.yml` scalar with its ERB resolved from the command's own variables: `<%= ENV["X"] %>`,
/// `<%= ENV.fetch("X") { "d" } %>`, `<%= ENV.fetch("X", "d") %>`, `<%= ENV["X"] || "d" %>`. None for other ERB, or
/// a variable the command doesn't set with no literal default.
fn erb_value(v: &str, var: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    static ERB: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r#"^<%=\s*ENV(?:\[\s*['"](\w+)['"]\s*\]|\.fetch\(\s*['"](\w+)['"]\s*(?:,\s*['"]?([^'")]*)['"]?\s*)?\))\s*(?:\{\s*['"]?([^'"}]*)['"]?\s*\}|\|\|\s*['"]?([^'"%]*?)['"]?)?\s*%>$"#,
        )
    });
    if !v.contains("<%") {
        return Some(v.to_string());
    }
    let c = ERB.captures(v.trim())?;
    let name = c.get(1).or_else(|| c.get(2))?.as_str();
    var(name).or_else(|| {
        c.get(3)
            .or_else(|| c.get(4))
            .or_else(|| c.get(5))
            .map(|m| m.as_str().trim().to_string())
    })
}

/// Whether the `env` entry of `<root>/config/database.yml` points only at the shared local test MySQL: each
/// configuration (one, or every one of a multi-database entry) a `url` that `local_test_url` accepts, or adapter
/// `mysql2`/`trilogy`/`mysql`, host `127.0.0.1` or `host.docker.internal`, port 3307, a `_test` database and no socket.
/// Rust only.
fn rails_test_config(
    root: &str,
    env: &str,
    var: &dyn Fn(&str) -> Option<String>,
    read: &mut dyn FnMut(&str) -> Script,
) -> bool {
    let file = if root == "." {
        "config/database.yml".to_string()
    } else {
        format!("{root}/config/database.yml")
    };
    let Script::Text(text, _) = read(&file) else {
        return false;
    };
    let yaml = parse_yaml_subset(&text);
    let Some(entry) = yaml.get(env) else {
        return false;
    };
    let scalar = |cfg: &Yaml, key: &str| -> Option<Option<String>> {
        match cfg.get(key) {
            None => Some(None),
            Some(Yaml::Scalar(v)) => erb_value(v, var).map(Some),
            Some(_) => None,
        }
    };
    let one = |cfg: &Yaml| -> bool {
        let get = |k: &str| scalar(cfg, k);
        if let Some(Some(u)) = get("url") {
            return local_test_url(&u);
        }
        let (Some(adapter), Some(host), Some(port), Some(db), Some(socket), Some(None)) = (
            get("adapter"),
            get("host"),
            get("port"),
            get("database"),
            get("socket"),
            get("url"),
        ) else {
            return false;
        };
        adapter.is_some_and(|a| matches!(a.as_str(), "mysql2" | "trilogy" | "mysql"))
            && host.is_some_and(|h| h == "127.0.0.1" || h == "host.docker.internal")
            && port.as_deref() == Some("3307")
            && db.is_some_and(|d| test_db(&d))
            && socket.is_none_or(|s| s.is_empty())
    };
    match entry {
        Yaml::Map(m) if !m.is_empty() && m.iter().all(|(_, v)| matches!(v, Yaml::Map(_))) => {
            m.iter().all(|(_, v)| one(v))
        }
        Yaml::Map(_) => one(entry),
        _ => false,
    }
}

/// Whether a database URL is MySQL on 127.0.0.1:3307 with a `_test` database: `mysql://user:pw@127.0.0.1:3307/app_test`
/// (also `mysql2`, `mariadb`, `trilogy`, `mysqlx`, with query parameters after the name).
fn local_test_url(url: &str) -> bool {
    static URL: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(?:mysql|mysql2|mariadb|trilogy|mysqlx)://(?:[^@/]*@)?127\.0\.0\.1:3307/([A-Za-z0-9_$-]+)(?:\?.*)?$",
        )
    });
    URL.captures(url.trim()).is_some_and(|c| test_db(&c[1]))
}

/// For an SQL file too big to read whole (up to 64 MiB), read in 1 MiB pieces that overlap by 4 KiB: whether every
/// database it switches to, drops or names a table in is a test one, and whether it names one at all. None when it
/// can't be read or is bigger still. Rust only.
fn big_sql_names(path: &std::path::Path, names: &Names) -> Option<(bool, bool)> {
    use std::io::Read;
    const MAX: u64 = 64 * 1024 * 1024;
    const PIECE: usize = 1024 * 1024;
    const OVERLAP: usize = 4096;
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX {
        return None;
    }
    let mut f = std::fs::File::open(path).ok()?;
    let mut carry: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; PIECE];
    let (mut test_only, mut named) = (true, false);
    loop {
        if super::past_deadline() {
            return None;
        }
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        let mut piece = std::mem::take(&mut carry);
        piece.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&piece);
        test_only &= names_test_dbs_only(&text, names, false);
        named |= names_test_dbs_only(&text, names, true);
        if !test_only {
            return Some((false, named));
        }
        carry = piece[piece.len().saturating_sub(OVERLAP)..].to_vec();
    }
    Some((test_only, named))
}

/// A plain identifier (letters, digits, `_`) ending `_test`: no quote, `;`, space or `$` left in it.
fn test_db(name: &str) -> bool {
    name.len() > "_test".len()
        && name.ends_with("_test")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Whether every database the text switches to, drops or names a table in is a test one (`_test`), with the
/// command's own values put in; the read-only `information_schema` and `performance_schema` may be named too.
/// `needs_name`: with no default database, the text must name one.
fn names_test_dbs_only(text: &str, names: &Names, needs_name: bool) -> bool {
    // Each expansion stands as `$N$` while the SQL is read: `${p##*:}` holds what SQL takes for a comment.
    let mut expansions: Vec<String> = Vec::new();
    let marked = EXPANSION.replace_all(text, |c: &regex::Captures| {
        expansions.push(c[0].to_string());
        format!("${}$", expansions.len() - 1)
    });
    let word = |marked: &str| {
        let mut w = String::new();
        for (k, part) in marked.split('$').enumerate() {
            match part.parse::<usize>().ok().filter(|_| k % 2 == 1) {
                Some(n) => w.push_str(&expansions[n]),
                None => w.push_str(part),
            }
        }
        w
    };
    // Backtick-quoted names (`` `app_test` ``, `` \`app_test\` `` in a shell string) are names, not strings.
    let (code, _) = strip(&marked.replace("\\`", "").replace('`', ""), false);
    let mut named = false;
    let switched = NAMES_DB.captures_iter(&code).all(|c| {
        named = true;
        // With no name the statement fails, unless what follows is taken for one.
        let after = c.get(1).map_or("", |m| &code[m.end()..]).trim_start();
        names.test_db(&word(&c[1]), after.is_empty() || after.starts_with(';'))
    });
    let qualified = QUALIFIED_DB.captures_iter(&code).all(|c| {
        let db = word(&c[1]);
        named |= names.test_db(&db, false);
        names.values(&db).is_some_and(|all| {
            all.iter().all(|d| {
                test_db(d)
                    || matches!(
                        d.to_ascii_lowercase().as_str(),
                        "information_schema" | "performance_schema"
                    )
            })
        })
    });
    switched && qualified && (named || !needs_name)
}

/// The client's one-letter options without a value. `i`, `c` and `w` take one in `mysqladmin`, `p` and `#` may.
const MYSQL_SWITCHES: &[char] = &[
    'A', 'B', 'b', 'C', 'E', 'f', 'G', 'H', 'L', 'N', 'n', 'o', 'q', 'r', 's', 'T', 't', 'U', 'v',
    'W', 'X',
];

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
            // `-Ne SQL`, `-Nhfar`: letters that take no value may stand before one that does.
            let short = Some(short.trim_start_matches(MYSQL_SWITCHES))
                .filter(|s| !s.is_empty())
                .unwrap_or(short);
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
            (operands.iter().any(|o| drop_word(o)) && !local_test(tool, args, &Names::default()))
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
        // Django's `flush` empties every table; `reset_db` (django-extensions) drops the database.
        "manage.py" | "django-admin" => first_task(&|a| matches!(a, "flush" | "reset_db")),
        "python" | "python3" => {
            let rest = match args {
                [m, d, rest @ ..] if m == "-m" && d == "django" => rest,
                [f, rest @ ..] if pyfs::basename(f) == "manage.py" => rest,
                _ => return None,
            };
            rest.iter()
                .find(|a| matches!(a.as_str(), "flush" | "reset_db"))
                .map(|t| format!("django {t}"))
        }
        "atlas" => {
            let pos = positional(args);
            if pos.starts_with(&["schema", "clean"]) && !args.iter().any(|a| a == "--dry-run") {
                Some("atlas schema clean".into())
            } else {
                match pos.as_slice() {
                    [
                        kind @ ("clusters" | "cluster" | "serverless"),
                        op @ ("delete" | "rm"),
                        ..,
                    ] => Some(format!("atlas {kind} {op}")),
                    _ => None,
                }
            }
        }
        "dbmate" => positional(args)
            .contains(&"drop")
            .then(|| "dbmate drop".into()),
        "mix" => first_task(&|a| matches!(a, "ecto.drop" | "ecto.reset")),
        "flyway" => (positional(args).contains(&"clean")
            && !args
                .iter()
                .any(|a| a.eq_ignore_ascii_case("-cleanDisabled=true")))
        .then(|| "flyway clean".into()),
        "liquibase" => first_task(&|a| matches!(a, "drop-all" | "dropAll")),
        "sequelize" | "sequelize-cli" => first_task(&|a| a == "db:drop"),
        "typeorm" | "typeorm-ts-node-commonjs" | "typeorm-ts-node-esm" => {
            first_task(&|a| a == "schema:drop")
        }
        "neonctl" | "neon" => match positional(args).as_slice() {
            [
                kind @ ("projects" | "project" | "branches" | "branch"),
                op @ ("delete" | "reset"),
                ..,
            ] => Some(format!("{tool} {kind} {op}")),
            _ => None,
        },
        "pscale" => match positional(args).as_slice() {
            [
                kind @ ("database" | "db" | "branch"),
                op @ ("delete" | "rm"),
                ..,
            ] => Some(format!("pscale {kind} {op}")),
            _ => None,
        },
        "turso" => match positional(args).as_slice() {
            [kind @ ("db" | "group"), "destroy", ..] => Some(format!("turso {kind} destroy")),
            _ => None,
        },
        "heroku" => first_task(&|a| matches!(a, "pg:reset" | "pg:copy" | "pg:backups:restore"))
            .or_else(|| {
                // A data add-on (Postgres, Redis, …); a logging add-on holds nothing to lose.
                let data = args.iter().any(|a| {
                    let a = a.to_ascii_lowercase();
                    [
                        "postgres", "redis", "mysql", "mongo", "kafka", "cleardb", "jawsdb",
                    ]
                    .iter()
                    .any(|d| a.contains(d))
                });
                first_task(&|a| matches!(a, "addons:destroy" | "addons:remove")).filter(|_| data)
            }),
        "mongorestore" => (args.iter().any(|a| a == "--drop")
            && last_bool(args, &["--dryRun"], false) != Some(true))
        .then(|| "mongorestore --drop".into()),
        "pg_restore"
            if args.iter().any(|a| {
                a == "-d"
                    || a.starts_with("--dbname")
                    || (a.starts_with("-d") && !a.starts_with("--"))
            }) =>
        {
            args.iter()
                .take_while(|a| *a != "--")
                .any(|a| {
                    a == "--clean"
                        || (!a.starts_with("--")
                            && a.starts_with('-')
                            && a[1..]
                                .chars()
                                .take_while(|c| !"dfFIjLnNPStTUhp".contains(*c))
                                .any(|c| c == 'c'))
                })
                .then(|| "pg_restore --clean".into())
        }
        "firebase" => {
            first_task(&|a| matches!(a, "firestore:databases:delete" | "database:remove")).or_else(
                || {
                    // One document is a routine edit; a whole collection or every one is not.
                    let all = args
                        .iter()
                        .any(|a| matches!(a.as_str(), "--all-collections" | "-r" | "--recursive"));
                    first_task(&|a| a == "firestore:delete").filter(|_| all)
                },
            )
        }
        "cbt" => first_task(&|a| {
            matches!(
                a,
                "deletetable" | "deleteinstance" | "deleteallrows" | "deletefamily"
            )
        }),
        "databricks" => {
            let pos = positional(args);
            pos.windows(2)
                .find(|w| {
                    matches!(w[0], "catalogs" | "schemas" | "metastores" | "tables")
                        && w[1] == "delete"
                })
                .map(|w| format!("databricks {} delete", w[0]))
        }
        "doctl" => {
            let pos = positional(args);
            (pos.first() == Some(&"databases")
                && pos.iter().take(3).any(|w| matches!(*w, "delete" | "rm")))
            .then(|| "doctl databases delete".into())
        }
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
pub(super) fn tool_words(seg: &[String]) -> (&str, &[String]) {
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
pub(super) fn last_bool(args: &[String], names: &[&str], unparsed: bool) -> Option<bool> {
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

pub(super) fn help(args: &[String], names: &[&str]) -> bool {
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

/// Whether an `aws` delete goes to a local emulator (the shared `local-aws` stack) and only names test resources: the
/// endpoint is loopback (`--endpoint-url`, else `AWS_ENDPOINT_URL_<SERVICE>` or `AWS_ENDPOINT_URL` set by the command:
/// `localhost`, `127.0.0.1` or `[::1]`), and every resource it names ends `_test` or `-test`: the values of its
/// `--…-name(s)`, `--…-id(s)`, `--…-arn` and `--…-url` options and `--bucket` (an ARN or URL by its last part), and
/// `s3://BUCKET` operands. No name it can read, `--cli-input-json|yaml`, or a value the command builds: not covered.
/// Rust only.
pub(super) fn aws_local_test(args: &[String], command: &str) -> bool {
    static LOOPBACK: LazyLock<Regex> = LazyLock::new(|| {
        re(r"^https?://(?:localhost|127\.0\.0\.1|\[::1\]|host\.docker\.internal)(?::\d+)?(?:/.*)?$")
    });
    let mut read = |f: &str| match context::file(f) {
        Some(t) => Script::Text(t, f.into()),
        None => Script::Skip,
    };
    let (vars, assigned) = Names::of(command, &mut read).env_vars(command);
    let var = |n: &str| -> Option<Option<String>> {
        match vars.iter().find(|(v, _)| v == n) {
            Some((_, v)) => Some(Some(v.clone())),
            None if assigned.iter().any(|a| a == n) => None,
            None => Some(None),
        }
    };
    // A word as plain text, with a `$NAME` the command sets once put in.
    let plain = |w: &str| -> Option<String> {
        let name = w
            .strip_prefix("${")
            .and_then(|r| r.strip_suffix('}'))
            .or_else(|| w.strip_prefix('$'));
        match name {
            Some(n) => var(n).flatten(),
            None => (!w.contains(['$', '`'])).then(|| w.to_string()),
        }
    };
    if args.iter().any(|a| a.starts_with("--cli-input-")) {
        return false;
    }
    let opt = |name: &str| -> Option<String> {
        args.iter().enumerate().find_map(|(i, a)| {
            a.strip_prefix(&format!("{name}="))
                .map(str::to_string)
                .or_else(|| (a == name).then(|| args.get(i + 1).cloned()).flatten())
        })
    };
    let service = args
        .iter()
        .enumerate()
        .filter(|(i, a)| {
            !a.starts_with('-') && !(*i > 0 && AWS_VALUE.contains(&args[i - 1].as_str()))
        })
        .map(|(_, a)| a.clone())
        .next()
        .unwrap_or_default();
    let endpoint = match opt("--endpoint-url") {
        Some(e) => plain(&e),
        None => {
            let specific = format!(
                "AWS_ENDPOINT_URL_{}",
                service.to_ascii_uppercase().replace('-', "_")
            );
            match (var(&specific), var("AWS_ENDPOINT_URL")) {
                (Some(Some(e)), _) => Some(e),
                (Some(None), Some(Some(e))) => Some(e),
                _ => None,
            }
        }
    };
    if !endpoint.is_some_and(|e| LOOPBACK.is_match(&e)) {
        return false;
    }
    let last_part = |v: &str| -> String {
        v.trim_end_matches('/')
            .rsplit(['/', ':'])
            .next()
            .unwrap_or(v)
            .to_string()
    };
    let mut names: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let (flag, inline) = match a.split_once('=') {
            Some((f, v)) if a.starts_with("--") => (f, Some(v.to_string())),
            _ => (a, None),
        };
        let names_flag = flag.starts_with("--")
            && flag != "--endpoint-url"
            && (flag == "--bucket"
                || ["-name", "-names", "-id", "-ids", "-arn", "-url"]
                    .iter()
                    .any(|s| flag.ends_with(s)));
        if names_flag {
            let mut vals = Vec::new();
            match inline {
                Some(v) => vals.push(v),
                None => {
                    // A list option takes every word up to the next option.
                    let mut k = i + 1;
                    while let Some(v) = args.get(k).filter(|v| !v.starts_with("--")) {
                        vals.push(v.clone());
                        k += 1;
                        if !flag.ends_with('s') {
                            break;
                        }
                    }
                    i = k - 1;
                }
            }
            if vals.is_empty() {
                return false;
            }
            for v in vals {
                let Some(v) = plain(&v) else {
                    return false;
                };
                names.push(last_part(&v));
            }
        } else if let Some(rest) = a.strip_prefix("s3://") {
            let bucket = rest.split('/').next().unwrap_or_default().to_string();
            match plain(&bucket) {
                Some(b) => names.push(b),
                None => return false,
            }
        }
        i += 1;
    }
    !names.is_empty()
        && names
            .iter()
            .all(|n| n.ends_with("_test") || n.ends_with("-test"))
}

/// Provider CLI deletes, as `tool what`, and whether they delete a database.
fn provider(tool: &str, args: &[String]) -> Option<(String, bool)> {
    match tool {
        "aws" => aws(args),
        "gcloud" | "az" => {
            if help(args, &["--help", "-h"]) {
                return None;
            }
            let path = command_path(args, &["delete", "help", "cancel"])?;
            if path.last() == Some(&"help")
                || (path.last() == Some(&"cancel") && path != ["account", "subscription", "cancel"])
            {
                return None;
            }
            let db = tool == "gcloud"
                && path.contains(&"sql")
                && (path.contains(&"instances") || path.contains(&"databases"));
            Some((format!("{tool} {}", path.join(" ")), db))
        }
        "heroku" => args
            .iter()
            .find(|a| matches!(a.as_str(), "apps:destroy" | "destroy"))
            .filter(|_| !help(args, &["--help", "-h"]))
            .map(|a| (format!("heroku {a}"), false)),
        "wrangler" | "fly" | "flyctl" | "railway" | "kamal" | "doctl" | "fastly" | "modal" => {
            let (hits, helps): (&[&str], &[&str]) = match tool {
                "wrangler" => (&["delete"], &["--help", "-h"]),
                "fly" | "flyctl" => (&["destroy"], &["--help", "-h"]),
                "railway" => (&["down", "delete"], &["--help", "-h"]),
                "doctl" => (&["delete", "rm"], &["--help", "-h"]),
                "fastly" | "modal" => (&["delete"], &["--help", "-h"]),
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
            p("doctl compute droplet delete web-1 --force"),
            cloud("doctl compute droplet delete")
        );
        assert_eq!(p("doctl compute droplet list"), None);
        assert_eq!(
            p("az account subscription cancel --id x --yes"),
            cloud("az account subscription cancel")
        );
        assert_eq!(p("az vm cancel x"), None);
        assert_eq!(
            p("heroku apps:destroy --app a --confirm a"),
            cloud("heroku apps:destroy")
        );
        assert_eq!(
            p("fastly service delete --service-id x --force"),
            cloud("fastly service delete")
        );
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
    fn more_wipe_commands() {
        let wipe = |s: &str| {
            let seg = w(s);
            let (tool, args) = tool_words(&seg);
            wipe_command(tool, args)
        };
        for (cmd, want) in [
            ("python manage.py flush --noinput", "django flush"),
            ("python3 -m django flush", "django flush"),
            ("./manage.py reset_db", "manage.py reset_db"),
            ("django-admin flush", "django-admin flush"),
            (
                "atlas clusters delete prod --force",
                "atlas clusters delete",
            ),
            ("atlas serverless rm prod", "atlas serverless rm"),
            ("atlas schema clean -u mysql://x/app", "atlas schema clean"),
            ("dbmate --url postgres://db/app drop", "dbmate drop"),
            ("mix ecto.drop -f", "mix ecto.drop"),
            ("flyway -cleanDisabled=false clean", "flyway clean"),
            ("liquibase drop-all", "liquibase drop-all"),
            ("npx sequelize db:drop", "sequelize db:drop"),
            ("neonctl branches delete dev", "neonctl branches delete"),
            (
                "pscale database delete app --force",
                "pscale database delete",
            ),
            ("turso db destroy app -y", "turso db destroy"),
            (
                "heroku pg:reset DATABASE_URL --confirm app",
                "heroku pg:reset",
            ),
            (
                "heroku addons:destroy heroku-postgresql --confirm app",
                "heroku addons:destroy",
            ),
            ("mongorestore --drop dump/", "mongorestore --drop"),
            ("pg_restore -cC -d app dump.bin", "pg_restore --clean"),
            (
                "firebase firestore:delete --all-collections",
                "firebase firestore:delete",
            ),
            ("cbt -instance inst deletetable users", "cbt deletetable"),
            (
                "databricks schemas delete a.b --force",
                "databricks schemas delete",
            ),
            ("doctl databases db delete c1 app", "doctl databases delete"),
        ] {
            assert_eq!(wipe(cmd).as_deref(), Some(want), "{cmd}");
        }
        for cmd in [
            "python manage.py migrate",
            "python manage.py sqlflush",
            "atlas schema inspect -u mysql://x/app",
            "atlas schema clean --dry-run -u mysql://x/app",
            "flyway -cleanDisabled=true clean",
            "mix ecto.migrate",
            "heroku addons:destroy papertrail --confirm app",
            "mongorestore dump/",
            "mongorestore --dryRun --drop dump/",
            "pg_restore --clean -f restore.sql dump.bin",
            "pg_restore -C -d app dump.bin",
            "firebase firestore:delete users/alice",
            "doctl databases list",
        ] {
            assert_eq!(wipe(cmd), None, "{cmd}");
        }
    }

    #[test]
    fn local_test_container() {
        assert!(local_test(
            "mysql",
            &w("-h127.0.0.1 -P3307 -uroot app_test"),
            &Names::default()
        ));
        assert!(!local_test(
            "mysql",
            &w("--host=localhost --port 3307 -D app_test"),
            &Names::default()
        ));
        assert!(local_test(
            "mysql",
            &w("-h 127.0.0.1 -P 3307 -u root app_feature_test -e x"),
            &Names::default()
        ));
        assert!(!local_test(
            "mysql",
            &w("-h127.0.0.1 -P3306 app_test"),
            &Names::default()
        ));
        assert!(!local_test(
            "mysql",
            &w("-h127.0.0.1 -P3307 app"),
            &Names::default()
        ));
        assert!(!local_test(
            "mysql",
            &w("-h10.0.0.5 -P3307 app_test"),
            &Names::default()
        ));
        assert!(!local_test(
            "mysql",
            &w("-P3307 app_test"),
            &Names::default()
        ));
        assert!(!local_test(
            "mysql",
            &w("-h127.0.0.1 -P3307 _test"),
            &Names::default()
        ));
        assert!(names_test_dbs_only(
            "DROP DATABASE app_test; USE app_test",
            &Names::default(),
            false
        ));
        assert!(!names_test_dbs_only(
            "USE prod; DROP TABLE users",
            &Names::default(),
            false
        ));
    }

    fn held(command: &str) -> Names {
        Names::of(command, &mut |_| Script::Skip)
    }

    #[test]
    fn local_test_loop_word_lists() {
        let names = held(
            "for d in app_test app_two_test; do mysql -h127.0.0.1 -P3307 -D $d -e \"DROP DATABASE $d\"; done",
        );
        assert!(names_test_dbs_only(
            "DROP DATABASE IF EXISTS $d; CREATE DATABASE $d",
            &names,
            true
        ));
        assert!(local_test("mysql", &w("-h127.0.0.1 -P3307 -D $d"), &names));
        for cmd in [
            "for d in app_test prod; do :; done",
            "for d in *_test; do :; done",
            "for d in $(cat dbs.txt); do :; done",
            "for d in \"$(a)\" b_test; do :; done",
            "for d in a_test; do :; done; for d in prod; do :; done",
            "for d in a_test b_test; do :; done; d=prod",
            "for d; do :; done",
        ] {
            let names = held(&format!("{cmd}; echo $d"));
            assert!(
                !names_test_dbs_only("DROP DATABASE $d", &names, true),
                "{cmd}"
            );
        }
        assert_eq!(
            loop_lists("for d in 'a_test' \"b_test\" c_test\ndo :; done"),
            [(
                "d".to_string(),
                vec![
                    "a_test".to_string(),
                    "b_test".to_string(),
                    "c_test".to_string()
                ]
            )]
        );
    }

    #[test]
    fn local_test_values_and_no_default_database() {
        let vars = plain_vars("S=app_scratch_test; P=3307; X=$(date); Y=a; Y=b; export Q='q_test'");
        let names = held("S=app_scratch_test; P=3307; X=$(date); Y=a; Y=b; echo $S $P $X $Y");
        assert_eq!(
            vars,
            [
                ("S".to_string(), "app_scratch_test".to_string()),
                ("P".to_string(), "3307".to_string()),
                ("Q".to_string(), "q_test".to_string()),
            ]
        );
        assert!(local_test(
            "mysql",
            &w("-h127.0.0.1 -P$P -uroot -D $S"),
            &names
        ));
        assert!(local_test(
            "mysql",
            &w("-h127.0.0.1 -P3307 -uroot -N -e x"),
            &names
        ));
        assert!(!local_test("mysql", &w("-h127.0.0.1 -P3307 -D $X"), &names));
        assert!(!local_test(
            "mysqladmin",
            &w("-h127.0.0.1 -P3307 status"),
            &names
        ));
        // No default database: the text must name a test one, and name nothing else.
        assert!(names_test_dbs_only("DROP DATABASE $S", &names, true));
        assert!(names_test_dbs_only(
            "select table_name from information_schema.tables where table_schema='$S'; DROP DATABASE `$S`",
            &names,
            true
        ));
        assert!(!names_test_dbs_only("DROP DATABASE $Y", &names, true));
        assert!(!names_test_dbs_only("DROP DATABASE $X", &names, true));
        assert!(!names_test_dbs_only("TRUNCATE app.users", &names, true));
        assert!(!names_test_dbs_only("DELETE FROM users", &names, true));
        assert!(!names_test_dbs_only(
            "DROP DATABASE $S; DELETE FROM app.users",
            &names,
            true
        ));
        assert!(names_test_dbs_only(
            "TRUNCATE TABLE app_test.users",
            &names,
            true
        ));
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
