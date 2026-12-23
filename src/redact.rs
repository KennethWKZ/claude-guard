//! What a log may keep of a command: Malaysian IC numbers, built-in secret patterns and long key-like tokens
//! masked, an `aws ssm send-command` payload cut to its first line, the whole cut to `MAX_CHARS`.

use std::sync::LazyLock;

use regex::Regex;

pub const MAX_CHARS: usize = 300;
const FIRST_LINE_CHARS: usize = 120;
/// Where the first command of a list ends: the next element or the list's end.
const ELEMENT_ENDS: [&str; 5] = ["\",\"", "\", \"", "\"]", "']", "','"];

/// Any 12-digit IC shape, with or without dashes, not inside a longer run of digits or letters. Wider than the
/// prompt rule (no date or place-of-birth check): a log can lose a number, it must not keep an IC.
static IC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|[^0-9A-Za-z-])([0-9]{6}-?[0-9]{2}-?[0-9]{4})($|[^0-9A-Za-z-])").unwrap()
});
/// Key-like tokens no named pattern knows: 32+ characters mixing letters and digits.
static TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/=_-]{32,}").unwrap());
/// The folders an absolute path starts with on a Mac or a Linux server.
const ROOT_FOLDERS: [&str; 12] = [
    "Applications",
    "Library",
    "Users",
    "Volumes",
    "etc",
    "home",
    "opt",
    "private",
    "srv",
    "tmp",
    "usr",
    "var",
];
const HOME_NAMES: [&str; 3] = ["~/", "$HOME/", "${HOME}/"];
/// What ends one word of a command for `path_start`.
const WORD_ENDS: [char; 14] = [
    '"', '\'', '`', '=', ':', ',', ';', '@', '(', ')', '<', '>', '|', '&',
];
/// macOS's longest path; a look back stops there.
const MAX_PATH: usize = 1024;
static SSM_SEND_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bssm\s+send-command\b").unwrap());
static PARAMS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"--(?:parameters|cli-input-json)(?:\s+|=)").unwrap());
/// Where the first command starts in `commands=[…]`, `commands="…"` or `{"commands":[…]}`.
static COMMANDS_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:"commands"\s*:\s*\[?\s*"?|commands=\[?\s*["']?)"#).unwrap());
static INSTANCE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bi-[0-9a-f]{8,17}\b").unwrap());

pub fn mask_ic(text: &str) -> String {
    // A replace pass skips a match that shares its edge character with the previous one: run until stable.
    let mut out = text.to_string();
    loop {
        let next = IC_RE.replace_all(&out, "${1}[ic]${3}").into_owned();
        if next == out {
            return out;
        }
        out = next;
    }
}

fn is_key_like(t: &str) -> bool {
    t.len() >= 32
        && t.bytes().any(|b| b.is_ascii_alphabetic())
        && t.bytes().any(|b| b.is_ascii_digit())
}

/// Whether `word` is an absolute file path: under a home folder's name or one of `ROOT_FOLDERS`.
fn starts_a_path(word: &str) -> bool {
    HOME_NAMES.iter().any(|h| word.starts_with(h))
        || word
            .strip_prefix('/')
            .and_then(|w| w.split_once('/'))
            .is_some_and(|(first, _)| ROOT_FOLDERS.contains(&first))
}

/// Where the path in `run` starts, when it is one or goes on with one that a character outside `TOKEN_RE` cut
/// (`~/app/.claude/…`), also after a `NAME=`. Text a path can't hold ends the look back.
fn path_start(run: &str, before: &str) -> Option<usize> {
    let word = before
        .char_indices()
        .rev()
        .take(MAX_PATH)
        .find(|(_, c)| c.is_whitespace() || WORD_ENDS.contains(c))
        .map(|(i, c)| i + c.len_utf8())
        .or_else(|| (before.len() <= MAX_PATH).then_some(0));
    if word.is_some_and(|at| starts_a_path(&format!("{}{run}", &before[at..]))) {
        return Some(0);
    }
    run.match_indices('=')
        .map(|(i, _)| i + 1)
        .find(|i| starts_a_path(&run[*i..]))
}

fn mask_token(t: &str) -> String {
    if is_key_like(t) {
        "[token]".into()
    } else {
        t.into()
    }
}

/// A path is judged folder by folder, so a log still says which file.
fn mask_tokens(text: &str) -> String {
    TOKEN_RE
        .replace_all(text, |c: &regex::Captures| {
            let run = &c[0];
            // INFALLIBLE: group 0 is the whole match.
            let before = &text[..c.get(0).unwrap().start()];
            match path_start(run, before) {
                Some(at) => {
                    let folders: Vec<String> = run[at..].split('/').map(mask_token).collect();
                    format!("{}{}", mask_token(&run[..at]), folders.join("/"))
                }
                None => mask_token(run),
            }
        })
        .into_owned()
}

/// `aws ssm send-command … --parameters <payload>`: the command up to the payload, then the instance ids and the
/// payload's first line. None when the command sends nothing through SSM.
fn ssm_summary(command: &str) -> Option<String> {
    let send = SSM_SEND_RE.find(command)?;
    let head_end = PARAMS_RE
        .find_at(command, send.end())
        .map_or(command.len(), |m| m.start());
    let rest = &command[head_end..];
    let first = COMMANDS_RE
        .find(rest)
        .map(|m| &rest[m.end()..])
        .or_else(|| PARAMS_RE.find(rest).map(|m| &rest[m.end()..]))
        .unwrap_or("");
    let end = ["\n", "\r", "\\n"]
        .iter()
        .chain(ELEMENT_ENDS.iter())
        .filter_map(|e| first.find(e))
        .min()
        .unwrap_or(first.len());
    let first: String = first[..end].chars().take(FIRST_LINE_CHARS).collect();
    let ids: Vec<&str> = INSTANCE_RE.find_iter(command).map(|m| m.as_str()).collect();
    Some(format!(
        "{} [ssm payload, first line: {}] [instances: {}]",
        command[..head_end].trim_end(),
        first.trim(),
        ids.join(",")
    ))
}

fn cut(text: &str, max: usize) -> String {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match flat.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &flat[..i]),
        None => flat,
    }
}

/// True when `command` holds an IC number or a known secret pattern (a log then keeps only its hash).
pub fn has_secret(command: &str) -> bool {
    mask_ic(command) != command || crate::prompt::mask_secrets(command) != command
}

/// The text a log keeps for `command`.
pub fn command(command: &str) -> String {
    let base = ssm_summary(command).unwrap_or_else(|| command.to_string());
    cut(
        &mask_tokens(&crate::prompt::mask_secrets(&mask_ic(&base))),
        MAX_CHARS,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_ic_numbers_with_and_without_dashes() {
        let a = ["9001", "01-14-", "5678"].concat();
        let b = ["850", "2021", "45678"].concat();
        let out = mask_ic(&format!("select * from users where ic='{a}' or ic={b};"));
        assert_eq!(out, "select * from users where ic='[ic]' or ic=[ic];");
        assert_eq!(mask_ic("order 12345678901234"), "order 12345678901234");
        assert_eq!(mask_ic("i-0735b325746400f52"), "i-0735b325746400f52");
    }

    #[test]
    fn ssm_payload_keeps_only_its_first_line() {
        let cmd = r#"cid=$(aws ssm send-command --region ap-southeast-1 --instance-ids i-0735b325746400f52 --document-name AWS-RunShellScript --parameters 'commands=["cd /srv/app","php artisan tinker --execute=\"secret stuff\""]' --query Command.CommandId --output text)"#;
        let out = command(cmd);
        assert!(
            out.contains(
                "--document-name AWS-RunShellScript [ssm payload, first line: cd /srv/app"
            ),
            "{out}"
        );
        assert!(out.contains("[instances: i-0735b325746400f52]"), "{out}");
        assert!(!out.contains("tinker"), "{out}");
    }

    #[test]
    fn multiline_payload_cut_at_first_newline() {
        let cmd = "aws ssm send-command --instance-ids i-0abc12345678 --parameters commands=\"uptime\nmysql -e 'select 1'\"";
        let out = command(cmd);
        assert!(out.contains("first line: uptime]"), "{out}");
        assert!(!out.contains("mysql"), "{out}");
    }

    #[test]
    fn a_long_path_stays_readable_and_a_key_in_it_does_not() {
        let key = format!("{}{}", "aB3dE6gH", "9".repeat(30));
        for path in [
            "/Users/_me/Repositories/app-2/src/components/list",
            "~/Repositories/app-2/src/components/list/items",
            "/private/tmp/claude-502/away-live/project/notes",
            "/Users/_me/Repositories/app/.claude/worktrees/list-2/src/components",
            "/Users/_me/Repositories/app.example/src/components/list-2/items",
            "FIN=/Users/_me/Repositories/app-2/src/components/list",
            "--out=~/Repositories/app-2/src/components/list/items",
            "\"$HOME/Repositories/app-2/src/components/list/items",
            "${HOME}/Repositories/app-2/src/components/list/items",
            "/usr/bin:/Users/_me/Repositories/app-2/src/components/bin",
        ] {
            assert_eq!(command(&format!("cp {path} x")), format!("cp {path} x"));
            let with_key = command(&format!("cp {path}/{key} x"));
            assert_eq!(with_key, format!("cp {path}/[token] x"));
        }
        for secret in [
            format!("/{key}"),
            format!("ab/{key}"),
            "k/Users/_1b2c3d4e5f6g7h8i9j0k1l2m3n4o5".into(),
            "/x1/a1b2c3d4e5f6g7h8/i9j0k1l2m3n4o5p6".into(),
        ] {
            assert_eq!(
                command(&format!("send {secret}")),
                "send [token]",
                "{secret}"
            );
        }
    }

    #[test]
    fn a_path_inside_something_else_is_not_a_path() {
        let parts = ["a1b2c3d4e5f6g7h8", "i9j0k1l2m3n4o5p6"].join("/");
        for (text, shown) in [
            (
                format!("https://hooks.example.com/tmp/{parts}"),
                "https://hooks.example.[token]",
            ),
            (format!("v1./Users/{parts}"), "v1.[token]"),
            (format!("x~/{parts}"), "x~[token]"),
            (format!("$TOKEN/{parts}"), "$[token]"),
            (format!("{}./tmp/{parts}", "é.".repeat(2000)), "[token]"),
        ] {
            let out = mask_tokens(&text);
            assert!(out.ends_with(shown), "{out}");
        }
    }

    #[test]
    fn long_tokens_and_secret_assignments_are_masked_and_text_is_cut() {
        let tok = ["ab12cd34ef56", "gh78ij90kl12", "mn34op56qr78"].concat();
        let pw = ["kx", "9q", "zw4", "tm"].concat();
        let out = command(&format!(
            "curl -H 'X: {tok}' --data password={pw} https://x"
        ));
        assert!(!out.contains(&pw), "{out}");
        assert!(!out.contains(&tok) && out.contains("[token]"), "{out}");
        assert!(out.contains("password=[secret]"), "{out}");
        let long = "echo ".to_string() + &"a ".repeat(400);
        assert_eq!(command(&long).chars().count(), MAX_CHARS + 1);
    }
}
