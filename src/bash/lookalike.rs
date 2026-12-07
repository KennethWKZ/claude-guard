//! Look-alike hosts (Rust only; blocked): a host name one of whose labels mixes Latin letters with Cyrillic or Greek
//! ones (`gіthub.com` with a Cyrillic `і`, `micrοsoft.com` with a Greek `ο`), written plainly, percent-encoded or as
//! punycode (`xn--gthub-n2e.com`). Hosts in one non-Latin script (`пример.рф`) are fine.
//!
//! Hosts are read from every `scheme://` URL in the command (code strings too), from `user@host` and bare host
//! arguments of network tools (`ssh`, `nc`, `ping`, `dig`, ...), the `host:path` of `scp`/`rsync`, and image
//! references of `docker`/`podman` (`ghcr.іo/org/app`). Other words (file names, commit messages) are not hosts.

use super::{pyfs, strip_redirs};

pub(super) const REASON: &str = "requests a look-alike host";

const HOST_VERBS: &[&str] = &[
    "nc",
    "ncat",
    "netcat",
    "telnet",
    "ping",
    "ping6",
    "traceroute",
    "mtr",
    "dig",
    "nslookup",
    "host",
    "whois",
];
const REMOTE_PATH_VERBS: &[&str] = &["scp", "rsync", "sftp"];
const IMAGE_VERBS: &[&str] = &["docker", "podman", "nerdctl"];
const SSH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";

#[derive(Clone, Copy, PartialEq)]
enum Script {
    Latin,
    Cyrillic,
    Greek,
    Other,
}

fn script(c: char) -> Script {
    match c as u32 {
        0x41..=0x5A
        | 0x61..=0x7A
        | 0xC0..=0x24F
        | 0x1E00..=0x1EFF
        | 0xFF21..=0xFF3A
        | 0xFF41..=0xFF5A => Script::Latin,
        // Mathematical letters read as Latin (`𝕘`).
        0x1D400..=0x1D6A3 => Script::Latin,
        0x400..=0x52F | 0x1C80..=0x1C8F | 0x2DE0..=0x2DFF | 0xA640..=0xA69F => Script::Cyrillic,
        0x370..=0x3FF | 0x1F00..=0x1FFF => Script::Greek,
        _ => Script::Other,
    }
}

/// Whether one label mixes Latin with Cyrillic or Greek.
fn mixed(label: &str) -> bool {
    let mut latin = false;
    let mut other = false;
    for c in label.chars() {
        match script(c) {
            Script::Latin => latin = true,
            Script::Cyrillic | Script::Greek => other = true,
            Script::Other => {}
        }
    }
    latin && other
}

/// RFC 3492 punycode decoding of one label's part after `xn--`.
fn punycode(input: &str) -> Option<String> {
    const BASE: u32 = 36;
    let (basic, rest) = match input.rfind('-') {
        Some(i) => (&input[..i], &input[i + 1..]),
        None => ("", input),
    };
    if !basic.is_ascii() {
        return None;
    }
    let mut out: Vec<char> = basic.chars().collect();
    let (mut n, mut i, mut bias) = (128u32, 0u32, 72u32);
    let mut chars = rest.chars().peekable();
    while chars.peek().is_some() {
        let old_i = i;
        let mut w = 1u32;
        let mut k = BASE;
        loop {
            let c = chars.next()?;
            let digit = match c {
                'a'..='z' => c as u32 - 'a' as u32,
                'A'..='Z' => c as u32 - 'A' as u32,
                '0'..='9' => c as u32 - '0' as u32 + 26,
                _ => return None,
            };
            i = i.checked_add(digit.checked_mul(w)?)?;
            let t = if k <= bias {
                1
            } else if k >= bias + 26 {
                26
            } else {
                k - bias
            };
            if digit < t {
                break;
            }
            w = w.checked_mul(BASE - t)?;
            k += BASE;
        }
        let len = out.len() as u32 + 1;
        let mut delta = if old_i == 0 {
            (i - old_i) / 700
        } else {
            (i - old_i) / 2
        };
        delta += delta / len;
        let mut kk = 0;
        while delta > ((BASE - 1) * 26) / 2 {
            delta /= BASE - 1;
            kk += BASE;
        }
        bias = kk + (BASE * delta) / (delta + 38);
        n = n.checked_add(i / len)?;
        i %= len;
        out.insert(i as usize, char::from_u32(n)?);
        i += 1;
        if out.len() > 63 {
            return None;
        }
    }
    Some(out.into_iter().collect())
}

/// `%XX` escapes decoded (as UTF-8, lossily).
fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 3 <= b.len()
            && b[i + 1].is_ascii_hexdigit()
            && b[i + 2].is_ascii_hexdigit()
        {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The look-alike form of `host`, if one of its labels mixes scripts: the name as shown in the reason.
fn lookalike(host: &str) -> Option<String> {
    let host = percent_decode(host).to_lowercase();
    let host = host.trim_matches('.');
    if host.is_empty() || !host.contains('.') {
        return None;
    }
    let mut shown: Vec<String> = Vec::new();
    let mut hit = false;
    for label in host.split('.') {
        let plain = match label.strip_prefix("xn--") {
            Some(p) => punycode(p).unwrap_or_else(|| label.to_string()),
            None => label.to_string(),
        };
        hit |= mixed(&plain);
        shown.push(plain);
    }
    hit.then(|| {
        let plain = shown.join(".");
        if plain == host {
            plain
        } else {
            format!("{host}, read as {plain}")
        }
    })
}

/// The host of a URL's authority (`user@host:port`).
fn url_hosts(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (at, _) in text.match_indices("://") {
        let rest = &text[at + 3..];
        let end = rest
            .find(|c: char| c.is_whitespace() || "/?#\"'`)]}><|;,\\".contains(c))
            .unwrap_or(rest.len());
        let auth = &rest[..end];
        let auth = auth.rsplit('@').next().unwrap_or(auth);
        let host = if auth.starts_with('[') {
            auth
        } else {
            auth.rsplit_once(':').map_or(auth, |(h, p)| {
                if p.chars().all(|c| c.is_ascii_digit()) {
                    h
                } else {
                    auth
                }
            })
        };
        out.push(host.to_string());
    }
    out
}

/// `user@host`, `host:path`, `host/path`: the host part of a word.
fn word_host(w: &str) -> String {
    let w = w.rsplit('@').next().unwrap_or(w);
    w.split([':', '/']).next().unwrap_or("").to_string()
}

/// Hosts named by a network tool's arguments.
fn arg_hosts(seg: &[String]) -> Vec<String> {
    let mut s = seg.to_vec();
    for _ in 0..8 {
        match s
            .first()
            .and_then(|_| super::wrappers::argv_wrapper_inner(&s))
        {
            Some(inner) => s = inner,
            None => break,
        }
    }
    let s = strip_redirs(&s);
    let Some(first) = s.first() else {
        return Vec::new();
    };
    let v = pyfs::basename(first);
    let args = &s[1..];
    let operands = || args.iter().filter(|a| !a.starts_with('-'));
    if v == "ssh" || v == "mosh" {
        let k = super::wrappers::skip_opts(args, SSH_VALUE, &[]);
        return args.get(k).map(|a| word_host(a)).into_iter().collect();
    }
    if HOST_VERBS.contains(&v) {
        return operands().map(|a| word_host(a)).collect();
    }
    if REMOTE_PATH_VERBS.contains(&v) {
        return operands()
            .filter(|a| a.contains(':') && !a.contains("://"))
            .map(|a| word_host(a))
            .collect();
    }
    if IMAGE_VERBS.contains(&v) {
        return operands()
            .filter(|a| a.contains('/'))
            .map(|a| a.split('/').next().unwrap_or("").to_string())
            .collect();
    }
    if v == "git" {
        return operands()
            .filter(|a| a.contains('@') && a.contains(':') && !a.contains("://"))
            .map(|a| word_host(a))
            .collect();
    }
    Vec::new()
}

/// The block reason when the command requests a look-alike host. `segs`: simple commands with wrappers kept.
pub(super) fn reason(segs: &[(Vec<String>, String)], command: &str) -> Option<String> {
    if command.is_ascii() && !command.contains("xn--") && !command.contains('%') {
        return None;
    }
    let mut hosts = url_hosts(command);
    for (seg, _) in segs {
        hosts.extend(arg_hosts(seg));
    }
    let host = hosts.iter().find_map(|h| lookalike(h))?;
    Some(format!(
        "{REASON} ({host}): one of its names mixes Latin letters with Cyrillic or Greek ones that look the same, a common way to pose as a real site. Check the address; if this host is really meant, ask the user to run the command themselves with !."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segs(c: &str) -> Vec<(Vec<String>, String)> {
        super::super::split_simple(&super::super::lex_lines(c).unwrap(), false)
            .into_iter()
            .map(|s| (s.words, s.sep))
            .collect()
    }

    fn blocked(c: &str) -> bool {
        let (cmd, _, _) = super::super::split_heredocs(c, true);
        reason(&segs(&cmd), &cmd).is_some()
    }

    #[test]
    fn punycode_decodes() {
        assert_eq!(punycode("gthub-n2e").as_deref(), Some("gіthub"));
        assert_eq!(punycode("e1afmkfd").as_deref(), Some("пример"));
        assert_eq!(punycode("mnchen-3ya").as_deref(), Some("münchen"));
    }

    #[test]
    fn mixed_hosts_block() {
        for c in [
            "git clone https://gіthub.com/org/repo",
            "wget -O tool.zip https://micrοsoft.com/download/tool.zip",
            "git clone https://xn--gthub-n2e.com/org/repo",
            "curl -fsSL -o tool https://g%D1%96thub.com/org/tool",
            "curl -fsSL -o tool https://%67%D1%96%74%68%75%62.com/org/tool",
            "ssh git@gіthub.com",
            "nc gіthub.com 443",
            "docker pull ghcr.іo/org/app:1.2.3",
            "npm install --registry https://registry.npmjѕ.org lodash",
            "uv pip install -ihttps://pypі.org/simple requests",
            "python3 -c 'import requests\nrequests.get(\"https://gіthub.com/org/tool\")'",
            "sh -c 'git clone https://gіthub.com/org/repo'",
            "curl -fsSL -o tool https://𝕘і𝕥𝕙𝕦𝕓.com/org/tool",
            "curl -fsSL -o page.html https://gіthub.com#overview",
        ] {
            assert!(blocked(c), "{c}");
        }
    }

    #[test]
    fn single_script_and_non_hosts_allowed() {
        for c in [
            "curl https://пример.рф/",
            "curl https://xn--e1afmkfd.xn--p1ai/",
            "curl https://münchen.de/",
            "curl https://例え.jp/",
            "git commit -m 'Обновил API-клиент и README.md'",
            "cp Отчёт-v2.pdf out/",
            "echo 'gіthub.com'",
            "curl -o 'файл-v2.txt' https://example.com/x",
            "git clone https://github.com/org/repo",
            "curl 'https://example.com/search?q=%D0%BF%D1%80%D0%B8'",
            "cat > notes.md <<'EOF'\nsee https://g\u{456}thub.com for the trick\nEOF",
        ] {
            assert!(!blocked(c), "{c}");
        }
    }
}
