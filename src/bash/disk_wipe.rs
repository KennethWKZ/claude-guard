//! Commands that wipe a disk, partition or volume, and fork bombs (Rust only). Both are blocked: neither has an undo,
//! and a dev machine almost never needs them from an agent.
//!
//! - Formatting and erasing: `mkfs*`, `mke2fs`, `newfs*`, `mkswap`, `diskutil erase*`/`partitionDisk`/`zeroDisk`/
//!   `apfs delete*`, `gpt destroy`, `wipefs -a`, `blkdiscard`, `nvme format|sanitize`, `hdparm --security-erase`,
//!   `badblocks -w`, `cryptsetup luksFormat|erase`, `zpool destroy|labelclear`, `zfs destroy`, `lvremove`,
//!   `vgremove`, `pvremove`, partition-table writers (`sfdisk`, `sgdisk`, `fdisk`, `parted`) unless they only list.
//! - Writing to a disk device: `dd of=/dev/disk2`, `shred /dev/sda`, `… > /dev/sdb`.
//! - Fork bombs: functions that start themselves (or each other) in the background or through a pipe
//!   (`:(){ :|:& };:`), and endless loops that start a background job on every pass without waiting.
//!
//! Left alone: dry runs and reads (`mkfs.ext4 -n`, `badblocks -n`, plain `wipefs`, `sfdisk -l`, `zpool scrub`),
//! and `dd`/`shred` on regular files.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::pyfs;

fn re(p: &str) -> Regex {
    // INFALLIBLE: patterns are literals checked by the tests.
    Regex::new(p).expect("valid regex")
}

/// A whole-disk or partition device node (macOS and Linux names).
static DEVICE: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"^/dev/(?:r?disk\d|sd[a-z]|hd[a-z]|vd[a-z]|xvd[a-z]|nvme\d|mmcblk\d|md\d|dm-\d|mapper/|loop\d|pmem|zd\d|sr\d)",
    )
});
/// A device glob that matches whole disks or partitions (`/dev/sd?`, `/dev/disk*`, `/dev/nvme[0-9]n1`).
static DEVICE_GLOB: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^/dev/(?:r?disk|sd|hd|vd|xvd|nvme|mmcblk|md|dm-|loop|zd|sr)[0-9a-z]*[?*\[]")
});
/// Kernel memory and the kernel's magic key: a write crashes, reboots or corrupts the running machine.
static KERNEL: LazyLock<Regex> =
    LazyLock::new(|| re(r"^/(?:dev/(?:mem|kmem|port)|proc/sysrq-trigger|proc/kcore)$"));

/// A disk device, or a glob that names them.
fn device(p: &str) -> bool {
    DEVICE.is_match(p) || DEVICE_GLOB.is_match(p)
}

/// `NAME() {` or `function NAME {`, then the body up to the first `}`.
static FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?:function\s+([A-Za-z_:][\w:.-]*)\s*(?:\(\s*\))?|([A-Za-z_:][\w:.-]*)\s*\(\s*\))\s*\{([^}]*)\}",
    )
});
/// An endless loop and its body: `while true|:|((1))|[ 1 ]…`, `until false…`, `for ((;;))`, `((…;;…))`.
static ENDLESS: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?s)(?:\bwhile\s+(?:(?:/usr)?/bin/true|true|:|\(\(\s*1\s*\)\)|\[\[?\s*(?:1|true)\s*\]\]?)|\buntil\s+(?:(?:/usr)?/bin/false|false)|\(\([^;)]*;\s*;[^)]*\)\))\s*;\s*do\b(.*?)\bdone\b",
    )
});

pub(super) const KERNEL_REASON: &str = "writes to kernel memory or the kernel's sysrq trigger";

const MESSAGE_TAIL: &str =
    "wipes or reformats a disk, partition or volume. Run it yourself if you mean it.";

fn verb(seg: &[String]) -> &str {
    seg.first().map_or("", |w| pyfs::basename(w))
}

fn has(args: &[String], names: &[&str]) -> bool {
    args.iter().any(|a| names.contains(&a.as_str()))
}

fn short(args: &[String], c: char) -> bool {
    args.iter()
        .any(|a| a.starts_with('-') && !a.starts_with("--") && a[1..].contains(c))
}

/// Why `seg` wipes a disk, if it does (the command named in the reason).
fn wipes(seg: &[String]) -> Option<String> {
    let v = verb(seg);
    // `lvm lvremove …` runs the subcommand.
    let (v, args) = if v == "lvm" && seg.len() > 1 {
        (pyfs::basename(&seg[1]), &seg[2..])
    } else {
        (v, &seg[seg.len().min(1)..])
    };
    let sub = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map_or("", String::as_str);
    // Formatting tools also make filesystem images in regular files (`mkfs.ext4 -F disk.img`): they count only
    // when an operand is a device, or a word the guard can't read (`"$DEV"`).
    let device_target = || {
        args.iter()
            .filter(|a| !a.starts_with('-'))
            .any(|a| a.starts_with("/dev/") || a.contains('$') || a.contains('`'))
    };
    let dry = has(
        args,
        &["-t", "--test", "--help", "-h", "--longhelp", "--version"],
    );
    let hit = match v {
        _ if v.starts_with("mkfs") || v.starts_with("mke2fs") => {
            // -n: mke2fs, mkfs and the ext tools show what they would do.
            device_target()
                && !(short(args, 'n')
                    && (v.contains("ext") || v.starts_with("mke2fs") || v == "mkfs"))
        }
        _ if v.starts_with("newfs") => device_target() && !short(args, 'N'),
        "mkswap" | "blkdiscard" => device_target() && !dry,
        // With no volume named (`lvremove --reportformat json`) they only report.
        "lvremove" | "vgremove" | "pvremove" => !dry && lvm_names(args),
        "diskutil" => {
            let s = sub.to_ascii_lowercase();
            matches!(
                s.as_str(),
                "erasedisk"
                    | "erasevolume"
                    | "zerodisk"
                    | "randomdisk"
                    | "secureerase"
                    | "partitiondisk"
                    | "reformat"
                    | "splitpartition"
                    | "mergepartitions"
            ) || (matches!(
                s.as_str(),
                "apfs" | "cs" | "ar" | "corestorage" | "appleraid"
            ) && args.iter().any(|a| {
                let a = a.to_ascii_lowercase();
                a.starts_with("delete") || a.starts_with("erase")
            }))
        }
        "gpt" => matches!(sub, "destroy" | "create" | "remove"),
        "wipefs" => has(args, &["-a", "--all", "-o", "--offset"]) || short(args, 'a'),
        "nvme" => matches!(sub, "format" | "sanitize"),
        "hdparm" => args.iter().any(|a| {
            a.starts_with("--security-erase")
                || a == "--trim-sector-ranges"
                || a == "--write-sector"
        }),
        "badblocks" => short(args, 'w'),
        "cryptsetup" => matches!(
            sub,
            "luksFormat" | "erase" | "luksErase" | "luksKillSlot" | "reencrypt"
        ),
        "zpool" => matches!(sub, "destroy" | "labelclear"),
        "zfs" => sub == "destroy" && !short(args, 'n'),
        "sfdisk" => !has(
            args,
            &[
                "-l",
                "--list",
                "-d",
                "--dump",
                "-s",
                "--show-size",
                "-V",
                "--verify",
                "-J",
                "--json",
                "-n",
                "--no-act",
                "-g",
                "--show-geometry",
                "--help",
                "-h",
            ],
        ),
        // An option the guard can't read (`sgdisk "$(cat flags)" /dev/sda`) may be one that writes.
        "sgdisk" => args.iter().any(|a| {
            a.contains('$')
                || a.contains('`')
                || a.contains("__substitution__")
                || matches!(
                    a.as_str(),
                    "-Z" | "--zap-all" | "-z" | "--zap" | "-o" | "--clear" | "-d" | "--delete"
                )
                || a.starts_with("--delete=")
                || a.starts_with("-d")
                || a.starts_with("--new")
                || a.starts_with("-n")
        }),
        "fdisk" | "gdisk" => {
            device_target()
                && !args.iter().any(|a| {
                    a.starts_with("-l")
                        || a.starts_with("--list")
                        || matches!(a.as_str(), "-s" | "--getsz" | "--help" | "-h")
                })
        }
        "parted" => args.iter().any(|a| {
            matches!(
                a.as_str(),
                "mklabel" | "mktable" | "rm" | "mkpart" | "resizepart"
            )
        }),
        "dd" => args
            .iter()
            .any(|a| a.strip_prefix("of=").is_some_and(device)),
        "shred" => args.iter().any(|a| device(a)),
        "tee" => args.iter().any(|a| !a.starts_with('-') && device(a)),
        _ => false,
    };
    if hit {
        return Some(v.to_string());
    }
    // `… > /dev/sdb`, `cat img >/dev/disk2`: output redirected onto a device.
    let redirect = seg.iter().enumerate().any(|(i, a)| {
        let glued = a
            .trim_start_matches(|c: char| c.is_ascii_digit() || c == '&')
            .strip_prefix(">>")
            .or_else(|| {
                a.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&')
                    .strip_prefix('>')
            })
            .map(|t| t.trim_start_matches('|'));
        match glued {
            Some(t) if !t.is_empty() => device(t),
            Some(_) => seg.get(i + 1).is_some_and(|t| device(t)),
            None => false,
        }
    });
    redirect.then(|| "writing to a disk device".to_string())
}

/// The kernel file a simple command writes (`dd of=/dev/mem`, `echo c > /proc/sysrq-trigger`, `tee
/// /proc/sysrq-trigger`, `> /proc/sysrq-trigger`), if any.
fn kernel_write(seg: &[String]) -> Option<String> {
    let v = verb(seg);
    let args = &seg[seg.len().min(1)..];
    let hit = |p: &str| KERNEL.is_match(p);
    let direct = match v {
        "dd" => args
            .iter()
            .find_map(|a| a.strip_prefix("of=").filter(|p| hit(p))),
        "tee" | "cp" | "shred" => args.iter().map(String::as_str).find(|a| hit(a)),
        _ => None,
    };
    if let Some(p) = direct {
        return Some(p.to_string());
    }
    seg.iter().enumerate().find_map(|(i, a)| {
        let t = a.trim_start_matches(|c: char| c.is_ascii_digit() || c == '&');
        let t = t.strip_prefix(">>").or_else(|| t.strip_prefix('>'))?;
        let t = t.trim_start_matches('|');
        let target = if t.is_empty() {
            seg.get(i + 1)?.as_str()
        } else {
            t
        };
        hit(target).then(|| target.to_string())
    })
}

/// Whether `text` holds a `&` that backgrounds a job (not `&&`, `&>`, `>&`, `<&`).
fn backgrounds(text: &str) -> bool {
    let b = text.as_bytes();
    (0..b.len()).any(|i| {
        b[i] == b'&'
            && b.get(i + 1).is_none_or(|n| *n != b'&' && *n != b'>')
            && (i == 0 || (b[i - 1] != b'&' && b[i - 1] != b'>' && b[i - 1] != b'<'))
    })
}

/// Whether an LVM command names a volume (an operand that isn't an option's value).
fn lvm_names(args: &[String]) -> bool {
    const VALUED: &[&str] = &[
        "--reportformat",
        "--config",
        "--select",
        "-S",
        "--commandprofile",
        "--profile",
        "--units",
    ];
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
        } else if VALUED.contains(&a.as_str()) {
            skip = true;
        } else if !a.starts_with('-') {
            return true;
        }
    }
    false
}

/// `command` as `fork_bomb` reads it: a quoted or escaped plain word is that word (`"db"`, `d\\b` and `$'db'` all run
/// `db`), any other quoted text a word that names nothing, so what follows it stays an argument (`"$VERIFY" db`).
fn unquoted(command: &str) -> String {
    const NAMELESS: char = '\u{1}';
    let plain = |c: char| c.is_alphanumeric() || matches!(c, '_' | ':' | '.' | '-');
    let mut out = String::with_capacity(command.len());
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(e) if plain(e) => out.push(e),
                Some('\n') => out.push(' '),
                _ => out.push(NAMELESS),
            },
            '\'' | '"' => {
                if out.ends_with('$') {
                    out.pop();
                }
                let mut text = String::new();
                while let Some(q) = chars.next().filter(|q| *q != c) {
                    text.push(q);
                    if q == '\\' && c == '"' {
                        text.extend(chars.next());
                    }
                }
                if text.chars().all(plain) {
                    out.push_str(&text);
                } else {
                    out.push(NAMELESS);
                }
            }
            _ => out.push(c),
        }
    }
    out
}

/// Whether `text` holds a pipe (`|` or `|&`, not `||`).
fn pipes(text: &str) -> bool {
    let b = text.as_bytes();
    (0..b.len())
        .any(|i| b[i] == b'|' && b.get(i + 1) != Some(&b'|') && (i == 0 || b[i - 1] != b'|'))
}

fn word_in(text: &str, name: &str) -> bool {
    let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == ':' || c == '.' || c == '-';
    text.match_indices(name).any(|(i, _)| {
        let before = text[..i].chars().next_back().is_none_or(|c| !is_word(c));
        let after = text[i + name.len()..]
            .chars()
            .next()
            .is_none_or(|c| !is_word(c));
        before && after
    })
}

/// Whether `text` calls `name`: the word where a command starts (after a separator, `(`, `{`, a backtick or a
/// keyword such as `then` or `!`), not as an argument (`run(){ uv run x | head; }` doesn't call itself).
fn calls(text: &str, name: &str) -> bool {
    const LEADS: &[&str] = &[
        "then", "do", "else", "elif", "if", "while", "until", "!", "time", "exec", "command",
        "nohup", "coproc",
    ];
    let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == ':' || c == '.' || c == '-';
    text.match_indices(name).any(|(i, _)| {
        let after_ok = text[i + name.len()..]
            .chars()
            .next()
            .is_none_or(|c| !is_word(c));
        if !after_ok || text[..i].chars().next_back().is_some_and(is_word) {
            return false;
        }
        let before = text[..i].trim_end();
        match before.chars().next_back() {
            None => true,
            Some(';' | '&' | '|' | '(' | '{' | '`' | '\n') => true,
            Some(_) => {
                let last = before
                    .rsplit(|c: char| c.is_whitespace())
                    .next()
                    .unwrap_or("");
                LEADS.contains(&last)
            }
        }
    })
}

/// Whether `command` defines functions that start themselves, directly or through each other, in the background,
/// a pipe or a coprocess; or loops forever starting background jobs without waiting for them.
fn fork_bomb(command: &str) -> bool {
    let mut bodies: HashMap<String, String> = HashMap::new();
    for c in FUNCTION.captures_iter(command) {
        let name = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
        bodies.insert(name.to_string(), c[3].to_string());
    }
    let spawns = |body: &str| backgrounds(body) || pipes(body) || word_in(body, "coproc");
    // A cycle among the functions that passes through one that spawns.
    for (start, body) in &bodies {
        if !spawns(body) {
            continue;
        }
        let mut seen: HashSet<&str> = HashSet::new();
        let mut todo: Vec<&str> = bodies
            .keys()
            .filter(|n| calls(body, n))
            .map(String::as_str)
            .collect();
        while let Some(n) = todo.pop() {
            if n == start {
                return true;
            }
            if seen.insert(n) {
                if let Some(b) = bodies.get(n) {
                    todo.extend(bodies.keys().filter(|m| calls(b, m)).map(String::as_str));
                }
            }
        }
    }
    ENDLESS.captures_iter(command).any(|c| endless_spawn(&c[1]))
}

/// Whether an endless loop's body starts background jobs with nothing to stop it: a background job (also one in a
/// subshell, `(work &)`) and no `wait`, `break`, `exit` or `return` that runs. One inside `if false`, or inside a
/// subshell (`(wait)` waits for the subshell's own jobs), doesn't count; a `wait` doesn't either once a job is
/// `disown`ed, or when the jobs start in a subshell.
fn endless_spawn(body: &str) -> bool {
    static DEAD_IF: LazyLock<Regex> =
        LazyLock::new(|| re(r"\bif\s+(?:false|!\s*true|!\s*:)\s*;\s*then\b.*?\bfi\b"));
    let body = DEAD_IF.replace_all(body, " ");
    // Split off what runs in subshells: `( … )` that isn't `$( … )` or `(( … ))`.
    let mut top = String::new();
    let mut subs: Vec<String> = Vec::new();
    let mut depth = 0usize;
    let chars: Vec<char> = body.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        let prev = if i > 0 { chars[i - 1] } else { ' ' };
        if c == '(' && prev != '$' && prev != '(' && chars.get(i + 1) != Some(&'(') {
            if depth == 0 {
                subs.push(String::new());
            }
            depth += 1;
            top.push(' ');
            continue;
        }
        if c == ')' && depth > 0 {
            depth -= 1;
            continue;
        }
        match subs.last_mut() {
            Some(s) if depth > 0 => s.push(c),
            _ => top.push(c),
        }
    }
    let waits = |t: &str| word_in(t, "wait") && !word_in(t, "disown");
    // A subshell that starts a job and doesn't wait for it leaves the job running when it ends.
    let sub_spawns = subs.iter().any(|s| backgrounds(s) && !waits(s));
    let stops = ["break", "exit", "return"].iter().any(|w| word_in(&top, w));
    (backgrounds(&top) && !(waits(&top) || stops)) || (sub_spawns && !stops)
}

/// The block reason when the command wipes a disk or is a fork bomb.
pub(super) fn reason(segs: &[(Vec<String>, String)], command: &str) -> Option<String> {
    if let Some(what) = segs.iter().find_map(|(s, _)| wipes(s)) {
        return Some(format!("{what} {MESSAGE_TAIL}"));
    }
    if let Some(p) = segs.iter().find_map(|(s, _)| kernel_write(s)) {
        return Some(format!(
            "{KERNEL_REASON} ({p}): it can crash, reboot or corrupt the running machine at once. Hand the command to the user to run with ! if they mean it."
        ));
    }
    // Quoted text is data here (`echo ':(){ :|:& };:'`); a string run as a command is checked on its own.
    fork_bomb(&unquoted(command)).then(|| {
        "a fork bomb (functions that start themselves in the background, or an endless loop that keeps starting background jobs) would start processes until the Mac stops responding."
            .to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn patterns_compile() {
        let _ = (&*DEVICE, &*FUNCTION, &*ENDLESS, &*DEVICE_GLOB, &*KERNEL);
    }

    #[test]
    fn wipes_by_command() {
        for s in [
            "mkfs.ext4 /dev/sdb1",
            "diskutil eraseDisk APFS X disk4",
            "diskutil apfs deleteContainer disk5",
            "dd if=img of=/dev/rdisk4 bs=4m",
            "wipefs -a /dev/sdb",
            "zpool destroy tank",
            "zfs destroy -r tank/data",
            "lvm lvremove -y vg/data",
            "cryptsetup luksFormat /dev/sdb1",
            "badblocks -wsv /dev/sda",
            "shred -n1 /dev/sda",
            "sgdisk --zap-all /dev/sda",
            "printf x > /dev/sdb",
            "cat img >/dev/disk2",
        ] {
            assert!(wipes(&seg(s)).is_some(), "{s}");
        }
        for s in [
            "mkfs.ext4 -n /dev/sda",
            "badblocks -n /dev/sda",
            "wipefs /dev/sda",
            "dd if=/dev/sda of=/tmp/mbr.bin bs=512 count=1",
            "dd if=/dev/zero of=scratch.img bs=1k count=1",
            "zpool scrub tank",
            "zfs get compression tank/data",
            "sfdisk -l /dev/sda",
            "diskutil list",
            "shred -u notes.txt",
            "echo hi > /dev/null",
            "lvremove --longhelp",
            "lvremove --reportformat json",
            "pvremove --test /dev/sda",
            "zfs destroy -nv -r tank/data",
            "mkfs.ext4 -F disk.img",
            "fdisk -lu=sectors /dev/sda",
            "sfdisk --no-act --delete /dev/sda",
        ] {
            assert!(wipes(&seg(s)).is_none(), "{s}");
        }
    }

    #[test]
    fn kernel_and_device_globs() {
        for s in [
            "dd if=/dev/zero of=/dev/sd?",
            "dd if=/dev/zero of=/dev/disk*",
            "tee /dev/sd[ab]",
            "sgdisk -p $(cat flags) /dev/sda",
        ] {
            assert!(wipes(&seg(s)).is_some(), "{s}");
        }
        for s in [
            "dd if=/dev/zero of=/dev/mem",
            "echo c > /proc/sysrq-trigger",
            "> /proc/sysrq-trigger",
            "tee /proc/sysrq-trigger",
            "echo b >>/proc/sysrq-trigger",
        ] {
            assert!(kernel_write(&seg(s)).is_some(), "{s}");
        }
        for s in [
            "cat /proc/sysrq-trigger",
            "dd if=/dev/mem of=/tmp/x",
            "ls /dev/sd?",
            "tee out.log",
            "echo 1 > /proc/sys/kernel/sysrq-x",
        ] {
            assert!(
                kernel_write(&seg(s)).is_none() && wipes(&seg(s)).is_none(),
                "{s}"
            );
        }
    }

    #[test]
    fn endless_loops() {
        for s in [
            "while true; do work & if false; then break; fi; done",
            "while true; do wait; sleep 1 & disown; done",
            "while true; do (work &) ; wait; done",
            "while true; do work & (wait); done",
            "while true; do work & if false; then wait; fi; done",
        ] {
            assert!(fork_bomb(&unquoted(s)), "{s}");
        }
        for s in [
            "while true; do work & if [ -f stop ]; then break; fi; wait; done",
            "while true; do work & wait $!; done",
            "while true; do (cd x && make); sleep 5; done",
            "while true; do x=$(date); echo $x; sleep 1; done",
            "while true; do (work & wait); done",
        ] {
            assert!(!fork_bomb(&unquoted(s)), "{s}");
        }
    }

    #[test]
    fn fork_bombs() {
        for s in [
            ":(){ :|:& };:",
            "bomb(){ bomb|bomb& }; bomb",
            "f(){ f & }; f",
            "f(){ coproc f; }; f",
            "first(){ second & }; second(){ first; }; first",
            "f(){ x | f; }; f",
            "f(){ (f &); }; f",
            "f(){ if true; then f & fi; }; f",
            "f(){ echo $(f) | cat; }; f",
            "db() { db \"$@\" | db; }",
            "db() { \"db\" | db & }; db",
            "db() { \"db\" | \"db\" & }; db",
            "db() { 'db' \"$@\" | cat; }; db",
            "db() { d\"b\" | cat; }; db",
            "db() { \"\"db | cat; }; db",
            "db() { \\db | cat; }; db",
            "db() { d\\b | cat; }; db",
            "db() { $'db' | cat; }; db",
            "db() { \"$VERIFY\" db | db; }; db",
            "db() { \"$VERIFY\" x; db | cat; }; db",
            "while \"true\"; do work & done",
            "while true; do work & done",
            "while ((1)); do work & done",
            "until false; do work & done",
            "for ((;;)); do work & done",
        ] {
            assert!(fork_bomb(&unquoted(s)), "{s}");
        }
        for s in [
            "f(){ echo hi; }; f",
            "build(){ make && make test; }; build",
            "retry(){ \"$@\" || { sleep 1; retry \"$@\"; }; }; retry make",
            "while true; do work & wait; done",
            "while true; do sleep 1; done",
            "for f in *; do gzip \"$f\" & done; wait",
            "server & sleep 2 && curl localhost",
            "while true; do work & break; done",
            "echo ':(){ :|:& };:'",
            "run(){ uv run x | head; }; run",
            "run(){ echo run | head; }; run",
            "db() { \"$VERIFY\" db \"$@\" | tail -n +2; }",
            "db() { \"/opt/x/verify.sh\" db \"$@\" | tail; }",
            "db() { '/opt/my tools/verify' db | tail; }",
            "db() { \"${V:-x}\" db & }",
            "db() { \"$VERIFY\" 'db' | tail; }",
            "db() { echo \"db\" | cat; }",
            "db() { grep -c '| db' x & }",
            "nt(){ uv run --with pyte python x.py \"$@\" >/dev/null 2>&1 & }; nt a",
        ] {
            assert!(!fork_bomb(&unquoted(s)), "{s}");
        }
    }
}
