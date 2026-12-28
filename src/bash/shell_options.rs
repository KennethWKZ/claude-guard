//! What a shell runs, told from its options: `bash -o pipefail x.sh`, `bash -c -e STRING`, `… | bash +x`.
//! docs/adr/0024-a-shells-options-are-read.md has the reasoning.

use super::{pyfs, re};
use regex::Regex;
use std::sync::LazyLock;

/// What `flatten_substitutions` puts for a substitution it can't tell the output of.
const UNKNOWN: &str = "__substitution__";

/// A shell's arguments (redirections left out), read as the shell reads them.
#[derive(Default)]
pub(super) struct ShellCall {
    /// `-c`: its first operand is a string of commands.
    string: bool,
    /// `-s`: it runs its input, and the operands are arguments.
    input: bool,
    /// `-n`: it only checks the syntax.
    only_reads: bool,
    /// Some word may turn into any option: `"$(echo -x)"`.
    unsure: bool,
    /// Where the first word that isn't an option is, or the end.
    operand: usize,
    /// The first operand after that one: a word before it may be an option that takes it (`"$(echo -o)" pipefail`).
    next: Option<usize>,
    words: usize,
    /// Files it runs before anything else (`--rcfile F`).
    startup: Vec<usize>,
}

impl ShellCall {
    /// Where the strings it runs, or may run, are.
    pub(super) fn strings(&self) -> Vec<usize> {
        if self.string || self.unsure {
            self.operands()
        } else {
            Vec::new()
        }
    }

    /// Where the script files it runs, or may run, are.
    pub(super) fn files(&self) -> Vec<usize> {
        if self.only_reads {
            return Vec::new();
        }
        let mut out = self.startup.clone();
        if !self.string && !self.input {
            out.extend(self.operands());
        }
        out
    }

    /// Whether it runs its input, or may. Without an operand it does, `-s` or not.
    pub(super) fn runs_input(&self) -> bool {
        !self.string && (self.input || self.unsure || self.operand >= self.words)
    }

    /// Where the arguments after `-s` start.
    pub(super) fn input_arguments(&self) -> Option<usize> {
        (self.input && self.operand < self.words).then_some(self.operand)
    }

    /// `-c` with its string still to come.
    pub(super) fn wants_string(&self) -> bool {
        self.string && self.operand >= self.words
    }

    fn operands(&self) -> Vec<usize> {
        std::iter::once(self.operand)
            .chain(self.next)
            .filter(|i| *i < self.words)
            .collect()
    }
}

pub(super) fn read(shell: &str, args: &[String]) -> ShellCall {
    // zsh and ksh also take an option's name in the same word: `-oextendedglob`.
    let attached = matches!(pyfs::basename(shell), "zsh" | "ksh");
    let mut call = ShellCall {
        words: args.len(),
        ..Default::default()
    };
    let mut i = 0;
    while let Some(a) = args.get(i).map(String::as_str) {
        if a == "--" || a == "-" {
            i += 1;
            break;
        }
        if let Some(end) = open_backtick(&args[i..]) {
            call.unsure = true;
            i += end + 1;
            continue;
        }
        if may_be_an_option(a) {
            call.unsure = true;
            i += 1;
            continue;
        }
        if let Some(long) = a.strip_prefix("--") {
            i += 1;
            if matches!(long, "rcfile" | "init-file") {
                call.startup.extend((i < args.len()).then_some(i));
                i += 1;
            } else if long == "emulate" {
                i += 1;
            }
            continue;
        }
        let on = a.starts_with('-');
        if !on && !a.starts_with('+') {
            break;
        }
        i += 1;
        let mut letters = a[1..].chars();
        while let Some(c) = letters.next() {
            match c {
                'c' if on => call.string = true,
                's' if on => call.input = true,
                'n' => call.only_reads = on,
                '$' | '`' => {
                    call.unsure = true;
                    break;
                }
                'o' | 'O' => {
                    let rest = letters.as_str();
                    let inside = attached && !rest.is_empty();
                    let name = if inside {
                        Some(rest)
                    } else {
                        args.get(i).map(String::as_str)
                    };
                    if name == Some("noexec") {
                        call.only_reads = on;
                    }
                    if inside {
                        break;
                    }
                    i += 1;
                }
                _ => {}
            }
        }
    }
    call.operand = i.min(args.len());
    if call.unsure && call.operand < args.len() {
        let after = call.operand + 1;
        call.next = Some(after + read(shell, &args[after..]).operand);
    }
    call
}

/// How many words after the first an unquoted `` `…` `` that opens the first one goes on: the lexer splits it.
fn open_backtick(words: &[String]) -> Option<usize> {
    let first = words.first()?;
    if !first.starts_with('`') || first.matches('`').count() > 1 {
        return None;
    }
    words[1..]
        .iter()
        .position(|w| w.contains('`'))
        .map(|k| k + 1)
}

/// True for a word that may turn into an option once expanded: `$(echo -x)`, `${o:--x}`. Not `$(which run)`, which
/// prints a path, nor `$(brew --prefix)/run.sh`.
fn may_be_an_option(word: &str) -> bool {
    static EXPANDED: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?s)^(?:\$\(.*\)|`.*`|\$\{\w+:?[-+=][-+$`].*\})[A-Za-z]*$"));
    static A_PATH: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(?:\$\(|`)\s*(?:which|command -v|type -p|whence -p|mktemp|realpath|readlink -f|pwd)\b[^;&|<>()`\n]*(?:\)|`)$",
        )
    });
    word == UNKNOWN || EXPANDED.is_match(word) && !A_PATH.is_match(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(line: &str) -> (Vec<String>, ShellCall) {
        let words: Vec<String> = line.split(' ').map(|w| w.replace('_', " ")).collect();
        let c = read(&words[0], &words[1..]);
        (words[1..].to_vec(), c)
    }

    #[test]
    fn the_script_is_found_past_the_options() {
        for line in [
            "bash F",
            "bash -o pipefail F",
            "bash -eo pipefail F",
            "bash -oe pipefail F a",
            "bash +x F",
            "bash -O extglob F -n",
            "bash -n +n F",
            "bash -- F",
            "bash - F -c",
            "zsh -oextendedglob F",
            "zsh -o extendedglob F",
            "zsh --emulate sh F",
            "bash `echo -x` F",
            "bash $(echo_-x) F",
            "bash $(echo_-o) pipefail F",
            "bash $(echo_-o) pipefail -e - F",
        ] {
            let (words, c) = call(line);
            assert!(c.files().iter().any(|i| words[*i] == "F"), "{line}");
        }
        for line in [
            "bash -n F",
            "bash -o noexec F",
            "bash -s F",
            "bash -c F",
            "bash run.sh F",
            "bash $(which_run) F",
            "bash $(brew_--prefix)/run.sh F",
        ] {
            let (words, c) = call(line);
            assert!(!c.files().iter().any(|i| words[*i] == "F"), "{line}");
        }
    }

    #[test]
    fn a_string_is_the_first_operand_after_every_option() {
        for line in [
            "bash -c S",
            "bash -c -e S",
            "bash -c -- S x",
            "bash -co pipefail S",
            "bash -c -o pipefail S",
            "zsh -c -e S",
            "bash $(echo_-c) S",
        ] {
            let (words, c) = call(line);
            assert_eq!(
                c.strings().first().map(|i| words[*i].as_str()),
                Some("S"),
                "{line}"
            );
        }
        assert!(call("bash run.sh S").1.strings().is_empty());
        assert!(call("bash -c -x").1.wants_string());
    }

    #[test]
    fn a_shell_without_a_script_runs_its_input() {
        for line in [
            "bash -o pipefail",
            "bash +x",
            "bash -O extglob",
            "bash -e -s x",
            "bash $(echo_-s)",
            "bash $(echo_-s) a",
            "bash -",
        ] {
            assert!(call(line).1.runs_input(), "{line}");
        }
        for line in [
            "bash x.sh",
            "bash -o pipefail x.sh",
            "bash -c ls",
            "bash $(which_run)",
        ] {
            assert!(!call(line).1.runs_input(), "{line}");
        }
    }
}
