//! Which `#` starts a comment, read as bash and zsh do: only one that begins a word, outside quotes and outside
//! `${...}`, `$((...))`, `((...))` and `$[...]`. Every scanner of a command asks here, since text taken for a comment
//! is text no rule sees (docs/adr/0017-a-comment-starts-a-word.md).

/// How many chars one scan may look ahead for closing brackets. Past it nothing counts as a comment, so a long
/// command gets checked in full rather than cut short.
const LOOK_AHEAD: usize = 2_000_000;

/// Follows one scan over a command's code. Ask `starts` at each char outside quotes, in order.
pub struct Comments {
    /// Before this index the text is inside an expansion, where `#` is an ordinary char.
    expansion_end: usize,
    left: usize,
}

impl Default for Comments {
    fn default() -> Self {
        Comments {
            expansion_end: 0,
            left: LOOK_AHEAD,
        }
    }
}

impl Comments {
    /// Whether a comment starts at `i`, which is code (outside quotes).
    pub fn starts(&mut self, chars: &[char], i: usize) -> bool {
        if i < self.expansion_end || self.left == 0 {
            return false;
        }
        if let Some(end) = self.expansion(chars, i) {
            self.expansion_end = end;
            return false;
        }
        chars.get(i) == Some(&'#') && self.begins_word(chars, i)
    }

    /// Where the expansion or arithmetic opening at `i` ends, when it closes.
    fn expansion(&mut self, chars: &[char], i: usize) -> Option<usize> {
        let at = |k: usize| chars.get(i + k).copied();
        match (at(0)?, at(1)?) {
            ('$', '{') => self.closes(chars, i + 1, '{', '}'),
            ('$', '[') => self.closes(chars, i + 1, '[', ']'),
            ('$', '(') if at(2) == Some('(') => self.arithmetic(chars, i + 1),
            ('(', '(') => self.arithmetic(chars, i),
            _ => None,
        }
    }

    /// `((...))` from its first `(`. One that doesn't end in `))` is a subshell in a subshell.
    pub fn arithmetic(&mut self, chars: &[char], open: usize) -> Option<usize> {
        let end = self.closes(chars, open, '(', ')')?;
        let inner = self.closes(chars, open + 1, '(', ')')?;
        (inner + 1 == end).then_some(end)
    }

    /// The index after the bracket closing the one at `open`; quoted and escaped brackets don't count.
    fn closes(&mut self, chars: &[char], open: usize, up: char, down: char) -> Option<usize> {
        let (mut depth, mut quote, mut i) = (0usize, None, open);
        while let Some(&c) = chars.get(i) {
            self.left = self.left.checked_sub(1)?;
            match quote {
                Some(q) if c == q => quote = None,
                Some('\'') => {}
                _ if c == '\\' => i += 1,
                Some(_) => {}
                None if c == '\'' || c == '"' => quote = Some(c),
                // In `${x:-{a}` the first `}` closes: only another `${` nests.
                None if c == up && (up != '{' || i == 0 || chars[i - 1] == '$') => depth += 1,
                None if c == down => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i + 1);
                    }
                }
                None => {}
            }
            i += 1;
        }
        None
    }

    /// Whether the char at `i` begins a word. Shells split words at spaces, tabs, newlines and operators only: other
    /// blanks (a carriage return, a no-break space) are part of a word.
    fn begins_word(&mut self, chars: &[char], i: usize) -> bool {
        let mut i = i;
        // A line continued with a backslash goes on as if the two chars weren't there.
        while i >= 2 && chars[i - 1] == '\n' && escaped(chars, i - 1) {
            i -= 2;
        }
        let Some(before) = i.checked_sub(1) else {
            return true;
        };
        if escaped(chars, before) {
            return false;
        }
        match chars[before] {
            // `(#` opens a subshell on a comment, or is a zsh pattern flag when a word comes before it (`*(#qN)`).
            '(' => stands_alone(chars, before) || before > 0 && "$=".contains(chars[before - 1]),
            // After `(a)` a word begins; after `$(a)`, `x=(a)` and `*(N)` the word goes on.
            ')' => self
                .opener(chars, before)
                .is_none_or(|open| stands_alone(chars, open)),
            c => " \t\n;&|<>".contains(c),
        }
    }

    /// The `(` that the `)` at `close` closes; none for a case pattern's.
    fn opener(&mut self, chars: &[char], close: usize) -> Option<usize> {
        let mut depth = 0usize;
        for i in (0..=close).rev() {
            self.left = self.left.saturating_sub(1);
            match chars[i] {
                ')' => depth += 1,
                '(' => depth -= 1,
                _ => {}
            }
            if depth == 0 {
                return Some(i);
            }
        }
        None
    }
}

/// Whether nothing but a blank or an operator comes before the `(` at `open`.
fn stands_alone(chars: &[char], open: usize) -> bool {
    open.checked_sub(1)
        .is_none_or(|b| " \t\n;&|()`".contains(chars[b]))
}

/// Whether an odd number of backslashes comes before the char at `i`.
fn escaped(chars: &[char], i: usize) -> bool {
    chars[..i].iter().rev().take_while(|c| **c == '\\').count() % 2 == 1
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `text` without its comments, read as code from end to end (no quotes).
    fn strip(text: &str) -> String {
        let chars: Vec<char> = text.chars().collect();
        let (mut comments, mut out, mut i) = (Comments::default(), String::new(), 0);
        while i < chars.len() {
            if comments.starts(&chars, i) {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            out.push(chars[i]);
            i += 1;
        }
        out
    }

    #[test]
    fn a_comment_begins_a_word() {
        for (text, code) in [
            ("a #b", "a "),
            ("#b\na", "\na"),
            ("a;#b", "a;"),
            ("a &&#b\nc", "a &&\nc"),
            ("(#b\na)", "(\na)"),
            ("$(#b\na)", "$(\na)"),
            ("x=(#b\na)", "x=(\na)"),
            ("(a)#b", "(a)"),
            ("a)#b", "a)"),
            ("a \\\n#b", "a \\\n"),
            ("a \\\\ #b", "a \\\\ "),
            ("((a) ; #b\nc)", "((a) ; \nc)"),
            ("${x #b", "${x "),
        ] {
            assert_eq!(strip(text), code, "{text:?}");
        }
    }

    #[test]
    fn a_hash_inside_a_word_or_an_expansion_is_text() {
        for text in [
            "a#b",
            "$# a",
            "${#x} a",
            "${x#y} a",
            "${x:-a #b} c",
            "${x/ #/b} c",
            "${x:-${y} #b} c",
            "${x:-'}' #b} c",
            "$(( #x )) a",
            "$((16#ff)) a",
            "((#x)) a",
            "$[ #x ] a",
            "a\\ #b",
            "a\\\n#b",
            "\\#b",
            "$(a)#b",
            "x=(a b)#c",
            "`a`#b",
            "*(#qN) a",
            "a!(#b) c",
            "a\r#b",
            "a\u{a0}#b",
            "{#,b} c",
        ] {
            assert_eq!(strip(text), text, "{text:?}");
        }
    }

    #[test]
    fn a_long_command_is_read_in_time() {
        let text = "${".repeat(100_000) + " #b";
        assert_eq!(strip(&text), text);
    }
}
