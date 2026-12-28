//! Python 3.9's `shlex`, posix mode with `whitespace_split = True`, ported state for state from `shlex.read_token`.
//! Two settings are used: guard-bash's `shlex.shlex(command, posix=True, punctuation_chars=";&|()!<>")`
//! (`split_python`) and husky's `shlex.split(command)` (`split_plain`: no punctuation characters, no comments). guard-bash's verdicts depend on how this splits a command,
//! so it keeps Python's quirks: `#` starts a comment even inside a word, a run of punctuation characters is one
//! token (`;;`, `>&`, `|&`), and an empty quoted string is a token.
//!
//! `split_lines` is guard-bash's setting plus what Python's shlex never did: an unquoted newline is a `"\n"` token
//! (a command separator, as in a shell), a comment ends at its newline without swallowing it, and a backslash before
//! a newline is a line continuation (both go, as in a shell, also inside double quotes), and a command substitution
//! inside double quotes (`"$(grep "it's" f)"`, backticks too) is read with its own nested quotes and kept as written.
//! In it and in `split_words` a comment starts only where the shell starts one (`shell_comments`).

use crate::shell_comments::Comments;

#[derive(Debug, PartialEq, Eq)]
pub enum LexError {
    NoClosingQuotation,
    NoEscapedCharacter,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Space,       // ' '
    Word,        // 'a'
    Punct,       // 'c'
    Quote(char), // '\'' or '"'
    Escape,      // '\\'
    End,         // None
}

const PUNCT: &str = ";&|()!<>";
/// How deep `split_lines` follows quotes nested in command substitutions inside double quotes.
const MAX_NEST: usize = 64;

/// What a `#` outside quotes does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hash {
    /// An ordinary char.
    Text,
    /// Starts a comment anywhere, as in Python.
    Python,
    /// Starts a comment where the shell starts one.
    Shell,
}

#[derive(Clone, Copy)]
struct Config<'a> {
    punct: &'a str,
    /// `lex.whitespace` (Python's default is " \t\r\n").
    whitespace: &'a str,
    hash: Hash,
    /// `split_lines`: newlines outside quotes are `"\n"` tokens; backslash-newline is removed.
    newline_tokens: bool,
    /// guard-bash (both passes): a command substitution inside double quotes keeps its own nested quotes.
    nested_subst: bool,
}

const WHITESPACE: &str = " \t\r\n";

struct Lexer<'a> {
    cfg: Config<'a>,
    chars: Vec<char>,
    pos: usize,
    state: State,
    pushback: Vec<char>,
    token: String,
    comments: Comments,
}

impl Lexer<'_> {
    fn is_punct(&self, c: char) -> bool {
        self.cfg.punct.contains(c)
    }

    fn is_ws(&self, c: char) -> bool {
        self.cfg.whitespace.contains(c)
    }

    fn read(&mut self) -> Option<char> {
        let c = self.chars.get(self.pos).copied();
        if c.is_some() {
            self.pos += 1;
        }
        c
    }

    /// Whether the char just read, outside quotes, starts a comment.
    fn starts_comment(&mut self, c: Option<char>) -> bool {
        match self.cfg.hash {
            Hash::Text => false,
            Hash::Python => c == Some('#'),
            Hash::Shell => c.is_some() && self.comments.starts(&self.chars, self.pos - 1),
        }
    }

    /// `instream.readline()`: the rest of the line, newline included. With `newline_tokens` the newline is put back,
    /// so it still separates commands.
    fn skip_line(&mut self) {
        while let Some(c) = self.read() {
            if c == '\n' {
                if self.cfg.newline_tokens {
                    self.pushback.push('\n');
                }
                break;
            }
        }
    }

    fn peek(&self) -> Option<char> {
        self.pushback
            .last()
            .copied()
            .or_else(|| self.chars.get(self.pos).copied())
    }

    fn next_raw(&mut self) -> Option<char> {
        self.pushback.pop().or_else(|| self.read())
    }

    /// After `$(` inside double quotes (split_lines): copy the substitution into the token as written, up to its
    /// matching `)`, following its quotes, escapes, nested `$(`/`(` and backticks as bash does. Nesting deeper than
    /// `MAX_NEST` is copied flat (the old reading) rather than recursed into.
    fn copy_subst(&mut self, depth: usize) -> Result<(), LexError> {
        let mut parens = 0u32;
        loop {
            let c = self.next_raw().ok_or(LexError::NoClosingQuotation)?;
            self.token.push(c);
            match c {
                '\\' => self.copy_escaped()?,
                '\'' if depth < MAX_NEST => self.copy_single()?,
                '"' if depth < MAX_NEST => self.copy_double(depth + 1)?,
                '`' if depth < MAX_NEST => self.copy_backtick(depth + 1)?,
                '(' => parens += 1,
                ')' if parens == 0 => return Ok(()),
                ')' => parens -= 1,
                _ => {}
            }
        }
    }

    /// The char after a backslash, copied as written.
    fn copy_escaped(&mut self) -> Result<(), LexError> {
        let d = self.next_raw().ok_or(LexError::NoEscapedCharacter)?;
        self.token.push(d);
        Ok(())
    }

    /// After `'` inside a substitution: up to and including the closing `'`.
    fn copy_single(&mut self) -> Result<(), LexError> {
        loop {
            let c = self.next_raw().ok_or(LexError::NoClosingQuotation)?;
            self.token.push(c);
            if c == '\'' {
                return Ok(());
            }
        }
    }

    /// After `"` inside a substitution: up to and including the closing `"`, with its own substitutions.
    fn copy_double(&mut self, depth: usize) -> Result<(), LexError> {
        loop {
            let c = self.next_raw().ok_or(LexError::NoClosingQuotation)?;
            self.token.push(c);
            match c {
                '\\' => self.copy_escaped()?,
                '"' => return Ok(()),
                '$' if self.peek() == Some('(') && depth < MAX_NEST => {
                    let open = self.next_raw().unwrap_or('(');
                    self.token.push(open);
                    self.copy_subst(depth + 1)?;
                }
                '`' if depth < MAX_NEST => self.copy_backtick(depth + 1)?,
                _ => {}
            }
        }
    }

    /// After a backtick: up to and including the closing backtick (a backslash escapes the next char).
    fn copy_backtick(&mut self, _depth: usize) -> Result<(), LexError> {
        loop {
            let c = self.next_raw().ok_or(LexError::NoClosingQuotation)?;
            self.token.push(c);
            match c {
                '\\' => self.copy_escaped()?,
                '`' => return Ok(()),
                _ => {}
            }
        }
    }

    fn is_newline_token(&self, c: char) -> bool {
        self.cfg.newline_tokens && c == '\n'
    }

    fn read_token(&mut self) -> Result<Option<String>, LexError> {
        let mut quoted = false;
        let mut escaped_state = State::Space;
        loop {
            let next = match self.pushback.pop() {
                Some(c) => Some(c),
                None => self.read(),
            };
            let comment = matches!(self.state, State::Space | State::Word | State::Punct)
                && self.starts_comment(next);
            match self.state {
                State::End => {
                    self.token.clear();
                    break;
                }
                State::Space => match next {
                    None => {
                        self.state = State::End;
                        break;
                    }
                    Some(c) if self.is_newline_token(c) => {
                        if !self.token.is_empty() || quoted {
                            self.pushback.push(c);
                            break;
                        }
                        self.token = "\n".to_string();
                        break;
                    }
                    Some(c) if self.is_ws(c) => {
                        if !self.token.is_empty() || quoted {
                            break;
                        }
                    }
                    Some(_) if comment => self.skip_line(),
                    Some('\\') => {
                        escaped_state = State::Word;
                        self.state = State::Escape;
                    }
                    Some(c) if self.is_punct(c) => {
                        self.token = c.to_string();
                        self.state = State::Punct;
                    }
                    Some(c) if c == '\'' || c == '"' => self.state = State::Quote(c),
                    Some(c) => {
                        self.token = c.to_string();
                        self.state = State::Word;
                    }
                },
                State::Quote(q) => {
                    quoted = true;
                    match next {
                        None => return Err(LexError::NoClosingQuotation),
                        Some(c) if c == q => self.state = State::Word,
                        Some('\\') if q == '"' => {
                            escaped_state = State::Quote(q);
                            self.state = State::Escape;
                        }
                        // guard-bash only: a command substitution inside double quotes is read as bash reads it,
                        // with its own quotes (`"$(grep "it's" f)"`), and kept in the token as written. Python's
                        // shlex ended the string at the inner `"`, so the `'` opened a quote that hid the commands
                        // after it (a parse error allows the command) or glued later lines into one word.
                        Some('$')
                            if q == '"' && self.cfg.nested_subst && self.peek() == Some('(') =>
                        {
                            self.next_raw();
                            self.token.push_str("$(");
                            self.copy_subst(0)?;
                        }
                        Some('`') if q == '"' && self.cfg.nested_subst => {
                            self.token.push('`');
                            self.copy_backtick(0)?;
                        }
                        Some(c) => self.token.push(c),
                    }
                }
                State::Escape => match next {
                    None => return Err(LexError::NoEscapedCharacter),
                    Some('\n') if self.cfg.newline_tokens => self.state = escaped_state,
                    Some(c) => {
                        // In posix shells, only the quote itself or the escape character may be escaped in quotes.
                        if let State::Quote(q) = escaped_state {
                            if c != '\\' && c != q {
                                self.token.push('\\');
                            }
                        }
                        self.token.push(c);
                        self.state = escaped_state;
                    }
                },
                State::Word | State::Punct => match next {
                    None => {
                        self.state = State::End;
                        break;
                    }
                    Some(c) if self.is_newline_token(c) => {
                        self.pushback.push(c);
                        self.state = State::Space;
                        if !self.token.is_empty() || quoted {
                            break;
                        }
                    }
                    Some(c) if self.is_ws(c) => {
                        self.state = State::Space;
                        if !self.token.is_empty() || quoted {
                            break;
                        }
                    }
                    Some(_) if comment => {
                        self.skip_line();
                        self.state = State::Space;
                        if !self.token.is_empty() || quoted {
                            break;
                        }
                    }
                    Some(c) if self.state == State::Punct => {
                        if self.is_punct(c) {
                            self.token.push(c);
                        } else {
                            self.pushback.push(c);
                            self.state = State::Space;
                            break;
                        }
                    }
                    Some(c) if c == '\'' || c == '"' => self.state = State::Quote(c),
                    Some('\\') => {
                        escaped_state = State::Word;
                        self.state = State::Escape;
                    }
                    Some(c) if !self.is_punct(c) => self.token.push(c),
                    Some(c) => {
                        self.pushback.push(c);
                        self.state = State::Space;
                        if !self.token.is_empty() || quoted {
                            break;
                        }
                    }
                },
            }
        }
        let result = std::mem::take(&mut self.token);
        if !quoted && result.is_empty() {
            return Ok(None);
        }
        Ok(Some(result))
    }
}

/// `list(lex)`: every token, or the ValueError Python would raise: guard-bash's own reading, where a newline is a
/// space. The guard's first pass uses it so its verdicts match the Python guard's; `split_lines` is the second.
pub fn split_python(command: &str) -> Result<Vec<String>, LexError> {
    run(
        command,
        Config {
            punct: PUNCT,
            whitespace: WHITESPACE,
            hash: Hash::Python,
            newline_tokens: false,
            nested_subst: true,
        },
    )
}

/// `split_python`, with comments as the shell reads them.
pub fn split_words(command: &str) -> Result<Vec<String>, LexError> {
    run_as_shell(command, WHITESPACE, false)
}

/// `split_words`, with unquoted newlines as `"\n"` tokens and backslash-newline removed (see the module comment).
pub fn split_lines(command: &str) -> Result<Vec<String>, LexError> {
    run_as_shell(command, " \t\r", true)
}

/// A command that can't be split passes unread. So when a `#` read as text leaves a quote open (`(ls)#don't`), it is
/// read as Python's comment instead, and what comes after that line is still checked.
fn run_as_shell(
    command: &str,
    whitespace: &str,
    newline_tokens: bool,
) -> Result<Vec<String>, LexError> {
    let read = |hash| {
        run(
            command,
            Config {
                punct: PUNCT,
                whitespace,
                hash,
                newline_tokens,
                nested_subst: true,
            },
        )
    };
    read(Hash::Shell).or_else(|e| read(Hash::Python).map_err(|_| e))
}

/// `shlex.split(command)` (posix): no punctuation characters, `#` is an ordinary character.
pub fn split_plain(command: &str) -> Result<Vec<String>, LexError> {
    run(
        command,
        Config {
            punct: "",
            whitespace: WHITESPACE,
            hash: Hash::Text,
            newline_tokens: false,
            nested_subst: false,
        },
    )
}

/// `shlex.shlex(command, posix=True, punctuation_chars=punct)` with `whitespace_split = True`, `commenters = ""`
/// and `lex.whitespace = whitespace`: the settings the repo guards use (`punct` "();<>|&" is Python's
/// `punctuation_chars=True`).
pub fn split_with(command: &str, punct: &str, whitespace: &str) -> Result<Vec<String>, LexError> {
    run(
        command,
        Config {
            punct,
            whitespace,
            hash: Hash::Text,
            newline_tokens: false,
            nested_subst: false,
        },
    )
}

fn run(command: &str, cfg: Config) -> Result<Vec<String>, LexError> {
    let mut lx = Lexer {
        cfg,
        chars: command.chars().collect(),
        pos: 0,
        state: State::Space,
        pushback: Vec::new(),
        token: String::new(),
        comments: Comments::default(),
    };
    let mut out = Vec::new();
    while let Some(t) = lx.read_token()? {
        out.push(t);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(c: &str) -> Vec<String> {
        split_python(c).unwrap()
    }

    #[test]
    fn python_examples() {
        assert_eq!(s("a && b; c|d"), ["a", "&&", "b", ";", "c", "|", "d"]);
        assert_eq!(s("cat .env 2>&1"), ["cat", ".env", "2", ">&", "1"]);
        assert_eq!(s("echo 'a b' \"c\\\"d\""), ["echo", "a b", "c\"d"]);
        assert_eq!(s("echo \"a\\nb\""), ["echo", "a\\nb"]);
        assert_eq!(s("a#b c"), ["a"]);
        assert_eq!(s("x ''"), ["x", ""]);
        assert_eq!(s("(cd x);;y"), ["(", "cd", "x", ");;", "y"]);
        assert_eq!(
            split_python("cat \"unterminated"),
            Err(LexError::NoClosingQuotation)
        );
        assert_eq!(split_python("a\\"), Err(LexError::NoEscapedCharacter));
        assert_eq!(split_plain("cd x;y #z").unwrap(), ["cd", "x;y", "#z"]);
        assert_eq!(
            split_plain("git -C 'a b' worktree add ../wt").unwrap(),
            ["git", "-C", "a b", "worktree", "add", "../wt"]
        );
    }

    #[test]
    fn split_lines_newlines() {
        let l = |c: &str| split_lines(c).unwrap();
        assert_eq!(l("cd x\nsudo ls"), ["cd", "x", "\n", "sudo", "ls"]);
        assert_eq!(l("a\n\nb"), ["a", "\n", "\n", "b"]);
        assert_eq!(l("a;\nb"), ["a", ";", "\n", "b"]);
        assert_eq!(l("a |\n b"), ["a", "|", "\n", "b"]);
        assert_eq!(l("a # note\nb"), ["a", "\n", "b"]);
        assert_eq!(l("a#note\nb"), ["a#note", "\n", "b"]);
        assert_eq!(l("echo ${#x}; ls"), ["echo", "${#x}", ";", "ls"]);
        assert_eq!(l("a)#don't\nb"), ["a", ")", "\n", "b"]);
        assert_eq!(l("echo 'a\nb'"), ["echo", "a\nb"]);
        assert_eq!(l("echo \"a\nb\""), ["echo", "a\nb"]);
        assert_eq!(l("cd x \\\n && ls"), ["cd", "x", "&&", "ls"]);
        assert_eq!(l("ec\\\nho hi"), ["echo", "hi"]);
        assert_eq!(l("echo \"a\\\nb\""), ["echo", "ab"]);
        assert_eq!(l("echo 'a\\\nb'"), ["echo", "a\\\nb"]);
        assert_eq!(l("\n"), ["\n"]);
        // Python's split keeps reading a newline as a space.
        assert_eq!(s("cd x\nsudo ls"), ["cd", "x", "sudo", "ls"]);
    }
}
