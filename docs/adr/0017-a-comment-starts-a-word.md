# 17. A comment starts a word, as in the shell

Status: accepted, 2026-12-28

## Context

The word splitter was ported from Python's `shlex`, which starts a comment at any `#` outside quotes. A shell starts one
only where a word starts. So after `$#`, `${#x}`, `${x#y}` or plain `a#b`, the guard dropped the rest of the line and the
shell ran it: `echo ${#x}; sudo ls` passed every rule. Other scanners had checks of their own, each with gaps
(`a\ #b`, `${x:- #b}`, `$(( #x ))`).

## Decision

- `src/shell_comments.rs` is the only place that decides whether a `#` starts a comment. Every scanner of a command asks
  it: the word splitter, heredocs, substitutions, assignments, zsh modifiers and the repo guards.
- It follows bash and zsh. Where they differ, the reading that shows more to the rules wins.
- The first pass keeps Python's reading, so its verdicts still match the reference guard. The second pass reads as the
  shell does and catches what the first one drops.
- A command that can't be split passes unread, so text wrongly kept could open a quote and hide more than it shows. When
  the shell's reading can't be split, Python's is used.

## Consequences

- `tests/hash_words.rs` asks the real bash and zsh whether they run on after each form. Add a form there first.
