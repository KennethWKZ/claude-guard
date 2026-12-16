# 0002: A stdout redirect plus a pipe goes to both (zsh MULTIOS)

Status: accepted, 2026-12-16

## Context

The bash guard blocks a secret manager read or auth-token printer whose value reaches Claude's context. It decided
where a simple command's output goes from its own redirect first: `>/dev/null` meant gone, `> file` meant a file,
and a `|` after that redirect was ignored. That is bash's meaning.

Claude Code's Bash tool runs the user's shell, which is zsh on macOS. zsh's MULTIOS option is on by default: when
a command's stdout has both a redirect and a pipe, zsh writes to both. `cmd 2>&1 >/dev/null | head -3` therefore
prints the value through `head`, and a secret read that way reached Claude's context.

## Decision

When a simple command has a stdout redirect (`/dev/null`, a file, `>&N`) and is also piped onward (`|`, `|&`), the
guard follows the pipe as well and keeps the worse of the two destinations: the terminal or stderr over a file, a
file over "used". A pipe into a consumer (`shasum`, `wc -c`, a program that uses it) still counts as used, so
`cmd 2>&1 >/dev/null | shasum` stays allowed.

A group's own pipe is not MULTIOS: in `{ cmd >/dev/null; } 2>&1 | head` the command's only stdout redirect is
`/dev/null`, so that form keeps today's meaning and stays allowed.

## Consequences

- Under bash, `cmd 2>&1 >/dev/null | head` sends only stderr into the pipe; the guard now blocks it anyway, because
  the hook can't tell which shell runs the command and Claude's is zsh.
- A command that opens with `unsetopt multios`, `setopt no_multios` (any case, underscores ignored), `set +o multios`
  or `set -o nomultios` keeps bash's meaning: the redirect wins and the pipe gets nothing. Only a leading run of
  option commands joined by `;` or a newline counts, since each surely ran; after an `&&` a later one may not have
  run, so it can turn MULTIOS back on but not off. Option commands after `||`, `|`, `&`, or inside a group or
  subshell leave MULTIOS on. `emulate sh` and similar are not read.
- Destinations rank stderr, then a file, then this command's output, then "used": a file write blocks wherever the
  command runs, including inside `$(…)`, where its output alone would not.
- `|&` is now a command separator for every bash rule, the same as `|` (it was read as a word, so
  `cmd >/dev/null |& cat` stayed one command and its pipe was never followed). The Python reference
  (`tests/reference/guard-bash.py`) splits on it too.
