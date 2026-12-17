# 0003: `>/dev/null` before a pipe blocks for any command (zsh MULTIOS)

Status: accepted, 2026-12-18

## Context

Record 0002 made the secret rules follow a pipe after a stdout redirect, because zsh's MULTIOS (on by default, and
Claude Code's Bash tool runs zsh) writes stdout to the redirect target and into the pipe. That only covers commands
the guard knows print a secret. A script it doesn't know can print one too: `helper.sh 2>&1 >/dev/null | head`,
meant to show only the script's errors, printed the key the script wrote to stdout into Claude's context.

In zsh, `>/dev/null` on a command that is also piped onward never does what it says: stdout still reaches the
pipe. The writer meant to drop stdout, so the command is wrong whatever it runs.

## Decision

The bash guard blocks a simple command whose stdout redirect is `/dev/null` (`>`, `1>`, `&>`, `>>`) and which is
piped onward (`|`, `|&`), for any command, while MULTIOS is on. The message names the forms that do what was meant:
`{ cmd >/dev/null; } 2>&1 | …` to pipe only stderr, no pipe to drop all output, or a leading `unsetopt multios;`.

- Only text zsh runs counts: the command and its `$(…)` bodies. A string bash, sh or a wrapper runs (`bash -c '…'`)
  has no MULTIOS and isn't read. Strings zsh runs from a string (`zsh -c`, `eval`, heredocs fed to zsh) aren't
  followed either; the rule targets the form typed at the prompt.
- A leading `unsetopt multios` (the forms record 0002 reads) turns it off, also for `$(…)` bodies after it.
- `2>/dev/null |` is untouched: only stdout's redirect counts.
- A group's own pipe is not MULTIOS: in `{ cmd >/dev/null; } 2>&1 | head` the command isn't piped itself.
- It also blocks `cmd 2>&1 >/dev/null | shasum`, which record 0002 lets through for secret reads: no secret leaks
  there, but stdout still reaches `shasum`, so the hash isn't of what the writer meant.

## Consequences

- It runs last, after rule 7 (zsh modifiers), so nothing in it can cost another rule its verdict; a panic blocks.
- Rust only: the Python reference allows these commands, so the differential test accepts this rule's block as a
  known difference.
