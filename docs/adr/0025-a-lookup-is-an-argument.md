# 0025: A plain lookup in a file command is an argument, not the end of the command

Status: accepted, 2026-12-29

## Context

The lexer ends a command at a `)`, so in `cp $K/$(basename d/x.go) d/x.go` the last word looked like a command. After an
edit of `d/x.go` in the same command, that read as running a script the guard hadn't read (ADR 0012), and it was
blocked. Restoring a file after a trial edit is written this way.

## Decision

For this rule only, the words after an unquoted `$(…)` stay the command's arguments when all of these hold:

- The command is `cp`, `mv`, `chmod`, `cmp`, `diff`, `ls`, `cat` or `wc`. None of them runs a file it's given.
- The `$(…)` holds one `basename`, `dirname`, `realpath`, `stat`, `date`, `id` or `pwd`, with nothing nested in it, no
  second command and no redirection.
- The command defines no function or alias with one of those names, and sources no file.

Any other run of the file in the command is found as before.

## Alternatives

- **Every substitution as one word:** `$(echo bash) ./x.sh` and `cp $(echo a; ./x.sh) y` run the script, and would pass.
- **Every rule that splits commands this way:** the split also finds a command after a substitution that turns out
  empty, so the others keep it.
- **Only tell the agent to quote:** `cp "$K/$(basename d/x.go)" d/x.go` passes, but the first try is still refused.

## Consequences

- `tests/lookups.rs` holds the forms that must pass and those that must still stop. Add a form there first.
