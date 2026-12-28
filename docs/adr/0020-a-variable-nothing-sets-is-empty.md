# 20. A variable nothing sets is empty

Status: accepted, 2026-12-28

## Context

`$y sudo ls` runs `sudo ls` when `y` isn't set, and `su${y}do ls` does too. The rules saw a command called `$y`, or
`su${y}do`. With such a word in front, deletes, force pushes, printed tokens and pushes to `main` all got through.
Dropping every variable would refuse ordinary commands: `TOOL=./cli; $TOOL env` doesn't run `env`.

## Decision

- `src/bash/empty_words.rs` follows a command in order and keeps what each variable holds. It writes the command out
  without what turns out empty: a variable nothing sets, one emptied or `unset`, `${x#abc}` where `x` is `abc`, and
  `$(true)`, `` `true` `` or `` `` ``.
- A variable counts as set when the command, a command around it, the environment or the shell itself may set it.
  Claude's Bash has no variable the hook can't see (compared on 2026-12-28).
- After `source f` or `eval "$(...)"` every variable may be set, so `source ./vars.sh; $TOOL env` passes.
- In an argument that stays a word (`git push origin $REF:main`), only a variable that splits a word is left out
  (`ma${y}in`). The rules already read the rest as unknown.
- `"$@"` and `$1` are empty only in the command itself. A function, a script and `bash -c` get arguments.
- `DRY=; [ $n ] && DRY=echo; $DRY git push` may run either way, so it is read both ways.
- These are extra readings. The command as written is checked too, so nothing it stopped is lost.

## Consequences

- `tests/empty_words.rs` asks the real bash and zsh whether they run each form. Add a form there first.
- `$DRY git push origin away/x` waits in away mode when `DRY` isn't set: a push is only let through written plainly.
