# 18. zsh's `=NAME` is read as the command it names

Status: accepted, 2026-12-28

## Context

Claude's shell on macOS is zsh, where `=NAME` at the start of a word is the path of the command NAME. `=sudo ls`,
`env =rm -rf DIR`, `x==sudo; $x ls` and `source =(echo sudo ls)` ran, and the rules saw a command called `=sudo`.

## Decision

- `src/bash/zsh_equals.rs` writes such a command out. The guard checks the text as written, then with the command's name
  (how the rules know it), then with the path it stands for (`mv x =claude-guard` replaces the guard). The strictest
  answer counts.
- It reads code only: quotes, comments and heredoc bodies stay as they are. An argument such as `pkg==1.2` isn't
  expanded by zsh, so it isn't here.
- `permit` and away pushes approve nothing with a `=NAME` in it. The repo guards check the same readings.

## Consequences

- In a bash script `=sudo` is no command, and the guard stops it anyway.
