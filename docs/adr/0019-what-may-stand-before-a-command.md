# 19. A command is read wherever the shell finds it

Status: accepted, 2026-12-28

## Context

The rules know a command by its first word. The shell allows other things before it, and other places for one:
`2>&1 sudo ls`, `noglob sudo ls`, `repeat 1 sudo ls`, `${y:-sudo} ls`, `cat <(sudo ls)`. All of them ran, and the
rules saw a command called `2`, `noglob` or `${y:-sudo}`, or an argument of `cat`.

## Decision

- `src/bash/command_start.rs` reads a command as the shell does and writes it out plainly: redirects after the words, zsh's
  `noglob`, `nocorrect`, `repeat N`, `function NAME` and `always` left out, and a default filled in where a command or an
  assigned value stands. `${DRY:+echo} git push` is read both ways, since the guard can't see whether DRY is set. What `<(...)` and `>(...)` hold is checked as a command of its own.
- These are extra readings. The command as written is checked too, so nothing it stopped is lost.
- What `<(...)` prints counts as shown only when the command reading it prints its input:
  `docker login --password-stdin < <(gh auth token)` passes and `cat <(gh auth token)` doesn't.
- A default elsewhere (`echo ${y:-sudo}`) is only text.
- `printenv 2>&1` still prints everything: a redirect that leaves the output in view isn't a name to print.

## Consequences

- `tests/command_start.rs` asks the real bash and zsh whether they run each form. Add a form there first.
- Not covered: a word that turns out empty (`$y sudo ls`, `` `true` sudo ls ``). `$TOOL env` is an ordinary command, so
  dropping such words would refuse too much.
