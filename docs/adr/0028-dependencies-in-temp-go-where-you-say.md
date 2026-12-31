# 0028: Dependencies in a temp folder go where the person says

Status: accepted, 2026-12-31

## Context

A virus scanner reads every file a process opens, and a dependency folder holds tens of thousands. An organisation can
exempt dependency folders at named places, but an agent that clones a repository into another temp folder and installs
there gets every read scanned. On one Mac, reading the same 52,000 files took 103 s scanned and 9 s exempt. A written
rule wasn't enough: agents missed it or misread it.

## Decision

- `[temp_deps]` in `environments.local.toml` lists the folders that are fine, `*` standing for one name. Without the
  table nothing is checked: which places are exempt is a fact about one machine.
- `mode = "log"`, the default, writes a `log` line to `bash.log` and says nothing. `mode = "block"` refuses, and names
  the folders to use.
- It judges installs by npm, pnpm, yarn, bun, composer, uv and `python -m venv`, and cargo builds, in a temp folder
  only. A repository's checkout and its `.claude/worktrees/` are never judged.
- An install counts for the folder that holds the lock file, where the dependency folder goes.
- It follows one folder: a `cd` is taken to work, and after one it can't read nothing is judged. This saves time and
  protects nothing, so a miss is cheaper than a wrong block.

## Alternatives

- **Judge `git clone` too:** source files are scanned in the exempt folders as well, so moving a clone gains nothing. In
  1,381 past commands it would have stopped 13 clones that installed nothing, against 3 real installs. An install in a
  misplaced clone is still judged.
- **Point `TMPDIR` at the exempt folder:** tools make folders of their own there, too deep for the exemption.
- **Judge the folders the other rules follow:** they keep every folder a command may run in, so that no delete is
  missed. Here `(cd /tmp/x && ls) && pnpm install` in a repository was blocked.

## Consequences

- Installs inside a script file, a test suite or `bash -c` aren't seen, nor any after `cd $(mktemp -d)`.
- A version before this one calls a map with `[temp_deps]` invalid, which turns `permit` off: take the table out before
  going back.
