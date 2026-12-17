# 0004: `ok <id>` is for the person, so the bash guard blocks it

Status: accepted, 2026-12-18

## Context

heeler-kit's `ok` saves a one-line command under a 6-hex id (`ok --save '<command>'`) so a person can run it by
typing `! ok <id>` on a phone instead of a long line. Scripts use it for lines the person must approve (a forge
`sudo -u` line sent through SSM, for example). `ok <id>` runs the saved line with `exec /bin/bash -c` from a data
file, so the bash guard sees only `ok 7f3a2c`, never what runs. An agent that runs `ok <id>`, by mistake after reading
a script's output or on purpose after its own `--save`, gets past every bash rule. Until now only prose said not to.

## Decision

`claude-guard bash` blocks a simple command `ok` whose only argument is a 6-character hex id (any case), as the verb
(also by path, `~/.local/bin/ok`), after a wrapper (`timeout`, `nice`, ...) and inside strings the guard follows
(`bash -c`). `ok` (list), `ok --save …`, `ok --help` and anything with other arguments pass. The message tells the
agent to show the person `! ok <id>` instead.

## Consequences

- The person's own runs are untouched: a `!` command in Claude Code and a terminal never reach the hook.
- Matched by name, not by resolving PATH, so any copy of `ok` is covered; another program named `ok` given exactly one
  6-hex argument would be blocked too.
- After a wrapper the first `ok` word counts, as for rust-anything: `timeout 9 grep ok 7f3a2c` is read as a run.
- Rust only: the differential test accepts this rule's block as a known difference.
