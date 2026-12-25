# 0007: a wait loop on `pgrep -f` needs a time limit, in every session

Status: accepted, 2026-12-25

## Context

A subagent waited for a test run with `until ! pgrep -f "<test command>"; do sleep 10; done`, twice for the same run.
The run ended within minutes and the loops ran for 17 hours, until one was killed by hand.

`pgrep -f` matches whole command lines. macOS leaves the calling shell and its parents out, so one loop alone ends. A
second loop on the same text is another process whose command line holds it, so each sees the other and neither ends.
Any other shell that quotes the text does the same.

Nothing else stops such a loop. The wait-loop rule covers only the main session's foreground, a foreground call past
its limit moves to the background and runs on, and a `timeout` on a background call is ignored.

## Decision

`claude-guard bash` denies an `until` or `while` loop that sleeps and polls `pgrep -f`, unless the loop compares a clock
or a counter, or runs under `timeout`. It applies to the main session and subagents, foreground and background. The
message gives the ways that end: run the job itself in the background, wait on its process ID, or add a limit.

Script files the command runs are read for such a loop too, at any depth, with the readers the other rules use
(`bash x.sh`, `./x.sh`, `source x.sh`, `cat x.sh | bash`, scripts the command writes first). The message names the file.
A run under `timeout` isn't followed, because it ends.

`pgrep` without `-f` passes, because it matches program names. So do `for` loops, which end by themselves.

## Consequences

- A `[x]yz` pattern, which doesn't match other loops, is denied too without a limit: another session's run of the same
  tool still matches it.
- A sourced file that only defines a function with such a loop is denied too: the guard can't tell if it's called.
- A counter that starts again counts as a limit, so a loop that resets it while the job runs passes.
- Not seen: loops in Python or Node programs, scripts outside the project and temp folders, commands sent to another
  machine or a container, and `ps | grep` (2 loops in recent sessions, against 113 with `pgrep`).
- Text that can't be read as shell passes: this rule prevents a slip, not an attack.
- Rust only: the differential test accepts this rule's block as a known difference.
