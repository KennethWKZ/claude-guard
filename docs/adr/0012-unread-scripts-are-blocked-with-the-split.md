# 0012: A script written and run in one command is blocked, with the way to split it

Status: accepted, 2026-12-27

## Context

A command that writes a script with sed, awk, cp or the like and runs it asked for approval, since the guard can't read
the text before it runs. From 25 to 27 December this came up 117 times (30 of them refusals to subagents). The person approved
each one, so agents never saw the advice to split the command and kept writing it the same way.

## Decision

The command is blocked, and the message says to write the script first and run it in a second command. The guard then
reads the script from disk and checks it with every rule.

It still asks in three cases:

- The command also runs downloaded, decoded or clipboard content. Split in two, that approval would be lost.
- The writing and running happen inside a script already on disk, which the caller can't split.
- The writer is a bare redirect, which can be conflict markers in a quoted search pattern.

## Alternatives

- **Keep asking:** the person approves without being able to see the script, and nothing changes.
- **Work out what sed would write:** possible for simple edits, but a wrong guess would pass a script nobody checked.

## Consequences

- An agent spends one more command. The person sees no dialog, and a queued one no longer waits for them in away mode.
