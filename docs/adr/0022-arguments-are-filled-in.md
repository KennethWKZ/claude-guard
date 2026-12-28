# 0022: Arguments are filled in where a function or a shell string uses them

Status: accepted, 2026-12-29

## Context

The rules read a function's body as written. `"$@"` and `$1` in it name nothing, so what a call handed over was never judged: `q() { "$@"; }; q dropdb app` passed, and so did `bash -c 'dropdb "$1"' x app` and `set -- app; dropdb "$1"`. Away mode missed a push hidden the same way.

## Decision

- `src/bash/arguments.rs` writes the command out with each call as what it runs: the body with its arguments in place, calls in calls and in `$(…)` included. The rules read that text beside the command as written, and the strictest answer counts. So nothing that was stopped before passes because of it.
- It covers `$1`, `"$@"`, `$*`, `$#`, `${1:-x}`, `${1##*/}`, `${@:2}`, `shift`, `for d; do`, `eval`, the string of `bash -c` with its arguments (also behind `find -exec`, `nice` and the like), and `set --`.
- A `shift` that may not run is read every way it can go.
- What a later call keeps in a variable (`local d=$1`) gets a name of its own, since other rules read one value for a name.
- A push, cloud write or deploy that only the arguments show asks as one behind a wrapper does: Claude Code's own ask rules can't see it. One on an emulator on this machine doesn't.
- An argument whose value isn't known stays a variable. `q "$D"` is then judged as the body's command with `$D` would be.
- Text with arguments filled in gets 3 seconds in all, 600 calls and 200,000 characters. Past that the command asks. It isn't blocked, because the command itself was read whole.
- Commands in a called body that only print or test are left out, unless something reads what they print. They can't change the answer and cost most of the time.

## Alternatives

- **Only functions that run their arguments (`"$@"`):** misses a body that puts one argument in a fixed command.
- **Ask whenever a function takes arguments:** nearly every use is harmless, so the question would mean nothing.
