# 0027: A script file that deploys asks when it runs

Status: accepted, 2026-12-29

## Context

The guard reads a script file a command runs and applies its rules to the text. A plain `tofu apply` is no business of
those rules: Claude Code's own ask rules stop it. They see only the command line, so `bash a.sh` and `python3 a.py` ran
a deploy without a question.

## Decision

- A script the command runs asks when its text deploys, writes to AWS or publishes a package
  (`src/bash/script_writes.rs`). That covers shell, Python, Node, Ruby and the other languages the guard reads, a script
  the same command writes, one that another script runs, and arguments filled in (`tofu "$1"`).
- These don't ask: AWS reads and downloads (`aws s3 cp|sync` from a bucket to a folder, `-` or a variable no one sets to a
  bucket), OpenTofu reads (`plan`, `show`, `output`), a command sent through SSM and a
  push, which have rules of their own, a dry run, and calls to an emulator on this machine. Reading goes on past them, so
  a write further down still asks.
- A function in a sourced file counts when it is called.
- Two kinds of script are left alone: `tf.sh`, which the ask rules judge by its arguments, and a script listed under
  `[[scripts]]` in the permit map. `claude-guard permit` stays silent when the guard asks, so asking there would bring
  back the question for staging.

## Alternatives

- **Everything that asks in `bash -c '…'`:** on past commands that was about six questions a day, most of them reads.
- **Deploy tools only:** misses an AWS delete.

## Consequences

- A script asks even when its arguments pick a branch that doesn't deploy. List it in the permit map, or split it.
- A listed script runs unasked for any arguments the ask rules don't stop. List only scripts those rules cover.
- `tests/script_deploys.rs` runs each script every way. Add a form there first.
