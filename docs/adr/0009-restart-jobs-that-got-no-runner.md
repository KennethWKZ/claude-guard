# 0009: jobs that got no runner are restarted automatically

Status: accepted, 2026-12-25

## Context

GitHub cancels a job on its own runners when none is free within 15 minutes, with "The job was not acquired by Runner of
type hosted even after multiple attempts". `timeout-minutes` doesn't change that: the macOS jobs have 60. macOS arm64
runners run short, and GitHub says so in a notice on each job. From 16 to 25 December 2026, 43 of 209 macOS jobs ended
this way, in 17 of 62 runs. One release needed 10 attempts, each started by hand.

## Decision

`.github/workflows/retry-no-runner.yml` runs when a `ci` or `release` run fails. It restarts the failed jobs only when
GitHub's message on every one of them says no runner was found, and follows the run until it passes, up to 12 attempts.

It restarts nothing when:

- a job failed for any other reason, such as a failing test;
- a person cancelled the run (GitHub's message names them);
- a newer run of the same workflow exists for that branch or tag;
- the run comes from a fork.

The job may restart runs (`actions: write`), so it checks out no code and uses no third-party action. A restarted run
uses the same commit and the same workflow file as the first attempt, so a release is tested and built as before.

## Alternatives

- **Drop the tests from `release.yml`:** `ci` has already passed on the same commit, and one macOS job instead of four
  would wait less often. The release would then rest on another run's result, and that job could still get no runner.
- **A self-hosted Mac:** its jobs may queue for 24 hours, but a public repository's workflows would run on that Mac.
- **GitHub's larger macOS runners:** paid, also on a public repository.

## Consequences

- A release can take hours when runners are short, but needs nobody to watch it.
- If GitHub rewords its message, nothing is restarted and the run stays red, as before.
- After 12 attempts the retry run fails, and the jobs need a restart by hand.
