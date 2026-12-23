# 0006: every away start needs Touch ID, and opens the usual branches

Status: accepted, 2026-12-23. Changes 0005, which asked for Touch ID only with `--push` and opened no push without it.

## Context

A plain `away start` needed no finger, because it only makes the guard stricter. But it also decides that sessions
carry on by themselves for hours, and that is the person's to say, not something a program running as them can switch
on. And the branches someone lets run are nearly always the same ones, so typing `--push` for each every night invites
naming too many, or none.

## Decision

- **Every `away start` needs Touch ID once.** The prompt shows the end time and each push that may run. No finger, no
  lease: a cancel, a wrong finger or a Mac that can't ask leaves things as they were. It lasts until the end time the
  person chose, and nothing asks again before the next start. `away off` needs none, since it only takes away.
- **Usual branches.** A `[[push]]` on the safe list with `default = true` is open on a start that names nothing.
  `--push` opens the named ones instead of those, not as well, so the short list is the one shown. `--no-push` opens
  none.
- **A damaged safe list stops a plain start** while the person is there to fix it. `--no-push` doesn't read the list.

Not chosen: opening the whole safe list by default (one bad change could go out in every repository on it), and a
password when the sensor can't be used (0005).

## Consequences

- Away mode can't be started from a phone, or when no sensor is in reach (lid closed and no Touch ID keyboard).
- `default` is a new key: an older claude-guard refuses the whole safe list when it sees it, so mark branches after the
  upgrade.
- The tests can't use a finger. A start that gets one is tested with the answer passed in; the built program is run
  where macOS's Touch ID services are out of reach, which must refuse.
