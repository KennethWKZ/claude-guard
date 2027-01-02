# 0023: The next line's words aren't this command's arguments

Status: accepted, 2026-12-29

## Context

A command is read twice. The first pass joins its lines, as the Python guard did; the second reads line by line, as the shell does. In the first, `grep x f` followed by a line with `mysql -uroot` looked like `grep x f mysql -uroot`, and `-uroot` holds an `r`, so it was blocked as a recursive grep. Two lines that each start `MYSQL_PWD=$(printenv …) mysql …` asked, because the second assignment looked like an argument of the first `mysql`.

## Decision

- Rules that judge a command by its own arguments, and where the second pass always sees the same command, run in that pass only: recursive `grep`, `rg --hidden`, printed secrets and database drops, and since 0.4.18 `rm -rf` (also through `xargs`), pushes, and recursive changes to system folders. When the text can't be split line by line, they run in the first. What such a command runs (`timeout 5 rm -rf …`, `xargs rm -rf`) is read the same way, because its text is built from the joined words.
- A line that ends in `\` goes on in the next one in both passes, and a quoted line break stays in its word, so `grep \` with `-r` below it is still blocked.
- A value captured the same way twice (`P=$(…) mysql` on two lines) counts as captured both times. Before, the second one looked printed.
- `echo "$(MYSQL_PWD="$X" mysql …)"` prints what the client says, not the password, so it no longer asks. Only for the database clients' own password variables, written before the client inside a `$(…)`.
- One-letter options of `mysql` written together are read letter by letter: `-Ne SQL` is `-N -e SQL`, and `-Nhfar` names a host.

## Alternatives

- **Drop the first pass:** many rules and the tests against the Python guard rest on it.
- **Only leave `-uroot` out for `grep`:** `cp -r` on the next line gives the same false alarm.

## Consequences

- `tests/joined_lines.rs` holds the forms that must pass and those that must still stop. Add a form there first.
