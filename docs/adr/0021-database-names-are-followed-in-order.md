# 0021: Database names are followed in the order the shell runs a command

Status: accepted, 2026-12-29

## Context

A drop on the shared local test MySQL (127.0.0.1:3307, the `local-mysql` container) needs no approval when every database it names ends `_test`. The guard took a name's value from anywhere in the command, set once in plain text. That was wrong both ways:

- `d=a_test; read d < f; … "DROP DATABASE $d"` passed and dropped whatever `f` says. So did `printf -v`, `eval`, `source`, `d+=`, a loop that changes the name, and `(d=a_test)`. The server's address had the same hole (`H=127.0.0.1; read H < f`).
- `d=m_${p##*:}`, `d=$p`, a name used inside `docker exec local-mysql sh -c "…"`, and any drop with another line after it asked, though every name was a test one.

## Decision

- `src/bash/held_values.rs` reads a command in the order the shell runs it and works out every value a name may hold at each place it is used: through `&&`, `||`, pipes, `if`, loops, `case`, subshells, functions, `eval`, `unset` and sourced files. The database rule trusts only that, for names, host and port. Every value must be a test database.
- What can't be followed is unknown and asks: `read`, `$(…)`, `eval "$x"`, arrays, globs, text that doesn't parse, too many values (64) or too much work.
- **An empty name doesn't ask when another value is a test database.** After `x && d=a_test; … $d` the name may be empty, and `DROP DATABASE` without a name only fails. A name nothing ever sets still asks, and so does an empty one with another word after it.
- **`source` is read.** The command asks when the file changes the name after it was set, or can't be read. A name set after the `source` is known whatever the file does. A file the command itself writes is read as written, once; written twice, or in another way, it is unknown.
- A client behind another program (`docker exec`, `timeout`, `sh -c` in the container) is checked with its words as this shell writes them out. A name in single quotes stays the inner shell's.
- An unquoted variable among the client's words may hold options, so one that isn't known asks.
- `local-mysql` isn't the local container when `DOCKER_HOST`, `DOCKER_CONTEXT`, `docker --context|-H` or `docker context use` names another machine.
- Only the line-by-line pass judges drops: the first pass took the next line's words for the client's.
- Framework wipes (`artisan migrate:fresh`) and `aws` deletes on the local emulator no longer trust a value something else in the command may have changed.

## Alternatives

- **Only work out `${p##*:}`:** the drops people run sit in `sh -c`, so they would still ask, and the hole would stay.
- **Never ask for `local-mysql`:** a wrong name would delete another session's or repository's database.

## Always asks

- Arrays (`"${dbs[@]}"`) and names the server lists (`SHOW DATABASES`).
