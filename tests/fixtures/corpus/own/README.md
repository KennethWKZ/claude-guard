# Own corpus

`claude-guard bash`'s own cases, run by `own` in `tests/corpus.rs`: every row must get its verdict, both ways. The
differential test also replays each command against the Python guard.

One row per case: `id` (section and number), `section` (what the cases test), `command` (`{TMPDIR}` is $TMPDIR without
its trailing slash), `verdict` (`block`, `ask` or `allow`), and an optional `cwd` (none is sent without it).

Rules only the Rust guard has (rust-anything, zsh modifiers, strings run as commands) keep their cases in
`tests/table_bash.rs`, since the differential test would report every one as a difference.

Scratch files from corpus work hold `id` and the verdict only, never the command (see `../external/README.md`).
