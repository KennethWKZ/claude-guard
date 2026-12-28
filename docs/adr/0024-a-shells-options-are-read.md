# 0024: A shell's options are read to find what it runs

Status: accepted, 2026-12-29

## Context

The guard took the first word without a `-` as the script a shell runs, and the word after `-c` as its string. A shell
reads its options first, so `bash -o pipefail x.sh`, `bash +x x.sh` and `bash "$(echo -x)" x.sh` ran a script the guard
didn't read, `bash -c -e STRING` a string it didn't, and `… | bash -o pipefail` input it didn't.

## Decision

- One reader, `src/bash/shell_options.rs`, goes through a shell's options as the shell does: `-o NAME`, `-O NAME`, `+x`,
  `--rcfile F`, `--emulate MODE`, letters in one word, `--` and `-`. Every rule that needs the script, the string or
  whether the input is run asks it.
- A word that is one whole substitution, or `${o:--x}`, may turn into any option. The guard then checks the words after
  it as a script, as a string and as neither. A lookup that prints a path (`$(which run)`, `$(mktemp)`) is the script.
- `source -- F` and `. -- F` run `F`.
- `$(command -v bash) -c STRING` runs bash, as `$(which bash)` already did.

## Alternatives

- **Add each missing form to the old checks:** five places read options, each in its own way.
- **Block a shell started with a substitution:** `bash "$(which run)"` is ordinary.

## Consequences

- `bash "$(some-lookup)" data.txt` has `data.txt` read as a script. Quote a path into the word
  (`"$(some-lookup)/run.sh"`) or name the script to avoid it.
- `tests/shell_options.rs` asks bash and zsh what each form runs. Add a form there first.
