# 0026: A deploy or cloud write asks wherever it runs

Status: accepted, 2026-12-29

## Context

Claude Code's own ask rules match the command a line starts with. They see past `VAR=x`, `timeout`, `nice`, `env` and
the like, but not into `ssh h 'tofu apply'`, `docker run img sls deploy` or `os.system('eb deploy prod')`. The guard
asked for a write in `bash -c '…'` or behind a package runner, and not for these. It also missed three AWS operations
and the `tf.sh` wrapper script.

## Decision

- What `ssh HOST`, `docker run|exec`, `docker compose exec|run`, `kubectl exec`, `su -c`, `find -exec` and code given to
  an interpreter run asks when it is a cloud write or a deploy (`wrapped_writes::hidden`).
- An image that is the tool itself counts too: `docker run hashicorp/terraform:1.9 apply`.
- `tf.sh` with a word that changes or prints state asks in a string, a container or code, or behind a launcher Claude
  Code doesn't see past. Plain, or behind `timeout` and the like, it is left to Claude Code's rules, so
  `claude-guard permit` can still clear a staging one.
- `aws s3 website`, `aws deploy push|install|uninstall` and `submit-`, `setup-`, `continue-` and `skip-` operations
  count as writes.
- A push stays with the rules that judge its target.
- A call to an emulator on this machine (`--endpoint-url http://localhost…`) doesn't ask.
- In code, `'rm -rf x'.split()`, `shlex.split('…')`, `[…] + […]` and `*words` are read as the words they give, for every
  rule.

## Alternatives

- **Ask rules that match anywhere in the line:** they also stop a search for the same words.
- **Also ask for plain deploys:** `permit` stays silent when the guard asks, so staging deploys would prompt again.

## Consequences

- `tests/hidden_deploys.rs` runs every deploy in every place. Add a place or a deploy there first.
