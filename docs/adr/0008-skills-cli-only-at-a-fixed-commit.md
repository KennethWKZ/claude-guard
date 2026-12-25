# 0008: the skills CLI may only take a skill from GitHub at a fixed commit

Status: accepted, 2026-12-25

## Context

A skill is instructions an agent follows, and often scripts it runs. `npx skills add owner/repo` installs whatever the
default branch holds at that moment, and `-y` skips the question. Fake copies of known skills, `security-audit` among
them, have spread through skills.sh, the directory that CLI searches. Some skills also tell the agent to run
`npx skills add … -y` itself, so a person may never see the command.

## Decision

`claude-guard bash` denies the skills CLI (`skills`, `add-skill`, through any package runner, wrapper, string or script)
unless what it takes is fixed:

- `add`, `install` and `use` need `https://github.com/OWNER/REPO/tree/REF`, where REF is a full 40-character commit or a
  version tag with a dot. The version may be filled in by the command (`…/tree/tool-v$(jq -r .version …)`).
- A folder on this Mac passes: nothing is downloaded.
- `update` and `find` are denied, and so is a run that names no source (`install`, `experimental_install`, `xargs`).
- Any source or skill named `security-audit` is denied, at a fixed commit too. No copy is approved. Approving one means
  naming its repository and commit in `skills_cli.rs`, with a test.
- `list`, `check`, `remove`, `init`, `sync` and help pass.

The short forms are denied because they mislead. The CLI (1.10.1) installs `main` for `owner/repo@COMMIT#main`, and reads
`owner/repo/tree/COMMIT` as a folder on the default branch.

## Consequences

A version tag can still be moved by whoever owns the repository; a commit can't. Tags stay allowed because a skill that
belongs to a CLI has to match the installed version.

The rule sees the skills CLI only. A `git clone` followed by a copy isn't covered.

A commit held in a variable (`tree/$SHA`) is denied, also when the same command sets it: the message says to write it out.
