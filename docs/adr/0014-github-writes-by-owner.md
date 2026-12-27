# 0014: GitHub writes run without a prompt per owner, from the person's own file

Status: accepted, 2026-12-27

## Context

Ask rules see a command's text, so `git push origin main` looks the same for a package on GitHub and a production app
elsewhere. About 310 of one week's 685 push and `gh` prompts were for GitHub repositories, and nearly all were approved.

## Decision

`[[github]]` entries in `environments.local.toml` name an owner or repository and what runs there without asking: `push`,
`pr`, `run` (and workflows by file name), `merge`, `close`, `review` and `issue`. Nothing is built in, and the team map can't set it.

A command usually does more than the write. Each write is read strictly, proved against the entries, and taken out. The
rest is then judged as if the write weren't there, by `claude-guard bash` and by every ask rule the session obeys. The
prompt goes away only when nothing in the rest would ask. This holds only in `bypassPermissions` mode, where a dialog comes
from a rule; in other modes it could be about any part of the command.

Tags, releases, force pushes, deletes, secrets, repository settings and `gh api` writes have no setting, so they always ask.

A subagent never merges a pull request: the bash guard blocks it whatever the entries say, since a dialog from a subagent
can be answered by a stray key. Subagents get none of this unless an entry names actions for them in `subagents`, a part of `allow` that can't hold
`merge`. Nobody watches a subagent, and text it reads can steer it, so its pushes have two more limits: no change to a file
that decides what a push starts, since workflows run with the repository's secrets, and nothing beside the push that could
add a commit after the hook has looked.

With no dialog, nobody reads the text of a pull request or issue before it is public. `[public_text]` hands it to a check
the person names, so their patterns stay in their own file. An unknown repository counts as public.

## Alternatives

- **Relax the managed rules:** changes them for the whole team, and for repositories that deploy production.
- **Approve only commands made of plain words:** what `permit` does for deploys. Agents use variables and `~` in most
  commands, so it would answer almost none of these prompts.

## Consequences

- With git's `push.followTags` on, a push can send tags, and which ones the remote lacks can't be told locally. The bash
  hook blocks such a push and gives the `--no-follow-tags` form, which runs.
- An older build refuses a map with keys it doesn't know, so the entries go in after the upgrade.
- Claude Code's own safety checks raise the same kind of dialog. One that fires on a command with a proved write is
  answered too, when nothing else in the command matches a rule.
