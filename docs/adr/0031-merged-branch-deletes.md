# 0031: A merged branch on GitHub is deleted without a prompt

Status: accepted, 2027-01-02

## Context

Every delete of a remote branch asks, because an unmerged branch can hold the only copy of someone's work. In one week 28 such
prompts came from one owner's repositories, for branches merged locally and pushed. GitHub's own clean-up only covers
branches merged through a pull request.

## Decision

`[[branch_delete]]` entries in `environments.local.toml` name a repository or an owner, the branches that count as merged into
(`merged_into`), and branches to `keep`. Nothing is built in, and the team map can't set it. `permit` approves when:

- the whole command is one delete of one branch, written out, in the shape `src/permit/branch_delete.rs` gives. As for listed
  deploys (0030), nothing tries to understand other shell;
- origin is one GitHub repository, read from where it pushes to, and git's configuration makes the push send nothing else. With
  `push.followTags` on, git sends tags along with a delete too, so the command must say `--no-follow-tags`;
- the branch isn't main, master, develop, staging or production, isn't in `merged_into` and doesn't match `keep`;
- origin's newest commit of the branch is an ancestor of origin's newest commit of a `merged_into` branch, both asked of origin
  at that moment, and the name fits no tag or other ref, which git could delete instead;
- it is the main session (a subagent only with `subagents = true`), in `bypassPermissions`, and the person isn't away.

A table of its own, not an action in `[[github]]`: there too the first match counts, so every repository with its own entry
would need the keys again. New conditions become optional keys here.

A review found the first version approving a delete that also pushed tags, and one that reached another repository through a
link in `git -C`; both are in the tests.

## Alternatives

- **Trust the last fetch:** quicker, but a commit pushed since then would go unseen.
- **Any delete in the person's repositories:** loses unmerged work.
- **Ask GitHub for a merged pull request:** covers squash merges, but 20 of 21 branches had none. It can be a key later.

## Consequences

- A delete closes open pull requests from the branch. git can't see them; `keep` is for those.
- A commit pushed to the branch between the check and the delete is gone from origin. Whoever pushed it still has it.
- An older build refuses a map with this table and turns `permit` off, so the entry goes in after the upgrade.
