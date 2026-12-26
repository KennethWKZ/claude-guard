# 0010: a worktree never links back to a folder that holds it

Status: accepted, 2026-12-26

## Context

`worktree.symlinkDirectories` often lists `.claude`. Worktrees live in `.claude/worktrees/` of the main checkout, so a
link to the whole folder gave `<repo>/.claude/worktrees/<name>/.claude -> <repo>/.claude`, which holds the same worktree
again. A scan that follows links never ended: a packaging step that lists every file under the project hung. It happened
in repositories that don't track `.claude`; where it is tracked, the folder is already there and nothing is linked.

`.worktreeinclude` had the same fault with an ignored `.claude/`: the folder was copied into itself.

## Decision

A folder that holds `.claude/worktrees` is never linked or copied whole. The worktree gets a real folder with each entry
linked (or copied), except `worktrees` and any entry that is a link back to a folder holding it. With nothing else in
the folder, nothing is made. `.claude/worktrees` and what is in it are never linked or copied, even when listed.

The rule compares real paths, not the name `.claude`, so a listed folder that is itself a link is covered too.

## Alternatives

- **Skip `.claude`:** the worktree loses the person's untracked settings, skills and hooks.
- **Keep worktrees outside the repository:** Claude Code expects `.claude/worktrees/`, and so do the other commands here.

## Consequences

- An entry added to the main checkout's `.claude` later doesn't appear in worktrees that already exist, and a new file
  written to a worktree's `.claude` stays there. It counts as a change, so `remove` keeps that worktree.
- Only the listed folder and its direct entries are checked. A link deeper down that leads back up is not found; it
  loops in the main checkout as well.
- Worktrees made before this keep the old link until they are removed.
