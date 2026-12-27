# 0013: git-crypt keys are linked into a new worktree's git folder

Status: accepted, 2026-12-27

## Context

git-crypt 0.8 looks for its keys in `$(git rev-parse --git-dir)/git-crypt`. In a worktree that is
`.git/worktrees/<name>/`, which has none, so checking out the first encrypted file fails and `git worktree add` with it.

## Decision

When the repository's shared git folder holds `git-crypt/`, the worktree is added without a checkout, that folder is linked
into the worktree's own git folder, and the files are checked out then. git unlinks the link when it removes the worktree.

## Alternatives

- **Copy the keys:** more copies of a secret on disk, and a rotated key would leave old ones behind.
- **`git-crypt unlock` in each worktree:** needs the exported key file, which the guard shouldn't read or know about.
- **Turn the filters off for the checkout:** the files stay encrypted, and show as changed.

## Consequences

- Every worktree uses the same keys as the main checkout. `git-crypt lock` in a worktree therefore removes them for all.
