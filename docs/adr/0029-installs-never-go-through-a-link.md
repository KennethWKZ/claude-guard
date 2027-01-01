# 0029: An install never goes through a link to the main checkout

Status: accepted, 2027-01-01

## Context

`worktree.symlinkDirectories` often lists `node_modules`. `claude-guard worktree` linked it and then ran `pnpm install`
in the worktree. pnpm writes through the link, so it repointed the main checkout's own packages into the worktree.
Once the worktree was removed those links were broken, and the main checkout's lint and types failed. A linked
`vendor` had the same fault: it was taken for an existing folder, so composer installed into the main checkout's.

## Decision

Before an install, the tool takes its own links to the folders that install can write to out of the worktree: every
listed path with a `node_modules` part for pnpm, `vendor` for composer. The installer then builds real folders, and
`vendor` starts as a copy-on-write clone as usual.

Afterwards, a link whose place is still empty comes back: the install doesn't cover that folder, such as the
`node_modules` of a nested project with its own lockfile. After a failed install no link comes back, and the warning
names each missing folder.

A root `node_modules` or `vendor` that leads out of the worktree some other way (a link the branch tracks) stops that
install, with a warning.

## Alternatives

- **Skip the install when `node_modules` is linked:** protects the main checkout, but workspace packages the list
  leaves out have no `node_modules`.
- **Read the workspace's package list to tell its folders from a nested project's:** needs pnpm's own glob rules, or
  another pnpm call. What the install made already answers it.
- **Put the links back after a failed install:** the person's next `pnpm install` would damage the main checkout.

## Consequences

- `--no-deps` keeps every link, so an install run by hand in such a worktree still writes to the main checkout. So does
  one in a nested project that kept its link, and in worktrees made before this.
- A link deeper than the listed path (a listed folder that holds a package) isn't looked for.
