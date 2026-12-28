# 0016: `cd` is followed by name, and an away push may have more beside it

Status: accepted, 2026-12-28

## Context

After `cd LINK/..` the shell stands in the folder that holds LINK: `cd` drops the name before `..`, whatever it links to.
The guard resolved the whole path instead, which gives the parent of what LINK points at. Up to 0.4.11 a command could so
be judged in one folder and run in another: a live stack applied as staging, a push from another repository, unsaved work
reset, `~/.aws/credentials` printed. The same happened with a plain `cd ..` when Claude was started in a linked folder.

Away mode queued pushes it could have checked: a folder named by `~` or `$HOME`, and a `git fetch`, `git ls-remote` or
`echo $?` beside the push.

## Decision

- **One reading of `cd`, in `src/shell_cd.rs`.** `git -C`, `tofu -chdir` and the paths tools take still follow links, as
  those programs do.
- **Rules that refuse look in every folder it may be:** by name, and through the links for a shell told to follow them.
- **Rules that approve need one folder.** `$PWD` gives the shell's own name for the folder a session started in. When the
  names lead to different folders, or the command changes how `cd` works (`set -P`, `builtin cd`), nothing is approved.
- **An away push may start from `~/` or `$HOME/`,** only as the folder of `cd` or `git -C`. In quotes a `~` is a name.
- **A plain `git fetch` or `git ls-remote` of the push's own remote may stand beside it.** The push is checked before the
  command starts, so a fetch must not move what it sends: it sends `HEAD` or a local branch, the fetch names plain
  branches, and the remote's settings write to `refs/remotes/` only.
- **`$?` is read inside `echo`,** but not after a pipe, where it is another command's result.
- **A commit and a push in one command are sent back,** not queued: the commit can't be checked before it exists. Sent by
  itself, the push is judged then.

Not chosen: refusing whenever the two readings of `cd` differ (it holds up pushes that are allowed), guessing what a commit
will hold from the changed files (commit hooks rewrite them), and a `claude-guard away push` that checks and pushes by
itself (a guard that pushes needs far more care, for one command less).

## Consequences

- `CDPATH` and a shell that is set up to follow links (`setopt chase_links`) aren't seen by the rules that approve.
- `tests/away.rs` lists the push forms that ran in 0.4.11. A form may be added, never dropped.
