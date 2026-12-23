# 0005: away mode refuses what nobody can answer, and queues it

Status: accepted, 2026-12-23. Changed by 0006: every start needs Touch ID, and the usual branches need no `--push`.

## Context

A session left to work overnight stops at the first question. An ask from the bash guard, a permission rule's dialog or
Claude's own question waits until morning, and everything after it waits too. The usual ways out loosen the guard for
the night (skip the prompts, or let a model approve them), which is when nobody is watching.

## Decision

`claude-guard away start LIMIT` says the person is away until a time they choose. Until then every prompt is refused
with a message that says "queued, go on with other work", and written to a waiting list the person reads later
(`away list`). The refusal comes from the hooks that already run: `claude-guard bash` for its own asks and
`claude-guard permit` for a permission rule's dialog, since a PermissionRequest hook can answer one and Claude then
carries on. `claude-guard away hook` covers what those two don't see: the Edit, Write and NotebookEdit tools on the
guard's own files, and Claude's questions.

- **Stricter, never looser.** What blocked still blocks, what passed still passes, and what `permit` proves non-prod
  still runs. The guard's own files, and any `.claude/settings.json` or `settings.local.json`, don't change at all,
  because one line there turns every hook off.
- **One exception: a push named at the start.** `--push OWNER/REPO:BRANCH` needs Touch ID (no password fallback, since
  a password can be typed by whatever sees the screen) and an entry on the person's own safe list. It runs only as a
  plain `git push REMOTE BRANCH` from the main session that moves the branch forward and changes no pipeline file.
- **Only the person starts it.** The bash guard blocks `away start`, like `ok <id>` (0004). The lease, its marker and
  the safe list can't be edited with a tool at any time, and a command that changes them asks.
- **Doubt queues.** Two files hold the lease. If one is missing, damaged or different, or the clock was set back,
  everything waits and no named push runs. Past its limit the lease is simply over.
- **It starts only if it can hold.** `away start` refuses when one of the three hooks isn't in the settings.

Not chosen: a model that approves prompts (it can be talked round by what it reads), a list of rules that may run
(rules cover too much: "git push" is every branch of every repository), and signing the lease with a Keychain key (a
program that runs as the person can ask for the same key).

## Consequences

- A program that runs as the person can still write the lease files. The rules above stop Claude's tools and commands,
  not a compiled program that does it by itself. A forged lease opens only pushes that are on the safe list.
- A push can change a script that a workflow runs without touching the workflow. Put a branch on the safe list only if
  you'd accept that.
- Not covered: a repository whose settings already had `disableAllHooks` before the start, an MCP server that asks a
  question in its own dialog, and the sandbox's network prompt, which has its own path in Claude Code.
- Later, if it's missed: ending when the Mac is unlocked, and starting only on a known network.
