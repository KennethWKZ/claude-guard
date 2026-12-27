# 0015: while the person is away, every session hears the rules and decides what can be undone

Status: accepted, 2026-12-28. Changes 0005: questions go back to the session, and pushes nobody opened wait.

## Context

Away mode covers every session on the Mac, but only the one the person planned with knew how to behave. The others
had their prompts queued and then ended a turn on a question in plain text, which no hook refused, and sat there until
morning. Questions Claude asked with its own tool were queued as well, though most were choices anyone could undo.

A push to any branch but master, main and develop never asked, away or not. `--no-push` promised "none" and didn't
hold for feature branches.

## Decision

- **The rules are added to each main session's context** once per run: at SessionStart, or after its next Bash command
  when it was already running. A resume or a compaction gets them again, since the context is rebuilt. They ride on the
  `husky` hook, which already runs at both points.
- **One check at the first stop.** The Stop hook asks once whether work is left. Once, so it can't loop: a session with
  nothing to do pays one short turn. It is skipped while a background job runs, since that wakes the session, and in
  the last ten minutes.
- **A question goes back to the session,** to choose what it would recommend if the choice can be undone. The list
  shows these apart from what waits. A plan (ExitPlanMode) still waits, because plan mode is the person asking to
  approve first.
- **A session goes on only with a task list it was given or wrote itself.** One repository often holds the lists of several
  sessions, so two could do the same work. It names any other list it saw and leaves it. Tried without this line, one
  model took an unmentioned `TASKS.md` and another didn't.
- **Pushes are closed unless opened.** Every push asks while the person is away, so it is queued. A start that opens
  any also opens `away/` branches in each repository on the safe list, named in the Touch ID prompt. The checks of a
  named push apply; a new branch is compared with everything the remote already has.
- **Left alone:** subagents, whose brief comes from the main session, and `claude -p` runs, whose output a script reads.

Not chosen: messaging every session at the start (it wakes idle ones, whose work may have been left on purpose), a model
that approves what waits (0005), and a stop check that repeats until a task list is empty (a hook can't tell whose list
it is, and it could hold a session all night).

## Consequences

- The rules are instructions. What must not happen is still held by the hooks that refuse it.
- An idle session gets nothing: hooks run only when a session does something.
- An `away/` branch starts whatever the repository runs on any branch, and on a public repository it is public.
- A feature branch push that passed while away before 0015 now waits.
