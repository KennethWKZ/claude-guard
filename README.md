# claude-guard

Fast guard hooks for [Claude Code](https://docs.anthropic.com/en/docs/claude-code): one small Rust binary, one
subcommand per hook. It blocks dangerous Bash commands, keeps key and credential files out of the Read tool, stops
secrets and personal ID numbers in prompts and URLs, and flags hidden instructions in fetched pages.

> **Not affiliated with Anthropic.** This is an independent project. It is not made, endorsed or supported by
> Anthropic. "Claude" and "Claude Code" are Anthropic's trademarks; claude-guard only runs as hooks inside Claude Code.

A hook runs on every tool call or prompt, so start-up time matters: a claude-guard hook starts in a few milliseconds
and uses about 4 MB, where the Python hooks it replaced took 60 to 160 ms each (Apple Silicon Mac).

## What it is for, and what it isn't

The guards catch mistakes and common traps: a risky command approved on autopilot, a `.env` file read into the
conversation, a secret pasted into a prompt, a fetched page that tries to send Claude to a callback URL. Everything
Claude reads goes to the model provider, so keeping secrets out matters even when nothing goes wrong.

They are not a sandbox. The rules are public, and a determined attacker can read them. Use claude-guard together with
Claude Code's sandbox and permission rules, not instead of them. See [What it doesn't cover](#what-it-doesnt-cover).

## Subcommands

| Subcommand | Hook | What it does | On an internal error |
| --- | --- | --- | --- |
| `claude-guard bash` | PreToolUse `Bash` | Blocks `rm -rf` and deleting `find`s outside temp and agent worktrees (relative paths such as `.`, `*` and `src` included, resolved against the hook's folder and every `cd` target, or only against DIR right after a plain `cd /abs/DIR &&`; also deletes in temp of what the same command moved, symlinked or unpacked there from outside it (`mv ~/src/r /tmp/r && rm -rf /tmp/r`; archives unpacked by `tar -x`, `unzip`, `ditto -x`, `7z x`, `cpio -i` and `pax -r`, read for their symlinks when on disk; moves and symlinks in every interpreter the guard reads, `find -exec` and `xargs`, copies that keep symlinks: `cp -R`, `rsync -a`, `pax -rw`, `ditto`, `cpio -p` and their library forms in code, mounts on a temp folder, `git clone`/`git worktree add` checkouts and `npm|pnpm|yarn|bun link`; an archive or copy source the same command writes counts as unread); `find -L`/`-follow` deletes through symlinks that lead out of temp, Python `shutil.move`/`os.rename`/`os.replace`/pathlib `rename`/`replace`, node `fs.rename*` and fs-extra `move*`, ruby `FileUtils.mv`/`File.rename`, perl `rename`/File::Copy `move` and script files it runs included; rebuildable folders such as `node_modules` and `dist` allowed), reading `.env` files, recursive `grep`, `rg --hidden`, `git push --force`, deleting `master`, `main`, `develop` or `staging` on the remote (`--delete`, `-d`, `:branch`), `sudo`, `pip install`, rust-anything's code-running subcommands, the skills CLI unless it takes a skill from GitHub at a fixed commit or version tag, zsh modifiers on unbraced names (`$h:refs`), wait loops (`until …; do sleep N; done`) the main session runs in the foreground, where past the 10-minute limit they move to the background and get started again (run them once with `run_in_background`; lock waits with `until mkdir` and `while read` loops pass), wait loops on `pgrep -f` with no time limit, in subagents, the background and script files the command runs too (two of them keep each other running; wait on the process ID or add a limit), `--mirror` and `+ref` pushes, environment dumps (`env`, `printenv`), commands that wipe a disk or volume (`mkfs`, `diskutil erase*`, `dd of=/dev/…`, `zpool destroy`), fork bombs, reading private keys and credential files (`~/.ssh/id_rsa`, `*.pem`, `~/.aws/credentials`, `~/.kube/config`; `ssh -i`, `ssh-add`, `ls` and public keys stay allowed), and printing auth tokens (`gh auth token`, `gcloud auth print-access-token`, `security find-generic-password -w`), and Redis/Valkey `FLUSHALL`/`FLUSHDB`; since 0.2.0 also interpreter and `xargs` recursive deletes it can't resolve to temp, system-folder deletes and moves, look-alike hosts (Latin mixed with Cyrillic or Greek), secret-manager values printed or piped straight through (`op read`, `vault kv get`, `aws secretsmanager get-secret-value`, `doppler secrets get`; capturing, hashing, reading names only, or piping into a program that uses it, also from a `{ …; } | cmd` group, is allowed), secrets fed to an upload, changes to `authorized_keys`, `sudoers` and `pam.d`, setuid/setgid modes, shadowing `sudo` in a PATH folder, reverse shells, repository deletes, `git worktree add`/`move` anywhere but the repository's own `.claude/worktrees/<name>` (repositories in temp excepted), package unpublishes, shutting down this Mac, and commands sent to servers through AWS SSM (`aws ssm send-command`, `ssm SERVER -- CMD`) that use `sudo`, run as another user, damage the server, run a decoded script, open a network connection from bash itself (its tcp and udp device paths) or print `.env` values. Blocks running a script the same command writes with sed, awk, cp, tee or `git show` (its text is unknown until it runs; `echo`, `printf` and heredocs are read as written), and says to write it first and run it in a second command; when the command also runs downloaded or decoded code, it asks instead. A command that would ask is blocked when a subagent runs it, and so is every pull request merge a subagent tries (`gh pr merge`, the same through `gh api`, `glab mr merge`). Asks for approval for pushes to `master`, `main` or `develop`, tag pushes (`--tags`, `--follow-tags`, `refs/tags/…`, a local tag's name), `--all` and pushes whose target it can't tell (a bare `git push` reads where the current branch pushes, and a refspec is judged by its destination, so `${H}:refs/heads/master` and `$(git rev-parse HEAD):refs/heads/master` ask as a push to master; pushes to other branches pass), for git discards and cleans that would lose work (it checks `git status` first, in the folder `-C`, `--git-dir` or `--work-tree` names, filled in from the command's own assignments such as `W=…; git -C $W`; a whole-tree `git stash` joined by `&&` just before counts as saving it, `-u` for `clean`, `-a` for `clean -x`; `git worktree remove --force` of a worktree in temp or an agent worktree's root, or holding only ignored files and build output, discards in a folder the same command checks out with `git worktree add`, `git clone` or `claude-guard worktree new`, discards in a repository inside a temp folder or in an agent worktree, and a checkout, restore or `reset --hard` right after a `git diff [HEAD] [-- paths] > FILE &&` that holds every file it drops don't ask), `stash clear` (not when the stash is empty or the repository is in a temp folder), `reflog expire`/`gc --prune` to now, `curl … \| sh`, a script on disk that itself writes a script with one of those tools and runs it, a push, cloud write or deploy behind a wrapper or in a string, pipe or heredoc a shell runs (`env X=1 eb deploy`, `aws-vault exec p -- aws s3 rm`, `npx sls deploy`, `bash -c "git push"`, `echo 'git push' | sh`, `bash <<EOF`; `git push`, AWS write verbs, Terraform/OpenTofu/Terragrunt applies and state changes, Serverless, `eb`, `docker push`, cdk, sam, pulumi, copilot, publish and deploy scripts), and a deploy script run with a package-manager option or workspace before its name (`pnpm -C api deploy`, `npm -w api run release`, `yarn workspace api deploy`; the script name only, never its arguments), which Claude Code's own `Bash(…)` ask rules don't see, printing a secret-looking variable, database commands that lose data (SQL `DROP`/`TRUNCATE`/unfiltered `DELETE` in a client's arguments, stdin or `.sql` files, Mongo `dropDatabase()`, `dropdb`, `migrate:fresh`, `rails db:drop`; not MySQL on the local test container at 127.0.0.1:3307 when every database it uses or names ends in `_test`, given with `-D` or named in the SQL; names and the server's address are followed in the order the shell runs the command, through loops, `if`, functions, sourced files and `${p##*:}` ([ADR 0021](docs/adr/0021-database-names-are-followed-in-order.md)), and one that something unreadable may have changed asks. The same holds in the command a wrapper such as `docker exec` or `timeout` runs, `docker exec local-mysql sh -c '… mysql …'` included; a trailing `2>&1` or `2>/dev/null` is not read as the database; `docker exec local-mysql mysql …` counts as that container, so do `host.docker.internal:3307`, `MYSQL_HOST`/`MYSQL_TCP_PORT` and `--protocol=TCP` with `localhost`; a dump over 256 KiB is scanned (to 64 MiB) for the databases it names; framework wipes such as `artisan migrate:fresh` or `rails db:drop` don't ask either when the command itself sets `DB_PORT=3307` and a `_test` `DB_DATABASE` (artisan) or a `DATABASE_URL` of `mysql://…@127.0.0.1:3307/<name>_test`, container `-e` values included; with `--env=X`/`APP_ENV=X` the hook reads only the database keys of `.env.X`, and with `RAILS_ENV=X` the `X` entry of `config/database.yml`, never printing a value), and cloud resource deletes (`terraform destroy`, `apply -destroy`, `pulumi destroy`, `aws … delete-*`, `gcloud\|az … delete`; not plans, dry runs or `--help`, nor `aws` deletes on a local emulator — a `localhost`/`127.0.0.1` `--endpoint-url` or `AWS_ENDPOINT_URL` — of resources named `_test`/`-test`); since 0.2.0 also decoded, clipboard or downloaded code run without being readable, hidden Unicode characters in command words, startup items and crontab changes, writing, deleting or moving `~/.claude/settings.json`, `~/.local/bin/claude-guard` or `permit`'s map (this program's installer included), shell profile writes, `~/.ssh/config` changes, world-writable `chmod`, hosted resource deletes (`gh release\|secret\|variable … delete`), container volume prunes, `compose down -v` and volume deletes of shared or data-looking volumes (`local-mysql-data`, `local-aws…`, names with `db`, `data`, `mysql`, `redis` and similar, or names it can't read; a scratch volume such as `node-cache` goes through), and removing a running container with a restart policy, stopping system services, cloud storage, snapshot, cluster and secret-store deletes, and SSM payloads it can't read | blocks (fail closed), logged |
| `claude-guard read` | PreToolUse `Read` | Refuses key and certificate files, tools' credential files (including `~/.aws/credentials`, gcloud's and Azure's), and files that start a private key | blocks (fail closed) |
| `claude-guard prompt` | UserPromptSubmit | Blocks prompts holding secrets or Malaysian IC numbers; warns on names from your list | allows with a warning (fail open) |
| `claude-guard web pre` / `post` | PreToolUse / PostToolUse on fetch tools | `pre` denies canary, callback and cloud-metadata URLs and URLs carrying data; `post` flags hidden instructions in what came back | allows with a warning (fail open) |
| `claude-guard husky` | PostToolUse `Bash\|EnterWorktree`, SessionStart | Copies husky's `.husky/_` (and GraphMind's git hooks) into new git worktrees | nothing more copied, logged; never blocks |
| `claude-guard session-name` | UserPromptSubmit, SessionStart | Names an unnamed session from Claude's own title for it | prints nothing |
| `claude-guard repo pre-bash` | PreToolUse `Bash`, in one repo | Guards a repo configures in its own `.claude/repo-guard.json`: the Logs Insights cost guard (raw `aws logs start-query`, and Python that starts queries without the repo's guard module) and, for repos where sessions share one working tree, the shared-tree guard (git outside the commit queue, history and branch moves, discards, shell and interpreter writes to locked folders, the write ledger) | allows, logs one line (blocks once the repo opts in) |
| `claude-guard repo pre-edit` | PreToolUse `Edit\|MultiEdit\|Write\|NotebookEdit`, in one repo | Refuses Claude's edits to files the repo's scripts own (generated files, a script-written ledger), matched case-insensitively against the configured patterns | allows, logs one line |
| `claude-guard repo edit-lock pre\|post` | PreToolUse and PostToolUse `Edit\|MultiEdit\|Write`, in one repo | Makes Claude's edits to the repo's locked folders take the same per-file lock its scripts take (as a short lease), then records the write in the repo's write ledger and the session's post-read record | allows, logs one line |
| `claude-guard repo post-read` | PostToolUse `Read\|Bash`, in one repo | Tells a session that a file it read earlier in the repo's tracked folders was changed since by someone else (another session, a script, a person), so it reads it again before relying on it; per-session records shared with `repo edit-lock post` | prints nothing, logs one line |
| `claude-guard permit` | PermissionRequest `Bash` | Answers a permission prompt with "allow" only when it can prove from your environment map that every target is non-prod: a Serverless deploy to a listed stage (also through a pnpm script), `tofu`/`terraform` `plan` or `apply <saved plan>` in a non-prod stack folder, the same under `terramate run`, or a mapped wrapper script's `apply`. Never denies | prints nothing, so the prompt shows (fail towards the prompt) |
| `claude-guard away start\|status\|list\|off` | not a hook | While you're away, prompts nobody can answer are refused as "queued" and written to a waiting list, so sessions go on with other work (see below) | not started |
| `claude-guard away hook` | PreToolUse `Edit\|Write\|NotebookEdit\|AskUserQuestion\|ExitPlanMode` | While you're away, sends Claude's questions back to it, queues its edits to the guard's own files, and on Stop asks once whether work is left | queued while you're away; else lets it through |
| `claude-guard dns-nxdomain` | not a hook | A tiny DNS responder that answers "no such domain" for blocked domains (see below) | skips that reply |
| `claude-guard dns <command>` | not a hook | Sets up and checks the macOS DNS blocklist that sends those domains to the responder (see below) | stops with the failing command's exit code |

Input that isn't hook JSON is let through by every guard: a hook that blocked on bad input could lock up Claude Code.

## Install

macOS on Apple Silicon only for now: the user-database calls are declared for macOS's layout.

### Release binary

```sh
VERSION=v0.1.1
gh release download "$VERSION" -R KennethWKZ/claude-guard -p 'claude-guard-aarch64-apple-darwin.tar.gz*'
shasum -a 256 -c claude-guard-aarch64-apple-darwin.tar.gz.sha256
gh attestation verify claude-guard-aarch64-apple-darwin.tar.gz -R KennethWKZ/claude-guard --source-ref "refs/tags/$VERSION"
tar -xzf claude-guard-aarch64-apple-darwin.tar.gz
mkdir -p ~/.local/bin && install -S -m 755 claude-guard ~/.local/bin/claude-guard
~/.local/bin/claude-guard --version
```

`curl` works too (`https://github.com/KennethWKZ/claude-guard/releases/download/<version>/<file>`). See
[Verify a release](#verify-a-release).

### From source

Needs `rustup`: it installs the Rust release named in `rust-toolchain.toml`, the one CI and the release builds use.
The code itself builds on Rust 1.85 or newer.

```sh
git clone https://github.com/KennethWKZ/claude-guard && cd claude-guard
scripts/install.sh    # cargo build --release --locked, then an atomic copy to ~/.local/bin/claude-guard
```

## Register the hooks

Add the entries to `~/.claude/settings.json` (merge them into any `hooks` you already have). Use the **full path**
to the binary (`~/.local/bin/claude-guard`), never a bare `claude-guard`: a repository's `.claude/settings.json` can
change `PATH` for hooks, and a bare name would then run whatever that repository puts first on `PATH`.

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "~/.local/bin/claude-guard bash", "timeout": 10 }] },
      { "matcher": "Read", "hooks": [{ "type": "command", "command": "~/.local/bin/claude-guard read", "timeout": 10 }] },
      { "matcher": "Bash|WebFetch|mcp__plugin_context-mode_context-mode__ctx_index",
        "hooks": [{ "type": "command", "command": "~/.local/bin/claude-guard web pre", "timeout": 5 }] }
    ],
    "PostToolUse": [
      { "matcher": "Bash|EnterWorktree", "hooks": [{ "type": "command", "command": "~/.local/bin/claude-guard husky", "timeout": 10 }] },
      { "matcher": "Bash|WebFetch|mcp__plugin_context-mode_context-mode__ctx_(index|search)",
        "hooks": [{ "type": "command", "command": "~/.local/bin/claude-guard web post", "timeout": 5 }] }
    ],
    "UserPromptSubmit": [
      { "hooks": [
        { "type": "command", "command": "~/.local/bin/claude-guard prompt", "timeout": 5 },
        { "type": "command", "command": "~/.local/bin/claude-guard session-name", "timeout": 5 }
      ] }
    ],
    "PermissionRequest": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "~/.local/bin/claude-guard permit", "timeout": 10 }] }
    ],
    "SessionStart": [
      { "hooks": [
        { "type": "command", "command": "~/.local/bin/claude-guard husky", "timeout": 10 },
        { "type": "command", "command": "~/.local/bin/claude-guard session-name", "timeout": 5 }
      ] }
    ]
  }
}
```

Pick the hooks you want; each one works on its own. The web guard also reads the ccs-browser MCP tools
(`mcp__ccs-browser__.*`) and the ccs WebSearch tool (`mcp__ccs-websearch__WebSearch`): add them to its matchers if you
use them. To check it works, ask Claude Code to run `grep -r x .`: the Bash guard refuses it.

## Configuration

| File | Used by | What it holds |
| --- | --- | --- |
| `~/.config/claude-guard/blocked-terms.txt` | `prompt`, `web pre` | Names to watch for (customers, projects): one per line, `#` starts a comment, matched in any case as whole words. Optional |
| `~/.config/claude-guard/url-policy.json` | `web pre` | Your own `allow_hosts`, `block_hosts` and `warn_hosts` lists on top of the built-in ones. Optional |
| `~/.config/claude-guard/environments.toml` | `permit` | Which stacks, wrapper-script arguments and Serverless stages are non-prod (see [`claude-guard permit`](#claude-guard-permit)). Read from the home folder in the user database, not `$HOME`. Without it `permit` is off and logs nothing |
| `~/.config/claude-guard/environments.local.toml` | `permit`, `bash` | Your own additions to that map, read after it; it can only add rules. `[public_text]` and `[temp_deps]` are read by `bash` |
| `<repo>/.claude/repo-guard.json` | `repo pre-bash`, `repo pre-edit`, `repo edit-lock`, `repo post-read` | That repo's rules and wording (version 1): `error_log`; under `pre_bash.logs_insights` the `guard_module` name and the `raw_cli_reason`, `script_reason` (`{path}`), `inline_reason` and `block_message` (`{why}`) texts; for the shared-tree guard `repo_label`, `locked_dirs`, `output_dirs` and the `pre_bash.git` (`block_message` with `{op}` `{message}` `{advice}`, per-operation `messages` and `advice`, defaults, `saved_prune_message`), `shell_writes`, `interpreter_writes` and `write_ledger` (`dir`, `override_env`) sections. Each rule set is on when its section is there. For `repo post-read`, `post_read`: `tracked_dirs`, `untracked_dirs`, `generated`, `record_dir`, `layer_suffixes`, `entity_command` (`runner`, `command`, `schema_dir`, `folder_key`), `read_only_runner_commands` and the `messages` (`changed_elsewhere` and `during_command` with `{files}`, `stale`). For `repo pre-edit`, `pre_edit.rules`: an ordered list of `patterns` (Python regexes) and a `reason` (`{path}`). For `repo edit-lock`, `locked_dirs` and `edit_lock`: `lock_dir`, `skip_dirs`, `ledger_dir`, `tools`, `lease_seconds`, `wait_seconds`, optional `wait_env`, `empty_stale_seconds`, `guard_stale_seconds`, `blocked` (`{holder}` `{lock}`), `holder_lease`, `holder_pid` (`{pid}`) and `holder_unknown`; with a `post_read` section it also writes the session's record. Found through `CLAUDE_PROJECT_DIR`; missing or invalid, the hook allows and says so in a `systemMessage` |

Logs go to `~/.local/state/claude-guard/` (owner-only files; `husky.log` and `bash-crash.log` rotate to `<log>.1` at
1 MB; `bash.log`, `web.log`, `allow-name.log` and `worktree.log` drop lines older than 30 days, checked once a day,
and rotate at 5 MB):

| Log | Holds |
| --- | --- |
| `bash.log` | one JSON line per Bash ask or block: time, session id, folder, verdict, rule. An ask also keeps the reason and the command, with Malaysian IC numbers, known secret patterns and long key-like tokens masked, an `aws ssm send-command` payload cut to its first line and the instance ids, at most 300 characters; a block keeps only the command's SHA-256. What `[temp_deps]` only logs has the verdict `log`, kept like an ask. Always on; `bash --log F` moves it, `--no-log` turns it off |
| `web.log` | scheme, host and path of URLs denied or warned about (never query strings or page text), and DNS responder hits |
| `allow-name.log` | one line per prompt that went through with a watched name: time, session id, folder; never the name |
| `permit.log` | one JSON line per `permit` decision: time, session id, folder, outcome (`allow` or `prompt`), the reason, and for an allow the map rule and target; the command masked as in `bash.log`, or only its SHA-256 when it holds a secret-looking value or claude-guard bash would ask or block it. An invalid map is logged once (`outcome` `off`) until the error changes |
| `husky.log` | errors while copying into worktrees |
| `bash-crash.log` | when the Bash guard crashed: which rule set, and the error (a panic gives only its source line); never the command |

`claude-guard asks [--days N] [--list]` reports the approval prompts answered in Claude Code over the last N days
(default 30) by cause (claude-guard, the managed policy with its matching `Bash(…)` ask rules, project settings,
Claude Code's own safety check), from the session transcripts under `~/.claude/projects`, plus the asks and blocks
in `bash.log`. `--list` prints every prompt, its command masked as in `bash.log`. A policy rule that starts with `*` is matched
against the whole command without heredoc bodies, any other against each simple command, as Claude Code appears to do.

A hook prints nothing to stderr on a panic, since its message could quote the command or a file. A panic inside a hook's checks is caught and handled as that hook's error; one anywhere else (startup, reading stdin, printing the verdict) ends the hook with exit code 101.

## What each guard does

### `claude-guard bash`

1. `rm` with recursive and force flags on an absolute path (`~` and `$HOME` count) outside `$TMPDIR` and `/tmp`, in
   every spelling (`-fr`, `-r -f`, `--recursive --force`, `..` tricks). A redirect's target (`2>/dev/null`,
   `> out.log`) is a file the shell opens, not an rm path (Rust only; the Python guard listed it). In a string or
   script run with a `HOME=` prefix (`HOME=/tmp/h bash -c '...'`, `env HOME=/tmp/h bash x.sh`), `~` and `$HOME` mean
   that home (Rust only), except where the shell around it expands them first (unquoted, `"$HOME"`, `eval`
   arguments, the command's own words, a script it writes itself) and when the value comes from a substitution
   (`HOME=$(mktemp -d)`): those keep the real home. A value naming another variable the command doesn't set is read
   like any unknown variable. Only a `HOME=` among the leading words counts (`env HOME=x`, not one behind another
   wrapper).
2. Commands that name a secrets env file (`.env`, `.env.local`, `prod.env`, `.envrc`, ...) directly, through a glob
   or through brace expansion; recursive `grep`; `rg --hidden`/`--no-ignore` without `-g '!.env*'`. Templates
   (`.env.example`, ...) stay readable, and jq/yq filters such as `'.env.FOO'` are not files. File tests only test:
   `[ -f .env ]`, `test -f .env`, and (Rust only) `[[ -f .env && -s .env ]]`, `[ ! -f .env ]`, `test ! -e .envrc`.
   Also not reads (Rust only): a grep/rg search pattern (`rg 'process\.env' src`, `grep -e .env x`; a `-f`
   pattern file and a pattern holding a glob or brace still count, as the shell expands those into files), a `case`
   word or pattern (`case $p in /.env)`), a `for`/`select` word list (`for f in .env .env.local`; the loop variable
   carries the word the body would read, so `for f in .env; do cat "$f"; done` still counts; a glob shaped like a
   secrets file, such as the server path `/home/*/*/.env`, counts as one whatever exists locally, and a copy such as
   `ENV=$f` carries it too), `readlink`, `realpath`, `chown`, `chgrp`, and the deletes `unlink` and `trash` (`rm`
   was already allowed). `mv` still counts: the moved file loses its `.env` name, so a later read of it would pass.
   The block reason says plain `rm` works, so agents delete a leftover `.env` instead of reporting they can't name
   it. A substitution that only prints a path reads as that path in the command around it (`cat $(readlink -f
   .env)`, `cat $(echo .env)`: Rust only; the Python guard let those through).
   Loaders that put a dotenv file's values into a command's environment (`dotenv -e FILE -- CMD`, `env-cmd -f FILE
   CMD`, `dotenvx run -f FILE -- CMD`, also through `npx`) count as reads of it, and so does their default `.env` when
   they name no file: the command they run could print the values. Rust only: a test file (`.env.test`,
   `.env.testing`, `.env.ci`) passes when its contents hold nothing secret-looking. That means no value under a key
   named like a secret (`KEY`, `SECRET`, `TOKEN`, `PASSWORD`, ...) other than a placeholder (`root`, `secret`, ...),
   no known token shape, no URL with a password, no long random-looking value and nothing the loader expands
   (`$X`). The command it runs is checked with that file's database keys in front, so a wipe aimed at the local
   test database by it skips the ask as above.
3. `git push --force` / `-f` (`--force-with-lease` is allowed).
4. `sudo`.
5. `pip install` (tells Claude to use `uv` instead), also after a keyword, wrapper or assignment (`then pip install`,
   `X=1 pip install`; Rust only).
6. [rust-anything](https://crates.io/crates/rust-anything) subcommands other than `analyze`, `map`, `doctor` and
   `help` (and `--help` / `--version`). The rest build, run or edit the code being ported; deny their MCP tools
   (`mcp__rust-anything__*`) too, so the CLI isn't the way round. A subcommand added later is blocked until it's
   listed. Found by path, behind wrappers (`timeout`, `nice -n`, `env -i`, `xargs`), in `$(…)` and backticks, and
   inside `bash -c '…'`.
7. An unbraced `$name:` followed by a zsh history modifier (Rust only). Claude Code's Bash tool runs zsh, which reads
   `$h:r` as `$h` with its extension removed, so `git push origin $h:refs/heads/main` pushes `<sha>efs/heads/main`.
   The reason says to brace the name (`${h}:refs/heads/main`), or to write `${h:r}` when the modifier was meant.
   Blocked after the colon: `a A c e h l P q Q r s t u`, `f`/`g`/`w` before one of them (`:gs/a/b/`), `F:…:`/`W:…:`
   before one, and `&` inside double quotes, `${…}` and heredoc bodies. That holds for names, positional and special
   parameters (`$1:h`, `"$@:t"`, `$#:h`, `$0:t`), flags (`$=h:r`, `$#h:r`) and subscripts (`$h[1]:r`). Allowed:
   braces (`${h}:r`, `${h:r}`, `${h:-x}`); any other character after the colon (`$host:22`, `$host:/srv`,
   `$PWD:/app`, `$a:$b`, `$h:p`, a space); single quotes, `$'…'`, `\$h:r` and quoted heredocs (`<<'EOF'`). Only
   text zsh parses counts. That is the command itself, inside `$(…)`, backticks, double quotes, `${…}` words and
   unquoted heredoc bodies, plus what zsh runs: `zsh -c '…'` (also behind `timeout`, `env`, `find -exec`),
   `eval`, here-strings and heredocs fed to zsh, `echo … | zsh`, `cat … | zsh`, `source`/`.`, `zsh FILE` and
   zsh-shebang scripts (on disk or written earlier in the command). What bash, sh, dash and ksh run (`bash -c '…'`,
   bash scripts, `cat <<'EOF' | bash`), interpreter code and `ssh host '…'` aren't scanned, since `$h:r` is text
   there. They are only searched for strings handed on to zsh (`bash -c 'zsh -c "…"'`). This rule runs last, after
   the pip rule. A failure here can't change another rule's verdict, and a panic blocks.
8. Reading a private key or credential file, and printing an auth token (Rust only). Keys: ssh keys (`id_rsa`,
   `id_ed25519-work`, any other file in a `.ssh` folder except `*.pub`, `known_hosts`, `config` and
   `authorized_keys`), `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*_deploy_key` and `private_key_*`
   anywhere; credential files: the Read guard's list plus `~/.aws/credentials` and gcloud's credential files (a
   dotfile such as `.npmrc` only in a home folder). Globs and braces count by what they could match (`~/.ssh/*`,
   `*.pem`), a bare name by the folders the command `cd`s to or names with `-C`; copying or archiving a key folder
   whole (`tar czf k.tgz ~/.ssh`, `cp -r ~/.aws x`) and `find` running a command on keys count too, and so do string
   literals in inline or stdin interpreter code (`open("/home/me/.ssh/id_rsa")`). Allowed: `ls`, `stat`, `test`,
   `chmod`, `cd`, `file` and the other verbs that only name a file; `ssh -i KEY`, `scp -i`, `ssh-add`, `ssh-keygen`;
   option values a tool uses (`curl --key`, `--cacert`, `kubectl --kubeconfig`, `git -c http.sslKey=`,
   `GIT_SSH_COMMAND='ssh -i KEY'`); the file a command writes (`openssl genrsa -out server.key`, `cp new-key
   ~/.ssh/id_ed25519`); public keys and certificates (`*.pub`, `*.crt`, `*.cer`, `*.csr`). Tokens: `gh auth token`,
   `gh auth status --show-token`, `gcloud auth print-access-token` / `print-identity-token`, `security
   find-generic-password -w` (and `find-internet-password`), `aws configure get aws_secret_access_key` /
   `aws_session_token`, `aws configure export-credentials`, `az account get-access-token`, `kubectl config view
   --raw`. `gh auth status`, `gcloud auth list`, `aws configure list` and `aws sts get-caller-identity` stay allowed.
9. `>/dev/null` on a command that is also piped onward, whatever the command (Rust only): zsh's MULTIOS writes stdout
   to `/dev/null` and into the pipe, so `./helper.sh 2>&1 >/dev/null | head` shows stdout too. The reason gives the
   forms that do what was meant: `{ cmd >/dev/null; } 2>&1 | …` to pipe only stderr, no pipe to drop everything, or a
   leading `unsetopt multios;`. `2>/dev/null |`, a group's own pipe and strings bash or sh run (`bash -c '…'`) are
   allowed; it reads the command and its `$(…)` bodies. Runs last, after rule 7. Decision:
   [docs/adr/0003](docs/adr/0003-zsh-multios-discard-before-a-pipe.md).
10. `ok <6-hex id>` (Rust only): heeler-kit's `ok` runs a line a script saved for the person to approve, and the
    guard can't see what that line runs. Blocked as the verb (also `~/.local/bin/ok`, any case of the id), after a
    wrapper and in `bash -c`; `ok`, `ok --save …` and `ok --help` pass. The person's `! ok <id>` never reaches the
    hook. Decision: [docs/adr/0004](docs/adr/0004-ok-saved-lines-are-for-the-person.md).
11. The skills CLI (`npx skills`, `add-skill`; Rust only) unless it takes a skill from GitHub at a full commit or a
    version tag: `add` and `use` need `https://github.com/OWNER/REPO/tree/<commit or v1.2.3>` or a folder on this Mac.
    Blocked: a branch or no ref, `owner/repo` forms, other hosts, a source only known at run time, a restore from
    `skills-lock.json`, `update`, `find`, and anything named `security-audit`. `list`, `check`, `remove`, `init`, `sync`
    and help pass. Decision: [docs/adr/0008](docs/adr/0008-skills-cli-only-at-a-fixed-commit.md).

A newline outside quotes and heredoc bodies ends a command, as `;` does (`cd x⏎sudo ls` is caught; the Python guard
read a newline as a space), and backslash-newline continues the line. The rules hold inside loops, `if` blocks and
`{ … }`, in heredocs fed to a shell, `source`, `.` or `eval`, and inside
strings run as commands, nested, the pip rule included: `bash -c '…'` (also `sh`, `zsh`, `dash`, `ksh`; `-lc`, `-ec`,
options before `-c`; after `env`, `timeout` or `xargs` options), `eval …` (its arguments joined, as eval does),
here-strings fed to a shell, `source` or `.` (`bash <<< '…'`), `source <(echo '…')` or `printf`, and `echo` or
`printf` output piped into a shell or `source /dev/stdin` (`echo '…' | bash`, each line on its own). The Python guard
read such a string as one word; the strings are checked after the rest of the command passed, so a command it
blocked keeps its reason. A heredoc is read only where bash reads one: outside quotes and comments, or inside
`$(…)` and backticks. So a heredoc written inside a quoted `bash -c '…'` string is checked as part of that string
(its body when a shell reads it, and the lines after its end marker), and a `<<WORD` inside quotes or a comment no
longer hides the lines after it. A heredoc whose command's output is piped into a shell that runs its input (`cat <<EOF | bash`,
`| sh -s`, `| source /dev/stdin`, through filters such as `sed <<EOF | bash` or `cat <<EOF | sed … | bash`, and
`cat <<EOF |` with the shell on the first command line after the body) has its body checked as commands: as written
(so a filter that drops a line still fails closed) and as the filters would turn it. sed `s///` (basic and `-E`
regexes, `&`, `\1`, `g`) and `i`/`a`/`c` text, awk `print` lists of literals and fields, and `perl -pe 's///'` are
followed, so `sed 's/^/sudo /' <<EOF | bash` is caught; the same holds for `echo … | sed … | bash` and
`cat FILE | sed … | bash`. A filter built some other way (`tr`, `rev`, variables, a sed script file) isn't followed. Heredocs fed through a
wrapper (`timeout 9 bash <<EOF`, `ssh host <<EOF`) or whose output is run (`eval "$(cat <<EOF …)"`, `$(cat <<EOF …)` as
a command, `bash <(cat <<EOF …)`) count as fed to a shell, a `case` pattern's `)` doesn't end a `$(…)`, and the `)` closing `<(…)` or `>(…)` doesn't end the command (`comm <(sort b) f` reads `f`). Command
substitutions are checked inside double quotes and backticks too (`echo "$(cat .env)"`, ``x=`sudo ls` ``; Rust only:
the Python guard read `"$(…)"` as one word and never looked inside backticks). An unquoted substitution is one word of
the command around it, so the arguments after it are checked as well (`cat $(true) .env`, `rm -rf $(true) /srv/x`;
Rust only: the Python guard ended the command at the `)` and let them through).

A call of a function is also read as what it runs, with its arguments in place (`"$@"`, `$1`, `${1:-x}`, `shift`,
`for d; do`), and so are the string of `bash -c '…' name arguments`, what follows `set --`, a script file run with
arguments, `bash -s -- a`, and the functions of a sourced file (Rust only;
[ADR 0022](docs/adr/0022-arguments-are-filled-in.md)). An argument whose value isn't known stays a variable. Calls that
take more than 3 seconds to read ask.

A shell's options are read as the shell reads them, to find the script, string or input it runs: `bash -o pipefail x.sh`,
`bash +x x.sh`, `bash -c -e '…'`, `… | bash -o pipefail`, `source -- x.sh`. A word that may turn into an option
(`bash "$(echo -x)" x.sh`) has the words after it checked as well (Rust only;
[ADR 0024](docs/adr/0024-a-shells-options-are-read.md)).

A file named after a plain lookup in a file command (`cp $K/$(basename d/x.go) d/x.go`) isn't taken for a script the
command runs (Rust only; [ADR 0025](docs/adr/0025-a-lookup-is-an-argument.md)).

A cloud write or a deploy that `ssh`, a container, `su -c`, `find -exec` or interpreter code runs asks, as one in
`bash -c '…'` does: Claude Code's own ask rules can't see it there. A plain one is left to those rules (Rust only;
[ADR 0026](docs/adr/0026-hidden-deploys-ask.md)).

A script file that deploys, writes to AWS or publishes a package asks when a command runs it, in any language read
below. AWS reads don't, nor does a script the permit map lists, run for one of its non-prod environments (Rust only;
[ADR 0027](docs/adr/0027-a-script-that-deploys-asks.md)).

The rules also hold for what a wrapper runs (Rust only):

- `rtk`: most subcommands run the tool of the same name (`rtk git push`, `rtk aws …`), `err`, `test`, `summary`, `run` and `bypass` run the command after them, and `read`, `json`, `log` and `smart` read files like `cat`; a push rtk passes on is judged by its target, as the plain push is.
- argv wrappers with their options: `timeout -s KILL 9`, `nice -n 5`, `env -i X=1`, `xargs -I{}`, `caffeinate -i`,
  `stdbuf -oL`, `setsid`, `ionice -c3`, `arch -arm64`, `chroot DIR`, `taskset`, `chrt`, `unbuffer`, `sandbox-exec`,
  `doas`, `pkexec`;
- `ssh [options] HOST CMD…` (the remote command, joined as ssh sends it), and `ssh HOST` reading a heredoc, a
  here-string or a pipe;
- containers: `docker|podman|nerdctl exec|run` (with `--entrypoint`), `docker compose exec|run`, `docker-compose`,
  `kubectl|oc exec … -- CMD`, and `-i` with a heredoc, here-string or pipe into a shell in the container;
- user switches: `su -c '…'`, `runuser -c '…'`, `runuser -u USER -- CMD`, `sg GROUP -c '…'`;
- `find … -exec|-execdir|-ok|-okdir CMD {} +|;`, with `{}` read as each start path (`find /srv/old -exec rm -rf {} +`);
- string runners: `watch '…'`, `script -c '…'` and macOS `script FILE CMD`, `flock FILE -c '…'`, `env -S '…'`;
- commands an interpreter's code runs, from `-e`/`-c`/`-r` code, code on stdin (`python3 - <<EOF`, `echo … |
  python3`) and script files (`python3 x.py`, `node x.js`, `./x` with such a shebang; project and temp folders only,
  never `node_modules`, `vendor`, `.venv` or `site-packages`, and a file over 256 KiB is skipped): perl `system`,
  `exec`, backticks, `qx`, pipe `open`; python `os.system`, `os.popen`, `subprocess.*` (also imported or aliased),
  `os.exec*`, `os.spawn*`; node/bun/deno `child_process` `exec*`/`spawn*`/`execFile*`, `Bun.spawn`, `` $`…` `` (Bun,
  zx; the `$` must start an expression, so a regex's `$` before a template literal's closing backtick isn't one), `Deno.Command`, `Deno.run`; ruby `system`, `exec`, `spawn`, backticks, `%x()`, `IO.popen`, `Open3.*`; php
  `exec`, `shell_exec`, `system`, `passthru`, `popen`, `proc_open`, backticks; lua `os.execute`, `io.popen`;
  osascript `do shell script`. One string is a command line, a list an argv. Arguments are evaluated: literals,
  variables the code assigns (every value a name gets), concatenation, interpolation, `" ".join([…])`,
  `[…].join(" ")`, perl `join`, python `%` and `.format()`; an unknown name reads as the word `x`. Built code run
  through `exec`/`eval`/`compile` (python), `eval`/`new Function`/`vm.*` (node), `eval`/`instance_eval` (ruby),
  string `eval` (perl), `eval` (php) or `load` (lua) is read again, up to 4 levels. Environment lookups (`os.environ`, `os.getenv`,
  `process.env`, `ENV`, `$ENV{…}`, `getenv`, `$_ENV`) take the value the command itself gives the variable
  (`CMD=… python3 …`, `export CMD=…`); one it doesn't set stays unknown, since the hook can't see the real
  environment. File reads (`open(p).read()`, `Path(p).read_text()`, `fs.readFileSync`, `File.read`,
  `file_get_contents`, `io.open(p):read`) take the file's text: written earlier in the command, or on disk under the
  script rules. Indirect calls count: python `getattr(os, "system")`, aliases (`f = os.system`, `import … as`), node
  `cp["execSync"]`, `const run = cp.execSync`, `{execSync: run}`, ruby `send(:system, …)`, `method(:system).call`,
  php `call_user_func(_array)("system", …)` and `$f = "system"; $f(…)`;
- commands sed and awk run themselves: sed `e CMD`, a bare `e` and the `s///e` flag; awk `system("…")`,
  `"CMD" | getline` and `print … | "CMD"` (with a shell as CMD, what it prints too). With input the guard knows (a
  heredoc or `echo …` feeding them) each line is worked through; otherwise fields read as empty
  (`awk '{system("rm -rf /srv/" $1)}'` reads as `rm -rf /srv/`);
- variables set in the same command: `c='sudo ls'; bash -c "$c"`, `$c` as the command, `rm -rf "$d"` after
  `d=/srv/app` (the command is checked once more with the values put in);
- scripts written and run in the same command: `cat > run.sh <<EOF … EOF` or `echo … > run.sh`, then `bash run.sh`,
  `source run.sh` or `./run.sh`.

Script files a command runs are read from disk and checked with every rule (Rust only): `bash|sh|zsh FILE`,
`source FILE`, `. FILE`, `./FILE` or `/path/FILE` as the command (also behind wrappers), `cat FILE | bash` and
`bash < FILE`. Only files Claude could have written count: inside the session's `cwd` (unless that is the home folder
or `/`) or a temp folder, so tools and dotfiles elsewhere (`brew`, `~/.zshrc`) aren't read. Binaries (an executable
header, or a NUL byte in the first line, which bash refuses to run), files with another interpreter's shebang run as
the command (`#!/usr/bin/env node`), missing files and `bash -n FILE` aren't either; NUL bytes later in a script are
dropped before the check, as bash drops them. A script over 256 KiB is blocked rather than checked in part ("run it yourself with !"), and scripts that
source each other are each read once. The file can change between the check and the run.

In the newline pass, a run of operator characters is split the way bash splits it (Rust only): `x=$(date); sudo ls` is
two commands (the Python guard read `);` as one word, so `sudo ls` was its argument), and a case arm's `;;` ends the
command before it. Each `$(…)` and backtick is checked once, outermost first, so deep nesting costs one check per
level; a work budget (20,000 pieces: the command, its nested strings, heredoc bodies and scripts) blocks anything
bigger rather than let the hook time out, since a timed-out hook doesn't block.

Agent worktrees (Rust only): a folder `<repo>/.claude/worktrees/<name>` that git registered as a worktree of `<repo>`
(its `.git` file names `<repo>/.git/worktrees/...`, whose `gitdir` points back) is the agent's own checkout. Git
discards there don't ask, recursive deletes below its root pass (`rm -rf`, deleting `find`s, `xargs`, interpreter
deletes) and `git worktree remove --force` of its root passes. Its root, its `.git` link (or a glob such as `.*` that
could match it), `.claude/worktrees` itself, a folder only named like one, a symlink leading out of it and anything the
same command moved in from outside still deny as before; stash, reflog, gc and history rewrites still ask, since every
worktree shares them. `git worktree add` and `git worktree move` must put the worktree in the repository's own
`.claude/worktrees/<name>` (its main checkout's, also when run from another worktree); anywhere else blocks, a
destination the guard can't read asks, and repositories in a temp folder are left alone.

A quoting error in the command allows it, so a typo never locks the shell; any other failure blocks it and is logged.
Input nested too deep to check blocks.

### `claude-guard read`

Refuses key and certificate-store files by name, both the requested path and the path a symlink resolves to, in any
case: `.pem`, `.key`, `.p12`, `.pfx`, `.jks`, `.keystore`, `id_rsa`, `id_ed25519-work`, deploy keys, Vagrant's and
Lima's machine keys. Refuses tools' credential files in your real home folder (`.npmrc`, `.docker/config.json`,
`.config/gh/hosts.yml`, `.netrc`, `.git-credentials`, ...; the home folder comes from the user database, not `$HOME`,
which a repository's settings can change). Refuses any regular file whose first 4 KiB has a line starting a private
key (PEM or OpenSSH, PGP, PuTTY). Public certificates and `.pub` keys stay readable. Exit 2 blocks, with the reason on
stderr.

### `claude-guard prompt`

Checks each prompt, in this order:

1. Secrets: built-in rules (AWS key ids and `--secret-access-key` arguments, private keys, GitHub, Atlassian, Bitbucket, Slack, Stripe and Google keys, JWTs)
   and `password = <literal>` style assignments, then [gitleaks](https://github.com/gitleaks/gitleaks)' default rules
   when the prompt holds a long run of mixed letters and digits and gitleaks is installed in `/opt/homebrew/bin` or
   `/usr/local/bin`. gitleaks runs in `/` with a clean environment and a 1 s timeout, so a repository's gitleaks
   config can't allowlist anything.
2. Malaysian IC numbers (YYMMDD-PB-###G: dashes all or none, a real month and day, a place-of-birth code that is
   actually issued). Digits with an ASCII letter right before or after them (hashes, references like
   `MYDN261211…`) don't count, nor do digits after `MYDN` or `FPX` and a space, `:` or `#`
   ([ADR 0001](docs/adr/0001-malaysian-ic-boundaries.md)).
3. Names from `blocked-terms.txt`: a name warns and the prompt goes through, with one line in `allow-name.log`.
   `--strict` blocks a name instead and logs nothing (for tools that pass prompts on to other services).

A secret or an IC number blocks with the rule name only, never the matched text.

### `claude-guard web pre|post`

- `pre` looks at the URLs a call is about to open: every string in a ccs-browser call, the `url` of WebFetch and
  context-mode's `ctx_index`, and in Bash the URLs of commands that fetch (curl, wget, HTTPie, xh, aria2c, lynx,
  links, agent-browser, also called by path or through a `"${AB[@]}"` array). It denies callback and canary hosts
  (canarytokens, interactsh/OAST, Burp Collaborator, webhook.site and request bins, DNS loggers, blind-XSS
  catchers), cloud metadata addresses (`169.254.*`), and URLs that carry a secret, a watched name (also as a slug) or
  an IC number, checked on the twice URL-decoded text. Tunnels, public IP literals and long encoded query values only
  warn.
- `post` only reports. It flags invisible tag characters, bidi controls, zero-width runs, injection wording, hidden
  HTML text, a planted AWS key and callback links in what came back, and tells Claude to treat the content as data.
  A `<system>` placeholder inside a whole file path (`docs/<system>.md`) isn't read as a fake system turn.

A Bash call that names no fetch tool and no URL is let through without parsing.

`claude-guard web --list-hosts` prints the built-in blocked host names and the cloud metadata names (no IP
literals), sorted, one per line, so a DNS blocklist can use the same list as the hook.

### `claude-guard husky`

After a Bash command that mentions `worktree add`, after EnterWorktree, and at session start, it finds the repository's
worktrees and copies the main checkout's `.husky/_` (git-ignored, so new worktrees don't get it, and husky then skips
the commit hooks) and GraphMind's hook files (`post-commit`, ... with a `# graphmind:` line) into each worktree that
has a `.husky/` folder but lacks them. It never runs git or anything from the repository, never overwrites a file, and
always exits 0.

### `claude-guard worktree create|remove`

Claude Code's `WorktreeCreate` and `WorktreeRemove` hooks, for worktrees that are ready to run: subagents with
`isolation: worktree`, `claude --worktree` and EnterWorktree all get their dependencies installed before the agent
starts. A `WorktreeCreate` hook replaces Claude Code's own worktree creation, and with it `worktree.baseRef`,
`worktree.symlinkDirectories` and `.worktreeinclude`, so `create` does those the same way:

- the worktree goes to `<repo>/.claude/worktrees/<name>` on a new branch `worktree-<name>` (an existing branch of that
  name is checked out instead; an existing worktree of that name is reused), branched from `origin/HEAD` (`"fresh"`,
  fetched first when the last fetch is over a day old, capped at 5 seconds and never prompting) or the session's
  `HEAD` (`"head"`); with no `origin/HEAD` it falls back to `HEAD`. The branch tracks nothing;
- in a repository unlocked with git-crypt, the new worktree's git folder gets a link to the main checkout's key folder
  before any file is checked out, since git-crypt looks for its keys only there. No key is copied or read, and removing
  the worktree removes only the link ([0013](docs/adr/0013-git-crypt-keys-are-linked-into-worktrees.md));
- `symlinkDirectories` from the user, project, local and managed settings are linked to the main checkout's folders;
- `.worktreeinclude` entries that git ignores are copied, whole folders as one APFS clone;
- a folder in either list that holds the worktrees, such as `.claude`, is made as a real folder with each entry linked
  or copied except `worktrees`, so no path in a worktree leads back to it
  ([0010](docs/adr/0010-worktrees-never-link-back.md));
- husky's `.husky/_` and GraphMind's hook files, as `claude-guard husky` copies them;
- a `pnpm-lock.yaml`: `pnpm install --frozen-lockfile --prefer-offline`. A `composer.lock`: the main checkout's
  `vendor/` cloned (copy-on-write, so it takes no space until a file changes), then
  `composer install --no-scripts --prefer-dist`, and in a Laravel app `bootstrap/cache/{packages,services}.php`
  cleared and `php artisan package:discover`. A linked `node_modules` or `vendor` the install would write to becomes
  a real folder first, so the main checkout's stays as it was
  ([0029](docs/adr/0029-installs-never-go-through-a-link.md)). Installs run under `nice`, one at a time per
  repository, for at most 5 minutes each, with their output on stderr.

It prints the path as the only stdout line. A worktree it can't create exits 1 and leaves no folder or new branch behind. Setup problems fail open: a line on
stderr and in `~/.local/state/claude-guard/worktree.log`, and the worktree is still returned.

Claude Code sends no `WorktreeRemove` for a subagent worktree a hook made, so each `create` also removes the
repository's `agent-*` worktrees that are over a day old, unlocked, clean and hold no commits of their own.

`remove` deletes a clean worktree (its own symlinks don't count as changes) and its `worktree-*` branch, keeping
a branch with commits no other branch, tag or remote branch holds. A worktree with uncommitted or untracked
changes, or a path outside `.claude/worktrees/`, makes it exit 1 and stays. `--settings F` (repeatable) and
`--no-deps` are for tests.

```json
"WorktreeCreate": [{ "hooks": [{ "type": "command", "command": "claude-guard worktree create", "timeout": 600 }] }],
"WorktreeRemove": [{ "hooks": [{ "type": "command", "command": "claude-guard worktree remove" }] }]
```

**Ports.** Each checkout gets 10 ports of its own between 20000 and 29999, so dev servers in parallel worktrees
never collide. `create` assigns the range (free in the registry and on 127.0.0.1 at that moment), `remove` gives it
back. The registry is `~/.local/state/claude-guard/worktree-ports.json`; entries whose folder is gone are dropped.
`claude-guard worktree ports`, run anywhere in a checkout (the main checkout too, which gets a range on first ask),
prints `PORT`, `PORT_RANGE` and `CLAUDE_WORKTREE_PORT_BASE`.

**Dev servers tied to the worktree.** `claude-guard worktree run -- <command>` runs the command with those three
variables set, in its own process group, and records it under the checkout's git folder. Removing the worktree
(`remove`, `rm`, the sweep) stops every recorded group first: TERM, then KILL after 5 seconds; the sweep leaves a
worktree whose server still runs. INT, TERM and HUP sent to `run` reach the group, and `run` exits with the
command's code. Point the server at the port: `run -- sh -c 'pnpm dev --port "$PORT"'`, or run a server that
reads `PORT` itself.

**A test database per worktree.** In a `.claude/worktrees/` worktree, `ports` and `run` also give
`DB_DATABASE=<repo>_wt_<worktree>_test` (lower case, `[a-z0-9_]`, at most 64 characters) and create that database
if it's missing, in the shared `local-mysql` container on `127.0.0.1:3307`, so checkouts whose migrations differ
never share a schema. The main checkout gets none and keeps its usual database. Removing the worktree drops it,
unless a connection still uses it (kept, with a warning). Every statement runs inside the container through
`docker exec local-mysql` with the container's own root password, never on a command line, and only after
`docker port local-mysql 3306/tcp` shows `127.0.0.1:3307` and the name is exactly that worktree's. No Docker or no
such container: nothing happens on removal.

**From a terminal**, in any folder of the repository:

- `claude-guard worktree new <name> [--head]`: the same worktree the hook makes (branch `worktree-<name>`, setup,
  installs, ports); `--head` branches from the current commit whatever `worktree.baseRef` says. Prints the path.
- `claude-guard worktree list`: the `.claude/worktrees/` worktrees with branch, `clean` or `changes`, ports and
  running `run` commands.
- `claude-guard worktree rm <name or path>`: `remove`'s checks and cleanup, server stop included.

### `claude-guard session-name`

A session that still has its default `<folder>-<hex>` name gets one made from Claude's latest title for the
conversation (lowercase words joined by hyphens, at most 4 words and 29 characters). A session already named is left
alone. If another live session holds the same name, this one gets a suffix.

### `claude-guard repo pre-bash`

Register it in one repo's `.claude/settings.json` (PreToolUse, matcher `Bash`), not globally: it reads that repo's
`.claude/repo-guard.json`, so the code stays generic and the repo keeps its own rules and wording. The Logs Insights
rule blocks a raw `aws ... logs ... start-query` the command runs itself (also through `bash -c`, a heredoc fed to a
shell, `$(...)` and backticks), and Python that starts a query without naming the repo's `guard_module`: a `.py` file
the command runs, found where it runs (after a `cd`, with `~` and `$VAR` expanded), or inline Python. Leave
`guard_module` out and every Python query blocks, so the repo's own query command is the only way in. Ported from a
Python hook and checked against it with a differential test until the switch; that hook is retired and the test with it.

Every `repo` subcommand finds the repo through `CLAUDE_PROJECT_DIR`, which Claude Code sets. To probe one from a shell,
pass `--project-dir <repo>` instead: `jq -c … | claude-guard repo pre-bash --project-dir ~/code/app`. Without either,
the hook prints a `systemMessage` saying so and allows the call (exit 0), so a probe that sets neither sees every
command allowed.

The shared-tree rules (`src/repo_tree.rs`, shell parsing in `src/shell_words.rs`) are for a repo where several
sessions share one working tree, index and branch. They block git that stages or commits outside the repo's queue,
rewrites history, moves the branch or HEAD, throws away uncommitted work, prunes unreachable objects at once (also
through `-c`, `--config-env`, `GIT_CONFIG_*` or a value saved in git config) or writes the repo's own git config;
shell writes (`>`, `tee`, `sed -i`, `cp`/`mv`, ...) onto files in `locked_dirs`; any use of the `write_ledger` folder
or its override variable in what the command runs; and python, node, perl or ruby code that writes a file in the
locked folders. Commands are followed through `cd`, `git -C`, `bash -c`, `eval`, substitutions, heredocs fed to a
shell, scripts run by path, `xargs` and `find -exec`. Checked against the Python hooks the same way until the switch.
Both rule sets run on every call; the first block wins.

An internal error allows the command and logs one line per rule set to the config's `error_log` (`--crash-log F`
overrides it for tests). `repo pre-bash --shadow --reference <hook> [--reference <hook> ...]` runs next to the
Python hooks during a shadow week: it never blocks or prints, and logs rule ids and agreement only.

### `claude-guard repo pre-edit`

Register it in one repo's `.claude/settings.json` (PreToolUse, matcher `Edit|MultiEdit|Write|NotebookEdit`). It refuses
an edit to a file the repo's scripts own: the target (`file_path`, else `notebook_path`) is joined to the project
folder, resolved through symlinks (the nearest existing parent for a file not written yet) and compared with the
project case-insensitively, as a lower-case repo-relative path. A target outside the project passes. The first rule in
`pre_edit.rules` with a matching pattern denies, with its `reason` (`{path}` filled in). Patterns are Python regexes
searched in the path; a bare `$` also matches before a final newline, as in Python, and syntax the `regex` crate lacks
(lookarounds) is a config error. An internal error allows the edit and logs one line to `error_log` (`--crash-log F`
for tests). Bash file commands are not checked here. Ported from a Python hook and checked against it with a
differential test until the switch; that hook is retired and the test with it.

### `claude-guard repo edit-lock`

Register `repo edit-lock pre` (PreToolUse) and `repo edit-lock post` (PostToolUse) in one repo's
`.claude/settings.json`, for a repo whose scripts lock each file they write and where several sessions share one
working tree. For a target in `locked_dirs` (outside `edit_lock.skip_dirs`), the lock is
`<lock_dir>/<repo-relative path, % as %25 and / as %2F>.lock`, holding a script's pid or `lease <session> <until-ms>`.
`pre` creates it exclusively as a lease of `lease_seconds`, renews the session's own lease, takes over a stale lock (a
lease past its time, a dead pid, an empty lock older than `empty_stale_seconds`, one taker at a time under
`<lock>.takeover`), and otherwise waits up to `wait_seconds` (`wait_env` overrides it) before exiting 2 with the
`blocked` message on stderr. `post` adds an empty file named sha256(`<path>` NUL `<sha256 hex of content>`) to
`ledger_dir`, gives the lease back, and writes the content to the session's post-read record in the same format as
`repo post-read`, so the session never hears about its own write. An internal error allows the edit and logs one line
to `error_log` (`--crash-log F` for tests). `--shadow [--log F]` takes no lock: it checks read-only that a live hook
running at the same time left the lease, ledger entry and record this one would have, and logs `agree`/`disagree` to the
shadow log. Ported from a Python hook and checked against it with a differential test and a shadow week until the
switch; that hook is retired and the test with it.

### `claude-guard repo post-read`

Register it in one repo's `.claude/settings.json` (PostToolUse, matcher `Read|Bash`), for a repo where several sessions
share one working tree. Per session it keeps a record of the files it read in the config's `tracked_dirs` (path, mtime,
size, SHA-256) in `record_dir`; a Read, or a Bash command that names files to a reader (cat, head, tail, sed -n, awk,
jq, yq, diff, rg or grep given files, the config's `<runner> <command> <type>/<id>`), adds them. When one changes or
goes, the next call says so once: "someone else" when the call could not have written it (a Read, or a Bash command
made only of known readers with nothing redirected into a file), "your command or another session" when a command
that can write ran meanwhile and doesn't name the file, and nothing when the call read the new content or its own
command names the file. The record format (`{"<path>": {"m": ..., "s": ..., "h": ...}}` as Python's `json.dump` writes
it, under a `flock` on `<record>.lock`) is shared with `repo edit-lock post`, which records a session's own writes. A notice,
never a block: an internal error prints nothing and logs one line to `error_log` (`--crash-log F` for tests). Ported
from a Python hook and checked against it with a differential test until the switch; that hook is retired and the test
with it.

`repo post-read --shadow --reference <hook> [--records DIR]` runs next to the Python hook during a shadow week. It
prints nothing and returns at once; a detached copy runs both sides, each with its own records under `DIR` (default
`<record_dir>-shadow`: `py/` and `rs/`), never the live ones. One lock around each pair feeds both the same calls in
order, so their records must stay byte-identical. The Python hook runs through a small shim that points its
`record_path` at `py/`, so the hook needs `record_path(repo, session_id)` and `main()`. Each line in the shadow log
gives the notice kind on each side (`none`, `elsewhere`, `during`, `elsewhere+during`, `crash`), `same`,
`same_reason` (identical output), `records_same` and `raced` (a tracked file moved between the two runs, so the pair compared different disks; a port difference is `same: false` with `raced: false`). After a records difference, `rs/` is reset to a copy of `py/`,
so the difference is logged once. This session's own edits reach neither side's records, so both report them the
same way.

### `claude-guard dns-nxdomain`

The guards only see what Claude's tools do. A script Claude runs (Playwright, a Node script) fetches on its own. For
those, point the blocked domains at this responder with macOS `/etc/resolver/<domain>` files
(`nameserver 127.0.0.1`, `port 10053`) and run `claude-guard dns-nxdomain` as a launchd agent. It answers every query
on 127.0.0.1:10053 with NXDOMAIN at once (so programs fail fast instead of retrying) and logs each name to `web.log`
at most once a minute. macOS reads `/etc/resolver` only when the network changes.

### `claude-guard dns list|install|agent|check|status|remove|diagnose`

Sets that up and checks it. The list is the web guard's built-in blocked hosts (`claude-guard web --list-hosts`) plus
`block_hosts` from `~/.config/claude-guard/url-policy.json`, so the hook and the DNS layer can't drift apart.

- `install` starts the responder as a launchd agent (`local.claude-guard.dns-nxdomain`), writes one
  `/etc/resolver/<domain>` file per name with `sudo` (asks for your password), adds a self-test file and two for
  iCloud Private Relay's names, removes files it wrote for names no longer listed, and leaves other files alone.
- `status` prints one line (`ok (43 of 43 loaded, responder answering, self-test blocked)`, `MISSING`, `INCOMPLETE
  (...)`, `BYPASSED (...)`); `check` proves each name and a random subdomain fail to resolve; `agent` restarts only
  the responder; `remove` deletes everything it wrote; `diagnose` reports which resolver-file format macOS loads.

It is a port of a bash script (`tests/reference/dns-blocklist`) with the same messages and exit codes, checked against
it by `tests/table_dns_blocklist.rs` and `tests/differential_dns_blocklist.rs` on fake Macs (a temp folder for
`/etc/resolver`, stub `sudo`, `launchctl`, `scutil` and `dig`), so the tests never touch the real system.

### `claude-guard permit`

A PermissionRequest hook: it runs when Claude Code is about to show a permission dialog for a Bash call, whatever
caused it (a managed or project `ask` rule, or Claude Code's own default-mode prompt), and answers "allow" only for
the narrow set below. It answers "deny" only while you're away (`claude-guard away`), and can't override a deny rule. Anything it can't prove prints nothing,
and the dialog shows as before.

It allows a call only when all of these hold:

1. The map loaded and is valid, `enabled` isn't `false`, and `CLAUDE_GUARD_PERMIT` isn't `off`.
2. The call comes from the main session (no `agent_id`): subagents' calls keep prompting, except for GitHub writes an
   entry names for them (below).
3. The command reads completely: simple commands joined by `&&`, `;`, newlines and pipes into `tail`, `head`, `grep`
   or `wc`, with `2>&1` allowed. Variables, substitutions, globs, comments, `~`, other redirections, `||`, `&`,
   subshells, `eval` and `bash -c` all prompt. A leading `rtk` (and `rtk bypass`/`err`), `command`, `time` and `noglob`
   are read through. A `cd DIR &&` moves the folder the rest is judged in, by name as the shell does (`docs/adr/0016-cd-is-followed-by-name.md`); `cd` with `;`, `||` or a pipe prompts.
4. Every simple command is either in scope and proven non-prod, or harmless (`cd`, `echo`, `true`, `pwd`, `date`,
   `sleep`, `ls`, `tail`, `head`, `grep`, `wc`), and at least one is in scope:
   - `serverless`/`sls deploy [function]` with exactly one `--stage`/`-s` that is in `serverless.nonprod_stages`
     (exact match). No stage, `--package`, or an option it doesn't know prompts. `sls remove` always prompts.
   - `pnpm [run] [--silent] <script>` with no arguments after it: the script is read from the nearest `package.json`
     (never run) and must itself be an approvable Serverless deploy, following `pnpm run <other>` up to 3 scripts deep.
     A `pre`/`post` script for it, pnpm's own command names without `run` (`pnpm deploy`), or anything else in the
     script (a build step, `./script.sh`, a variable) prompts.
   - `tofu`/`terraform [-chdir=DIR] plan|apply`: the folder (`-chdir`, else the session's folder plus any `cd`), with
     symlinks resolved, relative to its git top level, must match a `nonprod` stack rule for the repository's
     `origin` (`owner/repo`). `apply` needs exactly one saved plan file in that folder; a bare `apply`,
     `-auto-approve`, `-destroy`, `-var-file`, `-var`, `-target`, `-replace`, `TF_WORKSPACE`/`TF_CLI_ARGS*`/`TF_DATA_DIR`
     in the environment, or a selected workspace other than `default` prompts. `destroy`, `state`, `import`,
     `taint`, `untaint`, `force-unlock`, `output`, `console` and `workspace` always prompt.
   - `terramate [-C DIR] run [-C DIR] [--] tofu|terraform plan|apply <plan>`: every folder below the run folder, not
     just the run folder, must match a `nonprod` rule, so a shared or prod stack anywhere below keeps it prompting.
   - A wrapper script listed under `[[scripts]]` (run as `path/to/script` or `bash path/to/script`), whose argument
     number `arg` matches one of its `nonprod` globs and whose only other argument is `apply`.
5. Nothing in the command contains `--prod-go`, `--allow-replace` or the word `prod` or `production`.
6. `claude-guard bash` would neither ask nor block the command (it runs in-process; a deploy behind `npx` asks there,
   so `npx sls deploy` prompts while `sls deploy` and a pnpm script running `npx sls deploy` can be approved).

`aws` commands prompt, except read-only ones sent to a server you list yourself (below). A repository with no `origin`, or one the map doesn't list,
prompts. Rules are matched in order and the first match wins, so put `shared` and `prod` rules before the general
`nonprod` ones. In globs, `*`, `?` and `[...]` stay within one folder name, `**` is any number of folders (none
included, so `x/**` also matches `x` itself), and `{a,b}` lists alternatives.

```toml
schema = 1          # required; a map with a newer schema turns permit off
enabled = true      # optional (default true); false is the kill switch, as is CLAUDE_GUARD_PERMIT=off

[[stacks]]
repo = "example-org/infra"          # origin owner/repo, or "*" for any repository
path = "stacks/staging/{shared,accounts}/**"
env = "shared"                      # nonprod | prod | shared; only nonprod is ever approved

[[stacks]]
repo = "example-org/infra"
path = "stacks/staging/**"
env = "nonprod"

[[stacks]]
repo = "example-org/infra"
path = "stacks/production/**"
env = "prod"

[[scripts]]
repo = "*"                          # optional, default "*"
path = "infrastructure/scripts/tf.sh"   # relative to the git top level
arg = 1                             # which argument names the environment (1-based)
nonprod = ["*/staging", "staging"]

[serverless]
nonprod_stages = ["staging"]
```

Any error turns `permit` off for every call (logged once): an unknown key or table, a bad glob, an `env` outside the
three values, `schema` other than 1, `..` in a path, a stage named `prod`. A missing map turns it off silently.

`environments.local.toml`, next to the map, can only add: its `nonprod` stack rules go after the map's (a map rule
for the same folder wins), its `prod` and `shared` rules go before them (they can only tighten), its scripts after
the map's, and its stages are added to the list. It may not set `enabled`, may leave out `schema` (if present it must
be 1), and an error in it turns `permit` off like an error in the map.

It is also the only place to list servers whose read-only commands through SSM are approved:

```toml
[ssm]
read_only_instances = ["i-0123456789abcdef0"]   # EC2 instance ids; not allowed in environments.toml
```

- The call is `aws ssm send-command` with `--instance-ids` (all of them listed), `AWS-RunShellScript` and an inline
  `--parameters` list, or `id=$(aws ssm send-command … --query Command.CommandId …)` followed by
  `aws ssm get-command-invocation --command-id "$id"`. Base64, `file://`, `--targets` and variables prompt.
- Every command in it must be a known read with known options: `systemctl status`, `is-active` and
  `show -p <state property>`, `journalctl`, `docker ps`, `logs` and `compose ps`, `ls`, `stat`, `wc`, `df`, `ss`,
  `grep -c`, and `grep`, `head` and `tail` of a file under `/var/log`. `systemctl show` without `-p`, `docker inspect`,
  `docker exec`, `cat` and SSM's own `{{ssm:…}}` prompt, since they can print secrets.
- Logs and `systemctl status` print what a service wrote or was started with, so don't list a server whose logs hold
  data that Claude shouldn't see.

`claude-guard permit --dry-run --command CMD --cwd DIR [--map F]` prints `allow: <rule> -> <target>` or
`prompt: <reason>` for one command, without logging.

Limits: the hook trusts the repository's `origin` remote and a saved plan file's contents (a plan made elsewhere and
copied into a non-prod folder would be applied); it reads `package.json` but not `serverless.yml`, `.npmrc` or what
a plan will change. The log is the record of what it approved.

**Listed deploy scripts.** A package.json script that does more than a plain Serverless deploy can be listed in
`environments.local.toml` with its exact text ([0030](docs/adr/0030-listed-deploy-scripts.md)):

```toml
[[deploy_script]]                  # every key but aws_region is required
repo = "you/api"
script = "deploy:staging"
aws_profile = "staging"            # the command must set it: AWS_PROFILE=staging pnpm deploy:staging
aws_region = "eu-west-1"           # optional: the only AWS_REGION the command may set; without it, none
up_to_date_with = "main"           # the checkout must hold origin's newest commit of this branch
runs = [                           # the text of the script, and of every script it runs
  "pnpm run check:staging && NODE_ENV=staging sls deploy -s staging",
  "tsx --env-file=.env.staging scripts/check.ts",
]
```

It then runs without a prompt when the text still matches, the checkout has no uncommitted changes and isn't behind, and the
command is only the deploy and a few plain steps:

```sh
cd ~/code/api && AWS_PROFILE=staging pnpm deploy:staging > /tmp/deploy.log 2>&1; echo "exit $?"; tail -20 /tmp/deploy.log
```

`cd` (joined with `&&`) and `export AWS_PROFILE=…` may come first; `echo`, `date` and `tail` of a log may follow. With anything else in the same
command, `claude-guard bash` blocks it and gives the agent the command to send instead (rule `deploy-shape`); when it can't
tell which checkout would be deployed, the prompt shows. Run `git pull` and other checks in commands of their own: the checkout is
looked at before the command starts. The lookup on origin takes a few seconds, so give the hook `"timeout": 10`.

**Merged branches.** Deletes of remote branches always ask, unless an entry in `environments.local.toml` covers the
repository and the branch is merged ([0031](docs/adr/0031-merged-branch-deletes.md)):

```toml
[[branch_delete]]
repo = "you/app"                    # owner/repo, or owner/* for all of an owner's; the first match counts
merged_into = ["develop", "main"]   # required: one of these, on origin, must hold every commit of the branch
keep = ["release/**"]               # optional: branches that always ask
subagents = false                   # optional, default false
```

`git push --no-follow-tags origin --delete fix/login` then runs without a prompt (the option only matters with git's
`push.followTags` on, which would send tags along with the delete), as a command of its own with one name written out; a
`cd … &&` before it and `git fetch --prune origin`, `git branch -d` or `echo` after it are fine. origin is asked each time, not
the last fetch. Squash merges don't count as merged. Deleting a branch closes its open pull requests, which git can't see: keep
the branches where that matters. `permit.log` has the commit, so `git push origin COMMIT:refs/heads/NAME` brings it back.

**GitHub writes.** `[[github]]` entries in `environments.local.toml` let writes to your own repositories run without a
prompt ([0014](docs/adr/0014-github-writes-by-owner.md)). The first entry that matches a repository counts:

```toml
# SSH names for github.com in ~/.ssh/config, if you use any.
[github_ssh]
hosts = ["work-github.com"]

[[github]]
repo = "you/site"                  # owner/repo, or owner/* for all of an owner's
allow = ["push", "pr", "run"]      # and "merge", "close", "review", "issue"; an empty list keeps every prompt
ask_branches = ["main"]            # pushes to these still ask, for example where one deploys

[[github]]
repo = "you/*"
allow = ["push", "pr", "run"]
workflows = ["ci.yml"]             # what `gh workflow run` may start
```

- `push`: `git push REMOTE BRANCH…` with the branches named. git runs what a credential helper names, so a push asks when
  `-c` or git's configuration holds one other than gh's own or `osxkeychain`.
  `pr`: `gh pr create|edit|comment|ready|reopen|update-branch`.
  `run`: `gh run rerun|cancel` and the listed workflows. `merge`: `gh pr merge`, without `--admin` or `--delete-branch`.
  `close`: `gh pr close`. `review`: `gh pr review`. `issue`: `gh issue create|edit|comment|close|reopen`.
- Tags, releases, force pushes, deletes, secrets, repository settings and other owners' repositories always ask.
- The rest of the command is judged on its own: if anything else in it would ask, so does the whole command.
- Only in `bypassPermissions` mode, and not while you're away.
- For the main session only, unless the entry lists actions in `subagents` (`subagents = ["pr"]`): each must be in `allow`
  too, and never `merge`. Where it lists `push`, a subagent's push goes in a command of its own, and one that changes
  `.github/` or another file that decides what a push starts is blocked, to any branch.
- With git's `push.followTags` on, a push that could send a tag is blocked with the form to use: `--no-follow-tags`.

**Text posted in public.** Once writes post without a prompt, nobody reads the text first. Name your own check in
`environments.local.toml`, and titles, bodies and comments of `gh pr` and `gh issue` go through it before they are posted,
in any repository that isn't listed as private, other people's included:

```toml
[public_text]
check = "~/bin/check-text"         # run as: check-text --check-text -, the text on stdin; exit 0 clean, 1 refused
private = ["you/secret-repo", "your-company/*"]
```

Refused text blocks the command with what the check printed. So does text the hook can't read (a variable, or a file the
same command writes), with the form to use: `--body-file`, in a second command. If the check doesn't run, you are asked.
`gh api`, `--fill` and posts made from code aren't read.

**Dependencies in temp folders.** Off unless you set it. If your virus scanner skips dependency folders only in some temp
folders, list those in `environments.local.toml`, `*` standing for one name:

```toml
[temp_deps]
mode = "log"                       # or "block"; "log" when left out
folders = ["/tmp/scratch/*", "/tmp/scratch/*/*"]
```

A dependency install (npm, pnpm, yarn, bun, composer, uv, `python -m venv`) or a cargo build in any other temp folder
then gets a `log` line in `bash.log`, or is blocked with the folders to use. A `git clone` alone passes. Your repositories
and their `.claude/worktrees/` are never judged, and installs inside a script aren't seen
([0028](docs/adr/0028-dependencies-in-temp-go-where-you-say.md)). To list what was logged:
`jq -r 'select(.verdict == "log") | [.time, .reason] | @tsv' ~/.local/state/claude-guard/bash.log`.

### `claude-guard away`

For leaving sessions to work overnight. `claude-guard away start 8h` (or `90m`, `1h30m`, `2d`, `until 07:30`) turns
every prompt into a refusal that says "queued, go on with other work", until that time. Nothing that asks runs in
between, so the night can't get looser than the day. Every start needs Touch ID on this Mac once, and lasts until the
time you gave. The reasoning is in `docs/adr/0005-away-mode.md`, `0006-every-away-start-needs-touch-id.md` and
`0015-away-rules-reach-every-session.md`.

```sh
claude-guard away start until 07:30   # you type it: the bash guard blocks Claude from starting it
claude-guard away status              # until when, and how many are waiting (exit 0 away, 1 not, 2 can't be read)
claude-guard away list                # what is waiting for you, what was sent back, and any named push that ran
claude-guard away off                 # back early; prints the list
```

- **What waits:** every ask of the bash guard (subagents' too), every permission dialog that `permit` can't prove
  non-prod, whatever tool it is for, and every push the start didn't open. What blocks still blocks, and everything else
  that passes still passes.
- **What sessions decide:** Claude's own questions go back to it, to take the option it would recommend if that can be
  undone and to note it as waiting if not. `away list` shows them apart. A plan it wants approved still waits.
- **Every session hears the rules,** not only the one you planned with: each main session is told once per run what to
  decide, what to leave for you and where it may push, when it starts or at its next Bash command. The first time it
  tries to stop, it is asked once whether work is left. Subagents and `claude -p` runs are left alone. A session that
  sits idle stays idle until it gets a message.
- **What never changes while you're away:** `~/.claude/settings.json`, any project's `.claude/settings.json` and
  `settings.local.json`, `~/.local/bin/claude-guard`, `permit`'s map and the files below.
- **When in doubt it queues.** `~/.local/state/claude-guard/away.json` and `away.on` hold the end time. If one is
  missing, damaged or changed, everything waits until `away off`.
- **It needs three hooks**, and `away start` refuses without them: `claude-guard bash`, `claude-guard permit` (matcher
  `*`, so other tools' dialogs are answered too) and `claude-guard away hook`:

```json
"PreToolUse": [
  { "matcher": "Edit|Write|NotebookEdit|AskUserQuestion|ExitPlanMode",
    "hooks": [{ "type": "command", "command": "~/.local/bin/claude-guard away hook", "timeout": 5 }] }
],
"PermissionRequest": [
  { "matcher": "*", "hooks": [{ "type": "command", "command": "~/.local/bin/claude-guard permit", "timeout": 10 }] }
]
```

- **The rules and the stop check use two more**, and `away start` says so when one is missing: `claude-guard husky` on
  SessionStart and PostToolUse (above), and `claude-guard away hook` on Stop:

```json
"Stop": [
  { "hooks": [{ "type": "command", "command": "~/.local/bin/claude-guard away hook", "timeout": 5 }] }
]
```

**Pushes that may run.** Only branches on a list you keep in `~/.config/claude-guard/away-pushes.toml`, and only those
the start opened. The Touch ID prompt names them:

```toml
schema = 1
hosts = ["github.com"]        # optional: git hosts or ssh aliases; github.com and bitbucket.org by default

[[push]]
repo = "example-org/app"
branches = ["main"]
default = true                # optional: a usual branch, open without --push

[[push]]
repo = "example-org/site"
branches = ["main", "develop"]
```

```sh
claude-guard away start 8h                                     # the usual branches: example-org/app:main
claude-guard away start 8h --push example-org/site:develop     # only this one (repeat --push for more)
claude-guard away start 8h --no-push                           # none
```

The first two also open `away/` branches in every repository on the list, so finished work can go up for you to look at
without touching a branch you use: `git push --no-follow-tags origin HEAD:away/fix-login`. A new one may add anything
the remote doesn't have yet except pipeline files; an existing one only moves forward. Every other push waits, feature
branches included.

A push runs only when the main session sends a plain `git push REMOTE BRANCH`, alone or beside `cd`, `git status`,
`git log`, a plain `git fetch` or `git ls-remote` of the same remote, and `echo $?`, and the push moves that one branch
forward. The folder of `cd` and `git -C` may start with `~/` or `$HOME/`. A commit and a push in one command are sent back
to Claude, not put on the list: the commit can't be checked before it exists, so it sends the push by itself after it.
`away list` shows these apart: ✓ when the same session was let push the same branch of the same repository afterwards,
the rest first, for you to check. A ✓ means let through; the push itself can still have failed. With `push.followTags`
on in git's config, it has to say `--no-follow-tags`; the refusal tells Claude so. Tags, force, deletes, `--no-verify`, a remote with another
address, and commits that touch a pipeline file (`.github/`, `.circleci/`, `.husky/`, `bitbucket-pipelines.yml`,
`codemagic*.yaml`, `vercel.json` and the like) wait. List only branches whose push starts nothing you'd want to watch:
a commit can change a script that a workflow runs without touching the workflow.

Limits: it can't answer an MCP server's own dialog or the sandbox's network prompt, a repository whose settings already
turn hooks off isn't covered, and the rules are instructions: a session can still stop early or end its turn with a
question in plain text after the one check. The list (`~/.local/state/claude-guard/away.log`, 30 days) holds commands and
Claude's questions, with the secrets it recognises masked.

## What it doesn't cover

- Anything a script fetches by itself: the hook sees `node script.js`, not the URLs inside. Use the DNS responder.
- Commands you run with `!` in Claude Code: hooks don't see them.
- SSM commands built at run time (by a script, from `$1`) ask rather than being read, and package scripts or SDK code
  that call SSM aren't followed: the hook never runs project code.
- MCP tools the web guard doesn't know, and IP-literal URLs at the DNS layer (they have no name to block).
- A program that changes Claude Code's settings, `~/.local/bin/claude-guard` or `permit`'s map by itself (`claude
  plugin install`, a binary): only commands, inline code and scripts the guard can read ask. Nor does it stop Claude's
  Edit and Write tools, or a repository's own `.claude/settings.json`, unless you're away (`claude-guard away`).
- What Claude writes: the prompt guard checks your prompts, not the commands or files Claude produces.
- A hook that doesn't run at all (binary missing, timed out) lets the call through: Claude Code treats a failed hook
  as a non-blocking error.

## Verify a release

Each release has `claude-guard-aarch64-apple-darwin.tar.gz` and its `.sha256`, built by
`.github/workflows/release.yml` on a GitHub-hosted `macos-15` (arm64) runner from the release tag, after the tests
pass, with [build provenance](https://docs.github.com/en/actions/security-guides/using-artifact-attestations) for both
the tarball and the binary. `gh attestation verify` (needs a `gh` login) proves GitHub's runner built that file from
that tag of this repository.

Releases from v0.1.20 on are immutable (GitHub's release immutability is on for this repository): the workflow attaches both files to a draft release before publishing it, and once published, the assets and the tag
can't be changed, so a pinned sha256 stays valid. `gh release verify-asset <version> <file> -R KennethWKZ/claude-guard`
checks a download against the release's own attestation. Releases up to v0.1.19 were published before this and stay
changeable.

The binary is ad-hoc signed (the linker's default), not Developer ID signed or notarized. `gh` and `curl` downloads
carry no quarantine flag, so macOS runs it; a browser download would be stopped by Gatekeeper.

## Development

```sh
cargo test --release --locked                              # table tests
cargo clippy --release --locked --all-targets -- -D warnings
cargo deny check && cargo audit
```

CI runs all of these on every push and pull request (`.github/workflows/ci.yml`). Dependencies are kept small:
`serde_json` and `regex`, 13 crates in all, no proc macros; `Cargo.lock` is committed and builds use `--locked`.

A macOS arm64 job (CI tests, the release tests or build) that ends `cancelled` with 0 steps run never got a runner:
GitHub gives up after about 15 minutes ("The job was not acquired by Runner of type hosted"), whatever the job's
`timeout-minutes` says, so raising it doesn't help. Rerun only the failed jobs with `gh run rerun <id> --failed`
(same run, commit and tag); jobs that depend on them run again too.

claude-guard started as a port of Python and shell hooks, checked against them with differential tests and a "shadow"
mode that ran both side by side. Those original hooks are kept in `tests/reference/` as test-only references, so
the differential tests run everywhere, CI included (with fewer generated cases there). `<hook> --shadow` without
`--reference` compares every hook with those copies: the build checkout's `tests/reference/`, or the
folder in `CLAUDE_GUARD_REFERENCE_DIR` (a release binary needs one of the two, its build checkout isn't on your Mac).
[docs/porting.md](docs/porting.md) has the details, including where Python's
`json`, `re`, `shlex` and `urllib` behave differently from their Rust counterparts. Messages name the
subcommand, not the original hook: `claude-guard bash:`, `claude-guard web:` and `Blocked by claude-guard read:` (the
Python originals said `guard-bash:`, `web-guard:` and `Blocked by guard-read-keys.py:`; the differential tests map them).

## Security

Found a way past a guard? Please report it privately: see [SECURITY.md](SECURITY.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you,
as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
