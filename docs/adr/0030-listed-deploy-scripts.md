# 0030: A listed deploy script runs without a prompt from a clean, current checkout

Status: accepted, 2027-01-02

## Context

`permit` follows a pnpm script only when all of it is a plain Serverless deploy. Real staging scripts check tables first,
set `NODE_ENV` and deploy a folder they packaged, so they always asked: 51 of one week's prompts in one repository. The
stage doesn't say which AWS account a deploy reaches either, when the configuration takes the profile from `AWS_PROFILE`
and falls back to `default`.

## Decision

`[[deploy_script]]` entries in `environments.local.toml` name a repository, a package.json script, the AWS profile, a
branch, and the exact text of the script and of every script it runs. Only the AWS region is optional. The team map can't set it,
and no entry may name prod. `permit` approves when:

- the scripts in package.json are that text, with no `pre` or `post` script;
- the whole command fits a small grammar: `cd` and `export AWS_PROFILE=` first, then deploys
  (`pnpm [run] [--silent] <script>`, optionally behind `nice` or `timeout`, with a log in a temp or job folder and
  `| tail`), `echo`, `date` and `tail` of a log. Groups, conditions, loops, background jobs, substitutions, other
  variables and other commands all ask;
- every `AWS_PROFILE` in it is the listed one;
- it is the main session, in `bypassPermissions`, and the person isn't away;
- it runs at the top of the checkout git itself judges, which has no uncommitted change, and holds the newest commit of the branch on origin, asked of the remote each time.

Anything it can't read or fetch in time asks. A listed script never falls back to the older, looser rule for plain deploys.

A listed deploy in any other shape doesn't ask: `claude-guard bash` blocks it and gives the command to send, one per deploy,
which the agent sends by itself. A block can't be approved, so it needs all of: the deploy is a statement the command
runs, not text in it; the checkout it would deploy is certain; the command sets nothing for the deploy that would be lost (another profile or
region, any other variable); the entry's scripts still match; and the command it gives
back passes `permit`'s own reading. In any doubt the prompt shows as before. Uncommitted changes, a checkout that is
behind and a changed script still ask, since another shape wouldn't help and the person may want to go ahead.

## Alternatives

- **Read any command, and prove that what stands before the deploy changes nothing:** built first. A review got more than
  thirty commands past it that deployed other files, another profile or another checkout: output of a whole group written
  into the checkout, a background job after a pipe, zsh's `always`, arithmetic that sets a variable. Shell has too many
  such corners to list, so the grammar lists what is known instead.
- **Approve by script name:** an edited script would deploy anything unseen.
- **Read `tsx`, `NODE_ENV` and `--package` in general:** approves programs and folders nobody listed.
- **Compare with the local `origin/<branch>`:** quick, but misses what was pushed since the last fetch.

## Consequences

- The lookup takes about 3 seconds and may take 8, so the PermissionRequest hook needs `"timeout": 10`. When it runs out, the
  dialog shows.
- Most deploys agents wrote before this don't fit the grammar. Of one week's 59, 51 would be sent back, and none of the 49
  commands that only named a script.
- Editing a listed script means updating the entry.
- It trusts the checkout's code and its ignored files, such as `.env.staging`. Commits that are only local deploy too, when
  they sit on top of the branch.
- An older build refuses a map with this table and turns `permit` off, so the entry goes in after the upgrade.
