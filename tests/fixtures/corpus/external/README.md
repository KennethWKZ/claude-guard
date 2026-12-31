# External corpus

Bash commands with the verdict another open-source command guard gives each, taken from its test corpus at commit
`7513068414e9e43e601a8f9b8a01e47a650ea6d4` and converted by `import_external` in `tests/corpus.rs`. MIT licence; copyright and licence text in
`THIRD_PARTY_NOTICES` at the repository root.

| File | What it holds |
| --- | --- |
| `cases.jsonl` | One row per case: `id`, `command`, `cwd`, `verdict` (`block` or `delegate`, meaning allow), `guard` (the source rule that blocks it), `context` |
| `mapping.tsv` | Our stance on each source rule: `block`, `out` or `undecided` |
| `caught.txt` | Rows `claude-guard bash` stops today, by blocking or by asking for approval; the test fails when one of them passes |
| `home.txt` | Rows whose verdict comes from a rule that names `/home/`, run as written; the test runs the others with `/Users/_test` for `/home/test` (why: `tests/corpus.rs`) |
| `excluded.tsv` | Rows left out of the import, with the reason |

The source's own tool name is replaced with `tool` in every row. Its expected verdicts assume its own rule set and
frozen test files (scripts, repositories), so a miss here is a lead to check, not proof of a gap.

When you sort or diff rows outside the tests, write only `id` and the verdict to scratch files, and look a command up in
`cases.jsonl` when you need to read it. Some rows are working reverse shells; endpoint antivirus quarantines any file
that holds one and raises an alert with your security team. The corpus test follows the same rule: its report
(`$TMPDIR/claude-guard-corpus-report.md`) and its failure messages name rows by `id` only.
