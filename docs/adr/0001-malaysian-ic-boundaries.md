# 0001: Malaysian IC rule ignores digits joined to letters and payment-reference prefixes

Status: accepted, 2026-12-16

## Context

`claude-guard prompt` blocks a prompt that holds twelve digits shaped like a Malaysian IC number (YYMMDD-PB-###G
with a real date and an issued place-of-birth code). Only a digit or `-` next to the digits stopped a match.

Payment references often open with a YYMMDD date: a DuitNow reference is `MYDN` followed by the date and six more
digits, and FPX references are similar. Roughly half of those six digits land on an issued place-of-birth code, so
pasting refund evidence from operations blocked the prompt. Hashes had the same problem and were handled by a
separate "inside a 32-character hex run" check.

## Decision

1. An ASCII letter right before or right after the twelve digits ends the match, the same as a digit or `-`. This
   covers references with a letter prefix or suffix and every hash, so the hex-run check is gone.
2. Digits that follow a payment-reference prefix (`MYDN`, `FPX`; ASCII, any case, not the end of a longer word) and
   any run of spaces, tabs, `:` or `#` are not an IC number. New rails are added to `REF_PREFIXES` in
   `src/prompt.rs` and `tests/reference/guard-prompt.py` together.

## Consequences

- An IC typed with letters joined to it (`NRIC900115…`) is no longer caught. Separated by a space, `:`, `_`,
  brackets or a line break, it still blocks; so does one joined to a non-ASCII letter.
- An IC written straight after `FPX ` or `MYDN:` is not caught. That text is a reference in practice.
- `claude-guard web` uses the same check on URLs, so `…/lookup/cafe900115…` now passes there too. That check
  stops accidental leaks, not a determined injection: hex padding already got past it, and so does any encoding.
  A URL with the IC as its own path segment or query value still denies.
- The prefix list is a short allow list that needs a release per new rail; the letter boundary carries most cases.
