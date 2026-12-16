# Prior-audit duplicate check: ledger + recorded search (round 256, 2026-12-16)

Third round of the user-authorised r254–r260 sequence (16 Dec
2026 15:29 WIB). Local lab only: no live target, email, submit,
X post, or transaction; no new search was run — the known case
was already pinned in the r234/r235 docs, so the validator is
checked offline against recorded fixtures (r238/r254/r255
pattern).

## Why

The r234 Exponent draft listed the audit reports but admitted
the PDFs were not read. At r235 they were read: Certora L-02
(Jun 2025, pp.20-21) covered the exact `ensure_trackers`
seeding lines (`yield_token_position.rs:134-144`) with the
opposite conclusion — seeding a missing tracker at
`emission.initial_index` under-credits, zero is correct for
emissions added after vault creation, fixed in #2499. The code
r234 flagged was the auditor-recommended fix. Naming reports
is not a duplicate check; the search itself and the per-line
coverage have to be pinned before a draft is polished.

## What was built

- `src/analysis/audit-duplicate-check.js` — offline ledger +
  validator (no network/subprocess/fs). The candidate is pinned
  per program / contract / function / file / line range with its
  conclusion. Each recorded search pins query + sources searched
  + ISO date, and at least one query must mention the candidate
  contract, function, or file (the search is per
  contract/function/line, not generic). Each ledger entry pins
  program, auditor, date (`YYYY-MM[-DD]`), contract, function,
  file, line range, the auditor's conclusion, its relation to
  the candidate (`same` / `opposite` / `distinct`), a written
  `distinction` when distinct, and URL/source.
- `scripts/audit-duplicate-check.cjs` — offline CLI
  (`--template` prints the ledger/search template;
  `--input [--case]` judges a record; exit 0 gate ok, 1 not ok,
  2 usage/IO). The tool never runs the search; the operator
  searches the public audit sources and records it.
- `tests/fixtures/audit-duplicate-cases-r256.json` — the
  recorded Exponent r234/r235 case plus clean and
  covered-distinct synthetic cases matching the r237
  complete-draft fixture.
- `tests/audit-duplicate-check.test.js` — 12 tests including
  dangerous twins.

## Verdicts and fail-closed rules

- `duplicate` — a prior audit covers the candidate lines with
  the same flaw **or the opposite conclusion** (same lines,
  opposite conclusion is covered, not distinct). Not draftable.
- `covered-distinct` — prior audit covers the file/function or
  lines, pinned distinct with a written distinction. Draftable.
- `no-coverage-found` — recorded searches and a complete ledger
  with no overlapping coverage. Draftable.
- `unverified` — anything needed to judge is unpinned.

Fail-closed (`ok: false`, verdict `unverified`): no recorded
search (query/sources/date) — pencarian tidak tercatat; a
search query mentioning none of contract/function/file; an
incomplete ledger entry (program/auditor/date/contract/
function/file/lines/conclusion/URL-source); an overlapping
entry with no pinned relation; `distinct` without a written
distinction; a search older than a ledger entry it should have
found (stale); same file/function/lines under a different
program name (fork/rename cannot be ruled out); an
`assertedVerdict` disagreeing with the derived verdict.
`relation` is the human judgment, pinned per entry; the
validator checks presence, overlap, and consistency, never
that the judgment is correct.

## Integration with the r237 pre-draft gate

The ledger is now mandatory inside `validatePreDraftGate`
(`src/analysis/pre-draft-gate.js`): the second argument is the
audit-duplicate record, judged as `checks.auditDuplicate`. No
ledger supplied fails closed as `unverified`; a `duplicate`
ledger blocks even an otherwise complete draft.
`validateFindingWithPreDraft` and the r255
`validateDraftWithClaimGate` pass the record through. Track C
pre-submit checklist item 14 now names the ledger. The
draft-text duplicate check (named sources + quoted terms +
date + result, no unread admission) stays as the prose layer;
the ledger is the structured layer under it.

## Fixture results

- Exponent r234 → **duplicate, gate fails**: Certora 2025-06
  `exponent_core/ensure_trackers`
  `yield_token_position.rs:134-144`, relation `opposite`,
  search recorded 2026-12-15 over the four audit PDFs.
- Clean synthetic → **no-coverage-found, passes**.
- Covered-distinct synthetic → **covered-distinct, passes**;
  removing the distinction flips it to `unverified`.

Dangerous twins pinned: search removed / query, sources, or
date removed / generic query / incomplete ledger entry /
missing relation / asserted `no-coverage-found` over Certora /
stale search — all `unverified`, none pass.

Metrics are in the round capability report (suite/recall/FP;
detectors untouched).
