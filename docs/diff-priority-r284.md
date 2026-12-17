# Diff-first audit prioritization — round 284 (17 Dec 2026)

Baca diff: read what changed since the last audit pin first.
Round 3 of the r282–r290 experienced-hunter adaptation sequence
approved 17 Dec 2026 (r282 target-smell scoring, r283 deep-dive
chain digging). Local lab only, no target contacted, no
login/submit/scanner/X.

## What was built

- `src/analysis/diff-priority.js` — pure functions, zero I/O,
  zero network. `prioritizeDiff({ basePin, headPin, diff })`
  parses a unified diff, groups changes per file/function, and
  ranks them into an audit reading order with a reason and
  evidence lines per item. `renderPriorityMarkdown` renders the
  same list for a round doc.
- `scripts/diff-priority.cjs` — offline CLI over a repo already
  on disk: `--repo <local-repo> --base <audit-pin> --head <pin>
  [--format json|markdown]`, or `--diff-file <patch>` with the
  two pin labels. It runs `git diff` between the two local pins
  only — it never fetches or clones. Exit 0 ranked list, 1
  missing pin / empty diff, 2 usage/IO error.
- `tests/diff-priority.test.js` (11 tests) — synthetic
  discrimination fixture plus an end-to-end fixture git repo
  with two real pins. Explicitly not a real target.

## Weights

| Category | Weight | Reading |
| --- | --- | --- |
| Guard removed | 60 | `require`/`revert`/`assert`/check deleted with no replacement guard in the function |
| New function | 50 (42 internal/private) | new surface since the audit pin, unaudited by definition |
| Guard changed | 45 | guard rewritten in place — is the new condition weaker? |
| Parameter changed | 40 | same function, different parameter list — check callers and implied validation |
| Access-control changed | 35 | `only*`/role/owner tokens added, removed, or swapped |
| Function removed | 35 | deleted entry point — remaining callers, interface/ABI drift |
| Fund path changed | 30 | transfer/withdraw/mint/external-call lines changed |
| File added/deleted | 20 | no classified function change |
| Binary uninspectable | 15 | contents cannot be judged from the diff — verify separately |
| Other code change | 10 | skim for state writes and invariant breaks |
| Cosmetic/comment | 2 | comment, blank, or formatting-only |

Item score is the highest category weight plus 3 per additional
distinct category (bonus capped at 6), so the weight order
holds across items — a new fund-moving function (50+3) still
ranks below a removed guard (60) — while combined changes
outrank a single change of the same tier. Bands: `audit-first`
≥60, `audit` ≥30, `skim` ≥10, `cosmetic` <10. Test/docs/example
paths are capped at 5 so a guard deleted from a test cannot
outrank production changes.

Anti-noise rules, each pinned by a test:

- A guard/access/fund line removed and re-added identically in
  the same function (moved by a refactor) cancels out — it is
  not a removal.
- Access control is compared as a token set, so a signature
  rewrite that keeps `onlyOwner` does not read as an
  access-control change (the fixture's `setFee` case).
- A removed guard with a different guard added in its place is
  guard-changed (45), not guard-removed (60) — the weakened
  `require(x >= 0)` shape.

## Fixture discrimination

One synthetic diff, six items, ranked exactly by weight:
`withdraw` 60 audit-first (guard removed) > `sweepFees` 53
(new function + fund path) > `setFee` 40 (parameter changed) >
`pause` 35 (access control dropped) > `pay` 30 (fund path) >
`Notes.sol` 2 cosmetic (comment reworded). The end-to-end
fixture repo (two commits: guard deleted in `Vault.sol`,
comment reworded in `Notes.sol`) ranks the guard deletion first
and the cosmetic refactor last through the real CLI.

## Fail-closed

- Missing pin (either side, or a pin that does not resolve to a
  commit in the local repo): status `missing-pin`, empty list,
  no fetch attempted. An unpinned diff is not evidence, and no
  ranking is fabricated.
- Empty diff: status `empty-diff`, stated honestly — nothing
  changed since the audit pin is **not** a clean bill of
  health; unchanged code was not re-audited.
- Non-empty input that is not a unified diff throws.

## Honest limits

- The output is a reading order, not a finding. A rank-1 item
  is where to start reading, not a vulnerability.
- Diff-first blind spot: a bug in untouched code, or an
  interaction between changed and unchanged code, is invisible
  to this helper. It complements a full sweep (r283 anomaly
  selection over the whole surface), it does not replace it.
- Heuristic line classification, not parsing: multi-line
  signatures, guards split across lines, and macro-generated
  code can be missed or mis-grouped (`scopeKnown: false` marks
  items whose function could not be determined). Weights are
  hand-set and validated only on the synthetic discrimination
  cases above, not on field audits yet.
- Renames are followed (`--find-renames`); a rename plus a
  guard removal in the same file still classifies by content.

## Metrics

Recall 43/43 re-measured (`scripts/measure-recall.cjs`), FP 12
unchanged (no detector touched, FP harness not re-run),
crossref 8/8, suite 3,678 (3,673 pass / 5 skipped / 0 fail,
+11 new tests).
