# r320 — ts-async-response-slot-race detector (18 Dec 2026)

User ordered the Sentinel capability gaps closed over
rounds r320–r326 (18 Dec 2026). This round is the first:
a TypeScript async-race detector from the Keeper TON
Connect pattern pinned in r319. Local lab only; no live
hunting, submit, email, X post, or transaction. Work was
done in a clean worktree from `origin/main` (`b0453c2`,
r319); the main working tree's uncommitted CHANGELOG
restructuring was not touched.

## Detector

`ts-async-response-slot-race`
(`src/detection/ts-async-response-slot-race.js`), the
sixty-second real detector and the second TypeScript
detector, registered in `src/detection/detector.js` and
the CLI help (`sentinel detect --detector
ts-async-response-slot-race --input <record.json>`), and
listed in both SKILL.md copies. Full shape, narrowings,
and known misses: `docs/detection-ts-async-response-slot-race-v1.md`.

Four parts, one file, same slot (`<name>.current` or
`this.<name>`): (a) slot overwrite with `{ resolve,
reject }`; (b) previous occupant rejected before the
overwrite in the same function (directly or via alias);
(c) dispatch evidence — an unawaited handler call after
the overwrite, or an "already in progress" throw in the
file; (d) current-slot resolve from a different function
with a response-shaped argument and no request-id check.
Severity medium, CWE-362, confidence `potential`.

## Fixtures

- Positive (corpus): `corpus/synthetic/ts-async-response-slot-race-01.ts`,
  label `syn-ts-async-response-slot-race-01` — synthetic
  extraction of the r319 pattern (reject 42, overwrite
  43, dispatch 44, resolve 55), not a copy of the
  upstream file.
- Negatives (`tests/fixtures/ts-async-response-slot-race/`):
  `queue-serialization.ts` (mutex + queue; rest of shape
  present, serialization alone silences),
  `resolve-by-request-id.ts` (slot id checked before
  resolve), `reject-new-when-busy.ts` (new request
  rejected, slot untouched), `single-request-normal.ts`
  (ordinary bridging, no displacement). All four silent.
- Tests: `tests/ts-async-response-slot-race.test.js`,
  20 tests — corpus positive with pinned lines, the four
  negatives, keyed-Map bridge, alias reject/resolve,
  `this.<name>` slot, guard-text evidence, `.catch(`
  dispatch, same-function resolve, string/comment-only
  shape, two slots, language gate, registry, determinism,
  batch, bad records, CLI run.

## Metrics (measured, before -> after)

- Recall (`scripts/measure-recall.cjs`): 43/43 ->
  **44/44** (51 labels, 7 no-detector, unknown 0; new
  label caught by `ts-async-response-slot-race` 1/1).
- FP sweep (`scripts/measure-fp.cjs`, 118-file clean set,
  round-201 bundle definition): findings **12 -> 12**,
  identical finding_ids, 0 added / 0 removed; detectors
  62 -> 63, invocations 7,316 -> 7,434; the new detector
  itself: 118 invocations, 118 skipped
  (`language-mismatch` on `.sol`), 0 findings. The clean
  set is Solidity-only, so this sweep cannot measure
  TypeScript false positives — the four negative
  fixtures are the FP evidence for this detector, and
  that limit is stated, not hidden.
- Crossref (`tests/docs-crossref.test.js`): baseline at
  `b0453c2` was **6/8**, not 8/8 — the r317, r318, and
  r319 docs had no docs-index entry and no SKILL.md
  anchor (proven by running the test on the clean
  worktree before any change). This round adds the index
  entries and anchors for r317–r320, restoring **8/8**.
- Suite: baseline 3,844 tests (3,837 pass / 2 fail — the
  two crossref failures above, pre-existing and proven /
  5 skipped) -> **3,864 tests (3,859 pass / 0 fail /
  5 skipped)**, +20 new tests, full suite green.

## Honest limits of this detector

- Regex layer, one record: a handler split across files
  is missed (would need the `record.files` bundle
  pattern, round 190).
- Plain-variable slots, destructured resolves,
  non-response-shaped resolve arguments, awaited dispatch
  with no rollback and no guard text, and dispatch
  callees outside the verb list with no guard text are
  documented misses, pinned by tests where applicable.
- A match does not prove two requesters can be live at
  once or that the receiver skips its id check — the
  same device/platform falsifier left open in r319.
  Confidence stays `potential`; verify out of band
  before reporting.
- FP evidence is fixture-based only (see Metrics); no
  clean TypeScript corpus exists in the sweep set yet.
