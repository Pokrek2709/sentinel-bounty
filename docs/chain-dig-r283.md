# Deep-dive chain digging — round 283 (17 Dec 2026)

Mode gali satu jalur: after a detector sweep, pick the one to
three weirdest functions and dig one chain all the way —
caller, manipulable state, tx order, break point — instead of
reading everything shallowly. Local lab only, no target
contacted, no login/submit/scanner/X. Round 2 of the
r282–r290 experienced-hunter adaptation sequence approved
17 Dec 2026 (r282 was target-smell scoring).

## What was built

- `src/analysis/chain-dig.js` — pure functions, zero I/O,
  zero network. The operator encodes sweep results and a dug
  chain from source they already hold; the helper never
  fetches anything and never decides a finding is real.
- `scripts/chain-dig.cjs` — offline CLI: `--template`,
  `--input sweep.json [--limit 1-3] [--min-score n]
  [--dig-template]`, or `--chain chain.json [--case <name>]
  [--draft draft.md --audit-duplicate ledger.json]`.
  Exit 0 selected / chain-intact (gate passed when a draft is
  given), 1 none selected / broken / unknown / gate
  incomplete, 2 usage/IO error.
- `tests/chain-dig.test.js` (13 tests) +
  `tests/fixtures/chain-dig-cases-r283.json` (synthetic lab
  fixture, explicitly not a real target).

## Anomaly selection (1–3 functions)

`scoreAnomaly(fn)` scores the oddness shape of a function
record, 0–100, deliberately **not** the detector count — a
noisy function is not a weird function:

| Signal | Weight | Odd direction |
| --- | --- | --- |
| Guard | 30 | none on a reachable function 30; only custom/unusual 24; unusual beside standard 14; only weak (pause/input) 12; standard strong (access-control/reentrancy/signature) 4 |
| State write | 30 | unchecked value-bearing write 30, unchecked 26, check status unverified 15, all checked 4, checked-none 0 |
| External call | 30 | on the fund path with unchecked return / delegatecall / callback 30, return unverified 22, checked ordinary transfer 14 (normal DeFi shape), off fund path 5–8, checked-none 0 |
| Surface | 10 | reachable + moves funds 10 down to reachable + no funds 3 |

Fail-closed data rule (same as r282): an omitted field means
not checked — 0 points, `status: 'unknown'`, lower
`confidence`, wider `scoreCeiling`. An empty array means
checked-none; `null` means the sub-status is unverified
(partial credit, half confidence). Invalid input (unknown
field/enum, bad line) throws.

`selectAnomalies(functions, {limit, minScore})` ranks
deterministically (score, confidence, pin, name), caps the
dig list at 3 (`limit` outside 1–3 throws — deep-dive mode
never returns a list), default threshold 35, band `dig` ≥50
(capped to `watch` under 0.50 confidence), and returns an
honest empty selection with a "do not force a dig" note when
nothing is weird enough. Each selected function carries
per-signal reasons and dig questions (caller? state lever?
fund-path control? break point?).

Fixture discrimination: `settle` 94 dig (unusual guard,
unchecked value-bearing write, callback on the fund path),
`rotateRelayer` 59 dig (no guard, unchecked write);
`withdraw` 32 skip despite 9 detector findings (strong
guards, checked write, checked transfer — the normal shape);
`mystery` 0/ceiling 100 skip despite 12 findings and no
checked fields (fail-closed, not selected on noise).

## Chain digging and the pre-draft gate (r237)

A dug chain is a structured record — candidate, precondition,
caller (pemanggil: who can call it, reachable by an
unprivileged account or not, evidence pin), manipulable
state (variable, attacker-controlled or not, how it is
moved, pin), ordered tx sequence (actor, action, reachable,
pin per step), break points (titik putus: the check/order
fact that would kill the chain, status, pin), impact.
`renderChainDigTemplate(selected)` emits the digging
template with those sections; it deliberately fails the
pre-draft gate (placeholders, no pins, `Verdict:
needs-evidence`), so an unfilled template can never look
submit-ready.

`validateChainDig(chain)` returns exactly one verdict:

- **chain-intact** — caller proven unprivileged-reachable
  with a pin, at least one state entry proven
  attacker-controlled with pin + manipulation, ≥2 tx steps
  each reachable and pinned, ≥1 break point named, checked
  intact, and pinned, precondition and impact stated.
- **chain-broken** — privileged-only caller, a tx step
  proven unreachable/forced out of order, recorded state the
  attacker cannot move, or a break point proven broken.
  This is the r234/r235 Exponent shape made mechanical: the
  fixture's broken chain asserts a funded precondition that
  the forced first step makes impossible.
- **chain-unknown** — anything unproven: missing pin,
  `null` reachability/control, no break point named, break
  point status unknown, missing precondition/impact.

Integration: `validateChainWithPreDraft(chain, draftText,
auditDuplicate)` runs the round-237 pre-draft gate **only**
for a chain-intact record. Broken and unknown chains return
`candidateEligible: false`, `preDraftGate: null`, and the
break/unknown reasons — a broken chain cannot become a
candidate however polished the draft is (tested: the
complete draft + clean r256 ledger pass the gate alone, and
the broken chain still blocks). An intact chain passes *to*
the gate; `ok` still requires the gate itself to pass
(intact + missing ledger = `pre-draft-incomplete`, eligible
but not ok). `renderReachableSequence(chain)` renders an
intact chain as the gate's "Reachable sequence" section
(same pin shape, precondition, numbered pinned steps — a
spliced draft passes the gate in tests) and throws rather
than render a broken/unknown chain as reachable prose.

## Honest limits

- The helper judges the shape and completeness of the
  operator's recorded evidence, never its truth. An intact
  verdict means "pinned and internally reachable as
  recorded"; a wrong pin or a misread guard still passes
  mechanically. PoC and human review decide reality, as
  before.
- Anomaly weights are hand-set hunter heuristics, validated
  only on the synthetic fixture's discrimination cases, not
  fitted on real sweeps. A function can be weird in ways the
  four signals do not encode (math, accounting invariants,
  cross-contract state) and score low; the threshold is a
  dig budget, not a cleanliness proof.
- One chain at a time by design: cross-function/cross-
  contract composition is recorded inside one chain record's
  steps, not searched automatically.
- Evidence pins accept the pre-draft gate's file extensions
  (rs/sol/js/ts/py/go/move) so rendered sequences pass by
  construction; other languages need a gate pin extension
  first.

## Metrics

Recall 43/43, FP 12 unchanged (no detector touched),
crossref 8/8, suite 3,667 (3,662 pass / 5 skipped / 0 fail,
+13 new). Measured this round; see the capability report.
