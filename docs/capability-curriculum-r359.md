# Capability curriculum + disclosed-pattern loop — round 359 (20 Dec 2026)

Closing round of the r351–r359 hunter-methodology adoption the
user authorized 20 Dec 2026 (zseano/Jhaddix/NahamSec principles,
reimplemented — no third-party text, code, or toolchain copied).
Local lab only: no target contacted, no scanner, no account, no
submit. Builds on r351 (how a target may be worked), r352 (what
the program consists of), r353 (how a feature flows per sibling),
r354 (where unproven candidates are kept), r355 (what history
says may still be alive), r356 (what the artifacts name), r357
(which one path gets the next hour), and r358 (what that path
must produce): r359 measures what Sentinel can actually do per
surface class, and turns disclosed patterns into curriculum.

## What was built

- `src/analysis/capability-curriculum.js` — pure
  `buildCapabilityCurriculum(input)`, zero I/O, zero network.
  All eight surface classes are required exactly once: `web2`,
  `api`, `mobile`, `extension`, `web3`, `rust`, `go`, `npm`.
  A missing class throws — none is silently omitted.
- `scripts/capability-curriculum.cjs` — offline CLI
  (`--input curriculum.json [--case <name>]`, freeze-gated like
  the other scripts). Exit 0 curriculum-complete, 1 built but
  gaps open, 2 usage/IO/validation error.
- `tests/capability-curriculum.test.js` (12 tests) +
  `tests/fixtures/capability-curriculum-r359.json` (2 positive
  cases — mixed gaps, complete — and 10 negative fail-closed
  cases). Fixture counts are synthetic examples shaped after the
  measured corpus split, not a new measurement.

A curriculum report is not a finding: `finding: false`,
`severity: null`, `findings` always `[]`. Caller-supplied
`score`/`verdict`/`finding`/`severity`/`confirmed` fields throw —
capability is computed, never claimed.

## Scoring: fixtures or it did not happen

Each class supplies fixture counts only: positive, negative,
recall caught/total, false positives/total, plus detector names,
named gaps, and curriculum items (each with a `doneWhen` naming
the fixture that would prove it done). A class is *measured*
only with positive > 0, negative > 0, recall total > 0, and FP
total > 0. The deterministic score is recall 40 + FP discipline
30 + fixture depth 20 + detector breadth 10, computed solely
from those counts. An unmeasured class scores **`null`** — a gap
is reported as a gap, never averaged into a comforting zero or
an invented number — and must name its gaps and carry curriculum
items, or the build throws.

Claim levels fail closed: `fixture-proven` or `field-proven`
without measured fixtures is refused ("claim without fixture");
`field-proven` additionally needs `fieldEvidence`
{rounds ≥ 1, evidenceRef}. The effective level never exceeds
what fixtures prove. Recall caught above total, FP above total,
and recall labels above the positive-fixture count are
bookkeeping errors and throw.

Measured reality behind the fixture shape: corpus recall is
44/44 (Solidity 32, Rust 6, tainted-dataflow 4, TypeScript
async-race 2; 7 labels have no detector and count apart), FP 12
on the clean-code set. **Go and mobile are the measured gaps**:
no Go detector, fixture, or corpus label exists, and no mobile
detector/fixture exists — both score null with curriculum items
(first fixture pair before any detector claim) instead of an
assumed capability. Curriculum priority puts unmeasured classes
before weak measured ones: unknown beats weak.

## Disclosed-pattern ledger: hypothesis + falsifier, not payload

Each ledger entry names a pattern class, its surface class, a
source kind (`disclosed-report`, `audit`, `changelog`,
`official-docs`), a hypothesis, and a falsifier. Payload-shaped
fields (`payload`, `exploit`, `poc`, `request`, `curl`,
`stepsToReproduce`, `attackSteps`, `bypass`) anywhere in the
input throw, as does secret/PII-shaped material (errors name
the field path only, never the value). The loop status is
`hypothesis` → `fixture-added` → measured, with `falsified`
(requires falsifier outcome `refutes`; kept as a negative
fixture) and `quarantined` (requires a reason) as exits.
`fixture-added` requires a named `fixtureRef` and must agree
with the class fixture counts — claiming a fixture in a class
with zero positive fixtures throws. The next step is derived
from status, never caller-supplied.

## Denominator

Honest total = 8 classes + private-duplicates (always
unreachable from a local curriculum). Settled = measured
classes; unmeasured classes and private duplicates are
unproven-or-unreachable, never silently settled. Verdicts:
`curriculum-complete`, `gaps-open-measured`,
`gaps-open-unmeasured`.

## Verification

Fixture 2 positive + 10 negative cases, 12 new tests pass.
Full suite, recall, FP, and crossref are re-measured in the
round report (`capability-report-r359.md`); detectors
untouched. The repo README was updated in the same round to
mirror the r351 router modes, the r352–r359 stages, the
measured metrics, offline CLI use, and the lab/anti-scanner/
capital/anti-AI boundaries.
