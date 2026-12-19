# Heat-map + one-path selection — round 357 (20 Dec 2026)

Seventh round of the r351–r359 hunter-methodology adoption the
user authorized 20 Dec 2026 (zseano/Jhaddix/NahamSec principles,
reimplemented — no third-party text, code, or toolchain copied).
Local lab only: no target contacted, no scanner, no account, no
submit. Builds on r351 (how a target may be worked), r352 (what
the program consists of), r353 (how a feature flows per sibling),
r354 (where unproven candidates are kept), r355 (what history
says may still be alive), and r356 (what the artifacts name):
r357 decides where the next hunting hour goes — one selected
path with its falsifier, or an explicit no-selection verdict.

## What was built

- `src/analysis/heat-map-selection.js` — pure
  `buildHeatMapSelection(input)`, zero I/O, zero network. Three
  offline inputs are combined: the r282 target-smell score
  (computed here from its signals via `scoreTarget`, never
  caller-supplied), program health, and a per-surface heat map.
- `scripts/heat-map-selection.cjs` — offline CLI
  (`--input heatmap.json [--case <name>]`, freeze-gated like the
  other scripts). Exit 0 a path was selected, 1 built but no path
  selected, 2 usage/IO/validation error.
- `tests/heat-map-selection.test.js` (15 tests) +
  `tests/fixtures/heat-map-selection-r357.json` (4 synthetic
  cases: mixed selection, anti-AI no-go, capital-unknown
  needs-evidence, cold no-eligible-surface).

A selected path is a prioritization hint, not a finding, not
severity, not permission to touch: `finding: false`,
`severity: null`, `touchAllowed: false`, `findings` always `[]`.
The follow-up belongs to the r351 router, the r353 sibling
matrix, and the r354 notebook; confirmation still belongs to the
r237 pre-draft gate.

## Surface heat map

Each surface is scored 0–100 on six signals, each a level
(`none`/`low`/`medium`/`high`/`extreme`, earning
0/25/55/85/100% of the weight) or unknown:

| Signal | Weight | Reads |
| --- | --- | --- |
| `dataSensitivity` | 20 | whose data, how damaging |
| `recentChange` | 20 | freshly shipped / rewritten surface |
| `stateComplexity` | 15 | state machines, jobs, caches, races |
| `siblingDifference` | 15 | r353 guard/state/render divergence |
| `classHistory` | 15 | this bug class paid here / in siblings |
| `evidenceReachability` | 15 | a lawful proof route with own accounts |

In-scope surfaces must carry a `hypothesis` and a `falsifier` up
front — a path without a falsifier is not selectable later, so it
is refused now. Eligibility requires all of: scope `in`,
confidence ≥ 0.60, heat ≥ 40, and evidence reachability known
and at least `medium`. Heat without a reachable proof route is
not a path: in the fixture the hottest surface (legacy import,
86.5) loses to a cooler one (export API, 83.5) because its
evidence reachability is `low`, and a 100-heat out-of-scope
partner surface is context only, excluded from the denominator.

## Program health

Scored 0–100, higher = healthier program to hunt: `triage` (25,
unresponsive/slow/responsive/fast), `scopeClarity` (25,
vague/partial/clear/clear-with-examples), `chaining` (15,
prohibited/unstated/partial/allowed), `payout` (20,
unreliable/slow/no-history/reliable/reliable-fast), `aiPolicy`
(15, allowed/allowed-with-validation/unstated/prohibited).
`chaining: unstated` and `payout: no-history` are unknown, not
zero and not healthy. Health below 35 is `program-skip` however
hot the heat map; health confidence below 0.60 is
`needs-evidence`.

## Unknown is never zero (fail-closed)

Inherited from r282 and applied to all three inputs: an unknown
signal earns 0 points, is reported `status: 'unknown'` with its
weight, lowers confidence (`knownWeight / 100`), and widens
`scoreCeiling` (score + unknown weight) — the ceiling is
unjudged, not earned. A surface below 0.60 confidence can never
be selected however hot its known signals are (fixture:
mystery-sync scores 17 with ceiling 97 at confidence 0.20 and is
ineligible). Known `none` is a checked zero that keeps
confidence; the two never collapse. The same rule gates the
program: `capitalRequired` unknown/absent and `aiPolicy`
unstated/absent block selection as `needs-evidence` — never
silently read as free or allowed. Omitting `smell` entirely is
every smell signal unknown (confidence 0), not zero smell.

## Verdict ladder

Exactly one path or none, decided fail-closed in order:

1. `no-go` — capital required (funds, paid account, deposit,
   fee; standing skip rule) or `aiPolicy: prohibited`. However
   hot the heat map.
2. `needs-evidence` — capital unknown, AI policy unstated,
   smell confidence < 0.35, or health confidence < 0.60.
3. `program-skip` — smell verdict `skip`, or health < 35. Heat
   does not override a skipped program.
4. `no-eligible-surface` — no in-scope surface passes
   eligibility; per-surface blockers say why.
5. `selected` — the hottest eligible surface, ties broken by
   confidence then id (a full tie is flagged for the operator),
   with hypothesis, falsifier, next check, rationale naming the
   top signals, and margin over the runner-up.

`combinedScore` (0.4·smell + 0.3·health + 0.3·heat) and
`combinedConfidence` (the minimum of the three confidences)
exist only when a path is selected; a no-go or needs-evidence
program never carries a number that looks like a
recommendation. Caller-supplied `finding`/`severity`/
`confirmed`/`score`/`selected`/`touchAllowed`/`verdict`/
`eligible`/`rank` anywhere throw — the caller cannot promote
its own surface; duplicate surface ids, unknown fields/enums,
and a smell name contradicting the program name also throw.

## Denominator

Honest total = in-scope + unknown-scope + private-duplicates
(always unreachable). Out-of-scope is context only, excluded.
Unknown-scope surfaces are `needsScopeDecision` and counted
unreachable. Settled = in-scope surfaces judged at full
confidence; partial-confidence, unknown-scope, and private
duplicates are unproven-or-unreachable, never silently settled.

## Verification

Fixture 4 cases + 15 new tests pass. Full suite, recall, FP, and
crossref are re-measured in the round report
(`capability-report-r357.md`); detectors untouched.
