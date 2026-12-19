# Feature-flow graph + sibling matrix — round 353 (20 Dec 2026)

Third round of the r351–r359 hunter-methodology adoption the user
authorized 20 Dec 2026 (zseano/Jhaddix/NahamSec principles,
reimplemented — no third-party text, code, or toolchain copied).
Local lab only: no target contacted, no scanner, no account, no
submit. Builds on r351 (how a target may be worked) and r352
(what the program consists of): r353 maps *how one feature flows*
on every sibling surface that exposes it, because a guard, state
scope, or render behaviour that is correct on web quietly diverges
on mobile, api, extension, sdk, or contract more often than it is
wrong everywhere at once.

## What was built

- `src/analysis/feature-flow-graph.js` — pure
  `buildFeatureFlowGraph(input)`, zero I/O, zero network. Each
  feature declares sibling cells per surface (`web`, `mobile`,
  `api`, `extension`, `sdk`, `contract`), each cell a status
  (`tested`, `observed`, `untested`, `unreachable`) and a flow
  over six stages in fixed order: `actor` → `input` → `state` →
  `output` (reflection) → `authorization` → `side-effect`. A
  stage carries a comparable lowercase-token `signature`, plus
  exactly one diff-critical attribute on its home stage: `guard`
  (`present`/`partial`/`absent`/`unknown`) on authorization,
  `stateScope` (`own`/`shared`/`global`/`none`/`unknown`) on
  state, `reflection` (`encoded`/`raw`/`none`/`unknown`) on
  output.
- `scripts/feature-flow-graph.cjs` — offline CLI
  (`--input flow.json [--case <name>]`, freeze-gated like the
  other scripts). Exit 0 built with a tested in-scope cell, 1
  built but nothing tested, 2 usage/IO/validation error.
- `tests/feature-flow-graph.test.js` (15 tests) +
  `tests/fixtures/feature-flow-graph-r353.json` (4 synthetic
  cases: mixed siblings across all six surfaces, uniform
  siblings, unknown-scope + untested, uniform guard-absent/raw).

## Sibling differences are hypotheses, never findings

The matrix diffs every sibling pair stage by stage. A `guard`
difference is a `guard-difference` hypothesis, a `stateScope`
difference a `state-difference`, a `reflection` difference a
`render-difference`, any other signature difference a
`flow-difference`; a guard absent (or reflection raw) on *every*
mapped sibling is a `uniform-guard-absent` /
`uniform-reflection-raw` hypothesis about intent. Every
hypothesis carries `status: 'hypothesis'`, `finding: false`,
`severity: null`, a triage `priority` (explicitly not a severity:
guard absent-vs-present and reflection raw-vs-encoded sort
first), the sibling statuses it rests on, any
`needsSiblingTested` surfaces, and the `nextCheck` that would
settle it — because a guard missing on api may be enforced
upstream, a raw reflection on mobile may render inert in the
native view, and a shared state scope may be keyed per owner
downstream. `findings` in the output is always empty:
confirmation belongs to the pre-draft gate (r237) after a
hypothesis is actually checked, not to the map. An `unknown`
attribute diff settles nothing and generates no hypothesis.

## Denominator and fail-closed rules

- Honest denominator = in-scope sibling cells + unknown-scope
  cells + the always-unreachable `private-duplicates` group
  (same honesty rule as r351/r352). Only a `tested` in-scope cell
  counts as reached; `observed` is mapped-not-tested, and an
  `untested`/`unreachable` sibling counts unreachable however
  complete its declared signatures are — a diff against it is a
  hypothesis that still needs that sibling tested.
- Unknown-scope feature: context-only, cells counted
  unreachable, no hypotheses generated. Out-of-scope feature:
  context-only, excluded from the denominator, no hypotheses —
  diffing either would launder scope.
- Undeclared sibling surfaces and single-sibling features are
  gaps/warnings, not silently assumed absent.
- A `tested`/`observed` sibling must map all six stages — a
  partial map claimed as coverage is how a missing authorization
  stage hides. `untested`/`unreachable` siblings may declare
  partial signatures from docs.
- Invalid input throws: unknown field anywhere (including a
  caller-supplied `finding`/`severity`/`touchAllowed` — nobody
  self-promotes a hypothesis), duplicate feature id or sibling
  surface, unknown surface/stage/enum, guard/stateScope/
  reflection on the wrong stage, non-token signature, empty
  feature/sibling lists.

## Fixture results

Mixed siblings (display-name update on all six surfaces +
vault-withdraw on web/api/contract): 9 in-scope cells, 5 tested /
2 observed / 2 untested, honest denominator 10, 25 hypotheses
(6 guard, 4 render, 4 state, 11 flow; 6 high priority), 0
findings. Uniform siblings: 3 tested, denominator 4, 0
hypotheses. Unknown-scope + untested: 0 tested, denominator 5,
0 hypotheses, CLI exit 1. Uniform risk shape: 2 tested,
denominator 3, 2 uniform hypotheses.

Recall 44/44, FP 12 unchanged (no detector touched). Suite and
crossref measured at commit time; see CHANGELOG r353.
