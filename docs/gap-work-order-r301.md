# Gap-driven work order + trace terstruktur (round 301, 17 Dec 2026)

Round 4 and last of the r298–r301 Plumb-idea adoption sequence
approved by the user 17 Dec 2026 ("Adopsi sekarang"). Local lab
only: no target contacted, no login/submit/scanner/X.

## What was adopted, what was rejected

Adopted as an idea only, reimplemented from scratch: coverage
gaps become structured work orders instead of prose remainders,
and each round leaves a structured trace the next calibration
can consume. Rejected and NOT implemented: installing/running
Plumb, its 51 autonomous agents, probing or exploit chaining
against public/live targets, SSH lab access, the closed-source
RCE focus, and closed-source target acquisition.

## Work orders from coverage gaps

`src/analysis/gap-work-order.js` + CLI
`scripts/gap-work-order.cjs` (exit 0 valid, 1 invalid, 2
usage/IO). `deriveWorkOrders` takes an r286 surface-checklist
input (evaluated here) or an `evaluateSurfaceCompleteness`
result and emits one work order per gap:
`{id: WO-<target>-<surface>, target, surface, gap, reason,
priority, status, source, phase}`.

- pending surface → open order with its stated reason;
- missing (unenumerated) mandatory surface → open, always high
  priority, reason stated as not enumerated;
- assessed-without-evidence / unreachable-without-reason (r286
  errors) → open orders naming the missing proof;
- unreachable-with-reason — the honestly-empty remainder →
  parked, low priority: visible, revisit-able if scope
  changes, never silently dropped;
- assessed with evidence → no order.

Stated priority rules (not learned): contracts/api/sdk high
(the surfaces findings actually came from — Maxy SDK was 5 of
12 reports), frontend/relayer/keeper and discovered extras
medium, deploy-scripts/docs low, missing always high. Orders
sort high→low, then surface name.

`validateWorkOrders` fails closed on any incomplete order:
id (unique), target, surface, reason, priority
(high/medium/low) and status
(open/in-progress/done/parked/blocked) all required; `done`
additionally requires an evidence pin — closing a gap needs
the same proof as assessing a surface.

## Structured round trace

`buildRoundTrace({round, target, outcome, gates, workOrders,
metrics})` validates and normalises the per-round record:
round must look like `rNNN`, outcome one of
confirmed/honestly-empty/not-a-finding/parked/incomplete, each
gate one of the known gates (deployment-first,
surface-completeness, pre-draft, evidence-receipt, falsifier,
live-preflight) with a stated verdict and error count, work
orders validated and counted by status/priority with open IDs
carried forward, metrics kept as recorded. Malformed records
throw. `renderRoundTraceMarkdown` renders the trace for the
capability report; `summarizeTraces` aggregates traces for
calibration — outcome counts, per-gate verdict counts, open
work orders carried — and refuses to aggregate a malformed
trace silently.

## Integration

The r286 gate already named every gap; this round makes the
gap list actionable and durable instead of a paragraph the next
round re-derives. The trace's gate list is exactly the
r298–r300 chain plus r286/r237/r288, so a round that ran the
full pipeline leaves one record showing where it stopped and
what remains open — the input the next round's target choice
and gate calibration should read first.

## Validation

7 new tests: Maxy-shaped pending-api + five missing surfaces
become prioritised open orders; Rysk-shaped honestly-empty
remainder parks five low-priority orders; incomplete orders
fail field by field (target/surface/reason/priority/status/
done-without-evidence/id, duplicates); trace record shape +
markdown; malformed trace records throw; summarizeTraces
aggregate over three rounds; CLI derive+trace, invalid input,
usage exit codes.

## Honest limits

Lab/synthetic validation only, no field data. Priorities are
stated rules from one team's history, not measured weights.
The trace records what the operator says the gates returned —
it is calibration input, not proof the gates ran; wiring trace
emission into every round's tooling is future work, and until
then traces exist only where a round builds one.
