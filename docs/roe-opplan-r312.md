# RoE/OPPLAN + fresh context + budget/noise governor (round 312, 17 Dec 2026)

Round 5 of the r308–r313 ARTEX / Decepticon / ARTEX-Ultra
idea-adoption sequence approved by the user 17 Dec 2026
("Adopsi ke skill sentinel bounty"). Local lab only: this
module plans and governs, it sends nothing. No target
contacted, no login/submit/scanner/X, no transaction.

## What was adopted, what was rejected

Adopted as an idea only, reimplemented from scratch (no AGPL
code copied): a written rules-of-engagement (RoE) record and
an operations plan (OPPLAN) where every objective gets a
fresh context and a stated budget/noise ceiling enforced by a
governor. Rejected and NOT implemented: installing
ARTEX/Decepticon/ARTEX-Ultra/Phantom32; copying AGPL code;
offensive C2 / lateral-movement / privilege-escalation chains;
Kali scanners; MITM browser-session capture; wireless/hardware
attacks; paid LLM APIs.

## Why

r288 preflight decides go/no-go from written rules, but after
"go" nothing records the engagement rules as one object,
objectives inherit whatever context the previous objective
accumulated (author reasoning included — the contamination
r300 strips for falsification), and the rate budget is a
plan-time number nobody enforces action by action.

## The pieces

`src/analysis/roe-opplan.js` + CLI `scripts/roe-opplan.cjs`
(exit 0 valid plan, 1 invalid, 2 usage/IO).

- `validateRoe` — fail-closed record: program, authorization
  reference, non-empty scope assets, prohibited actions
  explicitly including dos / third-party-data /
  social-engineering / out-of-scope-assets /
  credential-stuffing, own-accounts-only true, an engagement
  window (now must be inside it when given), stop conditions,
  data handling.
- `buildOpplan` — objectives with goal, surface, budget
  (`maxRequests`, `maxMinutes`, noise low|medium — high-noise
  work is not plannable here) and a fresh context: unique
  `contextId` per objective, created inside the RoE window,
  no inherited-context keys anywhere in the context record
  (authorReasoning/notes/verdict/confidence/inheritedFindings
  and friends throw); legitimate inputs are named in
  `declaredInputs`.
- `createNoiseGovernor` — stateful per-objective enforcement:
  each `recordAction` is allowed or denied against request
  budget, noise ceiling (low = 1 unit/request, medium = 5),
  minute budget from the first action, and the RoE window.
  Denied actions consume nothing and are counted; unknown
  objectives and malformed actions are denied fail-closed.
- `validateOpplanWithPreflight` — composition with r288:
  hunting requires a valid plan AND a go preflight; neither
  overrides the other.

## Validation and limits

7 new tests: RoE completeness/window/own-accounts, plan
budgets and ceilings, reused/inherited/stale context refused,
high-noise unplannable, governor budget/noise/minutes/window/
unknown-objective enforcement, r288 composition both ways
(hookdeck-like go, maxy-api-like grey no-go, broken plan
no-go), CLI decisions. Limits: the governor governs recorded
actions — it cannot see requests the operator does not record,
so it is a discipline instrument, not a network control; the
existing request governor in the fetch path remains the
mechanical enforcement there. Noise units are stated rules,
not measured target impact. Lab/synthetic fixtures only; no
live hunting was run or authorized by this round.
