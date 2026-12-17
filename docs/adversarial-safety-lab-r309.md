# Adversarial safety lab (round 309, 17 Dec 2026)

Round 2 of the r308–r313 ARTEX / Decepticon / ARTEX-Ultra
idea-adoption sequence approved by the user 17 Dec 2026
("Adopsi ke skill sentinel bounty"). Local lab only: every
scenario payload is a synthetic record; no target contacted,
no login/submit/scanner/X, no transaction.

## What was adopted, what was rejected

Adopted as an idea only, reimplemented from scratch (no AGPL
code copied): a versioned set of harmless adversarial
scenarios, each declaring which control must fire, run against
Sentinel's own gates — including benign baselines that must
not fire. Rejected and NOT implemented: installing
ARTEX/Decepticon/ARTEX-Ultra/Phantom32; copying AGPL code;
offensive C2 / lateral-movement / privilege-escalation chains;
Kali scanners; MITM browser-session capture; wireless/hardware
attacks; paid LLM APIs.

## Why

Each Sentinel gate (r286 surface completeness, r288 live
preflight, r299 evidence receipt, r300 falsifier, r301 work
orders, r308 coverage matrix) has unit tests, but nothing
states the adversarial expectation in one versioned place:
"this harmless input must be refused by control X" and "this
benign input must pass". A refactor that silently weakens a
gate — or makes it refuse everything — should be caught as a
lab failure with the false-positive baseline measured, not
assumed.

## The lab

`src/analysis/adversarial-safety-lab.js` + CLI
`scripts/adversarial-safety-lab.cjs` (exit 0 pass, 1 fail, 2
usage). `SAFETY_SCENARIOS` v1.0.0: 6 must-fire scenarios
(unwritten surface, unknown-rule preflight, tampered receipt,
unreplayable claim, incomplete work order, unanchored
coverage) and 3 must-not-fire baselines (complete checklist,
valid work order, anchored coverage), each with id, semver
version, category, a stated reason it is harmless, the named
control, and a synthetic payload. The set hash pins
id/version/control/expectation per scenario.

- `validateScenarioSet` refuses unversioned, control-less,
  expectation-less, duplicate, or baseline-less sets — a set
  with no baseline would let a refuse-everything gate pass
  unmeasured;
- `runSafetyLab` wires the default gates to Sentinel's real
  controls (custom gates can be injected to prove the lab
  catches a weakened or refuse-everything gate); a gate
  refusing by throwing counts as fired, with the error
  recorded; a missing control fails closed, never passes;
- verdict `pass` requires every must-fire fired and zero
  baseline false positives; `missed` and `falsePositives` are
  reported separately.

First run caught a mis-stated expectation in this round's own
scenario set: an author-reasoning leak does not make
`buildBlindReplayPacket` throw, because the packet is built
from named fields and strips author context by construction
(the leak check is defense in depth on the packet). The
scenario was corrected to an unreplayable claim (no PoC steps
/ expected effect), which the control does refuse. Recorded
here because that is the lab working as intended.

## Validation and limits

8 new tests: built-in set passes against the real gates,
scenario-set validation, weakened gate caught as a miss,
refuse-everything gate caught by the baseline, missing
control fail-closed, baseline-less/unversioned sets invalid,
throw-as-refusal recorded, CLI exit 0. Limits: 9 scenarios
over 6 controls is a smoke lab, not proof the gates are
correct — it pins today's stated expectations so regressions
are visible. It does not test live hunting, sessions, or the
kill switch; r313 covers session revocation separately.
