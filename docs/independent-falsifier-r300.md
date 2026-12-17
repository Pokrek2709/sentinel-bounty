# Falsifier independen (round 300, 17 Dec 2026)

Round 3 of the r298–r301 Plumb-idea adoption sequence approved
by the user 17 Dec 2026 ("Adopsi sekarang"). Local lab only: no
target contacted, no login/submit/scanner/X.

## What was adopted, what was rejected

Adopted as an idea only, reimplemented from scratch: a claim is
not confirmed until it is replayed blind — claim + evidence
only, no author reasoning — by someone other than the author,
and a negative A/B control (same PoC under the control
condition) does not produce the effect. Rejected and NOT
implemented: installing/running Plumb, its 51 autonomous
agents, probing or exploit chaining against public/live
targets, SSH lab access, the closed-source RCE focus, and
closed-source target acquisition.

## Mechanics

`src/analysis/independent-falsifier.js` + CLI
`scripts/independent-falsifier.cjs` (exit 0 survived, 1
falsified/incomplete, 2 usage/IO).

- `buildBlindReplayPacket(claim)` strips the claim to
  `{claimId, statement, pocSteps, expectedEffect,
  observationIds}` plus a packet SHA-256. Author reasoning,
  notes, verdict and confidence are removed and the packet is
  deep-checked for leaked author-context keys — a leak throws.
  A claim without statement, PoC steps, or expected effect
  cannot be packeted: without an expected effect any outcome
  can be narrated as success.
- `runFalsifier({claim, treatment, control, controlCondition,
  replayedBy})` runs both runners with only the blind packet
  (control also gets its condition). A runner that throws or
  returns no boolean records `effectObserved: null` —
  fail-closed, never read as a clean control or a reproduced
  treatment.
- `evaluateFalsifier(record)` verdicts `survived` /
  `falsified` / `incomplete`, fail-closed on: missing record,
  replay not stated blind (`authorContextWithheld` not true),
  replayer unnamed or equal to the claim author, treatment
  effect not observed (falsified) or not matching the expected
  effect, missing negative control, control condition identical
  to treatment, control producing no verdict, and control
  POSITIVE (falsified — the effect happens anyway, so the PoC
  proves nothing about the flaw).

## Integration

`validateConfirmedClaim` composes the full chain: r237
pre-draft gate (reachable sequence + duplicate check + r256
ledger + verdict) AND r299 evidence receipt AND r300 falsifier,
with claimId agreement between receipt and falsifier record.
"Confirmed" requires all three. The A/B discipline is the one
the r225 lab already used for negative controls, promoted from
lab scoring to a gate on the word confirmed; the blind packet's
observationIds come from the r299 receipt, so the falsifier
replays against the same pinned evidence.

## Validation

8 new tests: packet stripping + leak check + incomplete-claim
throws; real lab A/B (authenticated A reads B's invoice, canary
observed; unauthenticated control, no canary — survived);
control positive falsified; treatment not reproducing blind
falsified; author replay / unblinded replay / missing control
fail; throwing runner fail-closed incomplete; confirmed-claim
composition (all three pass, absent falsifier and claimId
mismatch block); CLI exit codes.

## Honest limits

Lab/synthetic validation only, no field data. Blindness is
structural (packet contents + named replayer), not proof the
replayer truly lacked context outside the packet; independence
of a same-operator second pass is weaker than a second person.
Effect matching is textual containment, not semantic proof.
Surviving the falsifier means the claim reproduced blind with a
clean control in the lab — not that it holds on a real target.
