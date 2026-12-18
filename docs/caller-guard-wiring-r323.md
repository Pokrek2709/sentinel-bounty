# Caller-guard wiring into the detector (round 323, 2026-12-18)

Gap-closure sequence r320–r326, local lab only, no
hunting live/submit/email/X/transaction. This round
closes the limit r268 named: "Wiring caller-guard proof
into the detector itself — suppressing a library-entry
finding when proof is `protected` — is the natural next
step and needs its own FP/recall measurement before it
can move the number."

## What was wired

`solidity-parallel-array-length` now consumes an
optional record field `caller_guard_proof` (one proof
object or an array of them, the
`evaluateCallerGuardProof` input shape from
`src/verification/caller-guard-proof.js`, r268):
enumerated callers of a public/external library
entrypoint, each with pinned length-equality guards.

A finding is suppressed only when **all** of these
hold (exact match, fail-closed):

- proof `library` == finding contract and proof
  `function` == finding entry function;
- proof `arrays` cover the whole parallel group **and**
  the loop-bound array (guarding the group but not the
  bound array proves nothing about the bound);
- the loop bound is an array length (`<path>.length`)
  — a count/min bound is not proven by caller
  length-equality and never suppresses;
- verdict is `protected`: at least one caller
  enumerated and every caller guards every array with
  pinned length-equality guards.

Suppression is never silent: the detector result gains
a `suppressed` list recording finding id, contract,
function, group, bound, verdict, reason, and every
caller/guard pin.

Everything else keeps the finding, annotated with a
`caller-guard-proof` evidence entry: `not-protected`
(the Aave r268 shape — `interestRateModes` guarded
nowhere — stands, unguarded arrays named),
`unknown` for unverified (no callers enumerated,
unpinned caller/guard), mismatched library/function,
incomplete proof arrays, malformed proof, and
non-array bounds. Absence of proof suppresses nothing;
with no `caller_guard_proof` on the record the detector
behaves exactly as before (no annotation, empty
`suppressed`).

## Measurement (honest)

- 10 new tests green: protected suppresses with reason
  + pins recorded; Aave not-protected stands annotated;
  unknown/unpinned/mismatched/incomplete/malformed
  stand; one unguarded caller among guarded stands;
  count bound stands despite a protected proof; array
  of proofs, later protected match suppresses; no
  proof = unchanged behaviour.
- Recall 44/44 re-measured (51 labels, 7 no-detector,
  unknown 0) — unchanged.
- FP 12 re-measured, identical totals (118 files, 63
  detectors, 7,434 invocations) — unchanged, honestly:
  the FP harness supplies no `caller_guard_proof`, and
  the one recorded real case (Aave) is `not-protected`,
  so wiring alone moves no number. The number can only
  drop when an operator enumerates callers for a real
  library-entry FP and the proof comes back protected.
- Crossref 8/8 (this doc indexed in docs/README +
  anchor in both SKILL.md copies).

## Limits

Enumerating callers across a bundle remains operator
work (the r266 enumeration pattern); the detector does
not discover callers itself, and a proof is only as
complete as its enumeration — an unenumerated caller
is invisible to it, which is why pins are required and
the suppression record keeps them auditable. Wiring
covers only `solidity-parallel-array-length`, the
detector the r268 proof was built for; other detectors
with library-entry shapes would need their own
matching rules and measurement.
