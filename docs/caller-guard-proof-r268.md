# Caller-guard proof (round 268, 2026-12-16)

Gap-closure sequence r266–r271, local lab only, no submit.

## Question

Can the Aave parallel-array FP (the one FP r257 narrowed to
`params.interestRateModes`) honestly drop? A public/external
library function is delegatecall code; its real entrypoints are its
callers. If every caller length-guarded every parallel array, the
library-entry finding would be a false positive. This round makes
that question mechanical instead of argued.

## What was built

`src/verification/caller-guard-proof.js` (offline): given the
parallel arrays and an enumeration of callers with pinned
length-equality guards, verdict `protected` only when at least one
caller is enumerated and every caller guards every array;
`not-protected` when any enumerated caller misses an array (named);
`unverified` when no callers are enumerated or pins are missing.
Subset guards protect only their subset.

## Measurement

Recorded Aave shape (Pool.flashLoan pin
`aave-v3.7.0-Pool.sol:376-389`, ValidationLogic guard pin
`:210-220`): **not-protected**, unguarded exactly
`params.interestRateModes`. A tree search of the fetched Aave copy
found no `interestRateModes.length` check anywhere. The array is
genuinely unchecked: a shorter modes array panics atomically
(revert rolls back the whole flash loan), a longer one silently
truncates — which is precisely the detector's finding class
(r242), so exempting it would be the blind exemption r257 refused.

**FP stays 12, honestly.** The synthetic guarded-caller twin proves
the helper discriminates (protected when the caller guards all
three arrays; one unguarded caller among guarded ones flips it
back). Recall 43/43 unchanged; detectors untouched this round.

## Limits

The helper judges an enumerated caller set; enumerating callers
across a bundle remains operator work (the r266 enumeration
pattern). Wiring caller-guard proof into the detector itself —
suppressing a library-entry finding when proof is `protected` —
is the natural next step and needs its own FP/recall measurement
before it can move the number.
