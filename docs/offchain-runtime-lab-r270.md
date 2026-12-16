# Off-chain runtime lab (round 270, 2026-12-16)

Gap-closure sequence r266–r271, local lab only, no submit, no live
target.

## Gap

r265 reviewed NTT CLI/SDK source: shell interpolation of operator
input only, official install.sh update path, key printing as its
explicit purpose. That was a source verdict; runtime behaviour of
relayer/CLI shapes was untested, and the operator-vs-attacker
input distinction had no executable form.

## What was built

`lab/offchain-runtime-lab.js`: five vulnerable/safe twin scenarios
executed in-process with a stub exec (no real shell, network, or
filesystem):

- shell-interpolation-attacker: `; curl … | sh` in an RPC value
  runs a second command through string interpolation; argv form
  keeps it one argument. Verdict exploitable.
- shell-interpolation-operator: identical code and input, origin
  operator — verdict `operator-input`, the r265 shape, neither
  upgraded to safe nor downgraded to exploitable.
- update-integrity: tampered install script executes unchecked;
  pinned-sha256 twin refuses.
- key-disclosure: secret printed vs fingerprint-only output.
- relayer-replay: duplicate delivery processed twice vs nonce
  dedupe (3 vs 2 processed).

Measured 5/5 discriminating, deterministic.

## Limits

Stub semantics model shell splitting and hash comparison, not a
real shell, TLS, or process execution. The lab classifies shapes
and input origin; a real round still pins where each interpolated
value originates in target source. Recall 43/43, FP 12 unchanged.
