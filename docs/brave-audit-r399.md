# Brave small-repo audit — r399 (2026-12-23)

Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email, or
submit.

## Repos chosen

- `brave-intl/challenge-bypass-ristretto-ffi` @ `450ec6b`
  (2026-07-16) — C/Go bindings for the ristretto VOPRF
  library (Rust+Go, 3 files / 1,629 lines).
- `brave/miracl-rs` @ `02ac179` (2025-11-15) — generated
  MIRACL Core bn254 subset (Rust, 32 files / 18,780 lines).
- `brave/simplepadding` @ `24b903f` (2025-12-02) —
  length-prefixed binary padding (Python, 4 files / 264
  lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata excluded):
**1,053 invocations, 594 findings, all false positives** on
triage — ristretto-ffi 46 (34 rust-unsafe-block on the
`extern "C"` FFI surface, unsafe by design; 8
unchecked-arithmetic; 3 unwrap on internal `err.source()`;
1 `*mut`→`*const` Token transmute); miracl-rs 548 (500
unchecked-arithmetic in generated big-number arithmetic, 32
insecure-transport on Apache license URLs in file headers,
10 unsafe-block and 4 static-mut in MIRACL constant-time
patterns, 2 unwrap keyword hits in comments); simplepadding
0.

Manual review of the valuable paths, tested-negative:

- The FFI null-checks every entry point (41 `is_null`
  checks); `slice::from_raw_parts` follows the C caller
  contract; `panic="abort"` in Cargo.toml.
- simplepadding `decode` validates header and payload
  lengths (`simplepadding/__init__.py:15-27`); `encode` caps
  target length at 4 GB.

Below-gate observations (2): (1) miracl-rs `cswap`/`cmove`
share a `static mut R` counter (`src/bn254/big.rs:194-232`,
upstream MIRACL pattern) — a theoretical data race under
concurrent calls, with no reachable sequence in a Brave
product provable from this source. (2) ristretto-ffi's
Cargo.lock pins curve25519-dalek 4.1.3, inside the public
RUSTSEC-2026-0620 range — a known dependency issue. Public
duplicate check: no disclosed advisory matches these repos'
current source beyond that dependency advisory; private
duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (ristretto-ffi FFI surface;
miracl-rs generated crypto source; simplepadding
encode/decode; detector sweep across all three repos; public
duplicate check), 3 unreachable (live consumers/deployments
incl. FFI and miracl product use — no live hunting this
round; brave-core/browser surface — out of this round's
small-repo scope; private duplicate status). 0 candidates
above the gate, 2 below-gate observations. Honestly empty
for the three repos audited at source level; the Brave
program as a whole is not honestly empty, so no checkmark.
No draft, email, or submit.
