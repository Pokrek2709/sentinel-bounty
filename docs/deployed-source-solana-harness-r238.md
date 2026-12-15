# Deployed-vs-source helper + Solana logic harness (round 238, 2026-12-15)

Development round on the user authorization to close audit
shortfalls. Local only: no live target, no email, no X. Kill switch
`active: false`. Both tools generalise ad-hoc r235 work so the next
Solana/EVM audit starts from tested helpers, not one-off scripts.

## A. Deployed-vs-source verification (offline)

`src/verification/deployed-vs-source.js` + CLI
`scripts/deployed-vs-source.cjs`. No network, no subprocess, no fs
in the core: callers supply deployed bytes or hash, a claimed hash,
a saved verified-build registry response, and source paths.

- Hashing per chain: Solana sha256 of zero-trimmed programdata
  (registries key on the trimmed executable); EVM keccak-256
  (pure-JS implementation reused from `scripts/verify-bytecode.cjs`,
  round 146; Node SHA3-256 is not keccak).
- Registry parsing: Solana status shape (`is_verified`,
  `on_chain_hash`, `executable_hash`, `commit`), resolve shape
  (`builds[].matches_deployed`), and a generic shape.
- Strings subset: path-like strings (`programs/.../x.rs`, `.sol`,
  …) extracted from deployed bytecode must all exist in the claimed
  source tree; compiler/runtime strings are not evidence and are
  ignored.
- Structured verdict, fail-closed: `match` only with a verified
  registry/build tie to the deployed hash and no contradiction;
  `mismatch` on positive contrary evidence (different claimed or
  registry hash, claimed build `matches_deployed:false`, deployed
  paths the source cannot explain); otherwise `unverified`.
  Claimed-hash equality alone is a claim, not verification, and
  yields `unverified`. Every verdict carries an `evidence[]` list.
- Fixture: the r235 Exponent values (deployed
  `165608ddaf16…`, README `a76706a18379…`, registry
  `is_verified:false`, resolve build `f78b6818…`
  `matches_deployed:false`) yield `mismatch`, `verified:false` —
  in tests and via the CLI against the saved r235 registry JSON.
- Live mode is a documented plan only (`--live-plan <id>` prints
  the read-only RPC/registry reads and exits; nothing executes).
  A real round runs those reads outside the tool, approval-gated
  upstream, saves the responses as fixtures, and feeds them in
  offline. No transaction is ever part of the plan.

## B. Solana/Anchor PoC path: measured, then logic harness

Toolchain re-measured 15 Dec 2026: no `cargo`/`rustc`/`anchor`/
`solana`/`docker` on PATH; RAM 7.8 GiB total, ~1.5–2.0 GiB free,
~3.2–3.7 GiB available; disk 126 GiB free. Installing rustup +
Solana CLI + Anchor and compiling a program like exponent_core
(anchor 0.31.1, solana 4.0.0, 454 packages, fat LTO per r235) is a
multi-GB install whose build peak would contend with the ~3 GiB
available on a VM that already restarts under load — not attempted;
nothing large was installed. Revisit only with ≥8 GiB available
RAM or a prebuilt toolchain image, and a mock-SY harness budget
(external CPI has no local test double in that repo).

Instead, `src/analysis/solana-logic-harness.js`: a pinned
instruction-sequence state machine.

- `defineHarness`: every instruction requires a source pin
  (`file:line`), an optional guard returning `true` or the revert
  reason, and an `apply` transition; invariants are named checks.
  Unpinned instructions are refused.
- `runSequence`: executes a candidate sequence; a blocked guard
  stops it with verdict `not-reachable` at that step; an invariant
  failure stops with `invariant-violated`.
- `searchReachable`: BFS over candidate steps (state-deduped,
  bounded depth) for any invariant-violating state, returning the
  shortest witness. Counterfactual control is mandatory practice:
  rerun with the guard/assumption under test removed — if the
  search still finds nothing, the model is doing the work and the
  negative result is worthless.

Worked example `examples/solana-vault-emission-harness.cjs`
(r234/r235 vault emission): the draft sequence
(initialize → strip → add_emission@0.50 → raise@0.60 → stage) is
`not-reachable`, blocked at `add_emission`
(`state/vault.rs:423-430` panic after first strip); bounded search
(depth 7, 21 states) finds no over-credit in the real model, where
`yt_balance` grows only via `deposit_yt` earn-before-inc
(`deposit_yt.rs:188-194`); the counterfactual draft assumption
(strip funds the position directly, guard off) DOES find the
500,000 over-credit witness — the harness discriminates, and the
kill is the conjunction of the two pinned facts.

**Honest limit:** harness logic ≠ on-chain PoC. It proves
reachability/invariant claims about the model, whose guards must
be pinned to source by the author; it cannot prove account
validation, CPI behaviour, or signer checks. Use it to kill
unreachable scenarios and to decide whether a real Anchor PoC is
worth building; a submit that requires a PoC still needs one.

## Tests

21 new tests (`tests/deployed-vs-source.test.js` 14,
`tests/solana-logic-harness.test.js` 7), all passing offline.
Suite and recall/FP figures are in the capability report r238;
detectors untouched.
