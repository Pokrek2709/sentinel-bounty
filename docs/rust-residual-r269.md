# Rust residual round 269 (2026-12-16)

Gap-closure sequence r266–r271, local lab only, no submit.

## Residual re-measured

Same sweep definition as r234/r237/r258 (76 files, exponent_core
tree): `rust-unwrap-expect` 62 findings before this round, exactly
the r258 residual (62 unwrap/expect + 3 unsafe = 65). Grouped
verdict from r258 stands for CPI expects, return-data unwraps,
conversion guards, lookup/deserialize, checked-arithmetic-after-CPI,
and the unsafe bump allocator: kept flagged, abort-safe is not
exempt.

## New rule: precise-number-widening

`PreciseNumber::new(ident)` / `new(ident.into())` where `ident` is
a parameter of the enclosing function typed `u128` or narrower.
spl-math scales the value by 1e12 into a U256; `u128::MAX * 1e12`
fits U256 with orders of magnitude to spare, so the `Option` is
always `Some` — unreachable None arm, the r258 bar. Fail-closed:
parameter must be found typed in the enclosing function scope, a
shadowing `let` of the same name before the unwrap (including
same-line) voids it, expression arguments and wider types
(`U256`) still fire. The `let num = PreciseNumber::new(num)` shape
keeps the exemption because the RHS reads the parameter.

Removed 4: `precise_number/src/lib.rs:25` (From<u64>), `:32`
(From<u128>), `:58-59` (from_ratio num/den).

## Measured

- Residual **65 → 61** (unwrap/expect 62 → 58, unsafe 3 → 3,
  0 added).
- Recall 43/43 re-measured (`scripts/measure-recall.cjs`).
- FP 12 unchanged (Solidity set; Rust rule does not touch it).
- Dangerous twins pinned in `tests/rust-context.test.js`:
  U256-typed parameter, shadowed let, expression argument,
  non-parameter identifier — all still fire.

Remaining 61 are the r258 limit groups: reachable-panic liveness
and type/range proofs a regex layer cannot see. Closing more
needs a parser/type layer, recorded as the honest limit.
