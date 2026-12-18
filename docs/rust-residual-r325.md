# Rust residual round 325 (2026-12-18)

Gap-closure sequence r320–r326, local lab only, no live
hunting/submit/email/X/transaction. Same sweep definition as
r234/r237/r258/r269 (76 files, 12,966 lines, 5 Rust detectors,
380 invocations, 0 errors, exponent_core tree): residual
reproduced exactly at **61** before this round (58
unwrap/expect + 3 unsafe), then **61 → 59** (unwrap/expect
58 → 56, unsafe 3 → 3, 0 added).

## Classification of the 61, by cause

| Class | Before | After | Cause / verdict |
|---|---|---|---|
| `.expect()` on CPI/internal call in handler | 14 | 14 | Panic reachable if the CPI fails; abort-safe but liveness/trust manual (r237/r258 line). No parser closes this — it is not a false positive by construction. |
| `get_return_data().unwrap()` after CPI | 7 | 7 | Same class. Kept flagged. |
| Conversion overflow guards (`try_into` u64→i64/u128→u64, `f64_to_u64_checked`, `Number::to_f64`, `Decimal::from_f64`/`to_i64`/`to_u64`) | 17 | 17 | Value genuinely reachable (large amounts, NaN/inf, Decimal range exceeds i64/u64). Closing needs caller-side range proof, not a parser. Kept flagged. |
| Decimal/PreciseNumber constructor+math | 11 | 9 | 2 closed below; 9 remain (next section). |
| Lookup/index/deserialize (`.get(alt_index)`, `iter().min()`, `find_farm_emission_position`, lookup-table deserialize) | 6 | 6 | Data-dependent (account data, possibly-empty slice). Kept flagged. |
| Checked arithmetic withheld after CPI | 3 | 3 | Withheld by design r237 (panic after external call in a funds handler stays manual). Includes `(u64 as i64).checked_mul(-1)`, genuinely `None` at 2^63. |
| `unsafe` bump allocator | 3 | 3 | Manual; a GlobalAlloc exemption would hide allocator bugs. |
| Macro expansion / `cfg` / lifetime | 0 | 0 | No residual site is caused by macro expansion, cfg gating, or lifetimes; cfg/test spans were already exempt since r237. Recorded explicitly so the absence is measured, not assumed. |

## Closed this round (2), with the layer already in the repo

Only shapes whose None arm is provably unreachable become
rules — the r258 bar. Both use analysis the repo already has
(function spans, in-file text) plus a narrow type/const layer,
fail-closed on every unproven step:

- **decimal-loop-bound** (−1, `dec_num/src/lib.rs:44`):
  `Decimal::from_u128(ident)` where a preceding
  `while ident > CONST { ident /= <int ≥ 2> }` loop bounds
  `ident` by an in-file `const CONST: u128` proven ≤ 2^96−1
  (literal or `(1 << N) [− 1]` forms only). No `break`, no
  other write to `ident` in the loop, and no mention of
  `ident` between loop exit and the receiver except the
  statement's own `let ident =` binding. Loop exit then
  proves `ident ≤ 2^96−1`, inside rust_decimal's 96-bit
  mantissa, so the Option is always `Some`.
- **decimal-trunc-to-u128** (−1, `dec_num/src/lib.rs:66`):
  `ident.to_u128()` where `ident = root.trunc()`, `root` is
  Decimal-typed by in-file evidence (parameter, annotated
  let, `self.<field>` with a `field: Decimal` declaration,
  or a `Decimal::` constructor assignment), and
  `assert!(root.is_sign_positive())` (or
  `assert!(!root.is_sign_negative())`) precedes the trunc
  with no reassignment/shadowing/`&mut` borrow of root or
  ident. A non-negative Decimal is ≤ 7.9e28 < u128::MAX, so
  `to_u128()` is always `Some`.

Dangerous twins pinned in `tests/rust-context.test.js`
(+2 tests): loop `break`, reassignment after the loop,
division by 1, bound const `(1 << 100) − 1`, const not
defined in-file, f64 root, missing/wrong-direction sign
assert, reassigned trunc result, trunc of a product — all
still fire.

## Remaining 59 — what a fuller parser/type layer would and would not close

Constructor+math remainder is 9, split honestly:

- **2 need cross-file/range dataflow** the per-record
  detector cannot see: `dec_num:45`
  `Decimal::from_u128(den)` with `den = Number::DENOM /
  10^n` (DENOM is a cross-crate const; division only shrinks
  it, but its value is not in this file, so no in-file proof
  exists — the pinned twin above keeps it flagged), and
  `dec_num:68` `scaled_frac_part.to_u128()` where
  `scaled_frac_part = (frac_part * scale).trunc()` needs the
  range facts frac ∈ [0,1) and scale = 1e12 traced through
  two bindings. A cross-file const resolver plus range
  dataflow could close these two; nothing weaker can.
- **7 are value-dependent math** (`floor()`/`ceiling()`/
  `to_imprecise()` on a U256-backed PreciseNumber, incl. the
  `checked_mul` chain in `to_f64`): the types are known, the
  value range is not, and `None` is reachable near U256 max.
  A parser alone does not close these; only caller-side
  range proof would, per call site.

The other 50 (14 CPI expect + 7 return-data + 17 conversion
+ 6 lookup + 3 checked-after-CPI + 3 unsafe) are not
parser gaps at all: the panic is reachable or the site is
withheld/manual by design, and exempting them would hide
exactly the handler panics worth reviewing. They stay
flagged as the honest limit; no additional exemption is
claimed.

## Measured

- Residual **61 → 59** (unwrap/expect 58 → 56, unsafe 3 → 3,
  0 added; removed sites exactly `dec_num/src/lib.rs:44`
  and `:66`).
- Recall **44/44** re-measured (51 labels, 7 no-detector,
  missed 0, unknown 0).
- FP **12** re-measured (118 files, 63 detectors, 7,434
  invocations; Solidity set, Rust rules do not touch it).
- Crossref 8/8; suite green (see CHANGELOG r325 entry).
