# Rust residual verdict (round 258, 2026-12-16)

Fifth round of the user-authorised r254–r260 sequence
(16 Dec 2026 15:29 WIB). Local lab only: no live target, email,
submit, X post, or transaction. Kill switch `active: false`.

## Task

Round 237 cut the `exponent_core` sweep (76 files, 12,966 lines,
5 Rust detectors, 380 invocations, same definition as r234)
from 142 findings to a 74-finding residual and left the residual
as manual-verdict leads. This round gives every residual finding
a grouped verdict by pattern/detector, turns only the repeating
patterns whose Err/None arm is provably unreachable or
input-independent into fail-closed detector rules, and records
the rest as limits. Merely abort-safe shapes (a panic that rolls
back the caller's Solana transaction) are NOT exempted: that was
the r237 line, and it stands.

## Residual verdict (74, re-measured before any change)

Reproduced exactly on the r234 sweep definition against the
local `exponent-core` tree: 74 findings (71 `rust-unwrap-expect`,
3 `rust-unsafe-block`, 0 errors, 0 added vs r237).

| Group | Count | Verdict |
|---|---|---|
| CPI / internal-call `.expect()` in handlers | 14 | Panic aborts the whole transaction (atomic, no partial state), but reachable-panic liveness and SY-program trust are manual verdicts. Kept flagged — no blanket Anchor exemption (r237). |
| `get_return_data().unwrap()` after CPI | 7 | Same class: the external program may not set return data. Kept flagged. |
| Conversion overflow guards (`try_into`, `to_u64`/`to_i64`/`to_u128`/`to_f64`, `f64_to_u64_checked`) | 18 | Fail-closed vs truncation, but reachable with large amounts; panic liveness is manual. Kept flagged (r237 decision stands). |
| `Decimal`/`PreciseNumber` constructor + math unwraps (`from_u128(var)`, `from_f64`, `PreciseNumber::new`, `floor`/`ceiling`/`to_imprecise`) | 14 | Several are false positives by a type-width/range proof the regex cannot see (`PreciseNumber::new(u128)` always fits the U256 scaling; `from_u128` after the ≤2^96 scaling loop; spl-math `floor`/`ceiling`); `from_f64` genuinely can be None (NaN/inf). Not regex-provable → limit, needs a parser/type layer. |
| Lookup / index / deserialize (`get(idx)`, `iter().min()`, `find_farm…`, lookup-table deserialize) | 6 | Data-dependent (empty slice, out-of-range index, malformed account). Genuinely manual. Kept flagged. |
| Checked arithmetic withheld after CPI | 3 | Fail-closed overflow guard, withheld by design in r237 (panic after external calls stays a finding). Kept flagged. |
| `unsafe` bump allocator (`GlobalAlloc` impl + `alloc`/`dealloc`) | 3 | Standard Solana pattern, manual verdict; exempting `GlobalAlloc` would hide real allocator bugs. Kept flagged. |
| Unreachable / input-independent shapes (below) | 9 | New fail-closed rules. |

## New rules (`rust-unwrap-expect`, round 258)

Only shapes whose Err/None arm cannot be reached from input:

- **early-return-guard** (1 removed): `if x.is_none() { return
  …; }` (or `is_err`) before the unwrap, same receiver
  (optionally via `.as_ref()`/`.as_mut()`), guard brace depth no
  deeper than the unwrap's, and no reassignment / `take()` /
  `replace()` / shadowing of the receiver between guard and
  unwrap. A guard nested inside a conditional or loop that the
  unwrap sits outside of does not exempt.
- **decimal-widening** (4 removed): `Decimal::from_i64/u64/i32/
  u32/i16/u16/i8/u8(…)` — every such value fits rust_decimal's
  96-bit mantissa, so the `Option` is always `Some`.
  `from_u128`/`from_i128`/`from_f64`/`from_f32` still fire.
- **const-constructor** (1 removed): `Type::from_<int>(CONST_PATH)`
  — a compile-time constant argument cannot depend on input.
  Variables, calls, expressions, and float constructors still
  fire.
- **size-of-try-to-vec** (3 removed): `x.try_to_vec().unwrap()
  .len()` (or `.expect(…)`), the Anchor/borsh size idiom —
  serializing an in-memory struct into a `Vec` cannot fail on
  input. `try_to_vec()` unwraps used as data still fire.

Dangerous twins pinned in `tests/rust-context.test.js` (+2
tests): guard on a different receiver, guard without `return`,
inverted `is_some` early-return, receiver reset/`take()` between
guard and unwrap, guard nested in a conditional, call-chain
receiver tail, `from_u128(var)`, `from_f64(var)` and
`from_f64(CONST)`, `from_u128(compute())`, `from_u128(DENOM + 1)`,
`try_to_vec().unwrap()` without `.len()`, `.clone()` instead of
`.len()`, `try_from_slice().unwrap().len()` — all still fire.

## Measured (before → after, same definitions)

- `exponent_core` residual: **74 → 65** (unwrap/expect 71 → 62,
  unsafe 3 → 3; 9 removed, 0 added). The 65 remaining are the
  limit groups above — reported as manual-verdict leads, not
  claimed false positives and not exempted blindly.
- Recall (`scripts/measure-recall.cjs`): **43/43** before and
  after; Rust family 6/6, `rust-unwrap-expect` 2/2.
- FP harness (`scripts/measure-fp.cjs`, 118 files, 62 detectors,
  7,316 invocations): **12 → 12**, finding_ids identical (the set
  is Solidity; the Rust rules do not touch it, measured anyway).
- Suite numbers are in the round capability report.

## Not checked / remaining

The 65-finding residual cannot be closed safely at the regex
layer: 21 CPI/return-data panics and 18 conversion guards are
abort-safe but liveness-manual, 14 constructor/math unwraps need
type/range proof, 6 lookups are data-dependent, 3 checked-
arithmetic sites are withheld after CPI by design, and the 3
`unsafe` allocator sites need a human verdict. A parser/type
layer is the honest next step for the constructor group; no
further exemption is claimed here.
