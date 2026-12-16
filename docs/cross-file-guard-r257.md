# Cross-file guard model (Round 257)

Fourth round of the user-authorised r254–r260 sequence
(16 Dec 2026 15:29 WIB). Local lab only: no live
target, email, submit, X post, or transaction. The
round generalises the round-202 cross-file proof
(unchecked-ERC20 revert proof over `record.files`) to
the parallel-array-length detector, whose one sweep
finding since round 242 is Aave
`FlashLoanLogic.executeFlashLoan`: `params.amounts` is
length-checked against `params.assets` only cross-file
in `ValidationLogic.validateFlashloan`, a shape the
single-file analysis could not model.

## What was built

`solidity-parallel-array-length` now consumes the
record's file bundle (`record.files`, else the
record's own content as a single-file index — the
round-190/202 pattern) and proves a length guard from
a qualified library validator call
`Lib.validate(a, b)`:

- The qualifier resolves through the importing file's
  own imports to exactly one library in the bundle
  (`resolveQualifiedCall`, now arity-aware: overloads
  ambiguous at the called arity resolve to null
  instead of the collapsed last definition; the index
  record keeps every function node).
- The validator must be `internal`/`private` — inlined
  code whose body the bundle proves. A
  `public`/`external` library function is a
  delegatecall to deployed code and proves nothing
  here; a contract qualifier is an external call.
- Its body must prove the relation on every path that
  returns to the caller: top-level `require` /
  if-revert facts, a nested check helper (bare
  same-library or qualified through the library's own
  imports), or a bool return consumed by
  `require`/`if`. A modifier on the validator (it may
  skip the body), assembly anywhere in it (it may
  rewrite a memory array's length word), a possible
  early return before the check, a discarded bool
  result, a check after the loop, a wrong pair, an
  empty body, a missing bundle file, an unresolved or
  ambiguous import, and a qualifier shadowed by a
  caller variable all stay flagged — pinned as
  dangerous twins in
  `tests/solidity-parallel-array-length.test.js`
  (2 new tests) and `tests/sol-file-index.test.js`
  (1 new test).
- Library-local paths never map into the caller
  namespace by name; only parameter paths map onto
  caller arguments. A validator covering only part of
  the group proves only that part.
- `scripts/measure-fp.cjs` adds the detector to the
  bundle-receiving set. The bundle definition is
  unchanged (round 201: swept set +
  `interfaces/*.sol` context, context not swept);
  bundling can only suppress findings, never add one.
  Cross-file loop helpers are not evaluated, a
  `using for` receiver call (`a.validate(b)`) is not
  modelled, and a same-length modifier still cannot
  exempt (invocation arguments are not in the AST).

## Measurement (round 257)

- FP **12 → 12** under the round-201 sweep definition
  (118 files, 62 detectors, 7,316 invocations, 3,068
  skipped), finding_ids identical, 0 added, 0 removed.
  Per site, unchanged except the Aave site's reason:
  - Merkl access-control ×3, tx-origin ×3 — unchanged.
  - Aave `FlashLoanLogic.sol:77` parallel-array —
    still flagged, honestly narrowed: uncovered
    `params.amounts, params.interestRateModes` before,
    `params.interestRateModes` only after.
    `ValidationLogic.validateFlashloan` (in the
    bundle) proves `assets.length == amounts.length`;
    `interestRateModes` is length-checked nowhere in
    the fetched tree (Pool.flashLoan passes it
    through unchecked), so exempting the site would
    be the blind exemption this round was told not to
    force. The capability is proven by the synthetic
    full-group validator test (0 findings); the sweep
    number does not move because the remaining array
    is genuinely unchecked — atomic panic on a shorter
    array, silent truncation on a longer one.
  - Ethena unchecked-ERC20 ×1, UsualM ×2, UsualMV2 ×2
    — unchanged (interface-typed receivers,
    implementations absent from the bundle, round
    202).
- One tightening was measured and deliberately
  scoped out: applying the cross-file all-paths rule
  (early return voids later facts) to the
  same-contract bool-helper model flags
  EthenaMinting `mint` via `verifyRoute` (FP 12 → 13).
  `verifyRoute` returns true early for REDEEM without
  the length check; the caller excludes that branch
  by an enum check (`order_type == MINT`) this
  detector does not model, so the site is safe in
  context and the round-242 same-contract semantics
  stand, with the early-return intersection recorded
  as a known limit to model together with
  caller-context facts. Modifier and assembly vetoes
  do apply to same-contract helpers (no sweep site
  moved).
- Recall **43/43** re-measured (50 labels, 7
  no-detector, 0 missed, 0 unknown), including
  `across-b-f4` still caught.
- Suite **3,586** (3,581 pass / 0 fail / 5 skipped,
  +3 new), crossref 8/8. Kill switch
  `active: false`. Nothing live, emailed, submitted,
  or posted.
