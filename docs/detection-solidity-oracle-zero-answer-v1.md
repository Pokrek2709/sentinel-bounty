# Detection: Solidity oracle-zero-answer v1 (Round 206)

Detector `solidity-oracle-zero-answer` — the fifty-sixth
real detector and the TWENTIETH Solidity detector. It
flags a Chainlink feed answer that reaches a divisor
(`x / answer`, `x % answer`, `Math.mulDiv(a, b,
answer)`) with no dominating check that excludes zero.
The confirmed instance is Chainlink VRF v2.5 F3
(round-192 audit, local Foundry PoC):
`VRFV2PlusWrapper._getFeedData` requires only
`weiPerUnitLink >= 0`, so a zero LINK/Native answer (or
a zero fallback accepted by `setConfig`) flows through
`calculateRequestPrice`, `estimateRequestPrice`, and
`onTokenTransfer` into `_calculateRequestPrice`, which
divides by `uint256(_weiPerUnitLink)` and panics with
division-by-zero (0x12) — every LINK-priced call reverts
until a nonzero round is published. The sibling
coordinator is the negative control in the same corpus:
`_calculatePaymentAmountLink` reverts on
`weiPerUnitLink <= 0` before dividing, and stays silent.
F4 (a future feed timestamp underflowing the staleness
subtraction in the coordinator's `_getFeedData`) is a
different class and is NOT claimed here; it stays
no-detector.

## CWE choice: CWE-369

The flaw is a divide-by-zero (CWE-369): the feed answer
is the divisor and nothing proves it nonzero. That is
the CWE the corpus label already carries. The detector
reports `cwe_id: CWE-369`, severity `medium` (the priced
path reverts while the feed reads zero — a liveness
failure with funds escrowed against pending requests —
but no funds move to an attacker and recovery is a fresh
nonzero round or a configuration change),
`vulnerability_type: oracle answer division by zero`.

Negative answers are deliberately out of scope: this is
the zero check. A `!= 0` guard suppresses even though a
negative int256 answer cast to uint256 is a separate
hazard; a `> 0` guard excludes both. The finding text
notes the negative case on the same unchecked value, but
no separate negative-answer rule is modeled.

## Why "answer used in arithmetic" alone is not the rule

`solidity-oracle-dependence` already flags a
single-source price used in arithmetic with no TWAP,
median, or staleness check — and it is silent on the
wrapper file, because the wrapper does check staleness.
The F3 flaw is narrower and orthogonal: whatever the
validation around it, the answer value itself can be
zero, and zero is fatal exactly at a divisor. An answer
used as a numerator, a multiplier, or a comparison
threshold does not panic on zero, so this detector
demands the value-flow proof into divisor position —
and the absence of a dominating zero-excluding check on
that path.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the other Solidity detectors (round
108): the JavaScript taint engine is JavaScript-specific,
so this detector is a separate analysis over the Solidity
subset AST (`src/detection/sol-parser.js`, see
`docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all
language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-oracle-zero-answer-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and
  `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized
  to `schemas/finding.schema.json` the same way.
- `renderExpression` and `callName` in `sol-guards.js` —
  the shared expression renderer and call-name helper.

Run it with:

```
sentinel detect --detector solidity-oracle-zero-answer --input <record.json>
```

The record's `content` is the Solidity source. A record
that fails to parse is counted in `skipped` with a
parse-error message — never scanned approximately.

## What counts as a missing zero check

A value-flow proof per contract, with interprocedural
summaries iterated to a fixpoint:

- **Sources.** Tuple element 1 of `latestRoundData()` /
  `getRoundData()` and the scalar `latestAnswer()`.
- **Propagation.** Assignments, tuple destructuring,
  casts (`uint256(answer)`), multiplication, unknown-call
  arguments (the `SafeCast.toUint256(answer)` shape),
  function returns (tracked per return position), and
  function parameters. A callee that divides by a
  parameter records that in its summary; a caller passing
  an unchecked feed answer into that parameter is the
  finding — one per division site, naming the
  feed-reading source function and every unchecked caller
  (F3's three callers produce one finding at the division
  in `_calculateRequestPrice`). Addition or subtraction
  of a nonzero literal downgrades the taint (a zero
  answer no longer makes the value zero); a division
  result carries only the numerator's taint.
- **Sinks.** The right operand of `/` and `%`, compound
  `/=` and `%=`, and the third argument of
  `mulDiv` / `mulDivDown` / `mulDivUp`.
- **Guards.** A dominating zero-excluding check
  sanitizes the value: `require(answer > 0)`,
  `require(answer != 0)`, `require(answer >= 1)`, the
  if-revert forms (`if (answer <= 0) revert ...`),
  division inside the `answer > 0` branch, a check inside
  the feed-reading helper before it returns, a check in
  the caller before the call, a check in the dividing
  callee on its parameter, an internal bool helper
  (`require(isValid(answer))` where the helper returns an
  `answer > 0`-shaped proof), or an internal revert
  helper called as a statement (`_check(answer);`).
  Branch environments merge may-style, so a check on one
  branch only, or a conditional fallback assignment
  (`if (stale) answer = fallback;`), keeps the unchecked
  taint on the other path. A check that does not exclude
  zero does not sanitize: `require(answer >= 0)` is
  exactly the F3 flaw and is still flagged.

## What is NOT a finding

- **A dominating zero-excluding check** — every form
  above, in the helper, the caller, or the dividing
  callee. Pinned by tests.
- **The coordinator file itself**
  (`VRFCoordinatorV2_5.sol`) — the caller reverts on
  `weiPerUnitLink <= 0` before both divisions; the F4
  staleness underflow in its `_getFeedData` is not this
  class and is not claimed. Pinned by tests.
- **An answer used only as numerator or multiplier**
  (`answer * collateral / 1e18`), **compared only**
  (`answer >= minPrice`), or **divided by a constant**
  (`answer / 100`) — zero does not panic any of them.
  Pinned by tests.
- **A guarded `mulDiv` divisor** — the
  UsdyStableOracle shape (`if (stableUsdPrice <= 0)
  revert` before `Math.mulDiv(navPrice, scale,
  uint256(stableUsdPrice))`), which is also the shape
  present in the FP sweep. Pinned by tests.
- **An answer reassigned from a clean value** before the
  division. Pinned by tests.

## Deliberate exclusions, pinned by tests

- **A `>= 0` check does not suppress**, and neither does
  a check after the division or on one branch only —
  dominance and zero-exclusion are both tracked.
- **An answer stored in state** and read back in another
  transaction is not modeled; the proof is intra-file
  value flow through locals, returns, and parameters.
- **A check in a modifier body or a base
  contract/library** outside the file is not resolved;
  the finding text tells the reviewer to verify out of
  band.
- **The ternary fallback form** (`answer > 0 ? answer :
  fallback`) is not recognized as a guard.
- **Try/catch feed reads** are not modeled: the subset
  parser drops the `returns` bindings and catch clauses,
  so the answer variable is unknown there.
- **Cross-file helper summaries** and an **overloaded
  internal callee** that cannot be resolved by name and
  arity are not modeled.
- **Negative answers** are out of scope (see CWE choice
  above): a `!= 0` guard suppresses.

## Measured effect (round 206)

- Recall: 37/37 → 38/38 (100%) — the detector catches
  `chainlink-f3-zero-link-price` (one finding at the
  division in `_calculateRequestPrice`, naming
  `_getFeedData` as source and `calculateRequestPrice`,
  `estimateRequestPrice`, `onTokenTransfer` as unchecked
  callers); no-detector 8 → 7, unknown 0. F4 stays
  no-detector.
- FP sweep (118 files, round-201 bundle definition):
  11 findings before and after, identical finding_id
  set — zero new findings from this detector across
  6,726 invocations (57 detectors; the new detector ran
  single-file on all 118 swept files, 0 findings). The
  two swept feed readers are the guarded
  UsdyStableOracle `mulDiv` shape and the
  NAVProxyMPriceFeed numerator shape, both silent.

## Limits carried over from the parser

The Solidity subset parser (round 108) parses the
contracts this detector needs; anything outside the
subset fails the parse loudly and the record is skipped,
never scanned approximately. All three Chainlink corpus
files parse under the subset parser.
