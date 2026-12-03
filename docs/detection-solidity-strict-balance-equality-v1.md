# Detection: Solidity Strict Balance Equality v1 (Round 182)

Detector `solidity-strict-balance-equality` — the
fifty-second real detector and the SIXTEENTH Solidity
detector. It flags a revert guard that demands strict
equality between the share supply and the contract's
token balance — `convertToShares(totalSupply) !=
totalAssets()`, or `totalSupply() !=
token.balanceOf(address(this))`. One finding per
strict-balance-equality guard.

## CWE choice: CWE-754, not CWE-400

A guard that treats a donation-moved balance as fatal
maps to **CWE-754 (Improper Check for Unusual or
Exceptional Conditions)**: the guard checks the normal
condition (balance equals supply) and treats the
exceptional one (a donation moved the balance) as
fatal, with no path that tolerates it. CWE-400
(Uncontrolled Resource Consumption) names the denial
of service that follows — the bricked feature — not
the checked condition the detector reports. This
detector reports `cwe_id: CWE-754`, severity `medium`,
`vulnerability_type: strict balance equality guard`.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the oracle-dependence detector (round
111): the JavaScript taint engine is JavaScript-specific,
so this detector is a separate analysis over the Solidity
subset AST (`src/detection/sol-parser.js`, see
`docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-strict-balance-equality-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `walkExpression`, `renderExpression`, `callName` —
  the expression walker, renderer, and callee-name
  helper from `sol-guards.js`.

## What counts as the supply side

A subtree that mentions the share supply: an
identifier or call named `totalSupply`, or a
`convertToShares` / `convertToAssets` call. A local
assigned from a supply-mentioning expression is
supply-side too. Both declaration shapes
(statement-level and per-declarator initial values)
and plain assignments bind, the same shapes as the
oracle-dependence detector.

## What counts as the balance side

A subtree that reads the contract's own holdings: a
`totalAssets()` call, or a `balanceOf(address(this))`
call. A local assigned from a holdings-reading
expression is balance-side too — `balanceBefore =
totalAssets()` makes `balanceBefore` a stand-in for
the holdings. A `balanceOf` of any address other
than `this` is not the vault's holdings.

## What counts as a strict equality

A `==` or `!=` comparison with one side supply-side
and the other balance-side. A comparison between two
supply-side values, or two balance-side values, is
not the shape — `totalAssets() !=
balanceOf(address(this))` compares two views of the
same holdings, not supply against holdings. A
non-strict comparison (`>=`, `<=`, `<`, `>`) is not
the shape either: a tolerance band is the fix, and
the detector does not judge whether the band is wide
enough.

## What counts as a revert guard

The comparison sits in the test of an `if` whose
consequent reverts (a `RevertStatement`, or a call
named `revert`), or inside a `require(...)` argument.
A strict equality used in arithmetic, returned, or
emitted is not a guard — the detector cannot say it
bricks anything.

## What is NOT a finding

- A non-strict comparison (`>=`, `<=`, `<`, `>`).
- A comparison against `balanceOf` of an address
  other than `this`.
- A strict equality that is not a revert guard.
- A guard whose balance side is a `totalAssets()`
  from a DIFFERENT contract's view (name-based —
  the detector cannot resolve which contract's
  holdings a bare `totalAssets()` names).

## False-positive profile

Measured round 182: 0 findings on the 118-file FP
set (118 invocations, 0 skipped), and 0 findings on
the 28-file r177–r180 audit sweep (112 invocations, 0
skipped). The guard requirement is what keeps it
silent there: the FP set holds ERC4626 vaults whose
share math compares with tolerance or not at all, and
no revert guard demands strict supply/balance
equality.

## Limits carried over from the parser

- A file the subset parser cannot parse is skipped,
  never regex-scanned.
- A guard split across functions (one function
  computes the comparison, another reverts on it)
  is not seen: the comparison and the revert must be
  in the same function.
