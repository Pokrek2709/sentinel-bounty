# Detection: Solidity Spot Price v1 (Round 182)

Detector `solidity-spot-price` — the fifty-first real
detector and the FIFTEENTH Solidity detector. It flags
a price computed as a ratio of the contract's OWN token
balances for DIFFERENT tokens — a division whose two
sides each draw on `balanceOf(address(this))` for a
different token. One finding per spot-price division.

## CWE choice: CWE-829, not CWE-20

A price taken from the contract's own balances maps to
**CWE-829 (Inclusion of Functionality from Untrusted
Control Sphere)**, the same CWE as the oracle-dependence
detector: the price is data from an untrusted control
sphere — the contract's own balances, which any trader
can move by swapping against the contract — included in
the contract's trusted computation (a swap amount, a
mint, a payout). The sibling detector covers pool
reserves (`getReserves`) and Chainlink feeds; this
detector covers the own-balance ratio shape that
detector does not name. CWE-20 (Improper Input
Validation) is the generic "the input was not checked"
bucket: it says nothing about trusting the source, and
the balances here are not "input" in the validation
sense. This detector reports `cwe_id: CWE-829`,
severity `high`, `vulnerability_type: spot price from
own token balances`.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the oracle-dependence detector (round
111): the JavaScript taint engine is JavaScript-specific,
so this detector is a separate analysis over the Solidity
subset AST (`src/detection/sol-parser.js`, see
`docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-spot-price-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `walkExpression`, `renderExpression`, `callName` —
  the expression walker, renderer, and callee-name
  helper from `sol-guards.js`.

## What counts as an own-balance read

A `balanceOf` call whose argument is `address(this)`.
Each read is keyed by its receiver — the receiver
expression rendered WITH its arguments (`IERC20(to)`,
`token`, `tokens[0]`), so two reads of the same token
share a key and two reads of different tokens do not.
The receiver key needs its own renderer
(`renderFull`, local to this detector):
`renderExpression` elides call arguments
(`IERC20(...)`) and indexes (`[...]`), which would
collapse every token into one key — the first
implementation used it and the Dex file stayed silent
(see "Measurement corrections" below).

## What counts as a bound local

A local assigned from an own-balance read — plain
declaration, tuple slot, or plain assignment — inherits
that read's receiver key. Both declaration shapes
(statement-level and per-declarator initial values)
bind, the same shapes as the oracle-dependence
detector. `reserveA =
tokenA.balanceOf(address(this))` makes `reserveA` a
stand-in for the `tokenA` balance.

## What counts as a spot price

A division (`/`) whose left subtree draws on one
receiver key and whose right subtree draws on a
DIFFERENT key — directly, or through a bound local.
The keys must differ: a ratio of one token's balance
to itself is not a two-token price, and a single
own-balance read used as a denominator is the ERC4626
share-price shape (`amount * totalSupply /
totalAssets()`), not a spot price — both stay silent
by construction. A division whose sides draw on
several keys flags when ANY left key differs from ANY
right key.

## What counts as check-or-display only

A division inside a `require` argument, an if / while
/ do-while test, or an `emit` argument is a threshold
gate or a display, not a valuation — the same
comparison-only and display-only posture as the
oracle-dependence detector. The exclusion is by
subtree identity: the division node itself must sit
inside one of those subtrees.

## What is NOT a finding

- A ratio of the SAME token's balance on both sides.
- A single own-balance read (share-price math).
- A ratio used only in a comparison or an emit.
- A price read through a helper in another function
  (cross-function price sourcing — the division must
  see both reads, directly or through locals, in the
  same function).
- A price from pool reserves (`getReserves`) or a
  Chainlink feed (the oracle-dependence detector's
  shape, not this one).

## False-positive profile

Measured round 182: 0 findings on the 118-file FP
set (118 invocations, 0 skipped), and 0 findings on
the 28-file r177–r180 audit sweep (112 invocations, 0
skipped). The two-key rule is what keeps it silent
there: the FP set holds ERC4626 share-price math
(LidoLendERC4626 and friends), which uses a single
own-balance read as a denominator, never a ratio of
two different tokens' balances.

## Measurement corrections (found by measuring, not by design)

1. The first implementation keyed receivers with
   `renderExpression`, which renders `IERC20(to)` as
   `IERC20(...)` — both Dex reads collapsed to one
   key, the keys never differed, and the real Dex file
   stayed silent. The detector now renders receivers
   with a local full renderer that keeps call
   arguments and indexes, and the real Dex file flags
   `getSwapPrice`, pinned by a test on the corpus file
   itself.
2. The first implementation read `EmitStatement`
   arguments from an `arguments` field the node does
   not have — the parser's emit node carries a `call`
   field — so the emit exclusion never excluded
   anything and the emit-only test failed. The
   exclusion now reads `node.call`.

## Limits carried over from the parser

- A file the subset parser cannot parse is skipped,
  never regex-scanned.
- A price computed across functions (a helper returns
  one reserve, the caller divides by the other) is
  not seen: both reads must be visible in the same
  function, directly or through locals.
