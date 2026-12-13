# Detection: Solidity oracle-staleness-underflow v1 (Round 207)

Detector `solidity-oracle-staleness-underflow` — the
fifty-seventh real detector and the TWENTY-FIRST Solidity
detector. It flags a Chainlink feed `updatedAt`
(`latestRoundData` / `getRoundData` tuple element 3)
subtracted from `block.timestamp` with no dominating
check that the timestamp is not in the future. The
confirmed instance is Chainlink VRF v2.5 F4 (round-192
audit, local Foundry PoC): `VRFCoordinatorV2_5._getFeedData`
computes `stalenessSeconds < block.timestamp - timestamp`
with no future-timestamp guard, so a feed round carrying
a future `updatedAt` underflows the subtraction and
panics (0x11) — every LINK-paid fulfillment reverts until
a round with a sane timestamp is published. The sibling
wrapper carries the identical subtraction
(`VRFV2PlusWrapper._getFeedData`, :675) and flags too:
the same flaw class in the same corpus, pinned honestly
in the tests; the corpus label itself is the coordinator.
F1/F2 (missing code check, round 205) and F3 (zero-answer
divisor, round 206) are sibling classes, not claimed here.

## CWE choice: CWE-191

The flaw is an integer underflow (CWE-191): the staleness
subtraction underflows on a future feed timestamp and
nothing proves `updatedAt <= block.timestamp`. That is
the CWE the corpus label already carries. The detector
reports `cwe_id: CWE-191`, severity `medium` (the priced
path reverts while the feed is future-dated — a liveness
failure with funds escrowed against pending requests —
but no funds move to an attacker and recovery is a fresh
sane round), `vulnerability_type: oracle staleness
subtraction underflow`.

## Why "block.timestamp minus something" alone is not the rule

`block.timestamp - startTime` durations are everywhere
and are not findings: a contract's own stored timestamp
was in the past when it was stored. The F4 flaw is
narrower: the subtrahend comes from an external feed
round, whose `updatedAt` is whatever the feed published —
including, under sequencer/clock skew or a misconfigured
feed, a future value. So this detector demands the
value-flow proof from the feed tuple's `updatedAt`
element into subtrahend position under a `block.timestamp`
minuend, and the absence of a dominating
not-in-the-future check on that path. A maximum-age
check does not close the hole: `if (block.timestamp >
updatedAt + maxAge) revert` passes a future timestamp,
and a later subtraction still underflows — the detector
pins that shape as still flagged. A staleness comparison
with no subtraction at all is silent, as is a subtraction
inside an `unchecked` block (it wraps instead of
panicking; the resulting huge age reads as stale, which
is the safe direction for a staleness gate).

## Architecture: a separate path, not the JavaScript taint engine

Like the other Solidity detectors, this runs on the
Solidity subset AST from `sol-parser.js`, per contract,
with interprocedural summaries iterated to a fixpoint.
The only shared code is the finding-id helper, the
content/finding caps, the finding normalizer, and the
expression renderer + call-name helper in
`sol-guards.js`.

- **Source:** tuple element 3 (`updatedAt`) of
  `latestRoundData()` / `getRoundData()`. The answer
  (element 1) and `startedAt` (element 2) are not
  sources.
- **Propagation:** assignments, tuple destructuring
  (including elisions), casts, constant shifts
  (`updatedAt + 60` is still a future timestamp),
  unknown-call arguments, function returns (per return
  position), and parameters. A callee that subtracts a
  parameter from `block.timestamp` records it in its
  summary; a caller passing an unchecked feed timestamp
  into that parameter is the finding — one per
  subtraction site, naming the source function and every
  unchecked caller. Symmetrically, a callee that
  subtracts its own unchecked feed timestamp from a
  parameter records that; a caller passing
  `block.timestamp` into that parameter is the finding.
  A multiplication/division result is no longer a
  timestamp and drops the taint; a subtraction result is
  a duration and drops it too.
- **Minuend:** `block.timestamp` itself, a local assigned
  from it, a cast of it, a helper return of it, or
  `block.timestamp` shifted by a constant
  (approximate-now). A parameter minuend is handled by
  the summary above.
- **Sink:** `now - updatedAt` (including `-=` on a
  now-carrying local), anywhere the subtraction
  evaluates — inside a comparison, inside a `require`
  condition, in a return. Inside `unchecked` it is not
  a sink.
- **Guards:** a dominating not-in-the-future check
  sanitizes — `require(updatedAt <= block.timestamp)`,
  `require(block.timestamp >= updatedAt)`, the if-revert
  forms (`if (updatedAt > block.timestamp) revert`),
  subtraction inside the branch where the comparison
  holds, the short-circuit form (`updatedAt <=
  block.timestamp && block.timestamp - updatedAt <=
  maxAge`), the ternary form, a check in the feed helper
  before it returns, in the caller before the call, or
  in the subtracting callee on its parameter, and
  internal bool/revert helper checks. Branch
  environments merge may-style: a check on one branch
  only keeps the unchecked taint on the other path.
  `require(updatedAt != 0)`, `require(updatedAt > 0)`, a
  maximum-age check, and a check after the subtraction
  do not sanitize.

## Measured impact (round 207)

- Corpus recall: 45 labels, measured 38 → 39, caught
  39/39 (100%, 0 missed), no-detector 7 → 6 (the 6
  round-183 F-04 labels remain), unknown 0.
  `chainlink-f4-future-feed-timestamp` now carries
  `detector-expected: solidity-oracle-staleness-underflow`
  and is caught at `VRFCoordinatorV2_5.sol:622`.
- FP sweep (round-201 bundle definition): 118 files,
  57 → 58 detectors, 6,726 → 6,844 invocations, findings
  11 → 11 with an identical finding_id set — the new
  detector adds zero findings on the audited-clean sweep
  (the two feed readers in the sweep, UsdyStableOracle
  and NAVProxyMPriceFeed, contain no `block.timestamp`
  subtraction).
- Suite: 3,328 → 3,364 (+36 tests).

## Not modeled

Pinned by tests and documented, not approximated: a feed
timestamp stored in state and read back in another
transaction; a check in a modifier body or a base
contract/library outside the file; try/catch feed reads
(the parser drops the `returns` bindings); cross-file
helper summaries; a subtraction whose minuend and
subtrahend are both parameters of the same function; an
overloaded internal callee that cannot be resolved by
name and arity; the reverse shape (`updatedAt -
block.timestamp`). A finding is a candidate for manual
review — a precise, evidence-backed signal, not a
verdict.
