# Detection: Solidity missing-code-check v1 (Round 205)

Detector `solidity-missing-code-check` — the fifty-fifth
real detector and the NINETEENTH Solidity detector. It
flags a callback/consumer address accepted and stored
without a code check (`extcodesize`, `code.length`,
`isContract`) where fulfillment reverts for an address
with no code. The confirmed instances are Chainlink VRF
v2.5 F1/F2 (round-192 audit, local Foundry PoCs): F1
`SubscriptionAPI.addConsumer` accepts an externally owned
account as a consumer, fulfillment reverts on the
coordinator's extcodesize check, `pendingReqCount` never
falls, and the subscription funds lock (100 LINK in the
PoC, recoverable only via `ownerCancelSubscription`); F2
`VRFV2PlusWrapper.onTokenTransfer` and
`requestRandomWordsInNative` store the payer as
`callbackAddress` with no code check, fulfillment reverts
in `_callWithExactGas`, and the fee locks in the wrapper
with no refund path (1.094 LINK in the PoC).

## CWE choice: CWE-754

The flaw is an improper check for an unusual or
exceptional condition (CWE-754): registration accepts an
address whose lack of code is exactly the condition the
fulfillment path then reverts on. That is the CWE the
corpus labels already carry. The detector reports
`cwe_id: CWE-754`, severity `medium` (the locked amount
is whatever was escrowed against the request, and
recovery needs a privileged rescue path where one exists
at all), `vulnerability_type: missing callback-target
code check`.

## Why "stored without a code check" alone is not the rule

Whitelists, payout recipients, and token addresses are
stored unchecked everywhere, and an EOA is often exactly
right there. A plain "address stored without a code
check" rule would flag all of them. Each shape below
therefore demands callback evidence — proof the stored
address will be CALLED BACK through a path that reverts
when it has no code, or registration semantics that say
the same.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the other Solidity detectors (round
108): the JavaScript taint engine is JavaScript-specific,
so this detector is a separate analysis over the Solidity
subset AST (`src/detection/sol-parser.js`, see
`docs/solidity-parser-v1.md`). Assembly blocks are token
streams in that AST, which is what makes the
`extcodesize(target)` fulfillment guard readable.

What IS shared with the taint detectors (all
language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-missing-code-check-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and
  `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized
  to `schemas/finding.schema.json` the same way.
- `walkExpression` and `renderExpression` in
  `sol-guards.js` — the shared expression walker and
  renderer.

Run it with:

```
sentinel detect --detector solidity-missing-code-check --input <record.json>
```

The record's `content` is the Solidity source. A record
that fails to parse is counted in `skipped` with a
parse-error message — never scanned approximately.

## What counts as a missing code check

Two linked shapes in ONE contract; either one, with no
code check on the value, is a finding. The value is an
`address` parameter, `msg.sender`, or a local derived
only from those (assignment chains, `address(...)`
casts), stored by an external/public entry function.

1. **Stored callback target (cross-function proof).**
   The entry stores the value into state — a struct
   field (named or positional struct literal), a mapping
   element, an array push, a plain state variable, a
   storage-local member — AND another function reads the
   same state slot and passes it as the target of a call
   path that reverts when the target has no code: an
   internal helper whose assembly runs
   `extcodesize(target)` with a revert (the
   `_callWithExactGas` shape), or direct assembly doing
   the same on a stored local. The fulfillment-time
   extcodesize revert is both the evidence a contract is
   required and the harm when registration let an EOA
   in. One finding per stored slot, naming every
   unchecked entry function that writes it (F2's two
   entry points produce one finding). A plain low-level
   `.call` does NOT count: it succeeds against an EOA,
   so nothing locks.
2. **Consumer registry.** The entry registers the value
   by pushing it into a storage address collection AND
   setting an active/enabled flag (`active`, `enabled`,
   `registered`, `isActive`, `isEnabled`, or a plain
   mapping element) in a mapping keyed by that address,
   AND the registration carries callback semantics: a
   consumer/callback/subscriber/listener name on the
   function, the value, the collection, or the registry,
   or a per-address config struct carrying a
   pending-request count (`pendingReqCount`). The
   callback use itself may live in a sibling contract
   (F1: the coordinator inherits the registry from
   `SubscriptionAPI`), so this shape stands on the
   registration semantics alone. One finding per registry
   entry function.

A code check on the value suppresses either shape:
`require(x.code.length > 0)` (also `!= 0`, `>= 1`,
`x.codehash != 0`), `require(isContract(x))` (including
`Address.isContract(x)` and `x.isContract()`), the
negated if-revert forms (`if (x.code.length == 0)
revert`, `if (!isContract(x)) revert`), an assembly
`extcodesize(x)` guard, or the same check inside an
applied modifier defined in the contract or an internal
helper the entry calls with the value. Registration
restricted to the contract owner (`onlyOwner`) also
stays silent: the owner registering their own callback
target is a trusted configuration choice. F1's
`onlySubOwner` is NOT that — any subscription creator is
a sub-owner — so it does not suppress.

## What is NOT a finding

- **Registration with a code check** — every form above,
  in the entry, an applied modifier, or a helper called
  with the value. Pinned by tests.
- **A whitelist registration** — push plus active flag
  with no callback name and no pending-count struct is
  indistinguishable from a whitelist, where an EOA is
  legitimate. Pinned by tests.
- **An owner-only registration** — `onlyOwner` consumer
  registration is trusted configuration. Pinned by
  tests.
- **A stored address that only receives transfers** —
  a payout recipient stored unchecked and later paid by
  `.transfer` is never flagged: no callback call path,
  no registry semantics. Pinned by tests.
- **A stored target called with plain `.call`** — the
  call succeeds against an EOA, so nothing locks.
  Pinned by tests.
- **A stored callback never called back**, and an
  **extcodesize helper called with a non-stored
  address** — both halves must link through the same
  state slot. Pinned by tests.
- **The coordinator file itself**
  (`VRFCoordinatorV2_5.sol`) — the request commitment is
  stored as a hash and `rc.sender` arrives as calldata,
  so no stored slot is read back as a call target; the
  detector stays silent there. Pinned by tests.

## Deliberate exclusions, pinned by tests

- **High-level interface calls on the stored address are
  not proof.** Solidity also reverts those for an EOA,
  but stored token/interface addresses called that way
  are everywhere; the extcodesize-reverting path is the
  narrow proof this detector stands on. A callback
  invoked only through an interface call is a known
  miss, documented here rather than approximated.
- **An inverted check does not suppress.**
  `require(x.code.length == 0)` enforces an EOA; polarity
  is tracked and the registration is still flagged.
- **Cross-file stored-target proof is not modeled** for
  shape 1: the use must be in the same contract. Shape 2
  exists precisely for the registry whose use lives in a
  sibling contract, and it pays for that reach by
  demanding callback semantics.
- **A code check in a base contract or library** not
  defined in the same file is not resolved; the finding
  text tells the reviewer to verify out of band.
- **A registry with no callback name and no
  pending-count struct** stays silent even if it is
  really a callback registry — without semantics
  evidence it cannot be told apart from a whitelist.

## Measured effect (round 205)

- Recall: 35/35 → 37/37 (100%) — the detector catches
  `chainlink-f1-eoa-consumer` (consumer-registry shape)
  and `chainlink-f2-eoa-direct-funding`
  (stored-callback-target shape, one finding naming both
  entry functions); no-detector 10 → 8, unknown 0.
- FP sweep (118 files, round-201 bundle definition):
  11 findings before and after, identical finding_id
  set — zero new findings from this detector across
  6,608 invocations (56 detectors; the new detector ran
  single-file on all 118 swept files, 0 findings).

## Limits carried over from the parser

The Solidity subset parser (round 108) parses the
contracts this detector needs; anything outside the
subset fails the parse loudly and the record is skipped,
never scanned approximately. All three Chainlink corpus
files parse under the subset parser.
