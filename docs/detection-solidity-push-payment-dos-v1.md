# Detection: Solidity Push Payment DoS v1 (Round 182)

Detector `solidity-push-payment-dos` — the fifty-third
real detector and the SEVENTEENTH Solidity detector. It
flags a `.transfer(...)` in an unrestricted payable
function to a stored address any caller can become —
a state variable assigned from `msg.sender` in a
non-constructor entry function with no restriction to
specific callers. One finding per push-payment call
site.

## CWE choice: CWE-400, not CWE-362

A push payment to a recipient the attacker chooses,
whose refusal reverts the caller, maps to **CWE-400
(Uncontrolled Resource Consumption)**: the reverting
recipient consumes the transaction's progress — every
later call fails — until the contract is unusable.
CWE-362 (reentrancy) does not fit: no re-entry
happens; the denial comes from the failed push, not
from a re-entered call. This detector reports
`cwe_id: CWE-400`, severity `medium`,
`vulnerability_type: push payment denial of service`.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the oracle-dependence detector (round
111): the JavaScript taint engine is JavaScript-specific,
so this detector is a separate analysis over the Solidity
subset AST (`src/detection/sol-parser.js`, see
`docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-push-payment-dos-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `walkExpression`, `renderExpression`, `callName`,
  `isMsgSender`, `ACCESS_MODIFIERS`, `ROLE_CALLS` —
  the walker, renderer, callee-name helper, sender
  predicate, and guard name sets from `sol-guards.js`.

## What counts as attacker-becomeable

An address-typed state variable assigned from
`msg.sender` — directly, or wrapped in `payable(...)`
— in a non-constructor external or public function
that is not restricted to specific callers (see below).
The constructor does not count: the deployer sets the
first holder, and only the deployer can be it. A
recipient assigned only in a restricted function does
not count either: the owner chose it, not an arbitrary
caller.

## What counts as restricted — the disjunction-aware check

A function is restricted to specific callers when:

- it carries an access-control modifier from the
  allow-list (`onlyOwner`, `onlyRole`, and the rest
  of `ACCESS_MODIFIERS`), or
- a `require` in its body requires a specific sender
  (`requiresSpecificSenderPos`), or
- an if-revert in its body requires a specific sender
  when its test fails (`requiresSpecificSenderNeg`).

"Requires a specific sender" is disjunction-aware.
For a `require` argument: `msg.sender == owner`
requires it; `msg.sender != owner` does not (everyone
except one address passes); `A && B` requires it
when EITHER conjunct does; `A || B` requires it only
when BOTH disjuncts do — `require(msg.value >= prize
|| msg.sender == owner)` passes for anyone who pays,
so it does not restrict, which is exactly the King
shape: anyone with enough ETH becomes king. A role
call on `msg.sender` (`hasRole(ROLE, msg.sender)`)
requires it; its negation does not. For an if-revert
test the dual holds: `if (msg.sender != owner)
revert` restricts (passing requires being the owner),
while `if (msg.sender == owner) revert` does not
(passing requires NOT being the owner — everyone
except the owner passes). Conjunction and disjunction
follow De Morgan in both forms.

This check is deliberately NOT `hasAccessControl`:
that check treats any sender equality as a guard,
including one disjunct of an OR, so it calls the
King `receive()` guarded and the labeled file would
stay silent — the first implementation used it and
the real King file flagged 0 findings (see
"Measurement corrections" below). The restriction
check here is local to this detector and narrower
than `hasAccessControl` in one way and wider in
another: narrower, because an OR-bypassable sender
check does not restrict; wider, because a delegated
modifier guard is NOT resolved — the check reads the
modifier NAME against the allow-list, not the
modifier body, so `onlyGovernor` calling
`_onlyGovernor()` is treated as no guard (the
access-control detector resolves those; this
detector does not).

## What counts as a push payment

A `.transfer(...)` call in a payable function
(`mutability == 'payable'` — `receive` and `fallback`
included) that is itself unrestricted, whose recipient,
unwrapped through `payable(...)` / `address(...)`, is
an attacker-becomeable variable. The transfer's
revert-on-failure semantics is what bricks the
function: the recipient's refusal is the caller's
failure. The transfer function must be unrestricted
too: a guarded payout function can only be triggered
by its restricted caller, so an attacker cannot brick
it.

## What is NOT a finding

- `.send(...)` — a failed `send` returns `false`
  instead of reverting, so it cannot brick the caller
  on its own (a `require(send(...))` shape is the same
  flaw with one more step, and is not flagged).
- A low-level `.call{value: ...}` — same
  revert-on-failure question, but only when the return
  value is required, which this detector does not
  track.
- A transfer to a recipient assigned from
  `msg.sender` only in the constructor or only in a
  restricted function.
- A transfer in a restricted function.
- A transfer to `msg.sender` itself (paying the
  caller back cannot be bricked by a third party).
- A transfer in a non-payable function (no ETH
  enters, so no new king is crowned by the call).
- A recipient settable through a multi-step flow the
  detector cannot see (a two-call claim pattern —
  cross-function becomeability is not tracked).
- A modifier that delegates to a guarded internal
  check (see above).

## False-positive profile

Measured round 182: 0 findings on the 118-file FP
set (118 invocations, 0 skipped), and 0 findings on
the 28-file r177–r180 audit sweep (112 invocations, 0
skipped). The becomeability requirement is what keeps
it silent there: the FP set holds no payable function
that pays a stored address an arbitrary caller can
become — its payouts go to owners, fee recipients, and
other restricted-chosen addresses.

## Measurement corrections (found by measuring, not by design)

1. The first implementation used `hasAccessControl`
   for the restriction check, and the real King file
   flagged 0 findings: `receive()` carries
   `require(msg.value >= prize || msg.sender ==
   owner)`, and `hasAccessControl` treats any sender
   equality as a guard. But the equality is one
   disjunct of an OR — anyone who pays enough passes
   without being the owner — so the function is not
   restricted to specific callers at all. The
   detector now uses the disjunction-aware check
   above, and the real King file flags `receive()`,
   pinned by a test on the corpus file itself and by
   the OR-guard fixture (still flagged) beside the
   `&&`-guard fixture (silent).

## Limits carried over from the parser

- A file the subset parser cannot parse is skipped,
  never regex-scanned.
- Becomeability across functions (an internal setter
  called from an unrestricted entry) is not tracked:
  the assignment must be in the entry function
  itself.
