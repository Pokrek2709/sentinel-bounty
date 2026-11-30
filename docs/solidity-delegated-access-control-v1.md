# Delegated Access-Control Guards v1 (Round 128)

The `solidity-access-control` detector's guard rule
(`src/detection/sol-guards.js`, `hasAccessControl`) learned to
recognize authorization that is delegated instead of written inline.
The evidence is the round-127 Merkl audit: 11 access-control
findings on `Distributor.sol`, 9 of which manual review showed were
false positives on guards the rule did not model. After this round
the detector itself produces the reviewed verdict — 2 findings
(`initialize`, `disputeTree`) — and the real Merkl sources are
pinned as regression fixtures in
`tests/solidity-merkl-r127.test.js`.

## The three shapes (all from Merkl `Distributor.sol`)

### 1. A modifier name the allow-list missed: `onlyGovernor`

`onlyGovernor` / `onlyGuardian` join `ACCESS_MODIFIERS` (round 128).
Seven of the eleven round-127 findings were functions carrying
`onlyGovernor` (`toggleTrusted`, `revokeUpgradeability`,
`setEpochDuration`, `resolveDispute`, `setDisputePeriod`,
`setDisputeToken`, `setDisputeAmount`). The allow-list stays
explicit — no `only*` prefix rule, so time locks like `onlyAfter`
still do not count.

### 2. A modifier whose body is guarded (delegation)

`hasAccessControl(fn, { contract, byName })` resolves each
non-allow-listed modifier on the function to its
`ModifierDefinition` in the contract (or a same-file base,
transitive and cycle-guarded, the contract's own definition
winning — the same shape as `effectiveStateVars`). The modifier
guards its carrier when its body is directly guarded, or calls a
known-guarded internal auth helper on every path:

```solidity
modifier onlyGovernor() {
    _onlyGovernor();
    _;
}

function _onlyGovernor() internal view {
    if (!accessControlManager.isGovernor(msg.sender)) revert NotGovernor();
}
```

The `via` string is `modifier:<name> (delegated)`. Without the
contract context (`hasAccessControl(fn)` with no second argument)
the delegation check is skipped and the behavior is exactly the
pre-round-128 one — the unprotected-initializer detector passes
the context too, so an `initialize()` guarded by a delegated
modifier counts there as well.

### 3. An in-body guard built on a negated role call, or on an auth-helper call

Two in-body shapes from the same audit:

- `if (!<role-call>(..., msg.sender)) revert(...)` — a negated
  role call in an if-test that reverts means the role is necessary
  to proceed. `isGovernor` / `isGovernorOrGuardian` join
  `ROLE_CALLS`. The revert must sit in the consequent: a revert in
  the alternate would mean the role holder reverts, which is
  backwards (pinned by a test). The compound Merkl shape counts
  too — `updateTree`'s test is a large `||`/`&&` expression
  containing `!accessControlManager.isGovernor(msg.sender)`, and
  the check finds the negated call anywhere in it. A negated role
  call ANDed with other conditions still counts; the check is
  syntactic, as with every guard here (the role is necessary only
  when those conditions hold — the claim is "access control
  exists", not "governor-only").
- A call to a known-guarded internal auth helper on every path:
  `_onlyGovernor()` as a statement, or in both branches of an
  if/else (`if (token == address(0)) _onlyGovernor(); else
  _onlyGuardian();` — Merkl's `toggleMainOperatorStatus`). A call
  in one branch only leaves the other branch unchecked and does
  not count; a call inside a for/while body does not count (the
  body may run zero times); a do-while body does (it runs at least
  once). The `via` string is `auth-call:<helper>`.

"Known-guarded" is deliberately one level deep: an internal
function (visibility `internal`, or no visibility qualifier, which
is internal by the language default) whose own body is directly
guarded — a require with a msg.sender equality or role call, or
an if-revert on a sender inequality / negated role call. A helper
guarded merely by calling another helper does not join the set,
so the resolution is acyclic by construction. External/public
functions are entry points, not auth helpers.

## What is still NOT a guard

Unchanged from round 109: `require(tx.origin == ...)`,
`assert(msg.sender == ...)`, `nonReentrant`, `whenNotPaused`,
`onlyInitializing`. A modifier with no definition in the contract
(or a same-file base) does not guard, and a modifier delegating
to an unguarded helper does not guard — both pinned by tests, so
the delegation cannot be used to launder an unguarded function
through a plausible-looking modifier name.

## Known approximations (same posture as the round-109 rule)

- The check is syntactic and position-blind: a guard anywhere in
  the function counts, even after the sensitive operation.
- A negated role call ANDed with other conditions counts as a
  guard even though the role is necessary only when those
  conditions hold.
- A guard's sufficiency is never judged: a require on the wrong
  address still counts. The detector is a candidate generator;
  the human reviewer judges sufficiency.
- Cross-function access control (a guard in a caller that calls
  an unguarded sensitive function) is still not modeled — an
  auth-helper call is not a caller guard: the helper's body is
  the guard, and the call is the check.

## Tests

- `tests/sol-guards.test.js` — the new `via` strings and the
  boundary pins (one-branch-only, alternate-only revert,
  unguarded-helper delegation, missing modifier definition,
  for/while vs do-while).
- `tests/solidity-access-control.test.js` — the detector-level
  versions of the same shapes, plus the assembly no-hiding test.
- `tests/solidity-merkl-r127.test.js` — the two real Merkl
  sources as fixtures (`tests/fixtures/merkl-DistributionCreator.sol`,
  `tests/fixtures/merkl-Distributor.sol`, byte-identical to the
  round-127 fetch): every detector parses both files (0 skipped),
  and the finding counts match the round-127 manual review.
