# False-positive regression corpus v1 (round 144, Track A)

## Purpose

Minimal reproductions of every detector finding dismissed as a false
positive in the three Track C audits, pinned as regression fixtures so
a future detector change that re-flags a suppressed pattern — or
silently stops flagging a known-limitation pattern — fails loudly in
`tests/fp-regression.test.js` instead of drifting.

Fixtures live in `tests/fixtures/fp-corpus/` (21 files; patterns 14
and 15 share one fixture — the same function flagged by two
detectors). Each fixture is a minimal reproduction of the flagged
shape, not a copy of the audited file: state variables, the flagged
function, and the minimum surrounding shape the detector needs. Where
a fixture simplifies the real code (a dropped conjunct, a stubbed
internal helper, a simplified arithmetic check), the fixture header
says so.

## Counts — verified, not assumed

| Audit | Doc | Findings dismissed FP | Count in this corpus |
| --- | --- | --- | --- |
| Merkl (r129) | `docs/merkl-distribution-creator-deep-pass-r129.md` | access-control 2 + tx-origin 2 (DistributionCreator) + access-control 2 + rounding 1 + tx-origin 1 (Distributor) | 8 |
| Ethena (r138) | `docs/ethena-usde-audit-r138.md` | access-control 4 | 4 |
| Symbiotic (r134) | `docs/symbiotic-core-v2-audit-r134.md` | access-control 9 + unchecked-call 1 | 10 |
| **Total** | | | **22** |

The counts match the task's 8/4/10 exactly — verified by re-reading
each doc's detector-results table and each finding's section, and by
re-running the detectors over the fixtures (probe: every fixture
parses, `skipped = 0`, and yields exactly one finding from its
detector before the round-144 narrowings). No doc item turned out not
to be an FP, and no additional FP was found in the three docs.

## Verdicts

- **suppressed** — a round-144 narrowing in the detector suppresses
  the pattern, and the corpus test asserts 0 findings. 3 patterns.
- **known limitation** — the pattern still flags. The narrowing that
  would suppress it would also suppress true positives (the pattern
  is structurally indistinguishable from a real finding), or it would
  need analysis the detector does not do. The corpus test asserts the
  finding STILL EXISTS (exactly one finding, expected detector,
  expected function) so a future change fails loudly. The coordinator
  decides how these are asserted long-term. 19 patterns.

## The 22 patterns

| # | Source audit | Detector | Pattern (function) | FP reason (per the source doc) | Fixture | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| 01 | Merkl r129 §1 | solidity-access-control | `DistributionCreator.initialize` (L183) | `external initializer` with zero-address checks and a fee bound; the deployed proxy is already initialized so `initializer` cannot fire again, and the implementation's `constructor() initializer {}` blocks direct initialization; front-running init is a deployment-process concern, not an exploitable state of the deployed instance | `01-access-control-distribution-creator-initialize.sol` | known limitation |
| 02 | Merkl r129 §1 | solidity-access-control | `DistributionCreator.acceptConditions` (L232) | Public by design and self-service only: writes `userSignatures[msg.sender]` — the caller's own slot, no other address's state, no funds; no privilege is gained | `02-access-control-accept-conditions.sol` | known limitation |
| 03 | Merkl r129 §2 | solidity-tx-origin | `DistributionCreator.hasSigned` whitelist half (L158) | OR-allowlist (`msg.sender` or `tx.origin` whitelisted or signed), documented in the modifier NatSpec; worst case traced through `_pullTokens` is attribution spoofing funded by the attacker's own tokens, not fund loss | `03-tx-origin-has-signed-whitelist.sol` | known limitation |
| 04 | Merkl r129 §2 | solidity-tx-origin | `DistributionCreator.hasSigned` signature half (L160) | Same OR-allowlist as 03: the victim's predeposit is used only with an explicit allowance, otherwise the fallback pulls the full amount from `msg.sender` (the attacker) | `04-tx-origin-has-signed-signature.sol` | known limitation |
| 05 | Merkl r129 §3 | solidity-access-control | `Distributor.initialize` (L179) | `external initializer` with a zero-address check; the deployed proxy is already initialized | `05-access-control-distributor-initialize.sol` | known limitation |
| 06 | Merkl r129 §3 | solidity-access-control | `Distributor.disputeTree` (L287) | Permissionless by design; the caller must post `disputeAmount` of `disputeToken` as collateral (`safeTransferFrom` before the `disputer` write — a re-entrant token makes the caller pay twice, not steal); NatSpec documents the mechanism and the DoS consideration | `06-access-control-dispute-tree.sol` | known limitation |
| 07 | Merkl r129 §4 | solidity-rounding | `Distributor._revokeTree` (L499) | `(uint48(block.timestamp) / epochDuration) * epochDuration` floors to the epoch boundary — intentional — and the value is used only in the `TreeUpdated` event ("Last hour"); no funds move on it | `07-rounding-revoke-tree.sol` | **suppressed** (r144 emit-only narrowing) |
| 08 | Merkl r129 §5 | solidity-tx-origin | `Distributor._claim` (L448) | OR-allowlist lets a contract called by the user claim for the user, but the payout cannot be redirected: a non-user caller forces the recipient to the user's own set recipient (falling back to the user); `claimed` is updated before the transfer and the recipient's `onClaim` callback, so a re-entrant callback sees the claim already recorded | `08-tx-origin-distributor-claim.sol` | known limitation |
| 09 | Ethena r138 §1 | solidity-access-control | `EthenaMinting.setDelegatedSigner` (L235) | Self-scoped write: the second mapping key is always `msg.sender`, so a caller can only grant delegation where they themselves are the benefactor; granting a signer is giving away one's own signing authority (documented design), revocable at any time; no caller can delegate for anyone else | `09-access-control-set-delegated-signer.sol` | known limitation |
| 10 | Ethena r138 §2 | solidity-access-control | `EthenaMinting.removeDelegatedSigner` (L241) | Same shape as 09: `delegatedSigner[_removedSigner][msg.sender] = false`; a caller can only clear their own row | `10-access-control-remove-delegated-signer.sol` | known limitation |
| 11 | Ethena r138 §3 | solidity-access-control | `StakedUSDeV2.cooldownAssets` (L95) | The authorization is the ERC20 allowance, which the detector does not model: OpenZeppelin ERC4626 `_withdraw` spends the owner's allowance when caller != owner, and the NatSpec states it ("owner must allowed caller to perform this action"); a caller without an allowance reverts in `_withdraw` | `11-access-control-cooldown-assets.sol` | known limitation |
| 12 | Ethena r138 §4 | solidity-access-control | `StakedUSDeV2.cooldownShares` (L111) | Same shape as 11, with the `maxRedeem(owner)` bound check; allowance-gated, same reason | `12-access-control-cooldown-shares.sol` | known limitation |
| 13 | Symbiotic r134 §1 | solidity-access-control | `VaultV2.accrueInterest` (L244) | Mints fee shares to FIXED receivers (`managementFeeReceiver`, `performanceFeeReceiver`, `lastProtocolFeeReceiver`), updates `lastUpdate`; a caller cannot direct any mint to themselves; triggering it early only accrues fees owed anyway — permissionless accounting by design | `13-access-control-accrue-interest.sol` | known limitation |
| 14 | Symbiotic r134 §2 | solidity-access-control | `UniversalDelegator.deallocatable` (L100) | Computes a number via a self `staticDelegateCall` and returns it; moves no funds and mutates no state (the call is static) — a read-only accounting helper, permissionless by design | `14-access-control-deallocatable.sol` | **suppressed** (r144 self-call narrowing) |
| 15 | Symbiotic r134 §4 | solidity-unchecked-call | `UniversalDelegator.deallocatable` (L100) | The low-level `address(this).call(...)` return bool is discarded (first tuple element elided), but the failure path is handled downstream: `returnDataInternal` is decoded as `(bool, bytes)` and the inner `success` is checked — on `!success` the function reverts; a failed outer call yields empty or revert-shaped return data, which either fails the decode (revert) or decodes to `success == false` (explicit revert); no silent-continuation path | `14-access-control-deallocatable.sol` (shared with 14) | known limitation |
| 16 | Symbiotic r134 §3 | solidity-access-control | `UniversalDelegator.decreaseLimits` (L340) | Can only ever LOWER the caller's own limits (`absoluteLimitOf[msg.sender].saturatingSub(assets)`, same for `shareLimitOf`); never anyone else's, and `saturatingSub` cannot underflow; adapter self-limiting is the intended use | `16-access-control-decrease-limits.sol` | known limitation |
| 17 | Symbiotic r134 §5 | solidity-access-control | `WithdrawalQueue.requestRedeem` (L103) | The caller transfers their OWN shares in (`safeTransferFrom(msg.sender, address(this), shares)`) and receives a withdrawal NFT (minted to the `receiver` argument, but the shares funding it always come from `msg.sender`); no one else's funds can be spent — permissionless redeem queue by design | `17-access-control-request-redeem.sol` | known limitation |
| 18 | Symbiotic r134 §6 | solidity-access-control | `LiquidLaneAdapter.setReceiver` (L155) | Sets `receiver[msg.sender] = newReceiver` — only the caller's own mapping slot; self-service by design | `18-access-control-set-receiver.sol` | known limitation |
| 19 | Symbiotic r134 §7 | solidity-access-control | `LiquidLaneAdapter.withdrawToAcquire` (L290) | Decrements `acquireBalance[tokenToRedeem][msg.sender]` and transfers the vault asset to `msg.sender`; the balance is credited only in `depositToAcquire`, which requires the caller to be the owner or the market maker and pulls the funds from the caller — a caller can only ever withdraw their own deposited balance, to themselves | `19-access-control-withdraw-to-acquire.sol` | known limitation |
| 20 | Symbiotic r134 §8 | solidity-access-control | `ThreeFAdapter.onRequestConsumed` (L130) | Access control is present inline, in a form the detector does not model: the caller must be whitelisted (`isWhitelisted(msg.sender) != Whitelisted` reverts), the caller's request contract must hold the vault's asset, the request must be new (`requestIndex[msg.sender] == 0`), and the amounts must sit inside the min/max bounds; only a whitelisted 3F request contract can register | `20-access-control-on-request-consumed.sol` | known limitation |
| 21 | Symbiotic r134 §9 | solidity-access-control | `ThreeFAdapter.finalizeRequest` (L185) | Removes the request from bookkeeping and calls `IThreeFRequest(request).burnAll(address(this), address(this))` — the burn's proceeds go to the adapter itself, never to the caller, so there is no theft path | `21-access-control-finalize-request.sol` | known limitation |
| 22 | Symbiotic r134 §10 | solidity-access-control | `BaseDelegator.setMaxNetworkLimit` (L118) | The first line reverts unless the caller is a registered network (`IRegistry(NETWORK_REGISTRY).isEntity(msg.sender)`), and the subnetwork written is derived from `msg.sender` (`(msg.sender).subnetwork(identifier)`) — a network can only set its OWN subnetwork's limit; inline access control the detector does not model | `22-access-control-set-max-network-limit.sol` | **suppressed** (r144 isEntity narrowing) |

## Narrowings implemented in round 144

Three minimal narrowings: two per-site in the specific detector files
only (§1–§2), plus one name in the shared guard module (§3, added by
the coordinator — the only shared-module change in this round).

### 1. solidity-rounding: divide-before-multiply inside an `emit` is not a finding

`collectRoundingSites` now collects the AST nodes inside every
`EmitStatement` argument and skips a `*` node that sits inside one.
Safety argument: the truncated value flows only into the event log —
never into state, never into a transfer — so no funds can be lost to
the rounding. The exclusion is per site (one AST node): the same shape
assigned to state or returned in the same function is still flagged.
Regression tests in `tests/solidity-rounding.test.js` pin both halves:
emit-only is not flagged; emit-plus-state-write flags exactly the
state-write site. This suppresses pattern 07.

### 2. solidity-access-control: `.call` / `.transfer` / `.send` on `address(this)` is not a sensitive call

`collectSensitiveCalls` now skips a fund-member call whose receiver is
structurally `address(this)`. Safety argument: such a call moves value
to the contract itself, never out of it, so it cannot drain funds.
`delegatecall` is deliberately NOT excluded — a delegatecall runs
arbitrary code in this contract's context even when the target is
self. Regression tests in `tests/solidity-access-control.test.js` pin:
self-call alone is not flagged; self-transfer alone is not flagged; a
self-call does not hide a surrounding unguarded state write (still
flagged on the write); self-delegatecall is still flagged. This
suppresses pattern 14.

### 3. solidity-access-control: `isEntity` is a role call (coordinator)

`isEntity` joins `ROLE_CALLS` in `src/detection/sol-guards.js` (one
name + comment). Safety argument: the guard paths require the role
call to mention `msg.sender`, so a require / if-revert on
`isEntity(msg.sender)` IS a registry-membership gate by construction
— the function cannot be called by a non-entity. The residual risk
(the name is generic; another protocol's `isEntity` could mean
something weaker) is the same name-based trade-off the set already
accepts for `isWhitelisted` et al., and the round-128 precedent added
`isGovernor` / `isGovernorOrGuardian` for Merkl's manager the same
way. Regression tests in `tests/solidity-access-control.test.js` pin:
an `isEntity(msg.sender)` if-revert gate is not flagged; a
`require(isEntity(msg.sender))` gate is not flagged; `isEntity`
without `msg.sender` is NOT a guard (still flagged). This suppresses
pattern 22.

## Why the other 19 patterns were NOT narrowed

Each was examined for a minimal narrowing; each fails the test "the
narrowing would also suppress a true positive" or "the narrowing needs
analysis this detector does not do". The groups:

- **Initializer-only functions (01, 05).** Treating the `initializer`
  modifier as an access-control guard would suppress the genuine
  anyone-can-initialize-once candidate: anyone can call `initialize`
  first and become owner. The FP reason is deployment-specific (the
  proxy is already initialized), which no static detector can see.
  The round-127 regression test already pins `initialize` as a genuine
  candidate. Not narrowed.
- **Self-scoped writes (02, 09, 10, 16, 18, 19).** "A write whose key
  is `msg.sender` is safe" would suppress true positives such as an
  unprotected mint-to-self (`balances[msg.sender] = amount` with an
  attacker-chosen amount). Distinguishing the benign self-service
  write from the mint needs value-taint analysis the detector does
  not do. Not narrowed.
- **tx.origin OR-allowlists (03, 04, 08).** The flagged shape — a
  `tx.origin` comparison alongside a `msg.sender` one — is
  structurally identical to the dangerous shape (a contract called by
  a victim passes via `tx.origin`). The FP reason is impact-scoped
  (attribution only; payout cannot be redirected), which needs
  fund-flow reasoning the detector does not do. Not narrowed.
- **Allowance-gated inherited logic (11, 12).** The authorization
  lives in OpenZeppelin ERC4626 `_withdraw`, inherited from another
  file; the detector resolves same-file bases only. Modeling
  cross-file inherited allowance checks is not a minimal narrowing.
  Not narrowed.
- **Caller-funded / fixed-receiver operations (06, 13, 17, 21).**
  The flagged op is a bookkeeping state write; the benign-ness comes
  from who funds it (the caller) or where value flows (a fixed
  receiver, the adapter itself). A "function that pulls funds from
  `msg.sender` first is safe" rule is too broad (a function could pull
  1 wei and then write arbitrary state), and "proceeds go to a fixed
  address" needs fund-flow tracking. Not narrowed.
- **Inline guards in unmodeled forms (20).** Pattern 22 was suppressed
  in-round by the `isEntity` narrowing (§3 above); pattern 20 still
  needs a shared-guard-module change — see "Proposed narrowings"
  below.
- **Decode-then-check (15).** Suppressing it needs modeling that the
  bytes bound to a discarded-bool call are `abi.decode`d into
  `(bool, bytes)` and the decoded bool is checked with a revert. That
  is a new data-flow analysis in `solidity-unchecked-call.js`, not a
  minimal narrowing. Not narrowed.

## Proposed narrowings — coordinator decisions

1. **Pattern 22 — add `isEntity` to `ROLE_CALLS`: IMPLEMENTED in
   this round** (see "Narrowings implemented" §3 above). The
   coordinator judged it safe: the guard paths require the role call
   to mention `msg.sender`, and the round-128 precedent
   (`isGovernor` / `isGovernorOrGuardian` for Merkl) accepts
   per-protocol names in this set.
2. **Pattern 20 — accept the `!=` comparison form of a role check in
   an if-revert guard: DEFERRED by the coordinator.** `if
   (isWhitelisted(msg.sender) != Whitelisted) revert ...` is a guard
   only when the compared enum member denotes the authorized state —
   with a different member (`!= Blacklisted`) the same shape is an
   anti-guard (the caller proceeds only when blacklisted). The
   detector cannot tell which without enum resolution, and a bare
   rule ("any `!=` role-call comparison + revert-in-consequent is a
   guard") would be unsound. The safe refinement — the compared
   identifier must match the predicate name minus its `is` prefix
   (`isWhitelisted` vs `Whitelisted`, `isAdmin` vs `Admin`) — is a
   larger change to the shared guard module than fits this round; it
   is recorded here as the design for a future precision round.
   Pattern 20 stays a known limitation.

## Real-finding check — none

No pattern turned out to be a missed real finding. Every one of the
22 matches its audit doc's FP verdict with the doc's own stated
reason, and the reproductions confirm the detectors flag exactly the
documented sites. Two residual notes from the source docs are recorded
here because they sit next to corpus patterns, but neither is a
finding on the fetched code and neither has a PoC:

- Symbiotic r134 §9 residual note (pattern 21): whether premature
  finalization of a live request could forfeit yield depends on the
  external 3F request contract's `burnAll` semantics, whose source is
  outside the fetched Core V2 scope. No fund-theft path exists on the
  code fetched here.
- Ethena r138 second-pass residual note (patterns 11–12): a caller
  with an allowance can start a cooldown on the owner's behalf, moving
  the owner's shares into the silo and resetting `cooldownEnd`; the
  assets remain the owner's (claimable via `unstake` after the
  cooldown) and each trigger spends shares under the allowance the
  owner granted — the grief is bounded by the allowance itself, the
  owner's own trust decision.

The Merkl r129 observations O1–O5 were reviewed and dismissed in that
doc with reasoning; none of them is a detector finding, so none enters
this corpus.

## Running the corpus

`npx node --test tests/fp-regression.test.js` — 23 tests (1 fixture
inventory check + 22 pattern cases). The full suite is `npm test`.
