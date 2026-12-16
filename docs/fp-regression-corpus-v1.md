# False-positive regression corpus v1 (round 144, Track A)

## Purpose

Minimal reproductions of every detector finding dismissed as a false
positive in the Track C audits, pinned as regression fixtures so
a future detector change that re-flags a suppressed pattern — or
silently stops flagging a known-limitation pattern — fails loudly in
`tests/fp-regression.test.js` instead of drifting.

Fixtures live in `tests/fixtures/fp-corpus/` (39 files for 39
patterns; patterns 14 and 15 share one fixture — the same
function flagged by two detectors — pattern 24 covers two
tx.origin sites in one fixture, and pattern 35 spans two
files — the child and its cross-file base). Each fixture is a minimal reproduction of the flagged
shape, not a copy of the audited file: state variables, the flagged
function, and the minimum surrounding shape the detector needs. Where
a fixture simplifies the real code (a dropped conjunct, a stubbed
internal helper, a simplified arithmetic check), the fixture header
says so.

## Counts — verified, not assumed

| Audit | Doc | Findings dismissed FP | Count in this corpus |
| --- | --- | --- | --- |
| Merkl (r129) | `docs-archive/merkl-distribution-creator-deep-pass-r129.md` | access-control 2 + tx-origin 2 (DistributionCreator) + access-control 2 + rounding 1 + tx-origin 1 (Distributor) | 8 |
| Ethena (r138) | `docs-archive/ethena-usde-audit-r138.md` | access-control 4 | 4 |
| Symbiotic (r134) | `docs-archive/symbiotic-core-v2-audit-r134.md` | access-control 9 + unchecked-call 1 | 10 |
| Coinbase (r178) | `docs-archive/coinbase-base-bridge-audit-r178.md` | access-control 4 + reentrancy 1 + tx-origin 2 | 5 (patterns 23, 24 ×2 sites, 25, 32) |
| Coinbase (r179) | `docs-archive/coinbase-base-bridge-dispute-game-audit-r179.md` | access-control 11 + unprotected-initializer 2 + tx-origin 1 + unchecked-erc20-transfer 1 | 4 (patterns 26, 27, 33, 35) |
| Agglayer (r180) | `docs-archive/agglayer-audit-r180.md` | access-control 9 + cross-function-reentrancy 6 + unprotected-initializer 1 | 4 (patterns 28, 29, 30, 31) |
| Lido (r145) | `docs-archive/lido-lend-audit-r145.md` | access-control 17 + unprotected-initializer 1 | 7 (patterns 34, 36 ×2 findings, 39 ×4 findings; patterns 37 and 38 are deferred r181 items with no live audit finding) |
| **Total** | | | **42** |

The counts match the task's 8/4/10 exactly — verified by re-reading
each doc's detector-results table and each finding's section, and by
re-running the detectors over the fixtures (probe: every fixture
parses, `skipped = 0`, and yields exactly one finding from its
detector before the round-144 narrowings). No doc item turned out not
to be an FP, and no additional FP was found in the three docs.
The round-178 row was added in round 178: the audit dismissed 7
findings, of which 4 carry fixtures (pattern 23 reentrancy ×1,
pattern 24 tx-origin ×2 sites, pattern 25 access-control ×1); the
other 3 (`bridgeERC20To`, `sendMessage`, `relayMessage`
access-control) are permissionless-by-design entries with no
detector change, so they have no fixture — the same treatment as
the round-177 closed findings, which are covered by detector unit
tests, not by this corpus. In round 181 `bridgeERC20To` gained a
fixture (pattern 32, the R7-cross narrowing), so the row now
counts 5; `sendMessage` and `relayMessage` stay
permissionless-by-design with no fixture. The round-179 row was added in round
179: the audit dismissed 15 findings, of which 2 carry fixtures
(pattern 26 unprotected-initializer ×1, pattern 27 tx-origin ×1);
the other 13 (11 access-control permissionless-by-design /
proof-gated entries, 1 unprotected-initializer cross-function
delegation, 1 unchecked-erc20-transfer self-call) are
false positives with no detector change, so they have no fixture
— the same treatment. In round 188 the cross-file delegation
gained a fixture (pattern 35, the `super.initialize()`
delegation across files), so the row now counts 4. The round-180 row was added in round
180: the audit dismissed 16 findings, of which 4 carry fixtures
(pattern 28 unprotected-initializer ×1, patterns 29 and 30
access-control ×1 each, pattern 31 cross-function-reentrancy
×1); the other 12 (7 access-control permissionless-by-design /
proof-gated entries — 6 bridge functions, 1 ERC20 transfer —
and 5 further cross-function-reentrancy sites of the same
one-shot-writer shape as pattern 31) are false positives with
no detector change, so they have no fixture — the same
treatment. The Lido row was added in round 188: the audit
dismissed 18 findings, of which 7 carry fixtures
(pattern 34, `placeExitRequest`'s fresh request id;
pattern 36, `settle` and `fallbackExit` under the V7
loop-bounded narrowing; pattern 39, the four
`_accrueInterest` re-pins as a known limitation);
patterns 37 and 38 are the two deferred r181 items
(a sender-bound payout, a pull in the entry with the
write in the callee) with no live instance in the FP
sweep, so they add patterns but no audit findings.
The other 11 are false positives with no detector change,
so they have no fixture — the same treatment. (The 7
access-control findings that remain on the 118-file FP
sweep after round 190 (bundled records) are a different
count: 3 Merkl `createCampaign` entries deliberately
open and 4 LidoLend entries re-pinning `_accrueInterest`;
`placeExitRequest` closed under the round-190 V9
fresh-key rule once the sweep bundled sibling files,
`settle` / `fallbackExit` closed under the V7
loop-bounded narrowing, and
`SSVStaking.withdrawUnlocked` needs inter-procedural
value-flow into a callee — the sweep counts findings per
detector over the corpus files, not per audit.)

## Verdicts

- **suppressed** — a round-144, round-163, round-175, round-178,
  round-179, round-180, round-181, round-188, or round-190 narrowing in the detector suppresses
  the pattern, and the corpus test asserts 0 findings. 30 patterns
  (3 from round 144, 10 from round 163, 2 from round 175, 2 from
  round 178 — patterns 24 and 25 — 1 from round 179 —
  pattern 26 — 1 from round 180 — pattern 28 — 6 from
  round 181 — patterns 13, 29, 30, 31, 32, 33 — and 4 from
  round 188 — pattern 35, the cross-file delegation, which
  suppresses only with a file index passed in-process or via
  the round-190 record path, plus patterns 36, 37, 38 — V7,
  V8, R7-entry — and 1 from round 190 — pattern 34, the V9
  fresh-key write). The pre-round-181
  text of this line read "20 patterns (… 11 from round 163 …)":
  that count was wrong — round 163 suppressed 10, not 11, so the
  pre-round-181 total was 19 suppressed and 12 known limitation,
  not 20 and 11. Corrected here.
- **known limitation** — the pattern still flags. The narrowing that
  would suppress it would also suppress true positives (the pattern
  is structurally indistinguishable from a real finding), or it would
  need analysis the detector does not do. The corpus test asserts the
  finding STILL EXISTS (exactly one finding, expected detector,
  expected function) so a future change fails loudly. The coordinator
  decides how these are asserted long-term. 9 patterns.

## The 39 patterns

| # | Source audit | Detector | Pattern (function) | FP reason (per the source doc) | Fixture | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| 01 | Merkl r129 §1 | solidity-access-control | `DistributionCreator.initialize` (L183) | `external initializer` with zero-address checks and a fee bound; the deployed proxy is already initialized so `initializer` cannot fire again, and the implementation's `constructor() initializer {}` blocks direct initialization; front-running init is a deployment-process concern, not an exploitable state of the deployed instance | `01-access-control-distribution-creator-initialize.sol` | **suppressed** (r163 one-shot-init narrowing) |
| 02 | Merkl r129 §1 | solidity-access-control | `DistributionCreator.acceptConditions` (L232) | Public by design and self-service only: writes `userSignatures[msg.sender]` — the caller's own slot, no other address's state, no funds; no privilege is gained | `02-access-control-accept-conditions.sol` | **suppressed** (r163 self-keyed-write narrowing) |
| 03 | Merkl r129 §2 | solidity-tx-origin | `DistributionCreator.hasSigned` whitelist half (L158) | OR-allowlist (`msg.sender` or `tx.origin` whitelisted or signed), documented in the modifier NatSpec; worst case traced through `_pullTokens` is attribution spoofing funded by the attacker's own tokens, not fund loss | `03-tx-origin-has-signed-whitelist.sol` | known limitation |
| 04 | Merkl r129 §2 | solidity-tx-origin | `DistributionCreator.hasSigned` signature half (L160) | Same OR-allowlist as 03: the victim's predeposit is used only with an explicit allowance, otherwise the fallback pulls the full amount from `msg.sender` (the attacker) | `04-tx-origin-has-signed-signature.sol` | known limitation |
| 05 | Merkl r129 §3 | solidity-access-control | `Distributor.initialize` (L179) | `external initializer` with a zero-address check; the deployed proxy is already initialized | `05-access-control-distributor-initialize.sol` | **suppressed** (r163 one-shot-init narrowing) |
| 06 | Merkl r129 §3 | solidity-access-control | `Distributor.disputeTree` (L287) | Permissionless by design; the caller must post `disputeAmount` of `disputeToken` as collateral (`safeTransferFrom` before the `disputer` write — a re-entrant token makes the caller pay twice, not steal); NatSpec documents the mechanism and the DoS consideration | `06-access-control-dispute-tree.sol` | **suppressed** (r163 self-funded-entry narrowing) |
| 07 | Merkl r129 §4 | solidity-rounding | `Distributor._revokeTree` (L499) | `(uint48(block.timestamp) / epochDuration) * epochDuration` floors to the epoch boundary — intentional — and the value is used only in the `TreeUpdated` event ("Last hour"); no funds move on it | `07-rounding-revoke-tree.sol` | **suppressed** (r144 emit-only narrowing) |
| 08 | Merkl r129 §5 | solidity-tx-origin | `Distributor._claim` (L448) | OR-allowlist lets a contract called by the user claim for the user, but the payout cannot be redirected: a non-user caller forces the recipient to the user's own set recipient (falling back to the user); `claimed` is updated before the transfer and the recipient's `onClaim` callback, so a re-entrant callback sees the claim already recorded | `08-tx-origin-distributor-claim.sol` | known limitation |
| 09 | Ethena r138 §1 | solidity-access-control | `EthenaMinting.setDelegatedSigner` (L235) | Self-scoped write: the second mapping key is always `msg.sender`, so a caller can only grant delegation where they themselves are the benefactor; granting a signer is giving away one's own signing authority (documented design), revocable at any time; no caller can delegate for anyone else | `09-access-control-set-delegated-signer.sol` | **suppressed** (r163 self-keyed-write narrowing) |
| 10 | Ethena r138 §2 | solidity-access-control | `EthenaMinting.removeDelegatedSigner` (L241) | Same shape as 09: `delegatedSigner[_removedSigner][msg.sender] = false`; a caller can only clear their own row | `10-access-control-remove-delegated-signer.sol` | **suppressed** (r163 self-keyed-write narrowing) |
| 11 | Ethena r138 §3 | solidity-access-control | `StakedUSDeV2.cooldownAssets` (L95) | The authorization is the ERC20 allowance, which the detector does not model: OpenZeppelin ERC4626 `_withdraw` spends the owner's allowance when caller != owner, and the NatSpec states it ("owner must allowed caller to perform this action"); a caller without an allowance reverts in `_withdraw` | `11-access-control-cooldown-assets.sol` | **suppressed** (r175 allowance-gated narrowing) |
| 12 | Ethena r138 §4 | solidity-access-control | `StakedUSDeV2.cooldownShares` (L111) | Same shape as 11, with the `maxRedeem(owner)` bound check; allowance-gated, same reason | `12-access-control-cooldown-shares.sol` | **suppressed** (r175 allowance-gated narrowing) |
| 13 | Symbiotic r134 §1 | solidity-access-control | `VaultV2.accrueInterest` (L244) | Mints fee shares to FIXED receivers (`managementFeeReceiver`, `performanceFeeReceiver`, `lastProtocolFeeReceiver`), updates `lastUpdate`; a caller cannot direct any mint to themselves; triggering it early only accrues fees owed anyway — permissionless accounting by design | `13-access-control-accrue-interest.sol` | **suppressed** (r181 V3: the `lastUpdate = uint48(block.timestamp)` clock write is state-derived) |
| 14 | Symbiotic r134 §2 | solidity-access-control | `UniversalDelegator.deallocatable` (L100) | Computes a number via a self `staticDelegateCall` and returns it; moves no funds and mutates no state (the call is static) — a read-only accounting helper, permissionless by design | `14-access-control-deallocatable.sol` | **suppressed** (r144 self-call narrowing) |
| 15 | Symbiotic r134 §4 | solidity-unchecked-call | `UniversalDelegator.deallocatable` (L100) | The low-level `address(this).call(...)` return bool is discarded (first tuple element elided), but the failure path is handled downstream: `returnDataInternal` is decoded as `(bool, bytes)` and the inner `success` is checked — on `!success` the function reverts; a failed outer call yields empty or revert-shaped return data, which either fails the decode (revert) or decodes to `success == false` (explicit revert); no silent-continuation path | `14-access-control-deallocatable.sol` (shared with 14) | known limitation |
| 16 | Symbiotic r134 §3 | solidity-access-control | `UniversalDelegator.decreaseLimits` (L340) | Can only ever LOWER the caller's own limits (`absoluteLimitOf[msg.sender].saturatingSub(assets)`, same for `shareLimitOf`); never anyone else's, and `saturatingSub` cannot underflow; adapter self-limiting is the intended use | `16-access-control-decrease-limits.sol` | **suppressed** (r163 self-keyed-write narrowing) |
| 17 | Symbiotic r134 §5 | solidity-access-control | `WithdrawalQueue.requestRedeem` (L103) | The caller transfers their OWN shares in (`safeTransferFrom(msg.sender, address(this), shares)`) and receives a withdrawal NFT (minted to the `receiver` argument, but the shares funding it always come from `msg.sender`); no one else's funds can be spent — permissionless redeem queue by design | `17-access-control-request-redeem.sol` | **suppressed** (r163 self-funded-entry narrowing) |
| 18 | Symbiotic r134 §6 | solidity-access-control | `LiquidLaneAdapter.setReceiver` (L155) | Sets `receiver[msg.sender] = newReceiver` — only the caller's own mapping slot; self-service by design | `18-access-control-set-receiver.sol` | **suppressed** (r163 self-keyed-write narrowing) |
| 19 | Symbiotic r134 §7 | solidity-access-control | `LiquidLaneAdapter.withdrawToAcquire` (L290) | Decrements `acquireBalance[tokenToRedeem][msg.sender]` and transfers the vault asset to `msg.sender`; the balance is credited only in `depositToAcquire`, which requires the caller to be the owner or the market maker and pulls the funds from the caller — a caller can only ever withdraw their own deposited balance, to themselves | `19-access-control-withdraw-to-acquire.sol` | **known limitation** (r163: a bare `-=` on the caller's own slot also forgives the caller's own debt; the withdrawal shape needs a payout-aware rule) |
| 20 | Symbiotic r134 §8 | solidity-access-control | `ThreeFAdapter.onRequestConsumed` (L130) | Access control is present inline, in a form the detector does not model: the caller must be whitelisted (`isWhitelisted(msg.sender) != Whitelisted` reverts), the caller's request contract must hold the vault's asset, the request must be new (`requestIndex[msg.sender] == 0`), and the amounts must sit inside the min/max bounds; only a whitelisted 3F request contract can register | `20-access-control-on-request-consumed.sol` | **suppressed** (r163 self-keyed-write narrowing) |
| 21 | Symbiotic r134 §9 | solidity-access-control | `ThreeFAdapter.finalizeRequest` (L185) | Removes the request from bookkeeping and calls `IThreeFRequest(request).burnAll(address(this), address(this))` — the burn's proceeds go to the adapter itself, never to the caller, so there is no theft path | `21-access-control-finalize-request.sol` | known limitation |
| 22 | Symbiotic r134 §10 | solidity-access-control | `BaseDelegator.setMaxNetworkLimit` (L118) | The first line reverts unless the caller is a registered network (`IRegistry(NETWORK_REGISTRY).isEntity(msg.sender)`), and the subnetwork written is derived from `msg.sender` (`(msg.sender).subnetwork(identifier)`) — a network can only set its OWN subnetwork's limit; inline access control the detector does not model | `22-access-control-set-max-network-limit.sol` | **suppressed** (r144 isEntity narrowing) |
| 23 | Coinbase r178 §detector sweep | solidity-reentrancy | `CrossDomainMessenger.relayMessage` (L209) | Guard-set-before-call: `xDomainMsgSender` is written before the external call (:284), checked before it (:263-266), and reset after (:286); a nested relay hits the `!= DEFAULT_L2_SENDER` branch and is marked failed, never executed | `23-reentrancy-relay-message.sol` | **known limitation** (round 178: no safe narrowing — see `docs/detection-solidity-reentrancy-v1.md`, "Not modeled (round 178)") |
| 24 | Coinbase r178 §detector sweep | solidity-tx-origin | `CrossDomainMessenger.relayMessage` (L277, L303) | Revert-only gas-estimation branches (`if (tx.origin == ESTIMATION_ADDRESS) revert(...)` on the gas-check path and on the failure path); grants no privilege | `24-tx-origin-relay-gas-estimation.sol` | **suppressed** (r178 revert-only deny-list narrowing; pre-fix the fixture yielded 2 findings) |
| 25 | Coinbase r178 §detector sweep | solidity-access-control | `StandardBridge.bridgeERC20` (L194) | `onlyEOA`-guarded caller-funded deposit: tokens are pulled from `msg.sender`, so no other party's funds move | `25-access-control-bridge-erc20-only-eoa.sol` | **suppressed** (r178 onlyEOA guard) |
| 26 | Coinbase r179 §detector sweep | solidity-unprotected-initializer | `FaultDisputeGame.initialize` (L242) | One-shot bool flag: `if (initialized) revert AlreadyInitialized();` at :255 and `initialized = true;` at :307 — the second call reverts exactly as the `initializer` modifier would make it | `26-unprotected-initializer-one-shot-flag.sol` | **suppressed** (r179 one-shot-flag narrowing) |
| 27 | Coinbase r179 §detector sweep | solidity-tx-origin | `PermissionedDisputeGame.initialize` (L75) | `if (tx.origin != proposer()) revert BadAuth();` — falling through requires `tx.origin == proposer`, an allow-list; the OP Stack specification MANDATES exactly this check in permissioned variants, so the shape is known, specified design | `27-tx-origin-permissioned-initialize.sol` | **known limitation** (round 179: the `!=` shape is deliberately still flagged — it is exactly the phishing shape — and the detector cannot know the spec mandates it here) |
| 28 | Agglayer r180 §detector sweep | solidity-unprotected-initializer | `VaultBridgeTokenInitializer.initialize` (L36) | `external onlyInitializing nonReentrant` — OZ `onlyInitializing` reverts on any direct call, so the function is not an entry point; it runs only nested inside a one-shot `initializer`-guarded call (via delegatecall from `__VaultBridgeToken_init`) | `28-unprotected-initializer-only-initializing.sol` | **suppressed** (r180 onlyInitializing narrowing) |
| 29 | Agglayer r180 §detector sweep | solidity-access-control | `AgglayerGER.updateExitRoot` (L87) | If/else-if/else sender gate against two immutable addresses (`bridgeAddress`, `rollupManager`); any other caller hits the final else and reverts — the detector recognizes only `require(msg.sender == ...)` / single if-revert shapes, not a two-branch if/else chain | `29-access-control-ger-update-exit-root.sol` | **suppressed** (r181 branch-chain guard) |
| 30 | Agglayer r180 §detector sweep | solidity-access-control | `AgglayerManager.onSequenceBatches` (L1104) | Registry-lookup gate: `rollupID = rollupAddressToID[msg.sender]; if (rollupID == 0) revert SenderMustBeRollup();` — only a registered rollup reaches the writes, and only its own batches; the detector does not model a mapping lookup as a guard | `30-access-control-manager-on-sequence-batches.sol` | **suppressed** (r181 registry-lookup guard) |
| 31 | Agglayer r180 §detector sweep | solidity-cross-function-reentrancy | `AgglayerBridge.claimAsset` (L562) | Post-call read of `WETHToken` / `gasTokenAddress` / `gasTokenNetwork` / `networkID` where the writer is one-shot `initialize` (`reinitializer(2)` + version-flag check) — after deployment no re-entrant call can change the read values; the detector does not model one-shot writers | `31-cross-function-reentrancy-one-shot-initialize.sol` | **suppressed** (r181 one-shot-writer rule) |
| 32 | Coinbase r178 §detector sweep | solidity-access-control | `StandardBridge.bridgeERC20To` (L217) | Caller-funded deposit through a callee: the entry forwards `msg.sender` as `_from` to `_initiateBridgeERC20`, which pulls (`safeTransferFrom(_from, address(this), ...)`) or burns (`burn(_from, ...)`) from `_from` before the `deposits` write, in the same branch — no other party's funds move | `32-access-control-bridge-erc20-to-cross-call.sol` | **suppressed** (r181 R7-cross) |
| 33 | Coinbase r179 §detector sweep | solidity-unprotected-initializer | `PermissionedDisputeGame.initialize` (L71) | Delegates to `super.initialize()`; the base `FaultDisputeGame.initialize()` is held by the `initialized` flag — re-initialization is impossible through the child either | `33-unprotected-initializer-super-delegation.sol` | **suppressed** (r181 `super.initialize()` delegation) |
| 34 | Lido r145 §1 | solidity-access-control | `Erc4626ExitBook.placeExitRequest` (L95) | The write `vaultOf[id] = vault` stores the vault for a FRESH request id, and the caller must hold and have approved the backing shares (`vault.allowance(msg.sender, address(this))` and `vault.balanceOf(msg.sender)` checks); the freshness lives in `_createRequest` in `ExitBookBase`, another file | `34-access-control-place-exit-request-fresh-id.sol` | **suppressed** (r190 V9 fresh-key rule: the id is minted by a monotonic stored counter, so the write can only create a new slot) |
| 35 | Coinbase r179 §detector sweep | solidity-unprotected-initializer | `PermissionedDisputeGame.initialize` (L71) | Same delegation as 33, but the base `FaultDisputeGame` is in ANOTHER file — the round-181 rule could not resolve it, so the real PDG finding stayed flagged | `35-unprotected-initializer-cross-file-delegation.sol` + `35b-unprotected-initializer-cross-file-base.sol` | **suppressed** (r188 cross-file `super.initialize()` delegation — with a file index passed in-process; r190 adds the record path, so it also suppresses through `record.files` via `runDetector`, and stays flagged without `files` or with a hostile `files` value) |
| 36 | Lido r145 §2 | solidity-access-control | `LidoLendERC4626.settle` (L248) and `fallbackExit` (L335) | The subtrahend `settlingSupplyShares - remainingSupplyShares` is bounded by the budget: the remainder is initialized `R = B` and decremented only by checked `-=` inside the loop, so checked arithmetic keeps `0 <= R <= B`; the budget is a conversion of exactly one entry parameter (`shares`), bounded by `shares <= balanceOf(owner)`, and the settled shares are burned from the owner with an allowance gate | `36-access-control-settle-loop-bounded.sol` | **suppressed** (r188 V7 loop-bounded narrowing) |
| 37 | r181 deferred item (no live instance in the FP sweep) | solidity-access-control | fund call to a sender-bound parameter | A fund call paying a protocol-derived amount to a parameter bound to `msg.sender` at the call site that reached the callee: the recipient denotes the caller by construction, and the amount is computed by the protocol, never caller-chosen; a bare entry parameter is NOT sender-bound, so a payout to one stays flagged | `37-access-control-pay-sender-bound.sol` | **suppressed** (r188 V8 sender-bound narrowing) |
| 38 | r181 deferred item (no live instance in the FP sweep) | solidity-access-control | pull in the entry, write in the callee | The entry pulls payment from the caller into `address(this)` unconditionally, then calls a callee that accumulates (`+=`) the pulled amount into the recipient's slot; the pull dominates the call site. A plain store (`=`) in the callee is NOT covered — that is R7b's territory, gated on a role-exempt payment | `38-access-control-entry-pull-callee-credit.sol` | **suppressed** (r188 R7-entry narrowing) |
| 39 | Lido r145 §3 | solidity-access-control | `LidoLend._accrueInterest` (L695), re-pinned by `supply` / `repay` / `liquidate` / `accrueInterest` | The market id is `keccak256` of the caller-supplied market params (all five fields including the IRM), and the rate comes from an external call to the caller-supplied IRM address, so the strict proof that the written value is protocol-derived fails; the hash-commitment chain (`MarketParamsLib.id()` + `_createMarket` binding `idToMarketParams[id]` under `onlyOwner`) would close it, but that proof needs cross-file `id()` resolution, which the detector does not do | `39-access-control-accrue-interest-irm.sol` | known limitation (r190: the V10 hash-commitment rule closes the four findings on the REAL LidoLend files — the complete `r145-clones/lend` tree proves all four entries — but the fixture honestly still fails: it reproduces the hash and omits the guard and the creation, so there is nothing to bind to; and the 118-file sweep still flags the four, because its Lido bundle lacks `src/interfaces/`, so `id()` resolution fails closed there) |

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

## Narrowings implemented in round 163 (G-12)

Ten more patterns suppressed (01, 02, 05, 06, 09, 10, 16, 17,
18, 20). Four op/function rules in
`src/detection/solidity-access-control.js` plus four guard rules in
`src/detection/sol-guards.js` — full statement in
`docs/detection-solidity-access-control-v1.md`, "Narrowing (round
163, G-12)".

### R1. One-shot initialization is the initializer detector's domain

A function named `initialize` carrying the `initializer` /
`reinitializer` modifier, or requiring a flag false and setting it
true, is skipped by this detector. Safety argument: the
unprotected-initializer detector already flags modifier-less
`initialize` functions and treats the modifier as protection, so
the candidate is not lost — it lives in that detector's domain,
and the round-163 re-run confirms its 2 findings are unchanged.
The name restriction is the load-bearing part: a one-shot flag on
a function NOT named `initialize` is outside that detector's
scope and stays flagged here. This suppresses patterns 01, 05
(and 7 more `initialize` functions in the 118-file set).
Note the change of mind from round 144: the round-144 note
("treating the `initializer` modifier as a guard would suppress
the genuine anyone-can-initialize-once candidate") is about
treating the modifier as an ACCESS-CONTROL guard; R1 does not do
that — it splits the domain between two detectors, and the
residual front-running-init concern is a deployment-process
concern, which the round-129 FP reason itself states.

### R2. A self-keyed state write touches only the caller's own slot

A mapping write whose index contains `msg.sender` (any index
position, directly, or through a callee parameter bound to
`msg.sender` at the call site) is filtered; fund calls are never
filtered by this rule. Safety argument: the write provably
touches only the caller's own slot — a code fact, not intent.
The write is suppressed only in its plain shape: a plain `=`
assignment of a simple value (Identifier or Literal
right-hand side), a `delete` of the slot, or an accumulation
(`+=` / `-=`, or `=` with an arithmetic right-hand side)
whose value derives only from paid ether (`msg.value`), the
slot's own value, protocol state, and literals (coordinator
second pass). An accumulation of a caller-chosen quantity
(`+= amount`, `= <slot> + amount`, `++`) is NOT suppressed —
that is the unprotected-mint-to-self shape, and a mint is
exactly what the detector must keep flagging. One narrow
exception: a call to the saturating-subtraction method on the
slot read itself (`slot = slot.saturatingSub(x)`) can only
lower the caller's own slot (the subtraction floors at zero).
A bare decrement (`-= amount`) is NOT suppressed: decreasing
your own slot is safe for a balance, but the same shape
forgives your own debt, and the detector cannot tell the two
apart — the withdrawal shape (decrease plus a payout to self)
needs a payout-aware rule the detector does not have, so
pattern 19 stays a finding (known limitation). This suppresses
patterns 02, 09, 10, 16, 18, 20 (and, in the
118-file set, Merkl `setClaimRecipient` via `_setClaimRecipient`
and Lido `setAuthorization` / `setDelegate`).
Residual risk, recorded as a coordinator decision: the rule
cannot tell WHAT the slot is. A direct assignment of a raw
quantity (`balances[msg.sender] = amount` with an attacker-chosen
amount) is syntactically identical to a benign self-service
write and is still suppressed — no syntactic rule separates a
quantity parameter from a choice parameter without type
analysis. The accumulation shapes stay flagged, so the mint
blind spot is narrowed to direct assignment, not closed. The
round-144 note named the mint shape as the reason not to
narrow. No recall label covers the mint shape, so measured
recall is unchanged (80.0% overall,
access-control 4/5, re-run in round 163), but the blind spot is
real: if a future corpus label adds a mint-to-self case, this
rule is the first suspect. A value-bounded variant (suppress
only writes derived from the slot's own current value, e.g.
`saturatingSub` / `-=`) would keep `decreaseLimits` /
`withdrawToAcquire` but would NOT suppress `acceptConditions` /
`setDelegatedSigner` / `setReceiver`, whose values are arbitrary
caller-chosen values for the caller's own slot — there is no
syntactic middle path without type/semantic analysis of which
mapping is a balance.

### R7. A direct write in a self-funded entry

A direct state write is filtered when the entry body has a
top-level unconditional `transferFrom` / `safeTransferFrom
(msg.sender, address(this), ...)` statement. Safety argument:
the caller paid for the effect. This suppresses patterns 06
(`disputeTree` posts the dispute stake before the `disputer`
write) and 17 (`requestRedeem` pulls the caller's shares in
before minting the withdrawal NFT). Limits, pinned by tests:
the payment must be top-level (a payment inside an `if` does
not count for R7 — pattern 06's sibling
`increaseTokenBalance` stayed flagged under R7; round 175's
R7b now suppresses it on a different, narrower ground — the
payment branch is role-exempt, see "Narrowings implemented
in round 175" below); fund calls are never filtered (a payout to
`msg.sender` in the same body stays flagged); and the amount
correspondence is NOT verified — a function pulling a nominal
payment while crediting an unrelated party at a favorable rate
would be missed. That shape is an accounting flaw, not a
missing-access-control flaw, and no corpus label carries it.

### R8. Empty-slot deployment fill

A write `M[K] = V` inside `if (V == address(0))`, where V was
loaded from the same slot and freshly deployed (`address(new
X(...))`) inside the branch, is filtered. Safety argument: the
caller can only populate their own parameters' slot with an
equivalent fresh deployment, never overwrite another entry or
plant an arbitrary address. No FP-corpus pattern carries this
shape; it suppresses 2 findings in the 118-file set
(`IrmConfigFactory.getOrDeploy*`).

### Guard-side rules (round 163)

- Sender-check helpers: `require(_isSenderAuthorized(...))` and
  `if (!_isSenderAuthorized(...)) revert` count as guards when
  the helper's BODY compares `msg.sender` with an address (the
  body is examined, not the name). A negated require does not
  count.
- `_checkAuthorized` by name: a bare call counts as a guard only
  when no definition of that name is visible in the file (the
  real definition lives in a base contract in another file); a
  visible same-file definition is judged by its body. The
  name-based set is `REVERTING_AUTH_HELPERS_BY_NAME`, one entry,
  documented like `ROLE_CALLS`.
- `onlyRecoverer` joins the modifier allow-list.
- ecrecover signature: `require(<recovered> == <expected>)`
  counts when the local was assigned from `ecrecover(...)` in
  the same body; a bare `!= address(0)` does not.

Measured effect (118-file set): access-control 44 → 16, total
findings 81 → 53, FP rate 1.49 → 0.98 per 100 invocations;
every other detector unchanged. The round-163 target (≤12)
was missed by 4 — the residual is the `_accrueInterest` write
re-pinning four entries plus the groups in
`docs/detection-solidity-access-control-v1.md`.

## Narrowings implemented in round 175 (G-12)

Two more patterns suppressed (11, 12). Four op rules in
`src/detection/solidity-access-control.js` — full statement in
`docs/detection-solidity-access-control-v1.md`, "Narrowing
(round 175, G-12)".

### R9a. Allowance-gated keyed write (ERC4626 exit)

A direct state write keyed by a parameter P is filtered when
the entry calls OpenZeppelin ERC4626 `_withdraw` /
`_spendAllowance` naming P (the caller argument must denote
the caller), reverts unless a gate quantity stays within
`balanceOf` / `maxWithdraw` / `maxRedeem` of P, and the written
value is exactly a gate quantity or derives only from time and
protocol state. Safety argument: the allowance call reverts
unless the caller is P or approved by P (revert atomicity
covers writes placed before the call), and the bound ties the
credited quantity to what P can actually withdraw. The gate is
name-based (the OZ function lives in another file); a bare
`_withdraw` call to a function DEFINED in this contract never
counts as a gate — the fixtures for patterns 11/12 used to
stub `_withdraw` as an empty in-file function, which
misrepresented the real code (an empty stub enforces nothing),
so the stubs were removed in round 175 and the fixtures now
call the unseen inherited function, exactly like the real
`StakedUSDeV2.sol`. This suppresses patterns 11, 12.

### R9b. Gated aggregate decrement

A `-=` decrement whose subtrahend is a local assigned exactly
once from an external call on a STORED contract is filtered
when the function holding the write is gated on a parameter
carrying an entry parameter (the gate is a `_spendAllowance`
call, or a `super._withdraw` call in a `_withdraw` override).
Safety argument: the amount is whatever the stored protocol
contract reports it did — protocol-determined, not
caller-chosen — and the gate ties the action to the owner's
authorized exit. The stored-target restriction is load
bearing: a call on a caller-chosen target (the
`_accrueInterest` borrow-rate call on `marketParams.irm`)
does NOT count. No FP-corpus pattern carries this shape; it
suppresses the liquid leg of `LidoLendERC4626.fallbackExit`
(the finding re-pins on the settle leg, so the 118-file count
does not drop on this rule alone).

### R7b. Role-exempt conditional self-payment

A write accumulating exactly the quantity Q of a conditional
payment is filtered when the entry body has a top-level `if
(!<role-call>(msg.sender)) <payment>` — or the mirrored
`if (<role-call>(msg.sender)) ... else <payment>` — where the
payment is `transferFrom` / `safeTransferFrom(msg.sender,
address(this), Q)`, and the write (`+= Q`, `= <slot> + Q`,
directly or through a one-hop setter) sits after the `if`.
Safety argument: every path to the write either paid Q or
holds the role; paying Q to credit someone with Q is a gift at
the caller's own expense, and the role branch is trusted the
same way the guard rule trusts the role call. A credit of any
other quantity, a payment in the wrong branch, or a write
before the `if` stays flagged. This suppresses Merkl
`increaseTokenBalance` (no FP-corpus pattern carries it — the
corpus has no Merkl `increaseTokenBalance` fixture).

### R10. Transient restrictive lock

A write to a bool state variable is filtered when the flag is
written exactly twice in the file — plain `= true` then
`= false`, same function and block, only expression statements
between them — and every read of the flag in the file is at
negative polarity (under `!`, or compared equal to `false` /
not-equal to `true`), and no assembly sits in a non-view /
non-pure function or modifier anywhere in the file. Safety
argument: setting such a flag can only ever make a guarded
action revert or skip; it can never enable an action or a
grant. This suppresses Lido `supplyCollateral` (the
`_hookInProgress` flag; no FP-corpus pattern carries it).

Measured effect (118-file set): access-control 16 → 12, total
findings 30 → 26, findings per 100 invocations 0.51 → 0.44;
every other detector unchanged; recall unchanged at 28/28.
The round-154 gap target (access-control ≤12) is met.

## Narrowings implemented in round 178

### onlyEOA joins the access-control guard list

`onlyEOA` joins `ACCESS_MODIFIERS` in `src/detection/sol-guards.js`
(the OP Stack EOA-only modifier; `EOA.isSenderEOA()` is true iff
`msg.sender == tx.origin`, or the sender is an EIP-7702 delegated
EOA). Safety argument: it is a caller-class restriction on the
same basis the list already accepts `onlyWhitelisted`; the finding
it closes (`StandardBridge.bridgeERC20`) is a caller-funded
deposit, so the funding is what makes it safe. Residual risk: an
`onlyEOA`-guarded sensitive function with no other binding would
be missed the same way a broad-whitelist function is. This
suppresses pattern 25. The sibling `bridgeERC20To` carries no
`onlyEOA` and stays flagged (no pattern carries it).

### Revert-only tx.origin deny-list

A `tx.origin == <address>` comparison is excused when it is a
direct-operand `==` in positive position inside an `if` with no
`else` branch and a revert-only consequent
(`collectRevertOnlyTxOriginSites` in
`src/detection/solidity-tx-origin.js`). Safety argument: the shape
is a deny-list — it can only exclude one principal, and falling
through requires `tx.origin` NOT to be that address, which
confers no privilege on any specific originator. `!=`, negated
`==`, membership tests on the originator (`whitelist[tx.origin]
== 0`, pattern 03), else branches, non-revert consequents, and
`require(tx.origin == ...)` all stay flagged. This suppresses
pattern 24 (both sites). Pattern 23 (reentrancy
guard-set-before-call) was examined and NOT narrowed — see
`docs/detection-solidity-reentrancy-v1.md`, "Not modeled (round
178)".

Measured effect: recall unchanged at 29/29; the round-178 sweep
drops 7 → 4 (patterns 24 ×2 and 25 close; pattern 23 and the
three permissionless-by-design access-control findings stay);
the round-177 sweep drops 7 → 6 (the `OptimismPortal2.sol:635`
revert-only finding closes under the tx.origin rule).

## Narrowings implemented in round 179

### One-shot boolean flag in the unprotected-initializer detector

`hasOneShotFlagGuard` in
`src/detection/solidity-unprotected-initializer.js`: an
`initialize()` carrying a top-level `if (<bool state flag>)
revert ...;` before a top-level `<flag> = true;` in the same
body is excused — the second call reverts exactly as the
`initializer` modifier would make it. Safety argument: all
four conditions (bool state variable in this contract, bare
flag identifier in positive position, revert-only consequent
with no else, same identifier, check before set) must hold,
so a broken guard (check without set, set without check, set
before check, nested check or set) stays flagged; the
`require(!<flag>)` idiom and cross-function delegation
(`super.initialize()` holding the flag) are deliberately not
excused. This suppresses pattern 26. The sibling PDG finding
stays flagged (no pattern carries it — no detector change
covers it).

Measured effect: recall unchanged at 29/29; FP unchanged at
26; the round-179 sweep drops 15 → 14 (pattern 26 closes;
pattern 27 and the 13 permissionless-by-design / proof-gated /
self-call findings stay).

## Narrowings implemented in round 180

### onlyInitializing in the unprotected-initializer detector

An `initialize()` whose modifiers include `onlyInitializing`
is excused in `src/detection/solidity-unprotected-initializer.js`:
OpenZeppelin `onlyInitializing` reverts on any direct external
call (`NotInitializing`), so the function is not an entry point
— it runs only nested inside an `initializer`/`reinitializer`-guarded (one-shot) call. This overturns the round-109 pin
that `onlyInitializing` was NOT counted as protection; the
round-180 evidence (VaultBridgeTokenInitializer.initialize,
Agglayer vault-bridge) shows there is no entry point to hide
with OZ semantics. Safety argument: the narrowing applies
only in this detector, only to a function named `initialize`;
`sol-guards.js` still treats `onlyInitializing` as NOT an
access-control guard. Residual risk, stated plainly: the check
is name-based — a contract defining its own non-OZ
`onlyInitializing` with weaker semantics would be missed,
because the detector cannot resolve the modifier body
cross-file. This suppresses pattern 28. Two unit tests pin the
new behavior (the bare shape and the exact
`onlyInitializing nonReentrant` VaultBridgeTokenInitializer
shape); the old round-109 pin test is replaced, not deleted.

Measured effect: recall unchanged at 29/29; FP unchanged at
26 (no `onlyInitializing` initializer in the 118-file set);
the round-180 sweep drops 16 → 15 (pattern 28 closes;
patterns 29, 30, 31 and the 12 permissionless-by-design /
proof-gated / same-shape findings stay).

### Function-type qualifiers in the Solidity parser

`parseType` in `src/detection/sol-parser.js` now consumes
function-type qualifiers — visibility (`internal` /
`external`), mutability (`pure` / `view` / `payable`), and an
optional `returns (...)` — in any order after a function-type
parameter list, and `parseContractPart` dispatches `function
(` to `parseStateVariable` (a state variable of function type,
not a function definition). Before the fix,
`VaultBridgeToken.sol` failed to parse at
`function(address, uint256) internal` (:402) and all 13
detector invocations on the file were skipped — silent
coverage loss. Two new parser tests pin the shapes; suite
46/0 (was 44). See `docs/solidity-parser-v1.md`, "Function-type
qualifiers (round 180)".

## Narrowings implemented in round 181

### Value-flow analysis (`src/detection/sol-value-flow.js`, new module)

A three-valued taint analysis for Solidity values — CONSTANT (a
literal or a pure computation over literals), STATE (depends on
stored state or `block.*`), TAINTED (depends on caller-chosen
input: a parameter, `msg.*`, `tx.*`, a caller-chosen call target
or argument). The analysis runs to fixpoint over a function's
assignments (compound assignments join the local's own taint with
the right-hand side's), traces internal calls with argument-taint
mapping (depth-bounded, cycle-guarded), and treats a computed
mapping index of exactly `msg.sender` as an own-slot key (it can
only select the caller's own slot) while any other key taints the
read. A `super.foo()` call and a call on an unseen base are
tainted (the base body is not here). See
`docs/solidity-value-flow-v1.md` for the full design, including
the deliberate non-closures: a stored read under a caller-chosen
key (`syncQuorumFrontier`, `_accrueInterest`) is tainted, so
value-flow alone cannot close it — a looser bar would also close
`amount = balances[victim]`, a real hole.

### V3 / V4 / V6 in the access-control detector

- **V3** — a plain `=` write whose value is STATE-derived by
  value-flow and whose keys are clean or own-slot is not a
  finding: the caller cannot choose the value being written.
  The bar is STATE, not merely "not tainted": a literal value
  (`totalSupply = 1`, `locked = true`) is a fixed value the
  caller triggers at will, so it stays flagged. `+=` / `-=` /
  `++` / `--` / `delete` are excluded (an accumulation rewrites
  the slot's own value). Suppresses pattern 13 (the
  `lastUpdate = uint48(block.timestamp)` clock write).
- **V4** — the R9b gated `-=` leg generalized: the subtrahend is
  protocol-derived by value-flow, not only a stored-call result.
  The gate requirement is KEPT (a protocol-derived subtrahend
  alone does not make the decrement safe — a caller-chosen key
  could still drain a victim's slot). The bar is STATE: a
  subtrahend of `1` (an internal call returning a literal)
  stays flagged.
- **V6** — a fund call paying `msg.sender` an amount that is
  STATE-derived by value-flow is not a finding: the caller is
  paid exactly what the protocol computed for them. The bar is
  STATE: a fixed literal amount stays flagged. The recipient
  must be bare `msg.sender` (a sender-bound parameter as
  recipient is not recognized).

### Branch-chain guard and registry-lookup guard (`sol-guards.js`)

- **Branch-chain** — the body's first EFFECTIVE statement is
  an if / else-if chain where every test is `msg.sender ==
  <X>` and the final else reverts. Leading variable
  declarations WITHOUT an initializer are skipped (they
  write no state and call nothing — the real Agglayer GER
  `updateExitRoot` carries two before the chain; the first
  version of this guard required the chain to be the
  first statement and left the real finding flagged until
  the r180 sweep exposed it). A declaration WITH an
  initializer is NOT skipped. X must be a literal, a bare
  identifier, or a member access rooted at one — never
  `msg.sender` or `tx.origin` itself, never a parameter,
  and never a local derived from a parameter. Suppresses
  pattern 29.
- **Registry-lookup** — a local loaded from a registry mapping
  keyed by `msg.sender`, then an `if (<local> == 0) revert`
  check, then the local used as a mapping key. Suppresses
  pattern 30.

### One-shot writer in the cross-function reentrancy detector

A writer carrying the `initializer` / `reinitializer` modifier
runs at most once, so it cannot be re-entered during another
function's external call — and if it is publicly callable, the
attacker can call it directly without any reentrancy, so the
pair adds no reentrancy signal. Suppresses pattern 31 (the
fixture now carries the `reinitializer(2)` modifier, matching
the real Agglayer code; a manual version-flag check WITHOUT the
modifier is still not excused — a future extension could reuse
the unprotected-initializer detector's one-shot-flag reasoning
for it).

### `super.initialize()` delegation in the unprotected-initializer detector

An `initialize()` that calls `super.initialize()` is excused
when the same-file base's `initialize()` is itself one-shot
(the `initializer` / `reinitializer` modifier,
`onlyInitializing`, or a one-shot flag guard). Only a same-file
base is resolved; a delegation chain (A -> B -> C) is not
followed. Suppresses pattern 33 (the PDG shape from round 179)
— with a scope note the r179 sweep exposed: the REAL PDG
finding stays flagged, because the base `FaultDisputeGame`
is in ANOTHER file and the detector analyzes one file per
record, so it cannot resolve a cross-file base. Pattern 33's
fixture is the same-file delegation shape the rule covers;
the cross-file case is a pinned limitation, not a covered
shape. The r179 sweep still drops 14 → 13, but the closed
finding is `FaultDisputeGame.resolve` :717 (V3 — both writes
are state-derived), not the PDG delegation.

### R7-cross in the access-control detector (F-03)

A state write in a callee, dominated by a pull from a
sender-bound parameter in the same callee: the entry forwards
`msg.sender` as `_from`, and the callee pulls
(`safeTransferFrom(_from, address(this), ...)` or
`burn(_from, ...)`) before the write, in the same branch. The
pull must dominate the op (a structural dominance check over
the statement tree — a pull in one branch does not cover an op
in the other branch or after the if). The amount correspondence
is NOT verified (the same limitation as R7). Suppresses
pattern 32.

Measured effect (this round, verified by re-running
`scripts/measure-fp.cjs` and `scripts/measure-recall.cjs`
against the r181 baseline): recall unchanged at 29/29; the
118-file FP sweep drops 26 → 24 (access-control 12 → 10,
FP rate 0.44 → 0.41 per 100 invocations), with ZERO new
findings. The two closures are `syncQuorumFrontier` (V3 —
the guardian set is stored state, not a caller parameter;
the design note that said otherwise was corrected by the
sweep, see `docs/solidity-value-flow-v1.md`) and
`withdrawUnlocked` (V6 — the amount derives from a
no-arg storage load plus the caller own slot and
`block.timestamp`; closing it required the no-arg-call
rule, which the first sweep exposed as missing). The rules
that closed 0 of the 12: V4's gated-subtrahend bar has no
instance in the 12 (the `_accrueInterest` shape is
tainted, not protocol-derived), and the guard / one-shot /
delegation / R7-cross rules close findings outside the 12,
on the r178–r180 audit file sets (patterns 29, 30, 31, 32,
33 in this corpus).

## Why the other 8 patterns were NOT narrowed

Each was examined for a minimal narrowing; each fails the test "the
narrowing would also suppress a true positive" or "the narrowing needs
analysis this detector does not do". The groups (updated in round
175 — patterns 11 and 12 left this section when R9a landed; the
initializer, self-scoped-write, and two caller-funded groups left
in round 163; pattern 23 joined in round 178; pattern 27 joined
in round 179; patterns 29, 30, and 31 joined in round 180 and left
in round 181 when the branch-chain guard, the registry-lookup
guard, and the one-shot-writer rule landed; pattern 13 left in
round 181 when V3 landed):

- **tx.origin OR-allowlists (03, 04, 08).** The flagged shape — a
  `tx.origin` comparison alongside a `msg.sender` one — is
  structurally identical to the dangerous shape (a contract called by
  a victim passes via `tx.origin`). The FP reason is impact-scoped
  (attribution only; payout cannot be redirected), which needs
  fund-flow reasoning the detector does not do. Not narrowed.
- **Fixed-receiver burn (21).**
  `finalizeRequest` (21) burns via a request contract and sends
  the proceeds to the adapter itself — suppressing it needs
  fund-flow tracking of where the burn proceeds land. Not
  narrowed.
- **Decode-then-check (15).** Suppressing it needs modeling that the
  bytes bound to a discarded-bool call are `abi.decode`d into
  `(bool, bytes)` and the decoded bool is checked with a revert. That
  is a new data-flow analysis in `solidity-unchecked-call.js`, not a
  minimal narrowing. Not narrowed.
- **Withdrawal-shaped decrement (19).** The flagged shape — a bare
  `-=` on the caller's own slot — is the withdrawal shape here
  (the decrement is matched by a payout to the caller), but the
  same shape forgives the caller's own debt, and the detector
  cannot tell a balance slot from a debt slot. Suppressing only
  the withdrawal needs a payout-aware rule (decrease plus a
  payout to self in the same function), analysis the detector
  does not have. Not narrowed.
- **Guard-set-before-call reentrancy (23).** Three candidate rules
  were examined in round 178 and all three fail on the concrete
  code: the strict rule (every post-call write to a
  guard-set-and-checked variable) fails because
  `successfulMessages` / `failedMessages` are read but never
  written before the call; a per-finding variant would hide the
  branch writes paired with the same call site; a dominance
  variant needs a guard-value proof (`_sender !=
  DEFAULT_L2_SENDER`) the detector cannot do syntactically. See
  `docs/detection-solidity-reentrancy-v1.md`, "Not modeled (round
  178)". Not narrowed.
- **Spec-mandated `tx.origin !=` allow-list (27).** The flagged
  shape — `if (tx.origin != proposer()) revert ...` in a
  permissioned `initialize` — is exactly the phishing shape the
  detector is built to flag (falling through requires `tx.origin
  == proposer`), and suppressing `!=` generally would hide real
  findings. The only thing distinguishing this instance is
  out-of-band knowledge: the OP Stack specification mandates
  this exact check. A narrowing would need a spec-allow-list
  (contract name + function + spec citation), which is a
  per-program exception list, not a detector rule. Not narrowed.

## Proposed narrowings — coordinator decisions

1. **Pattern 22 — add `isEntity` to `ROLE_CALLS`: IMPLEMENTED in
   this round** (see "Narrowings implemented" §3 above). The
   coordinator judged it safe: the guard paths require the role call
   to mention `msg.sender`, and the round-128 precedent
   (`isGovernor` / `isGovernorOrGuardian` for Merkl) accepts
   per-protocol names in this set.
2. **Pattern 20 — accept the `!=` comparison form of a role check in
   an if-revert guard: NOT IMPLEMENTED — and no longer needed for
   this pattern.** Pattern 20 is suppressed in round 163 by the
   R2 self-keyed-write narrowing (all three of its writes are
   keyed by `msg.sender`), not by a guard rule — the whitelist
   check (`isWhitelisted(msg.sender) != Whitelisted`) is now
   moot for this pattern. The `!=`-form rule itself stays
   deferred for the reason recorded in round 144: `if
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
   is recorded here as the design for a future precision round, in
   case a future pattern needs it.

## Real-finding check — none

No pattern turned out to be a missed real finding. Every one of the
33 matches its audit doc's FP verdict with the doc's own stated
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

`npx node --test tests/fp-regression.test.js` — 34 tests (1 fixture
inventory check + 33 pattern cases). The full suite is `npm test`.
