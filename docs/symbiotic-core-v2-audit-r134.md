# Symbiotic Core V2 Audit — Round 134 (Track C)

Target: Symbiotic Core V2 (`symbioticfi/core`, tag `v2.0.0`,
commit `327c00585232fa2d6220d102cbef30da0cd32528`).
Program: Cantina, "Symbiotic Bug Bounty",
https://cantina.xyz/bounties/acca29a4-d405-4405-a3b3-8c3feb10d1e3
(live, started 2026-02-01, no end date, total reward pot
$500,000 USD; verified via the public Cantina API
`cantina.xyz/api/v0/bounties`, HTTP 200, on 1 Dec 2026 —
the bounty page itself failed to fetch twice, see below).
Rewards: Critical $100,000–$500,000; High $50,000–$100,000;
Medium $10,000 flat; Low / Informational null.
Rules: submission fee **$10.00 (verified)**; KYC required: true.
Report ASAP (ideally < 24 h), PoC preferred, no disclosure
before permission, first reporter only, known issues from prior
audits excluded. Total findings on the program at check time:
**402** (the round-134 target research recorded 387 — the
duplicate risk has grown since). No finding was submitted in
this round (see Conclusion); the $10 fee means any future
submission needs the user's decision first.
Scope (program group "Core Contracts", 67 assets): VaultV2,
UniversalDelegator, WithdrawalQueue, adapters (AppAdapter,
LiquidLaneAdapter, MorphoVaultV2Adapter, AaveV3Adapter,
EulerAdapter, ThreeFAdapter, RestakingAppAdapter),
AdapterRegistry, ProtocolFeeRegistry, AccountRegistry, Reactor.
Scope nuance, recorded honestly: the program's GitHub source
references pin commit
`3b6add23921d89dc364458b94e1c35bfb6736e27` = **tag 1.0.0 (V1,
Jan 2025)** for the V1 files; the V2 contracts are listed only
through their deployed Etherscan addresses, with no source
links. The fetch below therefore pins tag `v2.0.0` (1 Jul 2026),
the newest Core release, as the V2 source. Reactor is not in
the `symbioticfi/core` repo at v2.0.0 and was not fetched.

## Fetched sources

15 files, all via the approved proxy-aware fetch
(`sentinel fetch --mint-approval/--approve-token --proxy
hatch-egress-proxy:3128`, one approval token per file), each
`fetched: true`, untruncated. All 15 live in
`~/workspace/sentinel-bounty/r134-fetched/` (`.sol` plus one
`.envelope.json` and one `.record.json` per file; fetch script
`~/workspace/sentinel-bounty/r134-fetch.sh`).

| File | Lines | Bytes | Git blob SHA-1 | SHA-256 |
|---|---|---|---|---|
| VaultV2.sol | 505 | 19373 | 59a760f2c393295689036dafdc92f3f4cd67fe6b | c220fcde7be1ae4cfd9413060995b6cdbc0d77f03c7322e56035c916c22ab77e |
| UniversalDelegator.sol | 568 | 19981 | 279900301a8080a52d7b00a9a286f1876a37a02e | cdfe56d8f8329be4d775a83f221280366e868303359e5e0fa0a3344ea7b62cd2 |
| WithdrawalQueue.sol | 177 | 6733 | a2ba64a16eb49d2dc1b43730b9aefd5cb248f6a3 | 414339faebcdbed22d4d8db4d0ba35a3171523bb25f7f7191e6c4bc81b5f8cc7 |
| LiquidLaneAdapter.sol | 542 | 20924 | dc10bf42819d34d1b4bf8fdf94e38abb32f6aa23 | 0cc2b1b4b88a89821ae2441ad437e3c33cf86005d3c4ebae968039522e97c091 |
| AppAdapter.sol | 275 | 10310 | 3b33b20070d3cd5cad5b91a4df58c8fbbf57ca83 | 5ef51dd0537c7343352063a0f001f80aae4643f8afdeef0c43834736c5823357 |
| RestakingAppAdapter.sol | 262 | 10326 | e1f1f36a722d81d10838f103de595d0dba04ad7b | ceb50a10a02335a785a0a7115af58e96aefeec9fdb331e057acdfb7feea4e3d8 |
| MorphoVaultV2Adapter.sol | 145 | 5612 | 69631c983611980416fc49df1cb92f462cf9b63b | 2e4cc0385136cb47383335e0dd2b827a084d1180bfdefea7c1b6c981c5f66780 |
| AaveV3Adapter.sol | 109 | 3819 | 6424c7b7adad2bc3eda88ddf629252290cac744e | cabfb8017ad9de9e8e6290b745eb72a03dcef5b9c228f9271c34a500b51b8d2d |
| EulerAdapter.sol | 132 | 4641 | dd1351cdf10db1c333343a4f9ac4a572d96151f9 | e2d86849fe05cef0e322a8635d6a33413cea1a7bedb205da836b53dac597a27c |
| ThreeFAdapter.sol | 212 | 7687 | 293d8fe009a519b12fbd4a31b8406b65f7c3b261 | de5b90eff9ea5ea6625d8d1d908038a57e3150aa47e8d5c58480be8411b42ab4 |
| Adapter.sol | 123 | 4026 | 6ec8bb6f9671914631a473e5d0e7d45f9647241b | 2e34bb7b4236c44d178fa26c2e3cd870e31774624994ea422f59f16b278705f8 |
| BaseDelegator.sol | 210 | 7245 | 06d6d8bb71c90337c4b5b8eaefb2a6d079688553 | 7fef13fb31ab1529f1824b2917b42f3657f15b1cd86b6c2ff7a910d85a08d6e5 |
| CheckpointsV2.sol | 564 | 19762 | a4c371318afbbe2f0fa3248d6403592d672c0339 | 67db89fb344d559057f858f123ae44ef41789c5ad520922ea002ccf1a8b4d3f2 |
| ProtocolFeeRegistry.sol | 83 | 3120 | 166d8a4e312fe9f162acaca5addb3600f1e061e2 | 5b813a9a4d92833f3c1d1310376215cf3f89708a7aec91766d69d01a232f33aa |
| AdapterRegistry.sol | 29 | 910 | 5e6dc85650079411eaaaf6398ce6748142edc9bc | 52cfe4e7174d47fd7a268446a46a7110a363dc2fa384916e927d16d0179e144f |

Total: 3,936 lines, 144,469 bytes.

Verification status: SHA-256 was verified against the GitHub
contents API (independent channel) for **15/15 files — all
MATCH** (blob SHAs above are the fetched bytes' git blob
hashes, which equal the contents-API blob SHAs on a match).
The Cantina bounty page itself failed to fetch twice via the
sentinel (`HTTP_TIMEOUT`, 5 s then 30 s, one approval token
burned per attempt); the program, scope, rewards, fee, and KYC
were verified through the public Cantina API instead, which
returns more complete data than the HTML page. That is recorded
honestly, not hidden.

## Detector results

150 invocations (10 Solidity detectors x 15 files), run by
`~/workspace/sentinel-bounty/r134-sweep.py` (one
`sentinel detect` call per invocation, with
`--session-id r134-sweep --target-id symbiotic-core-v2
--asset-id <File>` — see the methodology defect below).
Final sweep (after the parser fixes): **10 findings,
0 skipped.** Per-detector output JSONs live beside the sources
in `r134-fetched/` (`<File>.<detector>.json`); the summary is
`~/workspace/sentinel-bounty/r134-findings.json`.

Two earlier sweeps ran in-round while the parser gaps were
being closed: sweep 1 (no session/target/asset ids) reported
0 findings and 71 skipped; sweep 2 (ids added, two parser
fixes in) reported 7 findings and 10 skipped, all 10 skips
being the UniversalDelegator tuple failure. The final sweep
re-ran every invocation from scratch after all four parser
fixes, so its 10 findings / 0 skipped supersede both.

### Methodology defect found and fixed in-round

Findings generated without `--session-id` / `--target-id` /
`--asset-id` fail envelope validation and are recorded as
"skipped", which hid a real finding: in sweep 1 the
WithdrawalQueue access-control finding (`requestRedeem`
writing `totalRequests` with no access control) was silently
counted as a skip. The sweep was fixed to always pass the
three ids. (Round 131's sweep was not affected — it genuinely
had 0 findings.)

## Manual review — all 10 findings are false positives

Every finding was read against its source function. None
survives: each is either permissionless by design (the state
touched is the caller's own, or the value flows to a fixed
receiver, never to the caller) or guarded by an inline check
the detector does not model (a modifier is not the only form
of access control). No PoC was attempted for any of them,
because each is refuted on the code itself.

### 1. VaultV2 `accrueInterest` — access-control — FALSE POSITIVE

`solidity-access-control-e0dc905959c5e30e`. Public, no modifier.
It mints fee shares to the FIXED receivers
(`managementFeeReceiver`, `performanceFeeReceiver`,
`lastProtocolFeeReceiver`), updates `lastUpdate`, and calls
`_updateProtocolFee()`. A caller cannot direct any mint to
themselves; triggering it early only accrues fees that are
owed anyway. Permissionless accounting by design.

### 2. UniversalDelegator `deallocatable` — access-control — FALSE POSITIVE

`solidity-access-control-a4b8479906f23d28`. Public, no modifier.
It computes a number via a self `staticDelegateCall` to
`__deallocateAll` and returns it. It moves no funds and
mutates no state (the call is static). A read-only accounting
helper, permissionless by design. This finding only exists
because the parser fixes in this round finally let the file
parse — it was hidden behind the tuple skip in sweeps 1–2.

### 3. UniversalDelegator `decreaseLimits` — access-control — FALSE POSITIVE

`solidity-access-control-6a327951ab0c666f`. Public,
`nonReentrant`, no role. It does
`absoluteLimitOf[msg.sender] =
absoluteLimitOf[msg.sender].saturatingSub(assets)` (and the
same for `shareLimitOf`): it can only ever LOWER the CALLER's
own limits, never anyone else's, and `saturatingSub` cannot
underflow. An adapter self-limiting is the intended use
(the section header is `PUBLIC FUNCTIONS (ADAPTER)`).

### 4. UniversalDelegator `deallocatable` — unchecked-call — FALSE POSITIVE

`solidity-unchecked-call-5cef887a547351c9`. The low-level
`address(this).call(...)` return bool is discarded (first
tuple element elided), but the failure path is handled
downstream, not ignored: `returnDataInternal` is decoded as
`(bool, bytes)` and the inner `success` is checked — on
`!success` the function reverts (with the inner return data
when present). A failed outer call yields empty or
revert-shaped return data, which either fails the decode
(revert) or decodes to `success == false` (explicit revert).
Every failure path reverts; there is no silent-continuation
path. The detector flags the discarded bool; the code checks
the result one layer down.

### 5. WithdrawalQueue `requestRedeem` — access-control — FALSE POSITIVE

`solidity-access-control-fb11a6a9c75558b2`. Public, no modifier.
The caller transfers their OWN shares in
(`safeTransferFrom(msg.sender, address(this), shares)`) and
receives a withdrawal NFT (minted to the `receiver` argument,
but the shares funding it always come from `msg.sender`).
No one else's funds can be spent. Permissionless redeem queue
by design.

### 6. LiquidLaneAdapter `setReceiver` — access-control — FALSE POSITIVE

`solidity-access-control-7a7d3b1508c17182`. Public, no modifier
(the section header is `PUBLIC FUNCTIONS (PERMISSIONLESS)`).
It sets `receiver[msg.sender] = newReceiver` — only the
caller's own mapping slot. Self-service by design.

### 7. LiquidLaneAdapter `withdrawToAcquire` — access-control — FALSE POSITIVE

`solidity-access-control-5abf0469ba1fc6a5`. Public, no modifier.
It decrements `acquireBalance[tokenToRedeem][msg.sender]` and
transfers the vault asset to `msg.sender`. The balance is
credited only in `depositToAcquire`, which requires the caller
to be the owner or the market maker (when
`marketMakerCanAcquire`) and pulls the funds from the caller
(`safeTransferFrom(msg.sender, ...)`). A caller can only ever
withdraw their own deposited balance, to themselves.

### 8. ThreeFAdapter `onRequestConsumed` — access-control — FALSE POSITIVE

`solidity-access-control-58cc384a0f690efc`. Public,
`nonReentrant`, no role modifier — but access control is
present inline, in a form the detector does not model: the
caller must be whitelisted
(`IThreeFWhitelist(REQUEST_WHITELIST).isWhitelisted(msg.sender)
== Whitelisted`), the caller's request contract must hold the
vault's asset (`asset != IThreeFRequest(msg.sender).asset()`
reverts), the request must be new (`requestIndex[msg.sender]
== 0`), and the amounts must sit inside the min/max bounds.
Only a whitelisted 3F request contract can register.

### 9. ThreeFAdapter `finalizeRequest` — access-control — FALSE POSITIVE

`solidity-access-control-800eee1bfd8a73e4`. Public,
`nonReentrant`, no role (section header: `PUBLIC FUNCTIONS
(PERMISSIONLESS)`). It removes the request from the adapter's
bookkeeping and calls
`IThreeFRequest(request).burnAll(address(this), address(this))`
— the burn's proceeds go to the adapter itself, never to the
caller, so there is no theft path. Residual note (not a
finding): whether premature finalization of a live request
could forfeit yield depends on the external 3F request
contract's `burnAll` semantics, whose source is outside the
fetched Core V2 scope (the `IThreeFRequest` interface is not
in `symbioticfi/core`); no fund-theft path exists on the code
fetched here.

### 10. BaseDelegator `setMaxNetworkLimit` — access-control — FALSE POSITIVE

`solidity-access-control-d51571705ed5831b`. External,
`nonReentrant`, no role — but the first line reverts unless
the caller is a registered network
(`IRegistry(NETWORK_REGISTRY).isEntity(msg.sender)`), and the
subnetwork written is derived from `msg.sender`
(`(msg.sender).subnetwork(identifier)`). A network can only
set its OWN subnetwork's limit. Inline access control the
detector does not model.

## Second pass — manual fund-flow review (no detector)

The core fund flows were read line by line in the fetched
files; no additional candidate finding came out of it.

- **VaultV2 deposit / withdraw / redeem.** `withdraw` and
  `redeem` call `accrueInterest()` first, then refuse to let
  anyone jump the withdrawal queue (`sweepPending() > 0`
  reverts unless the caller IS the queue). `_withdraw` pulls
  only the shortfall over `freeAssets()` from the delegator.
  `_decimalsOffset()` is `SHARES_DECIMALS - asset.decimals()`
  (saturating), set at init — the standard ERC-4626
  first-depositor inflation mitigation — and the fee-share
  math uses the `+ 10 ** offset` / `+ 1` rounding guards
  (lines 192–196). Deposit is whitelist- and limit-gated at
  init (`depositWhitelist`, `depositLimit`).
- **WithdrawalQueue `claim` / `fill`.** `claim` pays only the
  token owner (`ownerOf(tokenId) != msg.sender` reverts) and
  only the claimable amount for that request;
  `fill` redeems at most the pending shares against the
  vault's `withdrawable()` and records the cumulative
  shares-to-assets checkpoint used to price claims. No path
  lets one requester claim another's shares.
- **UniversalDelegator allocation.** Limits are per-adapter
  (`absoluteLimitOf`, `shareLimitOf`, capped by
  `limitOf()` = min of the two); `onDeposit` / `onWithdraw`
  accept only the vault as caller; curator functions
  (`addAdapter`, …) carry their roles.
- **CheckpointsV2** (the library the queue's accounting
  rides on): the ternary at line 382 parses and behaves as
  written; no rounding anomaly was found in the
  shares-to-assets checkpoint math on this read.

## Duplicate check

No candidate finding survived manual review, so there is
nothing to submit and nothing to de-duplicate against the
402 Cantina submissions or the three published V2 audits in
the repo (`audits/Statemind-CoreV2`, `audits/Bailsec-CoreV2`,
`audits/Bailsec-CoreV2Extension`). That check was therefore
not run; it is moot for this round and no claim of novelty is
being made. If a future round produces a PoC-confirmed
candidate on this program, the duplicate check against those
audits and the submission count must run before any submit
decision — and the $10 fee + KYC mean the submit itself still
needs the user's word.

## Parser gaps closed in-round (four)

The Solidity subset parser (`src/detection/sol-parser.js`)
failed on four constructs present in real V2 code; each was
fixed with a unit test (see `docs/solidity-parser-v1.md`):

1. **Named mapping values** — `mapping(address account =>
   bool value)`: round 131 covered named KEYS only. Affected
   VaultV2:85, UniversalDelegator:61, LiquidLaneAdapter:56,
   ThreeFAdapter:48, BaseDelegator:59, AdapterRegistry:15.
2. **Array literals in expressions** — `[uint256(0), 0]` as a
   ternary branch (CheckpointsV2:382): `[` now opens an
   `ArrayExpression` in `parsePrimary`.
3. **Tuple declaration elements** — `(, bytes memory
   returnDataInternal) = address(this).call(...)`
   (UniversalDelegator:101): tuple elements that are
   declarations (type + location qualifier + name) are
   consumed as `VariableDeclarator` nodes.
4. **Empty tuple** — `abi.encodeCall(fn, ())`
   (UniversalDelegator:102): `()` parses as an empty
   `TupleExpression` instead of failing in `parseExpression`.

The tuple-declaration test first asserted the wrong node
shape (an assignment expression); the parser actually
produces a `VariableDeclarationStatement` via the existing
`tryParseTupleDecl` — the test was corrected to the real
shape, and the empty-tuple gap above is what was actually
blocking the file at line 102.

## Conclusion — honestly empty, NO submission

150 detector invocations, 0 skipped, 10 findings, all 10
false positives with written reasons above; the manual
fund-flow second pass found nothing else. **No PoC-confirmed
finding exists, so nothing was submitted to Cantina.**
The $10 submission fee and KYC requirement are recorded for
any future round on this program: a submission would need the
user's decision even if a finding were confirmed. The audit
is complete for the 15 fetched V2 files at tag v2.0.0; the
Reactor contract (in scope, not in the repo) and the external
3F request contract were not audited.
