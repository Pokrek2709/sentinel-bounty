# Chainlink VRF v2.5 audit — round 192 (test-only, no submit)

**Target:** `smartcontractkit/chainlink-evm`, branch `develop` HEAD,
commit `871514cabfc82f7cd5a44b5e495f82a69052266f` (2026-12-02T15:21:34Z,
"Apply linea mainnet gas estimator settings to the linea-sepolia config (#610)").
**Scope audited:** 19 files / 3,857 lines under `contracts/src/v0.8/vrf/` —
the full VRF v2.5 production surface except L1-fee helpers
(`ArbitrumL1Fees.sol`, `OptimismL1Fees.sol`, `ChainSpecificUtil_v0_8_6.sol`,
`TrustedBlockhashStore.sol`, `BatchBlockhashStore.sol`; see "Not checked").
**Program:** Chainlink on HackerOne. Submission is free for researchers
(HackerOne charges the program, not the researcher — verified from
HackerOne's own pricing page, 5 Dec 2026). Bounty-eligible smart-contract
assets are `chainlink-evm/tree/develop/contracts` and
`staking-v0.1/tree/master/contracts` (HackerOne asset table, snapshot
2026-12-03); the older policy text naming `chainlink/tree/master/contracts`
is stale — that path is marked not eligible for smart-contract reports.
Maximum bounty $100,000 (Critical, cash or LINK — Chainlink's official blog,
"Expanding the Chainlink Bug Bounty Program"). **No severity definitions
are published in the public policy text**; the labels below use common
HackerOne usage, justified per finding, and the program sets the final
severity at submit time. Safe harbor applies. PoC on a private chain is
required; one vulnerability per report; duplicates go to the first
reproducible report.
**Round type:** test-only. Nothing was submitted. Findings are reported to
the operator first; any submit needs the operator's word.

## Result

Four findings, all confirmed by local Foundry proof-of-concept runs:
two Low (F1, F2), one Low availability (F3), one Informational (F4).
No Medium, High, or Critical finding. No funds can be stolen by a third
party in the audited subset. Two further observations (O1–O2) are
recorded so they are not re-raised as findings.

Detector sweep (post-fix): **342 invocations, 13 findings, 0 errors,
0 skipped** — all 13 findings are false positives, listed with verdicts
in §5. Pre-fix, 18 invocations errored on one file
(`VRFCoordinatorV2_5.sol`, parser slice syntax — fixed this round, §6);
those 18 were re-run after the fix and produced 3 findings, all false
positives, listed below.

## F1 (Low) — EOA consumer makes fulfillment revert forever and locks the subscription

**Summary.** A subscription owner can add an address with no code as a
consumer. That consumer can request randomness, and every fulfillment of
its request reverts, so the subscription's pending-request count never
falls and `cancelSubscription`, `removeConsumer`, and `migrate` all revert.
The owner's funds stay locked until the coordinator owner rescues them
with `ownerCancelSubscription`.

**Impact.** One subscription's LINK and native balances are locked for
its owner. Measured in the proof: 100 LINK funded, 0 LINK recoverable by
the owner through any owner-side call; `ownerCancelSubscription` by the
coordinator owner returned the full 100 LINK. No funds move to an
attacker and no other subscription is affected. The trigger needs the
subscription owner's own action (adding a codeless consumer) or a
consumer contract losing its code after requesting.

**Affected code.** `chainlink-evm` commit `871514ca`,
`contracts/src/v0.8/vrf/SubscriptionAPI.sol:431-452` (`addConsumer`,
no code check), `contracts/src/v0.8/vrf/VRFCoordinatorV2_5.sol:355`
(`_callWithExactGas`, `extcodesize(target) == 0` reverts),
`:496-502` (`fulfillRandomWords` deletes the commitment and decrements
`pendingReqCount` only after the callback succeeds),
`:660-680` and `:788-831` (`cancelSubscription`, `removeConsumer`,
`migrate` revert on `PendingRequestExists`).

**Root cause.** `addConsumer` never checks that the consumer address
holds code, while `_callWithExactGas` assumes the callback target holds
code and reverts with empty returndata when it does not. The revert
aborts the whole fulfillment, so the commitment and the pending count
are never cleared, and every owner-side exit path checks that same
pending count first.

**Proof of concept.** Local Foundry project
`r192-work/poc-c1/`, test `testEoaConsumerFulfillRevertsAndLocksSubscription`
in `test/PocC1.t.sol` (5 tests pass, 0 fail). Steps: deploy coordinator
+ LINK mock + feed mock, register the test proving key, create and fund
a subscription with 100 LINK, add an EOA as consumer, request from the
EOA at block 100, advance to block 101. A valid VRF proof (generated
off-chain, verified independently through
`getRandomnessFromProofExternal`) makes `fulfillRandomWords` revert with
empty returndata — the exact signature of the `revert(0,0)` at
`VRFCoordinatorV2_5.sol:355`, not a proof or payment error. After the
revert: `pendingRequestExists` is true, the commitment is still stored,
and `cancelSubscription`, `removeConsumer`, and `migrate` all revert
`PendingRequestExists()`. `ownerCancelSubscription` by the coordinator
owner returns the 100 LINK. Control case with a contract consumer and
identical parameters fulfills, paying 800000000000000000 juels.
Commands (from `r192-work/poc-c1/`):
`~/.foundry/bin/forge test --match-contract PocC1` — 4 passed;
`forge test --match-test testStep1EoaRequestParams` — 1 passed.

**Remediation.** In `addConsumer` (`SubscriptionAPI.sol:431`), revert
when the consumer address holds no code
(`require(consumer.code.length > 0)`), matching the check fulfillment
already performs. Alternatively, let `fulfillRandomWords` clear a
request whose callback target has no code instead of reverting the
whole fulfillment.

**References / duplicate check.** Searched 5 Dec 2026: Dedaub Chainlink
VRF v2 audit (30 Sep 2021, commit `7547b56`) covers VRF v2, not v2.5 —
no EOA-consumer finding. Web search for EOA-consumer fulfill-revert /
`extcodesize` subscription-lock against VRF v2.5 found no prior report
of this finding (closest related item: an independent audit note about
an underfunded third-party consumer whose request never fulfills and
whose subscription cannot be recycled — a consumer-side funding issue,
not the coordinator's missing code check). The VRF v2.5 test suite has
no EOA-consumer test. HackerOne's disclosed-report list is not visible
without login — re-check at submit time.

## F2 (Low) — EOA direct-funding request locks its fee in the wrapper

**Summary.** Anyone can pay for a VRF request through the wrapper from
an externally owned account. Fulfillment of that request always reverts
for the same `extcodesize` reason as F1, and the fee paid stays in the
wrapper with no refund path.

**Impact.** The fee of one request is lost to the requester. Measured in
the proof: 1.094 LINK paid (price 1,094 LINK-juels at 20 gwei, feed
5e15 wei/LINK); two fulfillment attempts both reverted; the wrapper
still held 1.094 LINK. The wrapper owner can withdraw it, so the loss
is the requester's fee, not a theft. The trigger is the requester's own
mistake (requesting from an EOA instead of a consumer contract).

**Affected code.** `chainlink-evm` commit `871514ca`,
`contracts/src/v0.8/vrf/VRFV2PlusWrapper.sol:727`
(`_callWithExactGas`, `extcodesize(target) == 0` reverts),
`:642-665` (`fulfillRandomWords` reverts as a whole),
`:497-531` and `:560-590` (`onTokenTransfer` and
`requestRandomWordsInNative` accept payment from any address).

**Root cause.** The wrapper stores the payer's address as
`callbackAddress` without checking it holds code, while fulfillment
assumes a contract target. Same root mechanism as F1, different entry
point and different locked funds (wrapper fee vs subscription balance),
so it is reported separately with its own proof.

**Proof of concept.** Local Foundry project `r192-work/poc-d/`, test
`test_eoa_request_fulfillment_always_reverts` in
`test/WrapperPoC.t.sol` (4 tests pass, 0 fail). Steps: deploy wrapper +
LINK mock + feed mock + coordinator mock, pay 1.094 LINK from an EOA,
attempt fulfillment twice — both revert with no return data; wrapper
balance stays 1.094 LINK. Control case with a contract consumer
fulfills. Commands (from `r192-work/poc-d/`):
`~/.foundry/bin/forge test` — 4 passed, 0 failed.

**Remediation.** In `onTokenTransfer` (`:497`) and
`requestRandomWordsInNative` (`:560`), revert when the payer holds no
code, so the mistake fails at request time instead of locking the fee.

**References / duplicate check.** Same searches as F1 (5 Dec 2026); no
prior report found. The wrapper test suite has no EOA test.

## F3 (Low, availability) — LINK price of zero makes all wrapper LINK pricing revert

**Summary.** The wrapper divides by the LINK/Native feed price when
pricing a request. If the feed answers zero, every LINK-priced call
reverts with a division-by-zero panic until the owner reconfigures.

**Impact.** The LINK payment path is fully unavailable: `calculateRequestPrice`,
`estimateRequestPrice`, and `onTokenTransfer` all revert. The native
path is unaffected. No funds are lost and no price is miscalculated —
the failure is closed. The trigger needs a trusted-feed failure (answer
0) or an owner misconfiguration (`s_fallbackWeiPerUnitLink == 0`, which
`setConfig` accepts without a `> 0` check).

**Affected code.** `chainlink-evm` commit `871514ca`,
`contracts/src/v0.8/vrf/VRFV2PlusWrapper.sol:670-682` (`_getFeedData`
requires only `weiPerUnitLink >= 0`, so 0 passes), `:481` (division by
`uint256(_weiPerUnitLink)`), `:280` (`setConfig` accepts a zero
fallback price).

**Root cause.** The feed answer is checked for staleness but not for
zero, and the fallback price is not validated at configuration time.
The coordinator already guards this: its LINK payment path reverts
`InvalidLinkWeiPrice` when `weiPerUnitLink <= 0`
(`VRFCoordinatorV2_5.sol`, LINK payment calculation).

**Proof of concept.** Local Foundry project `r192-work/poc-d/`, test
`test_zero_link_price_reverts` (4 tests pass, 0 fail). Steps: set the
mock feed answer to 0, call `calculateRequestPrice` and
`estimateRequestPrice` — both revert `panic: division or modulo by zero
(0x12)`. Commands (from `r192-work/poc-d/`):
`~/.foundry/bin/forge test` — 4 passed, 0 failed.

**Remediation.** Validate `fallbackWeiPerUnitLink > 0` in `setConfig`
(`:280`) and revert with an explicit error in `_getFeedData` when the
feed answer is 0, matching the coordinator's guard.

**References / duplicate check.** Same searches as F1 (5 Dec 2026); no
prior report found.

## F4 (Informational) — Future feed timestamp makes all coordinator LINK fulfillment revert

**Summary.** `_getFeedData` computes `block.timestamp - timestamp`
with checked arithmetic. If a feed round carries a timestamp in the
future, the subtraction underflows and panics, so every LINK-paid
fulfillment reverts until a newer round is published.

**Impact.** LINK fulfillment is unavailable for the duration of the bad
round. Native-payment fulfillment does not read the feed and is
unaffected. No funds are lost. There is no attacker path: the feed is
owner-configured Chainlink infrastructure, not attacker input.

**Affected code.** `chainlink-evm` commit `871514ca`,
`contracts/src/v0.8/vrf/VRFCoordinatorV2_5.sol:617-627`
(`_getFeedData`, line 622 computes the subtraction).

**Root cause.** The staleness check subtracts the round timestamp from
the current time without handling a round timestamp ahead of the
current time.

**Proof of concept.** Local Foundry project `r192-work/poc-c1/`, test
`testFeedFutureTimestampBricksLinkFulfill` (5 tests pass, 0 fail).
Steps: two requests from a contract consumer; set the feed timestamp
to `block.timestamp + 3600`; fulfillment of the second request reverts;
restore a normal feed timestamp and the same fulfillment succeeds with
payment above 0. Commands (from `r192-work/poc-c1/`):
`~/.foundry/bin/forge test --match-contract PocC1` — 4 passed.

**Remediation.** In `_getFeedData`, treat a round timestamp ahead of
`block.timestamp` as stale (fall back to `s_fallbackWeiPerUnitLink`)
instead of subtracting.

**References / duplicate check.** Same searches as F1 (5 Dec 2026); no
prior report found.

## Observations (not findings)

- **O1 — Overpayment is kept, by design.** The wrapper's
  `onTokenTransfer` (`VRFV2PlusWrapper.sol:512`) and
  `requestRandomWordsInNative` (`:571`) require payment at or above the
  price and return no change. Proven (`test_overpayment_kept_no_refund`):
  paying 3x the price leaves the full 3x in the wrapper for the owner
  to withdraw. The normal path (`VRFV2PlusWrapperConsumerBase`) pays
  exactly the quoted price, and no third party can force anyone to
  overpay. Not a vulnerability.
- **O2 — `Callback.requestGasPrice` is written but never read.**
  `VRFV2PlusWrapper.sol:161` declares the field; it is written at
  `:525` and `:584` and read nowhere in the repo (including tests).
  Cost is one wasted SSTORE per request, not a security issue.
- **O3 — The upgradeable consumer base has no coordinator migration
  path.** `VRFConsumerBaseV2Upgradeable.sol:111` stores `vrfCoordinator`
  privately with no setter, unlike `VRFConsumerBaseV2Plus.setCoordinator`.
  After a coordinator migration, an upgradeable consumer must upgrade
  its implementation to point at the new coordinator. Functional
  limitation, not a fund risk.

## 5. Detector findings — every finding with a verdict

Sweep: 18 Solidity detectors × 19 files = 342 invocations, 13 findings,
0 errors, 0 skipped (post-fix; pre-fix state in §6). All 13 are false
positives.

| # | Detector | File:function | Verdict | Reason | Pin |
|---|---|---|---|---|---|
| 1 | solidity-signature-replay | VRF.sol: `_ecmulVerify` | FP | `ecrecover` is a point-multiplication trick, not signature authorization | VRF.sol:298 |
| 2 | solidity-signature-replay | VRF.sol: `_verifyLinearCombinationWithGenerator` | FP | Same as 1: `ecrecover` computes `c*p+s*g` | VRF.sol:461 |
| 3 | solidity-access-control | SubscriptionAPI.sol: `fundSubscriptionWithNative` | FP | Permissionless funding is intended and documented in code | SubscriptionAPI.sol:324 |
| 4 | solidity-access-control | SubscriptionAPI.sol: `createSubscription` | FP | Permissionless creation is intended; unique IDs from a monotonic nonce | SubscriptionAPI.sol:382 |
| 5 | solidity-weak-randomness | SubscriptionAPI.sol: `createSubscription` | FP | `blockhash` only derives the subscription ID; uniqueness comes from `s_currentSubNonce` | SubscriptionAPI.sol:386 |
| 6 | solidity-unchecked-erc20-transfer | SubscriptionAPI.sol: `withdraw` | FP | Return value is checked: `_requireSufficientBalance(LINK.transfer(...))` | SubscriptionAPI.sol:280 |
| 7 | solidity-unchecked-erc20-transfer | SubscriptionAPI.sol: `_cancelSubscriptionHelper` | FP | Return value checked the same way | SubscriptionAPI.sol:491 |
| 8 | solidity-access-control | BlockhashStore.sol: `store` | FP | Permissionless by design; stored value comes from the `BLOCKHASH` opcode, not the caller | BlockhashStore.sol:23-29 |
| 9 | solidity-access-control | BlockhashStore.sol: `storeVerifyHeader` | FP | Header must hash to an already-stored blockhash, so the caller cannot inject an arbitrary hash | BlockhashStore.sol:45-50 |
| 10 | solidity-access-control | VRFCoordinatorV2_5.sol: `requestRandomWords` | FP | Public-by-design entry point; caller must be an active consumer (`InvalidConsumer` otherwise) and pays for its own subscription | VRFCoordinatorV2_5.sol:271,303 |
| 11 | solidity-access-control | VRFCoordinatorV2_5.sol: `fulfillRandomWords` | FP | Permissionless by design; `_getRandomnessFromProof` verifies the VRF proof (registered key + commitment match) before the state write | VRFCoordinatorV2_5.sol:369-425,496 |
| 12 | solidity-unchecked-erc20-transfer | VRFCoordinatorV2_5.sol: `migrate` | FP | Return value IS checked via the helper `_requireSufficientBalance(LINK.transfer(...))`, which reverts on false (`SubscriptionAPI.sol:163-168`); the detector does not recognize helper-wrapped checks — known limitation, see §6 | VRFCoordinatorV2_5.sol:817 |
| 13 | solidity-access-control | VRFV2PlusWrapper.sol: `requestRandomWordsInNative` | FP | Public-by-design direct-funding entry point; requires `msg.value >= price` and records only the caller's own request | VRFV2PlusWrapper.sol:571,583 |

No finding from `VRFConsumerBaseV2Plus.sol`, `BatchVRFCoordinatorV2Plus.sol`,
`VRFTypes.sol`, `VRFConsumerBaseV2Upgradeable.sol`,
`VRFV2PlusWrapperConsumerBase.sol`, `VRFCoordinatorV2_5_Arbitrum.sol`,
`VRFCoordinatorV2_5_Optimism.sol`, `VRFV2PlusWrapper_Arbitrum.sol`,
`VRFV2PlusWrapper_Optimism.sol`, `VRFV2PlusClient.sol`, or any
interface file (0 findings on all 18 detectors each).

## 6. Skill improvement this round

**Parser slice support (fix).** The pre-fix sweep errored on all 18
detectors for `VRFCoordinatorV2_5.sol`: the parser did not accept
Solidity slice syntax (`extraArgs[4:]` at line 232,
`abi.decode(extraArgs[4:], ...)`), failing with
`expected ']' after computed member but found ":"`. The parser now
accepts all four slice forms (`x[a:b]`, `x[a:]`, `x[:b]`, `x[:]`) as a
new `SliceExpression` node, and the value-flow tracer treats a slice
as inheriting its object's taint joined with its bounds. Tests added:
3 parser tests (all four forms, slice inside `abi.decode`, chained
slice-then-index, plain index unchanged) + 1 value-flow test (slice of
a parameter stays tainted; slice of state stays state-derived).
Post-fix re-sweep of the coordinator: 18 invocations, 3 findings (all
FP, #10–12 above), 0 errors. FP re-run unchanged at 21; recall
unchanged at 35/35; suite green.

**Known limitation (not fixed this round).** The
`solidity-unchecked-erc20-transfer` detector does not recognize a
transfer return value checked through a boolean helper
(`_requireSufficientBalance(LINK.transfer(...))` — finding #12 above).
Recognizing helper-wrapped checks needs inter-procedural knowledge of
which helpers revert on false; recorded as a follow-up candidate, not
fixed here because manual review closed the one occurrence.

## 7. Manual review notes (per file, condensed)

- `VRFCoordinatorV2_5.sol` (831): proving-key register/deregister
  owner-only; `setConfig` bounds premium and flat-fee discounts;
  `requestRandomWords` validates consumer, confirmations, gas limit,
  `numWords`; `_callWithExactGas` enforces EIP-150 gas and the
  `extcodesize` check (F1); `_getRandomnessFromProof` requires a
  registered key and an exact commitment match; payment math bounds
  checked (native truncation unreachable: gasPrice uint64 × block gas
  ≤ ~2^89 < 2^96); `migrate` deletes the subscription before external
  calls; `ownerCancelSubscription` is the only pending-request escape.
- `VRF.sol` (602): `ecrecover` point-multiplication trick with
  zero-scalar filtering; `_verifyVRFProof` checks all four points on
  curve; `c` used only through `mulmod`, so an unreduced `c` cannot
  forge.
- `SubscriptionAPI.sol` (525): LINK set once; `recoverFunds` checks
  the internal/external balance invariant; withdraw/cancel zero state
  before external calls; `createSubscription` ID from
  `keccak(sender, blockhash, address, nonce)` with a monotonic nonce.
- `VRFConsumerBaseV2Plus.sol` (176): `rawFulfillRandomWords` only
  from the recorded coordinator; `setCoordinator` owner-or-coordinator.
- `BlockhashStore.sol` (88): `store` from the `BLOCKHASH` opcode;
  `storeVerifyHeader` binds the header hash to a stored blockhash.
- `BatchVRFCoordinatorV2Plus.sol` (79): permissionless relay by
  design; per-item `try/catch`, one failure does not stop the batch.
- `VRFV2PlusWrapper.sol` (746): LINK/native price formulas match the
  coordinator exactly (flat fee, premium, L1 cost); `checkPaymentMode`
  reads byte 35 of the 36-byte V1 extra-args; callback deleted before
  the external call; `s_fulfillmentTxSizeBytes` 772 matches the
  coordinator's fulfillment calldata size.
- L2 variants (22–49 lines each): Arbitrum/Optimism L1-cost overrides
  use actual fulfillment-transaction L1 fees; Optimism mode 0 is
  refused in the wrapper override.
- `VRFConsumerBaseV2Upgradeable.sol` (168): `onlyInitializing` init,
  no zero-address coordinator, 49-slot gap; no coordinator setter (O3).
- `VRFV2PlusClient.sol` (27): 36-byte V1 encoding matches
  `checkPaymentMode`.

## 8. Scope-completeness checklist

- **Deployed bytecode vs source — not fully compared.** The deployed
  Ethereum mainnet coordinator
  (`0xD7f86b4b8Cae7D942340FF628F82735b7a20893a`, from Chainlink docs
  `docs.chain.link/vrf/v2-5/supported-networks`) was checked live at
  block 26558609 through read-only calls: `pendingRequestExists(1)`
  returns `false` and `getActiveSubscriptionIds(0, 10)` returns 10 live
  subscription IDs, matching the pinned interface; deployed code is
  present (48,191 hex chars). A byte-for-byte source comparison was
  not done: Etherscan's V1 API is deprecated and its V2 API requires
  an API key, which this round does not hold. The audit's claims are
  about the pinned source, not about any deployed bytecode.
- **Test files swept — not swept, with reason.** The 15 VRF test files
  (5,066 lines) and 23 test-helper files (4,040 lines) were not run
  through the detectors: they encode intended behavior and mocks, not
  production attack surface. Test files were read where they bear on a
  finding: the known-good VRF proof in `test/VRFV2Plus.t.sol:532` (used
  to validate the PoC proof generator), the fixture setup in
  `test/FixtureVRFCoordinatorV2_5.t.sol:1-120`, and the wrapper tests
  grepped for EOA/overpayment/refund coverage (none found).
- **Read-only on-chain reads — made.** Mainnet coordinator interface
  calls above, block 26558609, via the public RPC
  (`https://ethereum.publicnode.com`). No state-changing call was made.
- **Off-chain boundary — not checked.** The Chainlink node (Go), the
  off-chain VRF proving service, the subscription manager website, and
  operator key management sit outside this audit.

## 9. Not checked

- L1-fee helpers `ArbitrumL1Fees.sol`, `OptimismL1Fees.sol`,
  `ChainSpecificUtil_v0_8_6.sol`, `TrustedBlockhashStore.sol`,
  `BatchBlockhashStore.sol` (read as context only, not swept).
- `src/v0.8/vendor/` (47 files, third-party dependencies).
- The `staking-v0.1` repo (separately bounty-eligible, not fetched).
- All other `contracts/` subsystems (`llo-feeds`, `cre`, `data-feeds`,
  `automation-cre`, `l2ep`, `operatorforwarder`, `payments`, `shared`,
  `v0.6`): out of this round's bounded subset.
- Deployed bytecode vs pinned source, byte-for-byte (see §8).
- HackerOne's private disclosed-report list (not visible without
  login); duplicate status to be re-checked at submit time.
- Live L2 fee values (`l1PricePerByte`, Optimism scalar) — PoCs use
  mocks; live values need an L2 node.
- The Chainlink node, the off-chain proving service, governance, and
  operators.

## 10. Working files

- Fetch + inventory: `r192-work/inventory.md`,
  `r192-work/fetch-log.md`, `r192-work/vrf-prod.txt` (28-file list from
  the first attempt, verified 28/28 present in the fetched tree),
  tarball `r192-work/chainlink-evm-871514cabfc82f7cd5a44b5e495f82a69052266f.tar.gz`.
- Program verification: `r192-work/worker-a-hackerone-chainlink.md`.
- Sweeps: `r192-work/r192-sweep-c.json`, `r192-work/r192-sweep-d.json`,
  `r192-work/r192-coordinator-refix.json`, drivers
  `r192-work/r192-sweep-c.py`, `r192-work/r192-sweep-d.py`.
- Findings: `r192-work/worker-c-findings.md`,
  `r192-work/worker-d-findings.md`.
- PoCs: `r192-work/poc-c1/` (5 tests), `r192-work/poc-d/` (4 tests).
- Measurements: `r192-work/r192-fp.json`, `r192-work/r192-recall.json`.
