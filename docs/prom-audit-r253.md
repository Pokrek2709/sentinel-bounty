# PROM audit (round 253, 16 Dec 2026)

One bounded audit round on the user word 16 Dec 2026 15:02 WIB
("Gas"), following the round-252 recon and its ranked order:
bridge + RollupManager + GER configuration and version drift,
Hyperlane warp routes, PROM token, timelock role enumeration.
Local/read-only only: Sourcify/Promscan verified sources, public RPC
`eth_call`/`eth_getCode`/`eth_getStorageAt`/`eth_getLogs` reads,
detector sweep over held source text. No live transaction, no active
probing, no email, no submit.

## Source pinning (closes the round-252 gap)

L1 implementations are Sourcify **exact_match** (creation + runtime):
bridge `PolygonZkEVMBridgeV2`
`0xD42055F1620B57427A39f5899ED2eB53cA88271D`, RollupManager
`PolygonRollupManagerNotUpgraded`
`0xbee50bfb28d21627b17f3ad5fa8a72e4b4eb366a`, GER
`PolygonZkEVMGlobalExitRootV2`
`0x4853fb868476da9e5bb6f8af2ee5fab75070b647`, timelock
`PolygonZkEVMTimelock` `0x8984eeb3958b34907d59c60524c61aba2612ed48`.
PROM token `PROMToken` is Sourcify `match`. The bridge source is the
stock Polygon CDK / Agglayer-family code (Solidity 0.8.20), the same
family audited honestly empty in round 180; no PROM-specific code
drift was found in the own-code files reviewed.

## Configuration reads (live, 16 Dec 2026 ~15:05 WIB)

- Bridge L1: networkID 0, depositCount 191, GER and RollupManager
  pointers match the pinned proxies, gas token unset (ETH), emergency
  state false, 263,310.484 PROM locked (`balanceOf(bridge)` re-read).
- Bridge L2 (Prom): networkID 1, depositCount 259, GER pointer is the
  L2 GER proxy, `polygonRollupManager()` is the zero address (by
  design: emergency activation is L1-only, `onlyRollupManager` in
  `PolygonZkEVMBridgeV2.activateEmergencyState`, source comment states
  L2 emergency is intentionally impossible), gasTokenNetwork 0 with
  gasTokenAddress = the Ethereum PROM token (native-PROM gas origin),
  emergency state false.
- Implementation standalone is `_disableInitializers()`-locked
  (bridge source line 133); RollupManager implementation likewise
  (line 370). No uninitialized-proxy window found.
- RollupManager: rollupCount 1, bridge/GER pointers agree, DEFAULT_ADMIN
  and upgrade-class roles are setup to the timelock in `initialize`
  (reinitializer(2)); admin-class roles (obsolete/create/stop-emergency/
  tweak/fee) and emergency-council roles go to the admin/emergency
  council addresses. Live `hasRole` reads: rollup admin
  `0x75da61d6394497eaed410670d1c0fc34c4b2a06a` (an EOA, `eth_getCode`
  empty) holds EMERGENCY_COUNCIL and STOP_EMERGENCY; trusted sequencer
  `0x62932c83c4a226679c1af67ed46e1871cd0a6b4a` (also an EOA) holds
  neither. Trusted aggregator holder was not pinned this round.
- Emergency path: `PolygonRollupManager.activateEmergencyState` is
  callable by the emergency council without condition, or by anyone
  after the halt-aggregation timeout; it activates emergency on both
  manager and bridge. `PolygonZkEVMTimelock.getMinDelay()` returns 0
  while the rollup is in emergency state (stock upstream design,
  stated in the contract docstring).

## Timelock roles (the one governance observation)

Deployment-block `RoleGranted` logs for the L1 timelock
(block 21070876) plus live `hasRole` confirmation: a single EOA,
`0x423545f72645811e49af907436bfbf0bc4a9a4c2` (empty code, zero
balance at read time), holds **TIMELOCK_ADMIN, PROPOSER, CANCELLER,
and EXECUTOR**; the timelock itself also holds TIMELOCK_ADMIN (stock
OZ behaviour). Rollup admin, sequencer, deployer, and the zero address
hold none of proposer/executor/canceller (zero-address executor check
was rate-limited on one provider and is not claimed). `getMinDelay()`
= 3,600 seconds.

Pre-draft gate verdict: **informational, not a submittable finding.**
Reachable sequence exists (that one key proposes and executes any
ProxyAdmin upgrade after 1 hour, or instantly if emergency state is
active), but the duplicate/design check kills the claim: single-operator
timelock roles are the stock CDK sovereign-deployment shape, PROM
publishes no multisig/timelock claim for this to contradict (unlike
the Maxy r229 and Exponent cases, where a dated official claim made
the discrepancy the finding), and key-compromise centralisation with
no contradicted claim is a design note under the Track C standard.
Recorded here so a future round does not re-derive it. The L2 timelock
role holders were not enumerated (Prom RPC pace); its delay is also
3,600 seconds and its ProxyAdmin ownership matches round 252.

## Hyperlane warp routes

Correction to round 252: the Mailbox is a proxy
`0x5C02157068a52cEcfc98EDb6115DE6134EcB4764` with implementation
`0x81EbEdfc1220BE33C3B9c5E09c1FCab849a392A6`; localDomain 227.
Synthetic USDT `0x7e942605B5028E3B751dBB5Ef8afC5CF85a5A7eD` (supply
93,779,886,233 raw, 6 decimals) and USDC
`0xd9c95e2ad330E11D7Dfa58f18504049f625E955e` are `HypERC20` proxies
whose `mailbox()` is that proxy. Owner of the Mailbox and of both
synthetics is one `TimelockController`
`0xa72F2EAc9e63fA5789DD46871dccE70459e63A9c` with `getMinDelay()` =
86,400 seconds (24 hours) — materially stronger than the CDK
timelock. Default ISM `0xEC340e9e1FA2E646aE9864B43a08Db633596341B`
is unverified on Promscan; its validator set/threshold was not
assessed this round, and canonical-synthetic status remains
unpinned (same-name tokens exist). No mint-authority flaw found:
minting is mailbox-gated stock HypERC20, ownership is timelocked.

## PROM token

`PROMToken` (259 lines, 2019-era SafeMath ERC-20): no mint, burn,
pause, owner, or blacklist functions in the verified source;
`owner()` reverts live; totalSupply re-read 20,000,000 PROM,
18 decimals. Closed cheaply, as predicted. BNB Chain deployment
relationship remains unpublished and was not audited.

## Detector sweep

22 Solidity detectors × 23 own-code files (interfaces/errors
excluded) = **506 invocations, 27 findings, 0 errors, 0 skipped**.
All 27 are false positives, verdict per class:

- access-control ×13: bridge user entry points
  (bridgeAsset/bridgeMessage/bridgeMessageWETH/claimAsset/
  claimMessage/updateGlobalExitRoot — permissionless by design,
  claim safety is the Merkle proof + claimed bitmap), verifyBatches
  ×2 and sequenceForceBatches (proof/sequencer-gated stock CDK),
  PROMToken transfer/transferFrom/increaseApproval/decreaseApproval
  (standard ERC-20 surface).
- unchecked-call ×5: `_permit`, `_safeSymbol`, `_safeName`,
  `_safeDecimals` — return values are checked/decoded with length
  guards in source; detector does not model the pattern.
- weak-randomness ×6: block entropy in initialize/forceBatch paths is
  batch timestamp/sequencing data, not randomness for value.
- tx-origin ×2: `forceBatch` legacy CDK check, stock upstream shape.
- signature-replay ×1: `generateInitializeTransaction` ecrecover is
  the legacy genesis-transaction construction, not a live auth path.

## Verdict

Honestly empty for submittable findings. One informational governance
observation (single-EOA timelock roles, 1-hour delay, emergency
zero-delay by stock design, no contradicted official claim). Not
assessed: L2 timelock role holders, trusted aggregator holder, ISM
validator set/threshold, canonical synthetics, BNB token, sequencer/
aggregator off-chain software, ZK verifier circuit. Recommendation:
park PROM after this round, as round 252 planned; reopen only on a
dated official governance claim, a scope/contract list, or escrow
growth that changes the yield math. Nothing submitted, no email sent.
