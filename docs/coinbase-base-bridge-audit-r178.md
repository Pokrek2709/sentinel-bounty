# Coinbase / Base bridge audit (round 178, Track C, test-only)

Test-only audit of the inherited bridge bases that round 177 left
at gate level, plus the `v9.0.0` to `v10.0.0` diff for the bridge
core. No submission was made, no program was contacted, no fee
was paid.

## Program

Coinbase (Cantina), bounty
`55316f42-3c5e-4746-9bd0-0f18dcbc344b`. Scope (program text):
"All mainnet contracts deployed by Coinbase are in scope as well
as contracts for Base." Max bounty $5,000,000 (Tier 0 Critical).
Severity scale, payout tiers, and the free-submit verification
are recorded in `docs/coinbase-base-bridge-audit-r177.md`; the
program page was re-read 4 Dec 2026 (150 lines, crawled
2026-12-03 19:12 UTC) and still lists no disclosed findings and
mentions no submission fee or deposit. Rules: no testing on
mainnet or public testnets without authorization — local test /
private fork only. PoC required. Report ideally within 24 hours
of discovery.

## Scope subset chosen (and why)

Round 177 audited the 9 bridge files and verified the inherited
bases only at gate level (modifier bodies, finalize entry
guards). This round audits those bases in full, and diffs the
whole bridge core against `v10.0.0`, the release shipped by
Optimism Upgrade 22.

- **Repo**: `ethereum-optimism/optimism`
- **Pin**: tag `op-contracts/v9.0.0`, commit
  `ba6fcadbc57eb99918c5b0f14f57c72527f531e3` (same pin as round
  177, verified from `git ls-remote`).
- **Files (5, 1,441 lines)**:
  - `packages/contracts-bedrock/src/universal/StandardBridge.sol` (489)
  - `packages/contracts-bedrock/src/universal/CrossDomainMessenger.sol` (475)
  - `packages/contracts-bedrock/src/universal/ERC721Bridge.sol` (197)
  - `packages/contracts-bedrock/src/L1/ResourceMetering.sol` (173)
  - `packages/contracts-bedrock/src/universal/ProxyAdminOwnedBase.sol` (107)
- **Fetch**: `raw.githubusercontent.com` at the tag into
  `~/workspace/sentinel-bounty/r178-fetched/base/v9/`. The three
  base files round 177 already held (`StandardBridge.sol`,
  `ERC721Bridge.sol`, `ProxyAdminOwnedBase.sol`) were re-fetched
  and match byte-for-byte. One path correction:
  `src/universal/ResourceMetering.sol` does not exist at this tag
  (fetch returns `404: Not Found`, recorded as
  `ResourceMetering.universal-404.txt`); the implementation lives
  at `src/L1/ResourceMetering.sol` and that file is the audited
  fifth file.
- **Diff scope**: the same 5 base files plus the 9 bridge files
  from round 177, `v9.0.0` vs `v10.0.0`, fetched the same way
  into `r178-fetched/base/v10/` and `r178-fetched/bridge/v10/`.
  Per-file diffs are in `~/workspace/sentinel-bounty/r178-work/diffs/`.

## Deployed state (read-only on-chain reads, blocks 26551599-26551600)

`cast` against `https://ethereum.publicnode.com` through the
egress proxy, 2026-12-04 ~02:05 WIB (2026-12-03 19:05 UTC).
Proxy runtimes, implementation runtimes, EIP-1967 slots, and
`version()` calls are recorded in
`~/workspace/sentinel-bounty/r178-work/onchain/` (raw `.hex`
files plus `summary.txt`).

| Contract (L1 proxy) | Deployed `version()` | `v9.0.0` source | Implementation |
|---|---|---|---|
| OptimismPortal2 `0x49048044D57e1C92A77f79988d21Fa8fAF74E97e` | 6.0.1 | 6.1.0 | `0x03863ab7f64b733cff85c8ff44a86601c568ca70`, 19,458 bytes, keccak `0x007e6981bad03430b24e2e89367b124a1f52ff7e6184139d5fec3228abbbf333` |
| L1StandardBridge `0x3154Cf16ccdb4C6d922629664174b904d80F2C35` | 2.8.0 | 2.8.2 | `0x61525eaacddb97d9184afc205827e6a4fd0bf62a`, 12,620 bytes, keccak `0x381c6b506f70864df587d73e630df5094aba7594503b07a54d9ed1b5f4850691` |
| L1CrossDomainMessenger `0x866E82a600A1414e583f7F13623F1aC5d58b0Afa` | 2.11.0 | 2.13.0 | EIP-1967 slot `0x0` (ResolvedDelegateProxy, expected); version read through the proxy |
| L1ERC721Bridge `0x608d94945A64503E642E6370Ec598e519a2C1E53` | 2.9.0 | 2.9.1 | `0x74f1ac50eb0be98853805d381c884f5f9abdecf9`, 6,186 bytes, keccak `0x267f3a4afcb34881585b0a5d74d107400ab48909922800aef60733e147757a73` |
| SystemConfig `0x73a79Fab69143498Ed3712e519A88a918e1f4072` | 3.14.0 | 4.3.0 | `0x56ca4f4f5ba9b42d360b48429e8c4a60c5a0795d`, 11,080 bytes, keccak `0x8f2f3085ef0b85c764a113b72dc3845fbfe7652562634d4e3f6983be8399d78a` |

**No deployed L1 implementation matches `v9.0.0`.** Each proxy
was upgraded on its own schedule, from a different release.
Version bracketing against fetched source (files in
`r178-work/version-bracketing/`):

- OptimismPortal2: `v7.0.0` 5.6.1, `v8.0.0` 5.8.0, deployed
  6.0.1, `v9.0.0` 6.1.0 — deployed sits between `v8.0.0` and
  `v9.0.0`.
- SystemConfig: `v6.0.0` 3.13.1, deployed 3.14.0, `v7.0.0`
  3.14.2, `v8.0.0` 4.0.0 — deployed sits between `v6.0.0` and
  `v7.0.0`.
- L1StandardBridge: deployed 2.8.0, `v7.0.0` and `v8.0.0` both
  2.8.2 — deployed predates `v7.0.0`.
- L1CrossDomainMessenger: deployed 2.11.0, `v7.0.0` and
  `v8.0.0` both 2.11.1 — deployed predates `v7.0.0`.
- L1ERC721Bridge: deployed 2.9.0, `v7.0.0` and `v8.0.0` both
  2.9.1 — deployed predates `v7.0.0`.

The three proxy runtimes that share the standard Optimism Proxy
build (portal, L1ERC721Bridge, SystemConfig) hash identically
(2,096 bytes, keccak
`0x7d1cd19d713c8d64bf663f4168250abfbf690dbb6214c25bf757fee383816914`).
L1StandardBridge proxy is 2,513 bytes (keccak
`0x45650c47e96ec9a39f351ffe93dc6e6b3eb77be1b00a1e3dcff1e9a4d72a5e0c`);
L1CrossDomainMessenger proxy is 840 bytes (keccak
`0xe815f49ce39d3fbb884fb0ae7dd2cb641d3f31aa00f30633608e9c3c215cb5ff`).

Base L2 predeploy `version()` reads
(L2CrossDomainMessenger `0x4200000000000000000000000000000000000007`,
L2StandardBridge `0x4200000000000000000000000000000000000010`,
L2ERC721Bridge `0x4200000000000000000000000000000000000014`,
L2ToL1MessagePasser `0x4200000000000000000000000000000000000016`)
were attempted against `https://mainnet.base.org` through the
egress proxy; the endpoint did not respond, so no L2 version was
read. Consequence: the `v9.0.0` pin describes neither the
deployed L1 code nor, as far as this round could read, any
verified L2 code. The findings below are findings about
`v9.0.0` source, and a follow-up round should audit the
actually-deployed per-contract versions.

## Diff `v9.0.0` to `v10.0.0`

### Base files: no change

All four universal base files are byte-identical between the
tags (empty diffs in `r178-work/diffs/base-*.diff`), and the
`ResourceMetering` implementation at `src/L1/` is identical as
well. Every statement in this report about the 5 base files
applies unchanged to `v10.0.0`.

### Bridge files: 6 changed, 3 unchanged

| File | Change | Security-relevant content |
|---|---|---|
| OptimismPortal2 (860 to 1,033 lines) | 237 changed lines | Bridge-hook feature; mutable proof-maturity delay with bounds; `_isUnsafeTarget` narrowing (#24234); refactors |
| L1StandardBridge (353 to 364) | 15 changed lines | Empty `holdERC20` / `restoreERC20` stubs; version 2.8.2 to 2.9.0 |
| L1CrossDomainMessenger (154 to 232) | 82 changed lines | Interop-only `relayUndeliveredMessage` + `syncETHLiquidityPause`; version 2.13.0 to 3.4.0 |
| SystemConfig (590 to 619) | 39 changed lines | Owner-only `setPrivateConfig` (private-chain data); version 4.3.0 to 4.4.0 |
| L2ERC721Bridge (131 to 139) | 20 changed lines | Interface check widened to 3 interface IDs; version 1.10.1 to 1.11.0 |
| L2CrossDomainMessenger (118) | 4 changed lines | Version bump only, 2.4.0 to 2.5.0 |
| L1ERC721Bridge, L2StandardBridge, L2ToL1MessagePasser | 0 changed lines | Unchanged |

### OptimismPortal2 (`OptimismPortal2.v9-v10.diff`)

- **Bridge hook.** New storage: `bridgeHook`,
  `heldDeposits`, `heldWithdrawals`; new events
  `BridgeHookSet` / `BridgeHookRemoved`; `removeHook()` is
  ProxyAdmin-owner-only and the removed hook keeps the value
  it holds; `completeDepositTransaction` and
  `completeWithdrawalTransaction` both unconditionally revert
  with `OptimismPortal_NotBridgeHook()` — stubs that always
  revert until the Portal can hold items. The hook cannot move
  funds through these functions at `v10.0.0`.
- **Proof-maturity delay.** The immutable delay becomes
  mutable storage `proofMaturityDelaySeconds`, settable by the
  ProxyAdmin owner through `setProofMaturityDelaySeconds`
  within immutable `[MIN, MAX]` bounds (constructor reverts on
  zero or inverted bounds); `checkWithdrawal` fails closed on
  a zero delay. The owner can shorten the delay down to MIN —
  a trust change, not a code flaw: the same owner could
  already change delays by upgrading the contracts. Base is
  not in Upgrade 22, so this does not apply to Base's deployed
  portal (version 6.0.1, immutable delay).
- **`_isUnsafeTarget` (#24234).** The bridge and the hook are
  unsafe targets only while a hook is set. This is the
  post-audit fix round 177 verified from the PR diff; the diff
  confirms it lands in `v10.0.0`, and `v9.0.0` has no
  `bridgeHook`, `_l1StandardBridge`, or `_isUsingBridgeHook`
  identifiers.
- **Refactors with identical semantics.**
  `_gameStatus` / `_gameCreatedAt` wrap `status()` /
  `createdAt().raw()`; `_lockETH` / `_unlockETH` wrap the
  lockbox calls; `_isFeatureEnabled` wraps the feature reads.
  ReinitializableBase version 3 to 4; contract version 6.1.0
  to 7.5.1.

### L1StandardBridge (`L1StandardBridge.v9-v10.diff`)

`holdERC20` and `restoreERC20` are added as empty external
functions with no access control and empty bodies. An empty
function moves nothing, so the missing guard has no effect at
`v10.0.0`; the functions are placeholders for the portal's
bridge-hook flow. No other logic changed.

### L1CrossDomainMessenger (`L1CrossDomainMessenger.v9-v10.diff`)

Two new functions, both gated on the INTEROP feature flag,
which Base does not run:

- `relayUndeliveredMessage` reverts unless interop is enabled
  and the chain is unpaused, then requires the caller to be a
  real L1CrossDomainMessenger of a chain in this chain's
  cluster (its portal's SystemConfig names it as that chain's
  messenger, its portal is authorized by this chain's
  ETHLockbox, and it relays a withdrawal from that chain's
  UndeliveredMessageExporter).
- `syncETHLiquidityPause` reverts unless interop is enabled
  and forwards the pause state to the L2 ETHLiquidity
  predeploy.

### SystemConfig (`SystemConfig.v9-v10.diff`)

`setPrivateConfig` is owner-only, stores caller-supplied bytes
under `privateConfig[_chainId][_updateType]`, and emits
`PrivateConfigUpdate`. The contract validates nothing; nodes
of this chain ignore the data (only private-chain nodes
consume it). No effect on this chain's configuration. The
comment on `UNSAFE_BLOCK_SIGNER_SLOT` was reworded to state
that owner-set mapping values cannot reach the slot without a
keccak second preimage.

### L2ERC721Bridge (`L2ERC721Bridge.v9-v10.diff`)

The local-token interface check widens from one interface ID
to three (`_isOptimismMintableERC721` accepts the current,
Bedrock, and pre-Bedrock OptimismMintableERC721 interface
IDs). The `remoteToken()` binding check after it is unchanged,
and finalization still requires a message from the other
bridge, so the wider gate admits older token builds without
admitting a new mint path.

### GasConstants — #24233 (outside the 14 files)

`GasConstants.sol` was fetched at both tags to verify the
relay-gas fix. `L1_RELAY_GAS_CHECK_BUFFER` stays 15,000, with
the comment updated to a measured whole-window cost of 12,438
under Amsterdam. `L2_RELAY_GAS_CHECK_BUFFER` rises 5,000 to
7,500, with the comment recording a measured whole-window cost
of 5,238 under Prague. The measured window is the code between
the `hasMinGas` check and the CALL in `relayMessage`; that code
is unchanged between the tags (base diff empty, L2 messenger
diff version-only), so the 5,238 measurement applies to the
`v9.0.0` code as well. At `v9.0.0` the L2 buffer (5,000) sits
238 gas below the measured window. See "Known issues" for why
this is recorded, not submitted.

## Detector sweep — 65 invocations, 7 findings, 0 errors

13 Solidity detectors x 5 files
(`~/workspace/sentinel-bounty/r178-sweep.py`,
`r178-findings.json`, per-detector JSON in `r178-fetched/`):
reentrancy, access-control, unprotected-initializer, rounding,
tx-origin, weak-randomness, oracle-dependence,
signature-replay, unchecked-call, cross-function-reentrancy,
unchecked-erc20-transfer, digest-scope, fee-cap. Skipped 0,
errors 0. Every finding below has a verdict and a one-line
reason with a file:line pin.

| # | Finding | File:line | Verdict — one-line reason |
|---|---|---|---|
| 1 | `solidity-access-control-e63160f106754eb0` — bridgeERC20 | StandardBridge.sol:194 (guard :105) | FALSE POSITIVE — caller-funded deposit; `onlyEOA` at :105, tokens pulled from `msg.sender` by `safeTransferFrom` (:361) with `deposits` incremented to match (:362). |
| 2 | `solidity-access-control-c14435a25410b9b2` — bridgeERC20To | StandardBridge.sol:217 | FALSE POSITIVE — caller-funded deposit; `_initiateBridgeERC20` pulls from `msg.sender` (:361) or burns `msg.sender`'s tokens (:359); no other party's funds move. |
| 3 | `solidity-reentrancy-1293a2496762f024` — relayMessage | CrossDomainMessenger.sol:285 | FALSE POSITIVE — the guard `xDomainMsgSender` is set before the call (:284) and a nested relay hits the `!= DEFAULT_L2_SENDER` branch (:263-266) and is marked failed, never executed; success asserts `!successfulMessages` before setting (:291-292). |
| 4 | `solidity-access-control-26aca2a8cbe2e92f` — sendMessage | CrossDomainMessenger.sol:178 | FALSE POSITIVE — permissionless by design; sends the caller's own `msg.value` and advances the caller's nonce; no privilege is granted. |
| 5 | `solidity-access-control-ba9c20cd8430a210` — relayMessage | CrossDomainMessenger.sol:209 | FALSE POSITIVE — authorization is `_isOtherMessenger()` (:247 in the first-submission branch) plus the `failedMessages` replay gate (:255-258) and the `successfulMessages` check (:254); permissionless relay is the design. |
| 6 | `solidity-tx-origin-4d0f1b83a6bc293d` — relayMessage | CrossDomainMessenger.sol:277 | FALSE POSITIVE — revert-only gas-estimation branch (`if (tx.origin == ESTIMATION_ADDRESS) revert`), grants no privilege. |
| 7 | `solidity-tx-origin-696e400b49fdf492` — relayMessage | CrossDomainMessenger.sol:303 | FALSE POSITIVE — same revert-only gas-estimation branch on the failure path, grants no privilege. |

Findings #1, #6, #7 were closed by the round-178 detector
narrowings (see `docs/detection-solidity-access-control-v1.md`,
"Narrowing (round 178, onlyEOA)"; `docs/detection-solidity-tx-origin-v1.md`,
"Narrowing (round 178, revert-only deny-list)"): the post-fix
re-run over the same 65 invocations yields 4 findings — exactly
the 4 above minus #1, #6, #7, with no other change. The same
tx-origin narrowing also closes one round-177 finding
(`OptimismPortal2.sol:635`,
`solidity-tx-origin-56910fc021cc3c6b`), taking the round-177
post-fix count from 7 to 6. Finding #2 (`bridgeERC20To`) stays:
unlike `bridgeERC20` it carries no `onlyEOA`, so the narrowing
does not apply to it; it is still a false positive by manual
review (caller-funded deposit).

## Manual review — all 5 files read in full (1,441 lines)

- **StandardBridge**: initiation pulls before accounting
  (`safeTransferFrom` from the caller at :361, then
  `deposits` incremented at :362; mintable tokens are burned
  from the caller at :359 after the pair check). Finalization
  is `onlyOtherBridge` (:111-117) and decrements before paying
  out (`deposits` decremented at :292, then `safeTransfer` at
  :293; mintable tokens are minted at :290 after the pair
  check), so a failed payout reverts the whole finalization
  and the decrement with it. `finalizeBridgeETH` requires
  `msg.value == _amount` (:250), rejects `_to` equal to the
  bridge or the messenger (:251-252), and forwards ETH with a
  `require(success)` (:258-259); a reentrant finalize is
  blocked by `onlyOtherBridge`, and a zero-value reentrant
  deposit moves nothing. `bridgeERC20To` carries no `onlyEOA`
  while `bridgeERC20` does (:194 vs :217) — contracts may
  initiate to a recipient, and the caller still funds the
  deposit. The ERC165 mintable check plus the `remoteToken()`
  pair binding bound every mint to a message the other bridge
  sent after a real deposit or burn on its side.
- **CrossDomainMessenger**: `relayMessage` (:209) checks the
  pause flag, the message version, the v0 legacy hash, then
  the v1 hash that commits to nonce, sender, target, value,
  gas limit, and message. First submission requires
  `_isOtherMessenger()` with `msg.value == _value`
  (:242-243); replay requires `msg.value == 0` and a prior
  failure (:247). The unsafe-target check (:250-252) and the
  `successfulMessages` check (:254) run before the external
  call. The
  gas check (:266) marks the message failed and returns
  instead of executing when gas is short or when
  `xDomainMsgSender` is already set. `sendMessage` (:178)
  encodes the relay call with the versioned nonce and
  increments `msgNonce` in an `unchecked` block (:195-197);
  the counter is `uint240`, so overflow needs 2^240 sends.
  `__CrossDomainMessenger_init` sets `xDomainMsgSender` to the
  default only when the slot is zero (:429-431), so an upgrade
  cannot reset it and open a replay. `baseGas` / `_baseGas`
  account for the relay overhead, the EIP-150 64/63 factor,
  and the EIP-7623 calldata floor.
- **ERC721Bridge**: the base is abstract; `_initiateBridgeERC721`
  is virtual (:186) with the escrow/burn accounting in the
  children, which round 177 reviewed (L1 escrow flag check,
  L2 burn on initiation). The base adds the EOA check on
  `bridgeERC721` (:141) and the zero-recipient check on
  `bridgeERC721To` (:171). No accounting lives in this file,
  so no accounting flaw can live here.
- **ResourceMetering**: the EIP-1559 update in `_metered`
  divides by `targetResourceLimit`
  (`maxResourceLimit / elasticityMultiplier`, :85-86) and by
  `targetResourceLimit * baseFeeMaxChangeDenominator` (:93-94).
  Both divisors are nonzero in every reachable config because
  `SystemConfig._setResourceConfig` requires
  `elasticityMultiplier > 0` and exact divisibility
  (`(max / elasticity) * elasticity == max`, SystemConfig
  :506-529 in the `v9.0.0` clone). The one config the
  invariants admit with a zero divisor is
  `maxResourceLimit == 0`, which makes every deposit revert —
  fail-closed, owner-settable only, and no stronger than the
  pause the owner already controls, so it is a config edge,
  not a finding. `prevBoughtGas` is incremented then checked
  against `maxResourceLimit` (:129-131) with revert on excess;
  `Burn.gas` burns the fee shortfall (:149); `useGas` is
  internal-only (:157); `__ResourceMetering_init` seeds the
  base fee at 1 gwei once (:170).
- **ProxyAdminOwnedBase**: view-only guard helpers.
  `proxyAdmin()` (:46) reads the reserved slot first, then
  falls back to the ResolvedDelegateProxy / AddressManager
  path with a slot-content check for
  `"OVM_L1CrossDomainMessenger"` (:66) and reverts when no
  admin is found (:76). The three asserts compare against
  `proxyAdmin()` / `proxyAdminOwner()` and revert on mismatch
  (:84-104). No state is written anywhere in this file.
- No other candidate survived the read. No PoC was built:
  no candidate survived manual review, so there is nothing to
  reproduce.

## Known issues / duplicate check (searched 4 Dec 2026)

- **L2 relay gas buffer shortfall at `v9.0.0` — real in the
  code, already published, not a new finding.** The `v9.0.0`
  L2 buffer is 5,000 gas while the `v10.0.0` comment records a
  measured whole-window cost of 5,238 under Prague, and the
  code in that window is unchanged between the tags. A relayed
  call that needs exactly its `minGasLimit` can run out of gas
  by up to 238 gas, land in `failedMessages`, and need a
  replay with a higher limit. No funds are lost: the message
  is replayable, and the sender can specify a higher
  `minGasLimit`. This is the relay-gas issue from the Cantina
  U22 audit (Spearbit, 5-17 Nov 2026), fixed in `v10.0.0` by
  raising the buffer to 7,500 and verified by Cantina on
  23 Nov 2026 (Coindaro summary of Upgrade 22, read 4 Dec
  2026). It is therefore a duplicate, not submittable, and no
  PoC was built for it. The U22 report PDF itself could not be
  fetched: `404` at three `raw.githubusercontent.com` paths
  (develop branch and `v10.0.0` tag, `audits/` and
  `packages/contracts-bedrock/audits/`) and the GitHub contents
  API returns `404` for `packages/contracts-bedrock/audits` on
  develop — so the fix verification rests on the `v9` to `v10`
  source diff plus the published summary, not on the PDF text.
- **Cantina CGT review, 17 Nov 2025**: Low 3.1.2, "CGT mode
  strands donateETH funds" — touches
  `OptimismPortal2.donateETH`, not the 5 base files; already
  published, not a new finding.
- **Spearbit review, May 2025**: Low 5.1.3,
  `migrateToSuperRoots()` could accidentally unpause a chain —
  not the base files; the `v9` successor carries
  `_assertNotPaused()`.
- **Spearbit interop review, Mar 2025**: High 5.1.1 / 5.1.2
  and Medium 5.2.1-5.2.3 concern the interop cluster — not the
  base files.
- **Coinbase Cantina program page** (150 lines, re-read 4 Dec
  2026): lists no disclosed findings.

## Not checked / residual

- Deployed bytecode vs source: the full comparison was not
  completed (see checklist). Deployed L1 implementations are
  older than the `v9.0.0` pin, so this report's statements
  about `v9.0.0` source do not describe deployed code
  line-for-line.
- Base L2 predeploy versions were not read (Base RPC did not
  respond through the egress proxy).
- The dispute-game system (`DisputeGameFactory`,
  `AnchorStateRegistry`, `FaultDisputeGame`, `DelayedWETH`),
  `ETHLockbox`, `SuperchainConfig`, `GasConstants` beyond the
  #24233 buffer check, `SafeCall`, `Hashing`, `Encoding`,
  `Burn`, `Arithmetic`, and the L2 predeploys beyond the
  version-read attempt. The `v10`-only features (bridge-hook
  holding, interop relay functions) were reviewed as diffs
  only, never as deployed code — they are not deployed on
  Base.
- `tx.origin` revert-only uses (#6, #7) are a documented
  detector limitation, not a code fix.
- The L2 relay-gas shortfall above is a published known
  issue, not a new finding.

## Scope-completeness checklist

- **Deployed bytecode vs source** — partial. Read-only fetch
  done: 5 proxy runtimes + 4 implementation runtimes with
  keccaks, EIP-1967 slots, and `version()` calls at blocks
  26551599-26551600 (see "Deployed state"). Comparison
  against source not completed: local compilation of the
  monorepo needs building fetched third-party code, which
  failed an execution-risk check in round 177 and was not
  re-attempted this round; no new approval was sought. The
  version reads already prove the comparison would fail
  against the `v9.0.0` pin: every deployed L1 implementation
  is older than `v9.0.0`.
- **Test files swept** — 0 test or mock files swept. Reason:
  the audit scope is the deployed source files; repo test
  files were not swept.
- **Read-only on-chain reads** — block numbers 26551599 to
  26551600; 5 proxy `code` reads, 4 implementation `code`
  reads, 5 EIP-1967 slot reads, 5 `version()` calls on L1
  (values in "Deployed state"); 4 L2 predeploy `version()`
  calls attempted against `https://mainnet.base.org` with no
  response. No other on-chain read was made.
- **Off-chain boundary** — left out: op-node / op-geth
  derivation, dispute-game off-chain actors (challenger,
  proposer), the guardian / Security Council multisigs, the
  Base sequencer and batcher, and Optimism governance. They
  sit outside a source audit of 5 contracts plus a diff.

## Result

**Honestly empty: no confirmed finding.** 7 detector findings,
all false positives with file:line pins above; full manual read
of all 5 files (1,441 lines) produced no additional candidate;
the one real `v9.0.0` weakness found (L2 relay gas buffer,
238 gas short) is a published U22 audit issue, fixed in
`v10.0.0`, and not submittable as new. Nothing is submitted —
test-only round, and there is nothing to submit. The
recommended next round audits the actually-deployed
per-contract versions (portal 6.0.1, L1StandardBridge 2.8.0,
L1CrossDomainMessenger 2.11.0, L1ERC721Bridge 2.9.0,
SystemConfig 3.14.0): fetch each implementation's source at
its deployed version, diff it against `v9.0.0`, and resolve
the L2 predeploy versions once Base RPC responds.
