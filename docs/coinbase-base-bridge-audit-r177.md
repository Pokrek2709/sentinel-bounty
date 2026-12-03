# Coinbase / Base bridge audit (round 177, Track C, test-only)

Test-only audit of the OP Stack Bedrock bridge contracts that
settle Base, at a pinned release tag. No submission was made, no
program was contacted, no fee was paid.

## Program

- **Coinbase (Cantina)**: https://cantina.xyz/bounties/55316f42-3c5e-4746-9bd0-0f18dcbc344b
  — Live since 8 Jul 2025, Cantina-Triaged. Max bounty $5,000,000
  (Tier 0 Critical).
- **Scope (program text)**: "All mainnet contracts deployed by
  Coinbase are in scope as well as contracts for Base."
  Deployed-by-Coinbase mainnet contracts must be in production
  use (not PoC).
- **Free to submit (verified 3 Dec 2026, 23:21 WIB)**: the full
  150-line bounty page mentions no submission fee or deposit
  anywhere; on the Cantina opportunities listing Coinbase is the
  only one of the top 10 programs without a "Deposit required"
  tag. See `~/workspace/bugbounty-defi/free-submit-shortlist-20261203.md`.
- **Severity (program text, quoted verbatim)**:
  - Critical: "Vulnerabilities that can cause complete loss or
    control over critical assets or functions. These are fully
    exploitable by any user, with irreversible, catastrophic
    consequences"
  - High: "substantial financial loss or major disruptions, but
    often require some setup, multiple steps, or favorable timing"
  - Medium: "moderate financial impact or affect non-critical
    features, often exploitable only under certain circumstances
    or by well-informed actors"
  - Low: "minimal or theoretical impact, not easily exploitable"
- **Payouts**: Tier 0 — Critical up to $5,000,000, High up to
  $500,000, Medium up to $50,000, Low discretionary under
  $5,000. Tier 1 — Critical up to $500,000, High up to $50,000,
  Medium up to $5,000, Low under $500.
- **Rules**: no testing on mainnet or public testnets without
  authorization — local test / private fork only. PoC required.
  Report ideally within 24 hours of discovery.

## Scope subset chosen (and why)

Coinbase's scope is the widest of any free program (every
Coinbase mainnet contract plus every Base contract), so one
round takes one bounded, highest-value slice: the **bridge
core** — the contracts that custody and move user funds between
Ethereum and Base. Everything else (cbBTC, smart wallet,
periphery, dispute games, fault-proof VMs) is out of this round.

- **Repo**: `ethereum-optimism/optimism`
- **Pin**: tag `op-contracts/v9.0.0`, commit
  `ba6fcadbc57eb99918c5b0f14f57c72527f531e3` (verified from
  `git ls-remote`; the local clone's HEAD is that commit).
- **Files (9, 2,698 lines)**:
  - `packages/contracts-bedrock/src/L1/OptimismPortal2.sol` (860)
  - `packages/contracts-bedrock/src/L1/L1StandardBridge.sol` (353)
  - `packages/contracts-bedrock/src/L1/L1CrossDomainMessenger.sol` (154)
  - `packages/contracts-bedrock/src/L1/L1ERC721Bridge.sol` (148)
  - `packages/contracts-bedrock/src/L1/SystemConfig.sol` (590)
  - `packages/contracts-bedrock/src/L2/L2StandardBridge.sol` (238)
  - `packages/contracts-bedrock/src/L2/L2CrossDomainMessenger.sol` (118)
  - `packages/contracts-bedrock/src/L2/L2ToL1MessagePasser.sol` (106)
  - `packages/contracts-bedrock/src/L2/L2ERC721Bridge.sol` (131)
- **Why v9.0.0**: the latest release tag at audit time. A newer
  tag exists (`op-contracts/v10.0.0`, shipped by Optimism
  Upgrade 22, governance proposal 1 Dec 2026), but the proposal
  lists OP Mainnet, Ink, Soneium and Unichain for the upgrade —
  Base is not among them — so v9.0.0 is the documented pin for
  Base's bridge. The v10 diff was NOT audited here.
- **Fetch**: partial clone (`--filter=blob:none --no-checkout
  --depth 1 --branch op-contracts/v9.0.0`, sparse checkout of
  `src/L1` + `src/L2`) into
  `~/workspace/sentinel-bounty/r177-clones/optimism-v9/`, plus
  three base files read for gate verification via
  `raw.githubusercontent.com` at the same tag
  (`src/universal/ProxyAdminOwnedBase.sol`,
  `StandardBridge.sol`, `ERC721Bridge.sol`, in
  `~/workspace/sentinel-bounty/r177-fetched/base/`).
  The clone step tripped an execution-risk check; all work after
  it was read-only text viewing plus static analysis of file
  contents as data — no build, no test run, and no git command
  inside the clone; no clone file was copied into any repo.
  A fork PoC against these files would need copied sources, so
  no PoC was built this round (none was needed: no candidate
  survived manual review).

## Deployed state (Base docs, crawled 3 Dec 2026 17:15 UTC)

- **L1 (Ethereum mainnet)**: OptimismPortal
  `0x49048044D57e1C92A77f79988d21Fa8fAF74E97e`,
  L1StandardBridge
  `0x3154Cf16ccdb4C6d922629664174b904d80F2C35`,
  L1CrossDomainMessenger
  `0x866E82a600A1414e583f7F13623F1aC5d58b0Afa`,
  L1ERC721Bridge
  `0x608d94945A64503E642E6370Ec598e519a2C1E53`,
  SystemConfig
  `0x73a79Fab69143498Ed3712e519A88a918e1f4072`.
- **L2 (Base predeploys)**: L2CrossDomainMessenger
  `0x4200000000000000000000000000000000000007`,
  L2StandardBridge
  `0x4200000000000000000000000000000000000010`,
  L2ERC721Bridge
  `0x4200000000000000000000000000000000000014`,
  L2ToL1MessagePasser
  `0x4200000000000000000000000000000000000016`.
- **Admins**: Proxy Admin Owner (L1)
  `0x7bB41C3008B3f03FE483B28b8DB90e19Cf07595c` (Gnosis Safe),
  SystemConfig owner
  `0x14536667Cd30e52C0b458BaACcB9faDA7046E056` (Gnosis Safe).
  The ProxyAdmin-owned guard pattern in the audited code
  resolves to these roles.

## Detector sweep — 117 invocations, 10 findings pre-fix, 7 post-fix, 0 errors

13 Solidity detectors x 9 files
(`~/workspace/sentinel-bounty/r177-sweep.py`,
`r177-findings-before.json` pre-fix,
`r177-findings-after.json` post-fix): reentrancy,
access-control, unprotected-initializer, rounding,
tx-origin, weak-randomness, oracle-dependence,
signature-replay, unchecked-call, cross-function-reentrancy,
unchecked-erc20-transfer, digest-scope, fee-cap.
Skipped 0, errors 0. Every finding below has a verdict and a
one-line reason with a file:line pin.

| # | Finding | File:line | Verdict — one-line reason |
|---|---|---|---|
| 1 | `solidity-access-control-6a11d2ae6879857d` — proveWithdrawalTransaction | OptimismPortal2.sol:483 | FALSE POSITIVE — permissionless by design; write is keyed by the caller (`provenWithdrawals[withdrawalHash][msg.sender]`), validity enforced by dispute-game checks (:412-433) + merkle proof (:469-478), payout goes to `_tx.target` on finalize. |
| 2 | `solidity-access-control-b67eb55b6463b577` — finalizeWithdrawalTransaction | OptimismPortal2.sol:610 | FALSE POSITIVE — permissionless by design; `checkWithdrawal` (:671-709) requires proven + mature + valid game + not finalized; payout to `_tx.target`. |
| 3 | `solidity-access-control-a57744df3bce2bc1` — migrateToSharedDisputeGame | OptimismPortal2.sol:564 (guard :540) | FALSE POSITIVE — closed by the round-177 fix: `_assertOnlyProxyAdminOwner()` at :540. |
| 4 | `solidity-access-control-f60e2631ad6dc2a7` — finalizeWithdrawalTransactionExternalProof | OptimismPortal2.sol:610 | FALSE POSITIVE — same as #2; permissionless finalization gated by `checkWithdrawal`. |
| 5 | `solidity-access-control-3426ce0177680acd` — deleteProvenWithdrawal | OptimismPortal2.sol:725 | FALSE POSITIVE — documented permissionless (:709-710, "both conditions checked here are permanent"); only deletes proofs whose game is CHALLENGER_WINS or blacklisted (:718-723), which can never finalize. |
| 6 | `solidity-tx-origin-56910fc021cc3c6b` — finalizeWithdrawalTransactionExternalProof | OptimismPortal2.sol:635 | FALSE POSITIVE — revert-only gas-estimation branch (`if (!success && tx.origin == ESTIMATION_ADDRESS) revert GasEstimation()`), grants no privilege. |
| 7 | `solidity-access-control-a181235ed8332990` — finalizeBridgeERC721 | L1ERC721Bridge.sol:110 (modifier :97) | FALSE POSITIVE — closed by the round-177 fix: `onlyOtherBridge` at :97 (body verified at `ERC721Bridge.sol:64-70`). |
| 8 | `solidity-access-control-13fc2542b4980d82` — setFeature | SystemConfig.sol:564 (guard :534) | FALSE POSITIVE — closed by the round-177 fix: `_assertOnlyProxyAdminOrProxyAdminOwner()` at :534. |
| 9 | `solidity-rounding-57eec07fac1597ec` — _setResourceConfig | SystemConfig.sol:520 | FALSE POSITIVE — division-before-multiplication sits inside a `require(... == maxResourceLimit)` precision-loss invariant (:519-523); it asserts, it does not compute a value. |
| 10 | `solidity-access-control-0cf2ab168b8a1d09` — initiateWithdrawal | L2ToL1MessagePasser.sol:90 | FALSE POSITIVE — permissionless by design; records the caller's own withdrawal (`sender: msg.sender`, `value: msg.value`, :79-88); funds move on L1 only after proof + finalization to `_tx.target`. |

Findings #3, #7, #8 were closed by the round-177 detector
narrowings (see `docs/detection-solidity-access-control-v1.md`,
"Narrowing (round 177, OP Stack guards)"): the post-fix
re-run over the same 117 invocations yields 7 findings —
exactly the 7 above minus #3, #7, #8, with no other change.

## Manual review — all 9 files read in full (2,698 lines)

- **OptimismPortal2**: prove path validates the dispute game
  (proper + respected + not challenger-wins, :412-433), the
  output root (:437-448), and the merkle inclusion proof
  (:469-478) before writing a caller-keyed proof (:483);
  finalization re-checks everything in `checkWithdrawal`
  (:671-709), marks finalized before the external call
  (:610), sets `l2Sender` before and resets it after the
  call (:618/:630) as the reentrancy guard, blocks unsafe
  targets (:846-849 — portal + lockbox only; the v10
  bridge-hook check does not exist at v9), meters deposits
  (gas floor :769, calldata cap :777, EOA aliasing
  :784); `depositTransaction` forwards `msg.value`
  into the lockbox; `migrateLiquidity` and
  `migrateToSharedDisputeGame` are ProxyAdmin-owner-only
  (:505, :540) with `_assertNotPaused()` on migration
  (:537); `donateETH` (:381-383) is an intentional empty
  sink.
- **L1StandardBridge / L2StandardBridge**: deposits are
  caller-funded (`_initiateBridgeETH/ERC20` in the base);
  `finalizeETHWithdrawal` / `finalizeERC20Withdrawal`
  delegate to `StandardBridge.finalizeBridgeETH/ERC20`,
  both carrying `onlyOtherBridge`
  (`StandardBridge.sol:239-248`, `:272-283`; modifier body
  `:111-117`); `initialize` is ProxyAdmin-owner-only
  (L1 :112, L2 :74); `receive` / `depositETH` /
  `withdraw` are `onlyEOA`.
- **L1/L2CrossDomainMessenger**: relay authorization lives
  in the base `CrossDomainMessenger.relayMessage`, keyed
  on the in-file `_isOtherMessenger` overrides (L1
  :136-138 — `msg.sender == portal &&
  portal.l2Sender() == otherMessenger`; L2 :100-102 —
  `undoL1ToL2Alias(msg.sender) == otherMessenger`);
  `_isUnsafeTarget` blocks the messenger and portal /
  message passer as targets; `_sendMessage` routes
  through the portal deposit (L1) or the message passer
  (L2).
- **L1/L2ERC721Bridge**: `finalizeBridgeERC721` carries
  `onlyOtherBridge` on both sides (L1 :97, L2 :65);
  L1 checks escrow (`deposits[...] == true`, :103-107)
  before releasing; L2 checks the token interface and the
  remote-token binding (:72-77) and burns on initiation
  (:118).
- **SystemConfig**: every setter except `setFeature` is
  `onlyOwner`; `setFeature` is ProxyAdmin-or-owner
  (:534); `initialize` is ProxyAdmin-or-owner (:219);
  `_setResourceConfig` enforces the config invariants
  (:506-529).
- **L2ToL1MessagePasser**: `initiateWithdrawal` records
  the caller's own message hash (:78-99); `burn` is
  documented anyone-callable and destroys value rather
  than moving it (:68-76).
- No other candidate survived the read. The fund-flow
  logic that lives in inherited bases (`StandardBridge`,
  `CrossDomainMessenger`, `ERC721Bridge`) was verified
  only at the gate level (modifier bodies, finalize
  entry guards) — see "Not checked".

## Known issues / duplicate check (searched 3 Dec 2026)

- **Cantina CGT review, 17 Nov 2025** (commit `1f888ede`,
  report `report-cantinacode-optimism-1031.pdf`): Low 3.1.2,
  "CGT mode strands donateETH funds" — touches
  `OptimismPortal2.donateETH` (:381-383), already published;
  not a new finding, not submittable.
- **Spearbit review, May 2025** (commit `54c19f..`,
  `2025_05-Upgrade16-Spearbit.pdf`): Low 5.1.3,
  `migrateToSuperRoots()` could accidentally unpause a
  chain — the v9 successor `migrateToSharedDisputeGame`
  carries `_assertNotPaused()` (:537); the reviewed shape
  is mitigated in the audited code.
- **Spearbit interop review, Mar 2025**
  (`2025_03-Interop-Contracts-Spearbit.pdf`): High 5.1.1 /
  5.1.2 and Medium 5.2.1–5.2.3 concern the interop cluster
  (upgrade-block DOS, deterministic-address token theft,
  flash-minted native token) — different scope from the 9
  bridge files audited here.
- **Cantina U22 audit, 5–17 Nov 2026**
  (`2026_11-U22-Cantina.pdf`, governance proposal 1 Dec
  2026): covers the `op-contracts/v10.0.0` diff, not the
  v9 bridge core. Its two post-audit fixes were checked:
  #24233 (relay gas buffer) and #24234 (L1StandardBridge
  withdrawal gate, "prevents ETH from getting locked").
  #24234 was verified from the PR diff: it narrows
  `OptimismPortal2._isUnsafeTarget` on the v10 branch so
  the L1StandardBridge is unsafe only while a bridge hook
  is set — the v9.0.0 code has no `bridgeHook`,
  `_l1StandardBridge`, or `_isUsingBridgeHook`
  identifiers at all, so the fix does not apply to the
  audited version. The v9 `_isUnsafeTarget` (:846-849)
  already allows bridge-targeted withdrawals, matching
  the fix's end state.
- **Coinbase Cantina program page** (150 lines, read 3 Dec
  23:21 WIB): lists no disclosed findings.

## Not checked / residual

- Inherited base logic beyond the gate level:
  `StandardBridge` (deposit/finalize accounting),
  `CrossDomainMessenger` (`relayMessage`, gas checks),
  `ERC721Bridge` (initiation accounting),
  `ResourceMetering`, `ProxyAdminOwnedBase` (beyond the
  three assert bodies verified), the dispute-game system
  (`DisputeGameFactory`, `AnchorStateRegistry`,
  `FaultDisputeGame`, `DelayedWETH`), `ETHLockbox`,
  `SuperchainConfig`, and the L2 predeploys not in the 9
  files. The finalize accounting in `StandardBridge` is
  the largest unverified surface — it is the recommended
  follow-up round, together with a v9 → v10 diff for the
  9 files.
- `tx.origin` revert-only use (#6) is a documented
  detector limitation, not a code fix (see the
  tx-origin doc).
- The `donateETH` CGT stranding above is a published
  known Low, not a new finding.

## Scope-completeness checklist

- **Deployed bytecode vs source** — not compared. Reason:
  compiling the monorepo would require building fetched
  third-party code, which failed an execution-risk check
  this round; comparison is deferred pending user
  approval. (The deployed L1 contracts are proxies; a
  comparison would also need the current implementation
  addresses.)
- **Test files swept** — 0 test or mock files swept.
  Reason: the audit scope is the 9 deployed source files;
  repo test files were not swept. Tests were read only
  where they bear on a finding (the #24234 test changes,
  for the duplicate check).
- **Read-only on-chain reads** — no on-chain read was
  made. Deployed addresses above come from Base docs
  (`docs.base.org/specifications/reference/base-contracts`,
  crawled 3 Dec 2026 17:15 UTC), not from an RPC call.
- **Off-chain boundary** — left out: op-node / op-geth
  derivation, dispute-game off-chain actors (challenger,
  proposer), the guardian / Security Council multisigs,
  the Base sequencer and batcher, and Optimism
  governance. They sit outside a source audit of 9
  contracts.

## Result

**Honestly empty: no confirmed finding.** 10 detector
findings, all false positives (3 closed by the round-177
detector narrowings, 7 dismissed by manual review with
file:line pins above); full manual read of all 9 files
(2,698 lines) produced no additional candidate. Nothing
is submitted — report-first, and there is nothing to
submit. The Coinbase program stays open as a free-submit
target; the recommended next round audits the inherited
bridge bases (`StandardBridge`, `CrossDomainMessenger`)
plus the v9 → v10 diff for these 9 files.
