# Agglayer audit (round 180, Track C, test-only)

Test-only audit of the Agglayer bridge system (Polygon Labs) —
the 11 deployed contracts of the Cantina program. No submission
was made, no program was contacted, no fee was paid.

## Program

Agglayer (Cantina), program
`3aaad22b-52ee-4bb2-bed2-4be53b0993cc`. Scope (Polygon docs):
"Platform: Cantina, Scope: Agglayer smart contracts, Rewards:
Up to $250,000". Reward tiers (ooosec mirror of the program
page): Critical $250,000 / High $10,000 / Medium $2,000.
Severity: "Please refer to the default severity
classification" (Cantina default). Rules (program text via
the mirror): PoC required, local fork only. Report ideally
within 24 hours of discovery.

## Deposit verification (first-real-fetch gate, 4 Dec 2026)

The deposit tag could NOT be confirmed directly from Cantina,
and the verdict is recorded honestly as "no evidence of a fee
anywhere", not "confirmed free" (unlike Coinbase in round
177, where the program page itself showed no deposit tag):

- Cantina Opportunities page, fetched live 4 Dec ~03:20 WIB
  (HTTP 200, 581 KB): 10 programs listed, Agglayer mentioned
  0 times; Coinbase the only program WITHOUT a "Deposit
  required" tag (the other 9 carry it). No pagination or
  load-more control exists on the page.
- Cantina program page
  (`cantina.xyz/code/3aaad22b-52ee-4bb2-bed2-4be53b0993cc/overview`,
  linked from the Polygon docs): login-gated — HTTP 307 to
  `/login`; the text fetch also fails upstream. The deposit tag
  cannot be verified there without an account.
- ooosec mirror of the program policy
  (`ooosec.com/programs/agglayer`, 108 lines, crawled 3 Dec
  20:21 UTC, read in full): reward tiers, report via
  Spearbit/Cantina, PoC required — 0 mentions of "Deposit
  required" or any fee.
- bugbounty.fyi (updated 3 Dec 2026): 1 public program,
  Cantina, max $250,000, 11 targets, Status Open — 0 mentions
  of deposit or fee.
- Polygon docs (`docs.polygon.technology`, bug-bounty page):
  "Platform: Cantina, Scope: Agglayer smart contracts,
  Rewards: Up to $250,000" — no fee language.

Decision: proceed test-only. The audit itself never pays
anything; a deposit would matter only at the submit step,
which stays report-first and needs the user's word — at that
point the deposit tag is re-checked. If the program turns out
to require a deposit, the fallback target is Chainlink on
HackerOne (free, scope
`github.com/smartcontractkit/chainlink/contracts` + staking).

## Scope — 11 addresses, 8 unique implementations

Deployed versions read on-chain (read-only `version()` /
`version` constant, RPC `https://ethereum.publicnode.com`,
block 26551991) with `scripts/check-deployed-versions.cjs`
(config `r180-deployed-versions.json`). **11/11 MATCH, 0
unread** — unlike rounds 178/179, there is no mismatch: the
audit uses the Etherscan-verified source, which is exactly
the deployed code (version constants in the source match the
on-chain reads).

| Proxy / contract | Implementation | `version()` on-chain |
| --- | --- | --- |
| 0x2a3DD3EB832aF982ec71669E178424b10Dca2EDe (Agglayer Unified Bridge) | AgglayerBridge 0x66e0120e3c965552a89acc37b03f762624bac5ad | v1.1.0 |
| 0x5132A183E9F3CB7C848b0AAC5Ae0c4f0491B7aB2 (Polygon zkEVM Proxy) | AgglayerManager 0x15caf18ded768e3620e0f656221bf6b400ad2618 | v1.0.0 |
| 0x580bda1e7a0cfae92fa7f6c20a3794f169ce3cfb | AgglayerGER 0x7f1655d9d570167b2a3ffd1ef809d3fdd74427c5 | v1.0.0 |
| 0x417d01B64Ea30C4E163873f3a1f77b727c689e02 | MigrationManager 0xc6dd6399eae419a0a33a8dc307f4c1db26d30e45 | 0.5.0 |
| 0x2C24B57e2CCd1f273045Af6A5f632504C432374F (vbWBTC), 0x3DD459dE96F9C28e3a343b831cbDC2B93c8C4855 (vbUSDS), 0x53E82ABbb12638F09d9e624578ccB666217a765e (vbUSDC), 0x6d4f9f9f8f0155509ecd6Ac6c544fF27999845CC (vbUSDT) | GenericVaultBridgeToken 0xcc865b0324121b43728176024f58bdbb3afd6f29 (shared) | 0.5.0 |
| 0x2DC70fb75b88d2eB4715bc06E1595E6D97c34DFF (vbETH) | VbETH 0x81c16f89222c32806daf01f5129937dfe19d525e | 0.5.0 |
| 0x1C8565F454F8239B854fe62C99B90b3FC9298E80 | VaultBridgeTokenPart2 (direct) | 0.5.0 |
| 0xb2ec4d99c82417257f41b2c8ceda0962c03945f5 | VaultBridgeTokenInitializer (direct) | 0.5.0 |

- **Repo**: `agglayer/agglayer-contracts` (main, last push
  2 Dec 2026; newest tag `v13.0.0-rc.1` — NOT used as a pin,
  the deployed code is far older) and
  `agglayer/vault-bridge` (vbToken family).
- **Files (9, 5,527 lines)**, source from Etherscan verified
  source (extractor `r180-extract-source.py`) into
  `~/workspace/sentinel-bounty/r180-fetched/source/`:
  - `AgglayerBridge/contracts/AgglayerBridge.sol` (1,318)
  - `AgglayerManager/contracts/AgglayerManager.sol` (1,959)
  - `AgglayerGER/contracts/AgglayerGER.sol` (188)
  - `MigrationManager/src/MigrationManager.sol` (310)
  - `GenericVaultBridgeToken/src/vault-bridge-tokens/GenericVaultBridgeToken.sol` (32)
  - `VbETH/src/vault-bridge-tokens/vbETH/VbETH.sol` (105)
  - `VaultBridgeTokenPart2/src/VaultBridgeToken.sol` (1,152)
  - `VaultBridgeTokenPart2/src/VaultBridgeTokenPart2.sol` (361)
  - `VaultBridgeTokenInitializer/src/VaultBridgeTokenInitializer.sol` (102)
- **Sweep**: `~/workspace/sentinel-bounty/r180-sweep.py`,
  `r180-findings.json` (post-narrowing);
  `r180-findings-before-parser-fix.json` (pre-fix);
  `r180-findings-pre-narrowing.json` (16 findings, before the
  `onlyInitializing` narrowing).

## Detector sweep — 117 invocations, 16 findings pre-narrowing, 15 post-narrowing, 0 errors

13 Solidity detectors × 9 files = 117 invocations,
session `r180-sweep`, target `agglayer-cantina`.

- **Pre-parser-fix: 15 findings, 13 errors.** All 13 errors
  had one cause: `VaultBridgeToken.sol` failed to parse at
  line 402 column 36 (`expected ')' after parameters but
  found "internal"`), so the file was never swept — silent
  coverage loss. Fixed in-round (see "Skill improvements"):
  `parseType` in `src/detection/sol-parser.js` now consumes
  function-type qualifiers, and `parseContractPart`
  dispatches `function (` to `parseStateVariable`.
- **Post-parser-fix: 16 findings, 0 skipped, 0 errors.**
- **Post-narrowing: 15 findings, 0 skipped, 0 errors.** The
  `onlyInitializing` narrowing closes exactly one finding
  (VaultBridgeTokenInitializer `initialize`, see §16).

Every finding below carries a verdict. Verdicts use the
program's own severity language only for candidates; all 16
are false positives, so no severity is assigned.

### 1–6. AgglayerBridge access-control ×6 — FALSE POSITIVE (permissionless by design / proof-gated)

| Function (def. line) | Finding ID |
| --- | --- |
| `bridgeAsset` (:315) | `solidity-access-control-20449bba36c3aaf3` |
| `bridgeMessage` (:442) | `solidity-access-control-b8722cf53a6d9c11` |
| `bridgeMessageWETH` (:471) | `solidity-access-control-9b5d20ba6bc43cb8` |
| `claimAsset` (:562) | `solidity-access-control-ad9bb277de9e4152` |
| `claimMessage` (:722) | `solidity-access-control-219c9d3491dcc76b` |
| `updateGlobalExitRoot` (:1078) | `solidity-access-control-af8e4a54c4de14a9` |

`bridgeAsset` / `bridgeMessage` / `bridgeMessageWETH` move
only the caller's own funds: `safeTransferFrom` from
`msg.sender`, or `msg.value == amount` with the caller's own
WETH burned. `claimAsset` / `claimMessage` require a valid
merkle proof (`_verifyLeafBridge`) plus the claimed-nullifier
check (`_setAndCheckClaimed`, XOR-flip + check at :1008),
and pay strictly to the `destinationAddress` recorded in the
leaf. `updateGlobalExitRoot` only copies `depositCount` into
`lastUpdatedDepositCount` and pushes the current root to the
GER. `claimMessage` is deliberately without a reentrancy
check — the code documents composability + refund as the
reason. No other party's funds or state can move.

### 7–12. AgglayerBridge cross-function-reentrancy ×6 — FALSE POSITIVE (one-shot initializer)

| Function (def. line) | Read after call | Finding ID |
| --- | --- | --- |
| `claimAsset` (:562) | `WETHToken` (:620, call :612) | `solidity-cross-function-reentrancy-3ecd8a73b98865b6` |
| `claimAsset` (:562) | `gasTokenAddress` (:625, call :612) | `solidity-cross-function-reentrancy-5def1359e213bfb5` |
| `claimAsset` (:562) | `gasTokenNetwork` (:626, call :612) | `solidity-cross-function-reentrancy-e8b86905c9e2fb9c` |
| `claimAsset` (:562) | `networkID` (:638, call :612) | `solidity-cross-function-reentrancy-b5f45bde095b3018` |
| `claimAsset` (:562) | `networkID` (:638, call :630) | `solidity-cross-function-reentrancy-20c784151585cc1c` |
| `claimMessage` (:722) | `WETHToken` (:778, call :770) | `solidity-cross-function-reentrancy-c7dffca8090040a9` |

Each finding pairs the post-call read with a write in
`initialize` (:215–:262), which carries `reinitializer(2)`
plus `if (_initializerVersion != 0) revert
InvalidInitializeFunction()` — it cannot run again after
setup, so after deployment no re-entrant call can change the
values read. The cross-function detector does not model
one-shot writers; that is FP-corpus pattern 31 and a design
note for the round-181 value-flow work, not a narrowing in
this round.

### 13. AgglayerManager access-control ×1 — FALSE POSITIVE (registry-gated)

`onSequenceBatches` (:1104),
`solidity-access-control-158982143b3c1687`. The first lines
are `rollupID = rollupAddressToID[msg.sender]; if (rollupID
== 0) revert SenderMustBeRollup();` — only a rollup
registered by an admin (at create/add time) can call, and
only for its own batches. The detector does not recognize a
mapping-lookup + revert as a guard; that is FP-corpus
pattern 30 and the round-181 value-flow design.

### 14. AgglayerGER access-control ×1 — FALSE POSITIVE (sender-gated)

`updateExitRoot` (:87),
`solidity-access-control-6e3b1707c4b7f5a1`. The body is
`if (msg.sender == bridgeAddress) ... else if (msg.sender ==
rollupManager) ... else revert OnlyAllowedContracts();` —
two immutable addresses set in the constructor. The detector
recognizes `require(msg.sender == ...)` (the bridge's
`transferProxiedTokensManagerRole` / `acceptProxiedTokensManagerRole`,
which use that shape, are NOT flagged) but not an if/else
chain. That is FP-corpus pattern 29.

### 15. VaultBridgeToken access-control ×1 — FALSE POSITIVE (ERC20 by design)

`transfer` (:812),
`solidity-access-control-683f2b2b72d9df95`. Standard public
ERC20 `transfer` moving the caller's own tokens, gated only
by `whenNotPaused`. No privilege is exercised.

### 16. VaultBridgeTokenInitializer unprotected-initializer ×1 — FALSE POSITIVE (closed by the round-180 narrowing)

`initialize` (:36),
`solidity-unprotected-initializer-1509d2539b34ef18`
(pre-narrowing sweep only). The function is `external
onlyInitializing nonReentrant`. OpenZeppelin
`onlyInitializing` reverts on any direct external call, so
this is not an entry point: it runs only via delegatecall
from `__VaultBridgeToken_init` (internal,
`onlyInitializing`), invoked from
`GenericVaultBridgeToken.initialize` / `VbETH.initialize`
(external, `initializer` modifier, one-shot). The
round-180 `onlyInitializing` narrowing in the detector
closes it; the finding does not appear in the post-narrowing
sweep. FP-corpus pattern 28.

## Manual review — all 9 files read in full (5,527 lines)

- **AgglayerBridge (1,318).** `_setAndCheckClaimed` is
  sound (a revert undoes the XOR flip). `transfer` /
  `acceptProxiedTokensManagerRole` are two-step with a
  `require(msg.sender == ...)` check. `_deployWrappedToken`
  uses create2 with a zero-address check. `_bitmapPositions`
  (`wordPos = uint248(index >> 8)`) is safe for globalIndex
  < 2^64. `_permit` delegates to BridgeLib (a dependency
  outside the 11 addresses — see "Not checked").
  `activate` / `deactivateEmergencyState` use
  `onlyRollupManager`. Both `initialize` overloads (:215,
  :262) were read; the second carries `reinitializer(2)` +
  the version-flag check cited in §7–12.
- **AgglayerManager (1,959).** Every admin function is
  role-gated (`onlyRole(...)`). `attachAggchainToAL` checks
  `consensusImplementation != address(this)`.
  `updateRollupByRollupAdmin` gates on the rollup admin,
  requires all batches verified, and only upgrades.
  `_updateRollup` calls `upgradeToAndCall` (this contract is
  the proxy admin of the rollups it creates).
  `rollbackBatches` gates on a role OR the rollup admin.
  `activateEmergencyState` halts permissionlessly by design
  when the aggregator is silent past the timeout (the
  detector does not flag it — a `hasRole` check sits in an
  if). `calculateRewardPerBatch` is the POL balance divided
  by unverified batches (0 when the balance is 0).
  `_getInputSnarkBytes` binds `msg.sender`.
  `verifyPessimisticTrustedAggregator` is role-gated +
  nonReentrant, with a special case for migration.
- **AgglayerGER (188).** `bridgeAddress` / `rollupManager`
  are immutable from the constructor. `initialize()` uses
  the OZ `initializer` modifier (recognized by the
  detector).
- **MigrationManager (310).** `initialize` uses the OZ
  `initializer` modifier, admin roles. `configureNativeConverters`
  is `onlyRole(DEFAULT_ADMIN_ROLE)` + nonReentrant (the code
  itself warns that misconfiguration is dangerous — an admin
  trust assumption, documented in the code).
  `onMessageReceived` is `onlyLxLyBridge` + `whenNotPaused` +
  nonReentrant, decodes the instruction, checks `vbToken !=
  0`, wraps the gas token with a before/after balance check
  (`newBalance == expectedBalance`). `pause` / `unpause`
  are role-gated.
- **GenericVaultBridgeToken (32).** Thin wrapper;
  `initialize` carries the OZ `initializer` modifier.
- **VbETH (105).** `depositGasToken`,
  `depositGasTokenAndBridge`, `mintWithGasToken` are all
  `whenNotPaused nonReentrant` and spend the caller's own
  ETH (`msg.value`). `_receiveUnderlyingTokenViaMsgValue`
  asserts `from == msg.sender`, requires `msg.value ==
  assets`, wraps ETH→WETH, and checks `receivedAssets ==
  assets`. `initialize` requires the bridge's gas token to
  be ETH (`gasTokenAddress() == address(0)` and
  `gasTokenNetwork() == 0`), else it reverts.
- **VaultBridgeToken (1,152).** `convertToShares` /
  `convertToAssets` are 1:1 (shares = assets) — no
  share-price inflation surface of the classic ERC-4626
  kind; yield is collected separately (`collectYield` mints
  to the yield recipient). Deposit / mint / withdraw /
  redeem / `claimAndRedeem` are `whenNotPaused nonReentrant`
  and spend the caller's own funds; `_withdraw` burns
  shares BEFORE sending the underlying token.
  `claimAndRedeem`'s `claimAsset` argument mapping was
  verified against `ILxLyBridge`: originNetwork = `lxlyId`,
  originTokenAddress = the vbToken itself, destinationNetwork
  = `lxlyId`, destinationAddress = the user — the bridge
  pays the claimed vbToken to the user, then `_withdraw`
  burns it (with the allowance check when caller != owner).
  `performReversibleYieldVaultDeposit` is `onlySelf` with a
  solvency check (staked-asset increase ≥ assets × (1 −
  slippage%)); `_withdrawFromYieldVault` and
  `_simulateWithdraw` carry the same slippage-bounded
  solvency checks. `_receiveUnderlyingToken` uses a
  balance-before/after check and reverts on fee-on-transfer
  (`receivedValue == value`). The header documents the trust
  assumptions: the underlying token MUST NOT have a transfer
  fee, rebase, or transfer hooks; the yield vault SHOULD NOT
  have deposit/withdrawal fees and its share price MUST NOT
  decrease. The fallback delegatecalls to
  `$._vaultBridgeTokenPart2` for unknown selectors.
- **VaultBridgeTokenPart2 (361).** `rebalanceReserve`
  (`REBALANCER_ROLE`), `collectYield`
  (`YIELD_COLLECTOR_ROLE`), `burn` (`onlyYieldRecipient`,
  capped by `_netCollectedYield` — burning more reverts),
  `completeMigration` (`onlyMigrationManager`, with the
  migration-fees-fund discrepancy accounting),
  `donateAsYield` / `donateForCompletingMigration` (public,
  donor's own funds), `drainYieldVault` /
  `setYieldVault` / `setMinimumReservePercentage` /
  `setYieldVaultMaximumSlippagePercentage` /
  `setMinimumYieldVaultDeposit` / `setYieldRecipient`
  (`DEFAULT_ADMIN_ROLE`), `pause` (`PAUSER_ROLE`) /
  `unpause` (`DEFAULT_ADMIN_ROLE`). `setYieldVault` warns
  in-code to call it only once the current vault is emptied
  (admin footgun, documented). `completeMigration`'s
  `discrepancy = requiredAssets - assets` reverts on
  overpayment (fail-closed; only the migration manager can
  trigger it).
- **VaultBridgeTokenInitializer (102).** `initialize` is
  `onlyInitializing` + `nonReentrant`, validates all inputs
  (non-zero addresses, percentages ≤ 1e18), grants all four
  roles to the owner, reads `lxlyId` from the bridge's
  `networkID()`, and approves the yield vault (max) and the
  bridge (max vbToken). The contract is a singleton with
  `_disableInitializers()` in the constructor.

No candidate survived triage. No PoC was needed. No submit.

## Known issues / duplicate check (searched 4 Dec 2026)

- Polygon security reports page
  (`docs.polygon.technology/tools/security/reports`, read 4
  Dec 2026): lists Sigma Prime, Hexens, and Spearbit audits
  for Agglayer smart contracts.
- Sigma Prime, "Agglayer Contracts v0.3.5", September 2025
  (scope: diff v11.0.0-rc.3 → v12.1.0-rc.3): 8 issues — 1
  Medium ("Inconsistent gasTokenNetwork Value In Deployment
  Output"), 2 Low ("Oracle Removal Can Remove The Votes Of
  Other Oracles For Repeated Global Exit Root", "Signer Array
  Race Condition In Concurrent Updates"), 5 Informational
  (BridgeLib documentation, redundant `newFrontier`
  parameter, duplicate getter). None overlaps any of the 16
  findings here, which are all guard-shape false positives,
  and the scope is a different code generation from the
  deployed versions audited here.
- Hexens / Spearbit Agglayer reports: listed on the same
  Polygon page (no separate dated report surfaced in
  search); no finding in them matches any r180 finding
  shape.
- Cantina disclosed reports: web search ("Cantina Agglayer
  bug bounty disclosed reports findings vault bridge token",
  4 Dec 2026) surfaced no Agglayer-specific disclosed
  report; the program page itself is login-gated. No
  candidate exists in this round, so there is nothing to
  duplicate-check against a submit.

## Not checked / residual

- `BridgeLib` (called by `_permit` and the claim paths) and
  the OZ upgradeable base contracts: dependencies outside
  the 11 addresses; only their interfaces were read.
- The external ERC-4626 yield vaults behind each vbToken and
  the underlying tokens (WBTC, USDC, USDT, USDS, WETH):
  the audit relies on the documented trust assumptions
  (no transfer fee / rebase / hooks on the underlying; no
  deposit/withdrawal fees and non-decreasing share price on
  the yield vault) plus the in-contract solvency checks.
- The Native Converter contracts on Layer Ys (the
  counterpart of `completeMigration` / `onMessageReceived`):
  out of scope (not among the 11 addresses).
- The off-chain aggregator and provers (Rust), deployment
  scripts, and the `v13.0.0-rc.1` tag diff: the deployed code
  is far older than the newest tag, and no diff was run.
- The vbToken proxies' upgrade path beyond the code read
  (proxy admin ownership was not traced on-chain).
- Admin-trust residuals, all documented in the code:
  `configureNativeConverters` misconfiguration,
  `setYieldVault` before emptying the current vault,
  `setYieldVaultMaximumSlippagePercentage` up to 100%.

## Scope-completeness checklist

Per `docs/scope-completeness-v1.md` §7: 11/11 deployed
contracts version-checked on-chain at block 26551991, 0
unread, 0 mismatched. All 9 implementation files swept (117
invocations, 0 skipped, 0 errors post-fix). Manual review
covers all 9 files in full (5,527 lines). No file was
excluded for parse failure after the round-180 parser fix.

## Skill improvements (round 180)

- **Parser** (`src/detection/sol-parser.js`): function-type
  qualifiers in `parseType` + `function (` dispatch to
  `parseStateVariable` in `parseContractPart`. Two new tests;
  parser suite 46/0 (was 44). See
  `docs/solidity-parser-v1.md`, "Function-type qualifiers
  (round 180)".
- **Unprotected-initializer detector**: `onlyInitializing`
  on `initialize()` counts as protection, overturning the
  round-109 pin (OZ semantics: a direct call always reverts,
  so the function is not an entry point). Two new tests. See
  `docs/detection-solidity-unprotected-initializer-v1.md`,
  "Narrowing (round 180, onlyInitializing)".
- **FP corpus** (`docs/fp-regression-corpus-v1.md`,
  `tests/fp-regression.test.js`): patterns 28–31 (28
  suppressed by the r180 narrowing; 29, 30, 31 known
  limitations — if/else sender-gate chain, registry-lookup
  gate, one-shot writer in cross-function reentrancy).
  Corpus: 31 patterns, 32 tests, all passing.
- **Measured effect**: recall 100% (29/29), Solidity 18/18,
  unknown 0 — unchanged. FP sweep (118-file clean-code set):
  26 findings / 5,900 invocations (0.44 per 100) —
  unchanged. Sweep 16 → 15 findings.

## Result

**HONESTLY EMPTY.** 15 detector findings post-narrowing
(plus 1 closed by the narrowing), all false positives with
the verdicts above; 9 files / 5,527 lines read in full; no
candidate, no PoC, no submit, no fee paid. Deposit-tag
verification limit recorded above: the program shows no
evidence of a fee anywhere, but the Cantina deposit tag
itself was not verifiable directly (listing absent, program
page login-gated) — re-check before any future submit
decision.
