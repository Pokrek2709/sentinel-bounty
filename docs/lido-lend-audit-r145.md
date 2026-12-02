# Lido Lend audit (round 145, Track C, test-only)

Test-only audit of the Lido Lend contracts at the final audited public
commits. No submission was made, no program was contacted.

## Program

- **Lido Lend (Immunefi)**: https://immunefi.com/bug-bounty/lido-lend/information/
  — live since 27 November 2026, last updated 27 November 2026, rolling
  with no deadline. Max bounty $2,000,000. PoC required for every
  severity. No KYC for payout. Submission is free. Rewards in USDC on
  Ethereum.
- **Rewards (program text, verified from the page)**:
  - Critical: max $2,000,000 / min $20,000 — 10% of funds directly
    affected. Loss of user funds needs a minimum of $2,000,000 at risk;
    loss of protocol fees needs a minimum of $100,000 at risk.
  - High: $5,000–$100,000 — minimum $250,000 at risk.
  - Medium: $500–$50,000 — minimum $50,000 at risk.
  - Low: $50–$1,000.
  - "If the assets at risk are below the minimum of a level, the next
    lower level applies."
- **Severity (program text, quoted from the scope page,
  Immunefi Vulnerability Severity Classification System V2.3,
  "Primacy of Rules")**:
  - Critical: "Direct theft of any user funds, whether at-rest or
    in-motion, other than unclaimed yield" / "Permanent freezing of
    funds" / "Protocol insolvency".
  - High: "Theft or permanent freezing of protocol fees" / "Theft of
    unclaimed yield" / "Permanent freezing of unclaimed yield".
- **Scope**: 6 assets — Deployed contracts, Core, Interest rate models,
  Markets, Guardian daemon, Website — all added 26 November 2026.
  Attack window: 1 hour if an emergency pause can stop the attack;
  governance time if only an upgrade can stop it; full impact if
  neither can. A smart contract report must include a PoC that runs
  against the deployed contracts on a fork, uses the deployed contracts
  (not own copies), and changes in-scope state only with transactions
  an attacker or ordinary user can send.
- **Out of scope (program text, abridged)**: reports targeting
  non-deployed code or non-release branches; documented rounding
  (other rounding counts only when an attack uses it to take or freeze
  funds); guardian daemon code outside `src/`; guardian daemon impacts
  except an early heartbeat / wrong or missing `flag` / `suspect` call
  caused by an unprivileged on-chain user, or extraction of the
  daemon's signing key; bugs in other Lido products or DAO governance
  contracts; results of a role acting within its intended authority;
  governance / risk-steward parameter choices; economic and governance
  attacks; lack of liquidity; Sybil attacks; centralization risks;
  impacts on test files.
- **Known issues (program text)**: findings in the Lido Lend audit
  reports; findings in the Morpho Blue, Morpho IRM and Morpho Bundler3
  audit reports; behavior the Morpho Blue whitepaper describes;
  behavior the repositories' documentation describes as intended or as
  an accepted risk; cases a test in these repositories shows as expected
  behavior; issues in the repositories' GitHub issue trackers.

## Deployed state (Cyfrin deployment verification, 16 Nov 2026)

- Stage 1 (block 26385552, 10 Nov 2026): 14 core contracts byte-identical
  on-chain to code compiled from deployment commit `9c0ba345`.
- Stage 2 (block 26428631, 16 Nov 2026): WETH loan / wstETH collateral
  market, Market ID
  `0xe4af8961b4e5a779b85d8c461be1007e4b78a7933976e0a5f23121682020de29`,
  LLTV 98%, supply cap **5,000 WETH**, activation delay 2–8h, guardian
  quorum 1, suspect window 24h, paused/frozen false/false, vault supply
  0/0, core market registration **unset**, IRM route **unset** — the
  market is not yet enabled for lending/borrowing.
- Funds-at-risk ceiling for any market-level finding: **5,000 WETH**
  (full supply cap of an empty market, per program text).

## Source pinned

- **Repos and pins** (final audited public commits, Cyfrin audit
  report §6 "In-Scope File Checksums"):
  - `lidofinance/lend` @ `4d55f1dd98a0f7712543965c66e03c963a004263`
    (12 files, 1,564 lines; also the repo HEAD)
  - `lidofinance/lend-irm` @ `97af4c39c51f1e023d8025319f34a1658036066c`
    (16 files, 970 lines; also the repo HEAD)
  - `lidofinance/lend-markets` @ `23416c43c4038ea3c00a13d6203949c8f88905cc`
    (25 files, 5,517 lines; HEAD is newer, the pin exists as a commit)
  - Total: **53 files, 8,051 lines**.
- **Fetch**: 53/53 files via `raw.githubusercontent.com` + proxy
  `hatch-egress-proxy:3128` into `r145-fetched/<repo>/`. Every file
  verified two ways: keccak256 of file bytes against the §6 digest
  (49 direct matches + 4 recovered — see below) and git blob SHA-1
  against `git ls-tree -r <pin>` from a local clone (53/53). The
  aggregate root `0x84be32b38acdf912b6ae7fbaabe235398f03d682394d121dcdc41af042b4ecc4`
  (keccak of rows sorted by original path, `digest + two spaces +
  path`, newline-joined, no trailing newline; mixed original paths —
  `src/...` for lend-markets, `lib/lido-lend/src/...` for lend,
  `lib/lido-lend-irm/src/...` for lend-irm) matches, independently
  confirming all 53 digests including the 4 recovered ones.
- **Four digests truncated in the PDF text extraction** (last 5 hex
  chars dropped in `audit.txt`, fragments misplaced onto neighbouring
  rows): `EthereumGeneralAdapter1.sol` (`...62f839a43d9`),
  `LidoLendVaultAdapter.sol` (`...53bb8f5f9`),
  `ExitBookBase.sol` (`...44ad937d97`),
  `LidoLendMarketFactory.sol` (`...37d97104c5`). Recovered from the
  fetched files and validated by the aggregate-root match.
- **Deployment-commit relation**: the deployment verification records
  deployment commit `9c0ba34580ab5cff4354be8cb701419fb02b65d5`
  (lend-markets) with dependency revisions lend `422d589f` and
  lend-irm `566d31f7`; the `lend-markets/src/` tree is unchanged
  between the audited commit `23416c43` and the deployment commit, and
  the 53 file digests match at the deployment checkout — so the pinned
  files are the deployed files.
- **Files audited (53)**: lend-markets `src/GuardianSignals.sol`,
  `src/LidoLendERC4626.sol`, `src/adapters/EthereumGeneralAdapter1.sol`,
  `src/adapters/LidoLendVaultAdapter.sol`,
  `src/controllers/LidoLendMarketController.sol`,
  `src/libs/CollateralActivationLib.sol`, `src/libs/Constants.sol`,
  `src/libs/ExitBookLib.sol`, `src/libs/MaxHeapLib.sol`,
  `src/libs/SettlementQueueLib.sol`, `src/oracle/UsdyStableOracle.sol`,
  `src/oracle/WstEthRateOracle.sol`, `src/periphery/Erc4626ExitBook.sol`,
  `src/periphery/ExitBookBase.sol`,
  `src/periphery/LidoLendMarketFactory.sol`,
  `src/periphery/LidoLendOwner.sol`, `src/periphery/MorphoExitBook.sol`,
  `src/periphery/RiskStewardDashboard.sol`,
  `src/proxy/OssifiableProxy.sol`,
  `src/types/CollateralActivationTypes.sol`,
  `src/types/ExitBookTypes.sol`, `src/types/GuardianSignalsTypes.sol`,
  `src/types/SettlementTypes.sol`, `src/utils/AssetRecoverer.sol`,
  `src/utils/PausableUntil.sol`; lend `src/LidoLend.sol`,
  `src/libraries/ConstantsLib.sol`, `src/libraries/ErrorsLib.sol`,
  `src/libraries/EventsLib.sol`, `src/libraries/MarketParamsLib.sol`,
  `src/libraries/MathLib.sol`, `src/libraries/SafeTransferLib.sol`,
  `src/libraries/SharesMathLib.sol`, `src/libraries/UtilsLib.sol`,
  `src/libraries/periphery/MorphoBalancesLib.sol`,
  `src/libraries/periphery/MorphoLib.sol`,
  `src/libraries/periphery/MorphoStorageLib.sol`; lend-irm
  `src/adaptive-curve-irm/AdaptiveCurveConfig.sol`,
  `src/adaptive-curve-irm/AdaptiveCurveIrm.sol`,
  `src/adaptive-curve-irm/libraries/AdaptiveCurveMathLib.sol`,
  `src/adaptive-curve-irm/libraries/ErrorsLib.sol`,
  `src/adaptive-curve-irm/libraries/ExpLib.sol`,
  `src/adaptive-curve-irm/libraries/MathLib.sol`,
  `src/adaptive-curve-irm/libraries/UtilsLib.sol`,
  `src/adaptive-curve-irm/libraries/periphery/AdaptiveCurveIrmLib.sol`,
  `src/common/OwnerManagerBase.sol`,
  `src/common/OwnerManagerErrors.sol`,
  `src/irm-config-factory/IrmConfigFactory.sol`,
  `src/irm-router/IrmRouter.sol`,
  `src/irm-router/libraries/ErrorsLib.sol`,
  `src/linear-kink-irm/LinearKinkConfig.sol`,
  `src/linear-kink-irm/LinearKinkIrm.sol`,
  `src/linear-kink-irm/libraries/ErrorsLib.sol`.
- **Not in the 53 (classified, not swept)**: 36 further `src/*.sol`
  files — lend-markets 11 interfaces (`src/interfaces/I*.sol`); lend
  7 interfaces + 8 test/mocks (`src/mocks/*`); lend-irm 8 interfaces
  + 2 types-only files (`IAdaptiveCurveTypes.sol`,
  `ILinearKinkTypes.sol`, each a single struct, no functions).
  Full table: `r145-fetched/non-scope.md`.

## Detector sweep — 451 invocations, 18 findings, 0 crashes

11 Solidity detectors x 41 files with executable logic
(`r145-fetched/r145-sweep.py`; per-detector outputs
`r145-fetched/sweep/<Name>.<detector>.json`):

- `solidity-reentrancy`, `solidity-access-control`,
  `solidity-unprotected-initializer`, `solidity-rounding`,
  `solidity-tx-origin`, `solidity-weak-randomness`,
  `solidity-oracle-dependence`, `solidity-signature-replay`,
  `solidity-unchecked-call`, `solidity-cross-function-reentrancy`,
  `solidity-unchecked-erc20-transfer`

Result: **18 findings, all `solidity-access-control` (17) or
`solidity-unprotected-initializer` (1), all severity high /
confidence `potential`. 0 crashes.** The other 9 detectors found
nothing across all 41 files. 12 files were excluded from the sweep
(constants/types/errors/events only, no executable logic):
lend-markets `libs/Constants.sol`,
`types/{CollateralActivation,ExitBook,GuardianSignals,Settlement}Types.sol`;
lend `libraries/{ConstantsLib,ErrorsLib,EventsLib}.sol`; lend-irm
`adaptive-curve-irm/libraries/ErrorsLib.sol`,
`irm-router/libraries/ErrorsLib.sol`,
`linear-kink-irm/libraries/ErrorsLib.sol`,
`common/OwnerManagerErrors.sol`. Each was read in full as part of the
manual review.

Every finding with its verdict (coordinator-verified against the code):

| # | file:line | detector | verdict + exact code fact |
|---|---|---|---|
| 1 | lend-markets `src/periphery/Erc4626ExitBook.sol:95` | access-control | FP. `placeExitRequest` creates a request for `msg.sender` only; allowance + `balanceOf` checks on `msg.sender` at :87–88. No other user's funds touched. |
| 2 | lend-markets `src/utils/AssetRecoverer.sol:81` | access-control | FP. `recoverEther` carries `onlyRecoverer` (:80); the detector missed the modifier. Token-not-validated is Cyfrin I-18 (Acknowledged). |
| 3 | lend `src/LidoLend.sol:90` | access-control | FP. `initialize` requires `!isInitialized` (`ErrorsLib.ALREADY_INITIALIZED`, :91); the constructor sets `isInitialized = true` (:83), locking the implementation. |
| 4 | lend `src/LidoLend.sol:230` | access-control | FP. `supply` adds to `onBehalf`'s position with the caller's own tokens (`safeTransferFrom(msg.sender, ...)`, :237). Giving someone else supply is harmless. Public by design (Morpho Blue). |
| 5 | lend `src/LidoLend.sol:273` | access-control | FP. `require(_isSenderAuthorized(onBehalf))` at :256. |
| 6 | lend `src/LidoLend.sol:318` | access-control | FP. `require(_isSenderAuthorized(onBehalf))` at :301, plus health check at :322. |
| 7 | lend `src/LidoLend.sol:360` | access-control | FP. `repay` pays `onBehalf`'s debt with the caller's own tokens. Harmless to the beneficiary. Public by design. |
| 8 | lend `src/LidoLend.sol:397` | access-control | FP. `supplyCollateral` adds collateral for `onBehalf` with the caller's own tokens. Public by design. |
| 9 | lend `src/LidoLend.sol:429` | access-control | FP. `require(_isSenderAuthorized(onBehalf))` at :415, plus health check at :431. |
| 10 | lend `src/LidoLend.sol:498` | access-control | FP. `require(_isSenderAuthorized(onBehalf))` at :461. |
| 11 | lend `src/LidoLend.sol:578` | access-control | FP. `liquidate` is permissionless by design; it requires the position unhealthy (`require(!_isHealthy(...))`) and the caller repays debt to seize collateral at oracle price. Morpho liquidation semantics. |
| 12 | lend `src/LidoLend.sol:639` | access-control | FP. `setAuthorization` writes only `isAuthorized[msg.sender][...]` — the caller manages their own authorizations. |
| 13 | lend `src/LidoLend.sol:648` | access-control | FP. `setAuthorizationWithSig` verifies `ecrecover` + nonce + deadline (:650–655) and writes only the signatory's authorization. |
| 14 | lend `src/LidoLend.sol:87` | unprotected-initializer | FP. Same guard as #3: constructor lock + `require(!isInitialized)`. No `initializer` modifier is needed. |
| 15 | lend-irm `src/adaptive-curve-irm/AdaptiveCurveIrm.sol:73` | access-control | FP. `_checkAuthorized()` at :69 → `OwnerManagerBase.sol:46–48` requires `msg.sender == owner \|\| msg.sender == manager`. |
| 16 | lend-irm `src/irm-config-factory/IrmConfigFactory.sol:36` | access-control | FP. `getOrDeployAdaptiveCurveConfig` is a permissionless factory by design: CREATE, param-hash dedup; a frontrun deployment is byte-identical content; invalid params revert at construction. |
| 17 | lend-irm `src/irm-config-factory/IrmConfigFactory.sol:48` | access-control | FP. Same as #16 for the linear-kink config. |
| 18 | lend-irm `src/linear-kink-irm/LinearKinkIrm.sol:52` | access-control | FP. `_checkAuthorized()` at :47, same owner/manager gate as #15. |

**18/18 false positives.** The detector finds permissionless
entry points and missed guards; it cannot tell intent. This matches
the round-144 lesson: detectors find patterns, not vulnerabilities.

**Rust detectors not exercised.** The in-scope code is Solidity
(plus a TypeScript daemon, out of this round's tooling). No Rust
file exists in the 53, so the five round-143 Rust detectors had no
real code to run on. Recorded as an honest miss of the round's
proof goal — a Rust-scope target is still needed in a future round.

## Manual review — all 53 source files read (8,051 lines)

- **Core (`lend`, fork of Morpho Blue @ `1478e9c`)**: controller
  hooks on 7 of 9 actions (`Withdraw`/`AccrueInterest` skipped by
  design); `settle` burns supplier shares, sends collateral to a
  caller-chosen receiver, no health check, no LIF, no fee; no
  settleable-supply check in core (the M-3 fix lives at
  vault/controller); `_hook` transient lock (EIP-1153) set/cleared
  around the controller call, revert rolls back; `flashLoan` and
  authorization do not use the lock; `initialize` has no caller
  restriction — documented deployment assumption, and Stage 2 records
  initialization values matching the deployment data, so the window is
  closed on the deployed instances. Authorization is global to the
  core (an operator authorized for `settle` can also withdraw/borrow
  for the same account in every market) — documented in
  `SPECIFICATION.md`, not a mismatch. `mulDivDown` uses plain
  `(x*y)/d` (overflow bound per spec). Virtual shares 1e6 / virtual
  assets 1. Storage slots 0–8 upstream, 9 `marketController`, 10
  `isSettlementEnabled`, 11 `isInitialized`.
- **IRM (`lend-irm`)**: config validated at construction (bounds keep
  math non-overflowing); `ExpLib.wExp` has the fixed upper-bound clip
  (Cantina 2023 wExp overflow fixed upstream); `borrowRate` requires
  `msg.sender == ROUTER` and writes `rateAtTarget`;
  `AdaptiveCurveIrmLib` is used only in tests/harness — no production
  caller, so Cyfrin I-09 (stale config after migration) has no live
  vector; `LinearKinkIrm` is stateless, utilization clamped to WAD;
  `IrmRouter.setMarketIrm` accrues with the old route first, then
  probes the new IRM — if the old IRM reverts, the route cannot be
  replaced (Cyfrin L-11, Acknowledged); `IrmConfigFactory` is
  permissionless get-or-deploy, CREATE (not CREATE2), param-hash
  dedup; `applyIrmConfig` documents "parameters are not validated;
  the caller guarantees their validity" (Cyfrin L-24, Acknowledged).
- **Markets (`lend-markets`)**: `LidoLendMarketController.on`
  checks pause first, dispatches 7 handlers, silently skips
  `Withdraw`/`AccrueInterest`, reverts on unknown events (fail-closed);
  `_handleSupplyCollateral` has no ban check on borrower/caller — ban
  only defers maturation via `sync`; instant activation from
  `_instantActivationCallers[caller]` with no ban/freeze check (Cyfrin
  M-2, Acknowledged); `_handleWithdrawCollateral` freeze blocks only
  with open debt; `_handleBorrow` freeze/ban on caller/receiver/
  onBehalf, `MAX_BORROW_SHARE_RATE = 1e7`, capacity uses ACTIVE
  collateral only; `_handleLiquidate` has no freeze/ban check —
  deliberate, liquidation is the cleanup mechanism, the audit did not
  flag it; `_handleSettle` bad-debt gate on queue root only (Cyfrin
  M-6, Acknowledged), queue key = `borrowShares * 1e18 / collateral`
  (shares, not assets — immune to the core's 1-wei asset floor);
  `CollateralActivationLib.credit` instant path returns immediately
  (M-8 mechanism); `sync` matures only if unlock passed AND (quorum
  frontier covers unlock OR `maxGuardiansQuorumDelay` fallback elapsed),
  with fallback = 0 the quorum gate is effectively disabled by config
  (validation allows 0); `seize` takes active first, then dust, then
  activating; `SettlementQueueLib.allowedSliceAssets` returns (0,0)
  when rounded debt/collateral value is 0 (M-6 mechanism); heap
  remove/sift logic reviewed, correct; `LidoLendERC4626` vault settle
  uses a `_settleableSupplyAssets` budget — settle-budget rounding
  simulated (8,000 random trials, 4 market shapes, 0 over-budget
  cases, checked clear); `_managedSupplyShares` underflow via donated
  supply checked clear by algebra (redemptions bounded by
  managed-backing value); `ExitBook` `fillExitRequest` debits before
  `_withdraw`, checks `assetsOut == fillAssets`, per-fill pro-rata
  share-burn ceiling (L-17/L-18 resolved); pause time not excluded
  from fee-ramp/deadline windows (Cyfrin I-01, Acknowledged);
  `GuardianSignals.setDelegate` prevents one address serving two
  committee identities (L-27 resolved); `prune` only removes flags of
  removed guardians (L-01 resolved); quorum frontier monotonic, never
  decreases (L-14, Acknowledged); `getOpinion` reads a stale suspect
  snapshot (M-4, Acknowledged); `heartbeat` requires
  `blockhash(number) == hash`, per-guardian non-decreasing timestamps
  ≤ `block.timestamp`, zero hash rejected; deployed guardian quorum =
  1 (trusted-role design, Cyfrin §7.3 centralization);
  `LidoLendMarketFactory` CREATE2 salt `keccak256(msg.sender,
  callerSalt)` (M-7 fixed); two callers can deploy two controllers
  for the same market id (L-25, Acknowledged); `validateMarketController`
  checks bindings + role topology but not activation/settlement config
  values; `RiskStewardDashboard` is tighten-only; `LidoLendOwner`
  `setInstantActivation` is `MARKET_MANAGER_ROLE`-gated (confirms the
  M-2/M-8 premise); `UsdyStableOracle` NAV × scale / Chainlink stable
  USD price, immutable [MIN_PRICE, MAX_PRICE] band, reverts outside,
  no Chainlink staleness check (documented, matches the Morpho stock
  oracle); `WstEthRateOracle` `getStETHByWstETH(1e36)`, Lido accounting
  rate, stETH/ETH par assumption, no band; oracle revert bricks all
  price-dependent hooked actions (documented dependency);
  `EthereumGeneralAdapter1` vendors upstream `GeneralAdapter1`
  (bundler3 base, not in the 53), MORPHO token surface removed;
  `LidoLendVaultAdapter.fallbackExit` is `onlyBundler3`, initiator
  always the share owner; `AssetRecoverer` recovery is
  `RECOVERER_ROLE`-gated (I-18, Acknowledged); `PausableUntil._pauseFor`
  reverts while already paused — a pause cannot be extended/re-armed
  while active (adjacent to MixBytes Easy Track L-11, Acknowledged);
  `OssifiableProxy` is standard Lido ERC1967 + `proxy__ossify`
  (admin → 0, irreversible).

## Observations (NOT findings — no severity assigned, no submit)

### O-1: M-8 laundering works at zero elapsed time when `activatingLockDuration = 0` — duplicate, not a fix bypass

- **Evidence**: `CollateralActivationLib.credit` instant path returns
  immediately; with `activatingLockDuration = 0` (hoodi/test
  configs; the mainnet value is not in any fetched document) the
  zero-time round trip works exactly as in the Cyfrin M-8 PoC.
- **Why not a finding**: it still requires an instant-activation
  caller — the acknowledged/deferred premise of Cyfrin M-2/M-8
  ("no trusted instant activators will be enabled without additional
  constraints and further audits"). The program's known-issues rule
  makes acknowledged audit findings ineligible, and this is the same
  root cause, not a bypass of a fix.
- **Verdict**: duplicate of a known issue. Do not submit.

### O-2: M-6 bad-debt root blocks ALL settlement including personal cuts — acknowledged known issue

- **Evidence**: `SettlementQueueLib.allowedSliceAssets` returns (0,0)
  when the queue root's rounded debt/collateral value is 0; the
  controller's `_handleSettle` gates on the root only.
- **Why not a finding**: Cyfrin M-6, Acknowledged/unresolved.
  Permissionless cleanup exists (repay by shares, ~1 wei + gas,
  works even during an oracle outage since repay does not touch the
  oracle). The impact is temporary liveness, not theft or permanent
  freezing under VSCS v2.3.
- **Verdict**: known issue. Do not submit.

### O-3: `initialize` is permissionless on the core — window closed on deployed instances

- **Evidence**: `LidoLend.initialize` (`LidoLend.sol:87–96`) has no
  caller restriction (Cyfrin L-10, Acknowledged); the same holds for
  the controller/router initializers.
- **Why not a finding**: documented deployment assumption
  (initialization in the deployment flow). Stage 2 records
  initialization values matching the deployment data, and the market
  contracts are deployed and configured — the front-run window is
  closed on the deployed instances. The deployment verification does
  not independently review initialization state, so this rests on the
  deployment record; see Not checked.
- **Verdict**: not a finding on deployed code. Do not submit.

## Known issues (program page) — checked against the code

1. **Cyfrin Lido Lend audit, 26 Oct 2026 (62 issues: 8 Medium, 27
   Low, 21 Informational, 6 Gas)** — all 8 Mediums read in full;
   Lows/Informationals/Gas by title + status. Unresolved or
   acknowledged items relevant to this round: M-2 (banned trusted
   routers bypass activation), M-4 (stale cached suspect count), M-6
   (bad-debt root blocks settlement), M-8 (instant-activation
   laundering), L-03, L-08–L-11, L-14, L-22–L-26, I-01, I-08–I-15,
   I-17, I-18, I-21, G-3–G-6, plus §7.3 centralization risks. Every
   observation in this round maps to one of these or to a documented
   design choice. No bypass of a fix was found.
2. **MixBytes Guardian Daemon SDK, 8 Nov 2026 (1 High, 8 Medium,
   7 Low)** — all fixed except 4 acknowledged Lows. Off-chain daemon
   scope; not in the 53 files.
3. **MixBytes Easy Track Factories, 15 Nov 2026 (11 Low)** — 10
   acknowledged, 1 fixed. The factories are not among the 53 files.
4. **Morpho Blue / Morpho IRM / Bundler3 audits (15 reports)** —
   finding titles extracted for all; detail read selectively for
   fork-delta-relevant items. Notable: morpho-blue OZ 2023-10-13
   (1 High bad-debt socialization skipped, 1 Medium fee avoidance
   via new markets); Cantina managed review 2023-11-13 (4 High);
   morpho-blue-irm Cantina 2023-11-14 (2 High avgBorrowRate blow-up /
   wExp overflow — fixed upstream); Cantina competition 2024-01-05
   (1 Critical non-existent token check weaponised); bundler3
   Spearbit 2025-01-02 (1 Medium `GeneralAdapter1.morphoRepay` wrong
   borrowShares — FIXED). None covers the Lido delta (settle,
   activation, exit books, guardian, IRM router/factory) beyond the
   already-known items above.
5. **Morpho Blue whitepaper behavior** — the fork notes and
   `SPECIFICATION.md` (fork point morpho-blue @ `1478e9c`) were read
  in full; documented behavior (settle formulas, authorization
  semantics, trust assumptions) was treated as intended, not as a
  finding.

## Duplicate check

Searches performed (2026-12-02):

1. Read the Cyfrin Lido Lend audit report in full (findings summary
   + all 8 Mediums in detail; Lows/Informationals/Gas by title +
   status): 62 issues, none covering a new mechanism beyond the
   known/acknowledged items listed above.
2. Read both MixBytes reports in full (finding lists): 16 + 11
   issues, all off-chain or factory scope.
3. Extracted finding titles from all 15 Morpho base audit reports;
   detail read selectively for fork-delta-relevant items.
4. Read the Cyfrin deployment verification in full (442 lines):
   14 core contracts byte-identical; Stage 2 market settings.
5. Web search "Lido Lend Immunefi bug bounty disclosed
   vulnerability" → program pages (rewards, scope) and the 2021 Lido
   staking vulnerability (different program, different code); no
   public disclosure matching Lido Lend.

Result: no public duplicate of any observation was found, and no
observation in this round is a new finding — all are known issues,
documented design, or checked clear.

## Result

**Audit honestly empty: 0 confirmed findings.** The pinned source
is clean under the 11 detectors (451 invocations, 18 findings, all
false positives with exact code facts) and a full manual read of all
53 source files (8,051 lines), with three near-miss observations
(O-1 duplicate, O-2 known issue, O-3 window closed) and the
known-issue set above. The target is 5 days old with 4 audit reports
behind it; the fresh surface is the Lido delta, and the delta's
riskiest paths (settlement, activation, exit books, guardian) were
all reviewed against the audit findings that already cover them.

## Not checked / residual

- Deployed bytecode vs fetched source: the on-chain implementation
  was not compared to the pinned commits in this round (the Cyfrin
  deployment verification did compare 14 core contracts at blocks
  26385552/26428631 and found them byte-identical; the round's own
  comparison is round 146's job).
- Guardian daemon (TypeScript, `src/` in scope): not swept (no
  TypeScript support) and not reviewed line-by-line; only the
  MixBytes daemon audit was read. Its in-scope impacts are narrow
  (early heartbeat / wrong `flag` / `suspect` call, signing-key
  extraction).
- Website asset: not reviewed.
- Test files and mocks (36 non-scope `src/*.sol` files): not swept;
  read only where a test encoded intended behavior.
- `Bundler3` itself (Morpho's code, commit `9afc2f4`): not in the 53;
  only the Lido adapters were reviewed. Its Spearbit audit was read
  for titles.
- Off-chain components: the guardian daemon operators, Easy Track
  motions, and Lido DAO governance are outside the contracts and
  were not reviewed.
- Oracle honesty: the EB/price values the oracles commit were not
  verified; `UsdyStableOracle` has no Chainlink staleness check
  (documented, matches the Morpho stock oracle).
- Live chain state: no on-chain calls were made in this round; DAO
  parameters, operator counts, and market balances were not read from
  mainnet. The market is not activated (supply 0/0, IRM route unset).
- Cyfrin Low/Informational/Gas detail sections were read by title +
  status, not verbatim; Morpho-base audit detail was read selectively
  (titles for all). A Low whose mechanism combines with another issue
  cannot be fully excluded on titles alone.
- Mainnet market parameters beyond the Stage 2 table
  (`activatingLockDuration`, settlement config values) are not in any
  fetched document and were not assumed.
- Rust detectors: no Rust code exists in scope, so the round-143
  Rust detectors remain unproven on real code.
- The Least Authority / other Lido audits listed on docs.lido.fi
  were not re-read; they cover non-contract scope.

## Pre-submit checklist (Track C v2, 10 points)

Not applicable: this is a test-only round and no submission was made.
There is no finding to submit, so no PoC, severity mapping,
duplicate filing, or disclosure-window obligation arises. O-1 is a
duplicate, O-2 is a known issue, O-3 is not a finding on deployed
code; none will be submitted.
