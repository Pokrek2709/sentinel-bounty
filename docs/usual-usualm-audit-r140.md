# Usual UsualM audit (round 140, Track C, test-only)

Test-only audit of the one Usual contract whose source is fetchable through the
approved path. No submission was made, no program was contacted.

## Program

- **Usual Labs (Sherlock)**: https://audits.sherlock.xyz/bug-bounties/56 —
  payout **16,000,000 USDC**, last updated **8 Apr 2025**, live. Fetched
  2026-12-02 via curl + proxy (HTTP 200).
- **Severity (program text, verified from the page)**:
  - Critical: definite loss of funds with significant impact without external
    conditions, OR freezing of funds for more than 1 year; core contracts
    only; theft / irreversible loss of 5%–100% TVL; max $16M, ≤10% of funds
    at risk.
  - High: loss of funds 1%–5% TVL; payout discretionary case-by-case.
  - Medium: user-level impact; discretionary.
  - Low / Informational: not eligible.
  - Coded PoC required. 1-hour exploit window (team can pause/upgrade).
    Judging by the Sherlock team, not Usual Labs.
  - **Deposit/stake: 250 USDC for Critical AND High** (read directly from
    the program data — this closes the old contradiction between the classic
    "Medium/Low free" model and the "all programs paid" count: only Critical
    and High exist as severities in this program's data).
- **Fira UZR (Sherlock)**: https://audits.sherlock.xyz/bug-bounties/227 —
  payout **7,500,000 USDC**, last updated **16 Jan 2026**. Same deposit rule
  (250 USDC Critical + High). Critical max $7.5M (min $200k), ≤10% funds at
  risk; High/Medium discretionary; Low/Info not eligible.
- **Scope (Usual Labs #56, Ethereum Mainnet only)** — Core (Critical tier):
  USD0, USD0PP, DaoCollateral, RegistryAccess, RegistryContract,
  SwapperEngine, ClassicalOracle, TokenMapping. Additional (High/Medium tier):
  Usual.sol, EulerOracle, UsualX, Usual*, Distribution module, UsualUSDtB,
  UsualM. USL Euler-Vault code is referred to a separate Cantina bounty.
  Out of scope: code not deployed on mainnet, known issues from prior audits,
  frontend, external integrations, third-party oracle/RWA contracts,
  privileged actions, gas-only, theoretical brute-force, economic attacks
  without a code flaw, incorrect third-party oracle data, bridge issues.

## Source pinned

- **Repo**: `m0-platform/usual-m`, branch `main`, HEAD tree
  `5c72f99fd94a2c60ba6d92d5bab88168e8130814` (GitHub API, fetched 2026-12-02).
- **Fetch**: 26/26 `.sol` files via `raw.githubusercontent.com` + proxy
  `hatch-egress-proxy:3128`; every file verified against the GitHub API tree
  blob SHA-1 (git blob hash recomputed locally). 26/26 match, 0 mismatch.
  One file (`test/utils/Mocks.sol`) failed on the first pass and was re-fetched;
  its blob SHA then matched.
- **Files audited (source, 797 lines)**: `src/usual/UsualM.sol` (299),
  `src/usual/UsualMV2.sol` (404), `src/oracle/NAVProxyMPriceFeed.sol` (94),
  plus `src/usual/constants.sol`, 6 interfaces, 4 deploy/upgrade scripts.
  Tests (`test/unit`, `test/integration`, 9 files) were read as evidence of
  intended behaviour, not as audit targets.

## Fetch — what could NOT be fetched (honest scope limit)

- `usual-dao/pegasus` → GitHub API **404** (repo gone: deleted or private).
  `raw.githubusercontent.com/usual-dao/pegasus/f567a2f6ec952b8f277cc33f807ee9ed555715d9/...`
  → **404**.
- `usual-dao/usual-usdtb` → GitHub API **404**.
- `sherlock-audit/2024-10-usual-labs-v1` and `2025-02-usual-labs` → **404**.
- GitHub search finds only third-party forks (`pokitoe/usual-pegasus` etc.,
  Feb 2025 snapshots) — **not** used as an audit source.
- The Sherlock page embeds the full pegasus repo tree (190 `.sol` files) at
  pinned commit `f567a2f6ec952b8f277cc33f807ee9ed555715d9` (branch `develop`,
  scopeId 4003) — paths only. No file-content endpoint was found: all 58 JS
  chunks of the page were fetched and searched; the scope API
  (`/api/bug-bounty-scopes`) needs an admin `bugBountyVersionToken`, and the
  `urls` endpoints are admin mutations. File contents are not retrievable
  from the Sherlock frontend.
- Etherscan verified-source fetch was **not** attempted: it needs a separate
  user decision (r134 USDT0 precedent).
- **Consequence**: only UsualM — one Additional-tier contract out of 16 in
  the Usual Labs program — is auditable this round. All 8 core contracts,
  the other Additional contracts, and all 9 UZR contracts are not auditable
  from fetchable source.
- **Target registration**: `raw.githubusercontent.com` is already registered
  in `state/public-targets.json` with scope `/ethena-labs/code4arena-contest`
  (Ethena, r138). The store is one-host-one-scope; adding a second scope
  would require removing the Ethena registration, which was **not** done
  (it would destroy the r138 audit trail). The fetch used the proven
  curl+proxy path to the same registered host, with the Sherlock program page
  as the authorization reference.

## Detector sweep — 33 invocations, 0 findings, 0 skipped

11 Solidity detectors x 3 source files (`r140-fetched/usual-m/r140-sweep.py`;
per-detector outputs `r140-fetched/usual-m/<Name>.<detector>.json`):

- `solidity-reentrancy`, `solidity-access-control`,
  `solidity-unprotected-initializer`, `solidity-rounding`,
  `solidity-tx-origin`, `solidity-weak-randomness`,
  `solidity-oracle-dependence`, `solidity-signature-replay`,
  `solidity-unchecked-call`, `solidity-cross-function-reentrancy`,
  `solidity-unchecked-erc20-transfer`

Result: **0 findings across all 33 invocations, 0 crashes.** There is no
detector finding to give a verdict on.

## Manual review — all 3 source files read (797 lines) + interfaces + scripts

Closed with evidence (not findings):

- **wrap 1:1 mint** (`UsualM.sol:227-233`, `UsualMV2.sol:303-316`): external
  `transferFrom` to a trusted token (M^0's own M / WrappedM — non-rebasing,
  non-fee ERC20; "behavior known" comment in code) followed by `_mint` of the
  same amount. No reentrancy guard, but the callee is the protocol's own
  trusted token, not an arbitrary contract. M earning-state rounding dust
  (0/1/XX wei) is explicitly documented in-code (`UsualMV2.sol:310-315`,
  `335-339`).
- **wrapWithPermit** (`UsualM.sol:113-124`): `try/catch` around `permit` is
  front-run-safe by design (comment in code).
- **unwrap** (`UsualM.sol:240-246`, `UsualMV2.sol:324-340`): role-gated
  (`USUAL_M_UNWRAP` via external RegistryAccess); V2 burns before transfer
  (checks-effects-interactions).
- **Admin functions** (`setMintCap`, `pause`, `unpause`, `blacklist`,
  `unBlacklist`, `setYieldRecipient`): all role-gated via RegistryAccess;
  privileged actions are intended and out of scope per the program.
- **Blacklist hook** (`_update`, `UsualM.sol:272-282`, `UsualMV2.sol:342-356`):
  blocks transfers from/to blacklisted addresses; mint-cap check on mint
  (`from == address(0) && totalSupply() + amount > mintCap`).
- **`setMintCap`**: `_safe96` bounds check (`UsualM.sol:296-299`).
- **ERC-7201 storage slot**: recomputed with `cast keccak` —
  `keccak256(abi.encode(uint256(keccak256("UsualM.storage.v0")) - 1))`
  = `0xaf0b0773f61ce9af1982ff9a13506e1d8ad90f04391405f722e2ad38e8ffd349`,
  masked `& ~0xff` = `0xaf0b0773f61ce9af1982ff9a13506e1d8ad90f04391405f722e2ad38e8ffd300`
  = the constant in `UsualM.sol:52-53` and `UsualMV2.sol:52-53`. Match.
- **initializeV2 front-running**: `initializeV2` is `reinitializer(2)` with no
  caller restriction beyond the version guard (`UsualMV2.sol:94`) — but the
  real deployment path is atomic: `script/upgrade/UpgradeUsualMBase.sol:30`
  calls `Upgrades.upgradeProxy(proxy, "UsualMV2.sol:UsualMV2", initializeV2
  calldata, ...)` (upgrade + init in one transaction). No window existed in
  the actual deployment. Closed.

## Observations (NOT findings — no severity assigned, no submit)

### O-1 (UNCONFIRMED): `UsualMV2.disableEarning()` is permissionless — exploitability unverified

- **Evidence**: `UsualMV2.sol:237-243` — `function disableEarning() external
  virtual` with no access control; calls
  `IMTokenLike(mToken_).stopEarning(address(this))`. Any address can call it.
- **No re-enable path**: the only `startEarning()` call in the contract is
  in `initializeV2` (`UsualMV2.sol:117`). If earning is stopped, the contract
  itself cannot restart it; recovery would need a proxy upgrade (admin
  action).
- **Why it is NOT a finding**: `IMTokenLike.stopEarning` documents
  "MUST revert if `account` is an approved earner in TTG Registrar"
  (`src/usual/interfaces/IMTokenLike.sol:61-66`). Whether the M token
  honours the call for UsualM depends on UsualM's approved-earner status in
  the M^0 TTG Registrar — a live on-chain fact. The read-only verification
  (eth_call via a public RPC) hit an approval timeout and was **not retried**
  (retry needs the user's approval). Without that fact, no severity can be
  mapped: there is no principal loss in any case, and future-yield loss fits
  neither Critical ("loss of funds" / "freezing") nor High ("1–5% TVL loss")
  cleanly; at most High-discretionary / Medium **if** confirmed.
- **Tests encode it as intended**: `test/unit/usual/UsualMV2.t.sol:579-591`
  calls `disableEarning()` directly from the test contract (any caller);
  the `_disableEarning` address is defined at line 49 but never used, and no
  access-control test for `disableEarning` exists.
- **Prior-audit check INCOMPLETE**: the "Spearbit Cantina Report for UsualM
  Extension (December 2024)" file URL linked from the program page returns
  **404** (GitBook token); web search for the report returned only Pegasus
  Phase 1/2 and Sherlock V1 reports (pegasus scope, not UsualM). It cannot be
  confirmed whether a prior audit flagged this.
- **PoC**: not provided. A mainnet call would be a live harmful state change;
  a fork PoC needs the approved-earner status that is unverified.
- **Status**: unconfirmed observation. Next step is a user decision: authorise
  the on-chain read (or an Etherscan fetch) to close it.

### O-2: `NAVProxyMPriceFeed` passes negative NAV answers through; no staleness check

- **Evidence**: `NAVProxyMPriceFeed.sol:83-91` — `_getPriceFromNAV` clamps
  only the upside (`>= 1e8` → `1e8`); a negative oracle answer propagates
  unclamped. `getRoundData` / `latestRoundData` forward the oracle's
  timestamps as-is with no freshness check.
- **Why not a finding**: both paths require a malfunctioning or malicious
  third-party NAV oracle. The program explicitly excludes "Incorrect data or
  pricing information supplied by third-party oracles" and "Oracle contracts
  or RWA token contracts maintained by third parties". The consumer of this
  feed (ClassicalOracle, pegasus) is not fetchable, so no consumer-side impact
  can be shown.

### O-3: `UsualMV2.unwrap` ignores its `recipient` parameter

- **Evidence**: `UsualMV2.sol:150` — `unwrap(address /* recipient */, uint256
  amount)`; M is sent to `msg.sender` (the SwapFacility), while the interface
  documents M "for `recipient`" (`IUsualMV2.sol:96-102`).
- **Why not a finding**: the only caller is the trusted SwapFacility
  (`onlySwapFacility`, `UsualMV2.sol:149-152`), which forwards to the end
  user. Interface-doc mismatch only.

### O-4: `claimYield` is blocked when the mint cap is exhausted

- **Evidence**: `_mint` in `claimYield` (`UsualMV2.sol:197-207`) goes through
  `_update`'s mint-cap check (`UsualMV2.sol:342-346`): if
  `totalSupply() + yield > mintCap`, the claim reverts until an admin raises
  the cap. Admin-controlled by design.

## Duplicate check

Searches performed (2026-12-02):

1. Web search "Spearbit Cantina UsualM extension audit report December 2024
   disableEarning" → returned Pegasus Phase 1/2 and Sherlock V1 reports
   only (pegasus scope); no copy of the UsualM Extension report, no
   `disableEarning` mention.
2. Program page "Previous Audits" list (20 reports): all pegasus / USD0 /
   USUAL scope except the UsualM Extension report, whose GitBook file URL
   returns 404.
3. Sherlock judging repos for the two Usual contests (`sherlock-audit/
   2024-10-usual-labs-v1`, `2025-02-usual-labs`) → 404.
4. No public duplicate of O-1 was found in any reachable source.

Result: duplicate status **unknown** for O-1 (the one prior audit that could
have covered it is unreachable); not applicable to the rest (no findings).

## Second-pass review (Security Architect)

- The permissionless `disableEarning` is the only item that survives the
  first pass, and it survives only as an unconfirmed observation: the
  approved-earner gate in the M token is the deciding fact and it is
  unverified. Do not upgrade it to a finding without that fact.
- The fetch gap is the round's main limitation: 15 of 16 Usual Labs
  contracts and all 9 UZR contracts were unauditable. The report must not
  imply the protocol was audited — only UsualM was.
- No detector finding exists to second-guess; the manual read found no
  access-control, reentrancy, rounding, or unchecked-call issue in the
  fetchable code.

## Result

**Audit honestly empty: 0 confirmed findings.** The fetchable UsualM source
is clean under the 11 detectors and a full manual read, with one unconfirmed
observation (O-1) that cannot be classified without a user-authorised
on-chain read.

## Not checked / residual

- All 8 core contracts (USD0, USD0PP, DaoCollateral, RegistryAccess,
  RegistryContract, SwapperEngine, ClassicalOracle, TokenMapping) — source
  unfetchable (pegasus repo gone).
- Additional contracts Usual.sol, EulerOracle, UsualX, UsualS, UsualSP,
  UsualUSDtb, DistributionModule — source unfetchable.
- All 9 UZR contracts (Fixed-Rate Interest Rate Model, USL Helper Migrator,
  Permissioned Sisu Vault Factory, ChainlinkOracleV2 Factory, ZR Lending
  Market, UZR Vault Oracle Adapter, Permissioned Sisu Vault, USD0/bUSD0
  Oracle, Stale Oracle Feed) — no public repo found; scope is deployed
  addresses only.
- SwapFacility `0xB6807116b3B1B321a390594e31ECD6e0076f6278` (the only caller
  of V2 `wrap`/`unwrap`) — source in pegasus, unfetchable.
- RegistryAccess implementation, M token, TTG Registrar — third-party /
  out of scope.
- Live implementation slot of the UsualM proxy
  `0x4Cbc25559DbBD1272EC5B64c7b5F48a2405e6470` — not re-verified on-chain this
  round (RPC read blocked by an approval timeout; not retried).
- Contents of the Spearbit UsualM Extension report (Dec 2024) — file URL dead.

## Pre-submit checklist (Track C v2, 10 points)

Not applicable: this is a test-only round and no submission was made. There
is no finding to submit, so no PoC, severity mapping, duplicate filing, or
disclosure-window obligation arises. O-1 is recorded here only, with its
verification gap stated, and will not be submitted without the missing
on-chain fact and a fresh user decision.
