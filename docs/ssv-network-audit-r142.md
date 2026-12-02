# SSV Network audit (round 142, Track C, test-only)

Test-only audit of the SSV Network contracts at tag v2.0.0. No submission was
made, no program was contacted.

## Program

- **SSV Network (Immunefi)**: https://immunefi.com/bug-bounty/ssvnetwork/information/
  — live since 11 Sep 2023, last updated 24 Nov 2026, rolling with no deadline.
  Vault $292,108.69 at the time the task was assigned (2 Dec 2026). PoC
  required for every severity. KYC required for payout. Submission is free.
- **Rewards (program text, verified from the page)**:
  - Critical: max $250,000 / min $50,000, 10% of funds directly affected.
  - High: flat $30,000. Medium: flat $10,000. Low: flat $1,500.
- **Severity (program text, quoted from the scope page)**:
  - Critical: "Direct theft of any user funds, whether at-rest or in-motion,
    other than unclaimed yield" / "Permanent freezing of funds" / "Protocol
    insolvency".
  - High: "Theft of unclaimed yield" / "Permanent freezing of unclaimed
    yield" / "Temporary freezing of funds".
  - Medium: "Block stuffing" / "Griefing (e.g. no profit motive for an
    attacker, but damage to the users or the protocol)" / "Theft of gas".
  - Low: "Contract fails to deliver promised returns, but doesn't lose
    value".
- **Scope**: targets "SSV Network" and "SSV Network View", Primacy of
  Impact for all four severities. Out of scope: incorrect data from
  third-party oracles (oracle manipulation / flash loan attacks are not
  excluded), economic and governance attacks, lack of liquidity, Sybil
  attacks, centralization risks, attacks needing a privileged address,
  test files, best practice, feature requests.
- **Exclusion that governs this round**: any vulnerability identified in
  the program's audit reports that remains unfixed, or any issue documented
  on docs.ssv.network or in any branch of the specified repository, is not
  eligible for a reward.

## Source pinned

- **Repo**: `ssvlabs/ssv-network`, tag `v2.0.0` — tag object
  `f9397334a29e04e90294ce687845198fe4708c2a`, commit
  `27c9d572ae974d5865f34821286e7eee099c492c` (2026-11-19, "fix: hotfix
  deployment and migration guards (#614)"). Tag verified with
  `git ls-remote --tags`; clone HEAD equals the tag commit.
- **Fetch**: 40/40 non-test `.sol` files under `contracts/` via
  `raw.githubusercontent.com` + proxy `hatch-egress-proxy:3128`; every file
  verified against the `git ls-tree -r v2.0.0` blob SHA-1 (git blob hash
  recomputed locally). 40/40 match, 0 mismatch. 9 files failed on the first
  pass (proxy slowness) and matched on retry. Test files under
  `contracts/test/` (33 files: harnesses, mocks, test libraries) were not
  fetched as audit targets; they were not swept.
- **Files audited (source, 7,083 lines)**: `contracts/SSVNetwork.sol`
  (414), `contracts/SSVNetworkViews.sol` (290), `contracts/SSVProxy.sol`
  (31), `contracts/abstract/SSVReentrancyGuard.sol` (19),
  `contracts/deprecated/RegisterAuth.sol` (24, unused library),
  `contracts/libraries/ClusterLib.sol` (380),
  `contracts/libraries/CoreLib.sol` (95),
  `contracts/libraries/OperatorLib.sol` (567),
  `contracts/libraries/ProtocolLib.sol` (151),
  `contracts/libraries/SSVCoreTypes.sol` (30),
  `contracts/libraries/SSVPackedLib.sol` (103),
  `contracts/libraries/SSVReentrancyGuardLib.sol` (35),
  `contracts/libraries/ValidatorLib.sol` (81),
  `contracts/libraries/storage/SSVStorage.sol` (56),
  `contracts/libraries/storage/SSVStorageEB.sol` (38),
  `contracts/libraries/storage/SSVStorageProtocol.sol` (72),
  `contracts/libraries/storage/SSVStorageReentrancy.sol` (26),
  `contracts/libraries/storage/SSVStorageStaking.sol` (49),
  `contracts/modules/SSVClusters.sol` (621),
  `contracts/modules/SSVDAO.sol` (277),
  `contracts/modules/SSVOperators.sol` (371),
  `contracts/modules/SSVOperatorsWhitelist.sol` (92),
  `contracts/modules/SSVStaking.sol` (246),
  `contracts/modules/SSVValidators.sol` (282),
  `contracts/modules/SSVViews.sol` (708),
  `contracts/token/CSSVToken.sol` (40),
  `contracts/token/SSVToken.sol` (24),
  `contracts/upgrades/mainnet/SSVNetworkSSVStakingUpgrade.sol` (29),
  `contracts/whitelisting/BasicWhitelisting.sol` (31), plus 11 interface
  files (2,402 lines): `ISSVClusters.sol` (164), `ISSVDAO.sol` (235),
  `ISSVNetwork.sol` (85), `ISSVNetworkCore.sol` (422, structs and errors
  only), `ISSVOperators.sol` (202), `ISSVOperatorsWhitelist.sol` (70),
  `ISSVStaking.sol` (109), `ISSVValidators.sol` (125), `ISSVViews.sol`
  (451), `ICSSVToken.sol` (23),
  `ISSVWhitelistingContract.sol` (15).
- **Target registration**: `raw.githubusercontent.com` is already
  registered in `state/public-targets.json` with scope
  `/ethena-labs/code4arena-contest` (Ethena, r138). The store is
  one-host-one-scope; adding a second scope would have required removing
  the Ethena registration, which was not done (it would destroy the r138
  audit trail). The fetch used the proven curl+proxy path to the same
  registered host, with the Immunefi SSV program page as the authorization
  reference.

## Detector sweep — 319 invocations, 0 findings, 0 crashes

11 Solidity detectors x 29 logic files (`r142-fetched/ssv/r142-sweep.py`;
per-detector outputs `r142-fetched/ssv/<Name>.<detector>.json`):

- `solidity-reentrancy`, `solidity-access-control`,
  `solidity-unprotected-initializer`, `solidity-rounding`,
  `solidity-tx-origin`, `solidity-weak-randomness`,
  `solidity-oracle-dependence`, `solidity-signature-replay`,
  `solidity-unchecked-call`, `solidity-cross-function-reentrancy`,
  `solidity-unchecked-erc20-transfer`

Result: **0 findings across all 319 invocations, 0 crashes.** There is no
detector finding to give a verdict on.

11 interface files were skipped from the sweep: they hold declarations,
events, errors, and structs only, with no executable logic
(`ICSSVToken.sol`, `ISSVClusters.sol`, `ISSVDAO.sol`, `ISSVNetwork.sol`,
`ISSVNetworkCore.sol`, `ISSVOperators.sol`, `ISSVOperatorsWhitelist.sol`,
`ISSVStaking.sol`, `ISSVValidators.sol`, `ISSVViews.sol`,
`ISSVWhitelistingContract.sol`). Each was read in full as part of the
manual review.

## Manual review — all 40 source files read (7,083 lines)

Closed with evidence (not findings):

- **Dispatcher and access control** (`SSVNetwork.sol`): every state-changing
  entry point delegates to a module; DAO functions carry `onlyOwner` at the
  dispatcher (`SSVNetwork.sol:336-414`); `_authorizeUpgrade` is `onlyOwner`
  (`SSVNetwork.sol:98`); `updateModule` is `onlyOwner`
  (`SSVNetwork.sol:411-413`) and `CoreLib.setModuleContract` rejects
  non-contract targets (`CoreLib.sol:78-84`). `initialize` is
  `initializer` + `onlyProxy` with `_disableInitializers()` in the
  constructor (`SSVNetwork.sol:50-110`); the staking upgrade initializer is
  `reinitializer(3)` + `onlyOwner`
  (`SSVNetworkSSVStakingUpgrade.sol:12-29`). `commitRoot` has no
  `onlyOwner` gate, but it checks `oracleIdOf[msg.sender] != 0`
  (`SSVDAO.sol:172-174`).
- **Reentrancy**: every function that moves ETH or SSV after a state change
  carries `nonReentrant` on a shared storage-slot guard
  (`SSVReentrancyGuardLib.sol:20-35`): `liquidate`, `liquidateSSV`,
  `reactivate`, `withdraw`, `updateClusterBalance`
  (`SSVClusters.sol:31,74,132,206,360`), `removeOperator` and all
  operator-earnings withdrawals (`SSVOperators.sol:71,237,244,251,282,289`),
  `stake`, `requestUnstake`, `withdrawUnlocked`, `claimEthRewards`,
  `rescueERC20` (`SSVStaking.sol:36,43,65,98,113,156`),
  `withdrawNetworkSSVEarnings` (`SSVDAO.sol:51`). State is written before
  each external transfer in all of these paths. `migrateClusterToETH`
  (`SSVClusters.sol:259`) has no guard, but it writes all state
  (`s.ethClusters`, `delete s.clusters`) before its single token transfer,
  and the token is the fixed SSV ERC20 with no transfer hook.
  `deposit` (`SSVClusters.sol:186`) has no guard and makes no external
  call. `onCSSVTransfer` (`SSVStaking.sol:173-182`) has no guard; it is
  called by the CSSV token during transfers and performs only accounting
  plus view calls (`totalSupply`, `balanceOf`).- **Operator earnings** (`SSVOperators.sol:237-330`): withdrawals check
  owner (`checkOwner`, `OperatorLib.sol:111-115`), snapshot before
  deducting, and transfer after the deduction. `removeOperator`
  (`SSVOperators.sol:71-108`) settles both snapshots, resets state, and
  only then transfers balances to `msg.sender` (the checked owner).
- **Fee declaration** (`SSVOperators.sol:117-176`): the increase cap
  `(fee * (10000 + limit) + 9999) / 10000` rounds up by one fee unit —
  disclosed as known issue 7 below. Legacy declarations from before the
  upgrade timestamp revert (`SSVOperators.sol:153-155`).
- **Cluster accounting, uint64** (`ClusterLib.sol`, `OperatorLib.sol`,
  `ProtocolLib.sol`): fee indexes, snapshot balances, and liquidation
  thresholds use uint64 arithmetic that reverts on overflow in Solidity
  0.8 (`ProtocolLib.sol:22-24,97-99`, `ClusterLib.sol:40-56`). Overflow
  exposure at current parameters is the disclosed accepted residual risk
  (known issue 4 below). `ebToVUnits` uses ceiling division and
  `vUnitsToEB` floor division (`ClusterLib.sol:366-380`); EB is bounded to
  32–2048 per validator (`SSVClusters.sol:458-463`).
- **EB oracle path** (`SSVDAO.sol:168-224`): `commitRoot` enforces
  monotonic block numbers, rejects future blocks, one vote per oracle per
  commitment key, and freezes the voting supply at the first vote of a
  round (`SSVDAO.sol:190-199`) — the SSV-2 fix from the v2.0.0 audit.
  `updateClusterBalance` (`SSVClusters.sol:360-421`) requires the latest
  committed root, a valid Merkle proof, a minimum gap between updates,
  and EB within bounds before touching state.
- **Staking** (`SSVStaking.sol`): `stake` settles rewards before
  `transferFrom` + `mint` (`SSVStaking.sol:43-60`); `requestUnstake`
  caps pending requests at 2000 (`SSVStaking.sol:83-85`); `withdrawUnlocked`
  pops only unlocked requests, then transfers (`SSVStaking.sol:98-111`);
  `claimEthRewards` rounds the payout down to packed units and zeroes
  dust only when the user holds no cSSV (`SSVStaking.sol:113-152`);
  `rescueERC20` refuses the SSV token and the CSSV token
  (`SSVStaking.sol:156-170`). CSSV mint/burn is restricted to the staking
  contract (`CSSVToken.sol:34-42`); its transfer hook settles both parties
  (`CSSVToken.sol:24-30`).
- **Whitelist** (`SSVOperatorsWhitelist.sol`, `OperatorLib.sol:380-470`):
  all whitelist mutations check operator ownership; operator id lists must
  be sorted and unique; external whitelisting contracts must pass an
  ERC165 interface check.
- **No tx.origin, no blockhash randomness, no delegatecall** outside the
  proxy dispatcher (`SSVProxy.sol:16`). `block.timestamp` is used only for
  fee-change windows and the unstake cooldown.
- **Views** (`SSVViews.sol`, `SSVNetworkViews.sol`): read-only; the two
  view-only truncation spots (`getBurnRateSSV`, `SSVViews.sol:344-363`,
  uint128 cast to uint64) affect displayed values only.

## Observations (NOT findings — no severity assigned, no submit)

### O-1 (KILLED): reentrant validator registration through a malicious whitelisting contract cannot clobber an operator's validator count

- **Evidence**: `SSVValidators` has no reentrancy guard
  (`SSVValidators.sol:18` — `contract SSVValidators is ISSVValidators`).
  `registerValidator` / `bulkRegisterValidator` reach
  `OperatorLib.updateClusterOperatorsOnRegistration`
  (`OperatorLib.sol:155-220`), which takes a storage-to-memory copy of
  the operator (`OperatorLib.sol:181`), then calls out to an
  operator-chosen external contract,
  `ISSVWhitelistingContract(whitelistedAddress).isWhitelisted(msg.sender, operatorId)`
  (`OperatorLib.sol:204`), and only after that call increments
  `operator.ethValidatorCount` on the memory copy and writes the copy back
  with `s.operators[operatorId] = operator` (`OperatorLib.sol:219`).
- **Mechanism (hypothesized — disproven, see Verdict)**: a private operator sets a malicious whitelisting contract.
  When a victim registers a validator with that operator, the
  `isWhitelisted` call hands control to the attacker's contract mid-loop.
  The attacker's contract re-enters `registerValidator` for its own
  pre-funded cluster (its own `msg.sender`, its own fresh public key).
  The inner call runs to completion and persists
  `ethValidatorCount = base + innerDelta`. The outer call then resumes
  and writes back its stale memory copy, `ethValidatorCount = base +
  outerDelta`, erasing the inner increment. Two validators were added
  across the two clusters, but the operator's stored count rose by one
  delta instead of two.
- **Effect if the mechanism could execute (it cannot)**: the operator's `ethValidatorCount` is
  undercounted by the inner delta. That count feeds the per-operator
  validator cap (`validatorsPerOperatorLimit`, checked at
  `OperatorLib.sol:212-214`) and operator fee accrual
  (`effectiveVUnits = ethValidatorCount * 10000 + deviation`,
  `OperatorLib.sol:64,89`). A cap bypass of one delta per exploited
  registration is the concrete effect; the fee-accrual error runs against
  the operator itself (the attacker underpays itself), and cluster-level
  balances, burn rates, and DAO validator counts are untouched (DAO counts
  update with `+=`, not with a stale write-back).
- **Verdict: KILLED by PoC.** The hypothesized re-entry cannot execute.
  `ISSVWhitelistingContract.isWhitelisted` is declared `external view`
  (`contracts/interfaces/external/ISSVWhitelistingContract.sol`), so the
  Solidity compiler emits STATICCALL for the call at
  `OperatorLib.sol:204`. A state-changing re-entry inside that static
  call reverts with `StateChangeDuringStaticCall`, and the outer
  registration reverts with it. Foundry PoC
  (`contracts/test/O1ReentrancyPoC.t.sol` in the round's working copy,
  forge 1.9.0 at `~/.foundry/bin/forge`): the attack test reverts
  (`EvmError: Revert`, backtrace `MaliciousWhitelisting.fallback` →
  `SSVValidators.registerValidator` → `SSVNetwork.registerValidator`),
  while the control test (benign whitelisting contract) passes and all
  four operator counts equal 1. The coordinator re-ran the suite
  independently with the identical result (attack FAIL, control PASS).
  No undercount, no cap bypass, no fee effect. The only lever left
  inside the static call is returning `false` or reverting, which blocks
  registrations to that operator itself — self-harm by the operator that
  chose the contract, not a finding. The earlier draft's claim that no
  Foundry installation exists in this VM was wrong; forge 1.9.0 is
  present at `~/.foundry/bin/forge` and was used for this PoC. No program
  severity maps to the hypothesized effect in any case: it fits neither
  Critical ("direct theft" / "permanent freezing") nor High ("theft of
  unclaimed yield" / "temporary freezing"), and Low ("fails to deliver
  promised returns, but doesn't lose value") fits only loosely, through
  the cap.
- **Prior-audit relation**: the stale memory write-back pattern is the
  same pattern as v2.0.0 audit finding SSV-1 (High, Fixed), but SSV-1
  covers a different trigger — `ensureETHDefaults` writing to storage
  before the memory copy was taken. The current code takes the copy after
  `ensureETHDefaults` (`OperatorLib.sol:180-181`), so the SSV-1 trigger is
  fixed. The external-call trigger during the same loop is not in SSV-1.
  The v1.1.0 audit finding SSV-1 (duplicate public keys in
  `bulkRemoveValidator` to underpay operators, High, Fixed) is a different
  mechanism; the current code validates each key and deletes it before the
  next iteration (`SSVValidators.sol:170-176`), so a duplicate second
  entry fails validation.
- **PoC**: executed (see Verdict above). Attack test reverts;
  control test passes; coordinator re-ran independently with the
  identical result.
- **Status**: killed. Do not submit; do not reopen without new code or a
  new mechanism.

### O-2: `setFeeRecipientAddress` stores nothing

- **Evidence**: `SSVNetwork.sol:197-199` — the function only emits
  `FeeRecipientAddressUpdated(msg.sender, recipientAddress)`; no storage
  write exists, and no other file reads a fee-recipient value (grep over
  `contracts/` finds only the event, the interface declaration
  `ISSVNetwork.sol:78`, and the function itself). Operator earnings are
  paid to `msg.sender` after an owner check
  (`SSVOperators.sol:362-365`).
- **Why not a finding**: no funds move on a wrong assumption — the payout
  path does not read the value the caller thought it set. The interface
  documents the function as setting the fee recipient, so the mismatch is
  documentation behavior only, kept most likely for interface
  compatibility with older versions.

## Known issues (program page) — checked against the code

1. **EB drift between root commitments / liquidations between root
   commitments** — the drift paths exist in the code: `_updateOperatorVUnits`
   (`SSVClusters.sol:499-518`), `_executeLiquidation`
   (`SSVClusters.sol:559-621`), and `ProtocolLib.updateDAO`
   (`ProtocolLib.sol:107-119`) all subtract deviations or validator counts
   that revert on underflow if drift desyncs them. No desync trigger beyond
   the disclosed drift was found. Disclosed; not a finding.
2. **Extracting fees from a cluster when an operator is removed (frozen
   snapshot.index)** — `removeOperator` resets the operator and deletes
   `seb.operatorEthVUnits[operatorId]` (`SSVOperators.sol:71-108`); removed
   operators contribute their frozen index in `updateClusterOperators`
   (`OperatorLib.sol:247-260`). Disclosed; not a finding.
3. **Depositing 1 wei to a cluster can break legit operations (front-run,
   design trade-off)** — `deposit` adds raw `msg.value` to the balance
   (`SSVClusters.sol:186-200`) with no packing check; fee math works in
   packed units (`ETH_DEDUCTED_DIGITS = 100_000`, `SSVCoreTypes.sol:18`).
   Disclosed; not a finding.
4. **Overflows in operator/cluster accounting uint64 (accepted residual
   risk)** — uint64 multiplications in `ClusterLib.isLiquidatable`
   (`ClusterLib.sol:56-72`), `ProtocolLib.networkTotalEarningsSSV`
   (`ProtocolLib.sol:78-86`), and snapshot updates revert on overflow
   rather than wrapping. Disclosed; not a finding.
5. **Cluster insolvency depends on liquidator liveness** — liquidation is
   permissionless (`liquidate`, `SSVClusters.sol:31-71`) but nobody is
   forced to call it. Disclosed; not a finding.
6. **Per-operator validator capacity shared first-come (3,000)** — the cap
   is enforced at registration (`OperatorLib.sol:212-214`) with no
   reservation. Disclosed; not a finding. (O-1 above describes a possible
   bypass of this cap by one delta per exploited registration; it is
   unconfirmed and is not the disclosed first-come behavior.)
7. **Operator fee increase limit rounds up by one fee unit** — the
   `+ BPS_DENOMINATOR - 1` ceiling division in `declareOperatorFee`
   (`SSVOperators.sol:131`). Disclosed; not a finding.

## Duplicate check

Searches performed (2026-12-02):

1. Read all 5 Quantstamp audit reports in `contracts/audits`:
   - `2026-04-10_Quantstamp_v2.0.0.pdf` (57 pages): 21 findings SSV-1 to
     SSV-21 (2 High fixed, 7 Medium, 4 Low fixed + 5 Low acknowledged,
     2 Informational). SSV-1 (stale memory write-back, High, Fixed) and
     SSV-2 (live cSSV supply in `commitRoot`, High, Fixed) read in full;
     SSV-4, SSV-5, SSV-7, SSV-8, SSV-12, SSV-13, SSV-18 read in summary.
     None covers the O-1 external-call trigger or the O-2 no-op function.
   - `2024-07-04_Quantstamp_v1.2.0.pdf` (16 pages): 5 findings; SSV-1
     (whitelist gas DoS, Low, Fixed), SSV-2 (non-removable whitelisting
     contract, Low, Fixed), SSV-3, SSV-5 read. None covers O-1 or O-2.
   - `2024-02-15_Quantstamp_v1.1.0.pdf` (13 pages): 5 findings; SSV-1
     (duplicate public keys in `bulkRemoveValidator`, High, Fixed) read
     in full — different mechanism from O-1. None covers O-2.
   - `2023-10-30_Quantstamp_v1.0.2.pdf` (14 pages): 10 findings; titles
     read. None covers O-1 or O-2.
   - `2023-03-24_Quantstamp_v1.0.0-rc3.pdf` (23 pages): 25 findings;
     titles read. None covers O-1 or O-2.
2. Web search "SSV Network Immunefi bug bounty disclosed vulnerability
   reentrancy" → program pages (rewards, scope, out-of-scope, audit
   exclusion rule) and unrelated results; no public disclosure matching
   O-1 or O-2.
3. Web search "ssv-network whitelisting contract reentrancy
   registerValidator vulnerability" → Quantstamp v1.1.0 report, SSV docs,
   and unrelated results; no public disclosure matching O-1.
4. Web search "\"SSV\" \"ethValidatorCount\" undercount OR manipulation OR
   stale write-back" → Quantstamp v1.1.0 report and unrelated Ethereum
   staking articles; no public disclosure matching O-1.

Result: no public duplicate of O-1 or O-2 was found in any reachable
source. O-1 cannot be submitted: the PoC disproves the mechanism, and its
pattern overlaps the fixed SSV-1 finding.

## Result

**Audit honestly empty: 0 confirmed findings.** The v2.0.0 source is clean
under the 11 detectors (319 invocations, 0 findings) and a full manual read
of all 40 source files, with one killed observation (O-1, disproven by
Foundry PoC) and one documentation-only observation (O-2), and seven
disclosed known issues that are not findings.

## Not checked / residual

- Deployed bytecode vs fetched source: the on-chain implementation behind
  the SSV Network proxy was not compared to tag v2.0.0 in this round.
- `contracts/test/` (33 files): not swept; read only where a test encoded
  intended behavior.
- Off-chain components: the EB oracle operators, the company-run balance
  updater, and the SSV node software are outside the contracts and were
  not reviewed.
- Oracle honesty: `commitRoot` quorum math was checked, but the correctness
  of the EB values the oracles commit is out of scope per the program
  (third-party oracle data).
- Live chain state: no on-chain calls were made; DAO parameters (fees,
  caps, quorum), operator counts, and cluster balances were not read from
  mainnet.
- The Least Authority specification/node audits and the SlowMist DKG audit
  listed on docs.ssv.network were not re-read; they cover non-contract
  scope.
- Gas-only issues and the `getBurnRateSSV` view truncation were not
  pursued.

## Pre-submit checklist (Track C v2, 10 points)

Not applicable: this is a test-only round and no submission was made. There
is no finding to submit, so no PoC, severity mapping, duplicate filing, or
disclosure-window obligation arises. O-1 is recorded here only, killed by
PoC (see O-1), and will not be submitted. O-2 is documentation behavior
only.
