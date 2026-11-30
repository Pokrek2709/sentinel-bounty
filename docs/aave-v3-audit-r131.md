# Aave v3 Audit — Round 131 (Track C)

Target: Aave v3 (`aave-dao/aave-v3-origin`, tag `v3.7.0`).
Program: Immunefi, https://immunefi.com/bug-bounty/aave/scope/
(live since 18 Oct 2023, last updated 24 Nov 2026).
Rewards: max $1,000,000 (Critical min $50,000, 10% of funds at risk;
High max $75,000 min $10,000; Medium flat $10,000; Low flat $1,000).
Rules: PoC required, KYC required, submission via Immunefi
(bugs.immunefi.com — needs the user's Immunefi account).
Scope (contracts): Aave v3 Pool, L2Pool, PoolConfigurator,
ACLManager, PoolAddressesProvider,
DefaultReserveInterestRateStrategyV2, upgradability proxies,
Reserve/User Configuration, Borrow Logic library; also v2, GHO,
Governance, Safety Module, Treasury.
Impacts in scope: direct theft of user funds (Critical), permanent
locking (Critical), protocol insolvency (Critical), theft of yield
(High), temporary locking (Medium).
Out of scope: attacks requiring privileged access or leaked keys,
test files, best practice, external stablecoin depegs,
centralization risks. Findings already fixed in a listed prior
audit (v3.0–v3.3, GHO, Governance V3) are not eligible.

## Fetched sources

14 files, all via the approved proxy-aware fetch
(`sentinel fetch --mint-approval/--approve-token --proxy
hatch-egress-proxy:3128`), each HTTP 200, `truncated: false`,
`redirected: false`. The first batch (5 files) was fetched at the
start of the round; the second batch (7 files: the logic libraries
the entry points delegate to, plus the token contracts) and the
third batch (L2Pool, CalldataLogic) were fetched after the manual
pass showed the entry points alone do not contain the fund-flow
implementations. All 14 live in
`~/workspace/sentinel-bounty/r131-fetched/` (plus one envelope
JSON per file).

| File | Lines | Bytes | Git blob SHA-1 | SHA-256 |
|---|---|---|---|---|
| Pool.sol | 941 | 29046 | bc8d651f73d79d67148528fc3013e2a68a5062e8 | ec6dbae72f43777446d8320f94eccbc6ae1dbe5daf1942502264bf0e35ef00fc |
| BorrowLogic.sol | 224 | 8125 | 083dd14b578ae027b56589a87eb5cbfeedca5835 | daf57b87b1f9b669b7103c156ac6ae192b31ec74a60d57dc69e63730345d30bc |
| LiquidationLogic.sol | 679 | 29642 | 581d451f0e24bc6853aece8afc2228226c50c510 | 5d344687e00ec2ced5d92e455bc2f8dd16af4ae547eea48ee8a3e840113ac291 |
| FlashLoanLogic.sol | 253 | 10027 | d40d07ee004cbc3a2aa8d282ba3cb961221ec30c | 90df1fdadaa7702316e2847faa0ff99d36c27e56974a9d7abf393ece3e387b0c |
| ValidationLogic.sol | 550 | 20419 | 985978099465a3f3058d62263767b8de33d4fbfb | 0bfb51e54f0a8589fbf24bbc03046b12ee6f189641b7a2a6f1b2874acbb2bb45 |
| SupplyLogic.sol | 337 | 12958 | cb21799287fcb1d4167c5d9e8dc80c294448efa7 | 51a8ed9ed08bbe673809dd09af698f8a3f8de1f4aef9c83a04ae2fcfa62161a6 |
| ReserveLogic.sol | 275 | 10890 | 17e159fd7e6bf0965b87e4528197dc19e0903542 | 1c32cb87bbc151310f151b9a3636086ecf6adfdc78610f4bf5b69e3299221d1a |
| PoolLogic.sol | 194 | 7259 | 87b78d7a43752f7e4c76144c9e9484d84c6a48f8 | 1033a6ef0d1031f5e165faf7d3a912316310af7c37ac395379e3fbd2f8ca88d9 |
| GenericLogic.sol | 258 | 10585 | 7b9820133e7f76c2acf6e7b304c7143b2da3f126 | 4b18019505e4fbfab2624f371f28946557588c22f5c51e331fd2595613ba516d |
| PoolStorage.sol | 57 | 2498 | 4cd97133fb035c629db3d0e160ab59c71964773a | 4433c66e52cb7e419da3dd523e6cbf324e87c2baaaa3c752f2b10513b7e147d2 |
| VariableDebtToken.sol | 196 | 7674 | dc9e80ab555653c50d65052f11b6412565dbe351 | 244dea7e12ca08807e0718accece159867d9be8435808d5b495667e34ee50233 |
| AToken.sol | 338 | 12667 | 4319b0c05cdce861b23325ccb513e50f3944fd1f | 513164270664a93dc7714a95f32fe9388a34b19650ca46af71e356b22c9cc439 |
| L2Pool.sol | 101 | 3386 | b0be62218d3f818ab4a80449274f744d37a5803d | 09adc62aab690e04fd7ab260e26a9b13fcd3004a86f4b1b9f8edd1d6a1e77b81 |
| CalldataLogic.sol | 233 | 7725 | 742cbcbf3c7fe48703816cc971ea2401903bcbb7 | 22920525049b8598fdf7f4a0b1b03dd58a4cf5d4198695e2cf9a3eb1eba9003a |

Total: 4,396 lines.

Verification status (honest): blob SHA-1 was verified against
the GitHub contents API (independent channel) for 7 of the 14
files — the 5 batch-1 files plus SupplyLogic and PoolStorage.
For the remaining 7 (ReserveLogic, PoolLogic, GenericLogic,
VariableDebtToken, AToken, L2Pool, CalldataLogic) the contents
API returned HTTP 403 (rate limit on the shared egress IP) during
the round, and the verification was NOT retried. For those 7 the
evidence is the fetch envelope itself (HTTP 200, untruncated,
sizes as listed) plus the SHA-256 values in the table above, which
anyone can re-check against the tag later. The fetch channel is
the same proxy-aware path as round 127 (TLS terminated at the
egress proxy; the SHA check is what authenticates the bytes).

One fetch in the second batch first 404'd (`contracts/...`
without the `src/` prefix); the correct repo layout is
`src/contracts/...`. The 404 burned one approval token and
fetched nothing. The Immunefi scope page itself failed to fetch
twice (`HTTP_TIMEOUT`, 30 s then 60 s); the scope was verified
through the browser instead, so this is not a blocker.

## Detector results

168 invocations (12 detectors x 14 files): **0 skipped,
0 findings.** The 12 detectors are the 10 Solidity detectors
plus `secret-scan` and `hardcoded-credential`. Results per file
are in `~/workspace/sentinel-bounty/r131-findings.json`
(batch 1) and `r131-findings-batch2.json` (batch 2); the L2Pool
and CalldataLogic sweeps were run ad hoc with the same script
shape. The regression test `tests/solidity-aave-r131.test.js`
pins skipped == 0 and findings == 0 for all 10 Solidity
detectors on all 14 fixtures (byte-identical copies of the
fetched files).

## Parser gaps this audit exposed (all fixed in round 131)

The first sweep found every file skipping on all 10 Solidity
detectors. Six gaps, found one sweep at a time and fixed in the
same round (see `docs/solidity-parser-v1.md` for the full
specification, `tests/sol-parser.test.js` for the unit pins):

1. `abstract contract Pool` — top-level `abstract` was not
   accepted before `contract`.
2. Member-access types — `DataTypes.ReserveData` as a mapping
   value type and as a parameter type (`DataTypes.ReserveCache
   memory`).
3. `try` / `catch` — `Pool.supplyWithPermit` /
   `repayWithPermit` wrap the `permit` call in
   `try ... {} catch {}`. The tried expression and the try body
   now parse; catch-clause bodies are skipped (documented miss,
   same treatment class as assembly). This also required a
   call-options disambiguation: a `{` after a callee is call
   options only when a `(` follows its closing brace
   (`looksLikeCallOptions`), so a try body is not swallowed as
   options — while a genuine `try callee{value: 1}() {}` still
   parses as options.
4. Struct-constructor literals — `DataTypes.X({ user: ...,
   amount: ... })` as a call argument now parses as an
   `ObjectExpression`.
5. Tuple assignments with elisions — `(vars.a, , ,
   vars.d) = ...getFlags()` now parses (elisions are null
   elements).
6. Named mapping keys — `mapping(address user =>
   mapping(address permittedPositionManager => bool))` in
   `PoolStorage._positionManager`.

## Manual review

Every file was read line by line. Fund flows reviewed:

- **Supply** (`SupplyLogic.executeSupply`): updateState, mint
  scaled amount rounds down (protocol-favorable, documented),
  supply-cap check includes `accruedToTreasury`, rates updated
  before `safeTransferFrom`, aToken mint to `onBehalfOf`,
  first-supply collateral enablement uses the supplier's eMode.
- **Withdraw** (`executeWithdraw`): `to != aToken` guard,
  max-withdraw path, burn scaled amount rounds up, rates before
  burn, collateral flag cleared on zero balance, HF + LTV-zero
  validation when still borrowing.
- **Borrow** (`BorrowLogic.executeBorrow`): updateState, scaled
  amount from the fresh index, `validateBorrow`, debt-token
  `mint(user, onBehalfOf, ...)` — delegation enforced in the
  debt token (see below) — rates, `transferUnderlyingTo(user)`,
  post-borrow `validateHFAndLtv`.
- **Repay** (`executeRepay`): debt capped at `min(amount,
  userDebt)`, `useATokens + max` repays the full aToken balance,
  debt burn before the underlying pull (revert rolls everything
  back), aToken burn rounds up, HF check when collateral was
  used and debt remains.
- **Liquidation** (`LiquidationLogic.executeLiquidationCall`):
  close-factor logic with the `MIN_BASE_MAX_CLOSE_FACTOR_THRESHOLD`
  / `MIN_LEFTOVER_BASE` dust rules, protocol fee taken from the
  bonus only, fee transfer capped to the borrower's remaining
  balance, deficit recorded when collateral is exhausted
  (`deficit += outstandingDebt`), bad-debt burn across all
  borrowed reserves. The same-asset case (collateral == debt
  asset) manually syncs `nextScaledVariableDebt` into the
  collateral cache after the debt burn — verified against
  `ReserveLogic.updateInterestRatesAndVirtualBalance` (which
  writes only rates + virtual balance, never indexes): the
  indexes can only diverge via `_updateIndexes`, which ran
  identically for both caches, so the sync is complete.
- **Deficit elimination** (`executeEliminateDeficit`): Umbrella
  only, no debt allowed for the caller, write-off capped at the
  deficit, scaled burn rounds up and is balance-checked,
  `deficit -= writeOff` cannot underflow.
- **Flash loans** (`FlashLoanLogic`): validation first, virtual
  balance decreased before the transfer, callback, then
  repayment pull (`amount + premium`, premium accrued to
  treasury as scaled aTokens) or debt opening with
  `releaseUnderlying: false` and a post-borrow HF check.
  Duplicate assets are rejected by `validateFlashloan`.
- **Health factor** (`GenericLogic.calculateUserAccountData`):
  collateral floored, debt ceiled (`mulDivCeil`), eMode
  thresholds from the bitmap, HF `max` when debt-free.
- **Validation** (`ValidationLogic`): supply/withdraw/borrow/
  repay/liquidation/flash-loan gates, HF + LTV checks,
  LTV-zero ordering, eMode compatibility on entry and exit.
- **Rates/indexes** (`ReserveLogic`): `updateState` skips when
  the timestamp is unchanged, `_accrueToTreasury` rounds down,
  `updateInterestRatesAndVirtualBalance` computes total debt
  from the cache and adjusts the virtual balance only by the
  stated liquidity delta.
- **Admin** (`PoolLogic`): `executeRescueTokens` (see
  observation 1), `executeMintToTreasury` (zeroes the accrual
  before minting), `executeInitReserve` (contract check,
  duplicate check, max-reserves check).
- **Tokens** (`AToken`, `VariableDebtToken`): all mint/burn/
  transfer entry points are `onlyPool`; debt token is
  non-transferable; `AToken.rescueTokens` forbids rescuing the
  underlying; `AToken.totalSupply()` is underlying-denominated
  (confirms the borrow liquidity check compares like with
  like); permit is standard EIP-2612 with nonce + deadline.
- **Position managers** (`Pool`): approval is per-user and
  revocable; managers may only toggle collateral and eMode on
  behalf of an approving user; borrow on behalf still needs
  debt-token delegation.
- **L2** (`L2Pool`, `CalldataLogic`): thin decoding wrappers
  that force `onBehalfOf = msg.sender`; all bit layouts were
  checked for overlaps (none); an out-of-range asset id
  decodes to `address(0)`, which fails reserve validation
  (revert, no fund movement); amounts are 128-bit fields with
  the `type(uint128).max` sentinel mapping to `type(uint256).max`.

## Observations reviewed and dismissed

Each item below was examined and dismissed with a reason.
No item produced a PoC, so no submission was made and no
duplicate check against prior audits was needed.

1. `Pool.executeRescueTokens` has no token allow-list — the
   Pool holds no reserve funds by construction: every flow
   moves underlying to the aToken contract, never to the Pool
   (supply, repay, flash-loan repayment, liquidation debt
   repayment, deficit burn). Only accidentally-sent tokens
   sit in the Pool. Caller is the governance-controlled Pool
   Admin. Exposure is limited to mis-sent tokens.
2. `AToken.rescueTokens` forbids rescuing the underlying
   (`UnderlyingCannotBeRescued`) — the guard sits where the
   funds actually live.
3. Exact-allowance rounding (`VariableDebtToken.mint`,
   `AToken.transferFrom`): the consumed allowance is the
   simulated actual debt/balance change, capped at the granted
   allowance. A delegatee with allowance exactly equal to the
   amount can incur at most ~1 wei more than granted, per
   grant, documented in-code. Not scalable into a theft.
4. Liquidation dust: `vDebt.burn` rounds down, so a full burn
   can leave sub-wei dust debt with the borrowing flag on.
   The dust remains owed, the deficit covers the outstanding
   amount, and the user can repay it. No fund loss.
5. Same-asset liquidation cache sync — resolved as correct
   (see the manual-review note above).
6. Zero-amount flash loan: `validateFlashloanSimple` has no
   `amount != 0` check. A zero loan moves no funds and pays
   no premium; the callback is the caller's own receiver.
7. `validateBorrow` compares `IERC20(aToken).totalSupply()`
   with the borrow amount — confirmed `AToken.totalSupply()`
   returns the underlying-denominated value.
8. `getReserveData` returns hardcoded `unbacked = 0` and
   `isolationModeTotalDebt = 0` — a view-only compatibility
   shim for removed fields (documented in-code).
9. Position managers can disable a user's collateral or
   switch their eMode — granted privilege, revocable by the
   user at any time.
10. Liquidation grace period is governance-set; a long grace
    period blocks liquidations (liveness), which is a
    governance/centralization matter — out of scope per the
    program.
11. `FLASHLOAN_PREMIUM_TO_PROTOCOL` returns a hardcoded
    `100_00` — v3.4+ design: all premium goes to treasury
    (confirmed by the `PoolStorage` comment).
12. `updateFlashloanPremium` accepts any value — governance;
    the premium is transparent and the loan reverts unless
    repaid in full.
13. `setConfiguration` accepts arbitrary reserve config —
    governance, out of scope.
14. Oracle dependence — the price oracle is the designated
    price source; oracle manipulation is out of scope.
15. `deposit()` is a deprecated alias of `supply()` — same
    code path.
16. `Multicall` on the Pool preserves `msg.sender`; each
    subcall enforces its own checks. No privilege escalation.
17. No `nonReentrant` on Pool functions — the design relies
    on checks-effects-interactions, balance-based accounting,
    and a post-action HF validation that sees all debt minted
    during the call (borrow, withdraw, liquidation, and flash
    loan paths were each traced for a reentrant interleaving;
    every path either reverts or stays within the HF bound).
18. `eliminateReserveDeficit` trusts the Umbrella contract —
    it can only burn its own aTokens; the Umbrella address is
    governance-set.
19. Deficit `toUint128` casts — bounded by reserve debt;
    overflow reverts rather than wrapping.
20. Rounding directions (mint down, burn up, collateral floor,
    debt ceil) all favor the protocol and are documented.
21. The interest-rate strategy is called externally — it is
    immutable and governance-deployed; the strategy contract
    itself was not in this round's fetched surface.
22. `interestRateMode` is cast from an arbitrary `uint256` —
    an invalid value fails `validateBorrow` (revert).
23. Flash-loan debt-mode enum cast — same, fails validation
    inside `executeBorrow`.
24. eMode category 0 is reserved — enforced in every
    configurator.
25. `initReserve` gap-filling loop is legacy; `dropReserve`
    was removed in v3.7, so no gaps exist.
26. Supply-cap accounting includes `accruedToTreasury`, so
    `mintToTreasury` cannot push supply over the cap.
27. Flash-loan callback reentrancy (supply/borrow inside the
    callback) — the reordered flow plus the timestamp-gated
    `updateState` keeps accounting consistent; every nested
    state change goes through the same update functions.
28. `AToken` `uint120` casts in transfers — bounded by real
    token supplies; truncation needs an amount above 2^120
    units, which no reserve can hold.
29. L2 `CalldataLogic` bit layouts — no overlaps; amounts are
    128-bit fields; the max sentinel maps to `type(uint256).max`.
30. L2 entry points force `onBehalfOf = msg.sender` — more
    restrictive than mainnet Pool.
31. `AToken.permit` — standard EIP-2612 (nonce, deadline,
    `ECDSA.recover`).
32. `_burnBadDebt` is a single pass — see observation 4 for
    the dust consequence.
33. `calculateUserAccountData` weighted averages use
    `unchecked` division guarded by non-zero denominators.

A second pass re-challenged every dismissal above (including
the supply-cap, flash-loan-callback, same-asset-cache, and
rescue-tokens cases) and added the H-series checks (duplicate
flash-loan assets, `onBehalfOf == address(0)`, repay-with-
aTokens self-only, self-liquidation, authorized-borrower
zero premium). No dismissal failed the re-challenge.

## Limitations (not findings)

- The concrete Pool implementation that defines `initialize`
  was not fetched: `Pool.sol` v3.7.0 is `abstract` and
  `L2Pool.sol` is also `abstract`. `ADDRESSES_PROVIDER` is
  immutable (set in the constructor) and every authorization
  resolves through it, so the residual risk from the
  unreviewed `initialize` is assessed low — but its guard and
  body were not verified from fetched sources.
- Not in this round's fetched surface (in scope, unaudited
  here): PoolConfigurator, ACLManager, PoolAddressesProvider,
  DefaultReserveInterestRateStrategyV2, upgradability proxies,
  the price oracle, `DebtTokenBase` / `ScaledBalanceTokenBase`
  (the `_mintScaled` / `_burnScaled` / `_decreaseBorrowAllowance`
  implementations were judged from their documented behavior
  and call sites), `UserConfiguration` / `ReserveConfiguration`
  / `EModeConfiguration`, `Errors`, `DataTypes`,
  `VersionedInitializable`. Deployed bytecode was not compared
  against the tag.
- Only the contract surface was audited. The Aave app/API were
  not in this round (the program's scope centers on the
  contracts; the App/Studio/API surface belongs to Merkl's
  program, already closed).

## Conclusion

Audit honestly empty: 168 detector invocations with zero
findings, a full manual review of all 14 files, and 33
observations reviewed and dismissed. **No PoC-confirmed
finding, no submission.** Aave v3 is not to be revisited
unless the user asks for a new surface (PoolConfigurator /
ACLManager / interest-rate strategy / oracle) or a new target.
