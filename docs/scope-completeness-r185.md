# Scope completeness, round 185 — anchor→v9.0.0 diff for the bridge core + impact on the r177 verdict

Status: **round report, analysis + diff, test-only, no submission.**
Date: 2026-12-04.
Authorization: user 4 Dec ~10:41 WIB ("Lanjut dulu saja sampai fix"
— Sentinel continues round to round until there is a fix; r185 runs
the anchor→v9.0.0 bridge-core diff). Standing authorization 26 Nov
2026 for autonomous Sentinel development applies; no per-round
approval was needed beyond that word. No submission, no on-chain
transaction, no posting.

This round closes the open follow-up from round 184 §6: round 177
reviewed bridge-core source at tag `op-contracts/v9.0.0`, while
round 184 proved the deployed L1 bridge code is the January 2026
anchor for three of five implementations. The diff between those
two source versions decides whether anything in the deployed code
escaped the v9.0.0 review. Answer: **no — the diff does not change
the honestly-empty verdict of round 177** (§5, with the limits
stated there).

## Method

- Diff: `git diff` between the two pinned commits below, scoped to
  the 9 bridge-core files round 177 reviewed (5 L1 + 4 L2) plus
  their inheritance closure and the directly-called library
  `SafeCall.sol`. Read-only; no build of the diff was needed.
  Worktrees reused/created in
  `~/workspace/sentinel-bounty/r184-work/opstack/`: `wt-anchor`
  (e50f654641), `wt-portal` (ee51245cd1), `wt-pre161140`
  (a967dbdef3), `wt-syscfg` (727890b1d4, new r185), `wt-v9`
  (ba6fcadbc5, new r185).
- Classification (Builder A): every hunk is class (a) cosmetic /
  non-behavioral, (b) behavioral but already covered by the r177
  verdict (pinned to a finding/verdict in the r177 doc), or (c)
  behavioral and not covered by r177 (proven by showing no part
  of the r177 doc discusses the change; file:line on both sides).
  Class (c) = candidate for Builder B, never a finding on its own.
- Class-(c) analysis (Builder B): detector sweep over both
  versions (18 Solidity detectors × 5 files × 2 versions = 180
  invocations), manual read of each item against the deployed
  code, and a local forge PoC for the two items where behavior
  under gas rules is the question (C1, C2). A class-(c) item with
  no PoC stays an unconfirmed observation, never a finding.
- Pins (verified in prior rounds):
  - Anchor: commit `e50f654641` (2026-01-15, PR #18714) —
    deployed code for L1StandardBridge 2.8.0,
    L1CrossDomainMessenger 2.11.0, L1ERC721Bridge 2.9.0
    (r184 §1, match-after-immutable-mask).
  - Portal2 pin: commit `ee51245cd1` (2026-10-14), version 6.0.1.
  - SystemConfig pin: commit `727890b1d4` (2025-12-09, #18547
    OPCM), version 3.14.0 — byte-identical to the SystemConfig
    file at `e50f654641`, so both pins give the same source.
  - Reviewed version: tag `op-contracts/v9.0.0`, commit
    `ba6fcadbc57eb99918c5b0f14f57c72527f531e3` (r177 pin).
  - Files (9, 2,698 lines, r177): `OptimismPortal2.sol` (860),
    `L1StandardBridge.sol` (353), `L1CrossDomainMessenger.sol`
    (154), `L1ERC721Bridge.sol` (148), `SystemConfig.sol` (590),
    `L2StandardBridge.sol` (238), `L2CrossDomainMessenger.sol`
    (118), `L2ToL1MessagePasser.sol` (106), `L2ERC721Bridge.sol`
    (131) — all under `packages/contracts-bedrock/src/`.
- Method note (r184 §2): `git log -S` proved untrustworthy in a
  `blob:none` clone. Every "not present" claim in this round rests
  on direct `git show` / `git diff` reads and version reads from
  the worktree files, not on pickaxe.
- Work files: `~/workspace/sentinel-bounty/r185-work/`
  (`diff-anchor-v9.md`, `class-c-analysis.md`, `diffs/` 11 files,
  `r185-class-c-sweep.py`, `class-c-findings.json`,
  `c1-poc-anchor.t.sol`, `c1-poc-v9.t.sol`, `c2-poc.t.sol`,
  `c1-poc-anchor/`, `c1-poc-v9/`). Baseline outputs:
  `~/workspace/sentinel-bounty/r185-fp-final.json`,
  `r185-recall-confirm.json`, `r185-work/regression-baseline.md`.

## 1. Diff anchor→v9.0.0 — bridge core (Builder A)

`diff -u` between worktree files, saved in
`r185-work/diffs/` (11 files). Hunk counts verified by recount
(§4): **41 hunks total**.

| File (diff) | Hunks | (a) cosmetic | (b) covered by r177 | (c) not covered |
|---|---|---|---|---|
| OptimismPortal2.sol (ee51245cd1→v9) | 2 | 2 | 0 | 0 |
| L1StandardBridge.sol (anchor→v9) | 4 | 4 | 0 | 0 |
| L1CrossDomainMessenger.sol (anchor→v9) | 4 | 2 (+1 mixed, counted under (c)) | 0 | 1 + 1 mixed |
| L1ERC721Bridge.sol (anchor→v9) | 3 | 3 | 0 | 0 |
| SystemConfig.sol (727890b1d4→v9) | 15 | 6 | 1 | 8 |
| base CrossDomainMessenger.sol (anchor→v9) | 12 | 9 | 0 | 3 |
| base ProxyAdminOwnedBase.sol (anchor→v9) | 1 | 1 | 0 | 0 |
| base StandardBridge / ERC721Bridge / ReinitializableBase / ResourceMetering | 0 | — | — | — |
| **Total** | **41** | **27 hunks** | **1 hunk** | **13 hunks** |

Classification items (sub-hunk): **(a) 29, (b) 1, (c) 8**. Hunks
and items differ because one hunk can hold two items (e.g. the
SystemConfig `setFeature` hunk holds ETH_LOCKBOX + INTEROP) and
one behavior can span several hunks (e.g. the relay-gas change
spans 5 hunks across L1CDM + base).

**Structural finding:** at `ee51245cd1` (Oct 2026) the four
non-Portal files — L1StandardBridge, L1CrossDomainMessenger,
L1ERC721Bridge, SystemConfig — are already **byte-identical to
v9.0.0** (`diff -q` empty). All changes to those four files
happened between the anchor (Jan 2026) and `ee51245cd1`
(Oct 2026); nothing changed between Oct 2026 and the v9.0.0 tag.

Inheritance closure checked (from `contract … is …` in v9 +
imports): OptimismPortal2 ← Initializable (OZ), ResourceMetering,
ReinitializableBase, ProxyAdminOwnedBase; L1StandardBridge ←
StandardBridge, ProxyAdminOwnedBase, ReinitializableBase;
L1CrossDomainMessenger ← CrossDomainMessenger, ProxyAdminOwnedBase,
ReinitializableBase; L1ERC721Bridge ← ERC721Bridge,
ProxyAdminOwnedBase, ReinitializableBase; SystemConfig ←
ProxyAdminOwnedBase, OwnableUpgradeable (OZ), ReinitializableBase.
Only CrossDomainMessenger (12 hunks) and ProxyAdminOwnedBase
(1 hunk, formatting only, plus the `src/L1/` → `src/universal/`
move) changed. StandardBridge, ERC721Bridge,
ReinitializableBase, ResourceMetering are **byte-identical**
anchor→v9.

Library check outside the closure: `SafeCall.sol` changed —
`callWithMinGas` gained EIP-8037 logic (C2, §2); `hasMinGas`,
`call`, `send` are formatting only. `Constants.sol` is comments
plus 2 new constants unused by the L1 files. `Predeploys.sol`:
the L2 addresses used by the L1 files (L2_STANDARD_BRIDGE 0x10,
L2_CROSS_DOMAIN_MESSENGER 0x07, L2_ERC721_BRIDGE 0x14,
L2_TO_L1_MESSAGE_PASSER 0x16) are **unchanged in value**
anchor→v9.

### 1.1 Class (a) — representative items

- Portal2 (2): `ethLockbox` comment reword; `version()`
  "6.0.1"→"6.1.0".
- L1SB (4): import path move; typo "transfering"→"transferring";
  version "2.8.0"→"2.8.2"; formatting of the
  `__StandardBridge_init` call (same arguments).
- L1ERC721 (3): import path move; version "2.9.0"→"2.9.1";
  formatting of the `__ERC721Bridge_init` call.
- L1CDM + base (11): import path + new `GasConstants.sol` import;
  version "2.11.0"→"2.13.0"; new `baseGas()` override calling
  `_baseGas` with the REMOTE (L2) constants 200_000 / 40_000 /
  40_000 / 5_000 — numerically identical to the anchor base
  constants, so L1 `baseGas()` output is unchanged; `RELAY_*`
  constants now read from the same values; `relayMessage` param
  `bytes calldata`→`bytes memory` (external ABI unchanged);
  comment-only changes; virtual declarations whose L1 overrides
  return anchor-equal values.
- SystemConfig (6): import path move; typos; `overhead` comment
  ("Deprecated since Ecotone"→"Ignored by op-node after
  Ecotone"); version "3.14.0"→"4.3.0"; doc-param removal.
- ProxyAdminOwnedBase (1): line reflow of an identical expression.

### 1.2 Class (b) — one item

- **Y-b1 — `setGasConfig` + `_setGasConfig` removed** (anchor
  :380-400; absent in v9). Behavior changes (the deployed owner
  can set `overhead`/`scalar` pre-Ecotone; in v9 they cannot),
  but the property reviewed in r177 covers it: the r177
  manual-review bullet for SystemConfig states "every setter
  except `setFeature` is `onlyOwner`" — and `setGasConfig` in the
  anchor is `external onlyOwner` (:384). No r177 finding names
  `setGasConfig` individually; coverage is that blanket
  statement, recorded here with that qualification.

### 1.3 Class (c) — the 8 items (candidates for Builder B)

| # | Item | Anchor → v9 pins | Behavior that changed |
|---|---|---|---|
| C1 | L1 relay gas reserve 45_000 → 150_000 | L1CDM v9 :43-47, :144-152; base CDM anchor :113/:117/:266/:285 → v9 :266/:285 | `relayMessage`: `hasMinGas` threshold 45k→150k; gas to target gasleft()−40k→gasleft()−135k. `baseGas()` unchanged. |
| C2 | `callWithMinGas` EIP-8037 reserve 183_600 | SafeCall.sol (library); used by Portal2 anchor :490 → v9 :627 | Withdrawal to an empty account + value now needs the extra reserve in the min-gas check; deployed does not. |
| C3 | `batchInbox()` getter removed | SystemConfig anchor :96/:335-337 → v9 :96 (internal) | Deployed exposes a public getter absent in v9. |
| C4 | `initialize` loses `_batchInbox`; legacy slot zeroed; `overhead = 0` | SystemConfig anchor :199-200/:233 → v9 :203/:240-242 | Deployed init stores a batch-inbox address; v9 rejects it. |
| C5 | `setGasConfigEcotone` emits overhead 0 | SystemConfig anchor :417 → v9 :392-394 | `ConfigUpdate` (FEE_SCALARS) event content changes (actual overhead → 0). |
| C6 | `setFeature` ETH_LOCKBOX: disable always reverts; new pause check | SystemConfig anchor :555-581 → v9 :532-560 | Deployed can disable ETH_LOCKBOX before the lockbox is configured; v9 cannot. |
| C7 | `setFeature` INTEROP: disable always reverts | SystemConfig v9 :562-565 (feature absent in anchor) | v9-only feature; no deployed exposure. |
| C8 | `paused()` rewritten: delegates to `ethLockbox.paused()` | SystemConfig anchor :604-611 → v9 :574-576 | Deployed pause semantics (flag-based identifier + global) ≠ v9 (always via lockbox). |

C1 detail (values read from the new v9 `GasConstants.sol`):
RELAY_CONSTANT_OVERHEAD 200_000 unchanged; RELAY_CALL_OVERHEAD
40_000 unchanged; RELAY_RESERVED_GAS 40_000 → **135_000** (L1;
L2 stays 40_000); RELAY_GAS_CHECK_BUFFER 5_000 → **15_000**
(L1; L2 stays 5_000). Only the relay (execution) side changes;
the sender-side estimate `baseGas()` does not.

## 2. Class-(c) analysis (Builder B)

**Confirmed vulnerabilities with PoC: 0.** Two PoCs were built
(C1, C2); both prove the anchor behavior is safe/correct under
the rules live today, not that it is vulnerable. Nothing
submitted.

| # | Item | Verdict | PoC-confirmed vuln? | Applies to deployed? |
|---|---|---|---|---|
| C1 | L1 relay gas reserve | **NOT a vulnerability** (live); OBSERVATION (Amsterdam-conditional + 238-gas window) | No — PoC proves anchor behavior correct under current rules | Yes, for L1CDM (anchor = deployed, r184). End-to-end portal safety net unproven (deployed Portal2 ≠ source) |
| C2 | `callWithMinGas` EIP-8037 reserve | **NOT a vulnerability** (live); OBSERVATION (pre-Amsterdam hardening) | No — PoC proves fail-safe (revert, retryable) even under Amsterdam | Not proven — source-vs-source only (deployed Portal2 ≠ source; `callWithMinGas` is only used by Portal2) |
| C3 | `batchInbox()` getter removed | **NOT a vulnerability** | No | Source-vs-source only (deployed SystemConfig ≠ anchor source) |
| C4 | `initialize` without `_batchInbox` | **NOT a vulnerability** | No | Source-vs-source only |
| C5 | `setGasConfigEcotone` emits overhead 0 | **NOT a vulnerability** | No | Source-vs-source only |
| C6 | `setFeature` ETH_LOCKBOX | **NOT a vulnerability** (new) | No | Source-vs-source only |
| C7 | `setFeature` INTEROP | **NOT a vulnerability** | No | No deployed exposure (feature absent in anchor) |
| C8 | `paused()` delegates to lockbox | **NOT a vulnerability** (new); OBSERVATION (transient state) | No | Source-vs-source only |

### 2.1 Detector sweep — both versions, 180 invocations, 0 delta

Script `~/workspace/sentinel-bounty/r185-class-c-sweep.py`
(adapted from `r177-sweep.py`): 18 Solidity detectors × 5 files
× 2 versions, `node bin/sentinel.js detect`, session
`r185-class-c`. Raw output
`r185-work/class-c-findings.json` (recounted §4).

| File | Anchor | v9 | Delta |
|---|---|---|---|
| L1CrossDomainMessenger | 0 | 0 | 0 |
| CrossDomainMessenger (base) | 3 | 3 | 0 |
| SystemConfig | 1 | 1 | 0 |
| OptimismPortal2 | 4 | 4 | 0 |
| SafeCall | 3 | 3 | 0 |
| **Total** | **11** | **11** | **0** |

**22 findings, 0 errors.** Finding IDs differ between versions
(the hash covers file content) but the function sets are
identical — no finding new, lost, or changed. All 11 per version
were already decided as false positives in r177/r178 with the
same pins: base CDM reentrancy ×1 (`relayMessage`, FP r178 #3,
`xDomainMsgSender` set before the call) and access-control ×2
(`sendMessage`, `relayMessage`, FP r178 #4/#5, permissionless by
design + `_isOtherMessenger` / `failedMessages` gate);
SystemConfig rounding ×1 (`_setResourceConfig`, FP r177 #9,
division-before-multiplication inside the
`require(... == maxResourceLimit)` invariant); Portal2
access-control ×4 (`proveWithdrawalTransaction`,
`finalizeWithdrawalTransaction`,
`finalizeWithdrawalTransactionExternalProof`,
`deleteProvenWithdrawal`, FP r177 #1/#2/#4/#5, permissionless by
design + `checkWithdrawal`); SafeCall unchecked-call ×3 (`send`,
`call` ×2, FP: the assembly call's return value is returned to
the caller as `bool` and checked there, not ignored). No detector
finding touches the gas constants (C1), the EIP-8037 reserve
(C2), the batch-inbox getter (C3), the `initialize` parameter
(C4), event content (C5), `setFeature` logic (C6/C7), or
`paused()` semantics (C8). As in r177/r178, the detectors cannot
decide class-(c) items — all were decided manually below, two
with a forge PoC.

### 2.2 C1 — relay gas reserve (PoC, forge, EVM Cancun)

Harness: `TestMessenger` inherits the real
`CrossDomainMessenger`; `_isOtherMessenger` is true when
`msg.sender` is a mock portal and `portal.l2Sender() ==
otherMessenger`. Target `Burner` burns gas until 1,000 remain,
then returns (worst case: target consumes nearly all forwarded
gas, with 1 ETH value to a cold target with code). Target
`Recorder` records `gasleft()` at execution start to measure
gas actually received at the `hasMinGas` boundary (minGasLimit
100,000, binary search over supplied gas, fresh contract per
probe so cold/warm costs are identical). Source under test is
byte-identical copies (SHA-256 verified) of the 7-file closure
(`CrossDomainMessenger.sol`, `Hashing.sol`, `Encoding.sol`,
`SafeCall.sol`, `Constants.sol`, `Types.sol`,
`rlp/RLPWriter.sol`); only the harness stubs are synthetic.
Compiler: solc 0.8.15, optimizer 999999 runs,
`bytecode_hash='none'`, EVM Cancun (= mainnet rules today;
Fusaka does not change the relevant CALL/SSTORE costs).
Forge 1.9.0.

```
Anchor (5/5 PASS) — forge test, EVM cancun
  test_controlBenignValue      PASS
  test_burnerValue500k         PASS   relay ok=1, successful=1, failed=0
  test_burnerNoValue500k       PASS
  test_burnerValue5M           PASS
  test_measureReceivedAtBoundary PASS  min supplied gas 203.109;
                                       received at boundary 141.298
                                       (minGasLimit + 41.298)
v9 (5/5 PASS, control)
  test_measureReceivedAtBoundary PASS  min supplied gas 307.938;
                                       received at boundary 151.292
                                       (minGasLimit + 51.292)
```

Readings: (1) The 40,000 reserve is enough under current rules.
A gas-burning target + 1 ETH value relays on anchor code (500k
gas supplied). Measured post-call window W ≈ 5,290 gas,
consistent with Optimism's 5,238 measurement (#24233). Remainder
after the call ≈ 40,000 − 11,600 (cold 2,600 + value 9,000) +
1,000 ≈ 29,400 gas, above the post-call need (~25–26k: reset
`xDomainMsgSender`, SSTORE of a new `successfulMessages` slot
22,100, event). Margin is thin (~3–4k) but measured, not
assumed. (2) No under-delivery at the `hasMinGas` boundary: at
the lowest supplied gas that relays, the target receives
minGasLimit + 41,298 (anchor) / + 51,292 (v9). The 9,994
difference ≈ the 10,000 buffer increase. So raising the buffer
5,000 → 15,000 does NOT fix a live L1 under-delivery — there is
none to fix at this point, because `hasMinGas` carries slack of
40,000 + minGasLimit/63 that absorbs the 5,238 window several
times over. (3) Under Amsterdam the reserve is indeed not enough
— but that is Optimism's own claim, not a new finding: the v9
`GasConstants.sol` comment records a measured minimum of 127,089
under Amsterdam (new-slot state gas 97,920 vs 22,100 in Prague)
for a value-carrying call to a cold EIP-7702 delegated target
that burns all forwarded gas. Anchor's 40,000 sits ~87k below
that minimum. Effect if Amsterdam goes live without an upgrade:
a `relayMessage` to such a pathological target reverts out of
gas after the external call → the message is recorded in neither
`successfulMessages` nor `failedMessages` → the permissionless
replay path closes (it needs `failedMessages == true`). But (i)
Amsterdam is not live; (ii) on the withdrawal path,
`finalizeWithdrawalTransaction` reverts the whole tx if the
messenger call fails, so the withdrawal stays un-finalized and
retryable — funds are not lost, only delayed until the target
changes behavior or the relayer supplies much more gas (the
63/64 rule makes the post-call remainder grow with supplied
gas; PoC `test_burnerValue5M` passes). The portal safety net
itself exists in the anchor Portal2 source (ee51245cd1) :640-655
(`if (!success && _tx.sender == L2_CROSS_DOMAIN_MESSENGER)
revert OptimismPortal_L1CDMCallFailed();` plus ETH returned to
the lockbox on failure, :663-665). **Caveat:** deployed Portal2
does NOT match the ee51245cd1 build (r184 §6 finding 3), so this
end-to-end safety net for deployed code is unproven — only the
messenger behavior (L1CDM, bytecode-match) is measured here.

Measured impact: live today (Cancun/Fusaka) **0** — no message
fails to relay because of this reserve; no funds locked or lost.
If Amsterdam goes live without an upgrade: one L2→L1
cross-domain message whose target is a cold EIP-7702 delegated
contract + carries value + burns all forwarded gas fails to relay
on every attempt and cannot be replayed permissionlessly; the
message value stays in the lockbox and the withdrawal can be
re-finalized if the target changes behavior. Loss = per-message
liveness/DoS + wasted relayer gas, not fund loss. Narrow
preconditions (pathological target + future fork). At most Low,
and conditional on a fork that is not live.

Duplicate status: the 135,000 reserve was set by commit
`4de74c6935` (13 Oct 2026, "move relay gas budgets into
GasConstants", v9 proposal branch #23788, merge `4c675ad7c8`
30 Oct 2026) — a published upstream change before U22, not an
independent audit finding. Its values and measurements are
documented inside the repo itself (v9 `GasConstants.sol`). The
buffer sub-item (5,000 → 15,000): same root cause as published
U22 **#24233** (Cantina, 5–17 Nov 2026; commit `d6855b7c7b`,
18 Nov 2026, "count the cold xDomainMsgSender read in the relay
gas check buffer"), which raised the **L2** buffer 5,000 → 7,500
on the measured 5,238 window under Prague — already recorded as
a published known issue in r178 ("L2 relay gas buffer shortfall
… already published, not a new finding"). The window code lives
in the base contract shared by L1 and L2, so the 238-gas gap on
the L1 side is the same problem manifesting on the other side,
not a new finding. Difference: on L1, direct measurement here
shows no under-delivery (minGas + 41,298), so the 238-gas claim
does not translate into live L1 impact. Not a duplicate of v10
fix #24234 (that is `_isUnsafeTarget` / bridge hook, unrelated
to gas). Relation to the r178 finding (L2 buffer 5,000 vs window
5,238): independent as a location, same as a root cause. r178
concerns the L2 relay (L1→L2 deposits, REMOTE `baseGas`); C1
concerns the L1 relay (L2→L1 withdrawals, local reserve). The C1
change **does not close** the r178 gap (REMOTE/L2 values unchanged
anchor→v9; the r178 fix came in v10 #24233) and **does not open**
it — they are different margin shortfalls on two sides of the
same relay. C1 also **does not affect** the r178 gap: L1
`baseGas()` is unchanged.

Applies to deployed: yes, for L1CDM — anchor = deployed
(r184 §1, match-after-immutable-mask, impl
`0xb686F13AfF1e427a1f993F29ab0F2E7383729FE0`). The measured
behavior is deployed L1CDM behavior under current rules.
End-to-end impact (finalize → relay) depends on deployed Portal2
code, which matches no source — see the caveat above.

### 2.3 C2 — `callWithMinGas` EIP-8037 reserve (PoC, forge)

Harness: `MinGasCaller.doCall` calls the real
`SafeCall.callWithMinGas`; target is a genuinely empty account
(`0x1234…7890`, no code/balance/nonce); value 1 ETH; minGasLimit
50,000; gas supplied 120,000 (above the anchor threshold
~91,746, far below the ~195,200 a CALL needs under Amsterdam)
and 500,000 (generous). Run under `--evm-version cancun` and
`--evm-version amsterdam`.

```
Anchor, EVM cancun (mainnet rules today)
  tightGas 120k:    ok=1, returndata 32B, target balance 1 ETH
  generousGas 500k: ok=1, target balance 1 ETH
Anchor, EVM amsterdam (EIP-8037 active)
  tightGas 120k:    ok=0, returndata len 0, target balance 0
                    → OOG exception: whole call reverts, no returndata
  generousGas 500k: ok=1, target balance 1 ETH
v9, EVM amsterdam (control)
  tightGas 120k:    ok=0, returndata len 100 (= Error("SafeCall: Not enough gas"))
                    → clean revert from hasMinGas, gas wasted 40.908 (vs 135.324 anchor)
  generousGas 500k: ok=1, target balance 1 ETH
```

Reading: under Amsterdam with tight gas, anchor code fails with
an OOG exception on the CALL opcode itself (state gas 183,600 +
cold 2,600 + value 9,000 exceeds remaining gas) — the whole
transaction reverts and **no** `success=false` escapes. In the
portal flow, `finalizeWithdrawalTransaction` reverts in full:
`finalizedWithdrawals` is not written (the revert rolls the
write back), ETH does not leave the lockbox, the withdrawal can
be re-finalized with more gas. There is no "finalized as failed"
branch that locks funds. v9 only improves how it fails: an
earlier clean revert (40,908 gas wasted vs 135,324) — a UX/cost
improvement, not a fund-safety fix. Under Cancun (live today)
there is no behavior difference at all: the 25,000 new-account
cost is already covered by the 40,000 `hasMinGas` allowance, and
the tight-gas PoC passes with the target receiving 1 ETH.

Measured impact: live today **0** — the 183,600 cost does not
exist on mainnet; anchor ≡ v9 for all inputs. If Amsterdam goes
live without an upgrade: a relayer supplying < ~200k gas for a
finalize to an empty account + value sees the tx revert (~135k
gas wasted per attempt) until it supplies enough; gas estimation
fails loudly (the `GasEstimation` revert path already exists).
No funds lost/locked. Preconditions: future fork + under-supplying
relayer.

Duplicate status: introduced by commit `ee51245cd1` ("reserve
new-account state gas in callWithMinGas", the Portal2 pin) and
listed in the v9.0.0 release notes ("Glamsterdam gas-constant
changes to OptimismPortal2, SafeCall and the cross-domain
messengers"). Not an audit finding; no public report claims the
anchor behavior is a vulnerability. r177/r178 do not discuss
`callWithMinGas` (r178 "Not checked" names `SafeCall` explicitly
out of scope). Not a duplicate of #24233/#24234 (neither touches
`callWithMinGas`).

Applies to deployed: **not proven.** `callWithMinGas` is only
used by `OptimismPortal2.finalizeWithdrawalTransaction`; deployed
Portal2 6.0.1 matches no ee51245cd1 build (r184 §6 finding 3:
19,458 B vs 23,193 B / 19,634 B; 28 vs 32 selectors). Which
SafeCall version is inlined in deployed Portal2 is unknown from
a bytecode match (the r184 match proves only L1SB/L1CDM/L1ERC721,
which do not use `callWithMinGas`). This analysis is
source-vs-source (anchor → v9).

Fork status (why "Amsterdam-conditional" matters): Glamsterdam
(EIP-8037, state gas 1,530/gas per byte → 183,600 for a new
account) is **not live on mainnet**: Sepolia 6 Oct 2026, Hoodi
15 Dec 2026, mainnet undated (earliest Jan 2027, per ACDC #192
26 Nov 2026; sources: blog.stake.fish, weex, webthreepedia —
searched 4 Dec 2026). Any behavior that only appears under
EIP-8037 is not live deployed behavior today.

### 2.4 C3 — `batchInbox()` getter removed: NOT a vulnerability

View-only: reads one storage slot and returns it. No privilege,
no write, no fund flow. Nobody is harmed. op-node does not use
this getter — the batch inbox lives in the rollup config, and the
OP Stack spec states `(-op-contracts/v8.0.0) MUST set the Batch
Inbox address` / `(+op-contracts/v8.0.0) MUST clear the legacy
batch inbox storage slot`. Removal in v9 is ABI cleanup after
Ecotone, not a fix. No relevant PoC exists (no behavior that can
be exploited — no state changes). Not discussed in r177 (grep
`batchInbox` in the r177 doc: 0 hits) and no public report claims
this getter is a problem — but there is nothing to duplicate
either: this is a read surface, not a vulnerability.
Source-vs-source only: deployed SystemConfig 3.14.0 carries no
OPCM code and is 2,040 B shorter than the anchor build (r184 §6
finding 2) — whether deployed code even has this getter is
unproven by this diff.

### 2.5 C4 — `initialize` without `_batchInbox`: NOT a vulnerability

Only the ProxyAdmin or its owner can call `initialize` (Gnosis
Safe `0x7bB41C3008B3f03FE483B28b8DB90e19Cf07595c` per r177) — a
role that can already upgrade the whole implementation. Storing
an admin-chosen batch-inbox address is not a privilege
escalation and moves nobody's funds. `overhead` is a field
op-node ignores after Ecotone (v9 comment :106-108); writing 0
to it does not change derivation behavior. No relevant PoC. Not
discussed in r177 (only the `initialize` guard is named). The OP
Stack v8.0.0 spec **requires** clearing this legacy slot — v9
implements the spec, it does not fix a security issue.
Source-vs-source only (same reason as C3; further, deployed
SystemConfig does not even have the 3-argument OPCM
`initialize(address,address,address)`, r184 §6 finding 2 — the
real deployed-vs-v9 delta is larger than this diff measures).

### 2.6 C5 — `setGasConfigEcotone` emits overhead 0: NOT a vulnerability

This changes the content of the `ConfigUpdate` (FEE_SCALARS)
event — off-chain data only. Events do not change on-chain state,
do not move funds, and cannot be read by other contracts as
authorization. The only consumer, op-node, explicitly ignores
overhead after Ecotone. An off-chain reader using the old overhead
value gets 0 in v9 — a cosmetic/compatibility change, not a
vulnerability. No relevant PoC. Not discussed in r177 (no
discussion of `ConfigUpdate` event content in that doc) and no
related public report. Source-vs-source only (C3/C4).

### 2.7 C6 — `setFeature` ETH_LOCKBOX: NOT a vulnerability (new)

Anchor behavior matches its version's spec; the v9 change is a
fix for an audit finding that is **already published** (see
duplicate status). Anchor disable path: blocked when the feature
is active AND the portal's `ethLockbox()` is nonzero; the pause
check uses `paused()` (which picks the identifier from the flag
at the time). So disabling is only possible while the lockbox is
**not yet configured** at the portal. Transition trace on that
path: flag active + lockbox `address(0)` → `paused()` = global
pause only (identifier = `address(0)`). If global is false and
`paused(portal)` is true, after disable `paused()` becomes true
(more paused, not less). If both are false, it stays false. No
"suddenly unpaused" transition through disable. Enable: checks
current `paused()` (global || portal); after enable, the
identifier becomes the lockbox — if the lockbox is paused, the
system becomes paused (fail-closed); if the lockbox is
`address(0)`, the identifier falls back to global (unchanged).
All paths are executable only by ProxyAdmin-or-owner; no outside
party is harmed and no funds move. The v9 change (disable always
reverts; on enable, reject when
`superchainConfig.paused(optimismPortal())`) is defense-in-depth
that closes the gap structurally, not the closure of a live
exploit. No PoC: preconditions need an admin action + no
unpause path can be shown from the anchor code.

Duplicate status — already published: **Spearbit u16 review,
Sep 2025**: Low **5.1.3** "Chain can be accidentally unpaused
when changing the ETH_LOCKBOX feature"
(`SystemConfig.sol#L526-L534` — exactly this `paused()` /
`setFeature` area) and Informational **5.2.1** "Disabling
ETH_LOCKBOX once enabled strands funds, splits liquidity,
breaks withdrawals and future upgrades". Both predate v9 and
discuss the anchor behavior. **v9.0.0 release notes (Upgrade
21)**: "Pause state now resolves through ETHLockbox (#22760)",
"`ETH_LOCKBOX` can no longer be disabled on SystemConfig"
(#22805). The v9 change implements the fix for those Spearbit
findings. **OP Stack spec**
(specs.optimism.io/protocol/system-config.html):
`(+op-contracts/v8.0.0)` "MUST revert when disabling the
ETHLockbox feature while the chain's OptimismPortal still has an
ETHLockbox configured" and "MUST revert when enabling or
disabling … while paused returns true" — anchor behavior
**matches the v8.0.0 spec**; `(+op-contracts/v9.0.0)` "MUST
revert when disabling the ETHLockbox feature. Once enabled, it
cannot be disabled." — v9 tightens the spec, it does not fix a
spec violation.

Applies to deployed: source-vs-source only (C3/C4). Further,
whether the ETH_LOCKBOX flag is even active in deployed
SystemConfig cannot be concluded from this diff.

### 2.8 C7 — `setFeature` INTEROP: NOT a vulnerability

No INTEROP feature exists in deployed code, so there is nothing
to disable, nobody harmed, no measured impact. The v9 rule is an
interop-migration guard (OPCM refuses re-migration of interop set
members; v9 release notes: "SystemConfig.setFeature refuses to
disable INTEROP, so a member cannot clear the flag and migrate
again"). This is v9-only behavior with no counterpart in deployed
code — recorded as (c) by Builder A precisely for that reason,
and decided here as not a vulnerability. Not a duplicate of any
audit finding (new v9 rule, documented in the release notes). No
deployed exposure.

### 2.9 C8 — `paused()` rewritten: NOT a vulnerability (new); OBSERVATION (transient state)

No unpause path can be shown from the anchor code: the
enable/disable transition trace in §2.7 shows every identifier
change moves toward more-paused or neutral. `paused()` is a view;
it moves no funds and grants no privilege — it is a gate read by
`relayMessage` (`require(paused() == false)`) and the portal.
Failure of this gate is a liveness failure (bridge stops) or a
pause failure (bridge runs when the guardian wants it stopped),
not fund theft. The "accidentally unpaused" concern when swapping
identifiers is **exactly** Spearbit u16 Low 5.1.3 (see §2.7) —
already published Sep 2025; the v9 change (always through the
lockbox, one canonical identifier) is its fix (release notes:
"Pause state now resolves through ETHLockbox (#22760)").

**Observation — transient state (not a finding):** if the
ETH_LOCKBOX flag is active but the lockbox is not yet configured
at the portal, the anchor identifier falls to `address(0)`
(= global pause only) — a pause the guardian targets at the
lockbox address would not be visible to `paused()`. This needs
(a) a transient migration state only an admin can create, and
(b) a guardian pausing the lockbox identifier while no lockbox
exists — a combination that cannot be verified from source and
cannot be PoC'd without an admin action. Recorded as an
observation, not a vulnerability.

Note in the other direction (a v9 observation, outside deployed
scope): v9 `paused()` calls `ethLockbox()` unconditionally — if
the portal has no lockbox yet (`address(0)`), the call reverts
and every path reading `paused()` (relay, deposit) halts until a
lockbox is configured. That is v9 fragility, not a deployed
vulnerability, and is not analyzed further because it is outside
this round's scope.

Duplicate status: duplicates the area of **Spearbit u16 Low
5.1.3** (see §2.7) and the published U21 #22760 fix. Not a new
finding.

Applies to deployed: source-vs-source only (C3/C4). The deployed
SystemConfig flag status and lockbox configuration are unknown
from this diff.

## 3. Baseline regression (stage 1, Builder C — done)

HEAD `df594be`, tree clean, Node v24.22.1. Full measurements in
`~/workspace/sentinel-bounty/r185-work/regression-baseline.md`.

| Metric | r184 | r185 |
|---|---|---|
| Suite (pass/fail/skip) | 3,080/0/5 | 3,080/0/5 (3,085 total) |
| Recall | 35/35 | 35/35 (100%), 0 missed, 0 unknown, 6 no-detector |
| Detectors | 55 | 55 (56 `spec` branches in `src/detection/detector.js` minus `stub`; 118 × 55 = 6,490 invocations) |
| FP findings, 118-file | 24 | 24, 0.37/100, finding-id set identical to r184 (delta 0) |
| Detector errors | 3,068 | 3,068 — all language-gate (26 non-Solidity detectors × 118 `.sol` files); every Solidity detector 0 errors |
| verify-install | 11/11 | 11/11 PASS |

No detector or skill code changed in this round (see §6). The
baseline is stable across r183 → r184 → r185.

## 4. Independent verification (coordinator)

- **Hunk recount:** `grep -c '^@@'` over the 11 files in
  `r185-work/diffs/` — Portal2 2, L1SB 4, L1CDM 4, L1ERC721 3,
  SystemConfig 15, base CDM 12, base PAOB 1, the other four 0 —
  **41 total**, matching Builder A's table exactly.
- **Sweep recount:** `r185-work/class-c-findings.json` summed per
  version — anchor 11, v9 11, **total 22, errors 0**; per
  (file, detector) title sets identical between versions (delta
  none), matching Builder B §1.1.
- **PoC re-run (independent, forge 1.9.0, `~/.foundry/bin/forge`):**
  C1 anchor project, EVM Cancun — **5/5 PASS** (plus the 2 C2
  tests in the same project, 2/2 PASS); C1 v9 project, EVM Cancun
  — **5/5 PASS** (plus 2/2 C2); C2 anchor project, EVM Amsterdam
  (`--match-contract R185C2Test`) — **2/2 PASS**, with
  `test_tightGas` gas 135,324, matching Builder B's reported
  135,324 wasted gas for the anchor Amsterdam tight-gas case.
  All re-runs exit 0.
- **Exit-1 note (parent handoff, event 82749):** one Builder B
  exec ended exit 1. No trace of it appears in
  `class-c-analysis.md` — the 5 `fail` matches in that file are
  prose (`failedMessages`, `fail-closed`, `failed=0`). The PoCs
  re-run clean above, so the exit-1 is recorded here as an
  exploration/PoC command that failed as part of testing, with no
  effect on the results. Not overstated.

## 5. What changes for the r177 verdict

**The diff does not change the honestly-empty verdict of round
177.** The r177 audit reviewed v9.0.0 source and found no
confirmed finding; the deployed code (anchor) differs from v9.0.0
in 41 hunks, of which 8 items were not covered by the r177
verdict — and all 8 are now decided: **0 are vulnerabilities**.
Portal2, L1StandardBridge, and L1ERC721Bridge have zero class-(c)
items. The three deployed-proven bridges (L1SB/L1CDM/L1ERC721)
carry only C1, which the PoC proves safe under live rules. The
SystemConfig items (C3–C6, C8) are source-vs-source only and
decided not-vulnerable, with two of them (C6, C8) already
published as Spearbit u16 findings fixed by v9.

Limits of this verdict, stated plainly:

- **(a) The diff is source-vs-source.** The r184 bytecode
  mismatch still applies to OptimismPortal2, SystemConfig,
  DisputeGameFactory, DelayedWETH, and AnchorStateRegistry —
  their deployed code is still unaudited beyond version reads
  and selector sets. For SystemConfig the diff measures source
  727890b1d4, which is version-equal (3.14.0) but code-different
  from deployed (no OPCM code, 2,040 B shorter, one extra
  selector 0x1edd5098); the real deployed-vs-v9 delta is larger
  than this diff. For Portal2 the diff measures source
  ee51245cd1 vs v9.0.0, not deployed vs v9.
- **(b) The three bridges are deployed → v9.** L1SB/L1CDM/L1ERC721
  are bytecode-proven to be the anchor (r184 §1), so their diff
  is a deployed→v9 diff — and no class-(c) item in them became a
  vulnerability. (C2 is a SafeCall library change; the r184 match
  proves deployed L1CDM uses the anchor SafeCall, consistent
  with the classification.)
- **(c) Three observations are recorded, not findings.** C1:
  Amsterdam-conditional (reserve 40,000 below the measured
  127,089 minimum under EIP-8037; Amsterdam not live) plus the
  238-gas window, same root cause as published U22 #24233. C2:
  pre-Amsterdam hardening — anchor fails safe (whole-tx revert,
  retryable) even under Amsterdam. C8: transient state — flag
  active + lockbox unconfigured → identifier falls to global
  pause; needs admin action, no PoC. None of the three is a
  finding, none is submitted, and C1's window is a duplicate of
  a published issue, not a new one.

## 6. Skill / detector changes in this round

**None.** No detector changed: the regression (§3) and the
class-(c) sweep (§2.1, 0 delta between versions) confirm
stability rather than an improvement. No skill change was made,
for three checked reasons:

- Comparing two source versions is `git diff` plus reading —
  existing workflow, no new procedure proven necessary. The
  report-diff skill (`docs/report-diff-v1.md`) covers diffing two
  *reports*, not two source trees, and no gap in it blocked this
  round's work.
- The r184 `git log -S` lesson (pickaxe untrustworthy in
  `blob:none` clones) is already recorded in
  `docs/scope-completeness-v1.md` and `docs/scope-completeness-r184.md`
  §2, and Builder A applied it (direct `git show` reads, §0 of
  the diff report). No further skill change is proven necessary.
- Builder B §10 notes the U22 audit PDF itself cannot be fetched
  (404, same as r178) — verification fell back to the v9→v10
  source diff + commits + public summaries. That is an external
  availability limit, not a skill gap: the fallback (source diff
  + commit pinning) is exactly the method this round prescribes,
  and it worked. No skill change follows from it.

## Not checked

- **Deployed Portal2 / SystemConfig / DGF / DW / ASR code beyond
  selector sets and lengths** — unchanged from r184: the mismatch
  is recorded, the deployed logic is not audited here. This round
  does not touch that follow-up.
- **The extra DGF selector 0x1011f377** — identified as present in
  r184, not decoded or attributed to a function. Not in this
  round's scope.
- **The extra SystemConfig selector 0x1edd5098** — identified as
  present in r184, not named. Not in this round's scope.
- **L2 implementation source comparison** — the four L2
  implementations were fetched as code only in r184 §4; no source
  was compared against them. Not in this round's scope.
- **L2 predeploy versions** — not read. Not in this round's scope.
- **Deployed SystemConfig storage state** (ETH_LOCKBOX flag,
  lockbox/portal addresses, actual pause identifiers) — not read
  on-chain in this round; C6/C8 were decided from source logic.
- **Historical-block code** — all reads in this round are
  source-diff reads; no on-chain read was made.
- **Exhaustive PR-head sweep for 2.2.0** — ~19,000 PR heads not
  swept (r184 §2). Unchanged.
- **Off-chain boundary** — unchanged from rounds 177–180:
  op-node / op-geth derivation, proposer / challenger / guardian
  actors, sequencer / batcher, Cannon FPVM, Optimism governance,
  deployment scripts. Outside a source audit plus a source diff.

## Scope-completeness checklist

- **Deployed bytecode vs source** — not re-compared in this
  round. The r184 comparison stands (OP Stack L1 5/10 impl match,
  Agglayer 19/19 reproduce); this round compares two source
  versions (anchor vs v9.0.0), not deployed bytecode. The diff
  is deployed→v9 only for L1SB/L1CDM/L1ERC721 (§5b).
- **Test files swept** — 0 test or mock files swept in this round.
  Reason: this round diffs source versions and re-runs the FP
  sweep; no audit sweep of repo test files was in scope.
- **Read-only on-chain reads** — none made in this round (source
  diff + local forge PoCs only).
- **Off-chain boundary** — as in "Not checked" above.

## Result

No submission — test-only round, and there is nothing to submit:
8 class-(c) items analyzed, 0 confirmed vulnerabilities, 3
observations recorded (C1, C2, C8-transient). The round-185
approval is spent: the anchor→v9.0.0 diff for the bridge core and
the class-(c) analysis are done, and both are recorded here. The
r177 honestly-empty verdict stands, with the limits in §5.
Recommended follow-up (unchanged from r184, still queued): the
extra DGF selector 0x1011f377, the L2 implementation source
comparison, and F-01.
