# Coinbase / Base dispute-game audit (round 179, Track C, test-only)

Test-only audit of the dispute-game system — the part of the
Coinbase / Base bridge the round-177 and round-178 audits left
out. No submission was made, no program was contacted, no fee
was paid.

## Program

Coinbase (Cantina), bounty
`55316f42-3c5e-4746-9bd0-0f18dcbc344b`. Scope (program text):
"All mainnet contracts deployed by Coinbase are in scope as well
as contracts for Base." Max bounty $5,000,000 (Tier 0 Critical).
Severity scale, payout tiers, and the free-submit verification
are recorded in `docs/coinbase-base-bridge-audit-r177.md`; the
program page was re-read for round 178 on 4 Dec 2026 (150 lines,
crawled 2026-12-03 19:12 UTC) and still lists no disclosed
findings and mentions no submission fee or deposit. Rules: no
testing on mainnet or public testnets without authorization —
local test / private fork only. PoC required. Report ideally
within 24 hours of discovery.

## Scope subset chosen (and why)

Round 177 audited the 9 bridge files; round 178 audited the 5
inherited base files and diffed the bridge core against
`v10.0.0`. Neither round touched the dispute-game system, which
is where output roots become final and withdrawals become
provable — the highest-value surface left in the Coinbase
scope. This round audits it, at the versions actually deployed
(the round-178 lesson: the `v9.0.0` pin does not describe
deployed code).

- **Repo**: `ethereum-optimism/optimism`
- **Audit anchor**: commit
  `e50f654641556c171190d131ecb9eafad30cd5b9` ("feat: remove v1
  dispute games (#18714)", 2026-01-15) — the earliest commit
  carrying the deployed versions exactly for
  DisputeGameFactory 1.5.0, DelayedWETH 1.5.0, and
  AnchorStateRegistry 3.7.0 (see "Deployed state" and "Version
  archaeology"). The game contracts at this anchor are 2.3.0,
  one minor above the deployed 2.2.0 — the residual is recorded
  under "Not checked".
- **Files (5, 2,233 lines)**:
  - `packages/contracts-bedrock/src/dispute/FaultDisputeGame.sol` (1,318)
  - `packages/contracts-bedrock/src/dispute/PermissionedDisputeGame.sol` (99)
  - `packages/contracts-bedrock/src/dispute/DelayedWETH.sol` (130)
  - `packages/contracts-bedrock/src/dispute/DisputeGameFactory.sol` (322)
  - `packages/contracts-bedrock/src/dispute/AnchorStateRegistry.sol` (364)
- **Fetch**: `raw.githubusercontent.com` at the anchor commit
  into `~/workspace/sentinel-bounty/r179-fetched/dispute/anchor/`.
  The `v9.0.0` versions of the same 5 files were fetched the
  same way into `r179-fetched/dispute/v9/` for the diff.
  Per-file diffs are in `~/workspace/sentinel-bounty/r179-work/diffs/`.
- **Sweep**: `~/workspace/sentinel-bounty/r179-sweep.py`,
  `r179-findings.json`.

## Deployed state (read-only on-chain reads, blocks 26551827, 26551844)

`cast` against `https://ethereum.publicnode.com` through the
egress proxy, 2026-12-04 ~02:50 WIB (2026-12-03 19:50 UTC),
via the round-178 helper `scripts/check-deployed-versions.cjs`
(`docs/scope-completeness-v1.md` §7). Addresses from Base docs
(`docs.base.org/base-contracts`, fetched 4 Dec 2026); expected
versions read from the `v9.0.0` pin source, never from memory.
Raw results in `~/workspace/sentinel-bounty/r179-work/deployed-versions-table.txt`;
config in `~/workspace/sentinel-bounty/r179-deployed-versions.json`.

| Contract (L1 proxy / implementation) | Deployed `version()` | `v9.0.0` source |
|---|---|---|
| DisputeGameFactory `0x43edB88C4B80fDD2AdFF2412A7BebF9dF42cB40e` | 1.5.0 | 1.6.1 |
| DelayedWETH `0xd0D07924AdD740a87e41Ca8A0d4CBBf6b074EF71` | 1.5.0 | 2.0.0 |
| AnchorStateRegistry `0x909f6cf47ed12f010A796527f562bFc26C7F4E72` | 3.7.0 | 4.0.0 |
| FaultDisputeGame impl `0x6dDBa09bc4cCB0D6Ca9Fc5350580f74165707499` (from Base docs) | 2.2.0 | 2.4.2 |

**4 mismatches, 0 unread — the pin does not describe deployed
code, again.** The factory read at block 26551844 confirms the
live game:

- `gameImpls(0)` = `0x0000000000000000000000000000000000000000`
  (game type 0, the v1 games, removed — the anchor commit's
  title is literally "remove v1 dispute games");
- `gameImpls(1)` =
  `0x58bf355C5d4EdFc723eF89d99582ECCfd143266A`, `version()`
  2.2.0 (the live game implementation, a
  PermissionedDisputeGame);
- `gameCount` = 27818.

## Version archaeology

All tags `v2.0.0`–`v10.0.0` plus release candidates, and the
full FaultDisputeGame commit history (108 commits), were
searched for the deployed game version. **FDG/PDG 2.2.0 exists
in no tag and no main-line commit.** Main-line version
timeline for the game contracts:

- 1.3.1-beta.x (Sep–Dec 2024) → 1.4.0-beta.1 (Jan 2025) →
  1.4.1 (Feb 2025, op-contracts v2.0.0–v3.0.1) → 1.7.0 (v4.0.0)
  → 1.8.0 (v5.0.0, v6.0.0) → 1.9.0 (2026-01-06, `161140a2`)
  → **2.3.0 (2026-01-15, `e50f6546`)** → 2.4.0 (2026-01-22)
  → 2.4.1 (2026-03-05) → 2.4.2 (2026-04-25, v7–v9).

The other contracts' timelines (same search):

- DisputeGameFactory: 1.0.1 → 1.2.0 (v4) → 1.3.0 (v5) →
  1.4.0 (v6) → **1.5.0 (`e50f6546`)** → 1.6.0 → 1.6.1 (v7–v9).
- DelayedWETH: 1.3.0 → **1.5.0 (v4–v6)** → 1.5.1 (v7–v9).
- AnchorStateRegistry: 2.2.2 → 3.5.0 (v4–v5) → **3.7.0
  (v6)** → 3.8.1 → 3.9.0 (v7–v9).

Note: the op-contracts tags are not chronological the way the
numbers suggest — `v6.0.0` was cut 2026-01-14 and `v7.0.0`
2026-05-26 (tags re-cut in 2026). The anchor
`e50f6546` (2026-01-15) is the earliest commit carrying the
deployed factory / WETH / registry versions exactly; the game
contracts at that commit are 2.3.0, one minor above the
deployed 2.2.0. Pinning the exact 2.2.0 source by deployed-
bytecode comparison is round-184 scope (it needs building
fetched third-party code, approved by the user 4 Dec 02:18
WIB); until then this report is about the anchor source, with
the one-minor gap stated, not hidden.

## Diff anchor → `v9.0.0`

Per-file diffs in `r179-work/diffs/` (`*.anchor-v9.diff`).

| File | Change | Security-relevant content |
|---|---|---|
| FaultDisputeGame (1,318 lines) | Version 2.3.0 → 2.4.2; one logic line added; formatting + comment fixes | `initialize` gains `if (l2BlockNumber() > type(uint64).max) revert UnexpectedRootClaim(rootClaim())` — defense-in-depth added after the anchor; the deployed code has the older `l2BlockNumber() <= rootBlockNumber` check (:275) but not the uint64-max check. No exploit path was found in this round (a claim still has to survive the dispute game, and the anchor update requires a valid finalized game); recorded as residual, not a finding. |
| PermissionedDisputeGame (99 lines) | Version only, 2.3.0 → 2.4.0 | No logic change. The `tx.origin` check below is identical in both. |
| DelayedWETH (130 lines) | SystemConfig → ETHLockbox migration only | Import path `src/L1/ProxyAdminOwnedBase` → `src/universal/ProxyAdminOwnedBase`; `systemConfig` storage becomes a spacer; `ethLockbox` added. No logic change. |
| DisputeGameFactory (322 lines) | `GameAlreadyExists` check moved before clone; `clone` → `cloneDeterministic` (salt uuid) | Pin-era improvement: the anchor clones first (:180, :196) and checks for duplicates after (:207), wasting gas on a duplicate create before the revert; v9 computes the uuid first and reverts before cloning. The revert undoes the clone either way, so the anchor order is not a finding. |
| AnchorStateRegistry (364 lines) | SystemConfig → ETHLockbox migration; `isGameRegistered` drops the ASR-match check | **The only pin-era change with a theoretical risk.** At the anchor, `isGameRegistered` (:196-215) returns `factoryRegisteredGame == _game && asr == address(this)` — a game must be factory-registered AND bound to *this* registry — with an explicit comment explaining why both conditions are checked (a game could use a different registry after an upgrade). At v9.0.0 the second condition is gone. That weaker check exists only in v9.0.0 source, **not** in the deployed 3.7.0 code, which keeps the stricter check. No finding against deployed code; the v9 weakening is noted here so a later round auditing v9.0.0 source does not miss it. |

## Detector sweep — 65 invocations, 15 findings pre-fix, 14 post-fix, 0 errors

13 Solidity detectors x 5 files
(`~/workspace/sentinel-bounty/r179-sweep.py`,
`r179-findings.json`): reentrancy, access-control,
unprotected-initializer, rounding, tx-origin,
weak-randomness, oracle-dependence, signature-replay,
unchecked-call, cross-function-reentrancy,
unchecked-erc20-transfer, digest-scope, fee-cap. Skipped 0,
errors 0. Every finding below has a verdict and a one-line
reason with a file:line pin.

| # | Finding | File:line | Verdict — one-line reason |
|---|---|---|---|
| 1 | `solidity-access-control-907bb307f314390e` — initialize | FaultDisputeGame.sol:271 (def :242, flag check :255, set :307) | FALSE POSITIVE — one-shot flag: `if (initialized) revert AlreadyInitialized();` at :255 and `initialized = true;` at :307; a second call reverts. |
| 2 | `solidity-access-control-39c785cd1f992b95` — move | FaultDisputeGame.sol:531 | FALSE POSITIVE — permissionless by design; the mover funds the claim with its own `msg.value` (`bond: uint128(msg.value)`). |
| 3 | `solidity-access-control-991eb034e2e3e88a` — attack | FaultDisputeGame.sol:531 | FALSE POSITIVE — same as #2; attack is a move with `_isAttack = true`. |
| 4 | `solidity-access-control-5c66864ec8be1ea6` — defend | FaultDisputeGame.sol:531 | FALSE POSITIVE — same as #2; defend is a move with `_isAttack = false`. |
| 5 | `solidity-access-control-37476df717ed2f34` — challengeRootL2Block | FaultDisputeGame.sol:694 | FALSE POSITIVE — proof-gated; requires a valid output-root proof plus valid header RLP for a block whose number differs from the claim. |
| 6 | `solidity-access-control-96f39693d67220be` — resolve | FaultDisputeGame.sol:717 | FALSE POSITIVE — permissionless by design; the outcome is determined by on-chain game state, the caller gains nothing. |
| 7 | `solidity-access-control-ae16311a53a2f363` — resolveClaim | FaultDisputeGame.sol:762 | FALSE POSITIVE — permissionless by design; bonds go only to the rightful parties (claimant / counter-claimant). |
| 8 | `solidity-access-control-e0209ea00c7c6894` — claimCredit | FaultDisputeGame.sol:1003 | FALSE POSITIVE — payout always goes to the named `_recipient`'s own credit, and the balance is zeroed before the external call. |
| 9 | `solidity-access-control-96f568893ded8a71` — closeGame | FaultDisputeGame.sol:1069 | FALSE POSITIVE — the outcome mode is determined by the AnchorStateRegistry checks; the caller gains nothing. |
| 10 | `solidity-unprotected-initializer-c1efd5b93d0221bf` — initialize | FaultDisputeGame.sol:242 | FALSE POSITIVE — **closed by the round-179 narrowing** (see below): the one-shot `initialized` flag (:255 check, :307 set) is the same one-shot protection as the `initializer` modifier. |
| 11 | `solidity-unprotected-initializer-9e2846083de0539b` — initialize | PermissionedDisputeGame.sol:71 | FALSE POSITIVE — calls `super.initialize()` (:72), which is guarded by the same `initialized` flag (FDG :255/:307); a second call reverts there. The narrowing does not cover cross-function delegation — recorded, not narrowed. |
| 12 | `solidity-tx-origin-80a59e197b257b31` — initialize | PermissionedDisputeGame.sol:75 | FALSE POSITIVE — **spec-mandated check** (see "The one candidate" below): the OP Stack specification requires exactly this check in permissioned variants. |
| 13 | `solidity-unchecked-erc20-transfer-208898a82283e62e` — hold | DelayedWETH.sol:128 | FALSE POSITIVE — self-call to this contract's own WETH98 `transferFrom` (:128), which reverts on failure; the allowance is set to the caller first (:126, `require(msg.sender == proxyAdminOwner())` at :125). |
| 14 | `solidity-access-control-d37e654f9e95e3fd` — create | DisputeGameFactory.sol:213 | FALSE POSITIVE — permissionless by design; the caller pays the exact bond, the clone is initialized atomically in the same transaction, and a duplicate uuid reverts (`GameAlreadyExists`, :207). |
| 15 | `solidity-access-control-5b042f041012c469` — setAnchorState | AnchorStateRegistry.sol:354 | FALSE POSITIVE — validity-gated; only a proper game (`isGameRegistered`, :265) that is respected, finalized, `DEFENDER_WINS`, and newer than the current anchor (`isGameClaimValid`, :343-351) can become the anchor. |

Finding #10 was closed by the round-179 detector narrowing
(see `docs/detection-solidity-unprotected-initializer-v1.md`,
"Narrowing (round 179, one-shot boolean flag)"): the post-fix
re-run over the same 65 invocations yields **14 findings** —
exactly the 14 above minus #10, with no other change.
Finding #11 stays: the narrowing covers a flag set in the
*same* function body, and PDG's `initialize` delegates to
`super.initialize()`; a cross-function narrowing was not
attempted (same reasoning as round 178 gap 4). Finding #12
stays by design: the `!=` shape is deliberately still flagged
(round-178 doc) because falling through requires `tx.origin ==
proposer` — exactly the allow-list / phishing shape — and here
the check is additionally spec-mandated.

## Manual review — all 5 files read in full (2,233 lines)

- **FaultDisputeGame**: `initialize` (:242) sets the game
  parameters, checks the one-shot flag (:255), verifies the
  root claim against the L2 block number (:275), and sets the
  flag (:307); the factory is the only caller in practice
  (the game is created as a clone and initialized atomically
  in the same transaction). `move` / `attack` / `defend`
  (:446/:563/:572) bond the mover's own `msg.value` to the
  new claim; claims are deduplicated by hash
  (`claims[claimHash]`, :531). `challengeRootL2Block` (:654)
  requires a valid output-root proof and header RLP.
  `resolve` (:708) and `resolveClaim` (:734) walk the game
  tree and pay bonds to the parties the tree says won;
  `claimCredit` (:983) pays only the named recipient's credit
  and zeroes the balance first; `closeGame` (:1025) finalizes
  according to the registry checks. No state write in any of
  these functions pays an arbitrary caller-chosen address
  from another party's funds.
- **PermissionedDisputeGame**: 99 lines, an override layer
  over FDG. `initialize` (:71) calls `super.initialize()`
  (:72) and then checks `tx.origin != proposer()` (:75) —
  see "The one candidate". `move` is restricted by
  `onlyAuthorized` to the proposer / challenger. No other
  logic lives here.
- **DelayedWETH**: a WETH98 wrapper with an owner recovery
  hatch. `hold` (:124) is owner-only
  (`proxyAdminOwner`, :125), sets the allowance to the caller
  (:126), and calls the contract's own `transferFrom` (:128),
  which reverts on failure. `withdraw` / `deposit` follow the
  WETH98 pattern. No external token call with an unchecked
  return exists: the only `transferFrom` is the self-call.
- **DisputeGameFactory**: `create` (:147) computes the uuid,
  checks the bond, clones the implementation, initializes the
  clone atomically, and records the game; a duplicate uuid
  reverts (:207). `gameImpls` / `games` are views. No
  privileged function exists beyond the ProxyAdmin-owner
  `setImplementation` / `setGameType` admin surface, which
  the access-control detector did not flag (guarded).
- **AnchorStateRegistry**: `setAnchorState` (:334) accepts
  only a game that passes `isGameRegistered` (:265 — the
  factory-registered AND this-registry check) and
  `isGameClaimValid` (:308 — respected game type, finalized,
  `DEFENDER_WINS`, newer L2 sequence number), then sets
  `anchorGame` (:354). The guardian surface
  (`_assertOnlyGuardian`) is intact. No other candidate
  survived the read. No PoC was built: no candidate survived
  manual review, so there is nothing to reproduce.

## The one candidate — PermissionedDisputeGame `initialize` (`tx.origin`, :75)

The single finding that survived triage as a design weakness,
and the reason it is still a false positive.

**The code** (`PermissionedDisputeGame.sol:71-76`):

```solidity
function initialize() public payable override {
    super.initialize();

    // The creator of the dispute game must be the proposer EOA.
    if (tx.origin != proposer()) revert BadAuth();
}
```

**The weakness as first read.** The comment claims the
*creator* must be the proposer EOA, but the check binds
`tx.origin`, not the creator. The factory calls `initialize`
on the clone, so `msg.sender` is the factory — `tx.origin`
is the only available signal for "who started this
transaction". A malicious contract M called by the proposer
EOA (e.g. through a multicall, a compromised frontend, or a
phishing flow) could create a permissioned game with
`creator = M` and an arbitrary root claim: `tx.origin` is
the proposer, so the check passes, while the game's creator
is M, not the proposer. The correct check would be
`gameCreator() == proposer()`. The impact chain is long: the
challenger must fail to challenge within the dispute window
(up to 7 days), the game must resolve `DEFENDER_WINS`, become
the anchor, and a false withdrawal must be proven against it
— so the severity, if it were a finding, would be Low /
Medium at most.

**Why it is not a finding: the check is spec-mandated.**
The OP Stack specification requires exactly this check in
permissioned variants:

- `specs.optimism.io/fault-proof/stage-one/fault-dispute-game.html`:
  "MUST revert if tx.origin is not the proposer in
  permissioned variants" (for `initialize`), and "Only the
  proposer can initialize games" (for `create`).
- `specs.optimism.io/fault-proof/stage-one/bridge-integration.html`:
  "The proposer MUST use a tx whose origin is the proposer
  address".

The check is therefore known, specified design — not an
oversight the developers missed. The residual risk (the
proposer EOA interacting with a malicious contract) requires
the trusted proposer key itself to be tricked into calling
the attacker's contract, and the permissioned model already
trusts that key to propose honestly. No PoC was built and
nothing is submitted.

**Duplicate check** (searched 4 Dec 2026): the Spearbit
Optimism security review, Mar 2025 (Upgrade 13, PDF read via
`kansas1295.github.io`), lists no finding about the
permissioned `tx.origin` check or about game-creator
binding; its closest item (5.2.5, "Possible DoS of creating
valid games for specific claims, by creating games before
their type is respected") is a different issue (creation
ordering, not creator binding). Web search for
"PermissionedDisputeGame tx.origin proposer vulnerability
Cantina Spearbit" (4 Dec 2026) surfaced no report of this
weakness. The OP Stack security FAQ
(`docs.optimism.io/op-stack/security/faq-sec-model`) describes
the permissioned game as restricted to the proposer /
challenger roles, consistent with the spec reading above.

## Known issues / duplicate check (searched 4 Dec 2026)

- **PDG `tx.origin` creator binding — spec-mandated, not a
  finding.** See "The one candidate" above.
- **Spearbit review, Mar 2025 (Upgrade 13)**: Medium 5.1.1,
  "EIP-1559 parameters are not set in
  `SystemConfig.initialize()`"; Medium 5.1.2, "Blacklisted
  anchorGame in AnchorStateRegistry prevents submitting L2
  root claims to L1" — the latter touches
  `AnchorStateRegistry` but is about the blacklist blocking
  *valid* submissions, not about `setAnchorState` accepting
  invalid ones; already published, not a new finding. Low
  5.2.5 (game-creation DoS) is a different issue, see above.
  No other item in that review touches the 5 audited files.
- **Coinbase Cantina program page** (150 lines, re-read for
  round 178 on 4 Dec 2026): lists no disclosed findings.
- **L2 relay gas buffer** (round 178): a published U22 issue
  in the bridge core, not the dispute-game files; not
  re-audited here.

## Not checked / residual

- **Exact deployed game source (2.2.0) not pinned.** The
  anchor is 2.3.0 for the game contracts; the one-minor gap
  (2.3.0 vs deployed 2.2.0) is stated in "Version
  archaeology". Pinning 2.2.0 exactly needs deployed-bytecode
  comparison (round 184, approved 4 Dec 02:18 WIB).
- **Deployed bytecode vs source**: not completed (see
  checklist). The `version()` reads already prove the
  comparison would fail against the `v9.0.0` pin for all four
  contracts.
- **The v9.0.0 `isGameRegistered` weakening** (ASR drops the
  this-registry check) is recorded in the diff table, not
  audited as deployed code — it is not deployed on Base.
- **The missing uint64-max root-claim check** in the deployed
  FDG `initialize` is recorded in the diff table, not pursued
  to a PoC — no exploit path was found in this round.
- **Base L2 predeploy versions** were not read (Base RPC did
  not respond through the egress proxy in round 178; not
  re-attempted this round — the dispute-game contracts live
  on L1).
- Not audited here: `OptimismPortal2` / `ETHLockbox` /
  `SuperchainConfig` / `SystemConfig` beyond the migration
  notes, `SafeCall`, `Hashing`, `Encoding`, `Burn`,
  `Arithmetic`, the off-chain proposer / challenger /
  guardian actors, and the Cannon FPVM execution itself
  (only the on-chain game logic was read).

## Scope-completeness checklist

- **Deployed bytecode vs source** — partial. Read-only
  `version()` calls done at block 26551827 (4 contracts, 4
  mismatches, 0 unread) plus factory truth reads at block
  26551844 (`gameImpls(0)`, `gameImpls(1)` + `version()`,
  `gameCount`). No bytecode fetched, no compilation done:
  comparing deployed bytecode against source needs building
  fetched third-party code, approved for round 184 (user
  4 Dec 02:18 WIB) and not attempted in this round.
- **Test files swept** — 0 test or mock files swept. Reason:
  the audit scope is the deployed source files; repo test
  files were not swept.
- **Read-only on-chain reads** — block numbers 26551827 to
  26551844; 4 `version()` calls, 2 `gameImpls` calls, 1
  `gameCount` call on L1. No other on-chain read was made.
- **Off-chain boundary** — left out: op-node / op-geth
  derivation, the dispute-game off-chain actors (proposer,
  challenger), the guardian / Security Council multisigs,
  the Base sequencer and batcher, the Cannon FPVM, and
  Optimism governance. They sit outside a source audit of 5
  contracts plus a diff.

## Result

**Honestly empty: no confirmed finding.** 15 detector
findings pre-fix, 14 post-fix, all false positives with
file:line pins above; full manual read of all 5 files (2,233
lines) produced one candidate (PDG `tx.origin`, :75) that
the duplicate check closes as spec-mandated design; the
anchor-to-v9 diff surfaced two pin-era notes (the ASR
`isGameRegistered` weakening and the FDG uint64-max check)
that do not apply to deployed code. Nothing is submitted —
test-only round, and there is nothing to submit. The
recommended next round is r180 (Agglayer on Cantina, with
the deposit-tag check first), then the approved r181–r184
sequence.
