# Scope completeness, round 186 — the extra DGF selector 0x1011f377, identified and risk-assessed

Status: **round report, test-only, no submission.** Date: 2026-12-04.
Authorization: user 4 Dec ~10:41 WIB ("Lanjut dulu saja sampai fix" — Sentinel
continues round by round until the follow-up is closed), under the autonomous
development authorization of 26 Nov 2026.

This round closes the open item from round 184, §6.4: DisputeGameFactory
1.5.0 carries an extra selector, `0x1011f377`, present in no main-file
function scanned. The selector is now identified, its behavior decoded from
deployed bytecode, its source pinned to an exact commit, and its risk
assessed against live on-chain state and live on-chain usage. Verdict:
not a vulnerability; the round-179 "honestly empty" verdict stands.

## 1. Identification

`0x1011f377` is `createWithInitData(uint32,bytes32,bytes,bytes)`:

```solidity
function createWithInitData(GameType _gameType, Claim _rootClaim, bytes _extraData, bytes _initData)
    external payable returns (IDisputeGame proxy_)
```

- `cast keccak "createWithInitData(uint32,bytes32,bytes,bytes)"` →
  `0x1011f377…` (Worker B, table of 21 candidates).
- **Exact source**: `src/L1/proofs/DisputeGameFactory.sol` in the
  **`base/contracts`** repository (the Base fork of OP Stack), commit
  **`cfa6229d7ecd38d42524f24318cd350e1ad1bf8d`** (2026-09-15, PR #438,
  "fix(L1): bump semver for contracts changed since the last release",
  1.4.0→1.5.0). The file at that commit is **diff-identical (0 lines)**
  to the deployed verified source, and identical to `main` HEAD. First
  release tag carrying it: **v8.4.0**. The function already existed when
  the file was created in the Base repo (PR #269, 2026-05-05, v1.4.0);
  the CREATE2 refactor is `d020f598ef42` (2026-06-03, PR #250).
- **Rebuild proof** (Worker B, `r186-work/verify-build/`): `forge build`
  (solc 0.8.15, 5000 runs, london, `bytecode_hash='none'`) of the
  verified source produces a 7700-byte runtime. It differs from deployed
  at exactly **two bytes** — offsets 631 and 3311, the `PUSH32` value
  bytes of the two `INIT_VERSION` immutable slots (`immutableReferences`
  starts 600 and 3280), `0x00` (compiled) vs `0x01` (deployed). After
  filling both slots with `INIT_VERSION = 1` (constructor
  `ReinitializableBase(1)`): **byte-identical**, keccak
  `0x910d7bf9e11f1a95aab4e3fceb71f647c8db0431b4510e2155c54dca2b50e444`
  = the deployed keccak from round 184. Coordinator re-verified: fresh
  deployed fetch keccak `0x910d7bf9…`, compiled keccak
  `0x45133276…`, byte diff exactly offsets [631, 3311], deployed `0x01`
  vs compiled `0x00` at both.
- **Monorepo ruled out** (Worker B, direct `git show` per blob, not
  pickaxe — the round-184 lesson that `git log -S` is untrustworthy in a
  blob:none clone): scan of 68 commits → 60 unique blobs + all tags → 31
  unique blobs: **zero hits**. `op-contracts/v9.0.0` and `v10.0.0`
  checked directly: DGF 1.6.1 has no such function. `git grep`
  repo-wide at v10.0.0 and HEAD: zero. The new path layout
  (`src/L1/proofs/`) never existed in the monorepo. The deployed DGF is
  the Base line, not a monorepo build. (The `ethereum-optimism/op-contracts`
  repo does not exist — GitHub API 404; REST API + raw.githubusercontent
  used instead.)
- **Correction to the round-184 premise**: the anchor does not have "10
  functions". Counting public getters and inherited functions (`owner`,
  `transferOwnership`, `renounceOwnership`, `version`, `gameImpls`,
  `initBonds`, `gameArgs`, `initVersion`, `proxyAdmin`,
  `proxyAdminOwner`), the anchor carries **20 selectors** and deployed
  carries **21**. Only **one** selector is truly extra. The three other
  raw-scan candidates (`0x38d38c97`, `0x3e47158c`, `0xdad544e0`) are
  `initVersion()` / `proxyAdmin()` / `proxyAdminOwner()`, verified via
  `cast sig` and their bodies (`initVersion` at `0x0244` returns the
  constant `1`; `proxyAdmin`/`proxyAdminOwner` call internal helpers).

## 2. Decoded behavior (Worker A, `r186-work/worker-a-decompile.md`)

Disassembly: `cast disassemble` (cast 1.9.0) of the deployed bytecode
(`r186-work/dgf-impl-fresh.hex`, keccak matches round 184). Full
selector map: 21 selectors, `0x1011f377` → jumpdest `0x016f`.

- Entry `0x016f` → 4-argument decoder `0x165f` (requires 4 head words
  + bounds-checked dynamic `bytes` arguments; the exact Solidity 0.8.15
  decoder shape for `(uint32, bytes32, bytes, bytes)`) → body `0x04d0`
  → returns the proxy address at `0x0182`.
- Validation + clone through the shared internal `0x0f65` (also used by
  `create`): `gameImpls` lookup, storage slot `0x65` → revert
  `NoImplementation(uint32)` (`0x031c6de4`) when unset; `initBonds`,
  slot `0x66`, must equal `msg.value` (`IncorrectBondAmount`
  `0x8620aa19`); `GameAlreadyExists` (`0x014f6fe5`) checked
  **before** cloning (different order from the anchor, gas effect only);
  `blockhash(n-1)`; CWIA built with or without `gameArgs`, slot `0x69`;
  deterministic clone via `CREATE2` (opcode at `0x158a`, salt = uuid).
- Calls `initializeWithInitData(_initData)` (selector `0x4224b1e7`,
  confirmed via `cast 4byte`) on the clone with the full `msg.value`;
  rejects a codeless clone (`EXTCODESIZE`); failure reverts with the
  original returndata.
- Recording through internal `0x119a`: pack `GameId`
  (`gameType<<224 | timestamp<<160 | proxy`) → `SSTORE
  _disputeGames[uuid]`, slot `0x67`; push `_disputeGameList`, slot
  `0x68`; emit `DisputeGameCreated` (LOG4, topic `0x5b565efe…`).
- **No** `onlyOwner` / `msg.sender` / proxy-admin guard; **no**
  validation of the `_initData` contents in the factory; one `CALL` +
  one `CREATE2`, no `DELEGATECALL` / `STATICCALL`.
- Behavior is identical to `create` except for the init selector and
  the init-data argument. All touched slots map to known anchor
  variables (owner `0x33`, gameImpls `0x65`, initBonds `0x66`,
  _disputeGames `0x67`, _disputeGameList `0x68`, gameArgs `0x69`) —
  matching the anchor `storageLayout` and verified live via RPC
  (owner `0x7bb41c30…`, gameCount `0x6cc5`, `gameImpls[1]` =
  `0x58bf355c…`, `gameArgs[1]` length 329 bytes).
- Correction: `initBonds[0]` is **0.08 ETH**
  (`0x011c37937e080000`, verified by `cast --to-dec` + raw `eth_call`
  + `eth_getStorageAt`), not 0.032 ETH as written in the Worker A
  draft. Live bonds: types 0/1/8 = 0.08 ETH, type 621 = 0.05 ETH.

## 3. Risk assessment (Worker C, `r186-work/worker-c-risk.md`)

### 3.1 FaultDisputeGame / PermissionedDisputeGame: `initializeWithInitData` absent — dead code

Confirmed four independent ways for both game implementations
(FDG `0x6dDBa09bc4cCB0D6Ca9Fc5350580f74165707499`,
PDG `0x58bf355C5d4EdFc723eF89d99582ECCfd143266A`):

| Check | FDG | PDG |
|---|---|---|
| Fresh bytecode via RPC, keccak vs round-184 file | `0x7138c1e9…f650`, matches (23,622 B) | `0xe1099e36…6a38`, matches (24,102 B) |
| `grep 4224b1e7` on fresh bytecode | 0 occurrences | 0 occurrences |
| `grep 8129fc1c` (`initialize`) | 1 occurrence | 1 occurrence |
| Dispatcher selector list (`DUP1;PUSH4;EQ;PUSH2;JUMPI`) | 52 selectors; 0x4224b1e7 absent, 0x8129fc1c present | 54 selectors; 0x4224b1e7 absent, 0x8129fc1c present |
| `version()` live | `"2.2.0"` | `"2.2.0"` |

**No fallback**: in both dispatchers the selector-comparison chain ends
in `PUSH1 0x00; DUP1; REVERT` (FDG `0x0000006b–0x0000006e`, same
pattern in every binary-search branch; PDG identical). A contract
without a fallback in Solidity 0.8.15 reverts with empty returndata
for an unknown selector.

**Empirical proof** (all `eth_call` to the factory proxy, value = the
0.08 ETH bond, arbitrary `from` — coordinator re-ran test 1
independently with the same result):

| # | Call | Result |
|---|---|---|
| 1 | `createWithInitData(1, 0x1111…1111, 0x, 0x)` value 0.08 ETH | `execution reverted, data: "0x"` (empty) |
| 2 | `createWithInitData(8, 0x1111…1111, 0x, 0x)` value 0.08 ETH | `execution reverted, data: "0x"` (empty) |
| 3 | `createWithInitData(1, 0x1111…1111, <valid 32B extraData>, 0x)` value 0.08 ETH | `execution reverted, data: "0x"` (empty) |
| 4 | `createWithInitData(8, 0x1111…1111, <valid 32B extraData>, 0x)` value 0.08 ETH | `execution reverted, data: "0x"` (empty) |
| 5 | `initializeWithInitData(bytes)` directly to FDG impl | `execution reverted, data: "0x"` (empty) |
| 6 | `initializeWithInitData(bytes)` directly to PDG impl | `execution reverted, data: "0x"` (empty) |
| 7 | Control: `create(1, 0x1111…1111, <32B extraData>, 0x)` value 0.08 ETH | revert **`BadAuth`** — not empty: the factory reached the PDG clone's `initialize()`, which refused because `from` is not the proposer. This proves the `create()` path is live and the empty reverts in #1–#4 come from calling `initializeWithInitData` on a clone that lacks the function, not from factory validation. |

**Consequence for types 1/8**: `createWithInitData` is **dead code**
for both currently registered fault-proof game types. Every call reverts
before any state changes (the revert returns the full `msg.value`; no
game is recorded, no bond moves, no event). The only cost to the caller
is wasted gas. No griefing of others is possible: it cannot block a
UUID (the `GameAlreadyExists` check runs before cloning, and the revert
undoes everything), lock a bond, or create a fake game.

The `base/contracts @ cfa6229d7ecd` tree contains no
`FaultDisputeGame.sol` / `PermissionedDisputeGame.sol` at all (444
paths listed via GitHub API — only the factory file and interfaces).
Local monorepo HEAD `a08d53fb9c`: `grep -rn initializeWithInitData
packages/contracts-bedrock/` → zero hits (src + test). `IInitializable`
(Base, `interfaces/L1/proofs/IInitializable.sol`) declares both
`initialize()` and `initializeWithInitData(bytes)`.

### 3.2 Game type 621, `AggregateVerifier`: the function is live and validated

Enumerating live `gameImpls` (`eth_call` + `eth_getStorageAt`, types
0–20, 32, 255) plus the full `ImplementationSet` history (25 events
via Blockscout `getLogs`, topic `0xff513d80…`):

| GameType | Live impl | `initBonds` | Note |
|---|---|---|---|
| 0 | `0x000…0` (unset) | 0.08 ETH | Was FDG (8 impl rotations), unset to `0x0` at block `0x1803e2f` |
| 1 | PDG `0x58bf355C…` | 0.08 ETH | Since block `0x174bc9c` |
| 8 | FDG `0x6dDBa09b…` | 0.08 ETH | Since block `0x174bc9c` |
| **621** | **`AggregateVerifier` `0xc08b8fFAF04Abb1d7013B74a0E57Eccbd7fa5A70`** | **0.05 ETH** | 7 registrations; currently v0.3.0, block `0x191f3cf` |
| other (2–7, 9–20, 32, 255) | `0x000…0` | 0 | — |

`AggregateVerifier` (40,758 bytes, keccak
`0x6ca12f1cdaf1b8b8ac40556b396b55fb4ef2080d9888eaf8f5097415c9ab603b`,
`version()` = `"0.3.0"`, Blockscout-verified source, compiler 0.8.15,
5000 runs, london — file `impl621-source.sol`, 1,255 lines):

- The bytecode contains `0x4224b1e7` exactly once (dispatcher
  comparison); the dispatcher has 60 selectors, **contains
  0x4224b1e7, does NOT contain 0x8129fc1c** (`initialize` absent —
  this game can only be created through `createWithInitData`).
- The dispatcher has no fallback (falls to `REVERT` at `0x0000006e`).
- All 6 earlier type-621 implementations also contain 0x4224b1e7
  (`0x4c0daf…`, `0x327dde…`, `0xeecb8a…`, `0x1bd8db…`, `0xee303b…`
  v0.1.0, 27,668 bytes; `0xef9ece…` v0.2.0, 38,120 bytes).
  `createWithInitData` has worked for type 621 since its first
  registration.
- `gameArgs[621]` is empty (`0x`); `intermediateOutputRootsCount()`
  live = **20** (`SLOW_BLOCK_INTERVAL` 600 /
  `SLOW_INTERMEDIATE_BLOCK_INTERVAL` 30) → `extraData` 692 bytes = 32
  (l2BlockNumber) + 20 (parent) + 20×32 (intermediate roots);
  `initData` 130 bytes = 1 (proofType) + 32 (l1OriginHash) + 32
  (l1OriginNumber) + 65 (payload).

`initializeWithInitData` in `AggregateVerifier` (verified source,
`impl621-source.sol:380–507`). Signature:
`initializeWithInitData(bytes calldata proof) external payable` —
`proof` = `uint8 proofType || bytes32 l1OriginHash || uint256
l1OriginNumber || verifier payload`. Validations, in order:

1. **Once only**: `if (initialized) revert AlreadyInitialized()`
   (line 382). The flag is set `true` at line 449 — after all
   structural checks pass, before proof verification.
2. **Exact calldata-size binding** (lines 390–413):
   `expectedCallDataSize = INITIALIZE_CALLDATA_SIZE + 0x40 +
   proofLength`, with `INITIALIZE_CALLDATA_SIZE = 0x8E + 0x20 *
   intermediateOutputRootsCount()` (immutable, line 372). Mismatch →
   `BadExtraData()` (`0x9824bdab`). The source comment: this prevents
   two games with different UUIDs for the same proposal via `extraData`
   padding.
3. **Last root == rootClaim**:
   `intermediateOutputRoot(count-1) != rootClaim().raw()` →
   `IntermediateRootMismatch` (lines 415–420).
4. **Parent-game validation** (lines 421–447): when
   `parentAddress() != address(ANCHOR_STATE_REGISTRY)`, the parent
   must pass `_isValidGame` (lines 1090–1096): registered in the ASR
   **and** respected **and** not blacklisted **and** not retired
   **and** status != `CHALLENGER_WINS`; otherwise `InvalidParentGame`.
   When the parent is the ASR (first game), the starting root comes
   from `ANCHOR_STATE_REGISTRY.getStartingAnchorRoot()`.
5. **Block-number continuity** (lines 455–460):
   `l2SequenceNumber() == startingOutputRoot.l2SequenceNumber +
   blockInterval` (interval chosen from the starting block; slow/fast)
   → otherwise `UnexpectedBlockNumber`.
6. **Genesis + timestamp**: `claimBlock >= L2_GENESIS_BLOCK_NUMBER`
   (lines 465–467); `claimTimestamp = _l2Timestamp(claimBlock, …)`
   must be `<= block.timestamp` → otherwise `L2TimestampInFuture`
   (line 472). `scheduleId` is pinned from
   `PROTOCOL_VERSIONS.activatedScheduleId(claimTimestamp)` (line 474).
7. **L1-origin verification** (line 488, `_verifyL1Origin` lines
   1099–1131): `l1OriginNumber < block.number` (`L1OriginInFuture`);
   the hash must equal `blockhash()` (age ≤ `BLOCKHASH_WINDOW`) or
   EIP-2935 (age ≤ `EIP2935_WINDOW`), otherwise `L1OriginTooOld` /
   `L1OriginHashMismatch`.
8. **Cryptographic proof verification** (lines 490–500, `_verifyProof`
   lines 959–993): `proofType` must be `TEE (0)` or `ZK (1)`,
   otherwise `InvalidProofType`. Both build `journal =
   keccak256(proposer ‖ l1OriginHash ‖ startingRoot ‖ startingSeq ‖
   endingRoot ‖ endingSeq ‖ intermediateRoots ‖ CONFIG_HASH ‖
   <TEE_IMAGE_HASH | ZK_RANGE_HASH> ‖ scheduleId)` and call an external
   verifier: TEE → `TEE_VERIFIER.verify(proof, TEE_IMAGE_HASH,
   journal)`; ZK → `ZK_VERIFIER.verify(proofBytes, ZK_AGGREGATE_HASH,
   journal)`; failure → `InvalidProof()`. Empty payload
   (`proofBytes.length < 1`) → `InvalidProof()`.
9. **Finalization** (lines 502–507): `bondRecipient = gameCreator()`
   (creator from the CWIA = the factory caller), `bondAmount =
   msg.value`, `DELAYED_WETH.deposit{value: msg.value}()`.

**No `msg.sender == factory` check.** This is not a gap because: (a)
the clone is created and initialized **atomically in one factory
transaction** — when init fails, the whole transaction reverts
including the `CREATE2` clone, so no clone ever persists
uninitialized; (b) the one-time `initialized` flag closes a second
call on the same clone; (c) a direct call to the implementation
contract touches only that implementation's own storage, never any
clone's storage (clones `delegatecall` with their own storage).

**Empirical proof that this validation runs** — `eth_call`
`createWithInitData(621, …)` with correctly formatted 692-byte
`extraData` + 130-byte `initData` (proofType 0 = TEE, garbage
payload) and the 0.05 ETH bond:

```
Error: execution reverted: UnexpectedBlockNumber(46303560 [4.63e7], 200000000 [2e8])
data: "0x087b2d76…"   (0x087b2d76 = cast sig "UnexpectedBlockNumber(uint256,uint256)" ✓)
```

This call **passed** checks #1 (not initialized), #2 (calldata size —
`BadExtraData` did NOT appear), #3 (last root == rootClaim, all 20
roots filled with rootClaim), #4 (parent = ASR → starting root from
ASR), and **only failed at #5** because the fake L2 block number
(200,000,000) ≠ starting + interval (46,303,560). By contrast, a call
with 695-byte `extraData` (wrong length, first attempt) reverted with
`BadExtraData` (`0x9824bdab` ✓). The differential proves the
validation chain runs as sourced, not merely as read from code.

### 3.3 On-chain usage: `0x1011f377` has been called — massively

Full census of all 27,860 transactions to the factory proxy
`0x43edB88C…` via Blockscout `txlist` (4 scans; the API caps at
10,000 records per query, so block-range chunking was used; scripts
`scan_txlist2.py`, `scan_range.py`; results
`txlist-range-{pre621,r1,r2}.json`):

| Block range | Total tx | `create` (0x82ecf2f6) | `createWithInitData` (0x1011f377) | Other |
|---|---|---|---|---|
| 0 – 24,068,226 (first 10,000 tx, `sort=asc`) | 10,000 | 9,993 (all type 0) | 0 | 7 (deploy, `initialize`, `setImplementation` ×2, `setInitBond` ×2, `transferOwnership`) |
| 24,068,227 – 25,204,782 | 4,171 | 3,717 (type 0) | **454 (type 621, all success)** | 0 |
| 25,204,783 – 26,000,000 | 8,119 | 0 | **8,117 (type 621; 8,116 success, 1 failed)** | 2 (`0xa9059cbb` transfer, `0x41c0e1b5` multicall) |
| 26,000,001 – latest (26,554,799) | 5,570 | 0 | **5,570 (type 621; 5,568 success, 2 failed)** | 0 |
| **TOTAL** | **27,860** | **13,710 (all type 0)** | **14,141 (all type 621)** | **9** |

- **Total `createWithInitData`: 14,141 tx, 14,138 success + 3
  failed, 100% gameType 621, 0% other types.** No call was ever made
  for types 1/8 (consistent with §3.1: such a call would revert, and
  nobody tried).
- **First**: block 25,182,734, 2026-05-27 06:18:23 WIB, tx
  `0xb41d193b1c434fa0e0902dc25c33756ccbe9997bcdb53dbcec6ddee7186b33b2`
  — 991 blocks after the first type-621 registration (block
  25,181,743, impl `0x4c0daf…` v0.1.0).
- **Latest**: block 26,554,799, 2026-12-04 12:47:47 WIB, tx
  `0x6d2bb8ff7e0d12956b921ebf41fab40a27403a9a549a595d9b19570992feae4b`
  (the 100 newest transactions to the proxy are all `0x1011f377`,
  all success, all from one proposer
  `0xc1366fabe614d42d367a1ece61821238a1d31cf5`, value 0.05 ETH, gas
  ~650,826).
- **3 failed txs** (all type 621): `0x3283c298…` (block 25,211,223),
  `0x258c2f1191…` (block 26,022,985), `0x65d842eaa9…` (block
  26,192,175) — consistent with validation rejecting bad proof or
  parameters, not evidence of a vulnerability. Note: receipt fetches
  for the failed txs were attempted twice via publicnode and both
  timed out without response (one run killed by SIGTERM after ~97
  minutes, one 60-second retry silent — the archive-RPC limit);
  `txreceipt_status=0` from Blockscout is sufficient evidence of
  failure, but the specific revert reasons for these three
  transactions could not be determined from available sources.
- **End-to-end verification of a real transaction** (`cast receipt
  0x6d2bb8ff…`, status 1, gas 650,826): `DisputeGameCreated` log
  (topic `0x5b565efe…`) from the factory proxy — game proxy
  `0x1556ef385b1fcc1260b7ab6a9b57a979231e044f`, gameType `0x26d` =
  621, rootClaim `0x9e288cad…`; 0.05 ETH deposit log to DelayedWETH
  (`0xd0d07924…`, data `0x0b1a2bc2ec50000`). The game was really
  created.
- **Decoding that real transaction's input** (`0x6d2bb8ff…`):
  `extraData` 692 bytes = l2BlockNumber **65,850,360** + parent game
  `0x36149b33…` (the previous game, not the ASR — chained games) +
  20 intermediate roots, the last == rootClaim ✓; `initData` 130
  bytes = proofType **0 (TEE)** + l1OriginHash `0x1be18777…` +
  l1OriginNumber **26,554,583** (216 blocks before the transaction
  block — inside `BLOCKHASH_WINDOW`) + 65-byte payload (TEE
  signature, as `_verifyTeeProof` expects `signature(65)`).
- Residual ±1: counted successful creations (13,710 + 14,138 =
  27,848) vs live `gameCount()` 27,847 — a difference of 1, most
  likely one early failed `create()` (creation status was not tracked
  on the first 10,000-tx scan) or a counting edge; immaterial to
  the verdict.

### 3.4 Who can register a new game implementation

**Guard**: `setImplementation(uint32,address)` (0x14f6b1a3) and
`setImplementation(uint32,address,bytes)` (0xb1070957) and
`setInitBond` (0x1e334240) are all **`external onlyOwner`** in the
verified source (`dgf-verified-source.sol:342, 352, 364`;
`OwnableUpgradeable`, `onlyOwner` via guard `0x1240` in the Worker A
disassembly §3.6). `create` / `createWithInitData` do not use that
guard — anyone may call them, by design.

**Live owner**: `owner()` =
`0x7bB41C3008B3f03FE483B28b8DB90e19Cf07595c` — a contract, identified
in Blockscout as **`GnosisSafeProxy`** (multisig). Only that Safe (its
signers) can register a new implementation, change a bond, or transfer
ownership.

**Effect on §3.1**: yes, the answer to §3.1 **can change** if the
owner registers a new implementation — that is the owner's authority
and is recorded in `ImplementationSet` (25 events so far; type 621
already changed implementation 7 times, types 0/1/8 rotated many
times). But:

- An attacker **cannot** register an implementation — the path is
  closed by `onlyOwner` + multisig.
- If the owner registered an implementation with an unvalidated
  `initializeWithInitData` (scenario 4c), the risk would be real —
  but that is equivalent to the owner already being able to do far
  worse directly (register any implementation, set the bond to 0,
  etc.). It sits outside the factory's threat model: the owner is a
  trusted party (Base/OP multisig).
- The setters **do not check** whether `_impl` has code (`EXTCODESIZE`
  is not checked in `setImplementation`); an EOA implementation only
  makes `create` / `createWithInitData` revert at the clone's
  `EXTCODESIZE` check (§2) — fail-safe, not a gap.
- Implementation changes **are not retroactive**: already-created games
  are clones of the old implementation and do not change.

### 3.5 Risk per scenario

| Scenario | Live status | Attacker / prerequisite | What can be achieved | Verdict |
|---|---|---|---|---|
| **(a) Game impl without `initializeWithInitData`** (FDG type 8, PDG type 1 — v2.2.0) | **LIVE** (2 of 3 registered types) | Anyone (permissionless function) | **Nothing.** The call reverts empty; no state change, no funds move, no game created. The only "loss" is the caller's own wasted gas. No griefing of others: it cannot block a UUID (the `GameAlreadyExists` check runs before cloning, and the revert undoes everything), lock a bond, or create a fake game. | Not a vulnerability. Dead code that fails safe. |
| **(b) Game impl with a validating `initializeWithInitData`** (`AggregateVerifier` type 621 — v0.3.0) | **LIVE** (the only way to create type-621 games; 14,141 tx, 14,138 success) | Anyone (permissionless) — but must bring a valid TEE/ZK proof + 0.05 ETH bond | Only a game with a **genuinely proven** state transition can be created: rootClaim must equal the last intermediate root; the parent must be a registered/respected ASR game; the block number must be exactly `starting + interval`; the claim timestamp must not be in the future; the L1 origin hash must match the real `blockhash`/EIP-2935; and the proof must pass cryptographic TEE (`TEE_VERIFIER.verify` with the immutable `TEE_IMAGE_HASH`) or ZK (`ZK_VERIFIER.verify` with the immutable `ZK_AGGREGATE_HASH`) verification over a journal binding the proposer, L1 origin, starting/ending roots, intermediate roots, `CONFIG_HASH`, and `scheduleId`. A fake claim cannot pass unless the TEE/ZK verifier itself is broken, its image/program hash is replaced (immutable — needs a new implementation deployed by the owner Safe), or the ASR is compromised — all outside the scope of this function. The missing `msg.sender == factory` check is safe: creation + init are atomic in one transaction, the `initialized` flag is one-time, and no clone ever persists uninitialized. | Not a vulnerability. The validation is the designed security model for ZK/TEE games. |
| **(c) Game impl with an unvalidated `initializeWithInitData`** | **DOES NOT EXIST** — no such implementation is registered; registering one needs the owner Safe | Only the owner (Gnosis Safe multisig) could register one; an external attacker cannot | Hypothetical: if an unvalidated implementation were registered, an attacker could create a game with arbitrary rootClaim/creator/parent (bounded only by the factory checks: implementation exists, bond == `initBonds`, new UUID) — a fake game could enter the dispute system and potentially become a false anchor if it could resolve as `DEFENDER_WINS`. But the prerequisite is an act by the trusted owner (or a compromise of the owner keys), which already enables far worse damage directly. | Not a finding: no vulnerable implementation exists, and the prerequisite sits outside the factory threat model. Recorded as a design observation: the security of `createWithInitData` **depends entirely** on validation inside the game implementation — the factory validates none of the `_initData` contents (Worker A §3.5). Every new implementation registration (especially a new game type) must review its `initializeWithInitData`. |

**Boundary note**: this assessment does NOT cover the external
verifier contracts (`TEE_VERIFIER` / `ZK_VERIFIER`), the
`TEE_IMAGE_HASH` / `ZK_RANGE_HASH` / `ZK_AGGREGATE_HASH` values, or
`AnchorStateRegistry` — all three are trusted components assumed by
scenario (b). If any of them were broken, type-621 games could be
faked — but that would be a finding against that component, not
against `createWithInitData` in the factory.

### 3.6 Proof of concept

**No PoC — no exploit path was identified.**

Reason: the only live implementation of `initializeWithInitData`
(type 621, `AggregateVerifier` v0.3.0) validates the proof
cryptographically together with all state bindings (§3.2, checks
1–9); the other implementations (FDG/PDG) do not implement the
function, so calls always revert empty before any state change. A PoC
here would require either (i) a fake TEE/ZK proof that passes the
verifier — not available, and by definition a break of the verifier,
not the factory; or (ii) an implementation without validation — none
is registered and none can be registered without the owner Safe. Both
prerequisites are outside this audit's reach.

In place of an exploit PoC, repeatable behavior evidence (all
`eth_call`, no transactions):

```bash
export HTTPS_PROXY=http://hatch-egress-proxy:3128
CAST=~/.foundry/bin/cast
F=0x43edB88C4B80fDD2AdFF2412A7BebF9dF42cB40e
R=0x1111111111111111111111111111111111111111111111111111111111111111
# (a) type 1/8 → EMPTY revert (dead code, no fallback)
$CAST call $F "createWithInitData(uint32,bytes32,bytes,bytes)(address)" 1 $R 0x 0x \
  --value 80000000000000000 --from 0x0000000000000000000000000000000000000001 \
  --rpc-url https://ethereum.publicnode.com
# → Error: server returned an error response: error code 3: execution reverted, data: "0x"
# (b) type 621, correctly formatted data → NAMED revert deep inside validation
#     (extraData 692B: l2BlockNumber + parent=ASR + 20×rootClaim; initData 130B: TEE + hash + number + payload)
$CAST call $F "createWithInitData(uint32,bytes32,bytes,bytes)(address)" 621 $R <extra692> <init130> \
  --value 50000000000000000 --from 0x0000000000000000000000000000000000000001 \
  --rpc-url https://ethereum.publicnode.com
# → Error: execution reverted: UnexpectedBlockNumber(46303560 [4.63e7], 200000000 [2e8])
#    (passed initialized, calldata-size, last-root, parent checks — failed only on block continuity)
```

## 4. What this changes for round 179

**The round-179 "honestly empty" verdict does NOT change.**

The extra selector `0x1011f377` is now fully explained and is not a
vulnerability: it is a `create()` variant for ZK/TEE games, designed
for that purpose — `initializeWithInitData` does not exist in FDG/PDG,
so calls for types 1/8 fail safe with an empty revert and no side
effects, and in the one implementation that has it (`AggregateVerifier`
type 621, v0.3.0) the function validates init data extensively,
including cryptographic verification of the TEE/ZK proof binding the
entire game state, as proven by 14,138 successful game creations on
mainnet and by the measured `UnexpectedBlockNumber` revert when fake
data was tested. The only residual risk is the known, by-design
dependency: the factory delegates all `_initData` validation to the
game implementation, so every new implementation registration must
review its `initializeWithInitData` — and registration itself is
locked behind `onlyOwner` on a Gnosis Safe multisig, not something an
external attacker can exploit.

**The round-184 open item "extra DGF selector 0x1011f377" is
CLOSED.** Still open from round 184: the SystemConfig extra selector
`0x1edd5098`; the L2 source comparison; deployed Portal2 /
SystemConfig / DGF / DW / ASR code beyond selector sets and lengths.

**Method corrections recorded** (apply to future scope-completeness
work):

1. Count the **full dispatcher selector set** (public getters +
   inherited functions included) when comparing deployed code against
   source — round 184's "10 functions" undercounted the anchor (20
   selectors).
2. A version pin must name the **repository line**, not just the
   version number — DGF 1.5.0 exists in both the monorepo line (no
   `createWithInitData`) and the Base line (with it), with different
   code.
3. `git log -S` is untrustworthy in a blob:none clone (round-184
   lesson, re-applied by Worker B through direct `git show` scans).

## 5. Skill changes in this round

- **No detector changes.** No new detector: `createWithInitData` is
  not a vulnerability pattern; the factory delegates validation to
  game implementations by design, and the one live implementation
  validates.
- **Docs**: this report (new) + §10 in `scope-completeness-v1.md` +
  README entry + SKILL.md anchor update. The two method corrections
  in §4 are recorded in v1 §10 for future rounds.

## 6. Baseline regression

- Suite **3,085 (3,080 pass / 0 fail / 5 skip)** — identical to the
  round-185 baseline.
- Recall **35/35 (100%)**, no-detector 6, 0 missed, unknown 0.
- FP re-run **24 findings, 0.37/100**, run twice, byte-identical
  except `generated_at`; finding-id set identical to round 185
  (delta 0). Detector errors **3,068**, all language-gate (26
  non-Solidity detectors × 118 `.sol` files); every Solidity detector
  0 errors.
- `verify-install` **11/11 PASS**; `npm run pre-push` green.

## Not checked

- **TEE_VERIFIER / ZK_VERIFIER contracts** and the
  `TEE_IMAGE_HASH` / `ZK_RANGE_HASH` / `ZK_AGGREGATE_HASH` values
  (trusted components, out of scope).
- **AnchorStateRegistry internals** beyond the reads used here
  (the parent-game validation logic is taken from the
  `AggregateVerifier` source and the ASR interface).
- **Specific revert reasons of the 3 failed `createWithInitData`
  transactions** (receipt fetches timed out; the archive-RPC limit).
- **Exhaustive ~19,000 PR-head sweep** for the function's pre-Base
  origin (same limit as round 184 §2).
- **L2 implementation source comparison**; L2 predeploy versions.
- **SystemConfig extra selector 0x1edd5098** (still open).
- **Deployed Portal2 / SystemConfig / DGF / DW / ASR code** beyond
  selector sets and lengths.
- **Off-chain boundary** — unchanged from rounds 177–180: op-node /
  op-geth derivation, proposer / challenger / guardian actors,
  sequencer / batcher, Cannon FPVM, Optimism governance, deployment
  scripts. Outside a source audit plus a bytecode comparison.

## Scope-completeness checklist

- **Deployed bytecode vs source** — compared. Method: `cast code` +
  `cast keccak` per address, local `forge build` at the pinned commit
  (`base/contracts @ cfa6229d7ecd`), byte-diff after immutable fill.
  DGF deployed (fresh fetch, keccak `0x910d7bf9…`) vs the rebuild
  (7,700 B, byte-identical after `INIT_VERSION` fill); FDG/PDG fresh
  bytecode keccaks match round 184; `AggregateVerifier` 40,758 B,
  Blockscout-verified source. Blocks: reads at 26552580–26552581
  (round 184) + fresh reads 2026-12-04 (census up to block
  26,554,799).
- **Test files swept** — 0 test or mock files swept in this round.
  Reason: this is an analysis round; no audit sweep of repo test files
  was in scope.
- **Read-only on-chain reads** — `eth_call` (`createWithInitData`
  types 1/8/621, direct `initializeWithInitData`, `gameImpls`
  enumeration, `version()`, `gameCount`, storage slots),
  `eth_getCode` (fresh FDG/PDG/`AggregateVerifier`), `eth_getTransactionReceipt`
  (real transaction `0x6d2bb8ff…`), Blockscout API (txlist census
  27,860 transactions, `ImplementationSet` logs, verified sources,
  owner metadata). No transaction was sent.
- **Off-chain boundary** — op-node / op-geth, proposer / challenger
  actors, TEE/ZK provers and verifiers, Base governance and multisig
  signers, deployment scripts. Outside this round.

## Result

No submission — test-only round, and there is nothing to submit: the
identified selector is a by-design `create()` variant for ZK/TEE
games, dead code for the fault-proof game types and extensively
validated for the one live type that uses it. The round-184 open item
is closed; the round-179 verdict is unchanged. The round-185 approvals
are spent; the next follow-ups are the L2 source comparison and F-01.
