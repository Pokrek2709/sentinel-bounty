# Scope completeness, round 184 — deployed bytecode vs source for the r177–r180 audits + FP re-run

Status: **round report, test-only, no submission.** Date: 2026-12-04.
Authorization: user 4 Dec 02:18 WIB ("Boleh r184 juga") — (1) build and
compile fetched third-party code for the deployed-bytecode comparison,
(2) FP re-run of the 118-file set. Both items were pending explicit
go-ahead (the build since round 177, the FP re-run since round 168).

This round closes the scope-completeness line that rounds 177–180 left
open: every one of those audits stated its source version, and the
deployed-version reads in rounds 178/179 proved the `v9.0.0` pin did not
describe deployed code. This round tests the deployed code itself
against source, by independent local compilation.

## Method

- RPC: `https://ethereum.publicnode.com` through the egress proxy
  (`HTTPS_PROXY=http://hatch-egress-proxy:3128`), `cast` 1.9.0.
  Block numbers are recorded per read set below; all reads are
  latest-block, read-only. No transaction, no signing, no submit.
- Fetch: `cast code <address>` saved as `.hex`, keccak via
  `cast keccak`. Proxy implementation slots read at EIP-1967 slot
  `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`
  (L1CDM uses the AddressManager slot instead — see its row).
- Compile: local `forge build` (solc 0.8.15 for OP Stack
  contracts-bedrock, `bytecode_hash='none'`, EVM Cancun, optimizer
  default 999999 runs unless stated) and `solc` directly for
  Agglayer (settings per row, taken from the Etherscan verification
  input). Compare with `scripts/verify-bytecode.cjs` (full keccak
  first; metadata strip only when the two builds differ solely in
  the trailer; immutable mask only at the exact offsets the
  compiler output declares in `immutableReferences`).
- Verdicts: `byte-identical` (full keccak equal), `match-after-strip`
  (equal after removing the CBOR metadata trailer on one side),
  `match-after-immutable-mask` (equal after masking the declared
  immutable offsets), `mismatch` (length or content differs beyond
  those two cases), `unread` (could not be fetched or built, with
  the reason stated).
- Work files: `~/workspace/sentinel-bounty/r184-work/opstack/` (code,
  logs, comparison, clone, worktrees) and
  `~/workspace/sentinel-bounty/r184-work/agglayer/` (code, compiled,
  l2, comparison.csv, repos). FP outputs:
  `~/workspace/sentinel-bounty/r184-fp-final.json`,
  `r184-fp-final2.json`.

## 1. OP Stack L1 — deployed bytecode vs source

Read blocks **26552580–26552581** (2026-12-03 22:23 UTC). Ten
implementations plus their proxies.

| Contract | Proxy / impl address | Deployed ver | Commit pin | Verdict | Deployed bytes / keccak | Compiled bytes |
|---|---|---|---|---|---|---|
| OptimismPortal2 | proxy `0x49048044D57e1C92A77f79988d21Fa8fAF74E97e` / impl `0x03863ab7f64b733cff85c8ff44a86601c568ca70` | 6.0.1 | none found | **mismatch** | 19458 / `0x007e6981bad03430b24e2e89367b124a1f52ff7e6184139d5fec3228abbbf333` | ee51245cd1: 23193 (5000 runs) / 19634 (200 runs); anchor 20490 |
| L1StandardBridge | proxy `0x3154Cf16ccdb4C6d922629664174b904d80F2C35` / impl `0x61525eaacddb97d9184afc205827e6a4fd0bf62a` | 2.8.0 | **e50f654641** | **match-after-immutable-mask** | 12620 / `0x381c6b506f70864df587d73e630df5094aba7594503b07a54d9ed1b5f4850691` | 12620 |
| L1CrossDomainMessenger | proxy `0x866E82a600A1414e583f7F13623F1aC5d58b0Afa` (ResolvedDelegateProxy) / impl `0xb686F13AfF1e427a1f993F29ab0F2E7383729FE0` | 2.11.0 | **e50f654641** | **match-after-immutable-mask** | 9614 / `0xa223cd2ad82f0713b48d7e74872a59719e7d8ff748297e77eb59f6344c0dfd7a` | 9614 |
| L1ERC721Bridge | proxy `0x608d94945A64503E642E6370Ec598e519a2C1E53` / impl `0x74f1ac50eb0be98853805d381c884f5f9abdecf9` | 2.9.0 | **e50f654641** | **match-after-immutable-mask** | 6186 / `0x267f3a4afcb34881585b0a5d74d107400ab48909922800aef60733e147757a73` | 6186 |
| SystemConfig | proxy `0x73a79Fab69143498Ed3712e519A88a918e1f4072` / impl `0x56ca4f4f5ba9b42d360b48429e8c4a60c5a0795d` | 3.14.0 | none found | **mismatch** | 11080 / `0x8f2f3085ef0b85c764a113b72dc3845fbfe7652562634d4e3f6983be8399d78a` | anchor 13120; no optimizer-runs value reaches 11080 (sweep 200–999999) |
| DisputeGameFactory | proxy `0x43edB88C4B80fDD2AdFF2412A7BebF9dF42cB40e` / impl `0x94eab8f73fd83407d26c006d159923760d483029` | 1.5.0 | none found | **mismatch** | 7700 / `0x910d7bf9e11f1a95aab4e3fceb71f647c8db0431b4510e2155c54dca2b50e444` | anchor and a967dbdef3: 8057 |
| DelayedWETH | proxy `0xd0D07924AdD740a87e41Ca8A0d4CBBf6b074EF71` / impl `0x437c42d7927fe396e54da837d6ac57756cd868e3` | 1.5.0 | none found | **mismatch** | 4847 / `0xf59b0d9444dcd0bdabc00fcd9bd7584811324bcfe8d2a62546768b2df2d37504` | anchor and a967dbdef3: 5921 |
| AnchorStateRegistry | proxy `0x909f6cf47ed12f010A796527f562bFc26C7F4E72` / impl `0x4483f964f6711cb55f633820ed174e780369b99d` | 3.7.0 | none found | **mismatch** | 6017 / `0xd01ffe5bb9bdf9cb1e42b2dd12188f9bc2a163e8301b24451d7d8485280148b7` | anchor and a967dbdef3: 7297 |
| FaultDisputeGame | impl `0x6dDBa09bc4cCB0D6Ca9Fc5350580f74165707499` | 2.2.0 | **e50f654641 minus `rootClaimByChainId`** (§2) | **match-after-immutable-mask vs patched build** | 23622 / `0x7138c1e90bf00ed1f96159632d8fbd4d313a2e47a1fd0f2f3fd3a3eeb857f650` | patched 23622; anchor 2.3.0: 23759 |
| PermissionedDisputeGame | impl `0x58bf355C5d4EdFc723eF89d99582ECCfd143266A` | 2.2.0 | **e50f654641 minus `rootClaimByChainId`** (§2) | **match-after-immutable-mask vs patched build** | 24102 / `0xe1099e367c3333e399d85f6620658b3e0403c2daa4b95ae8d818691e42636a38` | patched 24102; anchor 2.3.0: 24239 |

Proxy runtimes: DGF + ASR proxies (2059 B, keccak
`0xfa8c9db6c6cab7108dea276f4cd09d575674eb0852c0fa3187e59e98ef977998`)
are **byte-identical** to compiled OP `Proxy.sol`. Portal2 /
L1ERC721 / SystemConfig proxies (2096 B, `0x7d1cd19d…`), L1SB proxy
(2513 B, `0x45650c47…`), DW proxy (1658 B, `0x4dbb0cc8…`) are
**mismatch** against compiled `Proxy.sol` (2059 B); all carry a 51 B
IPFS trailer, not the repo `bytecode_hash='none'` build — built by
another process. L1CDM proxy (840 B, `0xe815f49c…`) is
**match-after-metadata-strip** against ResolvedDelegateProxy (799 B;
the 41 B difference is the CBOR trailer).

Counts: 5 impl match (3 bridge at the anchor + 2 game contracts
against the patched build), 5 impl mismatch, 2 proxy byte-identical,
1 proxy strip-match, 4 proxy mismatch, **0 unread**.

## 2. Pinning FDG/PDG 2.2.0

The exact 2.2.0 source **does not exist in the fetched repo**, but
the deployed code is pinned with precision to the anchor minus one
function.

Searches run (all by direct `git show` per commit, not by pickaxe —
see the method note below):

- All tags (final, release-candidate, variants): no tag carries
  FDG/PDG 2.2.0. The tag timeline jumps 1.8.0 (v6) to 2.4.2/2.4.0
  (v7–v10).
- Develop history: FDG jumps 1.9.0 @161140a21d (2026-01-06) to
  2.3.0 @e50f654641 (2026-01-15). No 2.2.0 between them.
- Branch PR #18714 (`origin/pr-18714`, all commits): FDG 2.3.0 in
  every commit. No 2.2.0.
- Exhaustive direct scan: all 163 distinct commits touching the
  FDG/PDG files across every fetched ref (2760 branches + all tags),
  reading `function version()` in each. Version distribution
  1.4.0–2.5.0; **zero occurrences of "2.2.0"** (also none of
  2.0.0/2.1.0). Logs: `r184-work/opstack/logs/scan220.txt`,
  `logs/fdg-all-commits.txt`.

Method note: `git log -S` proved untrustworthy in this clone
(blob:none) — `-S'"6.0.1"'` on OptimismPortal2.sol returned empty
while the diff at ee51245cd1 plainly contains "6.0.1". The empty
pickaxe result for 2.2.0 was discarded and replaced by the direct
scan above. Every "not found" claim in this section rests on direct
`git show` reads and the tag scan, not on `-S`. One gap is stated
as it is: an exhaustive sweep of all `refs/pull/*/head` (~19,000 PRs)
was not run — outside this round's budget.

Pinning proof (not a claim):

- Deployed FDG/PDG vs compiled anchor 2.3.0: length difference
  **exactly −137 B** for both (23759→23622, 24239→24102). Selector
  sets: deployed carries no extra selector; compiled carries exactly
  one extra, 0x5e234947 = `rootClaimByChainId(uint256)` (added in
  161140a21d, 6 Jan 2026).
- Build at a967dbdef3 (parent of 161140a21d, FDG 1.8.0, without that
  function): FDG 23123 B — **499 B shorter** than deployed. Deployed
  therefore carries the PR #18714 refactor (V1→V2) but not
  `rootClaimByChainId`.
- Decisive test — patched build: in worktree wt-anchor, remove
  `rootClaimByChainId` (its only reference,
  `src/dispute/FaultDisputeGame.sol:852`) and change `version()`
  "2.3.0"→"2.2.0" in FDG and PDG, then rebuild. Result: **FDG
  23622 B and PDG 24102 B, both match-after-immutable-mask (rc=0)
  against deployed**. Source was restored to anchor state after the
  test. Deployed 2.2.0 is anchor code minus that one function; the
  version bump to 2.2.0 happened outside the fetched commit history
  (a local release branch or working tree never pushed, or a PR
  whose head was not fetched).

Version archaeology (direct `git show`, verified): Portal2 6.0.1
only at ee51245cd1 (2026-10-14; parent 6.0.0, next 378ee24c9c
→6.1.0). L1SB 2.8.0 / L1CDM 2.11.0 / L1ERC721 2.9.0 introduced at
33efd658f4 (2025-09-12, #17406); next bump 1585a47bc4 (2026-03-15).
SystemConfig 3.14.0 introduced at 727890b1d4 (2025-12-09, #18547
OPCM); next 1585a47bc4 →3.14.1. DGF 1.5.0 in [e50f654641
(2026-01-15, #18714), 6315a22cdf (2026-01-28, →1.6.0)). DW 1.5.0
at f9d8738623 (2025-05-02, #15615); next →1.5.1 in the
1585a47bc4/79877d5727/3bd6c18ced trio. ASR 3.7.0 at 26660d6397
(2025-11-20, #18343); next 05ee3692cf (2026-01-29, →3.8.0). The
anchor e50f654641 carries the deployed versions exactly for 7 of
10 contracts (except Portal2 5.2.0 vs 6.0.1, FDG/PDG 2.3.0 vs
2.2.0).

## 3. Agglayer — deployed bytecode vs source

Read blocks **26552581–26552582** (2026-12-03 22:23 UTC). 11
addresses, 8 implementations, 19 rows total (proxies +
implementations + 2 ProxyAdmins). **0 mismatch.**

| Contract | Address | Bytes | Verdict | Compiler (solc / runs / EVM / viaIR) |
|---|---|---|---|---|
| Bridge proxy (TUP OZ 4.8.2) | `0x2a3DD3EB832aF982ec71669E178424b10Dca2EDe` | 2583 | **byte-identical** | 0.8.17 / 999999 / default / no |
| AgglayerBridge | `0x66e0120e3c965552a89acc37b03f762624bac5ad` | 13986 | match-after-immutable-mask | 0.8.28 / 100 / shanghai / no |
| Manager proxy (TUP OZ 4.x) | `0x5132A183E9F3CB7C848b0AAC5Ae0c4f0491B7aB2` | 2112 | **byte-identical** | 0.8.9 / 200 / default / no |
| AgglayerManager | `0x15caf18ded768e3620e0f656221bf6b400ad2618` | 23734 | match-after-immutable-mask | 0.8.28 / 100 / cancun / no |
| GER proxy (TUP OZ 4.x) | `0x580bda1e7a0cfae92fa7f6c20a3794f169ce3cfb` | 2112 | **byte-identical** | 0.8.9 / 200 / default / no |
| AgglayerGER | `0x7f1655d9d570167b2a3ffd1ef809d3fdd74427c5` | 3353 | match-after-immutable-mask | 0.8.28 / 999999 / cancun / no |
| Migration proxy + 5 vb proxies (TUP OZ 5.1.0) | `0x417d01B64Ea30C4E163873f3a1f77b727c689e02`, `0x2C24B57e2CCd1f273045Af6A5f632504C432374F`, `0x3DD459dE96F9C28e3a343b831cbDC2B93c8C4855`, `0x53E82ABbb12638F09d9e624578ccB666217a765e`, `0x6d4f9f9f8f0155509ecd6Ac6c544fF27999845CC`, `0x2DC70fb75b88d2eB4715bc06E1595E6D97c34DFF` | 858 each | match-after-immutable-mask | 0.8.29 / 833 / cancun / viaIR |
| MigrationManager | `0xc6dd6399eae419a0a33a8dc307f4c1db26d30e45` | 6478 | **byte-identical** | 0.8.29 / 833 / cancun / viaIR |
| GenericVaultBridgeToken | `0xcc865b0324121b43728176024f58bdbb3afd6f29` | 19473 | **byte-identical** | 0.8.29 / 833 / cancun / viaIR |
| VbETH | `0x81c16f89222c32806daf01f5129937dfe19d525e` | 21890 | **byte-identical** | 0.8.29 / 833 / cancun / viaIR |
| VaultBridgeTokenPart2 | `0x1C8565F454F8239B854fe62C99B90b3FC9298E80` | 23193 | **byte-identical** | 0.8.29 / 833 / cancun / viaIR |
| VaultBridgeTokenInitializer | `0xb2ec4d99c82417257f41b2c8ceda0962c03945f5` | 23668 | **byte-identical** | 0.8.29 / 833 / cancun / viaIR |
| ProxyAdmin ×2 | `0x420693b32113a0e00eb9f3315d5d5ec3b32c2d69`, `0x263b251d67bb154dd6b8352539466ace7948ed56` | 924 each | **byte-identical** | 0.8.29 / 833 / cancun / viaIR |

Full deployed/compiled keccak pairs per row are in
`r184-work/agglayer/comparison.csv`. EIP-1967 slots: **9/9 match**
the round-180 table; `version()` re-read and unchanged (v1.1.0 /
v1.0.0 / v1.0.0 / 0.5.0). Repo pins: vault-bridge **v0.5.0** (every
`src/` file byte-identical to the Etherscan source; `foundry.toml`
confirms viaIR + 833 runs; the broadcast file for chain 1 holds
exactly the 11 addresses); agglayer-contracts **v12.1.0–v12.1.2**
(the audited files are identical across the three tags; the diff of
`contracts/` between tags is empty).

Strongest single check: the IPFS metadata hash matches for
**19/19 rows** — compiler settings, source content, and source
paths reproduce the original build byte-for-byte, not merely
equivalent code. Masked immutables were cross-checked against
on-chain getters (`bridgeLib`, `wrappedTokenBytecodeStorer`,
`bridgeAddress`, `rollupManager` all agree). No Anvil redeploy
check was run — not needed given the metadata match plus the
getter cross-check.

## 4. Base L2 predeploys — code now readable

Round 178 could not read these (the Base RPC did not respond
through the proxy). In this round both endpoints respond:
`https://mainnet.base.org` (block 65731207) and
`https://base.publicnode.com` (block 65731209); keccaks agree
across both. All four are the same 2055-byte EIP-1967 proxy
runtime (OP Stack `Proxy.sol`), keccak
`0x1f958654ab06a152993e7a0ae7b6dbb0d4b19265cc9337b8789fe1353bd9dc35`,
with four distinct implementations fetched at blocks
65731854–65731861:

| Predeploy | Implementation | Bytes | keccak |
|---|---|---|---|
| L2StandardBridge `0x4200000000000000000000000000000000000010` | `0xff312c3496f0848cd94d71dc06c434d487a46a10` | 10931 | `0xf1fb600e1ee31b75f88bafd6297dce88ad9b1272fdb569c9bfd2db5db6e7297c` |
| L2CrossDomainMessenger `0x4200000000000000000000000000000000000007` | `0xfe016829cbd44b469a4bb76ed95343a9458dcba6` | 7723 | `0x76cd7dfa97d24622c7c50b51d58fd3658cf1bb0378b3d217d014a82474d90f5a` |
| L2ToL1MessagePasser `0x4200000000000000000000000000000000000016` | `0xf729d45aa58a015835a745474d4bd18551c3a92c` | 1737 | `0xb5fb5d3840494ec3ea63c1bf9c1fa44365c956e5540dbffbfa0d6062c9b369f0` |
| L2ERC721Bridge `0x4200000000000000000000000000000000000014` | `0x6cf5489360c17e648d9009c74019699aa716d60c` | 5690 | `0xbfdae78c244eb2d7de543fffecc6a23198ecc5deeb5f80999dcf693809f6de01` |

The implementations were fetched as code only (no source
comparison — outside this round's scope). Their versions were not
read; comparing them against source is follow-up work.

## 5. FP re-run, 118-file set

`scripts/measure-fp.cjs`, run twice, outputs
`r184-fp-final.json` and `r184-fp-final2.json` — the two runs are
byte-identical except `generated_at`. Result is **identical to the
round-183 baseline: 24 findings, 0.37 per 100 invocations** (118
files, 55 detectors, 6,490 invocations, 3,068 skipped). Delta: **0
findings lost, 0 new** — the finding-id sets are equal in both
directions. Expected: no detector changed between rounds 183 and
184 (HEAD still `1b58cd3`, tree clean), so the re-run confirms
stability and determinism rather than an improvement. The four
round-182 detectors and the round-183 vote-gated-action detector
still score 0 on this set.

Per-detector breakdown (findings > 0; the other 49 detectors score
0): access-control 10, unchecked-erc20-transfer 5, rounding 3,
tx-origin 3, unprotected-initializer 2, weak-randomness 1. By
target: merkl 6, aave 0, ethena 1, lido 10, usual 4, ssv 3. All 24
finding IDs match round 183 exactly.

Errored invocations: **3,068** — all language-gate, none a detector
failure. 26 non-Solidity detectors × 118 `.sol` files: 6 Rust
detectors (not Rust source), 1 TS detector (not TS/JS source), 14
JS taint detectors (failed to parse as JavaScript), 6 Python taint
detectors (failed to parse as Python). Skipped == errors == 3,068
exactly; every Solidity detector has 0 errors. The 24 are unjudged
findings on clean code, not confirmed false positives — only manual
verdicts make them so.

Two corrections to the round brief, found by measurement: the
detector count is **55**, not 54 (already 55 in the round-183 file
itself); and the "0 error" line in the brief was wrong — the
round-183 file records `detector_errors: 3068`, identical to this
round.

## 6. Procedural findings — what the mismatches mean

These are findings about version provenance, not vulnerabilities:
no exploit path, no PoC, nothing submitted. Each is stated with
its evidence pin.

1. **The deployed L1 set is not one develop commit.** Three bridge
   implementations match the January 2026 anchor; the other seven
   match no commit tested (anchor, ee51245cd1, a967dbdef3, PR
   #18714 tip). Each proxy was apparently upgraded on its own
   schedule and/or deployed from a release branch whose version
   was bumped apart from feature code (consistent with the
   round-178 per-proxy version table).
2. **SystemConfig 3.14.0 carries no OPCM code.** Deployed code
   lacks the 4 OPCM selectors (`initialize(address,address,address)`
   0x2b598b8a, `OPCM_SLOT()` 0x2efe2c63, `lastUsedOPCM()`
   0x8ed95502, `lastUsedOPCMVersion()` 0x9fabcc84) and contains no
   occurrence of the `systemconfig.opcm` keccak `0x99f45962…`,
   while version 3.14.0 was introduced by the commit that added
   OPCM (727890b1d4). Deployed code is 2040 B shorter than the
   anchor build and carries one unidentified extra selector,
   0x1edd5098 (disassembly: reads a `CUSTOM_GAS_TOKEN` flag,
   returns bool — similar to `isCustomGasToken()` 0x21326849,
   also present; the name for 0x1edd5098 was not guessed from 14
   candidate signatures via `cast keccak`).
3. **OptimismPortal2 6.0.1 is pre-April 2026 code.** Deployed
   carries 28 selectors vs 32 in the ee51245cd1 build; missing
   `ethLockbox()` 0xb682c444, `deleteProvenWithdrawal(bytes32,address)`
   0xba93107d, `migrateLiquidity()` 0xbda204bb,
   `initialize(address,address,address)` 0xc0c53b8b,
   `migrateToSharedDisputeGame(address,address)` 0xd36d4274;
   deployed has only the old `initialize(address,address)`
   (0x485cc955). Length 19458 B is reached by no optimizer-runs
   value on ee51245cd1 (23193 B at 5000 runs, 19634 B at 200 runs).
4. **DisputeGameFactory 1.5.0 carries an extra selector,
   0x1011f377**, present in no main-file function scanned
   (develop + PR #18714 branch, 10 DGF functions) — possibly in
   an inherited base contract or other source. Disassembly at
   jumpdest 0x016f shows ABI-decoding of calldata then a jump;
   the function body was not fully decoded. 14 candidate
   `create*` signatures via `cast keccak` did not match.
   4byte.directory proved unreliable (wrong twice) and was not
   used as evidence.
5. **ASR and DW: identical selector sets to the anchor,
   pervasively different bytecode** (ASR similarity 0.72, 6017 vs
   7297 B; DW 4847 vs 5921 B) — same ABI, different code and/or
   optimizer. Both carry a 51 B IPFS trailer, so they were built
   by a different process than the repo foundry build; a plain
   repo build likely never matches them.
6. **FDG/PDG 2.2.0 was never committed** to any fetched ref (§2)
   — the deployed version exists in no tag and no main-line commit.
7. **Proxies come from different eras too** — DGF/ASR proxies are
   byte-identical to compiled OP `Proxy.sol`; the other four
   proxy runtimes are not, and all carry IPFS trailers.

What this changes for the round-177–179 verdicts:

- **Dispute game (round 179): the audited source is now proven to
  be the deployed code**, for the two game contracts (anchor minus
  one function, §2) and for the factory/WETH/registry at the
  version level — with one caveat: DGF/DW/ASR bytecode does not
  match the anchor build, so their deployed code is version-equal
  but build-different; the round-179 statements about those three
  files are statements about anchor source whose ABI matches
  deployed, not about bytecode-proven deployed code. The extra DGF
  selector (finding 4 above) is the concrete open item there.
- **Bridge core (round 177): the deployed L1 bridge code is the
  anchor for three of five implementations** (L1SB/L1CDM/L1E721),
  while round 177 reviewed `v9.0.0` source. The anchor→v9.0.0 diff
  for those files has not been run — it is the open follow-up that
  decides whether anything in the deployed code escaped the v9.0.0
  review. Portal2 and SystemConfig deployed code matches neither
  anchor nor v9.0.0, so their deployed code is unaudited beyond
  the version reads and selector sets in this round.
- **Agglayer (round 180): the audited source IS the deployed
  code** — 19/19 rows reproduce from source (§3). The round-180
  verdict stands as a verdict on deployed code.
- The round-177–179 "honestly empty" verdicts remain statements
  about the source versions named in each report, with the
  deployed-code coverage now measured per contract above — not
  upgraded to claims about deployed code where the bytecode does
  not match.

## 7. Incidental: round-180 extractor bug

Builder C found that `r180-extract-source.py` corrupts Solidity
string literals containing backslash escapes (a wrong-order
JS-unescape `str.replace` chain; the Etherscan attribute is
verbatim plus HTML entities only). One file per bundle was
affected: `MessageHashUtils.sol`
(`"\x19Ethereum Signed Message:\n32"` became a real newline and
failed to parse under solc). Fixed in-round with
`extract-source-fixed.py` (HTML-unescape only); the diff shows
only that file changed — no audited contract file was corrupt, so
the round-180 sweep is unaffected. The fix script lives in the
round work files (`r184-work/agglayer/extract-source-fixed.py`);
the extractor is a round work script, not repo code, so no repo
change was made for it.

## Not checked

- **Anchor→v9.0.0 diff for the bridge core** (does deployed
  anchor code differ from reviewed v9.0.0 source in any
  security-relevant way) — not run; named follow-up.
- **Deployed Portal2 / SystemConfig / DGF / DW / ASR code
  beyond selector sets and lengths** — no full logic review of
  the deployed bytecode was done; the mismatch is recorded,
  the deployed logic is not audited here.
- **The extra DGF selector 0x1011f377** — identified as present,
  not decoded or attributed to a function.
- **The extra SystemConfig selector 0x1edd5098** — identified as
  present, not named.
- **L2 implementation source comparison** — the four L2
  implementations were fetched as code only (§4); no source was
  compared against them.
- **L2 predeploy versions** — not read (no `version()` call was
  made on the L2 contracts).
- **Historical-block code** — all reads are latest-block; the
  archive-RPC limitation from round 146 still stands (publicnode
  returns 403 for archive requests without a personal token).
- **Exhaustive PR-head sweep for 2.2.0** — ~19,000 PR heads not
  swept (§2).
- **Off-chain boundary** — unchanged from rounds 177–180:
  op-node / op-geth derivation, proposer / challenger / guardian
  actors, sequencer / batcher, Cannon FPVM, Optimism governance,
  the Agglayer off-chain aggregator and provers, deployment
  scripts. Outside a source audit plus a bytecode comparison.

## Scope-completeness checklist

- **Deployed bytecode vs source** — compared. Method: `cast code`
  + `cast keccak` per address, local `forge`/`solc` builds at the
  pinned commits, `scripts/verify-bytecode.cjs` comparison. OP
  Stack L1: 10 implementations + 7 proxy runtimes at blocks
  26552580–26552581 — 5 impl match, 5 impl mismatch, 2 proxy
  byte-identical, 1 proxy strip-match, 4 proxy mismatch, 0 unread.
  Agglayer: 19 rows at blocks 26552581–26552582 — 10
  byte-identical, 9 match-after-immutable-mask, 0 mismatch, 0
  unread. Full tables in §1 and §3; full keccak pairs in the work
  files.
- **Test files swept** — 0 test or mock files swept in this round.
  Reason: this round compares deployed bytecode and re-runs the FP
  sweep; no audit sweep of repo test files was in scope.
- **Read-only on-chain reads** — L1: `cast code` for 10 OP Stack
  implementations + 7 proxy runtimes + 11 Agglayer addresses + 8
  Agglayer implementations + 2 ProxyAdmins, EIP-1967 slots for
  the proxies, blocks 26552580–26552582, RPC
  `ethereum.publicnode.com`. L2: `cast code` for 4 predeploys + 4
  implementations, blocks 65731207–65731861, RPCs
  `mainnet.base.org` and `base.publicnode.com` (keccaks agree
  across both).
- **Off-chain boundary** — as in "Not checked" above.

## Result

No submission — test-only round, and there is nothing to submit:
the bytecode comparison produced procedural findings about version
provenance (§6), not vulnerabilities with a PoC and measured
impact. The round-184 approvals are spent: the local build of
fetched code and the FP re-run are done, and both are recorded
here. Recommended follow-up: the anchor→v9.0.0 diff for the bridge
core, and a logic read of the deployed DGF extra selector plus the
deployed Portal2/SystemConfig code.
