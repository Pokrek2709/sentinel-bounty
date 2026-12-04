# Scope completeness, round 187 — source comparison for the 4 deployed Base L2 implementations

Status: **round report, test-only, no submission.** Date: 2026-12-04.
Authorization: user 4 Dec ~10:41 WIB ("Lanjut dulu saja sampai fix" —
Sentinel continues round by round until a fix lands), under the autonomous
development authorization of 26 Nov. This round runs the last open follow-up
from round 184: the source comparison for the four Base L2 implementations
fetched as code only in round 184 (§4 of that report).

This round closes the L2 half of the scope-completeness line. Round 178
audited the inherited base files at `op-contracts/v9.0.0` and round 177
audited the bridge files at the same tag — both honestly empty — but
neither compared the deployed L2 code against source. This round tests the
deployed L2 code itself: fetch, pin the exact source (naming the
repository line, per the round-186 lesson), rebuild locally, compare
bytecode, classify every difference against the round-177/178 verdicts,
and assess each uncovered difference with the detectors and, where a
vulnerability is claimed, a local forge proof of concept.

## Method

- RPC: Base `https://mainnet.base.org` and `https://base.publicnode.com`
  through the egress proxy (`HTTPS_PROXY=http://hatch-egress-proxy:3128`),
  `cast` 1.9.0. Ethereum L1 reads via `https://ethereum.publicnode.com`
  for the supporting L1 messenger constants only. All reads are
  latest-block, read-only. No transaction, no signing, no submit.
- Fetch: `cast code <address>` saved as `.hex`, keccak via
  `cast keccak`. Implementation addresses read from the EIP-1967 slot
  `0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`
  and re-verified by re-reading the slot. Versions read by `eth_call`
  `version()(string)` on the predeploy and on the implementation.
- Pin: candidate source from the monorepo
  `ethereum-optimism/op-contracts` (clone
  `r184-work/opstack/optimism`, tags `op-contracts/v9.0.0` /
  `v10.0.0`, anchor `e50f654641`) and from the `base/contracts` line
  (raw-file reads; Sourcify metadata where the line is Base). Every
  "not found" claim rests on direct `git show` reads, never on
  `git log -S` (untrustworthy in a blob:none clone — round-184
  lesson). Selector sets are counted from the full dispatcher in
  `cast disassemble` (public getters + inherited functions included —
  round-186 lesson).
- Compile: local `forge build` (solc 0.8.15 for OP Stack
  contracts-bedrock, `bytecode_hash='none'`, EVM london as recorded
  by solc 0.8.15, optimizer 999999 runs unless stated) and compare
  with `scripts/verify-bytecode.cjs` (full keccak first; metadata
  strip only when the two builds differ solely in the trailer;
  immutable mask only at the exact offsets the compiler output
  declares in `immutableReferences`).
- Classification (round-185 pattern): (a) cosmetic / version only,
  (b) behavioural but covered by the round-177/178 verdict (the
  covering statement is named with its file:line pin), (c)
  behavioural and NOT covered by that verdict. Each class-(c) item
  gets a detector sweep and a risk assessment; a vulnerability claim
  without a local forge PoC is recorded as an observation, not a
  finding.
- Work files: `~/workspace/sentinel-bounty/r187-work/` (worker
  reports `worker-a-l2sb-l2cdm.md`, `worker-b-l2tol1-l2erc721.md`,
  `worker-c-sweep-regression.md`; fetch, builds, disassembly diffs,
  Sourcify sources, PoC project `poc/`). Regression outputs:
  `~/workspace/sentinel-bounty/r187-fp-final.json`,
  `r187-fp-final2.json`, `r187-recall-confirm.json`.

## 1. Deployed L2 code — fresh fetch and versions

Fresh fetches by Worker A (Base blocks **65905468–65905475**) and
Worker B (blocks **65905461/65905463**, cross-checked on the second
RPC at block **65914891**). All four implementation keccaks are
identical to round 184 (blocks 65731371/65731379); the predeploy
proxies are byte-identical to round 184. The coordinator re-read all
four `version()` values live and re-computed all four keccaks from
the round-184 hex files — both match the worker tables below.

| Contract | Predeploy | Implementation | Bytes | Keccak | `version()` |
|---|---|---|---|---|---|
| L2StandardBridge | `0x4200000000000000000000000000000000000010` | `0xff312c3496f0848cd94d71dc06c434d487a46a10` | 10931 | `0xf1fb600e…e7297c` | **1.13.0** |
| L2CrossDomainMessenger | `0x4200000000000000000000000000000000000007` | `0xfe016829cbd44b469a4bb76ed95343a9458dcba6` | 7723 | `0x76cd7dfa…90f5a` | **2.2.0** |
| L2ToL1MessagePasser | `0x4200000000000000000000000000000000000016` | `0xf729d45aa58a015835a745474d4bd18551c3a92c` | 1737 | `0xb5fb5d38…69f0` | **1.2.0** |
| L2ERC721Bridge | `0x4200000000000000000000000000000000000014` | `0x6cf5489360c17e648d9009c74019699aa716d60c` | 5690 | `0xbfdae78c…de01` | **1.10.0** |

All four predeploys share one 2055-byte EIP-1967 proxy runtime,
keccak `0x1f958654ab06a152993e7a0ae7b6dbb0d4b19265cc9337b8789fe1353bd9dc35`
(same as round 184). On-chain state read as supporting evidence:
L2SB proxy slot 0 = `0x…0001` (`_initialized = 1`); L2CDM proxy
slot 0 byte 20 = `0x01` (`_initialized = 1`); L2ToL1 proxy slot 1
(`msgNonce`) = `0x20bc5` = 134,213 (live, counting); L2ERC721
proxy slot 0 = `0x01` (`_initialized = 1`), slot 1 (`messenger`) =
`0x4200…0007`, slot 2 (`otherBridge`) =
`0x608d94945A64503E642E6370Ec598e519a2C1E53` (L1ERC721Bridge).
L2SB slot 3 (`messenger`) = `0x4200…0007`, slot 4 (`otherBridge`) =
`0x3154Cf16ccdb4C6d922629664174b904d80F2C35` (L1StandardBridge).

## 2. Pinning the source

### 2.1 L2StandardBridge — monorepo anchor, mismatch by codegen only

Pin: monorepo `ethereum-optimism/op-contracts` @ anchor
**`e50f654641`** (commit `e50f654641556c171190d131ecb9eafad30cd5b9`,
"feat: remove v1 dispute games (#18714)", 2026-01-15). Deployed
`version()` 1.13.0 matches the anchor file; v9.0.0 / v10.0.0 carry
1.13.2. `StandardBridge.sol` is byte-identical anchor↔v9.0.0.

Rebuild (solc 0.8.15, 999999 runs, `bytecode_hash='none'`,
Cancun per the anchor `foundry.toml`; submodules pinned to the
anchor — `openzeppelin-contracts ecd2ca2c…`,
`openzeppelin-contracts-upgradeable 0a2cb9a4…`, `solmate 8f9b23f8…`,
`forge-std 6853b9ec…`, `solady 502cc1ea…`, verified against
`git ls-tree`): **mismatch** — deployed 10,931 B vs compiled
10,905 B (26 B). Both metadata CBOR trailers state solc 0.8.15;
the stripped keccaks still differ, so the difference is in code,
not the trailer. The rebuild is deterministic (second rebuild
identical).

Reproduction attempts for 10,931 B all failed: optimizer runs
200 / 1000 / 5000 / 10000 / 11000–13000 / 14000–17000 /
18000–2000000 plateau at 8,041 / 8,908 / 9,472 / 9,592 / 10,385 /
10,905 B; `--via-ir` gives 9,486 B. The 26 B difference was
traced opcode by opcode through the normalized disassembly diff
(5 differing regions, jump targets masked): every region is
inlining / sharing layout of `EOA.isSenderEOA()`. The predicate
is identical in both builds —
`(caller==origin) || (extcodesize==23 && code[0:2]==0xEF0100)` —
with the same `0xEF0100` mask constant; the deployed build
outlines the check into a shared subroutine at `0x1245`, the
local build inlines it. The rest of the bytecode is identical
modulo jump addresses. The exact 10,931 B build recipe was not
found; the equivalence rests on that opcode trace, not on a
byte-identical rebuild. This is recorded as the round's one
open pin limit (§8).

Base line checked: a fresh `base/contracts` clone failed the
runtime execution-risk check, so it was not used at all (left
intact in `r187-work/base-contracts/`). Instead the files were
read as public text at commit `cfa6229d7ecd38d42524f24318cd350e1ad1bf8d`
(2026-09-15, the round-186 DGF pin): `src/L2/L2StandardBridge.sol`
`version()` = "1.13.0", same contract shape (no
`ProxyAdminOwnedBase`), `initialize()` without a ProxyAdmin guard;
`src/libraries/EOA.sol` text-identical to the anchor; `foundry.toml`
999999 runs / `bytecode_hash='none'` / Cancun — the same as the
anchor. The Base line carries the same era-anchor substance and
does not explain the 26 B.

### 2.2 L2CrossDomainMessenger — monorepo anchor, byte-identical

Pin: monorepo @ anchor **`e50f654641`**. Deployed `version()`
2.2.0 matches the anchor file; v9.0.0 carries 2.4.0, v10.0.0
2.5.0. Rebuild with the same settings as §2.1:
**byte-identical** — 7,723 B, full keccak
`0x76cd7dfa97d24622c7c50b51d58fd3658cf1bb0378b3d217d014a82474d90f5a`
on both sides (`verify-cdm.json`, exit 0). Full pin.

### 2.3 L2ToL1MessagePasser — monorepo anchor, byte-identical

Pin: monorepo @ anchor **`e50f654641`**. Deployed `version()`
1.2.0; the anchor, v9.0.0, and v10.0.0 sources are identical
except comments (Burn TODO, RLPWriter typo). Rebuild:
**byte-identical** — 1,737 B, keccak
`0xb5fb5d3840494ec3ea63c1bf9c1fa44365c956e5540dbffbfa0d6062c9b369f0`
(compiled-anchor keccak re-computed by the coordinator from the
worker artifact — equal to deployed). Sourcify full match
(verified 2026-11-20, solc 0.8.15, 999999 runs, london, hash
none) agrees. Full pin.

### 2.4 L2ERC721Bridge — Base line, byte-identical via Sourcify

Pin: **`base/contracts` line** (not the monorepo), deploy worktree
`deploy-mainnet-denim` (Jack Chuma — the same author as the
round-186 Base commit `cfa6229`). Deployed `version()` 1.10.0.

Monorepo candidates all mismatch: anchor `e50f654641` 5,664 B;
three post-anchor pre-bump commits (`75071b96aa`, `42fc404a58`,
`a7369cf1a1`) 5,664 B; v9.0.0 6,589 B (ProxyAdminOwnedBase);
v10.0.0 6,701 B. Optimizer-runs sweep on the anchor (200 →
4,233 B; 5000 → 4,846 B; 10000–1000000 → 5,664 B) and
`via_ir=true` (5,733 B) all mismatch.

**Sourcify full match (creation + runtime), chain 8453,
verified 2026-11-13: byte-identical** — 5,690 B, keccak
`0xbfdae78c244eb2d7de543fffecc6a23198ecc5deeb5f80999dcf693809f6de01`
(compiled-from-Sourcify keccak re-computed by the coordinator —
equal to deployed). Sourcify metadata: compilation target
`../../lib/contracts/src/L2/L2ERC721Bridge.sol`; remappings point
to the deployer's local worktree
`/Users/jackchuma/.mux/worktrees/contract-deployments/deploy-mainnet-denim/active/evm/lib/contracts/`.
The 26 B difference from the monorepo anchor is the deployed
`EOA.sol`: a refactor with `isDelegated(address)` as a separate
function, present in no monorepo commit (monorepo `EOA.sol` has
only 2 commits ever; v10.0.0 and HEAD `a08d53fb9c` still carry
the old single-function form) and not in `base@cfa6229` either.
`Predeploys.sol` deployed is the Base-trimmed variant (no
`Fork`/Config import, no legacy/interop predeploys, with
`BASE_TIME` `0x4200…0030`).

**Pin limit:** the exact `base/contracts` commit hash cannot be
determined from the available data — Sourcify metadata carries no
commit hash, and the GitHub API was rate-limited (unauthenticated)
during the round, so the commit that introduced the `EOA.sol`
refactor could not be identified. What is proven is the exact
deployed source (Sourcify full match) and its byte-identical
reproduction. The sources are stored in
`r187-work/sourcify-l2erc721/` (+ `sourcify-l2erc721-full.json`).

### 2.5 The shared predeploy proxy (2055 B)

Monorepo anchor `Proxy.sol` at 999999 runs: 2,059 B — mismatch
by 4 B. Sourcify proxy for `0x4200…0016`: runtime match, solc
0.8.15, runs 10000, london, `bytecodeHash: ipfs` recorded,
source `Proxy.sol` 216 lines (vs 169 in the monorepo). Rebuild
from the Sourcify source at runs 10000 + `bytecode_hash='none'`:
**byte-identical** (2,055 B). Note: the Sourcify metadata records
`ipfs`, but the deployed trailer is the `none`-style trailer
(`a164736f6c634300080f000a`, 10 B) — the `ipfs` value looks
inaccurate for this runtime-only match; the deployed bytes are
the evidence.

## 3. Full selector sets

Counted from the dispatcher in `cast disassemble` (PUSH4 directly
followed by EQ). Non-dispatcher PUSH4 values were identified by
name via `cast keccak` over candidate signatures plus body context
— none are left unidentified.

| Contract | Selectors (deployed) | Delta vs pinned source | Delta vs v9.0.0 |
|---|---|---|---|
| L2StandardBridge | 17 | 0 | −2 (`proxyAdmin()` 0x3e47158c, `proxyAdminOwner()` 0xdad544e0 — view-only getters from `ProxyAdminOwnedBase`) |
| L2CrossDomainMessenger | 24 | 0 | −2 (same two getters) |
| L2ToL1MessagePasser | 6 | 0 | 0 |
| L2ERC721Bridge | 10 | 0 | −2 (same two getters) |

Non-dispatcher PUSH4 values, all named: L2SB `sendMessage`
(0x3dbb202b), `xDomainMessageSender` (0x6e296e45), `mint`
(0x40c10f19), `burn` (0x9dc29fac), `remoteToken` (0xd6c0b2c4),
`l1Token` (0xc01e1bd6); L2CDM `initiateWithdrawal` (0xc2b3e5ac,
called into `L2ToL1MessagePasser 0x4200…0016`); L2ERC721
`supportsInterface` (0x01ffc9a7) appears only as a constant inside
`finalizeBridgeERC721` (ERC165 check), not in the dispatcher —
matching the source. `0xffffffff` in both files is a calldata
mask, not a selector.

## 4. Difference classification (round-185 pattern)

### 4.1 L2StandardBridge (anchor 1.13.0 vs v9.0.0 1.13.2)

- (a) `version()` "1.13.0" vs "1.13.2"; comment typo
  ("transfering" vs "transferring"); `initialize()` formatting
  (`__StandardBridge_init` split across two lines vs one).
- (b) `StandardBridge.sol` byte-identical anchor↔v9 — every
  round-178 statement about the base applies verbatim
  (`bridgeERC20` FP via `onlyEOA` `:105-108`, `:194`;
  `bridgeERC20To` `:217` caller-funded `:359-362`;
  `finalizeBridgeETH` `onlyOtherBridge` `:111-117`, rejects
  `_to` = bridge/messenger `:251-252`, `require(success)`
  `:258-259`; decrement-before-payout `:292` then `:293`).
- (c) SB-C1 `initialize()` without
  `_assertOnlyProxyAdminOrProxyAdminOwner()` (added in v9,
  `L2StandardBridge.sol:74`) → observation (§5.1). SB-C2 no
  `proxyAdmin()` / `proxyAdminOwner()` getters → observation
  (§5.1). SB-C3 bytecode not byte-identical (26 B) → observation
  (§5.1).

### 4.2 L2CrossDomainMessenger (anchor 2.2.0 vs v9.0.0 2.4.0)

- (a) `version` "2.2.0" vs "2.4.0"; comment typos ("peform",
  "sandwhich"); `relayMessage` `_message` `bytes calldata` →
  `bytes memory` in v9 (argument data location only).
- (b) Local relay reserve values identical:
  `RELAY_RESERVED_GAS 40_000`, `RELAY_GAS_CHECK_BUFFER 5_000`
  (anchor `:113`/`:117`; v9 `GasConstants.sol` L2 values
  40_000/5_000) — `hasMinGas(_minGasLimit, 40_000+5_000)`
  anchor `:279-280` ≡ v9, and
  `SafeCall.call(_target, gasleft()-40_000, …)` anchor `:298` ≡
  v9, so every round-178 FP disposition on `relayMessage`
  applies verbatim. `baseGas` formula identical; only the remote
  constants differ (see CM-C2).
- (c) CM-C1 `initialize()` without the ProxyAdmin guard →
  observation (§5.2). CM-C2 `baseGas` + `RELAY_*` getters report
  the remote (L1) leg at 200,000/40,000/40,000/5,000 while v9
  reports 200,000/40,000/135,000/15,000 → observation (§5.2).
  CM-C3 no `proxyAdmin()` / `proxyAdminOwner()` getters →
  observation (§5.2). CM-C4 `RELAY_*` as public constants in the
  base (anchor) vs virtual getters overridden in the L2 file (v9)
  → (b): restructure with no value change for the local leg.

### 4.3 L2ToL1MessagePasser (anchor 1.2.0 vs v9.0.0 1.2.0)

All (a): same `version()`; anchor→v9 diff is comments only
(Burn TODO, RLPWriter typo) in closure files. Deployed ==
v9.0.0 in behaviour. **Correction to the round brief:** the
brief said round 178 did not audit this file in full — true —
but **round 177 audited it in full at v9.0.0** (9 files, 2,698
lines, 117 detector invocations; finding #10
`solidity-access-control-0cf2ab168b8a1d09`,
`initiateWithdrawal` `:90`, false positive). The round-177
verdict therefore covers this file directly, and the round-178
coverage gap is closed by round 177.

### 4.4 L2ERC721Bridge (Base 1.10.0 vs v9.0.0 1.10.1)

- (a) `version` "1.10.0" vs "1.10.1"; import-path spelling
  (`lib/…` vs `@openzeppelin/…`); `Predeploys.sol`
  Base-trimmed (no legacy/interop, +`BASE_TIME`) and
  `ISystemConfig`/`ISuperchainConfig` Base-trimmed — constants
  unused by the bridge, no bytecode effect on the bridge.
- (b) Bridge logic (`bridgeERC721` / `bridgeERC721To` /
  `finalizeBridgeERC721` via the universal `ERC721Bridge.sol`,
  identical to v9 except import paths) covered by round 177:
  `finalizeBridgeERC721` carries `onlyOtherBridge` on both sides
  (L1 `:97`, L2 `:65`); the L2 interface check and the
  remote-token binding (`:72-77`) and burn on initiation
  (`:118`); pinned deployed lines `:63` (`onlyOtherBridge`),
  `:70` (interface check), `:75` (remoteToken binding), `:81`
  (`safeMint`), `:110-111` (binding in
  `_initiateBridgeERC721`). The single-interface check (v9)
  rather than the 3-ID check (v10) is the audited v9 behaviour.
  Round 178 also audited the universal `ERC721Bridge.sol` at v9
  (0 detector findings).
- (c) C1 `initialize()` without the ProxyAdmin guard → observation
  with PoC (§5.3). C2 `EOA.isSenderEOA()` refactor with separate
  `isDelegated(address)` → observation with equivalence PoC
  (§5.3).

## 5. Class-(c) analysis

### 5.1 L2StandardBridge — SB-C1, SB-C2, SB-C3: observations, not findings

- **SB-C1 (initialize without ProxyAdmin guard): not a
  vulnerability.** (i) The OpenZeppelin `initializer` modifier
  (anchor-pinned lib, `Initializable.sol:78-92`) reverts
  ("Initializable: contract is already initialized") on a
  top-level call once `_initialized >= 1`. (ii) On-chain
  `_initialized = 1` in the proxy (§1). (iii) The implementation
  constructor calls `_disableInitializers()`
  (`L2StandardBridge.sol:67`) — the implementation itself cannot
  be initialized. (iv) The only scenario the v9 guard closes
  that `initializer` does not is front-running the first
  initialization — impossible for a predeploy initialized at
  genesis. Detector: 0 `unprotected-initializer` findings on the
  anchor source. No vulnerability claim, so no exploit PoC; the
  evidence is the on-chain storage read plus the source modifier.
- **SB-C2 (no proxyAdmin getters): not a vulnerability.**
  View-only; the admin address stays readable by anyone from the
  proxy's EIP-1967 slot — no information is hidden, no funds
  path changes.
- **SB-C3 (26 B build difference): not a source difference.**
  Proven codegen-only (§2.1). Recorded as an observation plus
  the open pin limit in §8.

### 5.2 L2CrossDomainMessenger — CM-C1, CM-C2, CM-C3: observations, not findings

- **CM-C1 (initialize without ProxyAdmin guard): not a
  vulnerability.** Same three points as SB-C1 (`initializer` +
  on-chain `_initialized = 1` at slot 0 byte 20 + constructor
  `_disableInitializers()` at `L2CrossDomainMessenger.sol:27`).
  0 `unprotected-initializer` findings.
- **CM-C2 (`baseGas` / `RELAY_*` remote leg 105,000 lower than
  v9): not a vulnerability.** Measured exactly: `baseGas(0x,0)`
  on-chain = **310,160** (re-read live by the coordinator) vs
  415,160 by the v9 formula; `baseGas(0x1234,100000)` deployed =
  411,779 vs v9 516,779 — a constant 105,000 gap. But the L1
  messenger actually deployed (v2.11.0) uses 40,000/5,000 —
  `RELAY_RESERVED_GAS` re-read live by the coordinator = 40,000 —
  so the deployed values are **exact** for the deployed pair, and
  the v9 values would overestimate by 105,000 for this pair. The
  relay-reserve question was already analysed in round 185 (C1,
  with a forge PoC): not a vulnerability on mainnet as it stands.
  Forward-looking note (§8): if L1 is upgraded to the v9 reserves
  (135,000/15,000) while L2 stays on the anchor, `baseGas`
  would underestimate the L1 relay guarantee by 105,000.
- **CM-C3 (no proxyAdmin getters): not a vulnerability.** Same
  as SB-C2.

### 5.3 L2ERC721Bridge — C1, C2: observations with PoCs, not findings

- **C1 (initialize without ProxyAdmin guard): not a
  vulnerability.** The proxy is already initialized (on-chain
  slot 0 = `0x01`, §1); there is no `reinitialize` function in
  the 10-selector set, and no other re-init path. The exploit
  window exists only at deployment time, when the deployer
  (Base) controlled the deploy → upgrade → initialize order —
  that window is closed. Later upgrades still go through the
  ProxyAdmin (owner = Base Gnosis Safe, per round 177), not
  through the bridge `initialize()`. **PoC** (forge, local,
  `r187-work/poc/test/L2ERC721BridgeInit.t.sol`, 3 tests, all
  pass — re-run by the coordinator): init once succeeds and sets
  state (`messenger()` = `0x4200…0007`, `otherBridge()` = L1
  bridge, `version()` = "1.10.0"); second init reverts
  ("Initializable: contract is already initialized"); init
  directly on the implementation reverts (constructor
  `_disableInitializers()`).
- **C2 (`EOA.isSenderEOA()` refactor): behaviour-identical
  refactor.** Deployed (`EOA.sol:9-26`): `isSenderEOA()` returns
  `msg.sender == tx.origin || isDelegated(msg.sender)`, with
  `isDelegated` checking `code.length == 23` and the `0xEF0100`
  prefix via `extcodecopy`. The monorepo single function has the
  same truth table (`caller==origin → true`, short-circuit, else
  `len==23 ∧ prefix==0xef0100 → true`). The only effect is
  codegen (the helper is outlined at `0x10bf` in the deployed
  build vs inlined in the anchor build) — which also explains
  the 26 B anchor-vs-deployed difference (§2.4). **Equivalence
  PoC** (forge, local, `EOAEquivalenceTest`, 5 tests, all pass —
  re-run by the coordinator): old vs new implementation agree
  for an EOA caller, a plain contract caller, a valid
  7702-delegated caller (23 B, prefix `0xef0100`, via
  `vm.etch`), a wrong prefix (23 B, `0xef0200`), and a wrong
  length (24 B code). One case could not be constructed: a 24 B
  blob with the `0xef0100` prefix cannot be etched at all — the
  EVM refuses to store invalid 7702 code — so that case is
  untestable by construction; both implementations share the
  identical `== 23` check text.

## 6. Detector sweeps

### 6.1 Sweep over the pinned sources (Workers A and B)

- Worker A: 13 detectors × 4 anchor files (`L2StandardBridge`,
  `StandardBridge`, `L2CrossDomainMessenger`,
  `CrossDomainMessenger`) — **3 findings, 0 skipped, 0 error**,
  all on `CrossDomainMessenger`-anchor and all identical (same
  function + detector) to three round-178 findings on v9:
  `relayMessage` reentrancy (`SafeCall.call` `:298`, then the
  `xDomainMsgSender` write `:299` — FP: re-entry enters the
  failure branch, `successfulMessages` is checked `:267` and
  asserted `:304` before the write `:305`); `sendMessage`
  access-control `:191` (FP, permissionless by design — sends
  the caller's own `msg.value`); `relayMessage` access-control
  `:222` (FP — authorization via `_isOtherMessenger()` `:252`
  plus the replay gates). The other three files: 0 findings.
  Note: `StandardBridge`-anchor now scores 0 (round 178 on v9
  still recorded 1 access-control finding for `bridgeERC20` —
  that finding was closed by the round-178 skill fix, `onlyEOA`
  in `ACCESS_MODIFIERS`; 0 is the expected result with the
  fixed skill, not a deviation).
- Worker B: 18 detectors × 4 pinned files — **72 invocations, 0
  error, 0 skipped, 2 findings**, both false positives:
  `solidity-access-control-0cf2ab168b8a1d09`,
  `initiateWithdrawal`, `L2ToL1MessagePasser.sol:90` (FP —
  permissionless by design; records the caller's own withdrawal;
  funds move on L1 only after proof + finalization; **finding
  ID identical to round-177 finding #10** — independent
  reproduction on the pinned source with the same verdict);
  `solidity-tx-origin-5b332a4754afdffa`, `isSenderEOA`,
  `EOA.sol:11` (FP — the `tx.origin` comparison is the
  purpose of this function, detecting EOAs; not authorization
  over a sensitive operation). 0 findings on `L2ERC721Bridge`
  (18/18) and on the universal `ERC721Bridge` (18/18 —
  consistent with round 178: 0 detector findings for this file
  at v9).

### 6.2 Sweep over v9.0.0 vs pinned source (Worker C)

18 detectors × 4 files, twice: stage 1 over the v9.0.0 L2 files,
stage 2 over the deployed-pinned sources. **Stage 1: 72
invocations, 1 finding, 0 error, 0 skipped** — the single
finding is `solidity-access-control-0cf2ab168b8a1d09`,
`initiateWithdrawal`, `L2ToL1MessagePasser.sol:90` (FP by design;
`receive()` `:60-62` and `burn()` `:68`, documented "Anyone can
call this function", confirm the public-by-design pattern).
**Stage 2: 72 invocations, 1 finding — the same ID. Delta
stage 2 vs stage 1 = 0 in every file**: no new finding, none
lost — even though the pinned source differs from v9.0.0 for 3
of 4 files (L2StandardBridge 1.13.2→1.13.0 without
`ProxyAdminOwnedBase`; L2CrossDomainMessenger 2.4.0→2.2.0,
118→60 lines; L2ERC721Bridge 1.10.1→1.10.0, Base line). The
round-178 base-file findings do not repeat on the L2 files
because detector analysis is per-file and does not follow
inheritance — a known scope limit, not a regression; those
findings stay covered by the round-178 sweep over the base
files.

## 7. Baseline regression

No detector changed in this round. FP re-run of the 118-file
set, 2x (`r187-fp-final.json`, `r187-fp-final2.json`):
**24 findings, 0.37 per 100 invocations** (118 files, 55
detectors, 6,490 invocations, 3,068 skipped) — the finding
objects are identical to round 186 in both runs (verified by
the coordinator by full-object comparison). Recall
(`r187-recall-confirm.json`): **35/35 (100%)**, labels 41,
no-detector 6, missed 0, unknown 0. Suite **3.085 (3.080 pass /
0 fail / 5 skip)**, run 2x by Worker C and 1x more by the
coordinator (same result). `verify-install` **11/11 PASS** (2x
Worker C + 1x coordinator). `npm run pre-push` green. No skill
fix in this round (Worker C §4): the single sweep finding is a
by-design FP already handled by the detector guidance, and
excluding it by name would be fragile and could hide real cases
(the same detector caught Uniswap `modifyLiquidities` in round
176); no vulnerability pattern escaped and no systematic new FP
appeared.

## 8. Verdict — what this changes for the round-177/178 verdicts

**The "honestly empty" verdicts of rounds 177 and 178 apply to
all four deployed L2 implementations**, with the limits stated
below. No confirmed vulnerability, no PoC exploit, no submission.

- **L2CrossDomainMessenger (2.2.0): applies in full.** Deployed
  code is byte-identical to the pinned anchor source; every
  deployed-vs-v9 difference is classified and none hides a
  vulnerability; the one measured value difference (remote-leg
  gas, 105,000) is exact for the deployed L1 pair.
- **L2ToL1MessagePasser (1.2.0): applies in full.** Deployed
  code is byte-identical to the anchor and to v9.0.0 in
  behaviour; round 177 audited this file in full at v9.0.0 and
  its single finding is reproduced here with the identical ID
  and the same FP verdict.
- **L2ERC721Bridge (1.10.0): applies, with two recorded limits.**
  Deployed code is byte-identical to the pinned Base-line source
  (Sourcify full match); bridge logic is identical to the v9.0.0
  code round 177 audited; both class-(c) items are observations
  proven by PoC (init guard, EOA refactor). Limit 1: the pin is
  a Sourcify source, not a named commit hash — the verdict holds
  for that exact source. Limit 2: the verdict covers the
  deployed state (proxy already initialized); it does not cover
  the counterfactual "had the proxy never been initialized"
  (that window is closed).
- **L2StandardBridge (1.13.0): applies, with one caveat.**
  Selector set identical to the anchor (17/17), the base file
  identical anchor↔v9, class-(c) items assessed as
  non-vulnerabilities on the same evidence as L2CDM — but the
  deployed bytecode is **not** byte-identical to the anchor
  rebuild (10,931 vs 10,905 B). The 26 B difference is traced
  opcode by opcode to `EOA.isSenderEOA()` inlining layout with
  an identical predicate, yet the exact 10,931 B build recipe
  was not reproduced. Equivalence for this contract rests on
  that opcode trace, not on a byte-identical rebuild. If a
  byte-identical rebuild is demanded, L2SB stays "not fully
  pinned" until the 10,931 B recipe is found.

Procedural findings of this round (not vulnerabilities):

1. **Two of the four deployed L2 implementations are Base-line
   code, not monorepo code.** L2ERC721Bridge (this round) and
   DisputeGameFactory (round 186) both deploy from the
   `base/contracts` line with code that exists in no monorepo
   tag. A version number alone does not pin deployed code — the
   repository line is part of the pin.
2. **The fresh `base/contracts` clone failed the runtime
   execution-risk check twice** (Workers A and B, independently)
   and was not used in either case. The Base line was proven
   through Sourcify metadata + public raw-file reads instead. A
   full verification of the Base line from a local clone needs an
   explicit decision to proceed past that check.
3. **Round 177, not round 178, is the audit that covers
   L2ToL1MessagePasser in full.** The round brief's premise was
   corrected by the evidence (round-177 audit doc, 4 mentions of
   the file, finding #10 reproduced with the identical ID).

## Not checked

- **The 10,931 B build recipe for L2StandardBridge** — optimizer
  runs 200–2,000,000 (plateau 8,041/8,908/9,472/9,592/10,385/
  10,905 B) and `--via-ir` (9,486 B) tried; none reaches
  10,931 B. The deployment history of implementation
  `0xff31…6a10` (when and from which pipeline) was not traced.
- **The `base/contracts` line for L2CrossDomainMessenger** —
  only L2StandardBridge + `EOA.sol` + `foundry.toml` were read
  from the Base line (@ `cfa6229`); L2CDM in the Base line was
  not compared file by file (the monorepo pin is byte-identical,
  so this is a complement, not a blocker for the verdict).
- **The exact `base/contracts` commit hash for the deployed
  L2ERC721Bridge source** — known: Base line, worktree
  `deploy-mainnet-denim`, Sourcify full match 2026-11-13.
  Unknown: the exact commit hash (the `EOA.sol` refactor exists
  in no monorepo tag including HEAD `a08d53fb9c`, and not in
  `base@cfa6229`; GitHub API rate-limited during the round).
  An authenticated GitHub API read or a commit list for
  `base/contracts` after 2026-09-15 would be needed.
- **ProxyAdmin / ownership of the L2 predeploys** — who holds
  the predeploy admin and whether an upgrade can change the
  implementation — not checked.
- **Storage layout beyond the init slots** — only slot 0 (init),
  L2SB slots 3/4, and the `otherMessenger`/`otherBridge`
  getters were read.
- **The forward-looking CM-C2 scenario** — if L1 is upgraded to
  the v9 relay reserves (135,000/15,000) while L2 stays on the
  anchor, `baseGas` would underestimate the L1 relay guarantee
  by 105,000. This is not current deployed behaviour (L1
  deployed still uses 40,000/5,000) and was not measured as a
  live risk.
- **Behaviour under a future EVM fork** — round 185 recorded the
  Amsterdam/EIP-8037 observation for the L1 relay; the same
  observation was not re-measured for the L2 leg (local L2
  values 40,000/5,000 are the same in anchor and v9, so no new
  delta arises here).
- **The L1 side re-verified** — only the L1 messenger constants
  were read as supporting evidence for CM-C2. The L1 bridge /
  messenger were not re-audited here (audited in rounds 177/178
  over source, not over deployed L1 code).
- **The upgrade path live** — not tested live (needs Base admin
  authorization; outside the read-only scope of this round).
- **Off-chain boundary** — unchanged from rounds 177–180:
  op-node / op-geth derivation, proposer / challenger / guardian
  actors, sequencer / batcher, Cannon FPVM, Optimism governance,
  the Agglayer off-chain aggregator and provers, deployment
  scripts. Outside a source audit plus a bytecode comparison.

## Scope-completeness checklist

- **Deployed bytecode vs source** — compared. Method: `cast
  code` + `cast keccak` per address, local `forge` builds at
  the pinned commits, `scripts/verify-bytecode.cjs` comparison.
  Base L2 at blocks 65905461–65905475 (fresh) and 65914891
  (cross-check): L2StandardBridge 1.13.0 mismatch 26 B
  (codegen-only, opcode-traced); L2CrossDomainMessenger 2.2.0
  byte-identical; L2ToL1MessagePasser 1.2.0 byte-identical;
  L2ERC721Bridge 1.10.0 byte-identical (Base line, Sourcify full
  match); shared predeploy proxy 2,055 B byte-identical from the
  Sourcify source. Full keccak pairs in §1–§2; full tables in
  the worker reports.
- **Test files swept** — 0 test or mock files swept in this
  round. Reason: this round compares deployed bytecode and runs
  detector sweeps over the four L2 source files; no audit sweep
  of repo test files was in scope.
- **Read-only on-chain reads** — Base: `cast code` for 4
  predeploys + 4 implementations (fresh + cross-check RPC),
  EIP-1967 slots, `version()` on predeploy + implementation,
  storage slots 0/1/3/4, `baseGas` + `RELAY_RESERVED_GAS`
  measurements, blocks 65905461–65914891, RPCs
  `mainnet.base.org` and `base.publicnode.com`. L1: L1
  messenger constants only (`RELAY_RESERVED_GAS` = 40,000),
  `ethereum.publicnode.com`.
- **Off-chain boundary** — as in "Not checked" above.

## Result

No submission — test-only round, and there is nothing to submit:
the source comparison produced observations about version
provenance and two PoC-proven non-vulnerabilities (§5), not
vulnerabilities with a PoC and measured impact. The round-184
open item "L2 implementation source comparison" is **CLOSED**.
Recommended follow-up: the exact `base/contracts` commit hash for
L2ERC721Bridge (needs authenticated GitHub API access), the
10,931 B L2StandardBridge build recipe, and the remaining open
items — F-01 (cross-file value-flow + loop invariant, separate
design work) and the extra SystemConfig selector 0x1edd5098.
