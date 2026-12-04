# Scope completeness, round 189 — the extra SystemConfig selector 0x1edd5098, identified and risk-assessed

Status: **round report, test-only, no submission.** Date: 2026-12-04.
Authorization: user 4 Dec ~10:41 WIB ("Lanjut dulu saja sampai fix" — Sentinel
continues round by round until the follow-up is closed), under the autonomous
development authorization of 26 Nov 2026.

This round closes the last open item from round 184, §6.2: SystemConfig
3.14.0 carries an extra selector, `0x1edd5098`, present in no function
scanned in round 184. The selector is now identified, its behavior decoded
from deployed bytecode, its source pinned to an exact tag on an exact
repository line, its on-chain execution history traced, and its risk
assessed against live on-chain state. Verdict: not a vulnerability; the
round-177 / round-178 "honestly empty" verdicts stand.

## 1. Identification

`0x1edd5098` is `initialize` — the pre-OPCM SystemConfig initializer:

```solidity
function initialize(
    address _owner,
    uint32 _basefeeScalar,
    uint32 _blobbasefeeScalar,
    bytes32 _batcherHash,
    uint64 _gasLimit,
    address _unsafeBlockSigner,
    IResourceMetering.ResourceConfig memory _config,
    address _batchInbox,
    SystemConfig.Addresses memory _addresses,   // SIX fields, no `opcm`
    uint256 _l2ChainId,
    ISuperchainConfig _superchainConfig
)
    public
    reinitializer(initVersion())
```

- `cast keccak "initialize(address,uint32,uint32,bytes32,uint64,address,(uint32,uint8,uint8,uint32,uint32,uint128),address,(address,address,address,address,address,address),uint256,address)"` →
  `0x1edd5098…` (24-candidate brute force over scalar style ×
  `_batchInbox` present/absent × `Addresses` 6/7 fields × trailing
  params; exactly one candidate matches, file `init-candidates.txt`).
- **Exact source**: `src/L1/SystemConfig.sol` in the
  **`base/contracts`** repository (the Base fork of OP Stack), tags
  **v8.3.0** and **v8.4.0** (the file is byte-identical at both tags).
  The file at those tags is **byte-identical (0 lines diff)** to the
  Blockscout-verified source of the deployed implementation
  (§2). First Base tag carrying this exact file with version
  "3.14.0": **v8.3.0** (v8.2.1 and earlier carry the same file at
  version "3.13.2").
- **Monorepo ruled out** for the deployed build: the parent of the
  OPCM commit `727890b1d4` (#18547, 2025-12-09) has the same
  six-field `Addresses` and the same `initialize` signature, but
  version "3.13.1" and `ReinitializableBase(3)`; `727890b1d4`
  itself has version "3.14.0" but a seven-field `Addresses`
  (with `opcm`), the OPCM code, and still `ReinitializableBase(3)`.
  No monorepo commit combines version "3.14.0" with the six-field
  `Addresses` and `ReinitializableBase(4)` — the version bump and
  the feature change are atomic in one commit there. The deployed
  combination (version "3.14.0" + six-field `Addresses` +
  `ReinitializableBase(4)` + no OPCM code) exists only on the Base
  line.
- The same function exists in v9.0.0 with a **different
  signature and selector**: v9 `initialize` drops `_batchInbox`
  and keeps seven-field `Addresses` (10 params) →
  `0x4843108d…`. The anchor (monorepo `727890b1d4`) `initialize`
  keeps `_batchInbox` with seven-field `Addresses` (11 params) →
  `0x2b598b8a…`. So the function is present in v9, but under a
  different selector — the deployed selector is the Base-line /
  pre-OPCM variant of the same function.

## 2. Decoded behavior (from deployed bytecode)

Disassembly: `cast disassemble` (cast 1.9.0) of the freshly fetched
deployed implementation (`r189-work/syscfg-impl-fresh.hex`,
11,080 bytes, keccak
`0x8f2f3085ef0b85c764a113b72dc3845fbfe7652562634d4e3f6983be8399d78a`
— byte-identical to the round-184 file). Full selector map:
**61 selectors** (`syscfg-selmap.json`).

- Entry `0x0486` → ABI decoder `0x270b` (decodes the 11 parameters,
  both structs inline — static tuples are encoded inline, not via
  offset pointers) → continuation `0x0af5` → body `0x0bac`.
- `0x0af5` is the `reinitializer(initVersion())` guard: it reads
  storage slot 0 (`_initialized`), compares against the literal
  version **4**, and reverts with
  `Error("Initializable: contract is already initialized")` when
  `_initialized >= 4`. The guard runs before any other check in
  the function.
- Body `0x0bac`: sets `_initialized` to 4; calls
  `_assertOnlyProxyAdminOrProxyAdminOwner()` (only the ProxyAdmin
  `0x0475cBCAebd9CE8AfA5025828d5b98DFb67E059E` or its owner, the
  Gnosis Safe `0x7bB41C3008B3f03FE483B28b8DB90e19Cf07595c`, may
  call — proven live, `proxyAdmin()` /
  `proxyAdminOwner()` reads); `__Ownable_init()` +
  `transferOwnership(_owner)`; `_setBatcherHash`,
  `_setGasConfigEcotone`, `_setGasLimit`; stores the seven
  addresses (incl. `BATCH_INBOX_SLOT`
  `0x71ac1282…`, one of the SSTORE targets in the body) and the
  resource config; sets `l2ChainId`. No ETH handling: the contract
  entry rejects any `msg.value` (`CALLVALUE` check at `0x0005`),
  so `initialize` is non-payable.
- **No OPCM code anywhere in the body**: the deployed hex contains
  **0** occurrences of the `systemconfig.opcm` keccak
  `0x99f45962…` (re-checked on the fresh fetch), and the body
  writes no OPCM slot.
- The flag-reading boolean function round 184 described is
  `isCustomGasToken()` `0x21326849` (jumpdest `0x04b4`, reads the
  `CUSTOM_GAS_TOKEN` flag from the namespaced slot
  `0x3ec9a18b…`, returns bool) — a different function, also
  present in deployed code. Round 184 attributed that behavior
  to `0x1edd5098`; the attribution was wrong (§6).

## 3. Source pin — verified source, selector set, and live state

### 3.1 Blockscout verified source = Base v8.4.0, byte-identical

Blockscout (`eth.blockscout.com`, `getsourcecode` for the impl
`0x56ca4f4f5ba9b42d360b48429e8c4a60c5a0795d`): contract
`SystemConfig`, compiler 0.8.15, optimizer on, EVM london, source
27,027 chars. `diff` of that source against
`base/contracts` `src/L1/SystemConfig.sol` at **v8.4.0** (fetched
as a public raw file, no clone): **identical, 0 lines**. The file
is also identical at **v8.3.0**. Its markers: `version()` returns
`"3.14.0"` (:175), `constructor() ReinitializableBase(4)` (:181),
`Addresses` six fields (:49-56), `initialize` at :200 with
`_batchInbox` and six-field `Addresses`, **0** occurrences of
`OPCM`.

### 3.2 Selector-set identity — three independent counts agree

| Set | Count | Result |
|---|---|---|
| Deployed dispatcher (fresh disassembly) | 61 | — |
| Verified-source ABI (61 functions, Blockscout) | 61 | selectors **identical, 0 diff** (computed via `cast keccak` per ABI signature, `abi-sels.txt`) |
| Anchor-compiled SystemConfig (`r184-work`, `727890b1d4` build) | 64 | only-in-deployed: `0x1edd5098`; only-in-anchor: `0x2b598b8a` (11-param init, seven-field `Addresses`), `0x2efe2c63` (`OPCM_SLOT()`), `0x8ed95502` (`lastUsedOPCM()`), `0x9fabcc84` (`lastUsedOPCMVersion()`) |

The deployed code is the anchor build minus exactly the four OPCM
additions, plus the pre-OPCM `initialize`. All other 60 selectors
are identical between deployed and anchor.

### 3.3 Live state (reads at 2026-12-04, RPC `ethereum.publicnode.com`)

| Read | Value |
|---|---|
| `version()` | `"3.14.0"` |
| `initVersion()` | `4` |
| `isCustomGasToken()` | `false` |
| `lastUsedOPCM()` / `OPCM_SLOT()` | revert, empty returndata (selectors absent) |
| `owner()` | `0x14536667Cd30e52C0b458BaACcB9faDA7046E056` |
| `proxyAdmin()` / `proxyAdminOwner()` | `0x0475cBCAebd9CE8AfA5025828d5b98DFb67E059E` / `0x7bB41C3008B3f03FE483B28b8DB90e19Cf07595c` (the Safe from round 177) |
| `l2ChainId()` | `8453` (Base) |
| `batchInbox()` | `0xFf00000000000000000000000000000000008453` |
| `gasLimit()` | `400,000,000` |
| `batcherHash()` | `0x5050f69a9786f081509234f1a7f4684b5e5b76c9` (padded) |
| `superchainConfig()` | `0xb535ff7F118260a952CE65e7fF41B1743De8EE6c` |
| storage slot 0 (`_initialized`) | `0x04` |
| OPCM slot (`keccak256("systemconfig.opcm") - 1`) | `0x00` (never written) |
| `BATCH_INBOX_SLOT` storage | `0xFf00…8453` (matches the getter — the deployed `initialize` stored it) |

### 3.4 The reinitializer guard is live — re-initialization reverts

`eth_call` of `initialize` with the current live values as
arguments (calldata built by `cast`, 676 bytes), from the
ProxyAdminOwner Safe **and** from a random address — both revert
identically:

```
Error: execution reverted: Initializable: contract is already initialized
data: "0x08c379a0…496e697469616c697a61626c653a20636f6e747261637420697320616c726561647920696e697469616c697a6564"
```

The guard runs before the ProxyAdmin check (the same revert from
both callers proves the order). A hand-built calldata attempt
reverted empty instead — the cause was found by diffing against
`cast`'s encoding: static tuples are encoded **inline**, not via
offset pointers, and the hand-built version used offsets; the
decoder's bounds check reverts empty on malformed calldata.
Method note: build `initialize` calldata with the encoder, never
by hand (§7).

### 3.5 On-chain execution history — the function ran once, on the previous implementation

`Initialized(uint8)` logs from the proxy (Blockscout `getLogs`,
topic `0x7f26b83f…`): 5 events — version 1 at blocks `0x10ac1a0`,
`0x13418a8`, `0x14c44a3`; version 3 at block `0x167013d`
(23,527,741); version **4** at block `0x1770981` (24,578,433).
`Upgraded(address)` logs since that block: 2.

- **Version 4 — 3 Mar 2026, block 24578433, 17:30:59 UTC**,
  tx `0xa2dc938704977d2f3d0765832e79e1239d97aa6912efadc21a9705ef7dca42eb`
  (Safe `execTransaction` → ProxyAdmin `upgradeAndCall(address,address,bytes)`
  `0x9623609d…`): proxy `0x73a79fab…`, implementation
  `0x0507aaa21c678976fcdc7e804836acd6ebc17a44` (Base SystemConfig
  **v3.13.2**, `initVersion()` 4, code contains `0x1edd5098` once,
  no `0x2b598b8a`, no `systemconfig.opcm` keccak), inner call
  `initialize` `0x1edd5098` (676 bytes, owner `0x14536667…`,
  basefeeScalar 2269, blobbasefeeScalar 1,055,762, batcherHash
  `0x5050f69a…`, batchInbox `0xFf00…8453`, l2ChainId 8453). This
  call set the current configuration, including `_initialized = 4`.
- **Later upgrade — 28 Sep 2026, block 26078391, 20:38:11 UTC**,
  tx `0x356e1dd97cb22e3d6129ec91557b1bec8971f0c2e0b4d6c1fb54e8b014dd659b`
  (Safe `execTransaction`): `Upgraded(0x56ca4f4f5ba9b42d360b48429e8c4a60c5a0795d)`
  — the current Base **v8.4.0** implementation installed with **no**
  `Initialized` event. The configuration (and `_initialized = 4`)
  carried over through proxy storage.
- Consequence: the **current** implementation's own copy of
  `initialize` (`0x1edd5098`) has **never executed** on this proxy,
  and — by §3.4 — never can. The live configuration was set by
  the previous implementation's identical-signature `initialize`.

Note: Blockscout `txlist` (v1 and v2 APIs) returns only the proxy
creation transaction for this address, so it cannot be used for
upgrade history; the `Initialized` / `Upgraded` log topics are
the reliable source (§7). The version-3 initialization
transaction (`0x98ef4f3e…`, block 23,527,741) was fetched but its
inner call was not decoded (Safe multisend through a delegatecall
target; no `initialize`-variant selector appears literally in its
input) — it predates the current implementation lineage and does
not affect this verdict.

## 4. Risk assessment

**No exploit path. No PoC — there is nothing to exploit.**

| Scenario | Assessment |
|---|---|
| An attacker calls `initialize` (any arguments, any caller) | Reverts `Initializable: contract is already initialized` — proven live from both the admin Safe and a random address (§3.4). `_initialized = 4 = initVersion()`, and `reinitializer(4)` requires `_initialized < 4`. No state changes, no funds move. The contract also rejects all `msg.value` at entry. |
| The ProxyAdmin owner calls `initialize` again | Same revert. The owner is the Gnosis Safe multisig; even its authority cannot re-run initialization. |
| The missing OPCM code (`lastUsedOPCM`, `OPCM_SLOT`, seven-field `Addresses`) | Deploy-tooling surface only. `lastUsedOPCM()` is a getter for the OPCM deployment flow; its absence means nothing on this deployment reads or writes an OPCM reference (OPCM slot is zero, §3.3). No contract logic depends on it: `setFeature`, `paused()`, and the setters are unchanged between the deployed and anchor builds (60/61 shared selectors, §3.2). |
| The six-field `Addresses` vs seven-field in v9 | Only affects the `initialize` / `getAddresses` ABI shape. The deployed proxy was initialized with six addresses; `delayedWETH()` reads `0x000…0` live — recorded as observed state, not a risk: the value is what the v4 initialization stored, and no setter can change it into something else without the owner. |
| `initVersion` 4 vs 3 in the monorepo line | Only makes re-initialization harder (a higher version bar). No risk direction. |

**Observations (not findings):**

1. The current implementation's `initialize` has never run on this
   proxy (§3.5) — its code is dead from deployment, kept inert by
   the stored `_initialized = 4`. This is by-design proxy-upgrade
   behavior, not a flaw.
2. The deployed `initialize` stores `_batchInbox` (v9 removed that
   parameter; round 185 items C3/C4). Already decided in round
   185 as not a vulnerability (a stored batch-inbox address is
   not a privilege escalation; op-node reads the rollup config,
   not this getter). Nothing new is added here.

## 5. What this changes for the round-177 / round-178 verdicts

**Nothing. The honestly-empty verdicts stand.**

The deployed-vs-v9 SystemConfig delta is now grounded in the
actual deployed source — the Base-line file, byte-identical to
the Blockscout-verified source — rather than only in the
anchor→v9 source diff of round 185:

- Round 185 class-(c) items C3 (`batchInbox()` getter present in
  deployed, removed in v9), C4 (`initialize` without `_batchInbox`
  in v9), C5 (event content), C6 (`setFeature` ETH_LOCKBOX),
  C8 (`paused()` semantics) keep their round-185 verdicts (not
  vulnerabilities). The new facts from this round — the deployed
  `initialize` is the six-field Base variant, `initVersion` is 4
  rather than 3, and there is no OPCM code at all — add no risk
  to any of them: the initializer is spent (proven live), the
  OPCM surface is absent rather than broken, and the version
  difference only raises the re-initialization bar.
- The three deployed-proven bridges (L1SB/L1CDM/L1ERC721) are
  untouched by this round: no SystemConfig function they call
  changed behavior. The r185 C1/C2 observations are unaffected.

**The round-184 open item "extra SystemConfig selector
0x1edd5098" is CLOSED.** The last round-184 open items are now
the deployed Portal2 / DGF / DW / ASR code beyond selector sets
and lengths, and the L2 predeploy versions (unchanged).

## 6. Corrections to prior rounds (found by measurement)

1. **Round 184 §6 finding 2 misidentified `0x1edd5098`.** It
   reads: "0x1edd5098 (disassembly: reads a `CUSTOM_GAS_TOKEN`
   flag, returns bool — similar to `isCustomGasToken()`
   0x21326849, also present; the name for 0x1edd5098 was not
   guessed from 14 candidate signatures)". The flag-reading
   boolean function is `isCustomGasToken()` `0x21326849`
   itself; `0x1edd5098` is `initialize`. The 14 candidates were
   from the wrong function family (bool getters), which is why
   none matched. The correct identification needed following the
   dispatcher jumpdest through the decoder and the reinitializer
   guard into the body — not reading a neighboring function.
2. **Round 184 / round 185 mislabeled selector `0x2b598b8a`.**
   It was listed as "`initialize(address,address,address)`"
   (the OPCM initializer). `0x2b598b8a` is the anchor's 11-param
   `initialize` (seven-field `Addresses`); the three-address
   OPCM `initialize` is `0xc0c53b8b`, which belongs to
   Portal2/OPCM, appears in **neither** the anchor nor the
   deployed SystemConfig, and was never a SystemConfig selector.
   The correct absent-from-deployed list for SystemConfig is:
   `0x2b598b8a` = `initialize` (11-param, seven-field `Addresses`),
   `0x2efe2c63` = `OPCM_SLOT()`, `0x8ed95502` = `lastUsedOPCM()`,
   `0x9fabcc84` = `lastUsedOPCMVersion()`.
3. **A version number alone does not pin the code.** "3.14.0"
   exists on two lines with different code: monorepo commit
   `727890b1d4` (with OPCM, `ReinitializableBase(3)`) and Base
   tags v8.3.0/v8.4.0 (without OPCM, `ReinitializableBase(4)`).
   The deployed build is the Base line. This extends the round-186
   rule ("a version pin must name the repository line") to
   version strings read live from `version()`.

## 7. Skill changes in this round

- **No detector changes.** No new detector: `initialize` is not
  a vulnerability pattern, and the function is spent (proven
  live). The regression (§8) confirms stability.
- **Docs**: this report (new) + §12 in
  `docs/scope-completeness-v1.md` + README entries +
  SKILL.md anchor update. The method corrections recorded in §6
  and below go into v1 §12 for future rounds:
  1. Identify an unknown selector by following the dispatcher
     jumpdest through the **decoder, guard, and body** — never
     attribute behavior from a neighboring function or from a
     guessed candidate family.
  2. Verify every selector label with `cast keccak` on the exact
     canonical signature (the `0x2b598b8a` mislabel in round 184
     came from an unverified label).
  3. A version pin must name the **repository line** (round 186),
     and a live `version()` string is not a pin on its own —
     "3.14.0" exists on two lines with different code.
  4. Do not trust Blockscout `txlist` counts for upgrade history
     on this proxy (it returns only the creation transaction);
     use `getLogs` on the `Initialized(uint8)` and
     `Upgraded(address)` topics.
  5. Build `initialize` calldata with the encoder (`cast call` /
     `cast calldata`): static tuples encode **inline**, not via
     offset pointers; hand-built calldata reverts empty in the
     decoder and looks like a guard revert.
  6. No fresh third-party clone was used (the round-187
     execution-risk check): provenance rests on the Blockscout
     verified source (byte-identical to the public raw file),
     the ABI selector identity, and live reads. No forge rebuild
     of the full dependency tree was done; that is recorded here
     as a method limit, not as missing evidence — the three
     independent proofs above already identify the function and
     its source.

## 8. Baseline regression

- Suite **3,144 (3,139 pass / 0 fail / 5 skip)** — identical to
  the round-188 baseline.
- Recall **35/35 (100%)**, no-detector 6, 0 missed, unknown 0 —
  run twice, identical.
- FP re-run **22 findings, 0.34/100**, run twice, byte-identical
  except `generated_at`; finding-id set identical to round 188
  (delta 0). Detector errors **3,068**, all language-gate (26
  non-Solidity detectors × 118 `.sol` files); every Solidity
  detector 0 errors.
- `verify-install` **11/11 PASS**; `npm run pre-push` green.

## Not checked

- **The version-3 initialization transaction** (`0x98ef4f3e…`,
  block 23,527,741) — fetched, inner call not decoded; predates
  the current implementation lineage.
- **Deployed Portal2 / DGF / DW / ASR code** beyond selector sets
  and lengths — unchanged from round 184.
- **L2 predeploy versions** — not read. Not in this round's scope.
- **The `delayedWETH()` live zero** (`0x000…0`) — observed state
  from `getAddresses()`; its history (whether the v4
  initialization stored zero, or a later setter did) was not
  traced; no risk is claimed from it.
- **Exhaustive PR-head sweep** for the Base-line origin — the pin
  rests on the byte-identical verified source at named tags, not
  on a sweep.
- **Off-chain boundary** — unchanged from rounds 177–180: op-node /
  op-geth derivation, proposer / challenger / guardian actors,
  sequencer / batcher, Cannon FPVM, Optimism governance,
  deployment scripts. Outside a source audit plus a bytecode
  comparison.

## Scope-completeness checklist

- **Deployed bytecode vs source** — compared. Method: `cast code`
  + `cast keccak` per address, `cast disassemble`, dispatcher
  selector extraction (61 selectors), Blockscout verified source
  vs public raw file (`diff`, 0 lines), ABI selector computation
  (61/61 identity), anchor-build selector diff (61 vs 64).
  Blocks: reads at 2026-12-04 (live); history blocks 24578433
  (v4 init) and 26078391 (current-impl upgrade).
- **Test files swept** — 0 test or mock files swept in this round.
  Reason: this is an analysis round; no audit sweep of repo test
  files was in scope.
- **Read-only on-chain reads** — `eth_call` (`version()`,
  `initVersion()`, `isCustomGasToken()`, `lastUsedOPCM()`,
  `OPCM_SLOT()`, `owner()`, `proxyAdmin()`, `proxyAdminOwner()`,
  `l2ChainId()`, `batchInbox()`, `gasLimit()`, `batcherHash()`,
  `superchainConfig()`, `resourceConfig()`, `getAddresses()`,
  `unsafeBlockSigner()`, `basefeeScalar()`,
  `blobbasefeeScalar()`, re-initialization attempts from the
  Safe and from a random address), `eth_getStorageAt` (slots 0,
  OPCM, BATCH_INBOX), `eth_getCode` (fresh impl, previous impl
  `0x0507aaa2…`), `eth_getTransactionByHash` (v3/v4 init txs,
  later upgrade tx), `eth_getBlockByNumber` (timestamps),
  Blockscout API (`getsourcecode`, `getLogs` for
  `Initialized`/`Upgraded`). No transaction was sent.
- **Off-chain boundary** — op-node / op-geth, proposer /
  challenger actors, Base governance and multisig signers,
  deployment scripts. Outside this round.

## Result

No submission — test-only round, and there is nothing to submit:
the identified selector is the pre-OPCM `initialize` from the
Base line (`base/contracts` v8.3.0/v8.4.0), already executed once
on the previous implementation and permanently blocked by the
live `reinitializer(4)` guard. The round-184 open item is closed;
the round-177/178 verdicts are unchanged. The round-188 approvals
are spent; the next follow-ups are the remaining F-01 items
(fresh-key rule, record-path index, `_metered` chain,
`id()` resolution for LidoLend).
