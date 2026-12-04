# Scope completeness, round 191 — the live `delayedWETH()` zero: from init v4, not from a later setter

Status: **round report, test-only, no submission.** Date: 2026-12-04.
Authorization: <redacted>
continues round by round until the follow-up is closed), under the autonomous
development authorization of 26 Nov 2026.

This round closes the single explicit follow-up from round 189, §11(a):
`delayedWETH()` reads `0x000…0` live, and its history was untraced. The
zero is now traced: it was encoded as 0 in the version-4 `initialize`
call, and no later setter could have produced it — no setter that writes
the slot exists in either deployed implementation, and the complete
post-init event history shows only scalar gas-parameter setters plus the
upgrade. Verdict: the zero is the init value, not a later change; the
round-177 / round-178 "honestly empty" verdicts stand.

## 1. The question

Round 189 recorded `delayedWETH()` live as `0x000…0` (observed state from
`getAddresses()`) and left its history open: did the zero come from the
version-4 initialization, or from a setter called later? Three things
had to be settled: (a) the init calldata field for `delayedWETH`, with
an explicit word-to-field map; (b) whether any later setter call touched
it, from logs plus transaction history; (c) the storage slot over time
where provable.

## 2. Init calldata, re-extracted and proven word by word

The version-4 init transaction is
`0xa2dc938704977d2f3d0765832e79e1239d97aa6912efadc21a9705ef7dca42eb`
(block 24578433, receipt status 1), a Safe `execTransaction` to the
ProxyAdmin `0x0475cBCA…` calling `upgradeAndCall(proxy, implementation,
data)` on the SystemConfig proxy `0x73a79fab69143498ed3712e519a88a918e1f4072`
with implementation `0x0507aaa21c678976fcdc7e804836acd6ebc17a44` (Base
"3.13.2"). The inner `data` is the `initialize` call, selector
`0x1edd5098`, **676 bytes = 4-byte selector + 21 words**, standard inline
tuple encoding.

The first attempt of this round worked from a wrong 740-byte slice of
that transaction (two spurious words and a wrong gas-limit word, taken
from the surrounding `upgradeAndCall` framing instead of parsed through
it). The slice is corrected here: the calldata below is re-extracted by
parsing the full nesting — Safe `execTransaction` → ProxyAdmin
`upgradeAndCall(proxy, implementation, data)` → inner `data` — and is
saved as `v4-init-calldata-reextract.txt` in the round working files.
Proof of the corrected extraction: re-encoding the call with the
init-time values reproduces the on-chain calldata byte-identically
(1,354 hex characters each). A control contract with the same 11-parameter
shape, compiled with the same compiler version as the deployed
implementation, confirms the stock encoder emits the same 676-byte inline
form, and that a hand-built 740-byte offset-encoded form reverts with
empty returndata — which is how the wrong slice was caught.

Word map (signature
`initialize(address,uint32,uint32,bytes32,uint64,address,(uint32,uint8,uint8,uint32,uint32,uint128),address,(address,address,address,address,address,address),uint256,address)`):

| word | value | field |
|---|---|---|
| 0 | `0x14536667Cd30e52C0b458BaACcB9faDA7046E056` | `_owner` (matches live `owner()`) |
| 1 | 2269 | `_basefeeScalar` |
| 2 | 1055762 | `_blobbasefeeScalar` |
| 3 | `0x0000000000000000000000005050f69a9786f081509234f1a7f4684b5e5b76c9` | `_batcherHash` |
| 4 | 375000000 (`0x165a0bc0`) | `_gasLimit` (live is now 400,000,000 — see §3) |
| 5 | `0xAf6E19BE0F9cE7f8afd49a1824851023A8249e8a` | `_unsafeBlockSigner` |
| 6–11 | 20000000, 10, 8, 1000000000, 1000000, 2^128−1 | `ResourceConfig` (maxGasLimit, elasticityMultiplier, baseFeeMaxChangeDenominator, minimumBaseFee, systemTxMaxGas, maximumBaseFee) |
| 12 | `0xFf00000000000000000000000000000000008453` | `_batchInbox` (matches live `batchInbox()`) |
| 13 | `0x866E82a600A1414e583f7F13623F1aC5d58b0Afa` | `Addresses.l1CrossDomainMessenger` |
| 14 | `0x608d94945A64503E642E6370Ec598e519a2C1E53` | `Addresses.l1ERC721Bridge` |
| 15 | `0x3154cf16ccdb4c6d922629664174b904d80f2c35` | `Addresses.l1StandardBridge` |
| 16 | `0x49048044D57e1C92A77f79988d21Fa8fAF74E97e` | `Addresses.optimismPortal` |
| 17 | `0x05cc379ebd9b30bba19c6fa282ab29218ec61d84` | `Addresses.optimismMintableERC20Factory` |
| **18** | **`0x0000000000000000000000000000000000000000`** | **`Addresses.delayedWETH`** |
| 19 | 8453 | `_l2ChainId` |
| 20 | `0xb535ff7F118260a952CE65e7fF41B1743De8EE6c` | `_superchainConfig` |

The `Addresses` struct order is from `base/contracts` v8.3.0
`SystemConfig.sol`, byte-identical to the verified source of the
deployed implementation: `l1CrossDomainMessenger`, `l1ERC721Bridge`,
`l1StandardBridge`, `optimismPortal`, `optimismMintableERC20Factory`,
`delayedWETH` (sixth and last). `initialize` stores that field to
`DELAYED_WETH_SLOT` (`keccak256("systemconfig.delayedweth") − 1` =
`0x51547f31a231e1007dca33017faa3da20d959b95087c588a7768bfb922fd58ff`).
Live `getAddresses()` returns exactly words 13–18, including the zero
at position six.

**Answer (a): `delayedWETH` was encoded as 0 at init v4.** Word 18 = 0.
Live `delayedWETH()` reads 0 and live storage at `DELAYED_WETH_SLOT`
is 0.

## 3. Setter search — no later call touched it

Two independent checks, both negative.

**Source.** `DELAYED_WETH_SLOT` is written only by `initialize()` in
both implementations: Base v8.2.1 ("3.13.2", the v4 implementation) and
the verified source (= Base v8.3.0/v8.4.0, the current implementation).
Neither file has `setDelayedWETH` or `setAddresses`. The setters that
exist — `setUnsafeBlockSigner`, `setBatcherHash` (×2), `setGasConfig`,
`setGasConfigEcotone`, `setGasLimit`, `setEIP1559Params`, `setMinBaseFee`,
`setOperatorFeeScalars`, `setDAFootprintGasScalar`, `setFeature` — none
writes the slot. Every setter except `setFeature` emits `ConfigUpdate`;
`setFeature` emits `FeatureSet`.

**Logs plus transaction history.** All logs on the proxy from block
24578433 to latest: exactly 11 logs in 3 transactions (Blockscout
`getLogs`, all topics):

| block | transaction | logs |
|---|---|---|
| 24578433 | `0xa2dc9387…` (init v4) | `Upgraded`, 2× `OwnershipTransferred`, 3× `ConfigUpdate` (0 BATCHER, 1 FEE_SCALARS, 2 GAS_LIMIT), `Initialized` |
| 24737043 | `0xa0e2f62a2867858350ff32a7943a23ddb872571eeacee7bc0453b46948a5c372` | 3× `ConfigUpdate` (4 EIP_1559_PARAMS, 2 GAS_LIMIT, 7 DA_FOOTPRINT_GAS_SCALAR) |
| 26078391 | `0x356e1dd9…` (upgrade) | `Upgraded` |

The 24737043 transaction (from `0x1841CB3C…`, to the owner
`0x14536667…`, 1,988-byte Safe `execTransaction` input) contains the
selectors `c0fd4b41` (`setEIP1559Params`), `b40a817c` (`setGasLimit`),
`20f06fdc` (`setDAFootprintGasScalar`), and does **not** contain
`d6eafec4` (`setDelayedWETH`), `038a1ece` (`setAddresses`), or
`1edd5098` (`initialize`). Independent corroboration: init `gasLimit`
was 375,000,000 (word 4) while live `gasLimit()` is 400,000,000 — the
`setGasLimit` in that transaction is the only `GAS_LIMIT` `ConfigUpdate`
after init, so it is the call that raised it.

`Upgraded` logs total 2 (implementation `0x0507aaa2…`, then
`0x56ca4f4f…`). `Initialized` logs total 5 (blocks 17482144, 20191400,
21775523, 23527741, 24578433); the v4 init is the last, and no
re-initialization followed.

**Answer (b): no later setter touched `delayedWETH`.** No setter that
can write the slot exists in either implementation, and the complete
post-init history shows only scalar gas-parameter setters plus the
upgrade.

## 4. Storage over time

Live storage at `DELAYED_WETH_SLOT` is 0. Historical reads at blocks
24578433 and 26078390 were refused by the public RPC used for this
round — 403, "Archive requests require a personal token". Direct
storage-history proof is not available from that endpoint. The three
proofs that do not need it — init calldata word 18 = 0 with
byte-identical re-encoding, the no-writer source check, and the complete
11-log history — jointly settle the question.

## 5. What this changes for the round-177 / round-178 verdicts

Nothing. The zero is the init value of a field the deployers left
unset, in a slot no deployed code can write after init. No finding, no
PoC, no submission. The round-189 follow-up item (a) is **CLOSED**.
No further explicit follow-up from round 189 remains open.

## 6. Corrections to prior rounds (found by measurement)

1. The first attempt of this round extracted a wrong 740-byte init
   calldata (two spurious words, wrong gas-limit word). The corrected
   676-byte extraction is proven by byte-identical re-encoding; the
   wrong file is superseded, not deleted, so the error stays visible.
   Lesson: never slice init calldata out of a nested Safe /
   `upgradeAndCall` payload by searching for the selector — parse the
   nesting (`execTransaction` → `upgradeAndCall(proxy, implementation,
   data)` → inner `data`) and check the re-encoding against the
   on-chain bytes before mapping any word.
2. The corrected gas-limit word (375,000,000 at init vs 400,000,000
   live) is a new cross-check, not a discrepancy: the later
   `setGasLimit` call in transaction `0xa0e2f62a…` explains the change,
   and the `ConfigUpdate` log types match the selectors in that
   transaction's input.
3. Round 189's method note — static tuples encode inline, hand-built
   calldata with offsets reverts empty in the decoder — is confirmed,
   not corrected: the stock encoder reproduces the on-chain calldata
   byte-identically, and the offset-encoded control reverts.

## 7. Skill changes in this round

Docs only, no detector change: this report + §13 in
`docs/scope-completeness-v1.md` + entries in `docs/README.md` and the
skill front matter (both copies, byte-identical) + `CHANGELOG.md` entry.
Method correction recorded in §6(1) above: parse nested Safe /
`upgradeAndCall` payloads structurally and verify by re-encoding,
never by selector search plus slicing.

## 8. Baseline regression

- Suite: full run, green (counts in the capability report).
- Recall: 35/35 (100%), 2× identical.
- FP re-run: 21 (2× identical), delta 0 vs round 190.
- `verify-install`: 11/11.
- Detectors: 55, unchanged. No detector change in this round; docs only.

## Not checked

- **Historical storage reads** at blocks 24578433 / 26078390 — refused
  by the public RPC (403, archive token required); settled without
  them, per §4.
- **Version-3 init transaction** (`0x98ef4f3e…`, block 23527741) —
  inner call still undecoded (round 189); it predates the current
  implementation line and does not affect the v4 finding.
- **Pre-24578433 `delayedWETH` history** — the slot before v4 init is
  out of scope: the v4 `initialize` overwrote all six `Addresses`
  fields unconditionally, so any earlier value is irrelevant to the
  live zero.
- **Code of Portal2 / DGF / DW / ASR** outside the selector set and
  length — unchanged from round 184.
- **Off-chain boundary** — unchanged from rounds 177–180: op-node /
  op-geth derivation, proposer / challenger / guardian actors,
  sequencer / batcher, Cannon FPVM, Optimism governance, deployment
  scripts. Outside the source plus bytecode-comparison audit.

## Scope-completeness checklist

- SystemConfig proxy `0x73a79fab…`, init v4 tx `0xa2dc9387…` block
  24578433: calldata re-extracted (676 bytes), word map explicit,
  re-encoding byte-identical, `delayedWETH` word 18 = 0.
- Live reads: `delayedWETH()` 0, `getAddresses()` = words 13–18,
  `DELAYED_WETH_SLOT` storage 0.
- Setter search: source (no writer besides `initialize` in either
  impl) + complete log history (11 logs, 3 txs, block 24578433 to
  latest) + selector scan of the one post-init setter transaction.
- Storage history: not provable from the public RPC (403); recorded
  as a limit, settled by the other three proofs.

## Result

Round-189 follow-up (a) closed: the live `delayedWETH()` zero comes
from init v4 (word 18 = 0), not from a later setter. No finding, no
PoC, no submission; round-177/178 verdicts unchanged. No explicit
follow-up remains open from round 189.
