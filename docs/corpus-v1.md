# Recall-measurement corpus v1 (round 149, Track A)

## Purpose

A labeled set of true-positive files — one known bug per label —
that the detectors are scored against, so recall is a measured
number instead of an impression from audit rounds. The harness
`scripts/measure-recall.cjs` runs each label's expected detector
in-process over the labeled file and reports caught vs missed
per detector and per family. This doc is the index for the corpus
and the reading guide for the harness output.

Status (2026-12-03, round 169): the corpus landed in this
round — 24 labels over 24 code files plus `labels.json` and
`SOURCES.md`, 142,431 bytes. Counts, per-entry sources, and the
"Not checked" section below are filled from Builder A's
collection report, checked by the coordinator against
`corpus/labels.json` and the source repos. The first full
harness run over the corpus is recorded in "First harness run
(r149 verification)". Round 168 (G-17) added 4 labeled
`.py` / `.php` files (2 Python, 2 PHP), taking the corpus to
28 labels over 28 files, 153,806 bytes — see "Python / PHP
labels (round 168, G-17)". Round 169 (G-18) added 8 labeled
synthetic `.sol` files, taking the corpus to 36 labels over 36
files, 171,743 bytes — see "Solidity labels (round 169, G-18)". Round
170 (G-19) added 3 labeled Rust files (verbatim excerpts of real
vulnerable crate code), taking the corpus to 39 labels over 39 files,
192,769 bytes — see "Rust labels (round 170, G-19)". Round 171 (G-20)
added 1 label on an existing file (no new file), taking the corpus to
40 labels over 39 files, 196,318 bytes — see "Digest-scope label
(round 171, G-20)". Round 172 (G-21) changed the
`detector-expected` of the `relay-b-01` label from null to
`solidity-fee-cap` (no new file, no new label), taking the corpus
to 40 labels over 39 files, 198,868 bytes — see "Fee-cap label
(round 172, G-21)". (Correction: the round-171 total stated above
as 196,318 bytes was overstated by 82; the true total at HEAD
386300a is 196,236 — see `corpus/SOURCES.md` §4d.) Round 173 (G-22)
added flaw-shape notes for the 8 DVD labels (no new file, no new
label), taking the corpus to 40 labels over 39 files, 201,483 bytes —
see "DVD flaw-shape notes (round 173, G-22)". Round 174 caught the
last measured miss, `uniswap-c1`, taking recall to 100% (28/28) and
the corpus to 40 labels over 39 files, 202,141 bytes — see
"Uniswap-c1 (round 174)". Round 176 resolved the single unknown
finding, `modifyLiquidities`, as TRUE POSITIVE (Foundry PoC 4/4),
adding a second label for the same file, taking the corpus to 41
labels over 39 files, 204,398 bytes — see "modifyLiquidities verdict
(round 176)". Recall 100% (29/29), unknown 0. Round 182 (G-22) set
`detector-expected` for 5 labels (no new file, no new label) —
`dvd-truster` and `dvd-climber-timelock` to
`solidity-arbitrary-call`, `ethernaut-dex` to
`solidity-spot-price`, `dvd-unstoppable` to
`solidity-strict-balance-equality`, `ethernaut-king` to
`solidity-push-payment-dos` — taking the corpus to 41 labels
over 39 files, 208,207 bytes, recall 100% (34/34), unknown 0,
no-detector 7 — see "Round-182 detectors (round 182, G-22)".
Round 183 (G-22) set `detector-expected` for 1 label (no new
file, no new label) — `dvd-selfie-governance` to
`solidity-vote-gated-action` — taking the corpus to 41 labels
over 39 files, 208,207 bytes, recall 100% (35/35), unknown 0,
no-detector 6 — see "Round-183 detectors (round 183, G-22)".
Round 204 added 4 labels over 3 new files (the confirmed
Chainlink VRF v2.5 findings F1–F4 from the round-192 audit, all
no-detector), taking the corpus to 45 labels over 42 files,
294,853 bytes, recall 100% (35/35), unknown 0, no-detector 10 —
see "Chainlink VRF labels (round 204)". Round 205 built
`solidity-missing-code-check` and set `detector-expected` for
the F1/F2 labels (no new file, no new label), taking measured
recall to 100% (37/37), unknown 0, no-detector 8 — see
"Chainlink VRF labels (round 204)". Rounds 206/207/209
closed the remaining Chainlink and side-entrance labels
(recall 40/40, no-detector 5). Round 213 added 5 labels
over 4 new files (confirmed manual-class findings from
the local Across and SparkLend audits, all no-detector),
taking the corpus to 50 labels over 46 files, 366,768
bytes, recall 100% (40/40), unknown 0, no-detector 10 —
see "Manual-class labels (round 213)".

## Directory layout

```text
corpus/
  labels.json            # every label; the harness reads this file
  SOURCES.md             # source repos, commits, fetch method, not-checked
  damn-vulnerable-defi/  # 8 Solidity challenges (.sol)
  ethernaut/             # 8 Ethernaut levels (.sol)
  uniswap-c1/            # 1 file: PositionManager.sol
  relay/                 # 4 files: n1 (.ts), r-e1, d-01, b-01 (.sol); 5 labels — r-e1 carries two
  rust/                  # 6 Rust files (.rs): 3 synthetic (round 149) + 3 real-crate excerpts (round 170)
  python/                # 2 synthetic Python files (.py, labeled as such; round 168)
  php/                   # 2 synthetic PHP files (.php, labeled as such; round 168)
  synthetic/             # 8 synthetic Solidity files (.sol, labeled as such; round 169)
  chainlink-vrf/         # 3 files: SubscriptionAPI.sol, VRFV2PlusWrapper.sol, VRFCoordinatorV2_5.sol; 4 labels (round 204)
  across/                # 2 files: HubPool.sol, SP1AutoVerifier.sol; 3 labels (round 213)
  sparklend/             # 2 files: SavingsDaiOracle.sol, ALMProxy.sol; 2 labels (round 213)
```

Each label's `file` is a path relative to `corpus/`, for
example `ethernaut/reentrancy/Reentrance.sol`. A label file must stay
inside `corpus/` — a path that escapes it (`..`, absolute) is
refused by the harness. The harness's own test data is separate
and is not part of this corpus:
`tests/fixtures/measure-recall/` (three Solidity snippets with a
mini `labels.json`, used by `tests/measure-recall.test.js`).


## Detail archive (round 380)

The historical detail sections of this document were moved verbatim to `docs/corpus-v1-detail.md` in the round-380 docs restructuring; this file keeps the current summary above. Open the detail file when a round's own evidence, pins, or metrics are needed.
