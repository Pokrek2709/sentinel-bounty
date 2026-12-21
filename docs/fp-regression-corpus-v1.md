# False-positive regression corpus v1 (round 144, Track A)

## Purpose

Minimal reproductions of every detector finding dismissed as a false
positive in the Track C audits, pinned as regression fixtures so
a future detector change that re-flags a suppressed pattern — or
silently stops flagging a known-limitation pattern — fails loudly in
`tests/fp-regression.test.js` instead of drifting.

Fixtures live in `tests/fixtures/fp-corpus/` (39 files for 39
patterns; patterns 14 and 15 share one fixture — the same
function flagged by two detectors — pattern 24 covers two
tx.origin sites in one fixture, and pattern 35 spans two
files — the child and its cross-file base). Each fixture is a minimal reproduction of the flagged
shape, not a copy of the audited file: state variables, the flagged
function, and the minimum surrounding shape the detector needs. Where
a fixture simplifies the real code (a dropped conjunct, a stubbed
internal helper, a simplified arithmetic check), the fixture header
says so.

## Counts — verified, not assumed

| Audit | Doc | Findings dismissed FP | Count in this corpus |
| --- | --- | --- | --- |
| Merkl (r129) | `docs-archive/merkl-distribution-creator-deep-pass-r129.md` | access-control 2 + tx-origin 2 (DistributionCreator) + access-control 2 + rounding 1 + tx-origin 1 (Distributor) | 8 |
| Ethena (r138) | `docs-archive/ethena-usde-audit-r138.md` | access-control 4 | 4 |
| Symbiotic (r134) | `docs-archive/symbiotic-core-v2-audit-r134.md` | access-control 9 + unchecked-call 1 | 10 |
| Coinbase (r178) | `docs-archive/coinbase-base-bridge-audit-r178.md` | access-control 4 + reentrancy 1 + tx-origin 2 | 5 (patterns 23, 24 ×2 sites, 25, 32) |
| Coinbase (r179) | `docs-archive/coinbase-base-bridge-dispute-game-audit-r179.md` | access-control 11 + unprotected-initializer 2 + tx-origin 1 + unchecked-erc20-transfer 1 | 4 (patterns 26, 27, 33, 35) |
| Agglayer (r180) | `docs-archive/agglayer-audit-r180.md` | access-control 9 + cross-function-reentrancy 6 + unprotected-initializer 1 | 4 (patterns 28, 29, 30, 31) |
| Lido (r145) | `docs-archive/lido-lend-audit-r145.md` | access-control 17 + unprotected-initializer 1 | 7 (patterns 34, 36 ×2 findings, 39 ×4 findings; patterns 37 and 38 are deferred r181 items with no live audit finding) |
| **Total** | | | **42** |

The counts match the task's 8/4/10 exactly — verified by re-reading
each doc's detector-results table and each finding's section, and by
re-running the detectors over the fixtures (probe: every fixture
parses, `skipped = 0`, and yields exactly one finding from its
detector before the round-144 narrowings). No doc item turned out not
to be an FP, and no additional FP was found in the three docs.
The round-178 row was added in round 178: the audit dismissed 7
findings, of which 4 carry fixtures (pattern 23 reentrancy ×1,
pattern 24 tx-origin ×2 sites, pattern 25 access-control ×1); the
other 3 (`bridgeERC20To`, `sendMessage`, `relayMessage`
access-control) are permissionless-by-design entries with no
detector change, so they have no fixture — the same treatment as
the round-177 closed findings, which are covered by detector unit
tests, not by this corpus. In round 181 `bridgeERC20To` gained a
fixture (pattern 32, the R7-cross narrowing), so the row now
counts 5; `sendMessage` and `relayMessage` stay
permissionless-by-design with no fixture. The round-179 row was added in round
179: the audit dismissed 15 findings, of which 2 carry fixtures
(pattern 26 unprotected-initializer ×1, pattern 27 tx-origin ×1);
the other 13 (11 access-control permissionless-by-design /
proof-gated entries, 1 unprotected-initializer cross-function
delegation, 1 unchecked-erc20-transfer self-call) are
false positives with no detector change, so they have no fixture
— the same treatment. In round 188 the cross-file delegation
gained a fixture (pattern 35, the `super.initialize()`
delegation across files), so the row now counts 4. The round-180 row was added in round
180: the audit dismissed 16 findings, of which 4 carry fixtures
(pattern 28 unprotected-initializer ×1, patterns 29 and 30
access-control ×1 each, pattern 31 cross-function-reentrancy
×1); the other 12 (7 access-control permissionless-by-design /
proof-gated entries — 6 bridge functions, 1 ERC20 transfer —
and 5 further cross-function-reentrancy sites of the same
one-shot-writer shape as pattern 31) are false positives with
no detector change, so they have no fixture — the same
treatment. The Lido row was added in round 188: the audit
dismissed 18 findings, of which 7 carry fixtures
(pattern 34, `placeExitRequest`'s fresh request id;
pattern 36, `settle` and `fallbackExit` under the V7
loop-bounded narrowing; pattern 39, the four
`_accrueInterest` re-pins as a known limitation);
patterns 37 and 38 are the two deferred r181 items
(a sender-bound payout, a pull in the entry with the
write in the callee) with no live instance in the FP
sweep, so they add patterns but no audit findings.
The other 11 are false positives with no detector change,
so they have no fixture — the same treatment. (The 7
access-control findings that remain on the 118-file FP
sweep after round 190 (bundled records) are a different
count: 3 Merkl `createCampaign` entries deliberately
open and 4 LidoLend entries re-pinning `_accrueInterest`;
`placeExitRequest` closed under the round-190 V9
fresh-key rule once the sweep bundled sibling files,
`settle` / `fallbackExit` closed under the V7
loop-bounded narrowing, and
`SSVStaking.withdrawUnlocked` needs inter-procedural
value-flow into a callee — the sweep counts findings per
detector over the corpus files, not per audit.)

## Verdicts

- **suppressed** — a round-144, round-163, round-175, round-178,
  round-179, round-180, round-181, round-188, or round-190 narrowing in the detector suppresses
  the pattern, and the corpus test asserts 0 findings. 30 patterns
  (3 from round 144, 10 from round 163, 2 from round 175, 2 from
  round 178 — patterns 24 and 25 — 1 from round 179 —
  pattern 26 — 1 from round 180 — pattern 28 — 6 from
  round 181 — patterns 13, 29, 30, 31, 32, 33 — and 4 from
  round 188 — pattern 35, the cross-file delegation, which
  suppresses only with a file index passed in-process or via
  the round-190 record path, plus patterns 36, 37, 38 — V7,
  V8, R7-entry — and 1 from round 190 — pattern 34, the V9
  fresh-key write). The pre-round-181
  text of this line read "20 patterns (… 11 from round 163 …)":
  that count was wrong — round 163 suppressed 10, not 11, so the
  pre-round-181 total was 19 suppressed and 12 known limitation,
  not 20 and 11. Corrected here.
- **known limitation** — the pattern still flags. The narrowing that
  would suppress it would also suppress true positives (the pattern
  is structurally indistinguishable from a real finding), or it would
  need analysis the detector does not do. The corpus test asserts the
  finding STILL EXISTS (exactly one finding, expected detector,
  expected function) so a future change fails loudly. The coordinator
  decides how these are asserted long-term. 9 patterns.


## Detail archive (round 380)

The historical detail sections of this document were moved verbatim to `docs/fp-regression-corpus-v1-detail.md` in the round-380 docs restructuring; this file keeps the current summary above. Open the detail file when a round's own evidence, pins, or metrics are needed.
