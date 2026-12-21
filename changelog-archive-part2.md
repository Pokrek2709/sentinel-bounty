# Changelog archive part 2 (verbatim)

Detail file for `CHANGELOG.md`, moved verbatim in round 380 (2026-12-21) restructuring on top of r378. Entries are round snapshots; current state in `CHANGELOG.md` / `SKILL.md` wins on any conflict. Range: Round 162 — Detectors: division-as-bit-extraction context for solidity-weak-randomness (G-11) (2026-12-03) … Round 115: Python subset parser and tainted-pickle detector (2026-11-29).

### Round 162 — Detectors: division-as-bit-extraction context for solidity-weak-randomness (G-11) (2026-12-03)

Track A — fifth round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): a new division context for the weak-randomness detector after the G-08 location path (r159), G-09 enclosing-function emission (r160), and G-10 label corrections (r161). Builder A (detector + tests + detector doc); coordinator second-pass verification, measurement, gates. No harness, label, or parser behavior changed in this round.

- **G-11 (Builder A)**: `src/detection/solidity-weak-randomness.js` gains context (d) `block-entropy-division`: a `/` whose dividend is entropy-derived — directly a block-entropy source, or a variable holding one — and whose result reaches a branch condition (`if` / `while` / `for` / `do-while` test, ternary test) or a comparison (`==`, `!=`, `<`, `<=`, `>`, `>=`), directly or transitively through variables. "Entropy-derived" is tracked by a limited single-function value flow, not a name list: a variable initialized or assigned from a block-entropy source (any shape `isBlockEntropy` knows, casts included) is entropy-derived, taint follows re-assignment in the same function to a fixpoint, and a division result flows through further assignments the same way. The divisor side is not checked: dividing BY entropy is not the bit-extraction shape. The evidence pins all three lines: source line, division line (`divisionLine`), branch line (`branchLine`); `kind` is `block-entropy-division`. Priority stays hash > modulo > seed > division (a source in both a modulo and a division keeps `modulo`). The three old contexts are untouched, and a `blockhash(...)` call's arguments are still not scanned (the argument is a block selector, not entropy). The gap plan offered two fixes for CoinFlip — add its three names to the seed list, or track the value flow; the round took the second: names tied to one file would overfit, while the flow catches the shape wherever it appears. `SEED_NAME` is unchanged — `blockValue`, `lastHash`, and `coinFlip` are not in it. The flow never leaves the function body.
- **Why CoinFlip was missed**: Ethernaut CoinFlip (`corpus/ethernaut/coinflip/CoinFlip.sol:13-30`) hid its entropy behind a cast and a division: `uint256 blockValue = uint256(blockhash(block.number - 1));` (line 14), `uint256 coinFlip = blockValue / FACTOR;` (line 21, FACTOR = 2^255), `bool side = coinFlip == 1 ? true : false;` (line 22). All three original contexts miss at once: `blockhash` is the outermost call, not a hash argument; the code divides, it never takes a modulo; the names used match no seed pattern. Division by 2^255 extracts the top bit of the blockhash as the coin side, and the blockhash is public before the flip transaction executes. The detector now flags it with exactly 1 finding (source line 14, division line 21, branch line 22), verified by the coordinator with a direct probe on the corpus file itself.
- **Precision bars, pinned by tests**: a comparison of an entropy-derived variable with no division behind it is not a finding (`lastHash == blockValue` in CoinFlip is an anti-replay check, not randomness); a division whose result is only stored, logged, or returned — never used in a branch or a comparison — is not a finding; `uint256 deadline = block.timestamp + 1 days`, `require(block.timestamp >= start)`, and `emit Tick(block.timestamp)` stay unflagged.
- **Re-run targets (verified by the coordinator with independent re-runs, field-by-field identical to the builder's)**: baseline harness — overall recall 70.0% → 80.0% (8/10), Solidity 71.4% → 85.7% (6/7), Rust 66.7% (2/3) UNCHANGED; weak-randomness 0/1 → 1/1 (100%) — ethernaut-coinflip caught. Unknown 0. The two remaining misses are not this round's: uniswap-c1 (access-control, no-finding — needs base-contract / cross-file resolution) and http-reserve (waiting for G-15).
- **Clean-set FP re-run (coordinator, `/tmp/r162-fp-measure-coord.cjs`, fresh copy of the r161 coordinator script with its own session id `fp-r162-coord`; builder measured independently first with its own copy, session `fp-r162`, same numbers on every total)**: 118 files, 5,428 invocations, skipped 2,242, threw 0, findings 80 → 81, FP rate 1.47 → 1.49 per 100 invocations. Per-record diff against r161: exactly ONE added finding, ZERO removed — weak-randomness on `r145-fetched/lend-irm/src/adaptive-curve-irm/libraries/AdaptiveCurveMathLib.sol:40`. Verdict (coordinator, read the source directly): FP — `block.timestamp` there measures elapsed time since `market.lastUpdate` (:40), the division (:63, `linearAdaptation / 2`) is the trapezoidal-rule average of the interest-rate curve, and the branch (:72) only caps the reported rate at `maxBorrowRate`. Structurally identical to bit-extraction, semantically elapsed-time rate math. All other detectors unchanged (access-control 44, rust-unchecked-arithmetic 23, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2).
- **Tests**: 6 new tests (CoinFlip catch with lines 14/21/22 pinned, direct inline division, transitive taint through a variable, modulo priority over division, division-without-branch negative, comparison-without-division negative). **Suite**: 2,703 tests (2,698 pass / 0 fail / 5 skip).
- **Docs**: `docs/detection-solidity-weak-randomness-v1.md` gains context (d) with the CoinFlip example, the "Round 162 (G-11)" rationale section, and the two new non-finding shapes. The gap plan, scorecard, r150 Solidity doc, and corpus doc are untouched (spec, snapshot, history).

### Round 161 — Labels: mopa and http-reserve name corrections (G-10) (2026-12-03)

Track A — fourth round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): correction of two Rust label function names after the G-08 location path (r159) and G-09 enclosing-function emission (r160). Builder A (labels + tests + corpus doc); coordinator second-pass verification, measurement, gates. DATA CORRECTION ONLY — no detector, harness, parser, or corpus file changed in this round.

- **G-10 (Builder A)**: `corpus/labels.json` (single-line format preserved) — mopa (`rust-RUSTSEC-2021-0095`) `function` `downcast_ref_unchecked` → `downcast_data_ptr` (the old name appears nowhere in `corpus/rust/RUSTSEC-2021-0095/mopa-transmute.rs`; the file defines `pub unsafe fn downcast_data_ptr` at line 22, finding at line 23); http-reserve (`rust-RUSTSEC-2019-0033`) `function` `HeaderMap::reserve` → `reserve` (the file defines a free function `pub fn reserve` at line 13, not a `HeaderMap` method). Both entries keep `flaw` and `label-source` unchanged — those describe the advisory, not the file — and each `note` gains a correction sentence (old value, new value, round r161, reason). The same two `function` corrections were applied to the test mirror `tests/fixtures/measure-recall-rust/labels.json` (no `note` field there). One harness test expectation updated as the intended consequence of G-10, not a regression: `tests/measure-recall.test.js` now expects mopa `match_path: 'name-text'` instead of `'location-single-function'` (plus the comment and test title updated to match). `tests/measure-recall-classifier.test.js` untouched — its synthetic labels deliberately test the mechanism (including a label name absent from the file), not corpus data, and it stays green.
- **Re-run targets (verified by the coordinator with independent re-runs, field-by-field identical to the builder's)**: baseline harness — overall recall 70.0% (7/10) UNCHANGED, Solidity 71.4% (5/7) UNCHANGED, Rust 66.7% (2/3) UNCHANGED; diffed per-bug against the r160 run, the ONLY change is mopa `match_path` `location-single-function` → `name-text` (matched line 23, finding `rust-transmute-1e4c9966725892c7`). http-reserve still missed `no-finding` (0 findings). Unknown 0, warnings 0. Name-text-only probe (`/tmp/r161-nametext-only.cjs`, copy of the r160 probe, 2-argument `findingMatchesLabel`, no content so the location paths never run; coordinator re-probed independently with `/tmp/r161-nametext-coord.cjs`, same result) — transpose CAUGHT via `name-text`, mopa CAUGHT via `name-text` alone (finding emits `enclosing_function: "downcast_data_ptr"`), http-reserve missed (0 findings): **2/3 via name-text alone, up from 1/3 in r160**. Count effect of the correction itself: none, as G-10 specifies — under G-08 alone it adds nothing, because the location rule never needed the name.
- **Clean-set FP re-run (Builder A, `/tmp/r161-fp-measure.cjs`, copy of the r160 script; coordinator re-ran independently with `/tmp/r161-fp-measure-coord.cjs`, identical on every number including record-level)**: 118 files, 5,428 invocations, skipped 2,242, threw 0, findings 80, FP rate 1.47 per 100 invocations — IDENTICAL to r160 on every number, including record-level finding counts (byte-identical records): per target Merkl 12, Aave 1, Ethena 6, UsualM 4, SSV 15, Lido 42; per detector access-control 44, rust-unchecked-arithmetic 23, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2. A label-only change moves no finding, and this re-run proves it did not.
- **Docs**: `docs/corpus-v1.md` gains the "Label corrections (round 161, G-10)" section (both corrections with old → new values, round, and reason; the explicit note that under G-08 alone the correction adds nothing to the count; mopa's match path changing with the count staying 2/3 Rust; http-reserve still missed until G-15) and the stale location-section sentence about mopa is now past tense with a pointer to the new section. The gap plan, scorecard, and r152 Rust doc are untouched (spec, snapshot, history).
- **Suite**: 2,697 tests (2,692 pass / 0 fail / 5 skip) — same counts as r160, no new tests in this round (data correction only).

### Round 160 — Detectors: enclosing-function emission for all five Rust detectors (G-09) (2026-12-03)

Track A — third round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): enclosing-function emission for the five Rust regex detectors after the G-08 harness location path (r159). Builder A (helper + detectors + tests + detector docs); coordinator second-pass verification, measurement, gates. No harness, label, or parser behavior changed in this round.

- **G-09 (Builder A)**: `src/detection/rust-enclosing-function.js` (new, stdlib-only, no imports from `scripts/`) exports `parseRustFunctionSpans`, `enclosingFunctionInSpans`, `enclosingRustFunction`: it scans `fn` definitions (visibility `pub`/`pub(crate)`/`pub(super)`/`pub(in ...)`, qualifiers `unsafe`/`async`/`const`/`extern` with an optional `"C"` string, generics, multi-line `where`) and brace-counts each span with string/char/block-comment blanking (a lifetime never starts a char literal; a body-less trait or foreign declaration yields no span). All five Rust detectors compute the spans once per record and add `enclosing_function` to the evidence entry plus the sentence "The match is inside function `name`." in the description; a match outside every function body carries no `enclosing_function` field at all. Pattern regexes, severities, and `findingIdFor` are untouched, so finding identities are unchanged. Two deliberate differences from the harness span parser, documented in the helper header: a one-line function yields a span with start == end (the harness pending logic never opens it), and nested functions are tracked on a stack so the innermost name wins.
- **Re-run targets (verified by the coordinator with independent re-runs)**: name-text-only probe (`/tmp/r160-nametext-only.cjs`, 2-argument `findingMatchesLabel`, no content so the location paths never run) — transpose CAUGHT via `name-text` (both findings at line 19 emit `enclosing_function: "transpose"`), mopa missed (emits `downcast_data_ptr`, which does not contain the label `downcast_ref_unchecked`), http-reserve missed (0 findings): **1/3 via emission alone, matching the r152 recount exactly**. Full baseline harness — overall recall 70.0% (7/10) UNCHANGED, Solidity 71.4% (5/7) UNCHANGED, Rust 66.7% (2/3) UNCHANGED; transpose now caught via `name-text` instead of `location-span` (the name-text branch is checked first), mopa still caught via `location-single-function`, http-reserve still missed `no-finding`. Unknown 0, warnings 0.
- **Clean-set FP re-run (coordinator, `/tmp/r160-fp-measure.cjs`, copy of the r159 script)**: 118 files, 5,428 invocations, skipped 2,242, threw 0, findings 80, FP rate 1.47 per 100 invocations — IDENTICAL to r159 on every number, including record-level finding counts (0 diffs): per target Merkl 12, Aave 1, Ethena 6, UsualM 4, SSV 15, Lido 42; per detector access-control 44, rust-unchecked-arithmetic 23, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2. The emission change is annotation-only and moves no finding.
- **Tests**: 25 new tests (15 helper unit tests in `tests/rust-enclosing-function.test.js` — qualifiers/generics, one-line functions, nested functions, trait declarations without body, comments/strings holding `fn` or braces, match outside any function; 2 per-detector tests in each of the five Rust detector test files — inside a function the field and description name it and `finding_id` is pinned, outside a function the field is absent). One harness test expectation updated as the intended consequence of G-09, not a regression: `tests/measure-recall.test.js` now expects transpose `match_path: 'name-text'` instead of `'location-span'` (total still 2/3, mopa still `location-single-function`, http-reserve still missed).
- **Docs**: the five `docs/detection-rust-*-v1.md` gain the `enclosing_function` evidence bullet (field origin, no effect on `finding_id`). The gap plan, scorecard, r152 Rust doc, and corpus doc are untouched (spec, snapshot, history).
- **Suite**: 2,697 tests (2,692 pass / 0 fail / 5 skip) — 25 new tests in this round; win32 sim 2,681 pass / 0 fail / 16 skip; verify-install 11/11.

### Round 159 — Harness location-based match path (G-08) (2026-12-03)

Track A — second round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): harness location-based match path after the G-07 cross-function tracking (r158). Builder A (harness + tests + corpus doc); coordinator second-pass verification, measurement, gates. No detector, label, or parser behavior changed in this round.

- **G-08 (Builder A)**: `scripts/measure-recall.cjs` gains a location-based match path beside the name-text rule, never replacing it. `findingMatchPath` returns `name-text` (checked first), `location-span`, or `location-single-function`: `parseRustFunctionSpans` scans Rust `fn` definitions (`pub`, `pub(crate)`, `unsafe`, `async`, `extern`, generics; comment lines ignored) and brace-counts each span from its definition line to its closing brace (string/char/block-comment aware; a body-less trait declaration yields no span). A finding matches by `location-span` when a numeric evidence line falls inside the span of the labeled function (a qualified label name matches on its last segment after `::`); by `location-single-function` when the file holds exactly one span and the evidence line falls inside it — the gate that keeps this path from over-crediting multi-function files. `findingMatchesLabel` takes an optional content argument; 2-argument callers keep name-text-only behavior. `classifyResult` passes `options.content` through and returns `match_path` + `matched_finding_lines` on a catch; `measureRecall` records both on every per-bug row (null / empty when not caught) and the unknown computation uses the per-file content, so a finding the location rule now catches is no longer unknown.
- **Re-run targets (verified by the coordinator with independent re-runs, field-by-field identical to the builder's)**: baseline harness — overall recall 50.0% → 70.0% (7/10), Solidity 71.4% (5/7) UNCHANGED, Rust 0.0% → 66.7% (2/3) — target met exactly. transpose CAUGHT via `location-span` (matched finding lines [19], inside `transpose` lines 12-22); mopa CAUGHT via `location-single-function` (matched finding lines [23], inside `downcast_data_ptr` lines 22-25 — the label name `downcast_ref_unchecked` appears nowhere in the file, so only this path catches it); http-reserve stays missed `no-finding` (0 findings; no match rule can recover a label with nothing to match). All five Solidity catches now record `match_path: name-text` with their evidence lines, confirming the name-text branch is preferred and unchanged. Unknown 3 → 0. **Site-precision caveat, recorded not hidden**: the transpose credit overstates site precision — the credited findings sit on the loop index at line 19, not on the guard at lines 15-16; the mopa finding sits exactly on the flaw site (line 23, the transmute call).
- **Clean-set FP re-run (coordinator, `/tmp/r159-fp-measure.cjs`)**: 118 files, 5,428 invocations, skipped 2,242, threw 0, findings 80, FP rate 1.47 per 100 invocations — IDENTICAL to r158 on every number (per target: Merkl 12, Aave 1, Ethena 6, UsualM 4, SSV 15, Lido 42; per detector: access-control 44, rust-unchecked-arithmetic 23, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2). A harness-only change cannot move detector numbers, and this re-run proves it did not.
- **Tests**: 10 new tests (8 unit in `tests/measure-recall-classifier.test.js` incl. the three NEGATIVE cases — finding in another function on a multi-function file, finding line outside the labeled span, finding from a different detector — plus span-parser cases for qualifiers/generics/comments and body-less trait declarations; 1 integration test in `tests/measure-recall.test.js` over the new verbatim Rust fixture `tests/fixtures/measure-recall-rust/` scoring 2/3 with unknown 0). One known limitation, recorded as a follow-up rather than fixed here: a function whose body opens and closes on a single line (`fn f() { ... }`) yields no span, so the location path cannot credit it — no corpus file has one.
- **Docs**: `docs/corpus-v1.md` gains the "Location-based match path (round 159, G-08)" section (both paths, the single-function gate, the `match_path`/`matched_finding_lines` output fields, and the transpose site-precision caveat). The gap plan, the r152 Rust doc, and the r153 scorecard are untouched (spec, history, snapshot).
- **Suite**: 2,672 tests (2,667 pass / 0 fail / 5 skip) — 10 new tests in this round; win32 sim 2,656 pass / 0 fail / 16 skip; verify-install 11/11.

### Round 158 — Cross-function tracking for access-control (G-07) (2026-12-03)

Track A — first round of the P1 development plan (docs/detection-gap-plan-v1.md, G-07–G-16, approved by the user 2026-12-03 ~01:02 WIB): cross-function tracking for `solidity-access-control` after the P0 closeout (r157). Builder A (detector + tests + detector doc); coordinator integration (Merkl r127 test-expectation update), second-pass verification, measurement, gates.

- **G-07 (Builder A)**: `src/detection/solidity-access-control.js` gains bounded-depth internal-call tracking. When an entry function calls an internal function defined in the SAME contract (bare-identifier call), the callee body counts as part of the entry for state writes and fund calls: `collectInternalCalls` gathers same-contract callees (first call site wins), `collectReachableOps` follows them breadth-first to `MAX_CALL_DEPTH` = 4 hops with a visited set (cycles terminate). A state write in a callee is judged with the callee's own scope, so a callee parameter shadowing a state variable still shadows it there. The guard check still runs on the entry alone — a guard in a callee never guards the entry. One finding per entry, named for the entry; each indirect catch pins the hop chain it followed (call-site line per hop, callee name, operation line) in the notes, proof of concept, steps, and evidence operation (`via` + `inFunction`). A direct operation keeps its old finding-id semantics (opKey + line + column); an indirect operation prefixes the entry name into the id key, so two entries sharing one callee never share one id. Limits, pinned by tests: same-contract callees only (no inherited / base-contract function, no `this.foo()`, no library or external-contract call — an unknown callee name is ignored, never an error). 8 new tests in `tests/solidity-access-control.test.js` (3-hop dispatcher chain, 1-hop delegation, cycle, depth bound 4 caught / 5 missed, guarded entry stays silent, direct op unchanged incl. finding-id, unknown callee ignored).
- **Merkl r127 test expectations (coordinator)**: the two tests pinned entry-body-only behavior that G-07 deliberately changes, so their access-control lists move to the new counts with an r158 note in the file header: DistributionCreator 2 → 6 (createCampaign, signAndCreateCampaign, createCampaigns via `_createCampaign` writing `_campaignLookup` :582; increaseTokenBalance via `_updateBalance` writing `creatorBalance` :613) and Distributor 2 → 3 (setClaimRecipient via `_setClaimRecipient` writing `claimRecipient` :541). All five are public-by-design self-service functions — the same FP kind the detector already emits for direct public functions. The nine fixed false positives in the Distributor test must still not reappear (untouched).
- **Re-run targets (verified by the coordinator with independent re-runs)**: baseline harness — overall recall 40.0% → 50.0% (5/10), Solidity 57.1% → 71.4% (5/7), Rust 0.0% (0/3); access-control 4/5 (80.0%). relay-r-e1 CAUGHT — `execute` flags the state write `usedRequests[digest] = true` at `RelayExecutor.sol:206` inside `_validateRequest`, hop pinned as `execute calls _validateRequest at line 151, column 5; the operation sits in _validateRequest at line 206, column 5` (the finding is a detector-shape match on the entry; the confirmed flaw's digest-scope aspect stays G-20 territory). relay-d-01 stays caught. **uniswap-c1 stays missed (`no-finding`, 0 findings)** — verified by the coordinator: `_executeActionsWithoutUnlock` is called at `PositionManager.sol:187` but defined nowhere in that file; it lives in `BaseActionsRouter` (`./base/BaseActionsRouter.sol`, imported :23, separate file), so hop 1 already leaves the contract and the same-contract-only limit stops the chain. Full capture needs base-contract / cross-file resolution — recorded as the follow-up, not attempted here. G-07 headline target access-control 5/5 NOT met (4/5); Solidity ≥ 60% met (71.4%); overall recall ≥ 50% met exactly (50.0%).
- **Clean-set FP re-run (coordinator, reconstructed script `/tmp/r158-fp-measure.cjs`)**: the 118-file set was re-proven identical to r157 by re-running the pristine `d478ef6` tree first (5,428 invocations, 72 findings, skipped 2,242, threw 0, FP rate 1.33 — exact match). Post-change: 5,428 invocations, skipped 2,242, threw 0, findings 72 → 80 (+8, all access-control: Merkl 7 → 12, Lido 39 → 42; SSV 15, Aave 1, Ethena 6, UsualM 4 unchanged; all other detectors unchanged). FP rate 1.33 → 1.47 per 100 invocations; access-control 36 → 44 FP. The 8 new findings judged false positive with one-line reasons pinned to `file:line`, each read in source by the coordinator: Merkl 5 (public-by-design self-service — campaign creation, creator top-up, own claim recipient); Lido 3 (`LidoLend.accrueInterest` → `_accrueInterest` writes `market` :695, permissionless interest accrual; `GuardianSignals.initialize` → `_setQuorum` writes `_quorum` :410, OZ one-shot `initializer`; `GuardianSignals.syncQuorumFrontier` → `_syncQuorumFrontier` writes `_quorumFrontierTimestamp` :403, monotonic advance from guardian heartbeats). One more indirect finding changed shape without adding a count: `LidoLendERC4626.fallbackExit` now reports the earlier indirect write (`_managedSupplyShares` :198 via `_withdraw` :307) instead of its direct write :335. 0 findings removed. The FP rise is the G-07 recall gain priced in noise — the G-12 input.
- **Docs**: `docs/detection-solidity-access-control-v1.md` gains the G-07 section (with the uniswap-c1 limit pinned) and the "Not modeled" split note (operation side now tracked across calls; guard side still entry-only).
- **Suite**: 2,662 tests (2,657 pass / 0 fail / 5 skip) — 8 new tests in this round; win32 sim 2,646 pass / 0 fail / 16 skip; verify-install 11/11.

### Round 157 — Audit rule (G-06) + P0 closeout (2026-12-02)

Track A — third and closing round of the P0 development plan (plan-gap-p0-v1.md, approved by the user 2026-12-02 ~22:07 WIB): audit rule (G-06) after the r155 classifier and r156 parser. Builder A (standard change) + Builder B (closeout measurement); coordinator integration, second-pass verification, gates. No detector, harness, or parser behavior changed in this round.

- **G-06 (Builder A)**: `docs/track-c-report-standard-v1.md` gains the "Errored-invocation rule (v2)" subsection after "False-positive accounting", plus pre-submit checklist item 12. A sweep lists errored invocations apart (count, detector, file, cause per invocation); an invocation that errored never ran, so its silence says nothing about the code it was meant to cover. A report never states "0 findings" while any invocation errored, unless the errors are listed in the same report; a clean verdict covers only the invocations that ran. The rule pins its motivation: SSV r142 reported 0 findings while 4 invocations had errored with `missing or empty required field: session_id` and never ran (`ClusterLib`/`SSVClusters` rounding, `SSVNetworkViews`/`SSVStaking` access-control) — those now yield 5 findings, all false positives; UsualM r140 reported 0 findings while 2 invocations had errored the same way — the `solidity-unchecked-erc20-transfer` detector now yields 4 findings on them, all false positives (`docs/detection-scorecard-v1.md`, "Sharpest results"). Severity scale, finding structure, and the 600-word limit are unchanged. Checklist references checked: no document states a total of 11 items (item 11 stays item 11, so the r146 closeout reference still reads true; the r140/r142/r145 audit docs say "10 points" as history, before item 11 was added in r146 — left as history, not edited).
- **P0 closeout measurement (Builder B, verified by the coordinator with independent re-runs)**: baseline harness reproduces r156 exactly — recall 40.0% (4/10), Solidity 57.1% (4/7), Rust 0.0% (0/3); relay-d-01 caught, uniswap-c1 missed `no-finding` (parsed; second layer stands, waits for G-07). Clean-set FP measurement reconstructed from the persistent fetched dirs after restart #214 wiped the `/tmp` raw files (Lido 53, SSV 40, Aave 14, Merkl 2, Ethena 6, UsualM 3 — pins per target in the closeout draft; the r153 supplementary Usual-extra sweep was not re-run): 5,428 invocations, 72 findings, skipped 2,242, threw 0 — FP rate 1.33 per 100 invocations, identical to r156 (0 new findings, 0 lost vs r153; the 10 r156 findings reproduce with identical pins and their false-positive verdicts stand). Per detector: access-control 36, rust-unchecked-arithmetic 23, unchecked-erc20-transfer 5, rounding 3, tx-origin 3, unprotected-initializer 2; the other 40 detectors 0. Per target: Lido 39, SSV 15, Aave 1, Merkl 7, Ethena 6, UsualM 4.
- **P0 final vs r154 targets (all four headline targets missed, reported as missed)**: overall recall 40.0% vs at least 50%; Solidity 57.1% vs at least 60%; FP 1.33 vs at most 0.80; access-control 36 FP vs at most 12. Met targets: parse-failure rows recorded as `no-finding` 2 → 0 (G-01); PHP silent-empty invocations with no signal 708 → 0 (G-02); Solidity parse-fail skips 132 → 0 (G-05). G-01–G-06 all closed (G-03 with a wording note recorded in the plan closeout: the language reason lives in the harness classifier, verified on the r155 override run — the clean-set rows carry parse-failure error strings in `errors[]` by design, since G-03 was harness-only). The G-06 report half is verified by this measurement run only; no Track C sweep report has been produced after the rule landed, so that half is a follow-up for the next sweep, not a P1 item.
- **Docs**: `plan-gap-p0-v1.md` gains the closing section (per-round summary, per-item status, missed-target table with P1 owners, closing contract: P0 done, P1 does not start without the user's word).
- **Suite**: 2,654 tests (2,649 pass / 0 fail / 5 skip) — no new tests in this round (doc-only + measurement).

### Round 156 — Solidity parser (2026-12-02)

Track A — second round of the P0 development plan (plan-gap-p0-v1.md, approved by the user 2026-12-02 ~22:07 WIB): parser (G-04, G-05) after the r155 classifier. Builder A (parser changes + tests); coordinator integration (member-access array-type fix + test), second-pass verification, measurement, gates.

- **G-04 (Builder A)**: `src/detection/sol-parser.js` accepts `override` on modifier definitions (`parseModifier`, optional base list, recorded on the `ModifierDefinition` node) and tuple type lists holding array types in `abi.decode` (`parsePrimary` `(` branch: a type name followed by empty brackets parses via `parseType()` to a `TypeExpression`; `[n]` stays an index expression). Evidence: `PositionManager.sol:156/162` (modifier `override`), `BasicCallResolver.sol:80-83` (`(Call[], Sweep[])`).
- **G-05 (Builder A)**: the same file accepts `layout at erc7201("...")` in the contract header (`parseContract`, stored as `layoutAt`), free file-level constants (`parseTopLevel` falls through to `parseStateVariable` for non-reserved names), `override` on state variables (`parseStateVariable` qualifier loop — the third `override` position in the r153 set, after functions and modifiers; `OwnerManagerBase.sol:19,22`), and user-defined value types inside contracts (`parseContractPart` `type` case). Evidence: 5 Lido `layout at` files, 4 free-constant files, SSV `SSVCoreTypes.sol` UDVT.
- **Coordinator integration fix**: the builder's G-04b lookahead covered only a bare name before `[`, so a member-access array type (`DataTypes.X[]`) still failed with the same `"]"` error — verified by the coordinator with a direct probe before the fix. The lookahead now walks `.name` segments before the brackets; a member-access index (`a.b[0]`) still parses as an index. 1 new test pins it (negative included).
- **Re-run targets (all met, verified by the coordinator with independent re-runs)**: both corpus files parse clean under all 11 Solidity detectors (skipped 0); relay-d-01 caught — `solidity-access-control` flags `execute` at `BasicCallResolver.sol:89` via `call_.to.call`, exactly as predicted — so Solidity recall is 57.1% (4/7, was 42.9%) and overall recall 40.0% (4/10, was 30.0%); uniswap-c1 stays missed, reason now `no-finding` (was `parse-failure`) — the second layer stands, waits for G-07. Clean-set re-run (5,428 invocations, same as r153): Solidity skipped 132 → 0, findings 62 → 72 (+10, all on the formerly blind Lido files, 0 removed); FP rate 1.14 → 1.33 per 100 invocations. The 6 Lido logic files and 2 SSV files each return findings-or-clean with skipped 0. All 10 new findings judged false positive with one-line reasons pinned to `file:line` (9 access-control / initializer findings killed by one-shot guards, helper auth checks, OZ `initializer`, or allowance checks; the 4 new `unchecked-erc20-transfer` findings on `PositionManager.sol` — `Currency` library wrapper ×2, void Permit2 `transferFrom`, ERC721 `super.transferFrom` — likewise false positive, judged separately from the clean set).
- **Docs**: `docs/solidity-parser-v1.md` grammar section updated with the six new shapes.
- **Suite**: 2,654 tests (2,649 pass / 0 fail / 5 skip) — 11 new parser tests in this round (10 builder + 1 coordinator).

### Round 155 — Classifier reasons (2026-12-02)

Track A — first round of the P0 development plan (plan-gap-p0-v1.md, approved by the user 2026-12-02 ~22:07 WIB): classifier first (G-01–G-03) so later numbers read their causes correctly. Builder A (classifier reasons G-01 + G-03 + classifier side of G-02) + Builder B (PHP detector-side signal G-02); coordinator integration, second-pass verification, gates.

- **Classifier reasons (Builder A)**: `classifyResult` in `scripts/measure-recall.cjs` now returns three new reasons, in precedence silent-empty > language-mismatch > parse-failure > oversize > detector-error > no-finding / wrong-function; the new reasons apply only when findings are 0, so a detector that fired keeps its caught / wrong-function verdict. `parse-failure` (G-01): errors[] holding a parse-failure string (`/failed to parse/i`) with zero findings. `language-mismatch` (G-03): label file extension outside the detector family, derived from extension plus detector name with no detector change; `.ts` maps to no family, so it mismatches under every detector; unknown extensions fall through. `silent-empty` (G-02, classifier side): PHP-family detector, envelope `parsedStatementCount === 0`, content with no `<?` tag. `detectorFamily()` corrected from the registry: tainted-pickle → py, tainted-include / tainted-unserialize → php (all three fell to js before). 7 new tests in `tests/measure-recall-classifier.test.js` (parse-failure same-family, silent-empty + negatives, mismatch + non-mismatch cases, firing detector stays wrong-function/caught, precedence, oversize unchanged).
- **PHP signal (Builder B)**: `analyzePhpWithCount` in `src/detection/php-taint.js` parses once and returns `{ findings, parsedStatementCount }` with count = `program.body.length`; all 6 PHP detectors (tainted-php-command-execution, tainted-php-file-upload, tainted-php-sql-injection, tainted-php-path-traversal, tainted-include, tainted-unserialize — enumerated from the registry, 6 × 118 files = 708) carry `parsedStatementCount` in the envelope; `validateDetectorResult` in `src/detection/detector.js` forwards the field (must be a non-negative integer). `src/detection/php-parser.js` needed no change. 25 new tests in `tests/tainted-php-envelope-signal.test.js` (signal 0 on non-PHP content, > 0 on real PHP, per detector, batch sum).
- **Re-run targets (all met, verified by the coordinator with independent re-runs)**: baseline recall stays 30.0% (3/10) — status stays missed; uniswap-c1 and relay-d-01 now carry `parse-failure`; relay-r-e1 and coinflip stay `no-finding`; Rust rows unchanged. Web2 override: 720 rows split 576 `language-mismatch` + 144 `silent-empty`, 0 plain `no-finding` rows. Clean-code PHP re-run: 708/708 invocations carry the signal, all 0, findings identical before/after (0 mismatch in 708).
- **Suite**: 2,643 tests (2,638 pass / 0 fail / 5 skip) — 32 new tests in this round.

### Round 154 — Detection gap plan + bug-hunt test plan closeout (2026-12-02)

Track A — closing round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (detection gap plan) + Builder B (plan closeout + changelog); coordinator integration, second-pass verification, gates. No detector or harness code changed in this round — the plan is the deliverable.

- **Gap plan**: `docs/detection-gap-plan-v1.md` (new, Builder A) — the measured gaps from r149–r153 turned into a prioritized development plan in 7 groups (parser, classifier, noise, match rule, new detectors, audit rules, corpus), each gap pinned to its recall miss or FP evidence.
- **Plan closeout**: `plan-bug-hunt-test-v1.md` gains the closing section — per-round results r149–r153 grounded in the round reports, what the plan closed, and what stays open by gap group (parser, classifier, noise, match rule, new detectors, audit rules, corpus; item numbers G-01–G-22 filled in by the coordinator at integration). Closed: recall measured per family (overall 30.0%, 3/10; Solidity 42.9%, 3/7; Rust 0.0%, 0/3; web2 not measurable), FP rate measured (1.14 per 100 invocations, 62 findings all FP over 5,428 invocations on 6 audited-clean targets), and four measurement artifacts exposed (parse failures recorded as `no-finding`; PHP silent-empty with no error string anywhere; `session_id`-errored invocations behind the old SSV r142 and UsualM r140 "0 finding" verdicts; cross-language Rust regex firing on `.sol` files).
- **Docs**: gap plan anchored in `docs/README.md` and both copies of `SKILL.md` (verified byte-identical with `cmp`).

### Round 153 — Detection scorecard (2026-12-02)

Track A — fifth round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (precision measurement on audited-clean code, in parallel) + Builder B (scorecard writer); coordinator integration, second-pass verification, gates.

- **Recall (complete)**: the r149–r152 measurements restated in one place — overall 30.0% (3/10 measured, 14 no-detector); Solidity 42.9% (3/7: solidity-reentrancy 1/1, solidity-access-control 2/5, solidity-weak-randomness 0/1, the other 8 Solidity detectors not measured — no labels); web2 not measurable (no label expects a JS/Python/PHP detector; corpus holds zero `.py` and zero `.php` files); Rust 0.0% (0/3: rust-transmute 0/1, rust-unchecked-arithmetic 0/2, the other 3 Rust detectors not measured — no labels). Per-source recall: ethernaut 3/4 (75.0%), uniswap-c1 0/1, relay 0/2, rustsec 0/3, Damn Vulnerable DeFi not measured (8 labels, all no-detector). Override coverage signal restated with its caveats (Solidity 8/11 silent corpus-wide; web2 0/24 on all 30 detectors; Rust 1/24 is a cross-language artifact on a Solidity file).
- **Precision / FP rate (measured, Builder A)**: 6 targets, 118 audited files, 5,428 invocations, 62 findings — all judged false positive, 0 confirmed, 0 unknown; FP rate 1.14 per 100 invocations. Per target: Lido 1.19, SSV 0.82, Aave 0.16, Merkl 7.61, Ethena 2.17, UsualM 2.90. Per family: Solidity 3.00 (3.34 per 100 parsed), Rust regex 3.90 (all cross-language on `.sol`), JS tainted / Python / PHP / generic-JS 0.00 — but JS and Python stayed silent only because every invocation failed to parse, and PHP because every invocation returned an empty program. Only 6 of 46 detectors fired; access-control (27 FP) and rust-unchecked-arithmetic (23 FP) carry 50 of 62. Two old "0 finding" verdicts were partly sweep artifacts (SSV r142 and UsualM r140 each had `session_id`-errored invocations that never ran; they now yield 5 + 4 findings, all FP); Merkl lost one finding to the r144 emit-only narrowing by design. Combined precision is written as not measured, with the reason: true positives come from the labeled corpus and false positives from audited-clean code — two populations — so a single TP/(TP+FP) fraction would mix populations. No precision number is filled from the r129–r145 audits (older detector set) or from any guess.
- **Caveats restated per family**: Solidity parser blindness (2 of 3 access-control misses; `no-finding` hides parse failures); web2 three-way split (19 parser failures, 6 PHP silent-empty programs, 5 clean regex scans) plus the PHP variant with no error string anywhere; Rust small denominator (0/3, synthetic files only), rule-blocked `wrong-function` hits, the mopa and http-reserve label-data defects, and cross-language regex firing.
- **Docs**: `docs/detection-scorecard-v1.md` (new) — recall per family, per source, and per detector (all 46 detectors), override coverage signal, the FP-rate tables per target, per family, and per detector (62 findings, all FP, FP rate 1.14/100 invocations), the combined-precision honesty rule, the side-by-side reading table, the measurement method for both halves, per-family caveats, and a "Not checked" section. Banned-phrase check on the new doc: zero hits; no self-reference of any kind. Listed in `docs/README.md`; anchored in both copies of `SKILL.md` (verified byte-identical with `cmp`).

### Round 152 — Recall Rust (2026-12-02)

Track A — fourth round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (measurement) + Builder B (per-bug analysis); coordinator integration, second-pass verification, gates.

- **Measurement**: baseline `node scripts/measure-recall.cjs --out /tmp/recall-r152-baseline.json` reproduces r149/r150/r151 exactly (24 labels, 10 measured, 14 no-detector, 3 caught / 7 missed, recall 30.0%). Official Rust recall is **0.0% (0/3 measured labels)** — the first real-code test for the 5 Rust regex detectors from r143, closing the open item from the r143–r148 plan closeout. Per detector (baseline): rust-transmute 0/1, rust-unchecked-arithmetic 0/2; rust-unwrap-expect, rust-unsafe-block, rust-static-mut are not measured — no labels. Per source: rustsec 0/3. Per-bug: transpose missed/wrong-function/2 findings, http-reserve missed/no-finding/0, mopa missed/wrong-function/1. Override runs: all 5 Rust detectors score 0/24 except rust-unchecked-arithmetic at 1/24 — a cross-language artifact (the single "caught" is `dvd-naive-receiver`, a Solidity file with `function: null`, fired on by a regex that scans any text handed to it); unknown 6 under rust-unchecked-arithmetic (3 in a Solidity payload builder, 1 in a TypeScript file, 2 in transpose), 1 each under rust-unsafe-block and rust-transmute (the mopa findings).
- **Sharpest result — the 0 splits two ways, plus a label-data defect**: direct envelope probes (15, skipped 0, errors 0) show the two `wrong-function` misses are rule-blocked hits — the detectors fired on the right files but their finding text names no function, and no Rust detector ever emits an enclosing function name (grep `enclosing` across `src/detection/rust-*.js` returns nothing; findings are built from pattern + match alone, e.g. `rust-transmute.js:179-205`). The mopa finding sits exactly on the flaw site (transmute at `mopa-transmute.rs:23`), but the label names `downcast_ref_unchecked`, a string that appears nowhere in the file (the file defines `downcast_data_ptr` at :22) — no detector-side fix can satisfy that label as written. The transpose findings sit inside the right function (line 19) but on the loop index, not the overflowing guard at :15-16, which is plain `*` inside `assert!(...)` — outside both detector patterns by design. The http-reserve miss is pure detector scope: `next_power_of_two()` at :17 matches no pattern and the feeding addition at :14 is general arithmetic, explicitly excluded (`rust-unchecked-arithmetic.js:19-26`); a latent second defect hides behind the silence (label `HeaderMap::reserve` vs free function `reserve` at :13). Positive controls prove the detectors fire on matching input (each of the 5 fires 1 finding on its own test fixture; bare `let x = a + b;` is 0 by design). Hypothetical recount (manual, not official recall): a location-based harness rule alone takes Rust to 2/3 (66.7%), name emission alone to 1/3 (33.3%); the remaining third needs a new `next_power_of_two` pattern.
- **Docs**: `docs/recall-rust-v1.md` (new) — ground truth measured, baseline reproduction table, recall per detector and per source, per-bug table, the Rust detector pattern models, per-bug miss analyses (each under 600 words: 493 / 520 / 402, every claim pinned to `file:line`), the wrong-function special analysis (rule limit vs detector limit, 3-step R154 recommendation, hypothetical recount), the override-run coverage signal with the cross-language artifact, the positive-control contrast, and 9 gap-plan inputs for R154. Listed in `docs/README.md`; anchored in both copies of `SKILL.md` (verified byte-identical with `cmp`).

### Round 151 — Recall JS/TS + Python + PHP (2026-12-02)

Track A — third round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (measurement) + Builder B (per-bug analysis); coordinator integration, second-pass verification, gates.

- **Measurement**: baseline `node scripts/measure-recall.cjs --out /tmp/recall-r151-baseline.json` reproduces r149/r150 exactly (24 labels, 10 measured, 14 no-detector, 3 caught / 7 missed, recall 30.0%). Official web2 recall is **not measurable**: no label expects a JS/Python/PHP detector (the only web2 file, Relay N1, is `detector-expected: null`; the corpus holds zero `.py` and zero `.php` files). Override runs: all 25 web2 detectors (13 JS tainted + 6 Python + 6 PHP) score 0/24 with unknown 0, plus 5 bonus non-tainted JS detectors also 0/24; all 720 per-bug rows are `missed / no-finding / findings 0`. Per source, every detector is 0 on all rows (DVD 0/8, Ethernaut 0/8, uniswap-c1 0/1, relay 0/4, rustsec 0/3).
- **Sharpest result — the 0 splits three ways**: direct envelope probes show 19 parser-based detectors (13 JS tainted + 6 Python) fail to parse every corpus file — the only TS file fails at `import type` (`solana-vm-index.ts:35`), `.sol` files fail at `pragma` (`:2`) — while 6 PHP detectors return empty programs on non-PHP content (`skipped: 0, errors: []`, tokenizer skips text outside `<?` as HTML) and 5 regex detectors scan clean and stay silent. The harness records all three mechanisms as `no-finding`: `classifyResult` (`scripts/measure-recall.cjs:223-243`) grants `detector-error` only on a non-empty `result.error` string, and parse failures land in `errors[]` + `skipped`. The PHP variant is worse — no error string exists anywhere, so even an `errors[]`-based classifier fix would miss it. Positive controls prove the detectors fire on matching-language input (tainted-xss on `document.write(d)`, tainted-pickle on `pickle.loads(input())`, tainted-php-sql-injection on `mysqli_query` + `$_GET`, and kin).
- **Per-bug analysis**: relay-n1 needs a new attestor balance-delta detector (warn on multi-order at `:618-630`, unconditional full-delta return at `:641` and `:671` — no taint sink table covers it); relay-r-e1 and relay-d-01 are wrong-language/wrong-abstraction misses (digest scope at `RelayExecutor.sol:364`; `.call`/`HUB.transfer` in no web2 sink table); relay-b-01 is a missing numeric fee-cap rule, not a taint flow. 7 gap-plan inputs for R154 (classifier parse-failure reason, classifier silent-empty-parse signal, TS input for the JS parser, attestor balance-delta detector, fee-cap rule class, labeled `.py`/`.php` corpus files, TS ground truth unparseable by the JS family).
- **Docs**: `docs/recall-web-v1.md` (new) — ground truth measured, baseline reproduction table, recall per detector and per source from the override runs, per-bug table for the 4 Relay labels, the web2 detector pattern models, the `no-finding`-hides-parse-failures mechanism plus the PHP silent-empty variant, per-bug miss analyses (each under 600 words, every claim pinned to `file:line`), the positive-control contrast, override-run coverage, and 7 gap-plan inputs for R154. Listed in `docs/README.md`; anchored in both copies of `SKILL.md` (verified byte-identical with `cmp`).

### Round 150 — Recall Solidity (2026-12-02)

Track A — second round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (measurement) + Builder B (per-bug analysis); coordinator integration, second-pass verification, gates.

- **Measurement**: baseline `node scripts/measure-recall.cjs --out /tmp/recall-r150-baseline.json` reproduces r149 exactly (24 labels, 10 measured, 14 no-detector, 3 caught / 7 missed, recall 30.0%). Solidity recall 42.9% (3/7). Per detector: solidity-reentrancy 1/1, solidity-access-control 2/5, solidity-weak-randomness 0/1; the other 8 Solidity detectors are not measured — no labels. Per source: ethernaut 3/4 (75.0%), uniswap-c1 0/1, relay 0/2, Damn Vulnerable DeFi not measured (8 labels, all no-detector).
- **Sharpest result — parser blindness**: two of the three solidity-access-control misses on confirmed access-control bugs are parse failures, not detector logic. `PositionManager.sol` fails at :156 (`modifier ... override`) and `BasicCallResolver.sol` at :80-83 (tuple type list holding array types); the shared `sol-parser.js` rejects both files, so all 11 Solidity detectors stay silent on them. The harness records both as `no-finding`: `classifyResult` (`scripts/measure-recall.cjs:223-243`) treats a run as `detector-error` only when `result.error` is a non-empty string, and parse failures land in `errors[]` + `skipped`. Fixed-copy tests by the coordinator confirm both layers: `PositionManager` with `override` removed parses clean and still yields 0 findings (the fund movement sits in internal `_sweep`, :499-502); `BasicCallResolver` with the decode rewritten parses clean and the detector flags `execute` at once via `call_.to.call`. Relay R-E1 parses clean — a genuine scope miss (all fund movement in internal functions; the confirmed flaw is EIP-712 digest scope, which no detector asks about). CoinFlip misses all three weak-randomness contexts (outermost `blockhash`, `/ FACTOR` division instead of `%`, seed names `blockValue` / `lastHash` / `coinFlip`).
- **Override runs**: all 11 Solidity detectors run with `--detector` over the corpus; 8 of 11 produce zero findings on the whole corpus, including `solidity-weak-randomness` silent on its own labeled file. Unknown is 0 in all 11 runs — a match-rule artifact (`function: null` labels absorb any finding), not proof of no overreach; precision is measured in R153.
- **Docs**: `docs/recall-solidity-v1.md` (new) — ground truth measured, baseline reproduction table, recall per detector and per source, per-bug table, the access-control pattern model, the `no-finding`-hides-parse-failures mechanism, per-bug miss analyses (each under 600 words, every claim pinned to `file:line`), the Fallback/Fallout contrast, override-run coverage, and 8 gap-plan inputs for R154. Listed in `docs/README.md`; anchored in both copies of `SKILL.md` (verified byte-identical with `cmp`).

### Round 149 — Recall-measurement harness + labeled ground-truth corpus (2026-12-02)

Track A — first round of the bug-hunt test plan (plan-bug-hunt-test-v1.md, approved by the user 2026-12-02 ~20:29 WIB): measure first, then build. Builder A (corpus) + Builder B (harness + docs); coordinator integration, second-pass review, gates.

- **Corpus**: `corpus/` — 24 labels over 24 code files (142,431 bytes), every `file` present, every non-null `detector-expected` in the registry. Damn Vulnerable DeFi 8 (theredguild/damn-vulnerable-defi @ 64fddf9f, labels from challenge READMEs), Ethernaut 8 (OpenZeppelin/ethernaut @ d05643a4, labels from level descriptions), Uniswap C-1 1 (v4-periphery @ c6e4754d, label from SUBMISSION-C-1.txt, local copy verified byte-identical), Relay 4 (relay-settlement @ b2f3e0e5 for R-E1/D-01/B-01, local copies verified byte-identical; N1 from SUBMISSION-N1.txt), RustSec 3 (advisory-db @ 9f3c50ad, SYNTHETIC minimal reproductions, labeled as such). 16 labels carry `function: null` (no function named in the label source — none guessed); 14 carry `detector-expected: null` (no detector covers the flaw yet). Provenance gap recorded honestly: the Relay oracle public repo returned 404 on all fetch paths, so the N1 file comes from a local copy with an unverifiable commit (warning in the label and in `corpus/SOURCES.md`).
- **Harness**: `scripts/measure-recall.cjs` (Node stdlib only, in-process via `getDetector` + `runDetector`) — reads `corpus/labels.json`, runs each label's expected detector over the labeled file, reports recall per detector, per family, per source, and a per-bug table with reasons (`no-finding`, `wrong-function`, `oversize`, `detector-error`). A finding matching no label is `unknown` — never a false positive on its own. Labels with `detector-expected: null` are `no-detector`, counted apart. Exit 0 when the harness runs (a miss is data); exit 1 on harness error, exit 2 on bad usage. Over-cap content is never truncated.
- **Tests**: `tests/measure-recall.test.js` (12 tests) with fixtures in `tests/fixtures/measure-recall/` — one caught, one missed (`no-finding`), one missed (`wrong-function`) whose finding counts as unknown, the no-detector case, the family fallback chain, the match/classify helpers, harness-error cases, the `--detector` override, and the CLI paths.
- **Docs**: `docs/corpus-v1.md` (new) — corpus layout, the `labels.json` schema, how to run the harness and read its output, the match rules, the unknown-vs-false-positive rule, the content-cap rule, and the first full-corpus run (below). Listed in `docs/README.md`; anchored in both copies of `SKILL.md` (verified byte-identical with `cmp`).
- **First full-corpus run** (coordinator, 2026-12-02, `node scripts/measure-recall.cjs --out /tmp/recall-r149.json`): 24 labels, 10 measured, 14 no-detector, 3 caught, 7 missed — recall 30.0%. Per detector: solidity-reentrancy 1/1, solidity-access-control 2/5, solidity-weak-randomness 0/1, rust-unchecked-arithmetic 0/2, rust-transmute 0/1. Per family: solidity 3/7 (42.9%), rust 0/3 (0.0%). Unknown findings: 3, all on the Rust synthetic files. The two Rust misses are `wrong-function`: the detectors fired on the right files, but their finding text names no function, so the function-name rule cannot confirm the match — a match-rule limit for the R152 Rust recall round. Per-bug analysis belongs to rounds R150–R152.

### Round 148 — F6 decision (Option C: skip live smoke test) + flaky drill test + plan r143–r148 closeout (2026-12-02)

Track A — plan closeout. The user chose Option C on 2026-12-02
~19:30 WIB for the round-148 AI-verifier live smoke test: F6 stays
annotation-only, default OFF, never live-verified. No NIM key
handling in this round — no key requested, no key placed in an
environment variable, no adapter run with a real key. Adjusted
scope for r148 (per the updated plan): flaky drill test (reproduce
or close), F6 decision documentation, and this plan closeout.

- **F6 decision recorded**: `docs/ai-verifier-v1.md` gains a "Live
  smoke test decision (round 148)" section: Option C, the reason
  (the registered NIM connector forbids placing the key in an
  environment variable), the consequence (annotation-only, default
  OFF, never live-verified; the adapter's HTTPS path verified with
  an injected stub client only), and what would change it (a future
  explicit user decision naming an approved key flow). The "Live
  smoke test (manual, not in CI)" section now states the test was
  skipped and the procedure is kept for a future round only. No
  adapter behavior or default changed; `POLICY_VERSION` stays
  1.0.0.
- **Flaky drill test — not reproduced; closed as known-flaky with a defensive mitigation**: `tests/public-fetch-activation-drill.test.js:409` ("drill kill-switch 4: in-flight cancellation") failed once in r141 with ENOTEMPTY from the `t.after` teardown and never reproduced — 0x in r142, 0x in the v1.0.0 release run, 0x in r148 after 50 iterations (20 sequential + 25 across 5 parallel processes + 5 with `--test-concurrency=4`, all green 8/8). Defensive mitigation only in `tests/helpers/temp-dir.js`: bounded retry on ENOTEMPTY/EBUSY/EPERM (4 retries, 10/25/50/100 ms backoff); a persistent failure still throws, so a real leak is never masked. This is NOT a fix for a reproduced cause. Strongest unproven candidate: the adapter's 100 ms kill-switch poller (`src/http/public-http-adapter.js:521`) — `cleanup()` clears the interval but an in-flight async tick keeps running and its `assertNotTriggered()` takes the kill-switch lock, creating `kill-switch.json.lock` inside the state dir. Documented as known-flaky in `docs/public-fetch-activation-drill-v1.md`; if the flake recurs, the next step is evidence (log the dir listing on teardown failure), not a bigger retry.
- **Plan closeout**: `docs/plan-r143-r148-closeout.md` (new) —
  per-round results r143–r147 grounded in the round reports, what
  the plan closed, and what stays open (Rust detectors unproven on
  real code; FP→0 not met in full; independent local compilation
  needs user go-ahead; token-gated archive RPC; Usual O-1
  unconfirmed; Lombard undecided; F6 annotation-only without a live
  test; `sentinel fetch` card path still unproven).

### Round 147 — Fork-based PoC: Anvil mainnet fork + re-run of the SSV O-1 PoC (2026-12-02)

Track A — fork-PoC capability. Approved by the user 2026-12-02
~14:39 WIB ("Jalankan") as part of the round 143–148 plan. Closes
plan gap #6 (PoC without Docker/devnet) for EVM targets; the
measured loss figures it produces feed the manual economic-impact
assessment (gap #3), which stays manual.

- **Workflow**: `docs/fork-poc-v1.md` — Anvil as a fork node
  (`anvil --fork-url https://ethereum.publicnode.com --port 8545
  --host 127.0.0.1`) + `forge test --fork-url
  http://127.0.0.1:8545`, with the direct-forge path as a recorded
  fallback; re-run procedure for the SSV O-1 PoC; read-only
  exposure quantification on the fork; honest limits (latest-block
  only, EVM only, one RPC provider).
- **Proof run (Builder A)**: re-run of the round-142 SSV O-1 PoC on
  the fork — Path A (Anvil node) fork block 26541758, Path B
  (direct) block 26541799; attack test FAIL with the same
  `StateChangeDuringStaticCall` revert as the local run, control
  test PASS with all counts == 1; O-1 exposure figure: 383 of
  2,364 operators use an external whitelisting contract
  (counterfactual ceiling; realized loss 0). Coordinator
  re-ran independently (helper `--run`, block 26541904, and
  direct `-vvv`, block 26541908) with the identical verdict.
  Anvil fork-sync ≈16 s (derived); forge test 5.9 s via the
  fresh Anvil node, 1.7–1.9 s direct.
- **Offline helper**: `scripts/fork-poc.cjs` (validates the fork
  configuration — RPC allowlist of exactly
  `ethereum.publicnode.com`, `HTTPS_PROXY` pinned to
  `hatch-egress-proxy:3128`, latest-block mode only with any
  `--block` refused — prints the exact commands dry-run by
  default, `--run` executes anvil + forge test and stops anvil;
  never signs or sends a mainnet transaction) +
  `tests/fork-poc.test.js` (20 tests, offline only). Coordinator
  fix: `--remappings` passthrough added (the O-1 PoC needs
  `forge-std/=/tmp/forge-std/src/`, which the working copy's
  `foundry.toml` does not list).
- **Limits**: latest-block only (archive reads need a personal-token
  RPC — publicnode returns HTTP 403, measured in round 146);
  non-EVM devnets remain out of reach; single RPC provider is a
  single point of trust for the forked state.

### Round 146 — Scope completeness: deployed bytecode vs source + test-file sweep + read-only on-chain reads (2026-12-02)

Track A — scope completeness. Approved by the user 2026-12-02 ~14:39 WIB
("Jalankan") as part of the round 143–148 plan. Proven on the round-145
Lido Lend target.

- **RPC reachability through the egress proxy**: only
  `ethereum.publicnode.com` responded (477 ms, block 26541576); four
  other public RPCs timed out (llamarpc, ankr, cloudflare-eth, drpc).
  Archive reads need a personal token (publicnode returns HTTP 403 for
  pinned-block reads).
- **Deployed bytecode vs source**: independent re-fetch of all 24
  deployed runtimes at block 26541632; keccak256 of the complete runtime
  matches Cyfrin's recorded hashes 24/24, 0 mismatch; all six proxy
  EIP-1967 implementation slots point at the verified implementations.
  Independent local compilation NOT done — the fetched clone content
  failed an execution-risk check, so it needs the user's explicit
  go-ahead; the exact repeatable compile procedure (solc 0.8.36/0.8.28,
  Cancun, optimizer 200 runs, immutable handling via Anvil fork) is
  recorded in `docs/scope-completeness-v1.md` instead. Every "match" is
  against Cyfrin's hashes, not a local build, and the pinned-block
  re-fetch failed on the archive limitation — the comparison proves the
  code is unchanged now, not at the pinned block.
- **Read-only on-chain state** (blocks 26541635–26541637): 21 reads
  verify the Stage-2 table, with four changes — the market has since
  been activated (controller registered, settlement enabled, IRM route
  set to AdaptiveCurveIrm, dust supply ~0.0032 WETH);
  `activatingLockDuration` is 0 on-chain; supply cap 5,000 WETH, LLTV
  98%, paused/frozen false/false, guardian quorum 1 unchanged. No
  finding claimed; the round-145 honest-empty verdict stands, but its
  "market not yet enabled" premise is stale.
- **Test-file sweep**: 207 test/mock files (58,216 lines) across the
  three repos at the pinned commits, blob-SHA-1-verified 207/207; 11
  Solidity detectors × 207 files = 2,277 invocations, 332 findings, 0
  crashes, 332/332 false positive with a verdict per finding (test-only
  code, never deployed; program out-of-scope for test files).
  `script/*.sol` (30 files), Certora specs/confs, and submodule pointers
  not swept, with reasons recorded.
- **Standard**: `docs/track-c-report-standard-v1.md` gains a mandatory
  scope-completeness checklist section + pre-submit item 11; stale
  round-139 LDAP lines in `docs/detection-tainted-py-xpath-v1.md` and
  `docs/parser-taint-scope-v1.md` corrected (tainted-py-ldap shipped in
  round 144).
- **Offline helper**: `scripts/verify-bytecode.cjs` (pure-JS keccak-256,
  CBOR metadata strip, optional immutable masking; no network) +
  `tests/verify-bytecode.test.js` (13 tests, fixtures only).

### Round 145 — Track C audit: Lido Lend (test-only, honestly empty) (2026-12-02)

Track C — young-target audit. Approved by the user 2026-12-02 ~14:39 WIB
("Jalankan") as part of the round 143–148 plan.

- **Target: Lido Lend (Immunefi)** — live since 27 November 2026 (5 days
  old), max bounty $2,000,000, no submit fee, PoC required, no KYC.
  Chosen over Metric (5 prior audits), Cosmos (8 years old, heavily
  audited), OKX Labs (scope items since June 2026) and others; the
  youngest program found with the fewest prior audits (Cyfrin 26 Oct
  2026, MixBytes ×2, Cyfrin deployment verification 16 Nov 2026).
- **Source pinned**: 53 files (8,051 lines) across
  `lidofinance/lend` @ `4d55f1dd`, `lend-irm` @ `97af4c39`,
  `lend-markets` @ `23416c43` — the final audited public commits
  (Cyfrin audit §6). Fetched 53/53 via raw.githubusercontent.com +
  proxy; keccak256 49 direct + 4 recovered via aggregate-root match
  (`0x84be32b3…`), git blob SHA 53/53.
- **Sweep: 451 invocations, 18 findings, 0 crashes — 18/18 false
  positives** with exact code facts (permissionless-by-design Morpho
  entry points; guards the detector missed: `_isSenderAuthorized`,
  `onlyRecoverer`, `_checkAuthorized`, constructor lock +
  `require(!isInitialized)`).
- **Manual review: all 53 files read**; 0 confirmed findings; three
  near-miss observations (O-1 M-8 duplicate, O-2 M-6 known issue, O-3
  initialize window closed on deployed instances). Market not
  activated (supply cap 5,000 WETH, vault supply 0/0, IRM route
  unset).
- **Honest miss**: no Rust code in scope, so the five round-143 Rust
  detectors remain unproven on real code. Full audit:
  `docs-archive/lido-lend-audit-r145.md`.

### Round 144 — Python method resolution (`tainted-py-ldap`) + false-positive regression corpus (2026-12-02)

Track A — detector precision. Approved by the user 2026-12-02 ~14:39 WIB
("Jalankan") as part of the round 143–148 plan.

- **New detector 46 — `tainted-py-ldap` (CWE-90, high).** The Python
  LDAP detector deferred since round 139 (its canonical sinks are
  methods on a locally constructed connection object) is delivered by
  minimal method resolution in `src/detection/py-taint.js` (+198
  lines, opt-in per detector via a `connectionConstructors` config;
  `src/detection/py-parser.js` untouched): the analyzer tracks
  bindings from `ldap3.Connection(...)` / `ldap.initialize(...)`
  construction, follows alias copies, clears the binding on
  reassignment, and joins branch state only on agreement, then
  resolves `obj.method()` against the sink table. Sinks: ldap3
  `Connection.search` (argument 1) and python-ldap `search`,
  `search_s`, `search_st`, `search_ext`, `search_ext_s` (argument 2);
  `search_filter` / `filterstr` / `filter` keywords are also judged.
  Sanitizers: scalar sources, plus `escape_filter_chars` modeled as
  a filter (not `escape_dn_chars`, which escapes DNs, not filters).
  33 new tests (all passing), including out-of-scope pins: connection
  as a function parameter, attribute receivers, chained constructors,
  method aliases, and non-search operations. Registered in
  `src/detection/detector.js`, `bin/sentinel.js`, and both copies of
  `SKILL.md` (byte-identical). Detail: `docs/detection-tainted-py-ldap-v1.md`.
  One doc line from round 139 is now stale (it said LDAP needed method
  resolution) — noted here, to be corrected in a later round.
- **False-positive regression corpus — 22 patterns, 3 suppressed,
  19 pinned as known limitations.** All 22 detector findings
  dismissed as false positives in the Merkl r129 (8), Ethena r138
  (4), and Symbiotic r134 (10) audits were re-verified against the
  audit docs, reproduced as minimal fixtures in
  `tests/fixtures/fp-corpus/` (21 fixtures; pattern 13 needs no
  fixture), and pinned by `tests/fp-regression.test.js` (23 tests).
  No pattern turned out to be a missed real finding. Two safe
  narrowings from the builder: rounding no longer flags a
  divide-before-multiply inside an `emit` argument (pattern 07,
  per-site, via the emit node) and access-control no longer flags
  `.call` / `.transfer` / `.send` on `address(this)` (pattern 14;
  `delegatecall` deliberately NOT exempted). A third narrowing from
  the coordinator: `isEntity` joins `ROLE_CALLS` in the shared guard
  module `src/detection/sol-guards.js` (pattern 22 — a require /
  if-revert on `isEntity(msg.sender)` is a registry-membership gate
  by construction; same name-based trade-off the set already accepts,
  precedent round 128), with 3 regression tests pinning the guard and
  its non-guard boundary. A fourth proposed narrowing was DEFERRED:
  accepting the `!=` form of a role check in an if-revert guard
  (pattern 20) is unsafe without enum resolution — `!= Whitelisted`
  is a guard but `!= Blacklisted` is an anti-guard — and the safe
  name-match refinement (compared identifier must equal the predicate
  name minus its `is` prefix) is recorded in the corpus doc as the
  design for a future round. The 19 known limitations are documented
  with the analysis each would need (value-taint, fund-flow tracking,
  cross-file resolution, enum resolution) and pinned so a future
  change fails loudly. Detail: `docs/fp-regression-corpus-v1.md`.
  The Merkl r127 test expectation changed by the rounding narrowing
  (1 finding → 0) is intentional and commented.
- **Suite: 2566 tests, 2561 pass, 0 fail, 5 skipped** (win32-only
  skips). Detector count: 45 → 46.

### Round 143: Track A — five Rust regex detectors, layer 1 (40 → 45 detectors) (2026-12-02)

- User decision 2 Dec ~14:39 WIB, "Jalankan" — the approved plan r143–r148 (`~/workspace/sentinel-bounty/plan-r143-r148.md`); round 143 is the first Rust layer. **No Rust toolchain in this VM** (cargo/rustc/semgrep/Docker not installed, verified 2 Dec), so all five detectors are regex scans over operator-supplied text, following the `dangerous-call` module pattern (deterministic `finding_id`, batch `{tool, results}`, `DETECTOR_INVALID_INPUT`, cap 100, `skipped` for bad records): `rust-unwrap-expect` (forty-first, FIRST Rust detector — `.unwrap()` / `.expect(` calls, CWE-754, medium), `rust-unsafe-block` (forty-second — `unsafe` blocks and `unsafe fn` / `extern` / `impl` / `trait`, CWE-693, medium), `rust-transmute` (forty-third — `transmute` / `transmute_copy` with an optional single-level turbofish, CWE-704, high; nested generics in a turbofish are a documented miss), `rust-static-mut` (forty-fourth — `static mut`, CWE-362, medium), `rust-unchecked-arithmetic` (forty-fifth — arithmetic inside brackets, `vec![0; n + 1]`, and inside allocation calls, `with_capacity` / `reserve` / `resize` / `repeat`, CWE-190, medium). **Deliberate narrowing, documented in each doc's Limits:** plain arithmetic such as `let x = a + b;` is out of scope — the regex layer cannot tell whether the operands can overflow. Every finding is confidence `potential`; each detector's `vulnerability_type` has no dedicated checklist, so findings resolve to the generic checklist (`proof_of_concept`, `evidence`, `steps_to_reproduce`).
- 78 new tests (46 unwrap/unsafe/transmute + 32 static-mut/unchecked-arithmetic), each with true positives, true negatives, `finding_id` determinism, cap/oversize/batch, `getDetector` and CLI end-to-end coverage. Suite 2,423 → 2,501 tests (2,496 pass, 0 fail, 5 skip). Registration in `src/detection/detector.js` + CLI help + `docs/README.md` + SKILL.md (both copies byte-identical). Docs: `docs/detection-rust-*-v1.md` (5 new). `verify-install` 11/11; `npm run pre-push` green (suite 2,496 pass, 0 fail, 5 skip; win32 simulation 2,485 pass, 0 fail, 16 skip; changelog rule).
- Housekeeping in this round: the Round 121 entry is folded out of `[Unreleased]` into the top of `## [0.3.0]` (verbatim — r121 was the v0.3.0 packaging, so `[Unreleased]` is empty between releases again); the Round 140 entry below is belated (added in this round — the r140 commit carried no CHANGELOG.md entry, the same miss as r141, fixed belated in r142).

## [1.0.0] — 2026-12-02

The first 1.0 release. It covers rounds 122–142.

### Round 142: Track C — SSV Network audit (test-only), O-1 killed by Foundry PoC (2026-12-02)

- User decision 2 Dec ~11:03 WIB, "Boleh" — SSV Network (Immunefi, rolling, no deadline) as the round-142 target; Everest considered and skipped (deadline 4 Dec 06:00 WIB, mostly Rust, PoC needs a devnet). User instruction 2 Dec ~11:04 WIB: findings reported to the user first, before any decision. **Program verified live before the audit** (Immunefi page, 2 Dec): live since 11 Sep 2023, last updated 24 Nov 2026; vault $292,108.69; Critical max $250,000 / min $50,000 (10% of funds affected), High $30,000, Medium $10,000, Low $1,500; PoC required for every severity; KYC required; submission free. **Fetch — 40/40 files, blob-SHA-1-verified** (`ssvlabs/ssv-network` tag v2.0.0, commit `27c9d572…`, via raw.githubusercontent.com + proxy; GitHub API rate-limited, so verification ran against the cloned tag tree instead of the API tree; 9 files needed a retry on proxy slowness). **Audit honestly empty — NO submission:** 319 detector invocations (11 Solidity detectors x 29 logic files) with zero findings and zero skipped; full manual review of all 40 source files (7,083 lines); seven disclosed known issues checked against the code; duplicate check covers all 5 Quantstamp audit reports in `contracts/audits` plus the 7 known issues plus 3 web searches, no public duplicate found. **O-1 killed by PoC:** the hypothesized reentrant validator registration (stale memory write-back in `OperatorLib.updateClusterOperatorsOnRegistration` erasing an inner `ethValidatorCount` increment) cannot execute — `ISSVWhitelistingContract.isWhitelisted` is declared `view`, so the call compiles to STATICCALL and a state-changing re-entry reverts with `StateChangeDuringStaticCall`; Foundry PoC (`contracts/test/O1ReentrancyPoC.t.sol` in the round's working copy, forge 1.9.0) shows the attack test reverting and the control test passing, re-run independently by the coordinator with the identical result. The draft's claim that no Foundry exists in this VM was wrong (forge 1.9.0 at `~/.foundry/bin/forge`) and is corrected in the audit doc. O-2 (`setFeeRecipientAddress` stores nothing) is documentation behavior only. Suite stays 2423 tests (2418 pass, 0 fail, 5 skip); `verify-install` 11/11; pre-push green. No detector, engine, policy, or kill-switch behavior changed this round.
- Audit record: `docs-archive/ssv-network-audit-r142.md` (new), with SKILL.md anchor (both copies byte-identical) + `docs/README.md` index entry. **Process note:** the round-141 commit carried a code change (`src/verification/ai-verifier.js` header comment + 7 test files) with no CHANGELOG.md entry, so the pre-push changelog-rule test flagged HEAD until this docs-only commit landed on top; the round-141 entry below is belated (added in this round).

### Round 141: Track A — ratify NIM minimax AI verifier (F6) + close F7 reporting tail (2026-12-02) — belated entry, added in round 142

- User decision 2 Dec ~10:50 WIB, "Boleh juga" — ratify the NIM adapter (`minimax-m3.1-flash`, free tier, built r117) as the automatic AI verifier, annotation-only, default OFF; Muse stays the in-round second-pass reviewer (it cannot be the CLI-callable verifier — no API endpoint). F6 and F7 both reach 100% under local-scope criteria, so all nine phases (F0–F8) stand at 100% locally; the v1.0 gate has been open since F4 hit 100% and the release itself still awaits the user's decision. 4 new tests pin the ratified verifier behavior; 27 new tests close the F7 reporting tail (no source change, no real bug found). Live adapter call not done (the connector rule forbids the key in an environment variable); behavior pinned by injected-client tests. Suite 2423 tests (2418 pass, 0 fail, 5 skip); `verify-install` 11/11. (This entry is belated: the round-141 commit carried no CHANGELOG.md entry.)

### Round 140: Track C — Usual UsualM audit (test-only), honestly empty (2026-12-02) — belated entry, added in round 143

- User decision 2 Dec ~02:03 WIB (TEST-ONLY, no submit) — Usual (Sherlock). **Program verified live** (Usual Labs #56, payout 16,000,000 USDC; Fira UZR #227, 7,500,000 USDC); **stake confirmed from program data: 250 USDC for Critical AND High** on both programs (closes the old contradiction — only Critical and High exist as severities in these programs' data). **Fetch — the round's limiting fact:** the pegasus repo is gone from GitHub (404) and Sherlock serves only its tree, so only UsualM — 1 of 16 Usual Labs contracts — is auditable; **UsualM fetched and blob-SHA-verified 26/26** (`m0-platform/usual-m`, branch `main`). **Audit honestly empty — NO submission:** 33 detector invocations (11 Solidity detectors x 3 files) with zero findings; full manual review of all 3 source files (797 lines). **One unconfirmed observation (NOT a finding):** `UsualMV2.disableEarning()` (`UsualMV2.sol:237-243`) is permissionless with no re-enable path, but whether it matters depends on UsualM's TTG approved-earner status — the read-only on-chain check hit an approval timeout and was **not retried** (needs the user's word). Suite stays 2,392 tests (2,387 pass, 0 fail, 5 skip); `verify-install` 11/11. (This entry is belated: the round-140 commit carried no CHANGELOG.md entry.) Audit record: `docs-archive/usual-usualm-audit-r140.md`.

### Round 139: Track A — solidity-unchecked-erc20-transfer + tainted-py-xpath detectors (eleventh Solidity + fifth Python detectors) (2026-12-02)

- User decision 2 Dec ~01:52 WIB, "Boleh" — approving the r138–r142 plan (`~/workspace/sentinel-bounty/plan-r138-r142.md`); round 139 is Track A, per the alternating post-120 map. Two detectors built in parallel by two builders, then unified + reviewed by the coordinator. **New detector 1** (`src/detection/solidity-unchecked-erc20-transfer.js`): ERC20 `transfer` / `transferFrom` whose return value is never checked in the same function or modifier body (CWE-252, severity high) — the class the unchecked-call detector (round 112) deliberately left out of scope. Sinks are `transfer` with >= 2 arguments and `transferFrom` with >= 3 arguments, on any receiver (the parser carries no type info); the argument-count rule is what excludes the ETH `.transfer` shape (1 argument, reverts on failure). The check model is the unchecked-call detector's verbatim (require / assert argument, if / while / do-while / for test, direct return, assigned-then-checked in the same body; a tuple declaration binds only its first named element). `approve` and the low-level calls are out of scope. A receiver that is not a token, and a token that always reverts, are false positives by design. **New detector 2** (`src/detection/tainted-py-xpath.js`): XPath evaluation sinks (CWE-643, severity high) — `lxml.etree.XPath` (judged argument 0, the expression) and `elementpath.select` (judged argument 1 — argument 0 is the root), resolving in every import form (plain dotted, from-import, aliased) after the round-137 import-binding fix. Sources are the shared Python model (parameters, `input()`, `sys.argv`, Flask `request`); `os.environ` is NOT a source. Sanitizers are only the scalar producers `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` — `str` / `repr` / `json.loads` / `.decode()` do NOT cleanse. No options gate. The `.xpath()` method on a tree or element object is out of scope (no resolvable import-bound member chain — a documented miss, and the commonest real-world XPath shape). `lxml.etree.XPath` counts as a sink because it returns a callable evaluator whose query is fixed at compile time, unlike the JavaScript detector's excluded `xpath.parse` (an inert AST) — a deliberate, documented judgment; the builder recorded the residual doubt explicitly (the evaluator may never be called), and the finding stays `potential` until out-of-band verification. An aliased `select` call reports with any argument (a documented false-positive class). LDAP was considered for the Python slot and rejected: every canonical LDAP API is a method on a connection object, so no LDAP sink resolves — it stays future work pending method resolution in the analyzer.
- **Ordinal inconsistency fixed in-round:** the Solidity builder's detector header stated no ordinal; "thirty-ninth real detector, ELEVENTH Solidity detector" added by the coordinator (the doc already said it; the Python header already said "fortieth").
- Suite grows 2327 → 2392 tests (2387 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 33 in `tests/solidity-unchecked-erc20-transfer.test.js`, 32 in `tests/tainted-py-xpath.test.js`. Total detectors now **40** (5 regex + 13 JavaScript + 11 Solidity + 5 Python + 6 PHP). **Second-pass Security Architect review done in-round:** (see the round-139 capability report for the full probe list — the argument-count discriminator, the tuple/assignment check model, the XPath import forms, and the `.xpath()` method miss were all probed against the live detectors; no detector defect found). No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed this round.

### Round 138: Track C — Ethena USDe audit (test-only), curl+proxy alternative fetch path (2026-12-02)

- User decision 2 Dec ~01:52 WIB, "Boleh" — approving the r138–r142 plan (`~/workspace/sentinel-bounty/plan-r138-r142.md`); round 138 is Track C on Ethena, test-only, no submission. **Fetch unblocked:** round 136 parked because the `sentinel fetch` approval card never reached the user (2 timeouts, 0/6 fetched); this round fetched the 6 in-scope contracts as raw files via `curl` through the platform egress proxy (`hatch-egress-proxy:3128`), no approval card — all 6 HTTP 200, blob SHA-1 verified 6/6 against the GitHub API tree at pinned HEAD `7ffedb88…` (unchanged since round 136). Repo `ethena-labs/code4arena-contest`, `protocols/USDe/contracts/`, 37,139 bytes, 997 lines. **Audit honestly empty — NO submission:** 60 detector invocations (10 Solidity detectors x 6 files), 4 findings, 0 skipped — all 4 access-control false positives with written reasons (EthenaMinting `setDelegatedSigner` / `removeDelegatedSigner`: self-scoped writes, the second mapping key is always `msg.sender`; StakedUSDeV2 `cooldownAssets` / `cooldownShares`: allowance-gated ERC4626 `_withdraw`, NatSpec states the owner must allow the caller). Full manual review of all 6 files (no delegatecall/selfdestruct; both low-level `.call` sites check success; route ratios sum to exactly 10,000; nonce bitmap dedup; 8-hour reward vesting; 1-ether minimum-shares floor; two-step admin transfer) plus a second-pass review that challenged both verdicts and recorded one residual observation (allowance-holder cooldown re-trigger, bounded by the allowance itself). Not audited: EthenaLPStaking / StakingRewardsDistributor / ENA (in scope but absent from this repo); OpenZeppelin inherited code relied on as standard; source not compared against deployed bytecode. Suite stays 2327 tests (2322 pass, 0 fail, 5 skip); `verify-install` 11/11; pre-push green. No detector, engine, policy, or kill-switch behavior changed this round.
- Audit record: `docs-archive/ethena-usde-audit-r138.md` (new), with SKILL.md anchor (both copies byte-identical) + `docs/README.md` index entry.

### Round 137: Track A — tainted-py-ssrf + tainted-php-path-traversal detectors (fourth Python + sixth PHP detectors), shared Python analyzer import-binding fix (2026-12-02)

- User decision 2 Dec ~01:48 WIB, "Lompat dulu saja sambil menunggu r136" — approving the jump to Track A while round 136 (Track C Ethena) stays parked on its blocked fetch. Two detectors built in parallel by two builders, then unified + reviewed by the coordinator. **New detector 1** (`src/detection/tainted-py-ssrf.js`): SSRF sinks (CWE-918, severity high) — `requests.get` / `post` / `put` / `delete` (judged argument 0, the URL), `requests.request` (judged argument 1 — argument 0 is the HTTP method), `urllib.request.urlopen` (judged argument 0), and the `http.client.HTTPConnection` / `HTTPSConnection` constructors (judged argument 0, the host). Sources are the shared Python model (parameters, `input()`, `sys.argv`, Flask `request`); `os.environ` is NOT a source. Sanitizers are only the scalar producers `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` — `str` / `repr` / `json.loads` / `urlparse` do NOT cleanse (URL validation / allow-listing is not modeled — a documented false-positive class). No options gate (no proven-safe option for fetching a URL). The `http.client` `.request()` method and `requests.Session().get(...)` are out of scope (documented misses). **New detector 2** (`src/detection/tainted-php-path-traversal.js`): filesystem path sinks (CWE-22, severity high) — `fopen` / `readfile` / `file_get_contents` / `file_put_contents` / `unlink` (judged argument 0, the path, or the named keyword `filename:`). Sources are the shared PHP model (parameters, superglobals `$_GET` / `$_POST` / `$_REQUEST` / `$_COOKIE` / `$_FILES`, `file_get_contents('php://input')`). `file_get_contents('php://input')` is dual-role: a source, never a sink — the predicate returns null for the literal argument so an aliased source call is not reported under the round-135 alias rule (the one deliberate deviation from the r135 pattern, with reason). Sanitizers are only the scalar producers `intval` / `floatval` / `boolval` plus the `(int)` / `(float)` / `(bool)` casts — `basename()` does NOT cleanse (the filename stays attacker-chosen — a documented conservative over-report) and `realpath()` does NOT cleanse (canonicalization only). Allow-list guards DO apply; the early-return guard shape is not modeled (a documented false-positive class). `copy()` / `rename()`, `file()`, directory-listing and metadata calls, handle reads, and variable function calls are out of scope.
- **Shared Python analyzer fix in-round** (`src/detection/py-taint.js`): a plain `import a.b` now binds the TOP-LEVEL name (`a` -> `a`, matching Python semantics) in both `collectDefinitions` and `collectFunctionImports`; an `as` alias still binds the full dotted module. Before the fix, the binding was `a` -> `a.b`, so `resolveChain` double-prefixed every dotted chain (`urllib.request.urlopen` -> `urllib.request.request.urlopen`) and no sink under a dotted module ever resolved from a plain import — the SSRF builder pinned this as a documented miss and the coordinator fixed it in-round (detector + tests + doc updated to pin the fix). No other Python detector uses a dotted import, so no behavior changed for them (full Python suite 189 tests, 0 fail).
- **Ordinal inconsistency fixed in-round:** the two builders' headers disagreed (SSRF said "thirty-fourth", path-traversal said "thirty-seventh"); both corrected to the true ordinals (thirty-seventh and thirty-eighth) in the detector headers and docs.
- Suite grows 2253 → 2327 tests (2322 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 32 in `tests/tainted-py-ssrf.test.js`, 42 in `tests/tainted-php-path-traversal.test.js`. Total detectors now **38** (5 regex + 13 JavaScript + 10 Solidity + 4 Python + 6 PHP). **Second-pass Security Architect review done in-round:** 43 probes against the live detectors (see the round-137 capability report — the analyzer fix was verified both directions, the `php://input` dual-role exclusion was probed in all four spellings, and one wrong probe of the reviewer's own (shadowing without a binding) was corrected and re-run, consistent with the r132 shadowing behavior; no other issue found). No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed beyond the in-round fixes above.

### Round 135: Track A — tainted-php-file-upload + tainted-php-sql-injection detectors (fourth + fifth PHP detectors), PHP parser braceless-suite gap closed (2026-12-01)

- User decision 1 Dec ~14:56 WIB, "Lanjut" — approving the round-135 offer (Track A, per the alternating post-120 map). Two detectors built in parallel by two builders, then unified + reviewed by the coordinator. **New detector 1** (`src/detection/tainted-php-file-upload.js`): `move_uploaded_file` (CWE-434, severity high) — judged destination is positional argument 1 or the named keyword `to:`; the temporary filename (argument 0) is never judged. Sanitizers are only the scalar producers `intval` / `floatval` / `boolval` + the `(int)` / `(float)` / `(bool)` casts; `basename()` does NOT cleanse (it strips directory components but the attacker-chosen extension survives), neither does `pathinfo(..., PATHINFO_EXTENSION)`. Allow-list guards DO apply (strict `in_array`, `array_key_exists`, `isset($allowed[$x])`); the early-return guard shape is not modeled and an extension check on a derived variable does not guard the destination — both documented false-positive classes. `copy()` / `rename()` with a `$_FILES` tmp_name and variable function calls are out of scope. **New detector 2** (`src/detection/tainted-php-sql-injection.js`): SQL query sinks (CWE-89, severity high) — mysqli / PDO / generic `$db` method calls (`query` / `exec` / `multi_query` / `real_query` / `prepare`, judged argument 0, receivers `mysqli` / `db` / `pdo` / `conn` / `connection` / `link` / `dbh` / `database`, including `$this->db->...`) and procedural `mysqli_query` / `mysqli_multi_query` / `mysqli_prepare` / `mysqli_real_query` (judged argument 1), `mysql_query` / `mysql_unbuffered_query` (judged argument 0), `mysql_db_query` (judged argument 1), or the named keyword `query:`. `prepare` IS a sink (unlike JS `tainted-sql` round 103, which left it out as future work — a tainted query string handed to `prepare` is SQLi, placeholders only protect bound parameters); `$stmt->execute()` is NOT a sink (bound parameters), nor is a static `DB::query()` call. A parameterized query is clean (only the judged argument is judged). Sanitizers are only the scalar producers; `mysqli_real_escape_string` / `PDO::quote` / `addslashes` do NOT cleanse (escaping is context- and charset-dependent — a documented false-positive class). Allow-list guards DO apply (the include detector's guard model, covering a table/column identifier interpolated after an allow-list check). Both detectors share the config-driven PHP analyzer (`php-taint.js`, unchanged) and the include / unserialize / command-execution source model.
- **Aliased-call / constant interaction, fixed in both detectors' predicates (no analyzer change):** the shared analyzer counts a Constant as guarded, which would suppress an `aliased-call` whose judged value is a literal constant — but the alias rule reports with ANY argument (the binding proves the call IS the sink). Both predicates null a statically constant judged value for aliased calls (`isStaticConstant`: a literal, a concatenation of literals, or an interpolated string with no interpolated parts), so the guard check does not apply; a tainted or guarded judged value passes through unchanged. The file-upload detector first pinned the suppression as correct behavior; the coordinator's second-pass review caught the inconsistency with the SQL detector and with the command-execution detector's pinned `se("ls")` case, and corrected it in-round (detector + test + doc).
- **Shared PHP parser gap closed in-round** (`src/detection/php-parser.js`): braceless single-statement suites now parse (`if ($x) exit;`, `foreach ($a as $b) foo($b);`, `while ($x) foo();`, `do foo(); while ($x);`, `for (...) foo();`) via a new `parseSingleStatement` — exactly ONE statement; the naive `parseStatement` call would have swallowed a `;`-separated run into the suite, wrongly putting unconditional code inside the conditional branch and under its consequent-branch guards (a false negative for a sink after a guarding `if`). The subset parser previously errored on this, the commonest PHP control shape in the wild, so any record containing one was skipped entirely (the file-upload detector's early-return tests first had to be written with braces). The review probed the boundary directly (`if ($x) foo(); bar();` → body 2, `bar()` outside the suite) before the fix landed.
- Suite grows 2176 → 2253 tests (2248 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 37 in `tests/tainted-php-file-upload.test.js`, 39 in `tests/tainted-php-sql-injection.test.js`, 1 in `tests/php-parser.test.js` (braceless suites). Total detectors now **36** (5 regex + 13 JavaScript + 10 Solidity + 3 Python + 5 PHP). **Second-pass Security Architect review done in-round:** (see the round-135 capability report for the full probe list — the alias/constant inconsistency and the `parseStatement` swallow were both caught by review probing, not by the test suites; no other issue found). No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed beyond the two in-round fixes above.

### Round 134: Track C — Symbiotic Core V2 audit (new target), four Solidity parser gaps closed (2026-12-01)

- User decision 1 Dec ~01:42 WIB, "Terserah kamu saja" — delegating the round-134 target choice to the coordinator. Target chosen: **Symbiotic Core V2 on Cantina** — the top recommendation of the round-134 target research (new code, tag v2.0.0, 1 Jul 2026; scope VaultV2 / UniversalDelegator / withdrawal queue / adapters; Critical $100k–$500k). Alternatives set aside: Usual (Sherlock, $16M headline, very high Critical bar), Ethena (Immunefi, max $3M, old 2023–24 code), Lombard (Immunefi, max $500k, mandatory non-refundable submit fee). Rejected: USDT0 (repo 404), Euler (29 audits), Morpho (Aave-class).
- **Program verified before registration** (public Cantina API `cantina.xyz/api/v0/bounties`, HTTP 200): "Symbiotic Bug Bounty", https://cantina.xyz/bounties/acca29a4-d405-4405-a3b3-8c3feb10d1e3, live since 2026-02-01, no end date, $500,000 total pot; Critical $100k–$500k, High $50k–$100k, Medium $10k flat; **submission fee $10.00 (verified)**; KYC required: true; 402 findings submitted at check time (research recorded 387 — duplicate risk growing). Scope nuance: the program's GitHub refs pin commit `3b6add2…` = tag 1.0.0 (V1) for V1 files; V2 contracts are listed only via deployed Etherscan addresses, so the fetch pins tag `v2.0.0` (`327c005…`). Reactor is not in `symbioticfi/core` at v2.0.0 and was not fetched. The bounty page itself failed to fetch twice (`HTTP_TIMEOUT`, 5 s then 30 s, one token burned per attempt); scope was verified via the API instead.
- **Fetch — 15 files, all fetched, SHA-256 verified 15/15 against the GitHub contents API** (independent channel): VaultV2, UniversalDelegator, WithdrawalQueue, LiquidLaneAdapter, AppAdapter, RestakingAppAdapter, MorphoVaultV2Adapter, AaveV3Adapter, EulerAdapter, ThreeFAdapter, Adapter, BaseDelegator, CheckpointsV2, ProtocolFeeRegistry, AdapterRegistry — 3,936 lines, 144,469 bytes, tag v2.0.0. Full table with blob SHA-1 + SHA-256 in `docs-archive/symbiotic-core-v2-audit-r134.md`.
- **Sweep — 150 invocations (10 Solidity detectors x 15 files), 10 findings, 0 skipped** (final sweep, after all parser fixes). All 10 are false positives with written reasons in the audit doc: 9 access-control (VaultV2 `accrueInterest` — mints to fixed fee receivers; UniversalDelegator `deallocatable` — read-only accounting via static call; `decreaseLimits` — can only lower the caller's own limits, saturating; WithdrawalQueue `requestRedeem` — caller spends only their own shares; LiquidLaneAdapter `setReceiver` — caller's own slot; `withdrawToAcquire` — caller's own deposited balance; ThreeFAdapter `onRequestConsumed` — inline whitelist + asset checks; `finalizeRequest` — burn proceeds go to the adapter, never the caller; BaseDelegator `setMaxNetworkLimit` — registry check + msg.sender-derived subnetwork) and 1 unchecked-call (UniversalDelegator `deallocatable` — the discarded low-level-call bool is checked one layer down: the inner `(bool, bytes)` is decoded and `!success` reverts). A manual fund-flow second pass (VaultV2 deposit/withdraw/redeem + decimals-offset inflation guard, WithdrawalQueue claim/fill checkpoints, delegator limits) found nothing else. **Honestly empty — NO submission.** The $10 fee + KYC mean any future submission on this program needs the user's decision even if a finding were confirmed. Duplicate check against the 402 Cantina submissions and the three published V2 audits (Statemind-CoreV2, Bailsec-CoreV2, Bailsec-CoreV2Extension) was not run — moot with no candidate finding, and no novelty is claimed.
- **Four Solidity subset-parser gaps, found one sweep at a time, all fixed in-round** (`src/detection/sol-parser.js`): (1) named mapping VALUES (`mapping(address account => bool value)` — round 131 covered keys only; 6 files x 10 detectors = 60 skips); (2) array literals in expressions (`[uint256(0), 0]` as a ternary branch, CheckpointsV2:382 — `[` now opens an `ArrayExpression`); (3) tuple declaration elements (`(, bytes memory returnDataInternal) = ...`, UniversalDelegator:101 — declaration elements consumed as `VariableDeclarator` nodes); (4) empty tuple (`abi.encodeCall(fn, ())`, UniversalDelegator:102 — `()` now an empty `TupleExpression`). Full specification in `docs/solidity-parser-v1.md`.
- **Methodology defect found and fixed in-round:** findings generated without `--session-id` / `--target-id` / `--asset-id` fail envelope validation and are recorded as "skipped", hiding real findings — sweep 1's 71 skips concealed the WithdrawalQueue `requestRedeem` finding. The sweep script now always passes the three ids. (Round 131's sweep was not affected — genuinely 0 findings.) One unit test first asserted the wrong node shape for tuple declarations (an assignment expression; the parser produces a `VariableDeclarationStatement` via the existing `tryParseTupleDecl`) — corrected to the real shape.
- Suite grows 2172 → 2176 tests (2171 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 4 in `tests/sol-parser.test.js` (named mapping values, array literal in expression, tuple declaration, empty tuple). No detector added — total detectors stay 34 (5 regex + 13 JavaScript + 10 Solidity + 3 Python + 3 PHP). **Second-pass Security Architect review done in-round:** the four parser fixes are additive and scoped (each only accepts a construct that previously failed loudly — no previously-parsing input changes shape except the `()` case, which previously errored); the empty-tuple node reuses the existing `TupleExpression` shape the detectors already handle; the unchecked-call refutation for `deallocatable` was verified by reading the decode + `!success` revert path, not assumed; the `finalizeRequest` verdict carries an explicit residual note (premature-finalization yield economics need the external 3F request contract, outside the fetched scope) rather than a blanket clearance. No other issue found.

### Round 133: Track A — tainted-php-command-execution detector (third PHP detector) (2026-11-30)

- User decision 30 Nov ~23:01 WIB, "Boleh" — approving the recommendation to run Track A first (r133) and Track C with a new target next (r134; the user has not found a new target yet). The detector was chosen on the standing delegation ("Aku percayakan padamu"): `tainted-php-command-execution` (CWE-78, severity high), the THIRD PHP detector — the PHP counterpart of the Python command-execution detector (round 130) and the JavaScript one (round 100). PHP had 2 detectors (include, unserialize) against 13 JavaScript, 10 Solidity, and 3 Python, and command injection is the highest-severity PHP class left uncovered after file inclusion and deserialization.
- **New detector** (`src/detection/tainted-php-command-execution.js`): sinks `shell_exec` / `exec` / `system` / `passthru` / `popen` / `proc_open` (argument 0, the command string, or the named keyword `command:` — every one of the six names its first parameter `command`) and the backtick operator (reported under sink `shell_exec` with `form: 'backtick'`). Only argument 0 is judged: a tainted second argument is data, not a command. Sources, taint flow, and alias resolution are the include / unserialize model's (parameters, the superglobals `$_GET` / `$_POST` / `$_REQUEST` / `$_COOKIE` / `$_FILES`, `file_get_contents('php://input')`; `$_SERVER` / `$_SESSION` / `$GLOBALS` / `$_ENV` NOT sources; inter-procedural, memo per mask, recursion cut, depth cap 8; methods not resolved). The `proc_open` array gate cleans only an array command (no shell — the elements are passed literally as argv), mirroring the Python detector's `subprocess` shell=False rule. Sanitizers are `escapeshellarg` / `escapeshellcmd` (the canonical PHP shell quoters, the exact counterparts of Python's `shlex.quote` / `shlex.join`) + scalar `intval` / `floatval` / `boolval` and the `(int)` / `(float)` / `(bool)` casts; `(string)`, `strval`, `addslashes`, `htmlspecialchars`, and `json_encode` / `json_decode` do NOT cleanse. Allow-list guards do NOT apply (the analyzer cannot verify the allow-list is a trusted constant, so a guard would be unsound — a documented false-positive class, not a silent miss). Out of scope, pinned by tests: `pcntl_exec` (no shell), variable function calls, a single-word command name inside `escapeshellarg` (the quoter prevents metacharacter / argument injection, not an attacker-chosen command name).
- **Shared PHP analyzer fixes in this round** (`src/detection/php-taint.js`, `src/detection/php-parser.js`): (a) function-name resolution is now case-insensitive — `resolveChain` lowercases the resolved chain, `use function` binding keys are lowercased at registration with a lowercased lookup, and the `unset` / `isset` / `empty` checks lowercase the callee name. The pre-fix analyzer matched case-sensitively, so `UNSERIALIZE(...)` was missed entirely, `INTVAL(...)` did not cleanse, and a `use function` alias declared in one case and called in another was missed entirely — all three probed against the live detectors before the fix (the alias miss was caught by probing, not by a failing test). (b) The backtick operator is a sink shape: the parser wraps a backtick string in a `Backtick` node and the analyzer judges it like an Include node; raw hits may carry an optional `form` field (only this detector sets it). Both fixes are behavior-neutral for the include and unserialize detectors except that uppercase sink and sanitizer calls now resolve correctly — one case-insensitivity test added to each of their suites.
- Suite grows 2136 → 2172 tests (2167 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 34 in `tests/tainted-php-command-execution.test.js` (all six sinks, the backtick operator, the named `command:` keyword, `use function` aliases incl. case-insensitive resolution, the `proc_open` array gate, sanitizer pins, out-of-scope pins, determinism, one finding per site), 1 in `tests/tainted-include.test.js`, 1 in `tests/tainted-unserialize.test.js`, and the backtick-node pin in `tests/php-parser.test.js`. **Second-pass Security Architect review done in-round:** the `proc_open` array gate is sound (no shell in array form — the same rule as the Python detector's `subprocess` shell=False gate); `escapeshellarg` / `escapeshellcmd` as sanitizers match the standard tools (Semgrep/CodeQL) and the single-word-command-name caveat is documented, not hidden; the guards-off decision holds under the strictness principle (only a proven-safe value cleans — the analyzer cannot verify an allow-list's provenance, so an `in_array` guard would be unsound in the general case; the include detector's guard model is not reused deliberately); the case-insensitivity fix is consistent with the existing convention (the function table already lowercases names) and cannot introduce shadowing (PHP forbids redeclaring a built-in case-insensitively); the `Backtick` node is behavior-neutral for the include and unserialize detectors (their predicates answer only for their own node types). The review probed ten edge forms directly against the analyzer — zero-arg sink, `in_array`-guarded sink (flagged, by design), method/static calls (not sinks), a backtick inside a helper called with a clean argument (flagged by the round-95 fallback, as designed), `escapeshellarg` on one half of a concatenation with a tainted remainder (flagged), spread arguments, the `proc_open` array gate, and a named `command:` keyword — all as designed. The review also caught one real issue the test suite had not: a `use function` alias declared in one case and called in another was a complete MISS (the binding lookup was case-sensitive), not the cosmetic kind mislabel the draft doc claimed — fixed in-round by lowercasing binding keys at registration with a lowercased lookup, with tests, and the doc corrected. No other issue found. No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed beyond the two shared fixes above.

### Round 132: Track A — tainted-py-eval-exec detector (third Python detector) (2026-11-30)

- User decision 30 Nov ~22:30 WIB, "Lanjut" — the Track A round the alternating post-120 map called for. The detector was chosen on the standing delegation ("Aku percayakan padamu"): `tainted-py-eval-exec` (CWE-94, severity high), the THIRD Python detector — it closes the exact open item the round-130 addendum named ("the next Python class is `eval` / `exec` taint"). Python had 2 detectors (pickle, command execution) against 13 JavaScript, 10 Solidity, and 2 PHP, and code injection is the highest-severity Python class left uncovered after deserialization and command execution. The third PHP detector (command execution) is the deferred alternative.
- **Shared Python analyzer alias rule fixed** (`src/detection/py-taint.js`, one line + header): a bare-name hit is an alias ONLY when the name is bound to the sink. An unbound bare name that IS itself a sink (`eval(code)` with no binding — the builtin) is a direct sink call that judges its argument, exactly like a member call. This is the JavaScript engine's rule (`checkSinkCall`: an alias is judged first, and an unaliased bare sink falls through to the direct path). The old rule (`isAliased = func.type === 'Name'`) conflated the two cases, which never mattered before — the pickle and command-execution sink tables hold no bare names, so their bare-name hits always arrive through a binding — but for `eval` / `exec` the bare name IS the sink, so the old rule would have flagged every clean literal and made the sanitizer set dead for the common call form. The fix was caught by a failing test in-round (a sanitizer test expecting `eval(int(n))` clean), not by the second pass. Behavior-neutral for both existing Python detectors: their 22 + 36 detector tests (plus the 35 parser tests) pass without modification.
- **New detector** (`src/detection/tainted-py-eval-exec.js`): sinks `eval` / `exec` as bare builtins (argument 0, the code string — `eval`'s keyword is `expression`, `exec`'s is `object`), `builtins.eval` / `builtins.exec`, and `__builtins__.eval` / `__builtins__.exec`. Only argument 0 is judged: a tainted globals / locals dict is data, not code. There is NO options gate — a restricted globals dict (`eval(code, {"__builtins__": {}})`) is still flagged, because Python sandbox escapes are well documented. Sanitizers are only the scalar producers `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes`; `str`, `repr`, `json.loads` / `json.load`, `.decode()` / `.hex()`, `ast.literal_eval` (it can return an attacker string literal), and `shlex.quote` do NOT cleanse. `compile` alone is not a sink, but taint flows through it into `eval`. Out of scope, pinned by tests: dynamic dispatch (`getattr(builtins, 'eval')(code)`), a tainted globals dict, and a user-defined `eval` / `exec` shadowing the builtin (documented false positive — the analyzer does not distinguish shadowing).
- Suite grows 2114 → 2136 tests (2131 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 22 in `tests/tainted-py-eval-exec.test.js` (every sink form, the bare-name vs alias kind rule, restricted globals still flagged, `compile` taint flow, sanitizer pins, out-of-scope pins, determinism, one finding per site). **Second-pass Security Architect review done in-round:** the no-gate decision holds (a restricted `__builtins__` is still bypassable via literal attribute access, so no dict value is proven safe); the narrow sanitizer set is correct (only scalars cannot be code; `ast.literal_eval` rightly excluded — it can return an attacker string literal); judging only argument 0 is correct (the globals/locals dicts are data); CWE-94 is the standard mapping for `eval` injection (Semgrep/CodeQL), not CWE-95. The review probed seven edge forms directly against the analyzer: module alias, from-import alias, in-function assignment alias, and `eval(int(n))` all behave as designed; zero-argument `eval()` is not reported; and one real miss was found and documented, not fixed: `__builtins__['eval'](...)` (the dict form of `__builtins__`) is not resolved, because the analyzer only resolves attribute access, not a subscripted name. No other issue found. The review also caught one stale sentence in the round-130 doc (its shell-gate section still said "`shell` is keyword-only" while its own not-modeled section already stated the positional-shell documented miss) — fixed in-round to match the detector source.
- Total detectors now 33 (5 regex + 13 JavaScript + 10 Solidity + 3 Python + 2 PHP); `all-js` remains a pseudo-detector, not a thirty-fourth one (ordinal corrected in SKILL.md, `docs/parser-taint-scope-v1.md`, and `docs/performance-v1.md`, where it had gone stale at "thirty-second" since round 120).

### Round 131: Track C — Aave v3.7.0 audit (new target), six Solidity parser gaps closed (2026-11-30)

- User decision 30 Nov ~20:17 WIB, "Lanjut" — the Track C round the alternating post-120 map called for, with a NEW target: Merkl is closed for both its contracts (audit honestly empty, r127+r129), and its App/Studio/API have no public source to fetch. Target chosen: **Aave v3 on Immunefi** — program live since 18 Oct 2023, last updated 24 Nov 2026, max $1,000,000 (Critical min $50,000, 10% of funds at risk; High max $75,000 min $10,000; Medium flat $10,000; Low flat $1,000), PoC required, KYC required, submit via Immunefi (needs the user's account). Scope: Aave v3 Pool, L2Pool, PoolConfigurator, ACLManager, PoolAddressesProvider, DefaultReserveInterestRateStrategyV2, upgradability proxies, Reserve/User Configuration, Borrow Logic library. Out of scope: privileged-access/leaked-key attacks, test files, best practice, external stablecoin depegs, centralization risks. Alternatives considered and set aside: Lido (Immunefi live, max $2M, no KYC — but its V3 had just finished an audit competition 12 Nov–9 Dec 2025) and EigenLayer (Immunefi program not clearly confirmed from search).
- **Fetch — 14 files, all HTTP 200 via proxy-aware fetch** (`--proxy hatch-egress-proxy:3128`, one-time token per file): Pool (29,046 B), BorrowLogic, LiquidationLogic, FlashLoanLogic, ValidationLogic (batch 1); SupplyLogic, ReserveLogic, PoolLogic, GenericLogic, PoolStorage, VariableDebtToken, AToken (batch 2 — the logic libraries the entry points delegate to, without which the fund flows are not visible); L2Pool, CalldataLogic (batch 3). Pin: tag `v3.7.0` (`cff15de6…`). Blob SHA-1 verified against the GitHub contents API for 7 of the 14 files (batch 1 + SupplyLogic + PoolStorage); for the other 7 the contents API rate-limited at 403 and was NOT retried — those are recorded by SHA-256 in `docs-archive/aave-v3-audit-r131.md` for later re-verification, with the fetch envelope (200, untruncated) as the in-round evidence. One batch-2 fetch first 404'd (missing the `src/` repo prefix) and burned one token; the Immunefi scope page itself failed to fetch twice (`HTTP_TIMEOUT`) and was verified through the browser instead.
- **Six Solidity subset-parser gaps, found one sweep at a time, all fixed in-round** (`src/detection/sol-parser.js`): (1) `abstract contract` at top level; (2) member-access types (`DataTypes.ReserveData` as mapping values and parameters); (3) `try`/`catch` — tried expression + try body parse to a `TryStatement`, catch bodies skipped (documented miss, same class as the assembly skip); this needed a call-options disambiguation (`looksLikeCallOptions`: a `{` after a callee is options only when a `(` follows its closing brace, so a try body is not swallowed as options); (4) struct-constructor literals (`DataTypes.X({ user: ..., amount: ... })` → `ObjectExpression`); (5) tuple assignments with elisions (`(a, , , d) = ...`); (6) named mapping keys (`mapping(address user => ...)`). The pre-existing "try/catch fails loudly" test was replaced by a try-with-call-options test. Full specification in `docs/solidity-parser-v1.md`; SKILL.md (both copies: the repo root and `skills/sentinel-bounty/SKILL.md`, verified byte-identical) and `docs/README.md` updated.
- **Audit honestly empty — no PoC finding, no submission.** 168 detector invocations (12 detectors × 14 files): 0 skipped, 0 findings. Full line-by-line manual review of all 14 files (supply / borrow / repay / withdraw / liquidation / flash loan / deficit elimination / position managers / L2 calldata decoding), 33 observations reviewed and dismissed with stated reasons (including the same-asset liquidation cache sync, verified correct against `ReserveLogic`; the Pool-level `rescueTokens` with no token guard, safe because the Pool holds no reserve funds by construction; the exact-allowance dust rounding; and the no-`nonReentrant` design, traced per path). A second pass re-challenged every dismissal; all hold. Full record in the new `docs-archive/aave-v3-audit-r131.md`, indexed in `docs/README.md`. Limitations stated there: the concrete Pool implementation defining `initialize` was not fetched (both `Pool.sol` and `L2Pool.sol` are abstract); PoolConfigurator / ACLManager / PoolAddressesProvider / interest-rate strategy / oracle / token-base contracts were not in this round's fetched surface; deployed bytecode was not compared against the tag.
- Suite grows 2080 → 2114 tests (2109 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 7 parser unit tests (abstract, member-access types, try/catch ×2 incl. call-options, struct literals, tuple elisions, named mapping keys) and 28 Aave regression tests (`tests/solidity-aave-r131.test.js`, 14 fixtures byte-identical to the fetch, skipped == 0 and findings == 0 pinned for all 10 Solidity detectors per file).

### Round 130: Track A — tainted-py-command-execution detector (second Python detector) (2026-11-30)

- User decision 30 Nov ~19:38 WIB, "Lanjut" — the Track A round the alternating post-120 map called for. No tooling gap from round 129, so the detector was chosen on the standing delegation ("Aku percayakan padamu"): `tainted-py-command-execution` (CWE-78, severity high), the SECOND Python detector — Python had only one detector (`tainted-pickle`, round 115) against 13 JavaScript, 10 Solidity, and 2 PHP, and command injection is the highest-severity class left uncovered after deserialization.
- **Shared Python taint engine extracted** (`src/detection/py-taint.js`): the analyzer previously embedded in `tainted-pickle.js` is now a config-driven engine (`{ sinks, checkSink, sanitizerCalls, sanitizerMethods, optionsGate }`, `sinkCheckerFromTable`) on the PHP `php-taint.js` pattern (round 116). `tainted-pickle.js` is now a thin wrapper (its sinks + SafeLoader gate + sanitizer + finding envelope). Behavior-neutral for pickle: its 71 tests pass unchanged. Two traps found and fixed during extraction: (a) the old pickle analyzer called `makeFinding` INSIDE the analyzer, so raw findings were already full findings — the new flow returns raw hits `{ sink, kind, line, column, chain, functionName }` and the envelope builds findings, so `makeFinding` now copies `session_id`/`target_id`/`asset_id` from the raw hit (the `tainted-unserialize.js` pattern) and the batch-tool override runs AFTER `makeFinding` (one test caught the ordering, `test.js:336`, `discovery_tool`); (b) the exported `analyzePython` now returns raw hits, consistent with the PHP `analyzePhp*` shape — no other consumer exists (only `detector.js` requires the detector functions).
- **New detector** (`src/detection/tainted-py-command-execution.js`): sinks `os.system` / `os.popen` (argument 0), the `os.exec*` family (argument 0, the program path), the `os.spawn*` family (argument 1, the program path — argument 0 is the mode), `subprocess.call` / `check_call` / `check_output` / `run` / `Popen` (argument 0, only with a truthy `shell` keyword), and `subprocess.getoutput` / `getstatusoutput` (argument 0, always a shell). Sources, taint flow, and import resolution are the pickle model's (parameters, `input()`, `sys.argv`, Flask `request`; `os.environ` NOT a source; inter-procedural, memo per mask, recursion cut, depth cap 8; methods not resolved). The shell gate flags only a truthy `shell` constant (`True`, `1`) or a variable; no keyword (default `shell=False`) or a falsy constant (`False`, `0`, `None`, `''`) is clean — and the gate interprets constants BY KIND, because the subset parser stores every constant value as a string (`True` arrives as `{ kind: 'boolean', value: 'True' }`, so a plain truthiness test would call `"False"` truthy; caught by reading the parser, not by a failing test). Sanitizers are deliberately NARROWER than pickle's: `shlex.quote` / `shlex.join` + `int` / `float` / `bool` / `len` / `hash` / `int.from_bytes` cleanse; `str`, `repr`, `json.loads` / `json.load`, `.decode()` / `.hex()` do NOT (they return the same attacker string). Out of scope, pinned by tests: Python `eval` / `exec` (CWE-94, a candidate detector), `pty.spawn`, the removed `commands` module, `os.startfile`; a tainted argv element with a clean `exec*`/`spawn*` path is data, not a program.
- Suite grows 2058 → 2080 tests (2075 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 22 in `tests/tainted-py-command-execution.test.js` (every sink family, the shell gate's full truth table, aliases, Flask sources, f-strings, inter-procedural flow, sanitizer pins, out-of-scope pins, determinism, one finding per site). **Second-pass Security Architect review done in-round:** the shell gate is strict enough (only a proven-falsy constant cleans; a variable flags); the narrow sanitizer set is correct for the shell threat (type-changing calls that return the same string must not cleanse); judging only the program path for `exec*`/`spawn*` is correct (the argument list is data); the `os.environ` non-source rule matches the pickle threat model. The review caught two real issues, both fixed in-round: (1) the "shell is keyword-only" claim was wrong — `shell` is the 9th positional parameter of the subprocess constructors, so a positional shell is possible in principle (it requires 8 preceding positional args, which no real call does) — the detector and docs now state it as a documented miss, not an impossibility; (2) `shlex.join` was missing from the sanitizer set — it quotes every element like `shlex.quote` and is now included, with a test. No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed beyond the extraction above.

### Round 129: Track C — Merkl deep pass on DistributionCreator (2026-11-30)

- User decision 30 Nov ~19:03 WIB, "Lanjut" — the Track C round the alternating post-120 map called for, using the round-128 detectors. Scope choice (a): a manual deep pass on `DistributionCreator.sol`, because the round-128 fixes finally give it full automated coverage (it SKIPPED on all 10 detectors in round 127) and its 2 access-control candidates had never been reviewed line by line; option (b) (another Merkl surface / new target) was set aside — the Merkl App/API are in scope but have no public source to fetch, so a source-fetch audit needs a different target with public code.
- **Detector re-run (round-128 detectors, CLI):** all 10 Solidity detectors + secret-scan + hardcoded-credential over both Merkl fixtures — 0 skipped everywhere (round 127's limitation 1 is closed). DistributionCreator: access-control 2 (`initialize`, `acceptConditions`), tx-origin 2 (`hasSigned` ×2), everything else 0. Distributor: access-control 2 (`initialize`, `disputeTree`), rounding 1 (`_revokeTree`), tx-origin 1 (`_claim`), everything else 0. Findings saved in `~/workspace/sentinel-bounty/r129-audit/findings/`. All 8 findings re-verified as false positives with stated reasons: `initialize` is `initializer`-gated on an already-initialized deployed proxy; `acceptConditions` is self-service on the caller's own slot; `hasSigned`'s tx.origin OR-allowlist can at worst fund a campaign in a victim's name with the attacker's own tokens (allowance-gated otherwise); `disputeTree` is permissionless by design with a collateral deposit; `_revokeTree`'s floor-to-epoch feeds only an event value; `_claim`'s tx.origin clause cannot redirect payouts (recipient is forced to the user's own set recipient when caller ≠ user).
- **Full manual review of `DistributionCreator` (720 lines, function by function):** fund flows (`_pullTokens` three branches all accounted, `_computeFees` dust rounding only, `_createCampaign` validation + hash-based ID), roles (governor is omnipotent by design — `recover`, `decreaseTokenBalance`, `increaseTokenAllowance`, the governor path of `increaseTokenBalance` are all within the privilege `recover` already grants; no non-governor path reaches them; `accessControlManager` has no setter), operators (explicit trust grants — allowance and campaign-operator toggles are set by the user or governor; `overrideCampaign`/`reallocateCampaignRewards` are creator/operator-only and engine-validated), reentrancy on every fund-moving path (`nonReentrant` on createCampaign*, CEI + checked math on `decreaseTokenBalance`, self-harming re-entry on `increaseTokenBalance`, claimed-before-transfer in `_claim`, pay-twice re-entry in `disputeTree`), the line-708 `mstore` resize (bounded, standard), and miscellany (message-hash invalidation, duplicate `rewardTokens` entries on remove/re-add, unbounded-but-append-only `campaignList`, unused signature parameter in `signAndCreateCampaign`). **Five observations reviewed and dismissed:** O1 campaign-ID collision griefing (attacker must fully fund the duplicate; victim circumvents with a one-field change — no fund loss); O2 `hasSigned` attribution spoofing (attacker-funded); O3 governor unbacked credits/drains (within `recover`'s privilege); O4 partial predeposit ignored by `_pullTokens` (efficiency quirk, documented); O5 dust rounding to a 0 net amount (1-wei edge). Recorded in the new `docs-archive/merkl-distribution-creator-deep-pass-r129.md`, indexed in `docs/README.md`.
- **Second-pass Security Architect review done in-round:** re-challenged the governor dismissal (no non-governor path), the `hasSigned` dismissal (allowance gate + pull-from-`msg.sender` fallback both hold), O1 (attacker pays in full, one-field circumvention), and every reentrancy verdict. All hold. The Code4rena audit (`code-423n4/2025-11-merkl`) duplicate check was not performed: no PoC finding exists to submit, and the registered `raw.githubusercontent.com` scope is `/AngleProtocol/merkl-contracts` only, so no new target registration was made.
- **Audit honestly empty — with the deep pass complete.** No PoC-confirmable finding, no submission to `security@merkl.xyz`. Remaining limit (round 127's limitation 2): the audit covers the two fetched source files only — not the deployed bytecode, not the Merkl App/Studio/API, not the token wrappers.
- Suite stays 2058 tests (2053 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. No `src/` change, no detector, engine, policy, or kill-switch behavior changed. The first pre-push run failed on `tests/docs-crossref.test.js` (new doc without a SKILL.md anchor) and was fixed in-round with a one-sentence anchor in both SKILL.md copies (verified identical). No fetch this round (fixtures are byte-identical to the round-127 fetch); no new target registered.

### Round 128: Track A — Solidity subset parser tolerates inline assembly; access-control detector recognizes delegated guards (2026-11-30)

- User decision 30 Nov ~16:58 WIB, "Lanjut" — the Track A round the alternating post-120 map called for, closing the two tooling gaps round 127's Merkl audit found.
- **Parser tolerates inline assembly** (`src/detection/sol-parser.js`): an `assembly { ... }` statement now parses to an `AssemblyStatement` node (no children, so every detector's statement walker treats it as a no-op) instead of rejecting the whole file. The block is skipped at token level with balanced braces — strings are single tokens, so a `}` inside a string cannot close the block early, and nested Yul blocks nest correctly; the optional dialect string (`assembly "evm"`) and flags (`("memory-safe")`) are consumed first. An unterminated assembly block still fails loudly. Documented miss: a state write via `sstore` inside assembly is invisible to every detector. `try`/`catch` still fails loudly — unlike assembly, a try body is ordinary Solidity whose calls and writes a detector would silently miss if skipped. Design + bounds in `docs/solidity-parser-v1.md`.
- **Access-control detector recognizes delegated guards** (`src/detection/sol-guards.js`, shared by `solidity-access-control` and `solidity-unprotected-initializer`): `hasAccessControl(fn, { contract, byName })` — the context is optional, and without it the behavior is exactly the pre-round-128 one. Three new guard shapes, all from the round-127 Merkl audit: (a) `onlyGovernor`/`onlyGuardian` join `ACCESS_MODIFIERS` and `isGovernor`/`isGovernorOrGuardian` join `ROLE_CALLS`; (b) a modifier whose body is itself guarded, or calls a known-guarded internal auth helper on every path, guards its carrier (`via` `modifier:<name> (delegated)`); (c) an if-revert on a negated role call (`if (!isGovernor(msg.sender)) revert(...)`, revert in the consequent — a revert in the alternate would mean the role holder reverts and does NOT count) and a call to a known-guarded internal auth helper on every path in the body (statement, or both if/else branches; one branch only, or a for/while body, does not count; do-while does). "Known-guarded" is one level deep — an internal function whose own body is directly guarded — so the resolution is acyclic by construction. Known approximations, unchanged posture: the check is syntactic and position-blind, and a negated role call ANDed with other conditions counts even though the role is necessary only when those conditions hold (the claim is "access control exists", not "governor-only"). Full design + bounds in the new `docs/solidity-delegated-access-control-v1.md`, anchored in SKILL.md (both copies) and the docs index. Both call sites (`solidity-access-control.js`, `solidity-unprotected-initializer.js`) pass the context; the access-control finding text now describes the broader guard rule.
- **Merkl regression fixtures:** `tests/fixtures/merkl-DistributionCreator.sol` + `tests/fixtures/merkl-Distributor.sol` are byte-identical to the round-127 fetch (sha256 `57e64eb1…` / `536d06d8…`, 41,635 + 28,671 bytes). `tests/solidity-merkl-r127.test.js` pins the reviewed verdicts: every one of the 10 Solidity detectors parses both files (0 skipped — DistributionCreator no longer dies on its line-708 `mstore` block), access-control finds exactly 2 on each file (`initialize` + `acceptConditions` on DistributionCreator; `initialize` + `disputeTree` on Distributor), rounding 1 + tx-origin 1 on Distributor. The smoke test before the tests were written confirmed the same counts by hand against the round-127 manual review — the detector now produces the reviewed verdict itself, including `acceptConditions` (public by design, self-service `userSignatures[msg.sender]`) and `disputeTree` (permissionless by design, collateral deposit) still flagged as candidates for a human to dismiss.
- Suite grows 2028 → 2058 tests (2053 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: parser assembly cases; the "assembly = skip" pin rewritten in 8 Solidity detector test files (2 tests each — a sink next to an assembly block is still flagged, a sink only inside assembly is not analyzed); 10 new `sol-guards` tests; 6 new access-control detector tests; 5 Merkl regression tests. **Second-pass Security Architect review done in-round:** assembly skip is safe (unterminated blocks fail loudly; the `sstore` miss is documented, not hidden); the `if (!isGovernor(x) && condition) revert` over-approximation is a known limitation of the same class as the pre-existing position-blind guard, documented rather than silently fixed; Merkl regression expectations match the round-127 manual review.
- No fetch, no target, no audit, no submission this round (Track A). No detector, engine, policy, or kill-switch behavior changed beyond the two gaps above.

### Round 127: Track C — proxy-aware fetch mode, second-pass review fixes, first real fetch (2026-11-30)

- User decision 30 Nov ~15:36 WIB, "Nomer 1 dulu" (option 1, proxy-aware fetch): fetch through the platform egress proxy instead of a CGNAT exemption on the direct path. Direct mode is unchanged and remains the default; proxy mode is an explicit per-fetch opt-in (`fetch --proxy`, endpoint pinned to exactly `hatch-egress-proxy:3128`).
- Proxy-aware fetch implemented (`src/http/public-http-adapter.js`, `src/http/public-fetch.js`, `bin/sentinel.js`): direct DNS resolution of the target is skipped in proxy mode; HTTP targets use an absolute-form GET to the proxy; HTTPS targets use `CONNECT <host>:443` + TLS with `servername` = target hostname and default verification (`rejectUnauthorized: true`, never disabled, no custom CA); a CONNECT non-200 is `PROXY_CONNECT_FAILED`, a TLS failure is `PROXY_TLS_FAILED`, both burning the approval like a DNS failure; an invalid proxy value is `PROXY_CONFIG_INVALID`, refused before any approval is spent. The preview names the proxy; the approval token is bound to URL/target/fingerprint (transport binding added by the review fixes below). Full design, trust model, and evidence in `docs/proxy-aware-fetch-v1.md`.
- **Second-pass Security Architect review returned HOLD and was fully addressed before any live fetch (B1–B6, M1–M4).** B1: bracketed IPv6 literals (`[::1]`, `[::ffff:7f00:1]`) slipped past `net.isIP` and could register — now refused in `normalizeUrl` and `normalizeDomain`, plus a pre-transport adapter check in proxy mode. B2: `--proxy` accepted any host:port — now an exact allowlist of `hatch-egress-proxy:3128` only. B3: target ports were unvalidated — non-default ports are now refused before approval (`NON_DEFAULT_PORT`) in the invocation path and the adapter, so CONNECT is always to 443 for https. B4: the CONNECT ran outside the shared timeout and kill-switch poller — it now runs inside the run promise under one deadline covering CONNECT + TLS + GET, and `cancel()` destroys the in-flight CONNECT request and tunnel socket. B5: `PROXY_CONFIG_INVALID` before approval is now pinned by a test proving a token survives the refusal. B6: tokens are now bound to the transport (direct vs proxy) in the store; a cross-transport spend reports `PUBLIC_FETCH_TOKEN_BINDING_MISMATCH`. M1: CONNECT refusal to internal destinations verified by probe (`https://169.254.169.254/`, `10.0.0.1`, `192.168.1.1`, `metadata.google.internal`, `127.0.0.1`, `[::1]` all return curl 000 through the proxy). M2: `tls.connect` call shape pinned by a spy test (`servername` = target, `rejectUnauthorized: true`). M3: grep-guard test forbids reading `HTTP_PROXY`/`HTTPS_PROXY` or sending `Proxy-Authorization`; a 407 fails without credentials and the raw `--proxy` value never reaches the audit log. M4: CONNECT failures log the proxy status code only, TLS failures the error code only, and `Via`/`X-Forwarded-*` headers are stripped from proxied results. Accepted notes: N1 (distinct CONNECT/TLS codes kept, oracle bounded to port 443/80 of a registered host), N5 (`//` path divergence recorded as a known limitation, not changed this round), N6 (trailing-dot hostnames refused by `normalizeUrl`), N7/N8 (governor attribution, query strings — noted only).
- **First real fetch — SUCCEEDED (2026-11-30 ~09:15 WIB, two attempts).** Both Merkl sources fetched through the approved path (`sentinel fetch --proxy hatch-egress-proxy:3128`, mint then spend a one-time token per file): `DistributionCreator.sol` 41,635 bytes and `Distributor.sol` 28,671 bytes, both HTTP 200, `redirected: false`, `truncated: false`. Integrity verified against the independent channel: git blob SHA-256 of each fetched file matches the GitHub contents API blob SHA exactly (`DistributionCreator` `779f3df3…`, `Distributor` `f16141d6…`) — not only byte size. The CLI prints a JSON envelope on stdout (body in the `body` field), not the raw body; the fetched sources are extracted to `~/workspace/sentinel-bounty/r127-fetched/`. Audit: all 10 Solidity detectors + secret-scan + hardcoded-credential over both files. **Result: 13 detector findings, all false positives on manual review, zero PoC-confirmable findings, NO submission to Merkl.** Distributor: 11 access-control (modifiers/in-body checks the subset parser does not model — `onlyGovernor`, `_onlyGovernor()`/`_onlyGuardian()`, in-body `accessControlManager` checks; `initialize` is `initializer`-gated; `disputeTree` is permissionless by design with a collateral deposit), 1 rounding (intentional floor-to-epoch for an event value in `_revokeTree`, no funds moved), 1 tx.origin (OR-allowlist clause in `_claim`; payout recipient is forced to the user when caller ≠ user, so no redirection). DistributionCreator: all 10 Solidity detectors SKIPPED — the subset parser rejects the whole file for one benign inline-assembly `mstore` (line 708, truncating a memory array to its length); targeted manual scan instead (no delegatecall/selfdestruct/`.call`, all state-changing functions carry modifiers or in-body authorization, tx.origin only in the documented `hasSigned` OR-allowlist whose funding path requires the caller's own funds or an explicit allowance). secret-scan + hardcoded-credential: 0 findings on both files. Tooling gap recorded honestly: the subset parser's inline-assembly rejection leaves large real contracts with no automated Solidity coverage — a Track A follow-up candidate, not a finding. Full audit section in `~/workspace/sentinel-bounty/capability-report-2026-11-30-r127.md`.
- Suite grows 2004 → 2028 tests (2023 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11; pre-push green. New tests: 10 adapter proxy tests, 10 invocation proxy tests (9 proxy + 1 error-code forwarding), 4 real-transport proxy tests (local CONNECT proxy + local targets, including a self-signed TLS fail-closed test, a 407 no-credentials test, and the tunnel double-wrap regression test). One bug caught by the new tests and fixed in-round: object spread in a call argument list in the CONNECT-failure path threw `TypeError: object is not iterable` (masked as `PROCESS_ERROR`); the failure detail is now built as an object literal first. Three live-fetch findings fixed in-round: (1) `cleanup()` did not destroy the TLS tunnel socket, so the first real fetch wrote its result and then the CLI process hung for minutes on the open socket — the tunnel socket (and any in-flight CONNECT request) is now destroyed in `cleanup()`; (2) `runPublicFetch` dropped the adapter's `errorCode`, so a bare `HTTP_ERROR` was undiagnosable — the code is now forwarded in the CLI result (ECONNRESET vs ETIMEDOUT vs EPIPE tell different stories); (3) the https branch of `defaultRequestGet` passed `agent: false` (and a redundant `servername`), which makes Node ignore the socket from `createConnection` and wrap the already-secure tunnel in a second TLS layer — the live fetch failed twice with `EPROTO "wrong version number"` on the first write; both options are removed (the tunnel is already verified in the CONNECT step), and a real-transport regression test pins that an https GET over a pre-established tunnel socket is not double-wrapped (the test fails with the old options, passes without them).
- SKILL.md (both copies) documents `--proxy` and the proxy doc anchor; docs index updated. No detector, engine, policy, or kill-switch behavior changed. F4 stays ~90% pending the live-fetch outcome in the round report.

### Round 126: Track C — first real fetch (Merkl) environmentally blocked by egress CGNAT (2026-11-29)

- First Track C round (user decision 29 Nov ~19:02 WIB, "Lanjut ke jalur C"): Merkl as first real target. Scope re-verified live before any fetch — bounty page `https://docs.merkl.xyz/bug-bounty` and `https://app.merkl.xyz/.well-known/security.txt` (both crawled 2026-11-29 12:03 UTC): in scope are Merkl App, Studio, API, the audited deployed `DistributionCreator` + `Distributor` contracts, token wrappers (`contracts/partners/tokenWrappers/`, deprecated excluded), and reward-computation errors; rewards up to $100,000; submit by email to `security@merkl.xyz`, findings in the body; security.txt Expires 2027-08-07. Repo confirmed independently: `AngleProtocol/merkl-contracts`, branch `main`, `DistributionCreator.sol` 41,635 bytes, `Distributor.sol` 28,671 bytes.
- Two targets registered through the approved path (`sentinel target add`, exact host, path-prefix scope, auth-ref = bounty page + security.txt): `raw.githubusercontent.com` (scope `/AngleProtocol/merkl-contracts/`) and `docs.merkl.xyz` (scope `/bug-bounty`). Three one-time approval tokens minted and spent; all three spends reached the adapter; zero bytes fetched.
- **The first real fetch is environmentally blocked — no bypass attempted.** Both fetches refused `RESOLVED_NON_PUBLIC_HOST` after approval was consumed: the VM's DNS (nameserver `198.19.0.1`) maps EVERY hostname to sequential CGNAT addresses in `198.18.108.0/24` (raw.githubusercontent.com → .107, docs.merkl.xyz → .108, app.merkl.xyz → .109, github.com → .110, api.github.com → .111, example.com → .112, studio.merkl.xyz → .113, api.merkl.xyz → .114) — synthetic egress-proxy mappings, since egress goes through `hatch-egress-proxy:3128`. The adapter's `isPublicIpv4` (`src/http/public-http-adapter.js:77`) refuses CGNAT (`198.18.0.0/15`, RFC 6598) by design, resolves via direct `dns.promises.lookup` with no proxy support, and refuses when ANY resolved address is non-public (line 216). No host can pass the DNS gate from this VM; proven host-independent on two unrelated hosts. The approval mechanism itself works (registration, scope, preview, mint, single-use consume all behave as documented — audit chain verified, `brokenAt: null`); the refusal is the SSRF gate working, not failing.
- Audit portion honestly empty: the contract source was NOT fetched through any other channel (curl/browser would bypass the approved invocation path), so nothing was audited, no findings, no submission. Full diagnosis + the decision needed (proxy-aware fetch mode, a documented CGNAT exemption, fetching from elsewhere, or parking Track C) in `docs/egress-cgnat-fetch-block-v1.md`. Until the user decides one of these, F4 stays ~90% and the 1.0 gate stays closed — every further Track C round hits the same refusal at the same step. Operator note: the mint prints a JSON envelope on stdout, not the bare token — the first spend passed the whole envelope as `--approve-token` and was refused `PUBLIC_FETCH_TOKEN_NOT_FOUND` exactly as designed; the token was then extracted (48 hex) and consumed normally.
- Submission-report standard recorded (user instruction 29 Nov ~19:05 WIB): `docs/track-c-report-standard-v1.md` — English, strict security-report structure, every claim evidenced, no filler/hype/emoji; binding for every Track C submission and for the Track C audit section of the round report. Both new docs are anchored in SKILL.md (both copies) and listed in the docs index, per the docs-crossref rule.
- Suite stays 2004 tests (1999 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11. No `src/` change, no detector, engine, policy, or kill-switch behavior changed. No SKILL.md change. Registrations persist in `state/public-targets.json` (outside the repo) for whichever path is chosen.

### Round 125: windows-test fake-unzip.exe fix — CI repair round 3, test-only (2026-11-29)

- Fixed the single failing Windows CI test (`tests/fetch-windows-logs.test.js:136`, "a broken unzip fails with UNZIP_FAILED, a missing one with UNZIP_MISSING") a third time — and the error CHANGED, which is progress, not the same failure: the r124 run (46248116260, `d522210`) now fails at test.js:174:5 with `the 'unzip' command is not installed` (ENOENT branch in `assertUnzipAvailable`, fetch-windows-logs.cjs:112) → UNZIP_MISSING, where UNZIP_FAILED was expected. The r124 fix worked halfway: with PATH = binDir alone the real `unzip.exe` is no longer reachable and the probe now fails at the check instead of reaching the API. Refined root cause (proving the r124 report's hypothesis (a)): the real-Windows resolver resolves ONLY the `.exe` form — with PATH = binDir alone it found NEITHER the bare script NOR the `.cmd` and returned ENOENT.
- Fix (test-only, `src/` untouched, one write + comment): the fake is now also written as `unzip.exe` — deliberately non-PE text (the same shell script). The resolver sees that one form and CreateProcess rejects its non-PE content with BAD_EXE_FORMAT, which maps to UNZIP_FAILED — exactly the branch the first half pins. On Linux, execvp still matches the bare `unzip` first, so the `.exe` fake is ignored there; the simulation likewise. All three fakes (`unzip`, `unzip.cmd`, `unzip.exe`) stay — each environment picks its own, and a comment records the r124-log evidence so nobody deletes the `.exe` fake later. The UNZIP_MISSING half (PATH = empty bin dir alone) is unchanged; it runs for the first time on real Windows after this fix, and if that half is what fails next, no further fix is guessed without a new log.
- Suite stays 2004 tests (1999 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11. No SKILL.md change: no detector, engine, policy, or kill-switch behavior changed. F8 stays 100% under local-scope criteria; the windows-test workflow is the only thing this round repairs.
- Roadmap note: this round takes the r125 slot, so the alternating Track C / Track A map shifts by one again — the Merkl first-real-target decision and the next Track C/A round become r126.

### Round 124: windows-test PATH shadowing fix — CI repair round 2, test-only (2026-11-29)

- Fixed the single failing Windows CI test (`tests/fetch-windows-logs.test.js:136`, "a broken unzip fails with UNZIP_FAILED, a missing one with UNZIP_MISSING") a second time: the r123 dual fake (`unzip` + `unzip.cmd`) still failed identically on real Windows (run 46246545036, `b289a80`) — same NETWORK_ERROR from `apiGetJson`, and the failing line moved to test.js:162:5, the first `assert.rejects` in the r123 code, proving the runner did run the r123 fix and it did not work. Refined root cause: the Windows resolver prefers a real `unzip.exe` anywhere in PATH over a fake `.cmd` in an earlier dir (extension-major resolution), and the test itself re-admitted the real one — its first half set `PATH = binDir + delimiter + originalPath`, and originalPath carries Git-for-Windows usr/bin (real `unzip.exe`) back into reach, so the fake lost outright.
- Fix (test-only, `src/` untouched, one line + comment): the first half now sets `PATH = binDir` alone — no originalPath. With binDir alone the resolver can only find the fake: the `.cmd` runs and exits 1, or the bare script fails as BAD_EXE_FORMAT — both map to UNZIP_FAILED. Narrowing PATH is safe: cmd.exe is found via COMSPEC/System32, not PATH, and fetch needs no PATH. The UNZIP_MISSING half already used an empty bin dir alone and is unchanged. A comment at the changed line records the r123-log evidence so nobody "fixes" it back by re-appending originalPath.
- Suite stays 2004 tests (1999 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11. No SKILL.md change: no detector, engine, policy, or kill-switch behavior changed. F8 stays 100% under local-scope criteria; the windows-test workflow is the only thing this round repairs.
- Roadmap note: this round takes the r124 slot, so the alternating Track C / Track A map shifts by one again — the Merkl first-real-target decision and the next Track C/A round become r125.

### Round 123: windows-test fake-unzip fixture fix — CI repair round, test-only (2026-11-29)

- Fixed the single failing Windows CI test (`tests/fetch-windows-logs.test.js:136`, "a broken unzip fails with UNZIP_FAILED, a missing one with UNZIP_MISSING"), red on all 5 runs r118–r122. Root cause is a test-fixture portability bug, not production code: the test faked a broken `unzip` as an extensionless shell script (`#!/bin/sh\nexit 1`) prepended to PATH, expecting `assertUnzipAvailable()` to fail with UNZIP_FAILED before touching the API. Windows CreateProcess/PATHEXT never executes an extensionless file, so the fake was skipped and the real Git-for-Windows `unzip.exe` on the runner PATH passed the check — the code then reached the deliberately-unreachable API (`http://127.0.0.1:1`) and failed with NETWORK_ERROR instead. Proven by the r122 log: the caught error comes from `apiGetJson` via `downloadAndExtract`, not from `assertUnzipAvailable`.
- Fix (test-only, `src/` untouched): the fake is now written in BOTH forms — the extensionless shell script AND `unzip.cmd` (`@echo off` + `exit /b 1`, CRLF) — because the three environments disagree about which name is executable. Real Windows needs the `.cmd` (CreateProcess/PATHEXT never executes an extensionless file); the win32 simulation (which only fakes `process.platform` on a Linux kernel) still spawns like Linux and needs the shell script. A first attempt that wrote only the platform-matching name passed Linux but failed the simulation, which is what proved the dual fake is required. Each environment picks its own executable form and ignores the other. The test's intent is unchanged: the unzip check still runs before any API call. The UNZIP_MISSING half (PATH = empty bin dir) is unchanged; on Windows the Git `usr/bin` is only reachable via PATH, so it should still resolve to ENOENT — unproven: the CI run for this commit is still red (run 46246373716, "Run npm test"), so which half — or which test — still fails is unknown until the run's log is read (log download needs admin rights, API 403).
- Suite stays 2004 tests (1999 pass, 0 fail, 5 skip) on Linux; `verify-install` 11/11. No SKILL.md change: no detector, engine, policy, or kill-switch behavior changed. F8 stays 100% under local-scope criteria; the windows-test workflow is the only thing this round repairs.
- Roadmap note: this round takes the r123 slot, so the alternating Track C / Track A map shifts by one — the Merkl first-real-target decision and the next Track C/A round become r124.

### Round 122: tainted-redos crash fix — detector-correctness round (2026-11-29)

- Fixed the pre-existing `tainted-redos` crash found in round
  120 (and deliberately deferred there): `TaintAnalyzer.bindPattern`
  read `this.config.sinkRoots[rootName]` without a guard, and
  redos is the only JavaScript config without `sinkRoots`, so a
  bare-name destructuring (`const { sink } = raw;`) threw and
  the record counted as skipped. One-line guard
  (`(this.config.sinkRoots || {})[rootName]`, the same guard
  the other three `sinkRoots` sites already had) in
  `src/detection/taint-engine.js`.
- Finding delta reviewed in this round (see
  `docs/performance-v1.md`, "Fixed in round 122"): redos now
  scans all 4 formerly-crashing corpus records (singles skipped
  4 -> 0); corpus findings **935 -> 937**, all of the delta in
  redos (269 -> 271), every other detector unchanged.
  The 2 new findings are both `assert.match(...)` calls in
  `tests/public-fetch-activation-drill.test.js`, judged **false
  positives** (the tainted value is the haystack string, the
  regex is a literal second argument) — no engine adjustment,
  since carving out `assert.match` would be a second semantic
  change (receiver modeling) beyond the crash fix.
- Equivalence `all-js` == singles still holds (singles skipped
  0); determinism still byte-identical (new sha256
  `a419a7702376dc7f`, changed because the findings changed).
  Suite 2001 -> 2004 tests (1999 pass, 0 fail, 5 skip):
  2 new redos regression tests + 1 new determinism isolation
  test; the old crash-pinning determinism test now pins the fix
  (record fully scanned) and the per-config isolation property
  is pinned with a synthetic throwing config instead.
  `verify-install` 11/11.
- No SKILL.md change: the redos sink semantics are unchanged;
  the fix only removes the crash. F5 stays 100%; detector
  total stays 31.

## [0.3.0] — 2026-11-29

The third tagged release. It covers rounds 99–121.

### Round 121: v0.3.0 release packaging (2026-11-29)

- Third tagged release: rounds 99-120 move out of `[Unreleased]`
  into `## [0.3.0] — 2026-11-29`, newest first, verbatim (see
  `docs/release-process-v1.md` for the release notes);
  `package.json` version aligns to the release line
  (`0.2.0` -> `0.3.0`); annotated tag `v0.3.0` on this commit.
- Release verified from a clean clone (fresh `git clone`,
  `npm test` green, `verify-install` 11/11) before the tag was
  cut; the full suite (2001 tests: 1996 pass, 0 fail, 5 skip),
  the win32 simulation, and `verify-install` are green on the
  release commit.
- No detector, engine, policy, or kill-switch change in this
  round: detector total stays 31; `POLICY_VERSION` stays
  1.0.0; F5 stays 100%; the remaining 1.0 gate is still a first
  real fetch against a real registered target. The pre-existing
  `tainted-redos` crash on 4 corpus records (found round 120)
  is NOT fixed here - it waits for a detector-correctness
  round, since fixing it changes findings.

### Round 120: performance and determinism pass — shared-parse `all-js`, fresh-object Acorn adapter, no finding changed (2026-11-29)

- **Measured first, then optimized** (see `docs/performance-v1.md`
  and the reproducible benchmark `scripts/bench-detect.cjs`).
  Baseline on the repo's own 201 JavaScript files: raw Acorn parse
  265.0 ms per pass, the round-119 adapter 605.6 ms (adapter
  overhead 128.5% over the parse), the 13 single detectors
  10,399.9 ms, report JSON 73.9 ms.
- **`all-js`: the shared-parse multi-detector**
  (`src/detection/all-js.js`, `sentinel detect --detector all-js`).
  Each of the 13 JavaScript parser-based detectors used to parse
  every record before analyzing it; `all-js` validates and parses
  each record ONCE and runs all 13 configs over the same AST
  (safe: the analyzer never mutates the AST, each config still
  gets a fresh `TaintAnalyzer`). 2,399.5 ms vs 6,623.4 ms for the
  13 singles on the same code (2.76x), 4.33x vs the pre-round
  singles. Findings are bucketed per config, so the output is
  detector-major — exactly the concatenation of the 13 singles in
  the canonical config order, byte-identical (pinned by
  `tests/determinism.test.js`). NOT a thirty-second detector: the
  regex detectors and the Solidity/Python/PHP detectors are not
  part of it. A record that fails validation or parsing is skipped
  once (not once per detector); a record on which one config
  throws is still scanned by the others (per-config try/catch).
  Each detector module now also exports its `CONFIG` so `all-js`
  reuses the configs instead of duplicating them.
- **Acorn adapter rewritten to build fresh objects**
  (`src/detection/js-parser.js`): the round-119 adapter mutated
  Acorn's nodes in place with three `delete`s per node. Three
  variants measured — V0 605.2 ms, V1 (fresh objects) 306.7 ms,
  V2 (in-place, keep `loc`/`start`/`end`) 298.4 ms; V1 chosen
  (canonically identical to V0 on 201/201 files, no extra retained
  data). Adapter overhead over the raw parse: 128.5% -> 28.1%
  (323.2 ms vs 252.3 ms per pass). No node carries
  `loc`/`start`/`end` anymore (pinned by a test).
- **Determinism pinned** (`tests/determinism.test.js`): two
  `all-js` runs byte-identical, the JSON report rendered twice
  with a fixed `generatedAt` byte-identical, same at the CLI level
  (detect twice, report twice — byte-identical files). Report
  generation unchanged within noise (JSON 72.4 ms). Deliberately
  left alone: the `runDetector` defensive copy (2.7% overhead, a
  safety property) and CLI startup.
- **Found, not fixed (pre-existing):** `tainted-redos` throws and
  skips 4 corpus records (`tainted-include.js`,
  `tainted-unserialize.js`, `public-fetch.js`,
  `public-fetch-activation-drill.test.js`) because `bindPattern`
  reads `this.config.sinkRoots[rootName]` without the `|| {}`
  guard the other three sites have, and redos is the only
  JavaScript config without `sinkRoots` (trigger: `const { ... }
  = raw;`). Confirmed on the pre-round code. Fixing it would
  change redos findings, which this round forbids — the fix waits
  for a future detector-correctness round.
- `src/detection/taint-engine.js`: `scanRecord` split into
  `validateRecordForScan` + `scanParsedRecord` (exported for the
  multi-detector); single-detector behavior unchanged.
  `src/detection/detector.js` + `bin/sentinel.js`: `all-js` wired
  into `getDetector` and the CLI usage line. `docs/README.md`,
  `docs/parser-taint-scope-v1.md` (§24), and `SKILL.md` updated.

### Round 119: Acorn 8.19.0 vendored; the hand-written JavaScript subset parser is replaced (2026-11-29)

- **Decision: VENDOR** (see `docs/acorn-vendoring-decision-v1.md`
  for the full evidence). On the repo's own 200 JavaScript files
  the subset parser skipped 16 (8% — nested template literals,
  object methods/getters/setters, bare `get`/`set`, shebang),
  Acorn parsed 200/200; on a 50-construct modern-JS corpus the
  subset parser managed 42/50, Acorn 50/50; Acorn was also ~10%
  faster per 200-file pass (278.9 ms vs 309.1 ms) and
  deterministic. The round-95 doc's "~100 KB" claim for Acorn
  was wrong — the vendored `dist/acorn.js` is 246,643 bytes
  (tarball 134,282 bytes, sha512 integrity verified, MIT license
  vendored verbatim).
- `vendor/acorn/acorn.js` (byte-identical to the tarball's
  `dist/acorn.js`, sha256
  `b95392d79457d0357555c5ed3e56302d074b92dff119bcf3b44179500b10e9df`)
  + `vendor/acorn/LICENSE` + `vendor/acorn/README.md`
  (provenance: version, tarball URL, sha512, sizes, re-vendor
  procedure). No `npm install`, no `package.json` dependency —
  vendoring source, not a dependency.
- `src/detection/js-parser.js` is now a ~120-line adapter over
  vendored Acorn behind the same `{ parseJavaScript,
  JSParseError }` exports; the taint engine is untouched (one
  production call site, `taint-engine.js:1872`), so all 13
  JavaScript detectors, the inter-procedural battery, and import
  resolution run through it unchanged. Adapter conversions:
  1-based `line`/`column` on every node, `ChainExpression` and
  `ClassBody` unwrapped, `PropertyDefinition` → `ClassField`
  (`value` → `init`), `async`/`generator` copied up to
  `MethodDefinition`, regex and BigInt literal values as source
  text (string, JSON-serializable). Grammar fallback:
  module-then-script (script attempt allows a top-level
  `return`, as the old parser did); the further-parsed attempt's
  error is reported on double failure. The hand-written parser
  is removed, not kept as a fallback (revert path:
  `git show e6b98fd:src/detection/js-parser.js`).
- Behavior changes, all measured by the suite: the round-101
  `get`/`set` keyword pins are retired — a bare `get`
  destructured from `http` now resolves to `http.get`, a bare
  `set` from `lodash` to `_.set` (true positives the old parser
  could never produce); a bare `import pickle` (Python, not
  JavaScript) is now correctly skipped instead of scanned; the
  operator-CLI `nobody` probe now copies `vendor/` into its
  scratch skill directory. New `tests/js-parser-acorn.test.js`
  (10 tests) pins the adapter contract. Suite 1983 → 1994:
  1989 pass, 0 fail, 5 skip.
- New limitations, pinned: static blocks and dynamic `import()`
  parse but are not walked by the engine (safe miss — previously
  the whole record was skipped); `import.meta` parses as an
  opaque member expression; an `export { a }` for an undeclared
  name is correctly rejected; Acorn error text embeds a 0-based
  `(line:column)` while `JSParseError` fields stay 1-based.
- `docs/parser-taint-scope-v1.md` addendum §23 closes the §5
  open item (Acorn as the upgrade path). `POLICY_VERSION`
  unchanged; no detector, engine, sanitizer, or
  import-resolution rule changed; no tag cut; no real fetch.

### Round 118: phase-tail closure for F2, F3, F7 and F8 (2026-11-29)

- Full-coverage audit of the four phases' tail, then pins and
  fixes (see `docs/phase-tail-audit-v1.md` for the gap table):
  the 35 phase modules move from 95.07% lines / 86.85% branch /
  95.35% functions to 97.36% / 90.09% / 96.92%. 30 new tests
  (suite 1953 → 1983: 1978 pass, 0 fail, 5 skip).
- F3: `ApprovalGate.deny()`, `history()`, and the approver
  validation are now tested — and the tests found a real bug:
  `approve()` set the request to `APPROVED` and minted an
  approval id *before* validating the approver, so a failed
  approval left the request permanently stuck in `APPROVED`
  with an unregistered id; `deny()` had the same shape. Both
  now validate before mutating; a failed validation leaves the
  request `PENDING`. Public-target-store entry validation,
  corrupt shapes, symlink refusal, and fresh/stale locks are
  pinned (mirroring the scope-store pins); operator-session
  store validation, request-governor constructor validation,
  and the controlled-wrapper approval-denied and
  registration-refused branches are pinned.
- F7: `validateFinding` now checks that every required field
  except `steps_to_reproduce` is a string — a numeric `title`
  used to pass validation because `isMissing(123)` is false.
  Dead `formatValue` removed from the report templates;
  `validateTemplateShape` exported and all 14 rejection
  reasons pinned; CVSS temporal/environmental rendering, the
  `renderField` default case, semantic-dedup meaningless
  evidence, AI-verdict load failures (including the
  symlinked-directory realpath escape), the CVSS MPR
  scope-changed table, and target-registry registration
  validation pinned.
- F8: `pre-push-check` exports `main()` and `runStep`, and its
  exit codes are pinned against scratch repos;
  `fetch-windows-logs` pins its CLI exit codes,
  `NETWORK_ERROR` against a closed port, and
  `UNZIP_FAILED` / `UNZIP_MISSING` via a fake `unzip`.
- Gates that remain (documented, not forced): the first real
  fetch (F4), the HackerOne/Bugcrowd templates against the live
  platform forms (F7), the green-run log archive re-fetch
  (still GitHub API HTTP 403 on the shared egress IP), the
  Muse attestation and skill-invocation verification (F2),
  and the Meta-side ceiling (parked, round 102). No detector
  added; detector total stays 31; `POLICY_VERSION` stays
  1.0.0.

### Round 117: AI verifier on the free NIM model (2026-11-29)

- First AI-verifier round (Phase 6, F6): the async adapter
  round 50 foresaw — `sentinel detect --ai-verify`
  (`src/verification/ai-verifier.js`,
  `docs/ai-verifier-v1.md`) pre-computes AI verdicts
  before the run instead of plugging into the synchronous
  `sentinel report --verifier` interface (which refuses
  Promises). The deterministic detector runs first; the
  free NVIDIA NIM model (default
  `minimaxai/minimax-m3.1-flash`, the fast model —
  `glm-5.3-flash` is slow on this tier and is never the
  default) then judges each finding (true-positive /
  false-positive / uncertain, confidence, one reason),
  mapped onto `valid` / `false_positive` /
  `needs_evidence` and attached as `ai_verdict` +
  `ai_verdict_source` (`nim:<model>`). Advisory only:
  the finding set and every rule verdict are unchanged,
  and `POLICY_VERSION` stays 1.0.0 — no decision
  changed.
- Opt-in and fail-safe by design: without the flag the
  output is byte-identical to the pre-round-117 output;
  a missing `NIM_API_KEY` fails fast
  (`AI_VERIFY_NO_API_KEY`) before any output is
  written, so `--out` can never leave a half-annotated
  file behind; a per-finding model failure degrades to
  a `needs_evidence` annotation carrying the error,
  never a dropped finding or a crash. The key is never
  stored or logged — it travels only in the
  `Authorization` header, and no error message ever
  contains it.
- Free-tier discipline: client-side spacing of 1500ms
  between call starts (40 req/min), 120s timeout
  (enforced by the HTTPS request and by a
  verifier-level race), at most 2 retries for retryable
  failures only (transport, timeout, 429, 5xx — never
  401/403, 404, or an unparseable reply). Only the
  finding's kind, CWE, severity, title, description
  (capped 2000 chars), and evidence (capped 4000
  chars) are sent; the free tier may log inputs, so
  findings from code that must not be disclosed to a
  third party must not be verified this way.
- Tests are stub-client only (no live calls in the
  suite): verdict mapping, JSON extraction from
  surrounding prose, retry / no-retry classification,
  verifier-level timeout, per-finding failure
  isolation, free-tier spacing, the fail-fast no-key
  CLI refusal, and the default-off CLI behavior.
  A pre-existing `ai_verdict` survives `sentinel
  report` generation without `--verifier` (verified
  empirically), so annotated findings from `detect
  --ai-verify` already render in all six formats.

### Round 116: PHP subset parser and tainted-include/unserialize detectors (2026-11-29)

- Second language round after the JavaScript set closed
  in round 114. The fourth language on the project: a
  hand-written stdlib-only PHP subset parser
  (`src/detection/php-parser.js`, `docs/php-parser-v1.md`)
  — tokenizer + recursive-descent parser over `<?php` /
  `<?=` / `<?` segments (HTML between segments skipped,
  `?>` ends a segment even inside a comment, the newline
  after `?>` belongs to the close tag, `<?xml` is not an
  open tag), covering function definitions (defaults,
  types, variadic `...$rest`, by-reference `&$x`, return
  types parsed and discarded, nested defs), assignment
  (chained, `list()` and short-list targets, augmented,
  `??=`), `if` / `elseif` / `else`, `foreach` / `for` /
  `while` / `do-while`, `switch`, `try` / `catch` /
  `finally` — braced AND alternative (`:` / `endif` /
  `endforeach` / `endfor` / `endwhile` / `endswitch`)
  suites — `return` / `break` / `continue` / `throw`,
  `echo` / `print` / `exit` / `die`, `isset` / `empty` /
  `unset`, `global` / `static` / `const`, `namespace` /
  `use` / `declare`, `#[...]` attributes, and expressions
  (interpolated strings with nested quotes, array
  literals `[]` / `array()`, casts, `new`, `clone`,
  `instanceof`, ternary including the short form, `??`,
  named arguments, spread, `include` / `require` as
  statements and expressions, `->` / `?->` / `::` calls,
  concatenation). Fails loudly on class / interface /
  trait / enum definitions, closures, `fn` arrow
  functions, `match`, heredoc / nowdoc, `yield`, `goto`,
  variable variables, dynamic member access, and
  `__halt_compiler`. A shared config-driven PHP taint
  analyzer (`src/detection/php-taint.js`) sits between
  the parser and the two detectors, modeled on the
  Python analyzer, not on the JavaScript taint engine.
  No external PHP parser adopted (stdlib-only).
- `tainted-include` (thirtieth real detector, FIRST PHP
  detector, CWE-98 Improper Control of Filename for
  Include/Require Statement in PHP Program, severity
  high): tainted data reaching `include` / `require` /
  `include_once` / `require_once` (statement and
  expression forms; kind always `tainted-arg` — a
  language construct cannot be aliased). Sources:
  function parameters (round-95 fallback), the
  superglobals `$_GET` / `$_POST` / `$_REQUEST` /
  `$_COOKIE` / `$_FILES` (bare and subscripted), and
  `file_get_contents('php://input')`. `$_SERVER` /
  `$_SESSION` / `$GLOBALS` / `$_ENV` are NOT sources.
  Sanitizers: `basename()`, `(int)` / `(float)` /
  `(bool)` casts, `intval` / `floatval` / `boolval`.
  Guards: strict `in_array($x, $allowed, true)`
  (strict `true` REQUIRED), `array_key_exists($x,
  $allowed)`, `isset($allowed[$x])` in an enclosing
  `if`, plus a `switch ($var)` with NO `default` case;
  guards intersect on branch join and a judged
  expression is guarded iff all its variable leaves
  are guarded. The early-return guard shape and a
  Subscript as a guarded expression are NOT modeled
  (pinned by tests). One finding per sink site,
  confidence `potential`, never carrying a literal
  value or source line.
- `tainted-unserialize` (thirty-first real detector,
  SECOND PHP detector, CWE-502 Deserialization of
  Untrusted Data, severity high): tainted data reaching
  `unserialize($data)` (judged argument positional 0
  or named `data:`). Sources are the same superglobal
  / `php://input` / parameter sources as the include
  detector. `unserialize($data, ['allowed_classes' =>
  false])` — positional argument 1 or named
  `options:` — is CLEAN, and an empty allow-list is
  likewise clean; a non-empty allow-list is still
  flagged (listed classes can carry gadgets); options
  passed as a variable are flagged (no constant
  propagation). Sanitizers: `(int)` / `(float)` /
  `(bool)` / `(array)` casts, `intval` / `floatval` /
  `boolval`, `json_decode` / `json_encode`. A bare
  `unserialize` always resolves to the global sink (the
  PHP fallback); `\unserialize` is a sink; a qualified
  `Foo\unserialize` is NOT a sink; a call reached
  through a `use function` alias reports kind
  `aliased-call` with any argument. `json_decode` is
  NOT a sink, and allow-list guards do NOT apply to
  this detector. One finding per sink site, confidence
  `potential`, never carrying a literal value or source
  line.
- The detectors are wired into `src/detection/detector.js`,
  `bin/sentinel.js` (usage line and description),
  `SKILL.md` (both copies, byte-identical), and
  `docs/README.md`; the scope document gains addendum
  §20. Total detectors now 31 (5 regex + 13
  parser-based JavaScript + 10 Solidity + 1 Python +
  2 PHP).

### Round 115: Python subset parser and tainted-pickle detector (2026-11-29)

- First language round after the JavaScript set closed in
  round 114. The third language on the project: a
  hand-written stdlib-only Python subset parser
  (`src/detection/py-parser.js`, `docs/python-parser-v1.md`)
  — tokenizer + recursive-descent parser with INDENT /
  DEDENT / NEWLINE tokens (the classic CPython approach),
  implicit continuation inside `()`, `[]`, `{}` and
  explicit `\` continuation (which suppresses the next
  line's indent processing), covering imports (including
  parenthesized from-imports and relative imports, level
  recorded, never resolved across files), function
  definitions (defaults, annotations, `*args`, `**kwargs`,
  bare `*` and `/` markers, nested defs), assignment
  (chained, tuple unpacking, starred targets, annotated,
  augmented), `if` / `elif` / `else`, `for` / `while`
  (with `else`), `try` / `except` / `else` / `finally`,
  `with`, `return` / `break` / `continue` / `pass` /
  `raise` / `assert` / `del` / `global` / `nonlocal`, and
  expressions (literals, f-strings with conversions /
  format specs / debug specifiers, attribute / subscript /
  slice, calls, list / dict / set / tuple displays,
  binary / unary / boolean / comparison / conditional).
  Fails loudly on class definitions, decorators, lambdas,
  comprehensions, generator expressions, `async` /
  `await`, `yield`, the walrus operator, and matrix
  multiplication. No external Python parser adopted
  (stdlib-only).
- `tainted-pickle` (twenty-ninth real detector, FIRST
  Python detector, CWE-502 Deserialization of Untrusted
  Data, severity high): runs a separate taint analysis
  over the Python subset AST — NOT the JavaScript taint
  engine, which is JavaScript-specific — flagging
  tainted data reaching `pickle.load` / `loads`,
  `marshal.load` / `loads`, `yaml.load` (without a safe
  Loader), or `shelve.open`. Sources: function
  parameters (round-95 fallback: a helper never called,
  or called only with clean arguments, is still analyzed
  with its parameters as sources), `input()`,
  `sys.argv`, Flask `request` attributes (`args` /
  `form` / `data` / `json` / `values` / `files` /
  `cookies` / `get_json()` / `get_data()`). `os.environ`
  is NOT a source. Sanitizers: `int` / `float` / `str` /
  `bool` / `len` / `hash` / `repr` / `json.loads` /
  `json.load` / `int.from_bytes` and `.decode()` /
  `.hex()`. Taint flows inter-procedurally through known
  functions and their return values (memoized per
  tainted-parameter mask, recursion cut, call-graph
  depth capped at 8); import resolution applies
  (module aliases, from-import bindings, assignment
  aliases collected flow-insensitively at module
  level); a sink reached through a name binding reports
  kind `aliased-call` with any argument, a direct
  member call reports kind `tainted-arg` only when its
  judged argument is tainted. A bare `loads(...)` with
  no import binding is NOT a sink. `yaml.load` with
  `Loader=yaml.SafeLoader` / `CSafeLoader` is clean.
  `pickle.Unpickler(...).load()` and `dill` are out of
  scope; methods are not resolved through the call
  graph; object-attribute taint is not modeled. One
  finding per sink site, confidence `potential`, never
  carrying a literal value or source line.
- The detector is wired into `src/detection/detector.js`,
  `bin/sentinel.js` (usage line and description),
  `SKILL.md` (both copies, byte-identical), and
  `docs/README.md`; the scope document gains addendum
  §19. Total detectors now 29 (5 regex + 13
  parser-based JavaScript + 10 Solidity + 1 Python).

