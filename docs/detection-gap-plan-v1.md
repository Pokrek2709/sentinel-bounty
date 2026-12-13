# Detection gap plan v1 (round 154, Track A)

## Purpose

Turn every measured gap from rounds R149–R153 into a prioritised
plan item: what changes, what evidence justifies it, what order
it lands in, and what measured number closes it. This plan changes
no code — the plan is the deliverable, per
`~/workspace/sentinel-bounty/plan-bug-hunt-test-v1.md` (R154).
Each item closes only when its stated re-run is recorded in a
round doc with the new numbers. A target missed is reported as
missed, not redefined.

Status (2026-12-02, round 154): plan written from the four
measurement docs — `docs/corpus-v1.md`, `docs/recall-solidity-v1.md`,
`docs/recall-web-v1.md`, `docs/recall-rust-v1.md`,
`docs/detection-scorecard-v1.md` — at repo HEAD `e1a1389`.
Every number below carries its source pin. Every target below is
marked TARGET: a number to be measured by a re-run after the
change lands, not a promise.

Language: English, per `docs/track-c-report-standard-v1.md`.
No banned phrase from that standard appears in this doc; every
factual sentence carries a pin.

## Baseline numbers

The numbers this plan starts from, all reproduced exactly in
every round r149–r152 with zero difference
(`docs/detection-scorecard-v1.md`, "Recall — measured"):

| Measure | Baseline | Source |
| --- | --- | --- |
| Labels / measured / no-detector | 24 / 10 / 14 | `docs/corpus-v1.md`, "First harness run" |
| Recall, all measured | 30.0% (3/10) | `docs/corpus-v1.md`, "First harness run" |
| Recall, Solidity | 42.9% (3/7) | `docs/recall-solidity-v1.md`, "Baseline reproduction" |
| Recall, Rust | 0.0% (0/3) | `docs/recall-rust-v1.md`, "Baseline reproduction" |
| Recall, JS / TS / Python / PHP | not measured — no label expects a web2 detector; corpus holds zero `.py` and zero `.php` files | `docs/recall-web-v1.md`, "Ground truth measured" |
| False positives, clean code | 62 over 5,428 invocations, 118 files, 6 targets — 1.14 per 100 inv; 0 confirmed, 0 unknown | `docs/detection-scorecard-v1.md`, "FP rate per clean-code target" |
| Noisiest detector | `solidity-access-control`: 27 FP, 22.88 per 100 inv | `docs/detection-scorecard-v1.md`, "FP rate per detector" |
| Second noisiest detector | `rust-unchecked-arithmetic`: 23 FP, 19.49 per 100 inv, all cross-language on `.sol` | `docs/detection-scorecard-v1.md`, "FP rate per detector" |
| Solidity parse-fail skips, clean code | 132 invocations | `docs/detection-scorecard-v1.md`, "FP rate per family" |
| JS tainted parse-fail, clean code | 1,534 / 1,534 invocations | `docs/detection-scorecard-v1.md`, "FP rate per family" |
| Python parse-fail, clean code | 708 / 708 invocations | `docs/detection-scorecard-v1.md`, "FP rate per family" |
| PHP silent-empty, clean code | 708 invocations, skipped 0, errors `[]` | `docs/detection-scorecard-v1.md`, "FP rate per family" |

## Ordering rules

Five rules fix the order in the priority table. They come from
the measurement docs, not from preference.

1. **Measure first.** Classifier fixes (G-01–G-03) land before
   any recall-affecting change, so later numbers read true.
   R150 states the reason plainly: the harness records parse
   failures as `no-finding`, hiding the mechanism
   (`docs/recall-solidity-v1.md`, "The `no-finding` label hides
   parse failures").
2. **Unblocker before adder.** Parser fixes (G-04, G-05) land
   before cross-function tracking (G-07), new detectors
   (G-14, G-20, G-21), and new labels (G-18). A fix on a blind
   file changes nothing until the file parses: on uniswap-c1
   and relay-d-01, all 11 Solidity detectors stay silent with
   the same parse errors (`docs/recall-solidity-v1.md`,
   "Override runs").
3. **Harness before detector emission.** R152 fixes the order:
   location-based match first, enclosing-name emission second
   (`docs/recall-rust-v1.md`, "Recommendation for R154").
4. **Noise work after the recall baseline it protects.** G-12
   lands after G-04 and G-07, so a narrowing is judged against
   unblocked recall. The noisiest detector is also the best
   recall detector in its family — `solidity-access-control`
   at 2/5 (`docs/detection-scorecard-v1.md`, "FP rate per
   detector") — so narrowing it first would measure the cut
   against a wrong baseline.
5. **Corpus work runs in parallel.** G-17–G-19 and G-22 touch
   labels only, not detectors, so they need no code order.

## Priority table

| Priority | Items | Why this order |
| --- | --- | --- |
| P0 — measure first, unblock | G-01, G-02, G-03, G-04, G-05, G-06 | Without true reasons and a parsing parser, every later number misstates its cause. |
| P1 — recall gains and noise | G-07, G-08, G-09, G-10, G-11, G-12, G-13, G-14, G-15, G-16 | Built on unblocked files and true reasons; harness before emission; noise after recall. |
| P2 — coverage expansion | G-17, G-18, G-19, G-20, G-21, G-22 | New ground truth and new rule classes; each needs its own measurement round after it lands. |

## P0 — Measure first, unblock

### G-01 — Classifier: parse-failure reason of its own

**Evidence.** `classifyResult`
(`scripts/measure-recall.cjs:223-243`) grants `detector-error`
only on a non-empty `result.error` string (`:237-238`). Parse
failures land in the envelope's `errors[]` array plus
`skipped: 1`; the classifier reads `errors[]` only for the
oversize regex (`:229-236`), so a parse failure with zero
findings falls through to `no-finding` (`:240-241`). Two of the
four Solidity misses are parse failures recorded under the
wrong reason: uniswap-c1 (`failed to parse content as
Solidity: expected '{' but found "override" (line 156, column
62)`) and relay-d-01 (`failed to parse content as Solidity:
unexpected token "]" in expression (line 80, column 11)`)
(`docs/recall-solidity-v1.md`, "The `no-finding` label hides
parse failures" and "Miss analysis").

**Proposed change.** Add reason `parse-failure` to
`classifyResult`: when `errors[]` holds a parse-failure string
and findings are zero, return missed / `parse-failure` instead
of missed / `no-finding`. Same-family parse failures only —
cross-family refusals belong to G-03, which takes precedence
when the file extension sits outside the detector family.

**Done when (TARGET).** A baseline re-run shows the uniswap-c1
and relay-d-01 misses carrying reason `parse-failure`, not
`no-finding`; recall numbers unchanged at 30.0% (3/10), since
status stays missed; zero parse-failure rows left recorded as
`no-finding`.

**Depends on.** None. First item in the plan.

### G-02 — Classifier: silent-empty signal for PHP

**Evidence.** The PHP detectors return `skipped: 0, errors: []`
on non-PHP content, because the tokenizer skips text outside a
`<?` open tag as HTML (`src/detection/php-parser.js:170-171`,
`inPhp` starts false) and `parsePhp` returns the program it
built — empty when the content holds no PHP tag (`:2107-2122`).
Verified directly: 0 statements on the relay-n1 file
(`docs/recall-web-v1.md`, "The `no-finding` label hides parse
failures"). No error string exists anywhere for the classifier
to read — not even in `errors[]`. An `errors[]`-only fix leaves
this hidden (`docs/recall-web-v1.md`, "Gap-plan inputs",
item 2). On clean code the same shape repeats: PHP skipped 0
on all 708 invocations (silent-empty)
(`docs/detection-scorecard-v1.md`, "FP rate per family").

**Proposed change.** A detector-side signal: the PHP envelope
carries a parsed-statement count, or refuses content with no
PHP open tag. The classifier then records reason
`silent-empty` when the count is zero on content that holds no
PHP tag.

**Done when (TARGET).** A re-run shows zero PHP invocations on
non-PHP content returning skipped 0 with errors `[]` and no
signal; all 708 PHP invocations on the r153 clean-code set
carry the new signal instead.

**Depends on.** None. Runs beside G-01; the two fixes must not
share one reason name, or the PHP case stays hidden inside
the parse-failure count.

### G-03 — Classifier: language-gate reason

**Evidence.** Language refusal exists only when the record
carries a `language` field: the JS gate accepts `javascript` /
`js` / `node` (`src/detection/taint-engine.js:186`,
`:1869-1872`), Python accepts `python` / `py`
(`src/detection/tainted-py-ssrf.js:196`, `:281-283`), PHP
accepts `php`
(`src/detection/tainted-php-sql-injection.js:335`, `:408-410`).
The harness leaves `language` unset, so no detector ever
refuses on language grounds — each parser just fails, or
silently empties, instead (`docs/recall-web-v1.md`, "What the
web2 detectors look for"). On clean code: JS tainted 1,534 /
1,534 parse-fail, Python 708 / 708 parse-fail
(`docs/detection-scorecard-v1.md`, "FP rate per family"). In
the corpus override runs: 19 parse failures per corpus file
(13 JS + 6 Python), all recorded as `no-finding`
(`docs/recall-web-v1.md`, "Gap-plan inputs", item 1).

**Proposed change.** The harness records reason
`language-mismatch` when the file extension sits outside the
detector's family (`.sol` / `.ts` under a JS, Python, or PHP
detector; `.rs` under a Solidity detector; and so on),
derived from extension plus detector family, with no detector
change. Precedence: `language-mismatch` beats `parse-failure`
(G-01) on cross-family files; `parse-failure` covers
same-family parse failures.

**Done when (TARGET).** A re-run of the 30 web2 override runs
shows all 720 per-bug rows (30 detectors × 24 labels,
`docs/recall-web-v1.md`, "Recall per detector (override)")
split across the new reasons with zero rows left as plain
`no-finding` where the envelope shows skipped 1 with a parse
error; the r153 re-run shows JS and Python skipped rows each
carrying a language reason.

**Depends on.** None. Runs beside G-01 and G-02; the three
reason names must be distinct.

### G-04 — Parser: `override` on modifiers and tuple type lists holding array types

**Evidence.** `PositionManager.sol:156`, `modifier
onlyIfApproved(address caller, uint256 tokenId) override {`,
and `:162`, `modifier onlyIfPoolManagerLocked() override {` —
the parser (`src/detection/sol-parser.js`) rejects `override`
on a modifier (`docs/recall-solidity-v1.md`, "Miss analysis",
uniswap-c1). `BasicCallResolver.sol:80-83`, `(Call[] memory
calls, Sweep[] memory sweeps) = abi.decode(data, (Call[],
Sweep[]));` — a tuple type list holding array types fails to
parse, while a plain tuple and a plain array parse
(`docs/recall-solidity-v1.md`, "Miss analysis", relay-d-01).
Because all Solidity detectors share `sol-parser.js`, the
whole file is invisible to every detector in the family on
both files (`docs/recall-solidity-v1.md`, "Miss analysis",
relay-d-01). Of the three access-control misses, d-01 is the
only one a parser fix alone would catch: on a copy with the
decode statement replaced, the file parses and the detector
flags `execute` at once, with fund-call `call_.to.call`
(`:89`) and `HUB.transfer(sweep.recipient, sweep.tokenId,
balance)` (`:100`) (`docs/recall-solidity-v1.md`, "Miss
analysis", relay-d-01).

**Proposed change.** Accept `override` on modifier definitions
and tuple type lists holding array types in
`src/detection/sol-parser.js`, with a parse test per syntax
shape added beside the fix.

**Done when (TARGET).** Both files parse clean under all 11
Solidity detectors (skipped 0 on those files); relay-d-01
caught on re-run, taking Solidity recall to 4/7 (57.1%);
uniswap-c1 still missed on re-run (its second layer stands)
until G-07 lands.

**Depends on.** None. First parser item; unblocks G-07 and
G-18.

### G-05 — Parser: `layout at` erc7201, free file-level constants, user-defined value types

**Evidence.** 132 Solidity invocations skipped on 13
file/detector combinations in the r153 clean-code run: 5 Lido
files plus 1 IRM router fail on `layout at erc7201("…")`, 4
files fail on free file-level constants, SSV `SSVCoreTypes`
fails on a user-defined value type, Usual `constants.sol`
fails on a free constant. 6 Lido logic files plus 2 SSV files
are blind to the whole Solidity family. The r145 sweep itself
had recorded 88 of those skipped invocations in its JSON
without mentioning them in its doc
(`docs/detection-scorecard-v1.md`, "Sharpest results",
"Parser blindness is bigger than the recall rounds showed").

**Proposed change.** Accept the three syntax shapes in
`src/detection/sol-parser.js`: `layout at` storage-layout
annotations, free file-level constant declarations, and
user-defined value type definitions — each with a parse test
per shape.

**Done when (TARGET).** Parse-fail skipped Solidity
invocations on the same 118-file r153 set fall from 132 to 0,
or each remaining skip carries a named syntax cause; the 6
Lido logic files plus 2 SSV blind files each return
findings-or-clean from at least one Solidity detector
(skipped 0); every new finding on those files is judged with
a one-line reason pinned to `file:line`, per the
false-positive accounting rule in
`docs/track-c-report-standard-v1.md`.

**Depends on.** None. Runs beside G-04; the two parser items
may land as one change with separate tests per shape.

### G-06 — Audit rule: an errored invocation is not a silent detector

**Evidence.** SSV r142 reported 0 findings, but 4 invocations
had errored with `missing or empty required field: session_id`
and never ran (`ClusterLib`×rounding, `SSVClusters`×rounding,
`SSVNetworkViews`×access-control, `SSVStaking`×access-control;
verified in `r142-fetched/ssv/*.json`: 4 `session_id`
mentions, skipped 26 = 22 parse-fail + 4 session errors).
Those 4 invocations now yield 5 findings, all FP. UsualM r140
reported 0 findings, but 2 invocations had errored the same
way (verified in `r140-fetched/usual-m/*.json`: 2
`session_id` mentions, skipped 2); the new
`solidity-unchecked-erc20-transfer` detector (r139) now yields
4 findings on them, all FP
(`docs/detection-scorecard-v1.md`, "Sharpest results", "Two
old '0 finding' verdicts were partly sweep artifacts").

**Proposed change.** Add the rule to
`docs/track-c-report-standard-v1.md`: a sweep lists errored
invocations apart with count and cause; a report never states
"0 findings" while any invocation errored unless the errors
are listed in the same report.

**Done when (TARGET).** The standard text carries the rule;
the next Track C sweep report lists errored invocations apart
(count + cause) or states zero errored invocations; no sweep
report states "0 findings" while any invocation errored
without listing the errors.

**Depends on.** None. Doc change only; applies to every sweep
after it lands.

## P1 — Recall gains and noise

### G-07 — Cross-function tracking for access-control

**Evidence.** Uniswap-c1: the body of
`modifyLiquiditiesWithoutUnlock`
(`corpus/uniswap-c1/PositionManager.sol:182-188`) holds a
single call, `_executeActionsWithoutUnlock(actions, params);`
— not a state write, not `.call` / `.transfer` / `.send`, not
`selfdestruct`, not `delegatecall`. The fund movement sits two
internal hops away: the SWEEP branch in `_handleAction`
(`:271-273`) calls `_sweep`, and `_sweep` (`:499-502`) runs
`currency.transfer(to, balance)` over the whole contract
balance of that currency. `_pay` (`:528-537`) is internal too
(`docs/recall-solidity-v1.md`, "Miss analysis", uniswap-c1).
Relay-r-e1: all fund movement is delegated to internal
functions — `_pullOrderFunds` (`HUB.transferFrom`, `:304`),
`_chargeFees` (`HUB.transfer`, `:333`), `_runCalls`
(`HUB.transfer`, `:278`), `_finalizeWithdraw`
(`HUB.transfer`, `:352`) — and state writes sit in internal
functions too (`usedRequests[digest] = true`, `:206`)
(`docs/recall-solidity-v1.md`, "Miss analysis", relay-r-e1).
The detector searches only inside the entry function body,
with no tracking across functions: `collectStateWrites`
(`src/detection/solidity-access-control.js:161`) and
`collectSensitiveCalls` (`:296`) run on the entry body alone
(`docs/recall-solidity-v1.md`, "What
solidity-access-control looks for").

**Proposed change.** One-hop, then bounded-depth, internal-call
tracking: when an entry function calls an internal function,
the callee body counts as part of the entry for state writes
and fund calls. The guard check still runs on the entry
(`src/detection/solidity-access-control.js:393-394`).

**Done when (TARGET).** Access-control recall TARGET 5/5
(100%) with both cross-function misses caught on re-run;
Solidity recall TARGET at least 60% (at least 5 of 7) after
G-04 and G-07; each catch pins the internal hop it followed
(entry line, callee line, fund-call line).

**Depends on.** G-04 (the uniswap-c1 file must parse first).
G-12 is judged against the recall this item produces.

### G-08 — Harness: location-based match path, with site precision reported

**Evidence.** Two of the three Rust misses carry reason
`wrong-function`: the detectors fired on the right files, but
their finding text names no function, so the name-text match
rule cannot confirm the match (`docs/corpus-v1.md`, "First
harness run"). The match rule
(`scripts/measure-recall.cjs:211-216`) requires the finding
text to contain the labeled function name, case-insensitive.
R152 recommends the harness fix first, then detector emission
(`docs/recall-rust-v1.md`, "Recommendation for R154").
Hypothetical recount, manual, not official recall: location
rule only → 2/3 (66.7%); transpose caught (both findings at
line 19 sit inside `transpose`, lines 12-22), mopa caught
(finding at line 23 sits inside `downcast_data_ptr`, lines
22-25), http-reserve still missed (zero findings)
(`docs/recall-rust-v1.md`, "Hypothetical recount").
Site-precision caveat: the transpose credit overstates site
precision, since the credited findings sit on the loop index
at line 19, not on the guard at lines 15-16
(`docs/recall-rust-v1.md`, "Hypothetical recount" and "Gap-plan
inputs", item 7).

**Proposed change.** Add a location-based match path alongside
the name-text path, never replacing it: caught when the
finding's evidence line falls inside the labeled function's
line span in the file (from the `fn NAME` definition line to
its closing brace). As a first cut, allow a file-level match
when the file holds exactly one function and the finding comes
from the expected detector — all three Rust corpus files hold
exactly one function each (`transpose-overflow.rs:12`,
`http-reserve-overflow.rs:13`, `mopa-transmute.rs:22`), so the
cut is exact here — gated on the single-function condition, or
it will over-credit multi-function files later. Keep the
name-text rule as an OR branch so Solidity labels keep
working unchanged. Record site precision per catch: finding
line against labeled flaw-site line in the per-bug row.

**Done when (TARGET).** A re-run shows Rust recall TARGET 2/3
(66.7%) via the location path; the transpose catch carries the
site-imprecision note (finding line 19, guard lines 15-16);
Solidity baseline unchanged at 3/7 on re-run.

**Depends on.** None. Harness first, per the r152 order; G-09
follows.

### G-09 — Detectors: enclosing-function emission for all five Rust detectors

**Evidence.** A grep for `enclosing` across
`src/detection/rust-*.js` returns nothing (verified in this
round, 2026-12-02). Finding fields are built from the pattern
and the match alone, for example
`src/detection/rust-transmute.js:179-205` and
`src/detection/rust-unchecked-arithmetic.js:168-200`; no
detector holds a regex for `fn NAME` or tracks brace depth, so
no detector knows which function a match sits in. The
normalizer adds no function field either: `normalizeRawFinding`
(`src/detection/normalized-record.js:84`) passes through the
fields the detector built (`docs/recall-rust-v1.md`, "The
wrong-function question"). Hypothetical recount: detector name
emission only → 1/3 (33.3%); transpose caught, mopa still
missed, http-reserve still missed
(`docs/recall-rust-v1.md`, "Hypothetical recount").

**Proposed change.** Emit the enclosing function name in
finding text for all five Rust detectors — an
`enclosing_function` field on the evidence entry, named in the
description — derived by a brace-depth scan from the match
line upward, or a `fn`-definition scan over the file.

**Done when (TARGET).** All five detectors emit an enclosing
name on findings; the name-text rule alone catches transpose
on re-run (TARGET 1/3 via emission alone, matching the r152
recount); mopa still missed until G-10 lands (emitted name
`downcast_data_ptr` does not contain the label name); each
finding is triagable by name without opening the file.

**Depends on.** G-08 (harness first). G-09 cannot fix mopa on
its own and cannot fix http-reserve (no finding exists to
annotate).

### G-10 — Labels: mopa and http-reserve name corrections

**Evidence.** The mopa label names `downcast_ref_unchecked`
(`corpus/labels.json`, rust-RUSTSEC-2021-0095 entry) while the
file defines `downcast_data_ptr`
(`corpus/rust/RUSTSEC-2021-0095/mopa-transmute.rs:22`); the
advisory name appears nowhere in the file
(`docs/recall-rust-v1.md`, "Per-bug analysis", mopa). The
http-reserve label names `HeaderMap::reserve`
(`corpus/labels.json`, rust-RUSTSEC-2019-0033 entry) while the
file defines a free function `reserve`
(`corpus/rust/RUSTSEC-2019-0033/http-reserve-overflow.rs:13`).
The substring test would fail even on a finding that named
`reserve` (`docs/recall-rust-v1.md`, "Per-bug analysis",
http-reserve).

**Proposed change.** Correct both as logged data corrections,
not as detector wins: mopa label function →
`downcast_data_ptr`, or rename the file's function to
`downcast_ref_unchecked` — one of the two, logged with round
and reason; http-reserve label function → bare `reserve`, or
add a last-segment match to the rule so `HeaderMap::reserve`
matches a finding that names `reserve`. Changing labels
changes measured recall history, so the correction and its
reason must be written down with the round, not folded
silently into a detector result (`docs/recall-rust-v1.md`,
"Recommendation for R154", step 3).

**Done when (TARGET).** Both corrections logged with round and
reason; a re-run after G-09 shows mopa caught via the
name-text rule; http-reserve still missed until G-15 lands (no
finding exists to match). Under G-08 alone the correction adds
nothing to the count — the location rule never needed the
name — and that is recorded beside the correction, not hidden.

**Depends on.** G-09 for the mopa verification; G-08 covers
the count either way.

### G-11 — Weak-randomness contexts: outermost blockhash and division-as-bit-extraction

**Evidence.** `flip` sits at
`corpus/ethernaut/coinflip/CoinFlip.sol:13-30`. Line 14 is its
entropy source: `uint256 blockValue =
uint256(blockhash(block.number - 1));`. `blockhash(...)` is an
entropy source under `isBlockEntropy`
(`src/detection/solidity-weak-randomness.js:89`), but a source
is flagged only inside one of three contexts (`:152-166`,
`:198-226`): (a) inside a hash-call argument — `HASH_CALLS`
(`:82`) holds `keccak256`, `sha256`, `sha3`, and `blockhash`
is not among them; here `blockhash` is the outermost call, not
a hash argument; (b) as a `%` operand — the code uses division
`/ FACTOR` (`CoinFlip.sol:21`), not modulo; (c) as an
initializer or assignment right side to a name matching
`/seed|random|rand|entropy/i` (`SEED_NAME`, `:83`) — the names
used are `blockValue`, `lastHash`, and `coinFlip`, none of
which match. All three contexts miss at once. The
predictability is real: `blockhash(block.number - 1)` is public
before the flip transaction executes, and division by `FACTOR`
(`:7`, value 2^255) extracts the top bit as the coin side
(`docs/recall-solidity-v1.md`, "Miss analysis",
ethernaut-coinflip). The detector stays silent even on its own
labeled file (`docs/recall-solidity-v1.md`, "Override runs").

**Proposed change.** Add contexts: (a) a block-entropy call as
the outermost call whose value feeds arithmetic or a
comparison; (b) division-as-bit-extraction — division of an
entropy-derived value used in a branch; (c) seed-name list
gains `blockValue` / `lastHash` / `coinFlip`, or a value-flow
check that replaces the name list for this path.

**Done when (TARGET).** Weak-randomness catches CoinFlip on
re-run (TARGET 1/1); the added contexts add TARGET at most 2
FP on the same 118-file r153 clean-code set, each judged with
a one-line reason pinned to `file:line`.

**Depends on.** None. CoinFlip parses clean already.

### G-12 — Noise: `solidity-access-control`, 27 FP

**Evidence.** 27 FP, 22.88 per 100 invocations, over 118
invocations (`docs/detection-scorecard-v1.md`, "FP rate per
detector"). Two detectors carry 50 of the 62 false positives;
this one carries 27 of them (`docs/detection-scorecard-v1.md`,
"FP rate per detector"). It is also the family's best recall
detector (2/5 on labeled ground truth,
`docs/recall-solidity-v1.md`, "Recall per detector"). The
Solidity family FP rate is 3.00 per 100 invocations (3.34 per
100 parsed inv) (`docs/detection-scorecard-v1.md`, "FP rate
per family").

**Proposed change.** Read the 27 verdicts in the r153
measurement record, group them by the code fact that kills
each finding, and narrow the largest group first. One finding
per function stays as is. No narrowing lands without a
recall re-run beside it.

**Done when (TARGET).** Access-control FP on the same
118-file set TARGET at most 12 (at most 10.17 per 100 inv);
access-control recall after the narrowing is at least the
recall measured right before the narrowing — no caught label
lost to the cut.

**Depends on.** G-04 and G-07 (narrowing is judged against
unblocked recall). G-05 may add new findings on the blind
files; those are judged fresh and count toward the same
target on re-run.

### G-13 — Noise and language gate: `rust-unchecked-arithmetic`, 23 FP, all cross-language

**Evidence.** 23 FP, 19.49 per 100 invocations, over 118
invocations (`docs/detection-scorecard-v1.md`, "FP rate per
detector"). All 23 findings sit on `.sol` files; Solidity 0.8
arithmetic is checked (revert, not wrap), and 8 of the 23
matches are in NatSpec comment lines, not code
(`docs/detection-scorecard-v1.md`, "Sharpest results"). The
Rust regex family FP rate is 3.90 per 100 invocations — all
cross-language on `.sol`
(`docs/detection-scorecard-v1.md`, "FP rate per family"). The
detectors have no language gate: under override,
`rust-unchecked-arithmetic` fires bracket arithmetic in a
Solidity file (`dvd-naive-receiver`, counted "caught" only
because that label carries `function: null`) and in a
TypeScript file (`docs/recall-rust-v1.md`, "Override runs").
The single 1/24 override "caught" is that cross-language
artifact, not Rust recall (`docs/recall-rust-v1.md`,
"Override runs").

**Proposed change.** A language gate for the five Rust regex
detectors: refuse (skipped, with a language reason) when the
record language is set and not Rust, and when the file
extension is not `.rs`. Plus comment-line exclusion for
bracket-arithmetic matches: a match inside a comment line
does not fire.

**Done when (TARGET).** `rust-unchecked-arithmetic` FP on the
same 118-file `.sol` set TARGET 0 cross-language findings;
positive controls still fire on `.rs` input (bracket
arithmetic 1 finding, per the r152 controls table in
`docs/recall-rust-v1.md`, "Contrast"); the override run no
longer counts `dvd-naive-receiver` as caught under
`rust-unchecked-arithmetic`.

**Depends on.** G-03 (shared language-reason vocabulary).
G-13 must not drop Rust-language findings; the positive
controls are the check.

### G-14 — New detector: attestor balance-delta logic (Relay N1)

**Evidence.** Label relay-n1 is no-detector:
`detector-expected` is null in `corpus/labels.json`; the label
note states no detector exists for TypeScript attestor logic
(`docs/recall-web-v1.md`, "Miss analysis", relay-n1). The
flaw, pinned to source lines: the memo scan collects every
order-id-shaped token into `referencedOrderIds`
(`corpus/relay/n1/solana-vm-index.ts:596-610`, regex
`ORDER_ID_SCAN_REGEX` at `:54`); the multi-order case only
warns (`:618-630`, `if (referencedOrderIds.size > 1) {
logger.warn(...)}`); the SOL branch then returns the full
balance delta (`:641`, `return BigInt(postBalance) -
BigInt(preBalance)`) and the SPL branch returns `postAmount -
preAmount` (`:671`). Nothing in the function splits the delta,
binds the amount to one order, or rejects the transaction
(`docs/recall-web-v1.md`, "Miss analysis", relay-n1). No taint
pattern fits this shape: `getSolverPaidAmount` calls no sink
at all; its data comes from a Solana RPC response, which no
detector lists as a source, and its return value is plain
bigint arithmetic, not a call into a sink
(`docs/recall-web-v1.md`, "Miss analysis", relay-n1).

**Proposed change.** A new detector for attestor balance-delta
logic: flag a function that (a) counts referenced order ids,
(b) warns or branches on count greater than 1, and (c) returns
a full balance delta without splitting it by order or
rejecting the transaction.

**Done when (TARGET).** The detector flags relay-n1 on the
labeled file (TARGET 1/1 once `detector-expected` is set on
the label); it stays silent on TARGET at least 3 clean
counterexamples built with the detector (single-order return,
multi-order reject, multi-order split).

**Depends on.** G-16 only when the detector uses the JS parse
path; a regex-first cut over raw text has no dependency.
Either way, parse success alone is not a catch (see G-16).

### G-15 — New pattern: `next_power_of_two` and capacity-feeding arithmetic

**Evidence.** `http-reserve-overflow.rs:17`,
`wanted.next_power_of_two()`, is the wrapping call at the
heart of the flaw, but no pattern mentions
`next_power_of_two` or any other wrapping method call; the
pattern list covers only bracketed arithmetic and four
allocation-sizing call names
(`src/detection/rust-unchecked-arithmetic.js:95-115`). Line
14, `let wanted = current_cap + additional;`, is general
arithmetic — the exact shape the scope narrowing excludes
(`src/detection/rust-unchecked-arithmetic.js:19-26`). Line 13
is a near miss for the allocation pattern: the keyword
`reserve` is in the allocation list, but the regex
(`src/detection/rust-unchecked-arithmetic.js:109`) requires an
arithmetic operator inside the parentheses after the name, and
the parentheses here hold type annotations with no operator
(`docs/recall-rust-v1.md`, "Per-bug analysis",
http-reserve). The run produced zero findings, zero skipped,
no errors. Recovery needs a detector change: a pattern for
wrapping capacity calls such as `next_power_of_two`, or a
pattern for arithmetic whose result feeds a capacity
computation. That carries a noise cost the current narrowing
was written to avoid — `next_power_of_two` on a small literal
is harmless, so a bare call pattern would need a guard of its
own (`docs/recall-rust-v1.md`, "Per-bug analysis",
http-reserve). Hypothetical recount: any of the r152 fixes
plus a new pattern covering `next_power_of_two` → 3/3 (100%),
but that is detector scope work with its own noise review
(`docs/recall-rust-v1.md`, "Hypothetical recount").

**Proposed change.** A pattern for wrapping capacity calls
(`next_power_of_two` and kin) with a guard: fire only when
the call result feeds a capacity or growth decision, or when
the argument is not a small literal. Noise review first: count
matches on a clean Rust sample before the pattern lands.

**Done when (TARGET).** The pattern fires on
`http-reserve-overflow.rs:17`; Rust recall TARGET 3/3 when
combined with G-08 and G-10; findings on the clean Rust sample
counted and listed, TARGET at most 2.

**Depends on.** G-10 (label name correction — a finding on
line 17 must match the corrected label name, or match by
location under G-08). G-13's language gate must not block
this pattern on `.rs` input.

### G-16 — JS parser: TypeScript type-stripping

**Evidence.** The JS parser is Acorn for plain JavaScript
(`src/detection/js-parser.js:112-134`, module attempt then
script attempt). The first TS-only construct in relay-n1 is
line 35, `import type { TxHints } from "../..";` — the first
34 lines parse clean, adding line 35 fails with `Unexpected
token (35:12)`. Type annotations run through the whole file
(`:550-561` parameter types, `:597` `new Set<string>()`), so
fixing line 35 alone would not unblock the file; a
type-stripping step would be needed
(`docs/recall-web-v1.md`, "Miss analysis", relay-n1). The JS
tainted family cannot read the only TS file in the corpus
(`docs/recall-web-v1.md`, "Gap-plan inputs", item 3).

**Proposed change.** A type-stripping step before the JS parse
(strip `import type`, annotations, generics) or a TS-aware
parse path. The strip step must preserve line numbers — replace
stripped text with spaces, never delete lines — so finding
lines still pin to source lines.

**Done when (TARGET).** `solana-vm-index.ts` parses under the
JS family (skipped 0 on that file); JS tainted detectors run
over relay-n1 without parse failure; relay-n1 stays
no-detector until G-14 lands — parse success alone is not a
catch.

**Depends on.** None.

## P2 — Coverage expansion

### G-17 — Corpus: labeled `.py` and `.php` files

**Evidence.** The corpus holds zero `.py` files and zero `.php`
files, so the Python and PHP detectors have no ground truth in
their own language at all (`docs/recall-web-v1.md`, "Ground
truth measured"). Official web2 recall is not measurable — no
label in the corpus expects a JS, Python, or PHP detector
(`docs/recall-web-v1.md`, "Status"). Positive controls prove
the detectors fire on matching input (12 controls, 1 finding
each — `tainted-xss` on `document.write(d)`,
`tainted-pickle` on `pickle.loads(input())`,
`tainted-php-sql-injection` on a PHP query with `$_GET`, and
kin; `docs/recall-web-v1.md`, "Contrast").

**Proposed change.** Add labeled files: at least 2 `.py`
files and at least 2 `.php` files, each with
`detector-expected` set, a function pin, flaw, CWE, and
label-source, following the `labels.json` schema in
`docs/corpus-v1.md`. Prefer real vulnerable files; honestly
labeled synthetic files follow the same rule as the Rust
labels (header and label say synthetic).

**Done when (TARGET).** Corpus holds TARGET at least 2 labeled
`.py` files and at least 2 labeled `.php` files; Python recall
and PHP recall are each reported as a measured number instead
of "not measured" — whatever the value is.

**Depends on.** None. Corpus work runs in parallel with code
work.

### G-18 — Corpus: labels for the 8 unmeasured Solidity detectors

**Evidence.** Eight of the eleven Solidity detectors have no
measured recall (no labels): `solidity-unprotected-initializer`,
`solidity-rounding`, `solidity-tx-origin`,
`solidity-oracle-dependence`, `solidity-signature-replay`,
`solidity-unchecked-call`,
`solidity-cross-function-reentrancy`,
`solidity-unchecked-erc20-transfer`
(`docs/recall-solidity-v1.md`, "Recall per detector"). Eight
of the eleven detectors produce zero findings across the whole
corpus (24 files) (`docs/recall-solidity-v1.md`, "Override
runs").

**Proposed change.** One labeled file per unmeasured detector
(8 files minimum), each with `detector-expected` set and a
function pin, from a real vulnerable file or an honestly
labeled synthetic file.

**Done when (TARGET).** All 11 Solidity detectors have at
least 1 expecting label; recall per detector is reported as a
number for all 11.

**Depends on.** G-04 and G-05: new label files must parse
clean first, or the new labels repeat the r150 blindness.

### G-19 — Corpus: more Rust labels, including real-crate ground truth

**Evidence.** Denominator is 3 labels, all synthetic minimal
reproductions of advisory-described patterns (the RustSec
advisory database carries advisory text only, no vulnerable
crate source). 0/3 carries a wide confidence interval and must
not be read as "the Rust detectors are 0% effective in
general" (`docs/recall-rust-v1.md`, "Status"). No real Rust
code with a labeled bug was available
(`docs/recall-rust-v1.md`, "Not checked"). `rust-unwrap-expect`
and `rust-static-mut` are not measured — no labels
(`docs/recall-rust-v1.md`, "Recall per detector").

**Proposed change.** Add at least 3 more Rust labels (TARGET
at least 6 total), at least 2 from real crate code (vulnerable
crate versions named in RustSec advisories) or a documented
fetch failure explaining why real code could not be used; add
at least one label each for `rust-unwrap-expect` and
`rust-static-mut`. Synthetic files keep the "synthetic" label
in header and label.

**Done when (TARGET).** Rust labels TARGET at least 6;
`rust-unwrap-expect` and `rust-static-mut` each have at least
1 expecting label; Rust recall is reported on the larger
denominator as a measured number.

**Depends on.** None.

### G-20 — Digest-scope question: does the signature bind that parameter

**Evidence.** The confirmed flaw in relay-r-e1 is not "no
caller check" in the syntactic sense — `execute` is designed
without a caller permission and its oracle signature is
genuine. The flaw is digest scope:
`_executeAndWithdrawRequestDigest`
(`corpus/relay/r-e1/RelayExecutor.sol:364`) binds inChainId,
inCurrency, outChainId, outCurrency, outAmountMinimum,
depository, orderAddress, receiver, data, fees, nonce, and
deadline, but it does not bind the resolver address or its
payload (`~/workspace/bugbounty-defi/relay/SUBMISSION-R-E1.txt:26-32,46-54`).
A mempool front-runner can call `execute` first with its own
resolver, reuse the same signed request, and take the solver
spread. No detector pattern asks "does this signature bind
that parameter". Even a cross-function-tracking variant of the
detector would only flag `execute` as an unguarded entry that
moves funds — it could not name the digest-scope hole
(`docs/recall-solidity-v1.md`, "Miss analysis", relay-r-e1).
On relay-r-e1, all ten other Solidity detectors parse clean
and stay silent, including `solidity-signature-replay`, which
also never checks digest scope (`docs/recall-solidity-v1.md`,
"Override runs").

**Proposed change.** A new rule class — digest-scope check:
for each EIP-712 digest or hash helper, list the struct fields
bound against the parameters the signed function consumes;
flag a consumed parameter that is not bound. Start with the
Relay shape (resolver address and payload).

**Done when (TARGET).** The rule flags the relay-r-e1 digest
at `:364` (TARGET 1/1 on the labeled shape); FP check TARGET
at most 2 on the same 118-file r153 clean-code set, each
judged with a one-line reason pinned to `file:line`.

**Depends on.** None. Separate from G-07: the two findings
would both land on relay-r-e1 under different rules for
different flaws.

### G-21 — Fee-cap and payload-bound rule (relay-b-01)

**Evidence.** Label relay-b-01 is no-detector:
`detector-expected` is null in `corpus/labels.json`; the label
note states no detector reads unbounded-fee / missing fee-cap
checks (`docs/recall-web-v1.md`, "Miss analysis",
relay-b-01). The flaw: `buildPayload` copies `input.usdcFee`
verbatim into the signed Lighter transfer message with no
upper bound, no fee-cap check, and no fee-less-than-amount
check, while the fee is paid from the shared Lighter depository
balance, so any spender can drain the shared pool
(`corpus/relay/b-01/LighterVmPayloadBuilder.sol`, 372 lines)
(`docs/recall-web-v1.md`, "Miss analysis", relay-b-01). The
flaw is a missing numeric bound on a fee field copied into a
signed payload — a business-rule check about amounts, not a
taint flow from a source to a sink (`docs/recall-web-v1.md`,
"Miss analysis", relay-b-01).

**Proposed change.** A new rule class — value-bound checks on
payload fields: flag a numeric field copied into a signed or
serialised payload with no upper-bound check in the same
function. Start with fee fields.

**Done when (TARGET).** The rule flags relay-b-01
`buildPayload` (TARGET 1/1 on the labeled shape); FP check
TARGET at most 2 on the same 118-file r153 clean-code set,
each judged with a one-line reason pinned to `file:line`.

**Depends on.** None, with one precondition: the b-01 file
must parse clean under `sol-parser.js` first; when it fails,
the fix belongs to G-04 / G-05 before this item is measured.

### G-22 — DVD coverage: flaw-shape notes for the 8 no-detector labels

**Evidence.** The 8 Damn Vulnerable DeFi labels are
no-detector: no detector claims their flaw class (flash-loan,
governance, upgrade abuse). That is a coverage gap, not a miss
(`docs/recall-solidity-v1.md`, "Ground truth measured";
`docs/corpus-v1.md`, "Label counts": damn-vulnerable-defi 8
labels, 0 measured, 8 no-detector).

**Proposed change.** For each of the 8 labels, write a
flaw-shape note naming the detector class that would be needed
and the lines that carry the flaw. Detector builds for these
classes are excluded from this plan — see "Not in this plan".

**Done when (TARGET).** All 8 labels carry a flaw-shape note;
DVD recall stays "not measured" with the per-label gap stated,
never restated as 0%.

**Depends on.** None.

**Round 182 — PARTIALLY CLOSED (5 of 8 DVD labels + 2 of 4
Ethernaut labels now measured).** The round-182 design round
built 4 detectors for the 5 most realistic no-detector labels
(`solidity-arbitrary-call` for dvd-truster and
dvd-climber-timelock, `solidity-spot-price` for
ethernaut-dex, `solidity-strict-balance-equality` for
dvd-unstoppable, `solidity-push-payment-dos` for
ethernaut-king). Recall moves 29/29 → 34/34 (100%),
no-detector 12 → 7, FP sweep 24 findings unchanged (zero
new findings from the four detectors). The 7 labels that
stay no-detector are recorded with evidence in F-04 below —
each deferred for a stated, evidence-based reason, not for
lack of trying: the naive-receiver file does not parse, the
side-entrance shape would flag audited Aave code, the
selfie shape needs helper resolution, the climber vault is
sound in isolation, delegation is proxy-indistinguishable,
and force is an empty contract.

**Round 183 — PARTIALLY CLOSED further (6 of 8 DVD
labels + 2 of 4 Ethernaut labels now measured).** The
round-183 design round built 1 detector for the
selfie governance half (`solidity-vote-gated-action`
for dvd-selfie-governance), including same-file helper
resolution with polarity tracking — the exact
capability the round-182 note said was needed. Recall
moves 34/34 → 35/35 (100%), no-detector 7 → 6, FP
sweep 24 findings unchanged (zero new findings from
the new detector). The 6 labels that stay
no-detector are recorded with evidence in F-04 below.

## Follow-ups after G-22 (round 178)

G-01–G-22 are all CLOSED. The items below are follow-ups recorded
after the plan closed, each pinned to concrete round-178 evidence.
They are NOT new G numbers: a G number in this plan names a gap
measured by the r149–r153 harness, and these items are audit
follow-ups, not harness gaps. Each closes only when its stated
re-run is recorded in a round doc with the new numbers.

### F-01 — Inter-procedural value-flow for access control (cross-file invariants)

**Evidence.** `ResourceMetering._metered`
(`src/L1/ResourceMetering.sol:85-94`, `op-contracts/v9.0.0`)
divides by `targetResourceLimit`
(`maxResourceLimit / elasticityMultiplier`, `:85-86`) and by
`targetResourceLimit * baseFeeMaxChangeDenominator` (`:93-94`).
Both divisors are nonzero in every reachable config only because
of invariants enforced in ANOTHER contract:
`SystemConfig._setResourceConfig` (`:506-529` in the `v9.0.0`
clone) requires `elasticityMultiplier > 0` and exact divisibility
(`(max / elasticity) * elasticity == max`). The one config the
invariants admit with a zero divisor is `maxResourceLimit == 0`,
which makes every deposit revert — fail-closed, owner-settable
only. No detector in this repo can state that: it needs
value-flow across procedures AND across files, from the division
back through `_resourceConfig()` to the setter's requires in
another contract. This is the same analysis the access-control
doc's round-175 note names as missing for the `_accrueInterest`
write (interest computed from a caller-chosen `marketParams`
through an external IRM call) and for the `settle` /
`fallbackExit` settle legs — the residual 12 FP access-control
findings on the 118-file set are, in the main, this gap.

**Proposed direction.** Inter-procedural value-flow: track a
value from its use back through same-file callees, then across
files to the setter that constrains it, and report the invariant
chain (or the absence of one) as evidence. Start with the
narrowest sound shape — a divisor whose every setter path in the
repo carries a `> 0` / exact-divisibility require — and measure
against the 12 residual FP before widening. No new G number, no
detector change, until a design round with labeled ground truth
exists for it (the same bar G-22 sets for DVD detector builds).

**Done when (TARGET).** A design round records the rule, the
118-file access-control count moves, and recall is re-measured
(29/29 must hold). Until then this item stays open and the
`_metered` division stays a manual-review call with the
SystemConfig pin above.

**Round 181 — PARTIALLY CLOSED (same-file value-flow).**
The round-181 design round built the same-file half of this
item: `src/detection/sol-value-flow.js` (three-valued taint,
CONSTANT / STATE / TAINTED — see
`docs/solidity-value-flow-v1.md`) and wired six narrowings
off it (V3 / V4 / V6 in the access-control detector, the
branch-chain and registry-lookup guards in `sol-guards.js`,
R7-cross). Measured: the 118-file access-control count
moves 12 → 10 (FP sweep 26 → 24, FP rate 0.44 → 0.41 per
100 invocations, zero new findings) and recall re-measured
at 29/29. The CROSS-FILE half stays OPEN: `_metered`'s
divisor invariants live in another contract
(`SystemConfig`), and the remaining ten access-control
findings need either cross-file reasoning (`placeExitRequest`'s
freshness id in `_createRequest`, another file) or a loop
invariant (`settle` / `fallbackExit`'s bound) or are
deliberately open (`createCampaign` ×3, the
`_accrueInterest` re-pins). See the round-181 report
(`~/workspace/sentinel-bounty/capability-report-r181.md`)
for the per-finding accounting.

**Round 188 — CROSS-FILE MACHINERY BUILT, F-01 STILL OPEN.**
The cross-file half now exists as machinery, not as a
verdict. `src/detection/sol-file-index.js` (new) builds a
file index from the real import graph
(`buildFileIndex`, `resolveImport`, `getBaseContract`,
`resolveSymbol`, `resolveSuperFunction`,
`resolveBareCall`, `resolveLibraryCall`,
`resolveQualifiedCall`), and `src/detection/sol-value-flow.js`
traces across files with provenance hops when the index
is given (no index → round-181 behavior exactly).
Measured on the real files: the Lido `placeExitRequest`
request id is proven STATE (`_createRequest` in
ExitBookBase → `add` in ExitBookLib → `id = ++self.nextId`,
a monotonic stored counter) — but the FINDING stays
open, because the written value is the caller-chosen
`vault` parameter and no fresh-key narrowing exists yet
(that rule lives in `solidity-access-control.js`, not in
the value-flow module; pattern 34 pins it as a known
limitation). The PDG→FDG delegation closes IN-PROCESS
(the initializer detector wires the index; pattern 35) —
but the record path (CLI / `runDetector`) JSON round-trips
the record and drops the live index, so a record-based
sweep still flags PDG; closing it in a sweep needs a
record-schema decision. And the canonical F-01 demo
itself — `_metered`'s divisor through the
`_resourceConfig()` override in OptimismPortal2 — traces
to the override and HONESTLY STOPS at the assembly wall:
the override assigns its named return `config_` only in
inline assembly, so the divisor is TAINTED with the
override hop recorded, and the
`SystemConfig._setResourceConfig` requires
(`elasticityMultiplier > 0`, exact divisibility) are NOT
proven by the machinery. The `_metered` division stays a
manual-review call, now with a provenance chain attached.
F-01 closes only when a detector consumes the machinery
on a real sweep AND the `_metered` invariant chain is
proven end-to-end (or the assembly wall is shown to be
unavoidable and the item is re-scoped). See
`docs/solidity-value-flow-v1.md`, "Cross-file value-flow
(round 188)".

**Round 190 — F-01 MOSTLY CLOSED (rules wired, sweep
bundled).** The record-schema decision is made and
implemented: a record carries its project files
serializably as `record.files: [{ filename, content }]`
(caps 200 files / 1M chars per file / 8M total,
fail-closed), and `scanRecord` rebuilds the live index
from them on every scan (`fileIndexForRecord`); the
118-file FP harness bundles the target's files for the
two index-consuming detectors only
(`solidity-access-control`,
`solidity-unprotected-initializer`). Two detector rules
consume the machinery: V9 (fresh-key — a write under a
protocol-fresh key can only create a new slot; closes
pattern 34 `placeExitRequest` in the corpus AND in the
bundled sweep) and V10 (hash-commitment — a write under
a keccak-bound id with a bound value; closes the four
LidoLend `_accrueInterest` findings on the complete
`r145-clones/lend` tree). The `_metered` chain closes at
the value-flow level: the assembly interpreter recognizes
the pure-copy shape (`config_ := config`), so
`targetResourceLimit` traces STATE through the real
OptimismPortal2 v9 override, and the `_setResourceConfig`
requires were verified taint-irrelevant (one-shot
`initialize` caller, no runtime setter in v9). Measured:
FP sweep 22 → 21 (bundled; the after-set is a strict
subset of the before-set — exactly the `placeExitRequest`
finding removed, zero added), recall 35/35 (100%, 2x),
suite 3,197 tests green. What stays open: the four
LidoLend findings still flag in the SWEEP (its Lido
bundle lacks `src/interfaces/`, so `MarketParamsLib.id()`
resolution fails closed there — a sweep-set gap, not a
rule gap); fixture 39 honestly still fails (it has the
hash but no guard and no creation); V10 does not cover
`-=` writes or a write directly in the entry (no hop);
a recognized assembly assignment takes precedence over
a Solidity assignment to the same named return
regardless of source order (pinned; no live case mixes
the two). F-01's remaining work is the sweep-set gap
(add the missing `interfaces/` files to the Lido bundle
or accept the 4 as the sweep's known residual) and the
V10 coverage gaps above — tracked as the round-190
follow-ups, not as a new gap number.

**Round 201 — sweep-set gap CLOSED (bundle definition
change, user-approved).** The FP harness bundle is now the
swept set plus interface-context files: every
`interfaces/*.sol` under the target's source tree
(recursive, excluding mocks/test/node_modules), deduped
against the swept set, carried in `record.files` only and
never swept (118 files / 6,490 invocations unchanged).
Lido context is 26 files from the complete clones tree
(`r145-clones/<repo>/src/**/interfaces/`; its 53 scope
files are byte-identical to the fetched scope copies),
Usual 6, SSV 0 (already swept), Merkl/Aave/Ethena 0.
Counts are pinned per target and a changed tree fails
loudly. Measured: FP 15 under the legacy round 190-200
bundle definition → 11 under the round-201 definition
(exactly the four LidoLend `_accrueInterest` findings
removed, after-set a strict subset, 0 added; the legacy
definition reproduces 15 exactly via
`--no-interface-context`). **Comparability warning:**
round-201 FP counts are NOT directly comparable to
round 190-200 counts — the bundle definition changed;
reports state both numbers. What stays open from F-01:
only the V10 coverage gaps above (`-=` writes, write
directly in the entry, fixture 39).

**Round 203 — V10 coverage gaps CLOSED; F-01 closed.**
`-=` writes take the same bound-value proof on the
subtrahend (checked arithmetic reverts an underflow),
and a write directly in the entry (no hop) proves H2
against the write's own position (`opPosition`), with
H4 accepting a direct entry writer that computes the
id through the same hash behind its own slot guard.
H4 also now collects compound and `delete`
guard-field writes — before this round only `=` was
collected, so a `+=` mint of an empty slot was
invisible to H4; only `=`, `+=`, `++` are legitimate
guard-field writes, `-=` / `--` / `delete` fail
closed. Fixture 39 is reclassified from open gap to
honest negative: it omits the guard and the creation
by construction, so closing it would mean excusing a
write with nothing to bind to — it stays failing, by
design. Measured: FP 11 → 11 under the round-201
bundle definition (after-set identical to before-set,
0 removed, 0 added — no live sweep site uses the new
shapes), recall 35/35 (100%, 0 missed) before and
after, suite 3,260 → 3,273 (+13 tests). F-01 has no
remaining tracked work.

### F-02 — Guard-set-before-call reentrancy (deferred, round 178)

**Evidence.** `CrossDomainMessenger.relayMessage`
(`:209-306`) — see `docs/detection-solidity-reentrancy-v1.md`,
"Not modeled (round 178)". Three candidate rules were examined
and all three fail on the concrete code (strict rule: post-call
writes to `successfulMessages` / `failedMessages` are never
written before the call; per-finding variant: hides branch writes
paired with the same call site; dominance variant: needs a
guard-value proof `_sender != DEFAULT_L2_SENDER` the detector
cannot do syntactically). FP-corpus pattern 23 pins the shape as
a known limitation.

**Proposed direction.** Dominance + termination analysis plus a
guard-value proof, as a design round — not a narrowing round.
Until then the pattern stays flagged.

### F-03 — Cross-function self-funded entry (deferred, round 178)

**Evidence.** `StandardBridge.bridgeERC20To` (`:217`) — see
`docs/detection-solidity-access-control-v1.md`, "Deliberately
NOT narrowed (round 178)". The R7 self-funded rule needs a
top-level unconditional `transferFrom` in the ENTRY body; here
the pull lives in the callee `_initiateBridgeERC20`. Extending
R7 across the call needs the same cross-function value reasoning
as F-01.

**Proposed direction.** Fold into the F-01 design round: a
self-funded entry through a callee is a value-flow claim about
the callee's pull, not a syntactic one about the entry body.

**Round 181 — CLOSED.** The R7-cross rule in the
access-control detector (`docs/detection-solidity-access-control-v1.md`,
"Narrowing (round 181, value-flow)"): a state write in a
callee, dominated by a pull from a sender-bound parameter in
the same callee, is not a finding. The
`StandardBridge.bridgeERC20To` finding closes (FP-corpus
pattern 32). The amount correspondence is NOT verified (the
same limitation as R7), and a pull in the ENTRY with the op
in the callee is still not covered — both pinned as known
limitations.

### F-04 — Remaining no-detector labels (deferred with evidence, round 183; extended round 204; F1/F2 closed round 205; F3 closed round 206; side-entrance closed round 209; extended round 213)

**Evidence.** 6 labels stay no-detector after round
183, each deferred for a stated reason measured or
read from the labeled file itself — see
`docs/corpus-v1.md`, "Round-183 detectors (round 183,
G-22)", and the detector docs for the shapes that DID
land. Round 183 caught `dvd-selfie-governance` with
`solidity-vote-gated-action`
(`docs/detection-solidity-vote-gated-action-v1.md`);
the entry below records the split. Round 204 adds 4
more no-detector labels (the confirmed Chainlink VRF
F1–F4 findings), taking the no-detector count to 10 —
see the round-204 entry at the end of this section.

- `dvd-naive-receiver`
  (`NaiveReceiverPool.sol`): the file did not parse
  under the subset parser — slice syntax
  `msg.data[msg.data.length - 20:]` at :88 — until
  round 192 added `SliceExpression` support. Round-204
  probe: the file now parses and detectors fire
  (access-control on `flashLoan`/`withdraw`/`deposit`,
  reentrancy and unchecked-erc20 on `flashLoan`), but
  none of those findings is the labeled flaw. The flaw
  shape itself (a fixed fee pulled from a parameter
  receiver) is indistinguishable from legitimate
  ERC3156 pull-repayment, which the pool's own
  `transferFrom(receiver, ...)` performs by design, so
  the label stays no-detector — claiming the generic
  access-control hit as a catch would score recall for
  the wrong reason.
- `dvd-side-entrance`
  (`SideEntranceLenderPool.sol`): the flaw needs
  cross-function reasoning — a balance-based
  repayment check (`address(this).balance >=
  balanceBefore`) PLUS a payable `deposit()` that
  credits the caller's internal balance. A
  balance-check-only rule has no clean negative to
  stand on: balance reads are ordinary guards in
  audited code (e.g. EthenaMinting :403,
  `address(this).balance < amount`), and Aave v3
  — the FP set's flash lender — verifies repayment
  by pulling from the receiver
  (`FlashLoanLogic._handleFlashLoanRepayment`),
  not by balance, so a balance-check rule would
  fire on the legitimate guard shape while missing
  nothing it should catch. The flaw is the
  CONJUNCTION with `deposit()`, which needs
  cross-function reasoning the current detectors
  do not do.
- `dvd-selfie-pool` (`SelfiePool.sol`): CAUGHT the
  governance half in round 183
  (`dvd-selfie-governance`, `solidity-vote-gated-action`)
  via same-file helper resolution of the `getVotes`
  gate in `_hasEnoughVotes`. The pool half stays
  no-detector: the pool file itself carries no
  `getVotes` use — `flashLoan` is a permissionless
  ERC3156 loan — and the flaw spans two files, so
  no per-file detector can see it. Closing it needs
  a cross-file shape (pool loan + governance
  gate in another file), which the current
  per-file detectors do not do.
- `dvd-climber-vault` (`ClimberVault.sol`): sound
  access control in isolation — `withdraw` is
  `onlyOwner` with amount and time limits,
  `sweepFunds` is `onlySweeper`, upgrades are
  `onlyOwner`. The flaw lives in `ClimberTimelock.execute`,
  caught this round by `solidity-arbitrary-call`;
  the vault is the victim, and no rule can flag
  "the owner is a timelock that can be abused"
  from this file alone.
- `ethernaut-delegation` (`Delegation.sol`):
  proxy-indistinguishable. `fallback()` forwards
  `msg.data` via `delegatecall` to a stored
  `delegate` — the exact shape of every UUPS,
  transparent, and minimal proxy. A detector for
  it flags every proxy in the FP set; telling
  Delegation from a legitimate proxy needs the
  callee's code, which is not in the file.
- `ethernaut-force` (`Force.sol`): the labeled file
  is an empty contract — there is no code to flag.
  The flaw is the ABSENCE of code: ETH can be
  forced in via `selfdestruct`. A detector can only
  flag contracts that RELY on `address(this).balance
  == 0`, and this file contains no such reliance.

**Proposed direction.** Three separable design items,
in order of realism: (1) a `getVotes`-gate rule with
same-file helper resolution for the selfie pair
(governance file only — the pool file stays
unmeasurable by that rule); (2) a cross-function
balance-check + self-crediting-deposit rule for
side-entrance, gated on NOT flagging legitimate
balance guards in the FP set (EthenaMinting :403 is
the negative that decides it); (3) a
slice-syntax parser extension (G-04/G-05 class) for
the naive-receiver file, after which the fee-shape
question still needs an answer. Delegation, force,
and climber-vault stay deferred: no sound rule is
known for any of the three, and building one would
mean flagging proxies, empty contracts, or sound
access control.

**Done when (TARGET).** A design round records the
rule, the label's `detector-expected` is set, recall
is re-measured (35/35 must hold), and the FP sweep
does not move. Until then the labels stay
no-detector, counted apart and never restated as 0%.

**Round 204 addition.** The four confirmed Chainlink
VRF v2.5 findings from the round-192 audit join the
corpus as no-detector labels (`chainlink-f1-eoa-consumer`,
`chainlink-f2-eoa-direct-funding`,
`chainlink-f3-zero-link-price`,
`chainlink-f4-future-feed-timestamp`; see
`docs/corpus-v1.md`, "Chainlink VRF labels (round
204)"). Each was confirmed by a local Foundry PoC; a
round-204 probe of all 18 solidity detectors over the
three labeled files produced only the round-192 sweep
false positives, none matching the labeled flaws. The
missing classes: a callback-target/payer code check
(`extcodesize`) at registration/payment time (F1/F2 —
a rule would need to prove the stored address is
later used as a callback target, cross-function), an
oracle-answer zero check before division (F3), and a
staleness-subtraction underflow check (F4). No-detector
count: 6 → 10; measured recall unchanged at 35/35.

**Round 205 update.** The F1/F2 class is closed:
`solidity-missing-code-check`
(`docs/detection-solidity-missing-code-check-v1.md`)
proves the stored address is later used as a callback
target two ways — the stored-callback-target shape
(cross-function: the slot is read back and called
through an extcodesize-reverting path, F2) and the
consumer-registry shape (push plus active flag with
callback semantics, for a registry whose use lives in
a sibling contract, F1). Both labels now carry
`detector-expected: solidity-missing-code-check` and
are caught; measured recall 35/35 → 37/37 (100%),
no-detector 10 → 8, FP sweep unchanged at 11
(identical finding_id set, 56 detectors, 6,608
invocations). Remaining no-detector: the 6 round-183
labels plus Chainlink F3 (oracle-answer zero check)
and F4 (staleness-subtraction underflow).

**Round 206 update.** The F3 class is closed:
`solidity-oracle-zero-answer`
(`docs/detection-solidity-oracle-zero-answer-v1.md`)
proves the feed answer reaches a divisor with no
dominating zero-excluding check — value flow from the
`latestRoundData` tuple through the `_getFeedData`
return and the three unchecked callers into the
division in `_calculateRequestPrice`, where the
helper's `require(weiPerUnitLink >= 0)` does not
exclude zero. The label now carries
`detector-expected: solidity-oracle-zero-answer` and is
caught; measured recall 37/37 → 38/38 (100%),
no-detector 8 → 7, FP sweep unchanged at 11 (identical
finding_id set, 57 detectors, 6,726 invocations).
Remaining no-detector: the 6 round-183 labels plus
Chainlink F4 (staleness-subtraction underflow), which
the zero-answer detector deliberately does not claim.

**Round 207 update.** The F4 class is closed:
`solidity-oracle-staleness-underflow`
(`docs/detection-solidity-oracle-staleness-underflow-v1.md`)
proves the feed `updatedAt` reaches `block.timestamp -
timestamp` with no dominating not-in-the-future check —
value flow from the `latestRoundData` tuple element 3
into subtrahend position in `_getFeedData`, where the
maximum-age comparison does not exclude a future
timestamp. The label now carries
`detector-expected: solidity-oracle-staleness-underflow`
and is caught; measured recall 38/38 → 39/39 (100%),
no-detector 7 → 6, FP sweep unchanged at 11 (identical
finding_id set, 58 detectors, 6,844 invocations). All
four Chainlink F1–F4 labels are now caught. Remaining
no-detector: the 6 round-183 F-04 labels.

**Round 209 update.** The side-entrance class is
closed: `solidity-flash-loan-balance-repayment`
(`docs/detection-solidity-flash-loan-balance-repayment-v1.md`)
proves the conjunction design item (2) named — a
balance-verified native-ETH flash loan (snapshot,
value-carrying callback, raw-balance repayment guard)
plus a permissionless deposit crediting a claimable
internal balance plus a withdraw paying it out, with
pull repayment, a shared reentrancy guard, and access
control on either entry suppressing. The label now
carries `detector-expected:
solidity-flash-loan-balance-repayment` and is caught at
`SideEntranceLenderPool.sol:40`; measured recall
39/39 → 40/40 (100%), no-detector 6 → 5, FP sweep
unchanged at 11 (identical finding_id set, 59
detectors, 6,962 invocations). The round-209 probe of
all 22 Solidity detectors over the five remaining F-04
files also found and fixed a crash in both oracle
detectors (`solidity-oracle-zero-answer`,
`solidity-oracle-staleness-underflow`) on the
side-entrance file's `unchecked` block — an
`UncheckedBlock` body is a `BlockStatement` node, not
an array. Remaining no-detector: `dvd-naive-receiver`,
`dvd-selfie-pool`, `dvd-climber-vault`,
`ethernaut-delegation`, `ethernaut-force` — each stays
deferred for the reasons recorded above; no sound
narrow rule is known for any of the five.

**Round 213 update.** Five confirmed manual-class
findings from the local Across and SparkLend audits join
the corpus as no-detector labels (50 labels, 40 measured,
10 no-detector, recall 40/40, unknown 0; probe of all 22
Solidity detectors over the four new files found only
generic shapes, none matching the labeled flaws — see
`docs/corpus-v1.md`, "Manual-class labels (round 213)"):
`across-b-f1-unbounded-bundle-lp-fees` (missing leaf-value
bound against reserves + downstream checked-arithmetic
overflow; a bound rule would need reserve-relative
semantics no detector models),
`across-b-f4-leaf-array-length-mismatch` (cross-field
array-length validation of a hashed struct),
`across-d-01-noop-sp1-verifier` (empty `verifyProof`;
indistinguishable from a stub without deployment
context), `sparklend-c7-stale-sdai-oracle`
(lazy-accumulator staleness without `drip()`; the
oracle-dependence hit on the same function is a
different class and not claimed), and
`sparklend-b-f1-almproxy-delegatecall-persistence`
(delegatecall into own storage surviving role
revocation; role-gated, so arbitrary-call stays silent).
No sound narrow rule is known for any of the five; they
are the backlog a future manual-class detector round
would have to beat without FP growth.

## Target summary

All targets are TARGETS to be measured by re-run, not promises.
"Same 118-file set" means the six audited-clean targets from
r153 (`docs/detection-scorecard-v1.md`, "FP-rate method").

| Measure | Baseline | TARGET after P0 + P1 |
| --- | --- | --- |
| Recall, all measured | 30.0% (3/10) | at least 50% (at least 5/10) |
| Recall, Solidity | 42.9% (3/7) | at least 60% (at least 5/7) |
| Recall, Rust | 0.0% (0/3) | 66.7% (2/3) |
| Recall, Python / PHP | not measured | measured numbers reported |
| Recall per Solidity detector | 8 of 11 not measured | all 11 reported as numbers |
| FP, overall per 100 inv | 1.14 (62 / 5,428) | at most 0.80 on the same 118-file set |
| FP, `solidity-access-control` | 22.88 per 100 inv (27) | at most 10.17 per 100 inv (at most 12) |
| FP, `rust-unchecked-arithmetic` | 19.49 per 100 inv (23), all cross-language | 0 cross-language findings on `.sol` files |
| Parse failures recorded as `no-finding` | 2 in the baseline (uniswap-c1, relay-d-01) | 0 |
| PHP silent-empty invocations with no signal | 708 | 0 |
| Solidity parse-fail skips, clean code | 132 | 0, or each remaining skip carries a named syntax cause |
| Rust labels | 3, all synthetic | at least 6, at least 2 from real crate code or a documented fetch failure |

Ceiling check, for honesty about the targets: parser (G-04)
plus cross-function tracking (G-07) plus weak-randomness
(G-11) plus the location rule (G-08) would take measured
recall to 9/10 (90.0%) if every item lands cleanly. The
targets above sit below that ceiling on purpose — partial
landing is the expected case, and a missed target is reported
as missed.

## Not in this plan

- **Combined precision stays not measured.** True positives
  come from the labeled corpus (10 measured labels, 3 caught)
  and false positives come from audited-clean code (62 FP over
  5,428 invocations, a different population). A fraction that
  takes its numerator from one population and its denominator
  from another states a number neither population supports, so
  no such fraction is written here
  (`docs/detection-scorecard-v1.md`, "Combined precision —
  not measured").
- **DVD detector builds.** Flash-loan, governance, and upgrade
  abuse detectors are not built in this plan. G-22 writes
  flaw-shape notes only. Each class needs its own design round
  with labeled ground truth first.
- **Real-crate Rust fetch beyond the G-19 attempt.** When the
  fetch fails, the gap stays open and documented; no source is
  invented to fill it (`plan-bug-hunt-test-v1.md`, "Scope").
- **Code changes inside this doc.** This plan changes no code,
  no labels, and no harness semantics. Changes land in later
  rounds and are measured by the re-runs each item names.
- **Re-grading of the r153 verdicts.** The 62 FP stand as
  measured. Noise work re-runs the suite and judges new
  findings fresh; old verdicts are not rewritten to fit new
  targets.
- **Usual O-1 on-chain check.** `UsualMV2.disableEarning`
  (`:237-243`) fired no detector in the r153 run and stays
  unconfirmed, uncounted (`docs/detection-scorecard-v1.md`,
  "Sharpest results"). It needs its own approval and its own
  round.
- **Track C standard v2 otherwise unchanged.** Only the G-06
  rule is added. Severity scale, finding structure, and the
  600-word finding limit stand as written in
  `docs/track-c-report-standard-v1.md`.

## Not checked

- Raw `/tmp` harness outputs from r149–r153 are ephemeral;
  numbers here come from the four measurement docs, not from
  a new harness run in this round. No detector, label, or
  harness change was made in this round.
- Per-file names for the 5 Lido `layout at` files and the 4
  free-constant files: the r153 doc states counts only
  (`docs/detection-scorecard-v1.md`, "Sharpest results").
- Deployed bytecode against source: not part of this plan.
- Test files: not swept in the r153 numbers (Lido `test/` +
  `script/`, SSV `contracts/test/` 33 files, Usual `test/` 9
  files) (`docs/detection-scorecard-v1.md`, "Method").
- No on-chain reads, no live target, no submission in this
  round.
- Usual O-1 (`UsualMV2.disableEarning`, `:237-243`) stays
  unconfirmed (`docs/detection-scorecard-v1.md`, "Sharpest
  results").
- Relay N1 source commit unverifiable: the N1 corpus file
  comes from a local copy; the public repo returned 404
  (`docs/corpus-v1.md`, "Not checked").
- The r153 supplementary Usual sweep (13 extra files, 598
  invocations, 0 findings) is not in the primary FP numbers
  and is not reused here (`docs/detection-scorecard-v1.md`,
  "Method").
- The Merkl rounding finding at `Distributor._revokeTree:499`
  lost to the r144 emit-only narrowing is recorded as
  suppressed in `docs/fp-regression-corpus-v1.md`; this plan
  does not revisit that narrowing
  (`docs/detection-scorecard-v1.md`, "Sharpest results").
