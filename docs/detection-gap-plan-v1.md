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


## Detail archive (round 380)

The historical detail sections of this document were moved verbatim to `docs/detection-gap-plan-v1-detail.md` in the round-380 docs restructuring; this file keeps the current summary above. Open the detail file when a round's own evidence, pins, or metrics are needed.
