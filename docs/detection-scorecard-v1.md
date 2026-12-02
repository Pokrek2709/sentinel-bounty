# Detection scorecard v1 (round 153, Track A)

## Purpose

One page that states, side by side, what the detectors catch
(recall, measured on labeled ground truth in rounds R149–R152)
and what they over-flag (false-positive rate, measured on
audited-clean code in this round). This round measures only: no
detector behavior changed, no label changed, no harness
semantics changed. The precision half is measured in this round
(Builder A): the full 46-detector suite over 118 audited files
on 6 targets. Nothing in the precision half is filled from
older audit numbers: the audits of rounds r129–r145 used an
older detector set, so their finding counts do not describe the
current detectors.

Status (2026-12-02, round 153): recall complete from
`docs/recall-solidity-v1.md`, `docs/recall-web-v1.md`, and
`docs/recall-rust-v1.md`; precision measured in this round —
6 targets, 118 audited files, 5,428 invocations, 62 findings,
all judged false positive, 0 confirmed, 0 unknown. Combined
precision is **not measured** — see "Combined precision —
not measured".

## How to read this scorecard

Recall and the false-positive rate come from two different
populations, and they stay separate:

- **Recall** — measured on the labeled corpus
  (`docs/corpus-v1.md`): 24 labels, one known bug each, scored
  by `scripts/measure-recall.cjs`. Recall = caught / measured,
  where measured counts only labels whose `detector-expected`
  names a detector. A label with no detector is counted apart
  as no-detector, never as a miss.
- **False-positive rate** — measured on audited-clean code:
  the full detector suite run over targets already audited by
  hand and found clean (Lido Lend, SSV Network, Aave v3.7.0,
  Merkl, Ethena, UsualM). Every finding the suite returns on
  that code is judged false positive, confirmed, or unknown,
  with a one-line reason pinned to `file:line`. A finding left
  unjudged is unknown, never a false positive on its own.

A single precision number would need true positives and false
positives from the same population. The corpus gives true
positives; clean code gives false positives. Mixing them into
one fraction would state a number neither population supports,
so this scorecard does not compute one. It shows recall and the
false-positive rate next to each other, per family, and leaves
the combined cell empty on purpose.

## Recall — measured (rounds R149–R152)

Baseline run, reproduced in every round r149–r152 with zero
difference (`node scripts/measure-recall.cjs --out
/tmp/recall-r<nnn>-baseline.json` in each round's doc): 24
labels, 10 measured, 14 no-detector, 3 caught, 7 missed —
recall 30.0% over measured labels. Sources:
`docs/corpus-v1.md` ("First harness run"), and the baseline
tables in `docs/recall-solidity-v1.md`, `docs/recall-web-v1.md`,
`docs/recall-rust-v1.md`.

### Recall per family

| Family | Caught / Measured | Recall | Source |
| --- | --- | --- | --- |
| Solidity | 3 / 7 | 42.9% | `docs/recall-solidity-v1.md` |
| JS / TS | — | not measured — no label expects a JS detector | `docs/recall-web-v1.md` |
| Python | — | not measured — no label expects a Python detector; corpus holds zero `.py` files | `docs/recall-web-v1.md` |
| PHP | — | not measured — no label expects a PHP detector; corpus holds zero `.php` files | `docs/recall-web-v1.md` |
| Rust | 0 / 3 | 0.0% | `docs/recall-rust-v1.md` |
| **All measured** | **3 / 10** | **30.0%** | `docs/corpus-v1.md` |

### Recall per source

| Source | Measured | Caught | Missed | Recall |
| --- | --- | --- | --- | --- |
| ethernaut | 4 | 3 | 1 | 75.0% |
| uniswap-c1 | 1 | 0 | 1 | 0% |
| relay | 2 | 0 | 2 | 0% |
| rustsec | 3 | 0 | 3 | 0% |
| damn-vulnerable-defi | 0 | — | — | not measured — all 8 labels no-detector |

Source: `docs/recall-solidity-v1.md` (Solidity rows) and
`docs/recall-rust-v1.md` (rustsec row).

### Recall per detector

A detector with no expecting label is "not measured", never 0%.

| Detector | Caught / Total | Recall |
| --- | --- | --- |
| solidity-reentrancy | 1 / 1 | 100% |
| solidity-access-control | 2 / 5 | 40.0% |
| solidity-weak-randomness | 0 / 1 | 0% |
| solidity-unprotected-initializer | — | not measured — no labels |
| solidity-rounding | — | not measured — no labels |
| solidity-tx-origin | — | not measured — no labels |
| solidity-oracle-dependence | — | not measured — no labels |
| solidity-signature-replay | — | not measured — no labels |
| solidity-unchecked-call | — | not measured — no labels |
| solidity-cross-function-reentrancy | — | not measured — no labels |
| solidity-unchecked-erc20-transfer | — | not measured — no labels |
| tainted-deserialize | — | not measured — no labels |
| tainted-command-execution | — | not measured — no labels |
| tainted-sql | — | not measured — no labels |
| tainted-xss | — | not measured — no labels |
| tainted-ssti | — | not measured — no labels |
| tainted-path-traversal | — | not measured — no labels |
| tainted-ssrf | — | not measured — no labels |
| tainted-ldap | — | not measured — no labels |
| tainted-xpath | — | not measured — no labels |
| tainted-open-redirect | — | not measured — no labels |
| tainted-xxe | — | not measured — no labels |
| tainted-redos | — | not measured — no labels |
| tainted-prototype-pollution | — | not measured — no labels |
| tainted-pickle | — | not measured — no labels |
| tainted-py-command-execution | — | not measured — no labels |
| tainted-py-eval-exec | — | not measured — no labels |
| tainted-py-ssrf | — | not measured — no labels |
| tainted-py-xpath | — | not measured — no labels |
| tainted-py-ldap | — | not measured — no labels |
| tainted-php-command-execution | — | not measured — no labels |
| tainted-php-file-upload | — | not measured — no labels |
| tainted-php-sql-injection | — | not measured — no labels |
| tainted-php-path-traversal | — | not measured — no labels |
| tainted-include | — | not measured — no labels |
| tainted-unserialize | — | not measured — no labels |
| secret-scan | — | not measured — no labels |
| dangerous-call | — | not measured — no labels |
| insecure-crypto | — | not measured — no labels |
| hardcoded-credential | — | not measured — no labels |
| insecure-transport | — | not measured — no labels |
| rust-transmute | 0 / 1 | 0% |
| rust-unchecked-arithmetic | 0 / 2 | 0% |
| rust-unwrap-expect | — | not measured — no labels |
| rust-unsafe-block | — | not measured — no labels |
| rust-static-mut | — | not measured — no labels |

Sources: Solidity rows from `docs/recall-solidity-v1.md`
("Recall per detector"); web2 rows from
`docs/recall-web-v1.md` ("Recall per detector (override)" —
official recall not measurable, override runs 0/24 for all 25
web2 detectors plus 5 bonus JS detectors); Rust rows from
`docs/recall-rust-v1.md` ("Recall per detector").

### Override-run coverage signal (not recall)

Each family doc also ran every detector over the whole corpus
with `--detector <name>`. Override recall is not official
recall — it scores every label against one detector — so these
numbers are a coverage signal only:

- Solidity: 8 of 11 detectors produce zero findings on the
  whole corpus (24 files); `solidity-access-control` fires on
  9 files, `solidity-reentrancy` on 2, `solidity-unchecked-
  erc20-transfer` on 3; unknown 0 in all 11 runs, which is a
  match-rule artifact (`function: null` labels absorb any
  finding), not proof of no overreach
  (`docs/recall-solidity-v1.md`, "Override runs").
- Web2: all 30 detectors (25 web2 + 5 bonus JS) score 0/24
  with unknown 0; all 720 per-bug rows are `missed /
  no-finding / findings 0` (`docs/recall-web-v1.md`,
  "Recall per detector (override)").
- Rust: all 5 detectors score 0/24 except
  `rust-unchecked-arithmetic` at 1/24 — a cross-language
  artifact (the single "caught" is `dvd-naive-receiver`, a
  Solidity file with `function: null`, fired on by a regex
  that scans any text handed to it); unknown 6 under
  `rust-unchecked-arithmetic`, 1 each under `rust-unsafe-block`
  and `rust-transmute` (`docs/recall-rust-v1.md`,
  "Override runs").

## False-positive rate — measured (round 153)

Run: `node /tmp/r153-measure.cjs` (Builder A, in-process via
`runDetector` from `src/detection/detector.js`, the same path
`scripts/measure-recall.cjs` uses), 46 detectors, HEAD
`9f27430`, over the 118 audited source files of the six targets
below — the same fetched and verified source each audit doc
pins. Raw output: `/tmp/r153-raw.json` (118 files) plus
`/tmp/r153-raw-usual-interfaces.json` (2 Usual interfaces swept
after the main run, 92 invocations, 0 findings — counted in the
supplementary Usual-extra sweep, not in the primary numbers).
Per-finding verdicts, one line each pinned to `file:line`:
`/tmp/r153-measurement.md` §5 (Builder A report). No number
here comes from the r129–r145 audits (older detector set).

FP rate in this scorecard means false positives per 100
invocations — how often the suite cries wolf per run. The
companion number, FP share of judged findings, is 62/62
(100%) on clean code: every finding was judged false positive
and none confirmed. That share is expected by construction on
audited-clean code, so the per-100-invocation rate is the
number that carries the signal.

### FP rate per clean-code target

| Target | Files | Invocations | Skipped | Findings | False positives | Confirmed | Unknown | FP rate (per 100 inv) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Lido Lend | 53 | 2,438 | 1,117 | 29 | 29 | 0 | 0 | 1.19 |
| SSV Network | 40 | 1,840 | 782 | 15 | 15 | 0 | 0 | 0.82 |
| Aave v3.7.0 | 14 | 644 | 266 | 1 | 1 | 0 | 0 | 0.16 |
| Merkl | 2 | 92 | 38 | 7 | 7 | 0 | 0 | 7.61 |
| Ethena | 6 | 276 | 114 | 6 | 6 | 0 | 0 | 2.17 |
| UsualM | 3 | 138 | 57 | 4 | 4 | 0 | 0 | 2.90 |
| **All targets** | **118** | **5,428** | **2,374** | **62** | **62** | **0** | **0** | **1.14** |

Skipped splits (primer, verified from the raw JSON): Lido 110
Solidity parse-fail + 689 JS + 318 Python; SSV 22 + 520 + 240;
Aave 0 + 182 + 84; Merkl 0 + 26 + 12; Ethena 0 + 78 + 36;
Usual 0 + 39 + 18. PHP skipped 0 everywhere (silent-empty,
Builder A report §6b) and generic-JS / Rust regex skipped 0
everywhere.

Per-target fields, exactly:

- **Invocations** — detector invocations run on the target
  (count), with the run command and the raw output path.
- **Skipped** — invocations the detector refused (count),
  split by reason where the envelope gives one (parse failure,
  over-cap, other).
- **Findings** — findings returned (count).
- **False positives** — findings judged false positive (count),
  each with a one-line reason pinned to `file:line`, the way
  the audit docs list theirs.
- **Confirmed** — findings judged real (count). On
  audited-clean code the expected count is 0; any confirmed
  finding here is a finding, not a precision number, and it
  goes to the round report with its own evidence.
- **Unknown** — findings left unjudged (count + reason). An
  unknown finding is not a false positive.
- **FP rate** — false positives per 100 invocations. The
  denominator is stated with the number.

### FP rate per family

| Family | Invocations | Skipped | Findings | False positives | Confirmed | Unknown | FP rate (per 100 inv) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Solidity | 1,298 | 132 (parse-fail) | 39 | 39 | 0 | 0 | 3.00 (3.34 per 100 parsed inv) |
| JS tainted | 1,534 | 1,534 (parse-fail, all) | 0 | 0 | 0 | 0 | 0.00 — silence is refusal, not a clean scan |
| Python | 708 | 708 (parse-fail, all) | 0 | 0 | 0 | 0 | 0.00 — silence is refusal, not a clean scan |
| PHP | 708 | 0 (silent-empty) | 0 | 0 | 0 | 0 | 0.00 — silent-empty, no signal at all |
| Generic JS regex | 590 | 0 | 0 | 0 | 0 | 0 | 0.00 — clean silent scan |
| Rust regex | 590 | 0 | 23 | 23 | 0 | 0 | 3.90 — all cross-language on `.sol` |
| **All families** | **5,428** | **2,374** | **62** | **62** | **0** | **0** | **1.14** |

The per-family rows add up to the "All targets" row above
(invocations 5,428; skipped 2,374; findings 62). A family with
zero findings has FP rate 0.00 per 100 invocations — a measured
silence over its invocation count, not an unmeasured cell —
but the rate must be read with its skipped column: JS tainted
and Python stayed silent because every invocation failed to
parse (wrong language for `.sol` files), PHP stayed silent
because every invocation returned an empty program, and only
generic-JS regex stayed silent after a clean scan. Zero FP
over refused invocations says nothing about precision; zero FP
over clean scans says the family did not overreach on this
population.

### FP rate per detector (only 6 of 46 fired)

| Detector | Invocations | Findings | False positives | FP rate (per 100 inv) |
| --- | --- | --- | --- | --- |
| solidity-access-control | 118 | 27 | 27 | 22.88 |
| rust-unchecked-arithmetic | 118 | 23 | 23 | 19.49 |
| solidity-unchecked-erc20-transfer | 118 | 5 | 5 | 4.24 |
| solidity-rounding | 118 | 3 | 3 | 2.54 |
| solidity-tx-origin | 118 | 3 | 3 | 2.54 |
| solidity-unprotected-initializer | 118 | 1 | 1 | 0.85 |
| Other 40 detectors | — | 0 | 0 | 0.00 |

Two detectors carry 50 of the 62 false positives. The noisiest
single detector, `solidity-access-control` (27 FP), is also the
family's best recall detector (2/5 on labeled ground truth);
the second noisiest, `rust-unchecked-arithmetic` (23 FP), fired
only cross-language on `.sol` files — 8 of its 23 matches sit
in comments, not code — and has 0 measured recall.

### Sharpest results from the clean-code run

- **Two old "0 finding" verdicts were partly sweep artifacts,
  not detector silence.** SSV r142 reported 0 findings, but 4
  invocations had errored with `missing or empty required
  field: session_id` and never ran
  (`ClusterLib`×rounding, `SSVClusters`×rounding,
  `SSVNetworkViews`×access-control, `SSVStaking`×access-control;
  verified in `r142-fetched/ssv/*.json`: 4 `session_id`
  mentions, skipped 26 = 22 parse-fail + 4 session errors).
  Those 4 invocations now yield 5 findings, all FP (rounding
  on `/ 1 ether` over 32/2048-ether constants is exact; the
  `SSVNetworkViews.initialize` finding dies on `initializer` +
  `onlyProxy`). UsualM r140 reported 0 findings, but 2
  invocations had errored the same way (verified in
  `r140-fetched/usual-m/*.json`: 2 `session_id` mentions,
  skipped 2); the new `solidity-unchecked-erc20-transfer`
  detector (r139) now yields 4 findings on them, all FP
  (in-code NOTE: the token's behavior "is known, so its return
  can be ignored").
- **Merkl lost one finding to a narrowing, by design.** The
  r129 rounding finding at `Distributor._revokeTree:499` is
  gone: the r144 emit-only narrowing suppresses divide-before-
  multiply inside an `emit` argument, and the value there feeds
  only the `TreeUpdated` event (recorded as suppressed in
  `docs/fp-regression-corpus-v1.md`).
- **Parser blindness is bigger than the recall rounds showed.**
  132 Solidity invocations skipped on 13 file/detector
  combinations: 5 Lido files + 1 IRM router fail on `layout at
  erc7201("…")`, 4 files fail on free file-level constants, SSV
  `SSVCoreTypes` on a user-defined value type, Usual
  `constants.sol` on a free constant. 6 Lido logic files + 2
  SSV files are blind to the whole Solidity family. The r145
  sweep itself had recorded 88 of those skipped invocations in
  its JSON without mentioning them in its doc.
- **The Rust regex noise is cross-language only.** All 23
  `rust-unchecked-arithmetic` findings sit on `.sol` files;
  Solidity 0.8 arithmetic is checked (revert, not wrap), and 8
  of the 23 matches are in NatSpec comment lines, not code.
- **Usual O-1 is still not a detector finding.**
  `UsualMV2.disableEarning` (`:237-243`) fired no detector in
  this run — `solidity-access-control` does not flag it (no
  state write or fund call in its own body) — and stays
  unconfirmed, uncounted.

### Combined precision — not measured

Combined precision (true positives / (true positives + false
positives)) is **not measured** in this scorecard. Reason:
true positives come from the labeled corpus (10 measured
labels, 3 caught) and false positives come from audited-clean
code (62 FP over 5,428 invocations, a different population).
A fraction that takes its numerator from one population and its
denominator from another states a number neither population
supports, so no such fraction is written here. The honest
combined reading is the per-family side-by-side table below,
with recall on one side and FP rate on the other.

## Side-by-side reading (recall + FP rate, per family)

| Family | Recall (corpus) | FP rate (clean code, per 100 inv) |
| --- | --- | --- |
| Solidity | 42.9% (3/7) | 3.00 (3.34 per 100 parsed inv) |
| JS tainted | not measured — no expecting labels | 0.00 — all 1,534 invocations parse-failed |
| Python | not measured — no expecting labels, zero `.py` files in corpus | 0.00 — all 708 invocations parse-failed |
| PHP | not measured — no expecting labels, zero `.php` files in corpus | 0.00 — silent-empty on all 708 invocations |
| Generic JS regex | not measured — no labels | 0.00 — clean silent scan, 590 invocations |
| Rust regex | 0.0% (0/3) | 3.90 — all 23 cross-language on `.sol` |
| **Combined** | **30.0% (3/10 measured)** | **1.14 overall; combined precision not measured — see "Combined precision"** |

Read across: the two noisiest families are also the two with
measured recall — Solidity catches 42.9% of labeled bugs at
3.00 FP per 100 runs, Rust catches 0% at 3.90 FP per 100 runs
(all of it cross-language noise). The silent families (JS
tainted, Python, PHP) have no measured recall either, so their
0.00 is silence without a catch rate to balance it against.

## Method

### Recall method

Corpus `corpus/` (24 labels, `docs/corpus-v1.md`): Damn
Vulnerable DeFi 8, Ethernaut 8, Uniswap C-1 1, Relay 4,
RustSec 3 synthetic. Harness `scripts/measure-recall.cjs`
runs each label's expected detector in-process over the labeled
file and scores caught vs missed under the match rule
(finding text names the labeled function, case-insensitive;
`function: null` needs any finding from the expected detector).
Reasons: `no-finding`, `wrong-function`, `oversize`,
`detector-error`; `detector-expected: null` is no-detector,
counted apart. A finding matching no label is unknown, never
a false positive on its own. Full method, schema, and output
guide: `docs/corpus-v1.md`.

### FP-rate method (round 153)

Full detector suite (46 detectors, HEAD `9f27430`) over the six
audited-clean targets listed above, over the same fetched and
verified source each audit doc pins (commit, verification
method, file count — verified per target in Builder A's report
§1: Lido 3 clone HEADs = pins, SSV HEAD = tag commit with 45
blobs matching, Aave 14/14 blob SHA-1 matching the audit doc's
table, Merkl sha256 matching, Ethena 6/6 blob SHA-1 matching,
Usual 16/16 blobs matching the pinned tree). Every finding
returned is judged false positive, confirmed, or unknown with a
one-line reason pinned to `file:line`; no finding is silently
dropped. A finding judged false positive names the exact code
fact that kills it. Skipped invocations are counted with their
reason. Run command: `node /tmp/r153-measure.cjs`; raw output:
`/tmp/r153-raw.json` (118 files, 5,428 invocations) plus
`/tmp/r153-raw-usual-interfaces.json`; per-finding verdicts:
`/tmp/r153-measurement.md` §5. The FP regression corpus
(`docs/fp-regression-corpus-v1.md`) is not used for these
numbers: it pins findings from the r129–r145 audits under an
older detector set.

Supplementary sweep, not in the primary numbers: 13 extra Usual
files read in r140 outside the 3 audited sources (constants, 8
interfaces, 5 scripts) — 598 invocations, 0 findings. Test
files were not swept (Lido `test/` + `script/`, SSV
`contracts/test/` 33 files, Usual `test/` 9 files, and kin).

## Caveats, per family

### Solidity

- Two of the three `solidity-access-control` misses on
  confirmed bugs are shared-parser blindness, not detector
  logic: `PositionManager.sol:156` (`modifier ... override`)
  and `BasicCallResolver.sol:80-83` (tuple type list holding
  array types) fail in `src/detection/sol-parser.js`, so all
  11 Solidity detectors stay silent on both files
  (`docs/recall-solidity-v1.md`, "Miss analysis").
- The harness records both parse failures as `no-finding`:
  `classifyResult` (`scripts/measure-recall.cjs:223-243`)
  grants `detector-error` only on a non-empty `result.error`
  string, and parse failures land in `errors[]` + `skipped`.
  The reason label hides the mechanism; the measurement
  numbers stand (zero findings on those files).
- 8 of 11 Solidity detectors have no measured recall (no
  labels), and 8 of 11 produce zero findings corpus-wide.
  `solidity-weak-randomness` stays silent even on its own
  labeled file (`ethernaut/coinflip/CoinFlip.sol`).
- The 8 Damn Vulnerable DeFi labels are no-detector: no
  detector claims their flaw class (flash-loan, governance,
  upgrade abuse). That is a coverage gap, not a miss.

### JS / TS, Python, PHP

- Official web2 recall is not measurable: no label expects a
  JS, Python, or PHP detector. The only web2 file is Relay N1
  (TypeScript, `detector-expected: null`), and the corpus holds
  zero `.py` and zero `.php` files
  (`docs/recall-web-v1.md`, "Ground truth measured").
- The 0/24 override signal splits three ways: 19 parser-based
  detectors (13 JS tainted + 6 Python) fail to parse every
  corpus file (TS fails at `import type`,
  `solana-vm-index.ts:35`; `.sol` files fail at `pragma`,
  `:2`); 6 PHP detectors return empty programs on non-PHP
  content (`skipped: 0, errors: []` — the tokenizer skips text
  outside `<?` as HTML, `src/detection/php-parser.js:170-171`,
  and `parsePhp` returns an empty body); 5 regex detectors
  scan clean and stay silent. All three mechanisms are recorded
  as `no-finding` by the harness classifier.
- The PHP variant leaves no error string anywhere, so a
  classifier fix that only inspects `errors[]` would still
  miss it; it needs a detector-side signal such as a
  parsed-statement count.
- Positive controls prove the detectors fire on matching
  input (12 controls, 1 finding each — `tainted-xss` on
  `document.write(d)`, `tainted-pickle` on
  `pickle.loads(input())`, `tainted-php-sql-injection` on a PHP
  query with `$_GET`, and kin;
  `docs/recall-web-v1.md`, "Contrast").

### Rust

- Denominator is 3 labels, all synthetic minimal reproductions
  of advisory-described patterns (the RustSec advisory
  database carries advisory text only, no vulnerable crate
  source). 0/3 carries a wide confidence interval and must not
  be read as "the Rust detectors are 0% effective in general"
  (`docs/recall-rust-v1.md`, "Status").
- The 0 splits two ways: two `wrong-function` misses are
  rule-blocked hits — the detectors fired on the right files
  (2 findings on transpose, 1 on mopa) but their finding text
  names no function, and no Rust detector ever emits an
  enclosing function name — while one `no-finding` miss
  (http-reserve) is pure detector scope: `next_power_of_two()`
  matches no pattern and the feeding addition is general
  arithmetic, explicitly excluded
  (`docs/recall-rust-v1.md`, "Per-bug analysis").
- Two label-data defects sit behind the numbers: the mopa label
  names `downcast_ref_unchecked`, a string that appears
  nowhere in the file (the file defines `downcast_data_ptr`
  at `mopa-transmute.rs:22`); the http-reserve label names
  `HeaderMap::reserve` while the file defines a free function
  `reserve` at `http-reserve-overflow.rs:13`. Both are recorded
  as data corrections for R154, not as detector wins.
- The Rust regex detectors have no language gate: under
  override, `rust-unchecked-arithmetic` fires bracket
  arithmetic in a Solidity file and a TypeScript file. The
  single 1/24 override "caught" is that cross-language
  artifact, not Rust recall.
- A location-based harness rule alone would take Rust recall
  to 2/3 (66.7%) by manual recount — a hypothetical figure for
  choosing the R154 fix, not a new measurement — with the
  caveat that the transpose credit would sit on the loop index
  at line 19, not on the overflowing guard at lines 15-16
  (`docs/recall-rust-v1.md`, "Hypothetical recount").

## Not checked

- Precision / FP-rate numbers on test files — test files were
  not swept in this round (Lido `test/` + `script/`, SSV
  `contracts/test/` 33 files, Usual `test/` 9 files); the
  numbers above cover audited source files only.
- No new recall run in this round: the recall numbers above are
  the r149–r152 measurements, reproduced exactly in each round;
  no detector, label, or harness change was made in r153, so no
  re-run was needed to restate them.
- No finding was judged a false positive in the recall rounds:
  baseline unknown is 3 (all on the Rust synthetic files),
  override unknown is 0 for Solidity and web2 and 8 for Rust
  (6 under `rust-unchecked-arithmetic`, 1 each under
  `rust-unsafe-block` and `rust-transmute`) — recorded as
  unknown, and a false-positive verdict needs a manual read,
  which belongs in the FP measurement above, not in a recall
  number.
- Findings from the r129–r145 audits are not reused here: those
  audits ran an older detector set (fewer detectors, pre-r144
  narrowings), so their counts do not describe the current
  detectors. The FP regression corpus
  (`docs/fp-regression-corpus-v1.md`) stays as the regression
  record for those findings; it is not a precision measurement
  for this scorecard.
- Real Rust code with a labeled bug — the corpus holds only
  synthetic Rust files; vulnerable crate versions from the
  RustSec advisory database are a corpus gap for a later round.
- Labeled `.py` / `.php` ground-truth files — the corpus holds
  none, so Python and PHP recall stays unmeasurable until such
  files are added.
- TypeScript ground truth readable by the JS family — relay-n1
  is the only `.ts` label and the JS parser rejects it at
  `import type`; a type-stripping step (or a TS-aware parse
  path) is a gap-plan item for R154, not a measurement in this
  round.
