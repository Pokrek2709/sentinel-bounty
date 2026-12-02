# Rust recall v1 (round 152, Track A)

## Purpose

Measure the 5 Rust regex detectors (layer 1 from round 143) against
labeled Rust ground truth from `corpus/labels.json` (the round-149
corpus). This is the first real-code test for the Rust detectors and
closes the open item from the r143–r148 plan closeout ("Rust
detectors untested on real code"). This round measures only: no
detector behavior changed, no label changed, no harness semantics
changed. The per-bug analysis below is the input for the gap plan
in round R154.

Status (2026-12-02, round 152): baseline reproduces r149, r150, and
r151 exactly; official Rust recall is **0.0% (0/3 measured labels)**.
The sharpest result: the 0 splits two ways — two misses are
`wrong-function` (the detectors fired on the right files, but their
finding text names no function, so the name-text match rule cannot
confirm the match) and one miss is pure detector scope (no finding
at all) — plus a label-data defect: the mopa label names a function
the file does not contain. Three labels is a small denominator; 0/3
must not be read as "the Rust detectors are 0% effective in
general".

## Ground truth measured

The corpus holds 24 labels. Rust ground truth in it is three files:

| Source | Labels | Rust-measured (baseline) | No-detector |
| --- | --- | --- | --- |
| rustsec | 3 | 3 | 0 |
| damn-vulnerable-defi | 8 | 0 | 8 |
| ethernaut | 8 | 0 | 4 |
| uniswap-c1 | 1 | 0 | 0 |
| relay | 4 | 0 | 2 |
| **Total** | **24** | **3** | **14** |

All three Rust labels are synthetic minimal reproductions of
advisory-described patterns (each file header and label says so);
the RustSec advisory database carries advisory text only, no
vulnerable crate source, so no real Rust code with a labeled bug
was available for this corpus. The 21 non-Rust labels are out of
scope here — Solidity was measured in r150, web2 in r151.

## Baseline reproduction

Command (coordinator, 2026-12-02):

```text
node scripts/measure-recall.cjs --out /tmp/recall-r152-baseline.json
```

| Metric | r149 | r150 | r151 | r152 | Difference |
| --- | --- | --- | --- | --- | --- |
| Labels | 24 | 24 | 24 | 24 | 0 |
| Measured | 10 | 10 | 10 | 10 | 0 |
| No-detector | 14 | 14 | 14 | 14 | 0 |
| Caught | 3 | 3 | 3 | 3 | 0 |
| Missed | 7 | 7 | 7 | 7 | 0 |
| Recall (measured) | 30.0% | 30.0% | 30.0% | 30.0% | 0 |
| Recall Solidity | 42.9% (3/7) | 42.9% (3/7) | 42.9% (3/7) | 42.9% (3/7) | 0 |
| Recall Rust | 0.0% (0/3) | 0.0% (0/3) | 0.0% (0/3) | 0.0% (0/3) | 0 |
| Unknown findings (baseline) | 3 (all Rust files) | 3 (all Rust files) | 3 (all Rust files) | 3 (all Rust files) | 0 |
| Warnings (oversize) | 0 | 0 | 0 | 0 | 0 |

The baseline reproduces r149, r150, and r151 on every number
(field-by-field diff of `totals`, `by_detector`, `by_family`,
`by_source`, `per_bug`, `unknown`, `unknown_by_file`, `warnings`
against `/tmp/recall-r149.json`, `/tmp/recall-r150-baseline.json`,
and `/tmp/recall-r151-baseline.json` — identical on all three).

## Recall per detector

From the baseline only, over labels that expect that detector:

| Detector | Caught / Total | Recall |
| --- | --- | --- |
| rust-transmute | 0 / 1 | 0% |
| rust-unchecked-arithmetic | 0 / 2 | 0% |
| rust-unwrap-expect | — | not measured — no labels |
| rust-unsafe-block | — | not measured — no labels |
| rust-static-mut | — | not measured — no labels |

A detector with no expecting label is "not measured", never 0%.

## Recall per source (Rust)

| Source | Measured | Caught | Missed | Recall |
| --- | --- | --- | --- | --- |
| rustsec | 3 | 0 | 3 | 0% |

## Per-bug table (measured Rust labels)

| id | Detector expected | Function | Status | Reason | Findings |
| --- | --- | --- | --- | --- | --- |
| rust-RUSTSEC-2023-0080 | rust-unchecked-arithmetic | transpose | missed | wrong-function | 2 |
| rust-RUSTSEC-2019-0033 | rust-unchecked-arithmetic | HeaderMap::reserve | missed | no-finding | 0 |
| rust-RUSTSEC-2021-0095 | rust-transmute | downcast_ref_unchecked | missed | wrong-function | 1 |

## What the Rust detectors look for

Source: `src/detection/rust-*.js`. All five are regex layer-1
detectors: each splits the record content on newlines and runs its
patterns per line (for example `rust-transmute.js:158`,
`rust-unchecked-arithmetic.js:147`), and each finding is built from
the pattern and the match alone — title, description, proof, and an
evidence entry holding `type`, `pattern`, `line`, `column`, `match`
(for example `rust-transmute.js:179-205`,
`rust-unchecked-arithmetic.js:168-200`). A grep for `enclosing`
across `src/detection/rust-*.js` returns nothing, and no detector
holds a regex for `fn NAME` or tracks brace depth, so no detector
knows which function a match sits in. The normalizer adds no
function field either: `normalizeRawFinding`
(`src/detection/normalized-record.js:84`) passes through the fields
the detector built.

The patterns:

- **rust-unchecked-arithmetic** — two patterns
  (`rust-unchecked-arithmetic.js:95-115`): `bracket-arithmetic`,
  arithmetic inside square brackets (regex `:99`), and
  `allocation-arithmetic`, arithmetic inside a `with_capacity` /
  `reserve` / `resize` / `repeat` call argument (regex `:109`).
  The header states the scope narrowing plainly: general arithmetic
  such as `let x = a + b;` is NOT flagged (`:19-26`), because a
  regex layer cannot know a value's type and flagging every `+`
  would flood the operator with noise.
- **rust-transmute** — two patterns (`rust-transmute.js:106-126`):
  `transmute`, a `transmute(` call with an optional turbofish
  (regex `:110`), and `transmute_copy` (regex `:120`). Both are
  severity high, CWE-704. The detector cannot tell whether the two
  types share a layout — its own header says so — so a match is a
  lead, not a verdict.
- **rust-unwrap-expect** — two patterns
  (`rust-unwrap-expect.js:101-121`): `.unwrap()` (regex `:105`)
  and `.expect(` (regex `:115`), both CWE-754, medium.
- **rust-unsafe-block** — two patterns
  (`rust-unsafe-block.js:107-127`): `unsafe {` (regex `:111`) and
  `unsafe fn` / `extern` / `impl` / `trait` (regex `:121`), both
  CWE-693, medium.
- **rust-static-mut** — one pattern
  (`rust-static-mut.js:83-94`): `static-mut`, regex
  `/\bstatic\s+mut\b/` (`:87`), CWE-362, medium.

The harness match rule (`scripts/measure-recall.cjs:211-216`)
requires the finding's `discovery_tool` to equal the expected
detector AND the finding text — title, description,
proof_of_concept, plus the JSON form of each evidence entry
(`:194-209`) — to contain the labeled function name,
case-insensitive. `classifyResult` (`:223-243`) returns `caught`
when at least one finding matches, else `missed` with reason
`no-finding` (zero findings), `wrong-function` (findings exist,
none names the function), `oversize`, or `detector-error`. The
harness comment at `:216-222` notes the asymmetry: evidence
entries carry the function name for the Solidity detectors, and
the JSON form keeps the match working for detectors that put the
name in a structured field instead of prose. For the Rust
detectors there is no such field, so the JSON form adds nothing
and the name-text rule can only match when the function name
happens to appear inside the matched text itself — which never
happens for these five detectors, since a match is a call or an
operator, never a definition line.

## Per-bug analysis

### rust-RUSTSEC-2023-0080 — transpose overflow (wrong-function)

Label: CWE-190, function `transpose`, detector-expected
`rust-unchecked-arithmetic`, file
`corpus/rust/RUSTSEC-2023-0080/transpose-overflow.rs`. The advisory
flaw: the guard `input_width * input_height == output.len()` can
pass when the multiplication wraps in release mode, so the write
runs past the end of `output` (labels.json,
rust-RUSTSEC-2023-0080 entry).

What the detector looks for. `rust-unchecked-arithmetic` has
exactly two patterns (`src/detection/rust-unchecked-arithmetic.js:95-115`):
bracket-arithmetic, arithmetic inside square brackets (regex
`src/detection/rust-unchecked-arithmetic.js:99`), and
allocation-arithmetic, arithmetic inside a `with_capacity` /
`reserve` / `resize` / `repeat` call argument (regex
`src/detection/rust-unchecked-arithmetic.js:109`). The header
comment states the scope narrowing plainly: general arithmetic such
as `let x = a + b;` is NOT flagged
(`src/detection/rust-unchecked-arithmetic.js:19-26`), because a
regex layer cannot know a value's type and flagging every `+`
would flood the operator with noise.

What the file holds. One function, `transpose`, at
`corpus/rust/RUSTSEC-2023-0080/transpose-overflow.rs:12-22`. The
true flaw site is the guard: `assert!(input_width * input_height
== output.len());` at line 15 and the same product at line 16.
That product is plain `*` inside an `assert!(...)` — no square
brackets around it, no allocation call — so neither pattern can
touch it. The loop body at line 19 does match: `output[x *
input_height + y] = input[y * input_width + x];` holds two
bracketed arithmetic expressions.

What the run produced. Two findings, both bracket-arithmetic,
both on line 19: column 19, match `[x * input_height + y]`
(finding `rust-unchecked-arithmetic-f643568b6d5daf1f`), and column
49, match `[y * input_width + x]` (finding
`rust-unchecked-arithmetic-822ddb640ec45766`). No finding names
the guard at lines 15-16, and no finding names any function. Full
text of the first finding:

```text
title: Rust arithmetic inside square brackets in supplied text
description: An instance of arithmetic inside square brackets
  (bracket-arithmetic) was found in operator-supplied local text at
  line 19, column 19. The detector scans only the text it is handed
  and never executes it; whether the values can actually overflow is
  unproven — verify out of band before reporting.
proof_of_concept: Matched bracket-arithmetic at line 19, column 19:
  [x * input_height + y]
evidence: [{"type":"pattern-match","pattern":"bracket-arithmetic",
  "line":19,"column":19,"match":"[x * input_height + y]"}]
```

Why it missed. The harness match rule
(`scripts/measure-recall.cjs:211-216`) requires the finding's
`discovery_tool` to equal the expected detector AND the finding
text — title, description, proof_of_concept, plus the JSON form of
each evidence entry (`scripts/measure-recall.cjs:194-209`) — to
contain the labeled function name, case-insensitive. The string
`transpose` appears nowhere in any of those fields: the title
names the pattern, the description names the pattern and a
line/column, the proof names the pattern, line, column, and
matched bracket text, and the evidence entry carries only `type`,
`pattern`, `line`, `column`, `match`. The detector builds those
fields from the pattern and the match alone
(`src/detection/rust-unchecked-arithmetic.js:168-200`); it never
looks at surrounding lines, so it cannot know the match sits
inside `transpose`. `classifyResult`
(`scripts/measure-recall.cjs:223-243`) therefore returns missed /
wrong-function: findings exist, none match.

Verdict: wrong-function. The root cause is split. On the rule
side, the findings sit inside the labeled function — line 19 falls
within `transpose` at lines 12-22 — yet the name-text rule cannot
confirm that, because the detector never emits a function name. On
the detector side, the two findings point at index arithmetic in
the loop body, not at the overflowing guard at lines 15-16, and
the guard itself is outside both patterns by design. A rule fix
that counts this label caught would credit a finding that never
names the guard expression; a detector fix that only adds the
enclosing function name would still leave the guard unflagged.
Both gaps are real here, and they point at different fixes.

### rust-RUSTSEC-2019-0033 — HeaderMap::reserve overflow (no-finding)

Label: CWE-190, function `HeaderMap::reserve`, detector-expected
`rust-unchecked-arithmetic`, file
`corpus/rust/RUSTSEC-2019-0033/http-reserve-overflow.rs`. The
advisory flaw: `next_power_of_two()` wraps to 0 for a large input
in release mode, so a non-empty map grows by 0 and loops forever
(labels.json, rust-RUSTSEC-2019-0033 entry; CVE-2019-25008 /
CVE-2020-25574).

What the detector looks for. The same two patterns as in the
transpose analysis (`src/detection/rust-unchecked-arithmetic.js:95-115`):
bracket-arithmetic (line 99) and allocation-arithmetic (line 109),
with general arithmetic explicitly out of scope
(`src/detection/rust-unchecked-arithmetic.js:19-26`).

What the file holds. One free function, `reserve`, at
`corpus/rust/RUSTSEC-2019-0033/http-reserve-overflow.rs:13-18`.
Three candidate lines, each failing a different pattern for a
different reason. Line 14, `let wanted = current_cap +
additional;`, is general arithmetic — the exact shape the scope
narrowing excludes, so it never fires. Line 17,
`wanted.next_power_of_two()`, is the wrapping call at the heart
of the flaw, but no pattern mentions `next_power_of_two` or any
other wrapping method call; the pattern list covers only bracketed
arithmetic and four allocation-sizing call names. Line 13, `pub fn
reserve(current_cap: usize, additional: usize) -> usize {`, is a
near miss for the allocation pattern: the keyword `reserve` is in
the allocation list, but the regex
(`src/detection/rust-unchecked-arithmetic.js:109`) requires an
arithmetic operator (`+`, `-`, `*`) inside the parentheses after
the name, and the parentheses here hold type annotations
(`current_cap: usize, additional: usize`) with no operator. A
function definition is also not a sizing call, so even a looser
shape would be the wrong site.

What the run produced. Zero findings, zero skipped, no errors.
The detector stayed silent on the whole file, including its
comments: the comment lines name `next_power_of_two` but carry no
bracketed arithmetic and no allocation call with an operator, so
they match nothing either.

Why it missed. With zero findings there is nothing for the match
rule to test, so the rule plays no part in this miss:
`classifyResult` (`scripts/measure-recall.cjs:223-243`) returns
missed / no-finding before any function-name check. This is a
detector-scope limit, not a match-rule limit. No harness change
can recover this label, because there is no finding to reclassify;
no detector-side name emission can recover it either, because
emission attaches to findings that do not exist. Recovery needs a
detector change: a pattern for wrapping capacity calls such as
`next_power_of_two`, or a pattern for arithmetic whose result
feeds a capacity computation. That is scope work for a later
round, and it carries a noise cost the current narrowing was
written to avoid — `next_power_of_two` on a small literal is
harmless, so a bare call pattern would need a guard of its own.

One latent gap sits behind the silence and will surface the moment
the detector does fire here. The label names the function
`HeaderMap::reserve` — a qualified method path — while the file
defines a free function `reserve`
(`http-reserve-overflow.rs:13`). The harness checks
`findingText(...).includes("headermap::reserve")`
(`scripts/measure-recall.cjs:211-216`); even a finding that
carried the bare name `reserve` would fail that substring test.
The name-form mismatch is masked today by the silence, but any
future pattern that fires on line 13, 14, or 17 will hit it next.

Verdict: no-finding. Detector-scope limit. The fix belongs in the
detector (a new pattern for the wrapping call), plus a label
correction to the name form when that pattern lands.

### rust-RUSTSEC-2021-0095 — mopa transmute (wrong-function)

Label: CWE-704, function `downcast_ref_unchecked`,
detector-expected `rust-transmute`, file
`corpus/rust/RUSTSEC-2021-0095/mopa-transmute.rs`. The advisory
flaw: mopa redefines `core::raw::TraitObject` and transmutes
`&dyn Trait` into it to read the data pointer; the compiler may
change the `&dyn Trait` layout, so data and vtable can swap
(labels.json, rust-RUSTSEC-2021-0095 entry; CVE-2021-45695).

What the detector looks for. `rust-transmute` has two patterns
(`src/detection/rust-transmute.js:106-126`): `transmute`, a
`transmute(` call with an optional turbofish (regex
`src/detection/rust-transmute.js:110`), and `transmute_copy`
(regex `src/detection/rust-transmute.js:120`). Both are severity
high, CWE-704. The detector cannot tell whether the two types
share a layout — its own header says so — so a match is a lead,
not a verdict.

What the file holds. A `TraitObject` struct redefinition at
`corpus/rust/RUSTSEC-2021-0095/mopa-transmute.rs:15-18` and one
function, `downcast_data_ptr`, at lines 22-25. Line 23 is the
exact flaw site: `let obj: TraitObject =
core::mem::transmute(t);`. Note the function name in the file:
`downcast_data_ptr`. The label names `downcast_ref_unchecked`,
the function from the advisory. A grep over the whole corpus finds
the string `downcast_ref_unchecked` only in `corpus/labels.json`;
it appears nowhere in `mopa-transmute.rs`. The synthetic file
renamed the function relative to the advisory, and the label kept
the advisory name.

What the run produced. One finding, pattern `transmute`, line 23,
column 39, match `transmute(`
(finding `rust-transmute-1e4c9966725892c7`). Full text:

```text
title: Rust transmute() call in supplied text
description: A transmute() call (transmute) was found in
  operator-supplied local text at line 23, column 39. The detector
  scans only the text it is handed and never executes it; whether
  the call is reachable or the two layouts actually differ is
  unproven — verify out of band before reporting. The regex cannot
  tell whether the types have the same layout, so a match is a lead,
  not a verdict.
proof_of_concept: Matched transmute at line 23, column 39: transmute(
evidence: [{"type":"pattern-match","pattern":"transmute","line":23,
  "column":39,"match":"transmute("}]
```

Why it missed. The harness needs the finding text to contain
`downcast_ref_unchecked` (`scripts/measure-recall.cjs:211-216`).
No field carries it: the title names the pattern, the description
names the pattern and a line/column, the proof names the pattern,
line, column, and matched call text, and the evidence entry
carries only `type`, `pattern`, `line`, `column`, `match`
(`src/detection/rust-transmute.js:179-205`). So `classifyResult`
returns missed / wrong-function.

Verdict: wrong-function, but the root cause here differs from the
transpose analysis in a decisive way. The finding sits exactly on
the true flaw site — line 23, the transmute call, inside the
labeled function at lines 22-25 — so a location-based rule would
count a genuine hit. Yet no detector-side fix can satisfy this
label as written: even if the detector emitted the enclosing
function name, the emitted name would be `downcast_data_ptr` (the
name in the file at line 22), and the substring test for
`downcast_ref_unchecked` would still fail. The label names a
function the file does not contain. This miss is three parts at
once: the rule demands a name the detector never emits, the
detector emits no enclosing name, and the label names a function
absent from the file. Only the first two parts are code; the
third is a data correction.

## The wrong-function question: rule limit, detector limit, or both?

### Does any Rust detector ever put the enclosing function name in a finding?

No. All five Rust detectors scan line by line: each splits the
record content on newlines and runs its regexes per line, for
example `src/detection/rust-unchecked-arithmetic.js:147` and
`src/detection/rust-transmute.js:158`, with the same shape in
`rust-unwrap-expect.js`, `rust-unsafe-block.js`, and
`rust-static-mut.js`. The finding fields are built from the
pattern and the match alone. In `rust-transmute.js:179-205` the
title is `` `Rust ${pattern.label} in supplied text` ``, the
description names the pattern label, pattern id, and a line/column,
the proof is `` `Matched ${pattern.id} at ${where}: ${value}` ``,
and the evidence entry holds `type`, `pattern`, `line`, `column`,
`match` (plus `source` when present). The same construction
appears in `rust-unchecked-arithmetic.js:168-200` and in the other
three detectors. A grep for `enclosing` across
`src/detection/rust-*.js` returns nothing, and no detector holds a
regex for `fn NAME` or tracks brace depth, so no detector knows
which function a match sits in. The normalizer adds no function
field either: `normalizeRawFinding`
(`src/detection/normalized-record.js:84`) passes through the fields
the detector built.

### Rule limit, detector limit, or both?

Both, in different proportions per label. The rule side: the
harness demands a name (`scripts/measure-recall.cjs:211-216`) that
no Rust detector emits, so the rule is unpassable for Rust
findings as the detectors stand — a rule-side gap by construction.
The detector side: a finding carries no location beyond line and
column, so even a human reader triaging the finding must open the
file to learn which function it belongs to — a detector-side gap
in finding specificity. Which side dominates depends on the label.
For mopa the finding is on the true flaw site, so the rule alone
blocks a genuine hit: fix the rule and the label is caught with no
detector change. For transpose the findings are inside the right
function but on a secondary site — the loop index at line 19, not
the guard at lines 15-16 — so a rule fix alone would credit a
finding that never names the guard expression, and the detector
gap still stands. For http-reserve neither side matters, because
there is no finding at all. The honest summary: the two
wrong-function misses are rule-blocked genuine-or-near hits, while
the no-finding miss is a detector-scope miss that no rule change
can touch.

### Recommendation for R154

Do the harness-side fix first, then the detector-side emission as
a follow-up, and correct the two label name defects as data. Three
concrete steps, in this order.

Step 1 — harness: add a location-based match path alongside the
name-text path, never replacing it. Caught if the finding's
evidence line falls inside the labeled function's line span in the
file, where the span runs from the `fn NAME` definition line to
its closing brace. The harness already reads the file, so deriving
spans is a small line scan with brace counting; no detector
contract changes. As a simpler first cut, allow a file-level match
when the file holds exactly one function and the finding comes
from the expected detector — all three Rust corpus files hold
exactly one function each, so the simple cut is exact here, but it
must stay gated on the single-function condition or it will
over-credit multi-function files. Keep the name-text rule as an OR
branch so Solidity labels keep working unchanged.

Step 2 — detectors: emit the enclosing function name in finding
text for all five Rust detectors — add an `enclosing_function` (or
`function`) field to the evidence entry and name it in the
description. That gives the name-text rule something to match and
makes each finding triagable without opening the file. This touches
five detectors plus their tests, so it belongs after the harness
fix, not instead of it. It cannot fix mopa on its own (the emitted
name would be `downcast_data_ptr`, not the label's
`downcast_ref_unchecked`) and it cannot fix http-reserve (no
finding exists to annotate).

Step 3 — labels: correct the two name defects as data
corrections, recorded as such, not as detector wins. For mopa,
align the label with the file: either change the label function to
`downcast_data_ptr` or rename the file's function to
`downcast_ref_unchecked` (the latter keeps the advisory name but
edits the synthetic file; either way the change must be logged as
a label/file correction). For http-reserve, either change the label
function to the bare `reserve` or add a last-segment match to the
rule so `HeaderMap::reserve` matches a finding that names
`reserve`. Changing labels changes measured recall history, so the
correction and its reason must be written down with the round, not
folded silently into a detector result.

### Hypothetical recount (manual, NOT official recall)

Baseline, measured: Rust 0/3 (0.0%). The numbers below are manual
recomputations over the same three labels under each proposed
change, using the runs recorded in the per-bug analyses. They are
hypothetical figures for choosing the R154 fix, not a new recall
measurement.

- Harness location-based rule only (proximity to the labeled
  function span, or file-level match on a single-function file):
  transpose caught (both findings at line 19 sit inside
  `transpose`, lines 12-22); mopa caught (finding at line 23 sits
  inside `downcast_data_ptr`, lines 22-25); http-reserve still
  missed (zero findings). Result: 2/3, 66.7%. Caveat: the
  transpose credit overstates site precision, since the credited
  findings sit on the loop index, not on the guard at lines 15-16.
- Detector name emission only: transpose caught (emitted name
  `transpose` satisfies the substring test); mopa still missed
  (emitted name `downcast_data_ptr` does not contain
  `downcast_ref_unchecked`); http-reserve still missed (no
  finding). Result: 1/3, 33.3%.
- Detector name emission plus the mopa label correction: transpose
  caught, mopa caught (emitted `downcast_data_ptr` now equals the
  corrected label), http-reserve still missed. Result: 2/3, 66.7%.
- Harness location rule plus the mopa label correction: still 2/3,
  66.7% — the location rule never needed the name, so the
  correction adds nothing under that rule.
- Any of the above plus a new detector pattern covering
  `next_power_of_two` (or the capacity-feeding arithmetic) for
  http-reserve: 3/3, 100% — but that is detector scope work,
  separate from the match question, and it needs its own noise
  review before it counts.

The cheapest path to an honest 2/3 is Step 1 alone. The path that
also makes future findings triagable by name is Step 1 plus Step 2
plus Step 3. The remaining third, http-reserve, needs detector
scope work in a later round, not a match-rule change.

## Override runs: the other detectors, plus a cross-language artifact

Each of the 5 Rust detectors was run over the whole corpus with
`--detector <name>` (5 runs, exit 0; raw JSON at
`/tmp/recall-r152-det-rust-<name>.json`). Recall under an override
is not the official recall — it scores every label against one
detector — so the numbers below are a coverage signal, not recall:

| Detector (override) | Caught / 24 | Unknown |
| --- | --- | --- |
| rust-unwrap-expect | 0 | 0 |
| rust-unsafe-block | 0 | 1 |
| rust-transmute | 0 | 1 |
| rust-static-mut | 0 | 0 |
| rust-unchecked-arithmetic | 1 | 6 |

The single override "caught" needs a warning before anyone uses
the 1/24 number: it is `dvd-naive-receiver`, a Solidity file
(`NaiveReceiverPool.sol`) whose label carries `function: null`,
so the harness counts any finding from any detector as a catch.
The regex detectors scan whatever text they are handed, including
`.sol` and `.ts` files, so `rust-unchecked-arithmetic` fired
bracket arithmetic inside a Solidity file. That is a
cross-language artifact, not Rust recall and not a Rust finding.
The same mechanism explains the unknown counts: the 6 unknown
findings under `rust-unchecked-arithmetic` are 3 in
`relay/b-01/LighterVmPayloadBuilder.sol`, 1 in
`relay/n1/solana-vm-index.ts`, and 2 in `transpose-overflow.rs`,
all titled "Rust arithmetic inside square brackets in supplied
text". The 1 unknown under `rust-unsafe-block` and the 1 under
`rust-transmute` are the same mopa findings as in the baseline.
Unknown is not a false positive — no finding was judged one in
this round — but the cross-language firing is itself a signal:
the Rust regex detectors have no language gate, so on a mixed
corpus they fire on non-Rust text. Whether that is noise or a
feature belongs to the R154 gap plan, not to this measurement.

Per-bug Rust rows under the overrides: `rust-unwrap-expect` and
`rust-static-mut` are 0 findings on all three files (their
patterns — `.unwrap()` / `.expect(`, `static mut` — appear nowhere
in the three files); `rust-unsafe-block` is 0/0/1 (one finding on
mopa, line 22, column 5, match `unsafe fn`, the signature line of
`downcast_data_ptr` — the same function that holds the transmute
call at line 23 — and its text also carries no function name);
`rust-transmute` is 0/0/1 (the mopa finding); `rust-unchecked-arithmetic`
is 2/0/0 (the two transpose bracket findings).

## Contrast: the detectors are alive on matching input

Positive controls (snippets taken verbatim from each detector's
own test fixtures, run in-process; raw results in
`/tmp/r152-rust-positive-controls.json`) prove the 0/3 is not dead
detectors:

| Detector | Control input | Result |
| --- | --- | --- |
| rust-unwrap-expect | `opt.unwrap()` | 1 finding |
| rust-unsafe-block | `unsafe { x }` | 1 finding |
| rust-transmute | `mem::transmute(x)` | 1 finding |
| rust-static-mut | `static mut COUNTER: u32 = 0;` | 1 finding |
| rust-unchecked-arithmetic | `arr[i + 1]` (bracket) | 1 finding |
| rust-unchecked-arithmetic | `let x = a + b;` (bare) | 0 findings — by design, not a failure (header: general arithmetic NOT flagged) |

The detectors fire when the pattern is present. The corpus gives
`rust-unwrap-expect` and `rust-static-mut` nothing to fire on,
gives `rust-unchecked-arithmetic` a guard outside its two
contexts, and gives `rust-transmute` a hit the match rule cannot
confirm.

## Gap-plan inputs for R154

Measured gaps, each with its evidence pin:

1. **Harness: location-based match path** — the name-text rule
   (`scripts/measure-recall.cjs:211-216`) cannot confirm Rust
   findings because no Rust detector emits a function name
   (section "The wrong-function question"). Evidence: 2
   wrong-function misses out of 3 Rust labels in
   `/tmp/recall-r152-baseline.json`. Fix order: harness first
   (Step 1 above), detectors second (Step 2).
2. **Detectors: no enclosing-function emission** — finding fields
   are built from pattern and match alone, for example
   `src/detection/rust-transmute.js:179-205` and
   `src/detection/rust-unchecked-arithmetic.js:168-200`; grep for
   `enclosing` across `src/detection/rust-*.js` returns nothing.
3. **Label data: mopa function name absent from the file** — the
   label names `downcast_ref_unchecked` (labels.json,
   rust-RUSTSEC-2021-0095 entry) while the file defines
   `downcast_data_ptr`
   (`corpus/rust/RUSTSEC-2021-0095/mopa-transmute.rs:22`); the
   advisory name appears nowhere in the file.
4. **Label data: http-reserve qualified name vs free function** —
   the label names `HeaderMap::reserve` (labels.json,
   rust-RUSTSEC-2019-0033 entry) while the file defines a free
   function `reserve`
   (`corpus/rust/RUSTSEC-2019-0033/http-reserve-overflow.rs:13`).
   The substring test would fail even on a finding that named
   `reserve`.
5. **Detector scope: transpose guard** — the overflowing product
   at `corpus/rust/RUSTSEC-2023-0080/transpose-overflow.rs:15-16`
   is plain `*` inside `assert!(...)`, outside both patterns
   (`src/detection/rust-unchecked-arithmetic.js:99,109`); the
   detector fires only on the loop-body index at line 19.
6. **Detector scope: wrapping call** — `next_power_of_two()` at
   `corpus/rust/RUSTSEC-2019-0033/http-reserve-overflow.rs:17`
   matches no pattern in
   `src/detection/rust-unchecked-arithmetic.js:95-115`, and the
   feeding addition at line 14 is general arithmetic, explicitly
   excluded (`src/detection/rust-unchecked-arithmetic.js:19-26`).
   A bare pattern for the wrapping call needs its own noise
   review (`next_power_of_two` on a small literal is harmless).
7. **Site-precision gap under a location rule** — a proximity or
   file-level match would credit transpose on findings at line 19,
   while the true flaw site is the guard at lines 15-16. Any R154
   recall gain from the location rule must be reported with this
   caveat, not as proof the detector sees the guard.
8. **Single-function condition** — each of the three Rust corpus
   files holds exactly one function (`transpose-overflow.rs:12`,
   `http-reserve-overflow.rs:13`, `mopa-transmute.rs:22`), so a
   file-level match is exact here — but it must stay gated on that
   condition, or it will over-credit multi-function files later.
9. **Cross-language firing** — the Rust regex detectors have no
   language gate: under override, `rust-unchecked-arithmetic`
   fires bracket arithmetic in a Solidity file
   (`dvd-naive-receiver`, counted "caught" only because that label
   carries `function: null`) and in a TypeScript file. Decide in
   R154 whether regex detectors should refuse non-Rust content or
   whether the harness should scope overrides by file extension.

## Not checked

- Solidity detectors — round R150 (already done).
- Web2 detectors (JS/TS, Python, PHP) — round R151 (already
  done).
- Precision on audited-clean code — round R153. No finding was
  judged a false positive in this round: baseline Rust unknown is
  3 (the two transpose bracket findings and the mopa transmute
  finding, all on their labeled files), and override unknown is 6
  under `rust-unchecked-arithmetic` plus 1 each under
  `rust-unsafe-block` and `rust-transmute` — the cross-language
  ones are recorded as unknown, and a false-positive verdict needs
  a manual read, which belongs in the FP regression corpus, not in
  a recall number.
- No detector behavior changed in this round; the gaps above are
  inputs to the R154 gap plan, not fixes.
- No real Rust code with a labeled bug was available: all three
  Rust labels are synthetic minimal reproductions from advisory
  text, and 0/3 carries a wide confidence interval. Real-crate
  ground truth (vulnerable crate versions from the RustSec
  advisory database) is a corpus gap for a later round.
- Raw harness output lives in `/tmp/recall-r152-baseline.json`
  and the 5 `/tmp/recall-r152-det-rust-<name>.json` files, plus
  `/tmp/r152-rust-envelopes.json` and
  `/tmp/r152-rust-positive-controls.json` (ephemeral; regenerate
  with the commands in this doc).
