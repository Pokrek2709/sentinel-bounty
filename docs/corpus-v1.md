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

## Label counts

Counts checked against `corpus/labels.json` (50 labels, every
`file` present, every non-null `detector-expected` in the
detector registry; round 213).

| Source | Labels | Files | Measured (detector-expected set) | No-detector |
| --- | --- | --- | --- | --- |
| damn-vulnerable-defi | 8 | 8 | 4 | 4 |
| ethernaut | 8 | 8 | 6 | 2 |
| uniswap-c1 | 2 | 1 | 2 | 0 |
| relay | 5 | 4 | 5 | 0 |
| rustsec | 6 | 6 | 6 | 0 |
| cve-python | 2 | 2 | 2 | 0 |
| dvwa | 2 | 2 | 2 | 0 |
| synthetic | 8 | 8 | 8 | 0 |
| chainlink-vrf | 4 | 3 | 4 | 0 |
| across | 3 | 2 | 0 | 3 |
| sparklend | 2 | 2 | 0 | 2 |
| **Total** | **50** | **46** | **40** | **10** |

Honesty notes (from the labels themselves): 16 labels carry
`function: null` (all DVD + Ethernaut — the challenge prompt
or level description names no exact function, so none was
guessed); 1 label carries `cwe: null` (`ethernaut-force` — no
precise CWE for a forced balance); the 3 Rust files are
synthetic minimal reproductions of advisory-described patterns
(each file header and label says so), and the 4 Python/PHP
files added in round 168 are likewise synthetic minimal
reproductions of CVE/DVWA-described patterns (each file header
and label says so; the DVWA files are top-level code with no
function to pin, so the reproductions wrap the pattern in a
named function). All 4 new labels carry a function pin, unlike
the 16 null-function labels above. The 8 synthetic Solidity
files added in round 169 are likewise synthetic minimal
reproductions of documented patterns (each file header and
label says so; no real-file fetch was attempted this round),
each with a function pin. The 3 Rust files added in round 170
are VERBATIM EXCERPTS of real vulnerable crate code (each file
header and label says REAL-CRATE, with the exact file, line
range, crate version, and tarball SHA-256); two carry a function
pin (`read`, `remote_peer_id`), while the static-mut label
carries `function: null` because its flaw site is a module-level
declaration outside every function — see "Rust labels (round
170, G-19)".

## Source of each entry

Every label carries a `source` string (the collection) and a
`label-source` string (the exact document + repo + commit the
label came from). The harness groups recall by `source` in the
`by_source` section of its JSON output, so a weak source shows
up as a weak row instead of blending into the total. Full
provenance per source is in `corpus/SOURCES.md`.

| Source | Label source | Repo + commit |
| --- | --- | --- |
| damn-vulnerable-defi | each challenge prompt `src/<challenge>/README.md` | theredguild/damn-vulnerable-defi @ 64fddf9f |
| ethernaut | level descriptions `client/src/gamedata/en/descriptions/levels/*.md` | OpenZeppelin/ethernaut @ d05643a4 |
| uniswap-c1 | submit text `~/workspace/bugbounty-defi/uniswap/SUBMISSION-C-1.txt` | Uniswap/v4-periphery @ c6e4754d (local copy verified byte-identical) |
| relay | submit texts `~/workspace/bugbounty-defi/relay/SUBMISSION-{N1,R-E1,D-01,B-01}.txt` | relayprotocol/relay-settlement @ b2f3e0e5 (R-E1, D-01, B-01; local copies verified byte-identical); N1 file from a local copy, commit unverifiable — see "Not checked"; R-E1 carries two labels since round 171 |
| rustsec | advisories `crates/<crate>/RUSTSEC-*.md` | RustSec/advisory-db @ 9f3c50ad (round 149) and @ 95ffa3a6 (round 170) |
| cve-python | CVE records CVE-2024-50050 (pickle) and CVE-2023-24816 (os.system) | NVD records; synthetic reproductions, not project source — see `corpus/SOURCES.md` §6 |
| dvwa | DVWA low.php patterns `vulnerabilities/sqli/source/low.php`, `vulnerabilities/exec/source/low.php` | digininja/DVWA @ 502ac150 (main HEAD 2026-11-17, via GitHub API); synthetic reproductions, not DVWA source — see `corpus/SOURCES.md` §7 |
| synthetic | documented patterns per file (SWC/CWE/advisory text) | synthetic reproductions, not project source — see `corpus/SOURCES.md` §8 |
| chainlink-vrf | audit doc `docs-archive/chainlink-vrf-audit-r192.md` F1–F4 + local Foundry PoCs | smartcontractkit/chainlink-evm develop @ 871514ca (files copied byte-identical from the round-192 local tree, `cmp`-verified round 204) — see `corpus/SOURCES.md` §9 |
| across | local audit `~/workspace/bugbounty-defi/across/AUDIT.md` B-F1/B-F4/D-01 + Foundry PoCs | across-protocol/contracts @ fc2edbd3 (files copied byte-identical from the local audit tree, `cmp`-verified round 213) — see `corpus/SOURCES.md` §10 |
| sparklend | local audit `~/workspace/bugbounty-defi/sparklend/AUDIT.md` F-03/F-05 + Foundry PoCs | sparkdotfi/sparklend-deployments @ 416c57f6, sparkdotfi/spark-alm-controller @ 9c7dffe3 (files copied byte-identical from the local audit tree, `cmp`-verified round 213) — see `corpus/SOURCES.md` §10 |

CWE values are best-match judgements from the label source
(the README or advisory text), not from reading the contract
code.

## `labels.json` schema

The file holds a JSON object with a `labels` array (a bare JSON
array is also accepted). One label per known bug:

| Field | Type | Rule |
| --- | --- | --- |
| `id` | string, required | Unique across the file. The harness passes it as `asset_id` in the detector input record. |
| `file` | string, required | Path relative to `corpus/`. Must resolve inside `corpus/`. |
| `detector-expected` | string or null, required | The detector name the label is measured against, for example `solidity-reentrancy`. Null means the bug has no detector yet — see "no-detector" below. |
| `function` | string or null | The function holding the bug. Null means any finding from the expected detector on the file counts as a catch. Omit it and it reads as null. |
| `flaw` | string, required | The flaw in one or two sentences, as stated by the label source. |
| `cwe` | string or null, required | Best-match CWE from the label source, or null when no precise CWE applies (`ethernaut-force`). |
| `label-source` | string, required | The exact document + repo + commit the label came from. |
| `note` | string, optional | Honesty notes: why `function` or `detector-expected` is null, synthetic-file warnings, provenance warnings. |
| `family` | string, optional | One of `solidity`, `js`, `py`, `php`, `rust`. When omitted, the harness reads it from the file extension (`.sol`, `.js`, `.py`, `.php`, `.rs`), then from the detector name prefix (`solidity-`, `tainted-py-`, `tainted-php-`, `rust-`, else `js`). |
| `source` | string, optional | Where the labeled bug came from. Omitted reads as `unlabeled-source` in the output. |

Example:

```json
{
  "version": 1,
  "labels": [
    {
      "id": "ethernaut-reentrancy",
      "file": "ethernaut/reentrancy/Reentrance.sol",
      "detector-expected": "solidity-reentrancy",
      "function": null,
      "flaw": "All funds can be stolen from the contract via reentrant calls.",
      "cwe": "CWE-841",
      "label-source": "Level description client/src/gamedata/en/descriptions/levels/reentrancy.md in https://github.com/OpenZeppelin/ethernaut @ d05643a40aa98c45d66247c69ffceab8f44dd8cb",
      "source": "ethernaut"
    }
  ]
}
```

A label with a duplicate `id`, a missing `id` or `file`, a
`detector-expected` that is neither a string nor null, or a
`family` outside the five names is a harness error: the run
stops with a named error and a non-zero exit instead of
scoring a broken label set.

## Running the harness

```text
node scripts/measure-recall.cjs [--labels <path>] [--corpus <dir>] [--out <path>] [--detector <name>]
node scripts/measure-recall.cjs --help
```

Defaults: `--labels <repo>/corpus/labels.json`,
`--corpus <repo>/corpus`. Node stdlib only; the run is local
and in-process — no network, no signing, no submission.

- `--detector <name>` runs one named detector for every label
  instead of each label's `detector-expected`. The output
  records it as `detector_override`. Use it to score one
  detector across the whole corpus.
- Output is JSON plus a text table. With no `--out`, the JSON
  goes to stdout and the table to stderr, so stdout stays pure
  JSON for piping. With `--out <path>`, the JSON goes to that
  file and the table goes to stdout.
- Exit code: 0 when the harness runs. A miss is data, not an
  error — a run with zero recall still exits 0. Exit 1 means
  the harness itself failed (labels file missing or invalid,
  corpus file missing or outside the corpus directory, unknown
  detector name, output file unwritable). Exit 2 means bad
  usage (unknown flag, a flag without a value).

## Reading the output

The JSON object:

- `totals` — `labels` (all labels read), `measured`
  (labels scored, excluding no-detector), `no_detector`,
  `caught`, `missed`, `recall` (caught / measured, or null
  when nothing was measured).
- `by_detector` — one row per detector named in the labels
  (or the override): `total`, `caught`, `missed`, `recall`.
- `by_family` — the same rows per family (`solidity`, `js`,
  `py`, `php`, `rust`).
- `by_source` — the same rows per label `source` string.
- `per_bug` — one row per label: `id`, `file`, `detector`,
  `detector-expected`, `function`, `family`, `source`,
  `status` (`caught`, `missed`, or `no-detector`), `reason`
  (null on a catch), `findings` (count of findings the expected
  detector returned on the file), `matched_finding_ids`,
  `match_path` (`name-text`, `location-span`, or
  `location-single-function` on a catch, null otherwise),
  `matched_finding_lines` (the numeric evidence lines of the
  matched findings, empty when not caught),
  `content_chars`. An `oversize` row also carries
  `content_limit`; a `detector-error` row carries
  `detector_error`.
- `unknown` — every finding on a corpus file that matched no
  label on that file, with `file`, the detector name,
  `finding_id`, and `title`. `unknown_by_file` is the same
  count grouped by file.
- `warnings` — one entry per over-cap file (see "Content cap"
  below).
- `detector_override` — the `--detector` value, or null.
- `labels_path`, `corpus_dir` — the inputs as resolved.

The text table repeats the same numbers in short form:
overall recall, recall per detector, recall per family, the
per-bug rows (`id | detector-expected | function | status |
reason`), the unknown count per file, warnings, and the
no-detector labels.

## Match rules

The harness scores one rule, stated in full in the header of
`scripts/measure-recall.cjs`:

- **caught** — the expected detector yields at least one
  finding on the labeled file, and the finding matches the
  label by the name-text rule below or by the location path
  in "Location-based match path (round 159, G-08)". When
  `function` is null, at least one finding from the expected
  detector on that file is enough.
- **missed, reason `no-finding`** — the detector stayed
  silent on the file.
- **missed, reason `wrong-function`** — the detector returned
  findings, but none of them names the labeled function.
- **missed, reason `oversize`** — the file is over the
  detector's character cap and the detector refused it (see
  "Content cap" below).
- **missed, reason `detector-error`** — the detector run
  itself failed; the error text is kept in the per-bug row.
- **no-detector** — `detector-expected` is null. The label is
  listed apart and never counts as a miss; it marks a bug the
  detectors do not cover yet.

A finding matches a label only when it comes from the label's
expected detector (or the `--detector` override) and passes
the function-name rule above, or the location path below. Two
labels on one file share the file's findings: a finding that
matches either label is not unknown.

## Location-based match path (round 159, G-08)

Beside the name-text rule, a finding matches a label when an
evidence line of the finding falls inside a function span
derived from the file content. The path was added when no Rust
detector emitted a function name, so the name-text rule could
not confirm Rust findings (`docs/recall-rust-v1.md`, "The
wrong-function question"). Since round 160 (G-09) all five Rust
detectors emit `enclosing_function`, so the name-text rule now
confirms Rust findings too; the location path stays as an OR
branch for findings that carry no function name. (Wording
corrected in round 167: the earlier sentence was stale since
r160.) The name-text rule stays as an OR
branch: a finding that names the function still matches
without any location check, and callers that pass no content
keep the name-text-only behavior.

- **location-span** — the file content is scanned for Rust
  function definitions (`fn NAME`, with `pub`, `pub(crate)`,
  `unsafe`, `async`, `extern`, and generic parameters
  handled; comment lines ignored), and each span runs from
  the definition line to its closing brace, found by brace
  counting. A finding matches when one of its evidence
  entries carries a numeric line inside the span of the
  labeled function. A qualified label name (for example
  `HeaderMap::reserve`) matches on its last segment
  (`reserve`).
- **location-single-function** — when the file holds exactly
  one function span and an evidence line falls inside it,
  the finding matches even when the labeled function name
  is absent from the file. Before round 161 the mopa label
  named `downcast_ref_unchecked` while the file defines
  `downcast_data_ptr`, so only this path caught it (see
  "Label corrections (round 161, G-10)" below); since the
  correction the label names the function in the file and
  the name-text rule catches it first. The
  single-function gate is the whole guard here: with two or
  more spans in the file, this path never fires, so a finding
  in another function on a multi-function file cannot match
  through it.

Each caught per-bug row records `match_path`
(`name-text`, `location-span`, or
`location-single-function`) and `matched_finding_lines`
(the numeric evidence lines of the matched findings); both
are null / empty when the label is not caught.

Site-precision caveat. The transpose catch credits findings
at line 19, the loop index inside `transpose` (lines 12-22),
while the true flaw site is the guard at lines 15-16. The
location rule credits a finding inside the right function,
not a finding on the flaw site, so the Rust gain from 0/3 to
2/3 overstates site precision for that label. The http-reserve
label stays missed: the detector returns no finding, and no
match rule can recover a label with nothing to match.

## Label corrections (round 161, G-10)

Two Rust labels named functions that do not exist in their
files. Both are logged here as data corrections, not as
detector wins, per `docs/detection-gap-plan-v1.md` (G-10) and
`docs/recall-rust-v1.md` ("Recommendation for R154", step 3).
Only the `function` field changed in each entry; `flaw` and
`label-source` still name the advisory's function, because
they describe the advisory, not the file — and the correction
sentence was appended to each entry's `note` in
`corpus/labels.json`.

- **mopa** (`rust-RUSTSEC-2021-0095`): `function`
  `downcast_ref_unchecked` → `downcast_data_ptr`. The old
  name appears nowhere in
  `corpus/rust/RUSTSEC-2021-0095/mopa-transmute.rs`; the file
  defines `pub unsafe fn downcast_data_ptr` at line 22, with
  the transmute finding at line 23. The detector already
  emits `enclosing_function: "downcast_data_ptr"` since
  round 160 (G-09), so after this correction the name-text
  rule catches mopa.
- **http-reserve** (`rust-RUSTSEC-2019-0033`): `function`
  `HeaderMap::reserve` → `reserve`. The file
  `corpus/rust/RUSTSEC-2019-0033/http-reserve-overflow.rs`
  defines a free function `pub fn reserve` at line 13, not
  a `HeaderMap` method. http-reserve stays missed: the
  detector returns no finding, and no match rule can recover
  a label with nothing to match. It stays missed until G-15
  lands.

Count effect: none. Under G-08 alone this correction adds
nothing to the count — the location rule never needed the
name, and mopa was already caught via
location-single-function since round 159. After the
correction mopa's match path changes from
`location-single-function` to `name-text` while the Rust
count stays 2/3 (transpose and mopa caught, http-reserve
missed), and the overall recall stays 7/10. The same two
corrections were applied to the test mirror
`tests/fixtures/measure-recall-rust/labels.json` (no `note`
field there).

## Python / PHP labels (round 168, G-17)

G-17 closes the "no `.py`, no `.php` in the corpus" gap from
`docs/detection-gap-plan-v1.md`: 4 labeled files, each with
`detector-expected` set and a function pin, following the Rust
synthetic-file rule (header and label say synthetic). All 4 are
synthetic minimal reproductions — no real vulnerable file could
be copied in (see `corpus/SOURCES.md`, "Not checked": the DVWA
clone was blocked by an execution-risk check, and the DVWA
low.php files are top-level code with no function to pin
anyway, so the reproductions wrap the pattern in a named
function).

| Label | File | Detector | Function | CWE |
| --- | --- | --- | --- | --- |
| py-CVE-2024-50050 | python/CVE-2024-50050/pickle-loads.py | tainted-pickle | load_session | CWE-502 |
| py-CVE-2023-24816 | python/CVE-2023-24816/ipython-set-term-title.py | tainted-py-command-execution | set_term_title | CWE-78 |
| php-DVWA-sqli | php/DVWA-sqli/search-users.php | tainted-php-sql-injection | search_users | CWE-89 |
| php-DVWA-exec | php/DVWA-exec/ping-host.php | tainted-php-command-execution | ping_host | CWE-78 |

Harness run (Builder A, 2026-12-03):
`node scripts/measure-recall.cjs --out /tmp/r168-recall-builder.json`
— 28 labels, 15 measured, 13 no-detector, 14 caught, 1 missed,
recall 93.3%. Python recall 2/2 (100%), PHP recall 2/2 (100%),
both now measured numbers instead of "not measured". All four
catches are via `name-text` (the detectors emit the enclosing
function name in evidence, per the coordinator's probe), with
one finding each on the sink line. The single miss is the
pre-existing uniswap-c1 (`no-finding`); no new miss was
introduced. Unknown findings: 0.

Coordinator verification (2026-12-03): re-ran the harness
independently (`/tmp/r168-recall-coord.json`) — numbers identical
(28/15/13/14/1, recall 93.3%; py 2/2, php 2/2, all four via
`name-text`, one finding each on the sink line). Two second-pass
corrections: IPython fix version 8.1.0 → 8.10.0 (see the
py-CVE-2023-24816 label note) and total corpus size 149,256 →
153,806 bytes (the builder's arithmetic missed SOURCES.md growth
and used the stale r149 base).

## Solidity labels (round 169, G-18)

G-18 closes the "8 of 11 Solidity detectors have no measured
recall" gap from `docs/detection-gap-plan-v1.md`: 8 labeled
files, each with `detector-expected` set and a function pin,
following the Rust synthetic-file rule (header and label say
synthetic). All 8 are synthetic minimal reproductions of
documented patterns — no real vulnerable file was fetched or
copied in this round (see `corpus/SOURCES.md` §8). Each file
was verified to parse clean under `src/detection/sol-parser.js`
before labeling, per the G-04/G-05 dependency; the r150
blindness does not repeat.

| Label | File | Detector | Function | CWE |
| --- | --- | --- | --- | --- |
| syn-sol-unprotected-initializer-01 | synthetic/sol-unprotected-initializer-01.sol | solidity-unprotected-initializer | initialize | CWE-862 |
| syn-sol-rounding-01 | synthetic/sol-rounding-01.sol | solidity-rounding | claimRewards | CWE-682 |
| syn-sol-tx-origin-01 | synthetic/sol-tx-origin-01.sol | solidity-tx-origin | withdraw | CWE-862 |
| syn-sol-oracle-dependence-01 | synthetic/sol-oracle-dependence-01.sol | solidity-oracle-dependence | collateralValue | CWE-829 |
| syn-sol-signature-replay-01 | synthetic/sol-signature-replay-01.sol | solidity-signature-replay | claim | CWE-294 |
| syn-sol-unchecked-call-01 | synthetic/sol-unchecked-call-01.sol | solidity-unchecked-call | withdraw | CWE-252 |
| syn-sol-cross-function-reentrancy-01 | synthetic/sol-cross-function-reentrancy-01.sol | solidity-cross-function-reentrancy | settle | CWE-841 |
| syn-sol-unchecked-erc20-transfer-01 | synthetic/sol-unchecked-erc20-transfer-01.sol | solidity-unchecked-erc20-transfer | pay | CWE-252 |

Harness run (coordinator, 2026-12-03):
`node scripts/measure-recall.cjs --out /tmp/r169-recall-coord.json`
— 36 labels, 23 measured, 13 no-detector, 22 caught, 1 missed,
recall 95.7% (22/23), up from 93.3% (14/15) at the round-168
baseline (`/tmp/r169-recall-before-coord.json`). Solidity recall
85.7% (6/7) → 93.3% (14/15); all 11 Solidity detectors now have
at least 1 expecting label and a reported per-detector recall
number — access-control 4/5, weak-randomness 1/1, reentrancy
1/1, and each of the 8 new detectors 1/1. All eight catches
are via `name-text`, one finding each on the pinned line
(initializer line 19, rounding line 20, tx-origin line 16,
oracle line 23, signature-replay line 24, unchecked-call line
22, unchecked-erc20 line 29), except cross-function
reentrancy, which yields 2 findings on line 26 — one per
(call, variable, writer) triple (`fund()` and `adjust()` both
write `pending`), both matching the `settle` label, so neither
is unknown; this is the detector's designed behavior, not a
file artifact. The single miss is the pre-existing uniswap-c1
(`no-finding`); no new miss was introduced, and no verdict on
the 28 pre-existing labels changed. Unknown findings: 0.
Warnings: 0.

## Rust labels (round 170, G-19)

G-19 closes the "3 Rust labels, all synthetic, and
`rust-unwrap-expect` / `rust-static-mut` not measured" gap from
`docs/detection-gap-plan-v1.md`: 3 labeled files, all VERBATIM
EXCERPTS of real vulnerable crate code (not synthetic), so Rust
labels go from 3 to 6 and both unmeasured detectors gain an
expecting label. No real-file fetch was blocked: all three
crates.io tarballs downloaded (HTTP 200) and SHA-256-verified
against the crates.io index before use (see `corpus/SOURCES.md`
§5b). Each excerpt was verified byte-identical to the extracted
tarball with `diff`, and each file header was scrubbed of
detector-matchable text, so every finding comes from the excerpted
code, not the header.

| Label | File | Detector | Function | CWE |
| --- | --- | --- | --- | --- |
| rust-RUSTSEC-2026-0037 | rust/RUSTSEC-2026-0037/quinn-transport-params.rs | rust-unwrap-expect | read | CWE-754 |
| rust-RUSTSEC-2026-0525 | rust/RUSTSEC-2026-0525/libp2p-remote-peer-id.rs | rust-unwrap-expect | remote_peer_id | CWE-754 |
| rust-RUSTSEC-2025-0035 | rust/RUSTSEC-2025-0035/macroquad-profiler-static-mut.rs | rust-static-mut | null | CWE-362 |

Harness run (Builder A, 2026-12-03):
`node scripts/measure-recall.cjs --out /tmp/r170-recall-after.json`
— 39 labels, 26 measured, 13 no-detector, 25 caught, 1 missed,
recall 96.2%. Rust recall 3/3 (100%) → 6/6 (100%), now on a
doubled denominator; `rust-unwrap-expect` 2/2 and
`rust-static-mut` 1/1 are measured numbers instead of "not
measured". All three catches are via `name-text`: quinn 2 findings
on lines 84 and 91 (the two unwrap sites inside `read`, original
lines 472 and 479); libp2p 4 findings on lines 27, 29, 32, 34 (the
four expect calls inside `remote_peer_id`, original lines 59, 61,
64, 66); macroquad 2 findings on lines 24 and 26 — the declaration
line and the return-type text in the `get_profiler` signature (the
true flaw site is the declaration; the second finding is detector
noise on real code, recorded in the label note). The single miss is
the pre-existing uniswap-c1 (`no-finding`); no new miss was
introduced, and no verdict on the 36 pre-existing labels changed.
Unknown findings: 0. Warnings: 0.

The static-mut label carries `function: null`, the only
null-function label added since round 149. The flaw site (the
`static mut PROFILER` declaration) sits at module level, outside
every function, so the detector emits no `enclosing_function` for
it and the harness location paths — which only match evidence lines
inside a function span (`scripts/measure-recall.cjs`,
`findingMatchPath`) — cannot pin it. Pinning the accessor
`get_profiler` would be false ground truth: the finding is not
inside that function. Measurement finding recorded here and in
`corpus/SOURCES.md` §5b: the harness has no match path for a
module-level (non-function) flaw site. The null-function catch
(any finding from `rust-static-mut` counts) is attributable
because the file holds exactly one `static mut` declaration.

## Digest-scope label (round 171, G-20)

G-20 closes the "no detector measures EIP-712 digest coverage"
gap from `docs/detection-gap-plan-v1.md`: 1 label on an existing
file — no new corpus file was copied. It is the SECOND label on
`relay/r-e1/RelayExecutor.sol`, under a different rule for a
different flaw: the `relay-r-e1` label (solidity-access-control,
G-07) is UNCHANGED and still measures cross-function tracking,
while this label measures digest-scope.

| Label | File | Detector | Function | CWE |
| --- | --- | --- | --- | --- |
| relay-r-e1-digest | relay/r-e1/RelayExecutor.sol | solidity-digest-scope | _executeAndWithdrawRequestDigest | CWE-347 |

The digest helper `_executeAndWithdrawRequestDigest` (:364) binds
12 request fields (inChainId, inCurrency, outChainId, outCurrency,
outAmountMinimum, depository, orderAddress, receiver, data, fees,
nonce, deadline) but not the resolver address (`callResolver`) or
its payload (`callResolverData`), which are solver-supplied
`execute` parameters, not fields of the `ExecuteAndWithdrawRequest`
struct. The label source is the same as `relay-r-e1`
(`SUBMISSION-R-E1.txt`, relay-settlement @ b2f3e0e5); the flaw is
confirmed by Foundry PoC 2/2 tests. CWE-347 (Improper Verification
of Cryptographic Signature) was chosen for the label because the
flaw is incomplete coverage of the signed data in the EIP-712
digest; the detector doc (Builder A,
`docs/detection-solidity-digest-scope-v1.md`) chose the same
CWE-347 — alignment confirmed by the coordinator, so the two
do not silently differ.

Harness note: the harness matches Solidity labels via name-text
only — its location paths scan for Rust function spans, so they
cannot pin a Solidity site. The label therefore pins the digest
helper name `_executeAndWithdrawRequestDigest` (defined at :364,
called at :178 and :201), not `execute`, so a finding that names
the helper matches.

Harness run (Builder B, 2026-12-03, after Builder A's detector
landed and was registered):
`node scripts/measure-recall.cjs --out /tmp/r171-recall.json`
— 40 labels, 27 measured, 13 no-detector, 26 caught, 1 missed,
recall 96.3% (26/27), up from 96.2% (25/26) at the round-170
baseline. `solidity-digest-scope` 1/1 via `name-text`: 2 findings,
both on line 364 — one per unbound parameter (`callResolver`,
`callResolverData`). The `relay-r-e1` label (solidity-access-control,
G-07) is unchanged and still caught; the single miss is the
pre-existing uniswap-c1 (`no-finding`); no verdict on the 39
pre-existing labels changed. Unknown findings: 0. Warnings: 0.
(The coordinator re-runs this after integration; the numbers above
are the Builder B measurement on the pre-integration tree.)

## Fee-cap label (round 172, G-21)

G-21 closes the "no detector measures unbounded-fee / missing
fee-cap checks" gap from `docs/detection-gap-plan-v1.md`: 1 label
change on an existing file — no new corpus file was copied and no
label was added. The `relay-b-01` label changes
`detector-expected` from null to `solidity-fee-cap`; `function`
stays `buildPayload`, CWE stays CWE-770, flaw text unchanged.

| Label | File | Detector | Function | CWE |
| --- | --- | --- | --- | --- |
| relay-b-01 | relay/b-01/LighterVmPayloadBuilder.sol | solidity-fee-cap | buildPayload | CWE-770 |

`buildPayload` (:95) passes `input.usdcFee` through
`_buildTransferPayload` (:270) into the signed
`LighterTransferRequest` with no upper-bound check — the fee lands
verbatim at :292 (`usdcFee: input.usdcFee`) and is paid from the
shared Lighter depository balance, while only `params.amount` is
burned from the spender's own Hub balance. `amount` passes through
`_toUint64` (:329, width check), so it is not part of this finding.
The flaw is confirmed by Foundry PoC 3/3 tests. The file parses
clean under `src/detection/sol-parser.js`, checked this round
before labeling. The label source is unchanged
(`SUBMISSION-B-01.txt`, relay-settlement @ b2f3e0e5); the report
itself flags the backend-validation open question, and the label
covers the builder-level gap only.

Harness run (Builder B, 2026-12-03, pre-change baseline):
`node scripts/measure-recall.cjs --out /tmp/r172-recall-pre.json`
— 40 labels, 27 measured, 13 no-detector, 26 caught, 1 missed,
recall 96.3% (26/27). Per family: solidity 15/16 (93.8%), js 1/1,
rust 6/6, py 2/2, php 2/2. The single miss is the pre-existing
uniswap-c1 (`no-finding`); `relay-b-01` stands as no-detector.
Unknown findings: 0. Warnings: 0.

Post-change run: `node scripts/measure-recall.cjs --out
/tmp/r172-recall-post.json` exits 1 with
`MEASURE_RECALL_UNKNOWN_DETECTOR: detector "solidity-fee-cap" is
not known` — Builder A's detector file was not yet in the tree
when the label was written, so the harness refuses the label
before scoring anything. No post-change recall number exists yet
from this round. The coordinator re-runs the harness after
Builder A's detector lands and is registered; if the detector
catches this label, the expected numbers are 28 measured, 27
caught, 1 missed (uniswap-c1), recall 96.4% (27/28), with
`solidity-fee-cap` at 1/1 and solidity at 16/17 (94.1%). The
FP sweep for the new detector is likewise pending — it runs
after the detector lands (`node scripts/measure-fp.cjs --out
<file>`, target FP ≤2, baseline r171: 118 files, 5,782
invocations, 30 findings, rate 0.52/100 inv).

Name caveat: `solidity-fee-cap` comes from the round brief and
is NOT yet checked against the detector registry — the
"Detector-name verification" check in `corpus/SOURCES.md`
records it as pending. If Builder A registers the detector
under a different name, the label needs a rename to that name
before the numbers above can be measured.

## Round-182 detectors (round 182, G-22)

G-22 moves from notes to detectors for the 5 most realistic
no-detector labels: 4 new detectors, 5 label changes on
existing files — no new corpus file was copied and no label
was added. The `detector-expected` of each label changes
from null to the new detector; `function` stays null (the
challenge prompt names no exact function), CWE and flaw text
unchanged. Each detector was verified against the labeled
file itself (not a fixture alone) before labeling.

| Label | File | Detector | CWE |
| --- | --- | --- | --- |
| dvd-truster | damn-vulnerable-defi/truster/TrusterLenderPool.sol | solidity-arbitrary-call | CWE-470 |
| dvd-climber-timelock | damn-vulnerable-defi/climber/ClimberTimelock.sol | solidity-arbitrary-call | CWE-470 |
| ethernaut-dex | ethernaut/dex/Dex.sol | solidity-spot-price | CWE-829 |
| dvd-unstoppable | damn-vulnerable-defi/unstoppable/UnstoppableVault.sol | solidity-strict-balance-equality | CWE-754 |
| ethernaut-king | ethernaut/king/King.sol | solidity-push-payment-dos | CWE-400 |

- **dvd-truster** (`flashLoan` :28): `target.functionCall(data)`
  with both target and calldata as parameters, no access
  control (`nonReentrant` is not a guard). The detector
  flags the call site once.
- **dvd-climber-timelock** (`execute` :91):
  `targets[i].functionCallWithValue(dataElements[i],
  values[i])` with caller-supplied arrays, no access
  control — and the readiness check runs AFTER the calls.
  The detector flags the call site once.
- **ethernaut-dex** (`getSwapPrice` :33): the price is the
  ratio of the contract's own balances,
  `(amount * IERC20(to).balanceOf(address(this))) /
  IERC20(from).balanceOf(address(this))`. The detector
  flags the division once.
- **dvd-unstoppable** (`flashLoan` :85):
  `if (convertToShares(totalSupply) != balanceBefore)
  revert InvalidBalance();` where `balanceBefore` is
  `totalAssets()` (`asset.balanceOf(address(this))`).
  The detector flags the guard once.
- **ethernaut-king** (`receive` :17):
  `payable(king).transfer(msg.value)` then `king =
  msg.sender` — `king` is a stored address any caller
  can become, and the transfer reverts when the new
  king refuses ETH. The detector flags the transfer
  once.

Harness run (coordinator, 2026-12-04, post-change):
`node scripts/measure-recall.cjs --out
~/workspace/sentinel-bounty/r182-recall-final.json` — 41
labels, 34 measured, 7 no-detector, 34 caught, 0 missed,
recall 100.0% (34/34). Per detector the four new
detectors score 2/2, 1/1, 1/1, 1/1. Unknown findings: 0.
Warnings: 0. FP sweep post-change:
`node scripts/measure-fp.cjs --out
~/workspace/sentinel-bounty/r182-fp-final.json` — 118
files, 54 detectors, 6,372 invocations, 24 findings
(0.38 per 100 invocations), unchanged from the
pre-change baseline (24 findings) — zero new findings
from the four new detectors, each also 0 findings on
its own per-detector sweep (118 invocations, 0
skipped). Audit sweep post-change (28 files from
r177–r180 x 4 new detectors, 112 invocations): 0
findings, 0 skipped.

The 7 remaining no-detector labels are recorded with
evidence in `docs/detection-gap-plan-v1.md` (F-04):
`dvd-naive-receiver` (its file does not parse under
the subset parser — slice syntax at :88 — and the
shape is indistinguishable from legitimate ERC3156
pull-repayment), `dvd-side-entrance` (a balance-check
repayment rule has no clean negative — balance reads
are ordinary guards in audited code, and the flaw is
the conjunction with a self-crediting `deposit()`), `dvd-selfie-pool` /
`dvd-selfie-governance` (the `getVotes` gate shape
needs same-file helper resolution not yet built —
round 183 builds it and catches the governance half;
the pool half stays no-detector, see "Round-183
detectors (round 183, G-22)"),
`dvd-climber-vault` (sound access control in
isolation — the flaw lives in the timelock),
`ethernaut-delegation` (proxy-indistinguishable:
the shape is every proxy's fallback), and
`ethernaut-force` (the labeled file is an empty
contract — there is no code to flag).

## Round-183 detectors (round 183, G-22)

G-22 moves one more label from notes to detector: 1 new
detector, 1 label change on an existing file — no new
corpus file was copied and no label was added. The
`detector-expected` of the label changes from null to the
new detector; `function` stays null (the challenge prompt
names no exact function), CWE and flaw text unchanged.
The detector was verified against the labeled file itself
(not a fixture alone) before labeling.

| Label | File | Detector | CWE |
| --- | --- | --- | --- |
| dvd-selfie-governance | damn-vulnerable-defi/selfie/SimpleGovernance.sol | solidity-vote-gated-action | CWE-284 |

- **dvd-selfie-governance** (`queueAction` :23): the
  scheduling of an arbitrary call is gated on a
  `getVotes` check on `msg.sender`, resolved through
  the same-file helper `_hasEnoughVotes` (`_votingToken
  .getVotes(who) > totalSupply / 2`), and the scheduled
  target + calldata are stored into `_actions`, which
  `executeAction` (:53) later runs via
  `target.functionCallWithValue(data, value)`. The
  detector flags `queueAction` once. The pool half,
  `dvd-selfie-pool`, stays no-detector: `SelfiePool.sol`
  contains no `getVotes` at all, and the flaw spans two
  files — no per-file detector can see it.

Harness run (coordinator, 2026-12-04, post-change):
`node scripts/measure-recall.cjs --out
~/workspace/sentinel-bounty/r183-recall-final.json` — 41
labels, 35 measured, 6 no-detector, 35 caught, 0 missed,
recall 100.0% (35/35). The new detector scores 1/1.
Unknown findings: 0. Warnings: 0. FP sweep post-change:
`node scripts/measure-fp.cjs --out
~/workspace/sentinel-bounty/r183-fp-final.json` — 118
files, 55 detectors, 6,490 invocations, 24 findings
(0.37 per 100 invocations), unchanged from the
pre-change baseline (24 findings) — zero new findings
from the new detector, which is also 0 findings on its
own per-detector sweep (118 invocations, 0 skipped).
Audit sweep post-change (28 files from r177–r180 x the
new detector plus the tx.origin generalization, 56
invocations): 0 findings, 0 skipped — the audit sweeps
hold 1 tx.origin finding (pattern 27, the spec-mandated
PermissionedDisputeGame allow-list), unchanged.

The 6 remaining no-detector labels are recorded with
evidence in `docs/detection-gap-plan-v1.md` (F-04):
`dvd-naive-receiver`, `dvd-side-entrance`,
`dvd-selfie-pool`, `dvd-climber-vault`,
`ethernaut-delegation`, and `ethernaut-force`.

## Chainlink VRF labels (round 204)

Round 204 adds the four confirmed findings from the round-192
Chainlink VRF v2.5 audit (F1–F4, each confirmed by a local
Foundry PoC) as corpus labels: 4 labels over 3 new files
copied byte-identical from the round-192 local tree at
`chainlink-evm` develop `871514ca` (`cmp`-verified). No
detector was built and no existing label changed. All four
labels are no-detector, measured honestly: a round-204 probe
ran all 18 solidity detectors over each labeled file, and the
findings are the round-192 sweep false positives (13 findings,
all FP) — none matches the labeled flaw. In particular
`solidity-access-control` flags `requestRandomWordsInNative`
on the wrapper, but that is the public-by-design
direct-funding shape, not F2's missing code check, so it is
not claimed as a catch.

| Label | File | Function | CWE | Flaw class |
| --- | --- | --- | --- | --- |
| chainlink-f1-eoa-consumer | chainlink-vrf/SubscriptionAPI.sol | addConsumer | CWE-754 | missing callback-target code check at registration |
| chainlink-f2-eoa-direct-funding | chainlink-vrf/VRFV2PlusWrapper.sol | onTokenTransfer | CWE-754 | missing payer code check, fee locked, no refund |
| chainlink-f3-zero-link-price | chainlink-vrf/VRFV2PlusWrapper.sol | _getFeedData | CWE-369 | oracle answer zero reaches division |
| chainlink-f4-future-feed-timestamp | chainlink-vrf/VRFCoordinatorV2_5.sol | _getFeedData | CWE-191 | staleness subtraction underflow |

Harness run (round 204, post-change):
`node scripts/measure-recall.cjs` — 45 labels, 35 measured,
10 no-detector, 35 caught, 0 missed, recall 100.0% (35/35),
unknown 0. Unknown stays 0 because the harness only runs each
label's expected detector; the known false-positive findings
on the Chainlink files enter no measured label and are
recorded here and in the label notes instead. FP sweep
post-change: 118 files, 55 detectors, 6,490 invocations, 11
findings, identical finding_id set to the pre-change baseline.

The 10 no-detector labels are recorded with evidence in
`docs/detection-gap-plan-v1.md` (F-04): the 6 round-183
labels plus these 4.

Round 205 built `solidity-missing-code-check`
(`docs/detection-solidity-missing-code-check-v1.md`) for the
F1/F2 missing-code-check class and set `detector-expected`
on `chainlink-f1-eoa-consumer` and
`chainlink-f2-eoa-direct-funding`: F1 is caught by the
consumer-registry shape (`addConsumer` push plus active
flag, callback semantics from the consumer naming and
`ConsumerConfig.pendingReqCount`), F2 by the
stored-callback-target shape (both direct-funding entries
store the payer into `s_callbacks[requestId].callbackAddress`
unchecked; `fulfillRandomWords` calls the slot through
`_callWithExactGas`, whose assembly reverts on
`extcodesize(target) == 0` — one finding naming both
entries). Harness run (round 205, post-change): 45 labels,
37 measured, 8 no-detector, 37 caught, 0 missed, recall
100.0% (37/37), unknown 0. FP sweep post-change: 118 files,
56 detectors, 6,608 invocations, 11 findings, identical
finding_id set to the pre-change baseline — the new
detector adds zero findings on the audited-clean sweep.
F3/F4 stay no-detector.

Round 206 built `solidity-oracle-zero-answer`
(`docs/detection-solidity-oracle-zero-answer-v1.md`) for
the F3 oracle-answer zero-check class and set
`detector-expected` on `chainlink-f3-zero-link-price`:
the feed answer read in `_getFeedData` (whose
`require(weiPerUnitLink >= 0)` does not exclude zero)
flows unchecked through `calculateRequestPrice`,
`estimateRequestPrice`, and `onTokenTransfer` into the
division by `uint256(_weiPerUnitLink)` in
`_calculateRequestPrice` — one finding at the division
site naming the source and the three unchecked callers.
The coordinator file stays silent (the caller reverts on
`weiPerUnitLink <= 0` before dividing), and F4
(staleness-subtraction underflow) is a different class,
not claimed. Harness run (round 206, post-change): 45
labels, 38 measured, 7 no-detector, 38 caught, 0 missed,
recall 100.0% (38/38), unknown 0. FP sweep post-change:
118 files, 57 detectors, 6,726 invocations, 11 findings,
identical finding_id set to the pre-change baseline —
the new detector adds zero findings on the audited-clean
sweep. F4 stays no-detector.

Round 207 built `solidity-oracle-staleness-underflow`
(`docs/detection-solidity-oracle-staleness-underflow-v1.md`)
for the F4 staleness-subtraction underflow class and set
`detector-expected` on
`chainlink-f4-future-feed-timestamp`: the feed `updatedAt`
read in `_getFeedData` reaches `block.timestamp -
timestamp` at `VRFCoordinatorV2_5.sol:622` with no
not-in-the-future check — one finding at the subtraction
site. The sibling wrapper carries the identical
subtraction (`VRFV2PlusWrapper.sol:675`) and flags too,
pinned honestly in the detector tests. A maximum-age
check alone does not sanitize; a staleness comparison
without subtraction, an own stored-timestamp duration,
and an `unchecked` subtraction stay silent. Harness run
(round 207, post-change): 45 labels, 39 measured, 6
no-detector, 39 caught, 0 missed, recall 100.0% (39/39),
unknown 0. FP sweep post-change: 118 files, 58 detectors,
6,844 invocations, 11 findings, identical finding_id set
to the pre-change baseline — the new detector adds zero
findings on the audited-clean sweep. All four Chainlink
labels are now caught; the 6 round-183 F-04 labels remain
no-detector.

Round 209 built `solidity-flash-loan-balance-repayment`
(`docs/detection-solidity-flash-loan-balance-repayment-v1.md`)
for the F-04 side-entrance class and set
`detector-expected` on `dvd-side-entrance`: the
cross-function conjunction the gap plan named —
`flashLoan` verifies repayment only by raw
`address(this).balance` (`SideEntranceLenderPool.sol:40`)
while `deposit()` credits `balances[msg.sender]` by
`msg.value` and `withdraw()` pays it out, so the
borrower repays by depositing and withdraws the same
ETH again. Neither half flags alone; a pull repayment
(`transferFrom` to the pool, the ERC3156/Aave shape), a
reentrancy guard shared by loan and deposit, and access
control on either entry suppress. Harness run (round
209, post-change): 45 labels, 40 measured, 5
no-detector, 40 caught, 0 missed, recall 100.0%
(40/40), unknown 0. FP sweep post-change: 118 files,
59 detectors, 6,962 invocations, 11 findings, identical
finding_id set to the pre-change baseline — the new
detector adds zero findings on the audited-clean sweep.
The remaining 5 F-04 labels stay no-detector, each
re-probed round 209 (all 22 Solidity detectors over the
five files; the only hits are generic access-control /
unchecked-erc20 / reentrancy shapes that are not the
labeled flaws): `dvd-naive-receiver` (fee pulled from a
parameter receiver is the ERC3156/Aave shape by design),
`dvd-selfie-pool` (flaw spans pool + governance files;
the governance half was caught round 183),
`dvd-climber-vault` (sound access control; the flaw
lives in the timelock, caught round 183),
`ethernaut-delegation` (fallback delegatecall is the
shape of every proxy), and `ethernaut-force` (empty
contract; the flaw is the absence of code).

## Manual-class labels (round 213)

Round 213 adds five confirmed findings from local audits
that were not yet labeled, all manual-class and all
no-detector, measured honestly: a round-213 probe ran all
22 Solidity detectors over each labeled file, and no
finding matches the labeled flaw. Generic hits are
recorded in the label notes, not claimed as catches —
HubPool draws access-control/reentrancy/unchecked-erc20
shapes on permissionless-by-design entries, and
`solidity-oracle-dependence` flags `SavingsDaiOracle`
`latestAnswer` as single-source price, a different class
from the labeled stale-`chi` flaw. Files were copied
byte-identical from the local audit trees (`cmp`-verified);
no new public target was downloaded.

| Label | File | Function | CWE | Flaw class |
| --- | --- | --- | --- | --- |
| across-b-f1-unbounded-bundle-lp-fees | across/HubPool.sol | _allocateLpAndProtocolFees | CWE-770 | unbounded leaf fee bricks LP pool / inflates rate (business logic; PoC 3/3) |
| across-b-f4-leaf-array-length-mismatch | across/HubPool.sol | executeRootBundle | CWE-20 | leaf array-length mismatch bricks bundle (input validation; PoC test 3) |
| across-d-01-noop-sp1-verifier | across/SP1AutoVerifier.sol | verifyProof | CWE-347 | no-op proof verifier deployed on Tron (auth bypass; reading + deployment artifacts) |
| sparklend-c7-stale-sdai-oracle | sparklend/SavingsDaiOracle.sol | latestAnswer | CWE-829 | lazy-accumulator oracle staleness, no drip() (oracle; PoC 2/2) |
| sparklend-b-f1-almproxy-delegatecall-persistence | sparklend/ALMProxy.sol | doDelegateCall | CWE-862 | delegatecall persistence across role revocation (auth; PoC 2/2) |

Inventory honesty: the remaining local confirmed material
was already labeled (Relay 5, Uniswap C-1 2, Chainlink
F1–F4 4) or is not label-grade — honestly-empty audits
(Merkl, Aave, Symbiotic, Ethena, Usual, SSV, Lido,
Coinbase/Base, Agglayer, Crypto.com, CoW), the
unconfirmed Usual O-1, refuted SparkLend claims
(C-1 headline, C-6 duplicate flash loan), and
self-harm-only Low behaviors were not labeled. No
MEV or rate-limit-bypass label exists in local verified
material; none was invented.

Harness run (round 213, post-change):
`node scripts/measure-recall.cjs` — 50 labels, 40
measured, 10 no-detector, 40 caught, 0 missed, recall
100.0% (40/40), unknown 0. The 10 no-detector labels are
the 5 round-209 F-04 labels plus these 5, recorded with
evidence in `docs/detection-gap-plan-v1.md` (F-04).

## DVD flaw-shape notes (round 173, G-22)

G-22 closes the "8 DVD labels carry no detector" gap from
`docs/detection-gap-plan-v1.md` with notes only: no detector was
built, no `detector-expected` changed, no corpus file was added or
changed, and only the `note` text of the 8 DVD labels changed. Each
entry below states the flaw shape, the file:line pins (read from
the contract files this round), why no detector covers it, and the
rule class that would be needed. Every rule class named here does
NOT exist yet — the names are placeholders for a future design
round, not detectors. This section is the home of the notes: each
label's `note` in `corpus/labels.json` carries the same shape in
one sentence with a pointer back here, and `corpus/SOURCES.md` §1
points here. DVD recall stays "not measured": the 8 labels are
no-detector, a no-detector label is never a miss, and no 0% figure
is written for DVD here or anywhere else.

- **dvd-unstoppable** (`damn-vulnerable-defi/unstoppable/UnstoppableVault.sol`,
  `flashLoan` :78, `totalAssets` :71): shape — flash-loan liveness
  halted by donation. `totalAssets` returns the vault token balance,
  and `flashLoan` reverts unless `convertToShares(totalSupply)` equals
  that balance, so a direct token donation pulls the two apart and
  the vault stops offering flash loans. No detector covers it: the
  flaw needs balance-vs-share accounting across a donation and a
  later loan call, which is cross-transaction reasoning outside the
  local static scope. A `flash-loan-accounting` rule class could see
  it (vault balance vs `totalAssets` divergence at the loan entry).
  That class does not exist.
- **dvd-naive-receiver** (`damn-vulnerable-defi/naive-receiver/NaiveReceiverPool.sol`,
  `flashLoan` :43): shape — forwarder-driven flash-loan abuse. The
  pool inherits Multicall, so any caller can trigger a flash loan
  naming a victim receiver, and the fixed 1 WETH fee is pulled from
  the receiver on every call, draining it. No detector covers it:
  the flaw needs caller/receiver identity plus fee flow across the
  forwarder call, which is cross-call intent reasoning outside the
  local static scope. A `flash-loan-forwarder` rule class could see
  it (a loan triggered for a receiver other than the caller, with
  the fee charged to that receiver). That class does not exist.
- **dvd-truster** (`damn-vulnerable-defi/truster/TrusterLenderPool.sol`,
  `flashLoan` :20): shape — arbitrary-call-via-flash-loan. The free
  1M DVT loan takes `target` and `data` from the borrower and runs
  `target.functionCall(data)` before the repayment check, so the loan
  itself carries any call the borrower wants, with pool funds behind
  it. No detector covers it: the flaw needs borrower-supplied call
  data tracked to an arbitrary target, which is cross-call data-flow
  plus intent reasoning outside the local static scope. A
  `flash-loan-arbitrary-call` rule class could see it
  (borrower-controlled target and data executed inside the loan).
  That class does not exist.
- **dvd-side-entrance** (`damn-vulnerable-defi/side-entrance/SideEntranceLenderPool.sol`,
  `flashLoan` :35, `deposit` :19, `withdraw` :26): shape —
  deposit-counts-as-repayment accounting. `flashLoan` only checks
  the pool ETH balance is restored, and `deposit` credits
  `balances[msg.sender]` for ETH sent in, so a deposit of the
  borrowed ETH inside the callback satisfies the check; `withdraw`
  then pays that credit out. No detector covers it: the flaw needs
  accounting across callback, deposit, and withdraw, which is
  cross-transaction state reasoning outside the local static scope.
  A `flash-loan-deposit-accounting` rule class could see it (a
  deposit inside the loan callback counted toward repayment). That
  class does not exist.
- **dvd-selfie-pool** (`damn-vulnerable-defi/selfie/SelfiePool.sol`,
  `flashLoan` :50): shape — flash-loan governance takeover. The loan
  hands out DVT at zero fee, and the borrowed tokens can queue a
  governance action that drains the pool, then return the loan
  inside the same transaction. No detector covers it: the flaw needs
  token balance over time plus governance effect across loan, vote,
  and execution, which is cross-transaction governance reasoning
  outside the local static scope. A `flash-loan-governance` rule
  class could see it (borrowed tokens used to queue an action
  against the lending pool). That class does not exist.
- **dvd-selfie-governance** (`damn-vulnerable-defi/selfie/SimpleGovernance.sol`,
  `queueAction` :23, `_hasEnoughVotes` :100): shape —
  vote-from-current-balance. `queueAction` gates on
  `_hasEnoughVotes`, which counts votes from the caller's current
  token balance against half the total supply, so flash-loaned
  holdings pass the check. No detector covers it: the flaw needs to
  know the balance is transient — borrowed inside the same
  transaction — which is cross-transaction balance provenance outside
  the local static scope. A `governance-vote-source` rule class could
  see it (a vote check fed by a balance that can be borrowed). That
  class does not exist.
- **dvd-climber-vault** (`damn-vulnerable-defi/climber/ClimberVault.sol`,
  `_authorizeUpgrade` :83, `sweepFunds` :62, `withdraw` :47): shape —
  UUPS upgrade abuse via timelock. Upgrade authorization rests with
  the owner, and the owner is the timelock, so a scheduled upgrade
  can point the vault at an implementation that empties it
  (`sweepFunds` pays the full balance to the sweeper; `withdraw` is
  capped and time-gated, the upgrade path is not). No detector covers
  it: the flaw needs upgrade-path plus ownership reasoning across the
  timelock and the vault, which is cross-contract governance and
  upgrade reasoning outside the local static scope. An
  `upgrade-authorization` rule class could see it (an upgrade
  authorized by an owner that a scheduled operation controls). That
  class does not exist.
- **dvd-climber-timelock** (`damn-vulnerable-defi/climber/ClimberTimelock.sol`,
  `execute` :72, `schedule` :41, `updateDelay` :101): shape —
  timelock schedule/execute abuse. `schedule` queues an operation,
  and `execute` runs each scheduled call before checking the
  operation is ReadyForExecution, so the timelock that owns the vault
  can run the upgrade that empties it. No detector covers it: the
  flaw needs a scheduled operation followed from `schedule` through
  `execute` to its effect on the owned vault, which is cross-contract,
  cross-transaction reasoning outside the local static scope. A
  `timelock-schedule-execute` rule class could see it (a scheduled
  operation executed against a contract the timelock owns). That class
  does not exist.

## Uniswap-c1 (round 174)

Round 174 targets the single remaining measured miss, `uniswap-c1`
(`no-finding`, `solidity-access-control`, function
`modifyLiquiditiesWithoutUnlock`,
`corpus/uniswap-c1/PositionManager.sol`, 29,251 bytes) — plus the FP
re-run over the 118-file clean set on the user's explicit go-ahead
(2026-12-03 14:21 WIB). P2 (G-17–G-22) closed in round 173; this
round is a follow-up, not part of P2.

**Layer 1 — parser: already fixed before this round.** The round
brief repeated the original miss analysis: the whole file fails to
parse because `sol-parser.js` rejects `override` on modifiers
(`onlyIfApproved` :156, `onlyIfPoolManagerLocked` :162). That premise
is stale: `parseModifier` has accepted `override` (and
`override(Base)`) since round 156 (G-04a), with tests
(`tests/sol-parser.test.js`). Verified this round (Builder A +
coordinator): `PositionManager.sol` parses clean at HEAD (skipped 0,
errors []). No modifier-parser fix was needed. What the parser gained
this round: `parseFunction` now records `virtual`, `override`, and
`mutability` (`view` / `pure` / `payable`) on FunctionDefinition
nodes — before this round `virtual`/`override` were consumed and
dropped.

**Layer 2 — cross-contract hop.** The chain from the entry is 3 hops,
with hop 1 outside the file: `modifyLiquiditiesWithoutUnlock`
(:182–188, body a single call
`_executeActionsWithoutUnlock(actions, params)`) →
`_executeActionsWithoutUnlock` (defined in base contract
`BaseActionsRouter`, imported :23, NOT in this file) → `_handleAction`
(:195, `internal virtual override`, in this file; SWEEP branch
:271–273 calls `_sweep`) → `_sweep` (:499–502, in this file,
`currency.transfer(to, balance)` over the whole contract balance of
that currency). The same-contract cross-function tracking (round 158,
G-07, `MAX_CALL_DEPTH = 4`) already covers a 3-hop chain inside one
file, but it only follows callees defined in the same contract, so hop
1 could not be followed. The round-174 base-dispatcher bridge lifts
exactly that limit, for pure-dispatcher entries only: it seeds from
same-contract internal functions declared `override` (depth 2: entry →
unseen base call → override), continues the normal BFS to depth 4,
runs only when the direct + same-contract phase found nothing, and
marks the hop `{bridge: true, bridgeFrom}` — the finding text states
the base body is not in this file. A bridged finding names the
earliest fund-moving operation when one is reachable (on
PositionManager the earliest op by line is a `_mint` counter write at
line 367, not the `_sweep` transfer at line 501). Guard: `isNotLocked`
(:175, :185) is defined in base contract `ReentrancyLock` (imported
:18, outside the file) and checks lock state, not `msg.sender`, so the
entry is unguarded under the detector rules — the fix needed was
reachability, not guard recognition.

**Result.** `uniswap-c1` CAUGHT via name-text, 2 findings on the file,
matched line 501 (`currency.transfer` in `_sweep`). Recall 96.4%
(27/28) → 100% (28/28); Solidity 94.1% (16/17) → 100% (17/17);
`solidity-access-control` 5/5; Rust 6/6, js 1/1, py 2/2, php 2/2
unchanged. The single per-bug change pre/post is uniswap-c1 missed →
caught.

**One unknown finding — verdict.** The bridge also flags the sibling
entry `modifyLiquidities` (:172–180, body `_executeActions(unlockData);`
at :178) on the same `_sweep` transfer (finding
`solidity-access-control-77b3503ee6d61818`). Verdict: CANDIDATE, not a
confirmed true positive and not a proven false positive. The two
entries differ only by lock gating enforced outside this file:
`modifyLiquidities` routes through `poolManager.unlock` (base contract
`BaseActionsRouter._executeActions` → `unlock` → `unlockCallback` →
`_executeActionsWithoutUnlock`), which reverts when the PoolManager is
already locked — killing the passive hook path — and runs the actions
inside the unlock callback where PoolManager delta settlement is
enforced afterward; `modifyLiquiditiesWithoutUnlock` bypasses both,
which is what the confirmed PoC (4/4 Foundry tests, via the
WithoutUnlock entry only) demonstrates. The detector cannot
distinguish the two from file-local evidence, so it reports both as
candidates. Resolving it needs either the base-contract file in the
corpus (multi-file resolution) or a PoC against `modifyLiquidities` —
both out of scope for this round; the candidate is recorded here, not
hidden. `msgSender` (`return _getLocker();`) is NOT flagged: the
return-value and view exclusions exist for exactly this shape. Harness
unknown count: 0 → 1. Warnings: 0. (Superseded by round 176 — see
"modifyLiquidities verdict (round 176)" below: the candidate is a TRUE
POSITIVE for the standalone drain, now labelled
`uniswap-c1-modifyLiquidities`.)

**FP re-run.** `node scripts/measure-fp.cjs` on the integrated tree
(coordinator, independent): 118 files, 50 detectors, 5,900
invocations, findings 30, rate 0.51 per 100 invocations — identical to
the r172 baseline (0 added, 0 removed by `finding_id` key
comparison). The new bridge produces 0 findings on clean code.
Builder A ran the same sweep independently with the identical result;
Builder B ran the pre-change baseline (identical to r172) before the
implementation landed.

**Corpus totals.** 40 labels over 39 files, 202,141 bytes — no new
label, no new file; +556 `labels.json` (note extension on
`uniswap-c1`) + 102 `SOURCES.md` (title, header total, §1 pointer) on
the r173 base of 201,483 bytes. Verified by direct count (`find corpus
-type f | xargs wc -c` = 202,141).

## modifyLiquidities verdict (round 176)

Round 176 resolves the single unknown finding left by round 174,
`solidity-access-control-77b3503ee6d61818` ("Missing access control on
sensitive function modifyLiquidities", `uniswap-c1/PositionManager.sol`).
Verdict: **TRUE POSITIVE for the standalone drain** — not a false
positive, so no suppression rule is added (none is sound: suppressing
an entry that routes through `unlock` would suppress a genuinely
exploitable entry).

**Evidence (two independent builders, compared by the coordinator).**
Builder B (mechanism analysis from source, prediction written BEFORE
the PoC finished): `modifyLiquidities` (`PositionManager.sol:172-180`)
carries only `isNotLocked` (anti-reentrancy,
`src/base/ReentrancyLock.sol`) and a caller-chosen `checkDeadline`; it
routes through `poolManager.unlock` into `_unlockCallback`
(`src/base/BaseActionsRouter.sol:32-37`), which executes every action
without per-action authentication. The SWEEP branch
(`PositionManager.sol:271-273`) calls `_sweep` (`:499-502`), which
transfers the contract's entire balance of the currency to an arbitrary
recipient; no `onlyIfApproved` check guards it (unlike
`_increase`/`_decrease`/`_burn`). `PoolManager.unlock`
(`v4-core/src/PoolManager.sol:103-112`) reverts `AlreadyUnlocked` only
if the manager is already unlocked (`:104`) and requires
`NonzeroDeltaCount == 0` after the callback (`:111`) — but `_sweep`
is a pure `Currency.transfer` (`v4-core/src/types/Currency.sol:40`)
that never calls the PoolManager and creates no delta (deltas exist
only via `_accountDelta`, `PoolManager.sol:366-376`), so the
settlement check passes vacuously for a SWEEP-only call. Prediction:
standalone SWEEP succeeds; a mid-swap call reverts `AlreadyUnlocked`
at `PoolManager.sol:104`.

Builder A (Foundry PoC, `~/workspace/bugbounty-defi/uniswap/poc-c1/test/PocR176.t.sol`,
4/4 pass, clean-state rerun 8/8 with the C-1 suite — re-run
independently by the coordinator, 4/4 pass): the prediction holds
exactly. Standalone, an arbitrary caller sweeps 0.5 stranded WETH in
full (attacker 0 → 0.5 WETH, PositionManager 0.5 → 0 WETH);
`CurrencyNotSettled` never fires. In a locked context (simulated
beforeSwap) the inner call reverts `AlreadyUnlocked()` (selector
`0x5090d6c6`), and a swap through a hook calling `modifyLiquidities`
in `beforeSwap` reverts entirely; the `WithoutUnlock` control in the
same locked context still sweeps. An expired deadline reverts
(`DeadlinePassed`) — the deadline is the only remaining gate and is
attacker-chosen (`type(uint256).max` passes).

**Premise corrections vs round 174.** (1) Settlement does not
distinguish the entries: "unlock enforces delta settlement
afterward" is true but irrelevant to SWEEP, which creates no delta.
(2) `AlreadyUnlocked` fires when the manager is already *unlocked*
(`PoolManager.sol:104`), not "already locked" — it kills only the
mid-swap call, not the standalone call. The round-174 verdict
paragraph above is superseded on both points.

**Consequences.** A second label is added for the same file,
`uniswap-c1-modifyLiquidities` (function `modifyLiquidities`, same
flaw family, source `uniswap-c1`); the sibling label `uniswap-c1`
still covers `modifyLiquiditiesWithoutUnlock`. Harness note: name-text
matching is substring-based, so the new label matches BOTH findings
on the file; the specific finding for this label is
`solidity-access-control-77b3503ee6d61818` (line 501, same `_sweep`
op as the sibling). Recall 100% (29/29), unknown 1 → 0, FP unchanged
(26 findings, access-control 12). The impact narrative is narrowed:
for `modifyLiquidities` only the standalone drain applies; the
passive-hook and hook-funded-mint variants belong to
`modifyLiquiditiesWithoutUnlock`. The finding draft is
`~/workspace/bugbounty-defi/uniswap/r176-finding-modifyLiquidities-DRAFT.md`
(DRAFT — not submitted). Recommended handling: attach to the C-1
report as a second entry point, not a standalone submission; the C-1
submit decision is still pending, and the duplicate risk vs the
OpenZeppelin permissioned-pools audit finding L-03 (May 2026) is
disclosed in the draft.

**Corpus totals.** 41 labels over 39 files, 204,398 bytes — one new
label, no new file; +2,154 `labels.json` (new label
`uniswap-c1-modifyLiquidities`) + 103 `SOURCES.md` (title, header
total, growth note) on the r175 base of 202,141 bytes. Verified by
direct count (`find corpus -type f | xargs wc -c` = 204,398).

## Unknown is not a false positive

A finding on a corpus file that matches no label on that file
is recorded as **unknown**. It is not a false positive. The
harness never labels a finding a false positive on its own:
that verdict needs a manual read of the finding against the
file, and it belongs in the audit doc or the FP regression
corpus (`docs/fp-regression-corpus-v1.md`), not in a recall
number. An unknown finding is a lead for the next review
round — it can be a real bug the labels missed, a detector
overreach, or a second bug in the same file — and the harness
keeps its finding id and title so the review starts from the
exact finding.

## Content cap

Detectors refuse content over `MAX_CONTENT_CHARS` (1,000,000
for the Rust regex detectors and the other capped detectors)
by skipping the record. The harness never truncates file
content to fit: an over-cap file is run as written, the
refusal is recorded as reason `oversize` with the measured
character count and the cap, and a warning entry is added to
the output. Truncating silently would score a different file
than the one labeled, so the honest behavior is to report
the refusal and let the miss stand. The cap is read back out
of the detector's own refusal message, never assumed by the
harness.

## Detector input shape

One record per label, passed as the input and as the defaults
to `runDetector` from `src/detection/detector.js`:

```json
{
  "content": "<corpus file contents>",
  "session_id": "measure-recall",
  "target_id": "corpus",
  "asset_id": "<label id>"
}
```

The `language` field is left unset: every detector treats an
absent language as "scan as written" and only refuses a wrong
language. The shape was checked against one test per family
before the harness was written — `solidity-reentrancy`,
`rust-unwrap-expect`, and `tainted-py-ldap` all accept a
`{ content, ...IDS }` record.

## Not checked

- **DVWA real-file fetch blocked by execution-risk check**
  (2026-12-03, round 168): the shallow clone of digininja/DVWA
  succeeded, but the clone result failed an execution-risk check,
  so no DVWA file was copied into `corpus/` and no further git
  command was run inside the clone. The two PHP files are
  SYNTHETIC reproductions of the low.php patterns (read as plain
  text), with the DVWA commit pinned via the GitHub API. A Python
  real-file fetch was not attempted after that block; the two
  Python files are likewise SYNTHETIC reproductions of their
  CVE-described patterns.
- **Relay oracle public repo** (`https://github.com/relayprotocol/relay-protocol-oracle`): not fetchable on 2026-12-02 — curl HEAD 404, git clone refused, codeload tarball 404. The repo is private or deleted. The N1 corpus file comes from the local audit-workspace copy with an unverifiable commit; the label records this warning. Do not treat the local copy as the public-repo source.
- **Old DVD URL** (`https://github.com/tinchoabbate/damn-vulnerable-defi`): 301 to `https://github.com/theredguild/damn-vulnerable-defi`. Followed, not a failure.
- **Old Relay settlement guess** (`https://github.com/relayprotocol/relay-protocol`): 404. The correct repo is `relayprotocol/relay-settlement`.
- **Rust advisory DB has advisory text only**: no vulnerable crate
  source, so the 3 round-149 Rust files are synthetic minimal
  reproductions (labeled as such in each file header and label).
  Round 170 (G-19) used real crate code instead: verbatim excerpts
  from SHA-256-verified crates.io tarballs (see `corpus/SOURCES.md`
  §5b). The round-170 advisory-db re-clone (HEAD `95ffa3a6`) was
  flagged by an execution-risk check — no advisory-db file was copied
  into the repo and no git command was run inside the clone
  afterwards; advisories were read as plain text only.
- **Nothing else failed**: DVD, Ethernaut, v4-periphery, relay-settlement, and the RustSec advisory-db all fetched through the proxy on 2026-12-02.

## First harness run (r149 verification)

Command (run by the coordinator, 2026-12-02):

```text
node scripts/measure-recall.cjs --out /tmp/recall-r149.json
```

Result: 24 labels, 10 measured, 14 no-detector, 3 caught, 7
missed — recall 30.0% over measured labels. Per detector:
solidity-reentrancy 1/1, solidity-access-control 2/5,
solidity-weak-randomness 0/1, rust-unchecked-arithmetic 0/2,
rust-transmute 0/1. Per family: solidity 3/7 (42.9%), rust
0/3 (0.0%). Unknown findings: 3, all on the Rust synthetic
files. The two Rust misses carry reason `wrong-function`:
the detectors fired on the right files, but their finding
text names no function, so the function-name rule cannot
confirm the match — a match-rule limit, recorded for the
R152 Rust recall round. The three solidity-access-control
misses (uniswap-c1, relay-r-e1, relay-d-01) carry reason
`no-finding`: the detector stayed silent. Per-bug analysis
belongs to rounds R150–R152; this section records the first
measurement only.

## Running the corpus tests

```text
npx node --test tests/measure-recall.test.js
```

Fourteen tests against the fixture mini-corpus in
`tests/fixtures/measure-recall/`: one caught, one missed
(`no-finding`), one missed (`wrong-function`) with its
finding counted as unknown, the no-detector case, the
family fallback chain, the match and classify helpers, the
harness-error cases (unknown detector, missing corpus file,
path escaping the corpus directory, invalid label), the
`--detector` override, and the CLI paths (exit 0 with
`--out` despite the misses, JSON to stdout with the table
to stderr by default, exit 2 on bad usage, exit 1 on a
missing labels file). The full suite is `npm test`.
