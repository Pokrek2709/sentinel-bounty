# Performance v1 — detect-pipeline benchmark, determinism, and the shared-parse multi-detector (round 120)

Round 120 measured the detect pipeline first, then optimized the
two biggest costs — the Acorn adapter and the repeated parse in a
13-detector run — without changing any finding. This doc records
the method, the before/after numbers, the determinism evidence,
what was measured and deliberately left alone, and one
pre-existing bug the round found but did NOT fix (fixing it would
change findings, which this round forbids).

## Method

The benchmark is committed as `scripts/bench-detect.cjs` — run it
to reproduce every number below:

```
node scripts/bench-detect.cjs [--reps N] [--equivalence]
```

- Corpus: the repo's own JavaScript files (`src/`, `bin/`,
  `scripts/`, `tests/`, excluding `vendor/` and `node_modules/`),
  sorted — a fixed corpus, so before/after numbers compare on the
  same input. The corpus grows as the repo grows; the report below
  states the file count for each measurement.
- Phases are wall time, median of N repetitions (default 3):
  `acorn-raw` (raw vendored Acorn parse), `adapter`
  (`parseJavaScript`, Acorn + adapter), `singles` (the 13 JavaScript
  detectors, each over the whole corpus), `all-js` (the
  shared-parse multi-detector), `all-js-copy` (`all-js` via
  `runDetector`, i.e. with the defensive copy), and
  `report-json` / `report-markdown` / `report-summary`
  (`generateReport` over the findings).
- `--equivalence` also runs the 13 singles and requires their
  concatenated findings to equal the `all-js` findings
  byte-for-byte (JSON), exiting 1 on mismatch.
- Determinism is checked inside the script: two full `all-js`
  passes must hash identically (sha256 of the findings JSON), and
  the JSON report rendered twice with a fixed `generatedAt` must be
  byte-identical.

Timings are machine-dependent — this VM is shared and noisy, so
re-run and compare medians, not single samples. The RELATIVE
numbers (adapter vs raw parse, `all-js` vs singles) are the
comparable figures, not the absolute milliseconds.

## Baseline (before round 120)

Measured 2026-11-29 ~05:40–05:45 WIB with scratch harnesses (the
same phases the committed script now runs), corpus 201 files /
2,947,775 characters, largest file 109.5 KiB (`bin/sentinel.js`):

| phase | median |
|---|---|
| Acorn raw parse | 265.0 ms |
| `parseJavaScript` (round-119 adapter) | 605.6 ms |
| 13 singles, direct | 10,399.9 ms |
| 13 singles, via `runDetector` | 10,878.9 ms |
| report JSON / markdown / summary | 73.9 ms / 24.0 ms / 3.3 ms |

- Adapter overhead over the raw Acorn parse: **128.5%** — the
  adapter cost more than the parse itself.
- `runDetector` defensive-copy overhead: **4.6%**.
- Per detector: ~770–835 ms each (13 detectors × 201 files).
- Findings total **933** (path-traversal 446, redos 269,
  prototype-pollution 204, command-execution 11, ssrf 3; redos
  skipped 4 records — see § "Found, not fixed" below).
- Report generation over the 933 findings: JSON 73.9 ms,
  markdown 24.0 ms, summary 3.3 ms.
- Determinism in-process (two full passes): **byte-identical**
  (2,059,774 bytes). Heap at end of the harness: 93.8 MiB.
- Slowest single file for one detector (tainted-ssrf, single
  run): `bin/sentinel.js` 109.76 ms; the 20 largest files averaged
  22.32 ms, the 20 smallest 0.55 ms.
- CLI startup on this noisy VM: `node -e ""` ~96 ms; requiring
  `bin/sentinel.js` ~263 ms; `sentinel detect --detector stub`
  ~162–236 ms wall. Require cost by module: acorn 16 ms,
  js-parser 19 ms, taint-engine 15 ms, report/generator 34 ms.

## What changed

### 1. The Acorn adapter builds fresh objects (round 120)

The round-119 adapter mutated Acorn's nodes in place
(`node.line = ...`, three `delete`s per node). Three adapter
variants were measured on the 201-file corpus (median of 5
passes, parse-only):

| variant | median | shape vs round-119 adapter |
|---|---|---|
| V0 (round-119, mutate + `delete`) | 605.2 ms | — |
| V1 (fresh objects, drop `loc`/`start`/`end`) | 306.7 ms | canonical comparison identical on 201/201 files |
| V2 (in-place, keep `loc`/`start`/`end`) | 298.4 ms | identical after stripping `loc`/`start`/`end` on 201/201 files |

V1 was chosen: ~2x faster, and its output is canonically
identical to V0 (same key sets and values on every node — the
raw JSON differs only in key order, which no consumer reads),
with no extra retained data. V2 was marginally faster but keeps
`loc`/`start`/`end` on every node (larger ASTs, and a risk if any
future code enumerates node keys). The adapter contract test now
also pins that no node carries `loc`/`start`/`end`
(`tests/js-parser-acorn.test.js`).

Why the in-place adapter was slow: V8 `delete` on a hot object
forces dictionary mode, and the conversion walked every node
three times over (assign, delete, re-walk). Building fresh
objects allocates, but with a stable hidden class per node
shape — and the allocation is transient (ASTs are per-record).

### 2. The shared-parse multi-detector `all-js` (round 120)

Each of the 13 JavaScript detectors parsed every record before
analyzing it, so a 13-detector run paid for 13 parses. `all-js`
(`src/detection/all-js.js`, `sentinel detect --detector all-js`)
validates and parses each record ONCE and runs all 13 configs
over the SAME program. Sharing one AST is safe because the
analyzer never mutates it (no `node.x =` assignment anywhere in
`taint-engine.js` — the analyzer reads nodes and builds its own
scope and finding state), and each config still gets a fresh
`TaintAnalyzer` (no shared analysis state).

Findings are bucketed per config and concatenated at the end, so
the returned order is detector-major — exactly the concatenation
of the 13 single-detector runs in the canonical config order.
The equivalence is pinned by `tests/determinism.test.js`, which
requires byte-identical JSON, not just the same set.

Error semantics (documented, not identical to the concatenation
— the differences are by design):
- A record that fails validation or parsing is skipped ONCE
  (`skipped` 1, one error naming `all-js`), not once per
  detector.
- A record on which ONE config throws is still scanned by the
  other configs: each config runs in its own try/catch, so a
  crashing config cannot eat the other twelve's findings for
  that record. Such a record counts once in `skipped` (records
  not FULLY scanned) and the failing config's error is recorded.
- Errors are in execution (record-major) order; validation/parse
  errors name `all-js`, per-config errors name their own
  detector.
- `all-js` is a JavaScript-only pseudo-detector, NOT a
  thirty-second detector: the regex detectors and the
  Solidity/Python/PHP detectors are not part of it. Each of the
  13 detector modules exports its `CONFIG` (round 120) so
  `all-js` reuses the configs instead of duplicating them.

## After (round 120)

Measured with `node scripts/bench-detect.cjs --reps 3
--equivalence`, corpus 203 files / 2,967,867 characters (the two
new files are `src/detection/all-js.js` and the benchmark script
itself):

| phase | median | vs baseline |
|---|---|---|
| Acorn raw parse | 252.3 ms | — (noise) |
| `parseJavaScript` (round-120 adapter) | 323.2 ms | adapter overhead **28.1%** (was 128.5%) |
| 13 singles, direct | 6,623.4 ms | faster than the 10,399.9 ms baseline because the adapter is faster now |
| `all-js`, direct | 2,399.5 ms | **2.76x** vs singles on the same code; **4.33x** vs the pre-round singles (10,399.9 ms) |
| `all-js` via `runDetector` | 2,464.5 ms | copy overhead 2.7% (was 4.6%) |
| report JSON / markdown / summary | 72.4 ms / 22.8 ms / 3.6 ms | unchanged within noise (report untouched) |

Per-detector timings (first rep, single sample — the script
records them from rep 0 only): deserialize 741.7 ms /
0 findings, command-execution 607.7 ms / 11, sql 505.1 ms / 0,
xss 514.8 ms / 0, ssti 565.3 ms / 0, path-traversal 538.7 ms /
448, ssrf 494.8 ms / 3, ldap 470.0 ms / 0, xpath 499.5 ms / 0,
open-redirect 524.4 ms / 0, xxe 523.0 ms / 0, redos 522.2 ms /
269, prototype-pollution 572.5 ms / 204.

- Findings total **935** — the 933 baseline findings plus 2 new
  path-traversal findings in the 2 new files (the corpus grew).
  `all-js` findings are byte-identical to the singles
  concatenation (`equivalence: true`, singles skipped 4).
- Determinism: two full `all-js` passes **byte-identical**
  (sha256 `7182a4cbd7c01ae5`); the JSON report rendered twice with
  a fixed `generatedAt` **byte-identical** (7,567,069 bytes).
  CLI-level too: `sentinel detect --detector all-js` twice
  writes byte-identical files, and `sentinel report --findings`
  twice with a fixed `--generated-at` writes byte-identical
  files (verified by hand during the round).
- Heap: a single `all-js` run over the corpus retains 935
  findings at a post-GC heap of **22.9 MiB**. (The raw
  end-of-harness heap reads higher — 129.6 MiB after one run,
  195.2 MiB at the end of the bench script — because uncollected
  ASTs await GC; those numbers are not retained state. The
  baseline's 93.8 MiB was the same kind of raw reading.)

## Measured and deliberately left alone

- **`runDetector`'s defensive copy** (JSON round-trip of the
  input): 2.7% overhead on the `all-js` run. Kept — it is the
  safety property that a buggy or hostile detector cannot mutate
  the caller's record. Not worth weakening for <5%.
- **CLI startup** (~162–236 ms for a trivial detect on this
  noisy VM, ~96 ms of it bare Node): a lazy-require refactor of
  `bin/sentinel.js` would save roughly 100 ms at the cost of
  restructuring the CLI's load order. Not pursued in this round.
- **Report generation**: unchanged within noise (72.4 ms vs
  73.9 ms JSON). Nothing to optimize there at this scale.
- **Per-file outliers**: `bin/sentinel.js` is still the slowest
  single file for one detector (~110 ms pre-round). After the
  shared-parse win it is 1/13th of the work it was; chasing the
  analyzer's per-branch scope cloning was not justified once the
  two big wins landed.

## Found, not fixed: tainted-redos crashes on 4 corpus records (pre-existing)

While building the `all-js` equivalence check, the round found
that `tainted-redos` throws on 4 records of the repo corpus and
skips them (the same 4, with the same errors, on the pre-round
code at `29bd47a` — confirmed by running the old checkout):

| record | error |
|---|---|
| `src/detection/tainted-include.js` | `Cannot read properties of undefined (reading 'raw')` |
| `src/detection/tainted-unserialize.js` | same |
| `src/http/public-fetch.js` | `Cannot read properties of undefined (reading 'deps')` |
| `tests/public-fetch-activation-drill.test.js` | same |

Root cause (traced, not fixed): `TaintAnalyzer.bindPattern`
(`src/detection/taint-engine.js:1220`) reads
`this.config.sinkRoots[rootName]` without the `|| {}` guard the
other three `sinkRoots` sites have (lines 893, 1753, 1771).
`tainted-redos` is the ONLY JavaScript detector config that
defines no `sinkRoots`, so a destructuring whose init identifier
resolves to a bare name — `const { sink, kind, ... } = raw;`
(`tainted-include.js:145`) — evaluates `undefined['raw']` and
crashes. Minimal repro: `const { sink } = raw;` crashes redos
while the other twelve detectors scan it normally.

It was deliberately NOT fixed in this round: fixing it would let
redos scan those 4 records and potentially report findings there,
which is a semantic (findings) change — and this round's hard
rule is that findings stay identical. The `all-js` per-config
try/catch exists precisely so this crash cannot eat the other
detectors' findings for the same record (pinned by
`tests/determinism.test.js`). The fix itself is a one-line guard
and a candidate for a future detector-correctness round, where
its finding delta can be reviewed on its own.

## Fixed in round 122: the tainted-redos crash is gone

Round 122 applied the one-line guard (`(this.config.sinkRoots ||
{})[rootName]` in `bindPattern`, `src/detection/taint-engine.js`)
and reviewed the finding delta itself, as this section required:

- Redos no longer skips any of the 4 records (singles skipped
  4 → 0; `all-js` skipped 4 → 0 on those records; the minimal
  repro `const { sink } = raw;` scans cleanly).
- The delta is exactly **+2 findings**, both in
  `tests/public-fetch-activation-drill.test.js`, both
  `assert.match(...)` calls (lines 512 and 532) — judged
  **false positives**: the tainted value is the haystack string
  (a temp-dir path derived from the test context `t`), while
  the regex is a literal second argument
  (`/Public fetch preview/`, `/example\.com/`), so there is no
  attacker-controlled pattern and no ReDoS vector. The
  method-sink-by-name rule flags any `.match(...)` with a tainted
  first argument by design, and `assert.match(string, regex)`
  puts the string first — the detector doc already states that
  a tainted pattern that is in fact harmless is a false
  positive the operator must dismiss.
- **No engine adjustment was made for the 2 findings.**
  Carving out `assert.match` would be a second, separate
  semantic change (receiver modeling) beyond the crash fix, and
  the engine deliberately matches method sinks by name alone.
  The fix's purpose is crash-freedom, not FP elimination.
- Corpus totals (204 files, `bench-detect.cjs --equivalence`,
  medians of 3): findings **935 → 937**, all of the delta in
  redos (269 → 271); every other detector unchanged
  (path-traversal 448, prototype-pollution 204,
  command-execution 11, ssrf 3, the rest 0). Equivalence
  `all-js` == singles still holds (singles skipped 0);
  determinism still byte-identical (new sha256
  `a419a7702376dc7f`, changed because the findings changed).
- Regression pins: `tests/tainted-redos.test.js` (bare-name
  destructuring shapes + the 4 corpus files fully scanned +
  the 2 `assert.match` findings) and
  `tests/determinism.test.js` (the crash record is now fully
  scanned; the per-config isolation property is pinned with a
  synthetic throwing config instead of the real crash).

## Files

- `scripts/bench-detect.cjs` — the committed benchmark
  (reproduce every number above).
- `src/detection/js-parser.js` — fresh-object adapter.
- `src/detection/taint-engine.js` — `scanRecord` split into
  `validateRecordForScan` + `scanParsedRecord` (exported for the
  multi-detector); single-detector behavior unchanged.
- `src/detection/all-js.js` — the shared-parse multi-detector.
- `src/detection/tainted-*.js` (13 JavaScript detectors) — each
  now also exports its `CONFIG`.
- `src/detection/detector.js` + `bin/sentinel.js` — `all-js`
  wired into `getDetector` and the CLI usage line.
- `tests/determinism.test.js` — equivalence, determinism,
  skipped semantics. `tests/js-parser-acorn.test.js` — the
  no-`loc`/`start`/`end` adapter pin.
