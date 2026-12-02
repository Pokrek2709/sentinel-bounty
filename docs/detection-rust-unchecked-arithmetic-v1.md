# rust-unchecked-arithmetic detector v1 — first Rust detector family, round 143 (Track A, regex layer 1)

`sentinel detect --detector rust-unchecked-arithmetic` scans
the `content` string of an operator-supplied local input record
for arithmetic in two directly risky contexts — inside square
brackets (index / repeat-count) and as an allocation-sizing
argument — and reports one finding per distinct site. It is
part of the first Rust detector family: there is no Rust
toolchain in this VM (no cargo/rustc), so the detector is a
line-based regex scan in the shape dangerous-call proved in
round 87 — no parser, no type information, no execution of the
scanned code.

## Deliberate scope narrowing — read this first

A regex layer 1 cannot know a value's type, so **general
arithmetic (`let x = a + b;`) is NOT flagged** — that is out
of scope until a parser / type layer exists. Flagging every
`+` would drown the operator in noise: in debug builds Rust
already panics on overflow, and in release builds it wraps —
either way, plain addition on its own is not evidence of a
bug. Only two contexts are flagged, where the overflow risk
is direct:

- (a) arithmetic inside square brackets — an index or a
  repeat-count, where an overflow produces a wrong index (a
  panic) or, in unsafe code, an out-of-bounds access;
- (b) arithmetic as an argument sizing an allocation
  (`with_capacity` / `reserve` / `resize` / `repeat`), where
  an overflow produces a capacity smaller than the amount
  actually written or used.

Checked arithmetic (`checked_add`, `saturating_add`,
`wrapping_mul`, and friends) is explicitly NOT flagged: the
operator already handled the overflow.

## Input contract

- The detector takes a raw detector-input record — the shape
  `normalizeRawFinding()` accepts — or a batch
  `{ tool, results: [...] }`. It scans only the record's
  `content` string: text the operator already holds (for
  example Rust source or a code excerpt captured in the lab)
  and hands to the CLI. It never reads a file itself, never
  makes a request, and never executes the code it scans.
- `source` (optional, non-empty string) labels where the text
  came from and is carried into the description and evidence.
- `language` (optional) and `filename` (optional, non-empty
  string) feed the language gate (round 164, G-13, below):
  a set `language` must name Rust (`rust` / `rs`), and a set
  `filename` must end in `.rs`; either signal refusing skips
  the record with reason `language-mismatch`. A record
  carrying neither scans as written. `source` is NOT read as
  a filename — its meaning is a free-form label.
- `session_id` / `target_id` / `asset_id` come from the
  record, else from `defaults` (the CLI `--session-id` /
  `--target-id` / `--asset-id` options); a record missing an
  id after defaults is counted in `skipped`, never invented.
- A record without a non-empty string `content` is counted in
  `skipped` with its error recorded, never thrown; a bad
  record never aborts a batch. A non-object input throws
  `DETECTOR_INVALID_INPUT`, exactly like the stub detector.
- Batch records follow the stub convention: the batch `tool`,
  when present, is forced as `discovery_tool` on every
  finding; otherwise the finding carries
  `discovery_tool: 'rust-unchecked-arithmetic'`.

## Pattern table

Two patterns, each matched per line with a global regex.

| pattern id | matches | class | severity | CWE |
|---|---|---|---|---|
| `bracket-arithmetic` | arithmetic inside `[...]`, e.g. `arr[i + 1]`, `buf[offset - 1]`, `v[a * b]`, `data[idx + len]`, `vec![0; n + 1]` | integer overflow | medium | CWE-190 |
| `allocation-arithmetic` | arithmetic in a sizing call, e.g. `Vec::with_capacity(n + 1)`, `v.reserve(x * 2)`, `buf.resize(len + 1, 0)`, `s.repeat(n - 1)` | integer overflow | medium | CWE-190 |

`vec![0; n + 1]` is reported under `bracket-arithmetic`
only: its argument sits in square brackets, not in a call's
parentheses, so the allocation pattern never touches the
`vec![...]` form — exactly one finding per `vec![...]` site.
The allocation regex allows commas inside the argument list,
so `resize(len + 1, 0)` and `resize(n + 1, v)` both match.
Checked/saturating/wrapping arithmetic, bare indices
(`arr[i]`), sizing without arithmetic (`with_capacity(10)`),
repeat-counts without arithmetic (`vec![0; 10]`), and general
arithmetic (`let x = a + b;`) do not match. A
bracket-arithmetic match whose opening bracket sits inside
a comment does not fire (round 164, G-13, below); an
allocation-arithmetic match in a comment still fires, and a
match in a string literal still fires for both patterns —
the detector has no parser and cannot tell code from prose
there, so such a match is a lead, never a verdict.

## Language gate and comment exclusion (round 164, G-13)

- **Language gate** (`src/detection/rust-language-gate.js`,
  shared by all five Rust regex detectors): the record is
  refused — skipped, with reason `language-mismatch` (the
  shared G-03 vocabulary) in `errors` — when its `language`
  is set and not Rust (`rust` / `rs`, case-insensitive), or
  its `filename` is set and does not end in `.rs` (a filename
  with no extension refuses). The gate exists because the
  regex detectors scan whatever text they are handed: before
  it, `rust-unchecked-arithmetic` fired 23 findings on `.sol`
  files over 118 invocations, and one cross-language
  "caught" under override (`dvd-naive-receiver`). The
  harness (`scripts/measure-recall.cjs`) passes the label
  file as `filename`, and the FP measurement passes the
  file path as `filename`, so the gate engages on every
  measurement path; the CLI passes the record through
  as-is, so a record carrying `language` and/or `filename`
  engages it there too. The `language` field is deliberately
  NOT wired in the harness: setting it would change the
  other detectors' own language refusals on cross-family
  files, and the filename signal alone engages the gate.
- **Comment exclusion** (bracket-arithmetic only): a match
  whose opening bracket sits inside a `//` line comment
  (including `///` doc comments) or a `/* ... */` block
  comment, spanning lines, does not fire. The scan is
  string-aware — `//` inside a string literal never starts
  a comment, and a lifetime (`'a`, `'static`) never starts
  a char literal — mirroring the line blanker in
  `src/detection/rust-enclosing-function.js`. Only the match
  start decides: a bracket that opens in code still fires
  even when a comment follows inside the brackets.
  Allocation-arithmetic matches in comments and matches in
  string literals stay out of scope for this round.
- **Measured effect** (Builder A, independent re-runs):
  baseline harness unchanged — overall recall 80.0% (8/10),
  Solidity 85.7% (6/7), Rust 66.7% (2/3); override run
  `--detector rust-unchecked-arithmetic` caught 2/24 → 1/24
  (transpose only; `dvd-naive-receiver` now missed with
  reason `language-mismatch`; unknown 4 → 0); clean-set FP
  re-run 118 files / 5,428 invocations: findings 53 → 30
  (exactly the 23 `rust-unchecked-arithmetic` findings,
  across 10 files), FP rate 0.98 → 0.55 per 100 invocations,
  skipped 2,242 → 2,832 (5 Rust detectors × 118 files, each
  refusing with `language-mismatch`); no other detector
  changed on any record (per-record diff against the r163
  raw output). Positive controls still fire on `.rs` input
  (`arr[i + 1]` 1 finding, `let x = a + b;` 0 by design).

## Finding shape

- One finding per distinct (pattern, line, column, match):
  the same arithmetic text on the same line at a different
  column is a different finding (a different site); the same
  text on a different line is a different finding. Identity
  is per site, not per text.
- `finding_id` is deterministic:
  `rust-unchecked-arithmetic-` + the first 16 hex chars of
  SHA-256
  (`rust-unchecked-arithmetic:<pattern>:<line>:<column>:<match>`).
- `title`: `Rust <label> in supplied text`, where `<label>`
  is `arithmetic inside square brackets` or `arithmetic in
  allocation sizing`.
- `vulnerability_type` / `severity` / `cwe_id`: per the
  pattern table (`integer overflow` / `medium` / `CWE-190`
  for both patterns). `confidence` is always `potential`.
- `proof_of_concept`: `Matched <pattern> at line <n>,
  column <c>: <match>` — the matched text only, never the
  whole source line (the line could hold adjacent sensitive
  data; the match itself is the evidence).
- `evidence`: one item, `{ type: 'pattern-match', pattern,
  line, column, match, source?, enclosing_function? }`. The
  `enclosing_function` field (round 160, G-09) names the
  function enclosing the match line, derived by a brace-depth
  scan over the supplied text
  (`src/detection/rust-enclosing-function.js`); the
  description names it too, so a finding can be triaged by
  name without opening the file. A match outside every
  function body carries no `enclosing_function` field, and
  the field never feeds `finding_id`.
- `steps_to_reproduce`: run the detect command, observe the
  finding, verify out of band whether the operands can
  actually overflow (and whether the values are
  attacker-controlled).
- At most 100 findings per record (`MAX_FINDINGS_PER_RECORD`);
  further matches are dropped and the drop is recorded in
  `errors`, never silent. Content over 1,000,000 characters
  (`MAX_CONTENT_CHARS`) is skipped, not scanned.

## What it does not prove

- **Overflowability and reachability.** A match proves the
  arithmetic text is present in the supplied text; it does
  not prove the values can actually overflow (the operands
  may be bounded by construction), or that an overflow is
  reachable with attacker-controlled input. Every finding is
  `potential` until the operator verifies out of band.
  Findings validate as `valid` against the generic
  checklist, whose required items the finding already
  carries — that verdict means the finding is well-formed,
  not that the overflow is real.
- **No parser, no types.** String literals and
  documentation examples match exactly like real code, and
  the detector cannot tell a `u8` from a `usize`; comments
  match like code for allocation-arithmetic (bracket
  arithmetic in comments does not fire since round 164,
  G-13). Triage stays the operator's job, and the validator's
  `false_positive` verdict is the mechanism.
- **No data flow.** Whether the index or the allocation size
  is derived from untrusted input is the operator's
  verification step, not the detector's.

## Pipeline

`detect --detector rust-unchecked-arithmetic` →
`validateFinding` → `dedupeFindings` → `generateReport`, the
same pipeline `secret-scan` proved in round 86. The JSON
report carries the per-finding evidence checklist: `integer
overflow` has no dedicated checklist class and resolves to
the generic checklist (the validator's fallback, not this
module's choice).

## Limits

- Two patterns, two contexts only. General arithmetic
  (`let x = a + b;`) is DELIBERATELY out of scope (see the
  scope section above) until a parser / type layer exists;
  `unsafe` blocks, `transmute`, `static mut`, and
  `unwrap`/`expect` are NOT covered — they are separate
  detectors in the same Rust family (round 143, other
  builders), not this one.
- No auto-run, no async: the detector is synchronous and
  runs only when the operator invokes `sentinel detect`.
  Whether detection should ever run automatically, and
  whether detectors may be asynchronous, remain open user
  decisions.
- Without a parser the detector cannot tell real code from
  a comment, a string literal, or a documentation example;
  every match is a lead for the operator to triage, never a
  verdict.
