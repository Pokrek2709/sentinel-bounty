# rust-unsafe-block detector v1 — first Rust detector family (round 143)

`sentinel detect --detector rust-unsafe-block` scans the
`content` string of an operator-supplied local input record
for Rust `unsafe` blocks and unsafe fn/items and reports one
finding per distinct site. It is the second of five
regex-layer Rust detectors (round 143, Track A, lapis 1).
There is no Rust toolchain in the VM (no cargo, no rustc),
so detection is regex over operator-supplied text only — the
same discipline as `dangerous-call` (round 87), with the
detector name changed.


## Input contract

- The detector takes a raw detector-input record — the shape
  `normalizeRawFinding()` accepts — or a batch
  `{ tool, results: [...] }`. It scans only the record's
  `content` string: text the operator already holds (for
  example Rust source code or a code excerpt captured in the
  lab) and hands to the CLI. It never reads a file itself,
  never makes a request, and never executes the code it scans.
- `source` (optional, non-empty string) labels where the text
  came from and is carried into the description and evidence.
- `language` (optional) and `filename` (optional, non-empty
  string) feed the language gate (round 164, G-13): a set
  `language` must name Rust (`rust` / `rs`), and a set
  `filename` must end in `.rs`; either signal refusing skips
  the record with reason `language-mismatch` (the shared G-03
  vocabulary). A record carrying neither scans as written.
  `source` is NOT read as a filename — its meaning is a
  free-form label. The harness passes the label file as
  `filename`, so the gate engages on every measurement path.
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
  `discovery_tool: 'rust-unsafe-block'`.

## Pattern table

Both patterns are `unsafe` syntax, word-boundary anchored,
matched per line with a global regex. Severity is medium for
both: `unsafe` by itself is not a bug — it opts out of
Rust's memory-safety guarantees, and whether the code inside
upholds the safety contract is unproven by a text match.

| pattern id | matches | class | severity | CWE |
|---|---|---|---|---|
| `unsafe-block` | `unsafe {`, `unsafe{` | protection mechanism failure | medium | CWE-693 |
| `unsafe-fn` | `unsafe fn`, `unsafe extern`, `unsafe impl`, `unsafe trait` | protection mechanism failure | medium | CWE-693 |

The two patterns are disjoint by construction:
`unsafe-block` requires `{` immediately after `unsafe`
(plus optional whitespace), while `unsafe-fn` requires a
keyword (`fn`, `extern`, `impl`, `trait`) after `unsafe` —
so `unsafe fn foo() {}` yields exactly ONE finding
(unsafe-fn), never two. Lookalikes do not match: `safe {`,
a bare `unsafe` in prose, the identifier `unsafe_code`, and
a plain `fn foo() {` (no unsafe) do not match. A match in a
comment or a string literal still matches — the detector has
no parser and cannot tell code from prose, so a match is a
lead, never a verdict.

## Finding shape

- One finding per distinct (pattern, line, column, match):
  the same text on the same line at a different column is a
  different finding (a different site); the same text on a
  different line is a different finding. Identity is per
  site, not per text — like `dangerous-call`, unlike
  `secret-scan`, where the secret value IS the identity.
- `finding_id` is deterministic: `rust-unsafe-block-` + the
  first 16 hex chars of SHA-256
  (`rust-unsafe-block:<pattern>:<line>:<column>:<match>`).
- `title`: `Rust <label> in supplied text`.
- `vulnerability_type` / `severity` / `cwe_id`: per the
  pattern table. `confidence` is always `potential`.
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
  finding, verify out of band whether the unsafe code
  upholds its safety contract and whether it is reachable.
- At most 100 findings per record (`MAX_FINDINGS_PER_RECORD`);
  further matches are dropped and the drop is recorded in
  `errors`, never silent. Content over 1,000,000 characters
  (`MAX_CONTENT_CHARS`) is skipped, not scanned.

## What it does not prove

- **Correctness of the unsafe code.** A match proves the
  `unsafe` text is present in the supplied text; it does not
  prove the code inside is incorrect — most unsafe code in
  the wild is sound, and `unsafe` is legitimate (FFI,
  performance) when the safety contract is upheld. Every
  finding is `potential` until the operator audits the code
  out of band. The class `protection mechanism failure` has
  no dedicated evidence-checklist class and resolves to the
  generic checklist, whose required items the finding
  already carries — so a complete finding validates as
  `valid`; the `potential` confidence is what marks it as a
  lead, not a verdict.
- **No parser.** Comments, string literals, and
  documentation examples match exactly like real code.
  Triage stays the operator's job, and the validator's
  `false_positive` verdict is the mechanism.
- **No reachability or exploitability.** An unsafe block in
  dead code, in a test, or behind a safe wrapper is not
  exploitable, and this detector cannot tell it from a
  reachable unsafe operation on untrusted input. The
  distinction is the operator's verification step, not the
  detector's.

## Pipeline

`detect --detector rust-unsafe-block` → `validateFinding` →
`dedupeFindings` → `generateReport`, the same pipeline
`secret-scan` proved in round 86 (once the detector is
registered — see the registration note above). The JSON
report carries the per-finding evidence checklist:
`protection mechanism failure` resolves to the generic
checklist (the validator's fallback, not this module's
choice).

## Limits

- Two patterns, one new evidence class (`protection
  mechanism failure`) beyond the existing set. What the
  unsafe code actually DOES (raw-pointer dereference,
  `ptr::read`/`write`, `static mut` access, FFI calls) is
  NOT distinguished — the detector flags the `unsafe`
  boundary, not the operation inside it. Those operations
  belong to later Rust detector layers (e.g. `static-mut`),
  not this one.
- No auto-run, no async: the detector is synchronous and
  runs only when the operator invokes `sentinel detect`.
  Whether detection should ever run automatically, and
  whether detectors may be asynchronous, remain open user
  decisions.
