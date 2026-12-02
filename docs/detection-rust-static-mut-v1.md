# rust-static-mut detector v1 — first Rust detector family, round 143 (Track A, regex layer 1)

`sentinel detect --detector rust-static-mut` scans the `content`
string of an operator-supplied local input record for `static
mut` declarations and reports one finding per distinct
declaration site. It is the first detector in the Rust family:
there is no Rust toolchain in this VM (no cargo/rustc), so the
detector is a line-based regex scan in the shape dangerous-call
proved in round 87 — no parser, no type information, no
execution of the scanned code.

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
  `discovery_tool: 'rust-static-mut'`.

## Pattern table

One pattern, matched per line with a global regex, word-boundary
anchored so lookalikes do not match.

| pattern id | matches | class | severity | CWE |
|---|---|---|---|---|
| `static-mut` | `static mut` | race condition | medium | CWE-362 |

`static mut` is a mutable global that any thread can access
without synchronization — a data race / undefined behaviour
when accessed concurrently — and accessing it is itself an
`unsafe` operation in Rust. The regex is case-sensitive by
design (`STATIC MUT` does not match), and the word boundary
keeps lookalikes out: `static FOO` (immutable), `let mut x`
(a mutable binding, not a mutable static), `mut static FOO`
(reversed order — not valid Rust), `staticmut`, and `static
mutx` do not match. A match in a comment or a string literal
still matches — the detector has no parser and cannot tell
code from prose, so a match is a lead, never a verdict.

## Finding shape

- One finding per distinct (pattern, line, column, match):
  the same declaration text on the same line at a different
  column is a different finding (a different declaration
  site); the same declaration on a different line is a
  different finding. Identity is per declaration site, not
  per declaration text.
- `finding_id` is deterministic: `rust-static-mut-` + the
  first 16 hex chars of SHA-256
  (`rust-static-mut:<pattern>:<line>:<column>:<match>`).
- `title`: `Rust static mut declaration in supplied text`.
- `vulnerability_type` / `severity` / `cwe_id`: per the
  pattern table (`race condition` / `medium` / `CWE-362`).
  `confidence` is always `potential`.
- `proof_of_concept`: `Matched static-mut at line <n>,
  column <c>: static mut` — the matched declaration text
  only, never the whole source line (the line could hold
  adjacent sensitive data; the match itself is the
  evidence).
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
  finding, verify out of band whether the mutable static is
  accessed concurrently or from more than one thread.
- At most 100 findings per record (`MAX_FINDINGS_PER_RECORD`);
  further matches are dropped and the drop is recorded in
  `errors`, never silent. Content over 1,000,000 characters
  (`MAX_CONTENT_CHARS`) is skipped, not scanned.

## What it does not prove

- **Concurrency and reachability.** A match proves the
  declaration text is present in the supplied text; it does
  not prove the mutable static is ever accessed, shared
  across threads, or actually raced. A `static mut` that is
  only ever touched from one thread (or never touched at
  all) is not a data race. Every finding is `potential`
  until the operator verifies out of band. Findings validate
  as `valid` against the generic checklist, whose required
  items the finding already carries — that verdict means the
  finding is well-formed, not that the race is real.
- **No parser.** Comments, string literals, and documentation
  examples match exactly like real code. Triage stays the
  operator's job, and the validator's `false_positive`
  verdict is the mechanism.
- **No data flow.** Whether the static is read and written
  concurrently, and whether the accesses are guarded by any
  synchronization the detector cannot see, is the operator's
  verification step, not the detector's.

## Pipeline

`detect --detector rust-static-mut` → `validateFinding` →
`dedupeFindings` → `generateReport`, the same pipeline
`secret-scan` proved in round 86. The JSON report carries the
per-finding evidence checklist: `race condition` has no
dedicated checklist class and resolves to the generic
checklist (the validator's fallback, not this module's
choice).

## Limits

- One pattern: `static mut` declarations only. `unsafe`
  blocks, `transmute`, unchecked arithmetic, and
  `unwrap`/`expect` are NOT covered — they are separate
  detectors in the same Rust family (round 143, other
  builders), not this one.
- No auto-run, no async: the detector is synchronous and
  runs only when the operator invokes `sentinel detect`.
  Whether detection should ever run automatically, and
  whether detectors may be asynchronous, remain open user
  decisions.
- Without a parser the detector cannot tell a real
  declaration from a comment, a string literal, or a
  documentation example; every match is a lead for the
  operator to triage, never a verdict.
