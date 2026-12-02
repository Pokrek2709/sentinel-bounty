# rust-transmute detector v1 — first Rust detector family (round 143)

`sentinel detect --detector rust-transmute` scans the
`content` string of an operator-supplied local input record
for Rust `transmute()` / `transmute_copy()` calls and reports
one finding per distinct call site. It is the third of five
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
  `discovery_tool: 'rust-transmute'`.

## Pattern table

Both patterns are type-punning call syntax, word-boundary
anchored, matched per line with a global regex, with an
optional turbofish `::<A, B>` so qualified and generic calls
match too. Severity is high for both: transmute bypasses
the type system entirely, so a wrong layout is type
confusion / memory unsafety by construction, not merely a
risky primitive.

| pattern id | matches | class | severity | CWE |
|---|---|---|---|---|
| `transmute` | `transmute(`, `transmute::<A, B>(` (incl. `mem::`, `std::mem::`, `core::mem::` qualified) | incorrect type conversion | high | CWE-704 |
| `transmute-copy` | `transmute_copy(`, `transmute_copy::<A, B>(` | incorrect type conversion | high | CWE-704 |

The word boundary keeps lookalikes out: `my_transmute(x)`,
`my_transmute_copy(&x)`, a bare `transmute` in prose (no
call paren), and the identifier `transmuted` do not match.
The `transmute` pattern does not match inside
`transmute_copy(` (the `_` after `transmute` breaks the
call-paren match), so a `transmute_copy` call yields exactly
one finding. A match in a comment or a string literal still
matches — the detector has no parser and cannot tell code
from prose, so a match is a lead, never a verdict.

## Finding shape

- One finding per distinct (pattern, line, column, match):
  the same call text on the same line at a different column is
  a different finding (a different call site); the same call
  on a different line is a different finding. Identity is per
  call site, not per call text — like `dangerous-call`,
  unlike `secret-scan`, where the secret value IS the
  identity.
- `finding_id` is deterministic: `rust-transmute-` + the
  first 16 hex chars of SHA-256
  (`rust-transmute:<pattern>:<line>:<column>:<match>`).
- `title`: `Rust <label> in supplied text`.
- `vulnerability_type` / `severity` / `cwe_id`: per the
  pattern table. `confidence` is always `potential`.
- `proof_of_concept`: `Matched <pattern> at line <n>,
  column <c>: <match>` — the matched call text only, never
  the whole source line (the line could hold adjacent
  sensitive data; the call itself is the evidence).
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
  finding, verify out of band whether the source and target
  types have the same layout and whether the call is
  reachable.
- At most 100 findings per record (`MAX_FINDINGS_PER_RECORD`);
  further matches are dropped and the drop is recorded in
  `errors`, never silent. Content over 1,000,000 characters
  (`MAX_CONTENT_CHARS`) is skipped, not scanned.

## What it does not prove

- **Layout equivalence.** A match proves the call text is
  present in the supplied text; it does not prove the two
  types have different layouts — a transmute between
  same-sized, same-layout types can be sound. Every finding
  is `potential` until the operator verifies the layouts out
  of band. The class `incorrect type conversion` has no
  dedicated evidence-checklist class and resolves to the
  generic checklist, whose required items the finding
  already carries — so a complete finding validates as
  `valid`; the `potential` confidence is what marks it as a
  lead, not a verdict.
- **No parser.** Comments, string literals, and
  documentation examples match exactly like real code.
  Triage stays the operator's job, and the validator's
  `false_positive` verdict is the mechanism.
- **No type or reachability analysis.** A transmute in dead
  code, in a test, or between proven-identical layouts is
  not exploitable, and this detector cannot tell it from a
  reachable transmute on untrusted input. The distinction
  is the operator's verification step, not the detector's.

## Pipeline

`detect --detector rust-transmute` → `validateFinding` →
`dedupeFindings` → `generateReport`, the same pipeline
`secret-scan` proved in round 86 (once the detector is
registered — see the registration note above). The JSON
report carries the per-finding evidence checklist:
`incorrect type conversion` resolves to the generic
checklist (the validator's fallback, not this module's
choice).

## Limits

- Two patterns, one new evidence class (`incorrect type
  conversion`) beyond the existing set. The turbofish
  matcher is a single-level `[^>\n]*`, so a nested generic
  such as `transmute::<Vec<u8>, u32>(x)` does not match in
  full — nested generics need a parser, not a regex. Other
  Rust type-punning primitives (`as` casts between
  pointers, `ptr::read`/`write`, unions, `MaybeUninit`
  misuse) are NOT covered — they belong to later Rust
  detector layers, not this one.
- No auto-run, no async: the detector is synchronous and
  runs only when the operator invokes `sentinel detect`.
  Whether detection should ever run automatically, and
  whether detectors may be asynchronous, remain open user
  decisions.
