# rust-unwrap-expect detector v1 — first Rust detector family (round 143)

`sentinel detect --detector rust-unwrap-expect` scans the
`content` string of an operator-supplied local input record for
panicking Rust accessors (`.unwrap()` / `.expect()`) and
reports one finding per distinct call site. It is the first
Rust detector in Sentinel and the first of five regex-layer
Rust detectors (round 143, Track A, lapis 1). There is no Rust
toolchain in the VM (no cargo, no rustc), so detection is
regex over operator-supplied text only — the same discipline
as `dangerous-call` (round 87), with the detector name
changed.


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
  `discovery_tool: 'rust-unwrap-expect'`.

## Pattern table

Both patterns are panicking-accessor call syntax, matched
per line with a global regex. Severity is medium for both:
`.unwrap()` / `.expect()` panics only on an `Err`/`None`
value, and whether that value is attacker-reachable is
unproven by a text match.

| pattern id | matches | class | severity | CWE |
|---|---|---|---|---|
| `unwrap-call` | `.unwrap()` | unhandled exception | medium | CWE-754 |
| `expect-call` | `.expect(` | unhandled exception | medium | CWE-754 |

The regexes are anchored on the leading dot, so lookalikes
do not match: `opt.unwrap_or(0)`, `opt.unwrap_or_else(|| 0)`,
`opt.unwrap_or_default()`, `my_unwrap()`, and a bare `unwrap`
/ `expect` in prose (no dot + paren) do not match. A match in
a comment or a string literal still matches — the detector
has no parser and cannot tell code from prose, so a match is
a lead, never a verdict.

## Finding shape

- One finding per distinct (pattern, line, column, match):
  the same call text on the same line at a different column is
  a different finding (a different call site); the same call
  on a different line is a different finding. Identity is per
  call site, not per call text — like `dangerous-call`,
  unlike `secret-scan`, where the secret value IS the
  identity.
- `finding_id` is deterministic: `rust-unwrap-expect-` + the
  first 16 hex chars of SHA-256
  (`rust-unwrap-expect:<pattern>:<line>:<column>:<match>`).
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
  finding, verify out of band whether the value can be
  `Err`/`None` with attacker-controlled input, and whether
  it was already checked with `is_some()`/`is_ok()`.
- At most 100 findings per record (`MAX_FINDINGS_PER_RECORD`);
  further matches are dropped and the drop is recorded in
  `errors`, never silent. Content over 1,000,000 characters
  (`MAX_CONTENT_CHARS`) is skipped, not scanned.

## What it does not prove

- **Reachability and taint.** A match proves the call text is
  present in the supplied text; it does not prove the call is
  reachable, or that attacker-controlled data reaches it.
  Every finding is `potential` until the operator verifies
  out of band. The class `unhandled exception` has no
  dedicated evidence-checklist class and resolves to the
  generic checklist, whose required items the finding
  already carries — so a complete finding validates as
  `valid`; the `potential` confidence is what marks it as a
  lead, not a verdict.
- **Limited prior-check knowledge (rounds 237 + 258).**
  Fail-closed shapes do not fire: attribute spans and test code;
  checked-arithmetic receivers (withheld after a CPI in the same
  function); sysvar `Clock::get()` and kin; literal receivers;
  same-line `if x.is_some()` guards; early-return
  `if x.is_none() { return …; }` / `is_err` guards on the same
  receiver with no reset in between and no deeper brace nesting
  than the unwrap; `Decimal::from_i64/u64/…` widening
  constructors; `Type::from_<int>(CONST_PATH)` const-argument
  constructors; the `try_to_vec().unwrap().len()` size idiom;
  `PreciseNumber::new(ident)` from a u128-or-narrower typed
  parameter (round 269); `Decimal::from_u128(ident)` bounded
  by a preceding divide-down while loop against an in-file
  const proven ≤ 2^96−1, and `ident.to_u128()` on a
  sign-asserted Decimal trunc (round 325).
  Everything else still fires — `try_into()` conversions,
  `get_return_data()` after CPI, `.expect()` on CPI results,
  `as_ref()` on Option state, `from_u128(var)`/`from_f64(var)`,
  `.get(idx)`, `iter().min()` — because a reachable panic's
  liveness verdict is manual, and merely abort-safe is not
  exempt. See `docs/rust-context-pre-draft-gate-r237.md` and
  `docs/rust-residual-verdict-r258.md` (exponent_core residual
  142 → 74 → 65, remainder recorded as limits),
  `docs/rust-residual-r269.md` (65 → 61), and
  `docs/rust-residual-r325.md` (61 → 59, classified by cause).
- **No parser.** Comments, string literals, and
  documentation examples match exactly like real code.
  Triage stays the operator's job, and the validator's
  `false_positive` verdict is the mechanism.
- **No data flow.** `.unwrap()` on a value that is provably
  `Some`/`Ok` is not exploitable, and this detector cannot
  tell it from `.unwrap()` on untrusted input. The
  distinction is the operator's verification step, not the
  detector's.

## Pipeline

`detect --detector rust-unwrap-expect` → `validateFinding` →
`dedupeFindings` → `generateReport`, the same pipeline
`secret-scan` proved in round 86 (once the detector is
registered — see the registration note above). The JSON
report carries the per-finding evidence checklist:
`unhandled exception` resolves to the generic checklist (the
validator's fallback, not this module's choice).

## Limits

- Two patterns, one new evidence class (`unhandled
  exception`) beyond the existing set. Other Rust panicking
  primitives (`panic!`, `unreachable!`, `todo!`, `assert!`
  on untrusted input, indexing) are NOT covered — they belong
  to later Rust detector layers, not this one.
- No auto-run, no async: the detector is synchronous and
  runs only when the operator invokes `sentinel detect`.
  Whether detection should ever run automatically, and
  whether detectors may be asynchronous, remain open user
  decisions.
