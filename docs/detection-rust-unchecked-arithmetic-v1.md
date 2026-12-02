# rust-unchecked-arithmetic detector v1 — first Rust detector family, round 143 (Track A, regex layer 1)

`sentinel detect --detector rust-unchecked-arithmetic` scans
the `content` string of an operator-supplied local input record
for arithmetic in three directly risky contexts — inside square
brackets (index / repeat-count), as an allocation-sizing
argument, and as a wrapping capacity call
(`next_power_of_two`, round 166, G-15) — and reports one
finding per distinct site. It is part of the first Rust
detector family: there is no Rust toolchain in this VM (no
cargo/rustc), so the detector is a line-based regex scan in the
shape dangerous-call proved in round 87 — no parser, no type
information, no execution of the scanned code.

## Deliberate scope narrowing — read this first

A regex layer 1 cannot know a value's type, so **general
arithmetic (`let x = a + b;`) is NOT flagged** — that is out
of scope until a parser / type layer exists. Flagging every
`+` would drown the operator in noise: in debug builds Rust
already panics on overflow, and in release builds it wraps —
either way, plain addition on its own is not evidence of a
bug. Only three contexts are flagged, where the overflow risk
is direct:

- (a) arithmetic inside square brackets — an index or a
  repeat-count, where an overflow produces a wrong index (a
  panic) or, in unsafe code, an out-of-bounds access;
- (b) arithmetic as an argument sizing an allocation
  (`with_capacity` / `reserve` / `resize` / `repeat`), where
  an overflow produces a capacity smaller than the amount
  actually written or used;
- (c) a wrapping capacity call — `.next_power_of_two()` —
  where the overflow risk is the call itself: it wraps
  silently to 0 for a large input in release mode, and a
  caller that then grows by that capacity can loop forever
  (RUSTSEC-2019-0033: `http` HeaderMap `reserve` grew with
  `next_power_of_two()`). The call fires only under the AND
  guard below, never bare: a bare call on a small literal is
  harmless, and a bare call on a runtime value in an assert
  or a log line is only observed, never fed to a capacity —
  neither fires, because the wrap is dangerous only when
  the result drives growth.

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

Three patterns, each matched per line with a global regex.

| pattern id | matches | class | severity | CWE |
|---|---|---|---|---|
| `bracket-arithmetic` | arithmetic inside `[...]`, e.g. `arr[i + 1]`, `buf[offset - 1]`, `v[a * b]`, `data[idx + len]`, `vec![0; n + 1]` | integer overflow | medium | CWE-190 |
| `allocation-arithmetic` | arithmetic in a sizing call, e.g. `Vec::with_capacity(n + 1)`, `v.reserve(x * 2)`, `buf.resize(len + 1, 0)`, `s.repeat(n - 1)` | integer overflow | medium | CWE-190 |
| `wrapping-capacity-call` | `.next_power_of_two()` under the AND guard (below), e.g. `wanted.next_power_of_two()` as the tail of `fn reserve` | integer overflow | medium | CWE-190 |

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
a comment does not fire (round 164, G-13, below), and neither
does a wrapping-capacity-call match whose call starts inside
a comment (round 166, G-15); an allocation-arithmetic match
in a comment still fires, and a match in a string literal
still fires for all patterns — the detector has no parser and
cannot tell code from prose there, so such a match is a lead,
never a verdict.

## Wrapping-capacity-call guard, kin, and noise review (round 166, G-15)

- **Guard (AND).** A `.next_power_of_two()` call fires only
  when (a) its result feeds a capacity or growth decision,
  AND (b) its receiver is not a small literal. Both legs
  are required. Leg (a) is any one of three regex-layer
  signals: (a1) assigned to a variable or field whose name
  contains `cap` / `capacity` / `size` / `grow` (substring
  match, case-insensitive — a variable named `resize` would
  fire; a compound assignment `cap += ...` does NOT count,
  only a plain `=`); (a2) an argument of an allocation call
  (`with_capacity` / `reserve` / `resize` / `repeat`); (a3)
  the tail or `return` expression of a function whose name
  contains `reserve` / `capacity` / `grow` (the enclosing
  function comes from G-09). Leg (a) alone never fires, and
  leg (b) alone never fires. Leg (b): "small literal" is a
  decimal or hex integer literal with value < 1024, optional
  underscores and primitive-type suffix (`8usize`, `0x10`),
  optionally wrapped in one pair of parentheses; an
  identifier, a field access, a call result, a parenthesised
  expression, or an octal/binary literal is not a small
  literal. The receiver is the first capture group of the
  pattern regex: a parenthesised expression, or a base (hex
  literal, decimal literal with optional type suffix, or an
  identifier with an optional call argument list) plus
  `.field` / `.method(...)` segments. The gap plan proposed
  the OR of the two legs; the coordinator second pass
  narrowed it to AND (see the noise review below): the OR
  count on the clean sample was 5 against a target of at
  most 2, and the three OR-only findings were pure noise —
  the wrapped value never feeds a capacity, so the wrap is
  harmless there. AND still satisfies the gap plan's guard
  sentence as a necessary condition — firing requires (a
  AND b), which implies (a OR b) — and it is the form that
  meets the plan's measurable target. The wrap is dangerous
  only when the result drives growth; AND encodes exactly
  that.
- **Kin decision (conscious).** Only `next_power_of_two`
  is in the pattern. `checked_next_power_of_two` returns
  Option, so the caller handles the overflow explicitly —
  it is NOT flagged, and the dot-call regex cannot match it
  anyway (the dot is followed by `checked_`, not by
  `next_power_of_two`). There is no `saturating_` /
  `wrapping_next_power_of_two` in std, so no other kin
  exists to decide on. The path form
  `usize::next_power_of_two()` (`::`, not `.`) is not
  matched: the flaw in the wild uses method syntax, and the
  corpus file's header comment mentions the `::` form only
  (verified by probe: the raw regex over
  `http-reserve-overflow.rs` matches exactly once, line 17).
- **Noise review (before the pattern landed).** Counted on
  the clean sample
  `tests/fixtures/rust-next-power-of-two-clean.rs` (a fresh
  file, not a corpus file) with the probe
  `/tmp/r166-noise-probe.cjs`: raw matches 6, OR guard 5,
  AND guard 2. The OR count EXCEEDS the gap-plan target of
  at most 2 findings on the clean sample, so the
  coordinator second pass narrowed the guard to AND — AND
  is the shipped behavior, yielding exactly the two
  findings below. The five OR findings, one by one (the
  first three fire under OR only; the last two fire under
  AND as shipped):

  | line | match | why it fires | verdict |
  |---|---|---|---|
  | 47 | `TABLE_SIZE.next_power_of_two()` | receiver is a constant, not a literal — leg (b) only | noise (value only returned, never fed to a capacity) — suppressed under AND |
  | 54 | `n.next_power_of_two()` | assert use, runtime receiver — leg (b) only | noise (value only observed) — suppressed under AND |
  | 56 | `n.next_power_of_two()` | log use, runtime receiver — leg (b) only | noise (value only observed) — suppressed under AND |
  | 63 | `wanted.next_power_of_two()` | assigned to `cap` — legs (a1) + (b) | residual noise (indistinguishable from the flaw shape) |
  | 71 | `n.next_power_of_two()` | argument of `with_capacity` — legs (a2) + (b) | residual noise (indistinguishable from the flaw shape) |

  Suppressed on the same sample: `8usize.next_power_of_two()`
  (small literal, no capacity-feeding) and
  `n.checked_next_power_of_two()` (checked kin, never
  matched). The corpus file still fires under AND (line 17
  satisfies both legs: receiver `wanted` is not a small
  literal, and the call is the tail expression of `fn
  reserve`).
- **Measured effect** (Builder A, independent re-runs):
  baseline harness before → after: overall recall 81.8%
  (9/11) → 90.9% (10/11), Rust 66.7% (2/3) → 100% (3/3),
  Solidity 85.7% (6/7) and js 1/1 unchanged; the only label
  that changed is `rust-RUSTSEC-2019-0033` (no-finding →
  caught, name-text path, line 17, finding
  `rust-unchecked-arithmetic-fc9c1102444ca47a`). Override run
  `--detector rust-unchecked-arithmetic`: 1/24 → 2/24
  (transpose + http-reserve caught; `dvd-naive-receiver`
  still missed with reason `language-mismatch`). Clean-set
  FP re-run, 118 files / 5,546 invocations (47 detectors):
  findings 30 → 30, FP rate 0.54 → 0.54 per 100 invocations,
  skipped 2,950 → 2,950 — per-detector, per-target, and
  per-finding identical before/after (diff of the raw JSON
  outputs is empty); `rust-unchecked-arithmetic` 0 findings
  on the `.sol` set, as expected (the language gate refuses
  them).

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
- **Comment exclusion** (bracket-arithmetic and
  wrapping-capacity-call): a match whose opening bracket (or
  call start) sits inside a `//` line comment (including
  `///` doc comments) or a `/* ... */` block comment,
  spanning lines, does not fire. The scan is string-aware —
  `//` inside a string literal never starts a comment, and a
  lifetime (`'a`, `'static`) never starts a char literal —
  mirroring the line blanker in
  `src/detection/rust-enclosing-function.js`. Only the match
  start decides: a bracket that opens in code still fires
  even when a comment follows inside the brackets.
  Allocation-arithmetic matches in comments and matches in
  string literals stay out of scope for this round. The
  wrapping-capacity-call half of the exclusion is round 166,
  G-15; the bracket-arithmetic half is round 164, G-13.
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
  is `arithmetic inside square brackets`, `arithmetic in
  allocation sizing`, or `wrapping capacity call via
  next_power_of_two`.
- `vulnerability_type` / `severity` / `cwe_id`: per the
  pattern table (`integer overflow` / `medium` / `CWE-190`
  for all three patterns). `confidence` is always `potential`.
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
  G-13, and wrapping-capacity-call matches in comments do
  not fire since round 166, G-15). Triage stays the
  operator's job, and the validator's `false_positive`
  verdict is the mechanism.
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

- Three patterns, three contexts only. General arithmetic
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
