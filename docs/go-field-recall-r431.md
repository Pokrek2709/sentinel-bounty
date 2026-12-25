# Go field-recall repair (round 431, 26 Dec 2026)

Operator word 26 Dec 2026 02:05 WIB: "Perbaiki field-recall
Go" (weakest field class at 11/18, r370). Local lab only: no
clone, hunting, submit, email, account, or X. Dataset is the
same 18 r370 advisory excerpts (`corpus/go-field/cases.json`,
unchanged); the seven r370 misses were re-dissected and split
into fixable narrow shapes vs structural excerpt limits.

## Classification of the seven misses

Fixable in-pattern (closed this round):

1. **SiYuan SQL** (CVE-2026-69085) — formatted query crosses
   functions inside the excerpt: caller builds
   `"SELECT ..." + condition`, helper `query(sqlStmt)` reaches
   `db.Query`. Closed by one-hop helper-parameter SQL flow,
   the SQL analogue of the r373 SSRF flow.
2. **goshs counter** (CVE-2026-50139) — quota check-then-act
   TOCTOU: limit compared under `RLock`, lock released, file
   served, counter incremented under `Lock` with no recheck.
   Closed by a narrow quota-TOCTOU shape.
3. **goxmldsig loopvar** (CVE-2026-33487) — address of the
   range variable stored to an outer variable, loop continues
   without break. Closed by a range-variable address-capture
   shape.

Structural excerpt limits (not forced, boundary pinned in
`tests/go-field-r431.test.js`):

4. **Gitea + ZITADEL SSRF** — helper alone, no caller/source
   in the excerpt. Same helper with a request-tainted caller
   in the same file hits (r373 mechanism, re-pinned); flagging
   the bare excerpt means broadening to every
   `http.Get(variable)`, rejected at r370 because it flags
   legitimate config-driven fetches.
5. **Hugo vendor path** — `filepath.Join(vendorDir, path)`
   return helper; source is `modules.txt` metadata and the
   read sink lives elsewhere. With a request-tainted caller
   plus `os.Open` sink in the same file it hits; the patched
   `filepath.IsLocal` form stays silent with the same caller
   (IsLocal guard recognition added this round, same
   file-level approximation as Clean+Rel). Flagging every
   `Join(a, b)` return was not taken.
6. **OpenTelemetry map** — API-contract sharing: exported
   write method vs range-read method, no goroutine literal,
   no mutex. With a goroutine-literal write it hits (existing
   r365/r370 mechanism); broadening to every cross-method
   map write/read stays rejected (r370) for FP risk on
   single-threaded types. This remains the named Go race
   field gap alongside slot/chanclose/waitgroup unmeasured.

## Detector changes

`go-unsafe-patterns`:

- One-hop helper-parameter SQL flow: sink query argument is
  (or is derived from) a helper parameter, and a caller in
  the same file passes a formatted, request-tainted, or
  dynamically-built `strings.Builder` query
  (`WriteString` with concatenation/taint feeding
  `.String()`) for that parameter. Constant and
  parameterized (`?` binding) callers stay silent; a helper
  with no dangerous caller in the supplied text stays
  silent; `.ToSql()` builder queries stay silent.
- `filepath.IsLocal(...)` recognized as a path-containment
  guard (file-level, like Clean+HasPrefix/Rel).

`go-race-patterns`:

- Quota TOCTOU (`go-race-counter`): shared counter field
  compared against a limit/max/quota/cap operand, check
  released (`RUnlock`, or `Unlock` followed by a fresh
  `Lock`), same field incremented later in the same function
  with no recheck comparison after the final `Lock`.
  Reservation under one lock section (patched form), recheck
  under the write lock, and atomic counters stay silent. The
  early-return `Unlock` inside a check held under `Lock` is
  not a release.
- Range-variable address capture (`go-race-loopvar`):
  `&rangeVar` stored into an outer variable, struct field,
  or slice element inside the loop, no `break` after the
  store, no per-iteration shadow. `&slice[i]` (patched
  form), shadowed copies, store-then-break, and immediate
  in-iteration use stay silent. Pre-Go-1.22 aliasing shape;
  on Go >= 1.22 modules the stored pointer names a
  per-iteration copy, so this is a declared known-FP class
  there, same caveat as goroutine capture.

## Measurement

- Field recall Go: **11/18 → 14/18** on the same excerpts
  (sql-format 1/2→2/2, race-counter 0/1→1/1,
  race-loopvar 0/1→1/1; ssrf 0/2, path-traversal 1/2,
  race-map 1/2 unchanged). Patched-excerpt FP **0/12**
  unchanged.
- New fixtures `corpus/go-field-r431/`: 6 positive + 8
  negative, recall **6/6**, FP **0/8**. Positives labeled in
  `corpus/labels.json`.
- Corpus recall **154/154 → 160/160**
  (`scripts/measure-recall.cjs`; 167 labels, 7 no-detector
  counted apart).
- Clean-code FP **12** unchanged (118 files, 68 detectors,
  8,024 invocations; `scripts/measure-fp.cjs
  --fetched-root ~/workspace/sentinel-bounty`).
- Suite and crossref numbers are in the round report
  (`capability-report-r431.md` in the operator workspace)
  and the CHANGELOG entry.

## Honest limits

18 short excerpts are not a random sample of Go code; this
is recall over the retrieved advisory shapes, not a
population estimate or field precision. The three new shapes
are proven on the excerpt they close plus synthetic
fixtures with different names/structures; no fresh-code
sweep was run this round, so their FP rate on real Go
codebases is unmeasured beyond the fixture negatives and the
patched excerpts. One hop, one file, name-matched calls
(same-named methods can collide), no struct-field/channel/
reflection flow — same declared limits as r373. SSRF field
0/2 and API-contract map sharing remain open by decision,
not by oversight: closing them at excerpt level requires
the broadenings rejected at r370 or caller context in the
dataset.
