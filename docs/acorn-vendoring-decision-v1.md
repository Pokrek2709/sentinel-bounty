# Acorn vendoring decision v1 (round 119, 2026-11-29)

## Decision: VENDOR

Acorn 8.19.0 is vendored into the repo at `vendor/acorn/` (the
`dist/acorn.js` build plus its MIT `LICENSE`, with provenance in
`vendor/acorn/README.md`) and wired behind the existing parser
interface in `src/detection/js-parser.js`. The hand-written
stdlib-only JavaScript subset parser is replaced, not kept as a
fallback. The taint engine (`src/detection/taint-engine.js`) is
untouched, and no detector logic changed.

This reverses the round-95 evaluation, which declined Acorn for
three reasons: (a) an npm dependency needed a vendoring story that
did not exist yet, (b) every module was stdlib-only, and (c) the
subset parser was enough for one detector class. (a) is now solved
by the vendoring story below; (b) is preserved — vendoring source
is not an npm dependency (no `node_modules`, no install step, no
`package.json` dependency); (c) no longer holds — the measured
evidence in §2 shows the subset parser silently skipping 8% of
real code, including the skill's own source.

## 1. What was compared

- (a) Vendoring Acorn: bundle the parser source into the repo
  (no `npm install`), parse through it behind the existing
  `parseJavaScript` interface, convert its ESTree output into the
  node shapes the taint engine already consumes.
- (b) Keeping the hand-written subset parser in
  `src/detection/js-parser.js` (round 95–118 state): a stdlib-only
  tokenizer + recursive-descent parser that accepts a JavaScript
  subset and skips (never silently scans) records it cannot parse.

## 2. Evidence

### 2.1 Correctness — corpus A: the repo's own JavaScript

All 200 `.js` / `.cjs` files in the repo (`src/`, `bin/`,
`scripts/`, `tests/`) were parsed by both parsers, one pass each.

| Parser | Parsed | Failed (skipped) |
| --- | --- | --- |
| Hand-written subset parser | 184 | 16 (8%) |
| Acorn 8.19.0 | 200 | 0 |

The 16 failures cluster into five shapes the subset parser could
not express:

- **Nested template literals — 7 files.** `src/analysis/validator.js`,
  `src/policy/operator-status.js`, `src/report/generator.js`,
  `src/report/stats.js`, `src/report/summary.js`,
  `src/report/templates.js`, `tests/php-parser.test.js` — all
  "unterminated template interpolation".
- **Object methods / getters / setters — 6 files.**
  `tests/ai-verifier.test.js`, `tests/local-http-adapter.test.js`,
  `tests/operator-sessions.test.js`,
  `tests/public-fetch-activation-drill.test.js`,
  `tests/public-http-adapter.test.js`,
  `tests/public-http-invocation.test.js` — all "expected '}' after
  object literal".
- **Bare `get` / `set` identifiers — 2 files.**
  `src/detection/js-parser.js` itself ("expected a binding
  pattern" — the parser could not parse its own source) and
  `src/detection/php-taint.js` ("unexpected keyword set").
- **Shebang — 1 file.** `bin/sentinel.js` ("unexpected
  character '#'" — the parser had no shebang handling).

Every one of these is ordinary, modern JavaScript. A record that
fails to parse is skipped, not scanned — so each failure is a
missed finding, not a crash. An 8% skip rate on the skill's own
code is the decisive number: the parser was the coverage ceiling
for all 13 JavaScript detectors.

### 2.2 Correctness — corpus B: 50 modern JavaScript constructs

A hand-written corpus of 50 snippets (static blocks, nested
templates, dynamic `import()`, object getters/setters, bare
`get`/`set`, `import.meta`, `debugger`, optional chaining,
nullish coalescing, class fields, private fields, async
generators, top-level await, `with`, top-level `return`, exports,
and more):

| Parser | Parsed | Failed |
| --- | --- | --- |
| Hand-written subset parser | 42 | 8 |
| Acorn 8.19.0 | 50 | 0 |

(One harness artifact during the run: a snippet with an
`export { a }` for an undeclared name was correctly rejected by
Acorn — the snippet was fixed to declare the name first, then
it parsed. Acorn rejecting an undeclared export is correct
behavior, not a bug.)

### 2.3 Speed

One pass over corpus A (200 files), same machine, same run:

- Hand-written subset parser: **309.1 ms**
- Acorn 8.19.0: **278.9 ms** (~10% faster)

Parsing is not the bottleneck either way; Acorn costs nothing
here.

### 2.4 Determinism

Both parsers are deterministic: repeated parses of the same
record produce byte-identical JSON. One apparent Acorn
non-determinism (199/200 identical in the harness) was a harness
artifact — `JSON.stringify` throws on a `BigInt` literal value,
which Acorn represents as a real `bigint`. The adapter converts
BigInt literal values to their source text (string), so the AST
stays JSON-serializable and deterministic; see §3.

### 2.5 Node-shape divergence (the adapter's job)

Acorn's output is near-identical ESTree to the hand parser's,
with only metadata and three wrapper differences:

- Positions: Acorn uses 0-based `start`/`end`/`loc`; the engine
  needs 1-based `line`/`column` on every node. The adapter fills
  them (`column` +1).
- `ChainExpression`: Acorn wraps optional chains; the engine has
  no such node. The adapter unwraps it (the `MemberExpression`
  keeps `optional: true`).
- `ClassBody`: Acorn wraps class members; the hand parser stored
  the member array directly on the class. The adapter unwraps it.
- `PropertyDefinition` (Acorn) vs `ClassField` (hand parser, key
  `init` not `value`). The adapter renames the node and the key.
- `MethodDefinition`: Acorn puts `async`/`generator` on the
  function value only; the hand parser also copied them onto the
  method node. The adapter copies them up.
- Regex literals: hand parser `value` was the source text
  (string); Acorn `value` is a `RegExp` object. The adapter sets
  `value` to the source text (`raw`).
- BigInt literals: hand parser `value` was `null` with
  `raw="10n"`; Acorn `value` is a `bigint`. The adapter sets
  `value` to the source text (string), which also keeps the AST
  JSON-serializable.

The engine's walker ignores unknown node types (`default: return
clean()`), so any future Acorn node shape is a safe miss, not a
crash — but the adapter tests pin the shapes above, so a drift
fails loudly in the suite instead of silently.

### 2.6 Size

| Artifact | Bytes |
| --- | --- |
| npm tarball `acorn-8.19.0.tgz` | 134,282 |
| Vendored `vendor/acorn/acorn.js` (`dist/acorn.js`) | 246,643 |
| Unpacked package (all files) | 568,532 |
| `dist/acorn.mjs` (not vendored) | 234,658 |

The round-95 doc's "~100 KB" claim for Acorn was wrong — the
vendored file is 2.4× that. The number still does not matter:
246 KB of vendored source is a small fraction of the repo, and
the file is self-contained (zero `require()` calls in `dist`,
24 `exports.` assignments). Only the CommonJS build is vendored;
the ESM build is not needed.

### 2.7 License

Acorn 8.19.0 is **MIT**. Verified from the tarball: the `LICENSE`
file (22 lines) is vendored verbatim at `vendor/acorn/LICENSE`,
and the provenance (version, tarball URL, integrity hash, sizes,
re-vendor procedure) is recorded in `vendor/acorn/README.md`.
MIT requires the copyright notice to travel with the code — it
does, in the vendored file's header and in the vendored LICENSE.
No other attribution is required. The vendored file is used
unmodified (sha256 `b95392d79457d0357555c5ed3e56302d074b92dff119bcf3b44179500b10e9df`,
byte-identical to the tarball's `dist/acorn.js`).

Tarball integrity, verified before unpacking:
`sha512-oJlA3XiRm7Cyk6qFD2Jn8ak9B7jSy0qy00ADO3+8dpT0LSjFihQYv4C02LFCSYJV3Q37xYwwRy5m+IpIiUzqWw==`
(MATCH against the registry metadata).

### 2.8 Migration cost (measured, not estimated)

- **One production call site:** `parseJavaScript` is called from
  exactly one place — `src/detection/taint-engine.js:1872`. All
  13 JavaScript detectors, the inter-procedural battery (round
  101), and import resolution (round 106) run through
  `createTaintDetector` → `parseJavaScript`. The adapter replaces
  the parser's internals and keeps its exports
  (`{ parseJavaScript, JSParseError }`); the engine is untouched.
- **Adapter size:** ~120 lines in `src/detection/js-parser.js`
  (Acorn `require`, module-then-script grammar fallback, the
  furthest-error rule, the node-shape conversions of §2.5).
- **Grammar fallback:** Acorn parses as a module first, then as
  a script (for `with`, top-level `return`, octal literals); the
  script attempt also allows a top-level `return`, because
  records are snippets and the old parser accepted one. When
  both fail, the error from the attempt that parsed further is
  reported (tie → module). Acorn's error message carries its own
  0-based `(line:column)` inside the text; the `JSParseError`
  `line`/`column` fields stay 1-based.
- **Suite as the guard:** the full suite (1983 tests before the
  round, 1994 after) guards the migration — every detector test
  runs through the new parser.

## 3. What changed in behavior (all measured)

The swap changed five things, and all five were found by the
suite, not by inspection:

1. **Two retired pins are now findings.** The round-101
   `get`/`set` keyword pins (`tests/import-resolution.test.js`,
   `tests/tainted-ssrf.test.js`) are now positive tests: a bare
   `get` destructured from `http` resolves to `http.get`, and a
   bare `set` destructured from `lodash` resolves to `_.set`.
   These are true positives the old parser could never produce
   (it skipped the whole record).
2. **One over-acceptance corrected.** The old parser accepted a
   bare `import pickle` — Python, not JavaScript — and scanned
   it. Acorn correctly rejects it; the record is now skipped with
   a positioned parse error, pinned by a new test
   ("non-JavaScript content is skipped, not scanned").
3. **One test-fixture fix.** `tests/operator-cli.test.js` copies
   `bin/` + `src/` into a scratch directory and runs the CLI as
   user `nobody`; the new parser requires `../../vendor/acorn`,
   so the probe copy now includes `vendor/` too.
4. **New adapter tests** (`tests/js-parser-acorn.test.js`, 10
   tests): the eight previously-unparsable constructs, the
   module/script fallback, the shape contract (no
   `ChainExpression`/`ClassBody`/`PropertyDefinition` survive;
   `ClassField.init`; `MethodDefinition.async`/`generator`;
   1-based positions), regex/BigInt string values, positioned
   `JSParseError`, determinism (including BigInt), and the
   vendored copy loading standalone.
5. **No detector logic changed.** The only production-code change
   is the parser's internals plus the `vendor/` files. Suite:
   1994 tests, 1989 pass, 0 fail, 5 skip (was 1983: 1978/0/5);
   `verify-install` 11/11; pre-push gate passes.

## 4. What was decided about the hand-written parser

**Removed, not kept as a fallback.** Reasons:

- A fallback that only runs when Acorn fails would reintroduce
  the subset parser's blind spots exactly on the records Acorn
  cannot parse — the records most likely to matter — and two
  parsers producing different node shapes for the same record
  would make findings non-reproducible.
- The revert path is git history, not a runtime fallback:
  `git show e6b98fd:src/detection/js-parser.js` is the exact
  pre-round-119 parser (round 118 HEAD), and the pins it
  restored are recorded in §5 and in the tests this round
  rewrote (their old text is in git history).

## 5. New known limitations (pinned)

- **Static blocks and dynamic `import()` parse but are not
  walked.** The engine's walker has no case for `StaticBlock`
  and does not resolve `ImportExpression` targets. A sink call
  inside a static block is a safe miss (previously the whole
  record was skipped; now only the block is missed).
- **`import.meta` parses;** the engine treats it as an opaque
  member expression.
- **An `export { a }` for an undeclared name is rejected** by
  Acorn (correctly — it is invalid JavaScript). The old parser
  would have accepted it. This is a strictness improvement, not
  a regression.
- **Acorn error text embeds 0-based `(line:column)`** (e.g.
  `(2:0)`), while the `JSParseError` `line`/`column` fields are
  1-based. Operators reading the message text should use the
  fields, not the embedded pair.

## 6. Conditions for review

Revisit this decision if any of these becomes true:

- A security advisory affects vendored Acorn 8.19.0 (re-vendor
  to the patched version via §7, or reconsider).
- Acorn becomes unmaintained and a maintained ESTree parser with
  the same shape contract appears.
- The vendored file grows beyond ~1 MB on a re-vendor (the
  vendoring story's cost changes).
- A future re-vendor changes AST shapes the adapter cannot
  convert (the adapter tests will fail first — that failure is
  the signal, not a surprise).
- A new language needs a parser: the Python (round 115) and PHP
  (round 116) hand-written subset parsers are unaffected by this
  decision and stay as they are; each language is judged on its
  own evidence.

## 7. Re-vendor procedure

1. Download the tarball only from the official npm registry:
   `https://registry.npmjs.org/acorn/-/acorn-<version>.tgz`.
2. Verify the sha512 integrity hash from the registry metadata
   before unpacking; abort on mismatch.
3. Unpack; copy `package/dist/acorn.js` to
   `vendor/acorn/acorn.js` and `package/LICENSE` to
   `vendor/acorn/LICENSE` (verbatim, unmodified).
4. Update `vendor/acorn/README.md` with the new version, tarball
   URL, sha512, and sizes; record the sha256 of the vendored file.
5. Run the full suite (`npm test`), `verify-install`, and the
   pre-push gate. The adapter tests
   (`tests/js-parser-acorn.test.js`) are the shape contract —
   if they fail, the adapter needs updating for the new Acorn,
   not the tests.
6. Commit the vendored files and the README update together.

## 8. What this round did not change

- `POLICY_VERSION` stays `1.0.0`; no F6 enforcement behavior
  changed.
- No detector, engine, sanitizer, or import-resolution rule
  changed.
- No release tag was cut (v0.2.0 stands; v0.3.0 is round 121).
- No real fetch was attempted (the F4 gate still stands).
- The Meta items stay parked (round 102); the Python and PHP
  subset parsers are untouched.
