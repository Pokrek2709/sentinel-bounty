# TypeScript type-stripping in the JS parser (round 167, G-16)

## Why

A `.ts` file failed the JavaScript parser at its first
TypeScript-only token, so every parser-based detector skipped
the whole record. The pinned case is
`corpus/relay/n1/solana-vm-index.ts`: raw parsing failed at
line 35 (`import type`), which meant the 13 tainted-JS
detectors and `all-js` saw none of its 743 lines. G-16 adds a
strip fallback so the tainted-JS family can scan `.ts` files;
the flaw itself is still caught by its own detector
(`ts-attestor-balance-delta`, G-14) — the strip stops the
parse skip, it does not catch the flaw.

## Approach

`parseJavaScript` (`src/detection/js-parser.js`) tries the raw
source first — module, then script. Only when both fail does
it call `stripTypeScript` (`src/detection/ts-type-strip.js`)
and retry both grammars on the stripped text. A file that
already parses as plain JavaScript is never touched by the
stripper, so a stripping mistake can only affect a file that
would otherwise be skipped outright. When every attempt fails,
the error reported is from the attempt that parsed furthest
(ties go to the earliest attempt). The stripper is a
single-pass token scanner, not a second parser: it blanks
TS-only syntax with spaces and leaves the rest byte-identical,
never throws on malformed input (every scan is bounded and
gives up gracefully), and the parser wraps the call in a
defensive catch, so a stripping failure cannot mask the real
parse errors.

## Constructs handled

- `import type` / `export type` statements (whole statement).
- `interface` / `type` / `enum` / `namespace` declarations
  (whole declaration, to the matching `}` or `;`).
- `declare` (whole declaration for module / namespace / global
  / function / class / const / let / var; keyword alone
  otherwise).
- Access modifiers (`private` / `public` / `protected` / `readonly`, `abstract` / `override`) as bare words.
- Type annotations on parameters, variables, and class
  fields; return types; `as` / `satisfies` casts; non-null
  postfix `!`; `implements` clauses.
- Generics in value position (`foo<T>(...)`, `new Set<T>()`)
  and in `extends` heritage.

## Constructs left alone

- `?.` optional chaining, `:` in object literals and
  ternaries, `<` comparisons, and anything inside a string,
  comment, template-literal text, or regex literal. A `/`
  opens a regex after an expression-start keyword and divides
  after an identifier, number, string, or `)` / `]` / `}`.
  Value generics need the `<` directly against the identifier
  (`foo<T>(...)`); a spaced `<` is a comparison (`a < b>(c)`
  keeps its operator — coordinator second pass, r167).
- `as` in a named import/export list is an alias, not a
  cast; a `:` after a call is a ternary colon, not a return
  type — both kept.
- Overload / abstract-method signatures with `;` after the
  return type (`function f(a: string): void;`) are left
  alone: the return type is stripped only when a body `{` or
  an arrow `=>` follows. Such a file then fails to parse and
  is skipped — the safe fallback, since a wrong parse is
  worse than no parse.

## Line and column preservation

Blanking replaces stripped characters with spaces and keeps
newlines, so stripped output has the exact same length and
newline count as the source, and finding lines pin to source
lines: the line-pin test places annotations on lines 2–6 and
a sink call on line 7, and the finding reports line 7,
column 3 — pinned by tests (corpus test: equal length and
newline count; line-pin test: the reported line).

## `JS_LANGUAGES` decision: unchanged

The gate in `validateRecordForScan`
(`src/detection/taint-engine.js`) refuses only a record whose
`language` field is set to a value outside `JS_LANGUAGES`
(`javascript`, `js`, `node`). Harness records carry no
`language` field, so a `.ts` file passes the gate as-is. The
strip fallback lives in the parser and applies to any record
text, so no gate change is needed to reach `.ts` files;
adding `typescript` would mislabel TypeScript records as
JavaScript and buy nothing. The TypeScript
detector keeps its own gate
(`src/detection/ts-language-gate.js`), which accepts `.ts` /
`.tsx` records and refuses the rest.

## Measured results on the corpus file

File: `corpus/relay/n1/solana-vm-index.ts`, 743 lines,
24,377 chars. Records built as the harness builds them
(`{ content, filename: 'relay/n1/solana-vm-index.ts',
...ids }`, `asset_id: 'relay-n1'`), run in-process via
`runDetector`:

- `all-js`: skipped 0, errors 0, findings 0.
- Each of the 13 tainted-JS detectors: skipped 0, errors 0,
  findings 0 — parse success is not a catch (no taint sink
  in the file), so silence is correct.
- `ts-attestor-balance-delta`: skipped 0, errors 0,
  findings 1 — `getSolverPaidAmount`, collection 609, warn
  618, return 641
  (`return BigInt(postBalance) - BigInt(preBalance)`).

Tests: `tests/ts-type-strip.test.js`, 19 tests: 15
stripper/hook tests (A1) plus 4 end-to-end/regression tests
(A2) — corpus run over `all-js` + 13 tainted-JS detectors,
relay-n1 caught by G-14 not the tainted family, line pin,
valid-JS identity, invalid-TS still-fails.

## Not checked

- No other `.ts` corpus file exists — one real file plus
  synthetic snippets only. Exotic TypeScript outside the
  handled list (decorators, parameter properties) is left in
  place; if the stripped text still fails to parse, the
  record is skipped, never mis-parsed.
