# Attestor Balance-Delta Detector v1 (Round 165)

The forty-seventh real detector and the FIRST TypeScript
detector: `ts-attestor-balance-delta` is a regex scan
flagging a function that collects order-id tokens into an
orderId-named collection, only warns when more than one is
present, and then returns the recipient's full balance
delta with no split and no rejection. One finding per
function, severity high, CWE-841 (Improper Enforcement of
Behavioral Workflow).

## Why an attestor detector now

The Relay N1 label (`corpus/relay/n1/solana-vm-index.ts`,
function `getSolverPaidAmount`, lines 550-673) had no
detector: `detector-expected` was null, and the web2
recall doc (`docs/recall-web-v1.md`, "Miss analysis",
relay-n1) records that no taint pattern fits the shape —
the function calls no sink, its data comes from a Solana
RPC response no detector lists as a source, and its return
value is plain bigint arithmetic. The flaw is a missing
check on a count the code already computed, followed by
an unconditional return of a ledger value: the memo scan
collects every order-id-shaped token into
`referencedOrderIds` (`:596-610`, regex
`ORDER_ID_SCAN_REGEX` at `:54`,
`/0x[0-9a-fA-F]{64}/g`); the multi-order case only warns
(`:618-630`, `if (referencedOrderIds.size > 1) {
logger.warn(...)}`); the SOL branch then returns the full
balance delta (`:641`, `return BigInt(postBalance) -
BigInt(preBalance)`) and the SPL branch returns
`postAmount - preAmount` (`:671`). Nothing splits the
delta, binds the amount to one order, or rejects the
transaction — so one payment of 100 units can be claimed
for two orders (credited 200 total).

## The shape

All three parts must hold inside ONE function (bounded by
the string/comment/regex-aware brace matching of
`src/detection/ts-enclosing-function.js`):

| Part | Rule |
| --- | --- |
| (a) Order-id collection | A Set or array whose name holds `orderId` (case-insensitive) receives `.add(` / `.push(` inside the function, filled by either a `matchAll` over a hex-64 order-id regex (a literal `/0x[0-9a-fA-F]{64}/` or a named constant defined as one in the file) or a loop scan over memo / instruction data whose body fills the collection |
| (b) Warn-only multi-order branch | `if (<collection>.size > 1)` (or `.length > 1`, or `>= 2`) whose branch holds a `logger.warn` / `console.warn` / `log.warn` call and no rejection — no `throw`, no `return`, no `externalError` call in the branch |
| (c) Full balance-delta return | After the warn branch, `return BigInt(post...) - BigInt(pre...)` or `return postAmount - preAmount` — a post-minus-pre subtraction over identifiers holding `balance` or `amount` — with no rejection and no per-order split between the warn branch and the return: no `throw`, no `externalError` call, no `return` of anything but a zero literal (`0`, `0n`, `BigInt(0)`) or a bare `return`, and no division of the delta by a count or size |

The evidence pins all three lines: `collectionLine` (the
`.add(` / `.push(` site), `scanLine` (the `matchAll` site,
when the fill uses one), `warnLine`, and `returnLine`,
plus the collection name and the two matched fragments
(the `if (...size > 1)` condition and the return
expression). The description names the function, and the
evidence entry carries `enclosing_function` and a `notes`
field recording the legitimate flow against the abused
flow (the business-logic checklist requires it — see
`knowledge/evidence-checklists.json`, "business logic
flaw"). The finding id is deterministic:
`ts-attestor-balance-delta-` + the first 16 hex chars of
SHA-256 over
`ts-attestor-balance-delta:<function>:<collectionLine>:<warnLine>:<returnLine>`.

## No JS parse path

This detector is regex-first over raw text, with no
dependency on the JS parse path (G-16). The labeled file
is TypeScript, and the JavaScript parser is Acorn for
plain JavaScript (`src/detection/js-parser.js:112-134`):
the first TS-only construct is line 35, `import type {
TxHints } from "../..";`, and type annotations run through
the whole file, so a parse step would fail before any
pattern runs — and parse success alone is not a catch.
The detector therefore never parses: it scans the
`content` string of a local input record and never
executes the code it scans. Every finding is confidence
`potential`: the detector cannot prove the named orders
are live claims, or that the delta is ever paid out.
Exploitability must be verified out of band before
reporting. The detector is NOT part of `all-js`
(`src/detection/all-js.js`): that pseudo-detector runs
the 13 JavaScript parser-based detectors over one shared
parse, and a regex-first TypeScript detector has no parse
to share.

## Language gate

The record is refused (skipped, reason
`language-mismatch` — the shared G-03 vocabulary) when
its `language` is set and not TypeScript / JavaScript
(`typescript` / `javascript` / `ts` / `js`,
case-insensitive), or its `filename` is set and does not
end in `.ts` / `.tsx` / `.js` / `.mjs` / `.cjs` / `.jsx`
— see `src/detection/ts-language-gate.js`. A record
carrying neither signal scans as written. `source` is
deliberately NOT read as a filename: its established
meaning is a free-form source label.

## Function bounds

Function spans come from
`src/detection/ts-enclosing-function.js`, a
string/comment/regex-aware brace matcher built for this
detector (mirroring `rust-enclosing-function.js`, round
160): it blanked strings, template literals, regex
literals, `//` comments, and `/* ... */` block comments,
so a brace inside any of those never moves a span. It
recognizes class methods with return-type annotations
(including multi-line parameter lists holding object
types, generic return types such as
`Promise<Map<string, number>>`, and object-type return
annotations), arrow functions assigned to a name, named
function expressions, plain functions, and getters /
setters. A definition is a name followed by a parameter
list whose closing paren is followed — on the same line
— by `{`, or by a return type and then `{`. A function
type in a parameter list (`cb: (x: number) => void`) is
never a definition: the `=>` after the closing paren
fails the post-paren check. Anonymous functions yield no
span; code inside them is attributed to the enclosing
named function. A one-line function yields a span with
start == end; nested functions are tracked on a stack so
the innermost name wins.

Known limits of the span scan, pinned by tests in
`tests/ts-enclosing-function.test.js`:

- A bare call followed by a block on the same line
  (`foo(x) {}`) reads as a definition: the shape is rare
  in real code and the scanner has no parser to tell the
  two apart.
- A computed method name (`{ [key]() {} }`) yields no
  span.
- A class field holding an arrow function without
  `const` / `let` / `var` is recognized only through the
  plain-assignment arrow pattern (`name = (x) => {}`).

## What is NOT modeled (pinned by tests)

- **One part alone.** A collection with no warn branch
  and no delta return is ordinary bookkeeping; a warn
  branch with no delta return changes nothing about a
  payment; a delta return with no multi-order collection
  is a single-order payment. Each stays silent.
- **A multi-order branch that rejects.** A `throw` or
  an early `return` inside the `size > 1` branch is the
  fixed shape, not the flaw. A branch that warns AND
  throws stays silent too — the transaction never reaches
  the return.
- **A split delta.** A delta divided by the order count
  on the return line, divided through a variable before
  the return, or bound to one order
  (`amountsByOrder.get(payment.orderId)`) is a split, not
  a full credit. All three stay silent.
- **A delta return before the warn branch.** The return
  must sit after the warn branch: a return that runs
  before the warn cannot be guarded by it.
- **Member-expression operands.** `return tx.postAmount
  - tx.preAmount;` is not a delta return: the pattern
  requires bare `post...` / `pre...` identifiers holding
  `balance` or `amount`. The pinned file uses bare
  identifiers in both branches.
- **A check outside the function.** The detector cannot
  know whether a later check outside the function rejects
  the transaction — that needs review out of band.
- **Whether the collected tokens are live order ids, or
  whether the delta is ever paid out.** Both need review
  out of band; the finding is confidence `potential`.

## Known false-positive classes

- **A warn branch that logs and continues for a benign
  reason.** A function that warns on multiple order ids
  and returns the full delta because the caller only ever
  passes single-order transactions is structurally
  identical to the flaw: the detector cannot prove the
  multi-order case is reachable, so the reviewer must
  confirm a transaction can actually name two live
  orders.
- **A delta return guarded by a check the detector does
  not recognize as a rejection.** A `require` / `if`
  between the warn branch and the return that is not a
  `throw`, an `externalError`, a non-zero return, or a
  split does not break the chain — for example a balance
  sanity check that logs and continues. The reviewer must
  confirm no such guard rejects the multi-order case.
- **A zero return the reviewer reads as a rejection.**
  `return 0n` between the warn branch and the delta
  return is treated as a safe no-payment exit (the pinned
  file returns `0n` when the recipient is absent), not
  as a rejection of the multi-order transaction.

## Evidence

- `tests/ts-attestor-balance-delta.test.js`: 24 tests,
  all passing — the pinned SOL shape with lines 9 / 12 /
  17, the SPL plain-subtraction shape with a literal
  hex-64 regex, the labeled Relay N1 file firing exactly
  once with lines 609 / 608 / 618 / 641 and finding id
  `ts-attestor-balance-delta-9d3f9dad54ae8687`, the three
  required counterexamples (single-order return,
  multi-order reject by throw and by early return,
  multi-order split by division on the return and through
  a variable) plus warn-then-reject, bound-to-one-order,
  delta-without-collection, collection-without-delta,
  delta-before-warn, a memo-loop fill without `matchAll`,
  a zero return and a non-zero return and a throw between
  the warn branch and the delta return, two flawed
  functions yielding two findings, the language gate
  (Solidity language and `.sol` filename refused,
  TypeScript / JavaScript accepted, no signal scans as
  written), `getDetector` resolution, determinism, batch
  records, bad-record handling, and a CLI detect run.
- `tests/ts-enclosing-function.test.js`: 9 tests, all
  passing — class methods with multi-line signatures and
  return types, object-type and generic return types,
  arrow assignments, function expressions, plain
  functions, getters / setters / one-line functions,
  nested functions (innermost wins), braces in strings /
  templates / regex literals / comments, calls and
  function types that are not definitions, and a
  body-less declaration yielding no span.
- Full suite: `npm test` green (see the round report for
  the exact count).

## Next step

TypeScript now has 1 detector against 13 JavaScript, 11
Solidity, 6 Python, 6 PHP, and 5 Rust. The span scanner
this round adds is the reusable piece: the next
TypeScript shapes in the gap plan need the same bounds,
and a shared JS/TS parse path (G-16) would let the
parser-based detectors reach `.ts` files the Acorn
parser now refuses — but that is a separate gap, and
this detector deliberately does not depend on it.
