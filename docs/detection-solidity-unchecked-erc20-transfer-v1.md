# Detection: Solidity Unchecked ERC20 Transfer v1 (Round 139)

Detector `solidity-unchecked-erc20-transfer` — the
thirty-ninth real detector and the ELEVENTH Solidity
detector. It flags an ERC20 `transfer` / `transferFrom`
call whose return value is NEVER checked in the same
function or modifier body. One finding per unchecked
call site.

## CWE choice: CWE-252, not CWE-754 or CWE-253

A discarded return value maps to **CWE-252 (Unchecked
Return Value)**. The transfer itself is issued and may
or may not have failed — the contract never looks.
The failure mode is silent: tokens that were supposed
to move stay put, state is updated as if the transfer
succeeded, no revert, no event. CWE-754 (Improper
Check for Unusual or Exceptional Conditions) is the
sibling for when the contract should have checked an
unusual state — here the condition IS the call's own
return value. CWE-253 (Incorrect Check of Function
Return Value) is the sibling for when the value IS
checked but wrongly (the wrong branch, the wrong
boolean, a check that can never fail). Here nothing
is checked at all, so the finding reports
`cwe_id: CWE-252`, severity `high`,
`vulnerability_type: unchecked return value`.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the unchecked-call detector (round
112), of which this detector is the sibling: the
JavaScript taint engine is JavaScript-specific, so
this detector is a separate analysis over the
Solidity subset AST (`src/detection/sol-parser.js`,
see `docs/solidity-parser-v1.md`). It fills the gap
the unchecked-call detector deliberately left open:
an unchecked ERC20 `transfer` is a real class — a
token transfer that returns `false` instead of
reverting — but a separate class with its own
return-value semantics, not a low-level call.

What IS shared with the taint detectors (all
language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-unchecked-erc20-transfer-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `walkExpression` and `renderExpression` in
  `sol-guards.js` — the shared expression walker and the
  evidence renderer, so the Solidity detectors read calls
  the same way.

Even the envelope is its own function following
`createTaintDetector`'s pattern (batch / single, content cap, finding
cap, ids from the record, parse error → `skipped`), because that
factory's `scanRecord` parses JavaScript and runs `TaintAnalyzer`.
This detector's `scanRecord` parses Solidity instead, and it rejects
a record whose `language` is present but not `solidity` / `sol`.

Run it with:

```
sentinel detect --detector solidity-unchecked-erc20-transfer --input <record.json>
```

The record's `content` is the Solidity source. A record that fails
to parse is counted in `skipped` with a parse-error message — never
scanned approximately.

## What counts as an ERC20 transfer

A call site is in scope only when it is one of two
ERC20 forms, on any receiver — the parser carries no
type info, so the member name plus the argument count
is the whole discriminator:

- `x.transfer(to, amount)` — TWO or more arguments.
  The two-argument shape is ERC20 `transfer`.
- `x.transferFrom(from, to, amount)` — THREE or more
  arguments. The three-argument shape is ERC20
  `transferFrom`.

The argument-count discriminator is what keeps this
detector from colliding with the ETH transfer: a
one-argument `.transfer(x)` is ETH's transfer, which
REVERTS on failure, so there is nothing to check and
it is NOT a sink. Pinned by a test. A `transferFrom`
with fewer than three arguments is likewise not a
sink — it cannot be the ERC20 shape. Pinned by a
test.

## What counts as a check

A call site is checked — and produces no finding —
when ANY ONE of these holds, in the same function or
modifier body. The model is IDENTICAL to the
unchecked-call detector (round 112):

- **Direct check**: the call sits inside a check
  position — the argument of `require(...)` /
  `assert(...)`, the test of an `if` / `while` /
  `do-while` / `for`, or a `return` statement.
- **Assigned then checked**: the call's result is
  bound to a variable (plain assignment, declaration,
  or a tuple declaration — which binds only its FIRST
  NAMED element, because an ERC20 transfer returns a
  single bool and only that bool says whether it
  worked) and that variable is MENTIONED in a check
  position anywhere later in the same body.

A variable used elsewhere — emitted in an event,
returned from a helper, fed into a ternary — is NOT
a check. A check of a tuple's second element does
not check the transfer. Both are pinned by tests.

## What is NOT a finding

- **A checked transfer** (direct or assigned-then-checked,
  as above) — even when the check is a bare `if (ok)
  {}` that does nothing on failure. Presence of a
  check counts, not its quality; the reviewer judges
  whether the check actually reverts.
- **A one-argument `.transfer(...)`**: the ETH
  transfer, which reverts on failure — nothing to
  check. Pinned by a test.
- **`approve(...)`**: it also returns a bool, but it
  is not a transfer and it is out of scope for this
  round. Pinned by a test.
- **Low-level `.call` / `.delegatecall` /
  `.staticcall` / `.send`**: they have their own
  detector (`solidity-unchecked-call`, round 112) and
  must never be double-counted here. Pinned by
  tests.
- **A transfer in another function**: a result
  returned to a caller is a check in the caller only
  if the caller checks it — this detector checks one
  body at a time and never follows the value across
  functions.
- **A transfer inside a comment or a string
  literal**: the parser never sees it as a call.
  Pinned by tests.

## False-positive profile

Two false-positive shapes are by design, and the
reviewer must tell them apart from real findings:

- **A receiver that is not a token.** The parser
  carries no type info, so `.transfer(a, b)` on ANY
  receiver is a sink — including a custom method
  named `transfer` that takes two arguments and
  always reverts on failure, or a non-ERC20 helper
  whose return value means something else. The
  reviewer checks whether the receiver is actually
  an ERC20 token (or a token-like interface) and
  whether its `transfer` can return `false`.
- **A token that cannot return false.** Many
  implementations (including OpenZeppelin's ERC20)
  revert on failure instead of returning `false`, so
  an unchecked transfer against such a token is
  harmless in practice. The detector cannot prove
  which behaviour a given token has statically — the
  reviewer checks the token's implementation. When
  the token always reverts, the finding is a false
  positive by design.

A finding here is a candidate for manual review, the
same posture as every detector in this repo.

## Limits carried over from the parser

The Solidity subset parser (round 108, §12) parses the
contracts this detector needs; anything outside the subset
(assembly, try/catch, struct-constructor arguments) fails
the parse loudly and the record is skipped, never scanned
approximately. Cross-function analysis is out of scope —
the check must live in the same body as the call, and a
value returned to a caller is not followed. A tuple
declaration binds only its first named element, matching
the single-bool return of an ERC20 transfer; a tuple
whose first element is unnamed binds nothing.

## Revert proof from the bundle (round 202)

Round 202 excuses an unchecked transfer when the token's
behaviour is proven from code in the record's file bundle
(`record.files`, the round-190 record-schema pattern; the
detector joins the bundled detectors in
`scripts/measure-fp.cjs`). The proof is conservative and
fails closed on every doubt:

- The receiver's static type — from a cast `Token(x)`,
  `this`, a parameter's declared type, a local bound
  exactly once by a cast, or a state variable's declared
  type — must resolve through the file index to a
  **contract**. An interface receiver proves nothing: it
  declares the bool, not the deployed behaviour. A
  well-known token name and NatSpec claims are not
  evidence either.
- The `transfer` / `transferFrom` implementation (ERC20
  shape: address parameters, one `bool` return) is found
  in that contract or its base chain. An inherited
  implementation requires the whole base chain to
  resolve — an unresolvable base could hide a closer
  override — and exactly one implementation at the
  shallowest depth.
- Every return path returns the literal `true`, the
  pinned named return, or a recursively proven internal
  call (`return _transfer(...)`, `return
  super.transfer(...)`). The named-return pattern is
  accepted only when the first top-level statement pins
  `success = true` and no other assignment touches it;
  an unnamed return must end the body in a proven return
  or a revert (falling off the end yields the default
  `false`). Modifiers on the implementation must resolve
  and reach `_` unconditionally (a top-level placeholder,
  no early return, no assembly); inline assembly anywhere
  in the implementation voids the proof.

Not proof, still flagged (pinned by tests): a
return-false or mixed implementation; an interface
receiver even when the implementation sits elsewhere in
the bundle unbound (the Ethena `USDeSilo` shape — `USDE`
is an `IERC20` set from a constructor address); an
interface cast with only the interface in the bundle (the
Usual `IWrappedMLike` / `IMTokenLike` shape);
`using SafeERC20` without `safeTransfer` (the library
does not override `.transfer`); an ambiguous token name;
a reassigned local receiver. The proof covers the
resolved static type's implementation; a runtime
subclass overriding `transfer` to return `false` is not
modeled.

On the 118-file clean-code sweep this changed nothing —
**FP 11 → 11** under the round-201 bundle definition:
the five unchecked-erc20 findings (Ethena `USDeSilo`
`withdraw`; UsualM `_wrap`/`_unwrap`; UsualMV2
`_wrap`/`_unwrap`) are all interface-typed receivers
whose implementations are not in the bundle, so none is
provably safe to excuse. The capability is real for
bundles that carry the token implementation (same-file
flattened sources included); the sweep's five sites are
documented, not forced.
