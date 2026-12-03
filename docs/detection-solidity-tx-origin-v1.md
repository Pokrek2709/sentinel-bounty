# Detection: Solidity tx.origin v1 (Round 110)

Detector `solidity-tx-origin` — the twentieth real detector and
the FIFTH Solidity detector. It flags `tx.origin` used in an
authorization comparison — `require(tx.origin == owner)`,
`if (tx.origin == ...)`, or the same shape inside a modifier
body. One finding per comparison site.

## CWE choice: CWE-862, not CWE-477

Authorization through the wrong principal maps to
**CWE-862 (Missing Authorization)**. The intended
authorization — "only the immediate caller may do this" —
is missing, because the check validates the transaction
originator instead of the caller: from the contract's
perspective the direct caller is never checked at all.
CWE-477 (Use of Obsolete Function) is the wrong family
entirely: `tx.origin` is not an obsolete or deprecated
function, it is a live global that is legitimate for other
uses (logging, for example). CWE-863 (Incorrect
Authorization) is the closest sibling — the check exists
but checks the wrong thing — and the repo's convention
(round 109) uses CWE-862 for authorization failures, so
this detector reports `cwe_id: CWE-862`, severity `high`,
`vulnerability_type: broken access control`, and documents
the CWE-863 reading here rather than hiding it.

## Why tx.origin is the wrong check

`tx.origin` is the externally-owned account that started
the whole transaction; `msg.sender` is the immediate
caller. Any contract in the middle can be tricked into
calling the victim on the originator's behalf — the
classic phishing shape: the owner makes one
innocent-looking call to an attacker contract, the
attacker contract calls the victim, and the victim's
`tx.origin` check passes because the originator is still
the owner. The check must be against `msg.sender`.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the reentrancy detector (round 108): the JavaScript
taint engine is JavaScript-specific, so this detector is a separate
analysis over the Solidity subset AST (`src/detection/sol-parser.js`,
see `docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-tx-origin-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `renderExpression` in `sol-guards.js` (round 110) — the
  shared evidence renderer.

Even the envelope is its own function following
`createTaintDetector`'s pattern (batch / single, content cap, finding
cap, ids from the record, parse error → `skipped`), because that
factory's `scanRecord` parses JavaScript and runs `TaintAnalyzer`.
This detector's `scanRecord` parses Solidity instead, and it rejects
a record whose `language` is present but not `solidity` / `sol`.

Run it with:

```
sentinel detect --detector solidity-tx-origin --input <record.json>
```

The record's `content` is the Solidity source. A record that fails
to parse is counted in `skipped` with a parse-error message — never
scanned approximately.

## What counts as a tx.origin comparison

A `==` / `!=` BinaryExpression whose left or right subtree
contains a `tx.origin` member expression (object identifier
`tx`, property `origin`). Either side, either operator:
`require(tx.origin == owner)`, `require(owner ==
tx.origin)`, `if (tx.origin != owner) revert(...)`.
Function bodies AND modifier bodies are scanned — a
modifier is where an authorization check usually lives,
and the parser keeps ModifierDefinition nodes on the
contract since this round (see `docs/solidity-parser-v1.md`)
precisely so this scan is possible.

A nested comparison inside an already-flagged one
(`(tx.origin == owner) == true`) is flagged once, on the
outermost comparison — the walk carries an
"inside a flagged comparison" flag down the tree so the
inner comparison stays silent.

## What is NOT a finding

- **`tx.origin` as a plain value** — assigned
  (`address a = tx.origin;`), logged
  (`emit Log(tx.origin)`), or passed as a call argument
  (`foo(tx.origin)`): it is not an authorization
  comparison. Pinned by tests.
- **`msg.sender` comparisons**: the correct check, never
  flagged.

## Branch-effect deny-list (rounds 178 + 183)

A `tx.origin` comparison is excused only when branch
analysis proves it can only EXCLUDE one principal —
never require the caller to BE a specific principal.
The proof is the same in every form: execution
proceeds past the check only when `tx.origin != X`
for a single address X, so a contract the originator
was tricked into calling gains nothing. The rule
(`collectExcusedTxOriginSites` in
`src/detection/solidity-tx-origin.js`) excuses a
comparison site in these forms:

- an `if` whose consequent is revert-only (with or
  without an `else`): proceeding requires NOT the
  test, so a `==` comparison in positive position is
  a deny-list (round 178; round 183 lifts the
  no-`else` restriction — `if (tx.origin == X)
  revert; else { ... }` proceeds only when
  `tx.origin != X`, so the `else` does not turn the
  shape into an allow-list; the round-178 doc's "an
  `else` branch means the comparison gates a
  privileged branch too" was imprecise: the branch
  it gates is open to every originator except X,
  which is a missing-authorization shape for the
  access-control detector, not a tx.origin one);
- an `if` whose alternate is revert-only (and whose
  consequent is not): proceeding requires the test,
  so an EFFECTIVE `!=` comparison — `!=` in
  positive position, or `==` under an odd number
  of negations — is a deny-list (round 183);
- a `require(...)` / `assert(...)` call: proceeding
  requires the argument, so the same effective-`!=`
  rule applies (round 183). This closes the
  round-110 deliberate exclusion
  `require(tx.origin != address(0))`: the old doc
  said the detector "cannot tell a null-check from
  an authorization check" — branch-effect analysis
  can, because both are deny-lists: neither confers
  privilege on any specific originator. (The old
  doc's claim that `require(tx.origin != attacker)`
  "IS an authorization check" is corrected here:
  it is a blocklist of one address, not an
  allow-list; a function guarded ONLY by it is
  still flagged by solidity-access-control, which
  does not count tx.origin as a guard.)

In every form `tx.origin` must be a DIRECT operand
of the comparison (the left or right subtree IS the
`tx.origin` member expression, not nested inside an
index or a call). And a `!=` comparison in a
revert-only `if` test NEVER excuses: proceeding
requires NOT the test, so `if (tx.origin != X)
revert(...)` proceeds only when `tx.origin == X` —
exactly the phishing shape — and a conjunct
`A && tx.origin != X` in the same test proceeds
when `!A || tx.origin == X`, an OR-allowlist
(FP-corpus pattern 08 pins this).

The two real shapes behind the round-178 rule are
the OP Stack gas-estimation branches —
`if (tx.origin == Constants.ESTIMATION_ADDRESS) {
revert(...); }` (`CrossDomainMessenger.sol:277`, `:303`,
`op-contracts/v9.0.0`) and the conjunct form
`if (!success && tx.origin ==
Constants.ESTIMATION_ADDRESS) revert ...;`
(`OptimismPortal2.sol:635`, same signal).

Deliberately still flagged (pinned by tests):

- `if (tx.origin != owner) revert(...)` — falling
  through requires `tx.origin == owner`: exactly the
  phishing shape, an allow-list.
- `if (!(tx.origin == owner)) revert(...)` — the same
  allow-list under a negation.
- `userSignatureWhitelist[tx.origin] == 0` in a
  revert-only `if` — `tx.origin` nested inside an index
  is a membership test on the originator (FP-corpus
  pattern 03, Merkl `hasSigned` whitelist half), an
  allow-list half, not a deny-list.
- `if (tx.origin == owner) { ... } else { revert(...); }`
  — proceeding requires the test: `tx.origin == owner`,
  an allow-list.
- A consequent that does anything besides revert when
  there is no revert-only alternate, a
  `require(tx.origin == ...)` (passing the require IS
  the authorization), and the nested
  `((tx.origin == owner) == true)` shape (the finder
  flags the outer comparison, which has no direct
  `tx.origin` operand — it stays flagged,
  conservatively).

NOT built, documented here: early-return deny-lists
(`if (tx.origin == X) return;`) and emit-then-revert
consequents are sound deny-lists in principle, but no
instance exists in any measured set (corpus, FP sweep,
audit sweeps r177–r180), so no rule is built for them.

Measured effect of the round-183 generalization:
ZERO on every measured set — no require-form,
else-form, or early-return deny-list shape exists in
the corpus, the 118-file FP sweep, or the audit
sweeps r177–r180. Recall stays 34/34 before the
round-183 detector change (35/35 after); the FP
sweep stays 24 findings; the audit sweeps keep their
single tx.origin finding (pattern 27, the
spec-mandated PermissionedDisputeGame allow-list).
The remaining tx.origin FP floor is 3 in the FP
sweep (patterns 03/04/08 — two OR-allowlist halves
and one impact-scoped OR-allowlist) plus pattern 27
in the audits — all four provably un-closable by
branch analysis, because each one lets execution
proceed when the originator IS a specific principal.
The round-178 deny-list closed everything closable;
round 183 proves the floor.

## Deliberate exclusions, pinned by tests

- **`require(tx.origin != address(0))` is NOT flagged
  since round 183.** The round-110 deliberate exclusion
  is corrected by the branch-effect deny-list: the
  comparison can only exclude one principal, so it
  confers no privilege. A function guarded ONLY by it
  is still flagged by solidity-access-control (no valid
  guard), which is the correct detector for that shape.
- **A function guarded ONLY by tx.origin is flagged twice,
  on purpose**: once by `solidity-access-control` (round
  109 does not count tx.origin as a guard, so the function
  has no valid guard) and once here (the guard it has
  checks the wrong principal). The two findings are
  complementary, not duplicates.
- **Cross-function authorization is not modeled**
  (round 112): a function that relies on a caller that
  checked tx.origin is not traced back to that caller.

## Limits carried over from the parser

The Solidity subset parser (round 108, §12) parses the
contracts this detector needs; anything outside the subset
(assembly, try/catch, struct-constructor arguments) fails
the parse loudly and the record is skipped, never scanned
approximately.
