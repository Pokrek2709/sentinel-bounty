# Detection: Solidity Access Control v1 (Round 109)

Detector `solidity-access-control` — the seventeenth real detector and
the SECOND Solidity detector. It flags an external/public function
that performs a sensitive operation with no access control at all: no
onlyOwner/role modifier, no `require(msg.sender == ...)` check, no
if-revert guard on `msg.sender`. One finding per function, on the
earliest sensitive operation in source order.

## CWE choice: CWE-862, not CWE-284

Missing access control maps to **CWE-862 (Missing Authorization)**.
The flaw is the complete absence of an authorization check before a
sensitive operation — the function never asks who is calling.
CWE-284 (Improper Access Control) is the broader parent: it covers a
check that exists but is wrong or incomplete. A function whose only
guard is `require(tx.origin == owner)` is a CWE-284 shape (a check
exists and is the wrong one) — that is round 110 territory, not this
detector. This detector reports `cwe_id: CWE-862`, severity `high`,
`vulnerability_type: broken access control`.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the reentrancy detector (round 108): the JavaScript
taint engine is JavaScript-specific, so this detector is a separate
analysis over the Solidity subset AST (`src/detection/sol-parser.js`,
see `docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-access-control-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `sol-guards.js` — the guard rule (`hasAccessControl`) and the
  effective state variables (`effectiveStateVars`), shared with the
  unprotected-initializer detector (round 109) so the two detectors
  cannot drift apart on what counts as a guard.

Even the envelope is its own function following
`createTaintDetector`'s pattern (batch / single, content cap, finding
cap, ids from the record, parse error → `skipped`), because that
factory's `scanRecord` parses JavaScript and runs `TaintAnalyzer`.
This detector's `scanRecord` parses Solidity instead, and it rejects
a record whose `language` is present but not `solidity` / `sol`.

Run it with:

```
sentinel detect --detector solidity-access-control --input <record.json>
```

The record's `content` is the Solidity source. A record that fails
to parse is counted in `skipped` with a parse-error message — never
scanned approximately.

## What counts as a sensitive operation

- A write to a state variable: an assignment (simple or compound),
  an update (`x++`), or `delete`, whose target's root identifier is
  a state variable of this contract or of one of its bases declared
  in the same file (transitive, cycle-guarded). A local variable or
  a parameter with the same name shadows the state variable inside
  its scope. A base from another file is not resolved — the detector
  still analyzes the contract with its own variables, and a miss on
  an inherited write is a documented limitation, not a silent wrong
  answer about what it did see.
- An external fund-moving call: `.call`, `.transfer`, or `.send` on
  ANY receiver (`token.transfer(...)` is an external call too).
- A `selfdestruct` call.
- A `.delegatecall` — arbitrary code in this contract's context (the
  SWC-112 shape). The call itself moves no funds, but an unprotected
  delegatecall is the canonical "unprotected sensitive function".

A function is flagged only when it is externally callable: `external`
or `public` visibility (the parser records `visibility` on
FunctionDefinition nodes since round 109; a function with no
visibility qualifier is internal by the language default, so its
visibility is null and it is not flagged). The parser also records
`virtual`, `override`, and `mutability` (`view` / `pure` /
`payable`) on FunctionDefinition nodes since round 174 — the
base-dispatcher bridge below reads all three. Constructors, `receive`,
and `fallback` are not analyzed; interface functions without bodies
are skipped.

## Cross-function tracking (round 158, G-07)

The sensitive operation need not sit in the entry body itself.
When an entry function calls an internal function defined in
the SAME contract (a bare-identifier call such as
`_sweep(...)`), the callee body counts as part of the entry
for state writes and fund calls, followed breadth-first to
a maximum of 4 hops (`MAX_CALL_DEPTH` in
`src/detection/solidity-access-control.js`), with a visited
set so a call cycle (A calls B, B calls A) is followed
once and then stops. A state write inside a callee is
judged with the callee's own scope, so a callee parameter
shadowing a state variable still shadows it there. The
guard check still runs on the entry alone — a guard in a
callee, or a guarded callee, never guards the entry. One
finding per entry function, named for the entry; each
indirect catch pins the hop chain it followed (call-site
line per hop, callee name, and the operation line inside
the callee) in the notes, the proof of concept, and the
evidence operation (`via` + `inFunction`).

Example (the relay-r-e1 shape): `execute` calls
`_validateRequest`, which writes `usedRequests[digest] =
true` — the finding names `execute` and pins the hop
`execute calls _validateRequest at line 151` with the
write at line 206 inside `_validateRequest`.

Limits, pinned by tests: same-contract callees only — a
callee defined in a base contract (even one declared in
the same file) is never followed, nor is a `this.foo()`
external self-call, a library call, or a call to a name
with no definition in the contract (ignored, never an
error). That limit is why uniswap-c1 stayed uncaught
after this round: its entry calls
`_executeActionsWithoutUnlock`, defined in
`BaseActionsRouter` in another file, so the chain never
enters the contract. The round-174 bridge below lifts
exactly that limit, for pure-dispatcher entries only. A
direct operation keeps its old finding-id semantics
(opKey + line + column); an indirect operation prefixes
the entry name into the id key, so two entries sharing
one callee never share one id.


## Detail archive (round 380)

The historical detail sections of this document were moved verbatim to `docs/detection-solidity-access-control-v1-detail.md` in the round-380 docs restructuring; this file keeps the current summary above. Open the detail file when a round's own evidence, pins, or metrics are needed.
