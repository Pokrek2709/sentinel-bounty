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
visibility is null and it is not flagged). Constructors, `receive`,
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
error). That limit is why uniswap-c1 stays uncaught after
this round: its entry calls `_executeActionsWithoutUnlock`,
defined in `BaseActionsRouter` in another file, so the
chain never enters the contract. A direct operation keeps
its old finding-id semantics (opKey + line + column); an
indirect operation prefixes the entry name into the id
key, so two entries sharing one callee never share one
id.

## What counts as a guard

One rule, shared with the unprotected-initializer detector
(`src/detection/sol-guards.js`, `hasAccessControl`):

- A modifier from the allow-list: `onlyOwner`, `onlyAdmin`,
  `onlyRole`, `onlyGovernance`, `onlyGovernor`, `onlyGuardian`
  (round 128 — Merkl's `onlyGovernor`), `onlyMinter`,
  `onlyPauser`, `onlyOperator`, `onlyManager`,
  `onlyAuthorized`, `onlyWhitelisted`, `onlySelf`, `authorized`,
  `requiresAuth`. An explicit allow-list, not a prefix rule:
  `only*` would also match `onlyAfter` / `onlyDuring` (time
  locks, not authorization).
- A modifier whose own body is guarded (round 128 — delegation;
  see `docs/solidity-delegated-access-control-v1.md`): the
  modifier definition must be in the contract (or a same-file
  base) and its body must carry a direct guard, or call a
  known-guarded internal auth helper on every path (e.g.
  `onlyGovernor` calling `_onlyGovernor()`).
- `require(msg.sender == <x>)` (or `<x> == msg.sender`) anywhere in
  the body.
- `require(<role-call>(..., msg.sender))` — `hasRole`, `hasRoleOr`,
  `isAdmin`, `isAuthorized`, `isWhitelisted`, `isGovernor`,
  `isGovernorOrGuardian` (round 128 — Merkl's access-control
  manager; a member call such as
  `accessControl.hasRole(...)` counts).
- `if (msg.sender != <x>) revert(...)` (or the revert in the else
  branch). The `==` form (`if (msg.sender == owner) revert(...)`)
  reverts on the authorized party itself, so it is NOT a guard.
- `if (!<role-call>(..., msg.sender)) revert(...)` (round 128 —
  a negated role call; the revert must sit in the consequent,
  because a revert in the alternate would mean the role holder
  reverts). A negated role call ANDed with other conditions still
  counts — the check is syntactic, as with every guard here (the
  role is necessary only when those conditions hold).
- A call to a known-guarded internal auth helper on every path
  in the body (round 128): `_onlyGovernor()` as a statement, or
  in both branches of an if/else (`if (...) _onlyGovernor();
  else _onlyGuardian();`). A call in one branch only, or inside
  a for/while body (which may run zero times), does not count;
  a do-while body does (it runs at least once). "Known-guarded"
  means an internal function in the same contract (or same-file
  base) whose own body is directly guarded — one level only, so
  the resolution is acyclic.

Deliberately NOT guards (pinned by tests):

- `require(tx.origin == ...)` — tx.origin is the wrong check (round
  110 territory); a function guarded only by tx.origin is still
  flagged.
- `assert(msg.sender == ...)` — assert is for invariants, not
  authorization.
- `nonReentrant` — a reentrancy guard, not access control.
- `whenNotPaused` — a circuit breaker, not access control.
- `onlyInitializing` — a lifecycle modifier, not an authorization
  check.

The guard check is syntactic and position-blind: a guard anywhere in
the function counts, even after the sensitive operation (no
control-flow analysis — a guard placed after the write is a known
limitation, pinned by a test, not a false negative the detector
claims to catch).

## Examples

Flagged (unprotected ownership write):

```solidity
function setOwner(address next) external {
    owner = next;   // anyone can take ownership
}
```

Flagged (unprotected withdrawal — the call is the earliest operation):

```solidity
function withdraw(uint256 amount) external {
    (bool ok, ) = msg.sender.call{value: amount}("");
    balances[msg.sender] -= amount;
}
```

Clean (modifier):

```solidity
function setOwner(address next) external onlyOwner {
    owner = next;
}
```

Clean (require):

```solidity
function setOwner(address next) external {
    require(msg.sender == owner, "not owner");
    owner = next;
}
```

Clean (delegated modifier — round 128, Merkl Distributor):

```solidity
modifier onlyGovernor() {
    _onlyGovernor();
    _;
}

function _onlyGovernor() internal view {
    if (!accessControlManager.isGovernor(msg.sender)) revert NotGovernor();
}

function setFee(uint256 fee) external onlyGovernor {
    totalSupply = fee;
}
```

Clean (in-body auth-helper call on every path — round 128):

```solidity
function toggle(address token) external {
    if (token == address(0)) _onlyGovernor();
    else _onlyGuardian();
    totalSupply = 1;
}
```

## False-positive profile — read this before trusting a finding

The detector cannot tell intent. A public function that is MEANT to
be public — `deposit()`, `vote()`, `claim()` — writes state with no
access control and is flagged. That is by design: the brief defines
"sensitive" as state-write / fund-move / ownership change, and the
detector reports every externally callable function matching it. A
finding here is a candidate for manual review — the reviewer
dismisses the ones that are public by design. The same posture as
every detector in this repo: a precise, evidence-backed signal, not a
verdict.

Evidence carries the function, the contract, the operation
(`state-write` / `fund-call` / `selfdestruct` / `delegatecall` with
the variable or the rendered sink), and a `notes` string — call
arguments are elided as `(...)` in the rendered callee, so no literal
value ever lands in a finding.

## Not modeled (pinned by tests)

- Cross-function access control (a guard in a caller that calls an
  unguarded sensitive function) — round 112 territory. Note the
  split: the OPERATION side is now tracked across internal calls
  (round 158, G-07, above); the GUARD side is still entry-only.
- `this.` calls (an external call to the contract itself through its
  own external interface) — also never followed as an internal-call
  hop (round 158 limit).
- Whether a guard is sufficient — a `require` on the wrong address
  still counts; the detector is a candidate generator, and the human
  reviewer judges sufficiency.
- Intent: a function that is public by design is still flagged (see
  the false-positive profile above).
