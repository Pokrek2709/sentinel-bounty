# Detection: Solidity Arbitrary Call v1 (Round 182)

Detector `solidity-arbitrary-call` — the fiftieth real
detector and the FOURTEENTH Solidity detector. It flags
an external call in an unguarded entry function whose
target address AND calldata are both caller-chosen.
One finding per arbitrary call site.

## CWE choice: CWE-470, not CWE-862

A call whose target and calldata the caller selects maps
to **CWE-470 (Use of Externally-Controlled Input to
Select Classes or Code)**. The caller-controlled input
selects the code that runs — the callee and the bytes it
executes. CWE-862 (Missing Authorization) names the
missing guard, which is the enabler, not the flaw the
detector reports: the same call with a guard is a
different finding class (an executor with `onlyOwner`
is the intended shape), and the access-control detector
already judges guards. This detector reports
`cwe_id: CWE-470`, severity `high`,
`vulnerability_type: unguarded arbitrary external call`.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the oracle-dependence detector (round
111): the JavaScript taint engine is JavaScript-specific,
so this detector is a separate analysis over the Solidity
subset AST (`src/detection/sol-parser.js`, see
`docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-arbitrary-call-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `walkExpression`, `renderExpression`, `callName` —
  the expression walker, renderer, and callee-name
  helper from `sol-guards.js`.
- `hasAccessControl` — the guard check from
  `sol-guards.js` (modifier allow-list, delegated
  modifier, require / if-revert sender check, role call,
  auth-helper call).

## What counts as caller-chosen

A target or calldata expression is caller-chosen when
its root identifier is a function parameter, or a local
assigned from a parameter — with one refinement, found
by measurement on the real SimpleGovernance file (see
"Measurement corrections" below): a parameter that
appears ONLY as the index or key of a storage read does
not derive the local. The parameter selects WHICH stored
entry is read, but the value comes from storage:
`GovernanceAction storage actionToExecute =
_actions[actionId]` loads a scheduled action the caller
did not write, so `actionToExecute.target` is
storage-chosen, not caller-chosen. The derivation walk
tracks key position: the property of a computed member
access is a key, everything else is a value — and a key
subtree is never walked into, so a key computed from a
parameter (`_actions[computeId(user)]`) still does not
derive the local. The object of an indexed access IS a
value: `targets[i]` is caller-chosen because `targets`
is the parameter being indexed.

Conversions are unwrapped: the target of
`payable(king).transfer(...)` is `king`, and the target
of `address(target).call(data)` is `target`.

## What counts as an arbitrary call

A member call from `call`, `delegatecall`,
`staticcall`, `functionCall`, or `functionCallWithValue`
whose target object and first argument (the calldata)
are both caller-chosen. `functionCallWithValue(data,
value)` takes the calldata as its first argument, the
value as its second. A call with no calldata argument,
or calldata that is a literal or a state variable, is
not arbitrary: a bare value transfer
(`target.call{value: x}("")`) moves funds but selects
no code.

## What counts as an entry function

An external or public `function`. Constructors,
`receive`, and `fallback` take no parameters, so no
caller-chosen target can reach them; internal functions
are reachable only through entries, so flagging them
would blame the wrong function.

## What counts as unguarded

`hasAccessControl` finds no guard (see
`docs/detection-solidity-access-control-v1.md` for the
guard shapes). A reentrancy guard alone
(`nonReentrant`) is NOT a guard: it stops re-entry, not
a first call by an arbitrary caller — the Truster
`flashLoan` carries `nonReentrant` and is still
flagged.

## What is NOT a finding

- A guarded arbitrary call (an `onlyOwner` executor).
- A call whose target or calldata comes from storage
  (a scheduled governance action executed after a
  delay — the SimpleGovernance shape — is authorized
  by the schedule, not by the caller at call time).
- A call to `address(this)` (a self-call, the
  Multicall shape — the target is the contract itself).
- A call whose calldata is a literal.
- A target that is `msg.sender` (calling the caller
  back with chosen data is a different flaw class —
  the caller is already the target, so no third
  party's code is selected).
- A require whose sender check is one disjunct of an
  OR (`require(paid || msg.sender == owner)`):
  `hasAccessControl` treats any sender equality as a
  guard, so such a function is treated as guarded and
  stays silent even though any caller who pays reaches
  the call. The push-payment-dos detector's
  disjunction-aware check is the narrower form, not
  reused here.
- Cross-function authorization: a guard in the caller
  does not protect this function — the detector reads
  the function's own guards only, the same posture as
  the access-control detector.

## False-positive profile

Measured round 182: 0 findings on the 118-file FP
set (118 invocations, 0 skipped), and 0 findings on
the 28-file r177–r180 audit sweep (112 invocations, 0
skipped). The rule's narrowings — both target AND
calldata caller-chosen, unguarded entry only — are
what keep it silent there: the FP set holds no
unguarded function that forwards caller-chosen
target+data (its `functionCall` uses are library
internals and storage-sourced governance execution).

## Measurement corrections (found by measuring, not by design)

1. The first implementation used the sol-guards
   `paramDerivedLocals` rule (any parameter mention
   derives the local) and flagged
   SimpleGovernance `executeAction`: `actionToExecute`
   is assigned from `_actions[actionId]`, and
   `actionId` is a parameter, so the local looked
   derived and `actionToExecute.target` looked
   caller-chosen. The real code loads a scheduled
   action from storage — the parameter is only the
   lookup key. The derivation rule now tracks key
   position (a mapping key is not a value — the r181
   value-flow lesson, applied to locals), and the
   real SimpleGovernance file stays silent, pinned by
   a test on the corpus file itself.

## Limits carried over from the parser

- A file the subset parser cannot parse (a slice
  expression, inline assembly with unparseable Yul)
  is skipped, never regex-scanned — the
  NaiveReceiverPool corpus file fails to parse
  (`msg.data[msg.data.length - 20:]`, line 88), so
  no detector in this family can measure it.
- `super.foo()` calls and cross-file bases are not
  resolved: a guard or a target defined in another
  file is invisible to this detector.
