# Solidity Value-Flow Analysis v1 (Round 181)

A three-valued taint analysis for Solidity values
(`src/detection/sol-value-flow.js`), built for the round-181
access-control design (gap-plan follow-up F-01, see
`docs/detection-gap-plan-v1.md`): it proves whether a value
derives ONLY from protocol state (plus the chain clock), never
from caller-chosen input. It is a shared analysis, not a
detector: the access-control detector's V3 / V4 / V6 narrowings
consume it, and any later detector that needs "can the caller
choose this value?" can consume it the same way.

## The question, stated narrowly

CAN THE CALLER CHOOSE THIS VALUE? A value is STATE
(protocol-derived) when every input it depends on is stored
state, `block.*` (the chain clock), or a call whose result is
itself state-derived. A value is CONSTANT when it is a literal
or a pure computation over literals — not caller-chosen, but
also not protocol-derived: writing a fixed value is still a
caller-triggered state change, so CONSTANT never suppresses a
write or a fund call on its own (see the V3 / V6 bar in
`docs/detection-solidity-access-control-v1.md`). A value is
TAINTED when any input is caller-chosen: a parameter, `msg.*`
(sender, value, data), `tx.*`, or a call on a caller-chosen
target (a parameter-rooted receiver) or with a caller-chosen
argument.

The three values order CONSTANT < STATE < TAINTED, and the
join is the maximum. `isClean` means "not TAINTED" (the bar
for a mapping KEY); `isStateDerived` means "exactly STATE"
(the bar for a written VALUE or a paid AMOUNT).

## Why three values, not two

A two-valued "tainted / not tainted" analysis cannot
distinguish a literal from a stored value, and the
distinction matters: writing `totalSupply = 1` and writing
`totalSupply = storedValue` look identical to a two-valued
analysis (both "not tainted"), but only the second is safe —
the first is a caller-triggered write of a fixed value, and
paying `msg.sender` a fixed 100 is a drain. The third value
exists so the suppressing bar can be STATE, not merely
"not tainted".

## Rules

- **Sources.** A parameter is TAINTED. `msg.sender`,
  `msg.value`, `msg.data`, `tx.origin`, and `tx.*` are
  TAINTED as values. A state variable is STATE. `block.*`
  (timestamp, number, chainid, coinbase, prevrandao,
  difficulty, gaslimit, basefee) is STATE. A literal is
  CONSTANT.
- **Mapping keys are not values.** Reading
  `withdrawalRequests[msg.sender]` returns stored state; the
  key only selects WHICH stored slot, and `msg.sender` as a
  key can only ever select the caller's own slot. So a
  computed index of exactly `msg.sender` (or a local
  denoting it) contributes no taint to the READ, while the
  same identifier as a VALUE (`owner = msg.sender`) is
  tainted. The same distinction applies to write keys (see
  `keyIsOwnSlot` and `lvalueKeysAreClean`). A stored read
  under a CALLER-CHOSEN key (a parameter as the index) IS
  tainted — the caller can pick any slot, including a
  victim's. That is the deliberate bar that keeps
  `amount = balances[victim]` flagged.
- **Calls.** An internal call is traced: the callee's return
  taint is computed with the call site's argument taints
  mapped onto the callee's parameters (depth-bounded,
  cycle-guarded, first-site rule). A call on a stored
  contract with clean arguments is STATE; a call on a
  caller-chosen target, or with a caller-chosen argument, is
  TAINTED. A library call with clean arguments is STATE. A
  type conversion (`uint40(x)`, `address(x)`) passes its
  argument's taint through. `super.foo()` is TAINTED (the
  base body is unseen). A call with NO arguments cannot
  compute its return from arguments, so its return is
  state-derived — a storage load
  (`SSVStorageStaking.load()`), a getter, or `gasleft()` —
  unless the target is caller-chosen (TAINTED). A call WITH
  arguments is a pure computation over them (`keccak256(x)`
  over a caller-chosen `x` is TAINTED).
- **Assignments.** A function is analyzed to fixpoint over
  its assignments: a local's taint is the join of every
  assignment reaching it, and a compound assignment (`+=`,
  `-=`, `*=`, `/=`, `%=`, `<<=`, `>>=`, `&=`, `|=`, `^=`)
  joins the local's current taint with the right-hand
  side's. A `++` / `--` keeps the local's taint. Loops are
  handled by fixpoint, not by unrolling: a local assigned
  inside a loop from clean values stays clean.
- **Hop chains.** A value traced through a hop chain
  (round 174: a helper that forwards a value to another
  helper) re-derives the call site at each hop (the
  first-site rule), so a hop bridge to a caller-chosen
  value stays TAINTED.

## Deliberately NOT modeled (pinned)

- **Cross-file bases.** A callee in another file has no body
  here, so a call to it is tainted unless it is an
  elementary type conversion or a call on a stored contract
  with clean arguments. A `super.foo()` call is tainted for
  the same reason.
- **Loop invariants are NOT proved.** A bound that needs a
  loop invariant (e.g. `remaining <= settling` in the
  LidoLend `settle` shape) is out of scope; the trace
  reports TAINTED, which is the honest answer.
- **Intra-record state.** State written by OTHER functions
  (or other transactions) is just "stored state" — clean.
  That is correct for the question asked: stored state is
  not caller-chosen AT THE CALL, even if an earlier caller
  chose it. A write whose value is clean can still be wrong
  (e.g. a stale price), but it cannot be an access-control
  hole of the "caller picks the value" kind, which is the
  only claim this module makes.
- **A manual version-flag check without a modifier** is not
  treated as one-shot (see the one-shot-writer rule in the
  cross-function-reentrancy doc); the value-flow module
  does not model modifier semantics at all.

## Two corrections found by measurement (round 181)

The FP sweep, not the design, found both of these — they
are recorded here because a future reader will otherwise
re-derive the design note and re-introduce the same error.

1. **The `syncQuorumFrontier` shape.** The design note
   assumed the guardian set was a caller-supplied parameter
   (`address[] calldata guardians`), which would make the
   frontier value TAINTED. The real code takes NO parameters:
   the guardian set comes from stored state
   (`_guardians.values()`), every heartbeat is a stored
   read, and the quorum is stored — so the value is STATE
   and V3 closes the finding. The unit test now pins the
   real shape (a stored guardian list, no parameter).
2. **The no-arg call rule.** The first implementation treated
   an unknown call as the join of its argument taints — so a
   call with no arguments was CONSTANT. That wrongly
   reported a storage load as a constant and left the SSV
   `withdrawUnlocked` fund call flagged (its amount derives
   from `SSVStorageStaking.load()`, a no-arg library call
   returning the stored staking struct). A no-arg unknown
   call now returns STATE.

## Consumers

- `solidity-access-control` V3 (a plain `=` write whose
  value is STATE-derived and whose keys are clean or
  own-slot), V4 (a gated `-=` whose subtrahend is
  STATE-derived), and V6 (a fund call paying `msg.sender`
  an amount that is STATE-derived). See
  `docs/detection-solidity-access-control-v1.md`.
- The FP corpus (`docs/fp-regression-corpus-v1.md`):
  pattern 13 closes under V3, pattern 32's cross-call
  pull is the R7-cross rule that shares this module's
  sender-binding analysis.

## Tests

`tests/sol-value-flow.test.js` — 13 tests, all green:
stored state + block clock = STATE; a parameter = TAINTED;
`msg.sender` / `tx.origin` tainted as a value, clean as an
own-slot key; a stored-contract call with clean args =
STATE, with a parameter arg = TAINTED; the real
`syncQuorumFrontier` shape = STATE; the `settle` shape =
TAINTED (a parameter reaches the subtrahend); the
`_accrueInterest` shape = TAINTED (an IRM call on a
parameter-rooted receiver); the `withdrawUnlocked` shape =
STATE (a callee reading only the caller own slot + block
time); a no-arg library call / `gasleft()` = STATE;
recursive / depth-exceeded = TAINTED; a loop local from a
parameter stays TAINTED, from state stays STATE;
`super` / an unseen base = TAINTED; a literal = CONSTANT,
not STATE.
