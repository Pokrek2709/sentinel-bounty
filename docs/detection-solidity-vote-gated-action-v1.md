# Detection: Solidity vote-gated-action v1 (Round 183)

Detector `solidity-vote-gated-action` — the fifty-fourth
real detector and the EIGHTEENTH Solidity detector. It
flags an entry function that schedules an arbitrary
external call behind a governance-votes gate — the
Selfie shape (Damn Vulnerable DeFi): a flash-loaned
token balance passes a `getVotes` check on `msg.sender`,
the caller queues an action naming any target and
calldata, and a later execution runs that call with the
contract's privileges. The votes are counted from the
CURRENT balance, so temporary holdings — a flash loan
taken and repaid inside one transaction — control the
schedule. The real instance is Beanstalk (2022,
~$182M): a flash loan bought a governance majority,
queued a malicious proposal, and drained the protocol.

## CWE choice: CWE-284, not CWE-862

The flaw is improper access control (CWE-284): the
votes gate IS the authorization, and it is improper
because it counts flash-loanable current balances
instead of a snapshot or a delegation delay. CWE-862
(Missing Authorization) is wrong here — the
authorization is not missing, it is present and
satisfiable by borrowed power. The detector reports
`cwe_id: CWE-284`, severity `high`,
`vulnerability_type: improper access control`.

## Why current-balance votes are the wrong gate

`getVotes(who)` in an ERC20Votes-style token returns
the voting power delegated to `who` at the current
block. A flash loan lets any caller hold the tokens
for one transaction: borrow, delegate to themselves,
pass the gate, queue the action, repay — all before
the block ends. The scheduled action then executes
after the delay with the contract's privileges, and
the delay does not help: the attacker already holds
the scheduled action. The gate must count votes from
a past snapshot, require the power to be held across
a delegation delay, or require a minimum holding
period before scheduling.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the other Solidity detectors (round
108): the JavaScript taint engine is JavaScript-
specific, so this detector is a separate analysis
over the Solidity subset AST (`src/detection/
sol-parser.js`, see `docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all
language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-vote-gated-action-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and
  `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized
  to `schemas/finding.schema.json` the same way.
- `walkExpression`, `renderExpression`, and
  `callName` in `sol-guards.js` — the shared
  expression walker, renderer, and call-name helper.

Run it with:

```
sentinel detect --detector solidity-vote-gated-action --input <record.json>
```

The record's `content` is the Solidity source. A record that fails
to parse is counted in `skipped` with a parse-error message — never
scanned approximately.

## What counts as a vote-gated action

Three linked halves in ONE contract, all required:

1. **A votes gate** on an external/public entry function
   F: execution proceeds past the gate only when a
   `getVotes` check on `msg.sender` holds. The check
   may live in a same-file private/internal helper
   (`_hasEnoughVotes` in SimpleGovernance) — the
   detector resolves calls in the gate condition to
   same-file function definitions (depth-bounded at 3,
   cycle-guarded) and substitutes the helper's
   parameters with the actual arguments, so
   `getVotes(who)` with `who` <- `msg.sender` counts.
   A helper counts as a votes gate only when every
   true-returning path of the helper is
   votes-dependent (its return expression contains a
   `getVotes` call on the sender, or mentions a local
   assigned from one) — a helper that ORs a votes
   check with another condition is not a gate.
   Polarity is tracked: `require(gate)` and
   `if (!gate) revert` both proceed only when the
   gate holds; a votes check under an `||` is never
   a gate, in any form — an OR disjunct lets execution
   proceed without votes, so it is an allow-list
   half, not a gate (the pattern-08 lesson from the
   tx.origin detector). A threshold comparison also
   counts: `require(getVotes(msg.sender) > 0)` or
   `>= minVotes` or `!= 0` proceeds only when the
   caller's votes clear a threshold — but only when
   exactly one side of the comparison is
   votes-derived, and never for `==` / `<` / `<=`
   (an exact or capped vote count is not a takeover
   gate: a flash loan gives MORE votes, so a cap
   blocks the attacker).
2. **A write**: F stores an action — target address
   and calldata from its parameters — into a state
   variable M (an assignment to an index of M:
   `_actions[actionId] = GovernanceAction({...})`).
3. **A stored-action executor** in the same contract:
   a function that loads a local from an index of the
   SAME M and performs an external call (`call` /
   `delegatecall` / `staticcall` / `functionCall` /
   `functionCallWithValue`) on the loaded local's
   target member with the loaded local's data — the
   target and calldata come from storage, not from
   the caller at call time.

One finding per vote-gated entry function, at the
gate's line, naming the gate, the helper chain, the
stored action, and the executor.

## What is NOT a finding

- **A votes gate on someone else's votes** —
  `getVotes(someoneElse)` does not give the caller
  control. Pinned by tests.
- **A votes-gated function that stores no action** —
  counting votes is not itself the flaw; the flaw is
  votes controlling an arbitrary call. Pinned by
  tests.
- **A stored executor with no votes gate in the
  contract** — a scheduled action executed after a
  delay is authorized by the schedule, the
  arbitrary-call detector's documented shape.
  Pinned by tests.
- **A gate and an executor linked by different state
  variables** — the two halves must touch the same
  stored action, or they are unrelated code. Pinned
  by tests.
- **A helper that ORs votes with another condition**
  — `_hasVotes` returning `getVotes(who) > 0 ||
  isAdmin(who)` can be true without votes, so it is
  not a gate. Pinned by tests.
- **`require(getVotes(msg.sender) == 0)`** — proceeding
  requires ZERO votes, an anti-gate. Pinned by
  tests.
- **A parameter-driven arbitrary call** — target and
  calldata supplied by the caller at call time belong
  to `solidity-arbitrary-call`, which deliberately
  does NOT flag storage-sourced targets; this
  detector is its complement.

## Deliberate exclusions, pinned by tests

- **A votes gate in a modifier is not resolved.**
  The gate must be visible in the entry function's
  own body. A modifier-carried votes gate is a known
  miss, documented here rather than approximated.
- **Helper resolution stops at depth 3 and on
  cycles.** A gate behind a deeper helper chain or a
  recursive helper is missed, not guessed.
- **Cross-file gates are not modeled.** The helper
  must be defined in the same contract. The pool
  file of the Selfie pair (`SelfiePool.sol`) contains
  no `getVotes` at all, so the dvd-selfie-pool label
  stays no-detector: the flaw spans two files and no
  per-file detector can see it.
- **Threshold comparisons are recognized only for
  `>` / `>=` / `!=`.** An equality-against-threshold
  gate (`getVotes(msg.sender) == 100`) is missed:
  it is a rare shape and the exact-count semantics
  are ambiguous (a flash loan could borrow exactly
  the threshold, but no such instance exists in any
  measured set).

## Measured effect (round 183)

- Recall: 34/34 → 35/35 (100%) — the detector
  catches `dvd-selfie-governance` (1/1); the pool
  half stays no-detector.
- FP sweep (118 files): 24 findings, unchanged —
  zero new findings from this detector, and 0
  findings on its own per-detector sweep (118
  invocations, 0 skipped).
- Audit sweep (28 files from r177–r180): 0 findings
  from this detector.

## Limits carried over from the parser

The Solidity subset parser (round 108, §12) parses
the contracts this detector needs; anything outside
the subset (assembly, try/catch, struct-constructor
arguments) fails the parse loudly and the record is
skipped, never scanned approximately. Both Selfie
files parse under the subset parser.
