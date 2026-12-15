# Detection: Solidity no-op verifier v1 (Round 240)

Fifty-ninth real detector, TWENTY-THIRD Solidity
detector: `solidity-noop-verifier` runs a separate
analysis over the Solidity subset AST (NOT the
JavaScript taint engine), flagging a verify /
validate / check function whose success is reachable
with no effective check of its evidence parameter
(CWE-347, severity high), one finding per verifier at
the function's line. It was the first-ranked next
detector candidate in round 239, from the corpus
label `across-d-01-noop-sp1-verifier` (Across
`SP1AutoVerifier.verifyProof`, an empty body deployed
as the SP1Helios verifier on Tron).

## Rule

Per function, three conditions:

1. **Candidate.** The name carries a `verify` /
   `verified` / `validate` / `check` / `valid`
   camel-or-underscore segment, the function has a
   body (interface/abstract declarations are not
   implementations), and it takes at least one
   parameter — the evidence it should examine — or
   its name names the evidence (`proof` /
   `signature` / `attestation` / `merkle`).
2. **Success reachable.** A void verifier succeeds by
   falling through; only an unconditional top-level
   revert makes it fail-closed. A bool verifier
   succeeds via `return true`, a non-constant return,
   or a true/non-constant assignment to a named bool
   return; an empty bool body returns the default
   `false` and is fail-closed, not a no-op success.
3. **No effective check.** Effective checks are proven
   from the body itself, never from name or comment:
   a `require`/`assert` whose non-tautological
   argument mentions a parameter, a local derived
   from one, or a call; an `if` on such a test whose
   branch returns or reverts; a return (or
   named-return assignment) of such an expression; a
   bare delegation call to a verify-shaped callee
   (void verifiers signal failure by reverting); a
   same-contract modifier whose name is
   verification-shaped **and** whose body gates with
   `require`/if-revert; a `try` statement. Assembly
   is unmodelled and never flagged.

Finding kinds: `empty-body` (no meaningful
statements; emit-only counts), `constant-true`,
`discarded-result` (check computed into an unread
local, a bare `ecrecover`/`keccak256` statement, or a
check overwritten by literal `true`), and
`no-effective-check` (everything else, e.g. an
access-only require).

## Exemption is fail-closed only

Pinned dangerous twins that stay flagged: a
`MockVerifier` name and a comment claiming the caller
checked; an `onlyOwner` modifier and an access-only
`require(msg.sender == owner)` (they gate the caller,
not the proof); `require(true)` and
`require(proof.length >= 0)` tautologies; an emitted
`Verified` event; a hash computed and discarded. A
deliberate mock/test double **will** be flagged —
whether deployment context makes it a false positive
is the reviewer's call, the same caveat recorded on
the SP1AutoVerifier corpus label.

## Honest limits

- A verifier with no parameter and no evidence in
  its name (`check() returns (bool) { return true; }`)
  is not flagged: health-check shape, pinned by test.
- A bare delegation call to a verify-shaped callee
  is treated as effective even if that callee
  returns a bool that is discarded
  (`MerkleProof.verify(...);` as a statement): the
  void-delegation convention is the common shape and
  the subset AST cannot resolve the callee's return
  type across files.
- Any parameter examination counts as a check, even
  a weak one (`proof.length > 0`): the detector
  proves absence of verification, not its strength.
- Cross-contract modifier bodies, inherited
  verifiers, and assembly verification are not
  modelled.

## Measurement (round 240)

- Corpus: label `across-d-01-noop-sp1-verifier`
  moved from no-detector to measured
  (`detector-expected: solidity-noop-verifier`);
  recall **41/41** (50 labels, 9 no-detector),
  before 40/40 with 10 no-detector.
- FP sweep, round-201 definition (118-file clean
  set, swept files + `interfaces/*.sol` context):
  **11 → 11**, zero findings added or removed;
  detectors 59 → 60, invocations 6,962 → 7,080.
- Suite **3,530** (3,523 pass / 2 fail / 5 skipped);
  +8 new tests vs round 239's 3,522. The 2 failures
  are the pre-existing clean-HEAD docs-crossref
  failures (6 unindexed r231–r236 docs), unchanged.
