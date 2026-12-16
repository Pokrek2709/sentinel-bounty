# Detection: Solidity parallel array length v1 (Round 242)

Sixty-first real detector, TWENTY-FIFTH Solidity
detector: `solidity-parallel-array-length` runs a
separate analysis over the Solidity subset AST (NOT
the JavaScript taint engine), flagging two or more
arrays indexed by the same loop induction variable
with no dominating proof that the loop bound stays
within every array (CWE-20, severity medium), one
finding per entry function and parallel group at the
first loop site. It was the third-ranked next
detector candidate in round 239, from the corpus
label `across-b-f4-leaf-array-length-mismatch`:
`executeRootBundle` takes `bundleLpFees` /
`netSendAmounts` / `runningBalances` / `l1Tokens`
with no cross-field length check, the Merkle leaf
hashes whatever lengths were proposed, and the
internal `_sendTokensToChainAndUpdatePooledTokenTrackers`
loops to `l1Tokens.length` indexing
`netSendAmounts[i]` and `bundleLpFees[i]` — a shorter
array panics 0x32 and bricks the committed bundle
until `emergencyDeleteProposal`, a longer one is
silently truncated. The label moves to measured.

## Rule

Per loop site reachable from an entry function
(external / public / constructor), flag when the loop
body indexes at least two distinct array paths —
parameters, state variables, locals, or struct-field
chains such as `leaf.tokens` — with the same
induction variable, and some use is not proven safe.
Length facts form a `<=` graph over length nodes
(`a.length`, a count parameter, a constant); a use of
array `B` is covered only when the graph proves
`limit <= B.length` for the loop bound value, or
`induction + 1 <= B.length` at that use (an in-loop
index guard). Finding kinds name the bound shape:
`single-array-bound`, `count-bound`,
`constant-bound`, and `partial-min-bound` (a min over
only a subset of the group).

Internal / private helpers are evaluated through
their in-file callers, parameter arrays mapped to the
caller's argument paths, transitively and
recursion-safe: the finding is reported at the entry
function, naming the helper. A helper with no in-file
caller is unmodelled — its caller may check — and is
not flagged standalone. Nested-loop bodies are their
own sites; offset indexes (`b[i + 1]`) are not the
same index and are not modelled; a loop whose bound
cannot be parsed (`while (true)` with a break guard)
records no site.

## Exemption is fail-closed only

Proven from the body, never from a name or comment:

- **Dominating length guard.** `require` / `assert`
  conjunctions, `if`-revert / return / break /
  continue guards (including the Merkl
  `if (n != a.length || n != b.length) revert` shape,
  whose continuing path proves both equalities), the
  containing branch of an `if`, and a check inside the
  loop before the first use. Length aliases
  (`uint256 n = a.length`) bind through the guard and
  the bound. A one-direction check exempts only when
  it proves the needed direction — bound array `<=`
  every other array; the reverse direction, an
  OR-disjunct check, a tautology, the wrong pair, a
  check after the loop or call, and a check in a
  non-containing branch all stay flagged.
- **Min-length bound** over the whole group:
  `Math.min(a.length, b.length)`, the ternary-min
  form, or a local alias of either. Truncation to the
  shortest is then the stated semantics, not a silent
  mismatch. A min over a subset stays flagged.
- **Derived equal-length arrays**: an array built with size `a.length`,
  two arrays built from the same length expression, a
  plain alias, a fixed-size state array, and the
  enumerable-set pair `x.values()` against an
  `x.length()` count. Reassignment, `push`, `pop`, or
  `delete` of an array after its check voids the
  check; snapshots taken before (length alias, array
  alias) keep their facts under their own name.
- **Check helper proven from its body**: a
  same-contract void helper whose top-level
  require / if-revert proves the relation, called
  bare before the loop, or a bool helper returning the
  relation and consumed by `require` / `if`. An empty
  `_checkLengths`, a discarded bool result, and a
  helper called with the wrong pair stay flagged.
  Since round 257 the same proof works cross-file for
  a qualified library validator `Lib.validate(a, b)`
  resolved through the record's file bundle to an
  internal/private library function (see
  `docs/cross-file-guard-r257.md`): missing file,
  ambiguous import or overload, public/external
  library function, modifier or assembly on the
  validator, possible early return before its check,
  and partial-group coverage all stay flagged for the
  unproven remainder.

Dangerous twins are pinned in
`tests/solidity-parallel-array-length.test.js`
(9 tests), including a `safeBatchChecked` name with a
"lengths checked by caller, audited" comment and
mutually recursive helpers terminating.

## Honest limits

The detector proves absence of a length proof, not
impact. A generic batch entry with unchecked parallel
arrays often only panics atomically — no state
commits — and whether that is a finding or acceptable
input handling is the reviewer's call; the Across
case is worse because the lengths were committed in a
Merkle leaf before execution. Cross-file checks are
modelled since round 257 only as qualified library
validators over the record bundle (above); a
`using for` receiver call, a cross-file loop helper,
and a same-length modifier — whose invocation
arguments are not in the subset AST — do not exempt.
The same-contract bool-helper model accumulates
return-false guard facts without intersecting early
return-true paths (EthenaMinting `verifyRoute` is
exempt through it; its bypass branch is excluded by a
caller enum check this detector does not model). Assembly in a
function makes that function unmodelled and never
flagged. State arrays maintained in lockstep by
paired pushes elsewhere are not proven equal.
Mutations inside a loop or a branch do not propagate
to later loops. Fixed-size parameter arrays lose
their dimension in the subset AST and are treated as
dynamic.

## Measurement (round 242)

- Recall **42/42 → 43/43**: label
  `across-b-f4-leaf-array-length-mismatch` moved
  no-detector → measured
  (`detector-expected: solidity-parallel-array-length`,
  function `executeRootBundle`); 50 labels,
  no-detector 8 → 7, 0 missed, 0 unknown findings.
- FP **11 → 12** under the round-201 sweep definition
  (118-file clean set + `interfaces/*.sol` context):
  one finding added, zero removed, the other 11
  finding_ids identical; detectors 61 → 62,
  invocations 7,198 → 7,316, skipped 3,068 unchanged.
  The added finding is Aave `FlashLoanLogic.executeFlashLoan`:
  `params.amounts` is length-checked against
  `params.assets` only cross-file in
  `ValidationLogic.validateFlashloan` (unmodelled
  here), and `params.interestRateModes` is not
  length-checked in the fetched tree at all — a
  shorter array panics atomically mid-flash-loan, a
  longer one truncates. The shape is real; the sweep
  definition counts it as a false positive on audited
  code, and it is recorded as such rather than
  exempted by contorting the rule. The Merkl
  OR-of-inequalities guard and the Lido
  `values()` / `length()` pair initially flagged and
  now exempt by proof, pinned by tests.
- Suite **3,548** (3,541 pass / 2 pre-existing
  clean-HEAD docs-crossref failures, 6 unindexed
  r231–r236 docs / 5 skipped), +9 new tests vs
  round 241, no new failures. Kill switch
  `active: false`. Nothing live, emailed, submitted,
  or posted.

## Measurement (round 257)

- Cross-file library-validator guard built (above);
  FP **12 → 12** under the round-201 sweep definition,
  finding_ids identical. The Aave site narrows from
  uncovered `params.amounts, params.interestRateModes`
  to `params.interestRateModes` only —
  `ValidationLogic.validateFlashloan` proves
  assets == amounts in the bundle, and
  `interestRateModes` is checked nowhere in the
  fetched tree, so the finding stands rather than
  being exempted blindly. Recall **43/43**
  re-measured. Detail: `docs/cross-file-guard-r257.md`.
