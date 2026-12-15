# Detection: Solidity arbitrary delegatecall v1 (Round 241)

Sixtieth real detector, TWENTY-FOURTH Solidity
detector: `solidity-arbitrary-delegatecall` runs a
separate analysis over the Solidity subset AST (NOT
the JavaScript taint engine), flagging an unguarded
`delegatecall` / `functionDelegateCall` in an entry
function (external / public / fallback / receive)
whose target and/or calldata is caller-controlled
(CWE-829, severity critical), one finding per site at
the delegatecall's line. It was the second-ranked
next detector candidate in round 239, from the corpus
labels `ethernaut-delegation` (unguarded fallback
delegatecalling `msg.data` to a mutable stored
delegate) and
`sparklend-b-f1-almproxy-delegatecall-persistence`
(`doDelegateCall(target, data)` behind a role). Only
the first moves to measured: the ALMProxy site is
`onlyRole`-gated, so the access-control exemption
applies and revocation persistence stays a different,
no-detector class — recorded on both labels.

## Rule

Per delegatecall site in an entry function, flag when
no exemption below applies and either:

- **Caller-controlled target** — a parameter or a
  local derived from one, `msg.sender`, `tx.origin`,
  a state variable an unguarded entry can write
  (cross-function: an unguarded `setImpl` makes a
  stored target caller-chosen even with fixed
  calldata), or an unknown call result fed caller
  input. Fixed calldata does not save it: attacker
  code still runs in this storage.
- **Caller-controlled calldata** — a bytes parameter
  or derived local, or `msg.data`, against a target
  not proven fixed (mutable stored, unknown, or
  caller-chosen). This is the Delegation shape:
  anyone spells the selector the stored delegate
  executes in the victim's context.

Fixed-selector calldata (`abi.encodeWithSelector` /
`encodeWithSignature` / `encodeCall`, literals)
against a stored target is the adapter/library
pattern and is not flagged; caller-filled arguments
to a code-chosen selector do not select the code.
A parameter in index position (`impls[id]`) is a
storage key, not a caller-chosen value.

Finding kinds: `caller-controlled-target`,
`caller-controlled-calldata`, and
`caller-controlled-target-and-calldata`.

## Exemption is fail-closed only

Proven from the body and the contract's own writers,
never from a name or comment:

- **Effective access control dominating the site.**
  A strong owner/role modifier (judged by its body
  when the definition is visible — a local empty
  `onlyOwner`, a tautology gate, or a guard after
  the `_;` placeholder does not exempt; an invisible
  definition counts by the strong-name set, the
  OpenZeppelin inheritance shape), a custom modifier
  whose body gates before `_;`, a dominating
  require/assert/if-revert whose sender/role check
  is *necessary* (conjunction logic: `paid &&
  msg.sender == owner` proves access,
  `paid || msg.sender == owner` proves nothing), a
  branch containing the site under such a check, or
  a bare call to an internal auth helper whose body
  gates. `onlyEOA` and `onlyWhitelisted` do not
  exempt (any EOA passes the first; whitelist
  management is invisible for the second), unlike
  the broader `hasAccessControl` shape — this
  detector's guard analysis is deliberately stricter.
- **Proven-fixed target.** Immutable / constant state
  variable, address literal, or `address(this)` —
  the clone/proxy pattern. The fixed target's
  trustworthiness is a deployment question the
  detector does not judge.
- **Dominating allowlist / pin check on the exact
  target** (`require(allowed[target])`,
  `if (!allowed[target]) revert`,
  `require(target == trusted)`) where the allowlist
  or trusted variable cannot be written by an
  unguarded entry (constructor and guarded setters
  are safe; internal writers count only when an
  unguarded entry calls them).

Pinned dangerous twins that stay flagged: a
`safeDelegatecall` name and an "audited, trusted
targets only" comment; locally defined non-gating
`onlyOwner`; OR-disjunct sender check; check against
a caller-supplied address; `msg.sender == tx.origin`;
`onlyEOA` / `nonReentrant`; guard after the call or
in a branch not containing it; backwards if-revert;
role call on a caller-supplied account; an allowlist
anyone can join, self-allowlisting in the same
function, a check on a different variable, an
OR-disjunct allowlist check, a target reassigned
after the check, and a pin to a trusted variable an
unguarded setter moves. Mutually recursive internal
helpers and cyclic bool locals terminate and prove
no guard (the AToken stack-overflow shape, fixed
this round).

## Honest limits

- A role-gated delegatecall is exempt even though a
  malicious/compromised role holder can persist
  privileges across revocation (the SparkLend
  ALMProxy label): that is an auth-revocation class,
  not unguarded arbitrary delegatecall, and the
  label stays no-detector.
- An immutable/constant target with a dangerous
  function reachable through arbitrary calldata
  (a fixed delegate exposing `pwn()`) is exempt by
  the fixed-target rule; reviewing the fixed
  implementation's storage layout is manual.
- Assembly delegatecall (the standard proxy
  fallback), internal/private helpers reachable only
  through entries, cross-file modifier/helper bodies
  beyond the strong-name set, and signature
  authorization that does not bind target/calldata
  are not modelled. A stored target whose setter is
  guarded only in another file, or an allowlist
  managed cross-contract, will be judged by the
  visible writers only.
- An unknown calldata builder fed caller input
  (`buildData(data)`) counts as arbitrary calldata:
  the subset AST cannot bound it to a fixed
  selector. A helper that only encodes a fixed
  selector with caller arguments will be flagged
  against a mutable target — a candidate for manual
  review, like every finding here.

## Measurement (round 241)

- Corpus: label `ethernaut-delegation` moved from
  no-detector to measured
  (`detector-expected: solidity-arbitrary-delegatecall`,
  function `fallback`); recall **41/41 → 42/42**
  (50 labels, no-detector 9 → 8). The
  `sparklend-b-f1` label stays no-detector by the
  access-control exemption above.
- FP sweep, round-201 definition (118-file clean
  set, swept files + `interfaces/*.sol` context):
  **11 → 11**, zero findings added or removed
  (identical finding_id set); detectors 60 → 61,
  invocations 7,080 → 7,198, skipped 3,068
  unchanged. The new detector alone: 118
  invocations, 0 findings, 0 errors on the clean set.
- Suite **3,539** (3,532 pass / 2 fail / 5 skipped);
  +9 new tests vs round 240's 3,530. The 2 failures
  are the pre-existing clean-HEAD docs-crossref
  failures (6 unindexed r231–r236 docs), unchanged;
  the new doc is indexed and anchored.
