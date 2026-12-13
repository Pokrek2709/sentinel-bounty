# Detection: Solidity Unprotected Initializer v1 (Round 109)

Detector `solidity-unprotected-initializer` — the eighteenth real
detector and the THIRD Solidity detector. It flags an external/public
`initialize()` function that carries neither the `initializer` (or
`reinitializer`) modifier nor any access control — the
unprotected-initializer shape (SWC-112's initialization half): anyone
can call it and re-initialize the contract, typically taking
ownership. One finding per `initialize()` function.

## CWE choice: CWE-862, not CWE-284

An unprotected initializer maps to **CWE-862 (Missing
Authorization)**. The flaw is the absence of an authorization check
on the initialization entry point — the function never asks who is
calling, and nothing stops a second call. CWE-284 (Improper Access
Control) is the broader parent: it covers a check that exists but is
wrong or incomplete. This detector reports `cwe_id: CWE-862`,
severity `high`, `vulnerability_type: broken access control`.

## Architecture: a separate path, not the JavaScript taint engine

Same posture as the reentrancy detector (round 108): the JavaScript
taint engine is JavaScript-specific, so this detector is a separate
analysis over the Solidity subset AST (`src/detection/sol-parser.js`,
see `docs/solidity-parser-v1.md`).

What IS shared with the taint detectors (all language-neutral):

- `findingIdFor` — the finding-id helper
  (`solidity-unprotected-initializer-<sha256 16 hex>`).
- `MAX_CONTENT_CHARS` (1,000,000) and `MAX_FINDINGS_PER_RECORD` (100).
- `normalizeRawFinding` — every finding is normalized to
  `schemas/finding.schema.json` the same way.
- `sol-guards.js` — the guard rule (`hasAccessControl`), shared with
  the access-control detector (round 109) so the two detectors cannot
  drift apart on what counts as a guard.

Even the envelope is its own function following
`createTaintDetector`'s pattern (batch / single, content cap, finding
cap, ids from the record, parse error → `skipped`), because that
factory's `scanRecord` parses JavaScript and runs `TaintAnalyzer`.
This detector's `scanRecord` parses Solidity instead, and it rejects
a record whose `language` is present but not `solidity` / `sol`.

Run it with:

```
sentinel detect --detector solidity-unprotected-initializer --input <record.json>
```

The record's `content` is the Solidity source. A record that fails
to parse is counted in `skipped` with a parse-error message — never
scanned approximately.

## Rule: both protections missing

A function named `initialize` is flagged only when BOTH are missing:

- no `initializer` / `reinitializer` modifier, AND
- no access control (the guard rule shared with the access-control
  detector — see `docs/detection-solidity-access-control-v1.md` for
  the full list: onlyOwner/role modifiers, `require(msg.sender ==
  ...)` or a role call mentioning `msg.sender`, `if (msg.sender !=
  ...) revert(...)`).

Either protection alone is enough to stay silent:

- `initialize()` with `onlyOwner` but no `initializer` modifier is
  NOT flagged: the owner re-initializing is a lesser issue, and the
  modifier is the primary guard against re-initialization.
- `initialize()` with the `initializer` modifier but no access
  control is NOT flagged either — the modifier itself is the
  protection (it makes the second call revert).

A function is flagged only when it is externally callable: `external`
or `public` visibility (the parser records `visibility` on
FunctionDefinition nodes since round 109; a function with no
visibility qualifier is internal by the language default). Interface
functions without bodies are skipped. A function NOT named
`initialize` is never flagged by this detector — a `setup()` that
writes state with no guard is the access-control detector's job.

## Examples

Flagged (anyone can re-initialize and take ownership):

```solidity
function initialize(address next) external {
    owner = next;
    totalSupply = 1000;
}
```

Clean (initializer modifier):

```solidity
function initialize(address next) external initializer {
    owner = next;
}
```

Clean (access control, no modifier):

```solidity
function initialize(address next) external onlyOwner {
    owner = next;
}
```

## Narrowing (round 179, one-shot boolean flag; require form round 199)

A manual one-shot guard — a `bool` state variable checked with
a top-level `if (<flag>) revert ...;` or (round 199)
`require(!<flag>, ...);` before a top-level
assignment `<flag> = true;` in the same `initialize()` body —
is the same one-shot protection as the `initializer` modifier:
the second call reverts. The detector excuses it
(`hasOneShotFlagGuard` in
`src/detection/solidity-unprotected-initializer.js`), closing
exactly the FaultDisputeGame finding from the round-179 audit
(`solidity-unprotected-initializer-c1efd5b93d0221bf`,
`FaultDisputeGame.initialize`, anchor commit `e50f6546`:
`bool internal initialized;` at :165, `if (initialized) revert
AlreadyInitialized();` at :255, `initialized = true;` at :307).

The rule is strict — all four conditions must hold:

- the flag is a `bool` state variable declared in THIS contract
  (`stateVars`, `typeText` `bool`);
- a top-level check in the body: either an `IfStatement`
  testing the BARE flag identifier in positive position
  (no negation, no `== true` wrapper) with a revert-only
  consequent and NO else branch, or (round 199) a
  `require(...)` call whose FIRST argument is exactly
  `!<flag>` — the LidoLend / IrmRouter shape
  (`require(!isInitialized, ...)` + `isInitialized = true;`,
  constructor-locked), closing both round-145 findings in
  the FP sweep;
- a top-level assignment `<flag> = true;` exists in the body,
  AFTER the check (a set before the check would revert the
  first call too);
- check and set name the SAME identifier.

Deliberately NOT excused (pinned by tests): a flag check
without the set (broken guard); a set without the check (no
protection); a check or set nested inside a branch or loop (it
may not run); a compound `require(!<flag> && ...)` (the first
argument must be exactly `!<flag>`); a `require(<flag>)` with
the polarity backwards; a check on a flag that is not a `bool` state
variable of this contract (a parameter, a shadowed local, or a
non-bool variable is not the guard). A cross-function
delegation — `initialize()` calling `super.initialize()`,
which holds the flag, as in PermissionedDisputeGame (:71-72,
round 179) — is NOT excused either: the narrowing covers a
flag set in the same function body only, so the PDG finding
(`solidity-unprotected-initializer-9e2846083de0539b`) stays
flagged. It has no FP-corpus fixture: no detector change
covers it, the same treatment as the round-178
`bridgeERC20To` finding.

Implementation note: `sol-parser.js` represents a boolean
literal as the STRING `'true'` (Literal value `'true'`, not
boolean `true`) — the set check accepts both spellings so the
narrowing does not silently miss the set. This was caught by
the first test run (3 of the 11 new tests failed on the
boolean comparison) and is pinned by the tests.

11 new tests (`tests/solidity-unprotected-initializer.test.js`,
round 179): 3 excused shapes (bare if-revert, block-form
revert, other statements between check and set) and 8
still-flagged pins (check without set, set without check, set
before check, nested set, different flags for check and set,
`require(!flag)`, non-bool flag, parameter flag). Round 199
inverts the `require(!flag)` pin into an excused shape and
adds 4 pins (require without set, backwards polarity, set
before require, compound require).

## Narrowing (round 180, onlyInitializing)

`onlyInitializing` on `initialize()` itself IS counted as
protection, overturning the round-109 pin (see "Not modeled"
below for what changed and why). OpenZeppelin
`onlyInitializing` reverts on any direct external call
(`NotInitializing`) — `_initializing` is true only while an
`initializer`/`reinitializer`-guarded function executes — so an
`initialize()` carrying only `onlyInitializing` is not an entry
point at all. It can only run nested inside an
`initializer`/`reinitializer`-guarded call, which is one-shot
per version. The round-109 pin worried about hiding a genuinely
unprotected entry point behind an unusual pattern; the round-180
evidence overturns it, because with OZ semantics there is no
entry point to hide: a direct call always reverts.

The real-world shape is `VaultBridgeTokenInitializer.initialize`
(Agglayer vault-bridge, round 180): `external onlyInitializing
nonReentrant`, reachable only via delegatecall from
`__VaultBridgeToken_init` (internal, `onlyInitializing`)
invoked from `GenericVaultBridgeToken.initialize` /
`VbETH.initialize` (external, `initializer` modifier,
one-shot). The detector excuses any `initialize()` whose
modifiers include `onlyInitializing`
(`src/detection/solidity-unprotected-initializer.js`), closing
exactly that one finding from the round-180 sweep
(`solidity-unprotected-initializer` on
`VaultBridgeTokenInitializer.sol:36`).

Residual risk, stated plainly: the check is name-based, on the
same basis as `onlyRecoverer` / `onlyOtherBridge` / `onlyEOA`
in `sol-guards.js` — a contract defining its own non-OZ
`onlyInitializing` with weaker semantics would be missed,
because the detector cannot resolve the modifier body
cross-file. The narrowing applies ONLY in this detector, ONLY
to a function named `initialize`: `sol-guards.js` still treats
`onlyInitializing` as NOT an access-control guard, which is
correct for general sensitive functions — there it is not
authorization, it is unreachability as an entry point.

## Narrowing (round 181, `super.initialize()` delegation)

An `initialize()` that calls `super.initialize()` is excused
when the same-file base's `initialize()` is itself one-shot
(the `initializer` / `reinitializer` modifier,
`onlyInitializing`, or a one-shot flag guard via
`hasOneShotFlagGuard`). The child adds no new entry point:
the base it delegates to can run at most once, so the
child cannot be re-run either. Only a same-file base is
resolved (a base in another file has no body here, so a
delegation to it stays flagged). A delegation chain
(A -> B -> C) is not followed — a known limitation, pinned
by the "unprotected base" test shape (a delegation to a
base whose `initialize()` is itself unguarded still
flags BOTH functions).

The real-world shape is `PermissionedDisputeGame.initialize`
(Coinbase dispute game, round 179): it calls
`super.initialize()` at `:72`, and the base
`FaultDisputeGame.initialize` at `:255` / `:307` is
one-shot (the `initialized` flag). The detector excuses
the child, closing exactly that one finding from the
round-179 sweep (pattern 33 in
`docs/fp-regression-corpus-v1.md`) — with a scope note
the r179 sweep exposed: the REAL PDG finding stays
flagged, because the base `FaultDisputeGame` is in
ANOTHER file and the detector analyzes one file per
record, so it cannot resolve a cross-file base. Pattern
33's fixture is the same-file delegation shape the rule
covers; the cross-file case is a pinned limitation. The
r179 sweep still drops 14 → 13, but the closed finding
is `FaultDisputeGame.resolve` :717 (V3 in the
access-control detector — both writes are state-derived),
not the PDG delegation.

Residual risk, stated plainly: the check trusts the base's
one-shot property as resolved from the same file — if the
base's `initialize()` is one-shot only in name (a custom
modifier with weaker semantics), the child would be
missed. Same name-based basis as the round-180 narrowing
above.

## Narrowing (round 188, cross-file `super.initialize()` delegation)

The round-181 narrowing is extended across files: when the
caller supplies a file index in-process (`analyzeSolidity`
now takes optional `fileIndex` and `file` parameters; the
index is built by `buildFileIndex` in
`src/detection/sol-file-index.js` over the repo tree and
resolves the base from the REAL import graph — the PDG
file's `import {FaultDisputeGame} from
"src/dispute/FaultDisputeGame.sol";` selects the definition
— not by filename guessing), a delegation to a base
`initialize()` in ANOTHER file is excused on exactly the
same one-shot basis as the same-file case (the `initializer`
/ `reinitializer` modifier, `onlyInitializing`, or a
one-shot flag guard, read from the index record's
`stateVarNodes`). The same sound-or-absent bar applies: an
ambiguous base (the same contract name in two files with
no importing file to select between them), an unresolvable
import, or a base with no one-shot property leaves the
child flagged.

The real-world shape is the same PDG/FDG pair as round
181, and the round-188 wiring closes the actual PDG
finding — in-process. Pattern 35 in
`docs/fp-regression-corpus-v1.md` pins it: the child's
`initialize()` is suppressed with a file index over both
files, and still flagged without one. The record path is
the honest limit: `scanRecord` duck-types
`record.fileIndex` (it must carry a `getBaseContract`
function, else it is treated as absent — a JSON
round-trip husk, which is what `runDetector` / the CLI
does to a record, falls back to single-file analysis
without crashing and without suppressing), and the CLI
cannot carry a live index at all. So a record-based sweep
still flags the PDG finding exactly as round 181 did;
closing it in a sweep needs a record-schema decision
(the coordinator's) on how an index reaches the
detector. Six new tests pin the behavior (cross-file
flag-guarded and modifier-guarded bases suppressed,
unguarded base still flagged, ambiguous base still
flagged, no-index still flagged, husk treated as no
index).

Residual risk, stated plainly: the same name-based basis
as rounds 180–181, plus one new one — the index is only as
good as the file set it was built over. If the index was
built over a stale or wrong copy of the base (the v9.0.0
vs anchor duplicate the round-184 scope work found), the
detector excuses a child on a base body that is not the
deployed one. The caller that builds the index owns that
pin.

## Narrowing (round 190, record path)

The round-188 section above ended on the honest limit:
the record path could not carry a live index, so a
record-based sweep still flagged the PDG delegation.
Round 190 closes it with the record-schema decision
(shared with the access-control detector's V9 rule —
see `docs/detection-solidity-access-control-v1.md`):
a record carries its project files SERIALIZABLY as
`record.files: [{ filename, content }]`, and
`scanRecord` rebuilds the live index from them on every
scan (`fileIndexForRecord` in
`src/detection/sol-file-index.js`, built on
`fileIndexFromRecord`). A live in-process
`record.fileIndex` still wins when it arrives intact. A
record without `files` falls back to a single-file index
built from the record's OWN content, which cannot add a
cross-file base — so a bare record still analyzes
exactly one file. Caps are fail-closed, never fatal: at
most 200 files, each at most 1,000,000 characters,
8,000,000 in total; a malformed entry is skipped, an
over-cap set yields no index. The record's `filename`
must match its entry in `files` for import resolution
to find it (a siblings-only set cannot resolve the
child's own import — pinned by test). The detector
never mutates the caller's record (`runDetector`
defensive-copies it first, and index construction only
reads). No deferred cross-file execution is introduced:
the index is built synchronously inside the scan, from
data, and the detector analyzes exactly the file set it
was given. Pattern 35 pins it: the PDG delegation
suppresses through `record.files` via `runDetector`
(the real JSON round-trip), stays flagged without
`files`, and hostile `files` values fall back to
single-file analysis without crashing.

## Not modeled (pinned by tests)

- Whether the contract is actually upgradeable — the detector does
  not verify inheritance from `Initializable` / `UUPSUpgradeable` or
  the absence of a constructor. A function named `initialize` on a
  non-upgradeable contract is still flagged when it is unprotected:
  the name signals initialization semantics, and an unprotected
  function that (re)initializes state is a missing-authorization
  finding either way.
- `onlyInitializing` on `initialize()` itself IS counted as
  protection since round 180 (see "Narrowing (round 180,
  onlyInitializing)" above) — the round-109 pin that it was
  NOT counted is overturned on OZ semantics: a direct call
  always reverts, so there is no entry point to hide.
- Constructors on upgradeable contracts (a constructor that sets
  state in an upgradeable contract is a different class — the
  constructor runs once at deployment, not through the proxy).
- Cross-file bases (pin round 108): an `initialize()` inherited from
  a base in another file is not analyzed.
- Intent: a deliberately re-runnable initializer is a false positive
  by design, and the detector cannot tell intent.

A finding here is a candidate for manual review — the same posture as
every detector in this repo: a precise, evidence-backed signal, not a
verdict. Evidence carries the function, the contract, the modifiers
present, and a `notes` string.
