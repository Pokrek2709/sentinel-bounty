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

## Base-dispatcher bridge (round 174, uniswap-c1)

The cross-function tracking above stops at the file
boundary: a callee defined in a base contract in ANOTHER
file has no body here, so an entry that only forwards to
it looks effect-free. But Solidity's virtual dispatch
means that unseen base function MAY call back into this
contract's `override` functions — the template-method
pattern: a base dispatcher routing action codes to a
derived `_handleAction`. The bridge covers exactly that
shape, and only as a last resort:

- It runs ONLY when the entry has no reachable sensitive
  operation through its own body plus same-contract
  callees. It can only ADD a finding for a previously
  silent entry, never change an existing finding's
  operation.
- The entry must be a pure dispatcher: a body of exactly
  one expression statement that is a bare-identifier call
  to a function NOT defined in this contract
  (`_executeActionsWithoutUnlock(actions, params);`).
  A `return _getLocker();` is not a dispatcher — it
  forwards a value, not control — and a view/pure entry
  never bridges: it cannot call a state-changing
  override through the unseen call in compiling code.
  Known builtins and type conversions (`keccak256`,
  `uint256(x)`, ...) and file-level free functions never
  seed a bridge: they cannot dispatch into the contract.
- Every same-contract internal function declared
  `override` (the parser records `virtual`, `override`,
  and `mutability` on FunctionDefinition nodes since
  round 174) is seeded as reachable through the unseen
  base call at depth 2, and the normal same-contract BFS
  continues from each seed up to `MAX_CALL_DEPTH` (4).
  A public override is not a seed — it is an entry in
  its own right. Sender-binding does not flow through
  the unseen call, so a bridged callee's parameters are
  never sender-bound.
- A bridge hop carries `bridge: true` and `bridgeFrom`
  (the unseen callee name) instead of a fabricated call
  site, and the finding text says the base body is
  unseen: `modifyLiquiditiesWithoutUnlock calls
  _executeActionsWithoutUnlock at line 187 (a
  base-contract function whose body is not in this
  file); _handleAction overrides a base-contract
  function and may be reached from it through virtual
  dispatch`.
- A bridged finding names the earliest FUND-moving
  operation when one is reachable, else the earliest
  state write. The bridge is an over-approximation, so
  the finding leads with the drain shape: on
  PositionManager the earliest op by line is a `_mint`
  counter write (line 367), not the `_sweep` transfer
  (line 501) the C-1 flaw is about.

Result on `corpus/uniswap-c1/PositionManager.sol`:
`modifyLiquiditiesWithoutUnlock` is flagged on the
`currency.transfer` in `_sweep` (line 501), via
`_executeActionsWithoutUnlock` → `_handleAction` →
`_sweep`. The sibling entry `modifyLiquidities` is
flagged on the same operation — the same
dispatcher→sweep shape, and the PoolManager lock
gating that distinguishes the two lives in the base
contract / PoolManager, outside this file, so the
detector reports both as candidates (1 unknown finding
on the corpus file). `msgSender` (`return _getLocker();`)
is NOT flagged: the return-value and view exclusions
above exist for exactly this shape.

Round 176 verdict on the sibling (Foundry PoC
`~/workspace/bugbounty-defi/uniswap/poc-c1/test/PocR176.t.sol`,
4/4 pass, clean-state rerun 8/8 with the C-1 suite): **TRUE
POSITIVE**. Outside an unlock, any caller sweeps stranded
funds through `modifyLiquidities` (attacker 0 → 0.5 WETH,
PositionManager 0.5 → 0 WETH); the settlement check never
fires because `_sweep` creates no PoolManager delta. The
locked-context / hook path does NOT work through this entry
(`AlreadyUnlocked()`), so the finding is Medium, not higher,
and it is a second entry point to the C-1 root cause, not a
separate root cause. No suppression rule was added; the
finding draft is
`~/workspace/bugbounty-defi/uniswap/r176-finding-modifyLiquidities-DRAFT.md`
(DRAFT — not submitted; the C-1 submit decision is still
pending). The sibling paragraph above still says "both as
candidates (1 unknown finding)": that was the round-174
verdict; the round-176 verdict supersedes it — the unknown
is resolved, and the sibling is labelled
`uniswap-c1-modifyLiquidities` in `corpus/labels.json`.

Limits, pinned by tests: an entry that does anything
besides the single forward (a require, a second call)
never bridges; a callee in a base contract in the SAME
file is still unseen for function bodies (only state
variables resolve across same-file bases); a bridged
callee's self-keyed-write suppression cannot use
sender-binding through the unseen call; the bridge
cannot distinguish two dispatchers that differ only by
lock gating enforced outside the file
(`modifyLiquidities` vs `modifyLiquiditiesWithoutUnlock`).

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
- `onlyRecoverer` (round 163 — Lido `AssetRecoverer.recoverEther`).
- `require(<sender-check-helper>(...))` (round 163): a
  bool-returning internal helper whose BODY compares
  `msg.sender` with an address (the body is examined, not the
  name — a helper whose body never mentions `msg.sender` does
  not count). `require(!<helper>(...))` does NOT count: it
  demands the caller fail the check.
- `if (!<sender-check-helper>(...)) revert(...)` (round 163) —
  same helper set, same negated shape as the role call.
- `require(<recovered> == <expected>)` where `<recovered>` is a
  local assigned from `ecrecover(...)` in the same body (round
  163 — Lido `setAuthorizationWithSig`): the signature is
  checked against an expected authorizer. A bare
  `require(<recovered> != address(0))` does NOT count — it only
  proves the signature is well-formed, not whose it is. The
  assignment must be in the same body; an ecrecover in another
  function does not count.
- A bare call to a reverting auth helper, by name, when no
  definition of that name is visible in the file (round 163):
  `_checkAuthorized()` — defined in Lido's `OwnerManagerBase`
  in another file, so same-file resolution misses it. A visible
  same-file definition wins over the name: the helper is then
  judged by its body, never by its name. The name-based set is
  `REVERTING_AUTH_HELPERS_BY_NAME` in `sol-guards.js`, kept
  deliberately small (one entry) and documented like
  `ROLE_CALLS` — a name is admitted only when body resolution
  is architecturally impossible and the trade-off is written
  down. A bool-returning sender-check helper never joins this
  set: a bare call discards its return value and guards
  nothing.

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

## Narrowing (round 163, G-12)

Four code facts suppress an operation or a function. All are
op-level filters except R1, which is function-level; a finding fires
on the earliest REMAINING operation, if any — one finding per entry
function still holds.

- **R1 — one-shot initialization.** A function named `initialize`
  that can run at most once is the unprotected-initializer
  detector's domain, not this detector's: either it carries the
  OpenZeppelin `initializer` / `reinitializer` modifier (one-shot
  by construction), or its body requires a flag to be false
  (`require(!isInitialized, ...)`) and sets that flag to `true`.
  The name restriction is deliberate: a one-shot flag on a
  function NOT named `initialize` is outside the initializer
  detector's scope, so suppressing it here would lose all
  coverage of it. `onlyInitializing` is NOT one-shot for the
  entry and stays unguarded here. Suppresses 9 of the 44
  round-163 findings (all seven `initializer`-modifier
  functions plus Lido `LidoLend.initialize` and
  `IrmRouter.initialize`).
- **R2 — self-keyed state write.** A mapping write whose index
  contains `msg.sender` — any index position, directly, or
  through a callee parameter bound to `msg.sender` at the call
  site (transitive, first-call-site-wins, same binding rule as
  G-07) — touches only the caller's own slot. Applies to
  state writes only, never to fund calls. The write is
  suppressed only in its plain shape: a plain `=` assignment
  of a simple value (Identifier or Literal right-hand side),
  a `delete` of the slot, or an accumulation (`+=` / `-=`, or
  `=` with an arithmetic right-hand side) whose value derives
  only from paid ether (`msg.value`), the slot's own value,
  protocol state, and literals. An accumulation of a
  caller-chosen quantity (`+= amount`, `= <slot> + amount`,
  `++`) is NOT suppressed — that is the unprotected-mint-to-self
  shape, and a mint is exactly what this detector must keep
  flagging (coordinator second pass; see `isPaidOnlyValue` /
  `selfKeyedSuppressible`). One narrow exception: a call to the
  saturating-subtraction method on the slot read itself
  (`slot = slot.saturatingSub(x)`) can only lower the caller's
  own slot (the subtraction floors at zero) — the method NAME
  carries the guarantee, the same name-based trade-off the
  guard lists already accept. Any other call on the slot read
  (`slot.add(x)`) stays flagged. A bare decrement (`-= amount`)
  is NOT suppressed: decreasing your own slot is safe for a
  balance, but the same shape forgives your own debt, and the
  detector cannot tell the two apart — the withdrawal shape
  (decrease plus a payout to self) needs a payout-aware rule
  the detector does not have. Suppresses 6 of the 44 (Merkl
  `acceptConditions`, `setClaimRecipient` via
  `_setClaimRecipient`, Ethena `setDelegatedSigner` /
  `removeDelegatedSigner`, Lido `setAuthorization`,
  `setDelegate`), plus 5 Symbiotic FP-corpus patterns
  (`decreaseLimits`, `setReceiver`, `withdrawToAcquire`,
  `onRequestConsumed`, and the self-keyed writes in
  `requestRedeem`). Residual risk, stated plainly and narrowed
  by the second pass: the rule cannot tell WHAT the slot is.
  A direct assignment of a raw quantity
  (`balances[msg.sender] = amount` with an attacker-chosen
  amount) is syntactically identical to a benign self-service
  write and is still suppressed — no syntactic rule separates
  a quantity parameter from a choice parameter without type
  analysis. The accumulation shapes (`+= amount`,
  `= <slot> + amount`, `++`) stay flagged, so the mint blind
  spot is narrowed to direct assignment, not closed. The
  round-144 corpus doc named the mint shape as the reason not
  to narrow, and the trade is recorded there
  (`docs/fp-regression-corpus-v1.md`, round-163 section). No
  recall label covers the mint shape, so measured recall is
  unchanged; the blind spot is real and is a coordinator
  decision, not a hidden one.
- **R7 — self-funded entry.** A direct state write is
  suppressed when the entry body has a TOP-LEVEL unconditional
  `transferFrom` / `safeTransferFrom(msg.sender,
  address(this), ...)` statement — the caller paid for the
  effect (Morpho `supply` / `repay` / `supplyCollateral`
  credit `onBehalf` with shares bought with the caller's own
  tokens; a dispute stake buys the `disputer` slot). Fund
  calls are never suppressed by this rule: Morpho `liquidate`
  keeps its finding, re-pinned on the payout
  `safeTransfer(msg.sender, ...)`. Suppresses 4 of the 44
  directly; the four entries' findings re-appear pinned on the
  shared `_accrueInterest` write (see the residual list
  below).
- **R8 — empty-slot deployment fill.** A write `M[K] = V`
  inside `if (V == address(0))`, where V was loaded from the
  same slot `M[K]` earlier in the function and was just
  assigned a freshly deployed contract (`address(new X(...))`)
  inside the branch. The caller can only populate their own
  parameters' slot with an equivalent fresh deployment, never
  overwrite another entry or plant an arbitrary address.
  Suppresses 2 of the 44 (`IrmConfigFactory.getOrDeploy*`).

Deliberately NOT narrowed:

- A write whose VALUE is `msg.sender` (`owner = msg.sender`
  is the takeover shape — Ethernaut Fallback/Fallout stay
  caught on it).
- A write keyed by an unbound parameter (`cooldowns[owner]`,
  `creatorBalance[user]`) — the key is caller-chosen.
- A payment hidden inside an `if` (Merkl
  `increaseTokenBalance` pays only on the non-governor branch;
  the other branch is unverified).
- A fund call to `msg.sender` — paying in does not bound the
  payout (`SSVStaking.withdrawUnlocked`).
- The `_accrueInterest` write (`market[id].totalBorrowAssets
  += interest`, Lido `LidoLend.sol:695`): the interest is a
  deterministic function of stored state plus elapsed time, but
  proving that needs value-flow from the write back through the
  callee to `block.timestamp` — analysis this detector does
  not do. It is the residual's largest group (4 functions plus
  `accrueInterest` itself). A transient-lock rule for the
  `_hook` flag (`_hookInProgress = true` / `= false` in one
  body, Lido `LidoLend.sol:753`) was considered and NOT
  implemented: it would suppress exactly 1 finding and would
  not change the headline outcome.
- `createCampaign` / `signAndCreateCampaign` /
  `createCampaigns` (gated only by a `tx.origin` whitelist,
  which round 110 deliberately does not treat as a guard),
  `syncQuorumFrontier` (a monotonic ratchet from guardian
  heartbeats — too heuristic for 1 finding), the ERC4626
  `settle` / `fallbackExit` allowance checks (live in the
  OpenZeppelin base in another file, unverified in-record),
  `Erc4626ExitBook.placeExitRequest` (fresh request id; the
  caller must own shares and have approved them — no clean
  general rule).

Measured effect (118-file set, round 163): access-control
44 → 16 (target ≤12 missed by 4 — the `_accrueInterest`
re-pins plus the groups above). Total findings 81 → 53,
FP rate 1.49 → 0.98 per 100 invocations; every other
detector unchanged (unprotected-initializer still 2,
rounding 3, tx-origin 3, weak-randomness 1,
unchecked-erc20-transfer 5, rust-unchecked-arithmetic 23).
Recall unchanged: 80.0% overall (8/10), Solidity 85.7%
(6/7), Rust 66.7% (2/3), access-control 4/5.

## Narrowing (round 175, G-12)

Four code facts suppress an operation. All are op-level
filters; a finding fires on the earliest REMAINING operation,
if any — one finding per entry function still holds. The
round-175 re-run: access-control 16 → 12 (the round-154 gap
target is met), total findings 30 → 26, findings per 100
invocations 0.51 → 0.44; every other detector unchanged;
recall unchanged at 28/28.

- **R9a — allowance-gated keyed write.** A DIRECT state write
  keyed by a parameter P is suppressed when the entry (a)
  calls OpenZeppelin ERC4626 `_withdraw` /
  `_spendAllowance` naming P — the caller argument must
  denote the caller (`msg.sender`, a `_msgSender()` call,
  or a local assigned once from one of those; an entry
  parameter never denotes the caller) — (b) reverts unless
  a gate quantity stays within `balanceOf` / `maxWithdraw` /
  `maxRedeem` of P, and (c) the written value is exactly a
  gate quantity (`+= assets`) or derives only from time and
  protocol state (`cooldownEnd = block.timestamp +
  cooldownDuration`, where the clock and type conversions
  are allowed alongside the paid-only value set). The gate
  is name-based (the OZ function lives in another file —
  the same trade-off the guard lists already accept for
  `_checkAuthorized` and `saturatingSub`), and the balance
  calls are name-based the same way. A bare `_withdraw` /
  `_spendAllowance` call to a function DEFINED in this
  contract never counts as a gate — a visible body is judged
  by what it does (the FP-corpus fixtures for the two
  cooldown patterns used to stub `_withdraw` as an empty
  in-file function; the stubs were removed in round 175
  because they misrepresented the real code). Revert
  atomicity is what makes the gate sound for writes placed
  before the call in source order. A write crediting any
  other quantity (`+= amount` where `amount` is not a gate
  quantity) stays flagged — that is the mint shape, and the
  gate does not authorize it. One looseness, documented:
  the bound must cover at least one gate quantity, not
  necessarily the credited one — the `_withdraw`
  assets/shares pair moves together through the OZ
  conversion. Suppresses 2 of the 16 (Ethena
  `cooldownAssets`, `cooldownShares`).
- **R9b — gated aggregate decrement.** A `-=` decrement whose
  subtrahend is a local assigned exactly once from an
  external call on a STORED contract (`LIDO_LEND.withdraw
  (...)`) is suppressed when the function holding the write
  is gated on a parameter carrying an entry parameter (the
  gate is a `_spendAllowance` call, or a `super._withdraw`
  call in a `_withdraw` override; the hop into that function
  must pass the entry's gated parameter as the argument for
  the gate's parameter, checked literally at the immediate
  call site). The amount is whatever the stored protocol
  contract reports it did — protocol-determined, not
  caller-chosen — and the gate ties the action to the owner's
  authorized exit. The stored-target restriction is load
  bearing: a call on a caller-chosen target does NOT count
  (see the `_accrueInterest` rejection below). Suppresses
  the liquid leg of `LidoLendERC4626.fallbackExit` (the
  finding re-pins on the settle leg, so the 118-file count
  does not drop on this rule alone — but the rule is what
  lets the detector tell the two legs apart).
- **R7b — role-exempt conditional self-payment.** A write
  accumulating exactly the quantity Q of a conditional
  payment is suppressed when the entry body has a top-level
  `if (!<role-call>(msg.sender)) <payment>` — or the
  mirrored `if (<role-call>(msg.sender)) ... else <payment>`
  — where the payment is `transferFrom` /
  `safeTransferFrom(msg.sender, address(this), Q)`, and the
  write (`+= Q`, or `= <slot> + Q`, directly or through a
  one-hop setter whose call-site argument is `<slot> + Q`)
  sits after the `if`. Every path to the write either paid
  Q or holds the role; paying Q to credit someone with Q is
  a gift at the caller's own expense, and the role branch is
  trusted the same way the guard rule trusts the role call.
  A credit of any other quantity, a payment in the wrong
  branch, or a write before the `if` stays flagged.
  Suppresses 1 of the 16 (Merkl `increaseTokenBalance`).
- **R10 — transient restrictive lock.** A write to a bool
  state variable is suppressed when the flag is written
  exactly twice in the file — plain `= true` then `= false`,
  same function and block, only expression statements
  between them — and every read of the flag in the file is
  at negative polarity (under `!`, or compared equal to
  `false` / not-equal to `true`), and no assembly sits in a
  non-view / non-pure function or modifier anywhere in the
  file. Setting such a flag can only ever make a guarded
  action revert or skip; it can never enable an action or a
  grant. Note the change of mind from round 163: the
  round-163 note rejected a transient-lock rule as "1 finding,
  no headline change" — with R9a + R7b landing, that 1 finding
  is exactly the gap to the ≤12 target, and the polarity +
  assembly conjuncts are what make the rule sound rather
  than heuristic (a bare true/false pair without them would
  also suppress a flag that gates a grant). Suppresses 1 of
  the 16 (Lido `supplyCollateral`, the `_hookInProgress`
  flag).

Deliberately NOT narrowed (round 175 — additions to the
round-163 list; the `_hook` transient-lock entry and the
`settle` / `fallbackExit` allowance entries are revised,
not repeated):

- The `_accrueInterest` write, again — with the explicit
  data-flow trace this round required before any value-flow
  revival: `interest` is assigned from
  `market[id].totalBorrowAssets.wMulDown(borrowRate
  .wTaylorCompounded(elapsed))`, where `borrowRate` comes
  from `IIrm(marketParams.irm).borrowRate(marketParams,
  market[id])`. `marketParams` IS a caller-chosen parameter
  of the callee, and it reaches the write value twice — as
  the external-call TARGET (`marketParams.irm`) and as an
  argument. The counter-argument (the market id is a hash of
  the params, and every entry requires `market[id].lastUpdate
  != 0`, so a caller cannot smuggle in a foreign IRM for an
  existing market) needs two facts the detector cannot verify
  in-record: that `marketParams.id()` hashes the params, and
  that the existence require binds the params to the stored
  market. The strict proof therefore FAILS — a caller-chosen
  parameter does reach the value — so no accrual rule was
  implemented. The 5 findings (supply, repay, liquidate,
  accrueInterest, plus the `accrueInterest` entry itself)
  stay. A future rule would need either id-hash reasoning or
  a stored-target call classification applied to the IRM
  address, neither of which the detector has.
- `createCampaign` / `signAndCreateCampaign` /
  `createCampaigns` (3 findings): the `hasSigned` modifier
  reverts unless the caller is whitelisted or has signed —
  but the condition is a disjunction that also admits
  `tx.origin` (`userSignatureWhitelist[tx.origin]`,
  `userSignatures[tx.origin]`), so a caller who neither
  signed nor is whitelisted still passes when the tx
  originator did. Treating the modifier as a guard would
  bless tx.origin authorization. The token-pull checks in
  `_pullTokens` bound the damage (a campaign can only spend
  the creator's own or approved tokens), but they are
  allowance logic in a second internal call, not an access
  rule this detector can state. Stays. (Round 199 adds an
  identity-registry conjunction guard to `sol-guards.js` —
  an if-revert whose every conjunct is a negative registry
  check keyed by `msg.sender`, `whitelist[msg.sender] == 0`
  / `signatures[msg.sender] != hash` — but a `tx.origin`
  conjunct breaks the shape, so `hasSigned` stays flagged
  by design and the tx-origin detector keeps flagging the
  modifier.)
- `syncQuorumFrontier` (1 finding): the write raises a
  stored frontier only to the quorum-th largest guardian
  heartbeat — a monotonic ratchet. Proving that needs
  semantic reasoning about the sort + quorum order statistic
  (`Arrays.sort(timestamps)[n - quorum]`), not a syntactic
  rule. Stays.
- `settle` / `fallbackExit` settle leg (2 findings): the
  decrement `_managedSupplyShares -= settledSupplyShares`
  is bounded by the owner's shares (`shares >
  balanceOf(owner)` reverts; `_spendAllowance` + `_burn`
  enforce the allowance), but the decremented amount is a
  difference of two protocol-computed locals
  (`settlingSupplyShares - remainingSupplyShares`, via
  `_settlementSupplyShares` / `_settleBorrower` /
  `_settle` and a loop invariant `remaining <= settling`)
  — proving the bound needs inter-procedural value-flow
  through those callees plus the loop invariant, which the
  detector does not do. The liquid leg of `fallbackExit` IS
  suppressed (R9b: its subtrahend is a direct stored-call
  result); the settle legs stay. Stays.
- `Erc4626ExitBook.placeExitRequest` (1 finding): the write
  `vaultOf[id] = vault` stores the vault for a FRESH request
  id, and the caller must hold and have approved the backing
  shares (`vault.allowance(msg.sender, address(this))` and
  `vault.balanceOf(msg.sender)` checks). The freshness is the
  whole ballgame, and it lives in `_createRequest` in
  `ExitBookBase`, another file — the detector cannot prove
  the returned id is fresh (a callee could echo an input),
  and the "key assigned from a call return" shape is unsound
  in general. Stays.
- `SSVStaking.withdrawUnlocked` (1 finding): the payout
  `token.transfer(msg.sender, amount)` pays the caller's own
  unfrozen balance — `amount` is computed by
  `calculateTotalUnfrozenBalance`, which sums only
  `withdrawalRequests[msg.sender]` past their unlock time
  and pops them. Proving that needs inter-procedural
  value-flow into that callee (and its mutation of the
  caller's own requests), which the detector does not do.
  A fund call to `msg.sender` stays flagged by design.
  Stays.

## Narrowing (round 177, OP Stack guards)

The round-177 Coinbase/Base bridge audit (OP Stack
Bedrock `op-contracts/v9.0.0`, 9 files, 117 invocations)
raised 10 findings; 3 were the same repeated miss — a
guard the detector could not see because its definition
lives in a base contract in another file. Both narrowings
reuse the round-163 name-based trade-off, with the same
discipline: the name joins only when no visible
definition exists, so a visible body is judged by what
it does, never overruled by its name.

- **`onlyOtherBridge` joins `ACCESS_MODIFIERS`** (the
  OP Stack messenger-auth modifier). Its body —
  `require(msg.sender == address(messenger) &&
  messenger.xDomainMessageSender() == address(otherBridge))`
  — lives in `StandardBridge` / `ERC721Bridge` in another
  file, so same-file resolution never sees it. The name
  asserts a single authorized caller (the bridge on the
  other chain, relayed through the messenger), on the
  same basis as `onlyRecoverer` (round 163). Closes 1
  finding: `L1ERC721Bridge.finalizeBridgeERC721`
  (`finalizeBridgeERC721` carries `onlyOtherBridge` at
  `L1ERC721Bridge.sol:97`; the modifier body was verified
  at `ERC721Bridge.sol:64-70`). The allow-list stays
  explicit, not a prefix rule — `onlyAfter` (a time lock)
  is still not a guard, pinned by test.
- **The `_assertOnly*` ProxyAdmin asserts join
  `REVERTING_AUTH_HELPERS_BY_NAME`**:
  `_assertOnlyProxyAdminOwner`,
  `_assertOnlyProxyAdmin`,
  `_assertOnlyProxyAdminOrProxyAdminOwner` — the OP Stack
  `ProxyAdminOwnedBase` asserts, each reverting unless
  `msg.sender` is the proxy admin, its owner, or either
  (verified at `ProxyAdminOwnedBase.sol:89-106`,
  `op-contracts/v9.0.0`). A bare-statement call to one
  counts as a guard through `bodyAuthCallGuard` (every
  path), exactly like `_checkAuthorized` (round 163).
  Closes 2 findings:
  `OptimismPortal2.migrateToSharedDisputeGame`
  (`_assertOnlyProxyAdminOwner()` at
  `OptimismPortal2.sol:540`) and
  `SystemConfig.setFeature`
  (`_assertOnlyProxyAdminOrProxyAdminOwner()` at
  `SystemConfig.sol:534`). Pinned by tests: all three
  names guard when undefined in-file; a visible empty
  in-file definition guards nothing; a visible definition
  whose body checks `msg.sender` guards through its own
  body; a call inside an `if` with no `else` guards
  nothing (the else path skips it).
- **Measured effect:** recall unchanged at 29/29 (100%);
  FP sweep unchanged at 26 (access-control still 12 —
  the FP corpus holds no `_assertOnly*` /
  `onlyOtherBridge` case, so the narrowings move no
  corpus finding); the round-177 sweep drops 10 → 7
  findings on the same 117 invocations, closing exactly
  the 3 targeted ids and nothing else.

Deliberately NOT narrowed (round 177): the
`tx.origin == Constants.ESTIMATION_ADDRESS` finding
(`OptimismPortal2.finalizeWithdrawalTransactionExternalProof`,
`:635`) stays. The comparison sits in a revert-only
branch — `if (!success && tx.origin ==
Constants.ESTIMATION_ADDRESS) revert
OptimismPortal_GasEstimation();` — a gas-estimation
signal that grants no privilege. Exempting it needs
branch-effect analysis (the comparison must be proven
to gate only a revert, never an authorization), which
the tx.origin detector does not do; see
`docs/detection-solidity-tx-origin-v1.md`. The other 6
remaining round-177 findings are permissionless-by-design
entries (`proveWithdrawalTransaction`,
`finalizeWithdrawalTransaction`,
`finalizeWithdrawalTransactionExternalProof`,
`deleteProvenWithdrawal`, `initiateWithdrawal`) and one
precision-loss invariant check
(`_setResourceConfig`, where the division-before-multiplication
sits inside a `require(... == maxResourceLimit)`), all
dismissed by manual review with file:line pins in the
round-177 audit doc — none of them is a detector miss
of a guard, so no rule was built for them.

## Narrowing (round 178, onlyEOA)

The round-178 Coinbase/Base bridge audit (the 5 inherited
base files at `op-contracts/v9.0.0`, 65 invocations)
raised 7 findings; 1 was the same repeated miss class
as round 177 — a guard the detector could not see
because its definition lives in a library in another
file. The narrowing reuses the round-163 name-based
trade-off, with the same discipline: the name joins
only when no visible definition exists for the
`_assertOnly*` helpers; for the modifier allow-list
the name itself is the guard, as for every other
entry in it.

- **`onlyEOA` joins `ACCESS_MODIFIERS`** (the OP Stack
  EOA-only modifier). Its body —
  `require(EOA.isSenderEOA(), "StandardBridge: function
  can only be called from an EOA")` — lives in
  `StandardBridge` at `:105-108`, and `EOA.isSenderEOA()`
  itself lives in `libraries/EOA.sol:15-45` (same tag):
  it returns true iff `msg.sender == tx.origin`, or the
  sender is an EIP-7702 delegated EOA (23-byte code
  starting `0xEF0100`). So `onlyEOA` is a caller-class
  restriction (EOAs only), not authorization to a single
  party — any EOA passes it, on the same basis the list
  already accepts `onlyWhitelisted` (any whitelisted
  party passes). Closes 1 finding:
  `StandardBridge.bridgeERC20` (`bridgeERC20` carries
  `onlyEOA` at `StandardBridge.sol:194`; the finding is
  a false positive because the deposit is caller-funded
  — tokens are pulled from `msg.sender` — so the
  funding, not the modifier alone, is what makes it
  safe). Residual risk, stated plainly: an
  `onlyEOA`-guarded sensitive function with no other
  binding (no caller funding, no ownership check) would
  be missed the same way a broad-whitelist function is.
  Note the tx.origin interplay: the EOA check itself
  compares `msg.sender == tx.origin`, but it lives in
  another file, so the tx.origin detector (which scans
  only the record's file) never sees it — a function
  guarded only by `onlyEOA` is silent in both
  detectors.
- **Measured effect:** recall unchanged at 29/29 (100%);
  the round-178 sweep drops 7 → 4 (see below); the
  round-177 sweep drops 7 → 6, closing exactly the
  revert-only `tx.origin` finding at
  `OptimismPortal2.sol:635` (the round-178 tx.origin
  narrowing, not this one — the two narrowings land in
  the same round and their effects are reported
  separately in the round report).

Deliberately NOT narrowed (round 178):
`StandardBridge.bridgeERC20To` (`:217`) carries NO
`onlyEOA` and no other guard — it forwards to
`_initiateBridgeERC20`, which pulls from `msg.sender`
and writes the `deposits` mapping — so adding `onlyEOA`
cannot close it. It is permissionless by design (anyone
may deposit their own tokens to any recipient) and
stays flagged, like `sendMessage` / `relayMessage`
(`CrossDomainMessenger.sol:178`, `:209`) in the same
audit. No caller-funded-entry rule was built for it:
the existing R7 self-funded rule needs a top-level
unconditional `transferFrom` in the ENTRY body, and
here the pull lives in the callee — extending R7 across
the call would need the same cross-function value
reasoning the detector does not do (see "Follow-ups
after G-22" in `docs/detection-gap-plan-v1.md`).
**Closed in round 181** by the R7-cross rule below
(the cross-call pull now closes it — see pattern 32 in
`docs/fp-regression-corpus-v1.md`).

## Narrowing (round 181, value-flow)

The round-181 design round (no new audit target): the
118-file FP set still held 12 access-control findings
needing inter-procedural value reasoning, and the
round-178/180 audits had left three guard shapes the
detector could not see (a branch-chain sender gate, a
registry-lookup gate, a one-shot writer) plus the
cross-call self-funded shape above. The round builds a
shared value-flow analysis
(`src/detection/sol-value-flow.js`, see
`docs/solidity-value-flow-v1.md`) — a three-valued
taint (CONSTANT / STATE / TAINTED) proving whether a
value derives only from protocol state plus the chain
clock, never from caller-chosen input — and wires six
narrowings off it:

- **V3 — a state-derived plain write is not a finding.**
  A plain `=` write whose value is STATE-derived by
  value-flow and whose keys are clean or own-slot
  (`msg.sender` as a key selects only the caller's own
  slot) is suppressed. The bar is STATE, not merely "not
  tainted": a literal value (`totalSupply = 1`,
  `locked = true`) is a fixed value the caller triggers
  at will, so it stays flagged. `+=` / `-=` / `++` /
  `--` / `delete` are excluded (an accumulation rewrites
  the slot's own value). A stored read under a
  CALLER-CHOSEN key stays tainted — the bar that keeps
  `amount = balances[victim]` flagged. Closes 1
  finding in the FP set:
  `GuardianSignals.syncQuorumFrontier` (the guardian
  set is stored state, not a caller parameter — the
  design note that said otherwise was corrected by the
  sweep; see `docs/solidity-value-flow-v1.md`).
- **V4 — a gated `-=` with a protocol-derived subtrahend.**
  The round-175 R9b leg generalized: the subtrahend is
  protocol-derived by value-flow, not only a stored-call
  result. The gate requirement is KEPT (a
  protocol-derived subtrahend alone does not make the
  decrement safe — a caller-chosen key could still drain
  a victim's slot). The bar is STATE: a subtrahend of
  `1` (an internal call returning a literal) stays
  flagged. Closes 0 findings in the FP set (the
  `_accrueInterest` shape is tainted, not
  protocol-derived — a parameter reaches the value as
  the call target AND as an argument).
- **V6 — a state-derived fund call to `msg.sender` is not
  a finding.** A fund call paying bare `msg.sender` an
  amount that is STATE-derived by value-flow is
  suppressed: the caller is paid exactly what the
  protocol computed for them. The bar is STATE: a fixed
  literal amount stays flagged. The recipient must be
  bare `msg.sender` (a sender-bound parameter as
  recipient is not recognized). Closes 1 finding in the
  FP set: `SSVStaking.withdrawUnlocked` (the amount
  derives from a no-arg storage load plus the caller own
  slot and `block.timestamp` — closing it required the
  no-arg-call rule in the value-flow module, which the
  first sweep exposed as missing).
- **Branch-chain guard (pattern 29).** The body's first
  EFFECTIVE statement is an if / else-if chain where every
  test is `msg.sender == <X>` and the final else reverts.
  Leading variable declarations WITHOUT an initializer are
  skipped (they write no state and call nothing — the real
  Agglayer GER `updateExitRoot` carries two before the
  chain; the first version of this guard required the chain
  to be the first statement and left the real finding flagged
  until the r180 sweep exposed it). A declaration WITH an
  initializer is NOT skipped. X must be a literal, a bare
  identifier, or a member access rooted at one — never
  `msg.sender` or `tx.origin` itself, never a parameter,
  never a local derived from a parameter. Closes the Agglayer
  GER `updateExitRoot` finding (pattern 29).
- **Registry-lookup guard (pattern 30).** A local loaded
  from a registry mapping keyed by `msg.sender`, then an
  `if (<local> == 0) revert` check, then the local used
  as a mapping key. The key must be exactly `msg.sender`
  (a caller-chosen key would let the caller pick any
  entry). Closes the Agglayer Manager
  `onSequenceBatches` finding (pattern 30).
- **R7-cross — a self-funded write across a call
  (F-03).** A state write in a callee, dominated by a
  pull from a sender-bound parameter in the same callee:
  the entry forwards `msg.sender` as `_from`, and the
  callee pulls (`safeTransferFrom(_from, address(this),
  ...)` or `burn(_from, ...)`) before the write, in the
  same branch. The pull must dominate the op (a
  structural dominance check over the statement tree —
  a pull in one branch does not cover an op in the other
  branch or after the if). The amount correspondence is
  NOT verified (the same limitation as R7). Closes the
  `StandardBridge.bridgeERC20To` finding (pattern 32).

The one-shot-writer rule (pattern 31) and the
`super.initialize()` delegation (pattern 33) land in
their own detectors' docs (cross-function reentrancy,
unprotected initializer).

- **Measured effect:** recall unchanged at 29/29 (100%);
  the 118-file FP sweep drops 26 → 24 (access-control
  12 → 10, FP rate 0.44 → 0.41 per 100 invocations),
  with ZERO new findings. The ten remaining
  access-control findings are all deliberately open
  (see `docs/fp-regression-corpus-v1.md`): the three
  Merkl `createCampaign` entries (their `hasSigned`
  guard admits `tx.origin`), the four LidoLend entries
  (`supply` / `repay` / `liquidate` / `accrueInterest`,
  all re-pins of `_accrueInterest` — a parameter reaches
  the borrow rate as the call target AND as an argument),
  `settle` / `fallbackExit` (a parameter reaches the
  subtrahend; the bound needs a loop invariant the
  analysis does not prove), and `placeExitRequest` (the
  freshness id lives in `_createRequest` in another
  file).

Deliberately NOT narrowed (round 181): a stored read
under a caller-chosen key (the `_accrueInterest` /
`syncQuorumFrontier`-as-designed shape) — a looser bar
would also close `amount = balances[victim]`, a real
hole. A fund call paying a sender-bound PARAMETER (not
bare `msg.sender`) — the recipient is not recognized as
the caller. A pull in the ENTRY with the op in the
callee — R7-cross only covers a pull in the op's own
function. Round 188 closes the second and third items
(V8 and R7-entry, below). The first item stays open:
`_accrueInterest`'s value reaches the borrow rate
through a caller-chosen market id AND a caller-chosen
IRM address, so the strict proof fails. The
hash-commitment chain that would close it —
`MarketParamsLib.id()` is `keccak256` over all five
market fields including the IRM, `_createMarket` binds
`idToMarketParams[id]` under `onlyOwner` and requires
`lastUpdate == 0`, and every entry requires
`market[id].lastUpdate != 0` before `_accrueInterest` —
needs cross-file `id()` resolution the detector does
not do (pattern 39 in `docs/fp-regression-corpus-v1.md`).

## Narrowing (round 188, F-01: loop invariant + bound reasoning)

The round-181 analysis deliberately did not model loop
invariants ("a bound that needs one is out of scope and
the trace reports tainted, which is the honest answer").
Round 188 proves one, narrowly, for the Lido
`settle` / `fallbackExit` shape, and closes the two
deferred r181 items. The loop proof lives in a new
module, `src/detection/sol-loop-invariant.js`, and
changes no taint semantics (CONSTANT / STATE / TAINTED
mean exactly what `sol-value-flow.js` says):

- **V7 — a loop-bounded settlement decrement is not a
  finding.** A `-=` state write whose subtrahend is
  `B - R` (or a local assigned exactly once as that
  difference), proved by seven conjuncts, all of which
  must hold: (1) the subtrahend shape; (2) the loop
  invariant `R <= B` — `R` is initialized exactly once
  as `R = B` before the loop, and every other assignment
  to `R` is a checked `-=` inside a loop body that ends
  before the write, so checked arithmetic (pragma
  implies Solidity >= 0.8.0, no `unchecked` decrement)
  keeps `0 <= R <= B` and the subtrahend in `[0, B]`;
  (3) the pragma gate; (4) the budget depends on
  exactly one entry parameter plus protocol state —
  proved STRUCTURALLY, not by taint, because the shared
  fixpoint is flow-insensitive (a later assignment joins
  into an earlier read, which is what makes the
  `fallbackExit` budget read tainted: `shares` is
  reassigned from `sharesBurned`, which is accumulated
  after the budget call — the structural check follows
  only definitions that can reach the read: textually
  before it, or loop-carried); (5) no caller-chosen key
  in the budget's definition closure (the
  `balances[victim]` hole, checked by taint); (6) the
  bounding parameter is bounded by the owner's balance
  (`P <= balanceOf(owner)` / `maxWithdraw` /
  `maxRedeem`); (7) the function burns from the same
  owner (`_burn(owner, ...)` to an inherited function)
  and spends that owner's allowance. Pinned limits: the
  burn amount is not shown to equal the settled amount
  (the same amount-correspondence limitation as R7 /
  R7-cross); direct ops only; `-=` only; a pure-state
  budget (no bounding parameter) is out of scope. The
  proof returns the first failed conjunct as its reason,
  so a close that does not happen is auditable. Closes
  2 findings in the FP set: `LidoLendERC4626.settle`
  and `fallbackExit` (pattern 36).
- **V8 — a state-derived fund call to a sender-bound
  parameter is not a finding.** The V6 bar with the
  recipient extended: a fund call paying an amount that
  is STATE-derived to a parameter bound to `msg.sender`
  at the call site that reached the op's function, or to
  a local assigned exactly once from `msg.sender` /
  `_msgSender()` in that function. A bare entry parameter
  is NOT sender-bound (it is caller-chosen), so a payout
  to one stays flagged, and a caller-chosen amount stays
  flagged. Closes 0 findings in the FP set (no live
  instance); pattern 37 pins the rule.
- **R7-entry — a pull in the entry covering an
  accumulation in the callee is not a finding.** The
  missing third combination of the self-funded rules: an
  unconditional top-level pull in the ENTRY (from
  `msg.sender` or a caller-denoting local, into
  `address(this)` or a burn) dominating the call site to
  the first hop, and the op in the callee is an
  accumulation (`+=`) of a parameter of the callee — the
  callee does the crediting. A plain store (`=` of a
  parameter the entry computed, e.g. the round-175
  one-hop setter `_setBalance(user, balances[user] +
  amount)`) is NOT covered: a store can destroy the
  slot's previous value, and that shape is R7b's
  territory, gated on a role-exempt payment. The amount
  correspondence is NOT verified (the same limitation as
  R7 / R7-cross). Closes 0 findings in the FP set (no
  live instance); pattern 38 pins the rule.

- **Measured effect:** recall unchanged at 35/35 (100%);
  the 118-file FP sweep drops 24 → 22 (access-control
  10 → 8, FP rate 0.37 → 0.34 per 100 invocations),
  with ZERO new findings. The eight remaining
  access-control findings are the three Merkl
  `createCampaign` entries (deliberately open), the four
  LidoLend `_accrueInterest` re-pins (pattern 39, known
  limitation — see above), and `placeExitRequest`
  (cross-file freshness, Worker A).

Deliberately NOT narrowed (round 188): the
`_accrueInterest` hash-commitment proof (see above) —
it needs cross-file resolution of
`MarketParamsLib.id()`, and the detector does not do
cross-file value reasoning. A `=` store in a callee
after an entry pull — R7-entry covers `+=` only (the
round-175 setter pin). A pure-state budget with no
bounding parameter — V7 needs a parameter to tie to a
balance bound. A loop decrement inside `unchecked`, or
a remainder reassigned outside the loop — the invariant
is not provable, so the finding stands.

## Narrowing (round 190, F-01: fresh-key rule)

The round-188 report left `placeExitRequest` open with
the value-flow proof done but no rule consuming it: the
request id traces STATE through `_createRequest` (base)
→ `add` (library) → `++self.nextId`, but the written
VALUE (`vault`, a caller-chosen parameter) is tainted,
so V3 cannot close it. Round 190 adds the rule that
closes it — V9 — on the key side instead of the value
side: a write under a protocol-fresh key can only create
a new slot, never overwrite another user's entry.

- **V9 — a plain `=` write under a protocol-fresh key
  is not a finding.** Five checks, all of which must
  hold (any failure leaves the finding in place — fail
  closed): (1) the lvalue root is a MAPPING state
  variable, and every computed key is a plain identifier
  (an array root is NOT covered: a fresh index into a
  pre-populated array can overwrite an existing
  element); (2) the key is proven fresh — it is not a
  parameter of the function holding the write; exactly
  one assignment defines it there, whose right-hand side
  is a call (or directly `++counter`); every return
  expression of every callee on the chain is an increment
  of a stored counter, or a call to another provably
  fresh function (depth bounded at 4, cycle-guarded;
  callee resolution goes through the file index, so
  base / library / `super` / qualified calls resolve
  across files, and across files in one record via the
  record schema below); a stored counter is a state
  variable, or a `<storage param>.field` / `<state
  struct var>.field` member — a memory copy is not one
  (the parser records the `storage` location); (3)
  every counter the key can come from is monotonic
  across the WHOLE indexed file set: every write to it
  is an increment by exactly one (`++`, `+= 1`,
  `= x + 1`) in checked code — any other write (`=`,
  `-=`, `--`, `delete`, any write inside `unchecked`)
  disqualifies; (4) the value-flow cross-check: the key
  traces STATE through the same machinery V3 uses
  (`traceValue` with the file index), so the structural
  proof and the taint proof must agree; (5) no other use
  of the same mapping under the same key in the function
  holding the write — a read (or a second write) of
  `mapping[key]` besides the op itself means the slot
  may already exist (the read-then-write guard).
  Deliberate limits: a key minted in a different
  function than the holder is not followed; a
  caller-chosen inner key under a fresh outer key
  (`m[fresh][caller]`) is not covered — all keys must be
  fresh; the rule judges only that the slot is new, not
  what the written value MEANS (a fresh slot that confers
  privilege by design is the contract's business logic,
  not an access-control hole this detector can see); the
  proof is relative to the indexed file set (a counter
  write in a file outside the index is unseen, exactly
  like every other cross-file reasoning in this
  detector). Closes 1 finding in the FP set:
  `Erc4626ExitBook.placeExitRequest` (pattern 34) —
  in the bundled FP sweep it closes too (the harness
  bundles sibling files for this detector since round
  190); a bare record still yields exactly the
  `placeExitRequest` finding.

- **Record schema (round 190, F-01): how a live index
  reaches a detector.** A record carries its project
  files SERIALIZABLY as `record.files: [{ filename,
  content }]`; `scanRecord` rebuilds the live index
  from them on every scan (`fileIndexForRecord` in
  `src/detection/sol-file-index.js`, built on the
  round-190 `fileIndexFromRecord` helper). A live
  in-process `record.fileIndex` still wins when it
  arrives intact. A record without `files` falls back to
  a single-file index built from the record's OWN
  content — data the record already carries, so a
  self-contained single file (base and library in the
  same file, flattened sources) resolves its own
  cross-contract shapes. Caps are fail-closed, never
  fatal: at most 200 files, each at most 1,000,000
  characters, 8,000,000 in total; a malformed entry is
  skipped, an over-cap set yields no index (the
  detector then runs single-file, exactly as before).
  The record's `filename` must match its entry in
  `files` for import resolution to find it. The
  detector never mutates the caller's record
  (`runDetector` defensive-copies it first, and index
  construction only reads). No deferred cross-file
  execution is introduced: the index is built
  synchronously inside the scan, from data, and the
  detector analyzes exactly the file set it was given.
  V9 and V10 are the access-control rules that consume
  the index — V3 / V4 / V6 / V8 keep their round-188
  behavior exactly, with no file index passed to their
  traces.

- **V10 — a `=`, `+=`, or `-=` write under a hash-bound
  id with a bound value is not a finding.** The LidoLend
  `_accrueInterest` shape. The entry hashes its whole
  struct parameter into a local id
  (`MarketParamsLib.id()`, assembly `keccak256` over 5
  fields, 160 bytes), requires the id's slot non-empty
  before the first call toward the op, and a single
  onlyOwner creation function binds the id under an
  empty-slot require and writes the binding map
  (`idToMarketParams`); the module
  (`src/detection/sol-hash-commitment.js`) proves H1–H4
  and the detector additionally proves the written value
  traces STATE with the bound parameter and id seeded as
  protocol state, and every computed key of the written
  slot is the bound id or traces STATE with the same
  seeds — the LidoLend `position[id][feeRecipient]`
  shape, where the inner key is the owner-set fee
  recipient, a protocol-owned state variable. A key
  derived from caller input traces TAINTED and fails
  closed. Hardening, pinned by tests: the id must be
  assigned exactly once in the entry and the hashed
  parameter must never be reassigned there — a later
  reassignment could swap the bound id for a
  caller-chosen one between the guard and the call.
  Round 203 closes the two coverage gaps left here:
  `-=` writes take the same bound-value proof on the
  subtrahend (checked arithmetic reverts an underflow),
  and a write directly in the entry (no hop) proves H2
  against the write's own position, with H4 accepting a
  direct entry writer that computes the id through the
  same hash behind its own slot guard; H4 also now sees
  compound and `delete` guard-field writes (only `=`,
  `+=`, `++` are legitimate — `-=`, `--`, and `delete`
  can zero the slot and reopen it, so they fail closed).
  Deliberate limits: the
  creation-guard predicate is the detector's own guard
  check (a wiring bug where the adapter returned the
  guard object instead of its `guarded` boolean made
  every creation look guarded — caught by the negative
  test, fixed in this round); the trace is
  flow-insensitive, so a state variable written from
  caller input earlier in the same call still reads
  STATE (the same residual as V3/V6). Measured: the
  four LidoLend findings close on the complete
  `r145-clones/lend` tree (0 findings) and through the
  CLI record path; they still flag in the 118-file sweep
  because its Lido bundle lacks `src/interfaces/`, so
  `id()` resolution fails closed there. The corpus
  fixture 39 honestly still fails the module's proof —
  it reproduces the hash but omits the guard and the
  creation — so it stays a known limitation.

- **Measured effect:** recall unchanged at 35/35 (100%,
  2x); the 118-file FP sweep moves 22 → 21 findings
  (access-control 8 → 7, 0.32 per 100 invocations), with
  ZERO new findings — the after-set is a strict subset of
  the before-set, exactly the `placeExitRequest` finding
  removed. The sweep is bundled since this round (see
  `scripts/measure-fp.cjs`): the two index-consuming
  detectors receive the target's `files`, the rest run
  single-file as before. The four LidoLend findings stay
  in the sweep (see V10 above); the three Merkl
  `createCampaign` findings stay deliberately open.
  Pattern 34 flips to suppressed in the FP corpus (the
  fixture is self-contained: base and library in the same
  file, so the single-file index resolves it).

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
