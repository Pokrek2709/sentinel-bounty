// Solidity access-control detector (Phase 5, round 109):
// flags an external/public function that performs a
// sensitive operation with no access control at all — no
// onlyOwner/role modifier, no require(msg.sender == ...)
// check, no if-revert guard on msg.sender. The guard
// rule lives in sol-guards.js (shared with the
// unprotected-initializer detector); this file owns the
// "sensitive operation" half.
// CWE-862 (Missing Authorization), not CWE-284: the flaw
// is the complete absence of an authorization check
// before a sensitive operation. CWE-284 (Improper Access
// Control) is the broader parent — it covers a check
// that exists but is wrong or incomplete (a tx.origin
// check is round 110 territory, not this detector).
//
// A sensitive operation is, per the approved round-109
// scope:
//   - a write to a state variable (assignment, update,
//     delete), or
//   - an external fund-moving call (.call / .transfer /
//     .send on any receiver except `address(this)` — a
//     call to the contract itself moves value to itself,
//     never out of it; round 144), or
//   - a selfdestruct call, or
//   - a delegatecall (arbitrary code in this contract's
//     context — the SWC-112 shape; the call itself moves
//     no funds, but an unprotected delegatecall is the
//     canonical "unprotected sensitive function").
// Visibility is a filter, not a detail: only external /
// public functions are flagged (an internal / private
// function cannot be called by anyone directly, and a
// function with no visibility qualifier is internal by
// the language default). Constructors, receive, and
// fallback are not analyzed; interface functions without
// bodies are skipped.
//
// CROSS-FUNCTION TRACKING (round 158, G-07): the
// sensitive operation need not sit in the entry body
// itself. When an entry function calls an internal
// function defined in the SAME contract (bare-identifier
// call, e.g. `_sweep(...)`), the callee body counts as
// part of the entry for state writes and fund calls,
// bounded to MAX_CALL_DEPTH hops with a visited set so
// a call cycle (A calls B, B calls A) terminates. The
// guard check still runs on the entry alone — a guard
// in a callee, or a guarded callee, never guards the
// entry. One finding per entry function, named for the
// entry; each indirect catch pins the hop chain it
// followed (call-site line per hop, callee name, and
// the operation line inside the callee) in the notes,
// the proof of concept, and the evidence operation
// (`via` + `inFunction`). Limits, pinned: same-contract
// callees only (no inherited / base-contract function,
// no `this.foo()` external self-call, no library or
// external-contract call — an unknown callee name is
// ignored, never an error); a state write inside a
// callee is judged with the callee's own scope, so a
// callee parameter shadowing a state variable still
// shadows it there. A direct operation keeps its old
// finding-id semantics (opKey + line + column); an
// indirect operation prefixes the entry name into the
// id key, so two entries sharing one callee never
// collide on one id.
//
// NARROWING (round 163, G-12): four code facts
// suppress an operation or a function, all pinned by
// tests and by the 118-file re-run —
//   (a) one-shot initialization: a function named
//     `initialize` carrying the `initializer` /
//     `reinitializer` modifier, or requiring a flag to
//     be false and setting it true, belongs to the
//     unprotected-initializer detector, not this one;
//   (b) a self-keyed state write: a mapping write whose
//     index is `msg.sender` (directly, or through a
//     callee parameter bound to `msg.sender` at the
//     call site) touches only the caller's own slot —
//     AND whose shape is a plain assignment of a simple
//     value (`x[msg.sender] = <identifier|literal>`), a
//     `delete` of the slot, or an accumulation whose
//     value derives only from paid ether, the slot's own
//     value, protocol state, and literals (e.g.
//     `contributions[msg.sender] += msg.value`,
//     `balances[msg.sender] += 1`). An accumulation of a
//     caller-chosen quantity (`+= amount`,
//     `= <slot> + amount`, `++`) is NOT suppressed: that
//     is the unprotected-mint-to-self shape, and a mint
//     is exactly what this detector must keep flagging.
//     Residual, pinned: a direct assignment of a raw
//     quantity (`balances[msg.sender] = amount`) is still
//     suppressed — no syntactic rule separates a quantity
//     parameter from a choice parameter without type
//     analysis, and all six clean-set R2 cases use a
//     simple value. The mint blind spot is therefore
//     narrowed to direct assignment, not closed. A
//     decrement (`-= amount`) is NOT suppressed either:
//     decreasing your own slot is safe for a balance, but
//     the same shape forgives your own debt, and the
//     detector cannot tell the two apart — the withdrawal
//     shape (decrease plus a payout to self) needs a
//     payout-aware rule the detector does not have.
//   (c) a direct state write in a self-funded entry: a
//     top-level unconditional `transferFrom` /
//     `safeTransferFrom(msg.sender, address(this), ...)`
//     means the caller paid for the effect (fund calls
//     are never suppressed by this rule);
//   (d) an empty-slot deployment fill: a write into a
//     mapping slot just checked empty, storing a freshly
//     deployed contract built from the call's own
//     parameters.
// What is deliberately NOT narrowed: a write whose
// VALUE is `msg.sender` (`owner = msg.sender` is the
// takeover shape); a write keyed by an unbound parameter
// (`cooldowns[owner]`); a payment hidden inside an `if`
// (the non-paying branch is unverified); a fund call to
// `msg.sender` (paying in does not bound the payout).
//
// NARROWING (round 175, G-12): four more code facts
// suppress an operation, all pinned by tests and by the
// 118-file re-run (access-control 16 → 12, the round-154
// gap target met; recall unchanged at 28/28) —
//   (e) R9a, an allowance-gated keyed write: a direct
//     write keyed by a parameter P is suppressed when
//     the entry calls OpenZeppelin ERC4626 `_withdraw` /
//     `_spendAllowance` naming P (caller argument must
//     denote the caller), reverts unless a gate quantity
//     stays within `balanceOf` / `maxWithdraw` /
//     `maxRedeem` of P, and the written value is exactly
//     a gate quantity or derives only from time and
//     protocol state. The gate is name-based (the OZ
//     function lives in another file); a `_withdraw` /
//     `_spendAllowance` call to a function DEFINED in
//     this contract never counts as a gate — a visible
//     body is judged by what it does. A write crediting
//     any other quantity (`+= amount`) stays flagged.
//   (f) R9b, a gated aggregate decrement: a `-=` decrement
//     whose subtrahend is a local assigned exactly once
//     from an external call on a STORED contract is
//     suppressed when the holding function is gated on a
//     parameter carrying an entry parameter (a
//     `_spendAllowance` call, or a `super._withdraw` call
//     in a `_withdraw` override). A call on a
//     caller-chosen target does NOT count — that
//     restriction is what keeps the `_accrueInterest`
//     borrow-rate call out.
//   (g) R7b, a role-exempt conditional self-payment: a
//     write accumulating exactly the quantity Q of a
//     conditional payment is suppressed when the entry
//     body has a top-level `if (!<role-call>(msg.sender))
//     <payment>` (or the mirrored else form), the payment
//     is `transferFrom` / `safeTransferFrom(msg.sender,
//     address(this), Q)`, and the write sits after the
//     `if`. Every path to the write either paid Q or
//     holds the role; a credit of any other quantity, a
//     payment in the wrong branch, or a write before the
//     `if` stays flagged.
//   (h) R10, a transient restrictive lock: a write to a
//     bool state variable is suppressed when the flag is
//     written exactly twice in the file — plain `= true`
//     then `= false`, same function and block, only
//     expression statements between them — and every
//     read of the flag in the file is at negative
//     polarity (under `!`, or compared equal to `false`
//     / not-equal to `true`), and no assembly sits in a
//     non-view / non-pure function or modifier anywhere
//     in the file. Setting such a flag can only ever make
//     a guarded action revert or skip; it can never
//     enable an action or a grant.
// What round 175 deliberately did NOT narrow: the
// `_accrueInterest` write (a caller-chosen parameter,
// `marketParams`, reaches the write value — the id-hash
// counter-argument needs facts unverifiable in-record),
// `createCampaign` x3 (the `hasSigned` modifier also
// admits `tx.origin`), `syncQuorumFrontier` (monotonic
// ratchet — needs semantic reasoning about the sort +
// quorum), the `settle` / `fallbackExit` settle legs
// (the decrement amount is a difference of
// protocol-computed locals — needs inter-procedural
// value-flow plus a loop invariant), `placeExitRequest`
// (freshness of the request id lives in another file),
// `withdrawUnlocked` (payout equals a same-contract
// callee's computation — needs inter-procedural
// value-flow). Full statements in
// docs/detection-solidity-access-control-v1.md,
// "Narrowing (round 175, G-12)".
// The guard side lives in sol-guards.js: sender-check
// helpers (`require(_isSenderAuthorized(...))`,
// `if (!_isSenderAuthorized(...)) revert`), the
// name-based `_checkAuthorized` reverting helper, the
// `onlyRecoverer` modifier, and ecrecover signature
// authorization.
//
// This is a SEPARATE analysis path like the reentrancy
// detector: it runs on the Solidity subset AST from
// sol-parser.js, NOT on the JavaScript taint engine.
// The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// guard helpers in sol-guards.js — all language-neutral.
//
// FALSE-POSITIVE PROFILE — read this before trusting a
// finding: the detector cannot tell intent. A public
// function that is MEANT to be public — deposit(),
// vote(), claim() — writes state with no access control
// and is flagged. That is by design: the brief defines
// "sensitive" as state-write / fund-move / ownership
// change, and the detector reports every externally
// callable function matching it. A finding here is a
// candidate for manual review — the reviewer dismisses
// the ones that are public by design. The same posture
// as every detector in this repo: a precise,
// evidence-backed signal, not a verdict.
'use strict';

const parseSolidity = require('./sol-parser.js');
const { SolParseError } = require('./sol-parser.js');
const {
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./taint-engine.js');
const { normalizeRawFinding } = require('./normalized-record.js');
const {
  walkExpression,
  walkStatements,
  hasAccessControl,
  effectiveStateVars,
  effectiveStateVarTypes,
  isMsgSender,
  renderExpression,
  ROLE_CALLS,
  callName,
  mentionsSender,
  containsRevertCall,
} = require('./sol-guards.js');
const {
  proveHashCommitmentBound,
  proveValueBoundToParams,
} = require('./sol-hash-commitment.js');
const {
  isStateDerived,
  traceValue,
  lvalueKeysAreClean,
} = require('./sol-value-flow.js');
const {
  proveLoopBoundedDecrement,
} = require('./sol-loop-invariant.js');
const {
  fileIndexForRecord,
} = require('./sol-file-index.js');

const DETECTOR_NAME = 'solidity-access-control';
const FUND_MEMBERS = new Set(['call', 'transfer', 'send']);
const EXTERNAL_VISIBILITY = new Set(['external', 'public']);
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// --- AST helpers ---------------------------------------------------------

// The root identifier of an lvalue expression, or null
// when the target is not identifier-rooted (`arr[i].x`
// has root `arr`; `foo().x` has none).
function rootIdentifier(node) {
  let current = node;
  while (current) {
    if (current.type === 'Identifier') return current.name;
    if (current.type === 'MemberExpression') { current = current.object; continue; }
    return null;
  }
  return null;
}

// Render a callee for the evidence record: `msg.sender`,
// `token`, `addr.call`. A call's callee is rendered from
// its receiver chain; when the callee is a plain function
// name it is the name itself. Call arguments are elided
// as `(...)` — argument contents (which may be literals)
// never land in a finding.
function renderCallee(node) {
  if (!node) return '<unknown>';
  switch (node.type) {
    case 'Identifier':
      return node.name;
    case 'MemberExpression': {
      const object = renderCallee(node.object);
      if (node.computed) return `${object}[...]`;
      return `${object}.${node.property.name}`;
    }
    case 'CallExpression':
      return `${renderCallee(node.callee)}(...)`;
    default:
      return node.type;
  }
}

// --- scope ---------------------------------------------------------------

// A stack of scopes (Sets of names). Shadowing: a name is
// a state variable only when no enclosing local scope
// declares it. Same shape as the reentrancy detector's
// scope stack — the two detectors track shadowing the
// same way, so a local named like a state variable never
// produces a write here either.
class ScopeStack {
  constructor(stateVars) {
    this.stateVars = stateVars;
    this.stack = [];
  }

  isStateVar(name) {
    if (this.stack.some((scope) => scope.has(name))) return false;
    return this.stateVars.has(name);
  }

  // Is this name the function's parameter of the same
  // name — declared in the outermost (parameter) scope
  // and not shadowed by any inner scope? Used for the
  // sender-bound check (round 163): an index keyed by a
  // parameter is only the caller's own slot when that
  // parameter still denotes the parameter at the write.
  isParam(name) {
    if (this.stack.length === 0) return false;
    if (!this.stack[0].has(name)) return false;
    return !this.stack.slice(1).some((scope) => scope.has(name));
  }

  push(names) {
    this.stack.push(new Set(names || []));
  }

  // Add names to the innermost (current block's) scope.
  add(names) {
    if (this.stack.length === 0) this.push([]);
    for (const name of names || []) this.stack[this.stack.length - 1].add(name);
  }

  pop() {
    this.stack.pop();
  }
}

// --- sensitive-operation scan --------------------------------------------

// Is this lvalue keyed by the caller — a mapping index
// that is exactly `msg.sender`, or a parameter bound to
// `msg.sender` at the call site (round 163, G-12)?
// A write to the caller's own slot cannot touch another
// address's state: `userSignatures[msg.sender]`,
// `delegatedSigner[x][msg.sender]`, and — through an
// internal call — `claimRecipient[user][token]` where the
// entry passed `msg.sender` for `user`. A write whose
// VALUE is `msg.sender` (`owner = msg.sender`) is NOT
// self-keyed: that is the ownership-takeover shape, and
// it stays flagged. A key that is a parameter NOT bound
// to the sender (`cooldowns[owner]`) is not self-keyed
// either.
function lvalueSelfKeyed(node, senderBound, scopes) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type !== 'MemberExpression' || !current.computed) return;
    const key = current.property;
    if (isMsgSender(key)) { found = true; return; }
    if (key && key.type === 'Identifier' && senderBound.has(key.name)
      && scopes.isParam(key.name)) found = true;
  });
  return found;
}

// Does this value expression derive only from paid
// ether, the slot's own value, protocol state, and
// literals — never from a caller-chosen input? (Round
// 163, coordinator second pass.) `msg.value` is paid
// ether; `msg.sender` is the caller's identity; the slot
// variable and unshadowed state variables are protocol
// state; literals are fixed by the code. A parameter or
// local identifier fails the check, as does any call:
// `contributions[msg.sender] + msg.value` passes,
// `balances[msg.sender] + amount` fails on `amount`.
function isPaidOnlyValue(node, scopes, slotVar) {
  if (!node || typeof node !== 'object') return false;
  switch (node.type) {
    case 'Literal':
      return true;
    case 'Identifier':
      return node.name === slotVar || scopes.isStateVar(node.name);
    case 'MemberExpression': {
      if (rootIdentifier(node) === 'msg') return true;
      if (!isPaidOnlyValue(node.object, scopes, slotVar)) return false;
      if (node.computed) return isPaidOnlyValue(node.property, scopes, slotVar);
      return true;
    }
    case 'BinaryExpression':
      return isPaidOnlyValue(node.left, scopes, slotVar)
        && isPaidOnlyValue(node.right, scopes, slotVar);
    case 'UnaryExpression':
      return isPaidOnlyValue(node.argument, scopes, slotVar);
    case 'ConditionalExpression':
      return isPaidOnlyValue(node.test, scopes, slotVar)
        && isPaidOnlyValue(node.consequent, scopes, slotVar)
        && isPaidOnlyValue(node.alternate, scopes, slotVar);
    default:
      return false;
  }
}

// Does this value expression derive only from time,
// protocol state, and literals — never from a
// caller-chosen input? (Round 175, R9a.) Like
// isPaidOnlyValue above, plus `block.*` (the chain
// clock — `block.timestamp` is not caller-chosen)
// and elementary type conversions (`uint104(x)` is
// just a re-typing of an already allowed value).
// A call to anything else fails the check, as does
// any parameter or local identifier: `uint104(block
// .timestamp) + cooldownDuration` passes,
// `balances[owner] + amount` fails on `amount`.
// Deliberately separate from isPaidOnlyValue: R2's
// paid-only rule must not change because R9a needs
// the clock.
function isTimeOrStateValue(node, scopes, slotVar) {
  if (!node || typeof node !== 'object') return false;
  switch (node.type) {
    case 'Literal':
      return true;
    case 'Identifier':
      return node.name === slotVar || scopes.isStateVar(node.name);
    case 'MemberExpression': {
      if (rootIdentifier(node) === 'msg') return true;
      if (rootIdentifier(node) === 'block') return true;
      if (!isTimeOrStateValue(node.object, scopes, slotVar)) return false;
      if (node.computed) return isTimeOrStateValue(node.property, scopes, slotVar);
      return true;
    }
    case 'BinaryExpression':
      return isTimeOrStateValue(node.left, scopes, slotVar)
        && isTimeOrStateValue(node.right, scopes, slotVar);
    case 'UnaryExpression':
      return isTimeOrStateValue(node.argument, scopes, slotVar);
    case 'ConditionalExpression':
      return isTimeOrStateValue(node.test, scopes, slotVar)
        && isTimeOrStateValue(node.consequent, scopes, slotVar)
        && isTimeOrStateValue(node.alternate, scopes, slotVar);
    case 'CallExpression': {
      // An elementary type conversion re-types an
      // already allowed value (`uint104(block
      // .timestamp)`); any other call fails.
      if (!node.callee || node.callee.type !== 'Identifier') return false;
      if (!/^(u?int\d*|bytes\d*|address|bool|string|bytes)$/.test(node.callee.name)) return false;
      if (!Array.isArray(node.arguments) || node.arguments.length !== 1) return false;
      return isTimeOrStateValue(node.arguments[0], scopes, slotVar);
    }
    default:
      return false;
  }
}

// The parameter names keying this lvalue: every
// computed index that is a bare identifier denoting
// a parameter of the function being scanned (not
// shadowed by an inner scope). `cooldowns[owner]
// .underlyingAmount` keys on `owner`;
// `cooldowns[msg.sender]` keys on nothing (the
// caller is not a parameter). Used by R9a (round
// 175): the write must be keyed by the very
// parameter the allowance gate names.
function lvalueKeyParams(node, scopes) {
  const params = [];
  walkExpression(node, (current) => {
    if (current.type !== 'MemberExpression' || !current.computed) return;
    const key = current.property;
    if (key && key.type === 'Identifier' && scopes.isParam(key.name) && !params.includes(key.name)) {
      params.push(key.name);
    }
  });
  return params;
}

// Summarize the VALUE side of a state write for the
// round-175 narrowing rules. Returns
// { assignOp, rhsIdent, rhsSlotPlus, rhsIsTimeState,
//   lvalueRender, keyParams } — all plain JSON, safe
// to carry on the operation record into evidence.
// `rhsIdent` is the right-hand side when it is a
// bare identifier (`+= assets`); `rhsSlotPlus` is
// the added identifier when the right-hand side is
// `<slot> + <ident>` (or `<ident> + <slot>`) with
// the slot side rendering exactly as the lvalue
// (`= slot + amount`); `rhsIsTimeState` is the
// isTimeOrStateValue verdict on the right-hand side.
// Update (`++` / `--`) and `delete` writes carry
// no right-hand side: rhsIdent / rhsSlotPlus are
// null and rhsIsTimeState is false.
function summarizeWriteValue(node, scopes, slotVar) {
  const base = {
    assignOp: null, rhsIdent: null, rhsSlotPlus: null,
    rhsIsTimeState: false, lvalueRender: null, keyParams: [],
  };
  if (!node || typeof node !== 'object') return base;
  if (node.type === 'UnaryExpression' && node.operator === 'delete') {
    base.assignOp = 'delete';
    base.lvalueRender = renderExpression(node.argument);
    base.keyParams = lvalueKeyParams(node.argument, scopes);
    return base;
  }
  if (node.type === 'UpdateExpression') {
    base.assignOp = node.operator;
    base.lvalueRender = renderExpression(node.argument);
    base.keyParams = lvalueKeyParams(node.argument, scopes);
    return base;
  }
  if (node.type !== 'AssignmentExpression') return base;
  base.assignOp = node.operator;
  base.lvalueRender = renderExpression(node.left);
  base.keyParams = lvalueKeyParams(node.left, scopes);
  const rhs = node.right;
  if (!rhs) return base;
  if (rhs.type === 'Identifier') base.rhsIdent = rhs.name;
  if (rhs.type === 'BinaryExpression' && rhs.operator === '+') {
    if (renderExpression(rhs.left) === base.lvalueRender && rhs.right && rhs.right.type === 'Identifier') {
      base.rhsSlotPlus = rhs.right.name;
    } else if (renderExpression(rhs.right) === base.lvalueRender && rhs.left && rhs.left.type === 'Identifier') {
      base.rhsSlotPlus = rhs.left.name;
    }
  }
  base.rhsIsTimeState = isTimeOrStateValue(rhs, scopes, slotVar);
  return base;
}

// Is this self-keyed write suppressible under R2?
// (Round 163, coordinator second pass.) A `delete` of
// the caller's own slot is self-harm only. A plain `=`
// of a simple value (Identifier or Literal) is a choice
// the caller makes for their own slot. An accumulation
// (`+=` / `-=`, or `=` with an arithmetic right-hand
// side) is suppressible only when its value is paid-only
// (see isPaidOnlyValue): `+= msg.value` and `+= 1` are
// fixed by the code or paid by the caller, while
// `+= amount` credits a caller-chosen quantity for
// free — the mint shape, which stays flagged. Every
// other shape (other compound operators, `++` / `--`,
// a call on the right-hand side) is not suppressible.
function selfKeyedSuppressible(node, scopes, slotVar) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'UnaryExpression' && node.operator === 'delete') return true;
  if (node.type === 'UpdateExpression') return false;
  if (node.type !== 'AssignmentExpression') return false;
  if (node.operator === '=') {
    const rhs = node.right;
    if (!rhs) return false;
    if (rhs.type === 'Identifier' || rhs.type === 'Literal') return true;
    // `slot = slot.saturatingSub(x)`: a call to the
    // saturating-subtraction method on the slot read
    // itself can only lower the caller's own slot (the
    // subtraction floors at zero), never enrich the
    // caller — the Symbiotic `decreaseLimits` shape. The
    // method NAME carries the guarantee (the same
    // name-based trade-off the guard lists already
    // accept); any other call on the slot read stays
    // flagged (`slot.add(x)` would increase it).
    if (rhs.type === 'CallExpression'
      && rhs.callee && rhs.callee.type === 'MemberExpression'
      && rhs.callee.property && rhs.callee.property.type === 'Identifier'
      && rhs.callee.property.name === 'saturatingSub'
      && renderExpression(rhs.callee.object) === renderExpression(node.left)) return true;
    return isPaidOnlyValue(rhs, scopes, slotVar);
  }
  if (node.operator === '+=' || node.operator === '-=') {
    return isPaidOnlyValue(node.right, scopes, slotVar);
  }
  return false;
}

// Collect the state writes in a function body,
// scope-aware: a write counts only when its root
// identifier is a state variable NOT shadowed by a
// parameter or a local in scope. Returns
// [{ variable, line, column, selfKeyed, selfKeyedPlain }] in source order.
// `senderBound` (round 163) is the set of this
// function's parameter names bound to `msg.sender` at
// the internal-call site that reached it (empty for a
// direct entry body); a write keyed by one of them is
// flagged `selfKeyed` by lvalueSelfKeyed above.
// `selfKeyedPlain` (round 163, coordinator second
// pass): the write is suppressible under R2 — a plain
// `=` assignment of a simple value (Identifier or
// Literal right-hand side), a `delete` of the slot, or
// an accumulation (`+=` / `-=` / `=` with an arithmetic
// right-hand side) whose value derives only from paid
// ether (`msg.value`), the slot's own value, protocol
// state, and literals (see isPaidOnlyValue). A compound
// assignment or update of a caller-chosen quantity
// (`+= amount`, `++`, `= <slot> + amount`) is NOT
// plain: that is the mint-accumulation shape, and it
// stays flagged (see the R2 note in the header).
// The walk mirrors the reentrancy detector's statement
// walker (blocks, branches, loops) minus the
// segment/event logic — existence is all this detector
// needs, so a write in any branch counts.
function collectStateWrites(fn, stateVars, senderBound) {
  const bound = senderBound || new Set();
  const scopes = new ScopeStack(stateVars);
  const writes = [];

  const checkExpression = (node) => {
    if (!node) return;
    walkExpression(node, (current) => {
      if (current.type === 'AssignmentExpression') {
        const root = rootIdentifier(current.left);
        if (root && scopes.isStateVar(root)) {
          writes.push({
            variable: root, line: current.left.line, column: current.left.column,
            selfKeyed: lvalueSelfKeyed(current.left, bound, scopes),
            selfKeyedPlain: selfKeyedSuppressible(current, scopes, root),
            // Round 181 (F-01): the value-flow rules (V3
            // / V4) need the AST nodes, not just the
            // rendered strings — the value node is the
            // assignment's right-hand side, the lvalue
            // node is its left-hand side. Both are
            // stripped before a finding is built (the
            // analysis loop deletes them), so they never
            // reach the finding JSON.
            valueNode: current.right, lvalueNode: current.left,
            ...summarizeWriteValue(current, scopes, root),
          });
        }
        return;
      }
      if (current.type === 'UpdateExpression') {
        const root = rootIdentifier(current.argument);
        if (root && scopes.isStateVar(root)) {
          writes.push({
            variable: root, line: current.argument.line, column: current.argument.column,
            selfKeyed: lvalueSelfKeyed(current.argument, bound, scopes),
            selfKeyedPlain: selfKeyedSuppressible(current, scopes, root),
            valueNode: null, lvalueNode: current.argument,
            ...summarizeWriteValue(current, scopes, root),
          });
        }
        return;
      }
      if (current.type === 'UnaryExpression' && current.operator === 'delete') {
        const root = rootIdentifier(current.argument);
        if (root && scopes.isStateVar(root)) {
          writes.push({
            variable: root, line: current.argument.line, column: current.argument.column,
            selfKeyed: lvalueSelfKeyed(current.argument, bound, scopes),
            selfKeyedPlain: selfKeyedSuppressible(current, scopes, root),
            valueNode: null, lvalueNode: current.argument,
            ...summarizeWriteValue(current, scopes, root),
          });
        }
      }
    });
  };

  const walk = (statements) => {
    for (const statement of statements || []) {
      if (!statement) continue;
      switch (statement.type) {
        case 'BlockStatement':
          scopes.push([]);
          walk(statement.body);
          scopes.pop();
          break;
        case 'VariableDeclarationStatement': {
          // Initializers are evaluated before the declared
          // names exist, so they are checked first and the
          // names are added after.
          for (const declaration of statement.declarations) {
            if (declaration.initialValue) checkExpression(declaration.initialValue);
          }
          if (statement.initialValue) checkExpression(statement.initialValue);
          scopes.add(statement.declarations.map((d) => d.name));
          break;
        }
        case 'ExpressionStatement':
          checkExpression(statement.expression);
          break;
        case 'IfStatement':
          checkExpression(statement.test);
          scopes.push([]);
          walk([statement.consequent]);
          scopes.pop();
          if (statement.alternate) {
            scopes.push([]);
            walk([statement.alternate]);
            scopes.pop();
          }
          break;
        case 'ForStatement':
          scopes.push([]);
          if (statement.init) {
            if (statement.init.type === 'VariableDeclarationStatement') walk([statement.init]);
            else checkExpression(statement.init);
          }
          if (statement.test) checkExpression(statement.test);
          walk([statement.body]);
          if (statement.update) checkExpression(statement.update);
          scopes.pop();
          break;
        case 'WhileStatement':
          if (statement.test) checkExpression(statement.test);
          scopes.push([]);
          walk([statement.body]);
          scopes.pop();
          break;
        case 'DoWhileStatement':
          scopes.push([]);
          walk([statement.body]);
          scopes.pop();
          if (statement.test) checkExpression(statement.test);
          break;
        case 'ReturnStatement':
          if (statement.argument) checkExpression(statement.argument);
          break;
        case 'EmitStatement':
          checkExpression(statement.call);
          break;
        case 'UncheckedBlock':
          walk(statement.body.body);
          break;
        default:
          break;
      }
    }
  };

  const paramNames = (fn.params || []).map((p) => p.name).filter(Boolean);
  scopes.push(paramNames);
  if (fn.body) walk(fn.body.body);
  scopes.pop();
  return writes;
}

// Is this node exactly `address(this)` — a call
// expression converting the identifier `this` to an
// address? The receiver of a low-level call on the
// contract itself.
function isAddressThis(node) {
  return !!node && node.type === 'CallExpression'
    && node.callee && node.callee.type === 'Identifier' && node.callee.name === 'address'
    && Array.isArray(node.arguments) && node.arguments.length === 1
    && node.arguments[0] && node.arguments[0].type === 'Identifier' && node.arguments[0].name === 'this';
}

// Collect the fund-moving / destructive calls in a
// function body: .call / .transfer / .send on any
// receiver, selfdestruct, and .delegatecall. One pass
// over the whole body — no scope is needed, a call is a
// call wherever it sits. Returns
// [{ sink, kind, line, column, amountNode,
//    recipientNode, recipientIsMsgSender }] in source
// order (the node fields are round 181, F-01 — the
// value-flow fund-call rule V6 reads them; a
// delegatecall / selfdestruct carries nulls).
//
// EXCEPTION (round 144): a .call / .transfer / .send
// on `address(this)` is NOT a sensitive call — it moves
// value to the contract itself, never out of it, so it
// cannot drain funds (the Symbiotic `deallocatable`
// self-call, which also moves no funds and mutates no
// state). `delegatecall` is NOT excluded: a delegatecall
// runs arbitrary code in this contract's context even
// when the target is self, so it stays a sensitive call.
function collectSensitiveCalls(fn) {
  const calls = [];
  if (!fn.body) return calls;
  walkExpression(fn.body, (node) => {
    if (node.type !== 'CallExpression') return;
    const callee = node.callee;
    if (!callee) return;
    if (callee.type === 'MemberExpression' && !callee.computed
      && callee.property && callee.property.type === 'Identifier') {
      const member = callee.property.name;
      if (FUND_MEMBERS.has(member)) {
        if (isAddressThis(callee.object)) return;
        // Round 181 (F-01): the value-flow fund-call
        // rule (V6) needs the amount and recipient
        // nodes. For `.call{value: v}` the amount is
        // the `value` call option and the recipient is
        // the call target; for `.transfer` / `.send`
        // the recipient is argument 0 and the amount
        // argument 1. Both are stripped before a
        // finding is built, so they never reach the
        // finding JSON.
        let amountNode = null;
        let recipientNode = null;
        if (member === 'call') {
          recipientNode = callee.object;
          const valueOption = (node.options || [])
            .find((opt) => opt && opt.key === 'value');
          amountNode = valueOption ? valueOption.value : null;
        } else {
          const args = node.arguments || [];
          recipientNode = args[0] || null;
          amountNode = args[1] || null;
        }
        calls.push({
          sink: renderCallee(callee), kind: 'fund-call', line: node.line, column: node.column,
          amountNode, recipientNode, recipientIsMsgSender: isMsgSender(recipientNode),
        });
      } else if (member === 'delegatecall') {
        calls.push({ sink: renderCallee(callee), kind: 'delegatecall', line: node.line, column: node.column });
      }
      return;
    }
    if (callee.type === 'Identifier' && callee.name === 'selfdestruct') {
      calls.push({ sink: 'selfdestruct', kind: 'selfdestruct', line: node.line, column: node.column });
    }
  });
  return calls;
}

// --- cross-function tracking (round 158, G-07) ---------------------------

// BASE-DISPATCHER BRIDGE (round 174, uniswap-c1):
// the cross-function tracking above stops at the file
// boundary: a callee defined in a base contract in
// ANOTHER file has no body here, so an entry that only
// forwards to it looks effect-free. But Solidity's
// virtual dispatch means that unseen base function MAY
// call back into this contract's `override` functions —
// the template-method pattern (a base dispatcher
// routing action codes to a derived `_handleAction`).
// The bridge covers exactly that shape, and only as a
// last resort: it runs ONLY when the entry has no
// reachable sensitive operation through its own body
// plus same-contract callees, ONLY when the entry body
// is a single statement forwarding to one unknown
// internal function (a pure dispatcher entry —
// `_executeActionsWithoutUnlock(actions, params);`),
// and ONLY through same-contract internal functions
// declared `override` (seeded at depth 2: entry -> the
// unseen base call -> the override), with the normal
// same-contract BFS continuing from each seed up to
// MAX_CALL_DEPTH. A `return _getLocker();` is not a
// dispatcher (it forwards a value, not control —
// PositionManager.msgSender would otherwise bridge to
// the sweep), and a view/pure entry never bridges (it
// cannot reach a state-changing override through the
// unseen call in compiling code). Known builtins and type conversions
// (`keccak256`, `uint256(x)`, ...) and file-level free
// functions never seed a bridge: they cannot dispatch
// into the contract. A bridge hop carries
// `bridge: true` and `bridgeFrom` (the unseen callee
// name) instead of a fabricated call site, and the
// finding text says the base body is unseen. A bridged
// finding names the earliest FUND-moving operation when
// one is reachable, else the earliest state write: the
// bridge is an over-approximation, so the finding
// leads with the drain shape (on PositionManager the
// earliest op by line is a `_mint` counter write, not
// the `_sweep` transfer the C-1 flaw is about). The
// guard check still runs on the entry alone. Limits,
// pinned: an entry that does anything besides the
// single forward (a require, a second call) never
// bridges; a callee in a base contract in the SAME
// file is a known callee, not a bridge (effectiveStateVars
// already resolves same-file bases for state, but
// function bodies are per-contract, so a same-file
// base function is still unseen); sender-binding does
// not flow through the unseen call, so a bridged
// callee's parameters are never sender-bound.
// Maximum internal-call hops followed from an entry
// function. Depth 1 is a direct callee of the entry;
// the Uniswap-c1 chain (entry -> dispatcher ->
// _handleAction -> _sweep) is 3 hops, so 4 leaves one
// hop of headroom while keeping the search bounded.
// A bridged seed sits at depth 2 (entry -> unseen base
// call -> override), so its callees still fit.
const MAX_CALL_DEPTH = 4;

// Collect the bare-identifier calls in a function body
// that target functions defined in the same contract:
// [{ name, line, column, args }] in source order, one entry
// per callee name (first call site wins). Member calls
// (`token.transfer(...)`, `this.foo(...)`, `Lib.f()`),
// calls to names with no definition in this contract,
// and calls to functions without a body are ignored —
// never an error, never followed. `args` is the call-site
// argument list (round 163: the sender-binding check
// reads it).
function collectInternalCalls(fn, functionsByName) {
  const calls = [];
  const seen = new Set();
  if (!fn.body) return calls;
  walkExpression(fn.body, (node) => {
    if (node.type !== 'CallExpression') return;
    const callee = node.callee;
    if (!callee || callee.type !== 'Identifier') return;
    const target = functionsByName.get(callee.name);
    if (!target) return;
    if (seen.has(callee.name)) return;
    seen.add(callee.name);
    calls.push({ name: callee.name, line: node.line, column: node.column, args: node.arguments || [] });
  });
  return calls;
}

// Collect every sensitive operation reachable from an
// entry function: its own body (via: [], inFunction:
// the entry name) plus, breadth-first, the bodies of
// internal callees in the same contract up to
// MAX_CALL_DEPTH hops. A hop is one link
// { function, callLine, callColumn } — the call site
// in the caller and the callee name. The visited set
// holds the entry name from the start, so a cycle
// (A calls B, B calls A, or a recursive self-call)
// is followed once and then stops. State writes in a
// callee are collected with the callee's own scope:
// collectStateWrites seeds its scope stack from the
// callee's parameters, so a callee parameter shadowing
// a state variable still shadows it there. Returns
// ops in the same shape as the direct collectors,
// each carrying `via` (the hop chain) and `inFunction`
// (the function whose body holds the operation).
function collectReachableOps(entryFn, functionsByName, stateVars) {
  const ops = [];
  const tag = (list, via, inFunction) => {
    for (const op of list) ops.push({ ...op, via, inFunction });
  };
  tag(
    collectStateWrites(entryFn, stateVars).map((w) => ({
      type: 'state-write', variable: w.variable, line: w.line, column: w.column,
      selfKeyed: w.selfKeyed, selfKeyedPlain: w.selfKeyedPlain,
      assignOp: w.assignOp, rhsIdent: w.rhsIdent, rhsSlotPlus: w.rhsSlotPlus,
      rhsIsTimeState: w.rhsIsTimeState, lvalueRender: w.lvalueRender, keyParams: w.keyParams,
      valueNode: w.valueNode, lvalueNode: w.lvalueNode,
    })),
    [],
    entryFn.name,
  );
  tag(
    collectSensitiveCalls(entryFn).map((c) => ({
      type: c.kind, sink: c.sink, line: c.line, column: c.column,
      selfKeyed: false,
      amountNode: c.amountNode, recipientNode: c.recipientNode,
      recipientIsMsgSender: c.recipientIsMsgSender,
    })),
    [],
    entryFn.name,
  );

  const visited = new Set([entryFn.name]);
  // Queue entries: { fn, depth, via, senderBound } — depth is the
  // hop count from the entry to fn (1 for a direct
  // callee), via is the hop chain that reaches fn, and
  // senderBound is the set of fn's parameter names bound
  // to msg.sender at the call site that reached it
  // (empty for the entry itself; a callee parameter bound
  // to a sender-bound parameter of its caller stays
  // bound, so the binding flows transitively).
  const queue = [{ fn: entryFn, depth: 0, via: [], senderBound: new Set() }];
  while (queue.length > 0) {
    const current = queue.shift();
    if (current.depth >= MAX_CALL_DEPTH) continue;
    for (const call of collectInternalCalls(current.fn, functionsByName)) {
      if (visited.has(call.name)) continue;
      visited.add(call.name);
      const callee = functionsByName.get(call.name);
      const via = [...current.via, {
        function: call.name, callLine: call.line, callColumn: call.column,
      }];
      const senderBound = new Set();
      (callee.params || []).forEach((param, index) => {
        if (!param.name) return;
        const arg = call.args[index];
        if (!arg) return;
        if (isMsgSender(arg) || (arg.type === 'Identifier' && current.senderBound.has(arg.name))) {
          senderBound.add(param.name);
        }
      });
      tag(
        collectStateWrites(callee, stateVars, senderBound).map((w) => ({
          type: 'state-write', variable: w.variable, line: w.line, column: w.column,
          selfKeyed: w.selfKeyed, selfKeyedPlain: w.selfKeyedPlain,
          assignOp: w.assignOp, rhsIdent: w.rhsIdent, rhsSlotPlus: w.rhsSlotPlus,
          rhsIsTimeState: w.rhsIsTimeState, lvalueRender: w.lvalueRender, keyParams: w.keyParams,
          valueNode: w.valueNode, lvalueNode: w.lvalueNode,
        })),
        via,
        call.name,
      );
      tag(
        collectSensitiveCalls(callee).map((c) => ({
          type: c.kind, sink: c.sink, line: c.line, column: c.column,
          selfKeyed: false,
          amountNode: c.amountNode, recipientNode: c.recipientNode,
          recipientIsMsgSender: c.recipientIsMsgSender,
        })),
        via,
        call.name,
      );
      queue.push({ fn: callee, depth: current.depth + 1, via, senderBound });
    }
  }
  return ops;
}

// --- fresh-key rule (round 190, F-01: V9) ---------------------------------
//
// A plain `=` write under a protocol-fresh key only ever creates a
// new slot, never overwrites another user's entry — so it is not
// a sensitive operation, even when the VALUE written is
// caller-chosen. The Lido `placeExitRequest` shape: `id` is
// minted by `_createRequest` (base contract) via `_book.add`
// (library), which returns `++self.nextId` — a monotonic stored
// counter — and the write is `vaultOf[id] = vault` under that
// fresh id.
//
// The proof is five checks, ALL of which must hold; any failure
// leaves the finding in place (fail closed):
//   (1) the lvalue root is a mapping state variable, and every
//       computed key is a plain identifier (an array root is
//       NOT covered: a fresh index into a pre-populated array
//       can overwrite an existing element);
//   (2) the key is proven fresh: it is not a parameter of the
//       function holding the write; exactly one assignment
//       defines it there, whose right-hand side is a call (or
//       directly `++counter`); every return expression of every
//       callee on the chain is an increment of a stored counter
//       or a call to another provably-fresh function (depth
//       bounded, cycle-guarded; callee resolution goes through
//       the file index, so base / library / super / qualified
//       calls resolve across files);
//   (3) every counter the key can come from is monotonic across
//       the WHOLE indexed file set: every write to it is an
//       increment by exactly one (`++`, `+= 1`, `= x + 1`) in
//       checked code — any other write (`=`, `-=`, `--`,
//       `delete`, any write inside `unchecked`) disqualifies;
//   (4) the value-flow cross-check: the key traces STATE
//       through the same machinery V3 uses (traceValue with the
//       file index), so the structural proof and the taint proof
//       must agree;
//   (5) no other use of the same mapping under the same key in
//       the function holding the write — a read (or a second
//       write) of `mapping[key]` besides the op itself means
//       the slot may already exist (the read-then-write guard).
//
// Deliberate limits (fail closed, documented): a stored counter
// is a state variable, or a `<storage param>.field` / `<state
// struct var>.field` member — a memory copy is not one (the
// parser records the `storage` location, round 190). A key
// minted in a DIFFERENT function than the holder is not
// followed. A caller-chosen inner key under a fresh outer key
// (`m[fresh][caller]`) is not covered — all keys must be
// fresh. The rule judges only that the slot is new; it does
// not judge what the written value MEANS (a fresh slot that
// confers privilege by design is the contract's business
// logic, not an access-control hole this detector can see).
// The proof is relative to the indexed file set: a counter
// write in a file outside the index is unseen, exactly like
// every other cross-file reasoning in this detector.

const MAX_FRESH_KEY_DEPTH = 4;

// Walk every node of a statement / expression tree once,
// calling `visit(node, inUnchecked)`; the flag turns true
// inside an `UncheckedBlock` and never turns back off within
// that subtree. The tree is a plain parsed AST (no cycles).
function walkAstUnchecked(node, inUnchecked, visit) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) walkAstUnchecked(item, inUnchecked, visit);
    return;
  }
  const next = node.type === 'UncheckedBlock' ? true : inUnchecked;
  visit(node, next);
  for (const value of Object.values(node)) {
    if (value && typeof value === 'object') walkAstUnchecked(value, next, visit);
  }
}

// Is this node the numeric literal 1? Literals carry the
// token text as `value` (`'1'`), with `kind: 'number'`.
function isLiteralOne(node) {
  return !!node && node.type === 'Literal' && node.kind === 'number'
    && node.value === '1';
}

// Identify a stored counter target: a state-variable
// identifier, or a `<storage param>.field` / `<state struct
// var>.field` member. Anything else (a local, a memory
// copy, a deeper member chain) is not a stored counter.
// Returns { kind: 'state', name } | { kind: 'member', field }
// or null.
function counterTarget(node, fn, stateVars) {
  if (!node) return null;
  if (node.type === 'Identifier') {
    return stateVars.has(node.name) ? { kind: 'state', name: node.name } : null;
  }
  if (node.type === 'MemberExpression' && !node.computed
    && node.property && node.property.type === 'Identifier'
    && node.object && node.object.type === 'Identifier') {
    const param = (fn.params || []).find((p) => p.name === node.object.name);
    if (param && param.location === 'storage') {
      return { kind: 'member', field: node.property.name };
    }
    if (stateVars.has(node.object.name)) {
      return { kind: 'member', field: node.property.name };
    }
  }
  return null;
}

function sameCounter(a, b) {
  if (!a || !b || a.kind !== b.kind) return false;
  return (a.kind === 'state' ? a.name : a.field)
    === (b.kind === 'state' ? b.name : b.field);
}

// Is this expression an increment-by-one of a stored
// counter? `++c` / `c++`, `c += 1`, `c = c + 1` /
// `c = 1 + c`. Anything else (a read, a call, an
// increment by a parameter) is not one.
function incrementOfCounter(expr, fn, stateVars) {
  if (!expr) return null;
  if (expr.type === 'UpdateExpression' && expr.operator === '++') {
    return counterTarget(expr.argument, fn, stateVars);
  }
  if (expr.type === 'AssignmentExpression' && expr.operator === '+='
    && isLiteralOne(expr.right)) {
    return counterTarget(expr.left, fn, stateVars);
  }
  if (expr.type === 'AssignmentExpression' && expr.operator === '='
    && expr.right && expr.right.type === 'BinaryExpression'
    && expr.right.operator === '+') {
    const target = counterTarget(expr.left, fn, stateVars);
    if (!target) return null;
    const left = counterTarget(expr.right.left, fn, stateVars);
    const right = counterTarget(expr.right.right, fn, stateVars);
    if (left && sameCounter(left, target) && isLiteralOne(expr.right.right)) return target;
    if (right && sameCounter(right, target) && isLiteralOne(expr.right.left)) return target;
  }
  return null;
}

// Does a write target denote `counter`? For a state counter
// this is the bare identifier, or any `.name` member write
// (`this.nextId = ...` IS a write to the state variable; a
// struct-field write of the same name is counted too —
// fail-closed over-approximation, documented on the rule).
// For a member counter only a `.field` member write counts.
function writeTargetsCounter(target, counter) {
  if (!target) return false;
  if (target.type === 'Identifier') {
    return counter.kind === 'state' && target.name === counter.name;
  }
  if (target.type === 'MemberExpression' && !target.computed
    && target.property && target.property.type === 'Identifier') {
    return target.property.name
      === (counter.kind === 'state' ? counter.name : counter.field);
  }
  return false;
}

// Is this assignment to the counter an increment by one
// (the only assignment form the monotonicity proof allows)?
function isIncrementAssignment(node, fn, stateVars, counter) {
  if (node.operator === '+=') return isLiteralOne(node.right);
  if (node.operator !== '=') return false;
  const rhs = node.right;
  if (!rhs || rhs.type !== 'BinaryExpression' || rhs.operator !== '+') return false;
  const target = counterTarget(node.left, fn, stateVars);
  if (!target || !sameCounter(target, counter)) return false;
  const left = counterTarget(rhs.left, fn, stateVars);
  const right = counterTarget(rhs.right, fn, stateVars);
  if (left && sameCounter(left, target) && isLiteralOne(rhs.right)) return true;
  if (right && sameCounter(right, target) && isLiteralOne(rhs.left)) return true;
  return false;
}

// Check (3): every write to `counter` in every indexed
// contract is an increment by exactly one in checked code.
// At least one write must be seen (the producing increment
// itself is in the index, so a zero count is a caller
// error). Returns false on the first disqualifying write.
function counterIsMonotonic(counter, fileIndex) {
  if (!fileIndex || typeof fileIndex.allContracts !== 'function') return false;
  let writes = 0;
  let ok = true;
  for (const contract of fileIndex.allContracts()) {
    if (!ok) break;
    for (const fn of contract.functionsByName.values()) {
      if (!ok || !fn.body) continue;
      walkAstUnchecked(fn.body, false, (node, inUnchecked) => {
        if (!ok) return;
        if (node.type === 'UpdateExpression') {
          if (!writeTargetsCounter(node.argument, counter)) return;
          writes += 1;
          if (inUnchecked || node.operator !== '++') ok = false;
          return;
        }
        if (node.type === 'AssignmentExpression') {
          if (!writeTargetsCounter(node.left, counter)) return;
          writes += 1;
          if (inUnchecked
            || !isIncrementAssignment(node, fn, contract.stateVars, counter)) ok = false;
          return;
        }
        if (node.type === 'UnaryExpression' && node.operator === 'delete') {
          if (!writeTargetsCounter(node.argument, counter)) return;
          writes += 1;
          ok = false;
        }
      });
    }
  }
  return ok && writes > 0;
}

// The return expressions of a function: explicit `return
// <expr>` arguments, plus the right-hand sides of plain
// `=` assignments to named return parameters. Empty when
// the function returns nothing provable (void, or only a
// compound assignment to a named return).
function functionReturnExprs(fn) {
  const exprs = [];
  const namedReturns = new Set(
    (fn.returnParams || []).map((p) => p.name).filter(Boolean),
  );
  walkAstUnchecked(fn.body, false, (node) => {
    if (node.type === 'ReturnStatement' && node.argument) exprs.push(node.argument);
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier'
      && namedReturns.has(node.left.name)) {
      exprs.push(node.right);
    }
  });
  return exprs;
}

// Resolve a call expression to a callee shape through the
// file index, or null when it is not a resolvable internal
// / library / super call. `caller` is the caller's contract
// context { file, contractName, bases, stateVars,
// stateVarTypes }. A bare call resolves through the bases
// (an inherited helper such as `_createRequest`); a member
// call on a state variable of known struct type resolves
// through the `using for` library binding; a qualified
// `Lib.fn(...)` call resolves through the library name;
// `super.fn(...)` resolves through the bases in
// linearization order. An unresolvable call (an external
// call, a builtin, a member call on a local of unknown
// type) is null — fail closed.
function resolveCallShape(callNode, caller, fileIndex) {
  if (!callNode || callNode.type !== 'CallExpression' || !callNode.callee) return null;
  const callee = callNode.callee;
  if (callee.type === 'Identifier') {
    return fileIndex.resolveBareCall(
      caller.file, caller.contractName, callee.name,
      { file: caller.file, contractName: caller.contractName },
      caller.bases,
    );
  }
  if (callee.type !== 'MemberExpression' || callee.computed
    || !callee.property || callee.property.type !== 'Identifier') return null;
  const method = callee.property.name;
  if (callee.object && callee.object.type === 'Identifier'
    && callee.object.name === 'super') {
    return fileIndex.resolveSuperFunction(
      caller.file, caller.contractName, method, caller.bases,
    );
  }
  if (callee.object && callee.object.type === 'Identifier') {
    const receiver = callee.object.name;
    if (caller.stateVars.has(receiver)) {
      const typeText = caller.stateVarTypes
        && caller.stateVarTypes.get(receiver);
      if (typeof typeText === 'string' && typeText !== '') {
        return fileIndex.resolveLibraryCall(caller.file, typeText, method);
      }
      return null;
    }
    return fileIndex.resolveQualifiedCall(caller.file, receiver, method);
  }
  return null;
}

// Check (2), recursive: prove a function's return value is
// a fresh protocol id. Every return expression must be an
// increment of a stored counter, or a call to a function
// whose return is provably fresh. Returns { fresh: true,
// counters: [...] } (every counter any return path can
// produce — each must pass the monotonicity check) or
// { fresh: false }. `caller` is the function's contract
// context; `seen` guards cycles, `depth` bounds the chain.
function proveFreshReturn(fn, caller, fileIndex, depth, seen) {
  if (!fn || !fn.body || depth <= 0) return { fresh: false };
  const key = `${caller.file || ''}::${caller.contractName || ''}::${fn.name}`;
  if (seen.has(key)) return { fresh: false };
  const nextSeen = new Set(seen);
  nextSeen.add(key);
  const exprs = functionReturnExprs(fn);
  if (exprs.length === 0) return { fresh: false };
  const counters = [];
  for (const expr of exprs) {
    const inc = incrementOfCounter(expr, fn, caller.stateVars);
    if (inc) {
      counters.push(inc);
      continue;
    }
    if (expr.type === 'CallExpression') {
      const shape = resolveCallShape(expr, caller, fileIndex);
      if (!shape || !shape.fn) return { fresh: false };
      const sub = proveFreshReturn(shape.fn, {
        file: shape.file,
        contractName: shape.contractName,
        bases: shape.record ? shape.record.bases : [],
        stateVars: shape.stateVars,
        stateVarTypes: shape.stateVarTypes,
      }, fileIndex, depth - 1, nextSeen);
      if (!sub.fresh) return { fresh: false };
      counters.push(...sub.counters);
      continue;
    }
    return { fresh: false };
  }
  return { fresh: true, counters };
}

// The computed-index property nodes of an lvalue, in
// source order (`vaultOf[id]` -> [id]; `m[a][b]` -> [b, a]
// — order is irrelevant, all must be fresh).
function lvalueKeyNodes(lvalueNode) {
  const keys = [];
  walkAstUnchecked(lvalueNode, false, (node) => {
    if (node.type === 'MemberExpression' && node.computed && node.property) {
      keys.push(node.property);
    }
  });
  return keys;
}

// The V9 proof for one write op. `holderFn` is the function
// holding the op (the entry itself for a direct op, the via
// target otherwise); `holder` is its contract context;
// `entryFn` is the entry the op was reached from, `via` the
// hop chain between them. All five checks must hold.
function writeKeysAreFresh(op, holderFn, holder, entryFn, via,
  functionsByName, stateVars, fileIndex) {
  if (!fileIndex || typeof fileIndex.resolveBareCall !== 'function'
    || typeof fileIndex.allContracts !== 'function') return false;
  if (!op.lvalueNode || !holderFn || !holderFn.body) return false;
  // Check (1): the root is a mapping state variable, and
  // every computed key is a plain identifier.
  const rootName = rootIdentifier(op.lvalueNode);
  if (!rootName || !stateVars.has(rootName)) return false;
  const rootType = holder.stateVarTypes && holder.stateVarTypes.get(rootName);
  if (typeof rootType !== 'string' || !rootType.trim().startsWith('mapping')) return false;
  const keys = lvalueKeyNodes(op.lvalueNode);
  if (keys.length === 0) return false;
  for (const keyNode of keys) {
    if (keyNode.type !== 'Identifier') return false;
    if (!proveKeyFresh(keyNode, holderFn, holder, entryFn, via,
      functionsByName, stateVars, fileIndex)) return false;
  }
  // Check (5): no other use of the same mapping under the
  // same key in the holder — the op's own lvalue subtree is
  // excluded by identity, so a read (`x = vaultOf[id]`) or
  // a second write under the same key disqualifies.
  const keyNames = new Set(keys.map((k) => k.name));
  const own = new Set();
  walkAstUnchecked(op.lvalueNode, false, (node) => {
    if (node.type === 'MemberExpression' && node.computed) own.add(node);
  });
  let otherUse = false;
  walkAstUnchecked(holderFn.body, false, (node) => {
    if (otherUse) return;
    if (node.type !== 'MemberExpression' || !node.computed || own.has(node)) return;
    if (rootIdentifier(node) !== rootName) return;
    if (node.property && node.property.type === 'Identifier'
      && keyNames.has(node.property.name)) otherUse = true;
  });
  return !otherUse;
}

// Checks (2)–(4) for one key identifier: it is not a
// parameter of the holder; exactly one assignment defines
// it there, minting the id through a call (or directly
// `++counter`); every counter it can come from is
// monotonic; and the key traces STATE through the
// value-flow machinery.
function proveKeyFresh(keyNode, holderFn, holder, entryFn, via,
  functionsByName, stateVars, fileIndex) {
  const keyName = keyNode.name;
  if ((holderFn.params || []).some((p) => p.name === keyName)) return false;
  const defs = [];
  walkAstUnchecked(holderFn.body, false, (node) => {
    if (node.type === 'AssignmentExpression' && node.left
      && node.left.type === 'Identifier' && node.left.name === keyName) {
      defs.push(node);
    }
    if (node.type === 'VariableDeclarationStatement' && node.initialValue
      && (node.declarations || []).some((d) => d.name === keyName)) {
      defs.push(node);
    }
  });
  if (defs.length !== 1) return false;
  const def = defs[0];
  const rhs = def.type === 'AssignmentExpression' ? def.right : def.initialValue;
  if (!rhs) return false;
  if (def.type === 'AssignmentExpression' && def.operator !== '=') return false;
  let counters;
  if (rhs.type === 'UpdateExpression' && rhs.operator === '++') {
    const inc = incrementOfCounter(rhs, holderFn, holder.stateVars);
    if (!inc) return false;
    counters = [inc];
  } else if (rhs.type === 'CallExpression') {
    const shape = resolveCallShape(rhs, holder, fileIndex);
    if (!shape || !shape.fn) return false;
    const sub = proveFreshReturn(shape.fn, {
      file: shape.file,
      contractName: shape.contractName,
      bases: shape.record ? shape.record.bases : [],
      stateVars: shape.stateVars,
      stateVarTypes: shape.stateVarTypes,
    }, fileIndex, MAX_FRESH_KEY_DEPTH, new Set());
    if (!sub.fresh) return false;
    counters = sub.counters;
  } else {
    return false;
  }
  for (const counter of counters) {
    if (!counterIsMonotonic(counter, fileIndex)) return false;
  }
  const context = {
    file: holder.file, contractName: holder.contractName, bases: holder.bases,
  };
  return isStateDerived(traceValue(
    keyNode, entryFn, via || [], functionsByName, stateVars, fileIndex, context,
  ));
}

// --- hash-commitment binding (round 190, F-01: V10) -----------------------
//
// A state write under a hash-bound key with a bound
// value — the LidoLend `_accrueInterest` shape. The
// entry hashes its struct parameter into a local id
// (H1), requires the id's slot already filled before
// the first call toward the op (H2), the id is created
// only by a guarded creation function that binds
// id -> params (H3), and no other writer can mint
// slots for unregistered params (H4) — see
// src/detection/sol-hash-commitment.js. The detector
// rule then additionally shows the written value
// traces STATE with the bound parameter and id seeded
// as protocol state, and every computed key of the
// written slot is the bound id or traces STATE with
// the same seeds (a protocol-owned state variable
// such as the owner-set fee recipient — see
// lvalueKeysAreBound below). Covers `=`, `+=`, and
// (round 203) `-=` — the subtrahend is held to the
// same bound-value proof as an addend, and checked
// arithmetic reverts an underflow, so a decrement
// under a bound id with a bound subtrahend is the
// accrual shape with the sign flipped. An op in the
// entry itself (no hop) is also covered since round
// 203: H2 then requires the slot guard to precede the
// write itself instead of the first call toward a
// callee. All three proofs must hold; anything else
// fails closed (the finding stays).

// The entry-side names a callee parameter denotes,
// carried forward along the op's hop chain: a Map
// from names in the target function to the entry
// names they denote. Seeds are the entry's parameters
// and its call-assigned locals (both denote
// themselves); each hop maps the callee's parameters
// through the call-site arguments. Returns null when
// the chain cannot be followed.
function carryEntryNames(entryFn, via, functionsByName) {
  if (!entryFn || !entryFn.body) return null;
  let carried = new Map();
  for (const p of entryFn.params || []) {
    if (p && p.name) carried.set(p.name, p.name);
  }
  walkExpression(entryFn.body, (node) => {
    if (!node) return;
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (d && d.name) carried.set(d.name, d.name);
      }
    } else if (node.type === 'AssignmentExpression'
      && node.left && node.left.type === 'Identifier') {
      carried.set(node.left.name, node.left.name);
    }
  });
  let currentFn = entryFn;
  for (const hop of via || []) {
    const calleeFn = functionsByName.get(hop.function);
    if (!calleeFn) return null;
    const call = collectInternalCalls(currentFn, functionsByName)
      .find((c) => c.name === hop.function);
    if (!call) return null;
    const next = new Map();
    (calleeFn.params || []).forEach((param, index) => {
      if (!param.name) return;
      const arg = (call.args || [])[index];
      if (arg && arg.type === 'Identifier' && carried.has(arg.name)) {
        next.set(param.name, carried.get(arg.name));
      }
    });
    carried = next;
    currentFn = calleeFn;
  }
  return carried;
}

// Try the hash-commitment bound for one op: enumerate
// the entry's struct-typed parameters against its
// call-assigned locals and return the first pair the
// module proves ({ paramName, idName }), or null.
// The bound proof itself is the guard — a pair that
// is not a hash of the whole struct, has no entry
// guard, or has no guarded creation binding fails
// fast inside the module.
function proveHashCommitmentForOp(op, entryFn, functionsByName, stateVars, fileIndex, file, contract, byName) {
  if (!fileIndex || typeof fileIndex.getContract !== 'function') return null;
  if (!op || !op.lvalueNode || !op.valueNode) return null;
  if (!Array.isArray(op.via)) return null;
  if (!entryFn || !entryFn.body) return null;
  // Cheap shape pre-filter: the written key must be a
  // computed member key that is a bare identifier (the
  // bound id is checked exactly later).
  let hasComputedIdentKey = false;
  walkExpression(op.lvalueNode, (node) => {
    if (node && node.type === 'MemberExpression' && node.computed
      && node.property && node.property.type === 'Identifier') {
      hasComputedIdentKey = true;
    }
  });
  if (!hasComputedIdentKey) return null;
  // Round 203: a direct op (no hop) proves H2 against
  // the write's own position; a callee op against the
  // first call toward it, as before.
  const direct = op.via.length === 0;
  const firstHop = direct ? null : op.via[0].function;
  if (!direct && (typeof firstHop !== 'string' || firstHop === '')) return null;
  if (direct && (typeof op.line !== 'number' || typeof op.column !== 'number')) return null;
  // Candidate id locals: identifiers assigned from a
  // call in the entry.
  const idCandidates = new Set();
  walkExpression(entryFn.body, (node) => {
    if (!node) return;
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        const value = (d && d.initialValue) || node.initialValue;
        if (d && d.name && value && value.type === 'CallExpression') idCandidates.add(d.name);
      }
    } else if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier'
      && node.right && node.right.type === 'CallExpression') {
      idCandidates.add(node.left.name);
    }
  });
  if (idCandidates.size === 0) return null;
  // Candidate struct parameters: entry parameters
  // whose type is not an elementary type.
  const PRIMITIVE_TYPE = /^(u?int\d*|bytes\d*|address|bool|string|bytes)$/;
  const paramCandidates = (entryFn.params || [])
    .filter((p) => p && p.name && typeof p.type === 'string' && p.type !== ''
      && !PRIMITIVE_TYPE.test(p.type))
    .map((p) => p.name);
  if (paramCandidates.length === 0) return null;
  const record = fileIndex.getContract(file, contract.name);
  const stateVarNodes = (record && Array.isArray(record.stateVarNodes))
    ? record.stateVarNodes : (contract.stateVars || []);
  const isGuarded = (name) => {
    const candidate = functionsByName.get(name);
    // hasAccessControl returns { guarded, via } — the
    // predicate needs the boolean, not the object
    // (an object is always truthy, which would make
    // every creation look guarded).
    return !!candidate && hasAccessControl(candidate, { contract, byName }).guarded;
  };
  for (const paramName of paramCandidates) {
    for (const idName of idCandidates) {
      const bound = proveHashCommitmentBound({
        fileIndex, file, contractName: contract.name, entryFn,
        functionsByName, stateVars, stateVarNodes,
        paramName, idName, firstHopFunction: firstHop,
        opPosition: direct ? { line: op.line, column: op.column } : null,
        isGuarded,
      });
      if (bound.proved) return { paramName, idName };
    }
  }
  return null;
}

// V10 key side (round 190, F-01): every computed
// key of the written slot must be the bound id or a
// value that traces STATE with the bound parameter
// and id seeded as protocol state — the LidoLend
// `position[id][feeRecipient]` shape, where the inner
// key is the owner-set fee recipient, a protocol-owned
// state variable. At least one key must be the bound
// id itself. A key derived from caller input traces
// TAINTED and fails closed. Residual, pinned: the
// trace is flow-insensitive — a state variable written
// from caller input earlier in the same call still
// reads STATE (the same limitation as the value-flow
// bar in V3/V6). A literal key is not accepted (no
// live case; fail closed).
function lvalueKeysAreBound(lvalueNode, boundIdName, boundParamName, targetFn, functionsByName, stateVars, fileIndex, context) {
  if (!lvalueNode || typeof boundIdName !== 'string' || boundIdName === '') return false;
  if (typeof boundParamName !== 'string' || boundParamName === '') return false;
  if (!targetFn || !targetFn.body) return false;
  let hasBoundKey = false;
  let ok = true;
  const keys = [];
  walkExpression(lvalueNode, (node) => {
    if (!node || node.type !== 'MemberExpression' || !node.computed) return;
    keys.push(node.property);
  });
  for (const key of keys) {
    if (!ok) break;
    if (key && key.type === 'Identifier' && key.name === boundIdName) {
      hasBoundKey = true;
      continue;
    }
    const traced = proveValueBoundToParams({
      fn: targetFn, valueNode: key,
      boundParamName, boundIdName,
      functionsByName, stateVars, fileIndex, context,
    });
    if (!traced.proved) ok = false;
  }
  return ok && hasBoundKey;
}

// --- base-dispatcher bridge (round 174, uniswap-c1) ----------------------

// Bare-identifier calls that can never be a
// base-contract dispatcher: Solidity builtins
// (`keccak256`, `require`, ...) and elementary type
// conversions (`uint256(x)`, `address(x)`). A pure
// dispatcher entry that only forwards to one of these
// has no unseen contract code behind it, so it never
// bridges. Member calls (`abi.decode`, `Lib.f`) never
// reach here — the dispatcher check only looks at bare
// identifiers.
const BRIDGE_IGNORED_CALLS = new Set([
  'require', 'assert', 'revert', 'keccak256', 'sha256',
  'ripemd160', 'ecrecover', 'addmod', 'mulmod', 'blockhash',
  'gasleft', 'selfdestruct',
]);

function isBridgeIgnoredCall(name) {
  if (BRIDGE_IGNORED_CALLS.has(name)) return true;
  return /^(u?int\d*|bytes\d*|address|bool|string|bytes)$/.test(name);
}

// Is this entry a pure dispatcher into an unseen base
// contract — a body of exactly one expression statement
// that is a bare-identifier call to a function NOT
// defined in this contract? Returns the unseen callee
// { name, line, column }, or null. A `return
// _getLocker();` is NOT a dispatcher: it forwards a
// VALUE, and the unknown callee is a value producer,
// not the action router (PositionManager.msgSender
// would otherwise bridge to the sweep — a false
// positive by construction). A view/pure entry never
// bridges either: it cannot call a state-changing
// override through the unseen base call in compiling
// code. A callee defined as a file-level free function
// is not a dispatcher: free functions cannot call back
// into the contract, so they are excluded via
// freeFunctionNames. Any other shape — a require, a
// second statement, a direct operation — is not a pure
// dispatcher and never bridges.
function pureDispatcherCall(fn, functionsByName, freeFunctionNames) {
  if (!fn.body) return null;
  if (fn.mutability === 'view' || fn.mutability === 'pure') return null;
  const statements = fn.body.body || [];
  if (statements.length !== 1) return null;
  const statement = statements[0];
  if (statement.type !== 'ExpressionStatement') return null;
  const expr = statement.expression;
  if (!expr || expr.type !== 'CallExpression') return null;
  const callee = expr.callee;
  if (!callee || callee.type !== 'Identifier') return null;
  if (functionsByName.has(callee.name)) return null;
  if (freeFunctionNames.has(callee.name)) return null;
  if (isBridgeIgnoredCall(callee.name)) return null;
  return { name: callee.name, line: expr.line, column: expr.column };
}

// Collect the sensitive operations reachable from an
// entry ONLY through the base-dispatcher bridge: the
// entry is a pure dispatcher (see pureDispatcherCall),
// so every same-contract internal function declared
// `override` is seeded as reachable through the unseen
// base call at depth 2, and the normal same-contract
// BFS continues from each seed up to MAX_CALL_DEPTH.
// The bridge hop is marked `{ bridge: true,
// bridgeFrom }` — it records the unseen call's site,
// never a fabricated call site inside the unseen base
// function. Seeds are internal / private overrides
// with a body; a public override is an entry in its
// own right, not a dispatch hook, and the entry itself
// is never a seed (the visited set holds it from the
// start). Sender-binding does not flow through the
// unseen call: every seed starts with an empty
// senderBound set. Returns [] when the entry is not a
// pure dispatcher or the contract defines no override
// hook — never an error, never a finding on its own.
function collectBridgedOps(entryFn, functionsByName, stateVars, freeFunctionNames) {
  const dispatch = pureDispatcherCall(entryFn, functionsByName, freeFunctionNames);
  if (!dispatch) return [];
  const seeds = [];
  for (const fn of functionsByName.values()) {
    if (!fn.override || !fn.body) continue;
    if (fn.visibility !== 'internal' && fn.visibility !== 'private' && fn.visibility !== null) continue;
    seeds.push(fn);
  }
  if (seeds.length === 0) return [];

  const ops = [];
  const tag = (list, via, inFunction) => {
    for (const op of list) ops.push({ ...op, via, inFunction });
  };
  const tagFnOps = (fn, via, senderBound) => {
    tag(
      collectStateWrites(fn, stateVars, senderBound).map((w) => ({
        type: 'state-write', variable: w.variable, line: w.line, column: w.column,
        selfKeyed: w.selfKeyed, selfKeyedPlain: w.selfKeyedPlain,
        assignOp: w.assignOp, rhsIdent: w.rhsIdent, rhsSlotPlus: w.rhsSlotPlus,
        rhsIsTimeState: w.rhsIsTimeState, lvalueRender: w.lvalueRender, keyParams: w.keyParams,
        valueNode: w.valueNode, lvalueNode: w.lvalueNode,
      })),
      via,
      fn.name,
    );
    tag(
      collectSensitiveCalls(fn).map((c) => ({
        type: c.kind, sink: c.sink, line: c.line, column: c.column,
        selfKeyed: false,
        amountNode: c.amountNode, recipientNode: c.recipientNode,
        recipientIsMsgSender: c.recipientIsMsgSender,
      })),
      via,
      fn.name,
    );
  };

  const visited = new Set([entryFn.name]);
  const queue = [];
  for (const seed of seeds) {
    if (visited.has(seed.name)) continue;
    visited.add(seed.name);
    // Depth 2: entry -> unseen base call -> override.
    // The hop records the unseen call's site and the
    // override it may dispatch to; there is no call
    // site inside the unseen function to record.
    const via = [{
      function: seed.name, callLine: dispatch.line, callColumn: dispatch.column,
      bridge: true, bridgeFrom: dispatch.name,
    }];
    tagFnOps(seed, via, new Set());
    queue.push({ fn: seed, depth: 2, via, senderBound: new Set() });
  }
  while (queue.length > 0) {
    const current = queue.shift();
    if (current.depth >= MAX_CALL_DEPTH) continue;
    for (const call of collectInternalCalls(current.fn, functionsByName)) {
      if (visited.has(call.name)) continue;
      visited.add(call.name);
      const callee = functionsByName.get(call.name);
      const via = [...current.via, {
        function: call.name, callLine: call.line, callColumn: call.column,
      }];
      const senderBound = new Set();
      (callee.params || []).forEach((param, index) => {
        if (!param.name) return;
        const arg = call.args[index];
        if (!arg) return;
        if (isMsgSender(arg) || (arg.type === 'Identifier' && current.senderBound.has(arg.name))) {
          senderBound.add(param.name);
        }
      });
      tagFnOps(callee, via, senderBound);
      queue.push({ fn: callee, depth: current.depth + 1, via, senderBound });
    }
  }
  return ops;
}

// Rank for bridged operations only (round 174): a
// fund-moving operation outranks a state write — the
// bridge is an over-approximation, so a bridged
// finding leads with the drain shape when one is
// reachable. Within one rank, source order decides,
// exactly as in the direct phase.
const BRIDGED_OP_RANK = {
  'fund-call': 0, selfdestruct: 0, delegatecall: 0, 'state-write': 1,
};

function sortBridgedOps(ops) {
  return [...ops].sort((a, b) => (
    (BRIDGED_OP_RANK[a.type] ?? 1) - (BRIDGED_OP_RANK[b.type] ?? 1)
    || a.line - b.line || a.column - b.column
  ));
}

// --- findings ------------------------------------------------------------

const IMPACT = 'An unauthenticated caller can invoke this function and perform the sensitive operation it guards nothing against — changing state, moving funds, or destroying the contract — with no authorization check in the way. The impact depends on the operation: an unprotected ownership write hands the contract over, an unprotected withdrawal drains it, an unprotected selfdestruct ends it.';
const REMEDIATION = 'Add an access-control modifier (onlyOwner, or a role check such as onlyRole) or a require(msg.sender == ...) guard at the top of the function. If the function is meant to be public (a deposit, a vote, a claim), document that explicitly — the detector cannot tell intent, so a deliberate public function should carry a comment saying so.';

function describeOperation(op) {
  switch (op.type) {
    case 'state-write':
      return `writes state variable ${op.variable}`;
    case 'fund-call':
      return `performs external fund-moving call ${op.sink}`;
    case 'selfdestruct':
      return 'calls selfdestruct';
    case 'delegatecall':
      return `performs delegatecall ${op.sink}`;
    default:
      return 'performs a sensitive operation';
  }
}

// Render the hop chain of an indirect operation as one
// plain sentence: `entry calls _a at line 10, _a calls
// _b at line 20; the operation sits in _b at line 30`.
// A direct operation renders as an empty string. A
// bridge hop (round 174) renders the unseen base call
// honestly instead of inventing a call site inside it:
// `entry calls _base at line 10 (a base-contract
// function whose body is not in this file); _hook
// overrides a base-contract function and may be
// reached from it through virtual dispatch`.
function describeHopChain(op, entryName) {
  if (!op.via || op.via.length === 0) return '';
  const hops = [];
  let caller = entryName;
  for (const hop of op.via) {
    if (hop.bridge) {
      hops.push(`${caller} calls ${hop.bridgeFrom} at line ${hop.callLine}, column ${hop.callColumn} (a base-contract function whose body is not in this file); ${hop.function} overrides a base-contract function and may be reached from it through virtual dispatch`);
    } else {
      hops.push(`${caller} calls ${hop.function} at line ${hop.callLine}, column ${hop.callColumn}`);
    }
    caller = hop.function;
  }
  return `${hops.join('; ')}; the operation sits in ${op.inFunction} at line ${op.line}, column ${op.column}`;
}

function makeFinding({ op, functionName, contractName }) {
  const line = op.line;
  const column = op.column;
  const where = `line ${line}, column ${column}`;
  const opKey = op.type === 'state-write' ? op.variable : op.sink;
  const hopChain = describeHopChain(op, functionName);
  const hopText = hopChain === '' ? '' : ` Reached through internal calls: ${hopChain}.`;
  const notes = `function ${functionName} in contract ${contractName} ${describeOperation(op)} at line ${line} with no access control (no allow-listed or delegated modifier, no require(msg.sender == ...) / role check, no if-revert guard, no internal auth-helper call)${hopChain === '' ? '' : `. Internal call chain: ${hopChain}`}`;
  // Direct operations keep the old id semantics
  // (opKey + line + column). An indirect operation
  // prefixes the entry name into the id key, so two
  // entries sharing one callee never share one id.
  const idKey = hopChain === '' ? opKey : `${functionName}:${opKey}`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, idKey, line, column, 'unprotected-sensitive-function'),
    title: `Missing access control on sensitive function ${functionName}`,
    vulnerability_type: 'broken access control',
    description: `Function ${functionName} in contract ${contractName} ${describeOperation(op)} without any access control. Anyone can call it, so the sensitive operation is exposed to unauthenticated callers.${hopText}`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-862',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-access-control --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${functionName} at ${where}.`,
      ...(hopChain === '' ? [] : [`Follow the internal call chain from ${functionName}: ${hopChain}.`]),
      'Verify out of band whether the function is meant to be public — a deposit, vote, or claim function that anyone may call is a false positive by design, and the detector cannot tell intent.',
    ],
    proof_of_concept: `Matched ${describeOperation(op)} at ${where} in function ${functionName}: no access control (no allow-listed or delegated modifier, no require(msg.sender == ...) / role check, no if-revert guard, no internal auth-helper call)${hopChain === '' ? '' : `. Internal call chain: ${hopChain}`}`,
    evidence: [{
      type: 'ast-function',
      kind: 'unprotected-sensitive-function',
      function: functionName,
      contract: contractName,
      line,
      column,
      operation: op,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- round-163 (G-12) narrowing ----------------------------------------

// One-shot initialization (round 163, G-12): a function
// named `initialize` that can run at most once — either
// it carries the OpenZeppelin `initializer` /
// `reinitializer` modifier (one-shot by construction:
// the modifier reverts once the contract is
// initialized), or its body requires a flag to be false
// (`require(!isInitialized, ...)`) and sets that flag to
// `true`. Such a function is the unprotected-initializer
// detector's domain, not this detector's: that detector
// already treats the `initializer` modifier as
// protection (round 109), and it flags the
// modifier-less flag pattern on its own (LidoLend /
// IrmRouter `initialize` stay flagged there). The name
// restriction is deliberate: a one-shot flag on a
// function NOT named `initialize` is outside the
// initializer detector's scope, so suppressing it here
// would lose all coverage of it. `onlyInitializing`
// is NOT one-shot for the entry — it only permits
// running during initialization — and stays unguarded
// here, as pinned by the round-109 tests.
function isOneShotInit(fn) {
  if (!fn || fn.name !== 'initialize' || !fn.body) return false;
  if ((fn.modifiers || []).includes('initializer')
    || (fn.modifiers || []).includes('reinitializer')) return true;
  const flags = new Set();
  walkExpression(fn.body, (node) => {
    if (node.type !== 'CallExpression') return;
    if (!node.callee || node.callee.type !== 'Identifier' || node.callee.name !== 'require') return;
    const arg = (node.arguments || [])[0];
    if (arg && arg.type === 'UnaryExpression' && arg.operator === '!'
      && arg.argument && arg.argument.type === 'Identifier') {
      flags.add(arg.argument.name);
    }
  });
  if (flags.size === 0) return false;
  let setsFlag = false;
  walkExpression(fn.body, (node) => {
    if (setsFlag) return;
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier' && flags.has(node.left.name)
      && node.right && node.right.type === 'Literal' && node.right.kind === 'boolean'
      && (node.right.value === true || node.right.value === 'true')) {
      setsFlag = true;
    }
  });
  return setsFlag;
}

// Self-funded entry (round 163, G-12): does this function
// pull a payment from the caller unconditionally — a
// TOP-LEVEL `transferFrom` / `safeTransferFrom(msg.sender,
// address(this), ...)` statement? Top-level only: a
// payment inside an `if` (e.g. "pay unless governor",
// Merkl's `increaseTokenBalance`) does not establish
// that every caller pays, so it does not count. A
// self-funded entry can only credit others with value
// the caller paid themselves (Morpho `supply` / `repay` /
// `supplyCollateral` credit `onBehalf` with shares bought
// with the caller's own tokens; a dispute stake buys the
// `disputer` slot). The rule covers DIRECT state writes
// only, never fund calls: a payout to `msg.sender` in
// the same body stays flagged (Morpho `liquidate` keeps
// its finding on the `safeTransfer(msg.sender, ...)`).
// Limit, pinned: the amount correspondence is NOT
// verified — a function pulling a nominal payment while
// crediting an unrelated party at a favorable rate would
// be missed. That shape is an accounting flaw, not a
// missing-access-control flaw, and no corpus label
// carries it.
const SELF_PAYMENT_MEMBERS = new Set(['transferFrom', 'safeTransferFrom']);

function hasUnconditionalSelfPayment(fn) {
  if (!fn.body) return false;
  for (const statement of fn.body.body || []) {
    if (statement.type !== 'ExpressionStatement') continue;
    const expr = statement.expression;
    if (!expr || expr.type !== 'CallExpression') continue;
    const callee = expr.callee;
    if (!callee || callee.type !== 'MemberExpression' || callee.computed) continue;
    const member = callee.property && callee.property.type === 'Identifier'
      ? callee.property.name : null;
    if (!SELF_PAYMENT_MEMBERS.has(member)) continue;
    const args = expr.arguments || [];
    if (args.length < 2) continue;
    if (isMsgSender(args[0]) && isAddressThis(args[1])) return true;
  }
  return false;
}

// --- round 181 (F-03): cross-function self-funded entry (R7-cross) --------

// Pull calls: the member names that pull value from a
// source account into the contract (`transferFrom` /
// `safeTransferFrom` move it to `address(this)`) or
// destroy it (`burn` / `burnFrom`).
const PULL_MEMBERS = new Set(['transferFrom', 'safeTransferFrom', 'burn', 'burnFrom']);

// The pull calls in a function body: a
// `transferFrom` / `safeTransferFrom` / `burn` /
// `burnFrom` call whose source argument is
// `msg.sender` or a parameter bound to it
// (`senderBound`), and — for the transfer pair —
// whose destination is `address(this)` (the pull
// moves the caller's funds INTO the contract; a
// transfer to anyone else is not a self-funded
// deposit). Returns [{ line, column }] in source
// order. A burn has no destination (the tokens are
// destroyed), so it needs only the source.
function findPullCalls(fn, senderBound) {
  const pulls = [];
  if (!fn.body) return pulls;
  const bound = senderBound || new Set();
  walkExpression(fn.body, (node) => {
    if (node.type !== 'CallExpression') return;
    const callee = node.callee;
    if (!callee || callee.type !== 'MemberExpression' || callee.computed) return;
    const member = callee.property && callee.property.type === 'Identifier'
      ? callee.property.name : null;
    if (!PULL_MEMBERS.has(member)) return;
    const args = node.arguments || [];
    if (args.length === 0) return;
    const source = args[0];
    const isSenderSource = isMsgSender(source)
      || (source.type === 'Identifier' && bound.has(source.name));
    if (!isSenderSource) return;
    if (member === 'transferFrom' || member === 'safeTransferFrom') {
      if (args.length < 2 || !isAddressThis(args[1])) return;
    }
    pulls.push({ line: node.line, column: node.column });
  });
  return pulls;
}

// Does a statement subtree contain a node at this
// line/column? A line/column pin (the op and the pull
// are both recorded with one).
function statementContains(node, line, column) {
  if (!node || typeof node !== 'object') return false;
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.line === line && current.column === column) found = true;
  });
  return found;
}

// Is the pull an unconditional top-level statement of
// this list (an expression statement), or of a nested
// block (recursively)? A pull inside an if / loop is
// conditional, so it does not count.
function pullIsUnconditionalIn(statements, pullLine, pullColumn) {
  for (const s of statements || []) {
    if (!s || typeof s !== 'object') continue;
    if (s.type === 'ExpressionStatement' && statementContains(s, pullLine, pullColumn)) return true;
    if (s.type === 'BlockStatement' && pullIsUnconditionalIn(s.body, pullLine, pullColumn)) return true;
  }
  return false;
}

// Does a pull call dominate a state-write op in the
// same function body — is the pull on every path to
// the op? A structural dominance check over the
// statement tree (round 181, F-03). The pull must
// precede the op in source order, and either sit
// before it in the same statement list, or sit in
// the same if/else branch before it. A pull inside
// one branch does not dominate an op in the other
// branch or after the if; a pull inside a loop body
// does not dominate code after the loop. Returns
// 'dominated' | 'not-dominated' | 'absent' (the op
// is not in this statement list's subtree).
function pullDominates(statements, pullLine, pullColumn, opLine, opColumn, pullSeen) {
  for (const stmt of statements || []) {
    if (!stmt || typeof stmt !== 'object') continue;
    const hasPull = statementContains(stmt, pullLine, pullColumn);
    const hasOp = statementContains(stmt, opLine, opColumn);
    if (hasOp) {
      if (pullSeen) return 'dominated';
      if (stmt.type === 'IfStatement') {
        if (statementContains(stmt.consequent, opLine, opColumn)) {
          return pullDominates([stmt.consequent], pullLine, pullColumn, opLine, opColumn, false);
        }
        if (stmt.alternate && statementContains(stmt.alternate, opLine, opColumn)) {
          return pullDominates([stmt.alternate], pullLine, pullColumn, opLine, opColumn, false);
        }
        return 'not-dominated';
      }
      if (stmt.type === 'BlockStatement') {
        return pullDominates(stmt.body, pullLine, pullColumn, opLine, opColumn, false);
      }
      if (stmt.type === 'ForStatement' || stmt.type === 'WhileStatement' || stmt.type === 'DoWhileStatement') {
        return pullDominates([stmt.body], pullLine, pullColumn, opLine, opColumn, false);
      }
      return 'not-dominated';
    }
    if (hasPull) {
      // The pull is in this statement. It dominates
      // later statements only when this statement is
      // unconditional — a top-level expression
      // statement, or a block holding the pull
      // unconditionally.
      if (stmt.type === 'ExpressionStatement') {
        pullSeen = true;
      } else if (stmt.type === 'BlockStatement'
        && pullIsUnconditionalIn(stmt.body, pullLine, pullColumn)) {
        pullSeen = true;
      }
      // A pull inside an if / loop does not dominate
      // what follows it.
    }
  }
  return 'absent';
}

// Empty-slot deployment fills (round 163, G-12): a write
// `M[K] = V` inside `if (V == address(0))`, where V was
// loaded from the same slot `M[K]` earlier in the
// function and V was just assigned a freshly deployed
// contract (`address(new X(...))`) inside the branch.
// The caller can only populate their own parameters'
// slot with an equivalent fresh deployment, never
// overwrite another entry or plant an arbitrary address
// (the stored value is a fresh deployment, not a
// caller-chosen address, and the zero-check blocks
// overwrites). Returns a Set of `variable:line:column`
// keys for the matching writes (direct ops only — the
// pattern is an entry-body pattern). Only top-level
// statements are scanned: the load, the if, and the
// write all sit at the top level in the factory shape.
function emptySlotDeploymentFills(fn) {
  const fills = new Set();
  if (!fn.body) return fills;
  const isZeroAddress = (node) => {
    if (!node) return false;
    if (node.type === 'Literal' && (node.value === 0 || node.value === '0')) return true;
    return node.type === 'CallExpression' && node.callee && node.callee.type === 'Identifier'
      && node.callee.name === 'address' && (node.arguments || []).length === 1
      && node.arguments[0].type === 'Literal'
      && (node.arguments[0].value === 0 || node.arguments[0].value === '0');
  };
  const isFreshDeployment = (node) => {
    if (!node) return false;
    if (node.type === 'NewExpression') return true;
    return node.type === 'CallExpression' && node.callee && node.callee.type === 'Identifier'
      && node.callee.name === 'address' && (node.arguments || []).length === 1
      && node.arguments[0].type === 'NewExpression';
  };
  // Locals loaded from a mapping slot so far (in source
  // order): local name -> { map, key }.
  const slotLoads = new Map();
  const recordLoad = (name, value) => {
    if (!name || !value) return;
    if (value.type === 'MemberExpression' && value.computed) {
      const map = rootIdentifier(value);
      if (map) slotLoads.set(name, { map, key: renderExpression(value.property) });
    }
  };
  for (const statement of fn.body.body || []) {
    if (!statement) continue;
    if (statement.type === 'VariableDeclarationStatement') {
      for (const d of statement.declarations || []) recordLoad(d.name, d.initialValue);
      continue;
    }
    if (statement.type === 'ExpressionStatement'
      && statement.expression && statement.expression.type === 'AssignmentExpression'
      && statement.expression.left && statement.expression.left.type === 'Identifier') {
      recordLoad(statement.expression.left.name, statement.expression.right);
      continue;
    }
    if (statement.type !== 'IfStatement') continue;
    const test = statement.test;
    if (!test || test.type !== 'BinaryExpression' || test.operator !== '==') continue;
    let local = null;
    if (test.left && test.left.type === 'Identifier' && isZeroAddress(test.right)) {
      local = test.left.name;
    } else if (test.right && test.right.type === 'Identifier' && isZeroAddress(test.left)) {
      local = test.right.name;
    }
    if (!local || !slotLoads.has(local)) continue;
    const slot = slotLoads.get(local);
    // Scan the consequent in order: the local must be
    // assigned a fresh deployment before the slot write,
    // and the slot write must store that same local.
    let fresh = false;
    const scan = (list) => {
      for (const inner of list || []) {
        if (!inner) continue;
        if (inner.type === 'BlockStatement') { scan(inner.body); continue; }
        if (inner.type === 'VariableDeclarationStatement') {
          for (const d of inner.declarations || []) {
            if (d && d.name === local && isFreshDeployment(d.initialValue)) fresh = true;
          }
          continue;
        }
        if (inner.type !== 'ExpressionStatement' || !inner.expression) continue;
        const expr = inner.expression;
        if (expr.type !== 'AssignmentExpression') continue;
        if (expr.left && expr.left.type === 'Identifier' && expr.left.name === local) {
          if (isFreshDeployment(expr.right)) fresh = true;
          continue;
        }
        if (!fresh) continue;
        const left = expr.left;
        if (left && left.type === 'MemberExpression' && left.computed
          && rootIdentifier(left) === slot.map
          && renderExpression(left.property) === slot.key
          && expr.right && expr.right.type === 'Identifier' && expr.right.name === local) {
          fills.add(`${rootIdentifier(left)}:${left.line}:${left.column}`);
        }
      }
    };
    scan([statement.consequent]);
  }
  return fills;
}

// --- round-175 (G-12) narrowing: R9 + R7b ---------------------------------
//
// R9 — allowance-gated write (the ERC4626 exit shape).
// An entry that can only act on an owner's position
// because the owner approved it — enforced by an
// OpenZeppelin ERC4626 `_withdraw` / `_spendAllowance`
// call naming that owner — is not an access-control
// hole for writes about that owner's position. The
// gate is name-based (the same trade-off the guard
// lists already accept for `_checkAuthorized` and
// `saturatingSub`): the callee is an inherited OZ
// function whose body is not in this file, so the
// name plus the argument shape is the evidence. A
// bare `_withdraw` / `_spendAllowance` call to a
// function DEFINED in this contract never counts as
// a gate — a visible body is judged by what it does,
// and for the in-contract `_withdraw` override the
// gate is the `super._withdraw` call inside it.
// The caller argument must denote the caller:
// `msg.sender`, a `_msgSender()` call, or a local
// assigned once from one of those in the same body
// (an entry parameter never denotes the caller —
// it is caller-chosen). Revert atomicity is what
// makes the gate sound for writes that precede the
// call in source order: if the allowance call
// reverts, the whole transaction reverts, so the
// write only persists when the caller was the owner
// or approved by the owner.
//
// R9a — a DIRECT state write keyed by the gated
// parameter P, in an entry that also reverts unless
// a gate quantity stays within the owner's balance
// (`balanceOf` / `maxWithdraw` / `maxRedeem`), and
// whose value is exactly a gate quantity (`+=
// assets`) or derives only from time and protocol
// state (`cooldownEnd = block.timestamp +
// cooldownDuration`). The bound ties the credited
// quantity to what the owner can actually withdraw;
// the value check ties the credited value to that
// bounded quantity (or to the clock). A write
// crediting any other quantity (`+= amount` where
// `amount` is not a gate quantity) stays flagged —
// that is the mint shape, and the gate does not
// authorize it. One looseness, documented: the
// bound must cover at least one gate quantity, not
// necessarily the credited one — the `_withdraw`
// assets/shares pair moves together (assets is the
// preview of shares), so a bound on either bounds
// the pair through the OZ conversion.
//
// R9b — a `-=` decrement whose subtrahend is a
// local assigned exactly once from an external call
// on a STORED contract (`LIDO_LEND.withdraw(...)`).
// The amount is whatever the stored protocol
// contract reports it did — protocol-determined,
// not caller-chosen — so decrementing the vault's
// accounting by it is faithful bookkeeping, and the
// gate ties the action to the owner's authorized
// exit. The stored-target restriction is load
// bearing: an external call on a CALLER-CHOSEN
// target (`IIrm(marketParams.irm).borrowRate(...)`)
// does NOT count — that is exactly why the
// `_accrueInterest` value-flow rule was rejected
// (see "Deliberately NOT narrowed").
// The gate for a callee op is read in the op's own
// function (the `super._withdraw` in the
// `_withdraw` override); the hop into that function
// must pass the entry's gated parameter as the
// argument for the gate's parameter, checked
// literally at the immediate call site (a deeper
// rename breaks the link and the rule simply does
// not fire).
//
// R7b — role-exempt conditional self-payment (the
// Merkl `increaseTokenBalance` shape). A top-level
// `if (!<role-call>(msg.sender)) <payment>` — or
// `if (<role-call>(msg.sender)) ... else <payment>`
// — where the payment is `transferFrom` /
// `safeTransferFrom(msg.sender, address(this), Q)`:
// every path to the write that follows either paid
// Q or holds the role. The write must accumulate
// exactly Q (`+= Q`, or `= <slot> + Q`, directly
// or through a one-hop setter whose call-site
// argument is `<slot> + Q`). Paying Q to credit
// someone with Q is a gift at the caller's own
// expense; the role branch is trusted the same way
// the guard rule trusts the role call. A credit of
// any other quantity, a payment of a different
// quantity, a payment in the wrong branch, or a
// write placed before the `if` all stay flagged.

const ALLOWANCE_GATE_CALLS = new Set(['_withdraw', '_spendAllowance']);
const PAYMENT_MEMBERS = new Set(['transferFrom', 'safeTransferFrom']);
const BALANCE_BOUND_CALLS = new Set(['balanceOf', 'maxWithdraw', 'maxRedeem']);

// Locals of this function body that denote the
// caller: assigned exactly once, from a
// `_msgSender()` call or from `msg.sender`.
// A name assigned anywhere else (another
// declaration, an assignment, a tuple slot) is not
// caller-denoting — the value could be anything.
function callerLocals(fn) {
  if (!fn.body) return new Set();
  const assigned = new Map();
  const candidates = new Set();
  walkExpression(fn.body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (!d || !d.name) continue;
        const value = d.initialValue !== null && d.initialValue !== undefined
          ? d.initialValue : node.initialValue;
        assigned.set(d.name, (assigned.get(d.name) || 0) + 1);
        if (value && ((value.type === 'CallExpression' && value.callee
          && value.callee.type === 'Identifier' && value.callee.name === '_msgSender')
          || isMsgSender(value))) {
          candidates.add(d.name);
        }
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.left && node.left.type === 'Identifier') {
      assigned.set(node.left.name, (assigned.get(node.left.name) || 0) + 1);
    }
  });
  for (const name of [...candidates]) {
    if ((assigned.get(name) || 0) !== 1) candidates.delete(name);
  }
  return candidates;
}

// Does this argument node denote the caller in a
// scope whose caller-denoting locals are `locals`?
function isCallerArg(node, locals) {
  if (!node) return false;
  if (isMsgSender(node)) return true;
  if (node.type === 'CallExpression' && node.callee
    && node.callee.type === 'Identifier' && node.callee.name === '_msgSender') return true;
  return node.type === 'Identifier' && locals.has(node.name);
}

// The allowance gates in one function body, given
// the caller-denoting locals of that body.
// Returns [{ param, quantities: Set<string> }] —
// one entry per gated parameter of this function.
// `param` must be a parameter of `fn`; the
// quantities are the gate call's quantity arguments
// that are bare identifiers. A bare `_withdraw` /
// `_spendAllowance` call counts only when the
// callee is NOT defined in this contract (an
// inherited OZ function); a `super._withdraw`
// call always counts (it IS the OZ enforcement).
function allowanceGates(fn, functionsByName, locals) {
  const gates = new Map();
  if (!fn.body) return [];
  const params = new Set((fn.params || []).map((p) => p.name).filter(Boolean));
  const add = (param, quantities) => {
    if (!param || !params.has(param)) return;
    if (!gates.has(param)) gates.set(param, new Set());
    for (const q of quantities || []) gates.get(param).add(q);
  };
  const qtyId = (node) => (node && node.type === 'Identifier' ? node.name : null);
  walkExpression(fn.body, (node) => {
    if (node.type !== 'CallExpression') return;
    const callee = node.callee;
    if (!callee) return;
    const args = node.arguments || [];
    // super._withdraw(caller, receiver, owner, assets, shares)
    if (callee.type === 'MemberExpression' && !callee.computed
      && callee.object && callee.object.type === 'Identifier' && callee.object.name === 'super'
      && callee.property && callee.property.type === 'Identifier'
      && callee.property.name === '_withdraw' && args.length >= 5
      && isCallerArg(args[0], locals)) {
      const param = args[2] && args[2].type === 'Identifier' ? args[2].name : null;
      add(param, [qtyId(args[3]), qtyId(args[4])].filter(Boolean));
      return;
    }
    if (callee.type !== 'Identifier' || !ALLOWANCE_GATE_CALLS.has(callee.name)) return;
    // _spendAllowance(owner, caller, amount)
    if (callee.name === '_spendAllowance' && args.length >= 3
      && isCallerArg(args[1], locals)) {
      const param = args[0] && args[0].type === 'Identifier' ? args[0].name : null;
      add(param, [qtyId(args[2])].filter(Boolean));
      return;
    }
    // _withdraw(caller, receiver, owner, assets, shares)
    // — only when the callee is NOT defined in this
    // contract (an inherited OZ function). A visible
    // definition is judged by its own body (its
    // super._withdraw), never by the name.
    if (callee.name === '_withdraw' && args.length >= 5
      && !functionsByName.has(callee.name) && isCallerArg(args[0], locals)) {
      const param = args[2] && args[2].type === 'Identifier' ? args[2].name : null;
      add(param, [qtyId(args[3]), qtyId(args[4])].filter(Boolean));
    }
  });
  return [...gates.entries()].map(([param, quantities]) => ({ param, quantities }));
}

// The balance bounds in one function body: "qty:param"
// keys for reverting checks that a quantity stays
// within the owner's balance — `require(qty <=
// balanceOf(owner))`, `if (qty > maxWithdraw(owner))
// revert ...`, and the mirrored / alternate-revert
// forms. `qty` and `param` must be bare identifiers.
function balanceBounds(fn) {
  const bounds = new Set();
  if (!fn.body) return bounds;
  const extract = (node) => {
    if (!node || node.type !== 'BinaryExpression') return null;
    const sides = [node.left, node.right];
    for (let i = 0; i < 2; i += 1) {
      const qty = sides[i];
      const bound = sides[1 - i];
      if (!qty || qty.type !== 'Identifier') continue;
      if (!bound || bound.type !== 'CallExpression') continue;
      if (callName(bound) === null || !BALANCE_BOUND_CALLS.has(callName(bound))) continue;
      const boundArgs = bound.arguments || [];
      if (boundArgs.length < 1 || !boundArgs[0] || boundArgs[0].type !== 'Identifier') continue;
      // The comparison direction, normalized to
      // "qty exceeds bound": `qty > bound` /
      // `qty >= bound` as written, `bound < qty` /
      // `bound <= qty` mirrored.
      const exceeds = (node.operator === '>' && i === 0)
        || (node.operator === '>=' && i === 0)
        || (node.operator === '<' && i === 1)
        || (node.operator === '<=' && i === 1);
      if (!exceeds) return null;
      return `${qty.name}:${boundArgs[0].name}`;
    }
    return null;
  };
  const checkGood = (node) => {
    // A `require(good)` / alternate-revert test states
    // the GOOD condition; flip it: good `qty <= bound`
    // / `qty < bound` means bad `qty > bound` /
    // `qty >= bound`. Reuse extract by swapping the
    // operator.
    if (!node || node.type !== 'BinaryExpression') return;
    const flipped = { ...node, operator: node.operator === '<=' ? '>' : node.operator === '<' ? '>=' : node.operator === '>' ? '<=' : node.operator === '>=' ? '<' : node.operator };
    const key = extract(flipped);
    if (key) bounds.add(key);
  };
  walkExpression(fn.body, (node) => {
    if (node.type === 'CallExpression' && node.callee
      && node.callee.type === 'Identifier' && node.callee.name === 'require') {
      checkGood((node.arguments || [])[0]);
      return;
    }
    if (node.type !== 'IfStatement') return;
    const key = extract(node.test);
    if (key && containsRevertCall(node.consequent)) bounds.add(key);
    if (node.alternate && containsRevertCall(node.alternate)) checkGood(node.test);
  });
  return bounds;
}

// The role-exempt conditional payment (R7b) in one
// entry body: a top-level `if (!<role-call>
// (msg.sender)) <payment>` (payment in the
// consequent) or `if (<role-call>(msg.sender))
// ... else <payment>` (payment in the alternate),
// where the payment is `transferFrom` /
// `safeTransferFrom(msg.sender, address(this), Q)`.
// Returns { qty, line } or null. The role call must
// be one of the guard list's role calls and must
// mention msg.sender — the same membership-gate
// shape the guard rule trusts.
function roleExemptPayment(fn) {
  if (!fn.body) return null;
  const paymentQty = (branch) => {
    const statements = !branch ? []
      : branch.type === 'BlockStatement' ? (branch.body || []) : [branch];
    for (const statement of statements) {
      if (!statement || statement.type !== 'ExpressionStatement') continue;
      const expr = statement.expression;
      if (!expr || expr.type !== 'CallExpression') continue;
      const callee = expr.callee;
      if (!callee || callee.type !== 'MemberExpression' || callee.computed) continue;
      if (!PAYMENT_MEMBERS.has(callName(expr))) continue;
      const args = expr.arguments || [];
      if (args.length < 3) continue;
      if (!isMsgSender(args[0]) || !isAddressThis(args[1])) continue;
      if (!args[2] || args[2].type !== 'Identifier') continue;
      return args[2].name;
    }
    return null;
  };
  const isRoleCall = (node) => node && node.type === 'CallExpression'
    && callName(node) !== null && ROLE_CALLS.has(callName(node)) && mentionsSender(node);
  for (const statement of fn.body.body || []) {
    if (!statement || statement.type !== 'IfStatement') continue;
    const test = statement.test;
    if (!test) continue;
    if (test.type === 'UnaryExpression' && test.operator === '!' && isRoleCall(test.argument)) {
      const qty = paymentQty(statement.consequent);
      if (qty) return { qty, line: statement.line };
    } else if (isRoleCall(test)) {
      const qty = paymentQty(statement.alternate);
      if (qty) return { qty, line: statement.line };
    }
  }
  return null;
}

// Is this local assigned exactly once in this
// function body, from an external call on a stored
// state variable (`LIDO_LEND.withdraw(...)`)?
// The call's object root must be a state variable
// of the contract (not a parameter, not a local) —
// a call on a caller-chosen target does NOT count.
// A parameter, a multiply-assigned local, or a
// value from any other shape returns false.
function storedCallResultLocal(fn, stateVars, name) {
  if (!fn.body || !name) return false;
  const params = new Set((fn.params || []).map((p) => p.name).filter(Boolean));
  const localNames = new Set();
  let assignments = 0;
  let storedCall = false;
  let callRoot = null;
  walkExpression(fn.body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (!d || !d.name) continue;
        localNames.add(d.name);
        if (d.name !== name) continue;
        assignments += 1;
        const value = d.initialValue !== null && d.initialValue !== undefined
          ? d.initialValue : node.initialValue;
        if (value && value.type === 'CallExpression' && value.callee
          && value.callee.type === 'MemberExpression' && !value.callee.computed
          && rootIdentifier(value.callee.object) !== null
          && stateVars.has(rootIdentifier(value.callee.object))) {
          storedCall = true;
          callRoot = rootIdentifier(value.callee.object);
        }
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.left && node.left.type === 'Identifier'
      && node.left.name === name) {
      assignments += 1;
    }
  });
  if (assignments !== 1 || !storedCall) return false;
  // The stored root must not be shadowed by a
  // parameter or a local of this function.
  if (!callRoot || params.has(callRoot) || localNames.has(callRoot)) return false;
  return stateVars.has(callRoot);
}

// The parameters of `calleeFn` that are bound to
// caller-denoting values at the call site recorded
// in `call` (the collectInternalCalls entry for
// that call), given the caller-denoting identifiers
// of the caller's scope (`callerLocals`).
function boundCallerParams(call, calleeFn, callerLocalsSet) {
  const bound = new Set();
  if (!call || !calleeFn) return bound;
  (calleeFn.params || []).forEach((param, index) => {
    if (!param.name) return;
    const arg = (call.args || [])[index];
    if (isCallerArg(arg, callerLocalsSet)) bound.add(param.name);
  });
  return bound;
}

// The entry parameters carried into `calleeFn` at
// the call site recorded in `call`, given the
// caller's carry map (callee-param -> entry-param
// for the caller, identity for the entry itself).
// Returns a Map from callee parameter name to the
// entry parameter it carries.
function carriedParams(call, calleeFn, callerCarried) {
  const carried = new Map();
  if (!call || !calleeFn) return carried;
  (calleeFn.params || []).forEach((param, index) => {
    if (!param.name) return;
    const arg = (call.args || [])[index];
    if (arg && arg.type === 'Identifier' && callerCarried.has(arg.name)) {
      carried.set(param.name, callerCarried.get(arg.name));
    }
  });
  return carried;
}

// --- round-175 (G-12) narrowing: R10 transient restrictive lock ---------
//
// R10 — a write to a bool state variable that is a
// transient restrictive lock (the Lido `_hook`
// reentrancy flag): the flag is set `true`, an
// external call happens, and the flag is cleared to
// `false` in the same block, and the flag is never
// read except negated. Setting such a flag can only
// ever make a guarded action revert or skip — it can
// never enable an action or a grant — so an
// unprotected write to it is not an access-control
// hole. The three conjuncts:
//   (a) the flag is written exactly twice in the
//       whole file, both plain `= <boolean literal>`,
//       in the same function and the same block,
//       `true` before `false`, with only expression
//       statements between them (a `return` or a
//       branch between them could leave the flag set,
//       so any other statement kind between them
//       disqualifies);
//   (b) every READ of the flag in the whole file is
//       at negative polarity (under `!`, or compared
//       equal to `false` / not-equal to `true`): the
//       flag's value only ever flows into a condition
//       that is false when the flag is set. A read at
//       positive polarity (`if (flag) grant`,
//       `require(flag)`, `x = flag`) disqualifies —
//       the check is a sufficient condition for
//       "setting the flag cannot enable anything",
//       not a necessary one, so exotic-but-safe
//       shapes are conservatively rejected;
//   (c) no assembly in a non-view / non-pure function
//       or modifier anywhere in the file: assembly is
//       invisible to (a) and (b) and could hide a
//       write or a positive read. Assembly in a view
//       / pure function cannot write state — the
//       compiler enforces view / pure including in
//       assembly — and can only disclose the flag, so
//       it does not disqualify.
// Residual, documented: a read or write of an
// `internal` flag from a derived contract in ANOTHER
// file is invisible (the same file-boundary
// limitation as the rest of this detector).

// The boolean value of a literal node, or null when
// the node is not a boolean literal. (Same check as
// isOneShotInit's flag test.)
function boolLiteralValue(node) {
  if (!node || node.type !== 'Literal' || node.kind !== 'boolean') return null;
  if (node.value === true || node.value === 'true') return true;
  if (node.value === false || node.value === 'false') return false;
  return null;
}

// Walk `node` for READS of identifier `name`,
// calling `onRead(negated)` for each. `negated`
// tracks whether the value is observed negated:
// `!x` flips it; `x == false` / `x != true` flip
// it; `x == true` / `x != false` leave it; every
// other context leaves it. Assignment left sides
// are walked in write mode (see walkWriteTarget):
// the write target itself is not a read, but
// computed index expressions inside it are reads
// (`m[name] = x` reads `name` as an index).
function walkPolarityReads(node, name, negated, onRead) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) walkPolarityReads(item, name, negated, onRead);
    return;
  }
  if (node.type === 'Identifier') {
    if (node.name === name) onRead(negated);
    return;
  }
  if (node.type === 'AssignmentExpression') {
    walkPolarityReads(node.right, name, negated, onRead);
    walkWriteTarget(node.left, name, negated, onRead);
    return;
  }
  if (node.type === 'UpdateExpression') {
    walkWriteTarget(node.argument, name, negated, onRead);
    return;
  }
  if (node.type === 'UnaryExpression' && node.operator === 'delete') {
    walkWriteTarget(node.argument, name, negated, onRead);
    return;
  }
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    walkPolarityReads(node.argument, name, !negated, onRead);
    return;
  }
  if (node.type === 'BinaryExpression' && (node.operator === '==' || node.operator === '!=')) {
    const litOf = (side) => (side && side.type === 'Literal' && side.kind === 'boolean'
      ? boolLiteralValue(side) : null);
    const leftLit = litOf(node.left);
    const rightLit = litOf(node.right);
    if (leftLit !== null && rightLit === null) {
      const flip = (node.operator === '==' && leftLit === false)
        || (node.operator === '!=' && leftLit === true);
      walkPolarityReads(node.right, name, flip ? !negated : negated, onRead);
      return;
    }
    if (rightLit !== null && leftLit === null) {
      const flip = (node.operator === '==' && rightLit === false)
        || (node.operator === '!=' && rightLit === true);
      walkPolarityReads(node.left, name, flip ? !negated : negated, onRead);
      return;
    }
    walkPolarityReads(node.left, name, negated, onRead);
    walkPolarityReads(node.right, name, negated, onRead);
    return;
  }
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) {
      for (const item of value) walkPolarityReads(item, name, negated, onRead);
    } else if (value && typeof value === 'object' && value.type) {
      walkPolarityReads(value, name, negated, onRead);
    }
  }
}

// Walk an assignment / update / delete TARGET for
// reads of `name`: the target itself is a write
// (not a read), but computed index expressions
// inside it are reads.
function walkWriteTarget(node, name, negated, onRead) {
  if (!node || typeof node !== 'object') return;
  if (node.type === 'Identifier') return;
  if (node.type === 'MemberExpression') {
    walkWriteTarget(node.object, name, negated, onRead);
    if (node.computed) walkPolarityReads(node.property, name, negated, onRead);
    return;
  }
  if (node.type === 'TupleExpression') {
    for (const el of node.elements || []) walkWriteTarget(el, name, negated, onRead);
    return;
  }
  walkPolarityReads(node, name, negated, onRead);
}

// The lock-suppressed write keys for this file:
// `variable:line:column` for the two writes of each
// qualifying restrictive lock (R10). Computed once
// per file (see the R10 note above for the three
// conjuncts).
function lockWriteKeys(program) {
  const keys = new Set();
  const allBodies = [];
  const collectBodies = (functions, modifiers) => {
    for (const fn of functions || []) if (fn.body) allBodies.push(fn);
    for (const mod of modifiers || []) if (mod.body) allBodies.push(mod);
  };
  for (const c of program.body.filter((n) => n.type === 'ContractDefinition')) {
    collectBodies(c.functions, c.modifiers);
  }
  for (const fn of program.body.filter((n) => n.type === 'FunctionDefinition')) {
    if (fn.body) allBodies.push(fn);
  }
  // (c) assembly gate, file-wide.
  for (const fn of allBodies) {
    let hasAssembly = false;
    walkExpression(fn.body, (node) => {
      if (node.type === 'AssemblyStatement') hasAssembly = true;
    });
    if (hasAssembly && fn.mutability !== 'view' && fn.mutability !== 'pure') return keys;
  }
  const boolVars = new Set();
  for (const c of program.body.filter((n) => n.type === 'ContractDefinition')) {
    for (const v of c.stateVars || []) {
      if (v.typeText === 'bool') boolVars.add(v.name);
    }
  }
  if (boolVars.size === 0) return keys;
  // (a) bool writes, file-wide by name: the pair must
  // be exactly two, in the same function and block.
  const writesByVar = new Map();
  const scanBlock = (block, fnName) => {
    if (!block || block.type !== 'BlockStatement') return;
    const statements = block.body || [];
    for (let i = 0; i < statements.length; i += 1) {
      const st = statements[i];
      if (!st || st.type !== 'ExpressionStatement' || !st.expression) continue;
      const expr = st.expression;
      if (expr.type !== 'AssignmentExpression' || expr.operator !== '=') continue;
      if (!expr.left || expr.left.type !== 'Identifier' || !boolVars.has(expr.left.name)) continue;
      const value = boolLiteralValue(expr.right);
      if (value === null) continue;
      if (!writesByVar.has(expr.left.name)) writesByVar.set(expr.left.name, []);
      writesByVar.get(expr.left.name).push({
        variable: expr.left.name, fnName, block, index: i,
        line: expr.left.line, column: expr.left.column, value,
      });
    }
  };
  for (const fn of allBodies) {
    walkStatements([fn.body], (statement) => {
      if (statement && statement.type === 'BlockStatement') scanBlock(statement, fn.name);
    });
  }
  for (const [variable, writes] of writesByVar) {
    if (writes.length !== 2) continue;
    const [first, second] = writes;
    if (first.value !== true || second.value !== false) continue;
    if (first.fnName !== second.fnName || first.block !== second.block) continue;
    if (first.index >= second.index) continue;
    // Only expression statements between the pair.
    const statements = first.block.body || [];
    let cleanGap = true;
    for (let i = first.index + 1; i < second.index; i += 1) {
      if (!statements[i] || statements[i].type !== 'ExpressionStatement') cleanGap = false;
    }
    if (!cleanGap) continue;
    // (b) every read of the flag in the file is at
    // negative polarity.
    let positiveRead = false;
    for (const fn of allBodies) {
      walkPolarityReads(fn.body, variable, false, (negated) => {
        if (!negated) positiveRead = true;
      });
      if (positiveRead) break;
    }
    if (positiveRead) continue;
    keys.add(`${first.variable}:${first.line}:${first.column}`);
    keys.add(`${second.variable}:${second.line}:${second.column}`);
  }
  return keys;
}

// --- analysis ------------------------------------------------------------

function analyzeSolidity(source, fileIndex, file) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const byName = new Map(contracts.map((contract) => [contract.name, contract]));
  // File-level free functions (round 174): a pure
  // dispatcher entry never bridges through one — a free
  // function cannot call back into the contract.
  const freeFunctionNames = new Set(
    program.body
      .filter((node) => node.type === 'FunctionDefinition')
      .map((node) => node.name),
  );
  const findings = [];
  // Round 175 (G-12): R10 restrictive locks, computed
  // once per file (see lockWriteKeys).
  const lockKeys = lockWriteKeys(program);
  for (const contract of contracts) {
    const stateVars = effectiveStateVars(contract, byName);
    // Internal-call targets for this contract only:
    // functions with a body, keyed by name. A callee
    // defined in a base contract or another file is
    // not in this map and is never followed (round 158
    // limit — same-contract only).
    const functionsByName = new Map(
      (contract.functions || [])
        .filter((fn) => fn.kind === 'function' && fn.body)
        .map((fn) => [fn.name, fn]),
    );
    for (const fn of contract.functions || []) {
      if (fn.kind !== 'function') continue;
      if (!fn.body) continue;
      if (!EXTERNAL_VISIBILITY.has(fn.visibility)) continue;
      // One-shot initialization (round 163, G-12) is the
      // unprotected-initializer detector's domain, not
      // this detector's — see isOneShotInit.
      if (isOneShotInit(fn)) continue;
      // The guard check gets the contract context (round
      // 128): a modifier whose body is itself guarded, or
      // a call to a known-guarded internal auth helper,
      // counts as a guard. The guard check runs on the
      // entry alone — never on a callee (round 158).
      const guard = hasAccessControl(fn, { contract, byName });
      if (guard.guarded) continue;
      // Round 163 (G-12) op filtering: a self-keyed
      // state write (the caller's own slot) and a direct
      // state write in a self-funded entry are not
      // sensitive operations, and neither is an
      // empty-slot deployment fill. Fund calls are never
      // filtered by these rules. One finding per entry
      // function still holds: the finding fires on the
      // earliest REMAINING operation, if any.
      const selfFunded = hasUnconditionalSelfPayment(fn);
      const slotFills = emptySlotDeploymentFills(fn);
      // Round 175 (G-12) entry-level facts for R9a /
      // R9b / R7b (see the round-175 section above).
      const entryLocals = callerLocals(fn);
      const entryGates = allowanceGates(fn, functionsByName, entryLocals);
      const entryBounds = balanceBounds(fn);
      const rolePay = roleExemptPayment(fn);
      // Walk an op's hop chain from this entry,
      // tracking which entry parameter each
      // function's parameters carry, which parameters
      // denote the caller, and the gates of the
      // function holding the op. Returns null when
      // the chain cannot be followed (an unknown
      // function or a missing call site — the same
      // first-call-site approximation the sender
      // binding already uses). For a direct op the
      // context is the entry itself (identity carry).
      const hopContext = (op) => {
        let currentFn = fn;
        let currentCarried = new Map(
          (fn.params || []).map((p) => [p.name, p.name]).filter(([name]) => name),
        );
        let currentCallerish = new Set(entryLocals);
        // Round 181 (F-03): the sender-bound
        // parameters of the current function — the
        // parameters bound to msg.sender at the call
        // site that reached it (empty for the entry
        // itself; tracked transitively, like the
        // sender binding in collectReachableOps).
        let currentSenderBound = new Set();
        let lastCall = null;
        for (const hop of op.via || []) {
          const calleeFn = functionsByName.get(hop.function);
          if (!calleeFn) return null;
          const call = collectInternalCalls(currentFn, functionsByName)
            .find((c) => c.name === hop.function);
          if (!call) return null;
          const nextCarried = carriedParams(call, calleeFn, currentCarried);
          const nextCallerish = new Set([
            ...callerLocals(calleeFn),
            ...boundCallerParams(call, calleeFn, currentCallerish),
          ]);
          const nextSenderBound = boundCallerParams(call, calleeFn, currentCallerish);
          lastCall = call;
          currentFn = calleeFn;
          currentCarried = nextCarried;
          currentCallerish = nextCallerish;
          currentSenderBound = nextSenderBound;
        }
        return {
          targetFn: currentFn,
          targetGates: allowanceGates(currentFn, functionsByName, currentCallerish),
          targetCarried: currentCarried,
          targetSenderBound: currentSenderBound,
          lastCall,
        };
      };
      const keepOp = (op) => {
        // V6 (round 181, F-01): a fund call paying
        // `msg.sender` an amount that is
        // protocol-derived by value-flow (see
        // sol-value-flow.js) — the caller is paid
        // exactly what the protocol computed for them,
        // never a caller-chosen quantity. The SSV
        // `withdrawUnlocked` shape: `amount` comes
        // from a callee that reads only the caller's
        // own stored requests plus the chain clock.
        // The bar is STATE-derived, not merely
        // "not tainted": a fixed amount
        // (`token.transfer(msg.sender, 100)`) is a
        // literal the caller triggers at will — a
        // drain, not a protocol computation — so it
        // stays flagged. The recipient must be bare
        // `msg.sender` here; a sender-bound parameter
        // recipient is the V8 rule below (round 188).
        if (op.type === 'fund-call' && op.recipientIsMsgSender && op.amountNode) {
          if (isStateDerived(traceValue(op.amountNode, fn, op.via || [], functionsByName, stateVars))) {
            return false;
          }
        }
        // V8 (round 188, F-01 follow-up): the V6 bar
        // with a sender-bound recipient — a fund call
        // paying an amount that is STATE-derived to a
        // parameter bound to `msg.sender` at the call
        // site that reached the op's function, or to a
        // local assigned exactly once from
        // `msg.sender` / `_msgSender()` in that
        // function. The recipient denotes the caller
        // by construction, so the caller is paid
        // exactly what the protocol computed for them,
        // never a caller-chosen quantity. A bare entry
        // parameter is NOT sender-bound (it is
        // caller-chosen), so a payout to one stays
        // flagged — the same bar as V6, extended to
        // the binding the detector already tracks.
        if (op.type === 'fund-call' && op.amountNode
          && op.recipientNode && op.recipientNode.type === 'Identifier') {
          const v8ctx = hopContext(op);
          if (v8ctx && (v8ctx.targetSenderBound.has(op.recipientNode.name)
            || callerLocals(v8ctx.targetFn).has(op.recipientNode.name))) {
            if (isStateDerived(traceValue(op.amountNode, fn, op.via || [], functionsByName, stateVars))) {
              return false;
            }
          }
        }
        if (op.type !== 'state-write') return true;
        // R2 suppresses a self-keyed write only in its
        // plain shape (plain `=` of a simple value,
        // `delete`, or an accumulation of a paid-only
        // value): an accumulation of a caller-chosen
        // quantity is the mint shape and stays flagged
        // (coordinator second pass).
        if (op.selfKeyed && op.selfKeyedPlain) return false;
        if (op.via.length === 0 && selfFunded) return false;
        if (slotFills.has(`${op.variable}:${op.line}:${op.column}`)) return false;
        // R10 (round 175): a write of a transient
        // restrictive lock — the flag is set and
        // cleared in one block and never read except
        // negated, so setting it can only block.
        if (lockKeys.has(`${op.variable}:${op.line}:${op.column}`)) return false;
        // R9a (round 175): a direct write keyed by a
        // gated parameter, in an entry that bounds a
        // gate quantity by the owner's balance, whose
        // value is exactly a gate quantity or derives
        // only from time and protocol state.
        if (op.via.length === 0) {
          for (const gate of entryGates) {
            if (!op.keyParams || !op.keyParams.includes(gate.param)) continue;
            const bounded = [...gate.quantities]
              .some((q) => entryBounds.has(`${q}:${gate.param}`));
            if (!bounded) continue;
            const valueIsQty = (op.assignOp === '+=' || op.assignOp === '=')
              && ((op.rhsIdent && gate.quantities.has(op.rhsIdent))
                || (op.rhsSlotPlus && gate.quantities.has(op.rhsSlotPlus)));
            const valueIsTime = op.assignOp === '=' && op.rhsIsTimeState;
            if (valueIsQty || valueIsTime) return false;
          }
        }
        // R9b (round 175): a `-=` decrement whose
        // subtrahend is a local assigned exactly once
        // from an external call on a stored contract,
        // in a function gated on a parameter carrying
        // an entry parameter.
        if (op.assignOp === '-=' && op.rhsIdent) {
          const ctx = hopContext(op);
          if (ctx) {
            // V4 (round 181, F-01): computed lazily
            // once per op, inside the gate loop — the
            // same gated leg, but the subtrahend is
            // protocol-derived by value-flow rather
            // than a stored-call result. The
            // stored-call check is a special case of
            // "protocol-derived". The bar is
            // STATE-derived, not merely "not tainted":
            // a subtrahend of `1` (the round-175
            // negative case — an internal call
            // returning a literal) is a constant the
            // caller triggers at will, so it stays
            // flagged. The gate requirement is KEPT: a
            // protocol-derived subtrahend alone does
            // not make the decrement safe, because a
            // caller-chosen KEY could still drain a
            // victim's slot; the allowance gate is
            // what authorizes acting on that key.
            let rhsIsClean = null;
            for (const gate of ctx.targetGates) {
              if (!ctx.targetCarried.has(gate.param)) continue;
              if (storedCallResultLocal(ctx.targetFn, stateVars, op.rhsIdent)) return false;
              if (rhsIsClean === null) {
                rhsIsClean = !!op.valueNode
                  && isStateDerived(traceValue(op.valueNode, fn, op.via || [], functionsByName, stateVars));
              }
              if (rhsIsClean) return false;
            }
          }
        }
        // V7 (round 188, F-01): a loop-bounded
        // settlement decrement — a `-=` write whose
        // subtrahend is `B - R`, where `R` is a loop
        // remainder provably bounded by the budget `B`
        // (initialized `R = B`, decremented only by
        // checked `-=` inside a loop, so checked
        // arithmetic keeps `0 <= R <= B` and the
        // subtrahend in `[0, B]`), `B` is a conversion
        // of exactly one entry parameter plus protocol
        // state, that parameter is bounded by the
        // owner's balance, and the function burns from
        // the same owner with an allowance gate. See
        // src/detection/sol-loop-invariant.js for the
        // seven conjuncts and the pinned limits (the
        // burn amount is not shown to equal the settled
        // amount; direct ops only). The LidoLend
        // `settle` / `fallbackExit` shape: the caller
        // can move the managed supply by at most the
        // conversion of their own balance-limited
        // shares, and those shares are burned from the
        // owner.
        if (op.type === 'state-write' && op.assignOp === '-=' && op.via.length === 0 && op.valueNode) {
          const proof = proveLoopBoundedDecrement({
            fn, op, functionsByName, stateVars,
            bounds: entryBounds, gates: entryGates, source,
          });
          if (proof.proved) return false;
        }
        // R7-cross (round 181, F-03): a state write in
        // a callee, dominated by a pull from a
        // sender-bound parameter in the same callee —
        // the `bridgeERC20To` shape. The entry forwards
        // `msg.sender` as `_from` to
        // `_initiateBridgeERC20`, which pulls
        // (`safeTransferFrom(_from, address(this),
        // ...)`) or burns (`burn(_from, ...)`) from
        // `_from` before the `deposits` write, in the
        // same branch. The pull must dominate the op
        // (see pullDominates): a pull in one branch
        // does not cover an op in the other branch or
        // after the if. Limit, pinned: the amount
        // correspondence is NOT verified (the same
        // limitation as R7) — a pull of a nominal
        // amount while crediting an unrelated party
        // would be missed. Also pinned: a pull in the
        // ENTRY with the op in a callee is not covered
        // — only a pull in the op's own function (the
        // R7-entry rule below, round 188, covers the
        // entry-pull half).
        if (op.via.length > 0) {
          const ctx = hopContext(op);
          if (ctx) {
            const pulls = findPullCalls(ctx.targetFn, ctx.targetSenderBound);
            for (const pull of pulls) {
              if (pullDominates(
                ctx.targetFn.body ? ctx.targetFn.body.body : [],
                pull.line, pull.column, op.line, op.column, false,
              ) === 'dominated') return false;
            }
          }
        }
        // R7-entry (round 188, F-01 follow-up): the
        // missing third combination of the self-funded
        // rules — the pull is an unconditional top-level
        // statement in the ENTRY (from `msg.sender` or
        // a caller-denoting local, into `address(this)`
        // or a burn), and the op is in a callee the
        // entry calls after the pull. The pull must
        // dominate the call site to the first hop (the
        // same structural dominance as R7-cross, run
        // over the entry body against the call site
        // instead of the op): a pull after the call, or
        // inside a branch, does not cover the op. The
        // op itself must be an accumulation (`+=`) of
        // a parameter of the callee — the callee does
        // the crediting. A plain store (`=` of a
        // parameter the entry computed, e.g. the
        // round-175 one-hop setter
        // `_setBalance(user, balances[user] + amount)`)
        // is NOT covered: a store can destroy the
        // slot's previous value, and that shape is
        // R7b's territory, gated on a role-exempt
        // payment — so it stays flagged here. The
        // amount correspondence is NOT verified (the
        // same limitation as R7 / R7-cross), and the
        // first-call-site approximation applies (an
        // entry calling the same callee twice is judged
        // on its first call site, like the rest of the
        // detector).
        if (op.via.length > 0 && op.assignOp === '+=' && op.rhsIdent) {
          const firstHop = collectInternalCalls(fn, functionsByName)
            .find((c) => c.name === op.via[0].function);
          if (firstHop) {
            const entryPulls = findPullCalls(fn, entryLocals);
            for (const pull of entryPulls) {
              if (!pullIsUnconditionalIn(fn.body ? fn.body.body : [], pull.line, pull.column)) continue;
              if (pullDominates(
                fn.body ? fn.body.body : [],
                pull.line, pull.column, firstHop.line, firstHop.column, false,
              ) !== 'dominated') continue;
              const ctx = hopContext(op);
              const targetParams = new Set(
                (ctx && ctx.targetFn && ctx.targetFn.params || []).map((p) => p.name).filter(Boolean),
              );
              if (targetParams.has(op.rhsIdent)) return false;
            }
          }
        }
        // R7b (round 175): a write accumulating
        // exactly the quantity the role-exempt payment
        // pulled, placed after the payment `if` —
        // directly, or through a one-hop setter whose
        // call-site argument is `<slot> + <qty>`.
        if (rolePay && (op.assignOp === '+=' || op.assignOp === '=')) {
          if (op.via.length === 0 && op.line > rolePay.line) {
            if (op.assignOp === '+=' && op.rhsIdent === rolePay.qty) return false;
            if (op.assignOp === '=' && op.rhsSlotPlus === rolePay.qty) return false;
          } else if (op.via.length === 1 && op.assignOp === '=' && op.rhsIdent) {
            const ctx = hopContext(op);
            if (ctx && ctx.lastCall && ctx.lastCall.line > rolePay.line) {
              const calleeFn = ctx.targetFn;
              const paramIndex = (calleeFn.params || [])
                .findIndex((p) => p.name === op.rhsIdent);
              const arg = paramIndex >= 0 ? (ctx.lastCall.args || [])[paramIndex] : null;
              if (arg && arg.type === 'BinaryExpression' && arg.operator === '+') {
                const sideIsSlot = (side) => !!side
                  && renderExpression(side) === op.lvalueRender;
                const sideIsQty = (side) => !!side && side.type === 'Identifier'
                  && side.name === rolePay.qty;
                if ((sideIsSlot(arg.left) && sideIsQty(arg.right))
                  || (sideIsSlot(arg.right) && sideIsQty(arg.left))) return false;
              }
            }
          }
        }
        // V3 (round 181, F-01): a plain `=` write whose
        // value is protocol-derived by value-flow and
        // whose keys are protocol-derived or own-slot
        // — the caller cannot choose the value being
        // written, so the write cannot enrich the
        // caller with a caller-chosen quantity. The
        // bar is STATE-derived, not merely "not
        // tainted": a literal value (`totalSupply =
        // 1`, `locked = true`) is a fixed value the
        // caller triggers at will — a sensitive state
        // change — so it stays flagged. `+=` / `-=` /
        // `++` / `--` / `delete` are excluded: an
        // accumulation rewrites the slot's own
        // (possibly caller-influenced) value, so the
        // value is not entirely the right-hand side.
        // What V3 deliberately does NOT close, pinned:
        // a value that is a stored read under a
        // CALLER-CHOSEN key (Lido `syncQuorumFrontier`
        // picks a stored heartbeat by passing a
        // guardian list; `_accrueInterest` reads an
        // IRM through a caller-chosen market) — the
        // trace reports those tainted, and a looser
        // bar would also close `amount =
        // balances[victim]`, a real hole. Those stay
        // flagged with the reason recorded in the FP
        // corpus.
        if (op.assignOp === '=' && op.valueNode) {
          if (isStateDerived(traceValue(op.valueNode, fn, op.via || [], functionsByName, stateVars))
            && lvalueKeysAreClean(op.lvalueNode, fn, op.via || [], functionsByName, stateVars)) {
            return false;
          }
        }
        // V9 (round 190, F-01): a plain `=` write whose
        // VALUE may be caller-chosen, but whose KEYS are
        // protocol-fresh — the write can only create a
        // new slot, never overwrite another user's entry
        // (see writeKeysAreFresh: mapping root, exactly
        // one minting assignment per key, a monotonic
        // stored counter behind every return path, the
        // STATE cross-check, and no other use of the
        // same mapping under the same key). The holder
        // is the entry itself for a direct op, the via
        // target otherwise (same-contract hops only —
        // an unresolvable holder fails closed). V3
        // above deliberately does NOT take the file
        // index: V9 and V10 are the only rules that
        // consume it, so every other rule keeps its
        // round-188 behavior exactly.
        if (op.assignOp === '=' && op.lvalueNode && fileIndex) {
          const holderFn = (op.via || []).length === 0
            ? fn : (hopContext(op) || {}).targetFn;
          if (holderFn) {
            const holder = {
              file,
              contractName: contract.name,
              bases: contract.bases || [],
              stateVars,
              // Round 190: inherited state-variable types
              // resolve through the file index, so a
              // library call on an inherited state
              // variable (e.g. `_book` in ExitBookBase)
              // resolves instead of failing closed.
              stateVarTypes: effectiveStateVarTypes(contract, byName, fileIndex, file),
            };
            if (writeKeysAreFresh(op, holderFn, holder, fn, op.via || [],
              functionsByName, stateVars, fileIndex)) return false;
          }
        }
        // V10 (round 190, F-01): a `=`, `+=`, or `-=`
        // write under a hash-bound key with a bound
        // value — the LidoLend `_accrueInterest` shape
        // (see proveHashCommitmentForOp above and
        // src/detection/sol-hash-commitment.js). The
        // entry-side names are carried to the target
        // function through the hop chain; the value
        // must trace STATE with the bound parameter
        // and id seeded as protocol state, and every
        // computed key of the written slot must be the
        // bound id or trace STATE with the same seeds
        // (see lvalueKeysAreBound). Round 203 closes
        // the two coverage gaps: `-=` (the subtrahend
        // takes the same bound-value proof; checked
        // arithmetic reverts an underflow) and a direct
        // op in the entry itself (no hop — the target
        // function is the entry, the carried names are
        // the entry's own, and H2 is proved against the
        // write's position).
        if ((op.assignOp === '=' || op.assignOp === '+=' || op.assignOp === '-=')
          && op.lvalueNode && op.valueNode && fileIndex) {
          const v10 = proveHashCommitmentForOp(op, fn, functionsByName, stateVars, fileIndex, file, contract, byName);
          if (v10) {
            const direct = (op.via || []).length === 0;
            const ctx = direct ? { targetFn: fn } : hopContext(op);
            if (ctx && ctx.targetFn) {
              const carried = direct
                ? new Map([[v10.paramName, v10.paramName], [v10.idName, v10.idName]])
                : carryEntryNames(fn, op.via || [], functionsByName);
              if (carried) {
                const targetParam = [...carried.entries()]
                  .find(([, entryName]) => entryName === v10.paramName);
                const targetId = [...carried.entries()]
                  .find(([, entryName]) => entryName === v10.idName);
                if (targetParam && targetId) {
                  const v10context = {
                    file, contractName: contract.name, bases: contract.bases || [],
                    stateVarTypes: effectiveStateVarTypes(contract, byName, fileIndex, file),
                  };
                  const valueProof = proveValueBoundToParams({
                    fn: ctx.targetFn, valueNode: op.valueNode,
                    boundParamName: targetParam[0], boundIdName: targetId[0],
                    functionsByName, stateVars, fileIndex,
                    context: v10context,
                  });
                  if (valueProof.proved && lvalueKeysAreBound(
                    op.lvalueNode, targetId[0], targetParam[0], ctx.targetFn,
                    functionsByName, stateVars, fileIndex, v10context,
                  )) return false;
                }
              }
            }
          }
        }
        return true;
      };
      let ops = collectReachableOps(fn, functionsByName, stateVars)
        .filter(keepOp)
        .sort((a, b) => (
          a.line - b.line || a.column - b.column
        ));
      // Base-dispatcher bridge (round 174): ONLY when
      // the direct + same-contract phase found nothing
      // — the bridge is a last resort, so it can only
      // ADD a finding for a previously silent entry,
      // never change an existing finding's operation.
      // Bridged ops rank fund-moving operations first
      // (see sortBridgedOps).
      if (ops.length === 0) {
        ops = sortBridgedOps(
          collectBridgedOps(fn, functionsByName, stateVars, freeFunctionNames)
            .filter(keepOp),
        );
      }
      if (ops.length === 0) continue;
      // Round 181 (F-01): the value-flow node fields
      // are analysis inputs only — strip them before
      // the finding is built, so no AST subtree ever
      // reaches the finding JSON (the evidence
      // `operation` carries the whole op object).
      for (const op of ops) {
        delete op.valueNode;
        delete op.lvalueNode;
        delete op.amountNode;
        delete op.recipientNode;
      }
      findings.push(makeFinding({
        op: ops[0],
        functionName: fn.name,
        contractName: contract.name,
      }));
    }
  }
  return findings;
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned; the caller counts those in
// `skipped`. Returns { rawFindings, truncated }.
//
// This envelope follows the reentrancy detector's pattern
// (batch / single, content cap, finding cap, ids from the
// record, normalization through normalizeRawFinding) but
// it is its OWN function: the reentrancy envelope is
// specific to that detector's analysis, and this
// detector's scanRecord parses Solidity and runs the
// access-control analysis instead.
function scanRecord(record) {
  if (typeof record.content !== 'string' || record.content.trim() === '') {
    throw new Error(`${DETECTOR_NAME}: record has no non-empty string "content" to scan.`);
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`${DETECTOR_NAME}: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.language !== undefined && record.language !== null) {
    if (typeof record.language !== 'string' || !SOL_LANGUAGES.has(record.language.toLowerCase())) {
      throw new Error(`${DETECTOR_NAME}: record language is "${String(record.language)}", not Solidity.`);
    }
  }
  let rawFindings;
  try {
    // Round 190 (F-01): the analysis takes a file index
    // for the fresh-key rule (V9) — rebuilt from the
    // record on every scan (`record.files`, else the
    // record's own content as a single-file index; see
    // fileIndexForRecord). The index is built from data
    // the record already carries and is never written
    // back into it; every other rule ignores it, so a
    // record without an index analyzes exactly as before.
    // If index construction itself throws, the scan
    // proceeds without one (fail closed, finding kept).
    const file = typeof record.filename === 'string' && record.filename !== ''
      ? record.filename : 'record.sol';
    let fileIndex;
    try {
      fileIndex = fileIndexForRecord(record);
    } catch {
      fileIndex = undefined;
    }
    rawFindings = analyzeSolidity(record.content, fileIndex, file);
  } catch (error) {
    if (error instanceof SolParseError) {
      throw new Error(`${DETECTOR_NAME}: failed to parse content as Solidity: ${error.message}`);
    }
    throw error;
  }
  const truncated = Math.max(0, rawFindings.length - MAX_FINDINGS_PER_RECORD);
  const kept = rawFindings.slice(0, MAX_FINDINGS_PER_RECORD);

  // Ids come from the record itself (else from `defaults` at
  // normalization); a detector never invents them.
  for (const raw of kept) {
    if (typeof record.session_id === 'string' && record.session_id.trim() !== '') raw.session_id = record.session_id;
    if (typeof record.target_id === 'string' && record.target_id.trim() !== '') raw.target_id = record.target_id;
    if (typeof record.asset_id === 'string' && record.asset_id.trim() !== '') raw.asset_id = record.asset_id;
  }
  return { rawFindings: kept, truncated };
}

// Build the detector envelope for this detector:
// detector(input, defaults) -> { findings, skipped, errors }.
// A batch record `{ tool, results: [...] }` scans each result
// with the batch tool forced as discovery_tool (the stub
// convention); any other object is treated as a single
// content record. A non-object input throws
// DETECTOR_INVALID_INPUT. Bad records are counted in
// `skipped`, never thrown.
function solidityAccessControlDetector(input, defaults) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('DETECTOR_INVALID_INPUT: detector input must be an object (a content record or a { tool, results } batch).');
  }
  let records;
  let tool;
  if (Array.isArray(input.results)) {
    if (input.tool !== undefined && input.tool !== null && (typeof input.tool !== 'string' || input.tool.trim() === '')) {
      throw new Error('DETECTOR_INVALID_INPUT: batch tool must be a non-empty string when present.');
    }
    records = input.results;
    tool = typeof input.tool === 'string' && input.tool.trim() !== '' ? input.tool : undefined;
  } else {
    records = [input];
    tool = undefined;
  }

  const findings = [];
  const errors = [];
  let skipped = 0;
  for (const record of records) {
    try {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        throw new Error(`${DETECTOR_NAME}: each record must be an object with a "content" string.`);
      }
      const { rawFindings, truncated } = scanRecord(record);
      for (const raw of rawFindings) {
        if (tool) raw.discovery_tool = tool;
        findings.push(normalizeRawFinding(raw, defaults));
      }
      if (truncated > 0) {
        errors.push(`${DETECTOR_NAME}: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = solidityAccessControlDetector;
module.exports.solidityAccessControlDetector = solidityAccessControlDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CALL_DEPTH = MAX_CALL_DEPTH;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
