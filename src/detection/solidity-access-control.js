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
  hasAccessControl,
  effectiveStateVars,
  isMsgSender,
  renderExpression,
} = require('./sol-guards.js');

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
// [{ sink, kind, line, column }] in source order.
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
        calls.push({ sink: renderCallee(callee), kind: 'fund-call', line: node.line, column: node.column });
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
    })),
    [],
    entryFn.name,
  );
  tag(
    collectSensitiveCalls(entryFn).map((c) => ({
      type: c.kind, sink: c.sink, line: c.line, column: c.column,
      selfKeyed: false,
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
        })),
        via,
        call.name,
      );
      tag(
        collectSensitiveCalls(callee).map((c) => ({
          type: c.kind, sink: c.sink, line: c.line, column: c.column,
          selfKeyed: false,
        })),
        via,
        call.name,
      );
      queue.push({ fn: callee, depth: current.depth + 1, via, senderBound });
    }
  }
  return ops;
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
      })),
      via,
      fn.name,
    );
    tag(
      collectSensitiveCalls(fn).map((c) => ({
        type: c.kind, sink: c.sink, line: c.line, column: c.column,
        selfKeyed: false,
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

// --- analysis ------------------------------------------------------------

function analyzeSolidity(source) {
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
      const keepOp = (op) => {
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
    rawFindings = analyzeSolidity(record.content);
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
