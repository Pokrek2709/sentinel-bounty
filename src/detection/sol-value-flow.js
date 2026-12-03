// Value-flow (taint) analysis for Solidity (round 181, F-01):
// proves whether a value derives ONLY from protocol state (plus
// the chain clock), never from caller-chosen input. This is the
// analysis the gap plan's follow-up F-01 calls for
// (`docs/detection-gap-plan-v1.md`, "F-01"): track a value from
// its use back through same-file callees and report whether the
// caller can choose it.
//
// The question this module answers is narrow and explicit: CAN
// THE CALLER CHOOSE THIS VALUE? A value is STATE
// (protocol-derived) when every input it depends on is stored
// state, `block.*` (the chain clock), or a call whose result
// is itself state-derived. A value is CONSTANT when it is a
// literal or a pure computation over literals — not
// caller-chosen, but also not protocol-derived: writing a
// fixed value is still a caller-triggered state change, so
// CONSTANT never suppresses a write or a fund call on its
// own (see the V3 / V6 bar). A value is TAINTED when any
// input is caller-chosen: a parameter, `msg.*` (sender,
// value, data), `tx.*`, or a call on a caller-chosen target
// (a parameter-rooted receiver) or with a caller-chosen
// argument.
//
// Three-valued subtlety — a mapping KEY is not a value: reading
// `withdrawalRequests[msg.sender]` returns stored state; the
// key only selects WHICH stored slot, and `msg.sender` as a key
// can only ever select the caller's own slot. So a computed
// index of exactly `msg.sender` (or a local denoting it)
// contributes no taint to the READ, while the same identifier
// as a VALUE (`owner = msg.sender`) is tainted. The same
// distinction applies to write keys (see `keyIsOwnSlot`).
//
// What is deliberately NOT modeled (pinned):
//   - a call with NO arguments cannot compute its return
//     from arguments, so its return is state-derived: a
//     storage load (`SSVStorageStaking.load()`), a getter,
//     or `gasleft()`. The sole exception is a traced
//     internal callee (whose body is read) and a type
//     conversion. A call WITH arguments is a pure
//     computation over them (`keccak256(x)` over a
//     caller-chosen `x` is tainted).
//   - cross-file bases: a callee in another file has no body
//     here, so a call to it is tainted unless it is an
//     elementary type conversion or a call on a stored
//     contract with clean arguments. A `super.foo()` call is
//     tainted for the same reason (the base body is unseen).
//   - loops are handled by fixpoint, not by unrolling: a local
//     assigned inside a loop from clean values stays clean; a
//     loop invariant (e.g. `remaining <= settling`) is NOT
//     proved — a bound that needs one is out of scope and the
//     trace reports tainted, which is the honest answer.
//   - the analysis is intra-record: state written by OTHER
//     functions (or other transactions) is just "stored state"
//     — clean. That is correct for the question asked: stored
//     state is not caller-chosen AT THE CALL, even if an
//     earlier caller chose it. A write whose value is clean
//     can still be wrong (e.g. a stale price), but it cannot
//     be an access-control hole of the "caller picks the
//     value" kind, which is the only claim this module makes.
'use strict';

const {
  walkExpression,
  isMsgSender,
} = require('./sol-guards.js');

// Taint values — three, not two. The distinction
// between CONSTANT and STATE is the whole point of
// the V3 / V4 / V6 bar (round 181, coordinator
// second pass): a literal is not caller-chosen, but
// writing a FIXED value is still a caller-triggered
// state change — `totalSupply = 1` and `locked =
// true` are sensitive operations, and a fund call
// paying `msg.sender` a fixed 100 is a drain, so a
// merely "not tainted" value must NOT suppress them.
// Only a value DERIVED FROM PROTOCOL STATE (a stored
// read, the chain clock, a call on a stored contract)
// is protocol-determined in the sense the rules need.
//   CONSTANT: a literal, or a pure computation over
//     literals — no state input, no caller input.
//   STATE:    depends on stored state or `block.*`.
//   TAINTED:  depends on caller-chosen input (a
//     parameter, `msg.*`, `tx.*`, a caller-chosen
//     call target or argument).
// The join is max on CONSTANT(0) < STATE(1) <
// TAINTED(2). `isClean` (not tainted) is the bar for
// KEYS — a literal key is fine — while
// `isStateDerived` is the bar for VALUES.
const CONSTANT = 'constant';
const STATE = 'state';
const TAINTED = 'tainted';

const TAINT_RANK = { [CONSTANT]: 0, [STATE]: 1, [TAINTED]: 2 };

function isClean(taint) {
  return taint !== TAINTED;
}

function isStateDerived(taint) {
  return taint === STATE;
}

// Maximum internal-call hops followed from an entry
// function. Matches the access-control detector's
// MAX_CALL_DEPTH (round 158): the same bounded search,
// so a value trace never runs deeper than the detector
// that consumes it.
const MAX_TRACE_DEPTH = 4;

// Elementary type conversions re-type an already-allowed
// value (`uint104(x)`, `address(x)`). Same list the
// access-control detector's isTimeOrStateValue uses.
const TYPE_CONVERSION = /^(u?int\d*|bytes\d*|address|bool|string|bytes)$/;

// Is this identifier the root of an expression node?
function rootIdentifier(node) {
  let current = node;
  while (current) {
    if (current.type === 'Identifier') return current.name;
    if (current.type === 'MemberExpression') { current = current.object; continue; }
    return null;
  }
  return null;
}

// Is this node exactly `msg.sender`?
function isSenderNode(node) {
  return !!node && isMsgSender(node);
}

// Is this node exactly `msg.*` (sender, value, data,
// sig) — caller input, never protocol state?
function isMsgNode(node) {
  return !!node && node.type === 'MemberExpression'
    && node.object && node.object.type === 'Identifier' && node.object.name === 'msg';
}

// Is this node exactly `block.*` — the chain clock,
// protocol state for this analysis?
function isBlockNode(node) {
  return !!node && node.type === 'MemberExpression'
    && node.object && node.object.type === 'Identifier' && node.object.name === 'block';
}

// Is this node exactly `tx.*` — caller-chosen (origin,
// gasprice), never protocol state?
function isTxNode(node) {
  return !!node && node.type === 'MemberExpression'
    && node.object && node.object.type === 'Identifier' && node.object.name === 'tx';
}

function joinTaint(a, b) {
  return TAINT_RANK[a] >= TAINT_RANK[b] ? a : b;
}

// Collect the bare-identifier calls in a function body
// that target functions defined in the same contract:
// [{ name, args }] in source order, one entry per callee
// name (first call site wins). Same first-site rule the
// access-control detector's collectInternalCalls uses —
// a value trace that followed a later call site would
// disagree with the detector about which call reached
// the callee.
function collectInternalCalls(fn, functionsByName) {
  const calls = [];
  const seen = new Set();
  if (!fn.body) return calls;
  walkExpression(fn.body, (node) => {
    if (node.type !== 'CallExpression') return;
    const callee = node.callee;
    if (!callee || callee.type !== 'Identifier') return;
    if (!functionsByName.has(callee.name)) return;
    if (seen.has(callee.name)) return;
    seen.add(callee.name);
    calls.push({ name: callee.name, args: node.arguments || [] });
  });
  return calls;
}

// All assignments to locals in a function body, in
// source order: [{ name, value, node, compound }] — one
// entry per assignment of a bare-identifier target. A
// declaration with an initializer counts as an
// assignment of its value; a declaration without one
// does not (the local stays unassigned until a later
// assignment). Tuple assignments assign each element
// positionally; an element with no matching right-hand
// side is skipped. A compound assignment (`+=`, `-=`,
// ...) is marked `compound: true`: its new taint is
// the join of the local's current taint and the
// right-hand side's taint (the local keeps its own
// value and adds the right-hand side's). Update (`++` /
// `--`) and `delete` do not change a local's taint
// (they rewrite its own value), so they are not
// collected.
const COMPOUND_ASSIGN_OPS = new Set(['+=', '-=', '*=', '/=', '%=', '|=', '&=', '^=', '<<=', '>>=']);

function collectAssignments(fn) {
  const assignments = [];
  if (!fn.body) return assignments;
  walkExpression(fn.body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (!d || !d.name) continue;
        const value = d.initialValue !== null && d.initialValue !== undefined
          ? d.initialValue : node.initialValue;
        if (value) assignments.push({ name: d.name, value, node, compound: false });
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '=') {
      if (node.left && node.left.type === 'Identifier') {
        assignments.push({ name: node.left.name, value: node.right, node, compound: false });
        return;
      }
      if (node.left && node.left.type === 'TupleExpression') {
        const elements = node.left.elements || [];
        const rights = node.right && node.right.type === 'TupleExpression'
          ? node.right.elements : [node.right];
        elements.forEach((el, i) => {
          if (el && el.type === 'Identifier' && rights[i]) {
            assignments.push({ name: el.name, value: rights[i], node, compound: false });
          }
        });
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && COMPOUND_ASSIGN_OPS.has(node.operator)) {
      if (node.left && node.left.type === 'Identifier') {
        assignments.push({ name: node.left.name, value: node.right, node, compound: true });
      }
    }
  });
  return assignments;
}

// All `return <expr>` expressions in a function body, in
// source order. A bare `return;` contributes nothing.
function collectReturns(fn) {
  const returns = [];
  if (!fn.body) return returns;
  walkExpression(fn.body, (node) => {
    if (node.type === 'ReturnStatement' && node.argument) returns.push(node.argument);
  });
  return returns;
}

// Is this local sender-denoting — does it denote
// `msg.sender` (directly, via `_msgSender()`, or via
// another sender-denoting local)? Computed as a greatest
// fixpoint over the assignments: a local starts as a
// candidate when it has at least one assignment, and
// loses candidacy when any assignment's value is not
// sender-denoting. A local with no assignment is not
// sender-denoting. Used only for the key question
// (see keyIsOwnSlot): as a VALUE, msg.sender is
// tainted, so sender-denoting locals are tainted too.
function computeSenderLocals(fn, assignments) {
  const candidates = new Map();
  for (const a of assignments) {
    if (!candidates.has(a.name)) candidates.set(a.name, true);
  }
  if (candidates.size === 0) return new Set();
  const isSenderExpr = (node, senderSet) => {
    if (!node) return false;
    if (isSenderNode(node)) return true;
    if (node.type === 'CallExpression' && node.callee
      && node.callee.type === 'Identifier' && node.callee.name === '_msgSender') return true;
    if (node.type === 'Identifier') return senderSet.has(node.name);
    return false;
  };
  let changed = true;
  while (changed) {
    changed = false;
    for (const [name] of candidates) {
      if (!candidates.get(name)) continue;
      // A compound assignment (`x += ...`) never
      // denotes msg.sender — it accumulates onto the
      // local's own value — so it disqualifies the
      // local outright.
      const allSender = assignments
        .filter((a) => a.name === name)
        .every((a) => !a.compound && isSenderExpr(a.value, new Set(
          [...candidates.entries()].filter(([, v]) => v).map(([n]) => n),
        )));
      if (!allSender) {
        candidates.set(name, false);
        changed = true;
      }
    }
  }
  return new Set([...candidates.entries()].filter(([, v]) => v).map(([n]) => n));
}

// The taint of one expression node, given a context:
//   taints: Map local/param name -> CLEAN | TAINTED
//   senderLocals: Set of sender-denoting local names
//   stateVars: Set of state variable names (clean)
//   functionsByName: Map of same-contract functions
//   depth: remaining inter-procedural depth
//   cache: Map for memoized callee analyses (per trace)
//   stack: function names on the current call stack
//     (cycle guard — a recursive call returns TAINTED)
function exprTaint(node, ctx) {
  if (!node || typeof node !== 'object') return TAINTED;
  switch (node.type) {
    case 'Literal':
      return CONSTANT;
    case 'Identifier': {
      if (ctx.taints.has(node.name)) return ctx.taints.get(node.name);
      if (ctx.stateVars.has(node.name)) return STATE;
      // An unbound identifier (a library name, a
      // file-level constant, a type) denotes protocol
      // code, not caller input — and not stored state
      // either, so CONSTANT, not STATE.
      return CONSTANT;
    }
    case 'MemberExpression': {
      if (isMsgNode(node)) return TAINTED;
      if (isBlockNode(node)) return STATE;
      if (isTxNode(node)) return TAINTED;
      let taint = exprTaint(node.object, ctx);
      if (node.computed) {
        // A computed index selects a stored slot: an
        // own-slot key (msg.sender, or a sender-denoting
        // local) contributes no taint — it can only ever
        // select the caller's own slot. Any other key
        // taints the read: the caller chooses which slot.
        if (!keyIsOwnSlot(node.property, ctx)) {
          taint = joinTaint(taint, exprTaint(node.property, ctx));
        }
      }
      return taint;
    }
    case 'BinaryExpression':
      return joinTaint(exprTaint(node.left, ctx), exprTaint(node.right, ctx));
    case 'UnaryExpression':
      return exprTaint(node.argument, ctx);
    case 'ConditionalExpression':
      return joinTaint(
        exprTaint(node.test, ctx),
        joinTaint(exprTaint(node.consequent, ctx), exprTaint(node.alternate, ctx)),
      );
    case 'TupleExpression': {
      let taint = CONSTANT;
      for (const el of node.elements || []) {
        if (el) taint = joinTaint(taint, exprTaint(el, ctx));
      }
      return taint;
    }
    case 'AssignmentExpression':
      return exprTaint(node.right, ctx);
    case 'NewExpression': {
      // A fresh deployment / allocation: its value
      // derives from its arguments (a salt, a size).
      let taint = CONSTANT;
      for (const arg of node.arguments || []) taint = joinTaint(taint, exprTaint(arg, ctx));
      return taint;
    }
    case 'CallExpression':
      return callTaint(node, ctx);
    default:
      return TAINTED;
  }
}

// Is this node an own-slot key — `msg.sender` itself,
// or a sender-denoting local? See the header note: as
// a KEY it can only select the caller's own slot.
function keyIsOwnSlot(node, ctx) {
  if (!node) return false;
  if (isSenderNode(node)) return true;
  if (node.type === 'Identifier' && ctx.senderLocals.has(node.name)) return true;
  return false;
}

// The taint of a call's return value.
function callTaint(node, ctx) {
  const callee = node.callee;
  if (!callee) return TAINTED;
  const args = node.arguments || [];
  const argsTaint = () => {
    let taint = CONSTANT;
    for (const arg of args) taint = joinTaint(taint, exprTaint(arg, ctx));
    return taint;
  };
  // Bare identifier: a type conversion, an internal
  // function, or an unknown (builtin / library) call.
  if (callee.type === 'Identifier') {
    if (TYPE_CONVERSION.test(callee.name)) {
      return args.length === 1 ? exprTaint(args[0], ctx) : argsTaint();
    }
    if (ctx.functionsByName.has(callee.name)) {
      return calleeReturnTaint(callee.name, args, ctx);
    }
    // Unknown bare call (`keccak256`, `abi.encode`,
    // `gasleft`): a pure computation over its
    // arguments — or, with NO arguments, a state
    // reader. A call with no arguments cannot compute
    // its return from arguments, so the return must
    // come from state: a storage load, a getter, or
    // `gasleft()` (the chain clock). Treating a
    // no-arg call as CONSTANT (the join of zero
    // arguments) would wrongly report a storage load
    // as a constant — the SSV `withdrawUnlocked`
    // shape, where `SSVStorageStaking.load()` returns
    // the stored staking struct.
    if (args.length === 0) return STATE;
    return argsTaint();
  }
  // `super.foo(...)`: the base body is unseen (another
  // file, or a same-file base the detector does not
  // resolve for calls) — tainted, conservative.
  if (callee.type === 'MemberExpression' && callee.object
    && callee.object.type === 'Identifier' && callee.object.name === 'super') {
    return TAINTED;
  }
  // Member call: the receiver decides. A receiver whose
  // root is a state variable is a stored contract — its
  // return is protocol-determined, so only the
  // arguments can taint it. A receiver rooted at a
  // parameter or a tainted local taints the return.
  // A receiver rooted at an unbound identifier (a
  // library: `Arrays`, `Math`) is protocol code.
  if (callee.type === 'MemberExpression') {
    const receiverTaint = exprTaint(callee.object, ctx);
    if (args.length === 0) {
      // No arguments: the return comes from the
      // callee's state, not from a computation over
      // arguments — a storage load
      // (`SSVStorageStaking.load()`), a getter
      // (`token.totalSupply()`), or `gasleft()`.
      // A caller-chosen target still taints it.
      return receiverTaint === TAINTED ? TAINTED : STATE;
    }
    return joinTaint(receiverTaint, argsTaint());
  }
  return TAINTED;
}

// The return taint of an internal function call, with
// the call-site argument taints mapped onto its
// parameters. Depth-bounded and cycle-guarded: at depth
// 0, or on a recursive revisit, the return is tainted
// (conservative — the trace reports "cannot prove
// clean" rather than guessing).
function calleeReturnTaint(name, args, ctx) {
  if (ctx.depth <= 0) return TAINTED;
  if (ctx.stack.includes(name)) return TAINTED;
  const callee = ctx.functionsByName.get(name);
  if (!callee) return TAINTED;
  const argSig = (callee.params || []).map((param, i) => {
    const arg = args[i];
    return arg ? exprTaint(arg, ctx) : TAINTED;
  }).join(',');
  const cacheKey = `${name}|${argSig}`;
  if (ctx.cache.has(cacheKey)) return ctx.cache.get(cacheKey);
  const argTaints = new Map();
  (callee.params || []).forEach((param, i) => {
    if (param.name) argTaints.set(param.name, argSig.split(',')[i] || TAINTED);
  });
  const result = analyzeFunction(callee, ctx.functionsByName, ctx.stateVars,
    argTaints, ctx.depth - 1, ctx.cache, [...ctx.stack, name]);
  ctx.cache.set(cacheKey, result.returnTaint);
  return result.returnTaint;
}

// Analyze one function body to fixpoint: the taint of
// every local, the sender-denoting locals, and the
// return taint. `argTaints` maps parameter names to
// their taint at the call site (for an entry, every
// parameter is TAINTED — the caller chooses it).
// The fixpoint is monotone (CLEAN -> TAINTED only) over
// the assignments, so it terminates; loops need no
// unrolling — a local assigned in a loop from clean
// values stays clean, and any tainted assignment
// taints it for all later reads.
function analyzeFunction(fn, functionsByName, stateVars, argTaints, depth, cache, stack) {
  const taints = new Map(argTaints);
  const params = new Set((fn.params || []).map((p) => p.name).filter(Boolean));
  for (const name of params) {
    if (!taints.has(name)) taints.set(name, TAINTED);
  }
  const assignments = collectAssignments(fn);
  const senderLocals = computeSenderLocals(fn, assignments);
  // Seed: every assigned local starts CONSTANT; the
  // fixpoint only ever moves a local UP the
  // CONSTANT < STATE < TAINTED order.
  for (const a of assignments) {
    if (!taints.has(a.name)) taints.set(a.name, CONSTANT);
  }
  const ctx = {
    taints, senderLocals, stateVars, functionsByName,
    depth, cache: cache || new Map(), stack: stack || [],
  };
  let changed = true;
  let passes = 0;
  while (changed && passes < 20) {
    changed = false;
    passes += 1;
    for (const a of assignments) {
      const valueTaint = exprTaint(a.value, ctx);
      // A compound assignment keeps the local's own
      // value and adds the right-hand side's: the new
      // taint is the join of both.
      const next = a.compound ? joinTaint(taints.get(a.name), valueTaint) : valueTaint;
      if (TAINT_RANK[next] > TAINT_RANK[taints.get(a.name)]) {
        taints.set(a.name, next);
        changed = true;
      }
    }
  }
  let returnTaint = TAINTED;
  const returns = collectReturns(fn);
  if (returns.length > 0) {
    returnTaint = CONSTANT;
    for (const ret of returns) returnTaint = joinTaint(returnTaint, exprTaint(ret, ctx));
  }
  return { taints, senderLocals, returnTaint };
}

// Are all computed keys of an lvalue protocol-derived
// (clean by trace) or own-slot (exactly `msg.sender`)?
// Evaluated in the last function of the hop chain, like
// traceValue. A bare `msg.sender` key is own-slot; a
// sender-denoting LOCAL as a key is NOT recognized here
// — the trace reports it tainted, so the write is not
// suppressed. That is conservative: R2 already covers
// self-keyed writes keyed by `msg.sender` or a
// sender-bound parameter, so the gap is only a local
// assigned from `msg.sender` used as a key, which no
// corpus finding carries.
function lvalueKeysAreClean(lvalueNode, entryFn, via, functionsByName, stateVars) {
  if (!lvalueNode) return false;
  let clean = true;
  walkExpression(lvalueNode, (node) => {
    if (!clean) return;
    if (node.type === 'MemberExpression' && node.computed) {
      if (isSenderNode(node.property)) return;
      if (!isClean(traceValue(node.property, entryFn, via, functionsByName, stateVars))) {
        clean = false;
      }
    }
  });
  return clean;
}

// Trace one expression's taint from an entry function
// through a hop chain (the `via` array of an access-
// control op: [{ function, callLine, callColumn }]).
// Each hop re-derives its call site (first-site rule)
// and maps the call-site argument taints onto the
// callee's parameters. A chain containing a bridge hop
// (round 174: an unseen base-contract call) cannot be
// traced — the call-site arguments behind the unseen
// call are unknown — so it returns TAINTED.
// `node` is evaluated in the LAST function of the chain
// (the op's own function); for an empty chain that is
// the entry itself.
function traceValue(node, entryFn, via, functionsByName, stateVars) {
  if (!node || !entryFn) return TAINTED;
  if ((via || []).some((hop) => hop && hop.bridge)) return TAINTED;
  const cache = new Map();
  let currentFn = entryFn;
  let currentTaints = new Map(
    (entryFn.params || []).map((p) => [p.name, TAINTED]).filter(([name]) => name),
  );
  let currentSender = new Set();
  for (const hop of via || []) {
    const callee = functionsByName.get(hop.function);
    if (!callee) return TAINTED;
    // Analyze the CURRENT function first: a call-site
    // argument may be a local (e.g. `uint256 x = param;
    // callee(x)`), and its taint is only known after the
    // fixpoint — evaluating it against the parameter-only
    // map would wrongly report CLEAN for an unbound name.
    const current = analyzeFunction(currentFn, functionsByName, stateVars,
      currentTaints, MAX_TRACE_DEPTH, cache, [currentFn.name]);
    const ctx = {
      taints: current.taints,
      senderLocals: new Set([...current.senderLocals, ...currentSender]),
      stateVars, functionsByName,
      depth: MAX_TRACE_DEPTH, cache, stack: [currentFn.name],
    };
    const call = collectInternalCalls(currentFn, functionsByName)
      .find((c) => c.name === hop.function);
    if (!call) return TAINTED;
    const argTaints = new Map();
    const argSender = new Set();
    (callee.params || []).forEach((param, i) => {
      if (!param.name) return;
      const arg = call.args[i];
      argTaints.set(param.name, arg ? exprTaint(arg, ctx) : TAINTED);
      if (arg && keyIsOwnSlot(arg, ctx)) argSender.add(param.name);
    });
    currentFn = callee;
    currentTaints = argTaints;
    currentSender = argSender;
  }
  const result = analyzeFunction(currentFn, functionsByName, stateVars,
    currentTaints, MAX_TRACE_DEPTH, cache, [currentFn.name]);
  // The callee's sender-denoting parameters (bound to
  // msg.sender at the call site) join its sender locals
  // for the key question inside this function.
  const ctx = {
    taints: result.taints,
    senderLocals: new Set([...result.senderLocals, ...currentSender]),
    stateVars, functionsByName,
    depth: MAX_TRACE_DEPTH, cache, stack: [currentFn.name],
  };
  return exprTaint(node, ctx);
}

module.exports = {
  CONSTANT,
  STATE,
  TAINTED,
  isClean,
  isStateDerived,
  MAX_TRACE_DEPTH,
  analyzeFunction,
  exprTaint,
  keyIsOwnSlot,
  traceValue,
  lvalueKeysAreClean,
};
