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
//   - cross-file bases WITHOUT a fileIndex: a callee in
//     another file has no body here, so a call to it is
//     tainted unless it is an elementary type conversion
//     or a call on a stored contract with clean arguments.
//     WITH a fileIndex (round 188, F-01 cross-file half —
//     see `sol-file-index.js`), a `super.foo()` call, a
//     bare call to a base-contract function, a virtual
//     override, and a library `using for` call ARE traced
//     into the other file's body, through the real import
//     graph. A sender-bound parameter passed into a
//     cross-file callee is NOT recognized as own-slot
//     inside the callee (a key read under it reports
//     TAINTED) — conservative, pinned.
//   - loops are handled by fixpoint, not by unrolling: a
//     local assigned inside a loop from clean values stays
//     clean; a loop invariant (e.g. `remaining <= settling`)
//     is NOT proved — a bound that needs one is out of
//     scope and the trace reports tainted, which is the
//     honest answer.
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
    case 'SliceExpression': {
      // A slice copies part of its object: its taint is
      // the object's taint joined with the bounds'
      // (round 192 — parser slice support). Without this
      // case the default below would call every slice
      // TAINTED, including a slice of a constant.
      let taint = exprTaint(node.object, ctx);
      if (node.start) taint = joinTaint(taint, exprTaint(node.start, ctx));
      if (node.end) taint = joinTaint(taint, exprTaint(node.end, ctx));
      return taint;
    }
    case 'BinaryExpression':
      return joinTaint(exprTaint(node.left, ctx), exprTaint(node.right, ctx));
    case 'UnaryExpression':
      return exprTaint(node.argument, ctx);
    case 'UpdateExpression':
      // `++x` / `x++` / `--x` / `x--` keep the operand's
      // taint: the update rewrites the operand's own value
      // (round 188 — the `id = ++self.nextId` shape, where
      // the incremented stored counter is the fresh id).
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

// The stack key for a function on the current call stack:
// bare name without a fileIndex (unchanged behavior), the
// qualified file::contract::name with one — a same-file
// function and a cross-file function of the same name are
// different functions and must not share a cycle guard.
function stackKey(ctx, name) {
  return ctx.fileIndex
    ? `${ctx.file || ''}::${ctx.contractName || ''}::${name}`
    : name;
}

// Trace the return of a resolved cross-file callee (round
// 188, F-01): `shape` is the uniform callee shape from the
// fileIndex resolvers (`resolveBareCall`, `resolveSuperFunction`,
// `resolveLibraryCall`, `resolveQualifiedCall`), and
// `argTaints` maps the callee's parameter names to the
// call-site taints (already computed by the caller — for a
// `using for` library call the receiver's taint is bound to
// the first parameter, the struct reference, and the
// arguments to the rest). Depth-bounded and cycle-guarded
// exactly like the same-file path; the cache key is qualified
// by file and contract so a cross-file function never
// collides with a same-file function of the same name.
// Records the hop in the shared provenance (resolution
// order) so a caller can show the chain that was followed.
function crossFileCalleeReturnTaint(shape, argTaints, ctx) {
  const fn = shape.fn;
  if (!fn || ctx.depth <= 0) return TAINTED;
  const key = stackKey({ fileIndex: true, file: shape.file, contractName: shape.contractName }, fn.name);
  if (ctx.stack.includes(key)) return TAINTED;
  const argSig = (fn.params || []).map((param) => argTaints.get(param.name) || TAINTED).join(',');
  const cacheKey = `${key}|${argSig}`;
  if (ctx.cache.has(cacheKey)) return ctx.cache.get(cacheKey);
  if (ctx.shared) {
    ctx.shared.provenance.push({
      function: fn.name, contract: shape.contractName, file: shape.file, via: shape.via,
    });
  }
  const result = analyzeFunction(fn, shape.functionsByName, shape.stateVars,
    argTaints, ctx.depth - 1, ctx.cache, [...ctx.stack, key],
    ctx.fileIndex,
    {
      file: shape.file, contractName: shape.contractName,
      rootFile: ctx.rootFile, rootContractName: ctx.rootContractName,
    },
    ctx.shared);
  ctx.cache.set(cacheKey, result.returnTaint);
  return result.returnTaint;
}

// The declared types of a function's parameters:
// Map(name -> type text), for resolving `using for`
// library calls on a parameter receiver (`marketParams.id()`).
// (Round 190, F-01, Worker B: the receiver of a library
// call is the entry's own struct parameter in the real
// LidoLend shape, not a state variable.)
function paramTypesOf(fn) {
  const types = new Map();
  for (const param of (fn && fn.params) || []) {
    if (param && param.name && typeof param.type === 'string' && param.type !== '') {
      types.set(param.name, param.type);
    }
  }
  return types;
}

// Resolve a member call `recv.method(...)` as a library call
// (round 188): a `using for` call on a receiver of known
// struct type, or a qualified `Lib.fn(...)` call. Returns
// { shape, argTaints } for tracing, or null when the call is
// not a resolvable library call (the caller then falls back
// to the existing member-call rule).
function resolveMemberLibraryCall(node, ctx) {
  if (!ctx.fileIndex) return null;
  const callee = node.callee;
  const method = callee.property && callee.property.type === 'Identifier'
    ? callee.property.name : null;
  if (!method) return null;
  const args = node.arguments || [];
  // A receiver that is a PARAMETER of known type:
  // `using for` — the receiver binds to the first
  // parameter (round 190, F-01, Worker B: the
  // `marketParams.id()` shape, where the hashed struct
  // is the entry's own parameter). A parameter shadows
  // a state variable of the same name, so this branch
  // runs before the state-variable branch below. A
  // LOCAL of struct type is NOT resolved: the parser
  // does not record a local's declared type, so a local
  // receiver fails closed here (the member-call rule
  // below reports TAINTED).
  if (callee.object && callee.object.type === 'Identifier'
    && ctx.paramTypes && ctx.paramTypes.has(callee.object.name)) {
    const typeText = ctx.paramTypes.get(callee.object.name);
    if (typeof typeText === 'string' && typeText !== '') {
      const shape = ctx.fileIndex.resolveLibraryCall(ctx.file, typeText, method);
      if (shape) {
        const params = shape.fn.params || [];
        if (!params[0] || !params[0].name) return null;
        const argTaints = new Map();
        argTaints.set(params[0].name, exprTaint(callee.object, ctx));
        params.slice(1).forEach((param, i) => {
          if (param.name) {
            argTaints.set(param.name, args[i] ? exprTaint(args[i], ctx) : TAINTED);
          }
        });
        return { shape, argTaints };
      }
    }
    return null;
  }
  // A receiver that is a state variable of known struct type:
  // `using for` — the receiver binds to the first parameter.
  if (callee.object && callee.object.type === 'Identifier'
    && ctx.stateVars.has(callee.object.name)) {
    const typeText = ctx.stateVarTypes && ctx.stateVarTypes.get(callee.object.name);
    if (typeof typeText === 'string' && typeText !== '') {
      const shape = ctx.fileIndex.resolveLibraryCall(ctx.file, typeText, method);
      if (shape) {
        const params = shape.fn.params || [];
        if (!params[0] || !params[0].name) return null;
        const argTaints = new Map();
        argTaints.set(params[0].name, exprTaint(callee.object, ctx));
        params.slice(1).forEach((param, i) => {
          if (param.name) {
            argTaints.set(param.name, args[i] ? exprTaint(args[i], ctx) : TAINTED);
          }
        });
        return { shape, argTaints };
      }
    }
    return null;
  }
  // A receiver that is a bare identifier naming a library:
  // a qualified call `Lib.fn(...)` — every argument maps
  // positionally, the receiver is not an argument.
  if (callee.object && callee.object.type === 'Identifier'
    && !ctx.taints.has(callee.object.name)
    && !ctx.stateVars.has(callee.object.name)) {
    const shape = ctx.fileIndex.resolveQualifiedCall(ctx.file, callee.object.name, method);
    if (shape) {
      const argTaints = new Map();
      (shape.fn.params || []).forEach((param, i) => {
        if (param.name) {
          argTaints.set(param.name, args[i] ? exprTaint(args[i], ctx) : TAINTED);
        }
      });
      return { shape, argTaints };
    }
  }
  return null;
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
    const same = ctx.functionsByName.get(callee.name);
    if (same && same.body) {
      return calleeReturnTaint(callee.name, args, ctx);
    }
    if (ctx.fileIndex) {
      // A same-file function WITHOUT a body is a virtual /
      // interface stub (`_resourceConfig()` declared in
      // ResourceMetering, implemented in OptimismPortal2):
      // resolve it cross-file through the most-derived
      // contract first (virtual dispatch), then the bases,
      // then an imported free function. A call to a function
      // the current file does not define at all resolves the
      // same way (an inherited helper such as
      // `_createRequest` in a base contract).
      const shape = ctx.fileIndex.resolveBareCall(
        ctx.file, ctx.contractName, callee.name,
        { file: ctx.rootFile, contractName: ctx.rootContractName },
        ctx.bases,
      );
      if (shape) {
        const argTaints = new Map();
        (shape.fn.params || []).forEach((param, i) => {
          if (param.name) {
            argTaints.set(param.name, args[i] ? exprTaint(args[i], ctx) : TAINTED);
          }
        });
        return crossFileCalleeReturnTaint(shape, argTaints, ctx);
      }
      // Unresolvable cross-file: a body-less stub keeps
      // today's answer (TAINTED — the body is unseen).
      if (same) return TAINTED;
    } else if (same) {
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
  // `super.foo(...)`: without a fileIndex the base body is
  // unseen — tainted, conservative (unchanged). With one,
  // the base is resolved through the real import graph and
  // traced like any internal call.
  if (callee.type === 'MemberExpression' && callee.object
    && callee.object.type === 'Identifier' && callee.object.name === 'super') {
    if (ctx.fileIndex) {
      const method = callee.property && callee.property.type === 'Identifier'
        ? callee.property.name : null;
      if (method) {
        const shape = ctx.fileIndex.resolveSuperFunction(
          ctx.file, ctx.contractName, method, ctx.bases,
        );
        if (shape) {
          const argTaints = new Map();
          (shape.fn.params || []).forEach((param, i) => {
            if (param.name) {
              argTaints.set(param.name, args[i] ? exprTaint(args[i], ctx) : TAINTED);
            }
          });
          return crossFileCalleeReturnTaint(shape, argTaints, ctx);
        }
      }
    }
    return TAINTED;
  }
  // Member call: first try a library call (a `using for`
  // call on a struct-typed receiver, or a qualified
  // `Lib.fn(...)`) when a fileIndex is present; on any
  // resolution failure the existing rule below applies
  // unchanged.
  if (callee.type === 'MemberExpression' && ctx.fileIndex) {
    const resolved = resolveMemberLibraryCall(node, ctx);
    if (resolved) {
      return crossFileCalleeReturnTaint(resolved.shape, resolved.argTaints, ctx);
    }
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
  if (ctx.stack.includes(stackKey(ctx, name))) return TAINTED;
  const callee = ctx.functionsByName.get(name);
  if (!callee) return TAINTED;
  const argSig = (callee.params || []).map((param, i) => {
    const arg = args[i];
    return arg ? exprTaint(arg, ctx) : TAINTED;
  }).join(',');
  const cacheKey = `${stackKey(ctx, name)}|${argSig}`;
  if (ctx.cache.has(cacheKey)) return ctx.cache.get(cacheKey);
  const argTaints = new Map();
  (callee.params || []).forEach((param, i) => {
    if (param.name) argTaints.set(param.name, argSig.split(',')[i] || TAINTED);
  });
  const result = analyzeFunction(callee, ctx.functionsByName, ctx.stateVars,
    argTaints, ctx.depth - 1, ctx.cache, [...ctx.stack, stackKey(ctx, name)],
    ctx.fileIndex,
    {
      file: ctx.file, contractName: ctx.contractName, bases: ctx.bases,
      stateVarTypes: ctx.stateVarTypes,
      rootFile: ctx.rootFile, rootContractName: ctx.rootContractName,
    },
    ctx.shared);
  ctx.cache.set(cacheKey, result.returnTaint);
  return result.returnTaint;
}

// --- assembly interpretation (round 190, F-01) -------------------------
//
// The parser keeps an assembly block's tokens on the
// AssemblyStatement node (`tokens`, [{ type, value }]).
// Two strict Yul shapes are reasoned about; everything
// else stays opaque (null), exactly as before:
//
//   - pure copy: `x := y` (one or more, `:=` tokenizes
//     as `:` then `=`) — the named return `x` takes
//     exactly the value of the local `y`, so its taint
//     is `y`'s taint. A memory-struct copy assigns the
//     pointer, so the fields keep `y`'s values.
//   - keccak hash: `x := keccak256(y, len)` — the named
//     return is the hash of `y`'s encoding, `len` bytes.
//     The value stays TAINTED (the caller influences
//     `y`), but the step is recorded in the provenance
//     so a consumer can verify the hash commitment
//     (which value, how many bytes) — the hash rule in
//     the access-control detector consumes it.
//
// A shape must cover the WHOLE token list: any other
// token (an opcode, a nested block, a second statement
// of another kind) makes the block unrecognized. A
// statement that mixes a copy and a hash is likewise
// unrecognized. The shapes never read memory or
// storage and never call anything, so a recognized
// block provably cannot assign a variable it does not
// name — a named return it does not assign keeps its
// Solidity taint (or zero, when never assigned).
function interpretAssembly(tokens) {
  if (!Array.isArray(tokens) || tokens.length === 0) return null;
  const isName = (t) => t && t.type === 'name';
  // keccak shape: `x := keccak256(y, len...)` — exactly
  // one statement, the whole token list (nine tokens at
  // minimum: `x`, `:`, `=`, `keccak256`, `(`, `y`, `,`,
  // one length token, `)`).
  if (tokens.length >= 9
    && isName(tokens[0]) && tokens[1].value === ':' && tokens[2].value === '='
    && tokens[3].value === 'keccak256' && tokens[4].value === '('
    && isName(tokens[5]) && tokens[6].value === ','
    && tokens[tokens.length - 1].value === ')') {
    const lengthTokens = tokens.slice(7, tokens.length - 1);
    if (lengthTokens.length > 0) {
      return {
        kind: 'keccak',
        to: tokens[0].value,
        from: tokens[5].value,
        lengthTokens,
        lengthText: lengthTokens.map((t) => t.value).join(' '),
      };
    }
    return null;
  }
  // Copy shape: one or more `x := y` triples, the whole
  // token list, distinct targets.
  if (tokens.length % 4 !== 0) return null;
  const copies = new Map();
  for (let i = 0; i < tokens.length; i += 4) {
    if (!isName(tokens[i]) || tokens[i + 1].value !== ':' || tokens[i + 2].value !== '='
      || !isName(tokens[i + 3])) return null;
    if (copies.has(tokens[i].value)) return null;
    copies.set(tokens[i].value, tokens[i + 3].value);
  }
  if (copies.size === 0) return null;
  return { kind: 'copy', copies };
}

// Merge the assembly statements of one function body
// into a single assignment map. Returns null when any
// statement is unrecognized (the whole body stays
// opaque), else { copies: Map(to -> from),
// keccaks: Map(to -> { from, lengthTokens, lengthText }) }
// in source order — a later assignment of the same
// target wins, as at runtime.
function interpretAssemblyStatements(stmts) {
  const copies = new Map();
  const keccaks = new Map();
  for (const stmt of stmts || []) {
    const shape = interpretAssembly(stmt.tokens || []);
    if (shape === null) return null;
    if (shape.kind === 'copy') {
      for (const [to, from] of shape.copies) {
        copies.set(to, from);
        keccaks.delete(to);
      }
    } else {
      keccaks.set(shape.to, {
        from: shape.from,
        lengthTokens: shape.lengthTokens,
        lengthText: shape.lengthText,
      });
      copies.delete(shape.to);
    }
  }
  return { copies, keccaks };
}

// The taint of one named return parameter, given the
// merged assembly shape of its function and the fixpoint
// taints. `shape` is null exactly when the body holds
// an assembly block no recognized shape covers
// (opaque); when the body holds no assembly at all the
// caller passes an empty shape ({ copies: empty Map,
// keccaks: empty Map }), so null never means "no
// assembly". Returns { taint, hash } where `hash` is set
// when the value comes from an assembly keccak256 step:
// { of, ofType, lengthTokens, lengthText } — `ofType`
// is the hashed local's declared parameter type (''
// when it is not a parameter; the consumer fails
// closed on an unknown type).
//
// Precedence (source order is runtime order):
// a recognized assembly assignment of THIS return wins
// over any Solidity assignment (the assembly runs after
// it and overwrites the value); a recognized shape that
// does not assign this return leaves the Solidity
// assignment (or zero) standing, because the shape
// enumerates every assignment the assembly performs;
// an unrecognized assembly block may assign anything,
// so a never-Solidity-assigned return is unknown.
function namedReturnTaint(rp, taints, shape, fn) {
  if (shape !== null) {
    if (shape.keccaks.has(rp.name)) {
      const step = shape.keccaks.get(rp.name);
      const param = (fn.params || []).find((p) => p.name === step.from);
      return {
        taint: TAINTED,
        hash: {
          of: step.from,
          ofType: (param && typeof param.type === 'string') ? param.type : '',
          lengthTokens: step.lengthTokens,
          lengthText: step.lengthText,
        },
      };
    }
    if (shape.copies.has(rp.name)) {
      const from = shape.copies.get(rp.name);
      return { taint: taints.has(from) ? taints.get(from) : TAINTED, hash: null };
    }
  }
  if (taints.has(rp.name)) return { taint: taints.get(rp.name), hash: null };
  if (shape === null) return { taint: TAINTED, hash: null };
  return { taint: CONSTANT, hash: null };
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
//
// `fileIndex` (optional, round 188) enables cross-file
// tracing; `context` (optional) names the current
// contract — { file, contractName, bases?, stateVarTypes?,
// rootFile?, rootContractName? } — where `rootFile` /
// `rootContractName` are the most-derived contract for
// virtual dispatch (fixed for the whole trace; they equal
// `file` / `contractName` unless the caller says
// otherwise). `shared` (optional, internal) carries the
// cross-file provenance across the nested calls of one
// trace. Without a fileIndex the analysis is exactly the
// round-181 same-file analysis.
function analyzeFunction(fn, functionsByName, stateVars, argTaints, depth, cache, stack,
  fileIndex, context, shared) {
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
  const stateVarTypes = (context && context.stateVarTypes)
    || (fileIndex && context && context.file && context.contractName
      ? (fileIndex.getContract(context.file, context.contractName) || {}).stateVarTypes
      : undefined);
  const ctx = {
    taints, senderLocals, stateVars, functionsByName,
    depth, cache: cache || new Map(), stack: stack || [],
    fileIndex,
    file: context && context.file,
    contractName: context && context.contractName,
    bases: context && context.bases,
    stateVarTypes,
    // Round 190 (F-01, Worker B): the declared types of
    // this function's parameters, so a `using for` library
    // call on a parameter receiver (`marketParams.id()`)
    // resolves through the file index.
    paramTypes: paramTypesOf(fn),
    rootFile: (context && context.rootFile) || (context && context.file),
    rootContractName: (context && context.rootContractName) || (context && context.contractName),
    shared: shared || { provenance: [] },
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
  // The return taint: the join of every explicit `return`
  // expression and every NAMED return parameter's final
  // taint (round 188 — a function that returns through a
  // named return, `id = ++self.nextId;` with no `return`
  // statement, returns that local's taint; before this
  // round it reported TAINTED because there was no
  // `return` statement to read). A named return that was
  // never assigned in the visible body is the zero value
  // (CONSTANT) — unless the body holds opaque code, in
  // which case it is unknown (TAINTED); a recognized
  // assembly shape (round 190 — a pure copy or a
  // keccak256 hash) determines the taint instead (see
  // namedReturnTaint). A function with neither an
  // explicit return nor a named return keeps TAINTED
  // (a void function returns nothing; the taint is
  // irrelevant, and TAINTED is the conservative default).
  let returnTaint = null;
  const returns = collectReturns(fn);
  for (const ret of returns) {
    const taint = exprTaint(ret, ctx);
    returnTaint = returnTaint === null ? taint : joinTaint(returnTaint, taint);
  }
  const returnParams = fn.returnParams || [];
  if (returnParams.length > 0) {
    // Round 190 (F-01): an assembly block that assigns
    // a named return is no longer blanket-opaque — a
    // recognized copy or keccak shape determines the
    // return's taint (and records a hash step in the
    // provenance for the hash rule). No assembly at all
    // passes an empty shape, so a never-assigned named
    // return is still provably zero (CONSTANT); an
    // unrecognized block passes null, so it is still
    // unknown (TAINTED).
    const assemblyStmts = [];
    walkExpression(fn.body, (node) => {
      if (node.type === 'AssemblyStatement') assemblyStmts.push(node);
    });
    const shape = assemblyStmts.length > 0
      ? interpretAssemblyStatements(assemblyStmts)
      : { copies: new Map(), keccaks: new Map() };
    for (const rp of returnParams) {
      if (!rp.name) continue;
      const resolved = namedReturnTaint(rp, taints, shape, fn);
      if (resolved.hash && ctx.shared) {
        ctx.shared.provenance.push({
          function: fn.name,
          contract: ctx.contractName,
          file: ctx.file,
          via: 'assembly-keccak',
          hash: resolved.hash,
        });
      }
      const taint = resolved.taint;
      returnTaint = returnTaint === null ? taint : joinTaint(returnTaint, taint);
    }
  }
  if (returnTaint === null) returnTaint = TAINTED;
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
function lvalueKeysAreClean(lvalueNode, entryFn, via, functionsByName, stateVars,
  fileIndex, context) {
  if (!lvalueNode) return false;
  let clean = true;
  walkExpression(lvalueNode, (node) => {
    if (!clean) return;
    if (node.type === 'MemberExpression' && node.computed) {
      if (isSenderNode(node.property)) return;
      if (!isClean(traceValue(node.property, entryFn, via, functionsByName, stateVars,
        fileIndex, context))) {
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
//
// `fileIndex` (optional, round 188) enables cross-file
// tracing: calls into base contracts, virtual overrides,
// and library `using for` functions in other files are
// followed through the real import graph. `context`
// (optional) names the entry's file and contract —
// { file, contractName, bases?, stateVarTypes?,
// rootFile?, rootContractName? } — where `contractName`
// is the contract the entry function is defined in and
// `rootFile` / `rootContractName` (defaulting to the
// entry's own file and contract) name the most-derived
// contract for virtual dispatch. Without a fileIndex the
// trace is exactly the round-181 same-file trace:
// `fileIndex` and `context` are ignored, and a call
// whose body is not in this file reports TAINTED.
function traceValue(node, entryFn, via, functionsByName, stateVars,
  fileIndex, context, shared) {
  if (!node || !entryFn) return TAINTED;
  if ((via || []).some((hop) => hop && hop.bridge)) return TAINTED;
  const provenance = shared || { provenance: [] };
  const cache = new Map();
  let currentFn = entryFn;
  let currentTaints = new Map(
    (entryFn.params || []).map((p) => [p.name, TAINTED]).filter(([name]) => name),
  );
  let currentSender = new Set();
  // `file` / `contractName` name the contract the ENTRY
  // function is defined in (a base contract, for an
  // inherited entry such as `_metered` in
  // ResourceMetering); `rootFile` / `rootContractName`
  // name the most-derived contract for virtual dispatch
  // (OptimismPortal2, which overrides `_resourceConfig`)
  // and default to the entry's own contract — the two
  // coincide for every detector call, which analyzes one
  // contract's own functions.
  const rootFile = (context && context.rootFile) || (context && context.file) || undefined;
  const rootContractName = (context && context.rootContractName)
    || (context && context.contractName) || undefined;
  const baseCtx = {
    file: context && context.file, contractName: context && context.contractName,
    bases: context && context.bases,
    stateVarTypes: context && context.stateVarTypes,
    rootFile, rootContractName,
  };
  // The cycle-guard key of the function currently being
  // analyzed (qualified with a fileIndex, bare without).
  // These frames all live in the ENTRY contract, so the
  // key qualifies with the entry's file and contract.
  const keyFor = (fn) => (fileIndex
    ? `${baseCtx.file || ''}::${baseCtx.contractName || ''}::${fn.name}`
    : fn.name);
  for (const hop of via || []) {
    const callee = functionsByName.get(hop.function);
    if (!callee) return TAINTED;
    // Analyze the CURRENT function first: a call-site
    // argument may be a local (e.g. `uint256 x = param;
    // callee(x)`), and its taint is only known after the
    // fixpoint — evaluating it against the parameter-only
    // map would wrongly report CLEAN for an unbound name.
    const current = analyzeFunction(currentFn, functionsByName, stateVars,
      currentTaints, MAX_TRACE_DEPTH, cache, [keyFor(currentFn)],
      fileIndex, baseCtx, provenance);
    const ctx = {
      taints: current.taints,
      senderLocals: new Set([...current.senderLocals, ...currentSender]),
      stateVars, functionsByName,
      depth: MAX_TRACE_DEPTH, cache, stack: [keyFor(currentFn)],
      fileIndex,
      file: baseCtx.file, contractName: baseCtx.contractName,
      bases: baseCtx.bases, stateVarTypes: baseCtx.stateVarTypes,
      paramTypes: paramTypesOf(currentFn),
      rootFile, rootContractName,
      shared: provenance,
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
    currentTaints, MAX_TRACE_DEPTH, cache, [keyFor(currentFn)],
    fileIndex, baseCtx, provenance);
  // The callee's sender-denoting parameters (bound to
  // msg.sender at the call site) join its sender locals
  // for the key question inside this function.
  const ctx = {
    taints: result.taints,
    senderLocals: new Set([...result.senderLocals, ...currentSender]),
    stateVars, functionsByName,
    depth: MAX_TRACE_DEPTH, cache, stack: [keyFor(currentFn)],
    fileIndex,
    file: baseCtx.file, contractName: baseCtx.contractName,
    bases: baseCtx.bases, stateVarTypes: baseCtx.stateVarTypes,
    paramTypes: paramTypesOf(currentFn),
    rootFile, rootContractName,
    shared: provenance,
  };
  return exprTaint(node, ctx);
}

// Like traceValue, but also returns the cross-file hop
// chain that was followed: { taint, hops } where each hop
// is { function, contract, file, via } in resolution
// order (`via`: 'base' | 'super' | 'override' |
// 'library' | 'library-qualified' | 'free-function').
// Same-file hops are not recorded — the chain shows only
// the file boundaries the trace crossed. With no
// fileIndex, `hops` is always [].
function traceValueWithProvenance(node, entryFn, via, functionsByName, stateVars,
  fileIndex, context) {
  const shared = { provenance: [] };
  const taint = traceValue(node, entryFn, via, functionsByName, stateVars,
    fileIndex, context, shared);
  return { taint, hops: shared.provenance };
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
  traceValueWithProvenance,
  lvalueKeysAreClean,
  interpretAssembly,
  interpretAssemblyStatements,
  namedReturnTaint,
};
