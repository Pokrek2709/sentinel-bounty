// Solidity loop-invariant + bound reasoning (round 188, F-01):
// proves that a `-=` state write is bounded by a loop invariant
// plus a protocol conversion of a caller parameter that is itself
// bounded by the caller's own balance. This is the analysis the
// round-181 value-flow doc deliberately left out ("a bound that
// needs a loop invariant is out of scope") — the LidoLend
// `settle` / `fallbackExit` shape:
//
//   uint256 settlingSupplyShares = _settlementSupplyShares(shares);  // B = convert(P)
//   uint256 remainingSupplyShares = settlingSupplyShares;             // R = B
//   for (...) {
//     (uint256 cutShares, ...) = _settle...(remainingSupplyShares, ...);
//     remainingSupplyShares -= cutShares;                              // R -= x (checked)
//   }
//   uint256 settledSupplyShares = settlingSupplyShares - remainingSupplyShares;  // S = B - R
//   _managedSupplyShares -= settledSupplyShares;
//
// The bound proved here is `0 <= S <= B`, and `B` is a conversion
// of one entry parameter `P` whose other inputs are protocol
// state — so the caller can move the aggregate by at most the
// conversion of their own balance-limited quantity, and the
// function burns that quantity from the same owner (with an
// allowance spend when the caller is not the owner).
//
// The proof is a conjunction of mechanical checks — every one
// must hold, or the write is not suppressed. Nothing here is a
// heuristic about intent:
//
//   (1) Subtrahend shape: the `-=` subtrahend is a local `S`
//       assigned exactly once as `B - R` (a plain `=` of a
//       difference of two bare identifiers), or the difference
//       expression itself.
//   (2) Loop invariant `R <= B`: `R` is initialized exactly once
//       as `R = B` before the loop, and every other assignment
//       to `R` in the function is a checked `-=` inside a loop
//       body. Solidity 0.8 checked arithmetic makes each
//       decrement revert on underflow, so `R` never goes below
//       zero and never rises above `B` — the invariant is
//       enforced by the language, not by a comment or by the
//       size of the cut. (The cut itself needs no bound: any
//       cut larger than the remainder reverts the whole call.)
//       The write must sit after every decrement loop.
//   (3) Checked arithmetic: the file's `pragma solidity`
//       constraint must imply >= 0.8.0 (every `||`
//       alternative), and no decrement may sit inside an
//       `unchecked` block. A missing pragma fails closed.
//   (4) Single-parameter conversion: `B` depends on exactly
//       one entry parameter `P` plus protocol state. Proved
//       STRUCTURALLY, not by taint: a fixpoint over the
//       definition closure of `B` (the expressions assigned
//       to it, the locals they read, and the internal
//       functions they call, two hops), collecting every
//       entry parameter that can reach the value. A
//       definition is followed only when it can reach the
//       read: it is textually before the read, or it sits
//       inside a loop (loop-carried). That ordering is what
//       makes the check flow-sensitive where the shared
//       fixpoint is not: in `fallbackExit`, `shares` is
//       reassigned from `sharesBurned` before the budget
//       call, and `sharesBurned` is later accumulated with
//       the settled shares — a flow-insensitive fixpoint
//       joins the later accumulation into the earlier value
//       and reports the budget tainted, but the later
//       assignment cannot reach the earlier read, so the
//       structural check correctly finds only `shares`.
//       A `msg.*` / `tx.*` value anywhere in the closure
//       fails the check (only exactly `msg.sender` as a
//       computed-index key is allowed — the caller's own
//       slot). A budget depending on two parameters, on
//       `msg.*`, or on no parameter at all (pure state —
//       out of scope for this rule) fails. The check is
//       deliberately over-approximate: a parameter that
//       appears in an unrelated branch of a followed
//       definition is counted, so the rule fails closed
//       rather than missing a dependence. Unseen callees
//       (library / external / builtin calls) are treated
//       as depending only on their arguments — the same
//       treatment the value-flow module gives unknown
//       calls — and their bodies are not walked.
//   (5) No caller-chosen key: every computed mapping index in
//       `B`'s definition closure (the defining expressions
//       plus the bodies of internal functions they call, two
//       hops) must be clean or own-slot under the REAL taint
//       (all parameters TAINTED). The differential check in
//       (4) alone cannot see this: with `P` mapped to
//       CONSTANT, a read like `balances[P]` looks clean, but
//       the caller still picks the slot. This check is what
//       keeps the `amount = balances[victim]` hole out.
//   (6) Own-balance bound: a reverting check `P <=
//       balanceOf(owner)` (or `maxWithdraw` / `maxRedeem`)
//       for some `owner` — the `qty:param` bound the
//       access-control detector's `balanceBounds` already
//       extracts. Revert atomicity covers a check placed
//       after the write, so no dominance is required.
//   (7) Burn + allowance: the function burns from the same
//       `owner` (`_burn(owner, ...)` / `burn(owner, ...)` to
//       an inherited function, or `.burn(owner, ...)` /
//       `.burnFrom(owner, ...)` on a stored token) and spends
//       that owner's allowance when the caller is not the
//       owner (an `allowanceGates` entry naming `owner`).
//
// What is deliberately NOT proved (pinned):
//   - the burn amount is not shown to equal the settled
//     amount (the same amount-correspondence limitation as
//     R7 / R7-cross): the burn's presence is checked, not
//     its size. A path that writes without burning (a burn
//     in a branch that does not execute when the write
//     does) is not excluded either — the same class of
//     limitation.
//   - the allowance gate is name-based (the same caveat as
//     R9a): a `_spendAllowance` call to a function DEFINED
//     in this contract never counts as a gate, and a
//     same-file base definition is not resolved.
//   - only DIRECT ops are covered (`via.length === 0`): the
//     loop, the bound, the burn, and the gate must all live
//     in the entry function itself. A settle leg in a callee
//     stays flagged.
//   - only `-=` writes are covered: a `+=` / plain `=`
//     write needs its own bound argument.
//   - a budget that is pure protocol state (no parameter)
//     is out of scope: with no bounding parameter there is
//     no own-balance bound to check, and the rule does not
//     try to prove that case.
//
// This module only ever reads the existing value-flow API
// (`analyzeFunction` / `exprTaint` from sol-value-flow.js,
// no file-index argument) plus the shared AST walker from
// sol-guards.js — for the caller-chosen-key check (5), where
// the shared taint is exactly the right tool. The
// single-parameter check (4) is structural, not taint-based,
// and that is deliberate: the shared fixpoint is
// flow-insensitive (a later assignment joins into an
// earlier read), so it cannot prove the `fallbackExit`
// budget single-parameter — see conjunct (4). It changes no
// taint semantics: CONSTANT / STATE / TAINTED mean exactly
// what sol-value-flow.js says.
'use strict';

const { walkExpression } = require('./sol-guards.js');
const {
  analyzeFunction,
  exprTaint,
  keyIsOwnSlot,
  TAINTED,
  MAX_TRACE_DEPTH,
} = require('./sol-value-flow.js');

// The root identifier of an expression node, or null
// when the target is not identifier-rooted.
function rootIdentifier(node) {
  let current = node;
  while (current) {
    if (current.type === 'Identifier') return current.name;
    if (current.type === 'MemberExpression') { current = current.object; continue; }
    return null;
  }
  return null;
}

// --- checked arithmetic: pragma gate ------------------------------------

// Compare two [major, minor, patch] triples.
function compareVersion(a, b) {
  for (let i = 0; i < 3; i += 1) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

// Parse `X.Y.Z`, `X.Y`, `X.Y.x`, `X.x` into a triple, or null.
function parseVersionToken(token) {
  const m = /^(\d+)\.(?:(\d+)|x)(?:\.(?:(\d+)|x))?$/.exec(token);
  if (!m) return null;
  return [
    parseInt(m[1], 10),
    m[2] === undefined ? 0 : parseInt(m[2], 10),
    m[3] === undefined ? 0 : parseInt(m[3], 10),
  ];
}

// The lower bound one comparator token implies, or null
// when it implies none (`<` / `<=` bound from above
// only). `^` / `~` / `>=` / `>` / `=` / bare all pin a
// minimum version; `>` is treated as its own version
// (conservative: `>0.7.6` fails even though no 0.7.7+
// exists — fail closed rather than keep a version list).
function comparatorLowerBound(token) {
  const opMatch = /^(>=|<=|>|<|=|~|\^)/.exec(token);
  const rest = opMatch ? token.slice(opMatch[1].length) : token;
  if (opMatch && (opMatch[1] === '<' || opMatch[1] === '<=')) return null;
  return parseVersionToken(rest);
}

// Does the file's `pragma solidity` constraint imply
// Solidity >= 0.8.0 on every path — every pragma
// directive, and every `||` alternative inside it?
// A missing pragma fails closed: without a version
// pin there is no proof the `-=` reverts on underflow.
function pragmaCheckedArithmetic(source) {
  if (typeof source !== 'string') return false;
  const pragmas = [...source.matchAll(/pragma\s+solidity\s+([^;]+);/g)];
  if (pragmas.length === 0) return false;
  for (const [, constraint] of pragmas) {
    const alternatives = constraint.split('||').map((s) => s.trim()).filter(Boolean);
    if (alternatives.length === 0) return false;
    for (const alt of alternatives) {
      const tokens = alt.split(/\s+/).filter(Boolean);
      let lower = null;
      for (const token of tokens) {
        const bound = comparatorLowerBound(token);
        if (bound && (!lower || compareVersion(bound, lower) > 0)) lower = bound;
      }
      if (!lower || compareVersion(lower, [0, 8, 0]) < 0) return false;
    }
  }
  return true;
}

// --- AST helpers ---------------------------------------------------------

// Does this subtree contain this exact node object
// (identity, not line/column — positions can collide
// between a statement and the expression it wraps)?
function subtreeContains(node, target) {
  let found = false;
  walkExpression(node, (current) => {
    if (current === target) found = true;
  });
  return found;
}

// The largest line number anywhere in this subtree.
function subtreeMaxLine(node) {
  let max = -1;
  walkExpression(node, (current) => {
    if (typeof current.line === 'number' && current.line > max) max = current.line;
  });
  return max;
}

// Does this subtree contain a node at this line/column
// (position-based: used only for the op, whose AST node
// the caller does not hand over)?
function subtreeHasPosition(node, line, column) {
  let found = false;
  walkExpression(node, (current) => {
    if (current.line === line && current.column === column) found = true;
  });
  return found;
}

// Every assignment to a bare identifier `name` in a
// function body, in source order: [{ kind, operator,
// value, line, column, insideLoop, loopStmt,
// insideUnchecked }]. `kind` is 'decl' (a declaration
// with an initializer), 'plain' (`=`), 'compound'
// (`+=`, `-=`, ...), 'update' (`++` / `--`), or
// 'other' (a tuple assignment naming it — the value
// is the whole right-hand side, not the element's).
// The walk is expression-level (walkExpression visits
// every node, so an assignment nested in a test, a
// return, or a call argument cannot hide); loop and
// unchecked context come from identity containment
// against the loop / unchecked statements in the body.
function collectAssignmentsTo(fn, name) {
  const found = [];
  if (!fn.body) return found;
  const loops = [];
  const uncheckedBlocks = [];
  walkExpression(fn.body, (node) => {
    if (node.type === 'ForStatement' || node.type === 'WhileStatement' || node.type === 'DoWhileStatement') {
      loops.push(node);
    }
    if (node.type === 'UncheckedBlock') uncheckedBlocks.push(node);
  });
  const contextOf = (node) => {
    let loopStmt = null;
    for (const loop of loops) {
      if (subtreeContains(loop, node)) {
        if (!loopStmt || loop.line > loopStmt.line) loopStmt = loop;
      }
    }
    let insideUnchecked = false;
    for (const block of uncheckedBlocks) {
      if (subtreeContains(block, node)) { insideUnchecked = true; break; }
    }
    return { insideLoop: loopStmt !== null, loopStmt, insideUnchecked };
  };
  walkExpression(fn.body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (!d || d.name !== name) continue;
        const value = d.initialValue !== null && d.initialValue !== undefined
          ? d.initialValue : node.initialValue;
        if (!value) continue;
        found.push({
          kind: 'decl', operator: '=', value, node,
          line: node.line, column: node.column,
          ...contextOf(node),
        });
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.left) {
      if (node.left.type === 'Identifier' && node.left.name === name) {
        found.push({
          kind: node.operator === '=' ? 'plain' : 'compound',
          operator: node.operator, value: node.right, node,
          line: node.line, column: node.column,
          ...contextOf(node),
        });
        return;
      }
      if (node.left.type === 'TupleExpression') {
        for (const el of node.left.elements || []) {
          if (el && el.type === 'Identifier' && el.name === name) {
            found.push({
              kind: 'other', operator: node.operator, value: node.right, node,
              line: node.line, column: node.column,
              ...contextOf(node),
            });
          }
        }
      }
      return;
    }
    if (node.type === 'UpdateExpression' && node.argument
      && node.argument.type === 'Identifier' && node.argument.name === name) {
      found.push({
        kind: 'update', operator: node.operator, value: null, node,
        line: node.line, column: node.column,
        ...contextOf(node),
      });
    }
  });
  return found;
}

// --- the structural single-parameter check -------------------------------
//
// Which entry parameters can reach the value of an expression?
// A fixpoint over the definition closure: an identifier is
// followed into its definitions, an internal call is followed
// into the callee's return value with the call-site arguments
// mapped onto its parameters. A definition is followed only
// when it can reach the read: it is textually before the read,
// or it sits inside a loop (loop-carried — a later-in-body
// assignment in the same loop reaches an earlier read in the
// next iteration). Everything else is excluded, which is what
// makes the check flow-sensitive (see conjunct (4)). The
// check is over-approximate and fails closed: a parameter
// appearing in an unrelated branch of a followed definition is
// counted, an unseen callee is treated as depending only on
// its arguments, and a closure deeper than two internal calls
// or a recursive definition fails outright.

// Compare two (line, column) positions.
function comparePosition(aLine, aColumn, bLine, bColumn) {
  if (aLine !== bLine) return aLine < bLine ? -1 : 1;
  if (aColumn !== bColumn) return aColumn < bColumn ? -1 : 1;
  return 0;
}

// Can assignment `assign` (from collectAssignmentsTo) reach a
// read at (line, column)? Yes when it is textually before the
// read, or when it sits inside a loop (loop-carried: it may
// execute in an earlier iteration and reach the read in a later
// one). An assignment after the read that is not in a loop can
// never reach it. It NEVER reaches a read inside its own
// subtree: a read in an assignment's right-hand side sees the
// previous value, so following the assignment for that read
// would loop back on itself (the `shares = shares -
// sharesBurned` self-read) — the containment check takes
// precedence over both the before and the loop branches.
function assignmentReachesUse(assign, line, column) {
  if (assign.node && subtreeHasPosition(assign.node, line, column)) return false;
  if (comparePosition(assign.line, assign.column, line, column) < 0) return true;
  return assign.insideLoop;
}

// A parameter mapping, serialized for the visited set: fn
// parameter name -> sorted entry parameter names it carries.
function mappingKey(mapping) {
  return JSON.stringify([...mapping.entries()]
    .map(([k, v]) => [k, [...v].sort()])
    .sort((a, b) => (a[0] < b[0] ? -1 : 1)));
}

// All `return <expr>` arguments in a function body, in source
// order. A bare `return;` contributes nothing.
function collectReturnArgs(fn) {
  const returns = [];
  if (!fn.body) return returns;
  walkExpression(fn.body, (node) => {
    if (node.type === 'ReturnStatement' && node.argument) returns.push(node.argument);
  });
  return returns;
}

// The analysis state: `failed` names the first blocker,
// `steps` caps the work, `memo` replays completed results
// (a call site reached through two locals, e.g. a tuple
// destructuring, is analyzed once and its parameter set
// replayed into the second sink — skipping the replay
// would lose parameters), `inProgress` detects true
// cycles (a definition that reads itself through a chain
// that is still being analyzed).
function createBudgetState() {
  return { failed: null, steps: 0, memo: new Map(), inProgress: new Set() };
}

// Analyze one expression read at `position` ({ line, column })
// in `fn` with `mapping` (fn parameter name -> Set of entry
// parameter names it carries), adding the entry parameters the
// expression's value can depend on to `sink`. Role-aware: a
// callee name, a member property, and an assignment target are
// not reads; a computed index on an assignment target is. A
// `msg.*` / `tx.*` value fails the check — only exactly
// `msg.sender` in a computed-index key position is allowed
// (the caller's own slot; any other identifier in the key is
// still checked as a read).
function exprParams(expr, fn, position, mapping, sink, functionsByName, stateVars, state, depth, inKey) {
  if (!expr || typeof expr !== 'object' || state.failed) return;
  if (++state.steps > 1000) { state.failed = 'budget definition closure too large to prove'; return; }
  switch (expr.type) {
    case 'Identifier':
      idParams(expr.name, fn, { line: expr.line, column: expr.column }, mapping, sink, functionsByName, stateVars, state, depth);
      return;
    case 'Literal':
      return;
    case 'MemberExpression': {
      if (expr.object && expr.object.type === 'Identifier'
        && (expr.object.name === 'msg' || expr.object.name === 'tx')) {
        if (inKey && expr.object.name === 'msg'
          && expr.property && expr.property.type === 'Identifier' && expr.property.name === 'sender') return;
        state.failed = `budget depends on ${expr.object.name}.${expr.property && expr.property.type === 'Identifier' ? expr.property.name : '?'}`;
        return;
      }
      exprParams(expr.object, fn, position, mapping, sink, functionsByName, stateVars, state, depth, false);
      if (expr.computed) exprParams(expr.property, fn, position, mapping, sink, functionsByName, stateVars, state, depth, true);
      return;
    }
    case 'CallExpression': {
      const callee = expr.callee;
      if (callee && callee.type === 'Identifier' && functionsByName.has(callee.name)) {
        callParams(expr, fn, position, mapping, sink, functionsByName, stateVars, state, depth);
        return;
      }
      // Any other call (builtin, library, member, type
      // conversion): the return depends on the receiver
      // (if any) and the arguments.
      if (callee) exprParams(callee, fn, position, mapping, sink, functionsByName, stateVars, state, depth, false);
      for (const arg of expr.arguments || []) {
        exprParams(arg, fn, position, mapping, sink, functionsByName, stateVars, state, depth, false);
      }
      return;
    }
    case 'AssignmentExpression': {
      exprParams(expr.right, fn, position, mapping, sink, functionsByName, stateVars, state, depth, false);
      scanLvalueIndexes(expr.left, fn, position, mapping, sink, functionsByName, stateVars, state, depth);
      return;
    }
    case 'UpdateExpression':
      // `x++` / `x--` reads x.
      exprParams(expr.argument, fn, position, mapping, sink, functionsByName, stateVars, state, depth, false);
      return;
    default: {
      // Generic: recurse into every child node (over-approximate for unknown shapes).
      for (const v of Object.values(expr)) {
        if (Array.isArray(v)) {
          for (const c of v) {
            if (c && typeof c === 'object' && c.type) {
              exprParams(c, fn, position, mapping, sink, functionsByName, stateVars, state, depth, false);
            }
          }
        } else if (v && typeof v === 'object' && v.type) {
          exprParams(v, fn, position, mapping, sink, functionsByName, stateVars, state, depth, false);
        }
        if (state.failed) return;
      }
      return;
    }
  }
}

// The computed indexes on an assignment target are reads
// (`arr[i] = v` reads `i`); the target object itself is not.
function scanLvalueIndexes(node, fn, position, mapping, sink, functionsByName, stateVars, state, depth) {
  if (!node || typeof node !== 'object' || state.failed) return;
  if (node.type === 'MemberExpression') {
    if (node.computed) exprParams(node.property, fn, position, mapping, sink, functionsByName, stateVars, state, depth, true);
    scanLvalueIndexes(node.object, fn, position, mapping, sink, functionsByName, stateVars, state, depth);
    return;
  }
  if (node.type === 'TupleExpression') {
    for (const el of node.elements || []) scanLvalueIndexes(el, fn, position, mapping, sink, functionsByName, stateVars, state, depth);
  }
}

// The entry parameters the value of identifier `name`, read at
// `position` in `fn`, can depend on. A parameter contributes
// its mapped entry parameters AND is followed into its
// assignments (a reassigned parameter's value is its
// assignments'); a local is followed into its assignments; a
// state variable or unbound name contributes nothing. Only
// definitions that can reach the read are followed (see
// assignmentReachesUse). Results are memoized per
// (function, name, position, mapping): a revisit replays the
// stored set into the new sink, so a shared definition reached
// through two paths never loses parameters.
function idParams(name, fn, position, mapping, sink, functionsByName, stateVars, state, depth) {
  if (state.failed) return;
  const params = new Set((fn.params || []).map((p) => p.name).filter(Boolean));
  const isParam = params.has(name);
  const assigns = collectAssignmentsTo(fn, name);
  if (!isParam && assigns.length === 0) return;
  const key = `${fn.name}|${name}|${position.line}:${position.column}|${mappingKey(mapping)}`;
  if (state.memo.has(key)) {
    for (const p of state.memo.get(key)) sink.add(p);
    return;
  }
  if (state.inProgress.has(key)) { state.failed = 'recursive budget definition'; return; }
  state.inProgress.add(key);
  const local = new Set();
  if (isParam) {
    const carried = mapping.get(name);
    if (!carried) {
      state.failed = `parameter '${name}' of '${fn.name}' has no call-site mapping`;
      state.inProgress.delete(key);
      return;
    }
    for (const p of carried) local.add(p);
  }
  for (const a of assigns) {
    if (!a.value) continue;
    if (!assignmentReachesUse(a, position.line, position.column)) continue;
    exprParams(a.value, fn, { line: a.line, column: a.column }, mapping, local, functionsByName, stateVars, state, depth, false);
    if (state.failed) { state.inProgress.delete(key); return; }
  }
  state.inProgress.delete(key);
  state.memo.set(key, local);
  for (const p of local) sink.add(p);
}

// The entry parameters the return value of an internal call can
// depend on: map each callee parameter to the entry parameters
// its call-site argument depends on, then analyze the callee's
// return value (explicit `return` arguments, else its named
// return variables read at the end of the body). Results are
// memoized per (callee, mapping, call site) like idParams.
function callParams(call, fn, position, mapping, sink, functionsByName, stateVars, state, depth) {
  const callee = functionsByName.get(call.callee.name);
  if (!callee) return;
  if (depth >= 2) { state.failed = 'budget definition calls more than two internal functions deep'; return; }
  const callKey = `${callee.name}|${mappingKey(mapping)}|${call.line}:${call.column}`;
  if (state.memo.has(callKey)) {
    for (const p of state.memo.get(callKey)) sink.add(p);
    return;
  }
  if (state.inProgress.has(callKey)) { state.failed = 'recursive budget definition'; return; }
  state.inProgress.add(callKey);
  const local = new Set();
  const newMapping = new Map();
  const params = callee.params || [];
  for (let i = 0; i < params.length; i += 1) {
    const param = params[i];
    if (!param.name) continue;
    const arg = (call.arguments || [])[i];
    if (!arg) {
      state.failed = `call to '${callee.name}' is missing an argument for parameter '${param.name}'`;
      state.inProgress.delete(callKey);
      return;
    }
    const argSink = new Set();
    exprParams(arg, fn, { line: call.line, column: call.column }, mapping, argSink, functionsByName, stateVars, state, depth, false);
    if (state.failed) { state.inProgress.delete(callKey); return; }
    newMapping.set(param.name, argSink);
  }
  const returns = collectReturnArgs(callee);
  if (returns.length > 0) {
    for (const ret of returns) {
      exprParams(ret, callee, { line: ret.line, column: ret.column }, newMapping, local, functionsByName, stateVars, state, depth + 1, false);
      if (state.failed) { state.inProgress.delete(callKey); return; }
    }
    state.inProgress.delete(callKey);
    state.memo.set(callKey, local);
    for (const p of local) sink.add(p);
    return;
  }
  const named = (callee.returnParams || []).map((p) => p.name).filter(Boolean);
  if (named.length > 0) {
    const end = { line: subtreeMaxLine(callee.body) + 1, column: 0 };
    for (const name of named) {
      idParams(name, callee, end, newMapping, local, functionsByName, stateVars, state, depth + 1);
      if (state.failed) { state.inProgress.delete(callKey); return; }
    }
    state.inProgress.delete(callKey);
    state.memo.set(callKey, local);
    for (const p of local) sink.add(p);
    return;
  }
  state.failed = `internal callee '${callee.name}' has no return value to analyze`;
  state.inProgress.delete(callKey);
}

// The single entry parameter the budget `budgetName` (a local
// or a parameter of `fn`, read at `position`) depends on, or
// null with a reason. Exactly one parameter may reach the
// value: zero means the budget is pure protocol state (out of
// scope for this rule — with no bounding parameter there is no
// own-balance bound to check), more than one means the caller
// can steer the budget through another input.
function analyzeBudgetParams(fn, budgetName, position, functionsByName, stateVars) {
  const state = createBudgetState();
  const identity = new Map(
    (fn.params || []).map((p) => [p.name, new Set([p.name])]).filter(([n]) => n),
  );
  const sink = new Set();
  idParams(budgetName, fn, position, identity, sink, functionsByName, stateVars, state, 0);
  if (state.failed) return { param: null, reason: state.failed };
  if (sink.size === 0) {
    return { param: null, reason: `budget '${budgetName}' depends on no entry parameter (pure protocol state) — out of scope for the loop-bounded rule` };
  }
  if (sink.size > 1) {
    return { param: null, reason: `budget '${budgetName}' depends on more than one entry parameter (${[...sink].sort().join(', ')})` };
  }
  return { param: [...sink][0], reason: null };
}

// --- the caller-chosen-key check -----------------------------------------

// A real-taint context for `fn`: every parameter
// TAINTED unless `argTaints` says otherwise, plus
// `senderBound` parameter names as sender-denoting
// (the same treatment traceValue gives a callee's
// sender-bound parameters).
function realContext(fn, functionsByName, stateVars, argTaints, senderBound) {
  const result = analyzeFunction(fn, functionsByName, stateVars,
    argTaints || new Map(), MAX_TRACE_DEPTH, new Map(), [fn.name]);
  return {
    taints: result.taints,
    senderLocals: new Set([...result.senderLocals, ...(senderBound || [])]),
    stateVars, functionsByName,
    depth: MAX_TRACE_DEPTH, cache: new Map(), stack: [fn.name],
  };
}

// Every computed mapping index in `expr` (evaluated in
// `ctx`) and in the bodies of the internal functions it
// calls (depth-bounded, cycle-guarded) must be clean or
// own-slot under the REAL taint. Returns null when clean,
// else the reason. A key that is a parameter — or
// derived from one — fails: the caller picks the slot,
// so the "budget" is caller-chosen state, not a protocol
// conversion (the `balances[victim]` hole).
function checkNoTaintedKeys(expr, ctx, fn, functionsByName, stateVars, depth, seen) {
  let reason = null;
  const calls = [];
  walkExpression(expr, (node) => {
    if (reason) return;
    if (node.type === 'MemberExpression' && node.computed) {
      if (!keyIsOwnSlot(node.property, ctx) && exprTaint(node.property, ctx) === TAINTED) {
        reason = `a computed index in the budget definition is caller-chosen (key taint ${TAINTED})`;
      }
      return;
    }
    if (node.type === 'CallExpression' && node.callee
      && node.callee.type === 'Identifier' && functionsByName.has(node.callee.name)) {
      calls.push(node);
    }
  });
  if (reason) return reason;
  if (depth >= 2) return null;
  for (const call of calls) {
    const callee = functionsByName.get(call.callee.name);
    if (!callee || seen.has(callee.name)) continue;
    const argTaints = new Map();
    const senderBound = new Set();
    (callee.params || []).forEach((param, i) => {
      if (!param.name) return;
      const arg = (call.arguments || [])[i];
      argTaints.set(param.name, arg ? exprTaint(arg, ctx) : TAINTED);
      if (arg && keyIsOwnSlot(arg, ctx)) senderBound.add(param.name);
    });
    const calleeCtx = realContext(callee, functionsByName, stateVars, argTaints, senderBound);
    const nextSeen = new Set(seen);
    nextSeen.add(callee.name);
    if (!callee.body) continue;
    const nested = checkNoTaintedKeys(callee.body, calleeCtx, callee, functionsByName, stateVars, depth + 1, nextSeen);
    if (nested) return nested;
  }
  return null;
}

// --- the burn check -------------------------------------------------------

// A burn of `owner`'s tokens in `fn`: a bare
// `_burn(owner, ...)` / `burn(owner, ...)` call to a
// function NOT defined in this contract (an inherited
// token burn — the same name-based gate R9a uses), or
// a `.burn(owner, ...)` / `.burnFrom(owner, ...)` call
// on a stored token. Returns the call's position or
// null. The burn AMOUNT is not checked — only that a
// burn of the owner's tokens happens in this function
// (the amount-correspondence limitation, pinned in the
// header: the same limitation as R7 / R7-cross).
function findBurn(fn, owner, functionsByName, stateVars) {
  if (!fn.body || !owner) return null;
  let burn = null;
  walkExpression(fn.body, (node) => {
    if (burn || node.type !== 'CallExpression') return;
    const args = node.arguments || [];
    if (args.length === 0 || !args[0] || args[0].type !== 'Identifier' || args[0].name !== owner) return;
    const callee = node.callee;
    if (!callee) return;
    if (callee.type === 'Identifier'
      && (callee.name === 'burn' || callee.name === '_burn')
      && !functionsByName.has(callee.name)) {
      burn = { line: node.line, column: node.column, form: callee.name };
      return;
    }
    if (callee.type === 'MemberExpression' && !callee.computed
      && callee.property && callee.property.type === 'Identifier'
      && (callee.property.name === 'burn' || callee.property.name === 'burnFrom')) {
      const root = rootIdentifier(callee.object);
      if (root && stateVars.has(root)) {
        burn = { line: node.line, column: node.column, form: callee.property.name };
      }
    }
  });
  return burn;
}

// --- the proof ------------------------------------------------------------

// Prove that a `-=` state write in `fn` is a
// loop-bounded settlement decrement (see the header
// for the seven conjuncts). `op` is the
// access-control op ({ assignOp, rhsIdent, valueNode,
// line, column, via }); `bounds` is the Set of
// `qty:param` balance bounds in `fn`; `gates` is the
// allowance-gates list for `fn`; `source` is the raw
// file text (for the pragma gate). Returns
// { proved: true, evidence } or
// { proved: false, reason } naming the first failed
// conjunct — the reason is the audit trail, so a
// future reader can tell which conjunct blocked a
// close.
function proveLoopBoundedDecrement({ fn, op, functionsByName, stateVars, bounds, gates, source }) {
  const fail = (reason) => ({ proved: false, reason });
  if (!fn || !op) return fail('no function or operation to prove');
  if (op.assignOp !== '-=') return fail(`write is '${op.assignOp}', not '-='`);
  if (!op.valueNode) return fail('no subtrahend node to prove');
  if ((op.via || []).length !== 0) return fail('cross-function settle leg (via non-empty) — out of scope for the loop-bounded rule');

  // (1) Subtrahend shape: `S = B - R`, or the
  // difference itself.
  let budget = null;
  let remainder = null;
  let settledName = null;
  let settledPosition = null;
  if (op.valueNode.type === 'BinaryExpression' && op.valueNode.operator === '-'
    && op.valueNode.left && op.valueNode.left.type === 'Identifier'
    && op.valueNode.right && op.valueNode.right.type === 'Identifier') {
    budget = op.valueNode.left.name;
    remainder = op.valueNode.right.name;
    settledPosition = { line: op.line, column: op.column };
  } else if (op.valueNode.type === 'Identifier') {
    settledName = op.valueNode.name;
    const settledAssigns = collectAssignmentsTo(fn, settledName);
    if (settledAssigns.length !== 1) {
      return fail(`subtrahend '${settledName}' is assigned ${settledAssigns.length} times, not exactly once`);
    }
    const assign = settledAssigns[0];
    if (assign.kind === 'other' || assign.kind === 'update') {
      return fail(`subtrahend '${settledName}' is not assigned by a plain difference`);
    }
    if (!assign.value || assign.value.type !== 'BinaryExpression' || assign.value.operator !== '-'
      || !assign.value.left || assign.value.left.type !== 'Identifier'
      || !assign.value.right || assign.value.right.type !== 'Identifier') {
      return fail(`subtrahend '${settledName}' is not assigned as a difference of two identifiers`);
    }
    budget = assign.value.left.name;
    remainder = assign.value.right.name;
    settledPosition = { line: assign.line, column: assign.column };
  } else {
    return fail('subtrahend is neither a difference expression nor a local assigned as one');
  }

  // (2) Loop invariant `R <= B`: `R` is initialized
  // exactly once as `R = B` before the loop, and every
  // other assignment to `R` is a checked `-=` inside a
  // loop body that ends before the write.
  const remainderAssigns = collectAssignmentsTo(fn, remainder);
  let init = null;
  const decrements = [];
  for (const assign of remainderAssigns) {
    if ((assign.kind === 'plain' || assign.kind === 'decl')
      && assign.value && assign.value.type === 'Identifier' && assign.value.name === budget
      && !assign.insideLoop) {
      if (init) return fail(`remainder '${remainder}' is initialized from the budget more than once`);
      init = assign;
    } else if (assign.kind === 'compound' && assign.operator === '-='
      && assign.insideLoop && !assign.insideUnchecked) {
      decrements.push(assign);
    } else {
      return fail(`remainder '${remainder}' has an assignment that is not the budget init or a checked loop decrement (${assign.kind} '${assign.operator}')`);
    }
  }
  if (!init) return fail(`remainder '${remainder}' is never initialized from budget '${budget}'`);
  if (decrements.length === 0) return fail(`remainder '${remainder}' is never decremented in a loop`);
  const loopLines = [];
  for (const dec of decrements) {
    const loop = dec.loopStmt;
    if (!loop) return fail('decrement has no enclosing loop');
    if (init.line >= loop.line) return fail('remainder init is not before the decrement loop');
    const loopEnd = subtreeMaxLine(loop);
    if (op.line <= loopEnd) return fail('the write does not sit after the decrement loop');
    if (subtreeHasPosition(loop, op.line, op.column)) return fail('the write sits inside the decrement loop');
    loopLines.push(loop.line);
  }
  if (settledName) {
    const settledAssign = collectAssignmentsTo(fn, settledName)[0];
    if (settledAssign.line <= init.line) return fail('the settled amount is computed before the remainder init');
    if (settledAssign.line >= op.line) return fail('the settled amount is computed after the write');
  }

  // (3) Checked arithmetic: the pragma must imply
  // Solidity >= 0.8.0, so every `-=` reverts on
  // underflow (the invariant's enforcement).
  if (!pragmaCheckedArithmetic(source)) {
    return fail('pragma does not imply Solidity >= 0.8.0 (or is missing) — the loop decrement may wrap');
  }

  // (4) Single-parameter conversion: the budget depends
  // on exactly one entry parameter plus state (proved
  // structurally — see analyzeBudgetParams). The read
  // point is the settled-amount assignment (or the
  // write itself for a direct difference): only
  // definitions that can reach that read count.
  const found = analyzeBudgetParams(fn, budget, settledPosition, functionsByName, stateVars);
  if (!found.param) return fail(found.reason);
  const param = found.param;

  // (5) No caller-chosen key in the budget's definition
  // closure (the `balances[victim]` hole).
  const entryCtx = realContext(fn, functionsByName, stateVars, new Map(), new Set());
  const budgetValues = collectAssignmentsTo(fn, budget)
    .filter((a) => a.value)
    .map((a) => a.value);
  for (const value of budgetValues) {
    const keyReason = checkNoTaintedKeys(value, entryCtx, fn, functionsByName, stateVars, 0, new Set());
    if (keyReason) return fail(keyReason);
  }

  // (6) Own-balance bound: `P <= balanceOf(owner)`
  // (or maxWithdraw / maxRedeem) for some owner.
  let owner = null;
  for (const key of bounds || []) {
    const [qty, boundOwner] = key.split(':');
    if (qty === param && boundOwner) { owner = boundOwner; break; }
  }
  if (!owner) return fail(`parameter '${param}' has no balance bound (no '${param} <= balanceOf(owner)' check)`);

  // (7) Burn + allowance: the function burns from the
  // same owner and spends that owner's allowance.
  const burn = findBurn(fn, owner, functionsByName, stateVars);
  if (!burn) return fail(`no burn of '${owner}' in the function`);
  const gated = (gates || []).some((gate) => gate.param === owner);
  if (!gated) return fail(`no allowance gate naming '${owner}' in the function`);

  return {
    proved: true,
    evidence: {
      param, owner, budget, remainder,
      settled: settledName,
      loopLines: [...new Set(loopLines)].sort((a, b) => a - b),
      burn,
    },
  };
}

module.exports = {
  pragmaCheckedArithmetic,
  proveLoopBoundedDecrement,
  analyzeBudgetParams,
};
