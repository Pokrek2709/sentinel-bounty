// Hash-commitment binding proof for Solidity (round 190, F-01).
//
// A value-flow trace answers "can the caller choose this value?" by
// taint: a market id computed as `keccak256(abi.encode(params))`
// over caller-supplied params is TAINTED, correctly — the caller
// does choose the params. But the id can still be PROTOCOL-BOUND
// in a stronger sense: when the params hash to the id of a market
// that was created only by the owner, and every entry refuses to
// proceed unless that id's slot is already filled, the caller
// cannot smuggle in unregistered params — any params that reach
// the accrual are exactly the params the owner registered for
// that id. This module proves that claim, as four conjuncts
// (H1–H4). It proves the BINDING, not the value: a detector rule
// that consumes it must additionally show the written value
// depends only on the bound params, stored state, or the chain
// clock (see `proveValueBoundToParams`), and that the written
// key is exactly the bound id (see `keyIsBoundId`).
//
// The claim, precisely — for an entry function E with a struct
// parameter P and a local `id`:
//   H1 (hash shape): `id` is assigned in E from a call that
//     resolves (same-file, or cross-file through the file
//     index) to a function whose body returns the keccak256
//     of the WHOLE struct parameter — either the Solidity
//     form `keccak256(abi.encode(P))`, or the assembly form
//     `id := keccak256(P, len)` with `len` equal to 32 times
//     the struct's field count (a literal, an inline
//     arithmetic expression, or a constant that evaluates
//     to it). A hash over a subset of the fields (for
//     example `keccak256(abi.encode(P.irm))`) does NOT
//     prove the claim: two param sets could share the id
//     while differing in the unhashed field.
//   H2 (entry guard): E contains, as a top-level statement
//     BEFORE the first call toward the op's function — or,
//     for a write directly in E (round 203, no hop), before
//     the write itself — a
//     `require(<map>[id].<field> != 0)` — the slot must
//     already be filled. The map and field names are read
//     off the guard, never assumed.
//   H3 (creation binding): some function C in the same
//     contract computes an id through the SAME hash
//     function, requires the same slot empty
//     (`require(<map>[id].<field> == 0)`), then writes the
//     slot to a non-literal value AND writes a binding map
//     `<binding>[id] = <params>` (the binding map is a
//     state variable, its name read off the write). Every
//     external entry that can reach C must be access-guarded
//     — the guard predicate is supplied by the caller (the
//     detector's own guard check); the module never judges
//     a modifier or a require itself. Exactly one such C
//     must exist; zero, or two, fails closed.
//   H4 (no other writer): no other function writes the
//     binding map, and any other function that writes the
//     guard field `<map>[·].<field>` must either take the
//     written key as a parameter AND be reachable only from
//     entries that themselves pass H1+H2 for the same hash
//     function and the same map/field (checked by re-running
//     the entry-guard check on each reaching entry), or be
//     itself an external entry that computes the id through
//     the same hash and requires the slot non-empty before
//     the write (round 203, the direct entry write). Only
//     `=`, `+=`, and `++` guard-field writes are legitimate:
//     `-=`, `--`, and `delete` can zero a filled slot and
//     reopen it, so they fail closed wherever they appear
//     outside the creation function. A writer that computes
//     its own id from its own params WITHOUT the slot guard
//     fails: it could mint a fresh slot for unregistered
//     params.
//
// What is deliberately NOT proved here (pinned):
//   - the creation guard predicate (`isGuarded`) is the
//     caller's: the module takes it as an opaque function.
//     A caller that passes "always true" gets a vacuous
//     proof; the detector rule must pass its real guard
//     check (the access-control detector's hasAccessControl).
//   - the entry-guard check is per entry: a callee that
//     writes the guard field is verified against EVERY
//     entry that reaches it, not just the entry being
//     analyzed — so a second, unguarded entry calling the
//     same callee fails H4 even when the analyzed entry
//     is guarded.
//   - overloaded functions collapse by name (the same
//     convention as the detector's functionsByName map:
//     the last overload parsed wins). The proof reads
//     the surviving overload; overloads that differ in
//     their guard are out of scope — in the real code
//     both `createMarket` overloads are onlyOwner, so
//     the collapse does not change the verdict there.
//   - a writer that receives the key as a parameter but is
//     reached from an entry that computes the key WITHOUT
//     the hash (for example an entry taking `bytes32 id`
//     as a parameter) fails H4: the reaching-entry check
//     requires the same hash function, not just any id.
//   - the value side is a separate proof (see
//     `proveValueBoundToParams`): this module's H1–H4 say
//     the PARAMS are registered; they say nothing about a
//     value computed from an unbound input alongside them.
//   - `block.timestamp` as the creation write's value is
//     accepted as "non-literal": the binding holds
//     because the slot-empty require plus the atomic
//     write of the slot and the binding map in the same
//     function mean the slot can only become non-zero
//     together with its binding. A theoretical genesis
//     `block.timestamp == 0` would leave the slot empty
//     and the entry guard would still revert — the
//     binding is not broken, the market is simply
//     unusable.
//   - the seeded value check inherits the value-flow
//     no-arg-call rule: an unresolvable no-arg call
//     reads as STATE. `_msgSender()` is the one such
//     call that returns caller input, so a function (or
//     a same-file callee it can reach) that calls
//     `_msgSender` refuses the value proof outright —
//     fail closed, with the reason named.
'use strict';

const { walkExpression } = require('./sol-guards.js');
const {
  analyzeFunction,
  exprTaint,
  isStateDerived,
  interpretAssembly,
  MAX_TRACE_DEPTH,
  STATE,
  TAINTED,
} = require('./sol-value-flow.js');
const { lastSegment } = require('./sol-file-index.js');

// --- small AST helpers ---------------------------------------------------

// (line, column) ordering for source positions.
function posBefore(a, b) {
  if (!a || !b) return false;
  if (a.line !== b.line) return a.line < b.line;
  return a.column < b.column;
}

function isIdentifier(node, name) {
  return !!node && node.type === 'Identifier'
    && (name === undefined || node.name === name);
}

function isLiteral(node, value) {
  return !!node && node.type === 'Literal'
    && (value === undefined || String(node.value) === String(value));
}

// Top-level statements of a function body, in source order.
function topLevelStatements(fn) {
  if (!fn || !fn.body || !Array.isArray(fn.body.body)) return [];
  return fn.body.body;
}

// All assignments of a bare identifier `name` in a function body:
// [{ value, line, column }] in source order — a declaration with
// an initializer, or a plain `=` assignment. Compound assignments
// do not define the value, so they are not collected.
function findAssignments(fn, name) {
  const found = [];
  if (!fn || !fn.body) return found;
  walkExpression(fn.body, (node) => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (d && d.name === name && d.initialValue) {
          found.push({ value: d.initialValue, line: node.line, column: node.column });
        }
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && isIdentifier(node.left, name)) {
      found.push({ value: node.right, line: node.line, column: node.column });
    }
  });
  found.sort((a, b) => (a.line - b.line) || (a.column - b.column));
  return found;
}

// The first call site of a bare `calleeName(...)` call in a
// function body, as { line, column }, or null.
function findFirstCallSite(fn, calleeName) {
  let first = null;
  if (!fn || !fn.body) return null;
  walkExpression(fn.body, (node) => {
    if (!node || node.type !== 'CallExpression') return;
    if (!isIdentifier(node.callee, calleeName)) return;
    if (!first || posBefore(node, first)) first = { line: node.line, column: node.column };
  });
  return first;
}

// Bare callee names called directly from a function body
// (internal-call graph edges). Member calls (`x.f(...)`,
// `super.f(...)`) are not internal edges of this contract.
function directCallees(fn, functionsByName) {
  const out = new Set();
  if (!fn || !fn.body) return out;
  walkExpression(fn.body, (node) => {
    if (!node || node.type !== 'CallExpression') return;
    if (isIdentifier(node.callee) && functionsByName.has(node.callee.name)) {
      out.add(node.callee.name);
    }
  });
  return out;
}

// Evaluate a constant expression to a BigInt, or null when it
// cannot be evaluated: number literals and `+ - * / %` over
// evaluable operands, plus a named constant resolved through
// `lookup(name)` (which returns another constant AST node, or
// null). `seen` guards against a constant that names itself.
// A division by zero, a non-number literal, or an unknown
// operator fails closed (null) — never a guess.
function evalConstExpr(node, lookup, seen) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Literal' && node.kind === 'number') {
    try {
      if (!/^-?\d+$/.test(String(node.value).trim())) return null;
      return BigInt(String(node.value).trim());
    } catch (e) {
      return null;
    }
  }
  if (node.type === 'Identifier' && typeof lookup === 'function') {
    if (seen && seen.has(node.name)) return null;
    const next = seen ? new Set(seen) : new Set();
    next.add(node.name);
    const def = lookup(node.name);
    if (!def) return null;
    return evalConstExpr(def, lookup, next);
  }
  if (node.type === 'UnaryExpression' && node.operator === '-') {
    const arg = evalConstExpr(node.argument, lookup, seen);
    return arg === null ? null : -arg;
  }
  if (node.type === 'BinaryExpression') {
    const left = evalConstExpr(node.left, lookup, seen);
    const right = evalConstExpr(node.right, lookup, seen);
    if (left === null || right === null) return null;
    switch (node.operator) {
      case '+': return left + right;
      case '-': return left - right;
      case '*': return left * right;
      case '/': return right === 0n ? null : left / right;
      case '%': return right === 0n ? null : left % right;
      default: return null;
    }
  }
  return null;
}

// Evaluate the length argument of an assembly keccak256 step,
// given as Yul tokens ([{ type, value }]): a single number, a
// single constant name (resolved through `lookup`, which
// returns a constant AST node), or inline arithmetic over
// numbers, constant names, and parentheses. Returns a BigInt,
// or null when it cannot be evaluated.
function evalLengthTokens(tokens, lookup) {
  if (!Array.isArray(tokens) || tokens.length === 0) return null;
  let pos = 0;
  const peek = () => tokens[pos] || null;
  const parseFactor = () => {
    const token = peek();
    if (!token) return null;
    if (token.type === 'number') {
      pos += 1;
      try {
        if (!/^-?\d+$/.test(String(token.value).trim())) return null;
        return BigInt(String(token.value).trim());
      } catch (e) {
        return null;
      }
    }
    if (token.type === 'name') {
      pos += 1;
      if (typeof lookup !== 'function') return null;
      const def = lookup(token.value);
      if (!def) return null;
      return evalConstExpr(def, lookup, new Set([token.value]));
    }
    if (token.value === '(') {
      pos += 1;
      const inner = parseExpr();
      if (inner === null || !peek() || peek().value !== ')') return null;
      pos += 1;
      return inner;
    }
    if (token.value === '-') {
      pos += 1;
      const arg = parseFactor();
      return arg === null ? null : -arg;
    }
    return null;
  };
  const parseTerm = () => {
    let value = parseFactor();
    if (value === null) return null;
    while (peek() && (peek().value === '*' || peek().value === '/' || peek().value === '%')) {
      const op = tokens[pos].value;
      pos += 1;
      const rhs = parseFactor();
      if (rhs === null) return null;
      if (op === '*') value *= rhs;
      else if (rhs === 0n) return null;
      else if (op === '/') value /= rhs;
      else value %= rhs;
    }
    return value;
  };
  const parseExpr = () => {
    let value = parseTerm();
    if (value === null) return null;
    while (peek() && (peek().value === '+' || peek().value === '-')) {
      const op = tokens[pos].value;
      pos += 1;
      const rhs = parseTerm();
      if (rhs === null) return null;
      value = op === '+' ? value + rhs : value - rhs;
    }
    return value;
  };
  const value = parseExpr();
  if (value === null || pos !== tokens.length) return null;
  return value;
}

// --- guard conditions ----------------------------------------------------

// Parse a `<map>[<id>].<field> <op> 0` comparison (either side
// may hold the zero): { map, field } or null. `op` is '!='
// for the entry guard or '==' for the creation empty-slot
// require. The map key must be exactly the identifier
// `idName`; a computed key of any other shape fails.
function parseSlotComparison(cond, idName, op) {
  if (!cond || cond.type !== 'BinaryExpression' || cond.operator !== op) return null;
  let expr = null;
  if (isLiteral(cond.right, 0)) expr = cond.left;
  else if (isLiteral(cond.left, 0)) expr = cond.right;
  else return null;
  if (!expr || expr.type !== 'MemberExpression' || expr.computed) return null;
  if (!isIdentifier(expr.property)) return null;
  const slot = expr.object;
  if (!slot || slot.type !== 'MemberExpression' || !slot.computed) return null;
  if (!isIdentifier(slot.object) || !isIdentifier(slot.property, idName)) return null;
  return { map: slot.object.name, field: expr.property.name };
}

// Find a top-level `require(<map>[<id>].<field> <op> 0, ...)`
// in a function body: { map, field, line, column } or null.
// Only a top-level require counts: a require inside a
// branch does not dominate the function.
function findSlotRequire(fn, idName, op) {
  for (const stmt of topLevelStatements(fn)) {
    if (!stmt || stmt.type !== 'ExpressionStatement') continue;
    const call = stmt.expression;
    if (!call || call.type !== 'CallExpression' || !isIdentifier(call.callee, 'require')) continue;
    const args = call.arguments || [];
    if (args.length === 0) continue;
    const parsed = parseSlotComparison(args[0], idName, op);
    if (parsed) {
      return { ...parsed, line: stmt.line, column: stmt.column };
    }
  }
  return null;
}

// --- hash-call resolution ------------------------------------------------

// The uniform identity of a resolved hash callee, for
// "the SAME hash function" comparisons: file, contract,
// and function name. Two resolutions are the same
// function only when all three match.
function hashIdentity(shape) {
  if (!shape || !shape.fn) return null;
  return {
    file: shape.file || null,
    contract: shape.contractName || null,
    fn: shape.fn.name || null,
  };
}

function sameHashIdentity(a, b) {
  return !!a && !!b && a.file === b.file && a.contract === b.contract && a.fn === b.fn;
}

// Resolve a call expression that is expected to compute a
// hash id, to the uniform callee shape (or null):
//   - a bare call: a same-file function, else a base /
//     override / free function through the file index.
//   - a `params.id()` call: the receiver is the entry's
//     struct parameter — a `using for` library call,
//     resolved type-directed through the file index.
//   - a qualified `Lib.id(...)` call: through the file
//     index.
// `ctx` carries { file, contractName, functionsByName,
// fileIndex, bases }. `paramName` is the name of the
// struct parameter the hash is computed over (for the
// `params.id()` shape); other member calls resolve as
// qualified library calls.
function resolveHashCall(valueNode, paramName, ctx) {
  if (!valueNode || valueNode.type !== 'CallExpression') return null;
  const callee = valueNode.callee;
  if (!callee) return null;
  if (callee.type === 'Identifier') {
    const same = ctx.functionsByName && ctx.functionsByName.get(callee.name);
    if (same) {
      return {
        fn: same, file: ctx.file, contractName: ctx.contractName, via: 'same-file',
      };
    }
    if (ctx.fileIndex) {
      return ctx.fileIndex.resolveBareCall(
        ctx.file, ctx.contractName, callee.name,
        { file: ctx.file, contractName: ctx.contractName },
        ctx.bases,
      );
    }
    return null;
  }
  if (callee.type === 'MemberExpression' && isIdentifier(callee.object)
    && isIdentifier(callee.property)) {
    const method = callee.property.name;
    if (!ctx.fileIndex) return null;
    if (callee.object.name === paramName) {
      const param = (ctx.entryFnParams || [])
        .find((p) => p.name === paramName);
      const typeText = param && typeof param.type === 'string' ? param.type : '';
      if (typeText === '') return null;
      return ctx.fileIndex.resolveLibraryCall(ctx.file, typeText, method);
    }
    return ctx.fileIndex.resolveQualifiedCall(ctx.file, callee.object.name, method);
  }
  return null;
}

// Is this expression exactly `keccak256(abi.encode(<param>))`
// where `<param>` is a parameter of the callee? Returns the
// parameter's type text, or null. `abi.encodePacked` is NOT
// accepted: packed encoding of dynamic fields is not
// injective over the whole struct, so it cannot carry the
// whole-struct claim (see the module header).
function solidityKeccakOfWholeStruct(expr, fn) {
  if (!expr || expr.type !== 'CallExpression' || !isIdentifier(expr.callee, 'keccak256')) return null;
  const args = expr.arguments || [];
  if (args.length !== 1) return null;
  const encoded = args[0];
  if (!encoded || encoded.type !== 'CallExpression') return null;
  const encCallee = encoded.callee;
  if (!encCallee || encCallee.type !== 'MemberExpression' || encCallee.computed) return null;
  if (!isIdentifier(encCallee.object, 'abi') || !isIdentifier(encCallee.property, 'encode')) return null;
  const encArgs = encoded.arguments || [];
  if (encArgs.length !== 1 || !isIdentifier(encArgs[0])) return null;
  const param = (fn.params || []).find((p) => p.name === encArgs[0].name);
  if (!param || typeof param.type !== 'string' || param.type === '') return null;
  return { structType: param.type, structParam: param.name };
}

// Analyze a resolved hash callee's body for the whole-struct
// hash shape. Returns null (with `reason`) when the body is
// not one of the two strict shapes, else:
//   { form, structType, structParam, fieldCount, lengthBytes,
//     identity } — `fieldCount` / `lengthBytes` are null for
// the Solidity form (coverage holds by construction) and
// set for the assembly form.
// `constantsOf` is (file, contractName) => Map(name -> AST
// initialValue) for the callee's contract, used to evaluate
// a named length constant.
function analyzeHashCallee(shape, ctx) {
  const fn = shape && shape.fn;
  if (!fn || !fn.body) return { ok: false, reason: 'hash callee has no body' };
  const stmts = topLevelStatements(fn);
  if (stmts.length !== 1) {
    return { ok: false, reason: `hash callee body is not a single statement (${stmts.length} statements)` };
  }
  const only = stmts[0];
  // Solidity form: `return keccak256(abi.encode(P));`
  if (only.type === 'ReturnStatement' && only.argument) {
    const found = solidityKeccakOfWholeStruct(only.argument, fn);
    if (!found) return { ok: false, reason: 'hash callee return is not keccak256(abi.encode(<whole struct param>))' };
    return {
      ok: true, form: 'solidity-abi-encode', structType: found.structType,
      structParam: found.structParam, fieldCount: null, lengthBytes: null,
      identity: hashIdentity(shape),
    };
  }
  // Solidity form, named return: `ret = keccak256(abi.encode(P));`
  if (only.type === 'ExpressionStatement' && only.expression
    && only.expression.type === 'AssignmentExpression' && only.expression.operator === '='
    && isIdentifier(only.expression.left)
    && (fn.returnParams || []).some((rp) => rp.name === only.expression.left.name)) {
    const found = solidityKeccakOfWholeStruct(only.expression.right, fn);
    if (!found) return { ok: false, reason: 'hash callee assignment is not keccak256(abi.encode(<whole struct param>))' };
    return {
      ok: true, form: 'solidity-abi-encode', structType: found.structType,
      structParam: found.structParam, fieldCount: null, lengthBytes: null,
      identity: hashIdentity(shape),
    };
  }
  // Assembly form: `ret := keccak256(P, len)` as the only
  // statement, `ret` a named return.
  if (only.type === 'AssemblyStatement') {
    const interpreted = interpretAssembly(only.tokens || []);
    if (!interpreted || interpreted.kind !== 'keccak') {
      return { ok: false, reason: 'hash callee assembly is not the recognized keccak256 shape' };
    }
    const param = (fn.params || []).find((p) => p.name === interpreted.from);
    if (!param || typeof param.type !== 'string' || param.type === '') {
      return { ok: false, reason: 'assembly keccak256 hashes a value that is not a named parameter' };
    }
    if (!(fn.returnParams || []).some((rp) => rp.name === interpreted.to)) {
      return { ok: false, reason: 'assembly keccak256 assigns a value that is not a named return' };
    }
    if (!ctx.fileIndex) {
      return { ok: false, reason: 'assembly keccak256 needs a file index to verify the hashed struct covers all fields' };
    }
    const resolved = ctx.fileIndex.resolveStruct(shape.file, lastSegment(param.type));
    if (!resolved || !resolved.struct || !Array.isArray(resolved.struct.members)) {
      return { ok: false, reason: `cannot resolve struct ${param.type} to count its fields` };
    }
    const fieldCount = resolved.struct.members.length;
    const constants = ctx.constantsOf
      ? ctx.constantsOf(shape.file, shape.contractName) : new Map();
    const lookup = (name) => (constants && constants.get(name)) || null;
    const lengthBytes = evalLengthTokens(interpreted.lengthTokens, lookup);
    if (lengthBytes === null) {
      return { ok: false, reason: `cannot evaluate the keccak256 length (${interpreted.lengthText})` };
    }
    if (lengthBytes !== 32n * BigInt(fieldCount)) {
      return {
        ok: false,
        reason: `keccak256 length ${lengthBytes} does not cover the whole struct (${fieldCount} fields * 32 bytes)`,
      };
    }
    return {
      ok: true, form: 'assembly-keccak', structType: param.type,
      structParam: param.name, fieldCount, lengthBytes: lengthBytes.toString(),
      identity: hashIdentity(shape),
    };
  }
  return { ok: false, reason: 'hash callee body is neither a keccak256 return nor a recognized assembly hash' };
}

// --- writes --------------------------------------------------------------

// All writes to `<map>[<key>].<field>` in a function body:
// [{ key, value, operator, line, column }] — `key` is the
// key expression node, `value` the assigned value node
// (null for `delete`). Round 203: every assignment
// operator and `delete` are collected, not just `=` — a
// `+=` on an empty slot mints it non-zero exactly like a
// plain store, and a `-=` / `delete` can zero a filled
// slot and reopen it, so H4 must see all of them. The
// creation check still requires a plain `=` store (see
// proveHashCommitmentBound).
function findGuardFieldWrites(fn, mapName, fieldName) {
  const found = [];
  if (!fn || !fn.body) return found;
  const slotOf = (left) => {
    if (!left || left.type !== 'MemberExpression' || left.computed) return null;
    if (!isIdentifier(left.property, fieldName)) return null;
    const slot = left.object;
    if (!slot || slot.type !== 'MemberExpression' || !slot.computed) return null;
    if (!isIdentifier(slot.object, mapName)) return null;
    return slot;
  };
  walkExpression(fn.body, (node) => {
    if (!node) return;
    if (node.type === 'AssignmentExpression') {
      const slot = slotOf(node.left);
      if (!slot) return;
      found.push({
        key: slot.property, value: node.right, operator: node.operator,
        line: node.line, column: node.column,
      });
    } else if (node.type === 'UnaryExpression' && node.operator === 'delete') {
      const slot = slotOf(node.argument);
      if (!slot) return;
      found.push({
        key: slot.property, value: null, operator: 'delete',
        line: node.line, column: node.column,
      });
    } else if (node.type === 'UpdateExpression') {
      const slot = slotOf(node.argument);
      if (!slot) return;
      found.push({
        key: slot.property, value: null, operator: node.operator,
        line: node.line, column: node.column,
      });
    }
  });
  return found;
}

// All writes to `<bindingMap>[<key>]` in a function body:
// [{ key, value, line, column }].
function findBindingWrites(fn, bindingMapName) {
  const found = [];
  if (!fn || !fn.body) return found;
  walkExpression(fn.body, (node) => {
    if (!node || node.type !== 'AssignmentExpression' || node.operator !== '=') return;
    const left = node.left;
    if (!left || left.type !== 'MemberExpression' || !left.computed) return;
    if (!isIdentifier(left.object, bindingMapName)) return;
    found.push({ key: left.property, value: node.right, line: node.line, column: node.column });
  });
  return found;
}

// --- call graph ------------------------------------------------------------

// External / public functions that can reach `targetName`
// through internal calls (the target itself included when
// it is external / public). Returns { entries: [names] } in
// discovery order.
function reachingEntries(functionsByName, targetName) {
  const callers = new Map();
  for (const [name, fn] of functionsByName) {
    for (const callee of directCallees(fn, functionsByName)) {
      if (!callers.has(callee)) callers.set(callee, []);
      callers.get(callee).push(name);
    }
  }
  const entries = [];
  const seen = new Set([targetName]);
  const queue = [targetName];
  while (queue.length > 0) {
    const current = queue.shift();
    const fn = functionsByName.get(current);
    if (fn && (fn.visibility === 'external' || fn.visibility === 'public')) {
      entries.push(current);
    }
    for (const caller of callers.get(current) || []) {
      if (!seen.has(caller)) {
        seen.add(caller);
        queue.push(caller);
      }
    }
  }
  return { entries };
}

// The first hop from `entryName` toward `targetName` along
// the internal call graph (the entry's direct callee on a
// path to the target), or null when the entry cannot reach
// the target.
function firstHopOnPath(entryName, targetName, functionsByName) {
  if (entryName === targetName) return entryName;
  const queue = [[entryName, null]];
  const seen = new Set([entryName]);
  while (queue.length > 0) {
    const [current, firstHop] = queue.shift();
    const fn = functionsByName.get(current);
    if (!fn) continue;
    for (const callee of directCallees(fn, functionsByName)) {
      const hop = firstHop === null ? callee : firstHop;
      if (callee === targetName) return hop;
      if (!seen.has(callee)) {
        seen.add(callee);
        queue.push([callee, hop]);
      }
    }
  }
  return null;
}

// All locals assigned from a call expression in a
// function body: Map(name -> { value, line, column }).
// A declaration with an initializer, or a plain `=`
// assignment. Later assignments overwrite earlier ones
// in the map (the map is keyed by name); callers that
// need positions use the recorded line/column.
function findCallAssignments(fn) {
  const found = new Map();
  if (!fn || !fn.body) return found;
  walkExpression(fn.body, (node) => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (d && d.name && d.initialValue && d.initialValue.type === 'CallExpression') {
          found.set(d.name, { value: d.initialValue, line: node.line, column: node.column });
        }
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && isIdentifier(node.left) && node.right && node.right.type === 'CallExpression') {
      found.set(node.left.name, { value: node.right, line: node.line, column: node.column });
    }
  });
  return found;
}

// The struct parameter a hash call is computed over: for
// `p.id()` the receiver names it; for a bare or qualified
// call it is the first argument. Null when neither shape
// applies.
function hashCallParamName(call) {
  if (!call || call.type !== 'CallExpression') return null;
  if (call.callee && call.callee.type === 'MemberExpression'
    && isIdentifier(call.callee.object)) {
    return call.callee.object.name;
  }
  if (call.arguments && call.arguments.length > 0 && isIdentifier(call.arguments[0])) {
    return call.arguments[0].name;
  }
  return null;
}

// --- the entry-guard check (H1 + H2 for one entry) ------------------------

// Check that `entryFn` computes an id through the same hash
// function (`hashIdentity`), then requires the same slot
// non-empty before its first call toward `firstHopName` —
// or, when `opPosition` ({ line, column }) is given instead
// (round 203, a write directly in the entry, no hop),
// before that write's position.
// Returns { ok, reason, idName, guard }.
function checkEntryGuard(entryFn, hashIdentityValue, mapName, fieldName, firstHopName, ctx, opPosition) {
  if (!entryFn || !entryFn.body) return { ok: false, reason: 'entry function has no body' };
  const entryCtx = { ...ctx, entryFnParams: entryFn.params || [] };
  // Find the entry's id assignment: any local assigned from
  // a call resolving to the same hash function.
  let idName = null;
  const candidates = findCallAssignments(entryFn);
  for (const [name, cand] of candidates) {
    const paramName = hashCallParamName(cand.value);
    if (paramName === null) continue;
    const shape = resolveHashCall(cand.value, paramName, entryCtx);
    if (!shape || !sameHashIdentity(hashIdentity(shape), hashIdentityValue)) continue;
    idName = name;
    break;
  }
  if (idName === null) {
    return { ok: false, reason: 'entry does not compute an id through the same hash function' };
  }
  const guard = findSlotRequire(entryFn, idName, '!=');
  if (!guard) {
    return { ok: false, reason: `entry has no top-level require(<map>[${idName}].<field> != 0)` };
  }
  if (guard.map !== mapName || guard.field !== fieldName) {
    return {
      ok: false,
      reason: `entry guard reads ${guard.map}.${guard.field}, not ${mapName}.${fieldName}`,
    };
  }
  if (opPosition) {
    if (!posBefore(guard, opPosition)) {
      return { ok: false, reason: 'entry guard does not precede the write in the entry' };
    }
    return { ok: true, reason: 'entry guard proved', idName, guard };
  }
  const callSite = findFirstCallSite(entryFn, firstHopName);
  if (!callSite) {
    return { ok: false, reason: `entry never calls ${firstHopName}` };
  }
  if (!posBefore(guard, callSite)) {
    return { ok: false, reason: 'entry guard does not precede the call toward the op function' };
  }
  return { ok: true, reason: 'entry guard proved', idName, guard };
}

// --- the binding proof (H1–H4) --------------------------------------------

// Prove that an entry function's struct parameter is
// registration-bound (see the module header for H1–H4).
//
// options:
//   fileIndex      — from buildFileIndex (optional for the
//     same-file hash only; the assembly form needs it to
//     resolve the struct; cross-file resolution needs it).
//   file, contractName — the entry's file and contract.
//   entryFn        — the entry function AST node.
//   functionsByName — Map of the contract's functions
//     (with bodies), keyed by name.
//   stateVars      — Set of state variable names.
//   stateVarNodes  — optional [{ name, initialValue }] for
//     the entry contract (same-file constant lookup).
//   paramName      — the struct parameter's name.
//   idName         — the local holding the hash id.
//   firstHopFunction — the op function's name as called
//     from the entry (op.via[0].function).
//   opPosition — { line, column } of a write directly in
//     the entry (round 203, no hop): given instead of
//     firstHopFunction, H2 then requires the slot guard
//     to precede the write itself.
//   isGuarded      — (entryFunctionName) => boolean, the
//     caller's access-guard check for external entries.
//     REQUIRED: without it H3 cannot be proved.
//
// Returns { proved, reason, details } where `details`
// pins each conjunct's evidence (or the partial evidence
// when the proof fails).
function proveHashCommitmentBound(options) {
  const details = {};
  const fail = (reason) => ({ proved: false, reason, details });
  const opts = options || {};
  const fileIndex = opts.fileIndex || null;
  const file = opts.file;
  const contractName = opts.contractName;
  const entryFn = opts.entryFn;
  const functionsByName = opts.functionsByName || new Map();
  const stateVars = opts.stateVars || new Set();
  const paramName = opts.paramName;
  const idName = opts.idName;
  const firstHopFunction = opts.firstHopFunction;
  const opPosition = (opts.opPosition
    && typeof opts.opPosition.line === 'number'
    && typeof opts.opPosition.column === 'number') ? opts.opPosition : null;
  if (!entryFn || !entryFn.body) return fail('entry function has no body');
  if (typeof paramName !== 'string' || paramName === '') return fail('no struct parameter name given');
  if (typeof idName !== 'string' || idName === '') return fail('no id local name given');
  if (!opPosition && (typeof firstHopFunction !== 'string' || firstHopFunction === '')) {
    return fail('no first-hop function or op position given');
  }
  const record = fileIndex && typeof file === 'string' && typeof contractName === 'string'
    ? fileIndex.getContract(file, contractName) : null;
  const bases = (record && record.bases) || [];
  const constantsOf = (contractFile, contract) => {
    if (fileIndex && typeof contractFile === 'string' && typeof contract === 'string') {
      const rec = fileIndex.getContract(contractFile, contract);
      if (rec && Array.isArray(rec.stateVarNodes)) {
        return new Map(rec.stateVarNodes
          .filter((v) => v && v.name && v.initialValue)
          .map((v) => [v.name, v.initialValue]));
      }
    }
    if (contractFile === file && contract === contractName && Array.isArray(opts.stateVarNodes)) {
      return new Map(opts.stateVarNodes
        .filter((v) => v && v.name && v.initialValue)
        .map((v) => [v.name, v.initialValue]));
    }
    return new Map();
  };
  const ctx = {
    file, contractName, functionsByName, fileIndex, bases,
    entryFnParams: entryFn.params || [], constantsOf,
  };

  // H1 — the id is the keccak256 of the whole struct param.
  const assignments = findAssignments(entryFn, idName);
  if (assignments.length === 0) {
    return fail(`no assignment of ${idName} in the entry function`);
  }
  // Round 190 (detector wiring): the id must be assigned
  // exactly once — a later reassignment could replace
  // the hashed value with a caller-chosen one between
  // the guard and the call, and the proof reads the
  // first assignment. Likewise the hashed parameter
  // itself must never be reassigned in the entry: the
  // call would then carry different params than the
  // ones that were hashed. Both fail closed.
  if (assignments.length !== 1) {
    return fail(`${idName} is assigned ${assignments.length} times in the entry function, expected exactly one`);
  }
  let paramReassigned = false;
  walkExpression(entryFn.body, (node) => {
    if (!node || paramReassigned) return;
    if (node.type === 'AssignmentExpression' && isIdentifier(node.left, paramName)) {
      paramReassigned = true;
    } else if (node.type === 'UpdateExpression' && isIdentifier(node.argument, paramName)) {
      paramReassigned = true;
    }
  });
  if (paramReassigned) {
    return fail(`entry parameter ${paramName} is reassigned in the entry function`);
  }
  const idValue = assignments[0].value;
  const shape = resolveHashCall(idValue, paramName, ctx);
  if (!shape) {
    return fail(`the ${idName} assignment does not resolve to a hash function`);
  }
  const hash = analyzeHashCallee(shape, ctx);
  if (!hash.ok) return fail(`hash shape not proved: ${hash.reason}`);
  const entryParam = (entryFn.params || []).find((p) => p.name === paramName);
  if (!entryParam || typeof entryParam.type !== 'string') {
    return fail(`entry parameter ${paramName} has no recorded type`);
  }
  if (lastSegment(entryParam.type) !== lastSegment(hash.structType)) {
    return fail(`entry parameter type ${entryParam.type} does not match the hashed struct type ${hash.structType}`);
  }
  details.hash = {
    form: hash.form, structType: hash.structType, structParam: hash.structParam,
    fieldCount: hash.fieldCount, lengthBytes: hash.lengthBytes,
    callee: hash.identity,
  };
  const identity = hash.identity;

  // H2 — the entry requires the slot non-empty before the call.
  const guard = findSlotRequire(entryFn, idName, '!=');
  if (!guard) {
    return fail(`entry has no top-level require(<map>[${idName}].<field> != 0)`);
  }
  if (!stateVars.has(guard.map)) {
    return fail(`entry guard reads ${guard.map}, which is not a state variable`);
  }
  if (opPosition) {
    if (!posBefore(guard, opPosition)) {
      return fail('entry guard does not precede the write in the entry');
    }
  } else {
    const callSite = findFirstCallSite(entryFn, firstHopFunction);
    if (!callSite) return fail(`entry never calls ${firstHopFunction}`);
    if (!posBefore(guard, callSite)) {
      return fail('entry guard does not precede the call toward the op function');
    }
  }
  details.guard = guard;
  const mapName = guard.map;
  const fieldName = guard.field;

  // H3 — a single creation function binds the id under a
  // guard, requiring the slot empty first.
  if (typeof opts.isGuarded !== 'function') {
    return fail('no guard predicate supplied (isGuarded is required to prove the creation binding)');
  }
  const creations = [];
  for (const [name, candidate] of functionsByName) {
    if (candidate === entryFn) continue;
    if (!candidate || !candidate.body) continue;
    const creationCtx = { ...ctx, entryFnParams: candidate.params || [] };
    let creationId = null;
    let creationParam = null;
    for (const [localName, cand] of findCallAssignments(candidate)) {
      const pName = hashCallParamName(cand.value);
      if (pName === null) continue;
      const resolved = resolveHashCall(cand.value, pName, creationCtx);
      if (!resolved || !sameHashIdentity(hashIdentity(resolved), identity)) continue;
      creationId = localName;
      creationParam = pName;
      break;
    }
    if (creationId === null) continue;
    const empty = findSlotRequire(candidate, creationId, '==');
    if (!empty || empty.map !== mapName || empty.field !== fieldName) continue;
    const writes = findGuardFieldWrites(candidate, mapName, fieldName)
      .filter((w) => isIdentifier(w.key, creationId));
    const slotWrite = writes.find((w) => w.operator === '='
      && !isLiteral(w.value, 0)
      && posBefore(empty, { line: w.line, column: w.column }));
    if (!slotWrite) continue;
    // The binding write: `<binding>[<id>] = <params>` where
    // `<binding>` is a state variable and `<params>` is the
    // creation function's struct parameter.
    let bindingMap = null;
    walkExpression(candidate.body, (node) => {
      if (bindingMap !== null) return;
      if (!node || node.type !== 'AssignmentExpression' || node.operator !== '=') return;
      const left = node.left;
      if (!left || left.type !== 'MemberExpression' || !left.computed) return;
      if (!isIdentifier(left.object) || !stateVars.has(left.object.name)) return;
      if (!isIdentifier(left.property, creationId)) return;
      if (!isIdentifier(node.right, creationParam)) return;
      bindingMap = left.object.name;
    });
    if (bindingMap === null) continue;
    creations.push({
      function: name, id: creationId, param: creationParam,
      bindingMap, emptyRequire: { line: empty.line, column: empty.column },
      slotWrite: { line: slotWrite.line, column: slotWrite.column },
    });
  }
  if (creations.length === 0) {
    return fail('no creation function binds the id under an empty-slot require');
  }
  if (creations.length > 1) {
    return fail(`ambiguous creation binding: ${creations.map((c) => c.function).join(', ')}`);
  }
  const creation = creations[0];
  details.creation = creation;
  const reaching = reachingEntries(functionsByName, creation.function);
  if (reaching.entries.length === 0) {
    return fail(`creation function ${creation.function} is unreachable from any external entry`);
  }
  for (const entry of reaching.entries) {
    if (!opts.isGuarded(entry)) {
      return fail(`creation is reachable from unguarded entry ${entry}`);
    }
  }
  details.creation.entries = reaching.entries;

  // H4 — no other writer of the binding map, and any other
  // writer of the guard field either takes the key as a
  // parameter and is reachable only from entries that pass
  // H1+H2, or is itself an external entry that computes
  // the id through the same hash and requires the slot
  // non-empty before the write (round 203, the direct
  // entry write). Only `=`, `+=`, and `++` writes are
  // legitimate guard-field writes: under a proved
  // non-empty slot they keep it non-empty, while `-=`,
  // `--`, and `delete` can zero the slot and reopen it
  // for a re-creation, and any other compound operator
  // is unmodeled — all fail closed.
  const otherWriters = [];
  const directWriters = [];
  for (const [name, fn] of functionsByName) {
    if (name === creation.function) continue;
    if (!fn || !fn.body) continue;
    const bindingWrites = findBindingWrites(fn, creation.bindingMap);
    if (bindingWrites.length > 0) {
      return fail(`second writer of the binding map ${creation.bindingMap} in ${name}`);
    }
    const writes = findGuardFieldWrites(fn, mapName, fieldName);
    if (writes.length === 0) continue;
    for (const write of writes) {
      if (write.operator !== '=' && write.operator !== '+=' && write.operator !== '++') {
        return fail(`writer ${name} writes ${mapName}[<key>].${fieldName} with operator ${write.operator}, which can zero or reopen the slot`);
      }
    }
    const params = new Set((fn.params || []).map((p) => p.name).filter(Boolean));
    if (writes.every((w) => isIdentifier(w.key) && params.has(w.key.name))) {
      for (const write of writes) {
        otherWriters.push({ function: name, key: write.key.name });
      }
      continue;
    }
    // Direct entry writer: the function is itself an
    // external entry, every write's key is the id local it
    // computes through the same hash, and its slot guard
    // precedes its earliest guard-field write.
    const earliest = writes.reduce((a, b) => (posBefore(b, a) ? b : a));
    const checked = (fn.visibility === 'external' || fn.visibility === 'public')
      ? checkEntryGuard(fn, identity, mapName, fieldName, null, ctx,
        { line: earliest.line, column: earliest.column })
      : { ok: false, reason: 'writer is not an external entry' };
    if (!checked.ok
      || !writes.every((w) => isIdentifier(w.key, checked.idName))) {
      return fail(`writer ${name} writes ${mapName}[<key>].${fieldName} with a key that is neither one of its parameters nor its own hash-bound id behind a slot guard: ${checked.reason}`);
    }
    directWriters.push({ function: name, key: checked.idName });
  }
  details.directWriters = directWriters;
  for (const writer of otherWriters) {
    const entries = reachingEntries(functionsByName, writer.function);
    if (entries.entries.length === 0) {
      return fail(`guard-field writer ${writer.function} is unreachable from any external entry`);
    }
    for (const entryName of entries.entries) {
      const entry = functionsByName.get(entryName);
      const hop = firstHopOnPath(entryName, writer.function, functionsByName);
      if (hop === null) {
        return fail(`cannot find the call path from ${entryName} to ${writer.function}`);
      }
      const checked = checkEntryGuard(entry, identity, mapName, fieldName, hop, ctx);
      if (!checked.ok) {
        return fail(`guard-field writer ${writer.function} is reachable from ${entryName}, which fails the entry guard: ${checked.reason}`);
      }
    }
  }
  details.writers = otherWriters;
  return { proved: true, reason: 'hash-commitment bound proved', details };
}

// --- the value side --------------------------------------------------------

// Does this function (or a same-file callee it can reach)
// call `_msgSender()`? The value-flow no-arg-call rule
// reads an unresolvable no-arg call as STATE, and
// `_msgSender()` is the one such call that returns caller
// input — so a value proof over a function that can call
// it would be unsound. Depth-bounded, same-file only;
// an unresolvable callee fails closed (treated as a
// possible `_msgSender` call).
function reachesMsgSender(fn, functionsByName, depth) {
  if (!fn || !fn.body) return true;
  let found = false;
  walkExpression(fn.body, (node) => {
    if (found) return;
    if (node && node.type === 'CallExpression' && isIdentifier(node.callee, '_msgSender')) {
      found = true;
    }
  });
  if (found) return true;
  if (depth <= 0) {
    // At the depth bound, an unexamined callee may hide
    // the call — fail closed only when the function
    // actually calls something unresolvable.
    let unknown = false;
    walkExpression(fn.body, (node) => {
      if (node && node.type === 'CallExpression' && isIdentifier(node.callee)
        && !functionsByName.has(node.callee.name)) unknown = true;
    });
    return unknown;
  }
  for (const callee of directCallees(fn, functionsByName)) {
    const target = functionsByName.get(callee);
    if (reachesMsgSender(target, functionsByName, depth - 1)) return true;
  }
  return false;
}

// Prove that a value in `fn` depends only on the bound
// parameters, stored state, or the chain clock — by
// re-running the value-flow analysis with the bound
// parameters seeded as STATE (every other parameter stays
// TAINTED, the entry default) and asking for exactly
// STATE. A CONSTANT value is NOT proved: a fixed value
// the caller triggers at will is a sensitive state change
// on its own (the same bar as the detector's V3/V6).
//
// options:
//   fn, valueNode, functionsByName, stateVars — as in
//     analyzeFunction (valueNode lives in `fn`).
//   boundParamName, boundIdName — the callee's parameter
//     names for the bound struct and the bound id.
//   fileIndex, context — optional, forwarded to the trace
//     (the same context shape analyzeFunction takes).
//
// Returns { proved, reason, taint }.
function proveValueBoundToParams(options) {
  const opts = options || {};
  const fn = opts.fn;
  const valueNode = opts.valueNode;
  if (!fn || !fn.body) return { proved: false, reason: 'function has no body', taint: TAINTED };
  if (!valueNode) return { proved: false, reason: 'no value node given', taint: TAINTED };
  if (typeof opts.boundParamName !== 'string' || opts.boundParamName === '') {
    return { proved: false, reason: 'no bound parameter name given', taint: TAINTED };
  }
  if (typeof opts.boundIdName !== 'string' || opts.boundIdName === '') {
    return { proved: false, reason: 'no bound id name given', taint: TAINTED };
  }
  if (reachesMsgSender(fn, opts.functionsByName || new Map(), MAX_TRACE_DEPTH)) {
    return { proved: false, reason: 'function can reach _msgSender(), whose caller input the no-arg-call rule would read as STATE', taint: TAINTED };
  }
  const seeds = new Map([
    [opts.boundParamName, STATE],
    [opts.boundIdName, STATE],
  ]);
  const result = analyzeFunction(
    fn, opts.functionsByName || new Map(), opts.stateVars || new Set(),
    seeds, MAX_TRACE_DEPTH, new Map(), [],
    opts.fileIndex || undefined,
    opts.context || undefined,
  );
  const ctx = {
    taints: result.taints,
    senderLocals: result.senderLocals,
    stateVars: opts.stateVars || new Set(),
    functionsByName: opts.functionsByName || new Map(),
    depth: MAX_TRACE_DEPTH, cache: new Map(), stack: [],
    fileIndex: opts.fileIndex || undefined,
    file: opts.context && opts.context.file,
    contractName: opts.context && opts.context.contractName,
    bases: opts.context && opts.context.bases,
    stateVarTypes: opts.context && opts.context.stateVarTypes,
    // The op function's parameter types, so a `using for`
    // library call on a parameter receiver resolves here
    // exactly as in the value-flow trace (same Map shape
    // as sol-value-flow's paramTypesOf).
    paramTypes: new Map((fn.params || [])
      .filter((p) => p && p.name && typeof p.type === 'string' && p.type !== '')
      .map((p) => [p.name, p.type])),
    rootFile: (opts.context && opts.context.rootFile) || (opts.context && opts.context.file),
    rootContractName: (opts.context && opts.context.rootContractName)
      || (opts.context && opts.context.contractName),
    shared: { provenance: [] },
  };
  const taint = exprTaint(valueNode, ctx);
  if (isStateDerived(taint)) {
    return { proved: true, reason: 'value is STATE with the bound parameters seeded as protocol state', taint };
  }
  return { proved: false, reason: `value taint is ${taint}, not STATE, with the bound parameters seeded`, taint };
}

// Is every computed key of this lvalue exactly the bound
// id (and is there at least one such key)? A write under
// a different key writes a different slot than the one
// the binding proves.
function keyIsBoundId(lvalueNode, boundIdName) {
  if (!lvalueNode || typeof boundIdName !== 'string' || boundIdName === '') return false;
  let hasBoundKey = false;
  let ok = true;
  walkExpression(lvalueNode, (node) => {
    if (!ok || !node || node.type !== 'MemberExpression' || !node.computed) return;
    if (!isIdentifier(node.property, boundIdName)) {
      ok = false;
      return;
    }
    hasBoundKey = true;
  });
  return ok && hasBoundKey;
}

module.exports = {
  proveHashCommitmentBound,
  proveValueBoundToParams,
  keyIsBoundId,
  analyzeHashCallee,
  resolveHashCall,
  hashIdentity,
  sameHashIdentity,
};
