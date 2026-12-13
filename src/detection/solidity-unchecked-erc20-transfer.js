// Solidity unchecked-ERC20-transfer detector (Phase 5, round 139):
// The thirty-ninth real detector, the ELEVENTH Solidity detector.
// flags an ERC20 `transfer` / `transferFrom` call whose
// return value is NOT checked — the classic SWC-104
// pattern for tokens. Many ERC20 implementations return
// `false` on failure instead of reverting, so a caller
// that discards the result never learns the transfer
// failed and keeps going as if it succeeded.
// CWE-252 (Unchecked Return Value): the return value
// exists precisely to say whether the transfer worked,
// and discarding it is the flaw. Not CWE-754 (Improper
// Check for Unusual or Exceptional Conditions): the
// condition here is the call's own return value, not
// an unusual state the contract should have checked.
// See docs/detection-solidity-unchecked-erc20-transfer-v1.md
// for the full reasoning.
//
// This detector is the sibling of solidity-unchecked-call
// (round 112): it fills the gap that detector deliberately
// left open — an unchecked ERC20 `transfer` is a separate
// class with its own return-value semantics, not a
// low-level call — and it shares that detector's check
// model verbatim. The ONLY difference is the sink:
//   - `.transfer(...)` with >= 2 arguments (ERC20
//     `transfer(to, amount)`), on ANY receiver — the
//     parser carries no type info, so a non-token
//     `.transfer(a, b)` method is a false positive by
//     design; see the doc.
//   - `.transferFrom(...)` with >= 3 arguments (ERC20
//     `transferFrom(from, to, amount)`).
// A one-argument `.transfer(x)` is ETH's transfer: it
// REVERTS on failure, so there is nothing to check and
// it is NOT a sink.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset AST
// from sol-parser.js, NOT on the JavaScript taint engine.
// The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// expression walker + renderer + call-name helper in
// sol-guards.js — all language-neutral.
//
// The rule is syntactic and local, per function or
// modifier body:
//   1. Collect the ERC20 transfer call nodes (`.transfer`
//      with >= 2 arguments, `.transferFrom` with >= 3
//      arguments, on ANY receiver).
//   2. A call is "checked" when its result is used in
//      one of four ways in the same body:
//        - inside a `require(...)` / `assert(...)`
//          argument;
//        - inside an `if` / `while` / `do-while` /
//          `for`-test;
//        - returned directly (`return token.transfer(...)`);
//        - assigned to a variable (plain, declaration,
//          or tuple — a tuple binds only its FIRST
//          named element, because an ERC20 transfer
//          returns a single bool and only that bool says
//          whether it worked) and that variable is
//          mentioned inside a `require` / `assert`
//          argument or an `if` / `while` / `do-while` /
//          `for`-test in the same body.
//   3. Every other ERC20 transfer call is one finding,
//      at the call site.
//
// NOT modeled (pinned by tests, see the doc):
// `approve` (it also returns a bool, but it is not a
// transfer and is out of scope for this round);
// low-level `.call` / `.delegatecall` / `.staticcall` /
// `.send` (they have their own detector); a call whose
// result is used in a ternary or in arithmetic (the
// value must gate something or be returned, not merely
// be used); cross-function checks (a variable checked
// in another function does not count); `try` (not in
// the subset parser — the record fails to parse loudly
// instead of being scanned approximately).
// A finding here is a candidate for manual review —
// the same posture as every detector in this repo: a
// precise, evidence-backed signal, not a verdict. A
// transfer that happens to succeed is still flagged —
// the detector cannot prove the transfer cannot fail.
//
// Round 202 adds one excuse, proven from code in the
// record's file bundle (`record.files`, the round-190
// record-schema pattern): when the receiver's static
// type resolves through the file index to a contract
// whose transfer / transferFrom implementation provably
// never returns false (every return path returns the
// literal `true` or a recursively proven internal call;
// modifiers unconditionally reach `_`; no assembly),
// the unchecked call is not flagged — discarding a
// result that cannot be false loses nothing. An
// interface receiver, a well-known token name, NatSpec
// claims, and `using SafeERC20` are NOT proof and stay
// flagged; see the revert-proof section below.
'use strict';

const parseSolidity = require('./sol-parser.js');
const { SolParseError } = require('./sol-parser.js');
const {
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./taint-engine.js');
const { normalizeRawFinding } = require('./normalized-record.js');
const { walkExpression, renderExpression, callName } = require('./sol-guards.js');
const { fileIndexForRecord, buildFileIndex, lastSegment } = require('./sol-file-index.js');

const DETECTOR_NAME = 'solidity-unchecked-erc20-transfer';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// ERC20 transfer members, with the minimum argument
// count that distinguishes them from the ETH transfer:
// ERC20 `transfer(to, amount)` takes 2, ERC20
// `transferFrom(from, to, amount)` takes 3, while ETH
// `.transfer(x)` takes exactly 1 and reverts on failure.
const ERC20_TRANSFERS = {
  transfer: 2,
  transferFrom: 3,
};

// Calls whose argument counts as a check.
const CHECK_CALLS = new Set(['require', 'assert']);

// --- findings ------------------------------------------------------------

const IMPACT = 'An ERC20 transfer that fails returns false instead of reverting, so a caller that discards the result never learns the transfer failed and keeps going as if it succeeded — tokens that were supposed to move stay put while the contract records them as moved, or a payment step silently does nothing.';
const REMEDIATION = 'Check every ERC20 transfer result: wrap the call in `require(...)` (`require(token.transfer(to, amount), "transfer failed")`), or assign it to a variable and check that variable (`bool ok = token.transfer(to, amount); require(ok);`). Prefer OpenZeppelin SafeERC20 (`SafeERC20.safeTransfer` / `safeTransferFrom`), which reverts on a false return, over a bare ERC20 call.';

function makeFinding({ call, unitName, unitKind, contractName }) {
  const line = call.line;
  const column = call.column;
  const where = `line ${line}, column ${column}`;
  const notes = `ERC20 transfer ${call.text} in ${unitKind} ${unitName} of contract ${contractName} returns a value that is never checked in the same body`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, call.text, line, column, 'unchecked-return'),
    title: `Unchecked ERC20 transfer return value in ${unitName}`,
    vulnerability_type: 'unchecked return value',
    description: `${unitKind === 'modifier' ? 'Modifier' : 'Function'} ${unitName} in contract ${contractName} performs an ERC20 transfer (${call.text}) whose return value is never checked in the same body — a failed transfer returns false instead of reverting, so the failure is silent.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-252',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-unchecked-erc20-transfer --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${call.text} at ${where}.`,
      'Verify out of band whether the token can actually return false for reachable inputs — a token that always reverts on failure makes the finding a false positive, and the detector cannot prove either statically.',
    ],
    proof_of_concept: `Matched ${call.text} at ${where}: ERC20 transfer return value unchecked`,
    evidence: [{
      type: 'ast-call',
      kind: 'unchecked-erc20-transfer',
      sink: call.text,
      function: unitName,
      contract: contractName,
      line,
      column,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- analysis ------------------------------------------------------------

// Is this call node an ERC20 transfer sink? The member
// name plus the argument count: `.transfer` needs >= 2
// arguments (ERC20) — a 1-argument `.transfer` is the
// ETH transfer, which reverts on failure; `.transferFrom`
// needs >= 3 arguments (ERC20 `transferFrom(from, to,
// amount)`).
function isErc20TransferCall(node) {
  if (!node || node.type !== 'CallExpression') return false;
  const name = callName(node);
  if (!name || !(name in ERC20_TRANSFERS)) return false;
  return (node.arguments || []).length >= ERC20_TRANSFERS[name];
}

// Collect, for one function or modifier body: the
// ERC20 transfer call nodes, and the variable names
// their results are assigned to (each name maps to the
// call nodes that produced it). A tuple binds only its
// FIRST named element — an ERC20 transfer returns a
// single bool, so only that bool says whether it
// worked; a check on any other element does not check
// the transfer.
function collectCallsAndBindings(body) {
  const calls = new Set();
  const assigned = new Map(); // variable name -> call nodes

  walkExpression(body, (node) => {
    if (node.type === 'CallExpression' && isErc20TransferCall(node)) calls.add(node);
  });
  if (calls.size === 0) return { calls, assigned };

  // Bindings. A declaration's initial value, or an
  // assignment's right side, that contains an ERC20
  // transfer call binds the declared / assigned name(s)
  // to that call. Tuple declarations carry ONE initial
  // value at statement level, binding only the first
  // named slot; plain declarations carry one initial
  // value PER DECLARATOR (`declarations[i].initialValue`,
  // statement-level `initialValue` null) — both shapes
  // must be read (the same two shapes round 111's
  // detectors read).
  function callsIn(node) {
    return [...calls].filter((call) => {
      let found = false;
      walkExpression(node, (current) => {
        if (found) return;
        if (current === call) found = true;
      });
      return found;
    });
  }
  function bind(name, produced) {
    if (!name || produced.length === 0) return;
    if (!assigned.has(name)) assigned.set(name, []);
    assigned.get(name).push(...produced);
  }
  walkExpression(body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      if (node.initialValue) {
        // Tuple declaration: only the first NAMED slot
        // is the bool result of the transfer.
        const produced = callsIn(node.initialValue);
        const firstNamed = (node.declarations || []).find((d) => d && d.name);
        bind(firstNamed ? firstNamed.name : null, produced);
      }
      for (const declaration of node.declarations || []) {
        if (declaration && declaration.name && declaration.initialValue) {
          bind(declaration.name, callsIn(declaration.initialValue));
        }
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '=') {
      if (node.left && node.left.type === 'Identifier') {
        bind(node.left.name, callsIn(node.right));
        return;
      }
      if (node.left && node.left.type === 'TupleExpression') {
        // Tuple assignment: only the first NAMED element
        // is the bool result of the transfer.
        const produced = callsIn(node.right);
        const firstNamed = (node.left.elements || []).find((e) => e && e.type === 'Identifier');
        bind(firstNamed ? firstNamed.name : null, produced);
      }
    }
  });
  return { calls, assigned };
}

// Is this node a check position — a `require` /
// `assert` call, or a branch / loop test?
function isCheckPosition(node) {
  if (!node) return false;
  if (node.type === 'CallExpression') {
    const name = callName(node);
    return !!name && CHECK_CALLS.has(name);
  }
  return node.type === 'IfStatement' || node.type === 'WhileStatement'
    || node.type === 'DoWhileStatement' || node.type === 'ForStatement';
}

// The subtree that carries the checked value for a
// check position: a require / assert argument, a
// branch / loop test, a return argument.
function checkSubtree(node) {
  if (node.type === 'CallExpression') return (node.arguments || [])[0] || null;
  if (node.type === 'IfStatement' || node.type === 'WhileStatement'
    || node.type === 'DoWhileStatement') return node.test || null;
  if (node.type === 'ForStatement') return node.test || null;
  return null;
}

// --- revert proof (round 202) -------------------------------------------
//
// An unchecked transfer is excused ONLY when the token's
// implementation is present in the record's file bundle
// and provably never returns false: the receiver's static
// type resolves through the file index to a CONTRACT
// (never an interface — an interface declares the bool
// but proves nothing about the deployed code, and a
// well-known token NAME is not evidence either), the
// transfer / transferFrom implementation is found in that
// contract or its fully-resolvable base chain, and every
// return path of that implementation returns the literal
// `true` (or a recursively proven internal call), with
// modifiers that unconditionally reach `_` and no inline
// assembly. Anything unproven — interface receiver,
// unknown or ambiguous type, implementation outside the
// bundle, a `return false` path, a mixed implementation,
// `using SafeERC20` without `safeTransfer` (the library
// does not override `.transfer`) — stays flagged
// (fail closed). The proof is about the resolved static
// type's implementation; a runtime subclass overriding
// transfer to return false is not modeled.

const ELEMENTARY_TYPES = new Set([
  'address', 'bool', 'string', 'bytes', 'byte',
  ...Array.from({ length: 32 }, (_, i) => `uint${(i + 1) * 8}`),
  ...Array.from({ length: 32 }, (_, i) => `int${(i + 1) * 8}`),
  ...Array.from({ length: 32 }, (_, i) => `bytes${i + 1}`),
  'uint', 'int', 'ufixed', 'fixed',
]);

function isTrueLiteral(node) {
  return !!node && node.type === 'Literal' && node.kind === 'boolean' && node.value === 'true';
}

// The static type name of a transfer receiver, or null.
// Sources, in shadowing order: a cast `Token(x)`, `this`,
// a function parameter's declared type, a local bound
// exactly once by a cast (the parser carries no local
// type text), a state variable's declared type.
function receiverTypeName(call, ctx) {
  const recv = call && call.callee ? call.callee.object : null;
  if (!recv) return null;
  if (recv.type === 'CallExpression') {
    const name = callName(recv);
    return name && !ELEMENTARY_TYPES.has(name) ? name : null;
  }
  if (recv.type !== 'Identifier') return null;
  if (recv.name === 'this') return ctx.contractName || null;
  const param = (ctx.fn.params || []).find((p) => p && p.name === recv.name);
  if (param) {
    const name = lastSegment(param.type || '');
    return name && !ELEMENTARY_TYPES.has(name) ? name : null;
  }
  let declarations = 0;
  let castType = null;
  let assignments = 0;
  walkExpression(ctx.fn.body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      for (const decl of node.declarations || []) {
        if (decl && decl.name === recv.name) {
          declarations += 1;
          if (decl.initialValue && decl.initialValue.type === 'CallExpression') {
            castType = callName(decl.initialValue);
          }
        }
      }
    }
    if (node.type === 'AssignmentExpression' && node.left
      && node.left.type === 'Identifier' && node.left.name === recv.name) {
      assignments += 1;
    }
  });
  if (declarations > 0) {
    return declarations === 1 && assignments === 0 && castType
      && !ELEMENTARY_TYPES.has(castType) ? castType : null;
  }
  const stateVar = (ctx.contract.stateVars || []).find((v) => v && v.name === recv.name);
  if (stateVar && typeof stateVar.typeText === 'string'
    && !stateVar.typeText.includes('mapping')) {
    const name = lastSegment(stateVar.typeText);
    return name && !ELEMENTARY_TYPES.has(name) ? name : null;
  }
  return null;
}

// Does a function node have the ERC20 shape for `method`
// (transfer(address,uint*) / transferFrom(address,address,
// uint*), returning one bool) and a body?
function isErc20ImplShape(fn, method) {
  if (!fn || !fn.body || fn.kind !== 'function') return false;
  const params = fn.params || [];
  const arity = ERC20_TRANSFERS[method];
  if (params.length !== arity) return false;
  for (let i = 0; i < arity - 1; i += 1) {
    if (!params[i] || params[i].type !== 'address') return false;
  }
  if (!params[arity - 1] || !/^uint(256)?$/.test(params[arity - 1].type || '')) return false;
  const returns = fn.returnParams || [];
  return returns.length === 1 && returns[0].type === 'bool';
}

// Find the implementation of `method` on contract record
// `record` (defined in `file`), searching its base chain.
// The contract's own definition wins. An inherited
// implementation requires the WHOLE base chain to
// resolve (an unresolvable base could hide a closer
// override) and exactly one implementation at the
// shallowest depth. Returns { fn, record, file } | null.
function findImplementation(index, record, file, method, skipOwn) {
  if (!skipOwn) {
    const own = record.functionsByName.get(method);
    if (own) return isErc20ImplShape(own, method) ? { fn: own, record, file } : null;
  }
  let frontier = [{ record, file }];
  const visited = new Set([`${file}:${record.name}`]);
  while (frontier.length > 0) {
    const next = [];
    const found = [];
    for (const entry of frontier) {
      for (const baseName of entry.record.bases || []) {
        const resolved = index.resolveSymbol(entry.file, lastSegment(baseName));
        if (!resolved) return null; // incomplete chain: fail closed
        const key = `${resolved.file}:${resolved.contract.name}`;
        if (visited.has(key)) continue;
        visited.add(key);
        const impl = resolved.contract.functionsByName.get(method);
        if (impl && impl.body) {
          if (isErc20ImplShape(impl, method)) {
            found.push({ fn: impl, record: resolved.contract, file: resolved.file });
          } else {
            return null; // a same-name non-ERC20 shape shadows the search
          }
        } else if (resolved.contract.kind === 'contract') {
          next.push({ record: resolved.contract, file: resolved.file });
        }
        // An interface base declaring the method contributes
        // no implementation and does not block the search.
      }
    }
    if (found.length === 1) return found[0];
    if (found.length > 1) return null; // ambiguous override
    frontier = next;
  }
  return null;
}

// Resolve a modifier definition on `record` or its base
// chain (whole chain must resolve). { mod, record, file }.
function findModifier(index, record, file, name) {
  let frontier = [{ record, file }];
  const visited = new Set([`${file}:${record.name}`]);
  while (frontier.length > 0) {
    const next = [];
    for (const entry of frontier) {
      const mod = entry.record.modifiersByName
        ? entry.record.modifiersByName.get(name) : null;
      if (mod && mod.body) return { mod, record: entry.record, file: entry.file };
      for (const baseName of entry.record.bases || []) {
        const resolved = index.resolveSymbol(entry.file, lastSegment(baseName));
        if (!resolved) return null;
        const key = `${resolved.file}:${resolved.contract.name}`;
        if (!visited.has(key)) {
          visited.add(key);
          next.push({ record: resolved.contract, file: resolved.file });
        }
      }
    }
    frontier = next;
  }
  return null;
}

// A modifier is safe for the proof when it unconditionally
// reaches `_` (a top-level placeholder statement), never
// returns early, and contains no assembly. Reverting in a
// modifier is fine: a revert is not a false return.
function modifierReachesBody(mod) {
  if (!mod || !mod.body || !Array.isArray(mod.body.body)) return false;
  let placeholder = false;
  let bad = false;
  walkExpression(mod.body, (node) => {
    if (node.type === 'AssemblyStatement' || node.type === 'ReturnStatement') bad = true;
  });
  if (bad) return false;
  for (const stmt of mod.body.body) {
    if (stmt && stmt.type === 'ExpressionStatement' && stmt.expression
      && stmt.expression.type === 'Identifier' && stmt.expression.name === '_') {
      placeholder = true;
    }
  }
  return placeholder;
}

// Prove an implementation never returns false. See the
// section header for the exact rule; every doubt fails.
function proveNeverReturnsFalse(index, impl, method, depth, seen) {
  if (depth > 4) return false;
  const { fn, record, file } = impl;
  const key = `${file}:${record.name}:${fn.name}`;
  if (seen.has(key)) return false;
  seen.add(key);
  if (!fn.body || !Array.isArray(fn.body.body)) return false;
  const returns = fn.returnParams || [];
  if (returns.length !== 1 || returns[0].type !== 'bool') return false;
  const namedReturn = returns[0].name || null;

  for (const modName of fn.modifiers || []) {
    const found = findModifier(index, record, file, lastSegment(modName));
    if (!found || !modifierReachesBody(found.mod)) return false;
  }

  let bad = false;
  const returnStmts = [];
  walkExpression(fn.body, (node) => {
    if (node.type === 'AssemblyStatement') bad = true;
    if (node.type === 'ReturnStatement') returnStmts.push(node);
    if (namedReturn) {
      if (node.type === 'AssignmentExpression') {
        const left = node.left;
        const touches = (left && left.type === 'Identifier' && left.name === namedReturn)
          || (left && left.type === 'TupleExpression'
            && (left.elements || []).some((e) => e && e.type === 'Identifier' && e.name === namedReturn));
        if (touches && !(node.operator === '=' && isTrueLiteral(node.right)
          && left.type === 'Identifier')) bad = true;
      }
      if (node.type === 'UnaryExpression' && node.argument
        && node.argument.type === 'Identifier' && node.argument.name === namedReturn) bad = true;
    }
  });
  if (bad) return false;

  // Named-return pattern: the FIRST top-level statement
  // pins the result to true, so falling off the end and
  // bare returns both yield true (later assignments to
  // the variable were already restricted to `= true`).
  const topLevel = fn.body.body;
  const first = topLevel[0];
  const namedPinned = !!namedReturn && !!first
    && first.type === 'ExpressionStatement' && first.expression
    && first.expression.type === 'AssignmentExpression'
    && first.expression.operator === '='
    && first.expression.left && first.expression.left.type === 'Identifier'
    && first.expression.left.name === namedReturn
    && isTrueLiteral(first.expression.right);
  if (namedReturn && !namedPinned) return false;

  for (const stmt of returnStmts) {
    const arg = stmt.argument;
    if (!arg) {
      if (!namedPinned) return false;
      continue;
    }
    if (isTrueLiteral(arg)) continue;
    if (namedPinned && arg.type === 'Identifier' && arg.name === namedReturn) continue;
    if (arg.type === 'CallExpression' && arg.callee && arg.callee.type === 'Identifier') {
      // `return _transfer(...)`: prove the internal callee.
      const callee = record.functionsByName.get(arg.callee.name);
      if (!callee || !callee.body) return false;
      const calleeReturns = callee.returnParams || [];
      if (calleeReturns.length !== 1 || calleeReturns[0].type !== 'bool') return false;
      if (!proveNeverReturnsFalse(
        index, { fn: callee, record, file }, method, depth + 1, seen,
      )) return false;
      continue;
    }
    if (arg.type === 'CallExpression' && arg.callee
      && arg.callee.type === 'MemberExpression' && arg.callee.object
      && arg.callee.object.type === 'Identifier'
      && (arg.callee.object.name === 'super' || arg.callee.object.name === 'this')
      && callName(arg) === method) {
      const target = findImplementation(
        index, record, file, method, arg.callee.object.name === 'super',
      );
      if (!target) return false;
      if (!proveNeverReturnsFalse(index, target, method, depth + 1, seen)) return false;
      continue;
    }
    return false;
  }

  if (!namedReturn) {
    // Unnamed return: falling off the end yields the
    // default false, so the body must end in a proven
    // return or a revert.
    const last = topLevel[topLevel.length - 1];
    if (!last) return false;
    if (last.type === 'ReturnStatement') return returnStmts.includes(last);
    return last.type === 'ExpressionStatement' && !!last.expression
      && last.expression.type === 'CallExpression'
      && callName(last.expression) === 'revert';
  }
  return true;
}

// The round-202 excuse: receiver type resolves to a
// contract in the bundle whose transfer implementation
// provably never returns false.
function transferProvenReverting(call, ctx) {
  if (!ctx.fileIndex) return false;
  const method = callName(call);
  const typeName = receiverTypeName(call, ctx);
  if (!method || !typeName) return false;
  const resolved = ctx.fileIndex.resolveSymbol(ctx.file, typeName);
  if (!resolved || resolved.contract.kind !== 'contract') return false;
  const impl = findImplementation(ctx.fileIndex, resolved.contract, resolved.file, method, false);
  if (!impl) return false;
  return proveNeverReturnsFalse(ctx.fileIndex, impl, method, 0, new Set());
}

// Analyze one function or modifier body. Returns the
// unchecked ERC20 transfer call sites in it.
function analyzeUnit(body, ctx) {
  if (!body) return [];
  const { calls, assigned } = collectCallsAndBindings(body);
  if (calls.size === 0) return [];
  const checked = new Set();

  // Direct checks: the call sits inside a require /
  // assert argument, a branch / loop test, or a return
  // argument.
  function markCheckedInSubtree(subtree) {
    if (!subtree) return;
    walkExpression(subtree, (current) => {
      if (current.type === 'CallExpression' && calls.has(current)) checked.add(current);
    });
  }
  walkExpression(body, (node) => {
    if (isCheckPosition(node)) markCheckedInSubtree(checkSubtree(node));
    if (node.type === 'ReturnStatement') markCheckedInSubtree(node.argument);
  });

  // Name-based checks: a variable bound to a call is
  // mentioned inside a check subtree.
  if (assigned.size > 0) {
    const mentioned = new Set();
    walkExpression(body, (node) => {
      if (!isCheckPosition(node)) return;
      const subtree = checkSubtree(node);
      if (!subtree) return;
      walkExpression(subtree, (current) => {
        if (current.type === 'Identifier' && assigned.has(current.name)) {
          mentioned.add(current.name);
        }
      });
    });
    for (const name of mentioned) {
      for (const call of assigned.get(name) || []) checked.add(call);
    }
  }

  return [...calls]
    .filter((call) => !checked.has(call))
    // Round 202: excuse a call whose token implementation
    // is in the bundle and provably never returns false.
    .filter((call) => !(ctx && transferProvenReverting(call, ctx)))
    .map((call) => ({
      call: { text: renderExpression(call), line: call.line, column: call.column },
    }));
}

function analyzeSolidity(source, fileIndex, file) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  // Without a caller-supplied index, a single-file index
  // over the record's own content still proves same-file
  // (flattened) token implementations.
  let index = fileIndex;
  const indexFile = typeof file === 'string' && file !== '' ? file : 'record.sol';
  if (!index) {
    try {
      index = buildFileIndex([{ file: indexFile, content: source }]);
    } catch {
      index = undefined;
    }
  }
  const findings = [];
  for (const contract of contracts) {
    for (const fn of contract.functions || []) {
      const ctx = {
        contract, contractName: contract.name, fn, fileIndex: index, file: indexFile,
      };
      for (const site of analyzeUnit(fn.body, ctx)) {
        findings.push(makeFinding({
          call: site.call,
          unitName: fn.name,
          unitKind: 'function',
          contractName: contract.name,
        }));
      }
    }
    for (const modifier of contract.modifiers || []) {
      const ctx = {
        contract, contractName: contract.name, fn: modifier, fileIndex: index, file: indexFile,
      };
      for (const site of analyzeUnit(modifier.body, ctx)) {
        findings.push(makeFinding({
          call: site.call,
          unitName: modifier.name,
          unitKind: 'modifier',
          contractName: contract.name,
        }));
      }
    }
  }
  return findings;
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned; the caller counts those in
// `skipped`. Returns { rawFindings, truncated }.
//
// This envelope follows the unchecked-call / reentrancy /
// oracle / signature-replay pattern (batch / single,
// content cap, finding cap, ids from the record,
// normalization through normalizeRawFinding) but it is
// its OWN function: those envelopes are specific to
// their detectors' analyses, and this detector's
// scanRecord parses Solidity and runs the unchecked
// ERC20 transfer analysis instead.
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
    // Round 202: the revert proof resolves the token
    // implementation through a file index rebuilt from
    // the record (`record.files`, else the record's own
    // content as a single-file index; see
    // fileIndexForRecord) — the round-190 record-schema
    // pattern. The index can only EXCUSE a transfer whose
    // implementation provably never returns false; if
    // index construction throws, the scan proceeds
    // without one (fail closed, finding kept).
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
function solidityUncheckedErc20TransferDetector(input, defaults) {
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

module.exports = solidityUncheckedErc20TransferDetector;
module.exports.solidityUncheckedErc20TransferDetector = solidityUncheckedErc20TransferDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
