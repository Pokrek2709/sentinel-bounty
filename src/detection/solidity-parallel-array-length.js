// Solidity parallel-array-length detector (round 242):
// flags two or more arrays used in parallel — indexed
// by the same loop induction variable in one loop —
// with no effective proof, dominating every use, that
// the loop bound cannot run past the shorter array.
// The Across HubPool shape (corpus label
// across-b-f4-leaf-array-length-mismatch):
// executeRootBundle takes bundleLpFees /
// netSendAmounts / runningBalances / l1Tokens with no
// cross-field length check, the Merkle leaf hashes
// whatever lengths were proposed, and the internal
// _sendTokensToChainAndUpdatePooledTokenTrackers
// loops to l1Tokens.length indexing netSendAmounts[i]
// and bundleLpFees[i] — a shorter array panics 0x32
// and bricks the committed bundle, a longer one is
// silently truncated. CWE-20 (Improper Input
// Validation). See
// docs/detection-solidity-parallel-array-length-v1.md.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset AST
// from sol-parser.js, NOT on the JavaScript taint
// engine. The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// expression walker + renderer in sol-guards.js.
//
// The rule is syntactic and local, per loop site,
// evaluated at the entry function that can reach it:
//   1. Candidate: a for / while / do-while loop whose
//      test bounds an induction variable, and whose
//      body indexes at least two distinct array paths
//      (parameter, state variable, local, or struct
//      field chain such as leaf.tokens) with that same
//      variable. Nested-loop bodies are their own
//      sites; offset indexes (b[i + 1]) are not the
//      same index and are not modelled.
//   2. Proof: length facts form a <= graph over length
//      nodes (a.length, a count parameter, a constant).
//      A use of array B is covered only when the graph
//      proves limit <= B.length, where limit is the
//      loop bound value, or proves induction + 1 <=
//      B.length at that use (an in-loop index guard).
//      Facts come only from dominating positions:
//      require / assert conjunctions, if-revert /
//      if-return / if-break / if-continue guards, the
//      containing branch of an if, a check helper whose
//      own body requires the length relation (void) or
//      returns it (bool, consumed by require / if) —
//      same-contract, or cross-file (round 257) a
//      qualified library call `Lib.validate(a, b)`
//      resolved through the record's file bundle
//      (`record.files`, the round-190/201 pattern the
//      unchecked-ERC20 detector uses since round 202)
//      to an internal/private library function whose
//      body proves the relation — derived arrays
//      (new T[](a.length), two arrays built from the
//      same length expression, a plain alias), fixed
//      state arrays, and a min(...) / ternary-min loop
//      bound. A one-direction check exempts only when
//      it proves the needed direction (bound array
//      <= every other array); the reverse direction
//      does not. Reassignment, push, pop, or delete of
//      an array after its check voids the check.
//   3. Internal / private helpers are evaluated
//      through their in-file callers, with parameter
//      arrays mapped to the caller's argument paths:
//      a dominating check in the caller before the
//      call exempts, a check after the call does not,
//      and the finding is reported at the entry
//      function. A helper with no in-file caller is
//      unmodelled (its caller may check) and is not
//      flagged standalone.
//
// Exemption is fail-closed only, never by shape: a
// reassuring function name, a "lengths checked"
// comment, a check in a non-containing branch or after
// the loop / call, an OR-disjunct length check, a
// tautology (a.length == a.length), a check of the
// wrong pair, a min bound over only a subset of the
// group, an empty check helper, and a discarded bool
// check result all stay flagged — each is pinned by a
// dangerous-twin test. Modifier invocation arguments
// are not in the subset AST, so a same-length modifier
// cannot be proven to bind the right arrays and does
// not exempt. The cross-file form (round 257) is
// narrower still: the qualifier must resolve through
// the importing file's own imports to exactly one
// library in the bundle, the function must be
// internal/private (inlined — a public/external
// library function is a delegatecall to deployed code
// this bundle cannot prove), unique at its arity
// (overloads are not collapsed), and its body must
// prove the relation on every path that returns to
// the caller: a modifier on the helper (it may skip
// the body), assembly anywhere in it, or a possible
// early return before the check all void the
// cross-file proof (the same-contract helper model
// keeps its round-242 semantics, early-return
// intersection included as a documented limit),
// as do a missing bundle file, an unresolved or
// ambiguous import, and a validator that checks only
// part of the group (the unchecked remainder stays
// flagged — the Aave FlashLoanLogic shape, where
// ValidationLogic.validateFlashloan proves
// assets == amounts cross-file but interestRateModes
// is checked nowhere). A `using for` receiver call
// (`a.validate(b)`) is not modelled. Cross-file loop
// helpers are not evaluated either: the bundle can
// only suppress findings, never add one. One finding
// per entry function and loop site.
//
// Round 323 wires the round-268 caller-guard proof
// into this detector: a record may carry
// `caller_guard_proof` (one proof object or an array
// of them, the evaluateCallerGuardProof input shape)
// enumerating the callers of a public/external
// library entrypoint with pinned length-equality
// guards. A finding is suppressed ONLY when a proof
// matches it exactly (library == contract, function
// == entry function, proof arrays covering the whole
// parallel group AND the loop-bound array) and the
// verdict is `protected`; the suppression is recorded
// in the result's `suppressed` list with its reasons
// and pins, never silent. `not-protected` (the Aave
// r268 shape), `unverified`/unknown, a mismatched or
// malformed proof, and a non-array loop bound (a
// count bound is not proven by array equality) all
// keep the finding, annotated with the verdict —
// fail-closed, absence of proof suppresses nothing.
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
const { fileIndexForRecord } = require('./sol-file-index.js');
const { evaluateCallerGuardProof } = require('../verification/caller-guard-proof.js');

const DETECTOR_NAME = 'solidity-parallel-array-length';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);
const EXCLUDED_ROOTS = new Set(['msg', 'block', 'tx', 'abi', 'type', 'super']);
const BUILTIN_CALLS = new Set([
  'require', 'assert', 'revert', 'keccak256', 'sha256', 'ripemd160',
  'ecrecover', 'addmod', 'mulmod', 'blockhash', 'gasleft', 'selfdestruct',
]);

// --- findings ------------------------------------------------------------

const IMPACT = 'Parallel arrays whose lengths are never proven equal (or bounded by the shortest) fail in two directions: when the loop-bound array is the longer one the index runs past the shorter array and the call panics out-of-bounds — bricking any bundle, proposal, or batch whose contents were committed before execution — and when the bound array is the shorter one the tail of the other arrays is silently ignored, so amounts, fees, or recipients are dropped without any error. Either way the caller-supplied lengths, not the contract, decide what executes.';
const REMEDIATION = 'Prove the lengths before the loop and revert on mismatch: require(a.length == b.length) for every parallel pair (or one equality chain covering the group), in the entry function before any internal helper consumes the arrays, or bound the loop by the minimum length (for (uint256 i = 0; i < Math.min(a.length, b.length); ++i)) when silent truncation is the intended semantics. A check after the loop, in a branch that does not contain the loop, or inside a helper the entry does not call first does not protect the uses.';

function makeFinding({ entryFn, contractName, site, group, uncovered, boundText }) {
  const line = site.line;
  const column = site.column;
  const where = `line ${line}, column ${column}`;
  const via = site.fnName === entryFn.name
    ? `in ${entryFn.name}`
    : `in internal helper ${site.fnName} reached from ${entryFn.name}`;
  const notes = `parallel arrays ${group.join(', ')} indexed by ${site.induction} ${via} in contract ${contractName}; loop bound ${boundText} is not proven to stay within ${uncovered.join(', ')}`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, entryFn.name, line, column, site.kind),
    title: `Parallel arrays ${group.join(' / ')} used without a length check in ${entryFn.name}`,
    vulnerability_type: 'parallel array length mismatch',
    description: `Function ${entryFn.name} in contract ${contractName} uses ${group.join(', ')} in parallel ${via}, bounded by ${boundText}, with no dominating proof that the bound stays within ${uncovered.join(', ')} — mismatched lengths panic out-of-bounds or silently truncate.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'medium',
    cwe_id: 'CWE-20',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-parallel-array-length --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${entryFn.name} at ${where}.`,
      'Call the entry with the bound array longer than a parallel array (out-of-bounds panic) and shorter (silent truncation) to confirm neither direction is rejected up front.',
    ],
    proof_of_concept: `Matched parallel arrays ${group.join(', ')} at ${where}: bound ${boundText} not proven within ${uncovered.join(', ')} (${site.kind})`,
    evidence: [{
      type: 'ast-expression',
      kind: site.kind,
      function: entryFn.name,
      helper: site.fnName,
      contract: contractName,
      line,
      column,
      source: group.join(', '),
      group: group.slice(),
      uncovered: uncovered.slice(),
      bound: boundText,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- path / node helpers -------------------------------------------------

// An array path is an identifier or a non-computed member
// chain (leaf.tokens, config.tokens). `this.tokens`
// normalizes to the state path `tokens`.
function arrayPath(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression' && !node.computed
    && node.property && node.property.type === 'Identifier') {
    if (node.object && node.object.type === 'Identifier' && node.object.name === 'this') {
      return node.property.name;
    }
    const base = arrayPath(node.object);
    if (!base) return null;
    return `${base}.${node.property.name}`;
  }
  return null;
}

function pathRoot(path) {
  return path.split('.')[0];
}

function resolveAlias(path, env) {
  let current = path;
  const seen = new Set();
  while (env.arrayAlias.has(current) && !seen.has(current)) {
    seen.add(current);
    current = env.arrayAlias.get(current);
  }
  return current;
}

// Length-graph nodes: len:<path>, val:<name>,
// const:<k>, expr:<render>, each optionally +1 / -1.
function offsetNode(node, delta) {
  if (!node || delta === 0) return node;
  const match = /^(.*)([+-]1)$/.exec(node);
  if (match) {
    const current = match[2] === '+1' ? 1 : -1;
    const next = current + delta;
    if (next === 0) return match[1];
    if (next === 1 || next === -1) return `${match[1]}${next === 1 ? '+1' : '-1'}`;
    return null;
  }
  return `${node}${delta === 1 ? '+1' : '-1'}`;
}

function baseNode(node) {
  const match = /^(.*)([+-]1)$/.exec(node);
  return match ? match[1] : node;
}

function addEdge(env, from, to) {
  if (from && to && from !== to) env.relations.add(`${from}>${to}`);
}

function addEq(env, a, b) {
  addEdge(env, a, b);
  addEdge(env, b, a);
}

// Classify an expression as a length-graph node, or
// { minOf: [paths] } for a min bound, or null.
function classifyOperand(node, env, ctx) {
  if (!node) return null;
  if (node.type === 'Literal' && node.kind === 'number' && !node.unit) {
    const value = Number(String(node.value).replace(/_/g, ''));
    if (Number.isInteger(value) && value >= 0) return { node: `const:${value}` };
    return null;
  }
  if (node.type === 'MemberExpression' && !node.computed
    && node.property && node.property.name === 'length') {
    const path = arrayPath(node.object);
    if (!path || EXCLUDED_ROOTS.has(pathRoot(path))) return null;
    return { node: `len:${resolveAlias(path, env)}` };
  }
  if (node.type === 'Identifier') {
    if (env.lengthAlias.has(node.name)) {
      return { node: `len:${resolveAlias(env.lengthAlias.get(node.name), env)}` };
    }
    if (env.minAlias.has(node.name)) return { minOf: env.minAlias.get(node.name).slice() };
    return { node: `val:${node.name}` };
  }
  if (node.type === 'BinaryExpression' && (node.operator === '+' || node.operator === '-')) {
    const literalSide = (side) => side && side.type === 'Literal'
      && String(side.value) === '1' && !side.unit;
    if (node.operator === '+' && literalSide(node.right)) {
      const inner = classifyOperand(node.left, env, ctx);
      if (inner && inner.node) return { node: offsetNode(inner.node, 1) };
    }
    if (node.operator === '-' && literalSide(node.right)) {
      const inner = classifyOperand(node.left, env, ctx);
      if (inner && inner.node) return { node: offsetNode(inner.node, -1) };
    }
    return null;
  }
  if (node.type === 'CallExpression' && callName(node) === 'length'
    && node.callee && node.callee.type === 'MemberExpression'
    && (node.arguments || []).length === 0) {
    // Enumerable-set length: _guardians.length() is the
    // length of _guardians.values().
    const path = arrayPath(node.callee.object);
    if (path && !EXCLUDED_ROOTS.has(pathRoot(path))) {
      return { node: `len:${resolveAlias(path, env)}` };
    }
    return null;
  }
  const minPaths = minBoundPaths(node, env, ctx);
  if (minPaths) return { minOf: minPaths };
  return null;
}

// Math.min(a.length, b.length) / min(...) /
// a.length < b.length ? a.length : b.length, flattened
// over nested mins. Returns array paths or null.
function minBoundPaths(node, env, ctx) {
  if (!node) return null;
  if (node.type === 'CallExpression') {
    const name = callName(node);
    if (name !== 'min') return null;
    const paths = [];
    for (const arg of node.arguments || []) {
      const classified = classifyOperand(arg, env, ctx);
      if (!classified) return null;
      if (classified.minOf) paths.push(...classified.minOf);
      else if (classified.node && classified.node.startsWith('len:')
        && !/[+-]1$/.test(classified.node)) paths.push(classified.node.slice(4));
      else return null;
    }
    return paths.length >= 2 ? [...new Set(paths)] : null;
  }
  if (node.type === 'ConditionalExpression' && node.test
    && node.test.type === 'BinaryExpression'
    && (node.test.operator === '<' || node.test.operator === '<='
      || node.test.operator === '>' || node.test.operator === '>=')) {
    const left = classifyOperand(node.test.left, env, ctx);
    const right = classifyOperand(node.test.right, env, ctx);
    const consequent = classifyOperand(node.consequent, env, ctx);
    const alternate = classifyOperand(node.alternate, env, ctx);
    const isLen = (c) => c && c.node && c.node.startsWith('len:') && !/[+-]1$/.test(c.node);
    if (!isLen(left) || !isLen(right) || !isLen(consequent) || !isLen(alternate)) return null;
    const smallerFirst = node.test.operator === '<' || node.test.operator === '<=';
    const expectedConsequent = smallerFirst ? left.node : right.node;
    const expectedAlternate = smallerFirst ? right.node : left.node;
    if (consequent.node !== expectedConsequent || alternate.node !== expectedAlternate) return null;
    return [left.node.slice(4), right.node.slice(4)];
  }
  return null;
}

// --- guard relations -----------------------------------------------------

const FLIPPED = { '==': '!=', '!=': '==', '<': '>=', '<=': '>', '>': '<=', '>=': '<' };

function comparisonEdges(operator, leftNode, rightNode, env) {
  if (!leftNode || !rightNode) return;
  switch (operator) {
    case '==': addEq(env, leftNode, rightNode); break;
    case '<=': addEdge(env, leftNode, rightNode); break;
    case '<':
      addEdge(env, offsetNode(leftNode, 1), rightNode);
      addEdge(env, leftNode, rightNode);
      break;
    case '>=': addEdge(env, rightNode, leftNode); break;
    case '>':
      addEdge(env, offsetNode(rightNode, 1), leftNode);
      addEdge(env, rightNode, leftNode);
      break;
    default: break; // != proves no order
  }
}

// Add every length fact a test proves when it holds
// (positive) or when it fails (negated). Only
// conjunctions decompose; an OR-disjunct proves
// nothing, by design.
function addTestRelations(test, positive, env, ctx) {
  if (!test) return;
  if (test.type === 'UnaryExpression' && test.operator === '!') {
    addTestRelations(test.argument, !positive, env, ctx);
    return;
  }
  if (test.type === 'BinaryExpression' && test.operator === '&&') {
    if (!positive) return; // !(a && b) proves neither
    addTestRelations(test.left, true, env, ctx);
    addTestRelations(test.right, true, env, ctx);
    return;
  }
  if (test.type === 'BinaryExpression' && test.operator === '||') {
    if (positive) return; // a || b proves neither
    // !(a || b) is !a && !b: the Merkl shape
    // if (n != a.length || n != b.length) revert
    // proves both equalities on the continuing path.
    addTestRelations(test.left, false, env, ctx);
    addTestRelations(test.right, false, env, ctx);
    return;
  }
  if (test.type === 'BinaryExpression' && FLIPPED[test.operator]) {
    const left = classifyOperand(test.left, env, ctx);
    const right = classifyOperand(test.right, env, ctx);
    if (left && left.node && right && right.node) {
      comparisonEdges(positive ? test.operator : FLIPPED[test.operator], left.node, right.node, env);
    }
    return;
  }
  if (positive && test.type === 'CallExpression') {
    // require(_lengthsMatch(a, b)) — only when the
    // helper body itself proves the relation.
    const proven = checkHelperRelations(test, env, ctx);
    if (proven) for (const edge of proven) env.relations.add(edge);
  }
}

// Resolve a check-helper call to { callee, helperCtx,
// crossFile }, or null. Two forms prove anything:
// a bare same-contract call, and (round 257) a
// qualified library call `Lib.validate(a, b)` resolved
// through the bundle index from the caller's file —
// exactly one library definition, internal/private
// (inlined; public/external library code is deployed
// bytecode the bundle cannot prove), unique at its
// arity. Everything else — a missing bundle file, an
// unresolved or ambiguous import, an external contract
// call, a `using for` receiver call — is null.
function resolveCheckHelper(call, ctx, env) {
  const name = callName(call);
  if (!name || BUILTIN_CALLS.has(name) || !call.callee) return null;
  const argc = (call.arguments || []).length;
  if (call.callee.type === 'Identifier') {
    const callee = resolveCallee(ctx, name, argc);
    if (!callee || !callee.body) return null;
    // Strictness (the all-paths early-return rule)
    // propagates into nested helpers of a cross-file
    // validator: a nested check that may return early
    // proves no more than the validator itself would.
    return { callee, helperCtx: ctx, crossFile: false, strict: !!ctx.strictCheck };
  }
  if (call.callee.type === 'MemberExpression' && !call.callee.computed
    && call.callee.object && call.callee.object.type === 'Identifier'
    && ctx.index && typeof ctx.file === 'string') {
    const qualifier = call.callee.object.name;
    // A qualifier shadowed by a caller variable is a
    // call on that variable, not on the library.
    if (ctx.stateRoots.has(qualifier)) return null;
    if (env && env.knownRoots && env.knownRoots.has(qualifier)) return null;
    const shape = ctx.index.resolveQualifiedCall(ctx.file, qualifier, name, argc);
    if (!shape || !shape.fn || !shape.fn.body || !shape.record) return null;
    if (shape.fn.visibility !== 'internal' && shape.fn.visibility !== 'private') return null;
    return { callee: shape.fn, helperCtx: ctxForRecord(shape, ctx), crossFile: true, strict: true };
  }
  return null;
}

// A statement that may return to the caller without
// running what follows it. Inside a check helper that
// voids every later fact (and its own guard fact: the
// returning path proves neither side) — unlike an
// if-revert guard, whose exiting path never reaches
// the caller's loop.
function mayReturn(statement) {
  let found = false;
  walkExpression(statement, (node) => {
    if (node.type === 'ReturnStatement') found = true;
  });
  return found;
}

function hasAssembly(fn) {
  let found = false;
  walkExpression(fn.body, (node) => {
    if (node.type === 'AssemblyStatement') found = true;
  });
  return found;
}

// Relations a check helper proves about the caller's
// argument paths, or null. Void helper: top-level
// require / if-revert facts before any parameter
// reassignment, possible early return, or return.
// Bool helper: the returned test's facts. A modifier
// on the helper (it may skip the body entirely) or
// assembly anywhere in it (it may rewrite a memory
// array's length word after the check) voids the
// proof. Name alone proves nothing.
function checkHelperRelations(call, env, ctx) {
  const target = resolveCheckHelper(call, ctx, env);
  if (!target) return null;
  const { callee, helperCtx, crossFile, strict } = target;
  if (ctx.checkStack.has(callee)) return null;
  if ((callee.modifiers || []).length > 0) return null;
  if (hasAssembly(callee)) return null;
  ctx.checkStack.add(callee);
  try {
    const helperEnv = freshEnv(helperCtx);
    const paramNames = new Set((callee.params || []).map((p) => p.name).filter(Boolean));
    helperEnv.knownRoots = new Set([...paramNames, ...helperCtx.stateRoots]);
    let returned = null;
    for (const statement of callee.body.body || []) {
      if (statement.type === 'ReturnStatement') {
        if (statement.argument) {
          const returnEnv = cloneEnv(helperEnv);
          addTestRelations(statement.argument, true, returnEnv, helperCtx);
          returned = returnEnv.relations;
        }
        break;
      }
      // A possible early return bypasses every later
      // check on a path that still reaches the caller.
      // Cross-file proof (round 257) stops here. The
      // same-contract model keeps its round-242
      // semantics — return-false guard facts accumulate
      // without intersecting early return-true paths —
      // a documented limit: tightening it in isolation
      // flags EthenaMinting.verifyRoute, whose
      // return-true bypass branch the caller excludes
      // by an enum check this detector does not model
      // (measured FP 12 -> 13), so the all-paths model
      // belongs with caller-context facts, not here.
      if (strict && mayReturn(statement)) break;
      if (reassignsAny(statement, paramNames)) break;
      if (statement.type === 'ExpressionStatement' && statement.expression
        && statement.expression.type === 'CallExpression') {
        const innerName = callName(statement.expression);
        if (innerName === 'require' || innerName === 'assert') {
          addTestRelations((statement.expression.arguments || [])[0], true, helperEnv, helperCtx);
          continue;
        }
        const nested = checkHelperRelations(statement.expression, helperEnv, helperCtx);
        if (nested) for (const edge of nested) helperEnv.relations.add(edge);
      }
      if (statement.type === 'IfStatement' && branchExits(statement.consequent)) {
        addTestRelations(statement.test, false, helperEnv, helperCtx);
      }
    }
    const proven = returned && returned.size > 0 ? returned : helperEnv.relations;
    if (!proven || proven.size === 0) return null;
    // Map helper parameter paths onto caller arguments.
    const mapped = new Set();
    for (const edge of proven) {
      const [from, to] = edge.split('>');
      const mapNode = (node) => mapHelperNode(node, callee, call, env, ctx, crossFile);
      const mappedFrom = mapNode(from);
      const mappedTo = mapNode(to);
      if (mappedFrom && mappedTo && mappedFrom !== mappedTo) mapped.add(`${mappedFrom}>${mappedTo}`);
    }
    return mapped.size > 0 ? mapped : null;
  } finally {
    ctx.checkStack.delete(callee);
  }
}

function mapHelperNode(node, callee, call, env, ctx, crossFile) {
  const base = baseNode(node);
  const offset = node === base ? 0 : (node.endsWith('+1') ? 1 : -1);
  if (base.startsWith('len:')) {
    const path = base.slice(4);
    const root = pathRoot(path);
    const paramIndex = (callee.params || []).findIndex((p) => p.name === root);
    // Same-contract state path, unchanged. Cross-file
    // it is the library's own path, never a caller
    // fact — mapping it by name would let a library
    // constant impersonate a caller array.
    if (paramIndex === -1) return crossFile ? null : node;
    const arg = (call.arguments || [])[paramIndex];
    const argPath = arg ? arrayPath(arg) : null;
    if (!argPath) return null;
    const suffix = path.slice(root.length);
    return offsetNode(`len:${resolveAlias(argPath, env)}${suffix}`, offset);
  }
  if (base.startsWith('val:')) {
    const name = base.slice(4);
    const paramIndex = (callee.params || []).findIndex((p) => p.name === name);
    if (paramIndex === -1) return null; // helper local, not a caller fact
    const arg = (call.arguments || [])[paramIndex];
    const classified = arg ? classifyOperand(arg, env, ctx) : null;
    if (!classified || !classified.node) return null;
    return offsetNode(classified.node, offset);
  }
  // const: nodes are universal; expr: nodes are
  // helper-local renders and must not collide with a
  // caller expression of the same text.
  if (crossFile && base.startsWith('expr:')) {
    return offsetNode(`expr:${callee.name}.${base.slice(5)}`, offset);
  }
  return node;
}

function reassignsAny(statement, names) {
  let found = false;
  walkExpression(statement, (node) => {
    if (node.type === 'AssignmentExpression' && node.left
      && node.left.type === 'Identifier' && names.has(node.left.name)) found = true;
    if (node.type === 'UpdateExpression' && node.argument
      && node.argument.type === 'Identifier' && names.has(node.argument.name)) found = true;
  });
  return found;
}

function branchExits(node) {
  if (!node) return false;
  const statements = node.type === 'BlockStatement' ? (node.body || []) : [node];
  return statements.some((statement) => statement && (
    statement.type === 'ReturnStatement'
    || statement.type === 'RevertStatement'
    || statement.type === 'BreakStatement'
    || statement.type === 'ContinueStatement'
    || (statement.type === 'ExpressionStatement' && statement.expression
      && statement.expression.type === 'CallExpression'
      && callName(statement.expression) === 'revert')
  ));
}

// --- environment ---------------------------------------------------------

function freshEnv(ctx) {
  const env = {
    relations: new Set(),
    arrayAlias: new Map(),
    lengthAlias: new Map(),
    minAlias: new Map(),
  };
  for (const [path, size] of ctx.fixedStateArrays) {
    addEq(env, `len:${path}`, `const:${size}`);
  }
  return env;
}

function cloneEnv(env) {
  return {
    relations: new Set(env.relations),
    arrayAlias: new Map(env.arrayAlias),
    lengthAlias: new Map(env.lengthAlias),
    minAlias: new Map(env.minAlias),
    knownRoots: env.knownRoots,
  };
}

// An array whose length may have changed (reassigned,
// pushed, popped, deleted) loses every length fact.
// Snapshots taken before the change (a length alias, an
// array alias) keep their facts under their own name.
function invalidatePath(path, env) {
  const resolved = resolveAlias(path, env);
  for (const [alias, target] of [...env.arrayAlias]) {
    if (resolveAlias(target, env) === resolved && alias !== resolved) {
      for (const edge of [...env.relations]) {
        const [from, to] = edge.split('>');
        const rewrite = (node) => (baseNode(node) === `len:${resolved}`
          ? offsetNode(`len:${alias}`, node === baseNode(node) ? 0 : (node.endsWith('+1') ? 1 : -1))
          : node);
        const next = `${rewrite(from)}>${rewrite(to)}`;
        if (next !== edge) env.relations.add(next);
      }
      env.arrayAlias.delete(alias);
    }
  }
  for (const [name, target] of [...env.lengthAlias]) {
    if (resolveAlias(target, env) === resolved) {
      for (const edge of [...env.relations]) {
        const [from, to] = edge.split('>');
        const rewrite = (node) => (baseNode(node) === `len:${resolved}`
          ? offsetNode(`val:${name}`, node === baseNode(node) ? 0 : (node.endsWith('+1') ? 1 : -1))
          : node);
        const next = `${rewrite(from)}>${rewrite(to)}`;
        if (next !== edge) env.relations.add(next);
      }
      env.lengthAlias.delete(name);
    }
  }
  for (const [name, paths] of [...env.minAlias]) {
    if (paths.includes(resolved)) env.minAlias.delete(name);
  }
  env.arrayAlias.delete(path);
  env.arrayAlias.delete(resolved);
  for (const edge of [...env.relations]) {
    const [from, to] = edge.split('>');
    if (baseNode(from) === `len:${resolved}` || baseNode(to) === `len:${resolved}`) {
      env.relations.delete(edge);
    }
  }
}

function invalidateScalar(name, env) {
  env.lengthAlias.delete(name);
  env.minAlias.delete(name);
  for (const edge of [...env.relations]) {
    const [from, to] = edge.split('>');
    if (baseNode(from) === `val:${name}` || baseNode(to) === `val:${name}`) {
      env.relations.delete(edge);
    }
  }
}

// Bind a local from its initial value / assignment:
// array alias, length alias, min alias, derived array
// (new T[](<length expression>)), or unknown.
function bindLocal(name, value, env, ctx) {
  if (!name) return;
  invalidateScalar(name, env);
  env.arrayAlias.delete(name);
  if (!value) return;
  if (value.type === 'MemberExpression' && !value.computed
    && value.property && value.property.name === 'length') {
    const lengthPath = arrayPath(value.object);
    if (lengthPath && !EXCLUDED_ROOTS.has(pathRoot(lengthPath))) {
      env.lengthAlias.set(name, resolveAlias(lengthPath, env));
      return;
    }
  }
  const path = arrayPath(value);
  if (path && !path.endsWith('.length') && !EXCLUDED_ROOTS.has(pathRoot(path))) {
    env.arrayAlias.set(name, resolveAlias(path, env));
    return;
  }
  const minPaths = minBoundPaths(value, env, ctx);
  if (minPaths) {
    env.minAlias.set(name, minPaths);
    return;
  }
  if (value.type === 'NewExpression' && typeof value.callee === 'string'
    && value.callee.includes('[]')) {
    invalidatePath(name, env);
    const sizeArg = (value.arguments || [])[0];
    const classified = sizeArg ? classifyOperand(sizeArg, env, ctx) : null;
    if (classified && classified.node) addEq(env, `len:${name}`, classified.node);
    else if (sizeArg) addEq(env, `len:${name}`, `expr:${renderExpression(sizeArg)}`);
    return;
  }
  if (value.type === 'CallExpression' && value.callee
    && value.callee.type === 'MemberExpression'
    && (value.arguments || []).length === 0) {
    const objectPath = arrayPath(value.callee.object);
    if (objectPath && !EXCLUDED_ROOTS.has(pathRoot(objectPath))) {
      if (callName(value) === 'values') {
        invalidatePath(name, env);
        addEq(env, `len:${name}`, `len:${resolveAlias(objectPath, env)}`);
        return;
      }
      if (callName(value) === 'length') {
        env.lengthAlias.set(name, resolveAlias(objectPath, env));
        return;
      }
    }
  }
  if (value.type === 'Identifier' && env.lengthAlias.has(value.name)) {
    env.lengthAlias.set(name, env.lengthAlias.get(value.name));
    return;
  }
  if (value.type === 'Identifier' && env.minAlias.has(value.name)) {
    env.minAlias.set(name, env.minAlias.get(value.name).slice());
  }
}

// --- per-function walk ---------------------------------------------------

function resolveCallee(ctx, name, argc) {
  const candidates = (ctx.functionsByName.get(name) || [])
    .filter((fn) => (fn.params || []).length === argc);
  // Ambiguous overloads at one arity prove nothing:
  // the body that would be read may not be the body
  // that runs (round 257, same rule cross-file).
  return candidates.length === 1 ? candidates[0] : null;
}

// State shape of one contract from its state-variable
// nodes: roots, mapping roots, fixed-size arrays.
function stateShape(stateVars) {
  const stateRoots = new Set();
  const mappingRoots = new Set();
  const fixedStateArrays = new Map();
  for (const stateVar of stateVars || []) {
    if (!stateVar.name) continue;
    stateRoots.add(stateVar.name);
    const typeText = stateVar.typeText || '';
    if (typeText.includes('mapping')) mappingRoots.add(stateVar.name);
    const fixed = /\[(\d+)\]\s*$/.exec(typeText);
    if (fixed && !typeText.includes('[]')) fixedStateArrays.set(stateVar.name, Number(fixed[1]));
  }
  return { stateRoots, mappingRoots, fixedStateArrays };
}

function functionsByNameOf(functions) {
  const byName = new Map();
  for (const fn of functions || []) {
    if (!fn.name) continue;
    if (!byName.has(fn.name)) byName.set(fn.name, []);
    byName.get(fn.name).push(fn);
  }
  return byName;
}

// The analysis context for a library resolved through
// the bundle index (round 257): its own functions (for
// nested bare calls), its own state shape, and its own
// file (for nested qualified calls through ITS
// imports), sharing the caller's index and check stack
// so recursion terminates across files too.
function ctxForRecord(shape, callerCtx) {
  const record = shape.record;
  return {
    contract: null,
    functionsByName: functionsByNameOf(record.functions),
    ...stateShape(record.stateVarNodes),
    checkStack: callerCtx.checkStack,
    index: callerCtx.index,
    file: shape.file,
    strictCheck: true,
  };
}

function isEntryFunction(fn) {
  if (!fn.body) return false;
  if (fn.kind === 'constructor') return true;
  return fn.visibility === 'external' || fn.visibility === 'public';
}

// Record internal call sites in an expression, with the
// environment that dominates the statement holding it.
function scanCalls(node, env, ctx, fnCtx) {
  walkExpression(node, (current) => {
    if (current.type !== 'CallExpression') return;
    if (!current.callee || current.callee.type !== 'Identifier') return;
    const name = current.callee.name;
    if (BUILTIN_CALLS.has(name)) return;
    const callee = resolveCallee(ctx, name, (current.arguments || []).length);
    if (!callee || !callee.body || callee === fnCtx.fn && fnCtx.recursive) return;
    fnCtx.callSites.push({
      callee,
      call: current,
      env: cloneEnv(env),
      line: current.line || 0,
      column: current.column || 0,
    });
  });
}

// Collect indexed uses of the induction variable inside
// a loop body. Nested loops are separate sites and are
// not collected here; branch guards apply per use.
function collectUses(statements, env, ctx, fnCtx, induction, uses) {
  walkBlock(statements, env, ctx, fnCtx, { induction, uses });
}

function recordUsesInExpression(node, env, ctx, fnCtx, collect) {
  if (!collect) return;
  walkExpression(node, (current) => {
    if (current.type !== 'MemberExpression' || !current.computed) return;
    if (!current.property || current.property.type !== 'Identifier'
      || current.property.name !== collect.induction) return;
    const path = arrayPath(current.object);
    if (!path) return;
    const root = pathRoot(path);
    if (EXCLUDED_ROOTS.has(root)) return;
    if (!fnCtx.knownRoots.has(root)) return;
    if (ctx.mappingRoots.has(root) && path === root) return;
    if (path.endsWith('.length')) return;
    collect.uses.push({
      path: resolveAlias(path, env),
      relations: new Set(env.relations),
      line: current.line || 0,
      column: current.column || 0,
    });
  });
}

function walkBlock(statements, env, ctx, fnCtx, collect) {
  for (const statement of statements || []) {
    if (!statement || typeof statement !== 'object') continue;
    const exits = walkStatement(statement, env, ctx, fnCtx, collect);
    if (exits) return true;
  }
  return false;
}

function walkStatement(statement, env, ctx, fnCtx, collect) {
  switch (statement.type) {
    case 'BlockStatement':
      return walkBlock(statement.body, env, ctx, fnCtx, collect);
    case 'UncheckedBlock':
      return walkBlock(statement.body ? statement.body.body : [], env, ctx, fnCtx, collect);
    case 'VariableDeclarationStatement': {
      scanCalls(statement, env, ctx, fnCtx);
      recordUsesInExpression(statement, env, ctx, fnCtx, collect);
      const declarations = statement.declarations || [];
      for (const declaration of declarations) {
        if (!declaration || !declaration.name) continue;
        fnCtx.knownRoots.add(declaration.name);
        bindLocal(declaration.name, declaration.initialValue || statement.initialValue, env, ctx);
      }
      return false;
    }
    case 'ExpressionStatement': {
      const expression = statement.expression;
      recordUsesInExpression(expression, env, ctx, fnCtx, collect);
      if (expression && expression.type === 'CallExpression') {
        const name = callName(expression);
        if (name === 'require' || name === 'assert') {
          scanCalls(expression, env, ctx, fnCtx);
          addTestRelations((expression.arguments || [])[0], true, env, ctx);
          return false;
        }
        if (name === 'revert') return true;
        // push / pop on an array path changes its length.
        if ((name === 'push' || name === 'pop') && expression.callee
          && expression.callee.type === 'MemberExpression') {
          const path = arrayPath(expression.callee.object);
          if (path) invalidatePath(path, env);
        }
        scanCalls(expression, env, ctx, fnCtx);
        // Bare void check-helper call — same-contract or
        // qualified library (round 257): its proven
        // facts hold from here on. A discarded bool
        // result proves nothing and is not added.
        if (expression.callee && !BUILTIN_CALLS.has(name)) {
          const target = resolveCheckHelper(expression, ctx, env);
          const returnsBool = target
            && (target.callee.returnParams || []).some((p) => p.type === 'bool');
          if (target && !returnsBool) {
            const proven = checkHelperRelations(expression, env, ctx);
            if (proven) for (const edge of proven) env.relations.add(edge);
          }
        }
        return false;
      }
      if (expression && expression.type === 'AssignmentExpression') {
        scanCalls(expression, env, ctx, fnCtx);
        applyAssignment(expression, env, ctx, fnCtx);
        return false;
      }
      if (expression) scanCalls(expression, env, ctx, fnCtx);
      return false;
    }
    case 'IfStatement': {
      scanCalls(statement.test, env, ctx, fnCtx);
      recordUsesInExpression(statement.test, env, ctx, fnCtx, collect);
      const consequentEnv = cloneEnv(env);
      addTestRelations(statement.test, true, consequentEnv, ctx);
      const consequentExits = walkStatement(statement.consequent, consequentEnv, ctx, fnCtx, collect);
      let alternateExits = false;
      if (statement.alternate) {
        const alternateEnv = cloneEnv(env);
        addTestRelations(statement.test, false, alternateEnv, ctx);
        alternateExits = walkStatement(statement.alternate, alternateEnv, ctx, fnCtx, collect);
      }
      // A branch that always exits proves the opposite
      // test on the continuing path.
      if (consequentExits && !statement.alternate) {
        addTestRelations(statement.test, false, env, ctx);
      } else if (alternateExits && statement.alternate) {
        addTestRelations(statement.test, true, env, ctx);
      }
      return consequentExits && alternateExits && !!statement.alternate;
    }
    case 'ForStatement':
    case 'WhileStatement':
    case 'DoWhileStatement': {
      analyzeLoop(statement, env, ctx, fnCtx);
      return false;
    }
    case 'TryStatement': {
      scanCalls(statement, env, ctx, fnCtx);
      const tryEnv = cloneEnv(env);
      if (statement.body) walkStatement(statement.body, tryEnv, ctx, fnCtx, collect);
      return false;
    }
    case 'ReturnStatement': {
      if (statement.argument) {
        scanCalls(statement.argument, env, ctx, fnCtx);
        recordUsesInExpression(statement.argument, env, ctx, fnCtx, collect);
      }
      return true;
    }
    case 'RevertStatement':
    case 'BreakStatement':
    case 'ContinueStatement':
      return true;
    case 'EmitStatement': {
      scanCalls(statement, env, ctx, fnCtx);
      recordUsesInExpression(statement, env, ctx, fnCtx, collect);
      return false;
    }
    default: {
      scanCalls(statement, env, ctx, fnCtx);
      recordUsesInExpression(statement, env, ctx, fnCtx, collect);
      // delete arr / assignments nested in other shapes
      walkExpression(statement, (node) => {
        if (node.type === 'UnaryExpression' && node.operator === 'delete') {
          const path = arrayPath(node.argument);
          if (path) invalidatePath(path, env);
        }
        if (node.type === 'AssignmentExpression') applyAssignment(node, env, ctx, fnCtx);
      });
      return false;
    }
  }
}

function applyAssignment(assignment, env, ctx, fnCtx) {
  const left = assignment.left;
  if (!left) return;
  if (left.type === 'Identifier') {
    if (assignment.operator === '=') {
      invalidatePath(left.name, env);
      bindLocal(left.name, assignment.right, env, ctx);
    } else {
      invalidateScalar(left.name, env);
    }
    return;
  }
  const path = arrayPath(left);
  if (path && !left.computed && assignment.operator === '=') {
    invalidatePath(path, env);
    const right = assignment.right;
    if (right && right.type === 'NewExpression' && typeof right.callee === 'string'
      && right.callee.includes('[]')) {
      const sizeArg = (right.arguments || [])[0];
      const classified = sizeArg ? classifyOperand(sizeArg, env, ctx) : null;
      if (classified && classified.node) addEq(env, `len:${path}`, classified.node);
      else if (sizeArg) addEq(env, `len:${path}`, `expr:${renderExpression(sizeArg)}`);
    } else {
      const rightPath = arrayPath(right);
      if (rightPath && !rightPath.endsWith('.length')
        && !EXCLUDED_ROOTS.has(pathRoot(rightPath))) {
        env.arrayAlias.set(path, resolveAlias(rightPath, env));
      }
    }
  }
}

// Parse a loop test into { induction, limitNode,
// minOf, boundText, kind } or null when unmodelled.
function parseLoopBound(statement, env, ctx) {
  const test = statement.test;
  if (!test) return null;
  const conjuncts = [];
  (function flatten(node) {
    if (node && node.type === 'BinaryExpression' && node.operator === '&&') {
      flatten(node.left);
      flatten(node.right);
    } else if (node) conjuncts.push(node);
  }(test));
  for (const conjunct of conjuncts) {
    if (conjunct.type !== 'BinaryExpression') continue;
    const sides = [
      { inductionSide: conjunct.left, boundSide: conjunct.right, operator: conjunct.operator },
      {
        inductionSide: conjunct.right,
        boundSide: conjunct.left,
        operator: { '<': '>', '<=': '>=', '>': '<', '>=': '<=', '!=': '!=' }[conjunct.operator],
      },
    ];
    for (const side of sides) {
      if (!side.inductionSide || side.inductionSide.type !== 'Identifier') continue;
      if (!['<', '<=', '!='].includes(side.operator)) continue;
      const classified = classifyOperand(side.boundSide, env, ctx);
      if (!classified) continue;
      const induction = side.inductionSide.name;
      if (classified.minOf) {
        return {
          induction,
          limitNode: `min:${classified.minOf.join('|')}`,
          minOf: classified.minOf,
          boundText: `min(${classified.minOf.map((p) => `${p}.length`).join(', ')})`,
          kind: 'partial-min-bound',
        };
      }
      let limitNode = classified.node;
      if (side.operator === '<=') limitNode = offsetNode(limitNode, 1);
      if (!limitNode) continue;
      const isLength = limitNode.startsWith('len:');
      const isConst = limitNode.startsWith('const:');
      return {
        induction,
        limitNode,
        minOf: null,
        boundText: renderExpression(side.boundSide),
        kind: isLength ? 'single-array-bound' : (isConst ? 'constant-bound' : 'count-bound'),
      };
    }
  }
  return null;
}

function analyzeLoop(statement, env, ctx, fnCtx) {
  if (statement.type === 'ForStatement' && statement.init) {
    walkStatement(statement.init, env, ctx, fnCtx, null);
  }
  const bound = parseLoopBound(statement, env, ctx);
  const uses = [];
  const bodyEnv = cloneEnv(env);
  const bodyStatements = statement.body
    ? (statement.body.type === 'BlockStatement' ? statement.body.body : [statement.body])
    : [];
  if (bound) {
    collectUses(bodyStatements, bodyEnv, ctx, fnCtx, bound.induction, uses);
  } else {
    // Unmodelled bound (while (true) with a break
    // guard, complex test): still walk for nested
    // loops and call sites, but no site is recorded.
    walkBlock(bodyStatements, bodyEnv, ctx, fnCtx, null);
  }
  if (statement.type === 'ForStatement' && statement.update) {
    scanCalls(statement.update, env, ctx, fnCtx);
  }
  if (!bound || uses.length === 0) return;
  const group = [...new Set(uses.map((use) => use.path))];
  if (group.length < 2) return;
  fnCtx.sites.push({
    fnName: fnCtx.fn.name,
    line: statement.line || uses[0].line,
    column: statement.column || uses[0].column,
    induction: bound.induction,
    limitNode: bound.limitNode,
    minOf: bound.minOf,
    boundText: bound.boundText,
    kind: bound.kind,
    uses,
    group,
  });
}

function analyzeFunction(fn, ctx) {
  const fnCtx = {
    fn,
    sites: [],
    callSites: [],
    knownRoots: new Set([
      ...(fn.params || []).map((p) => p.name).filter(Boolean),
      ...ctx.stateRoots,
    ]),
    recursive: false,
  };
  let hasAssembly = false;
  walkExpression(fn.body, (node) => {
    if (node.type === 'AssemblyStatement') hasAssembly = true;
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (d && d.name) fnCtx.knownRoots.add(d.name);
      }
    }
  });
  if (hasAssembly) return fnCtx; // unmodelled, never flagged
  const env = freshEnv(ctx);
  // Round 257: a qualifier shadowed by a parameter,
  // local, or state variable is not the library.
  env.knownRoots = fnCtx.knownRoots;
  walkBlock(fn.body.body || [], env, ctx, fnCtx, null);
  return fnCtx;
}

// --- coverage ------------------------------------------------------------

function reachable(relations, from, to) {
  if (from === to) return true;
  const adjacency = new Map();
  const link = (a, b) => {
    if (!adjacency.has(a)) adjacency.set(a, []);
    adjacency.get(a).push(b);
  };
  for (const edge of relations) {
    const [a, b] = edge.split('>');
    link(a, b);
  }
  const seen = new Set([from]);
  const queue = [from];
  while (queue.length > 0) {
    const current = queue.shift();
    const neighbors = [...(adjacency.get(current) || [])];
    // Implicit order facts: x - 1 <= x <= x + 1, and
    // constant order.
    const base = baseNode(current);
    if (current === `${base}-1`) neighbors.push(base);
    if (current === base) neighbors.push(`${base}+1`);
    if (base.startsWith('const:')) {
      const value = Number(base.slice(6)) + (current.endsWith('+1') ? 1 : current.endsWith('-1') ? -1 : 0);
      for (const edge of relations) {
        const [a] = edge.split('>');
        if (baseNode(a).startsWith('const:')
          && Number(baseNode(a).slice(6)) >= value
          && !a.endsWith('-1')) neighbors.push(a);
      }
      if (`const:${value}` === to) return true;
    }
    for (const next of neighbors) {
      if (next === to) return true;
      if (!seen.has(next)) {
        seen.add(next);
        queue.push(next);
      }
    }
  }
  return false;
}

// Evaluate one site under a node/path mapping (identity
// for a direct entry site, caller mapping for a helper
// site) plus outer relations from the caller chain.
function evaluateSite(site, mapPath, mapNode, outerRelations) {
  const group = [...new Set(site.group.map(mapPath))].sort();
  if (group.length < 2) return null;
  const limitNode = mapNode(site.limitNode);
  const uncovered = [];
  for (const path of group) {
    const pathUses = site.uses.filter((use) => mapPath(use.path) === path);
    const allCovered = pathUses.every((use) => {
      const relations = new Set(outerRelations);
      for (const edge of use.relations) {
        const [from, to] = edge.split('>');
        const mappedFrom = mapNode(from);
        const mappedTo = mapNode(to);
        if (mappedFrom && mappedTo) relations.add(`${mappedFrom}>${mappedTo}`);
      }
      if (site.minOf) {
        for (const minPath of site.minOf) {
          relations.add(`${limitNode}>len:${mapPath(minPath)}`);
        }
      }
      if (reachable(relations, limitNode, `len:${path}`)) return true;
      // In-loop index guard: induction + 1 <= path.length
      // proven at this use (if (i >= b.length) break, ...).
      const indexNode = mapNode(`val:${site.induction}+1`);
      return indexNode && reachable(relations, indexNode, `len:${path}`);
    });
    if (!allCovered) uncovered.push(path);
  }
  if (uncovered.length === 0) return null;
  return { group, uncovered: uncovered.sort() };
}

// --- contract analysis ---------------------------------------------------

function analyzeContract(contract, shared) {
  const functions = (contract.functions || []).filter((fn) => fn.body && fn.name);
  const { stateRoots, mappingRoots, fixedStateArrays } = stateShape(contract.stateVars);
  const ctx = {
    contract,
    functionsByName: functionsByNameOf(functions),
    stateRoots,
    mappingRoots,
    fixedStateArrays,
    checkStack: new Set(),
    // Round 257: the bundle index + this file's name,
    // for resolving qualified library check helpers.
    // Absent on a bare analyzeSolidity call — every
    // cross-file proof then fails closed.
    index: shared ? shared.index : null,
    file: shared ? shared.file : null,
  };
  const analyzed = new Map();
  for (const fn of functions) analyzed.set(fn, analyzeFunction(fn, ctx));

  const findings = [];
  const seen = new Set();
  for (const entryFn of functions.filter(isEntryFunction)) {
    const visit = (fn, mapPath, mapNode, outerRelations, chain) => {
      const fnCtx = analyzed.get(fn);
      if (!fnCtx) return;
      for (const site of fnCtx.sites) {
        const verdict = evaluateSite(site, mapPath, mapNode, outerRelations);
        if (!verdict) continue;
        const key = `${entryFn.name}|${verdict.group.join(',')}|${verdict.uncovered.join(',')}`;
        if (seen.has(key)) continue;
        seen.add(key);
        findings.push(makeFinding({
          entryFn,
          contractName: contract.name,
          site,
          group: verdict.group,
          uncovered: verdict.uncovered,
          boundText: site.boundText,
        }));
      }
      if (chain.length >= 8) return;
      for (const callSite of fnCtx.callSites) {
        const callee = callSite.callee;
        if (chain.includes(callee)) continue;
        // Compose mappings: callee namespace -> fn
        // namespace -> entry namespace.
        const calleeParams = callee.params || [];
        const mapCalleePath = (path) => {
          const root = pathRoot(path);
          const paramIndex = calleeParams.findIndex((p) => p.name === root);
          if (paramIndex === -1) {
            if (stateRoots.has(root)) return mapPath(path);
            return mapPath(`${callee.name}.${path}`);
          }
          const arg = (callSite.call.arguments || [])[paramIndex];
          const argPath = arg ? arrayPath(arg) : null;
          const suffix = path.slice(root.length);
          if (!argPath) return mapPath(`expr:${renderExpression(arg)}${suffix}`);
          return mapPath(`${resolveAlias(argPath, callSite.env)}${suffix}`);
        };
        const mapCalleeNode = (node) => {
          if (node.startsWith('min:')) {
            return `min:${node.slice(4).split('|').map(mapCalleePath).join('|')}`;
          }
          const base = baseNode(node);
          const offset = node === base ? 0 : (node.endsWith('+1') ? 1 : -1);
          if (base.startsWith('len:')) {
            return offsetNode(`len:${mapCalleePath(base.slice(4))}`, offset);
          }
          if (base.startsWith('val:')) {
            const name = base.slice(4);
            const paramIndex = calleeParams.findIndex((p) => p.name === name);
            if (paramIndex === -1) return offsetNode(`val:${callee.name}.${name}`, offset);
            const arg = (callSite.call.arguments || [])[paramIndex];
            const classified = arg ? classifyOperand(arg, callSite.env, ctx) : null;
            if (!classified) return offsetNode(`val:${callee.name}.${name}`, offset);
            if (classified.minOf) {
              return `min:${classified.minOf.map((p) => mapPath(p)).join('|')}`;
            }
            return mapNode(offsetNode(classified.node, offset));
          }
          if (base.startsWith('expr:')) return offsetNode(`expr:${callee.name}.${base.slice(5)}`, offset);
          return node;
        };
        const nextOuter = new Set(outerRelations);
        for (const edge of callSite.env.relations) {
          const [from, to] = edge.split('>');
          const mappedFrom = mapNode(from);
          const mappedTo = mapNode(to);
          if (mappedFrom && mappedTo) nextOuter.add(`${mappedFrom}>${mappedTo}`);
        }
        visit(callee, mapCalleePath, mapCalleeNode, nextOuter, [...chain, callee]);
      }
    };
    visit(entryFn, (path) => path, (node) => node, new Set(), [entryFn]);
  }
  return findings;
}

function analyzeSolidity(source, shared) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const findings = [];
  for (const contract of contracts) findings.push(...analyzeContract(contract, shared));
  return findings;
}


// --- caller-guard wiring (round 323) -------------------------------------
//
// See the header note. Matching is exact and fail-closed: a proof that
// does not name this contract + entry function, or whose arrays do not
// cover the parallel group plus the loop-bound array, is `unknown` for
// this finding and suppresses nothing.
function callerGuardProofsOf(record) {
  const raw = record.caller_guard_proof;
  if (raw === undefined || raw === null) return [];
  return Array.isArray(raw) ? raw : [raw];
}

function boundArrayPath(boundText) {
  const match = /^([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)\.length$/.exec(String(boundText || '').trim());
  return match ? match[1] : null;
}

function applyCallerGuardProofs(rawFindings, proofs) {
  const kept = [];
  const suppressed = [];
  for (const raw of rawFindings) {
    const ev = (raw.evidence || [])[0] || {};
    const group = Array.isArray(ev.group) ? ev.group : [];
    const boundArray = boundArrayPath(ev.bound);
    let annotation = null;
    let suppress = null;
    for (const proof of proofs) {
      let verdict = 'unknown';
      let reasons = [];
      let unguarded = [];
      try {
        if (!proof || typeof proof !== 'object' || Array.isArray(proof)) {
          reasons = [{ code: 'proof-malformed', detail: 'caller_guard_proof entry is not an object' }];
        } else if (proof.library !== ev.contract || proof.function !== ev.function) {
          reasons = [{ code: 'proof-mismatch',
            detail: `proof names ${proof.library || '?'}.${proof.function || '?'}, finding is ${ev.contract}.${ev.function}` }];
        } else if (!boundArray) {
          reasons = [{ code: 'bound-not-array-length',
            detail: `loop bound ${ev.bound} is not an array length; caller length-equality does not prove it` }];
        } else if (!Array.isArray(proof.arrays)
          || ![...group, boundArray].every((a) => proof.arrays.includes(a))) {
          reasons = [{ code: 'proof-arrays-incomplete',
            detail: `proof arrays do not cover the parallel group plus bound array (${[...group, boundArray].join(', ')})` }];
        } else {
          const result = evaluateCallerGuardProof(proof);
          verdict = result.verdict === 'unverified' ? 'unknown' : result.verdict;
          reasons = result.reasons;
          unguarded = result.unguarded;
          if (result.verdict === 'protected') {
            suppress = { proof, reasons };
            break;
          }
        }
      } catch (error) {
        verdict = 'unknown';
        reasons = [{ code: 'proof-malformed', detail: error instanceof Error ? error.message : String(error) }];
      }
      if (!annotation) annotation = { verdict, reasons, unguarded };
    }
    if (suppress) {
      suppressed.push({
        finding_id: raw.finding_id,
        detector: DETECTOR_NAME,
        contract: ev.contract,
        function: ev.function,
        group: group.slice(),
        bound: ev.bound,
        verdict: 'protected',
        reason: 'every enumerated caller length-guards every parallel array (caller-guard proof r268, wired r323)',
        reasons: suppress.reasons,
        callers: (suppress.proof.callers || []).map((c) => ({
          contract: c.contract || null, function: c.function || null, pin: c.pin || null,
          guards: (c.guards || []).map((g) => ({ kind: g.kind || null, arrays: g.arrays || [], pin: g.pin || null })),
        })),
      });
      continue;
    }
    if (annotation) {
      raw.evidence.push({
        type: 'caller-guard-proof',
        verdict: annotation.verdict,
        unguarded: annotation.unguarded,
        reasons: annotation.reasons,
        notes: annotation.verdict === 'not-protected'
          ? `caller-guard proof: not-protected (unguarded: ${annotation.unguarded.join(', ') || 'see reasons'}); finding stands`
          : 'caller-guard proof: unknown/unverified; fail-closed, finding stands (absence of proof suppresses nothing)',
      });
    }
    kept.push(raw);
  }
  return { kept, suppressed };
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned; the caller counts those in
// `skipped`. Returns { rawFindings, truncated }.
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
    // Round 257: consume the record's file bundle
    // (record.files, else the record's own content as
    // a single-file index — the round-190/202 pattern)
    // so a qualified library validator in a sibling
    // file can prove its length guard. No bundle, no
    // proof: resolution fails closed and the record
    // analyzes exactly as before.
    const index = fileIndexForRecord(record);
    const file = typeof record.filename === 'string' && record.filename !== ''
      ? record.filename : 'record.sol';
    rawFindings = analyzeSolidity(record.content, { index, file });
  } catch (error) {
    if (error instanceof SolParseError) {
      throw new Error(`${DETECTOR_NAME}: failed to parse content as Solidity: ${error.message}`);
    }
    throw error;
  }
  const proofs = callerGuardProofsOf(record);
  const wired = proofs.length > 0
    ? applyCallerGuardProofs(rawFindings, proofs)
    : { kept: rawFindings, suppressed: [] };
  const truncated = Math.max(0, wired.kept.length - MAX_FINDINGS_PER_RECORD);
  const kept = wired.kept.slice(0, MAX_FINDINGS_PER_RECORD);

  for (const raw of kept) {
    if (typeof record.session_id === 'string' && record.session_id.trim() !== '') raw.session_id = record.session_id;
    if (typeof record.target_id === 'string' && record.target_id.trim() !== '') raw.target_id = record.target_id;
    if (typeof record.asset_id === 'string' && record.asset_id.trim() !== '') raw.asset_id = record.asset_id;
  }
  return { rawFindings: kept, truncated, suppressed: wired.suppressed };
}

function solidityParallelArrayLengthDetector(input, defaults) {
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
  const suppressed = [];
  let skipped = 0;
  for (const record of records) {
    try {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        throw new Error(`${DETECTOR_NAME}: each record must be an object with a "content" string.`);
      }
      const { rawFindings, truncated, suppressed: recordSuppressed } = scanRecord(record);
      suppressed.push(...recordSuppressed);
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
  return { findings, skipped, errors, suppressed };
}

module.exports = solidityParallelArrayLengthDetector;
module.exports.solidityParallelArrayLengthDetector = solidityParallelArrayLengthDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
