// Solidity arbitrary-delegatecall detector (round 241):
// flags a `delegatecall` / `functionDelegateCall` in an
// entry function (external / public / fallback / receive)
// whose target and/or calldata is caller-controlled and
// which no effective guard protects. Delegatecall runs
// the target's code in THIS contract's storage context
// with msg.sender preserved, so a caller-chosen target
// is arbitrary code execution against the victim's
// storage (ownership slots, balances, role mappings),
// and caller-chosen calldata against a mutable stored
// target is the Ethernaut Delegation shape
// (`address(delegate).delegatecall(msg.data)` in an
// unguarded fallback: anyone calls `pwn()` in the
// victim's context). Corpus label ethernaut-delegation.
// CWE-829 (Inclusion of Functionality from Untrusted
// Control Sphere): the code that runs in this contract's
// context comes from a sphere the caller controls.
// See docs/detection-solidity-arbitrary-delegatecall-v1.md.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset AST
// from sol-parser.js, NOT on the JavaScript taint
// engine. The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// expression walker + renderer in sol-guards.js. The
// guard analysis here is deliberately STRICTER than
// sol-guards.js `hasAccessControl`, because exemption
// from a critical delegatecall must be fail-closed:
// a sender check that is one disjunct of an OR
// (`require(paid || msg.sender == owner)`), a check
// against a caller-supplied address
// (`require(msg.sender == caller)`), a locally defined
// `onlyOwner` whose body does not gate, `onlyEOA`
// (any EOA passes), a guard after the call, and a
// guard in a branch that does not contain the call
// are all ineffective here even where the broader
// access-control shape would count them.
//
// Flag rule, per delegatecall site in an entry function:
//   - target caller-controlled (parameter or local
//     derived from one, `msg.sender`, `tx.origin`, a
//     state variable an unguarded entry can write, or
//     an unknown call result fed caller input), OR
//   - calldata arbitrary (a bytes parameter / local
//     derived from one, `msg.data`) against a target
//     that is not proven fixed.
// Fixed-selector calldata (`abi.encodeWithSelector` /
// `encodeWithSignature` / `encodeCall`, literals)
// against a stored target is the adapter/library
// pattern and is not flagged; caller-influenced
// ARGUMENTS to a code-chosen selector do not select
// the code that runs.
//
// Exemption is fail-closed only, proven from the body
// and the contract's own writers, never from a name
// or comment:
//   - effective access control dominating the site: a
//     strong role/owner modifier (judged by its body
//     when the definition is visible; a visible empty
//     or non-gating `onlyOwner` does not exempt), a
//     custom modifier whose body gates before `_;`,
//     a dominating require/assert/if-revert whose
//     sender/role check is NECESSARY (conjunction
//     logic, not one OR disjunct), a branch that
//     contains the site under such a check, or a bare
//     call to an internal auth helper whose body gates;
//   - a target proven fixed: immutable / constant
//     state variable, address literal, `address(this)`
//     (the clone/proxy pattern — the fixed target's
//     trustworthiness is a deployment question);
//   - a dominating allowlist / pin check on the exact
//     target (`require(allowed[target])`,
//     `require(target == trusted)`,
//     `if (!allowed[target]) revert`) where the
//     allowlist / trusted variable cannot be written
//     by an unguarded entry — an allowlist anyone can
//     join, a check on a different variable, an OR
//     disjunct, a check after the call, and a target
//     reassigned after the check all stay flagged.
// Dangerous twins are pinned by tests. A role-gated
// delegatecall (the SparkLend ALMProxy shape) is
// exempt by the access rule: revocation persistence
// across a trusted role is a different flaw class and
// that corpus label stays no-detector honestly.
// Assembly delegatecall, internal/private helpers
// (reachable only through entries), cross-file
// modifier/helper bodies beyond the strong-name set,
// and signature authorization that does not bind the
// target/calldata are not modelled. One finding per
// unguarded arbitrary delegatecall site.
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

const DETECTOR_NAME = 'solidity-arbitrary-delegatecall';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// Modifiers whose name alone (definition not visible in
// this file — the OpenZeppelin Ownable/AccessControl
// inheritance shape) counts as access control. A
// VISIBLE definition is judged by its body instead, so
// a local empty `onlyOwner` never exempts. Deliberately
// absent, unlike sol-guards.js ACCESS_MODIFIERS:
// `onlyEOA` (any EOA passes — no authorization at all
// for a delegatecall) and `onlyWhitelisted` (whitelist
// management is invisible; an open-join whitelist would
// exempt an anyone-delegatecall).
const STRONG_MODIFIERS = new Set([
  'onlyOwner', 'onlyAdmin', 'onlyRole', 'onlyGovernance',
  'onlyGovernor', 'onlyGuardian', 'onlyManager',
  'onlyOperator', 'onlyAuthorized', 'onlySelf',
  'onlyMinter', 'onlyPauser', 'onlyRecoverer',
  'onlyOtherBridge', 'authorized', 'requiresAuth',
]);

// Role-check calls that count inside a require / branch
// test when they mention msg.sender as an argument.
const ROLE_CALLS = new Set([
  'hasRole', 'hasRoleOr', 'isAdmin', 'isAuthorized',
  'isGovernor', 'isGovernorOrGuardian', 'isEntity',
]);

// Bare-statement internal auth helpers known by name
// when no definition is visible (OpenZeppelin
// `_checkOwner` / `_checkRole` revert unless the caller
// is the owner / holds the role; Lido `_checkAuthorized`
// and the OP Stack ProxyAdmin asserts, as in
// sol-guards.js). A visible definition is judged by
// its body, never by the name.
const AUTH_HELPERS_BY_NAME = new Set([
  '_checkOwner', '_checkRole', '_checkAuthorized',
  '_assertOnlyProxyAdminOwner', '_assertOnlyProxyAdmin',
  '_assertOnlyProxyAdminOrProxyAdminOwner',
]);

// abi encoders whose first argument fixes the selector:
// the code chooses which function runs, caller input
// only fills its arguments.
const FIXED_SELECTOR_ENCODERS = new Set([
  'encodeWithSelector', 'encodeWithSignature', 'encodeCall',
]);

// --- findings ------------------------------------------------------------

const IMPACT = 'Delegatecall executes the target contract code in this contract storage context with msg.sender preserved. A caller who chooses the target runs arbitrary code against this contract storage — overwriting ownership and role slots, moving its token balances, and persisting privileges that survive later revocation. A caller who chooses the calldata against a stored delegate invokes any function that delegate exposes as if it were this contract, including ownership-taking functions whose storage layout aligns with this contract.';
const REMEDIATION = 'Do not let an arbitrary caller select the delegatecall target or the raw calldata. Gate the entry with effective access control (owner/role check that every caller must pass), or pin the target: make it immutable/constant, or check it against an allowlist/trusted address that only a guarded admin path can change, with the check dominating the delegatecall and no reassignment in between. If the shape is a proxy, keep the implementation fixed or admin-upgradeable only, and review the implementation functions reachable through the fallback for storage-slot collisions with this contract.';

function makeFinding({ call, functionName, contractName, kind }) {
  const line = call.line;
  const column = call.column;
  const where = `line ${line}, column ${column}`;
  const notes = `function ${functionName} in contract ${contractName} makes an unguarded delegatecall at ${call.text} (${kind}) with no effective access control, fixed target, or non-caller-writable allowlist check`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, call.text, line, column, kind),
    title: `Unguarded arbitrary delegatecall in ${functionName}`,
    vulnerability_type: 'unguarded arbitrary delegatecall',
    description: `Function ${functionName} in contract ${contractName} delegatecalls (${call.text}) with ${kind.replace(/-/g, ' ')} and no effective guard — the caller selects code that runs in this contract's storage context.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'critical',
    cwe_id: 'CWE-829',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-arbitrary-delegatecall --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${call.text} at ${where}.`,
      'Verify out of band whether an arbitrary caller can reach the site and what the target code can write in this storage layout — a guard in a calling contract, or a fixed trusted implementation, makes the finding a false positive, and the detector cannot prove either statically.',
    ],
    proof_of_concept: `Matched ${call.text} at ${where}: unguarded delegatecall (${kind})`,
    evidence: [{
      type: 'ast-expression',
      kind,
      function: functionName,
      contract: contractName,
      line,
      column,
      source: call.text,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- expression helpers --------------------------------------------------

function isMember(node, objectName, propertyName) {
  return !!node && node.type === 'MemberExpression' && !node.computed
    && node.object && node.object.type === 'Identifier' && node.object.name === objectName
    && node.property && node.property.type === 'Identifier' && node.property.name === propertyName;
}

const isMsgSender = (node) => isMember(node, 'msg', 'sender');
const isTxOrigin = (node) => isMember(node, 'tx', 'origin');
const isMsgData = (node) => isMember(node, 'msg', 'data');

// Unwrap a single-argument conversion call
// (`address(x)`, `payable(x)`, `Delegate(x)`, `bytes(x)`)
// to the converted expression. A lowercase callee is a
// function call, not a conversion, and is not unwrapped.
function unwrapConversion(node) {
  let current = node;
  while (current && current.type === 'CallExpression'
    && current.callee && current.callee.type === 'Identifier'
    && (current.arguments || []).length === 1
    && (current.callee.name === 'address' || current.callee.name === 'payable'
      || current.callee.name === 'bytes' || current.callee.name === 'bytes32'
      || /^[A-Z]/.test(current.callee.name))) {
    current = current.arguments[0];
  }
  return current;
}

function rootName(node) {
  let current = unwrapConversion(node);
  while (current) {
    if (current.type === 'Identifier') return current.name;
    if (current.type === 'MemberExpression') { current = current.object; continue; }
    return null;
  }
  return null;
}

function isLiteral(node, value) {
  return !!node && node.type === 'Literal' && String(node.value) === value;
}

// --- contract context ----------------------------------------------------

// The contract plus its same-file bases: state variables,
// modifiers, and functions (own definitions win). A base
// in another file is not resolved — its modifier/helper
// bodies are invisible and only the strong-name rules
// apply to them, the same posture as sol-guards.js.
function contractContext(contract, byName) {
  const stateVars = new Map();
  const modifiers = new Map();
  const functions = new Map();
  const allFunctions = [];
  const seen = new Set();
  const queue = [contract];
  while (queue.length > 0) {
    const current = queue.shift();
    if (!current || seen.has(current.name)) continue;
    seen.add(current.name);
    for (const stateVar of current.stateVars || []) {
      if (stateVar && stateVar.name && !stateVars.has(stateVar.name)) {
        stateVars.set(stateVar.name, stateVar);
      }
    }
    for (const modifier of current.modifiers || []) {
      if (!modifiers.has(modifier.name)) modifiers.set(modifier.name, modifier);
    }
    for (const fn of current.functions || []) {
      allFunctions.push(fn);
      if (fn.name && !functions.has(fn.name)) functions.set(fn.name, fn);
    }
    for (const baseName of current.bases || []) {
      if (byName.has(baseName)) queue.push(byName.get(baseName));
    }
  }
  return {
    contract, stateVars, modifiers, functions, allFunctions,
    writableCache: new Map(),
  };
}

function isEntryFunction(fn) {
  if (!fn || !fn.body) return false;
  if (fn.kind === 'fallback' || fn.kind === 'receive') return true;
  return fn.kind === 'function'
    && (fn.visibility === 'external' || fn.visibility === 'public');
}

// --- per-function value provenance ---------------------------------------

// Local assignments in one body: name -> [value exprs],
// from declarations and `=` assignments anywhere in the
// body (branch-insensitive: a local assigned a
// caller-chosen value on ANY path is caller-chosen).
function localAssignments(body) {
  const assignments = new Map();
  const add = (name, value) => {
    if (!name || !value) return;
    if (!assignments.has(name)) assignments.set(name, []);
    assignments.get(name).push(value);
  };
  walkExpression(body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (d && d.name && d.initialValue) add(d.name, d.initialValue);
      }
      if (node.initialValue) {
        for (const d of node.declarations || []) {
          if (d && d.name) add(d.name, node.initialValue);
        }
      }
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier') {
      add(node.left.name, node.right);
    }
  });
  return assignments;
}

// Does this expression mention caller-controlled input
// AS A VALUE: a parameter, a local derived from one,
// msg.data, msg.sender, or tx.origin? A parameter in
// index/key position (`impls[id]`) selects WHICH stored
// entry is read; the value comes from storage and is
// not caller-chosen (the round-181 value-flow lesson).
function mentionsCallerValue(node, env) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'Identifier') {
    return env.params.has(node.name) || env.derived.has(node.name);
  }
  if (isMsgData(node) || isMsgSender(node) || isTxOrigin(node)) return true;
  if (node.type === 'MemberExpression') {
    // Object is a value; the property is a field name or
    // an index key, never walked.
    return mentionsCallerValue(node.object, env);
  }
  if (node.type === 'CallExpression') {
    if (node.callee && node.callee.type === 'MemberExpression'
      && mentionsCallerValue(node.callee.object, env)) return true;
    return (node.arguments || []).some((arg) => mentionsCallerValue(arg, env));
  }
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) {
      if (value.some((item) => item && typeof item === 'object' && item.type
        && mentionsCallerValue(item, env))) return true;
    } else if (value && typeof value === 'object' && value.type) {
      if (mentionsCallerValue(value, env)) return true;
    }
  }
  return false;
}

function functionEnv(fn, ctx) {
  const params = new Set((fn.params || []).map((p) => p.name).filter(Boolean));
  const assignments = fn.body ? localAssignments(fn.body) : new Map();
  const env = { fn, ctx, params, assignments, derived: new Set() };
  // Fixpoint: a local assigned from caller input (or from
  // another derived local) is derived.
  let grew = true;
  while (grew) {
    grew = false;
    for (const [name, values] of assignments) {
      if (env.derived.has(name) || params.has(name)) continue;
      if (values.some((value) => mentionsCallerValue(value, env))) {
        env.derived.add(name);
        grew = true;
      }
    }
  }
  // Alias equivalence for pin checks: `address u = t;`
  // makes u and t the same target for allowlist purposes.
  env.aliasParent = new Map();
  const find = (name) => {
    let current = name;
    while (env.aliasParent.has(current)) current = env.aliasParent.get(current);
    return current;
  };
  env.aliasRoot = find;
  for (const [name, values] of assignments) {
    for (const value of values) {
      const unwrapped = unwrapConversion(value);
      if (unwrapped && unwrapped.type === 'Identifier' && unwrapped.name !== name) {
        const a = find(name);
        const b = find(unwrapped.name);
        if (a !== b) env.aliasParent.set(a, b);
      }
    }
  }
  return env;
}

// The identity key of a target expression for pin/allowlist
// matching: alias-canonical identifier, else rendered text.
function targetKey(expr, env) {
  const unwrapped = unwrapConversion(expr);
  if (unwrapped && unwrapped.type === 'Identifier') {
    return `id:${env.aliasRoot(unwrapped.name)}`;
  }
  return `expr:${renderExpression(unwrapped)}`;
}

// --- guard facts ---------------------------------------------------------
//
// A fact set is { access: boolean, pins: Map<key, viaVar> }
// where viaVar is the state variable whose writability
// decides the pin (allowlist mapping, trusted variable),
// or null for a pin to a literal/fixed value. Facts are
// what a dominating check PROVES for the code after it
// (require/if-revert) or inside a branch (if test).

function emptyFacts() {
  return { access: false, pins: new Map() };
}

function mergeFacts(a, b) {
  const pins = new Map(a.pins);
  for (const [key, via] of b.pins) if (!pins.has(key)) pins.set(key, via);
  return { access: a.access || b.access, pins };
}

// Is `other` an address the caller cannot choose to be
// themselves: not a parameter/derived local, not
// msg.sender, not tx.origin, not msg.data?
function isFixedParty(other, env) {
  if (!other) return false;
  if (isMsgSender(other) || isTxOrigin(other) || isMsgData(other)) return false;
  return !mentionsCallerValue(other, env);
}

function isSenderEquality(node, env) {
  if (!node || node.type !== 'BinaryExpression' || node.operator !== '==') return false;
  if (isMsgSender(node.left)) return isFixedParty(node.right, env);
  if (isMsgSender(node.right)) return isFixedParty(node.left, env);
  return false;
}

function isSenderInequality(node, env) {
  if (!node || node.type !== 'BinaryExpression' || node.operator !== '!=') return false;
  if (isMsgSender(node.left)) return isFixedParty(node.right, env);
  if (isMsgSender(node.right)) return isFixedParty(node.left, env);
  return false;
}

function isRoleCallOnSender(node) {
  if (!node || node.type !== 'CallExpression') return false;
  const name = callName(node);
  if (!name || !ROLE_CALLS.has(name)) return false;
  return (node.arguments || []).some((arg) => {
    let found = false;
    walkExpression(arg, (inner) => { if (isMsgSender(inner)) found = true; });
    return found;
  });
}

// A local bool whose EVERY assignment proves the fact:
// `bool ok = allowed[t]; require(ok);` counts, but a
// local also assigned `true` anywhere does not.
function localBoolFacts(node, env, prove, seen = new Set()) {
  if (!node || node.type !== 'Identifier') return null;
  if (seen.has(node.name)) return null;
  seen.add(node.name);
  const values = env.assignments.get(node.name);
  if (!values || values.length === 0) return null;
  let result = null;
  for (const value of values) {
    const facts = prove(value, env, seen);
    if (!facts) return null;
    result = result ? mergeFacts(result, facts) : facts;
    // Every assignment must prove access for access to
    // hold; pins must agree on the key.
    if (!facts.access) result.access = false;
  }
  return result;
}

// Facts proven when `expr` evaluates TRUE (a require
// argument, an if consequent test). Conjunction logic:
// `A && B` proves whatever either side proves; `A || B`
// proves only what BOTH sides prove — a sender check as
// one OR disjunct (`paid || msg.sender == owner`) proves
// nothing, because the other disjunct admits anyone.
function factsWhenTrue(expr, env, seen) {
  if (!expr || typeof expr !== 'object') return emptyFacts();
  if (expr.type === 'BinaryExpression' && expr.operator === '&&') {
    return mergeFacts(factsWhenTrue(expr.left, env, seen), factsWhenTrue(expr.right, env, seen));
  }
  if (expr.type === 'BinaryExpression' && expr.operator === '||') {
    const left = factsWhenTrue(expr.left, env, seen);
    const right = factsWhenTrue(expr.right, env, seen);
    const pins = new Map();
    for (const [key, via] of left.pins) {
      if (right.pins.has(key)) pins.set(key, via);
    }
    return { access: left.access && right.access, pins };
  }
  if (expr.type === 'UnaryExpression' && expr.operator === '!') {
    if (expr.argument && expr.argument.type === 'UnaryExpression'
      && expr.argument.operator === '!') {
      return factsWhenTrue(expr.argument.argument, env, seen);
    }
    return emptyFacts();
  }
  const facts = emptyFacts();
  if (isSenderEquality(expr, env) || isRoleCallOnSender(expr)) facts.access = true;
  const pin = pinWhenTrue(expr, env);
  if (pin) facts.pins.set(pin.key, pin.viaVar);
  if (!facts.access && facts.pins.size === 0) {
    const local = localBoolFacts(expr, env, factsWhenTrue, seen);
    if (local) return local;
  }
  return facts;
}

// Facts proven when `expr` evaluates FALSE (an if
// alternate branch, or code after `if (expr) revert`).
// Dual logic: `A || B` false means both false, so either
// side's negation proving a fact is enough; `A && B`
// false means one side false, so both negations must
// prove it.
function factsWhenFalse(expr, env, seen) {
  if (!expr || typeof expr !== 'object') return emptyFacts();
  if (expr.type === 'BinaryExpression' && expr.operator === '||') {
    return mergeFacts(factsWhenFalse(expr.left, env, seen), factsWhenFalse(expr.right, env, seen));
  }
  if (expr.type === 'BinaryExpression' && expr.operator === '&&') {
    const left = factsWhenFalse(expr.left, env, seen);
    const right = factsWhenFalse(expr.right, env, seen);
    const pins = new Map();
    for (const [key, via] of left.pins) {
      if (right.pins.has(key)) pins.set(key, via);
    }
    return { access: left.access && right.access, pins };
  }
  if (expr.type === 'UnaryExpression' && expr.operator === '!') {
    return factsWhenTrue(expr.argument, env, seen);
  }
  const facts = emptyFacts();
  if (isSenderInequality(expr, env)) facts.access = true;
  const pin = pinWhenFalse(expr, env);
  if (pin) facts.pins.set(pin.key, pin.viaVar);
  if (!facts.access && facts.pins.size === 0) {
    const local = localBoolFacts(expr, env, factsWhenFalse, seen);
    if (local) return local;
  }
  return facts;
}

// An allowlist read on a target: `allowed[target]`
// (computed member rooted at a state variable, keyed by
// the target) or `allowed.contains(target)`. Returns
// { key, viaVar } or null. A read keyed by anything
// else pins that other thing, not this target.
function allowlistRead(expr, env) {
  if (!expr) return null;
  if (expr.type === 'MemberExpression' && expr.computed
    && expr.object && expr.object.type === 'Identifier'
    && env.ctx.stateVars.has(expr.object.name)
    && expr.property) {
    return { key: targetKey(expr.property, env), viaVar: expr.object.name };
  }
  if (expr.type === 'CallExpression' && callName(expr) === 'contains'
    && expr.callee && expr.callee.type === 'MemberExpression'
    && expr.callee.object && expr.callee.object.type === 'Identifier'
    && env.ctx.stateVars.has(expr.callee.object.name)
    && (expr.arguments || []).length >= 1) {
    return { key: targetKey(expr.arguments[0], env), viaVar: expr.callee.object.name };
  }
  return null;
}

// A pin proven when `expr` is true: an allowlist read,
// `allowed[t] == true` / `!= false`, or an equality
// pinning the target to a party/value the caller does
// not choose (`target == trusted`, trusted not
// caller-derived; viaVar is the trusted state variable
// when there is one, so an unguarded setter for it
// defeats the pin).
function pinWhenTrue(expr, env) {
  const direct = allowlistRead(expr, env);
  if (direct) return direct;
  if (!expr || expr.type !== 'BinaryExpression') return null;
  if (expr.operator === '==' || expr.operator === '!=') {
    const boolSide = isLiteral(expr.left, 'true') || isLiteral(expr.left, 'false')
      ? expr.left : (isLiteral(expr.right, 'true') || isLiteral(expr.right, 'false')
        ? expr.right : null);
    if (boolSide) {
      const other = boolSide === expr.left ? expr.right : expr.left;
      const read = allowlistRead(other, env);
      if (!read) return null;
      const provesListed = (expr.operator === '==') === (String(boolSide.value) === 'true');
      return provesListed ? read : null;
    }
  }
  if (expr.operator === '==') {
    for (const [side, other] of [[expr.left, expr.right], [expr.right, expr.left]]) {
      if (isMsgSender(side) || isMsgSender(other)) continue;
      if (!isFixedParty(other, env)) continue;
      // The pinned side must be a plausible target
      // (identifier/member), not a literal or a call.
      const unwrapped = unwrapConversion(side);
      if (!unwrapped || (unwrapped.type !== 'Identifier'
        && unwrapped.type !== 'MemberExpression')) continue;
      const otherRoot = rootName(other);
      return {
        key: targetKey(side, env),
        viaVar: otherRoot && env.ctx.stateVars.has(otherRoot) ? otherRoot : null,
      };
    }
  }
  return null;
}

// A pin proven when `expr` is false: `!allowed[t]` is
// handled by the negation rule in factsWhenFalse;
// here: `allowed[t] == false`, `allowed[t] != true`,
// and `target != trusted`.
function pinWhenFalse(expr, env) {
  if (!expr || expr.type !== 'BinaryExpression') return null;
  if (expr.operator === '==' || expr.operator === '!=') {
    const boolSide = isLiteral(expr.left, 'true') || isLiteral(expr.left, 'false')
      ? expr.left : (isLiteral(expr.right, 'true') || isLiteral(expr.right, 'false')
        ? expr.right : null);
    if (boolSide) {
      const other = boolSide === expr.left ? expr.right : expr.left;
      const read = allowlistRead(other, env);
      if (!read) return null;
      const provesListedWhenFalse = (expr.operator === '==') !== (String(boolSide.value) === 'true');
      return provesListedWhenFalse ? read : null;
    }
  }
  if (expr.operator === '!=') {
    for (const [side, other] of [[expr.left, expr.right], [expr.right, expr.left]]) {
      if (isMsgSender(side) || isMsgSender(other)) continue;
      if (!isFixedParty(other, env)) continue;
      const unwrapped = unwrapConversion(side);
      if (!unwrapped || (unwrapped.type !== 'Identifier'
        && unwrapped.type !== 'MemberExpression')) continue;
      const otherRoot = rootName(other);
      return {
        key: targetKey(side, env),
        viaVar: otherRoot && env.ctx.stateVars.has(otherRoot) ? otherRoot : null,
      };
    }
  }
  return null;
}

// --- statement walk with dominating facts --------------------------------

function isRevertOrReturn(statement) {
  if (!statement) return false;
  if (statement.type === 'RevertStatement' || statement.type === 'ReturnStatement') return true;
  return statement.type === 'ExpressionStatement'
    && statement.expression && statement.expression.type === 'CallExpression'
    && callName(statement.expression) === 'revert';
}

// Does this branch unconditionally leave the function
// (top-level revert/return in the branch block)?
function branchAlwaysLeaves(branch) {
  if (!branch) return false;
  if (isRevertOrReturn(branch)) return true;
  if (branch.type === 'BlockStatement') {
    return (branch.body || []).some(isRevertOrReturn);
  }
  return false;
}

// Facts a statement proves for the statements AFTER it
// in the same sequence: a require/assert, an
// if-revert/return guard, or a bare auth-helper call.
function statementFacts(statement, env, depth = 0) {
  if (!statement) return emptyFacts();
  if (statement.type === 'ExpressionStatement' && statement.expression
    && statement.expression.type === 'CallExpression') {
    const name = callName(statement.expression);
    if ((name === 'require' || name === 'assert')
      && statement.expression.callee.type === 'Identifier') {
      return factsWhenTrue((statement.expression.arguments || [])[0], env);
    }
    const helper = helperCallFacts(statement.expression, env, depth);
    if (helper) return helper;
  }
  if (statement.type === 'IfStatement' && branchAlwaysLeaves(statement.consequent)) {
    return factsWhenFalse(statement.test, env);
  }
  if (statement.type === 'IfStatement' && statement.alternate
    && branchAlwaysLeaves(statement.alternate)) {
    return factsWhenTrue(statement.test, env);
  }
  return emptyFacts();
}

// Facts proven by a bare call to an internal helper:
// the helper's own top-level guard statements, with its
// parameters bound to the call arguments (a pin on the
// helper's parameter becomes a pin on the argument; a
// sender check against a parameter counts only when the
// argument is not caller-chosen). A helper with no
// visible definition counts only by the auth-helper
// name set. Recursion is depth-limited.
function helperCallFacts(call, env, depth = 0) {
  if (!call || call.type !== 'CallExpression' || depth > 2) return null;
  if (!call.callee || call.callee.type !== 'Identifier') return null;
  const name = call.callee.name;
  const definition = env.ctx.functions.get(name);
  if (!definition || !definition.body) {
    if (AUTH_HELPERS_BY_NAME.has(name)) {
      const facts = emptyFacts();
      facts.access = true;
      return facts;
    }
    return null;
  }
  if (definition.visibility && definition.visibility !== 'internal'
    && definition.visibility !== 'private') return null;
  const helperEnv = functionEnv(definition, env.ctx);
  // Bind parameters: a parameter whose argument is
  // caller-chosen stays a parameter (checks against it
  // prove nothing); a parameter bound to a fixed party
  // is removed from the caller set so sender equality
  // against it counts. Pin keys on parameters are
  // translated to the argument key below.
  const paramToArg = new Map();
  (definition.params || []).forEach((param, index) => {
    if (!param.name) return;
    const arg = (call.arguments || [])[index];
    paramToArg.set(param.name, arg || null);
    if (arg && !mentionsCallerValue(arg, env)) helperEnv.params.delete(param.name);
  });
  let facts = emptyFacts();
  for (const statement of definition.body.body || []) {
    if (isRevertOrReturn(statement)) break;
    facts = mergeFacts(facts, statementFactsInHelper(statement, helperEnv, depth));
  }
  // Translate pin keys: id:<param> -> key of the argument.
  const pins = new Map();
  for (const [key, viaVar] of facts.pins) {
    if (key.startsWith('id:')) {
      const paramName = key.slice(3);
      // The key is alias-canonical in the helper; match
      // any parameter in the same alias class.
      let translated = null;
      for (const [param, arg] of paramToArg) {
        if (helperEnv.aliasRoot(param) === paramName && arg) {
          translated = targetKey(arg, env);
          break;
        }
      }
      pins.set(translated || key, viaVar);
    } else {
      pins.set(key, viaVar);
    }
  }
  return { access: facts.access, pins };
}

function statementFactsInHelper(statement, env, depth) {
  if (statement && statement.type === 'ExpressionStatement' && statement.expression
    && statement.expression.type === 'CallExpression') {
    const name = callName(statement.expression);
    if (name !== 'require' && name !== 'assert') {
      // Bare helper call: judge it once at depth + 1.
      // Falling through to statementFacts would retry
      // the same helper at the same depth forever when
      // the depth limit refuses it (the AToken shape:
      // mutually recursive internal helpers).
      return helperCallFacts(statement.expression, env, depth + 1) || emptyFacts();
    }
  }
  return statementFacts(statement, env, depth);
}

// Effective access control from the function's
// modifiers: a visible definition is judged by the
// guard facts before its `_;` placeholder (a guard
// after the placeholder runs after the delegatecall and
// does not exempt; a modifier with no placeholder makes
// the body unreachable); an invisible definition counts
// only by the strong-name set.
function modifierAccess(fn, ctx) {
  for (const modifierName of fn.modifiers || []) {
    const definition = ctx.modifiers.get(modifierName);
    if (!definition) {
      if (STRONG_MODIFIERS.has(modifierName)) return true;
      continue;
    }
    if (!definition.body) continue;
    const env = functionEnv(
      { params: definition.params || [], body: definition.body }, ctx,
    );
    let facts = emptyFacts();
    let sawPlaceholder = false;
    for (const statement of definition.body.body || []) {
      if (statement.type === 'ExpressionStatement' && statement.expression
        && statement.expression.type === 'Identifier'
        && statement.expression.name === '_') {
        sawPlaceholder = true;
        break;
      }
      facts = mergeFacts(facts, statementFacts(statement, env));
    }
    if (!sawPlaceholder) return true;
    if (facts.access) return true;
  }
  return false;
}

// Walk a statement sequence carrying dominating facts;
// `visitSite(call, facts)` fires for every delegatecall
// site with the facts that dominate it. Pins are
// invalidated by a later assignment to the pinned
// identifier in the same sequence.
function walkStatements(statements, facts, env, visitSite) {
  let current = facts;
  for (const statement of statements || []) {
    walkStatement(statement, current, env, visitSite);
    current = mergeFacts(current, statementFacts(statement, env));
    // Invalidate pins on identifiers this statement assigns.
    const assigned = new Set();
    walkExpression(statement, (node) => {
      if (node.type === 'AssignmentExpression' && node.left
        && node.left.type === 'Identifier') {
        assigned.add(`id:${env.aliasRoot(node.left.name)}`);
      }
    });
    if (assigned.size > 0 && current.pins.size > 0) {
      const pins = new Map(current.pins);
      for (const key of assigned) pins.delete(key);
      current = { access: current.access, pins };
    }
  }
}

function visitExpressionSites(node, facts, env, visitSite) {
  walkExpression(node, (inner) => {
    const site = delegatecallSite(inner);
    if (site) visitSite(site, facts);
  });
}

function walkStatement(statement, facts, env, visitSite) {
  if (!statement || typeof statement !== 'object') return;
  switch (statement.type) {
    case 'BlockStatement':
      walkStatements(statement.body, facts, env, visitSite);
      return;
    case 'UncheckedBlock':
      walkStatements(statement.body ? statement.body.body : [], facts, env, visitSite);
      return;
    case 'IfStatement': {
      visitExpressionSites(statement.test, facts, env, visitSite);
      walkStatement(
        statement.consequent,
        mergeFacts(facts, factsWhenTrue(statement.test, env)), env, visitSite,
      );
      if (statement.alternate) {
        walkStatement(
          statement.alternate,
          mergeFacts(facts, factsWhenFalse(statement.test, env)), env, visitSite,
        );
      }
      return;
    }
    case 'ForStatement': {
      if (statement.init) walkStatement(statement.init, facts, env, visitSite);
      visitExpressionSites(statement.test, facts, env, visitSite);
      walkStatement(
        statement.body,
        mergeFacts(facts, factsWhenTrue(statement.test, env)), env, visitSite,
      );
      visitExpressionSites(statement.update, facts, env, visitSite);
      return;
    }
    case 'WhileStatement': {
      visitExpressionSites(statement.test, facts, env, visitSite);
      walkStatement(
        statement.body,
        mergeFacts(facts, factsWhenTrue(statement.test, env)), env, visitSite,
      );
      return;
    }
    case 'DoWhileStatement': {
      walkStatement(statement.body, facts, env, visitSite);
      visitExpressionSites(statement.test, facts, env, visitSite);
      return;
    }
    case 'TryStatement': {
      visitExpressionSites(statement.expression, facts, env, visitSite);
      if (statement.body) walkStatement(statement.body, facts, env, visitSite);
      if (statement.catchBody) walkStatement(statement.catchBody, facts, env, visitSite);
      return;
    }
    default:
      visitExpressionSites(statement, facts, env, visitSite);
  }
}

// A delegatecall site: `target.delegatecall(data)`,
// `target.functionDelegateCall(data)` (using Address
// for address), or the static library form
// `Address.functionDelegateCall(target, data)`.
function delegatecallSite(node) {
  if (!node || node.type !== 'CallExpression') return null;
  const name = callName(node);
  if (name !== 'delegatecall' && name !== 'functionDelegateCall') return null;
  if (!node.callee || node.callee.type !== 'MemberExpression') return null;
  const args = node.arguments || [];
  if (name === 'functionDelegateCall' && args.length >= 2) {
    return { call: node, target: args[0], data: args[1] };
  }
  return { call: node, target: node.callee.object, data: args[0] || null };
}

// --- state-variable writability ------------------------------------------

// Does this function write state variable `name`
// (assignment to it / an entry / a field, delete, or a
// mutating member call like `allowed.add(x)`)?
function writesStateVar(fn, name) {
  if (!fn.body) return false;
  let found = false;
  walkExpression(fn.body, (node) => {
    if (found) return;
    if (node.type === 'AssignmentExpression' && rootName(node.left) === name) found = true;
    if (node.type === 'UnaryExpression' && node.operator === 'delete'
      && rootName(node.argument) === name) found = true;
    if (node.type === 'CallExpression' && node.callee
      && node.callee.type === 'MemberExpression'
      && rootName(node.callee.object) === name
      && ['add', 'remove', 'set', 'push', 'pop', 'clear'].includes(callName(node))) {
      found = true;
    }
  });
  return found;
}

// Is the write to `name` in this function reached under
// effective access control (modifier, or dominating
// guard facts at the write statement)?
function writeIsGuarded(fn, name, ctx) {
  if (modifierAccess(fn, ctx)) return true;
  const env = functionEnv(fn, ctx);
  let unguardedWrite = false;
  const checkStatement = (statement, facts) => {
    if (facts.access) return;
    walkExpression(statement, (node) => {
      if (node.type === 'AssignmentExpression' && rootName(node.left) === name) {
        unguardedWrite = true;
      }
      if (node.type === 'CallExpression' && node.callee
        && node.callee.type === 'MemberExpression'
        && rootName(node.callee.object) === name
        && ['add', 'remove', 'set', 'push', 'pop', 'clear'].includes(callName(node))) {
        unguardedWrite = true;
      }
    });
  };
  // Reuse the dominating-facts walk with a site visitor
  // that never fires; statement checking needs its own
  // traversal, so walk sequences manually via a wrapper:
  // visitSite receives delegatecall sites only, therefore
  // approximate with a recursive statement scan.
  const scan = (statements, facts) => {
    let current = facts;
    for (const statement of statements || []) {
      if (statement.type === 'BlockStatement') {
        scan(statement.body, current);
      } else if (statement.type === 'UncheckedBlock') {
        scan(statement.body ? statement.body.body : [], current);
      } else if (statement.type === 'IfStatement') {
        scan([statement.consequent], mergeFacts(current, factsWhenTrue(statement.test, env)));
        if (statement.alternate) {
          scan([statement.alternate], mergeFacts(current, factsWhenFalse(statement.test, env)));
        }
      } else if (statement.type === 'ForStatement' || statement.type === 'WhileStatement') {
        scan([statement.body], mergeFacts(current, factsWhenTrue(statement.test, env)));
      } else if (statement.type === 'DoWhileStatement') {
        scan([statement.body], current);
      } else if (statement.type === 'TryStatement') {
        if (statement.body) scan([statement.body], current);
      } else {
        checkStatement(statement, current);
      }
      current = mergeFacts(current, statementFacts(statement, env));
    }
  };
  scan(fn.body ? fn.body.body : [], emptyFacts());
  return !unguardedWrite;
}

// Can an arbitrary caller write state variable `name`
// through some entry of this contract (own + same-file
// bases)? Constructor writes are deployer-chosen and
// safe; an internal writer counts only when an
// unguarded entry calls it (one level). This decides
// both allowlist pins and stored-target provenance: a
// target/allowlist an unguarded setter controls is
// caller-controlled across functions.
function callerWritableStateVar(name, ctx) {
  if (ctx.writableCache.has(name)) return ctx.writableCache.get(name);
  ctx.writableCache.set(name, false); // cycle guard
  let writable = false;
  const entries = ctx.allFunctions.filter(isEntryFunction);
  for (const fn of ctx.allFunctions) {
    if (writable) break;
    if (!writesStateVar(fn, name)) continue;
    if (fn.kind === 'constructor') continue;
    if (isEntryFunction(fn)) {
      if (!writeIsGuarded(fn, name, ctx)) writable = true;
      continue;
    }
    // Internal/private writer: caller-reachable only via
    // an unguarded entry calling it by name.
    for (const entry of entries) {
      let calls = false;
      walkExpression(entry.body, (node) => {
        if (node.type === 'CallExpression' && node.callee
          && node.callee.type === 'Identifier' && node.callee.name === fn.name) {
          calls = true;
        }
      });
      if (calls && !modifierAccess(entry, ctx)) {
        const env = functionEnv(entry, ctx);
        let guardedCall = false;
        // A dominating guard before the call in the entry
        // sequence also protects the writer.
        let facts = emptyFacts();
        for (const statement of entry.body.body || []) {
          let callsHere = false;
          walkExpression(statement, (node) => {
            if (node.type === 'CallExpression' && node.callee
              && node.callee.type === 'Identifier' && node.callee.name === fn.name) {
              callsHere = true;
            }
          });
          if (callsHere && facts.access) guardedCall = true;
          facts = mergeFacts(facts, statementFacts(statement, env));
        }
        if (!guardedCall) writable = true;
      }
    }
  }
  ctx.writableCache.set(name, writable);
  return writable;
}

// --- target / calldata classification ------------------------------------

// Target provenance: 'caller' | 'fixed' | 'storage' |
// 'unknown'. Worst-of combination for locals/branches:
// caller beats unknown beats storage beats fixed.
function classifyTarget(expr, env, seen = new Set()) {
  if (!expr) return 'unknown';
  if (isMsgSender(expr) || isTxOrigin(expr)) return 'caller';
  const unwrapped = unwrapConversion(expr);
  if (unwrapped !== expr) {
    if (unwrapped && unwrapped.type === 'Identifier' && unwrapped.name === 'this') {
      return 'fixed';
    }
    return classifyTarget(unwrapped, env, seen);
  }
  switch (expr.type) {
    case 'Literal':
      return 'fixed';
    case 'Identifier': {
      if (expr.name === 'this') return 'fixed';
      if (env.params.has(expr.name) || env.derived.has(expr.name)) return 'caller';
      const stateVar = env.ctx.stateVars.get(expr.name);
      if (stateVar) {
        const qualifiers = stateVar.qualifiers || [];
        if (qualifiers.includes('immutable') || qualifiers.includes('constant')) {
          return 'fixed';
        }
        if (callerWritableStateVar(expr.name, env.ctx)) return 'caller';
        // Assigned from caller input inside this very
        // function before the call: caller-chosen value
        // in a storage slot.
        if (assignedFromCallerInFunction(expr.name, env)) return 'caller';
        return 'storage';
      }
      const values = env.assignments.get(expr.name);
      if (values && values.length > 0 && !seen.has(expr.name)) {
        seen.add(expr.name);
        return worstOf(values.map((value) => classifyTarget(value, env, seen)));
      }
      return 'unknown';
    }
    case 'MemberExpression': {
      const root = rootName(expr);
      if (root && (env.params.has(root) || env.derived.has(root))) return 'caller';
      if (root && env.ctx.stateVars.has(root)) {
        const stateVar = env.ctx.stateVars.get(root);
        const qualifiers = stateVar.qualifiers || [];
        if (qualifiers.includes('immutable') || qualifiers.includes('constant')) {
          return 'fixed';
        }
        if (callerWritableStateVar(root, env.ctx)) return 'caller';
        return 'storage';
      }
      if (root && env.assignments.has(root) && !seen.has(root)) {
        seen.add(root);
        return worstOf(env.assignments.get(root)
          .map((value) => classifyTarget(value, env, seen)));
      }
      return 'unknown';
    }
    case 'AssignmentExpression':
      return classifyTarget(expr.right, env, seen);
    case 'ConditionalExpression':
      return worstOf([
        classifyTarget(expr.consequent, env, seen),
        classifyTarget(expr.alternate, env, seen),
      ]);
    case 'CallExpression':
      // An unknown call result fed caller input is
      // caller-influenced; fed nothing caller-chosen it
      // is unknown provenance (a registry getter).
      return mentionsCallerValue(expr, env) ? 'caller' : 'unknown';
    default:
      return mentionsCallerValue(expr, env) ? 'caller' : 'unknown';
  }
}

function worstOf(classes) {
  if (classes.includes('caller')) return 'caller';
  if (classes.includes('unknown')) return 'unknown';
  if (classes.includes('storage')) return 'storage';
  return 'fixed';
}

function assignedFromCallerInFunction(name, env) {
  let found = false;
  walkExpression(env.fn.body, (node) => {
    if (found) return;
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier' && node.left.name === name
      && mentionsCallerValue(node.right, env)) {
      found = true;
    }
  });
  return found;
}

// Is the calldata arbitrary bytes the caller spells out
// (bytes parameter / derived local / msg.data), as
// opposed to a code-chosen selector with caller-filled
// arguments or a literal?
function isArbitraryCalldata(expr, env, seen = new Set()) {
  if (!expr) return false;
  if (isMsgData(expr)) return true;
  const unwrapped = unwrapConversion(expr);
  if (unwrapped !== expr) return isArbitraryCalldata(unwrapped, env, seen);
  switch (expr.type) {
    case 'Literal':
      return false;
    case 'Identifier': {
      if (env.params.has(expr.name)) return true;
      const values = env.assignments.get(expr.name);
      if (values && values.length > 0 && !seen.has(expr.name)) {
        seen.add(expr.name);
        return values.some((value) => isArbitraryCalldata(value, env, seen));
      }
      return env.derived.has(expr.name);
    }
    case 'MemberExpression': {
      const root = rootName(expr);
      if (root && env.params.has(root)) return true;
      if (root && env.assignments.has(root) && !seen.has(root)) {
        seen.add(root);
        return env.assignments.get(root)
          .some((value) => isArbitraryCalldata(value, env, seen));
      }
      return false;
    }
    case 'CallExpression': {
      const name = callName(expr);
      if (name && FIXED_SELECTOR_ENCODERS.has(name)) return false;
      if (name === 'encodePacked' || name === 'concat') {
        return (expr.arguments || [])
          .some((arg) => isArbitraryCalldata(arg, env, seen));
      }
      if (name === 'encode') return false;
      // An unknown builder fed caller input: the bytes
      // are caller-influenced in a way the subset AST
      // cannot bound to a fixed selector.
      return mentionsCallerValue(expr, env);
    }
    case 'ConditionalExpression':
      return isArbitraryCalldata(expr.consequent, env, seen)
        || isArbitraryCalldata(expr.alternate, env, seen);
    case 'AssignmentExpression':
      return isArbitraryCalldata(expr.right, env, seen);
    default:
      return false;
  }
}

// --- analysis ------------------------------------------------------------

function analyzeFunction(fn, contract, ctx) {
  if (!isEntryFunction(fn)) return [];
  const env = functionEnv(fn, ctx);
  const initial = emptyFacts();
  if (modifierAccess(fn, ctx)) initial.access = true;
  const findings = [];
  walkStatements(fn.body.body || [], initial, env, (site, facts) => {
    if (facts.access) return;
    const targetClass = classifyTarget(site.target, env);
    const arbitraryData = isArbitraryCalldata(site.data, env);
    const callerTarget = targetClass === 'caller';
    const callerData = arbitraryData && targetClass !== 'fixed';
    if (!callerTarget && !callerData) return;
    // Allowlist / pin exemption: a dominating check on
    // this exact target whose allowlist/trusted variable
    // no unguarded entry can write.
    const key = targetKey(site.target, env);
    if (facts.pins.has(key)) {
      const viaVar = facts.pins.get(key);
      if (!viaVar || !callerWritableStateVar(viaVar, ctx)) return;
    }
    const kind = callerTarget && callerData
      ? 'caller-controlled-target-and-calldata'
      : callerTarget
        ? 'caller-controlled-target'
        : 'caller-controlled-calldata';
    findings.push(makeFinding({
      call: {
        text: renderExpression(site.call),
        line: site.call.line,
        column: site.call.column,
      },
      functionName: fn.name || fn.kind,
      contractName: contract.name,
      kind,
    }));
  });
  return findings;
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const byName = new Map(contracts.map((contract) => [contract.name, contract]));
  const findings = [];
  for (const contract of contracts) {
    const ctx = contractContext(contract, byName);
    for (const fn of contract.functions || []) {
      findings.push(...analyzeFunction(fn, contract, ctx));
    }
  }
  return findings;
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
    rawFindings = analyzeSolidity(record.content);
  } catch (error) {
    if (error instanceof SolParseError) {
      throw new Error(`${DETECTOR_NAME}: failed to parse content as Solidity: ${error.message}`);
    }
    throw error;
  }
  const truncated = Math.max(0, rawFindings.length - MAX_FINDINGS_PER_RECORD);
  const kept = rawFindings.slice(0, MAX_FINDINGS_PER_RECORD);

  for (const raw of kept) {
    if (typeof record.session_id === 'string' && record.session_id.trim() !== '') raw.session_id = record.session_id;
    if (typeof record.target_id === 'string' && record.target_id.trim() !== '') raw.target_id = record.target_id;
    if (typeof record.asset_id === 'string' && record.asset_id.trim() !== '') raw.asset_id = record.asset_id;
  }
  return { rawFindings: kept, truncated };
}

function solidityArbitraryDelegatecallDetector(input, defaults) {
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

module.exports = solidityArbitraryDelegatecallDetector;
module.exports.solidityArbitraryDelegatecallDetector = solidityArbitraryDelegatecallDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
