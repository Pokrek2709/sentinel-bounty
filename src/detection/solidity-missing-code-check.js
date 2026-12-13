// Solidity missing-code-check detector (round 205):
// flags a callback/consumer address that is accepted
// and stored without any code check (extcodesize,
// code.length, isContract), where fulfillment later
// calls that address through a path that REVERTS when
// the target has no code. An externally owned account
// registered as the callback target therefore makes
// every fulfillment revert, and whatever was paid or
// escrowed against the request stays locked. The
// confirmed instances are Chainlink VRF v2.5 F1/F2
// (round-192 audit, local Foundry PoCs): F1
// `SubscriptionAPI.addConsumer` accepts an EOA
// consumer, fulfillment reverts on the coordinator's
// extcodesize check, pendingReqCount never falls, and
// the subscription funds lock (100 LINK in the PoC);
// F2 `VRFV2PlusWrapper.onTokenTransfer` /
// `requestRandomWordsInNative` store the payer as
// `callbackAddress` with no code check, fulfillment
// reverts in `_callWithExactGas`, and the fee locks in
// the wrapper with no refund path (1.094 LINK).
//
// The rule is contract-level, in two linked shapes.
// A plain "address stored without a code check" rule
// is far too broad — whitelists, payout recipients,
// and token addresses are stored unchecked everywhere
// and an EOA is often exactly right there — so each
// shape demands callback evidence:
//
//   A. STORED CALLBACK TARGET (cross-function proof).
//      An external/public entry function stores an
//      address value (an `address` parameter,
//      `msg.sender`, or a local derived only from
//      those) into state — a struct field, a mapping
//      element, an array push, a plain state variable
//      — with no code check on the value, AND another
//      function reads the same state slot and passes
//      it as the target of a call path that reverts
//      when the target has no code: an internal helper
//      whose assembly runs `extcodesize(target)` with
//      a revert (the `_callWithExactGas` shape), or
//      direct assembly doing the same. The
//      fulfillment-time extcodesize revert is the
//      evidence a contract is required — and the harm
//      when registration let an EOA in. A plain
//      low-level `.call` does NOT count: it succeeds
//      against an EOA, so nothing locks. One finding
//      per stored slot, naming every unchecked entry
//      function that writes it.
//   B. CONSUMER REGISTRY. An external/public entry
//      function registers an address value by pushing
//      it into a storage address collection AND
//      setting an active/enabled flag in a mapping
//      keyed by that address, with no code check, AND
//      the registration carries callback semantics: a
//      consumer/callback/subscriber/listener name on
//      the function, the value, the collection, or
//      the registry, or a per-address config struct
//      carrying a pending-request count. The callback
//      use itself may live in a sibling contract (F1:
//      the coordinator inherits the registry), so this
//      shape stands on the registration semantics
//      alone. A whitelist registration (no callback
//      name, no pending count) stays silent: an EOA
//      on a whitelist is legitimate.
//
// A code check on the value suppresses either shape:
// `require(x.code.length > 0)`, `require(isContract(x))`
// (including `Address.isContract(x)` and `x.isContract()`),
// the negated if-revert forms, an assembly
// `extcodesize(x)` guard, or the same check inside an
// applied modifier or an internal helper the entry
// calls with the value. Registration restricted to
// the contract owner (`onlyOwner`) also stays silent:
// the owner registering their own callback target is
// a trusted configuration choice, not an acceptance
// flaw — note F1's `onlySubOwner` is NOT that: any
// subscription creator is a sub-owner, so it does not
// suppress. A stored address that only receives
// ETH/token transfers is never flagged (no callback
// call path, no registry semantics).
//
// CWE-754 (Improper Check for Unusual or Exceptional
// Conditions): the registration accepts an address
// whose lack of code is the exceptional condition the
// fulfillment path then reverts on — the same CWE the
// corpus labels carry. Severity medium: the locked
// amount is whatever was escrowed against the
// request, and recovery, where it exists at all,
// needs a privileged rescue path.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset
// AST from sol-parser.js, NOT on the JavaScript taint
// engine. The only shared code is the finding-id
// helper (findingIdFor), the content / finding caps,
// the finding normalizer (normalizeRawFinding), and
// the expression walker + renderer in sol-guards.js.
//
// NOT modeled (pinned by tests, see the doc): a
// callback invoked through a high-level interface
// call on the stored address (Solidity also reverts
// those for an EOA, but stored token/interface
// addresses called that way are everywhere — the
// extcodesize-reverting path is the narrow proof); a
// code check whose polarity is inverted
// (`require(x.code.length == 0)` enforces an EOA and
// does not suppress); a check in a base contract or
// library not defined in the same file; a registry
// with no callback name and no pending-count struct
// (indistinguishable from a whitelist); cross-file
// stored-target proof for shape A (the use must be
// in the same contract). A finding here is a
// candidate for manual review — the same posture as
// every detector in this repo: a precise,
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
const { walkExpression, renderExpression } = require('./sol-guards.js');

const DETECTOR_NAME = 'solidity-missing-code-check';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// Callback semantics for the registry shape: names
// that say the registered address will be CALLED BACK,
// not merely allowed or paid.
const CALLBACK_NAME = /consumer|callback|subscriber|listener/i;

// Activation flag members for the registry shape.
const ACTIVE_FIELDS = new Set(['active', 'enabled', 'registered', 'isActive', 'isEnabled']);

// --- findings ------------------------------------------------------------

const IMPACT = 'An address with no code — an externally owned account — can be registered as the callback/consumer target. Fulfillment calls that address through a path that reverts when the target has no code, so every fulfillment reverts, pending requests never complete, and the funds escrowed against the request stay locked; recovery, where it exists at all, needs a privileged rescue path.';
const REMEDIATION = 'Check that the callback/consumer address actually holds code at registration/payment time — require(consumer.code.length > 0), an isContract check, or an extcodesize guard — and revert the registration otherwise. Checking only at fulfillment time is too late: by then the fee is taken and the request is pending against an address that can never answer.';

function makeFinding({ shape, contractName, entries, stateVar, field, writeLine, useFunction, useLine, registry }) {
  const entryNames = entries.map((entry) => entry.function);
  const first = entries[0];
  const line = first.line;
  const column = first.column;
  const where = `line ${line}, column ${column}`;
  const slot = field ? `${stateVar}.${field}` : stateVar;
  const proof = shape === 'stored-callback-target'
    ? `${useFunction} reads ${slot} and calls it through an extcodesize-reverting path at line ${useLine}`
    : `the registration pushes the address into ${registry.collection} and sets ${registry.flag} in ${registry.registryVar} (${registry.semantics})`;
  const notes = `${entryNames.join(', ')} in contract ${contractName} store${entryNames.length > 1 ? '' : 's'} a callback address into ${slot} at line ${writeLine} with no code check; ${proof}`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, `${slot}:${entryNames.join(',')}`, line, column, 'missing-code-check'),
    title: `Callback address stored without a code check in ${entryNames.join(', ')}`,
    vulnerability_type: 'missing callback-target code check',
    description: `Function${entryNames.length > 1 ? 's' : ''} ${entryNames.join(', ')} in contract ${contractName} accept${entryNames.length > 1 ? '' : 's'} a callback/consumer address and store${entryNames.length > 1 ? '' : 's'} it into ${slot} (write at line ${writeLine}, entry at ${where}) without checking that the address holds code, while ${proof}. An externally owned account registered this way makes every fulfillment revert and locks the escrowed funds.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'medium',
    cwe_id: 'CWE-754',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-missing-code-check --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${entryNames.join(', ')} at ${where}.`,
      'Verify out of band whether an address with no code can really be registered there — a code check in a base contract, a library, or an off-chain registration gate makes the finding a false positive, and the detector cannot prove any of them statically.',
    ],
    proof_of_concept: `Matched ${entryNames.join(', ')} storing a callback address into ${slot} with no code check; ${proof}`,
    evidence: [{
      type: 'ast-expression',
      kind: 'missing-code-check',
      shape,
      function: first.function,
      entries: entryNames,
      contract: contractName,
      line,
      column,
      stateVar,
      field: field || null,
      writeLine,
      useFunction: useFunction || null,
      useLine: useLine || null,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- AST helpers ---------------------------------------------------------

// Generic recursive walk with pruning (visit returning
// false stops descent), same shape as the vote-gated
// detector's local walk.
function walk(node, visit) {
  if (!node || typeof node !== 'object') return;
  if (visit(node) === false) return;
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) {
      for (const item of value) walk(item, visit);
    } else if (value && typeof value === 'object' && value.type) {
      walk(value, visit);
    }
  }
}

function isMsgSender(node) {
  return !!node && node.type === 'MemberExpression' && !node.computed
    && node.object && node.object.type === 'Identifier' && node.object.name === 'msg'
    && node.property && node.property.type === 'Identifier' && node.property.name === 'sender';
}

// The root identifier name of a member/index chain.
function rootName(node) {
  let current = node;
  while (current) {
    if (current.type === 'Identifier') return current.name;
    if (current.type === 'MemberExpression') { current = current.object; continue; }
    return null;
  }
  return null;
}

// The root of a chain as text: 'msg.sender' for the
// sender chain, else the root identifier name.
function rootText(node) {
  if (isMsgSender(node)) return 'msg.sender';
  let current = node;
  while (current && current.type === 'MemberExpression') {
    if (isMsgSender(current.object)) return 'msg.sender';
    current = current.object;
  }
  return rootName(node);
}

// The last non-computed member name of a chain
// (`a.b[0].c` -> 'c'), or null.
function lastMemberName(node) {
  let current = node;
  while (current && current.type === 'MemberExpression') {
    if (!current.computed && current.property && current.property.type === 'Identifier') {
      return current.property.name;
    }
    current = current.object;
  }
  return null;
}

// Does this subtree mention identifier `name`?
function mentionsName(node, name) {
  let found = false;
  walk(node, (current) => {
    if (found) return false;
    if (current.type === 'Identifier' && current.name === name) found = true;
    return undefined;
  });
  return found;
}

// Assembly token sequence check: `extcodesize ( name )`
// (or extcodehash) appears in the token stream.
function assemblyChecksCode(tokens, name) {
  if (!Array.isArray(tokens)) return false;
  if (name === 'msg.sender') {
    for (let i = 0; i + 5 < tokens.length; i += 1) {
      const t = tokens[i];
      if (t && t.type === 'name' && (t.value === 'extcodesize' || t.value === 'extcodehash')
        && tokens[i + 1] && tokens[i + 1].value === '('
        && tokens[i + 2] && tokens[i + 2].value === 'msg'
        && tokens[i + 3] && tokens[i + 3].value === '.'
        && tokens[i + 4] && tokens[i + 4].value === 'sender'
        && tokens[i + 5] && tokens[i + 5].value === ')') {
        return true;
      }
    }
    return false;
  }
  for (let i = 0; i + 3 < tokens.length; i += 1) {
    const t = tokens[i];
    if (t && t.type === 'name' && (t.value === 'extcodesize' || t.value === 'extcodehash')
      && tokens[i + 1] && tokens[i + 1].value === '('
      && tokens[i + 2] && tokens[i + 2].type === 'name' && tokens[i + 2].value === name
      && tokens[i + 3] && tokens[i + 3].value === ')') {
      return true;
    }
  }
  return false;
}

// Assembly extcodesize-revert on `name`: the check and
// a `revert` both appear in the same assembly block
// (the `_callWithExactGas` fulfillment shape).
function assemblyRevertsWithoutCode(tokens, name) {
  if (!assemblyChecksCode(tokens, name)) return false;
  return tokens.some((t) => t && t.type === 'name' && t.value === 'revert');
}

// Is this expression a code-presence test on `name`,
// in the polarity where TRUE means "has code"?
//   isContract(name) / Address.isContract(name) /
//   name.isContract() / name.code.length > 0 (!= 0,
//   >= 1) / name.codehash != 0 / 0 < name.code.length
// The inverted forms (`== 0`, `!isContract`) are NOT
// code checks and return false here; the caller flips
// polarity for if-revert tests.
function isCodePresenceTest(node, name) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'BinaryExpression' && node.operator === '&&') {
    return isCodePresenceTest(node.left, name) || isCodePresenceTest(node.right, name);
  }
  if (node.type === 'CallExpression') {
    const callee = node.callee;
    const args = node.arguments || [];
    // isContract(name) / Address.isContract(name)
    if (callee && callee.type === 'Identifier' && callee.name === 'isContract'
      && args.length >= 1 && rootText(args[0]) === name) return true;
    if (callee && callee.type === 'MemberExpression' && !callee.computed
      && callee.property && callee.property.name === 'isContract') {
      if (args.length >= 1 && rootText(args[0]) === name) return true;
      if (rootText(callee.object) === name) return true; // name.isContract()
    }
    return false;
  }
  if (node.type === 'BinaryExpression') {
    const sides = [
      { expr: node.left, other: node.right, flipped: false },
      { expr: node.right, other: node.left, flipped: true },
    ];
    for (const { expr, other, flipped } of sides) {
      if (!expr || expr.type !== 'MemberExpression') continue;
      const member = lastMemberName(expr);
      const isLength = member === 'length' && mentionsName(expr, 'code');
      const isCodehash = member === 'codehash';
      if (!isLength && !isCodehash) continue;
      if (rootText(expr) !== name) continue;
      const zero = other && other.type === 'Literal' && String(other.value) === '0';
      const one = other && other.type === 'Literal' && String(other.value) === '1';
      if (!flipped) {
        if (node.operator === '>' && zero) return true;
        if (node.operator === '!=' && zero) return true;
        if (node.operator === '>=' && one) return true;
      } else {
        if (node.operator === '<' && zero) return true;
        if (node.operator === '!=' && zero) return true;
        if (node.operator === '<=' && one) return true;
      }
    }
  }
  return false;
}

// Is this expression a code-ABSENCE test on `name`
// (TRUE means "no code")? Used for if-revert tests:
// proceeding past `if (absence) revert` requires code.
function isCodeAbsenceTest(node, name) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    return isCodePresenceTest(node.argument, name);
  }
  if (node.type === 'BinaryExpression' && node.operator === '||') {
    return isCodeAbsenceTest(node.left, name) && isCodeAbsenceTest(node.right, name);
  }
  if (node.type === 'BinaryExpression' && node.operator === '==') {
    const sides = [node.left, node.right];
    for (let i = 0; i < 2; i += 1) {
      const expr = sides[i];
      const other = sides[1 - i];
      if (!expr || expr.type !== 'MemberExpression') continue;
      const member = lastMemberName(expr);
      if (!((member === 'length' && mentionsName(expr, 'code')) || member === 'codehash')) continue;
      if (rootText(expr) !== name) continue;
      if (other && other.type === 'Literal' && String(other.value) === '0') return true;
    }
    // isContract(name) == false
    const falseSide = sides.find((s) => s && s.type === 'Literal' && String(s.value) === 'false');
    const callSide = sides.find((s) => s && s.type === 'CallExpression');
    if (falseSide && callSide && isCodePresenceTest(callSide, name)) return true;
  }
  return false;
}

function isRevertOnly(node) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'RevertStatement') return true;
  if (node.type === 'BlockStatement') {
    const body = node.body || [];
    return body.length === 1 && body[0].type === 'RevertStatement';
  }
  // `if (...) { revert(...); }` parses the revert call
  // as an expression statement in some shapes.
  if (node.type === 'BlockStatement') return false;
  return false;
}

// Does this function body guard `name` with a code
// check — require/assert presence test, if-revert
// absence test, or an assembly extcodesize guard?
function bodyChecksCode(body, name) {
  if (!body || !name) return false;
  let found = false;
  walk(body, (node) => {
    if (found) return false;
    if (node.type === 'AssemblyStatement' && assemblyChecksCode(node.tokens, name)) {
      found = true;
      return false;
    }
    if (node.type === 'CallExpression' && node.callee && node.callee.type === 'Identifier'
      && (node.callee.name === 'require' || node.callee.name === 'assert')
      && (node.arguments || []).length >= 1
      && isCodePresenceTest(node.arguments[0], name)) {
      found = true;
      return false;
    }
    if (node.type === 'IfStatement' && isRevertOnly(node.consequent)
      && isCodeAbsenceTest(node.test, name)) {
      found = true;
      return false;
    }
    return undefined;
  });
  return found;
}

// Does the entry function check the value's code — in
// its own body, in an applied modifier defined in the
// same contract, or in an internal helper it calls
// with the value? `valueNames` are the local names the
// value travels under in the entry (parameter name,
// 'msg.sender' handled by its local aliases).
function entryChecksCode(fn, valueNames, contract) {
  const names = [...valueNames].filter(Boolean);
  for (const name of names) {
    if (bodyChecksCode(fn.body, name)) return true;
  }
  // Applied modifiers: the parser records modifier
  // names only, so a code check on ANY modifier
  // parameter counts (conservative suppression).
  const modifierDefs = new Map((contract.modifiers || []).map((m) => [m.name, m]));
  for (const modName of fn.modifiers || []) {
    const def = modifierDefs.get(modName);
    if (!def || !def.body) continue;
    for (const param of def.params || []) {
      if (param && param.name && bodyChecksCode(def.body, param.name)) return true;
    }
  }
  // Internal helpers called with the value.
  const helpers = new Map();
  for (const other of contract.functions || []) {
    if (other.name && other.visibility !== 'external' && other.visibility !== 'public') {
      helpers.set(other.name, other);
    }
  }
  let found = false;
  walk(fn.body, (node) => {
    if (found) return false;
    if (node.type !== 'CallExpression') return undefined;
    const callee = node.callee;
    if (!callee || callee.type !== 'Identifier' || !helpers.has(callee.name)) return undefined;
    const helper = helpers.get(callee.name);
    const params = helper.params || [];
    const args = node.arguments || [];
    params.forEach((param, index) => {
      if (found || !param || !param.name || !args[index]) return;
      const argRoot = rootName(args[index]);
      const argIsValue = (argRoot !== null && names.includes(argRoot))
        || (isMsgSender(args[index]) && valueNames.has('msg.sender'));
      if (argIsValue && bodyChecksCode(helper.body, param.name)) {
        found = true;
      }
    });
    return undefined;
  });
  return found;
}

// --- value + storage tracking --------------------------------------------

// The address values an entry function can store:
// address-typed parameters, msg.sender, and locals
// derived only from those (assignment chains and
// address(...) casts). Returns Map localName ->
// source description. 'msg.sender' is its own key.
function addressValues(fn) {
  const values = new Map();
  for (const param of fn.params || []) {
    if (param && param.name && typeof param.type === 'string'
      && /^address\b/.test(param.type)) {
      values.set(param.name, `parameter ${param.name}`);
    }
  }
  values.set('msg.sender', 'msg.sender');
  const valueOf = (node) => {
    if (!node) return null;
    if (isMsgSender(node)) return 'msg.sender';
    if (node.type === 'Identifier' && values.has(node.name)) return node.name;
    if (node.type === 'CallExpression' && node.callee && node.callee.type === 'Identifier'
      && node.callee.name === 'address' && (node.arguments || []).length >= 1) {
      return valueOf(node.arguments[0]);
    }
    return null;
  };
  let changed = true;
  while (changed) {
    changed = false;
    walk(fn.body, (node) => {
      if (node.type === 'VariableDeclarationStatement') {
        for (const d of node.declarations || []) {
          if (!d || !d.name || values.has(d.name)) continue;
          const src = valueOf(d.initialValue);
          if (src !== null) { values.set(d.name, values.get(src)); changed = true; }
        }
      }
      if (node.type === 'AssignmentExpression' && node.operator === '='
        && node.left && node.left.type === 'Identifier' && !values.has(node.left.name)) {
        const src = valueOf(node.right);
        if (src !== null) { values.set(node.left.name, values.get(src)); changed = true; }
      }
    });
  }
  return { values, valueOf };
}

// Storage-pointer locals: name -> { stateVar, keyNames,
// member } for locals declared from a state-rooted
// member/index chain (`ConsumerConfig storage c =
// s_consumers[consumer][subId]`, `address[] storage
// consumers = s_configs[subId].consumers`).
function storageLocals(fn, stateVars) {
  const locals = new Map();
  walk(fn.body, (node) => {
    if (node.type !== 'VariableDeclarationStatement') return;
    for (const d of node.declarations || []) {
      if (!d || !d.name || !d.initialValue) continue;
      const root = rootName(d.initialValue);
      if (root === null || !stateVars.has(root)) continue;
      const keyNames = new Set();
      walk(d.initialValue, (inner) => {
        if (inner.type === 'MemberExpression' && inner.computed
          && inner.property && inner.property.type === 'Identifier') {
          keyNames.add(inner.property.name);
        }
      });
      locals.set(d.name, {
        stateVar: root,
        keyNames,
        member: lastMemberName(d.initialValue),
      });
    }
  });
  return locals;
}

// Resolve an assignment/push target chain to
// { stateVar, field } or null when not state-rooted.
function resolveTarget(node, stateVars, locals) {
  const root = rootName(node);
  if (root === null) return null;
  if (stateVars.has(root)) {
    return { stateVar: root, field: lastMemberName(node) };
  }
  if (locals.has(root)) {
    const local = locals.get(root);
    const field = lastMemberName(node);
    return { stateVar: local.stateVar, field: field !== null ? field : local.member };
  }
  return null;
}

// Struct-literal properties of a value expression:
// `Callback({callbackAddress: _sender, ...})` or a
// bare object expression. Positional struct
// construction maps argument index to struct member
// when the struct is defined in the contract.
// Returns [{ field, value }] or null.
function structLiteralFields(node, structs) {
  if (!node) return null;
  if (node.type === 'ObjectExpression') {
    return (node.properties || []).map((p) => ({ field: p.key, value: p.value }));
  }
  if (node.type === 'CallExpression' && node.callee && node.callee.type === 'Identifier'
    && structs.has(node.callee.name)) {
    const args = node.arguments || [];
    if (args.length === 1 && args[0] && args[0].type === 'ObjectExpression') {
      return structLiteralFields(args[0], structs);
    }
    const members = structs.get(node.callee.name).members || [];
    return args.map((value, index) => ({
      field: members[index] ? members[index].name : null,
      value,
    }));
  }
  return null;
}

// Address-value writes into state in one entry
// function: [{ stateVar, field, valueName, line,
// column }]. Covers struct-literal fields, direct
// member/index/plain assignments, storage-local
// member assignments, and array pushes.
function stateWrites(fn, stateVars, structs) {
  const { valueOf } = addressValues(fn);
  const locals = storageLocals(fn, stateVars);
  const writes = [];
  walk(fn.body, (node) => {
    if (node.type === 'AssignmentExpression' && node.operator === '=') {
      const target = resolveTarget(node.left, stateVars, locals);
      if (!target) return;
      const fields = structLiteralFields(node.right, structs);
      if (fields) {
        for (const { field, value } of fields) {
          const valueName = valueOf(value);
          if (valueName !== null) {
            writes.push({
              stateVar: target.stateVar, field, valueName,
              line: node.line, column: node.column,
            });
          }
        }
        return;
      }
      const valueName = valueOf(node.right);
      if (valueName !== null) {
        writes.push({
          stateVar: target.stateVar, field: target.field, valueName,
          line: node.line, column: node.column,
        });
      }
      return;
    }
    if (node.type === 'CallExpression' && node.callee
      && node.callee.type === 'MemberExpression' && !node.callee.computed
      && node.callee.property && node.callee.property.name === 'push'
      && (node.arguments || []).length >= 1) {
      const target = resolveTarget(node.callee.object, stateVars, locals);
      if (!target) return;
      const valueName = valueOf(node.arguments[0]);
      if (valueName !== null) {
        writes.push({
          stateVar: target.stateVar, field: target.field, valueName,
          line: node.line, column: node.column, viaPush: true,
          collection: renderExpression(node.callee.object),
        });
      }
    }
  });
  return writes;
}

// --- callback use sites (shape A proof) ----------------------------------

// Internal helpers that revert when a parameter has no
// code: name -> Set of parameter indexes whose assembly
// extcodesize check reverts.
function extcodesizeHelpers(contract) {
  const helpers = new Map();
  for (const fn of contract.functions || []) {
    if (!fn.name || !fn.body) continue;
    if (fn.visibility === 'external' || fn.visibility === 'public') continue;
    const indexes = new Set();
    (fn.params || []).forEach((param, index) => {
      if (!param || !param.name) return;
      walk(fn.body, (node) => {
        if (node.type === 'AssemblyStatement'
          && assemblyRevertsWithoutCode(node.tokens, param.name)) {
          indexes.add(index);
        }
      });
    });
    if (indexes.size > 0) helpers.set(fn.name, indexes);
  }
  return helpers;
}

// Locals in one function derived from a state slot:
// name -> { stateVar, field }. Covers struct loads
// (`Callback memory c = s_callbacks[id]` then
// `c.callbackAddress`), direct member loads, and
// plain element loads.
function storedLocals(fn, stateVars) {
  const locals = new Map();
  const slotOf = (node) => {
    if (!node) return null;
    const root = rootName(node);
    if (root === null) return null;
    if (stateVars.has(root)) {
      return { stateVar: root, field: lastMemberName(node) };
    }
    if (locals.has(root)) {
      const base = locals.get(root);
      const field = lastMemberName(node);
      return { stateVar: base.stateVar, field: field !== null ? field : base.field };
    }
    return null;
  };
  let changed = true;
  while (changed) {
    changed = false;
    walk(fn.body, (node) => {
      const bind = (name, init) => {
        if (!name || locals.has(name)) return;
        const slot = slotOf(init);
        if (slot) { locals.set(name, slot); changed = true; }
      };
      if (node.type === 'VariableDeclarationStatement') {
        for (const d of node.declarations || []) {
          if (d) bind(d.name, d.initialValue);
        }
      }
      if (node.type === 'AssignmentExpression' && node.operator === '='
        && node.left && node.left.type === 'Identifier') {
        bind(node.left.name, node.right);
      }
    });
  }
  return { locals, slotOf };
}

// Callback use sites in one contract: stored slots
// passed as the target of an extcodesize-reverting
// call path. Returns [{ stateVar, field, function,
// line }].
function callbackUses(contract, stateVars) {
  const helpers = extcodesizeHelpers(contract);
  const uses = [];
  for (const fn of contract.functions || []) {
    if (!fn.body) continue;
    const { slotOf } = storedLocals(fn, stateVars);
    walk(fn.body, (node) => {
      if (node.type === 'AssemblyStatement') {
        // Direct assembly: extcodesize(name) + revert,
        // name loaded from a stored slot.
        const { locals } = storedLocals(fn, stateVars);
        for (const [name, slot] of locals) {
          if (assemblyRevertsWithoutCode(node.tokens, name)) {
            uses.push({
              stateVar: slot.stateVar, field: slot.field,
              function: fn.name, line: node.line || fn.line,
            });
          }
        }
        return;
      }
      if (node.type !== 'CallExpression') return;
      const callee = node.callee;
      if (!callee || callee.type !== 'Identifier' || !helpers.has(callee.name)) return;
      const indexes = helpers.get(callee.name);
      const args = node.arguments || [];
      for (const index of indexes) {
        if (!args[index]) continue;
        const slot = slotOf(args[index]);
        if (slot) {
          uses.push({
            stateVar: slot.stateVar, field: slot.field,
            function: fn.name, line: node.line,
          });
        }
      }
    });
  }
  return uses;
}

// --- registry shape (shape B) --------------------------------------------

// Activation writes in one entry function: literal
// `true` assigned to an active/enabled member (or a
// plain mapping element) keyed by the value.
// Returns [{ stateVar, flag, keyNames, line }].
function activationWrites(fn, stateVars) {
  const locals = storageLocals(fn, stateVars);
  const writes = [];
  walk(fn.body, (node) => {
    if (node.type !== 'AssignmentExpression' || node.operator !== '=') return;
    const right = node.right;
    if (!right || right.type !== 'Literal' || String(right.value) !== 'true') return;
    const left = node.left;
    const root = rootName(left);
    if (root === null) return;
    if (locals.has(root)) {
      const local = locals.get(root);
      const flag = lastMemberName(left);
      if (flag !== null && ACTIVE_FIELDS.has(flag)) {
        writes.push({
          stateVar: local.stateVar, flag, keyNames: local.keyNames, line: node.line,
        });
      }
      return;
    }
    if (stateVars.has(root)) {
      const flag = lastMemberName(left);
      const keyNames = new Set();
      walk(left, (inner) => {
        if (inner.type === 'MemberExpression' && inner.computed
          && inner.property && inner.property.type === 'Identifier') {
          keyNames.add(inner.property.name);
        }
      });
      if (flag === null || ACTIVE_FIELDS.has(flag)) {
        writes.push({ stateVar: root, flag: flag || '(element)', keyNames, line: node.line });
      }
    }
  });
  return writes;
}

// Does a state variable's type name a struct carrying
// a pending-request count? (`mapping(address =>
// mapping(uint256 => ConsumerConfig))` where
// ConsumerConfig has pendingReqCount.)
function pendingCountStruct(typeText, structs) {
  if (typeof typeText !== 'string') return null;
  for (const [name, struct] of structs) {
    if (!typeText.includes(name)) continue;
    const member = (struct.members || []).find(
      (m) => m && typeof m.name === 'string' && /^pending.*count$/i.test(m.name),
    );
    if (member) return { struct: name, member: member.name };
  }
  return null;
}

// --- analysis --------------------------------------------------------------

function isEntry(fn) {
  return fn.kind === 'function' && fn.body
    && (fn.visibility === 'external' || fn.visibility === 'public');
}

function isOwnerOnly(fn) {
  return (fn.modifiers || []).includes('onlyOwner');
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const findings = [];
  for (const contract of contracts) {
    const stateVarTypes = new Map(
      (contract.stateVars || []).filter((v) => v.name).map((v) => [v.name, v.typeText]),
    );
    const stateVars = new Set(stateVarTypes.keys());
    const structs = new Map((contract.structs || []).map((s) => [s.name, s]));
    const entries = (contract.functions || []).filter(isEntry);
    const uses = callbackUses(contract, stateVars);

    // Shape A: group unchecked writes by stored slot,
    // matched against a callback use of the same slot
    // in a different function.
    const slotGroups = new Map();
    const flaggedEntries = new Set();
    for (const fn of entries) {
      if (isOwnerOnly(fn)) continue;
      for (const write of stateWrites(fn, stateVars, structs)) {
        const use = uses.find((u) => u.stateVar === write.stateVar
          && (u.field === write.field || u.field === null || write.field === null)
          && u.function !== fn.name);
        if (!use) continue;
        const valueNames = new Set([write.valueName]);
        // The value may travel under local aliases; the
        // write's valueName is one of them. Also accept
        // the parameter it derives from.
        const { values } = addressValues(fn);
        for (const [local, sourceDesc] of values) {
          if (sourceDesc === values.get(write.valueName)) valueNames.add(local);
        }
        if (entryChecksCode(fn, valueNames, contract)) continue;
        const key = `${write.stateVar}.${write.field || ''}`;
        if (!slotGroups.has(key)) {
          slotGroups.set(key, {
            stateVar: write.stateVar, field: write.field,
            writeLine: write.line, use, entries: [],
          });
        }
        const group = slotGroups.get(key);
        if (!group.entries.some((e) => e.function === fn.name)) {
          group.entries.push({ function: fn.name, line: fn.line, column: fn.column });
        }
        flaggedEntries.add(fn.name);
      }
    }
    for (const group of slotGroups.values()) {
      findings.push(makeFinding({
        shape: 'stored-callback-target',
        contractName: contract.name,
        entries: group.entries,
        stateVar: group.stateVar,
        field: group.field,
        writeLine: group.writeLine,
        useFunction: group.use.function,
        useLine: group.use.line,
      }));
    }

    // Shape B: consumer registry registration.
    for (const fn of entries) {
      if (isOwnerOnly(fn) || flaggedEntries.has(fn.name)) continue;
      const writes = stateWrites(fn, stateVars, structs);
      const pushes = writes.filter((w) => w.viaPush);
      if (pushes.length === 0) continue;
      const activations = activationWrites(fn, stateVars);
      if (activations.length === 0) continue;
      for (const push of pushes) {
        const activation = activations.find(
          (a) => a.keyNames.has(push.valueName)
            || (push.valueName === 'msg.sender' && a.keyNames.size === 0),
        );
        if (!activation) continue;
        // Callback semantics evidence.
        const nameHits = [fn.name, push.valueName, push.field, push.stateVar,
          activation.stateVar, push.collection]
          .filter((n) => typeof n === 'string' && CALLBACK_NAME.test(n));
        const pending = pendingCountStruct(stateVarTypes.get(activation.stateVar), structs)
          || pendingCountStruct(stateVarTypes.get(push.stateVar), structs);
        if (nameHits.length === 0 && !pending) continue;
        const { values } = addressValues(fn);
        const valueNames = new Set([push.valueName]);
        for (const [local, sourceDesc] of values) {
          if (sourceDesc === values.get(push.valueName)) valueNames.add(local);
        }
        if (entryChecksCode(fn, valueNames, contract)) continue;
        const semantics = nameHits.length > 0
          ? `callback name ${nameHits[0]}`
          : `pending-request count ${pending.struct}.${pending.member}`;
        findings.push(makeFinding({
          shape: 'consumer-registry',
          contractName: contract.name,
          entries: [{ function: fn.name, line: fn.line, column: fn.column }],
          stateVar: push.stateVar,
          field: push.field,
          writeLine: push.line,
          registry: {
            collection: push.collection || push.stateVar,
            flag: activation.flag,
            registryVar: activation.stateVar,
            semantics,
          },
        }));
        break;
      }
    }
  }
  return findings;
}

// Scan one content record into raw findings. Throws on
// a record that cannot be scanned; the caller counts
// those in `skipped`. Returns { rawFindings, truncated }.
// Same envelope as the other Solidity detectors.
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

function solidityMissingCodeCheckDetector(input, defaults) {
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

module.exports = solidityMissingCodeCheckDetector;
module.exports.solidityMissingCodeCheckDetector = solidityMissingCodeCheckDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
