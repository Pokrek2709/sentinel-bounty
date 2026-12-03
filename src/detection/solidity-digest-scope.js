// Solidity digest-scope detector (Phase 5, round 171, G-20):
// flags a signed entry parameter that moves value but is
// NOT bound by the signature digest that authorizes the
// entry. The signature itself is genuine and verified —
// the flaw is what the digest covers, not whether the
// signature checks out.
//
// The confirmed shape is relay-r-e1:
// `RelayExecutor.execute` takes a signed
// `ExecuteAndWithdrawRequest` plus a solver-supplied
// `callResolver` address and `callResolverData` payload.
// `_executeAndWithdrawRequestDigest` (:364) binds twelve
// request fields (inChainId, inCurrency, outChainId,
// outCurrency, outAmountMinimum, depository, orderAddress,
// receiver, data, fees, nonce, deadline) but binds
// neither the resolver address nor its payload. A
// mempool front-runner can call `execute` first with its
// own resolver, reuse the same signed request, and take
// the solver spread.
//
// CWE-347 (Improper Verification of Cryptographic
// Signature): the verification is improper because the
// digest it verifies fails to commit to the parameters
// that decide where the funds go — the check passes for
// a signature that was never meant to authorize the
// resolver choice. Not CWE-284 (Improper Access
// Control): no access check is missing or bypassed —
// `execute` is designed without a caller permission and
// the oracle role check passes; the failure is in what
// the signature covers, not in who may call. Not
// CWE-841 (Improper Enforcement of Behavioral
// Workflow): no multi-step ordering is violated; the
// flaw is the content of one signed message, not the
// order of steps. The relay-r-e1 label already carried
// CWE-284 for the access-control aspect under a
// different rule; this detector's label
// (relay-r-e1-digest) carries CWE-347. See
// docs/detection-solidity-digest-scope-v1.md for the
// full reasoning.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset AST
// from sol-parser.js, NOT on the JavaScript taint engine.
// The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// expression walker in sol-guards.js — all
// language-neutral.
//
// The rule, per contract:
//   1. Digest helper: an internal/private function whose
//      body contains `keccak256(abi.encode(...))` (or
//      `abi.encodePacked`) and whose arguments bind
//      member accesses `<req>.field` for one of its
//      parameters `req` (the request parameter). The
//      bound set is the field names reached that way,
//      including nested shapes (`keccak256(request.f)`,
//      `keccak256(bytes(request.f))`) and helper-call
//      arguments (`_hashFees(request.fees)`).
//   2. Validator: a function that calls the digest
//      helper AND verifies a signature over the digest
//      result — `ecrecover` / `ECDSA.recover` compared
//      against an expected address, or
//      `SignatureChecker.isValidSignatureNow` / member
//      `.isValidSignatureNow(`. The digest result may
//      reach the verification through a local variable
//      assigned from the helper call.
//   3. Signed entry: an external/public function that
//      calls the validator (one hop, same contract).
//      Its consumed parameters are its parameters
//      except the request struct (the argument passed
//      to the validator in the request position, or any
//      parameter typed as the request struct) and the
//      parameters passed to the validator call besides
//      the request (the oracle address, the signature
//      bytes).
//   4. Consumption (bounded one hop): a consumed
//      parameter counts as value-moving-consumed when
//      it is referenced by a fund-moving operation — a
//      `.transfer` / `.transferFrom` / `.call` /
//      `.delegatecall` member call, or an external
//      contract call (`Iface(x).fn(...)`, or
//      `x.fn(...)` on a lowercase-named receiver) —
//      either directly in the entry body, or in the
//      body of an internal function the entry calls
//      with the parameter as a bare-identifier argument
//      (the callee's parameter at the same position is
//      the name searched in the callee body).
//   5. Flag: one finding per (digest helper, unbound
//      consumed parameter), at the digest helper's
//      definition line, naming the helper, the bound
//      fields, the unbound parameter, and the consuming
//      site.
//
// One finding per (digest helper, unbound parameter).
//
// NOT covered (pinned by tests, see the doc):
// a digest helper with no signature verification
// anywhere (an unsigned hash binds nothing, so its
// scope is not an authorization flaw); a consumed
// parameter bound under a nested or helper-call shape
// (bound is bound, whatever the accessor shape); a
// consumed parameter used only in an event emit (an
// emit moves no funds); `address(this)` and constants
// (not parameters); digest helpers in another file or
// a same-file base (same-contract resolution only);
// view-only external calls that merely reference a
// parameter (`token.balanceOf(holder)` marks the
// holder consumed — the external-call shape cannot
// tell a view from a move); a parameter passed to an
// internal call inside a larger expression (the
// position mapping needs a bare-identifier argument).
// A finding here is a candidate for manual review —
// the same posture as every detector in this repo: a
// precise, evidence-backed signal, not a verdict. A
// signature that is only ever submitted by its intended
// signer with a benign resolver is still flagged — the
// detector cannot prove the resolver cannot be
// substituted.
'use strict';

const parseSolidity = require('./sol-parser.js');
const { SolParseError } = require('./sol-parser.js');
const {
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./taint-engine.js');
const { normalizeRawFinding } = require('./normalized-record.js');
const { walkExpression, callName } = require('./sol-guards.js');

const DETECTOR_NAME = 'solidity-digest-scope';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// Fund-moving member-call properties: a low-level or
// token transfer moves value by construction, whatever
// the receiver is.
const FUND_MOVING_MEMBERS = new Set([
  'transfer', 'transferFrom', 'call', 'delegatecall',
]);

// Signature-verification member calls: `ECDSA.recover`
// (property `recover`) and `isValidSignatureNow` (the
// SignatureChecker / EIP-1271 shape, called on the
// signer address or through the library). Checked by
// name in isDigestVerification below.
const COMPARISON = new Set(['==', '!=']);

// --- findings ------------------------------------------------------------

const IMPACT = 'The signed digest does not commit to a parameter that decides where the funds go, so a signature authorizing one action also authorizes a different one: anyone who sees the signed request can submit it first with their own value-moving parameter and take the spread the signer intended for someone else. The signature is genuine and the verification passes — the check cannot tell the substitution happened, because the substituted parameter was never part of what was signed.';
const REMEDIATION = 'Bind every value-moving parameter into the signed digest: add the parameter (or a hash of it, e.g. keccak256(callResolverData) for a bytes payload) to the signed struct and its EIP-712 typehash, and include it in the abi.encode arguments of the digest helper, so a signature authorizes exactly one resolver and one payload. Alternatively, move the parameter into the signed request struct itself. Re-check the digest scope whenever a signed entry gains a new parameter that moves value.';

function makeFinding({ helper, validator, entry, param, boundFields, consumingSite, contractName }) {
  const line = helper.line;
  const column = helper.column;
  const where = `line ${line}, column ${column}`;
  const boundList = boundFields.length > 0 ? boundFields.join(', ') : '(none)';
  const notes = `Digest helper ${helper.name} in contract ${contractName} binds ${boundList} but does not bind ${param.name} (${param.type}), which signed entry ${entry.name} consumes at ${consumingSite} after validator ${validator.name} verifies the signature over the digest`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, `${helper.name}:${param.name}`, line, column, 'unbound-digest-parameter'),
    title: `Digest scope: ${helper.name} does not bind ${param.name}`,
    vulnerability_type: 'digest scope',
    description: `Digest helper ${helper.name} in contract ${contractName} binds ${boundList} but does not bind ${param.name} (${param.type}), which signed entry ${entry.name} consumes at ${consumingSite} after validator ${validator.name} verifies the signature over the digest — so the signed request can be replayed with a different ${param.name}.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-347',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-digest-scope --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${helper.name} at ${where}.`,
      'Verify out of band whether the unbound parameter can actually be substituted for reachable inputs — a parameter the entry always derives from the signed request itself makes the finding a false positive, and the detector cannot prove the derivation.',
    ],
    proof_of_concept: `Matched ${helper.name} at ${where}: digest binds ${boundList} but not ${param.name}, consumed by ${entry.name} at ${consumingSite}`,
    evidence: [{
      type: 'ast-expression',
      kind: 'unbound-digest-parameter',
      function: helper.name,
      contract: contractName,
      line,
      column,
      digestHelper: helper.name,
      validator: validator.name,
      entry: entry.name,
      unboundParameter: param.name,
      unboundParameterType: param.type,
      boundFields: [...boundFields],
      consumingSite,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- analysis ------------------------------------------------------------

// Does this subtree contain the identifier `name`?
function subtreeMentionsIdentifier(node, name) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type === 'Identifier' && current.name === name) found = true;
  });
  return found;
}

// Does this subtree contain `node` itself (object
// identity — the walk visits the same node objects the
// collector found)?
function subtreeContains(node, target) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current === target) found = true;
  });
  return found;
}

// Is this call `keccak256(...)`?
function isKeccakCall(node) {
  return !!node && node.type === 'CallExpression'
    && node.callee && node.callee.type === 'Identifier'
    && node.callee.name === 'keccak256';
}

// Is this call `abi.encode(...)` or
// `abi.encodePacked(...)`?
function isAbiEncodeCall(node) {
  return !!node && node.type === 'CallExpression'
    && node.callee && node.callee.type === 'MemberExpression' && !node.callee.computed
    && node.callee.object && node.callee.object.type === 'Identifier'
    && node.callee.object.name === 'abi'
    && node.callee.property && node.callee.property.type === 'Identifier'
    && (node.callee.property.name === 'encode' || node.callee.property.name === 'encodePacked');
}

// Is this call a bare-identifier call to `name`?
function isBareCallTo(node, name) {
  return !!node && node.type === 'CallExpression'
    && node.callee && node.callee.type === 'Identifier'
    && node.callee.name === name;
}

// The member-access fields `<paramName>.field` reached
// anywhere in `node`, in walk order. A bare `paramName`
// identifier (the whole request encoded at once) binds
// every field, which the caller cannot enumerate —
// reported as `wholeRequest: true`. The object of a
// matched member access is the request name itself, not
// a bare use, so the walk skips it: without that, every
// `<req>.field` would also read as a bare `req`.
function boundFieldsIn(node, paramName) {
  const fields = [];
  const seen = new Set();
  let wholeRequest = false;
  const visit = (current) => {
    if (!current || typeof current !== 'object') return;
    if (current.type === 'MemberExpression' && !current.computed
      && current.object && current.object.type === 'Identifier'
      && current.object.name === paramName
      && current.property && current.property.type === 'Identifier') {
      if (!seen.has(current.property.name)) {
        seen.add(current.property.name);
        fields.push(current.property.name);
      }
      visit(current.property);
      return;
    }
    if (current.type === 'Identifier' && current.name === paramName) {
      wholeRequest = true;
      return;
    }
    for (const value of Object.values(current)) {
      if (Array.isArray(value)) {
        for (const item of value) visit(item);
      } else if (value && typeof value === 'object' && value.type) {
        visit(value);
      }
    }
  };
  visit(node);
  return { fields, wholeRequest };
}

// A digest helper, or null: an internal/private function
// (or one with no visibility qualifier, internal by the
// language default) whose body hashes with
// `keccak256(abi.encode(...))` and binds member
// accesses off one of its parameters. The subset AST
// drops mutability and return types, so the `view` /
// `pure` qualifier and the `bytes32` return the design
// names are not observable here — visibility plus the
// digest shape is the operational rule.
//
// Returns { name, line, column, requestParam, boundFields }
// where requestParam is { name, type }.
function findDigestHelper(fn) {
  if (!fn.body) return null;
  if (fn.visibility && fn.visibility !== 'internal' && fn.visibility !== 'private') return null;
  // The abi.encode argument lists of every
  // keccak256(abi.encode(...)) in the body.
  const encodeArgLists = [];
  walkExpression(fn.body, (node) => {
    if (!isKeccakCall(node)) return;
    for (const arg of node.arguments || []) {
      if (isAbiEncodeCall(arg)) encodeArgLists.push(arg.arguments || []);
    }
  });
  if (encodeArgLists.length === 0) return null;
  // The request parameter is the parameter with the
  // most `<param>.field` accesses inside the encode
  // arguments; a helper that binds no member access
  // off any parameter (a bare hash of locals, e.g.
  // `_hashFees`) is not a request digest.
  let best = null;
  for (const param of fn.params || []) {
    if (!param.name) continue;
    let count = 0;
    let wholeRequest = false;
    for (const args of encodeArgLists) {
      for (const arg of args) {
        const found = boundFieldsIn(arg, param.name);
        count += found.fields.length;
        if (found.wholeRequest) wholeRequest = true;
      }
    }
    if (count > 0 && (!best || count > best.count)) {
      best = { param, count, wholeRequest };
    }
  }
  if (!best || best.wholeRequest) return null;
  const boundFields = [];
  const seen = new Set();
  for (const args of encodeArgLists) {
    for (const arg of args) {
      for (const field of boundFieldsIn(arg, best.param.name).fields) {
        if (!seen.has(field)) {
          seen.add(field);
          boundFields.push(field);
        }
      }
    }
  }
  return {
    name: fn.name,
    line: fn.line,
    column: fn.column,
    requestParam: { name: best.param.name, type: best.param.type },
    boundFields,
  };
}

// The locals of this body assigned from a call to
// `helperName` — by declaration (`bytes32 digest =
// _digest(request)`) or by assignment (`digest =
// _digest(request)`). A tuple declaration carries ONE
// initial value at statement level, binding every named
// slot; plain declarations carry one initial value PER
// DECLARATOR — both shapes are read, like the
// signature-replay detector reads ecrecover assignments.
function digestAssignedNames(body, helperName) {
  const names = new Set();
  if (!body) return names;
  const fromValue = (value, add) => {
    if (!value) return;
    walkExpression(value, (node) => {
      if (isBareCallTo(node, helperName)) add();
    });
  };
  walkExpression(body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      if (node.initialValue) {
        for (const declaration of node.declarations || []) {
          if (declaration && declaration.name) {
            fromValue(node.initialValue, () => names.add(declaration.name));
          }
        }
      }
      for (const declaration of node.declarations || []) {
        if (declaration && declaration.name && declaration.initialValue) {
          fromValue(declaration.initialValue, () => names.add(declaration.name));
        }
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier') {
      fromValue(node.right, () => names.add(node.left.name));
    }
  });
  return names;
}

// Is this verification call compared — directly inside
// a `==` / `!=` comparison, or through a variable it was
// assigned to that appears inside such a comparison in
// the same body? (`ecrecover` only proves a signer when
// its result is compared; an uncompared recovery
// authorizes nothing, the same rule the
// signature-replay detector applies.)
function isComparedVerification(body, call) {
  let compared = false;
  walkExpression(body, (node) => {
    if (compared) return;
    if (node.type === 'BinaryExpression' && COMPARISON.has(node.operator)) {
      if (subtreeContains(node, call)) compared = true;
    }
  });
  if (compared) return true;
  const assigned = new Set();
  walkExpression(body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      const produced = (value) => {
        if (!value) return false;
        let hit = false;
        walkExpression(value, (inner) => { if (inner === call) hit = true; });
        return hit;
      };
      if (node.initialValue && produced(node.initialValue)) {
        for (const declaration of node.declarations || []) {
          if (declaration && declaration.name) assigned.add(declaration.name);
        }
      }
      for (const declaration of node.declarations || []) {
        if (declaration && declaration.name && produced(declaration.initialValue)) {
          assigned.add(declaration.name);
        }
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier') {
      let hit = false;
      walkExpression(node.right, (inner) => { if (inner === call) hit = true; });
      if (hit) assigned.add(node.left.name);
    }
  });
  if (assigned.size === 0) return false;
  walkExpression(body, (node) => {
    if (compared) return;
    if (node.type !== 'BinaryExpression' || !COMPARISON.has(node.operator)) return;
    for (const name of assigned) {
      if (subtreeMentionsIdentifier(node, name)) { compared = true; return; }
    }
  });
  return compared;
}

// Is this call a signature verification over the digest
// — an `ecrecover` / `ECDSA.recover` compared against an
// expected address, or an `isValidSignatureNow` call
// (which returns a bool and is a check by construction)?
// `digestNames` are the locals holding the digest
// result; a verification counts only when one of its
// arguments is the digest call itself or a digest local.
function isDigestVerification(body, node, helperName, digestNames) {
  if (!node || node.type !== 'CallExpression' || !node.callee) return false;
  const name = callName(node);
  if (!name) return false;
  const referencesDigest = (node.arguments || []).some((arg) => (
    walkHasHelperCall(arg, helperName)
    || [...digestNames].some((digestName) => subtreeMentionsIdentifier(arg, digestName))
  ));
  if (!referencesDigest) return false;
  if (name === 'ecrecover' || name === 'recover') {
    return isComparedVerification(body, node);
  }
  if (name === 'isValidSignatureNow') return true;
  return false;
}

function walkHasHelperCall(node, helperName) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (isBareCallTo(current, helperName)) found = true;
  });
  return found;
}

// A validator for `helper`, or null: a function (other
// than the helper itself) that calls the helper and
// verifies a signature over the digest result.
//
// Returns { name, line, requestIndex } where
// requestIndex is the validator parameter position of
// the request argument passed to the helper call, or
// null when the helper is called with a non-identifier
// argument.
function findValidator(fn, helper) {
  if (!fn.body || fn.name === helper.name) return null;
  let callsHelper = false;
  let requestIndex = null;
  walkExpression(fn.body, (node) => {
    if (!isBareCallTo(node, helper.name)) return;
    callsHelper = true;
    if (requestIndex !== null) return;
    for (let i = 0; i < (node.arguments || []).length; i += 1) {
      const arg = node.arguments[i];
      if (arg && arg.type === 'Identifier') {
        const paramNames = (fn.params || []).map((param) => param.name);
        if (paramNames.includes(arg.name)) requestIndex = i;
      }
    }
  });
  if (!callsHelper) return null;
  const digestNames = digestAssignedNames(fn.body, helper.name);
  let verifies = false;
  walkExpression(fn.body, (node) => {
    if (verifies) return;
    if (isDigestVerification(fn.body, node, helper.name, digestNames)) verifies = true;
  });
  if (!verifies) return null;
  return { name: fn.name, line: fn.line, requestIndex };
}

// Is this call a fund-moving operation that references
// the parameter named `paramName`? A fund-moving
// operation is a member call that moves value by shape
// (`.transfer` / `.transferFrom` / `.call` /
// `.delegatecall`, any receiver), an external call
// through a cast receiver (`Iface(x).fn(...)`), or an
// external call on a lowercase-named receiver
// (`x.fn(...)` — an instance or a parameter, not a
// library or type name such as `Utils` or `ECDSA`).
// Referencing is a subtree mention: the parameter may
// sit in the receiver, in the cast, or in the
// arguments — a payload forwarded as an argument to
// the resolver call counts, because the resolver call
// is the step that spends it.
function isFundMovingReference(node, paramName) {
  if (!node || node.type !== 'CallExpression' || !node.callee) return false;
  if (node.callee.type !== 'MemberExpression' || node.callee.computed) return false;
  const property = node.callee.property;
  if (!property || property.type !== 'Identifier') return false;
  const object = node.callee.object;
  const isTransferShape = FUND_MOVING_MEMBERS.has(property.name);
  const isCastReceiver = !!object && object.type === 'CallExpression';
  const isInstanceReceiver = !!object && object.type === 'Identifier'
    && /^[a-z_$]/.test(object.name || '');
  if (!isTransferShape && !isCastReceiver && !isInstanceReceiver) return false;
  return subtreeMentionsIdentifier(node, paramName);
}

// The fund-moving operations in `body` that reference
// `paramName`, as short site strings (`<call> at line
// <n>`). The rendered call text never carries a literal:
// `renderExpression` elides argument contents.
function fundMovingSites(body, paramName) {
  const sites = [];
  if (!body) return sites;
  walkExpression(body, (node) => {
    if (node.type !== 'CallExpression') return;
    if (!isFundMovingReference(node, paramName)) return;
    sites.push(`${callName(node) || 'call'}(...) at line ${node.line}`);
  });
  return sites;
}

// Is the entry parameter `param` value-moving-consumed
// by `entry`, and where? Direct: a fund-moving
// operation in the entry body references it. One hop:
// the entry passes it as a bare-identifier argument to
// an internal function of the same contract whose body
// holds a fund-moving operation referencing the
// callee's parameter at the same position. Returns the
// consuming-site string, or null.
function consumingSite(entry, param, functionsByName) {
  const direct = fundMovingSites(entry.body, param.name);
  if (direct.length > 0) return `${entry.name}: ${direct[0]}`;
  for (const call of internalCalls(entry.body)) {
    const callee = functionsByName.get(call.name);
    if (!callee || !callee.body || callee.name === entry.name) continue;
    for (let i = 0; i < (call.arguments || []).length; i += 1) {
      const arg = call.arguments[i];
      if (!arg || arg.type !== 'Identifier' || arg.name !== param.name) continue;
      const mapped = (callee.params || [])[i];
      if (!mapped || !mapped.name) continue;
      const sites = fundMovingSites(callee.body, mapped.name);
      if (sites.length > 0) {
        return `${entry.name} -> ${callee.name}(${mapped.name}): ${sites[0]}`;
      }
    }
  }
  return null;
}

// Bare-identifier calls in `body` ({ name, arguments }),
// in walk order.
function internalCalls(body) {
  const calls = [];
  if (!body) return calls;
  walkExpression(body, (node) => {
    if (node.type === 'CallExpression'
      && node.callee && node.callee.type === 'Identifier') {
      calls.push({ name: node.callee.name, arguments: node.arguments || [] });
    }
  });
  return calls;
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const findings = [];
  for (const contract of contracts) {
    const functions = contract.functions || [];
    const functionsByName = new Map();
    for (const fn of functions) {
      if (!functionsByName.has(fn.name)) functionsByName.set(fn.name, fn);
    }
    const helpers = [];
    for (const fn of functions) {
      const helper = findDigestHelper(fn);
      if (helper) helpers.push(helper);
    }
    for (const helper of helpers) {
      const validators = [];
      for (const fn of functions) {
        const validator = findValidator(fn, helper);
        if (validator) validators.push(validator);
      }
      if (validators.length === 0) continue;
      for (const validator of validators) {
        const validatorFn = functionsByName.get(validator.name);
        // Signed entries: external/public functions that
        // call this validator (one hop, same contract).
        for (const entry of functions) {
          if (!entry.body) continue;
          if (entry.name === validator.name || entry.name === helper.name) continue;
          if (entry.visibility !== 'external' && entry.visibility !== 'public') continue;
          const validatorCalls = internalCalls(entry.body)
            .filter((call) => call.name === validator.name);
          if (validatorCalls.length === 0) continue;
          // Consumed parameters: the entry parameters
          // except the request struct and the parameters
          // the validator call carries besides the
          // request (the oracle address, the signature
          // bytes). The request is the validator-call
          // argument at the validator's request position
          // when that argument names an entry parameter;
          // any entry parameter typed as the request
          // struct is excluded too.
          const excluded = new Set();
          for (const call of validatorCalls) {
            const args = call.arguments || [];
            if (validator.requestIndex !== null && args[validator.requestIndex]
              && args[validator.requestIndex].type === 'Identifier') {
              excluded.add(args[validator.requestIndex].name);
            }
            for (let i = 0; i < args.length; i += 1) {
              if (i === validator.requestIndex) continue;
              const arg = args[i];
              if (arg && arg.type === 'Identifier') excluded.add(arg.name);
            }
          }
          for (const param of entry.params || []) {
            if (!param.name || excluded.has(param.name)) continue;
            if (param.type === helper.requestParam.type) continue;
            if (helper.boundFields.includes(param.name)) continue;
            const site = consumingSite(entry, param, functionsByName);
            if (!site) continue;
            // One finding per (digest helper, unbound
            // parameter): an entry that consumes the
            // same parameter name twice still reports
            // once.
            if (findings.some((finding) => (
              finding.evidence
              && finding.evidence[0]
              && finding.evidence[0].digestHelper === helper.name
              && finding.evidence[0].unboundParameter === param.name
            ))) continue;
            findings.push(makeFinding({
              helper,
              validator,
              entry,
              param,
              boundFields: helper.boundFields,
              consumingSite: site,
              contractName: contract.name,
            }));
          }
        }
      }
    }
  }
  return findings;
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned; the caller counts those in
// `skipped`. Returns { rawFindings, truncated }.
//
// This envelope follows the reentrancy / access-control /
// rounding pattern (batch / single, content cap, finding
// cap, ids from the record, normalization through
// normalizeRawFinding) but it is its OWN function: those
// envelopes are specific to their detectors' analyses,
// and this detector's scanRecord parses Solidity and runs
// the digest-scope analysis instead.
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
function solidityDigestScopeDetector(input, defaults) {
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

module.exports = solidityDigestScopeDetector;
module.exports.solidityDigestScopeDetector = solidityDigestScopeDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
