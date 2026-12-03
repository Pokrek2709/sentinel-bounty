// Solidity fee-cap detector (Phase 5, round 172, G-21):
// flags a fee field copied without an upper bound into
// a payload that a signed entry returns for signing.
// The signature itself is genuine and covers the fee —
// the flaw is that no cap limits what the fee can be,
// so a caller can set an arbitrary fee charged from a
// shared balance.
//
// The confirmed shape is relay-b-01:
// `LighterVmPayloadBuilder.buildPayload` (external)
// calls `_buildTransferPayload` (internal view), which
// decodes `params.data` into `LighterTransferInput`
// (carrying `usdcFee`), builds a
// `LighterTransferRequest` struct literal with
// `usdcFee: input.usdcFee` copied verbatim, and returns
// `abi.encode(LighterPayload({ ... parameters:
// abi.encode(request) }))`. `hashesToSign` signs that
// payload via EIP-191
// (`MessageHashUtils.toEthSignedMessageHash`). No
// upper-bound check on `input.usdcFee` exists anywhere
// in the builder. `amount` is NOT flagged: it passes
// through `_toUint64(params.amount)`, whose body holds
// `if (value > type(uint64).max) revert
// ValueExceedsUint64(value)` — a width check, which
// this detector counts as a bound.
//
// CWE-770 (Allocation of Resources Without Limits or
// Throttling): the fee is an allocation of funds drawn
// from a shared depository balance, and the builder
// places no limit on it — the allocation is unbounded
// by construction. Not CWE-400 (Uncontrolled Resource
// Consumption): that weakness is consumption that
// exhausts a resource and denies it to others; here
// the fee is a bounded-by-nothing charge on a single
// transfer, not a consumption loop or a flood that
// starves the pool, and the label (relay-b-01) already
// carries CWE-770. Not CWE-682 (Incorrect
// Calculation): no arithmetic is wrong — the value is
// copied exactly, and the flaw is the missing cap, not
// the computation. Not CWE-347 (Improper Verification
// of Cryptographic Signature): the signature verifies
// correctly and the fee IS part of the signed message
// — the digest scope is complete, so this is not a
// digest-scope flaw. Not CWE-284 (Improper Access
// Control): no caller check is missing; `buildPayload`
// is meant to be called by the allocator, and the flaw
// is the uncapped value it accepts, not who may call.
// See docs/detection-solidity-fee-cap-v1.md for the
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
//   1. Signing surface: the contract has a function
//      that returns a hash for signing — a function
//      named `hashesToSign` / `hashToSign`, or a body
//      that calls `toEthSignedMessageHash` /
//      `toTypedDataHash` / `isValidSignatureNow`, a
//      bare `ecrecover`, or `ECDSA.recover`.
//   2. Payload builder: a function whose body holds a
//      struct literal (or an `abi.encode` call) whose
//      value flows to a return — directly, through a
//      return variable, or through a nested encode.
//   3. Fee field: a struct-literal property (or an
//      encode argument) whose field name matches
//      /fee/i, or whose value names a /fee/i source,
//      with a value that comes from a builder
//      parameter or a local decoded from one
//      (`input.usdcFee`, where `input` is
//      `abi.decode(params.data, ...)`).
//   4. Bound check: in the builder, a `require` /
//      `assert` whose argument holds a comparison
//      (`<=`, `<`, `>=`, `>`) on the fee value or its
//      source, or an `if` whose test holds such a
//      comparison and whose branch reverts — or a
//      one-hop helper call on the fee value whose body
//      holds such a comparison on its own parameter
//      (`_toUint64(x)` with a max check counts as a
//      bound).
//   5. Signed entry: an external/public function that
//      calls the builder (one hop, same contract); a
//      builder that is itself external/public counts
//      as its own entry.
//   6. Flag: one finding per (entry, builder, fee
//      field without a bound), at the struct literal's
//      line, naming the entry, the builder, the field,
//      and the source.
//
// One finding per (entry, builder, fee field).
//
// NOT covered (pinned by tests, see the doc):
// a fee bound by `require(fee <= cap)`; a fee bound
// through a helper width check; a builder with no
// signing surface anywhere in the contract; a numeric
// field that is not fee-named (an unbounded `amount`
// is not flagged this round — the rule starts from fee
// fields only, per the gap plan); a fee value that
// comes from a constant or a state variable instead of
// a parameter or a decoded input; a signing helper or
// a bound-check helper in another file (same-contract
// resolution only). A finding here is a candidate for
// manual review — the same posture as every detector
// in this repo: a precise, evidence-backed signal, not
// a verdict. A fee the backend always validates before
// the transfer executes is still flagged — the
// detector cannot see the backend.
'use strict';

const parseSolidity = require('./sol-parser.js');
const { SolParseError } = require('./sol-parser.js');
const {
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./taint-engine.js');
const { normalizeRawFinding } = require('./normalized-record.js');
const { walkExpression, containsRevertCall } = require('./sol-guards.js');

const DETECTOR_NAME = 'solidity-fee-cap';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// A fee name: the field name or the value's source name
// matches /fee/i (case-insensitive), per the gap plan.
const FEE_PATTERN = /fee/i;

// Comparison operators that can express a cap.
const CAP_OPERATORS = new Set(['<=', '<', '>=', '>']);

// Member-call properties that mark a signing surface
// (any receiver: `MessageHashUtils.toEthSignedMessageHash`,
// `ECDSA.toTypedDataHash`, `signer.isValidSignatureNow`).
const SIGNING_MEMBER_CALLS = new Set([
  'toEthSignedMessageHash', 'toTypedDataHash', 'isValidSignatureNow',
]);

// --- findings ------------------------------------------------------------

const IMPACT = 'The signed payload carries a fee with no upper bound, so a caller can set an arbitrary fee charged from the shared depository balance while only the transfer amount is taken from the caller\'s own balance: the signed message authorizes the fee exactly as submitted, and the signature check cannot tell an inflated fee from an intended one, because no cap exists to compare it against.';
const REMEDIATION = 'Cap the fee in the payload builder before the struct literal is built: require the fee to be at most an explicit maximum (a constant, a config value, or the transfer amount, e.g. require(input.usdcFee <= MAX_FEE) or require(input.usdcFee <= params.amount)), and revert otherwise, so a signed payload can never authorize a fee above the cap. Re-check the cap whenever a new fee field is added to a signed payload.';

function makeFinding({ entry, builder, field, source, contractName, signingFunction }) {
  const line = builder.literalLine;
  const column = builder.literalColumn;
  const where = `line ${line}, column ${column}`;
  const notes = `Payload builder ${builder.name} in contract ${contractName} copies ${source} into struct field ${field} with no upper-bound check, and signed entry ${entry.name} returns the payload for signing via ${signingFunction}`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, `${entry.name}:${builder.name}:${field}`, line, column, 'unbounded-fee-field'),
    title: `Fee cap: ${entry.name} signs unbounded ${field} from ${builder.name}`,
    vulnerability_type: 'unbounded fee',
    description: `Payload builder ${builder.name} in contract ${contractName} copies ${source} into struct field ${field} with no upper-bound check, and signed entry ${entry.name} returns the payload for signing via ${signingFunction} — so the signed transfer can carry an arbitrary fee charged from the shared balance.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-770',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-fee-cap --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${builder.name} at ${where}.`,
      'Verify out of band whether the fee can actually reach the transfer uncapped for reachable inputs — a fee the backend always validates before execution makes the finding a false positive, and the detector cannot see the backend.',
    ],
    proof_of_concept: `Matched ${builder.name} at ${where}: struct field ${field} copies ${source} with no upper-bound check, returned by signed entry ${entry.name}`,
    evidence: [{
      type: 'ast-expression',
      kind: 'unbounded-fee-field',
      function: builder.name,
      contract: contractName,
      line,
      column,
      entry: entry.name,
      builder: builder.name,
      feeField: field,
      feeSource: source,
      signingFunction,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- analysis ------------------------------------------------------------

// Render a member chain as dotted text when it is a chain
// of identifiers rooted at an identifier
// (`input.usdcFee`, `params.amount`); otherwise null (a
// call result or an index has no chain text).
function renderChain(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type !== 'MemberExpression' || node.computed) return null;
  const object = renderChain(node.object);
  if (!object) return null;
  if (!node.property || node.property.type !== 'Identifier') return null;
  return `${object}.${node.property.name}`;
}

// Collect the value mentions of a subtree: the member
// chains (`input.usdcFee`) and the bare identifier names
// (`fee`, `params`) it reads. A call's callee name is NOT
// a value mention — `_toUint64(params.amount)` reads
// `params`, not `_toUint64` — and a member property name
// is recorded only as the last segment of its chain, not
// as a bare name, so `x.fee` never reads as a bare `fee`.
// Plain objects without a `type` (struct-literal
// properties) are walked through, like walkExpression
// walks them through arrays.
function collectMentions(node, out) {
  if (!node || typeof node !== 'object') return;
  if (node.type === 'MemberExpression' && !node.computed) {
    const chain = renderChain(node);
    if (chain) out.chains.add(chain);
    collectMentions(node.object, out);
    return;
  }
  if (node.type === 'Identifier') {
    out.names.add(node.name);
    return;
  }
  if (node.type === 'CallExpression') {
    for (const arg of node.arguments || []) collectMentions(arg, out);
    for (const option of node.options || []) collectMentions(option.value, out);
    return;
  }
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) {
      for (const item of value) collectMentions(item, out);
    } else if (value && typeof value === 'object') {
      collectMentions(value, out);
    }
  }
}

function mentionsOf(node) {
  const out = { chains: new Set(), names: new Set() };
  collectMentions(node, out);
  return out;
}

// The fee names a value carries: the last segment of
// each member chain it reads, plus each bare identifier
// name it reads.
function feeNamesIn(value) {
  const mentions = mentionsOf(value);
  const names = new Set(mentions.names);
  for (const chain of mentions.chains) {
    const last = chain.split('.').pop();
    if (last) names.add(last);
  }
  return names;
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

// Does this subtree mention the fee source — the full
// member chain (`input.usdcFee`) or a bare alias name
// (`fee`)? `keys` holds the chain texts and the alias
// names; a chain matches only whole, and a bare name
// matches only as a bare identifier, so `input.nonce`
// never matches the `input.usdcFee` key and `x.fee`
// never matches the `fee` alias.
function mentionsFeeSource(node, keys) {
  const mentions = mentionsOf(node);
  for (const chain of mentions.chains) {
    if (keys.has(chain)) return true;
  }
  for (const name of mentions.names) {
    if (keys.has(name)) return true;
  }
  return false;
}

// Does this subtree hold a cap comparison on the fee
// source — a BinaryExpression with a cap operator whose
// one side mentions the source? The other side is not
// checked: a constant, a parameter, or a state variable
// all count as a cap; the comparison itself is the
// bound, whatever it bounds against.
function hasCapComparison(node, keys) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type !== 'BinaryExpression' || !CAP_OPERATORS.has(current.operator)) return;
    if (mentionsFeeSource(current, keys)) found = true;
  });
  return found;
}

// Is `paramName` capped inside `body` — by a
// `require` / `assert` whose argument holds a cap
// comparison on it, or by an `if` whose test holds
// such a comparison and whose branch reverts?
function isCappedInBody(body, paramName) {
  if (!body) return false;
  const keys = new Set([paramName]);
  let capped = false;
  walkExpression(body, (node) => {
    if (capped) return;
    if (node.type === 'CallExpression'
      && node.callee && node.callee.type === 'Identifier'
      && (node.callee.name === 'require' || node.callee.name === 'assert')) {
      const arg = (node.arguments || [])[0];
      if (arg && hasCapComparison(arg, keys)) capped = true;
      return;
    }
    if (node.type === 'IfStatement') {
      if (!hasCapComparison(node.test, keys)) return;
      if (containsRevertCall(node.consequent) || containsRevertCall(node.alternate)) {
        capped = true;
      }
    }
  });
  return capped;
}

// The locals of this body derived from a builder
// parameter: a local whose initializer mentions a
// parameter (or another derived local), by declaration
// (`LighterTransferInput memory input =
// abi.decode(params.data, ...)`) or by assignment
// (`input = abi.decode(...)`). Tuple declarations carry
// ONE initial value at statement level, binding every
// named slot; plain declarations carry one initial
// value PER DECLARATOR — both shapes are read. Fixpoint:
// a local derived from a derived local is derived.
function derivedLocals(body, paramNames) {
  const derived = new Set(paramNames);
  if (!body) return derived;
  let changed = true;
  while (changed) {
    changed = false;
    const consider = (name, value) => {
      if (!name || derived.has(name) || !value) return;
      const mentions = mentionsOf(value);
      for (const idName of mentions.names) {
        if (derived.has(idName)) { derived.add(name); changed = true; return; }
      }
    };
    walkExpression(body, (node) => {
      if (node.type === 'VariableDeclarationStatement') {
        if (node.initialValue) {
          for (const declaration of node.declarations || []) {
            if (declaration && declaration.name) consider(declaration.name, node.initialValue);
          }
        }
        for (const declaration of node.declarations || []) {
          if (declaration && declaration.name) consider(declaration.name, declaration.initialValue);
        }
        return;
      }
      if (node.type === 'AssignmentExpression' && node.operator === '='
        && node.left && node.left.type === 'Identifier') {
        consider(node.left.name, node.right);
      }
    });
  }
  return derived;
}

// Does this value come from a builder parameter or a
// local derived from one — any identifier it reads is
// a parameter name or a derived local?
function isParamDerived(value, derived) {
  const mentions = mentionsOf(value);
  for (const name of mentions.names) {
    if (derived.has(name)) return true;
  }
  return false;
}

// The identifiers mentioned in any ReturnStatement
// argument of this body.
function returnIdentifiers(body) {
  const names = new Set();
  if (!body) return names;
  walkExpression(body, (node) => {
    if (node.type !== 'ReturnStatement' || !node.argument) return;
    for (const name of mentionsOf(node.argument).names) names.add(name);
  });
  return names;
}

// The variables whose values flow to a return: the
// identifiers the return statements mention, plus any
// variable whose initializer or assigned value mentions
// a flowing variable (fixpoint). A struct literal
// assigned to a flowing variable reaches the return
// through it; an `abi.encode(request)` assigned to a
// flowing variable carries `request` along.
function flowVariables(body) {
  const flowing = returnIdentifiers(body);
  if (!body) return flowing;
  let changed = true;
  while (changed) {
    changed = false;
    const consider = (name, value) => {
      if (!name || flowing.has(name) || !value) return;
      for (const idName of mentionsOf(value).names) {
        if (flowing.has(idName)) { flowing.add(name); changed = true; return; }
      }
    };
    walkExpression(body, (node) => {
      if (node.type === 'VariableDeclarationStatement') {
        if (node.initialValue) {
          for (const declaration of node.declarations || []) {
            if (declaration && declaration.name) consider(declaration.name, node.initialValue);
          }
        }
        for (const declaration of node.declarations || []) {
          if (declaration && declaration.name) consider(declaration.name, declaration.initialValue);
        }
        return;
      }
      if (node.type === 'AssignmentExpression' && node.operator === '='
        && node.left && node.left.type === 'Identifier') {
        consider(node.left.name, node.right);
      }
    });
  }
  return flowing;
}

// Does this struct literal flow to a return — is it
// inside a return argument, is it the initializer (or
// part of it) of a flowing variable, or is it an
// argument of an `abi.encode` call that sits inside a
// return argument or a flowing variable's initializer?
function literalFlows(literal, body, flowing) {
  let flows = false;
  const returnArgs = [];
  walkExpression(body, (node) => {
    if (node.type === 'ReturnStatement' && node.argument) returnArgs.push(node.argument);
  });
  for (const arg of returnArgs) {
    if (subtreeContains(arg, literal)) { flows = true; break; }
  }
  if (flows) return true;
  walkExpression(body, (node) => {
    if (flows) return;
    if (node.type === 'VariableDeclarationStatement') {
      const check = (name, value) => {
        if (!name || !flowing.has(name) || !value) return;
        if (subtreeContains(value, literal)) flows = true;
      };
      if (node.initialValue) {
        for (const declaration of node.declarations || []) {
          if (declaration && declaration.name) check(declaration.name, node.initialValue);
        }
      }
      for (const declaration of node.declarations || []) {
        if (declaration && declaration.name) check(declaration.name, declaration.initialValue);
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier' && flowing.has(node.left.name)) {
      if (subtreeContains(node.right, literal)) flows = true;
    }
  });
  if (flows) return true;
  // An encode call carrying the literal, inside a
  // return argument or a flowing initializer.
  let carried = false;
  walkExpression(body, (node) => {
    if (carried) return;
    if (!isAbiEncodeCall(node)) return;
    for (const arg of node.arguments || []) {
      if (subtreeContains(arg, literal)) { carried = true; return; }
    }
  });
  if (!carried) return false;
  let encodeFlows = false;
  walkExpression(body, (node) => {
    if (encodeFlows) return;
    if (node.type === 'ReturnStatement' && node.argument) {
      walkExpression(node.argument, (inner) => {
        if (isAbiEncodeCall(inner)) {
          for (const arg of inner.arguments || []) {
            if (subtreeContains(arg, literal)) encodeFlows = true;
          }
        }
      });
      return;
    }
    if (node.type === 'VariableDeclarationStatement') {
      const check = (name, value) => {
        if (!name || !flowing.has(name) || !value) return;
        walkExpression(value, (inner) => {
          if (isAbiEncodeCall(inner)) {
            for (const arg of inner.arguments || []) {
              if (subtreeContains(arg, literal)) encodeFlows = true;
            }
          }
        });
      };
      if (node.initialValue) {
        for (const declaration of node.declarations || []) {
          if (declaration && declaration.name) check(declaration.name, node.initialValue);
        }
      }
      for (const declaration of node.declarations || []) {
        if (declaration && declaration.name) check(declaration.name, declaration.initialValue);
      }
    }
  });
  return encodeFlows;
}

// The source text of a fee value: the member chain
// (`input.usdcFee`), a bare name (`fee`), or, for a
// call-wrapped value (`_toUint64(input.usdcFee)`), the
// source of its first argument that carries one.
function sourceText(value) {
  if (!value || typeof value !== 'object') return null;
  const chain = renderChain(value);
  if (chain) return chain;
  if (value.type === 'CallExpression') {
    for (const arg of value.arguments || []) {
      const inner = sourceText(arg);
      if (inner) return inner;
    }
    return null;
  }
  const mentions = mentionsOf(value);
  for (const chainText of mentions.chains) return chainText;
  for (const name of mentions.names) return name;
  return null;
}

// The aliases of a fee source in this body: locals
// assigned from the source (`uint64 fee =
// input.usdcFee`), by declaration or assignment. The
// source keys for the bound check are the source text
// itself plus every alias name.
function feeAliases(body, source) {
  const aliases = new Set();
  if (!body || !source) return aliases;
  const keys = new Set([source]);
  const consider = (name, value) => {
    if (!name || aliases.has(name) || !value) return;
    if (mentionsFeeSource(value, keys)) aliases.add(name);
  };
  walkExpression(body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      if (node.initialValue) {
        for (const declaration of node.declarations || []) {
          if (declaration && declaration.name) consider(declaration.name, node.initialValue);
        }
      }
      for (const declaration of node.declarations || []) {
        if (declaration && declaration.name) consider(declaration.name, declaration.initialValue);
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier') {
      consider(node.left.name, node.right);
    }
  });
  return aliases;
}

// Is this fee candidate bounded in the builder — by a
// cap comparison on its source (or an alias) in the
// builder body, or by a one-hop helper call on the
// source whose body caps its own parameter at the same
// position? A helper that caps by width
// (`_toUint64(x)`: `if (value > type(uint64).max)
// revert ...`) counts as a bound.
function isBound(builderFn, candidate, functionsByName) {
  const keys = new Set([candidate.source]);
  for (const alias of feeAliases(builderFn.body, candidate.source)) keys.add(alias);
  // The cap check takes one key at a time: a require
  // on the alias caps the fee as surely as a require
  // on the source itself.
  for (const key of keys) {
    if (isCappedInBody(builderFn.body, key)) return true;
  }
  // One-hop helper calls on the fee source.
  let bound = false;
  walkExpression(builderFn.body, (node) => {
    if (bound) return;
    if (node.type !== 'CallExpression') return;
    if (!node.callee || node.callee.type !== 'Identifier') return;
    const callee = functionsByName.get(node.callee.name);
    if (!callee || !callee.body || callee.name === builderFn.name) return;
    for (let i = 0; i < (node.arguments || []).length; i += 1) {
      if (!mentionsFeeSource(node.arguments[i], keys)) continue;
      const param = (callee.params || [])[i];
      if (!param || !param.name) continue;
      if (isCappedInBody(callee.body, param.name)) { bound = true; return; }
    }
  });
  return bound;
}

// Is this call a signing call — a bare `ecrecover`, a
// member call to `toEthSignedMessageHash` /
// `toTypedDataHash` / `isValidSignatureNow` (any
// receiver), or `ECDSA.recover`?
function isSigningCall(node) {
  if (!node || node.type !== 'CallExpression' || !node.callee) return false;
  if (node.callee.type === 'Identifier') {
    return node.callee.name === 'ecrecover';
  }
  if (node.callee.type === 'MemberExpression' && !node.callee.computed
    && node.callee.property && node.callee.property.type === 'Identifier') {
    if (SIGNING_MEMBER_CALLS.has(node.callee.property.name)) return true;
    if (node.callee.property.name === 'recover'
      && node.callee.object && node.callee.object.type === 'Identifier'
      && node.callee.object.name === 'ECDSA') return true;
  }
  return false;
}

// The signing function of this contract, or null: a
// function named `hashesToSign` / `hashToSign`, or a
// function whose body holds a signing call. The first
// match in definition order is reported.
function signingFunction(contract) {
  for (const fn of contract.functions || []) {
    if (!fn.name) continue;
    if (/hashesToSign/i.test(fn.name) || /hashToSign/i.test(fn.name)) return fn.name;
    if (!fn.body) continue;
    let signs = false;
    walkExpression(fn.body, (node) => {
      if (signs) return;
      if (isSigningCall(node)) signs = true;
    });
    if (signs) return fn.name;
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

// The fee candidates of one builder function: struct
// literals that flow to a return, with a fee-named
// property (or a fee-named value) whose value comes
// from a parameter or a decoded input — plus
// `abi.encode` arguments that flow to a return and
// carry a fee-named, parameter-derived value directly
// (a literal argument or a variable holding a struct
// literal is covered by the literal path, not this
// one). Each candidate carries the line of the struct
// literal (or the encode call) it was read from.
function feeCandidates(builderFn, functionsByName) {
  const candidates = [];
  if (!builderFn.body) return candidates;
  const paramNames = (builderFn.params || []).map((param) => param.name).filter(Boolean);
  const derived = derivedLocals(builderFn.body, paramNames);
  const flowing = flowVariables(builderFn.body);
  const seen = new Set();
  const addCandidate = (field, source, value, line, column) => {
    const key = `${field}:${source}:${line}`;
    if (seen.has(key)) return;
    seen.add(key);
    candidates.push({ field, source, value, line, column });
  };

  // Struct literals that flow to a return.
  const literals = [];
  walkExpression(builderFn.body, (node) => {
    if (node.type === 'ObjectExpression') literals.push(node);
  });
  for (const literal of literals) {
    if (!literalFlows(literal, builderFn.body, flowing)) continue;
    for (const property of literal.properties || []) {
      const names = feeNamesIn(property.value);
      let isFee = FEE_PATTERN.test(property.key || '');
      if (!isFee) {
        for (const name of names) {
          if (FEE_PATTERN.test(name)) { isFee = true; break; }
        }
      }
      if (!isFee) continue;
      if (!isParamDerived(property.value, derived)) continue;
      const source = sourceText(property.value) || property.key;
      addCandidate(property.key, source, property.value, literal.line, literal.column);
    }
  }

  // Encode arguments that flow to a return. A return
  // argument, or a flowing variable's initializer, that
  // holds an encode call.
  const encodeCalls = [];
  walkExpression(builderFn.body, (node) => {
    if (isAbiEncodeCall(node)) encodeCalls.push(node);
  });
  const structVars = new Set();
  walkExpression(builderFn.body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      const check = (name, value) => {
        if (!name || !value) return;
        let holds = false;
        walkExpression(value, (inner) => {
          if (inner.type === 'ObjectExpression') holds = true;
        });
        if (holds) structVars.add(name);
      };
      if (node.initialValue) {
        for (const declaration of node.declarations || []) {
          if (declaration && declaration.name) check(declaration.name, node.initialValue);
        }
      }
      for (const declaration of node.declarations || []) {
        if (declaration && declaration.name) check(declaration.name, declaration.initialValue);
      }
    }
  });
  for (const encode of encodeCalls) {
    let flows = false;
    walkExpression(builderFn.body, (node) => {
      if (flows) return;
      if (node.type === 'ReturnStatement' && node.argument && subtreeContains(node.argument, encode)) {
        flows = true;
      }
    });
    if (!flows) {
      walkExpression(builderFn.body, (node) => {
        if (flows) return;
        if (node.type === 'VariableDeclarationStatement') {
          const check = (name, value) => {
            if (!name || !flowing.has(name) || !value) return;
            if (subtreeContains(value, encode)) flows = true;
          };
          if (node.initialValue) {
            for (const declaration of node.declarations || []) {
              if (declaration && declaration.name) check(declaration.name, node.initialValue);
            }
          }
          for (const declaration of node.declarations || []) {
            if (declaration && declaration.name) check(declaration.name, declaration.initialValue);
          }
        }
      });
    }
    if (!flows) continue;
    for (const arg of encode.arguments || []) {
      if (!arg || typeof arg !== 'object') continue;
      if (arg.type === 'ObjectExpression') continue;
      if (arg.type === 'Identifier' && structVars.has(arg.name)) continue;
      const names = feeNamesIn(arg);
      let isFee = false;
      for (const name of names) {
        if (FEE_PATTERN.test(name)) { isFee = true; break; }
      }
      if (!isFee) continue;
      if (!isParamDerived(arg, derived)) continue;
      const source = sourceText(arg);
      if (!source) continue;
      const field = source.split('.').pop();
      addCandidate(field, source, arg, encode.line, encode.column);
    }
  }
  return candidates;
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
    const signing = signingFunction(contract);
    if (!signing) continue;
    for (const builder of functions) {
      if (!builder.body || !builder.name) continue;
      const candidates = feeCandidates(builder, functionsByName);
      if (candidates.length === 0) continue;
      // Signed entries: external/public functions that
      // call this builder (one hop, same contract). A
      // builder that is itself external/public counts
      // as its own entry.
      const entries = [];
      for (const entry of functions) {
        if (!entry.body || !entry.name) continue;
        if (entry.name === builder.name) continue;
        if (entry.visibility !== 'external' && entry.visibility !== 'public') continue;
        if (internalCalls(entry.body).some((call) => call.name === builder.name)) {
          entries.push(entry);
        }
      }
      if (entries.length === 0
        && (builder.visibility === 'external' || builder.visibility === 'public')) {
        entries.push(builder);
      }
      if (entries.length === 0) continue;
      for (const entry of entries) {
        for (const candidate of candidates) {
          if (isBound(builder, candidate, functionsByName)) continue;
          // One finding per (entry, builder, fee
          // field): the same field through two entries
          // reports once per entry, never twice per
          // entry.
          if (findings.some((finding) => (
            finding.evidence
            && finding.evidence[0]
            && finding.evidence[0].entry === entry.name
            && finding.evidence[0].builder === builder.name
            && finding.evidence[0].feeField === candidate.field
          ))) continue;
          findings.push(makeFinding({
            entry,
            builder: {
              name: builder.name,
              literalLine: candidate.line,
              literalColumn: candidate.column,
            },
            field: candidate.field,
            source: candidate.source,
            contractName: contract.name,
            signingFunction: signing,
          }));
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
// the fee-cap analysis instead.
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
function solidityFeeCapDetector(input, defaults) {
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

module.exports = solidityFeeCapDetector;
module.exports.solidityFeeCapDetector = solidityFeeCapDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
