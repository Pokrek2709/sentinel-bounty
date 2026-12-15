// Solidity no-op verifier detector (round 240): flags a
// verify / validate / check function that accepts its
// evidence without ever checking it — an empty body
// (the Across SP1AutoVerifier.verifyProof shape, corpus
// label across-d-01), a constant `return true`, a check
// whose result is computed and discarded, or a body
// whose only statements emit / record / gate on access
// while the proof, signature, or root parameter is
// never examined. Callers treat "did not revert" (void)
// or `true` (bool) as "proof valid", so a no-op verifier
// silently removes the authentication the caller thinks
// it has: anyone can present any proof.
// CWE-347 (Improper Verification of Cryptographic
// Signature): the verification step exists in name and
// interface but performs no verification. See
// docs/detection-solidity-noop-verifier-v1.md.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset AST
// from sol-parser.js, NOT on the JavaScript taint
// engine. The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// expression walker + renderer in sol-guards.js.
//
// The rule is syntactic and local, per function:
//   1. Candidate: the function name carries a
//      verify / validate / check / valid camel-or-
//      underscore segment, it has a body (interface and
//      abstract declarations are not implementations),
//      and it takes at least one parameter (the evidence
//      it is supposed to examine) or its name names the
//      evidence (proof / signature / attestation).
//   2. Success must be reachable: a void verifier
//      succeeds by falling through, so only an
//      unconditional top-level revert makes it
//      fail-closed; a bool verifier succeeds only via
//      `return true`, a non-constant return, or a
//      true / non-constant assignment to a named bool
//      return — an empty bool body returns the default
//      false and is fail-closed, not a no-op success.
//   3. No effective check may be present. Effective
//      checks, each proven from the body itself:
//      a require / assert whose non-tautological
//      argument mentions an evidence parameter, a local
//      derived from one, or a call; an if on such a
//      test whose branch returns or reverts; a return
//      (or named-return assignment) of such an
//      expression; a bare delegation call to a
//      verify / validate / check / assert callee
//      (void verifiers signal failure by reverting);
//      a same-contract modifier whose name is
//      verification-shaped AND whose body gates with
//      require / if-revert. Assembly is unmodelled and
//      never flagged (the subset AST cannot read it).
//
// Exemption is fail-closed only, never by shape: a
// reassuring name (MockVerifier, AutoVerifier), a
// comment claiming the caller checked, an onlyOwner
// modifier, `require(true)`, a hash computed and
// discarded, an emitted Verified event, and a check
// result assigned to a local that is then ignored all
// stay flagged — each is pinned by a dangerous-twin
// test. A deliberate mock or test double will be
// flagged; whether the deployment context makes that
// a false positive is the reviewer's call, exactly as
// with the SP1AutoVerifier deployment caveat in the
// corpus label. One finding per no-op verifier.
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

const DETECTOR_NAME = 'solidity-noop-verifier';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

const VERIFY_SEGMENTS = new Set(['verify', 'verified', 'validate', 'check', 'valid']);
const EVIDENCE_SEGMENTS = new Set([
  'proof', 'proofs', 'sig', 'signature', 'signatures', 'root', 'hash',
  'digest', 'message', 'data', 'public', 'values', 'vk', 'verifying',
  'key', 'attestation', 'claim', 'merkle', 'leaf', 'leaves', 'header',
  'payload', 'input', 'inputs', 'witness', 'certificate', 'auth',
]);
const NAME_EVIDENCE_SEGMENTS = new Set(['proof', 'signature', 'attestation', 'merkle']);
// Builtins that compute a value and never revert on bad
// evidence: calling one and discarding the result
// verifies nothing.
const NON_REVERTING_BUILTINS = new Set([
  'ecrecover', 'keccak256', 'sha256', 'ripemd160', 'addmod', 'mulmod',
  'blockhash', 'gasleft',
]);
// Type-cast callees: `address(x)` / `bytes32(x)` in a
// require argument is not a verification call.
const CAST_CALLEES = new Set([
  'address', 'bytes32', 'bytes', 'uint256', 'uint', 'int256', 'bool',
  'payable', 'string',
]);

// --- findings ------------------------------------------------------------

const IMPACT = 'Callers treat a non-reverting void verifier, or a true bool verifier, as proof that the presented proof, signature, or root is valid. A verifier that never examines its evidence accepts every forgery: forged proofs, invalid signatures, and fabricated roots all pass, and every asset or state transition gated on this check is reachable by anyone who can call the gated entry point.';
const REMEDIATION = 'Actually verify the evidence before signalling success: check the proof or signature against the expected key, root, or signer and revert (void) or return false (bool) on any mismatch — for example require(ecrecover(digest, v, r, s) == signer), if (!MerkleProof.verify(proof, root, leaf)) revert, or delegate to a real verifier and propagate its result. If this is a deliberate mock or test double, keep it out of production deployments and document that any production wiring of it removes the authentication entirely.';

function makeFinding({ fn, contractName, kind, evidenceParams }) {
  const line = fn.line;
  const column = fn.column;
  const where = `line ${line}, column ${column}`;
  const evidence = evidenceParams.length > 0 ? evidenceParams.join(', ') : 'its evidence parameter';
  const notes = `function ${fn.name} in contract ${contractName} signals verification success (${kind}) without an effective check of ${evidence}`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, fn.name, line, column, kind),
    title: `No-op verifier ${fn.name} accepts evidence unchecked`,
    vulnerability_type: 'no-op verifier',
    description: `Function ${fn.name} in contract ${contractName} is a verifier by name and interface but never effectively checks ${evidence} (${kind}) — any proof or signature presented to it is accepted.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-347',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-noop-verifier --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${fn.name} at ${where}.`,
      'Verify out of band whether this contract is a deliberate mock/test double or is wired into a production path — a production wiring makes the finding a live authentication bypass, and the detector cannot prove deployment context statically.',
    ],
    proof_of_concept: `Matched ${fn.name} at ${where}: verifier success reachable with no effective evidence check (${kind})`,
    evidence: [{
      type: 'ast-expression',
      kind,
      function: fn.name,
      contract: contractName,
      line,
      column,
      source: fn.name,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- name helpers --------------------------------------------------------

function nameSegments(name) {
  if (!name) return [];
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1_$2')
    .split('_')
    .filter(Boolean)
    .map((segment) => segment.toLowerCase());
}

function isVerifierName(name) {
  return nameSegments(name).some((segment) => VERIFY_SEGMENTS.has(segment));
}

function isEvidenceParam(param) {
  if (!param) return false;
  // An unnamed parameter cannot be referenced by the
  // body at all (outside assembly): whatever evidence
  // it carries is ignored by construction.
  if (!param.name) return true;
  return nameSegments(param.name).some((segment) => EVIDENCE_SEGMENTS.has(segment));
}

// --- expression helpers --------------------------------------------------

function isLiteral(node, value) {
  return !!node && node.type === 'Literal' && String(node.value) === value;
}

// A require argument that cannot fail: literal true, a
// constant comparison, `x == x`, or `x >= 0` (unsigned
// values are never negative). Anything else that
// mentions a name or a call can fail.
function isTautology(node) {
  if (!node) return true;
  if (isLiteral(node, 'true')) return true;
  if (node.type === 'BinaryExpression') {
    if (node.operator === '==' && renderExpression(node.left) === renderExpression(node.right)) return true;
    if (node.operator === '>=' && isLiteral(node.right, '0')) return true;
    if (node.operator === '<=' && isLiteral(node.left, '0')) return true;
  }
  let mentionsNameOrCall = false;
  walkExpression(node, (current) => {
    if (current.type === 'Identifier' || current.type === 'CallExpression') mentionsNameOrCall = true;
  });
  return !mentionsNameOrCall;
}

// Does this expression examine evidence: mention an
// evidence parameter or a local derived from one, or
// contain a non-cast call (ecrecover, a library verify,
// a stored-root lookup through a call, ...)?
function examinesEvidence(node, evidenceNames) {
  if (!node) return false;
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type === 'Identifier' && evidenceNames.has(current.name)) found = true;
    if (current.type === 'CallExpression') {
      const name = callName(current);
      if (name && !CAST_CALLEES.has(name) && name !== 'require' && name !== 'assert') found = true;
    }
  });
  return found;
}

function branchReturnsOrReverts(node) {
  if (!node) return false;
  let found = false;
  walkExpression(node, (current) => {
    if (current.type === 'ReturnStatement' || current.type === 'RevertStatement') found = true;
    if (current.type === 'CallExpression' && callName(current) === 'revert') found = true;
  });
  return found;
}

function isRevertStatement(statement) {
  if (!statement) return false;
  if (statement.type === 'RevertStatement') return true;
  return statement.type === 'ExpressionStatement'
    && statement.expression
    && statement.expression.type === 'CallExpression'
    && callName(statement.expression) === 'revert';
}

// --- analysis ------------------------------------------------------------

function analyzeFunction(fn, contract) {
  if (!fn.body || !fn.name || !isVerifierName(fn.name)) return null;
  const params = fn.params || [];
  const nameHasEvidence = nameSegments(fn.name).some((s) => NAME_EVIDENCE_SEGMENTS.has(s));
  if (params.length === 0 && !nameHasEvidence) return null;

  const evidenceParams = params.filter(isEvidenceParam);
  const returnParams = fn.returnParams || [];
  const boolReturnNames = new Set(
    returnParams.filter((p) => p.type === 'bool' && p.name).map((p) => p.name),
  );
  const returnsBool = returnParams.some((p) => p.type === 'bool');
  const topLevel = (fn.body.body || []);

  // Collect every node once.
  const nodes = [];
  walkExpression(fn.body, (node) => nodes.push(node));
  if (nodes.some((node) => node.type === 'AssemblyStatement')) return null;

  // Locals derived from evidence or a call result: a
  // later require / if / return mentioning one examines
  // the evidence indirectly. Iterate to a fixpoint so
  // chains (digest -> signer -> ok) bind. Any named
  // parameter counts as examinable evidence: the
  // candidate gate already required a verifier name,
  // and a check on a short-named parameter (`p.length`)
  // is a real check. Access-only requires mention no
  // parameter and stay ineffective.
  const derived = new Set(params.map((p) => p.name).filter(Boolean));
  let grew = true;
  while (grew) {
    grew = false;
    for (const node of nodes) {
      const bind = (name, value) => {
        if (name && !derived.has(name) && value && examinesEvidence(value, derived)) {
          derived.add(name);
          grew = true;
        }
      };
      if (node.type === 'VariableDeclarationStatement') {
        if (node.initialValue) {
          for (const d of node.declarations || []) bind(d && d.name, node.initialValue);
        }
        for (const d of node.declarations || []) {
          if (d && d.name && d.initialValue) bind(d.name, d.initialValue);
        }
      }
      if (node.type === 'AssignmentExpression' && node.operator === '='
        && node.left && node.left.type === 'Identifier') {
        bind(node.left.name, node.right);
      }
    }
  }

  // A named bool return unconditionally overwritten with
  // literal true at top level: assignments to it prove
  // nothing (the check result is discarded by overwrite).
  const overwrittenTrue = new Set();
  for (const statement of topLevel) {
    walkExpression(statement, (node) => {
      if (node.type === 'AssignmentExpression' && node.operator === '='
        && node.left && node.left.type === 'Identifier'
        && boolReturnNames.has(node.left.name) && isLiteral(node.right, 'true')) {
        overwrittenTrue.add(node.left.name);
      }
    });
  }

  let effective = false;
  let discarded = false;
  let constantTrue = false;
  let successPossible = false;

  for (const node of nodes) {
    if (node.type === 'CallExpression') {
      const name = callName(node);
      if ((name === 'require' || name === 'assert')) {
        const arg = (node.arguments || [])[0];
        if (arg && !isTautology(arg) && examinesEvidence(arg, derived)) effective = true;
      }
    }
    if (node.type === 'IfStatement') {
      if (node.test && !isTautology(node.test) && examinesEvidence(node.test, derived)
        && (branchReturnsOrReverts(node.consequent) || branchReturnsOrReverts(node.alternate))) {
        effective = true;
      }
    }
    if (node.type === 'TryStatement') effective = true;
    if (node.type === 'ReturnStatement') {
      const arg = node.argument;
      if (isLiteral(arg, 'true')) {
        constantTrue = true;
        successPossible = true;
      } else if (arg && !isLiteral(arg, 'false')) {
        successPossible = true;
        if (examinesEvidence(arg, derived)) effective = true;
      }
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier'
      && boolReturnNames.has(node.left.name)) {
      if (isLiteral(node.right, 'true')) {
        constantTrue = true;
        successPossible = true;
      } else if (node.right && !isLiteral(node.right, 'false')) {
        successPossible = true;
        if (!overwrittenTrue.has(node.left.name) && examinesEvidence(node.right, derived)) {
          effective = true;
        }
      }
    }
    // Bare statement calls: a delegation to a
    // verify-shaped callee signals failure by reverting
    // (the void-verifier convention) and is effective;
    // a discarded non-reverting builtin (ecrecover,
    // keccak256, ...) verifies nothing.
    if (node.type === 'ExpressionStatement' && node.expression
      && node.expression.type === 'CallExpression') {
      const name = callName(node.expression);
      if (name && NON_REVERTING_BUILTINS.has(name)) discarded = true;
      if (name && isVerifierName(name)) effective = true;
    }
    // A check result bound to a local that no effective
    // position ever reads is discarded. (If it were
    // read by a require / if / return above, `effective`
    // would already be set through `derived`.)
    if (node.type === 'VariableDeclarationStatement') {
      const values = [];
      if (node.initialValue) values.push(node.initialValue);
      for (const d of node.declarations || []) {
        if (d && d.initialValue) values.push(d.initialValue);
      }
      for (const value of values) {
        let hasCall = false;
        walkExpression(value, (current) => {
          if (current.type === 'CallExpression' && !CAST_CALLEES.has(callName(current))) hasCall = true;
        });
        if (hasCall && examinesEvidence(value, derived)) discarded = true;
      }
    }
  }

  // Same-contract verification modifier: name alone is
  // not proof and a gating body alone is not proof
  // (onlyOwner gates too) — both together are.
  for (const modifierName of fn.modifiers || []) {
    if (!isVerifierName(modifierName)) continue;
    const definition = (contract.modifiers || []).find((m) => m.name === modifierName);
    if (!definition || !definition.body) continue;
    let gates = false;
    walkExpression(definition.body, (node) => {
      if (node.type === 'CallExpression'
        && (callName(node) === 'require' || callName(node) === 'assert')) gates = true;
      if (node.type === 'IfStatement' && branchReturnsOrReverts(node.consequent)) gates = true;
    });
    if (gates) effective = true;
  }

  if (effective) return null;

  if (!returnsBool) {
    // Void: success by falling through unless an
    // unconditional top-level revert makes every call
    // fail closed.
    if (topLevel.some(isRevertStatement)) return null;
    successPossible = true;
  }
  if (!successPossible) return null;

  const meaningful = topLevel.filter((s) => s.type !== 'EmitStatement');
  let kind = 'no-effective-check';
  if (meaningful.length === 0) kind = 'empty-body';
  else if (discarded) kind = 'discarded-result';
  else if (constantTrue) kind = 'constant-true';

  return {
    kind,
    evidenceParams: evidenceParams.map((p) => p.name || `<unnamed ${p.type}>`),
  };
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const findings = [];
  for (const contract of contracts) {
    for (const fn of contract.functions || []) {
      const site = analyzeFunction(fn, contract);
      if (site) {
        findings.push(makeFinding({
          fn,
          contractName: contract.name,
          kind: site.kind,
          evidenceParams: site.evidenceParams,
        }));
      }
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

function solidityNoopVerifierDetector(input, defaults) {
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

module.exports = solidityNoopVerifierDetector;
module.exports.solidityNoopVerifierDetector = solidityNoopVerifierDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
