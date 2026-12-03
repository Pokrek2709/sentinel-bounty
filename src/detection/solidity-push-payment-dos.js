// Solidity push-payment DoS detector (round 182, G-22):
// flags a `.transfer(...)` in a payable function to a
// stored address that ANY caller can become — a state
// variable assigned from `msg.sender` in a non-constructor
// entry function with no access control. The King shape:
// `receive()` pays the previous king with
// `payable(king).transfer(msg.value)` and then sets
// `king = msg.sender`, so the next caller becomes king —
// and a caller that is a contract whose fallback reverts
// makes the transfer revert, which reverts the whole
// `receive()`, so no one can ever become king again and
// the game (and the prize) is locked. The flaw is the
// combination: a push payment with revert-on-failure
// semantics to a recipient the attacker chooses by
// calling the function.
// CWE-400 (Uncontrolled Resource Consumption): the
// reverting recipient consumes the transaction's
// progress — every later call fails — until the contract
// is unusable. Not CWE-362 (reentrancy): no re-entry
// happens; the denial comes from the failed push, not
// from a re-entered call. See
// docs/detection-solidity-push-payment-dos-v1.md for the
// full reasoning.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset AST
// from sol-parser.js, NOT on the JavaScript taint engine.
// The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// expression walker + renderer + guard check in
// sol-guards.js — all language-neutral.
//
// The rule is syntactic and local, in two steps per
// contract:
//   1. A stored address is attacker-becomeable when
//      some non-constructor entry function (external or
//      public) that is NOT restricted to specific
//      callers assigns it from `msg.sender` — `king =
//      msg.sender`, or `king = payable(msg.sender)`.
//      "Restricted" is disjunction-aware (see
//      `isRestricted` below): a require that passes
//      for any caller who satisfies EITHER disjunct
//      does not restrict, so `require(msg.value >=
//      prize || msg.sender == owner)` — anyone who
//      pays enough passes — leaves the function
//      unrestricted, while `require(msg.sender ==
//      owner)` restricts it to the owner. The
//      constructor does not count: the deployer sets
//      the first holder, and only the deployer can be
//      it. Only address-typed state variables are
//      considered.
//   2. A `.transfer(...)` in a payable function
//      (`mutability == 'payable'` — `receive` and
//      `fallback` included) that is itself unrestricted
//      and whose recipient, unwrapped through
//      `payable(...)` / `address(...)`, is an
//      attacker-becomeable variable is a finding. The
//      transfer's revert-on-failure semantics is what
//      bricks the function: the recipient's refusal is
//      the caller's failure.
//
// One finding per push-payment call site.
//
// NOT modeled (pinned by tests, see the doc):
// `.send(...)` — a failed `send` returns `false`
// instead of reverting, so it cannot brick the caller
// on its own (a `require(send(...))` shape is the same
// flaw with one more step, and is not flagged); a
// low-level `.call{value: ...}` — same revert-on-
// failure question, but only when the return value is
// required, which this detector does not track;
// a transfer to a recipient assigned from `msg.sender`
// only in the constructor (the deployer, not an
// attacker, chose it) or only in a restricted function
// (the owner chose it); a transfer in a restricted
// function (only the restricted caller can trigger it,
// so an attacker cannot brick it); a transfer to
// `msg.sender` itself (paying the caller back cannot be
// bricked by a third party — the caller chose to be the
// recipient); a transfer in a non-payable function
// (no ETH enters, so no new king is crowned by the
// call); a recipient settable through a multi-step
// flow the detector cannot see (a two-call claim
// pattern — cross-function becomeability is not
// tracked); a modifier that delegates to a guarded
// internal check (`onlyGovernor` calling
// `_onlyGovernor()`) — the restriction check reads the
// modifier NAME against the allow-list, not the
// modifier body, so a delegated guard is treated as no
// guard (the access-control detector resolves those;
// this detector does not).
// A finding here is a candidate for manual review — the
// same posture as every detector in this repo: a precise,
// evidence-backed signal, not a verdict. A game whose
// king can only be a contract that accepts ETH (an
// allow-list the detector cannot see) is still flagged —
// the detector cannot prove the allow-list exists.
'use strict';

const parseSolidity = require('./sol-parser.js');
const { SolParseError } = require('./sol-parser.js');
const {
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./taint-engine.js');
const { normalizeRawFinding } = require('./normalized-record.js');
const {
  walkExpression,
  renderExpression,
  callName,
  isMsgSender,
  ACCESS_MODIFIERS,
  ROLE_CALLS,
} = require('./sol-guards.js');

const DETECTOR_NAME = 'solidity-push-payment-dos';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// --- findings ------------------------------------------------------------

const IMPACT = 'The recipient of this push payment is an address any caller can become, and `.transfer` reverts when the recipient refuses the ETH. A caller that is a contract with a reverting fallback makes the transfer revert, which reverts the whole payable function — no one can call it again, and the funds or the game state behind it are locked. One transaction from one attacker bricks the function for every later user.';
const REMEDIATION = 'Do not push ETH to a recipient the caller can become with revert-on-failure semantics. Pull instead: record the payout and let the recipient withdraw it (`withdraw` pattern), so a refusing recipient blocks only its own payout. If the push must stay, pay with a low-level `call` whose return value is checked without reverting the whole transaction, and record the failure for a later retry — or restrict who can become the recipient (an allow-list of contracts that accept ETH).';

function makeFinding({ call, functionName, contractName, recipient }) {
  const line = call.line;
  const column = call.column;
  const where = `line ${line}, column ${column}`;
  const notes = `function ${functionName} in contract ${contractName} pays ${recipient} with ${call.text} — ${recipient} is a stored address any caller can become`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, call.text, line, column, 'push-payment-dos'),
    title: `Push payment to attacker-becomeable address in ${functionName}`,
    vulnerability_type: 'push payment denial of service',
    description: `Function ${functionName} in contract ${contractName} pushes ETH with ${call.text} to ${recipient}, a stored address any caller can become by calling the contract — a recipient that refuses the ETH reverts the whole call and locks the function.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'medium',
    cwe_id: 'CWE-400',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-push-payment-dos --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${call.text} at ${where}.`,
      'Verify out of band whether an arbitrary caller can actually become the recipient and refuse the payment — an allow-list of accepting contracts, or a recipient that is settable only by an owner, makes the finding a false positive, and the detector cannot prove either statically.',
    ],
    proof_of_concept: `Matched ${call.text} at ${where}: push payment to attacker-becomeable ${recipient}`,
    evidence: [{
      type: 'ast-expression',
      kind: 'push-payment-dos',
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

// --- analysis ------------------------------------------------------------

// Unwrap `address(x)` / `payable(x)` conversions to the
// converted expression — the recipient of
// `payable(king).transfer(...)` is `king`.
function unwrapConversion(node) {
  let current = node;
  while (current && current.type === 'CallExpression'
    && current.callee && current.callee.type === 'Identifier'
    && (current.callee.name === 'address' || current.callee.name === 'payable')
    && (current.arguments || []).length === 1) {
    current = current.arguments[0];
  }
  return current;
}

// The root identifier name of an expression (`a` for
// `a.b.c`, `a[0]`, `a`), or null when the expression
// has no identifier root. Same rule as sol-guards.js
// `rootIdentifierName` (not exported), re-stated here so
// this detector stays self-contained.
function rootName(node) {
  let current = unwrapConversion(node);
  while (current) {
    if (current.type === 'Identifier') return current.name;
    if (current.type === 'MemberExpression') { current = current.object; continue; }
    return null;
  }
  return null;
}

// Is this expression exactly `msg.sender`, optionally
// wrapped in `payable(...)`?
function isMsgSenderValue(node) {
  const unwrapped = unwrapConversion(node);
  return !!unwrapped && unwrapped.type === 'MemberExpression' && !unwrapped.computed
    && unwrapped.object && unwrapped.object.type === 'Identifier' && unwrapped.object.name === 'msg'
    && unwrapped.property && unwrapped.property.type === 'Identifier' && unwrapped.property.name === 'sender';
}

// Does this consequent revert — a `RevertStatement`, or
// a call named `revert` anywhere inside it?
function consequentReverts(node) {
  if (!node) return false;
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type === 'RevertStatement') found = true;
    if (current.type === 'CallExpression' && callName(current) === 'revert') found = true;
  });
  return found;
}

// Does passing this expression as a `require` argument
// require the caller to be a SPECIFIC sender —
// `msg.sender == owner`, a role call on `msg.sender`,
// or a conjunction / disjunction that forces one?
// A disjunction requires a specific sender only when
// EVERY disjunct does: `msg.sender == owner ||
// msg.value >= prize` passes for anyone who pays, so
// it does not restrict. A `!=` comparison never
// restricts: everyone except one address passes. A
// negation flips to the negative form below.
function requiresSpecificSenderPos(node) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'BinaryExpression') {
    if (node.operator === '==') {
      return isMsgSender(node.left) || isMsgSender(node.right);
    }
    if (node.operator === '!=') return false;
    if (node.operator === '&&') {
      return requiresSpecificSenderPos(node.left) || requiresSpecificSenderPos(node.right);
    }
    if (node.operator === '||') {
      return requiresSpecificSenderPos(node.left) && requiresSpecificSenderPos(node.right);
    }
    return false;
  }
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    return requiresSpecificSenderNeg(node.argument);
  }
  if (node.type === 'CallExpression') {
    const name = callName(node);
    if (name && ROLE_CALLS.has(name)) {
      return (node.arguments || []).some((arg) => isMsgSender(arg));
    }
    return false;
  }
  return false;
}

// Does FAILING this expression (an if-revert test)
// require the caller to be a SPECIFIC sender — the
// dual of the positive form: `msg.sender != owner`
// reverts unless the caller IS the owner, so the
// negative form restricts; `msg.sender == owner`
// reverts unless the caller is NOT the owner, so it
// does not. Conjunction and disjunction follow De
// Morgan: failing `A && B` requires failing A or
// failing B, failing `A || B` requires failing both.
function requiresSpecificSenderNeg(node) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'BinaryExpression') {
    if (node.operator === '!=') {
      return isMsgSender(node.left) || isMsgSender(node.right);
    }
    if (node.operator === '==') return false;
    if (node.operator === '&&') {
      return requiresSpecificSenderNeg(node.left) && requiresSpecificSenderNeg(node.right);
    }
    if (node.operator === '||') {
      return requiresSpecificSenderNeg(node.left) || requiresSpecificSenderNeg(node.right);
    }
    return false;
  }
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    return requiresSpecificSenderPos(node.argument);
  }
  return false;
}

// Is this function restricted to specific callers —
// an access-control modifier from the allow-list, a
// `require` whose argument requires a specific sender
// (disjunction-aware, see above), or an if-revert
// whose test, failing, requires one? A delegated
// modifier guard is NOT resolved (see the header).
function isRestricted(fn) {
  for (const modifier of fn.modifiers || []) {
    if (ACCESS_MODIFIERS.has(modifier)) return true;
  }
  if (!fn.body) return false;
  let restricted = false;
  walkExpression(fn.body, (node) => {
    if (restricted) return;
    if (node.type === 'CallExpression' && callName(node) === 'require') {
      if (requiresSpecificSenderPos((node.arguments || [])[0])) restricted = true;
      return;
    }
    if (node.type === 'IfStatement' && consequentReverts(node.consequent)) {
      if (requiresSpecificSenderNeg(node.test)) restricted = true;
    }
  });
  return restricted;
}

// The attacker-becomeable stored addresses of one
// contract: address-typed state variables assigned from
// `msg.sender` in a non-constructor entry function that
// is not restricted to specific callers.
function becomeableRecipients(contract) {
  const addressVars = new Set(
    (contract.stateVars || [])
      .filter((v) => typeof v.typeText === 'string' && v.typeText.includes('address'))
      .map((v) => v.name)
      .filter(Boolean),
  );
  if (addressVars.size === 0) return new Set();
  const becomeable = new Set();
  for (const fn of contract.functions || []) {
    if (fn.kind === 'constructor') continue;
    if (fn.visibility !== 'external' && fn.visibility !== 'public') continue;
    if (!fn.body) continue;
    if (isRestricted(fn)) continue;
    walkExpression(fn.body, (node) => {
      if (node.type !== 'AssignmentExpression' || node.operator !== '=') return;
      if (!node.left || node.left.type !== 'Identifier') return;
      if (!addressVars.has(node.left.name)) return;
      if (isMsgSenderValue(node.right)) becomeable.add(node.left.name);
    });
  }
  return becomeable;
}

// The push-payment sites in one payable function: a
// `.transfer(...)` whose recipient is attacker-becomeable,
// in a function that is itself unrestricted (only an
// unrestricted caller can trigger the brick).
function analyzeFunction(fn, becomeable) {
  if (!fn.body) return [];
  if (fn.mutability !== 'payable') return [];
  if (becomeable.size === 0) return [];
  if (isRestricted(fn)) return [];
  const sites = [];
  walkExpression(fn.body, (node) => {
    if (node.type !== 'CallExpression') return;
    if (callName(node) !== 'transfer') return;
    if (!node.callee || node.callee.type !== 'MemberExpression') return;
    const recipient = rootName(node.callee.object);
    if (!recipient || !becomeable.has(recipient)) return;
    sites.push({ node, recipient });
  });
  return sites.map(({ node, recipient }) => ({
    call: { text: renderExpression(node), line: node.line, column: node.column },
    recipient,
  }));
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const findings = [];
  for (const contract of contracts) {
    const becomeable = becomeableRecipients(contract);
    if (becomeable.size === 0) continue;
    for (const fn of contract.functions || []) {
      for (const site of analyzeFunction(fn, becomeable)) {
        findings.push(makeFinding({
          call: site.call,
          functionName: fn.name,
          contractName: contract.name,
          recipient: site.recipient,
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
// This envelope follows the reentrancy / access-control /
// rounding pattern (batch / single, content cap, finding
// cap, ids from the record, normalization through
// normalizeRawFinding) but it is its OWN function: those
// envelopes are specific to their detectors' analyses,
// and this detector's scanRecord parses Solidity and runs
// the push-payment analysis instead.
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
function solidityPushPaymentDosDetector(input, defaults) {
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

module.exports = solidityPushPaymentDosDetector;
module.exports.solidityPushPaymentDosDetector = solidityPushPaymentDosDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
