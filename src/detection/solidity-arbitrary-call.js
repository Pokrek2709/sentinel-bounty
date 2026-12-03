// Solidity arbitrary-call detector (round 182, G-22):
// flags an external call whose target address AND calldata
// are both caller-chosen — function parameters (or locals
// derived from them) — in a function with no access
// control. The caller picks the callee and the bytes the
// callee runs, so the contract executes arbitrary code in
// its own context: a flash-loan pool that lets the borrower
// choose the target (`target.functionCall(data)`, the
// Truster shape) hands the pool's funds to any call the
// borrower spells out, and a timelock whose `execute`
// forwards caller-supplied arrays (`targets[i]
// .functionCallWithValue(dataElements[i], values[i])`,
// the Climber shape) lets anyone run any operation without
// waiting for the schedule.
// CWE-470 (Use of Externally-Controlled Input to Select
// Classes or Code): the caller-controlled input selects
// the code that runs. Not CWE-862 (Missing Authorization):
// the missing guard is the enabler, but the flaw the
// detector names is the attacker-selected call itself —
// the same call with a guard is a different finding class.
// See docs/detection-solidity-arbitrary-call-v1.md for the
// full reasoning.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset AST
// from sol-parser.js, NOT on the JavaScript taint engine.
// The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), the
// expression walker + renderer + guard check in
// sol-guards.js — all language-neutral.
//
// The rule is syntactic and local, in three steps per
// function:
//   1. The function must be an entry point — an
//      external or public `function` (constructors,
//      receive, and fallback take no parameters, so no
//      caller-chosen target can reach them; internal
//      functions are reachable only through entries, so
//      flagging them would blame the wrong function).
//   2. The function must be unguarded — `hasAccessControl`
//      from sol-guards.js (modifier allow-list, delegated
//      modifier, require / if-revert sender check, role
//      call, auth-helper call) finds no guard. A
//      reentrancy guard alone (`nonReentrant`) is NOT a
//      guard: it stops re-entry, not a first call by an
//      arbitrary caller.
//   3. A call site is an arbitrary call when its callee
//      is a member call (`call`, `delegatecall`,
//      `staticcall`, `functionCall`,
//      `functionCallWithValue`) whose target object and
//      first argument (the calldata) are both
//      caller-chosen: their root identifier is a function
//      parameter, or a local assigned from a parameter
//      (same derivation rule as the branch-chain guard's
//      `paramDerivedLocals`), unwrapped through
//      `address(...)` / `payable(...)` conversions.
//      `targets[i]` and `dataElements[i]` count — an
//      indexed parameter is still the parameter. A call
//      with no calldata argument, or calldata that is a
//      literal or a state variable, is not arbitrary: a
//      bare value transfer (`target.call{value: x}("")`)
//      moves funds but selects no code.
//
// One finding per arbitrary call site, only in unguarded
// entry functions.
//
// NOT modeled (pinned by tests, see the doc):
// a guarded arbitrary call (an `onlyOwner` executor is
// the intended shape — the guard, not the call, is the
// question, and the access-control detector judges the
// guard); a require whose sender check is one disjunct
// of an OR (`require(paid || msg.sender == owner)` —
// `hasAccessControl` treats any sender equality as a
// guard, so such a function is treated as guarded and
// stays silent even though any caller who pays reaches
// the call; the push-payment-dos detector's
// disjunction-aware check is the narrower form, not
// reused here); a call whose target comes from storage (a
// scheduled governance action executed after a delay —
// the SimpleGovernance shape — is authorized by the
// schedule, not by the caller at call time); a call to
// `address(this)` (a self-call, the Multicall shape —
// the target is the contract itself, not caller-chosen);
// a call whose calldata is a literal; a target that is
// `msg.sender` (calling the caller back with chosen data
// is a different flaw class — the caller is already the
// target, so no third party's code is selected);
// cross-function authorization (a guard in the caller
// does not protect this function — the detector reads
// the function's own guards only, the same posture as
// the access-control detector).
// A finding here is a candidate for manual review — the
// same posture as every detector in this repo: a precise,
// evidence-backed signal, not a verdict. A flash-loan
// pool whose borrower is a trusted contract is still
// flagged — the detector cannot prove who the borrower
// is.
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
  hasAccessControl,
} = require('./sol-guards.js');

const DETECTOR_NAME = 'solidity-arbitrary-call';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// Low-level and library call members whose first
// argument is the calldata to run at the target.
const ARBITRARY_CALLS = new Set([
  'call', 'delegatecall', 'staticcall',
  'functionCall', 'functionCallWithValue',
]);

// --- findings ------------------------------------------------------------

const IMPACT = 'The caller chooses both the contract to call and the bytes it runs, so the contract executes arbitrary code in its own context with its own funds and privileges. A flash-loan borrower can point the pool at a token transfer that empties it, and a timelock executor can point the timelock at an upgrade or a delay change that skips the schedule entirely — no exploit beyond one transaction is needed.';
const REMEDIATION = 'Do not let an arbitrary caller select the target and the calldata of an external call. Either gate the function with access control (an owner, a role, or a governance check the caller cannot satisfy), or remove the caller-chosen target: call a fixed, trusted contract, or execute only operations that were scheduled earlier and approved by an authorized proposer (target and calldata from storage, after the delay). If the function must forward calls for legitimate users, whitelist the targets the caller may pick.';

function makeFinding({ call, functionName, contractName }) {
  const line = call.line;
  const column = call.column;
  const where = `line ${line}, column ${column}`;
  const notes = `function ${functionName} in contract ${contractName} makes an unguarded external call at ${call.text} whose target and calldata are both caller-chosen`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, call.text, line, column, 'unguarded-arbitrary-call'),
    title: `Unguarded arbitrary call in ${functionName}`,
    vulnerability_type: 'unguarded arbitrary external call',
    description: `Function ${functionName} in contract ${contractName} has no access control and makes an external call (${call.text}) whose target address and calldata are both supplied by the caller — the caller selects the code that runs in the contract's context.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-470',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-arbitrary-call --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${call.text} at ${where}.`,
      'Verify out of band whether an arbitrary caller can actually reach the function — a guard in the calling function, or a target whitelist the detector cannot see, makes the finding a false positive, and the detector cannot prove either statically.',
    ],
    proof_of_concept: `Matched ${call.text} at ${where}: unguarded call with caller-chosen target and calldata`,
    evidence: [{
      type: 'ast-expression',
      kind: 'unguarded-arbitrary-call',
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
// converted expression — the target of
// `payable(king).transfer(...)` is `king`, and the target
// of `address(target).call(data)` is `target`.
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

// The locals in a body whose assignment mentions a
// parameter name AS A VALUE (a local derived from caller
// input). A parameter that appears ONLY as the index or
// key of a storage read does not derive the local: the
// parameter selects WHICH stored entry is read, but the
// value comes from storage — `GovernanceAction storage
// actionToExecute = _actions[actionId]` loads a
// scheduled action the caller did not write, so
// `actionToExecute.target` is storage-chosen, not
// caller-chosen (the r181 value-flow lesson: a mapping
// key is not a value). The walk tracks key position:
// the property of a computed member access is a key,
// everything else is a value.
function paramDerivedLocals(body, params) {
  const derived = new Set();
  if (!params || params.size === 0) return derived;
  const mentionsParamAsValue = (node) => {
    if (!node || typeof node !== 'object') return false;
    if (node.type === 'Identifier') return params.has(node.name);
    if (node.type === 'MemberExpression') {
      if (mentionsParamAsValue(node.object)) return true;
      // The property of a computed access (`a[i]`) is a
      // key, never a value; a non-computed property is a
      // field name, not an expression at all — neither
      // is walked.
      return false;
    }
    if (node.type === 'CallExpression') {
      if (mentionsParamAsValue(node.callee)) return true;
      for (const arg of node.arguments || []) {
        if (mentionsParamAsValue(arg)) return true;
      }
      return false;
    }
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) {
        for (const item of value) {
          if (item && typeof item === 'object' && item.type && mentionsParamAsValue(item)) return true;
        }
      } else if (value && typeof value === 'object' && value.type) {
        if (mentionsParamAsValue(value)) return true;
      }
    }
    return false;
  };
  walkExpression(body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (d && d.name && d.initialValue && mentionsParamAsValue(d.initialValue)) derived.add(d.name);
      }
      if (node.initialValue && mentionsParamAsValue(node.initialValue)) {
        for (const d of node.declarations || []) {
          if (d && d.name) derived.add(d.name);
        }
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier' && mentionsParamAsValue(node.right)) {
      derived.add(node.left.name);
    }
  });
  return derived;
}

// Is this expression caller-chosen — rooted at a function
// parameter, or at a local derived from one? `msg.sender`
// and `address(this)` are never caller-chosen by this
// rule: their roots are `msg` and `this`, never a
// parameter name.
function isCallerChosen(node, params, derived) {
  if (!node) return false;
  const root = rootName(node);
  return root !== null && (params.has(root) || derived.has(root));
}

// The arbitrary call sites in one function body: member
// calls from ARBITRARY_CALLS whose target and first
// argument (calldata) are both caller-chosen.
function analyzeFunction(fn) {
  if (!fn.body) return [];
  const params = new Set((fn.params || []).map((p) => p.name).filter(Boolean));
  if (params.size === 0) return [];
  const derived = paramDerivedLocals(fn.body, params);
  const sites = [];
  walkExpression(fn.body, (node) => {
    if (node.type !== 'CallExpression') return;
    const name = callName(node);
    if (!name || !ARBITRARY_CALLS.has(name)) return;
    if (!node.callee || node.callee.type !== 'MemberExpression') return;
    if (!isCallerChosen(node.callee.object, params, derived)) return;
    const dataArg = (node.arguments || [])[0];
    if (!dataArg || !isCallerChosen(dataArg, params, derived)) return;
    sites.push(node);
  });
  return sites.map((call) => ({
    call: { text: renderExpression(call), line: call.line, column: call.column },
  }));
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const byName = new Map(contracts.map((contract) => [contract.name, contract]));
  const findings = [];
  for (const contract of contracts) {
    for (const fn of contract.functions || []) {
      if (fn.kind !== 'function') continue;
      if (fn.visibility !== 'external' && fn.visibility !== 'public') continue;
      if (hasAccessControl(fn, { contract, byName }).guarded) continue;
      for (const site of analyzeFunction(fn)) {
        findings.push(makeFinding({
          call: site.call,
          functionName: fn.name,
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
// This envelope follows the reentrancy / access-control /
// rounding pattern (batch / single, content cap, finding
// cap, ids from the record, normalization through
// normalizeRawFinding) but it is its OWN function: those
// envelopes are specific to their detectors' analyses,
// and this detector's scanRecord parses Solidity and runs
// the arbitrary-call analysis instead.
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
function solidityArbitraryCallDetector(input, defaults) {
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

module.exports = solidityArbitraryCallDetector;
module.exports.solidityArbitraryCallDetector = solidityArbitraryCallDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
