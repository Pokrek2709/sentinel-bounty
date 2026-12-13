// Solidity rounding detector (Phase 5, round 110):
// flags integer division BEFORE multiplication — the
// classic precision-loss pattern (`x / y * z`,
// `amount / total * price`). Solidity has no floating
// point: `x / y` truncates toward zero, so dividing
// first throws away the remainder before the
// multiplication can use it, and the result is
// systematically smaller than the exact value.
// CWE-682 (Incorrect Calculation): the arithmetic itself
// is wrong — a truncation the author did not intend —
// not an underflow (CWE-191, wrap-around) and not an
// overflow (CWE-190). See
// docs/detection-solidity-rounding-v1.md for the full
// reasoning.
//
// The safe shape is multiply-first, divide-last
// (`x * y / z` parses as `(x * y) / z` — the division
// is the LAST operation, so the truncation happens once,
// at the end, and is the intended rounding). That shape
// is NOT a finding, and neither is a bare division
// (`x / y` with no following multiplication — the
// truncation is the whole result, not a loss before a
// later operation).
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset AST
// from sol-parser.js, NOT on the JavaScript taint engine.
// The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// expression walker + renderer in sol-guards.js — all
// language-neutral.
//
// The rule is syntactic and local: a `*` BinaryExpression
// whose left or right operand is DIRECTLY a `/`
// BinaryExpression. One finding per multiplication site.
// Parenthesized `(a / b) * c` is the same AST as
// `a / b * c` (the parser has no paren node), so it is
// flagged the same way.
//
// NOT modeled (pinned by tests, see the doc):
// division and multiplication in separate statements
// (`uint q = x / y; ... z = q * w;` — needs data flow,
// not one expression); a division inside a call argument
// of a multiplied value (`foo(a / b) * c` — the `/` is
// not a direct operand of the `*`); exponentiation
// (`(x / y) ** 2` — precision loss of a different shape,
// out of this round's scope); modifier bodies (only
// function bodies are scanned).
// A finding here is a candidate for manual review — the
// same posture as every detector in this repo: a precise,
// evidence-backed signal, not a verdict.
//
// EXCEPTION (round 200): a division PROVEN exact by
// constant folding is not a finding. The folder evaluates
// numeric literals with their unit scale applied (`1
// ether` = 1e18, via sol-parser's scaledLiteralValue —
// before round 200 the unit was recorded but never
// applied downstream, so `DEFAULT_EB_PER_VALIDATOR / 1
// ether` read as a division by 1 and an exempt-`/1` rule
// would have waved through real `amount / 1 ether *
// price` truncation), `constant` declarations (contract-
// level, inherited, file-level in the same file, and
// file-level imported through the record's file index),
// and constant arithmetic over those. A site is exempt
// only when exactness is proven from the folded VALUES:
// both sides fold and the divisor divides the dividend
// evenly, or the divisor folds to 1 / -1, or the dividend
// folds to 0. Anything unprovable — a variable, a
// non-`constant` state variable, an `immutable`, a
// shadowed name, an ambiguous or unresolvable import, an
// inexact constant quotient (`3 ether / 2 ether`) — stays
// flagged, exactly as before.
'use strict';

const parseSolidity = require('./sol-parser.js');
const { SolParseError, scaledLiteralValue } = require('./sol-parser.js');
const { fileIndexForRecord } = require('./sol-file-index.js');
const {
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./taint-engine.js');
const { normalizeRawFinding } = require('./normalized-record.js');
const { walkExpression, renderExpression } = require('./sol-guards.js');

const DETECTOR_NAME = 'solidity-rounding';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// --- findings ------------------------------------------------------------

const IMPACT = 'The division truncates toward zero before the multiplication runs, so the result is systematically smaller than the exact value — a share price, a reward split, or a fee that always rounds against one party. Repeated over many operations the lost remainder compounds into real funds that belong to no one, or to the wrong party.';
const REMEDIATION = 'Multiply first, divide last: rewrite `x / y * z` as `x * z / y` so the truncation happens once, at the end, and is the intended rounding. When the exact value matters more than gas, scale the numerator first (multiply by a precision factor such as 1e18 before dividing) and document the rounding direction.';

function makeFinding({ division, multiplication, functionName, contractName }) {
  const line = multiplication.line;
  const column = multiplication.column;
  const where = `line ${line}, column ${column}`;
  const notes = `function ${functionName} in contract ${contractName} computes ${multiplication.text} — the division ${division.text} truncates before the multiplication runs, so the result loses precision`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, division.text, line, column, 'divide-before-multiply'),
    title: `Rounding loss: division before multiplication in ${functionName}`,
    vulnerability_type: 'integer precision loss',
    description: `Function ${functionName} in contract ${contractName} divides before it multiplies (${multiplication.text}): the division ${division.text} truncates toward zero first, so the multiplied result is systematically smaller than the exact value.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'medium',
    cwe_id: 'CWE-682',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-rounding --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${multiplication.text} at ${where}.`,
      'Verify out of band whether the division can actually truncate for reachable inputs — a denominator that always divides the numerator evenly makes the finding a false positive, and the detector cannot prove divisibility statically.',
    ],
    proof_of_concept: `Matched ${multiplication.text} at ${where}: division ${division.text} truncates before the multiplication`,
    evidence: [{
      type: 'ast-expression',
      kind: 'divide-before-multiply',
      function: functionName,
      contract: contractName,
      line,
      column,
      division: division.text,
      multiplication: multiplication.text,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- constant folding (round 200) ----------------------------------------

// Fold a constant expression to its exact BigInt value, or
// null when the value cannot be PROVEN constant. Scope:
//   contractNode / contractName — the contract whose
//     `constant` state variables are in scope (null at
//     file level);
//   file — the file the expression sits in (import
//     resolution for file-level constants);
//   shadowed — names bound by parameters/locals of the
//     enclosing function; a shadowed name never resolves
//     to a constant (whole-function veto — Solidity scopes
//     are block-level, so this is the safe direction);
//   env — record-level context { ownContracts,
//     ownFileConstants, fileIndex }.
// Initializers fold in their DEFINING scope with an empty
// shadow set (a constant initializer cannot see function
// locals). Cycles and deep chains fail closed (null).
const MAX_CONST_DEPTH = 16;

function isConstantDecl(node) {
  return !!node && node.type === 'StateVariableDeclaration'
    && (node.qualifiers || []).includes('constant')
    && !!node.initialValue;
}

function foldDeclaration(decl, scope, seen, depth) {
  return constValue(decl.initialValue, { ...scope, shadowed: new Set() }, seen, depth + 1);
}

function constValue(expr, scope, seen, depth) {
  if (!expr || typeof expr !== 'object' || depth > MAX_CONST_DEPTH) return null;
  switch (expr.type) {
    case 'Literal':
      return scaledLiteralValue(expr);
    case 'UnaryExpression': {
      if (expr.operator !== '-' && expr.operator !== '+') return null;
      const value = constValue(expr.argument, scope, seen, depth + 1);
      if (value === null) return null;
      return expr.operator === '-' ? -value : value;
    }
    case 'BinaryExpression': {
      const left = constValue(expr.left, scope, seen, depth + 1);
      if (left === null) return null;
      const right = constValue(expr.right, scope, seen, depth + 1);
      if (right === null) return null;
      switch (expr.operator) {
        case '+': return left + right;
        case '-': return left - right;
        case '*': return left * right;
        // Solidity constant evaluation truncates toward
        // zero, exactly like BigInt division — the folded
        // value is the value the compiler computes.
        case '/': return right === 0n ? null : left / right;
        case '%': return right === 0n ? null : left % right;
        case '**': {
          if (right < 0n || right > 512n) return null;
          const bits = left === 0n ? 1 : left.toString(2).replace('-', '').length;
          if (Number(right) * bits > 4096) return null;
          return left ** right;
        }
        default: return null;
      }
    }
    case 'CallExpression': {
      // A numeric type cast of a constant is that constant
      // (`uint256(32 ether)`); any other call is unprovable.
      const callee = expr.callee;
      if (!callee || callee.type !== 'Identifier') return null;
      if (!/^(u?int\d*)$/.test(callee.name)) return null;
      if (!Array.isArray(expr.arguments) || expr.arguments.length !== 1) return null;
      return constValue(expr.arguments[0], scope, seen, depth + 1);
    }
    case 'Identifier':
      return constIdentifierValue(expr.name, scope, seen, depth);
    case 'MemberExpression': {
      // `Lib.CONST` — a constant of a contract/library
      // visible from this file.
      if (expr.computed || !expr.object || expr.object.type !== 'Identifier'
        || !expr.property || expr.property.type !== 'Identifier') return null;
      const ownerName = expr.object.name;
      if (scope.shadowed.has(ownerName)) return null;
      const owner = resolveContractNode(ownerName, scope);
      if (!owner) return null;
      const decl = (owner.node.stateVars || []).find(
        (v) => v.name === expr.property.name && isConstantDecl(v),
      );
      if (!decl) return null;
      const key = `${owner.file}:${ownerName}.${decl.name}`;
      if (seen.has(key)) return null;
      seen.add(key);
      return foldDeclaration(decl, {
        ...scope, contractNode: owner.node, contractName: ownerName, file: owner.file,
      }, seen, depth);
    }
    default:
      return null;
  }
}

// The contract/library node a name refers to from this
// scope: a contract defined in the same file first, then
// the file index's import-aware resolution. Returns
// { node, file } | null. The index record carries
// stateVarNodes but not the full node; a synthetic node
// with stateVars is enough for the folder.
function resolveContractNode(name, scope) {
  const own = scope.env.ownContracts.get(name);
  if (own) return { node: own, file: scope.file };
  const index = scope.env.fileIndex;
  if (index && typeof index.resolveSymbol === 'function' && scope.file) {
    const resolved = index.resolveSymbol(scope.file, name);
    if (resolved && resolved.contract) {
      return {
        node: { name, bases: resolved.contract.bases, stateVars: resolved.contract.stateVarNodes },
        file: resolved.file,
      };
    }
  }
  return null;
}

function constIdentifierValue(name, scope, seen, depth) {
  if (scope.shadowed.has(name)) return null;
  // 1. A `constant` of the enclosing contract, or of a
  //    base contract (same file, else through the index).
  const chain = [];
  if (scope.contractNode) chain.push({ node: scope.contractNode, file: scope.file, name: scope.contractName });
  const bases = (scope.contractNode && scope.contractNode.bases) || [];
  for (const baseName of bases) {
    const base = resolveContractNode(baseName, scope);
    if (base) chain.push({ node: base.node, file: base.file, name: baseName });
  }
  for (const link of chain) {
    const decl = (link.node.stateVars || []).find((v) => v.name === name);
    if (!decl) continue;
    // Declared here but not `constant`: the name IS this
    // state variable, whose value is not proven — stop,
    // never fall through to a same-named file constant.
    if (!isConstantDecl(decl)) return null;
    const key = `${link.file}:${link.name}.${name}`;
    if (seen.has(key)) return null;
    seen.add(key);
    return foldDeclaration(decl, {
      ...scope, contractNode: link.node, contractName: link.name, file: link.file,
    }, seen, depth);
  }
  // 2. A file-level `constant` in this file.
  const ownDecl = scope.env.ownFileConstants.get(name);
  if (ownDecl && scope.file === scope.env.ownFile) {
    const key = `${scope.file}::${name}`;
    if (seen.has(key)) return null;
    seen.add(key);
    return foldDeclaration(ownDecl, {
      ...scope, contractNode: null, contractName: null,
    }, seen, depth);
  }
  // 3. A file-level `constant` imported through the index.
  const index = scope.env.fileIndex;
  if (index && typeof index.resolveFileConstant === 'function' && scope.file) {
    const resolved = index.resolveFileConstant(scope.file, name);
    if (resolved && isConstantDecl(resolved.declaration)) {
      const key = `${resolved.file}::${name}`;
      if (seen.has(key)) return null;
      seen.add(key);
      return foldDeclaration(resolved.declaration, {
        ...scope, contractNode: null, contractName: null, file: resolved.file,
      }, seen, depth);
    }
  }
  return null;
}

// Is this `/` node proven exact — its truncation cannot
// lose anything? Proven from folded values only (see the
// header): divisor folds to 1/-1 (divides everything; a
// literal `1` is really 1 now that units scale — `1
// ether` folds to 1e18, not 1), dividend folds to 0, or
// both fold and the division comes out even.
function isExactDivision(division, scope) {
  const right = constValue(division.right, scope, new Set(), 0);
  if (right === 1n || right === -1n) return true;
  const left = constValue(division.left, scope, new Set(), 0);
  if (left === 0n) return true;
  return left !== null && right !== null && right !== 0n && left % right === 0n;
}

// Names a function binds itself — parameters, named
// returns, and every local declaration in the body. A
// constant reference under one of these names is the
// local, not the constant.
function shadowedNames(fn) {
  const names = new Set();
  for (const param of [...(fn.params || []), ...(fn.returnParams || [])]) {
    if (param && param.name) names.add(param.name);
  }
  if (fn.body) {
    walkExpression(fn.body, (node) => {
      if (node.type === 'VariableDeclarationStatement') {
        for (const decl of node.declarations || []) {
          if (decl && decl.name) names.add(decl.name);
        }
      }
    });
  }
  return names;
}

// --- analysis ------------------------------------------------------------

// Collect the divide-before-multiply sites in one
// function body: every `*` node whose left or right
// operand is directly a `/` node. The walk is
// expression-wide (conditions, initializers, return
// arguments, nested calls) because the pattern can sit
// anywhere an expression sits. Each `*` node is visited
// once, so one finding per multiplication site with no
// dedup step.
//
// EXCEPTION (round 144): a site inside an `emit`
// argument is NOT a finding. The truncated value flows
// only into the event log — never into state, never
// into a transfer — so no funds can be lost to the
// rounding (the Merkl `_revokeTree` epoch floor,
// `(block.timestamp / epochDuration) * epochDuration`,
// used only in the `TreeUpdated` event). The exclusion
// is per site: a node inside an emit is one AST node,
// so the same shape assigned to state or returned in
// the same function is still flagged.
function collectRoundingSites(fn, scope) {
  const sites = [];
  if (!fn.body) return sites;
  const emitNodes = new Set();
  walkExpression(fn.body, (node) => {
    if (node.type === 'EmitStatement') {
      walkExpression(node.call, (inner) => emitNodes.add(inner));
    }
  });
  walkExpression(fn.body, (node) => {
    if (node.type !== 'BinaryExpression' || node.operator !== '*') return;
    if (emitNodes.has(node)) return;
    for (const operand of [node.left, node.right]) {
      if (operand && operand.type === 'BinaryExpression' && operand.operator === '/') {
        // Round 200: a division proven exact by constant
        // folding cannot truncate — not a finding. The
        // other operand may still carry a truncating
        // division, so only THIS operand is excused.
        if (isExactDivision(operand, scope)) continue;
        sites.push({
          division: { text: renderExpression(operand), line: operand.line, column: operand.column },
          multiplication: { text: renderExpression(node), line: node.line, column: node.column },
        });
        return;
      }
    }
  });
  return sites;
}

function analyzeSolidity(source, fileIndex, file) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const env = {
    ownContracts: new Map(contracts.map((contract) => [contract.name, contract])),
    ownFileConstants: new Map(
      program.body
        .filter((node) => isConstantDecl(node))
        .map((node) => [node.name, node]),
    ),
    ownFile: file || null,
    fileIndex: fileIndex || null,
  };
  const findings = [];
  for (const contract of contracts) {
    for (const fn of contract.functions || []) {
      if (!fn.body) continue;
      const scope = {
        contractNode: contract,
        contractName: contract.name,
        file: file || null,
        shadowed: shadowedNames(fn),
        env,
      };
      for (const site of collectRoundingSites(fn, scope)) {
        findings.push(makeFinding({
          division: site.division,
          multiplication: site.multiplication,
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
// This envelope follows the reentrancy / access-control
// pattern (batch / single, content cap, finding cap, ids
// from the record, normalization through
// normalizeRawFinding) but it is its OWN function: those
// envelopes are specific to their detectors' analyses,
// and this detector's scanRecord parses Solidity and runs
// the rounding analysis instead.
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
    // Round 200: the constant folder resolves imported
    // file-level constants through a file index rebuilt
    // from the record (`record.files`, else the record's
    // own content as a single-file index; see
    // fileIndexForRecord) — the round-190 record-schema
    // pattern. The index can only EXCUSE a division proven
    // exact; without one the detector analyzes exactly as
    // before. If index construction throws, the scan
    // proceeds without one (fail closed, finding kept).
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
function solidityRoundingDetector(input, defaults) {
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

module.exports = solidityRoundingDetector;
module.exports.solidityRoundingDetector = solidityRoundingDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
