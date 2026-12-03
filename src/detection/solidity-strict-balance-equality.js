// Solidity strict-balance-equality detector (round 182,
// G-22): flags a revert guard that demands strict
// equality between the share supply and the contract's
// actual token balance — `convertToShares(totalSupply)
// != totalAssets()` (the UnstoppableVault shape), or
// `totalSupply() != token.balanceOf(address(this))`.
// Anyone can break the equality by donating tokens to
// the vault: the donation raises the balance without
// minting shares, the guard reverts on every later call,
// and the flash-loan feature (or the vault itself) is
// bricked until the supply catches up — which it never
// does on its own. The flaw is the equality, not the
// donation: a balance that anyone can raise must never
// be compared with `==` / `!=` against a value the
// donation cannot move.
// CWE-754 (Improper Check for Unusual or Exceptional
// Conditions): the guard checks the normal condition
// (balance equals supply) and treats the exceptional
// one (a donation moved the balance) as fatal, with no
// path that tolerates it. Not CWE-400 (the denial of
// service is the consequence, not the checked
// condition). See
// docs/detection-solidity-strict-balance-equality-v1.md
// for the full reasoning.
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
// The rule is syntactic and local, in three steps per
// function:
//   1. Bind the locals: a local assigned from an
//      expression that mentions the share supply
//      (an identifier or call named `totalSupply`, or
//      a `convertToShares` / `convertToAssets` call)
//      is supply-side; a local assigned from an
//      expression that reads the vault's own holdings
//      (a `totalAssets()` call, or a
//      `balanceOf(address(this))` call) is balance-side.
//      Both declaration shapes (statement-level and
//      per-declarator initial values) and plain
//      assignments bind, the same shapes as the
//      oracle-dependence detector.
//   2. A side of a comparison is supply-side when its
//      subtree mentions the supply (as above, or a
//      supply-side local), and balance-side when its
//      subtree reads the holdings (as above, or a
//      balance-side local). A comparison is a strict
//      balance equality when it is `==` or `!=` with
//      one side supply-side and the other balance-side.
//      A comparison between two supply-side values, or
//      two balance-side values, is not the shape.
//   3. The comparison must guard a revert: it sits in
//      the test of an `if` whose consequent reverts
//      (a `RevertStatement`, or a call named `revert`),
//      or inside a `require(...)` argument. A strict
//      equality used in arithmetic, returned, or emitted
//      is not a guard — the detector cannot say it
//      bricks anything.
//
// One finding per strict-balance-equality guard.
//
// NOT modeled (pinned by tests, see the doc):
// a non-strict comparison (`>=`, `<=`, `<`, `>`) —
// a tolerance band is the fix, and the detector does
// not judge whether the band is wide enough; a
// comparison against `balanceOf` of an address other
// than `this` (a third party's balance is not the
// vault's holdings); a strict equality that is not a
// revert guard; a guard whose balance side is a
// `totalAssets()` from a DIFFERENT contract's view
// (name-based — the detector cannot resolve which
// contract's holdings a bare `totalAssets()` names).
// A finding here is a candidate for manual review — the
// same posture as every detector in this repo: a precise,
// evidence-backed signal, not a verdict. A vault whose
// token cannot be donated to (a rebasing token with a
// transfer hook that rejects direct transfers, for
// example) is still flagged — the detector cannot prove
// the donation is impossible.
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

const DETECTOR_NAME = 'solidity-strict-balance-equality';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// Share-supply wrappers: converting the supply to
// shares (or shares to assets) still names the supply.
const SUPPLY_WRAPPERS = new Set(['convertToShares', 'convertToAssets']);

// --- findings ------------------------------------------------------------

const IMPACT = 'Anyone can break the equality by donating tokens to the contract: the donation raises the balance without minting shares, so the guard reverts on every later call and the guarded feature stays bricked until the supply catches up — which it never does on its own. A single dust donation denies the flash-loan feature (or the vault) to every user, permanently, for the cost of the donation.';
const REMEDIATION = 'Do not demand strict equality between the share supply and the contract\'s balance. Compare with a tolerance (`balance >= shares` for a minimum, or an explicit epsilon band for an exactness check), or track the expected balance in accounting (shares minted minus shares burned) instead of reading the live token balance. If the check must stay exact, document which donation paths are impossible and why — a bare `balanceOf(address(this))` admits donations from anyone.';

function makeFinding({ comparison, functionName, contractName }) {
  const line = comparison.line;
  const column = comparison.column;
  const where = `line ${line}, column ${column}`;
  const notes = `function ${functionName} in contract ${contractName} reverts unless the share supply equals the contract's token balance at ${comparison.text}`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, comparison.text, line, column, 'strict-balance-equality'),
    title: `Strict balance equality guard in ${functionName}`,
    vulnerability_type: 'strict balance equality guard',
    description: `Function ${functionName} in contract ${contractName} reverts unless the share supply equals the contract's token balance (${comparison.text}) — anyone can break the equality by donating tokens, bricking the guarded feature.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'medium',
    cwe_id: 'CWE-754',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-strict-balance-equality --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${comparison.text} at ${where}.`,
      'Verify out of band whether a donation can actually reach the contract — a token that rejects direct transfers, or a guard that is checked elsewhere with a tolerance, makes the finding a false positive, and the detector cannot prove either statically.',
    ],
    proof_of_concept: `Matched ${comparison.text} at ${where}: revert guard on strict supply/balance equality`,
    evidence: [{
      type: 'ast-expression',
      kind: 'strict-balance-equality',
      function: functionName,
      contract: contractName,
      line,
      column,
      source: comparison.text,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- analysis ------------------------------------------------------------

// Does this subtree contain any node from `targets`
// (object identity — the walk visits the same node
// objects the collector found)?
function subtreeContains(node, targets) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (targets.has(current)) found = true;
  });
  return found;
}

// Does this subtree mention an identifier whose name is
// in `names`?
function subtreeMentions(node, names) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type === 'Identifier' && names.has(current.name)) found = true;
  });
  return found;
}

// Is this call `balanceOf(address(this))` — a read of the
// contract's own balance of some token?
function isOwnBalanceRead(call) {
  if (!call || call.type !== 'CallExpression') return false;
  if (callName(call) !== 'balanceOf') return false;
  const arg = (call.arguments || [])[0];
  if (!arg || arg.type !== 'CallExpression') return false;
  if (!arg.callee || arg.callee.type !== 'Identifier' || arg.callee.name !== 'address') return false;
  const inner = (arg.arguments || [])[0];
  return !!inner && inner.type === 'Identifier' && inner.name === 'this';
}

// Does this subtree mention the share supply — an
// identifier or call named `totalSupply`, or a
// `convertToShares` / `convertToAssets` call?
function mentionsSupply(node) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type === 'Identifier' && current.name === 'totalSupply') found = true;
    if (current.type === 'CallExpression') {
      const name = callName(current);
      if (name === 'totalSupply' || SUPPLY_WRAPPERS.has(name)) found = true;
    }
  });
  return found;
}

// Does this subtree read the contract's own holdings —
// a `totalAssets()` call, or a
// `balanceOf(address(this))` call?
function mentionsHoldings(node) {
  let found = false;
  walkExpression(node, (current) => {
    if (found) return;
    if (current.type === 'CallExpression') {
      const name = callName(current);
      if (name === 'totalAssets') found = true;
      if (name === 'balanceOf' && isOwnBalanceRead(current)) found = true;
    }
  });
  return found;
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

// Collect, for one function body: the supply-side and
// balance-side locals, and the strict-balance-equality
// comparisons that guard a revert.
function analyzeFunction(fn) {
  if (!fn.body) return [];
  const supplyLocals = new Set();
  const balanceLocals = new Set();
  const bindFrom = (names, value) => {
    if (!value) return;
    const isSupply = mentionsSupply(value);
    const isBalance = mentionsHoldings(value);
    for (const name of names) {
      if (!name) continue;
      if (isSupply) supplyLocals.add(name);
      if (isBalance) balanceLocals.add(name);
    }
  };
  walkExpression(fn.body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      if (node.initialValue) {
        bindFrom((node.declarations || []).map((d) => d && d.name), node.initialValue);
      }
      for (const declaration of node.declarations || []) {
        if (declaration && declaration.name && declaration.initialValue) {
          bindFrom([declaration.name], declaration.initialValue);
        }
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier') {
      bindFrom([node.left.name], node.right);
    }
  });

  const isSupplySide = (node) => mentionsSupply(node) || subtreeMentions(node, supplyLocals);
  const isBalanceSide = (node) => mentionsHoldings(node) || subtreeMentions(node, balanceLocals);
  const isStrictEquality = (node) => {
    if (!node || node.type !== 'BinaryExpression') return false;
    if (node.operator !== '==' && node.operator !== '!=') return false;
    return (isSupplySide(node.left) && isBalanceSide(node.right))
      || (isSupplySide(node.right) && isBalanceSide(node.left));
  };

  const comparisons = [];
  const collectFrom = (node) => {
    if (!node) return;
    walkExpression(node, (current) => {
      if (isStrictEquality(current)) comparisons.push(current);
    });
  };
  // Revert guards: the test of an `if` whose consequent
  // reverts, or the argument of a `require(...)`.
  walkExpression(fn.body, (node) => {
    if (node.type === 'IfStatement') {
      if (consequentReverts(node.consequent)) collectFrom(node.test);
      return;
    }
    if (node.type === 'CallExpression' && callName(node) === 'require') {
      collectFrom((node.arguments || [])[0]);
    }
  });
  return comparisons.map((comparison) => ({
    comparison: { text: renderExpression(comparison), line: comparison.line, column: comparison.column },
  }));
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const findings = [];
  for (const contract of contracts) {
    for (const fn of contract.functions || []) {
      for (const site of analyzeFunction(fn)) {
        findings.push(makeFinding({
          comparison: site.comparison,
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
// the strict-balance-equality analysis instead.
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
function solidityStrictBalanceEqualityDetector(input, defaults) {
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

module.exports = solidityStrictBalanceEqualityDetector;
module.exports.solidityStrictBalanceEqualityDetector = solidityStrictBalanceEqualityDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
