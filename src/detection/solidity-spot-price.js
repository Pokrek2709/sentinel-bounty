// Solidity spot-price detector (round 182, G-22):
// flags a price computed as a ratio of the contract's
// OWN token balances — a division whose two sides each
// draw on `balanceOf(address(this))` for DIFFERENT
// tokens. The contract's own balances are the spot
// price of the pair it holds, and anyone can move them
// in the same transaction by swapping against the
// contract first: the Dex shape
// `getSwapPrice` returns
// `(amount * IERC20(to).balanceOf(address(this))) /
// IERC20(from).balanceOf(address(this))`, so one swap
// moves the numerator, the denominator, or both, and the
// next swap is priced off the moved ratio — the classic
// price-manipulation drain.
// CWE-829 (Inclusion of Functionality from Untrusted
// Control Sphere): the price is data from an untrusted
// control sphere — the contract's own balances, which
// any trader can move — included in the contract's
// trusted computation. The sibling oracle-dependence
// detector covers the same CWE for pool-reserve and
// Chainlink sources; this detector covers the own-balance
// ratio shape that detector does not name. See
// docs/detection-solidity-spot-price-v1.md for the full
// reasoning.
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
//   1. Collect the own-balance reads: `balanceOf` calls
//      whose argument is `address(this)`, each keyed by
//      its receiver — the rendered receiver expression
//      (`IERC20(to)`, `token`, `asset`), so two reads of
//      the same token share a key and two reads of
//      different tokens do not. A local assigned from an
//      own-balance read (plain declaration, tuple slot,
//      or plain assignment) inherits that read's key:
//      `reserve0 = token0.balanceOf(address(this))`
//      makes `reserve0` a stand-in for the `token0`
//      balance.
//   2. A division (`/`) is a spot price when its left
//      subtree draws on one key and its right subtree
//      draws on a DIFFERENT key — directly, or through
//      a bound local. The keys must differ: a ratio of
//      one token's balance to itself is not a two-token
//      price, and a single own-balance read used as a
//      denominator is the ERC4626 share-price shape
//      (`amount * totalSupply / totalAssets()`), not a
//      spot price — both stay silent by construction.
//   3. A ratio used only to gate a threshold stays
//      silent: a division inside a `require` argument,
//      an if / while / do-while test, or an `emit`
//      argument is a check or a display, not a
//      valuation — the same comparison-only and
//      display-only posture as the oracle-dependence
//      detector.
//
// One finding per spot-price division, only in
// unguarded use (no guard concept applies here — the
// flaw is the price source, not the caller).
//
// NOT modeled (pinned by tests, see the doc):
// a ratio of the SAME token's balance on both sides;
// a single own-balance read (share-price math);
// a ratio used only in a comparison or an emit;
// a price read through a helper in another function
// (cross-function price sourcing — the division must
// see both reads, directly or through locals, in the
// same function); a price from pool reserves
// (`getReserves`) or a Chainlink feed (the
// oracle-dependence detector's shape, not this one).
// A finding here is a candidate for manual review — the
// same posture as every detector in this repo: a precise,
// evidence-backed signal, not a verdict. A pair whose
// liquidity is deep enough that no reachable swap moves
// the ratio is still flagged — the detector cannot prove
// the depth.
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

const DETECTOR_NAME = 'solidity-spot-price';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// --- findings ------------------------------------------------------------

const IMPACT = 'The price is the ratio of the contract\'s own token balances, and anyone can move those balances in the same transaction by swapping against the contract first. One swap shifts the ratio, and the next swap, mint, or payout is priced off the moved ratio — an attacker drains one side of the pair at a price they chose, at the protocol\'s expense.';
const REMEDIATION = 'Do not price from the contract\'s own balances: read a time-weighted average price (Uniswap V3 TWAP via `consult` / `observe`, or a TWAP library), take the median of several independent sources, or price from an oracle that cannot be moved by a single swap. If the ratio must be used, bound how far it can move in one transaction (a per-block or per-transaction price band) and document what makes the bound hold.';

function makeFinding({ division, functionName, contractName, keyLeft, keyRight }) {
  const line = division.line;
  const column = division.column;
  const where = `line ${line}, column ${column}`;
  const notes = `function ${functionName} in contract ${contractName} prices from the ratio of its own balances (${keyLeft} / ${keyRight}) at ${division.text}`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, division.text, line, column, 'own-balance-ratio-price'),
    title: `Spot price from own balances in ${functionName}`,
    vulnerability_type: 'spot price from own token balances',
    description: `Function ${functionName} in contract ${contractName} computes a price as the ratio of its own token balances (${keyLeft} / ${keyRight}) — a spot price any trader can move in the same transaction by swapping against the contract first.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-829',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-spot-price --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${division.text} at ${where}.`,
      'Verify out of band whether the ratio can actually be moved for reachable inputs — a pair with deep liquidity or a ratio that is checked elsewhere makes the finding a false positive, and the detector cannot prove either statically.',
    ],
    proof_of_concept: `Matched ${division.text} at ${where}: price from the ratio of own balances ${keyLeft} / ${keyRight}`,
    evidence: [{
      type: 'ast-expression',
      kind: 'own-balance-ratio-price',
      function: functionName,
      contract: contractName,
      line,
      column,
      source: division.text,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- analysis ------------------------------------------------------------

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

// The receiver key of an own-balance read: the receiver
// expression rendered WITH its arguments (`IERC20(to)`,
// `token`, `tokens[0]`), so two reads of the same token
// share a key and two reads of different tokens do not.
// `renderExpression` elides call arguments
// (`IERC20(...)`) and indexes (`[...]`), which would
// collapse every token into one key — this local
// renderer keeps them.
function receiverKey(call) {
  if (!call.callee || call.callee.type !== 'MemberExpression') return null;
  return renderFull(call.callee.object);
}

// Render an expression fully — identifiers, member
// access (including computed indexes), and call
// arguments included — for use as a distinguishing key.
// Only the shapes a token receiver takes are rendered
// precisely; anything else falls back to its node type.
function renderFull(node) {
  if (!node || typeof node !== 'object') return '<unknown>';
  switch (node.type) {
    case 'Identifier':
      return node.name;
    case 'Literal':
      return String(node.value);
    case 'MemberExpression': {
      const object = renderFull(node.object);
      if (node.computed) return `${object}[${renderFull(node.property)}]`;
      return `${object}.${node.property && node.property.name ? node.property.name : '?'}`;
    }
    case 'CallExpression':
      return `${renderFull(node.callee)}(${(node.arguments || []).map((a) => renderFull(a)).join(', ')})`;
    default:
      return node.type;
  }
}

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

// Collect, for one function body: the own-balance reads
// and the variable names their results are assigned to
// (each name maps to the receiver keys that produced it),
// and the set of subtrees that are check-or-display only
// (require arguments, if/while/do-while tests, emit
// arguments) — a division inside one of those is not a
// valuation.
function analyzeFunction(fn) {
  if (!fn.body) return [];
  const reads = new Set();
  walkExpression(fn.body, (node) => {
    if (node.type === 'CallExpression' && isOwnBalanceRead(node)) reads.add(node);
  });
  if (reads.size === 0) return [];

  // A declaration's initial value, or an assignment's
  // right side, that contains an own-balance read binds
  // the declared / assigned name(s) to that read's
  // receiver key. Tuple declarations carry ONE initial
  // value at statement level, binding every named slot;
  // plain declarations carry one initial value PER
  // DECLARATOR — both shapes must be read (same shapes
  // as the oracle-dependence detector).
  const bound = new Map(); // variable name -> Set of receiver keys
  const bind = (name, key) => {
    if (!key) return;
    if (!bound.has(name)) bound.set(name, new Set());
    bound.get(name).add(key);
  };
  walkExpression(fn.body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      if (node.initialValue) {
        for (const read of reads) {
          if (subtreeContains(node.initialValue, new Set([read]))) {
            for (const declaration of node.declarations || []) {
              if (declaration && declaration.name) bind(declaration.name, receiverKey(read));
            }
          }
        }
      }
      for (const declaration of node.declarations || []) {
        if (declaration && declaration.name && declaration.initialValue) {
          for (const read of reads) {
            if (subtreeContains(declaration.initialValue, new Set([read]))) {
              bind(declaration.name, receiverKey(read));
            }
          }
        }
      }
      return;
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier') {
      for (const read of reads) {
        if (subtreeContains(node.right, new Set([read]))) {
          bind(node.left.name, receiverKey(read));
        }
      }
    }
  });

  // Check-or-display-only subtrees: require arguments,
  // if/while/do-while tests, emit arguments. A division
  // inside one is a threshold gate or a display, not a
  // valuation.
  const excluded = new Set();
  const excludeSubtree = (node) => {
    if (!node) return;
    walkExpression(node, (inner) => { excluded.add(inner); });
  };
  walkExpression(fn.body, (node) => {
    if (node.type === 'CallExpression' && callName(node) === 'require') {
      excludeSubtree((node.arguments || [])[0]);
      return;
    }
    if (node.type === 'IfStatement' || node.type === 'WhileStatement'
      || node.type === 'DoWhileStatement') {
      excludeSubtree(node.test);
      return;
    }
    if (node.type === 'EmitStatement') {
      excludeSubtree(node.call);
    }
  });

  // The receiver keys a subtree draws on: direct
  // own-balance reads in it, plus the keys bound to
  // identifiers it mentions.
  const keysOf = (node) => {
    const keys = new Set();
    for (const read of reads) {
      if (subtreeContains(node, new Set([read]))) {
        const key = receiverKey(read);
        if (key) keys.add(key);
      }
    }
    for (const [name, nameKeys] of bound) {
      if (subtreeMentions(node, new Set([name]))) {
        for (const key of nameKeys) keys.add(key);
      }
    }
    return keys;
  };

  const findings = [];
  walkExpression(fn.body, (node) => {
    if (node.type !== 'BinaryExpression' || node.operator !== '/') return;
    if (excluded.has(node)) return;
    const leftKeys = keysOf(node.left);
    const rightKeys = keysOf(node.right);
    if (leftKeys.size === 0 || rightKeys.size === 0) return;
    let keyLeft = null;
    let keyRight = null;
    for (const leftKey of leftKeys) {
      for (const rightKey of rightKeys) {
        if (leftKey !== rightKey) { keyLeft = leftKey; keyRight = rightKey; break; }
      }
      if (keyLeft) break;
    }
    if (!keyLeft) return;
    findings.push({
      division: { text: renderExpression(node), line: node.line, column: node.column },
      keyLeft,
      keyRight,
    });
  });
  return findings;
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const findings = [];
  for (const contract of contracts) {
    for (const fn of contract.functions || []) {
      for (const site of analyzeFunction(fn)) {
        findings.push(makeFinding({
          division: site.division,
          functionName: fn.name,
          contractName: contract.name,
          keyLeft: site.keyLeft,
          keyRight: site.keyRight,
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
// the spot-price analysis instead.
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
function soliditySpotPriceDetector(input, defaults) {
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

module.exports = soliditySpotPriceDetector;
module.exports.soliditySpotPriceDetector = soliditySpotPriceDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
