// Solidity weak-randomness detector (Phase 5, round 110;
// division context added round 162, G-11):
// flags block-derived entropy used as randomness —
// `block.timestamp`, `block.number`, `blockhash(...)`,
// `block.difficulty` / `block.prevrandao`, `block.coinbase`
// feeding a hash, a modulo, a seed variable, or a division
// whose result decides a branch. Block
// data is public before the transaction executes and,
// for `block.timestamp` and `block.coinbase`, partly
// chosen by the block producer; `block.prevrandao` is
// the post-merge randomness beacon, but it is known to
// the block proposer in advance — it is NOT secure
// randomness either. Any "random" value derived from
// these sources is predictable, so a lottery, a loot
// box, or a random selection built on them can be gamed.
// CWE-338 (Use of Cryptographically Weak PRNG): the
// randomness source itself is weak and predictable.
// CWE-337 (Predictable Seed in PRNG) is the closest
// sibling — it covers a predictable seed fed into an
// otherwise sound generator — but here the block data
// IS the generator (the hash / modulo of block data is
// the whole "PRNG"), so CWE-338 is the right mapping.
// See docs/detection-solidity-weak-randomness-v1.md for
// the full reasoning.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset AST
// from sol-parser.js, NOT on the JavaScript taint engine.
// The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// expression renderer in sol-guards.js — all
// language-neutral.
//
// The rule: a block-entropy source is flagged only when
// it sits in a randomness context —
//   (a) inside the arguments of a hash call
//       (`keccak256(...)`, `sha256(...)`, `sha3(...)`), or
//   (b) as an operand of a `%` (modulo) expression — the
//       classic "random in range" — or
//   (c) as the initializer of a variable (or the right
//       side of an assignment) whose target name matches
//       /seed|random|rand|entropy/i, or
//   (d) divided (context "division", round 162, G-11): a
//       `/` whose dividend is entropy-derived — directly
//       a block-entropy source, or a variable that holds
//       one — and whose result reaches a branch condition
//       or a comparison. The flow is tracked inside one
//       function body only (see collectDivisionSites):
//       a variable initialized or assigned from a
//       block-entropy source is entropy-derived, taint
//       follows re-assignment to a fixpoint, and a
//       division result flows through further assignments
//       the same way. No name list is used for this path:
//       `blockValue`, `lastHash`, and `coinFlip` in
//       Ethernaut CoinFlip stay out of SEED_NAME on
//       purpose — a name list for one file would be
//       overfitting, and the value flow catches the shape
//       instead. One finding per entropy-source site,
//       with the context named in the evidence (hash
//       first, then modulo, then seed, then division,
//       when more than one applies).
//
// The context restriction is the whole point: block data
// is legitimate in most code. `require(block.timestamp
// >= start)` is a deadline check, `uint256 deadline =
// block.timestamp + 1 days` is arithmetic, and
// `emit Tick(block.timestamp)` is logging — none of them
// is randomness, and none is flagged. A bare block
// source with no randomness context is never a finding.
// For the division context the same bar holds in two
// more shapes: a comparison of an entropy-derived
// variable with no division behind it is not a finding
// (`lastHash == blockValue` in CoinFlip is an
// anti-replay check, not randomness), and a division
// whose result is only stored, logged, or returned —
// never used in a branch or a comparison — is not a
// finding either.
//
// NOT modeled (pinned by tests, see the doc):
// a seed variable assigned block data and used LATER
// (`uint256 seed = block.timestamp; ... keccak256(seed)`)
// — the seed assignment is flagged by rule (c), but the
// later use is not traced (no data flow); the division
// context (d) is the one place this detector does trace
// a value, and only inside a single function body, only
// from a division to a branch — never across functions;
// `block.gaslimit`
// is not a source (not in the brief's list); a hash of
// user input only (`keccak256(abi.encodePacked(
// msg.sender, nonce))`) has no block source and is not
// flagged; modifier bodies are not scanned (randomness
// does not live in modifiers). A finding here is a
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
const { renderExpression } = require('./sol-guards.js');

const DETECTOR_NAME = 'solidity-weak-randomness';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);
const ENTROPY_PROPS = new Set(['timestamp', 'number', 'difficulty', 'prevrandao', 'coinbase']);
const HASH_CALLS = new Set(['keccak256', 'sha256', 'sha3']);
const SEED_NAME = /seed|random|rand|entropy/i;

// --- AST helpers ---------------------------------------------------------

// Is this node a block-entropy source — `block.<prop>`
// for a listed property, or a `blockhash(...)` call?
function isBlockEntropy(node) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'MemberExpression' && !node.computed
    && node.object && node.object.type === 'Identifier' && node.object.name === 'block'
    && node.property && node.property.type === 'Identifier'
    && ENTROPY_PROPS.has(node.property.name)) {
    return true;
  }
  if (node.type === 'CallExpression'
    && node.callee && node.callee.type === 'Identifier'
    && node.callee.name === 'blockhash') {
    return true;
  }
  return false;
}

// --- findings ------------------------------------------------------------

const IMPACT = 'The "random" value is derived from block data that is public before the transaction executes — and, for block.timestamp and block.coinbase, partly chosen by the block producer. An attacker can compute the outcome in advance (or, as a miner/validator, influence it) and only submit the transaction when it wins: a lottery, a loot box, or a random draw built on this source is gameable.';
const REMEDIATION = 'Do not derive randomness from block data. Use a verifiable randomness source (Chainlink VRF or an equivalent commit-reveal scheme) for anything with value at stake, and treat block.timestamp / block.number / blockhash / prevrandao as public scheduling data only — never as entropy.';

function makeFinding({ source, context, divisionLine, branchLine, functionName, contractName }) {
  const line = source.line;
  const column = source.column;
  const where = `line ${line}, column ${column}`;
  const contextText = context === 'hash'
    ? 'inside a hash call'
    : context === 'modulo' ? 'as an operand of a modulo'
      : context === 'seed' ? 'as a seed initializer'
        : 'divided and used in a branch or comparison';
  const notes = context === 'division'
    ? `function ${functionName} in contract ${contractName} uses block entropy ${source.text} divided at line ${divisionLine} and used in a branch at line ${branchLine} — block data is public before the transaction executes, so the derived "random" value is predictable`
    : `function ${functionName} in contract ${contractName} uses block entropy ${source.text} ${contextText} at line ${line} — block data is public before the transaction executes, so the derived "random" value is predictable`;
  const evidenceEntry = {
    type: 'ast-expression',
    kind: `block-entropy-${context}`,
    function: functionName,
    contract: contractName,
    line,
    column,
    source: source.text,
    context,
    notes,
  };
  if (context === 'division') {
    evidenceEntry.divisionLine = divisionLine;
    evidenceEntry.branchLine = branchLine;
  }
  return {
    finding_id: findingIdFor(DETECTOR_NAME, source.text, line, column, `block-entropy-${context}`),
    title: `Weak randomness: block entropy used as random in ${functionName}`,
    vulnerability_type: 'weak randomness',
    description: `Function ${functionName} in contract ${contractName} uses block entropy (${source.text}) ${contextText}: block data is public before the transaction executes, so the derived "random" value is predictable and gameable.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'medium',
    cwe_id: 'CWE-338',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-weak-randomness --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${source.text} at ${where}.`,
      'Verify out of band whether the value guards anything with value at stake — block data used only for logging or scheduling is not randomness, and the detector only flags hash / modulo / seed / division contexts, so a finding means the source feeds a randomness-shaped computation.',
    ],
    proof_of_concept: context === 'division'
      ? `Matched ${source.text} divided at line ${divisionLine} and used in a branch at line ${branchLine} (source at ${where}): block entropy used as randomness`
      : `Matched ${source.text} ${contextText} at ${where}: block entropy used as randomness`,
    evidence: [evidenceEntry],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- analysis ------------------------------------------------------------

// Collect the weak-randomness sites in one function body.
// The walk carries three context flags down the tree:
// inHash (inside a keccak256 / sha256 / sha3 call's
// arguments), inModulo (inside an operand of `%`), and
// inSeedInit (initializer / right side of an assignment
// to a seed-named variable). A block-entropy source node
// visited with any flag set is a finding, with the
// context named (hash first, then modulo, then seed).
// Every node is visited exactly once, so one finding
// per source site with no dedup step.
function collectWeakRandomnessSites(fn) {
  const sites = [];

  function contextOf(ctx) {
    if (ctx.inHash) return 'hash';
    if (ctx.inModulo) return 'modulo';
    if (ctx.inSeedInit) return 'seed';
    return null;
  }

  function walk(node, ctx) {
    if (!node || typeof node !== 'object') return;
    if (isBlockEntropy(node)) {
      const context = contextOf(ctx);
      if (context) {
        sites.push({
          source: { text: renderExpression(node), line: node.line, column: node.column },
          context,
        });
      }
      // A blockhash call's arguments can contain another
      // source (`blockhash(block.number - 1)`) — but the
      // argument is a block SELECTOR, not entropy: the
      // blockhash result is the randomness, the number
      // inside it is not. Stop here instead of walking
      // into the arguments.
      if (node.type === 'CallExpression'
        && node.callee && node.callee.type === 'Identifier'
        && node.callee.name === 'blockhash') {
        return;
      }
    }

    // Special shapes that set a context for their
    // children; everything else recurses with the
    // current context.
    if (node.type === 'CallExpression'
      && node.callee && node.callee.type === 'Identifier'
      && HASH_CALLS.has(node.callee.name)) {
      const hashCtx = { ...ctx, inHash: true };
      for (const arg of node.arguments || []) walk(arg, hashCtx);
      return;
    }
    if (node.type === 'BinaryExpression' && node.operator === '%') {
      const modCtx = { ...ctx, inModulo: true };
      walk(node.left, modCtx);
      walk(node.right, modCtx);
      return;
    }
    if (node.type === 'VariableDeclarationStatement') {
      for (const declaration of node.declarations || []) {
        if (!declaration) continue;
        const seed = declaration.name && SEED_NAME.test(declaration.name);
        walk(declaration.initialValue, seed ? { ...ctx, inSeedInit: true } : ctx);
      }
      if (node.initialValue) {
        const seed = (node.declarations || []).some(
          (d) => d && d.name && SEED_NAME.test(d.name),
        );
        walk(node.initialValue, seed ? { ...ctx, inSeedInit: true } : ctx);
      }
      return;
    }
    if (node.type === 'AssignmentExpression') {
      walk(node.left, ctx);
      const seed = node.left && node.left.type === 'Identifier' && SEED_NAME.test(node.left.name);
      walk(node.right, seed ? { ...ctx, inSeedInit: true } : ctx);
      return;
    }

    for (const value of Object.values(node)) {
      if (Array.isArray(value)) {
        for (const item of value) walk(item, ctx);
      } else if (value && typeof value === 'object' && value.type) {
        walk(value, ctx);
      }
    }
  }

  if (fn.body) walk(fn.body, { inHash: false, inModulo: false, inSeedInit: false });
  return sites;
}

// --- division context (round 162, G-11) ---------------------------------

const COMPARISON_OPERATORS = new Set(['==', '!=', '<', '<=', '>', '>=']);

// Generic pre-order walk over AST nodes (objects with a
// `type` string; arrays walked in order). Calls visit(node)
// for every node, parents before children.
function walkNodes(node, visit) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const item of node) walkNodes(item, visit);
    return;
  }
  if (typeof node.type === 'string') visit(node);
  for (const value of Object.values(node)) walkNodes(value, visit);
}

// Is this node `block.timestamp` or `block.number` —
// the two monotonic scheduling sources whose DIFFERENCE
// from a stored value is a duration, not entropy?
function isBlockClock(node) {
  return !!node && node.type === 'MemberExpression' && !node.computed
    && node.object && node.object.type === 'Identifier' && node.object.name === 'block'
    && node.property && node.property.type === 'Identifier'
    && (node.property.name === 'timestamp' || node.property.name === 'number');
}

// Every block-entropy source inside an expression subtree.
// A blockhash call counts as one source and its arguments
// are NOT descended into: the argument is a block selector,
// not entropy (same rule as the context walk above).
//
// Round 199: a block clock used as the minuend of a
// subtraction (`block.timestamp - market.lastUpdate`,
// `block.number - startBlock`) is a DURATION — elapsed
// time / block count, the interest-accrual shape in
// AdaptiveCurveMathLib.computeBorrowRate (round 145
// audit, FP sweep rounds 153-198) — not an entropy
// source, so it does not seed division taint. Only the
// minuend position is excused, and only for the two
// clock sources: `blockhash(...) - x` and
// `block.prevrandao - x` stay entropy (subtracting from
// a hash does not sanitize it), and a clock anywhere
// else in the expression still counts. The subtrahend
// is still visited, so `block.timestamp - block.number`
// keeps the subtrahend as a source.
function collectEntropySources(node) {
  const sources = [];
  (function visit(current) {
    if (!current || typeof current !== 'object') return;
    if (Array.isArray(current)) {
      for (const item of current) visit(item);
      return;
    }
    if (current.type === 'BinaryExpression' && current.operator === '-'
      && isBlockClock(current.left)) {
      visit(current.right);
      return;
    }
    if (isBlockEntropy(current)) {
      sources.push(current);
      return;
    }
    for (const value of Object.values(current)) visit(value);
  })(node);
  return sources;
}

// Identifier names read inside an expression subtree. The
// property of a non-computed member access
// (`block.timestamp`) is not a variable read, so only its
// object is visited.
function collectIdentifiers(node) {
  const names = [];
  (function visit(current) {
    if (!current || typeof current !== 'object') return;
    if (Array.isArray(current)) {
      for (const item of current) visit(item);
      return;
    }
    if (current.type === 'Identifier') {
      names.push(current.name);
      return;
    }
    if (current.type === 'MemberExpression' && !current.computed) {
      visit(current.object);
      return;
    }
    for (const value of Object.values(current)) visit(value);
  })(node);
  return names;
}

// The division sites inside an expression subtree, by
// object identity against the recorded division list.
function divisionsInSubtree(node, divisions) {
  const found = [];
  walkNodes(node, (current) => {
    for (const division of divisions) {
      if (current === division.node) found.push(division);
    }
  });
  return found;
}

function sourceSite(node) {
  return { text: renderExpression(node), line: node.line, column: node.column };
}

function dedupSites(sites) {
  const seen = new Set();
  const out = [];
  for (const site of sites) {
    const key = `${site.line}:${site.column}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(site);
  }
  return out;
}

// Collect the division-context sites in one function body,
// in three steps, all inside this one body — nothing here
// crosses a function boundary:
//   1. Taint: a variable initialized or assigned from a
//      block-entropy source (any shape isBlockEntropy
//      knows, casts included) is entropy-derived. Taint
//      follows re-assignment through the same function
//      until no new name is tainted (fixpoint); the first
//      source recorded for a name wins.
//   2. Division: a `/` whose dividend (left operand) is
//      entropy-derived — directly a block-entropy source,
//      or a tainted variable — is a division site carrying
//      the entropy source(s) behind it. The divisor side
//      is not checked: dividing BY entropy is not the
//      bit-extraction shape.
//   3. Branch use: the division result, or a variable
//      derived from it through further assignments (again
//      single-function, fixpoint), must reach a branch
//      condition (`if` / `while` / `for` / `do-while` test,
//      ternary test) or a comparison (`==`, `!=`, `<`,
//      `<=`, `>`, `>=`). A division whose result is only
//      stored, logged, or returned is not a site.
// Returns sites shaped like collectWeakRandomnessSites'
// — { source, context } — plus divisionLine (the `/`)
// and branchLine (the first branch/comparison use).
function collectDivisionSites(fn) {
  // Step 0: every local binding in the function — a
  // declaration initializer or an assignment right side.
  const bindings = [];
  walkNodes(fn.body, (node) => {
    if (node.type === 'VariableDeclarationStatement') {
      for (const declaration of node.declarations || []) {
        if (declaration && declaration.name && declaration.initialValue) {
          bindings.push({ name: declaration.name, rhs: declaration.initialValue });
        }
      }
      if (node.initialValue) {
        for (const declaration of node.declarations || []) {
          if (declaration && declaration.name) {
            bindings.push({ name: declaration.name, rhs: node.initialValue });
          }
        }
      }
    } else if (node.type === 'AssignmentExpression'
      && node.left && node.left.type === 'Identifier' && node.right) {
      bindings.push({ name: node.left.name, rhs: node.right });
    }
  });

  // Step 1: taint, to a fixpoint.
  const tainted = new Map();
  let changed = true;
  while (changed) {
    changed = false;
    for (const { name, rhs } of bindings) {
      if (tainted.has(name)) continue;
      const direct = collectEntropySources(rhs);
      if (direct.length > 0) {
        tainted.set(name, sourceSite(direct[0]));
        changed = true;
        continue;
      }
      for (const id of collectIdentifiers(rhs)) {
        if (tainted.has(id)) {
          tainted.set(name, tainted.get(id));
          changed = true;
          break;
        }
      }
    }
  }

  // Step 2: division sites.
  const divisions = [];
  walkNodes(fn.body, (node) => {
    if (node.type !== 'BinaryExpression' || node.operator !== '/') return;
    const sources = [];
    for (const source of collectEntropySources(node.left)) sources.push(sourceSite(source));
    for (const id of collectIdentifiers(node.left)) {
      if (tainted.has(id)) sources.push(tainted.get(id));
    }
    const deduped = dedupSites(sources);
    if (deduped.length === 0) return;
    divisions.push({ node, line: node.line, column: node.column, sources: deduped });
  });

  // Step 3a: division-derived names, to a fixpoint. A name
  // is derived when its right side holds a division site
  // or reads a name that already is.
  const derived = new Map();
  changed = true;
  while (changed) {
    changed = false;
    for (const { name, rhs } of bindings) {
      if (derived.has(name)) continue;
      const sources = [];
      let divisionLine = null;
      for (const division of divisionsInSubtree(rhs, divisions)) {
        sources.push(...division.sources);
        if (divisionLine === null) divisionLine = division.line;
      }
      for (const id of collectIdentifiers(rhs)) {
        if (derived.has(id)) {
          sources.push(...derived.get(id).sources);
          if (divisionLine === null) divisionLine = derived.get(id).divisionLine;
        }
      }
      const deduped = dedupSites(sources);
      if (deduped.length === 0) continue;
      derived.set(name, { sources: deduped, divisionLine });
      changed = true;
    }
  }

  // Step 3b: branch/comparison uses. Each entropy source
  // behind a use is one site, pinned to the division line
  // and the branch line of the first use found.
  const sites = [];
  const seen = new Set();
  function recordUse(useNode, branchLine) {
    const hits = [];
    for (const division of divisionsInSubtree(useNode, divisions)) {
      hits.push({ sources: division.sources, divisionLine: division.line });
    }
    for (const id of collectIdentifiers(useNode)) {
      if (derived.has(id)) {
        hits.push({ sources: derived.get(id).sources, divisionLine: derived.get(id).divisionLine });
      }
    }
    for (const { sources, divisionLine } of hits) {
      for (const source of sources) {
        const key = `${source.line}:${source.column}`;
        if (seen.has(key)) continue;
        seen.add(key);
        sites.push({ source, context: 'division', divisionLine, branchLine });
      }
    }
  }
  walkNodes(fn.body, (node) => {
    if (node.type === 'IfStatement' || node.type === 'WhileStatement'
      || node.type === 'ForStatement' || node.type === 'DoWhileStatement') {
      if (node.test) recordUse(node.test, node.line);
    } else if (node.type === 'ConditionalExpression') {
      if (node.test) recordUse(node.test, node.line);
    } else if (node.type === 'BinaryExpression' && COMPARISON_OPERATORS.has(node.operator)) {
      recordUse(node, node.line);
    }
  });
  return sites;
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const findings = [];
  for (const contract of contracts) {
    for (const fn of contract.functions || []) {
      if (!fn.body) continue;
      const sites = collectWeakRandomnessSites(fn);
      const known = new Set(sites.map((site) => `${site.source.line}:${site.source.column}`));
      for (const site of collectDivisionSites(fn)) {
        // Priority: hash > modulo > seed > division. A site
        // already flagged by an earlier context keeps it.
        const key = `${site.source.line}:${site.source.column}`;
        if (known.has(key)) continue;
        known.add(key);
        sites.push(site);
      }
      for (const site of sites) {
        findings.push(makeFinding({
          source: site.source,
          context: site.context,
          divisionLine: site.divisionLine,
          branchLine: site.branchLine,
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
// the weak-randomness analysis instead.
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
function solidityWeakRandomnessDetector(input, defaults) {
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

module.exports = solidityWeakRandomnessDetector;
module.exports.solidityWeakRandomnessDetector = solidityWeakRandomnessDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
