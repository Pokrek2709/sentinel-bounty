// Solidity unprotected-initializer detector (Phase 5,
// round 109): flags an external/public `initialize()`
// function that carries neither the `initializer` (or
// `reinitializer`) modifier nor any access control —
// the unprotected-initializer shape (SWC-112's
// initialization half): anyone can call it and
// re-initialize the contract, typically taking
// ownership.
// CWE-862 (Missing Authorization), not CWE-284: the
// flaw is the absence of an authorization check on the
// initialization entry point. CWE-284 (Improper Access
// Control) is the broader parent — it covers a check
// that exists but is wrong or incomplete.
//
// Scope, per the approved round-109 brief: the function
// is flagged only when BOTH are missing — no
// `initializer`/`reinitializer` modifier AND no access
// control (the guard rule lives in sol-guards.js and is
// shared with the access-control detector). An
// initialize() with onlyOwner but no `initializer`
// modifier is NOT flagged: the owner re-initializing is
// a lesser issue, and the modifier is the primary guard
// against re-initialization. An initialize() with the
// `initializer` modifier but no access control is NOT
// flagged either — the modifier itself is the
// protection (it makes the second call revert).
//
// This is a SEPARATE analysis path like the reentrancy
// detector: it runs on the Solidity subset AST from
// sol-parser.js, NOT on the JavaScript taint engine.
// The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// guard helpers in sol-guards.js — all language-neutral.
//
// Deliberately NOT modeled (pinned by tests):
//   - whether the contract is actually upgradeable —
//     the detector does not verify inheritance from
//     Initializable / UUPSUpgradeable or the absence
//     of a constructor. A function named `initialize`
//     on a non-upgradeable contract is still flagged
//     when it is unprotected: the name signals
//     initialization semantics, and an unprotected
//     function that (re)initializes state is a
//     missing-authorization finding either way.
//   - `onlyInitializing` on initialize() itself IS counted as
//     protection (round 180): OpenZeppelin `onlyInitializing`
//     reverts on any direct external call (`NotInitializing`) —
//     `_initializing` is true only while an
//     `initializer`/`reinitializer`-guarded function executes —
//     so an initialize() carrying only `onlyInitializing` is
//     not an entry point at all. It can only run nested inside
//     an `initializer`/`reinitializer`-guarded call, which is
//     one-shot per version. The round-109 pin worried about
//     hiding a genuinely unprotected entry point behind an
//     unusual pattern; the r180 evidence overturns it: with OZ
//     semantics there is no entry point to hide, because a
//     direct call always reverts. The real-world shape is
//     VaultBridgeTokenInitializer.initialize (Agglayer
//     vault-bridge, round 180) — `external onlyInitializing
//     nonReentrant` — reachable only via delegatecall from
//     `__VaultBridgeToken_init` (internal, `onlyInitializing`)
//     invoked from GenericVaultBridgeToken.initialize /
//     VbETH.initialize (external, `initializer` modifier,
//     one-shot). Residual risk, stated plainly: the check is
//     name-based, like `onlyRecoverer` / `onlyOtherBridge` /
//     `onlyEOA` in sol-guards.js — a contract defining its own
//     non-OZ `onlyInitializing` with weaker semantics would be
//     missed, because the detector cannot resolve the modifier
//     body cross-file. The narrowing applies ONLY here, ONLY
//     to a function named `initialize`: sol-guards.js still
//     treats `onlyInitializing` as NOT an access-control guard,
//     which is correct for general sensitive functions (it is
//     not authorization, it is unreachability as an entry
//     point).
//   - the one-shot boolean-flag narrowing (round 179,
//     require form round 199): `if (<bool state flag>)
//     revert ...;` or `require(!<bool state flag>, ...);`
//     + `<flag> = true;` in the same body, check before
//     set, IS counted as protection
//     (hasOneShotFlagGuard) — the second call reverts
//     exactly as the `initializer` modifier would make
//     it. The require form is the LidoLend / IrmRouter
//     shape (round 145 audit, FP sweep rounds 153-198):
//     `bool public isInitialized;` locked true in the
//     constructor, `require(!isInitialized, ...)` then
//     `isInitialized = true;` in initialize(). A nested
//     check or set, a check without the set, or a set
//     before the check are NOT excused.
//   - constructors on upgradeable contracts (a
//     constructor that sets state in an upgradeable
//     contract is a different class — the constructor
//     runs once at deployment, not through the proxy).
//   - cross-file bases (pin round 108): an initialize()
//     inherited from a base in another file is not
//     analyzed — UNLESS the caller supplies a fileIndex
//     (round 188, F-01 cross-file half): `analyzeSolidity`
//     takes an optional second argument, a file index
//     built by `sol-file-index.js` (`buildFileIndex`)
//     over the repo tree, and a `super.initialize()`
//     delegation then resolves the base through the real
//     import graph. The RECORD path (`scanRecord`, the
//     CLI, `runDetector`) carries the index's raw material
//     serializably — `record.files: [{ filename, content
//     }]` (round 190, F-01 record-schema decision) — and
//     the detector rebuilds the live index from it on
//     every scan (`fileIndexForRecord` in
//     `sol-file-index.js`); a live in-process
//     `record.fileIndex` is still honored when it arrives
//     intact. A record without `files` falls back to a
//     single-file index over its own content, which
//     cannot add a cross-file base — so a bare record
//     still analyzes exactly one file. The record's
//     `filename` must match its entry in `files` for
//     import resolution to find it (the caller that
//     builds the record owns that).
// A finding here is a candidate for manual review —
// the same posture as every detector in this repo: a
// precise, evidence-backed signal, not a verdict.
'use strict';

const parseSolidity = require('./sol-parser.js');
const { SolParseError } = require('./sol-parser.js');
const {
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./taint-engine.js');
const { normalizeRawFinding } = require('./normalized-record.js');
const { hasAccessControl, walkExpression } = require('./sol-guards.js');
const {
  fileIndexForRecord,
} = require('./sol-file-index.js');

const DETECTOR_NAME = 'solidity-unprotected-initializer';
const EXTERNAL_VISIBILITY = new Set(['external', 'public']);
const INITIALIZER_MODIFIERS = new Set(['initializer', 'reinitializer']);
// Round 180: `onlyInitializing` (OpenZeppelin Initializable)
// excuses an initialize() — see the header note. A direct
// external call always reverts (`NotInitializing`), so the
// function is not an entry point; it runs only nested inside
// an initializer/reinitializer-guarded (one-shot) call.
const ONLY_INITIALIZING = 'onlyInitializing';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// --- findings ------------------------------------------------------------

const IMPACT = 'Anyone can call initialize() and re-initialize the contract — typically setting themselves as owner, resetting balances, or re-running one-time setup — because the function carries neither the `initializer` modifier (which would make a second call revert) nor any access control. The classic outcome is an ownership takeover of an upgradeable contract.';
const REMEDIATION = 'Add the `initializer` modifier (OpenZeppelin Initializable) to initialize() so it can run exactly once, and restrict who may call it with an access-control modifier (onlyOwner or a role check) or a require(msg.sender == ...) guard. If the contract is not upgradeable, rename the function or protect it anyway — a public function named initialize that anyone may call is a standing invitation.';

function makeFinding({ functionName, contractName, line, column, modifiers }) {
  const where = `line ${line}, column ${column}`;
  const notes = `function ${functionName} in contract ${contractName} at line ${line} has no initializer/reinitializer modifier and no access control (no onlyOwner/role modifier, no require(msg.sender == ...) check, no if-revert guard); modifiers present: ${modifiers.length > 0 ? modifiers.join(', ') : 'none'}`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, functionName, line, column, 'unprotected-initializer'),
    title: `Unprotected initializer ${functionName} in ${contractName}`,
    vulnerability_type: 'broken access control',
    description: `Function ${functionName} in contract ${contractName} is an initializer with neither the \`initializer\` modifier nor any access control. Anyone can call it and re-initialize the contract.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-862',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-unprotected-initializer --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${functionName} at ${where}.`,
      'Verify out of band whether the contract is upgradeable and whether initialize() is meant to be callable more than once — a deliberately re-runnable initializer is a false positive by design, and the detector cannot tell intent.',
    ],
    proof_of_concept: `Matched initialize() at ${where} in contract ${contractName}: no initializer/reinitializer modifier and no access control`,
    evidence: [{
      type: 'ast-function',
      kind: 'unprotected-initializer',
      function: functionName,
      contract: contractName,
      line,
      column,
      modifiers,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- analysis ------------------------------------------------------------

// --- one-shot boolean-flag narrowing (round 179) ------------------------------

// Is this statement (or block) revert-only: a single
// `revert ...;` and nothing else? Same shape as the
// round-178 tx-origin narrowing (see
// solidity-tx-origin.js isRevertOnly): a RevertStatement
// directly (`if (c) revert(...);`), or a block holding
// exactly one RevertStatement (`if (c) { revert(...); }`).
function isRevertOnly(node) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'RevertStatement') return true;
  if (node.type === 'BlockStatement') {
    const body = node.body || [];
    return body.length === 1 && body[0].type === 'RevertStatement';
  }
  return false;
}

// Does this initialize() carry a manual one-shot guard: a
// `bool` state variable (e.g. `bool internal initialized;`)
// that the body checks with a top-level `if (<flag>) revert
// ...;` or `require(!<flag>, ...);` BEFORE a top-level
// assignment `<flag> = true;`? The second call then
// reverts exactly as the `initializer` modifier would make
// it — the FaultDisputeGame shape (op-contracts anchor
// e50f6546, round 179) and the LidoLend / IrmRouter shape
// (round 199: `require(!isInitialized, ...)`), where
// initialize() has no `initializer` modifier and no access
// control, yet re-initialization is impossible.
//
// Excused only when ALL of these hold:
//   - the flag is a `bool` state variable declared in THIS
//     contract (stateVars, typeText `bool`);
//   - a top-level check in the body: either an IfStatement
//     testing the BARE flag identifier in positive position
//     (no negation, no `== true` wrapper) with a
//     revert-only consequent and NO else branch, or a
//     `require(...)` call whose FIRST argument is exactly
//     `!<flag>` (round 199 — a compound require argument
//     such as `require(!flag && x)` is not this shape);
//   - a top-level assignment `<flag> = true;` exists in
//     the body, AFTER the check (a set before the check
//     would revert the first call too);
//   - check and set name the SAME identifier.
//
// Deliberately NOT excused: a flag check without the set
// (broken guard — the flag never flips); a set without
// the check (no protection at all); a check or set nested
// inside a branch or loop (it may not run); a check on a
// flag that is not a bool state variable of this contract
// (a parameter or a shadowed local is not the guard).
function hasOneShotFlagGuard(fn, contract) {
  if (!fn.body || fn.body.type !== 'BlockStatement') return false;
  const boolFlags = new Set();
  for (const sv of contract.stateVars || []) {
    if (sv && sv.typeText === 'bool' && typeof sv.name === 'string' && sv.name !== '') {
      boolFlags.add(sv.name);
    }
  }
  if (boolFlags.size === 0) return false;
  const statements = fn.body.body || [];
  let checkIndex = -1;
  let checkFlag = null;
  let setIndex = -1;
  let setFlag = null;
  for (let i = 0; i < statements.length; i += 1) {
    const stmt = statements[i];
    if (stmt.type === 'IfStatement' && !stmt.alternate && isRevertOnly(stmt.consequent)
      && stmt.test && stmt.test.type === 'Identifier' && boolFlags.has(stmt.test.name)
      && checkIndex === -1) {
      checkIndex = i;
      checkFlag = stmt.test.name;
    }
    // Round 199: the require form of the same check —
    // a top-level `require(!<flag>, ...);` statement.
    // The first argument must be exactly the negated
    // bare flag; anything compound stays flagged.
    if (stmt.type === 'ExpressionStatement' && stmt.expression
      && stmt.expression.type === 'CallExpression'
      && stmt.expression.callee && stmt.expression.callee.type === 'Identifier'
      && stmt.expression.callee.name === 'require'
      && checkIndex === -1) {
      const arg = (stmt.expression.arguments || [])[0];
      if (arg && arg.type === 'UnaryExpression' && arg.operator === '!'
        && arg.argument && arg.argument.type === 'Identifier'
        && boolFlags.has(arg.argument.name)) {
        checkIndex = i;
        checkFlag = arg.argument.name;
      }
    }
    if (stmt.type === 'ExpressionStatement' && stmt.expression
      && stmt.expression.type === 'AssignmentExpression'
      && stmt.expression.operator === '='
      && stmt.expression.left && stmt.expression.left.type === 'Identifier'
      && boolFlags.has(stmt.expression.left.name)
      && stmt.expression.right && stmt.expression.right.type === 'Literal'
      // sol-parser represents a boolean literal as the
      // STRING 'true', not boolean true — accept both
      // spellings so the set is not silently missed.
      && (stmt.expression.right.value === true || stmt.expression.right.value === 'true')
      && setIndex === -1) {
      setIndex = i;
      setFlag = stmt.expression.left.name;
    }
  }
  return checkIndex !== -1 && setIndex !== -1 && checkIndex < setIndex && checkFlag === setFlag;
}

// Does this initialize() delegate to a one-shot
// `super.initialize()` — a call to the base
// contract's initialize() in the same file, where the
// base's initialize() is itself one-shot (the
// `initializer` / `reinitializer` modifier,
// `onlyInitializing`, or a one-shot flag guard)? The
// PermissionedDisputeGame shape (round 179): PDG
// .initialize() calls super.initialize(), and the base
// FaultDisputeGame.initialize() is held by the
// `initialized` flag — so re-initialization is
// impossible through PDG either. Only a same-file base
// is resolved (a base from another file has no body
// here, so its initialize() cannot be checked — that
// delegation stays flagged). The base's initialize()
// is checked directly, not recursively: a delegation
// chain (A -> B -> C) is not followed — pinned as a
// known limitation.
//
// Round 188: with a `fileIndex` (and the record's
// `filename` when present, so the import graph selects
// the right copy of a base that exists in several
// files), a base from ANOTHER file resolves the same
// way — the base's initialize() is checked with the
// same one-shot tests, reading the base's state
// variables from the index record. Without an index
// the cross-file delegation stays flagged, exactly as
// before.
function delegatesToOneShotInitializer(fn, contract, byName, fileIndex, file) {
  if (!fn.body) return false;
  let callsSuperInitialize = false;
  walkExpression(fn.body, (node) => {
    if (callsSuperInitialize) return;
    if (node.type === 'CallExpression' && node.callee
      && node.callee.type === 'MemberExpression' && !node.callee.computed
      && node.callee.object && node.callee.object.type === 'Identifier'
      && node.callee.object.name === 'super'
      && node.callee.property && node.callee.property.type === 'Identifier'
      && node.callee.property.name === 'initialize') {
      callsSuperInitialize = true;
    }
  });
  if (!callsSuperInitialize) return false;
  const isOneShot = (baseInit, baseContract) => {
    if ((baseInit.modifiers || []).some((m) => INITIALIZER_MODIFIERS.has(m))) return true;
    if ((baseInit.modifiers || []).includes(ONLY_INITIALIZING)) return true;
    if (hasOneShotFlagGuard(baseInit, baseContract)) return true;
    return false;
  };
  for (const baseName of contract.bases || []) {
    const base = byName.get(baseName);
    if (!base) continue;
    const baseInit = (base.functions || []).find((f) => f.name === 'initialize' && f.body);
    if (!baseInit) continue;
    if (isOneShot(baseInit, base)) return true;
  }
  if (fileIndex && typeof fileIndex.getBaseContract === 'function') {
    for (const baseName of contract.bases || []) {
      if (byName.has(baseName)) continue;
      const record = fileIndex.getBaseContract(baseName, file);
      if (!record || !record.functionsByName) continue;
      const baseInit = record.functionsByName.get('initialize');
      if (!baseInit || !baseInit.body) continue;
      // The index record carries the base's state-variable
      // nodes (`stateVarNodes`, with `typeText`), which is
      // what the flag guard reads.
      if (isOneShot(baseInit, { stateVars: record.stateVarNodes || [] })) return true;
    }
  }
  return false;
}

function analyzeSolidity(source, fileIndex, file) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const byName = new Map(contracts.map((contract) => [contract.name, contract]));
  const findings = [];
  for (const contract of contracts) {
    for (const fn of contract.functions || []) {
      if (fn.kind !== 'function') continue;
      if (fn.name !== 'initialize') continue;
      if (!fn.body) continue;
      if (!EXTERNAL_VISIBILITY.has(fn.visibility)) continue;
      if ((fn.modifiers || []).some((m) => INITIALIZER_MODIFIERS.has(m))) continue;
      // Round 180: `onlyInitializing` on initialize() itself
      // is protection, not a missing guard — a direct call
      // reverts under OZ Initializable, so the function is
      // not an entry point (see the header note for the
      // VaultBridgeTokenInitializer evidence and the
      // name-based residual risk).
      if ((fn.modifiers || []).includes(ONLY_INITIALIZING)) continue;
      // The guard check gets the contract context (round
      // 128): a modifier whose body is itself guarded, or
      // a call to a known-guarded internal auth helper,
      // counts as a guard.
      const guard = hasAccessControl(fn, { contract, byName });
      if (guard.guarded) continue;
      // Round 179/199: a manual one-shot boolean flag
      // (`if (initialized) revert ...;` or
      // `require(!initialized, ...);` + `initialized =
      // true;` in the same body, check before set) is the
      // same one-shot protection as the `initializer`
      // modifier — see hasOneShotFlagGuard.
      if (hasOneShotFlagGuard(fn, contract)) continue;
      // Round 181 (PDG, r179): an initialize() that
      // delegates to `super.initialize()` is protected
      // when the base's initialize() is itself one-shot
      // (modifier, onlyInitializing, or a one-shot flag
      // guard in the same-file base). Round 188: the
      // same delegation through a base in ANOTHER file
      // resolves when a fileIndex is supplied (in
      // process — the record path cannot carry one).
      if (delegatesToOneShotInitializer(fn, contract, byName, fileIndex, file)) continue;
      findings.push(makeFinding({
        functionName: fn.name,
        contractName: contract.name,
        line: fn.line,
        column: fn.column,
        modifiers: [...(fn.modifiers || [])],
      }));
    }
  }
  return findings;
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned; the caller counts those in
// `skipped`. Returns { rawFindings, truncated }.
//
// This envelope follows the reentrancy detector's pattern
// (batch / single, content cap, finding cap, ids from the
// record, normalization through normalizeRawFinding) but
// it is its OWN function: the reentrancy envelope is
// specific to that detector's analysis, and this
// detector's scanRecord parses Solidity and runs the
// initializer analysis instead.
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
    // Round 190 (F-01, record path): the file index is
    // rebuilt from the record on every scan — a live
    // in-process `record.fileIndex` wins when it arrives
    // intact, else the serializable `record.files`
    // (`fileIndexForRecord`; a record without `files`
    // falls back to a single-file index over its own
    // content, which cannot add a cross-file base — so a
    // bare record still analyzes exactly one file). The
    // index is built from data the record already carries
    // and is never written back into it. If index
    // construction itself throws, the scan proceeds
    // without one (fail closed, finding kept).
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
function solidityUnprotectedInitializerDetector(input, defaults) {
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

module.exports = solidityUnprotectedInitializerDetector;
module.exports.solidityUnprotectedInitializerDetector = solidityUnprotectedInitializerDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
