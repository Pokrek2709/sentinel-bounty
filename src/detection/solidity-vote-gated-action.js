// Solidity vote-gated-action detector (round 183, G-22):
// flags an entry function that schedules an arbitrary
// external call behind a governance-votes gate — the
// Selfie shape (Damn Vulnerable DeFi): a flash-loaned
// token balance passes a `getVotes` check, the caller
// queues an action naming any target and calldata, and
// a later execution runs that call with the pool's
// privileges. The votes are counted from the CURRENT
// balance, so temporary holdings — a flash loan taken
// and repaid inside one transaction — control the
// schedule. The real instance is Beanstalk (2022,
// ~$182M): a flash loan bought a governance majority,
// queued a malicious proposal, and drained the protocol.
//
// The rule is contract-level, in three linked halves:
//   1. A VOTES GATE on an external/public entry function
//      F: execution proceeds past the gate only when a
//      `getVotes` check on `msg.sender` holds. The
//      `getVotes` call may live in a same-file
//      private/internal helper (`_hasEnoughVotes` in
//      SimpleGovernance) — the detector resolves calls
//      in the gate condition to same-file function
//      definitions (depth-bounded, cycle-guarded) and
//      substitutes the helper's parameters with the
//      actual arguments, so `getVotes(who)` with
//      `who` <- `msg.sender` counts. Polarity is
//      tracked: `require(gate)` and
//      `if (!gate) revert` both proceed only when the
//      gate holds; `require(!gate)` / `if (gate) revert`
//      are anti-gates and do not count.
//   2. A WRITE: F stores an action — target address and
//      calldata from its parameters — into a state
//      variable M (an assignment to an index of M).
//   3. A STORED-ACTION EXECUTOR in the same contract: a
//      function that loads a local from an index of the
//      same M and performs an external call
//      (`call` / `delegatecall` / `functionCall` /
//      `functionCallWithValue`) on the loaded local's
//      target member with the loaded local's data —
//      the target and calldata come from storage, not
//      from the caller at call time (that shape belongs
//      to solidity-arbitrary-call, which deliberately
//      does NOT flag storage-sourced targets).
//
// One finding per vote-gated entry function, at the
// gate's line, naming the gate, the helper chain, the
// stored action, and the executor.
//
// CWE-284 (Improper Access Control): the votes gate is
// the authorization, and it is improper because it
// counts flash-loanable current balances instead of a
// snapshot or a delegation delay. Not CWE-862: the
// check does not use the wrong principal — it uses the
// wrong SOURCE of voting power. See
// docs/detection-solidity-vote-gated-action-v1.md for
// the full reasoning.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset AST
// from sol-parser.js, NOT on the JavaScript taint engine.
// The only shared code is the finding-id helper
// (findingIdFor), the content / finding caps, the
// finding normalizer (normalizeRawFinding), and the
// expression walker + renderer + call-name helper in
// sol-guards.js — all language-neutral.
//
// NOT modeled (pinned by tests, see the doc):
// a votes gate whose `getVotes` argument is not the
// caller (`getVotes(someoneElse)` — the caller does not
// gain control); a votes-gated function that writes no
// stored action (a plain vote-counted function —
// counting votes is not itself the flaw); a stored
// executor with no votes gate in the contract (a
// scheduled action executed after a delay is
// authorized by the schedule, the arbitrary-call
// detector's documented shape); a votes gate in a
// modifier (not resolved — the gate must be visible in
// the entry function's own body); a helper cycle or a
// helper deeper than 3 calls (resolution stops,
// cycle-guarded); cross-file gates (the helper must be
// defined in the same contract — the pool file of the
// Selfie pair contains no `getVotes` at all, so the
// dvd-selfie-pool label stays no-detector: the flaw
// spans two files and no per-file detector can see it).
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
const {
  walkExpression,
  renderExpression,
  callName,
} = require('./sol-guards.js');

const DETECTOR_NAME = 'solidity-vote-gated-action';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// External-call members whose first argument is the
// calldata to run at the target.
const ARBITRARY_CALLS = new Set([
  'call', 'delegatecall', 'staticcall',
  'functionCall', 'functionCallWithValue',
]);

// Helper resolution is depth-bounded: a gate condition
// may call a helper that calls a helper, but no deeper.
const MAX_HELPER_DEPTH = 3;

// --- findings ------------------------------------------------------------

const IMPACT = 'The caller can borrow voting power for one transaction — a flash loan gives them a temporary majority — pass the votes gate, and schedule an arbitrary call that later executes with the contract\'s privileges. The scheduled call names any target and any calldata, so the attacker can point it at the pool\'s rescue function, an upgrade, or a transfer of all funds, and the delay between scheduling and execution does not help: the attacker already holds the scheduled action.';
const REMEDIATION = 'Do not count governance votes from the current token balance at scheduling time. Count votes from a past snapshot (a checkpoint taken before the current block), require the voting power to be held across a delegation delay, or require the proposer to hold the tokens for a minimum period before they may schedule. A votes gate that a flash loan can satisfy in one transaction is not a gate.';

function makeFinding({ gate, functionName, contractName }) {
  const line = gate.line;
  const column = gate.column;
  const where = `line ${line}, column ${column}`;
  const chain = gate.helperChain.length > 0
    ? ` (resolved through same-file helper${gate.helperChain.length > 1 ? 's' : ''} ${gate.helperChain.join(' -> ')})`
    : '';
  const notes = `function ${functionName} in contract ${contractName} schedules an arbitrary call into ${gate.stateVar} at line ${gate.writeLine}, gated on a getVotes check at ${where}${chain}; ${gate.executor} executes the stored action at line ${gate.executorLine}`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, gate.text, line, column, 'vote-gated-action'),
    title: `Vote-gated scheduling of an arbitrary call in ${functionName}`,
    vulnerability_type: 'improper access control',
    description: `Function ${functionName} in contract ${contractName} lets any caller who passes a getVotes check (${gate.text} at ${where}${chain}) schedule an arbitrary external call — target and calldata stored into ${gate.stateVar} and later executed by ${gate.executor} — so a flash-loaned token balance buys temporary governance control over the contract.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-284',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-vote-gated-action --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${gate.text} at ${where}.`,
      'Verify out of band whether the votes counted by the gate can be flash-loaned — a snapshot, a delegation delay, or a holding period makes the finding a false positive, and the detector cannot prove any of them statically.',
    ],
    proof_of_concept: `Matched ${gate.text} at ${where}: vote-gated scheduling of a stored arbitrary call`,
    evidence: [{
      type: 'ast-expression',
      kind: 'vote-gated-action',
      function: functionName,
      contract: contractName,
      line,
      column,
      gate: gate.text,
      helperChain: gate.helperChain,
      stateVar: gate.stateVar,
      writeLine: gate.writeLine,
      executor: gate.executor,
      executorLine: gate.executorLine,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- analysis ------------------------------------------------------------

// Is this node a `msg.sender` member expression?
function isMsgSender(node) {
  return !!node && node.type === 'MemberExpression' && !node.computed
    && node.object && node.object.type === 'Identifier' && node.object.name === 'msg'
    && node.property && node.property.type === 'Identifier' && node.property.name === 'sender';
}

// Apply a parameter substitution map (param name ->
// argument node) to an expression, following one level
// of identifier replacement. Only identifiers are
// substituted; anything else is returned as-is.
function substitute(node, subst) {
  if (!node || typeof node !== 'object') return node;
  if (node.type === 'Identifier' && subst && Object.prototype.hasOwnProperty.call(subst, node.name)) {
    return subst[node.name];
  }
  return node;
}

// Is this node a `getVotes` member call whose first
// argument is `msg.sender` (after substitution)?
function isVotesCallOnSender(node, subst) {
  if (!node || node.type !== 'CallExpression') return false;
  const callee = node.callee;
  if (!callee || callee.type !== 'MemberExpression' || callee.computed) return false;
  const prop = callee.property;
  if (!prop || prop.type !== 'Identifier' || prop.name !== 'getVotes') return false;
  const args = node.arguments || [];
  if (args.length < 1) return false;
  return isMsgSender(substitute(args[0], subst));
}

// Generic recursive walk over an AST subtree, calling
// `visit` on every node. The shared walkExpression does
// the same, but this local walk is used where the
// visitor needs to stop descending (returning false
// prunes the subtree).
function walk(node, visit) {
  if (!node || typeof node !== 'object') return;
  if (visit(node) === false) return;
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) {
      for (const item of value) walk(item, visit);
    } else if (value && typeof value === 'object' && value.type) {
      walk(value, visit);
    }
  }
}

// Does this subtree contain a `getVotes` call on
// `msg.sender` — directly, or through a same-file
// helper call resolved with parameter substitution?
// This is a CONTAINS check (dependency, not position):
// it descends everywhere, including under `||`, because
// the question is whether the value depends on votes at
// all. `helpers` maps helper name -> function node;
// `depth` bounds the resolution; `visited` guards
// cycles; `subst` maps the current scope's parameter
// names to argument nodes. Returns the helper chain
// (empty for a direct call) or null. Substitution
// composes one level: an actual argument that is itself
// a parameter of the enclosing scope is substituted
// before it is bound to the nested helper's parameter.
function findVotesCall(node, helpers, depth, visited, subst) {
  let found = null;
  walk(node, (current) => {
    if (found) return false;
    if (current.type !== 'CallExpression') return;
    if (isVotesCallOnSender(current, subst)) {
      found = [];
      return false;
    }
    const callee = current.callee;
    if (callee && callee.type === 'Identifier' && helpers.has(callee.name)
      && depth < MAX_HELPER_DEPTH && !visited.has(callee.name)) {
      const helper = helpers.get(callee.name);
      if (!helper.body) return;
      const nextSubst = {};
      const params = helper.params || [];
      const args = current.arguments || [];
      params.forEach((param, index) => {
        if (param && param.name && args[index]) nextSubst[param.name] = substitute(args[index], subst);
      });
      const nextVisited = new Set(visited);
      nextVisited.add(callee.name);
      const chain = findVotesCall(helper.body, helpers, depth + 1, nextVisited, nextSubst);
      if (chain !== null) {
        found = [callee.name, ...chain];
        return false;
      }
    }
    return;
  });
  return found;
}

// Is a return statement's expression the literal
// `false`? Such a return can never be the true path,
// so it is ignored when judging whether a helper's
// true-returning paths are votes-dependent.
function isLiteralFalse(node) {
  return !!node && node.type === 'Literal' && node.value === 'false';
}

// Does this expression mention any of these local
// names as an identifier?
function mentionsLocal(node, names) {
  let found = false;
  walk(node, (current) => {
    if (found) return false;
    if (current.type === 'Identifier' && names.has(current.name)) found = true;
  });
  return found;
}

// The votes chain of a helper function, or null: every
// true-returning path of the helper must be
// votes-dependent — its return expression contains a
// `getVotes` call on `msg.sender` (after substitution)
// or mentions a local assigned from such a call. A
// helper that ORs a votes check with another condition
// fails this test, so it is not treated as a votes
// gate. Returns the chain of the first votes call
// found in the helper body.
function helperVotesChain(helper, helpers, depth, visited, subst) {
  if (!helper.body) return null;
  const votesLocals = new Set();
  // Fixpoint: a local assigned from a votes-derived value,
  // or from another votes-derived local, is votes-derived.
  // The derivation check is the necessary-true resolver,
  // not a contains check: `x = getVotes(who) > 0 ||
  // isAdmin(who)` does NOT make `x` votes-derived, because
  // the OR lets the value be true without votes.
  let changed = true;
  while (changed) {
    changed = false;
    walk(helper.body, (node) => {
      if (node.type === 'VariableDeclarationStatement') {
        for (const d of node.declarations || []) {
          if (!d || !d.name || !d.initialValue || votesLocals.has(d.name)) continue;
          if (resolveVotesInExpr(d.initialValue, helpers, depth, visited, subst) !== null
            || mentionsLocal(d.initialValue, votesLocals)) {
            votesLocals.add(d.name);
            changed = true;
          }
        }
      }
      if (node.type === 'AssignmentExpression' && node.operator === '='
        && node.left && node.left.type === 'Identifier' && !votesLocals.has(node.left.name)) {
        if (resolveVotesInExpr(node.right, helpers, depth, visited, subst) !== null
          || mentionsLocal(node.right, votesLocals)) {
          votesLocals.add(node.left.name);
          changed = true;
        }
      }
    });
  }
  const returns = [];
  walk(helper.body, (node) => {
    if (node.type === 'ReturnStatement') returns.push(node);
  });
  if (returns.length === 0) return null;
  for (const ret of returns) {
    if (!ret.argument || isLiteralFalse(ret.argument)) continue;
    const dependent = resolveVotesInExpr(ret.argument, helpers, depth, visited, subst) !== null
      || mentionsLocal(ret.argument, votesLocals);
    if (!dependent) return null;
  }
  return findVotesCall(helper.body, helpers, depth, visited, subst);
}

// A votes check in NECESSARY-TRUE position: proceeding
// requires a `getVotes` check on `msg.sender` to hold.
// Only `&&` is descended (a conjunct is necessary for
// the whole AND); `||` is never descended — a votes
// check under an OR is an allow-list half, not a gate
// (the pattern-08 lesson from the tx.origin detector).
// Returns { chain } or null.
function resolveVotesInExpr(node, helpers, depth, visited, subst) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'BinaryExpression' && node.operator === '&&') {
    return resolveVotesInExpr(node.left, helpers, depth, visited, subst)
      || resolveVotesInExpr(node.right, helpers, depth, visited, subst);
  }
  if (node.type === 'BinaryExpression' && node.operator === '||') return null;
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    return resolveVotesInExprFalse(node.argument, helpers, depth, visited, subst);
  }
  if (node.type === 'BinaryExpression'
    && (node.operator === '>' || node.operator === '>=' || node.operator === '!=')) {
    // A threshold comparison: proceeding requires the caller's
    // votes to clear a threshold (`getVotes(msg.sender) > 0`,
    // `>= minVotes`, `!= 0`). Exactly one side may be
    // votes-derived — a comparison of two vote counts is not
    // a "caller has votes" gate, and `==` / `<` / `<=`
    // (exact or capped votes) are not gates either: a flash
    // loan gives MORE votes, so a cap blocks the attacker.
    const leftChain = findVotesCall(node.left, helpers, depth, visited, subst);
    const rightChain = findVotesCall(node.right, helpers, depth, visited, subst);
    if ((leftChain !== null) !== (rightChain !== null)) {
      return { chain: leftChain !== null ? leftChain : rightChain };
    }
    return null;
  }
  if (node.type === 'CallExpression') {
    if (isVotesCallOnSender(node, subst)) return { chain: [] };
    const callee = node.callee;
    if (callee && callee.type === 'Identifier' && helpers.has(callee.name)
      && depth < MAX_HELPER_DEPTH && !visited.has(callee.name)) {
      const helper = helpers.get(callee.name);
      if (!helper.body) return null;
      const nextSubst = {};
      const params = helper.params || [];
      const args = node.arguments || [];
      params.forEach((param, index) => {
        if (param && param.name && args[index]) nextSubst[param.name] = substitute(args[index], subst);
      });
      const nextVisited = new Set(visited);
      nextVisited.add(callee.name);
      const chain = helperVotesChain(helper, helpers, depth + 1, nextVisited, nextSubst);
      if (chain !== null) return { chain: [callee.name, ...chain] };
    }
    return null;
  }
  return null;
}

// A votes check in NECESSARY-FALSE position: proceeding
// requires the node to be false, and a votes check is
// necessary for that. `||` is descended (both sides
// must be false); `&&` is never descended (proceeding
// requires only one side false — no necessary conjunct);
// `!` flips back to necessary-true. Returns { chain }
// or null.
function resolveVotesInExprFalse(node, helpers, depth, visited, subst) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'BinaryExpression' && node.operator === '||') {
    return resolveVotesInExprFalse(node.left, helpers, depth, visited, subst)
      || resolveVotesInExprFalse(node.right, helpers, depth, visited, subst);
  }
  if (node.type === 'BinaryExpression' && node.operator === '&&') return null;
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    return resolveVotesInExpr(node.argument, helpers, depth, visited, subst);
  }
  return null;
}

// Is this statement (or block) revert-only: a single
// `revert ...;` and nothing else?
function isRevertOnly(node) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'RevertStatement') return true;
  if (node.type === 'BlockStatement') {
    const body = node.body || [];
    return body.length === 1 && body[0].type === 'RevertStatement';
  }
  return false;
}

// The vote-gate sites in one function body: each is
// { text, line, column, helperChain } — a condition
// that must hold for execution to proceed, containing
// a `getVotes` check on `msg.sender` in
// necessary-true position (direct or helper-resolved).
// `require(...)` / `assert(...)` arguments and
// `if`-with-revert-alternate tests must hold as
// written; `if`-with-revert-consequent tests must hold
// NEGATED, so they are scanned with the false-position
// resolver. A votes check under an `||` is never a
// gate, in any form.
function findVoteGates(body, helpers) {
  const gates = [];
  function record(node, resolved) {
    if (resolved !== null) {
      gates.push({
        text: renderExpression(node),
        line: node.line,
        column: node.column,
        helperChain: resolved.chain,
      });
    }
  }
  walkExpression(body, (node) => {
    if (node.type === 'IfStatement') {
      if (isRevertOnly(node.consequent)
        && !(node.alternate && isRevertOnly(node.alternate))) {
        // Proceeding requires NOT the test.
        record(node.test, resolveVotesInExprFalse(node.test, helpers, 0, new Set(), null));
      } else if (node.alternate && isRevertOnly(node.alternate)) {
        // Proceeding requires the test.
        record(node.test, resolveVotesInExpr(node.test, helpers, 0, new Set(), null));
      }
      return;
    }
    if (node.type === 'CallExpression' && node.callee && node.callee.type === 'Identifier'
      && (node.callee.name === 'require' || node.callee.name === 'assert')
      && (node.arguments || []).length >= 1) {
      // Proceeding requires the first argument.
      record(node.arguments[0], resolveVotesInExpr(node.arguments[0], helpers, 0, new Set(), null));
    }
  });
  return gates;
}


// The root identifier name of an expression (`a` for
// `a.b`, `a[0]`, `a`), or null when the expression has
// no identifier root.
function rootName(node) {
  let current = node;
  while (current) {
    if (current.type === 'Identifier') return current.name;
    if (current.type === 'MemberExpression') { current = current.object; continue; }
    return null;
  }
  return null;
}

// The state variables a function body writes into by
// index (`M[...] = ...`): map state-var name -> first
// write line. Only assignments whose left side is a
// computed member access rooted at a state variable
// count — a plain local write is not a stored action.
function indexedStateWrites(body, stateVars) {
  const writes = new Map();
  walkExpression(body, (node) => {
    if (node.type !== 'AssignmentExpression' || node.operator !== '=') return;
    const left = node.left;
    if (!left || left.type !== 'MemberExpression' || !left.computed) return;
    const root = rootName(left);
    if (root !== null && stateVars.has(root) && !writes.has(root)) {
      writes.set(root, left.line);
    }
  });
  return writes;
}

// The stored-action executors in one contract: for each
// function, the locals loaded from an index of a state
// variable (`L = M[...]`) and any arbitrary external
// call on such a local's target member
// (`L.target.call(data)` / `L.target
// .functionCallWithValue(data, value)`). Returns
// executor records { function, line, stateVar, local }.
function findExecutors(contract, stateVars) {
  const executors = [];
  for (const fn of contract.functions || []) {
    if (!fn.body) continue;
    const loaded = new Map();
    walkExpression(fn.body, (node) => {
      if (node.type === 'VariableDeclarationStatement') {
        for (const d of node.declarations || []) {
          if (!d || !d.name || !d.initialValue) continue;
          const init = d.initialValue;
          if (init.type === 'MemberExpression' && init.computed) {
            const root = rootName(init);
            if (root !== null && stateVars.has(root)) loaded.set(d.name, root);
          }
        }
      }
    });
    if (loaded.size === 0) continue;
    walkExpression(fn.body, (node) => {
      if (node.type !== 'CallExpression') return;
      const name = callName(node);
      if (!name || !ARBITRARY_CALLS.has(name)) return;
      if (!node.callee || node.callee.type !== 'MemberExpression') return;
      const target = node.callee.object;
      if (!target || target.type !== 'MemberExpression' || target.computed) return;
      const local = rootName(target);
      if (local === null || !loaded.has(local)) return;
      executors.push({
        function: fn.name,
        line: node.line,
        stateVar: loaded.get(local),
        local,
      });
    });
  }
  return executors;
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const findings = [];
  for (const contract of contracts) {
    const stateVars = new Set((contract.stateVars || []).map((v) => v.name).filter(Boolean));
    const helpers = new Map();
    for (const fn of contract.functions || []) {
      if (fn.name && fn.visibility !== 'external' && fn.visibility !== 'public') {
        helpers.set(fn.name, fn);
      }
    }
    const executors = findExecutors(contract, stateVars);
    if (executors.length === 0) continue;
    for (const fn of contract.functions || []) {
      if (fn.kind !== 'function') continue;
      if (fn.visibility !== 'external' && fn.visibility !== 'public') continue;
      if (!fn.body) continue;
      const gates = findVoteGates(fn.body, helpers);
      if (gates.length === 0) continue;
      const writes = indexedStateWrites(fn.body, stateVars);
      for (const gate of gates) {
        for (const executor of executors) {
          if (!writes.has(executor.stateVar)) continue;
          findings.push(makeFinding({
            gate: {
              text: gate.text,
              line: gate.line,
              column: gate.column,
              helperChain: gate.helperChain,
              stateVar: executor.stateVar,
              writeLine: writes.get(executor.stateVar),
              executor: executor.function,
              executorLine: executor.line,
            },
            functionName: fn.name,
            contractName: contract.name,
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
// arbitrary-call pattern (batch / single, content cap,
// finding cap, ids from the record, normalization through
// normalizeRawFinding) but it is its OWN function: those
// envelopes are specific to their detectors' analyses,
// and this detector's scanRecord parses Solidity and runs
// the vote-gated-action analysis instead.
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
function solidityVoteGatedActionDetector(input, defaults) {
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

module.exports = solidityVoteGatedActionDetector;
module.exports.solidityVoteGatedActionDetector = solidityVoteGatedActionDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);

