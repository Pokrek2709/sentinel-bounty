// Solidity flash-loan balance-repayment detector
// (round 209, F-04; ERC20 analogue round 210; round
// 212 models the remaining shapes): flags a flash
// loan whose repayment is verified only by the
// contract's raw balance — snapshot
// `address(this).balance` (native ETH) or
// `token.balanceOf(address(this))` (ERC20, round
// 210), hand the funds to a borrower callback, then
// revert unless the balance is back — in a contract
// that ALSO lets anyone `deposit()` into a claimable
// internal balance (`balances[msg.sender] +=
// msg.value`, or the ERC20 form crediting the amount
// pulled in by `transferFrom`) and later withdraw
// it. The borrower repays the loan by depositing the
// borrowed funds: the balance check passes, the
// deposit credits the borrower's internal balance,
// and the borrower withdraws the same funds a second
// time, draining the pool (the
// SideEntranceLenderPool shape, Damn Vulnerable DeFi).
// Neither half is the flaw alone: a balance check is
// an ordinary guard, and a deposit/withdraw ledger is
// ordinary accounting. The flaw is the CONJUNCTION —
// repayment measured in raw balance while the same
// funds can re-enter as a credited deposit. For the
// ERC20 form the token must be proven the same in
// all three legs: state-variable tokens must match
// exactly, while a caller-chosen token parameter
// binds to the other legs' token (the attacker
// passes the pool's token to every entry).
// CWE-841 (Improper Enforcement of Behavioral
// Workflow): the loan workflow enforces "balance
// restored" instead of "loan repaid", and the deposit
// path lets the borrower satisfy the letter of the
// check while keeping a claim on the funds. See
// docs/detection-solidity-flash-loan-balance-repayment-v1.md
// for the full reasoning.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset
// AST from sol-parser.js, NOT on the JavaScript taint
// engine. The only shared code is the finding-id
// helper (findingIdFor), the content / finding caps,
// the finding normalizer (normalizeRawFinding), and
// the expression walker + renderer + access-modifier
// set in sol-guards.js — all language-neutral.
//
// The rule is cross-function within one contract, in
// three parts, all of which must hold:
//   1. A crediting deposit: a payable entry function
//      (external/public) that credits a state mapping
//      `mapping(address => uint...)` by `msg.value`
//      under a `msg.sender` (or caller-chosen
//      parameter) key — directly, or through up to
//      two internal helper hops with parameter
//      substitution back to entry terms (round 212;
//      one hop since round 209). A deposit gated by
//      an access modifier — on the entry or on a
//      helper in the chain — is not permissionless
//      and does not count.
//   2. A claimable withdraw: a different entry
//      function that reads the same mapping and sends
//      ETH out (a `{value: ...}` call, `.transfer`,
//      `.send`, or `safeTransferETH`), directly or
//      through up to two internal hops (round 212),
//      proving the credited balance can be taken back
//      out. An access-controlled withdraw does not
//      count: the borrower cannot take the credit
//      out (round 212).
//   3. A balance-verified loan: an entry function
//      with no access modifier that — directly or
//      through up to two internal hops, with the
//      whole loan in one function body (round 212) —
//      in source order snapshots
//      `address(this).balance` into a local or a
//      state variable (the state form was already
//      reached by the round-209 assignment rule and
//      is pinned by tests in round 212), makes an
//      external call carrying ETH value (the borrower
//      callback), and then guards a revert on the raw
//      balance being back at or above the snapshot
//      (`if (address(this).balance < balanceBefore)
//      revert`, the `require(... >= balanceBefore)`
//      form, and the mirrored comparisons; a `+ fee`
//      term on the snapshot side still counts). A pull
//      repayment (`transferFrom(..., address(this),
//      ...)` in the loan entry or a helper on the
//      chain to the loan body) suppresses the finding
//      — the loan is then repaid by transfer, not by
//      balance. A reentrancy-guard modifier shared by
//      the loan and the deposit also suppresses it:
//      the deposit cannot run inside the callback.
//      So does a state-bool lock (round 212): the
//      loan chain sets a bool state variable `true`
//      at top level before the callback and the
//      deposit chain checks it at top level (or via a
//      modifier defined in the contract) before the
//      credit, so the deposit reverts inside the
//      callback.
//
// One finding per balance-verified loan guard. The
// ERC20 form (round 210) mirrors the three parts
// with the token bound across legs: deposit pulls
// the token in (`transferFrom`/`safeTransferFrom`
// to `address(this)`) and credits the mapping by
// the pulled amount — or by the measured balance
// delta around the pull, which credits the same
// claimable amount and does not break the
// conjunction — withdraw pays the token out
// (`transfer`/`safeTransfer`), and the loan
// snapshots `token.balanceOf(address(this))`,
// transfers the principal out, calls the borrower
// back, and guards on the raw token balance. Share
// accounting does not form the deposit leg: a
// deposit that mints shares (`_mint`) or credits a
// computed share amount instead of the pulled token
// amount is not a claimable 1:1 credit (the
// ERC4626 shape stays silent; its flash lender also
// pulls repayment, which suppresses). Round 212
// extends the token expression to a member path on
// a state variable (`config.token`,
// `IERC20(config.tokenAddress)`), the claimable
// mapping to the per-token form
// (`mapping(address => mapping(address => uint))`
// keyed by the same token and the user, either
// order), and every leg to up to two internal hops
// with substitution-aware token binding: a helper
// parameter bound to a different token at the call
// site never binds to the pool token.
//
// NOT modeled (pinned by tests, see the doc): a loan
// split across functions (snapshot in one body,
// callback or guard in another); more than two
// internal hops on any leg; a uint reentrancy status
// (`_status = _ENTERED`) instead of a bool lock; a
// pause or a deposit cap that is zero during loans;
// token expressions reached through a getter call
// (`pool.token()`) or `this.token`. A finding here
// is a candidate for manual review — the same
// posture as every detector in this repo: a precise,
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
const {
  walkExpression,
  renderExpression,
  callName,
  isMsgSender,
  ACCESS_MODIFIERS,
} = require('./sol-guards.js');

const DETECTOR_NAME = 'solidity-flash-loan-balance-repayment';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);
const REENTRANCY_MODIFIER = /nonReentrant|noReentrancy|reentrancyGuard/i;
const ETH_SEND_NAMES = new Set(['transfer', 'send', 'safeTransferETH']);
const MAX_INTERNAL_HOPS = 2;
const MAX_SCOPES_PER_ENTRY = 24;

// --- findings ------------------------------------------------------------

const IMPACT = 'The borrower can repay the flash loan by depositing the borrowed ETH back into the pool: the raw-balance repayment check passes, the deposit credits the borrower\'s internal balance, and the borrower then withdraws the same ETH a second time. Repeating this drains every wei the pool holds, including other depositors\' funds, in a single transaction.';
const REMEDIATION = 'Verify repayment by pulling the loan amount (plus fee) from the borrower with transferFrom, or by tracking the amount owed in accounting that a deposit cannot satisfy — never by the raw contract balance alone while a deposit path credits claimable balances. If the balance check must stay, block deposits during the loan callback (a reentrancy guard shared by the loan and the deposit, or a lock the deposit checks) so borrowed ETH cannot re-enter as a credited deposit.';
const IMPACT_ERC20 = 'The borrower can repay the flash loan by depositing the borrowed tokens back into the pool: the raw token-balance repayment check passes, the deposit credits the borrower\'s internal balance, and the borrower then withdraws the same tokens a second time. Repeating this drains every token the pool holds, including other depositors\' funds, in a single transaction.';
const REMEDIATION_ERC20 = 'Verify repayment by pulling the loan amount (plus fee) from the borrower with transferFrom (the ERC3156 shape), or by tracking the amount owed in accounting that a deposit cannot satisfy — never by the raw token balance alone while a deposit path credits claimable balances. If the balance check must stay, block deposits during the loan callback (a reentrancy guard shared by the loan and the deposit, or a lock the deposit checks) so borrowed tokens cannot re-enter as a credited deposit.';

function makeFinding({ guard, loanFunction, depositFunction, withdrawFunction, mappingName, contractName, variant, tokenText }) {
  const line = guard.line;
  const column = guard.column;
  const where = `line ${line}, column ${column}`;
  const erc20 = variant === 'erc20';
  const notes = erc20
    ? `function ${loanFunction} in contract ${contractName} verifies flash-loan repayment by raw token balance at ${guard.text}, while ${depositFunction} credits ${mappingName} by the deposited ${tokenText} amount and ${withdrawFunction} pays it back out`
    : `function ${loanFunction} in contract ${contractName} verifies flash-loan repayment by raw balance at ${guard.text}, while ${depositFunction} credits ${mappingName} by msg.value and ${withdrawFunction} pays it back out`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, guard.text, line, column, 'flash-loan-balance-repayment'),
    title: `Flash-loan repayment verified by raw balance in ${loanFunction}`,
    vulnerability_type: 'flash-loan balance repayment with crediting deposit',
    description: erc20
      ? `Function ${loanFunction} in contract ${contractName} snapshots ${tokenText}.balanceOf(address(this)), hands tokens to a borrower callback, and reverts unless the raw token balance is restored (${guard.text}) — while ${depositFunction} credits the claimable internal balance ${mappingName} by the deposited token amount and ${withdrawFunction} pays it out, so the borrower can repay by depositing and withdraw the same tokens again.`
      : `Function ${loanFunction} in contract ${contractName} snapshots address(this).balance, hands ETH to a borrower callback, and reverts unless the raw balance is restored (${guard.text}) — while ${depositFunction} credits the claimable internal balance ${mappingName} by msg.value and ${withdrawFunction} pays it out, so the borrower can repay by depositing and withdraw the same ETH again.`,
    impact: erc20 ? IMPACT_ERC20 : IMPACT,
    remediation: erc20 ? REMEDIATION_ERC20 : REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-841',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-flash-loan-balance-repayment --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${guard.text} at ${where}.`,
      'Verify out of band whether deposits are blocked during the loan callback by a mechanism the detector does not model (a pause, a deposit cap of zero during loans, a uint reentrancy status) — any of those makes the finding a false positive, and the detector cannot prove them statically.',
    ],
    proof_of_concept: `Matched ${guard.text} at ${where}: balance-verified flash loan plus crediting deposit ${depositFunction} and withdraw ${withdrawFunction} over ${mappingName}`,
    evidence: [{
      type: 'ast-expression',
      kind: 'flash-loan-balance-repayment',
      variant: erc20 ? 'erc20' : 'eth',
      ...(erc20 ? { token: tokenText } : {}),
      function: loanFunction,
      contract: contractName,
      line,
      column,
      source: guard.text,
      depositFunction,
      withdrawFunction,
      mapping: mappingName,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- AST helpers ---------------------------------------------------------

function isEntry(fn) {
  return fn && fn.body
    && (fn.visibility === 'external' || fn.visibility === 'public');
}

function memberName(node) {
  if (!node || node.type !== 'MemberExpression' || node.computed) return null;
  return node.property && node.property.name ? node.property.name : null;
}

function isMsgValue(node) {
  return memberName(node) === 'value'
    && node.object && node.object.type === 'Identifier' && node.object.name === 'msg';
}

// `address(this)` cast expression.
function isAddressThis(node) {
  if (!node || node.type !== 'CallExpression') return false;
  if (!node.callee || node.callee.type !== 'Identifier' || node.callee.name !== 'address') return false;
  const inner = (node.arguments || [])[0];
  return !!inner && inner.type === 'Identifier' && inner.name === 'this';
}

// `address(this).balance` — the contract's raw ETH balance.
function isOwnBalance(node) {
  return memberName(node) === 'balance' && isAddressThis(node.object);
}

function paramNames(fn) {
  return new Set((fn.params || []).map((p) => p && p.name).filter(Boolean));
}

function modifierNames(fn) {
  return (fn.modifiers || [])
    .map((m) => (typeof m === 'string' ? m : m && m.name))
    .filter(Boolean);
}

function hasAccessModifier(fn) {
  return modifierNames(fn).some((name) => ACCESS_MODIFIERS.has(name));
}

// Source-order index per node (preorder), so snapshot /
// callback / guard sequencing can be compared.
function orderIndex(body) {
  const order = new Map();
  let next = 0;
  walkExpression(body, (node) => {
    if (!order.has(node)) order.set(node, next++);
  });
  return order;
}

function subtreeContains(node, predicate) {
  let found = false;
  walkExpression(node, (current) => {
    if (!found && predicate(current)) found = true;
  });
  return found;
}

function boolStateVars(contract) {
  return new Set((contract.stateVars || [])
    .filter((v) => v && v.name && v.typeText === 'bool')
    .map((v) => v.name));
}

// --- internal scopes (round 212) ----------------------------------------
//
// A scope is one function body reachable from an entry
// through internal calls, up to MAX_INTERNAL_HOPS hops,
// with parameter substitution composed back to entry
// terms: scope.subst maps a helper parameter name to
// the entry-terms node passed for it. scope.chain is
// [{ fn, callNode }] from the entry to this scope,
// where callNode is the call in the previous function
// that reaches this one (null for the entry). A scope
// whose chain helpers carry an access modifier is
// gated even when the entry is open, so legs built on
// it do not count.

function substitute(node, subst) {
  if (!node || typeof node !== 'object') return node;
  if (node.type === 'Identifier' && subst.has(node.name)) return subst.get(node.name);
  return node;
}

function internalScopes(contract, entryFn) {
  const functions = contract.functions || [];
  const scopes = [{
    scopeFn: entryFn,
    entryFn,
    subst: new Map(),
    depth: 0,
    chain: [{ fn: entryFn, callNode: null }],
  }];
  const seen = new Set([`${entryFn.name}|`]);
  for (let i = 0; i < scopes.length && scopes.length < MAX_SCOPES_PER_ENTRY; i += 1) {
    const scope = scopes[i];
    if (scope.depth >= MAX_INTERNAL_HOPS) continue;
    walkExpression(scope.scopeFn.body, (node) => {
      if (scopes.length >= MAX_SCOPES_PER_ENTRY) return;
      if (node.type !== 'CallExpression') return;
      const name = callName(node);
      if (!name) return;
      const helper = functions.find((f) => f.name === name && f.body
        && f.visibility !== 'external' && f.visibility !== 'public'
        && !scope.chain.some((step) => step.fn === f));
      if (!helper) return;
      const subst = new Map();
      (helper.params || []).forEach((param, index) => {
        if (param && param.name && (node.arguments || [])[index]) {
          subst.set(param.name, substitute(node.arguments[index], scope.subst));
        }
      });
      const key = `${helper.name}|${[...subst.entries()]
        .map(([param, value]) => `${param}=${renderExpression(value)}`).join(',')}`;
      if (seen.has(key)) return;
      seen.add(key);
      scopes.push({
        scopeFn: helper,
        entryFn,
        subst,
        depth: scope.depth + 1,
        chain: [...scope.chain, { fn: helper, callNode: node }],
      });
    });
  }
  return scopes;
}

function scopeChainGated(scope) {
  return scope.chain.slice(1).some((step) => hasAccessModifier(step.fn));
}

function cleanScopes(contract, entryFn) {
  return internalScopes(contract, entryFn).filter((scope) => !scopeChainGated(scope));
}

function chainFns(scope) {
  return scope.chain.map((step) => step.fn);
}

// --- state-bool lock (round 212) ----------------------------------------
//
// Suppression shape: the loan chain sets a bool state
// variable `true` at top level before the callback,
// and the deposit chain checks the same bool at top
// level before the credit (directly, or through a
// modifier defined in the contract whose check runs
// before the `_` placeholder). Top level only, and
// before the credit / next call: a check after the
// credit can be skipped by an intervening return, so
// it does not suppress. A different bool, a lock set
// after the callback, or a check only in the withdraw
// does not suppress either.

function isBoolLiteral(node, value) {
  return !!node && node.type === 'Literal' && node.kind === 'boolean'
    && String(node.value) === value;
}

// The bool state variable a top-level statement
// proves false, or null: `require(!locked)`,
// `require(locked == false)`, `if (locked) revert`,
// `if (locked == true) revert` (mirrored too).
function lockGuardName(stmt, boolVars) {
  if (!stmt) return null;
  const provenFalse = (cond) => {
    if (!cond) return null;
    if (cond.type === 'UnaryExpression' && cond.operator === '!'
      && cond.argument && cond.argument.type === 'Identifier'
      && boolVars.has(cond.argument.name)) return cond.argument.name;
    if (cond.type === 'BinaryExpression' && cond.operator === '==') {
      const sides = [cond.left, cond.right];
      const id = sides.find((s) => s && s.type === 'Identifier' && boolVars.has(s.name));
      const lit = sides.find((s) => s !== id);
      if (id && isBoolLiteral(lit, 'false')) return id.name;
    }
    return null;
  };
  const provenTrue = (cond) => {
    if (!cond) return null;
    if (cond.type === 'Identifier' && boolVars.has(cond.name)) return cond.name;
    if (cond.type === 'BinaryExpression' && cond.operator === '==') {
      const sides = [cond.left, cond.right];
      const id = sides.find((s) => s && s.type === 'Identifier' && boolVars.has(s.name));
      const lit = sides.find((s) => s !== id);
      if (id && isBoolLiteral(lit, 'true')) return id.name;
    }
    return null;
  };
  if (stmt.type === 'ExpressionStatement' && stmt.expression
    && stmt.expression.type === 'CallExpression'
    && callName(stmt.expression) === 'require') {
    return provenFalse((stmt.expression.arguments || [])[0]);
  }
  if (stmt.type === 'IfStatement' && consequentReverts(stmt.consequent)) {
    return provenTrue(stmt.test);
  }
  return null;
}

function topLevelStatements(fn) {
  if (!fn || !fn.body) return [];
  return Array.isArray(fn.body.body) ? fn.body.body : [];
}

// Bool locks the deposit proves false before the
// credit: top-level guards in each chain function
// before the call to the next chain function (or
// before the credit in the last), plus lock-checking
// modifiers defined in the contract applied anywhere
// on the chain.
function depositLockNames(contract, deposit, boolVars) {
  const names = new Set();
  if (boolVars.size === 0) return names;
  const chain = deposit.creditScope.chain;
  chain.forEach((step, index) => {
    const order = orderIndex(step.fn.body);
    const boundNode = index < chain.length - 1
      ? chain[index + 1].callNode : deposit.creditNode;
    const bound = boundNode ? order.get(boundNode) : undefined;
    for (const stmt of topLevelStatements(step.fn)) {
      const name = lockGuardName(stmt, boolVars);
      if (!name) continue;
      if (bound !== undefined && order.get(stmt) !== undefined
        && order.get(stmt) < bound) names.add(name);
    }
    for (const modName of modifierNames(step.fn)) {
      const definition = (contract.modifiers || []).find((m) => m && m.name === modName);
      if (!definition || !definition.body) continue;
      for (const stmt of topLevelStatements(definition)) {
        if (stmt.type === 'ExpressionStatement' && stmt.expression
          && stmt.expression.type === 'Identifier' && stmt.expression.name === '_') break;
        const name = lockGuardName(stmt, boolVars);
        if (name) names.add(name);
      }
    }
  });
  return names;
}

// Bool locks the loan chain sets `true` at top level
// before the callback: in each chain function before
// the call to the next, and in the loan body before
// the callback itself.
function loanLockNames(scope, callbackOrder, boolVars) {
  const names = new Set();
  if (boolVars.size === 0) return names;
  const chain = scope.chain;
  chain.forEach((step, index) => {
    const order = orderIndex(step.fn.body);
    const bound = index < chain.length - 1
      ? order.get(chain[index + 1].callNode) : callbackOrder;
    if (bound === undefined) return;
    for (const stmt of topLevelStatements(step.fn)) {
      if (!stmt || stmt.type !== 'ExpressionStatement' || !stmt.expression) continue;
      const expr = stmt.expression;
      if (expr.type !== 'AssignmentExpression' || expr.operator !== '=') continue;
      if (!expr.left || expr.left.type !== 'Identifier'
        || !boolVars.has(expr.left.name)) continue;
      if (!isBoolLiteral(expr.right, 'true')) continue;
      if (order.get(stmt) !== undefined && order.get(stmt) < bound) {
        names.add(expr.left.name);
      }
    }
  });
  return names;
}

function lockSuppressed(contract, site, deposit, boolVars) {
  if (!site.lockNames || site.lockNames.size === 0) return false;
  const depositNames = depositLockNames(contract, deposit, boolVars);
  return [...site.lockNames].some((name) => depositNames.has(name));
}

// A reentrancy guard shared by loan and deposit
// blocks the deposit inside the callback. Modifiers
// anywhere on either chain count.
function sharedReentrancyGuard(site, deposit) {
  const loanGuards = site.pathFns.flatMap((fn) => modifierNames(fn))
    .filter((name) => REENTRANCY_MODIFIER.test(name));
  const depositGuards = new Set(deposit.pathFns.flatMap((fn) => modifierNames(fn))
    .filter((name) => REENTRANCY_MODIFIER.test(name)));
  return loanGuards.some((name) => depositGuards.has(name));
}

// --- part 1: crediting deposit ------------------------------------------

// Is `node` a read of `mappingName[key]`?
function isMappingRead(node, mappingName) {
  return !!node && node.type === 'MemberExpression' && node.computed
    && node.object && node.object.type === 'Identifier'
    && node.object.name === mappingName;
}

// Is `node` a read of `mappingName[k1][k2]` (the
// per-token claimable form, round 212)?
function isNestedMappingRead(node, mappingName) {
  return !!node && node.type === 'MemberExpression' && node.computed
    && isMappingRead(node.object, mappingName);
}

// Credit assignments in one function body: returns
// [{ mappingName, keyNode, amountNode, node }] for
// `mapping[key] += amount` and
// `mapping[key] = mapping[key] + amount`.
function creditAssignments(fn, mappingNames) {
  const credits = [];
  walkExpression(fn.body, (node) => {
    if (node.type !== 'AssignmentExpression') return;
    const left = node.left;
    if (!isMappingRead(left, left && left.object && left.object.name)) return;
    const mappingName = left.object.name;
    if (!mappingNames.has(mappingName)) return;
    if (node.operator === '+=') {
      credits.push({ mappingName, keyNode: left.property, amountNode: node.right, node });
    } else if (node.operator === '='
      && node.right && node.right.type === 'BinaryExpression' && node.right.operator === '+') {
      const sides = [node.right.left, node.right.right];
      const readSide = sides.find((side) => isMappingRead(side, mappingName));
      const amountSide = sides.find((side) => side !== readSide);
      if (readSide && amountSide) {
        credits.push({ mappingName, keyNode: left.property, amountNode: amountSide, node });
      }
    }
  });
  return credits;
}

// Per-token credit assignments (round 212):
// `mapping[k1][k2] += amount` and the `= read +
// amount` form, for
// `mapping(address => mapping(address => uint))`.
function nestedCreditAssignments(fn, mappingNames) {
  const credits = [];
  walkExpression(fn.body, (node) => {
    if (node.type !== 'AssignmentExpression') return;
    const left = node.left;
    if (!left || left.type !== 'MemberExpression' || !left.computed) return;
    if (!isMappingRead(left.object, left.object.object && left.object.object.name)) return;
    const mappingName = left.object.object.name;
    if (!mappingNames.has(mappingName)) return;
    const keyNodes = [left.object.property, left.property];
    if (node.operator === '+=') {
      credits.push({ mappingName, keyNodes, amountNode: node.right, node });
    } else if (node.operator === '='
      && node.right && node.right.type === 'BinaryExpression' && node.right.operator === '+') {
      const sides = [node.right.left, node.right.right];
      const readSide = sides.find((side) => isNestedMappingRead(side, mappingName));
      const amountSide = sides.find((side) => side !== readSide);
      if (readSide && amountSide) {
        credits.push({ mappingName, keyNodes, amountNode: amountSide, node });
      }
    }
  });
  return credits;
}

// Does this credit amount carry `msg.value`, directly
// or through a helper parameter substituted to it?
// `msg.value - fee` / `msg.value + bonus` still
// credits the deposited ETH (minus/plus adjustment).
function amountIsMsgValue(node, scope) {
  return subtreeContains(node, (current) => isMsgValue(current)
    || (current.type === 'Identifier' && scope && scope.subst.has(current.name)
      && isMsgValue(scope.subst.get(current.name))));
}

// Is this key node, in entry terms, the caller or a
// caller-chosen entry parameter?
function keyIsUser(keyNode, scope, entryParams) {
  const key = substitute(keyNode, scope.subst);
  return isMsgSender(key)
    || (!!key && key.type === 'Identifier' && entryParams.has(key.name));
}

// Crediting deposits: [{ mappingName, depositFn,
// entryFn, pathFns, creditScope, creditNode }] where
// entryFn is the payable entry a borrower calls and
// the credit sits in creditScope, up to two internal
// hops away (round 212).
function findCreditingDeposits(contract, mappingNames) {
  const deposits = [];
  for (const fn of contract.functions || []) {
    if (!isEntry(fn) || fn.mutability !== 'payable' || hasAccessModifier(fn)) continue;
    const entryParams = paramNames(fn);
    for (const scope of cleanScopes(contract, fn)) {
      for (const credit of creditAssignments(scope.scopeFn, mappingNames)) {
        if (!keyIsUser(credit.keyNode, scope, entryParams)) continue;
        if (!amountIsMsgValue(credit.amountNode, scope)) continue;
        deposits.push({
          mappingName: credit.mappingName,
          depositFn: scope.scopeFn,
          entryFn: fn,
          pathFns: chainFns(scope),
          creditScope: scope,
          creditNode: credit.node,
        });
      }
    }
  }
  return deposits;
}

// --- part 2: claimable withdraw -----------------------------------------

// Entry functions (other than the deposit entry, and
// not access-controlled) that read the mapping and
// send ETH out, directly or through internal hops.
function findWithdraws(contract, mappingName, depositEntryFn) {
  const withdraws = [];
  for (const fn of contract.functions || []) {
    if (!isEntry(fn) || fn === depositEntryFn || hasAccessModifier(fn)) continue;
    let readsMapping = false;
    let sendsEth = false;
    for (const scope of cleanScopes(contract, fn)) {
      walkExpression(scope.scopeFn.body, (node) => {
        if (isMappingRead(node, mappingName)) readsMapping = true;
        if (node.type === 'CallExpression') {
          const name = callName(node);
          if (name && ETH_SEND_NAMES.has(name)) sendsEth = true;
          if ((node.options || []).some((opt) => opt && opt.key === 'value')) sendsEth = true;
        }
      });
    }
    if (readsMapping && sendsEth) withdraws.push(fn);
  }
  return withdraws;
}

// --- part 3: balance-verified loan --------------------------------------

// Does this consequent revert?
function consequentReverts(node) {
  if (!node) return false;
  return subtreeContains(node, (current) => current.type === 'RevertStatement'
    || (current.type === 'CallExpression' && callName(current) === 'revert'));
}

// Which side of a comparison is the raw balance, and
// does the other side mention a snapshot local?
// Returns 'balance-left' | 'balance-right' | null.
// `isBalance` recognizes the raw-balance expression:
// `address(this).balance` for ETH, or
// `token.balanceOf(address(this))` for one bound
// token in the ERC20 form (round 210).
function balanceComparisonSides(node, snapshotLocals, isBalance = isOwnBalance) {
  if (!node || node.type !== 'BinaryExpression') return null;
  const mentionsSnapshot = (side) => subtreeContains(side, (current) => current.type === 'Identifier'
    && snapshotLocals.has(current.name));
  if (isBalance(node.left) && mentionsSnapshot(node.right)) return 'balance-left';
  if (isBalance(node.right) && mentionsSnapshot(node.left)) return 'balance-right';
  return null;
}

// A revert guard proving "balance restored": the
// comparison, read as the revert condition (if-test)
// or as the required condition (require argument).
function isRepaymentGuard(node, snapshotLocals, kind, isBalance = isOwnBalance) {
  const sides = balanceComparisonSides(node, snapshotLocals, isBalance);
  if (!sides) return false;
  const op = node.operator;
  // Normalize to balance OP snapshot.
  const normalized = sides === 'balance-left' ? op
    : { '<': '>', '<=': '>=', '>': '<', '>=': '<=' }[op];
  if (!normalized) return false;
  if (kind === 'if-revert') return normalized === '<' || normalized === '<=';
  return normalized === '>=' || normalized === '>';
}

function repaymentGuards(fn, order, snapshotLocals, afterOrder, isBalance) {
  const guards = [];
  walkExpression(fn.body, (node) => {
    if (node.type === 'IfStatement' && consequentReverts(node.consequent)) {
      walkExpression(node.test, (current) => {
        if (isRepaymentGuard(current, snapshotLocals, 'if-revert', isBalance)
          && order.get(current) > afterOrder) guards.push(current);
      });
    }
    if (node.type === 'CallExpression' && callName(node) === 'require') {
      walkExpression((node.arguments || [])[0], (current) => {
        if (isRepaymentGuard(current, snapshotLocals, 'require', isBalance)
          && order.get(current) > afterOrder) guards.push(current);
      });
    }
  });
  return guards;
}

// Pull repayment anywhere on the chain to the loan
// body suppresses: transferFrom(..., address(this),
// ...) means the loan is repaid by transfer (the
// ERC3156/Aave shape), not by balance. Sibling
// helpers off the chain do not suppress.
function ethPullRepayment(scope) {
  let pull = false;
  for (const step of scope.chain) {
    walkExpression(step.fn.body, (node) => {
      if (node.type === 'CallExpression' && callName(node) === 'transferFrom'
        && isAddressThis((node.arguments || [])[1])) {
        pull = true;
      }
    });
  }
  return pull;
}

function findLoanSites(contract, boolVars) {
  const sites = [];
  for (const entryFn of contract.functions || []) {
    if (!isEntry(entryFn) || hasAccessModifier(entryFn)) continue;
    for (const scope of cleanScopes(contract, entryFn)) {
      const fn = scope.scopeFn;
      const order = orderIndex(fn.body);

      // Snapshot locals: local = address(this).balance.
      // A state variable assigned the same way is the
      // state-snapshot form (pinned round 212); the
      // assignment must be in the loan body itself.
      const snapshots = new Map(); // name -> order
      walkExpression(fn.body, (node) => {
        if (node.type === 'VariableDeclarationStatement') {
          for (const declaration of node.declarations || []) {
            if (declaration && declaration.name && isOwnBalance(declaration.initialValue)) {
              snapshots.set(declaration.name, order.get(node));
            }
          }
          if (node.initialValue && isOwnBalance(node.initialValue)) {
            for (const declaration of node.declarations || []) {
              if (declaration && declaration.name) snapshots.set(declaration.name, order.get(node));
            }
          }
        }
        if (node.type === 'AssignmentExpression' && node.operator === '='
          && node.left && node.left.type === 'Identifier' && isOwnBalance(node.right)) {
          snapshots.set(node.left.name, order.get(node));
        }
      });
      if (snapshots.size === 0) continue;
      const snapshotLocals = new Set(snapshots.keys());
      const firstSnapshot = Math.min(...snapshots.values());

      if (ethPullRepayment(scope)) continue;

      // Borrower callback: an external call carrying
      // ETH value, after the snapshot.
      let callbackOrder = null;
      walkExpression(fn.body, (node) => {
        if (node.type !== 'CallExpression') return;
        const at = order.get(node);
        if (at === undefined || at <= firstSnapshot) return;
        const valueOption = (node.options || []).find((opt) => opt && opt.key === 'value');
        const sendsValue = (valueOption && !(valueOption.value
          && valueOption.value.type === 'Literal' && String(valueOption.value.value) === '0'))
          || ETH_SEND_NAMES.has(callName(node) || '');
        if (sendsValue && (callbackOrder === null || at < callbackOrder)) callbackOrder = at;
      });
      if (callbackOrder === null) continue;

      const lockNames = loanLockNames(scope, callbackOrder, boolVars);
      for (const guard of repaymentGuards(fn, order, snapshotLocals, callbackOrder)) {
        sites.push({
          loanFn: entryFn,
          loanScopeFn: fn,
          pathFns: chainFns(scope),
          guard,
          lockNames,
        });
      }
    }
  }
  return sites;
}

// --- ERC20 form (round 210; member-path token, per-token mapping, ------
// --- internal hops round 212) -------------------------------------------
//
// The same conjunction with a token bound across the
// three legs. A token expression resolves to a key:
// `state:<name>` or `state:<path>` for a state
// variable or a member path on one (`config.token`,
// round 212), through a cast or a local alias, or
// `param` for a caller-chosen parameter — the
// attacker passes the pool's token to every entry,
// so a parameter binds to the other legs' token,
// while two different state tokens never form the
// conjunction. Helper parameters resolve through the
// call-site substitution (round 212): a helper bound
// to a different token at the call site keeps that
// token's key and never binds as `param`.

const TOKEN_METHODS = new Set([
  'transfer', 'transferFrom', 'balanceOf', 'approve', 'allowance',
  'safeTransfer', 'safeTransferFrom',
]);

function functionContext(contract, fn, scope, entryCtx) {
  const ctx = {
    stateVars: new Set((contract.stateVars || []).map((v) => v && v.name).filter(Boolean)),
    params: paramNames(fn),
    aliases: new Map(),
    scope: scope || null,
    entryCtx: entryCtx || null,
  };
  if (!ctx.entryCtx) ctx.entryCtx = ctx;
  return ctx;
}

function tokenKeyOf(node, ctx) {
  if (!node) return null;
  if (node.type === 'Identifier') {
    if (ctx.scope && ctx.scope.subst.has(node.name)) {
      return tokenKeyOf(ctx.scope.subst.get(node.name), ctx.entryCtx);
    }
    if (ctx.aliases.has(node.name)) return ctx.aliases.get(node.name);
    if (ctx.params.has(node.name)) return 'param';
    if (ctx.stateVars.has(node.name)) return `state:${node.name}`;
    return null;
  }
  // Member path on a state variable or parameter:
  // `config.token`, `config.vault.token` (round 212).
  if (node.type === 'MemberExpression' && !node.computed) {
    const prop = memberName(node);
    if (!prop) return null;
    const base = tokenKeyOf(node.object, ctx);
    if (!base) return null;
    return base === 'param' ? 'param' : `${base}.${prop}`;
  }
  // Cast to a contract/interface type: IERC20(x),
  // IDVTToken(x), and the address cast used for
  // mapping keys: address(token). Numeric casts are
  // lowercase and never reach here as a token.
  if (node.type === 'CallExpression' && node.callee
    && node.callee.type === 'Identifier'
    && (/^[A-Z]/.test(node.callee.name) || node.callee.name === 'address')
    && (node.arguments || []).length === 1) {
    return tokenKeyOf(node.arguments[0], ctx);
  }
  return null;
}

// Local aliases bound to a token expression
// (`IERC20 t = token;`, `Config storage c = config;`).
// A name bound to two different keys is ambiguous
// and resolves to null.
function collectAliases(fn, ctx) {
  for (let pass = 0; pass < 2; pass += 1) {
    walkExpression(fn.body, (node) => {
      const bind = (name, value) => {
        if (!name || !value) return;
        const key = tokenKeyOf(value, ctx);
        if (!key) return;
        if (ctx.aliases.has(name) && ctx.aliases.get(name) !== key) {
          ctx.aliases.set(name, null);
        } else if (!ctx.aliases.has(name)) {
          ctx.aliases.set(name, key);
        }
      };
      if (node.type === 'VariableDeclarationStatement') {
        for (const declaration of node.declarations || []) {
          if (declaration) bind(declaration.name, declaration.initialValue);
        }
        if (node.initialValue) {
          for (const declaration of node.declarations || []) {
            if (declaration) bind(declaration.name, node.initialValue);
          }
        }
      }
      if (node.type === 'AssignmentExpression' && node.operator === '='
        && node.left && node.left.type === 'Identifier') {
        bind(node.left.name, node.right);
      }
    });
  }
  return ctx;
}

// Context for one scope of an entry: the entry
// context resolves substitution values, which are in
// entry terms.
function scopeContext(contract, entryFn, scope) {
  const entryScope = {
    scopeFn: entryFn, entryFn, subst: new Map(), depth: 0,
    chain: [{ fn: entryFn, callNode: null }],
  };
  const entryCtx = collectAliases(entryFn, functionContext(contract, entryFn, entryScope));
  if (scope.scopeFn === entryFn && scope.depth === 0) return entryCtx;
  return collectAliases(scope.scopeFn,
    functionContext(contract, scope.scopeFn, scope, entryCtx));
}

function renderTokenExpr(node, ctx) {
  if (node && node.type === 'Identifier' && ctx.scope && ctx.scope.subst.has(node.name)) {
    return renderExpression(ctx.scope.subst.get(node.name));
  }
  return renderExpression(node);
}

// A token method call, normalized:
// { method: 'transfer'|'transferFrom'|'balanceOf'|...,
//   tokenKey, tokenText, args }
// Member form `token.safeTransferFrom(from, to, amt)`
// and library form `SafeERC20.safeTransferFrom(token,
// from, to, amt)` both normalize to transferFrom
// with args [from, to, amount].
function tokenCall(node, ctx) {
  if (!node || node.type !== 'CallExpression' || !node.callee
    || node.callee.type !== 'MemberExpression' || node.callee.computed) return null;
  const method = memberName(node.callee);
  if (!method || !TOKEN_METHODS.has(method)) return null;
  const normalized = method === 'safeTransfer' ? 'transfer'
    : method === 'safeTransferFrom' ? 'transferFrom' : method;
  const object = node.callee.object;
  const objectKey = tokenKeyOf(object, ctx);
  if (objectKey) {
    return {
      method: normalized, tokenKey: objectKey,
      tokenText: renderTokenExpr(object, ctx), args: node.arguments || [],
    };
  }
  // Library form: SafeERC20.safeTransfer(token, ...)
  if (object && object.type === 'Identifier' && /SafeERC20/.test(object.name)
    && (node.arguments || []).length > 0) {
    const key = tokenKeyOf(node.arguments[0], ctx);
    if (key) {
      return {
        method: normalized, tokenKey: key,
        tokenText: renderTokenExpr(node.arguments[0], ctx),
        args: node.arguments.slice(1),
      };
    }
  }
  return null;
}

// `token.balanceOf(address(this))` — returns the
// token key, or null.
function ownTokenBalanceKey(node, ctx) {
  const call = tokenCall(node, ctx);
  if (!call || call.method !== 'balanceOf') return null;
  return isAddressThis(call.args[0]) ? call.tokenKey : null;
}

// Token keys form one conjunction when every
// state-variable key is the same token; parameter
// keys bind freely.
function tokensCompatible(keys) {
  const stateKeys = new Set(keys.filter((key) => key && key.startsWith('state:')));
  return stateKeys.size <= 1;
}

function substitutedRender(node, subst) {
  if (!node) return '';
  if (node.type === 'Identifier' && subst.has(node.name)) {
    return renderExpression(subst.get(node.name));
  }
  return renderExpression(node);
}

// Balance-snapshot locals in one function:
// name -> tokenKey for `x = token.balanceOf(address(this))`.
// A state variable assigned the same way is the
// state-snapshot form (pinned round 212).
function tokenSnapshotLocals(fn, ctx) {
  const snapshots = new Map();
  walkExpression(fn.body, (node) => {
    const bind = (name, value) => {
      if (!name || !value) return;
      const key = ownTokenBalanceKey(value, ctx);
      if (key) snapshots.set(name, key);
    };
    if (node.type === 'VariableDeclarationStatement') {
      for (const declaration of node.declarations || []) {
        if (declaration) bind(declaration.name, declaration.initialValue);
      }
      if (node.initialValue) {
        for (const declaration of node.declarations || []) {
          if (declaration) bind(declaration.name, node.initialValue);
        }
      }
    }
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier') {
      bind(node.left.name, node.right);
    }
  });
  return snapshots;
}

// Is this credit amount the measured balance delta
// (`after - before`, or a local bound to it) of one
// token's own balance? Returns the token key or null.
// A delta credit still credits the claimable amount
// the borrower deposited, so it does not break the
// conjunction; share accounting (crediting a
// computed share amount) never reaches here because
// the credited amount is neither the pulled amount
// nor a raw balance delta.
function deltaCreditTokenKey(amountNode, fn, ctx, snapshots) {
  let node = amountNode;
  if (node && node.type === 'Identifier') {
    let bound = null;
    walkExpression(fn.body, (current) => {
      if (current.type === 'VariableDeclarationStatement') {
        for (const declaration of current.declarations || []) {
          if (declaration && declaration.name === node.name && declaration.initialValue) {
            bound = declaration.initialValue;
          }
        }
      }
      if (current.type === 'AssignmentExpression' && current.operator === '='
        && current.left && current.left.type === 'Identifier'
        && current.left.name === node.name) {
        bound = current.right;
      }
    });
    node = bound;
  }
  if (!node || node.type !== 'BinaryExpression' || node.operator !== '-') return null;
  const sideKey = (side) => {
    if (!side) return null;
    if (side.type === 'Identifier') return snapshots.get(side.name) || null;
    return ownTokenBalanceKey(side, ctx);
  };
  const leftKey = sideKey(node.left);
  const rightKey = sideKey(node.right);
  return leftKey && leftKey === rightKey ? leftKey : null;
}

// Delta credit where the amount reaches the credit
// scope as a helper parameter bound to a delta local
// in the entry (round 212): resolve in entry terms.
function deltaCreditTokenKeyInScope(amountNode, scope, contract, entryFn) {
  const ctx = scopeContext(contract, entryFn, scope);
  const snapshots = tokenSnapshotLocals(scope.scopeFn, ctx);
  const direct = deltaCreditTokenKey(amountNode, scope.scopeFn, ctx, snapshots);
  if (direct) return direct;
  if (amountNode && amountNode.type === 'Identifier' && scope.subst.has(amountNode.name)) {
    const entryCtx = ctx.entryCtx;
    const entrySnapshots = tokenSnapshotLocals(entryFn, entryCtx);
    return deltaCreditTokenKey(scope.subst.get(amountNode.name), entryFn, entryCtx, entrySnapshots);
  }
  return null;
}

// ERC20 crediting deposits: [{ mappingName,
// mappingTokenKey, depositFn, entryFn, pathFns,
// creditScope, creditNode, tokenKey, tokenText }].
// The entry (or a helper up to two hops away) pulls
// the token in with transferFrom to address(this)
// and credits the mapping — flat, or per-token keyed
// by the same token (round 212) — by the pulled
// amount (or the measured delta) under a msg.sender
// / caller-chosen key.
function findErc20CreditingDeposits(contract, mappingNames, perTokenMappingNames) {
  const deposits = [];
  for (const fn of contract.functions || []) {
    if (!isEntry(fn) || hasAccessModifier(fn)) continue;
    const entryParams = paramNames(fn);
    const scopes = cleanScopes(contract, fn);

    // Pull-ins across the entry and its helper scopes,
    // amounts rendered in entry terms.
    const pullIns = [];
    for (const scope of scopes) {
      const ctx = scopeContext(contract, fn, scope);
      walkExpression(scope.scopeFn.body, (node) => {
        const call = tokenCall(node, ctx);
        if (!call || call.method !== 'transferFrom') return;
        if (!isAddressThis(call.args[1])) return;
        const from = substitute(call.args[0], scope.subst);
        const fromOk = isMsgSender(from)
          || (from && from.type === 'Identifier' && entryParams.has(from.name));
        if (!fromOk) return;
        pullIns.push({
          tokenKey: call.tokenKey,
          tokenText: call.tokenText,
          amountRender: substitutedRender(call.args[2], scope.subst),
        });
      });
    }
    if (pullIns.length === 0) continue;

    for (const scope of scopes) {
      const ctx = scopeContext(contract, fn, scope);
      const flatCredits = creditAssignments(scope.scopeFn, mappingNames)
        .map((credit) => ({ ...credit, mappingTokenKey: null, userKeyNode: credit.keyNode }));
      const nestedCredits = nestedCreditAssignments(scope.scopeFn, perTokenMappingNames)
        .map((credit) => {
          // One key is the user, the other the token,
          // in either order. Both user-like or both
          // token-like forms no leg.
          const [k1, k2] = credit.keyNodes;
          const user1 = keyIsUser(k1, scope, entryParams);
          const user2 = keyIsUser(k2, scope, entryParams);
          const token1 = tokenKeyOf(k1, ctx);
          const token2 = tokenKeyOf(k2, ctx);
          if (user1 && token2 && !user2) {
            return { ...credit, mappingTokenKey: token2, userKeyNode: k1 };
          }
          if (user2 && token1 && !user1) {
            return { ...credit, mappingTokenKey: token1, userKeyNode: k2 };
          }
          return null;
        })
        .filter(Boolean);
      for (const credit of [...flatCredits, ...nestedCredits]) {
        if (!keyIsUser(credit.userKeyNode, scope, entryParams)) continue;
        const amountRender = substitutedRender(credit.amountNode, scope.subst);
        const deltaKey = deltaCreditTokenKeyInScope(credit.amountNode, scope, contract, fn);
        for (const pullIn of pullIns) {
          const amountMatches = amountRender !== '' && amountRender === pullIn.amountRender;
          const deltaMatches = deltaKey !== null
            && tokensCompatible([deltaKey, pullIn.tokenKey]);
          if (!amountMatches && !deltaMatches) continue;
          if (!tokensCompatible([pullIn.tokenKey, credit.mappingTokenKey])) continue;
          deposits.push({
            mappingName: credit.mappingName,
            mappingTokenKey: credit.mappingTokenKey,
            depositFn: scope.scopeFn,
            entryFn: fn,
            pathFns: chainFns(scope),
            creditScope: scope,
            creditNode: credit.node,
            tokenKey: pullIn.tokenKey,
            tokenText: pullIn.tokenText,
          });
        }
      }
    }
  }
  return deposits;
}

// ERC20 claimable withdraws: entry functions (other
// than the deposit entry, not access-controlled)
// that read the mapping — flat, or per-token with a
// token key (round 212) — and pay a token out,
// directly or through internal hops. Returns
// [{ fn, tokenKey, mappingTokenKey }].
function findErc20Withdraws(contract, deposit, depositEntryFn) {
  const withdraws = [];
  for (const fn of contract.functions || []) {
    if (!isEntry(fn) || fn === depositEntryFn || hasAccessModifier(fn)) continue;
    const readTokenKeys = [];
    let readsFlat = false;
    const payOuts = [];
    for (const scope of cleanScopes(contract, fn)) {
      const ctx = scopeContext(contract, fn, scope);
      walkExpression(scope.scopeFn.body, (node) => {
        if (deposit.mappingTokenKey === null && isMappingRead(node, deposit.mappingName)) {
          readsFlat = true;
        }
        if (deposit.mappingTokenKey !== null
          && isNestedMappingRead(node, deposit.mappingName)) {
          const k1 = tokenKeyOf(node.object.property, ctx);
          const k2 = tokenKeyOf(node.property, ctx);
          if (k1 && k2 && k1 !== k2 && k1 !== 'param' && k2 !== 'param') return;
          const key = k1 || k2;
          if (key) readTokenKeys.push(key);
        }
        const call = tokenCall(node, ctx);
        if (call && call.method === 'transfer') payOuts.push(call.tokenKey);
      });
    }
    if (deposit.mappingTokenKey === null) {
      if (readsFlat) {
        for (const tokenKey of payOuts) {
          withdraws.push({ fn, tokenKey, mappingTokenKey: null });
        }
      }
    } else {
      for (const mappingTokenKey of readTokenKeys) {
        for (const tokenKey of payOuts) {
          withdraws.push({ fn, tokenKey, mappingTokenKey });
        }
      }
    }
  }
  return withdraws;
}

// Is this call a borrower callback? An external
// member call that is not a token method and not a
// library call: `IReceiver(msg.sender).onFlashLoan()`,
// `receiver.execute()`, `msg.sender.call(...)`.
function isCallbackCall(node, ctx, loanTokenKey) {
  if (!node || node.type !== 'CallExpression' || !node.callee
    || node.callee.type !== 'MemberExpression' || node.callee.computed) return false;
  const name = memberName(node.callee);
  if (!name || TOKEN_METHODS.has(name)) return false;
  const object = node.callee.object;
  if (!object) return false;
  // A non-token method on the loan token itself
  // (token.sync(), config.token.sync()) is a call on
  // the token contract, not a borrower callback.
  const objectKey = tokenKeyOf(object, ctx);
  if (objectKey && loanTokenKey && objectKey === loanTokenKey
    && objectKey.startsWith('state:')) return false;
  if (object.type === 'CallExpression') return true; // cast target
  if (object.type === 'MemberExpression') {
    // msg.sender.call(...) and kin; msg/block/tx
    // property reads are not callbacks by themselves,
    // the member call on them is.
    return true;
  }
  if (object.type === 'Identifier') {
    if (object.name === 'msg' || object.name === 'block' || object.name === 'tx') return false;
    // A capitalized identifier that is neither a
    // parameter nor a state variable nor a local alias
    // is a library/type name (Math.mulDiv), not a
    // borrower.
    if (/^[A-Z]/.test(object.name)
      && !ctx.params.has(object.name)
      && !ctx.stateVars.has(object.name)
      && !ctx.aliases.has(object.name)) return false;
    return true;
  }
  return false;
}

// Pull repayment on the chain to the loan body
// suppresses (ERC3156/Aave), as in the ETH form.
function erc20PullRepayment(contract, entryFn, scope) {
  let pull = false;
  scope.chain.forEach((step, index) => {
    const stepScope = {
      scopeFn: step.fn,
      entryFn,
      subst: index === scope.chain.length - 1 ? scope.subst : new Map(),
      depth: index,
      chain: scope.chain.slice(0, index + 1),
    };
    const ctx = scopeContext(contract, entryFn, stepScope);
    walkExpression(step.fn.body, (node) => {
      const call = tokenCall(node, ctx);
      if (call && call.method === 'transferFrom' && isAddressThis(call.args[1])) {
        pull = true;
      }
    });
  });
  return pull;
}

function findErc20LoanSites(contract, boolVars) {
  const sites = [];
  for (const entryFn of contract.functions || []) {
    if (!isEntry(entryFn) || hasAccessModifier(entryFn)) continue;
    for (const scope of cleanScopes(contract, entryFn)) {
      const fn = scope.scopeFn;
      const ctx = scopeContext(contract, entryFn, scope);
      const order = orderIndex(fn.body);

      // Snapshot locals per token key.
      const snapshots = new Map(); // name -> { tokenKey, order, tokenText }
      walkExpression(fn.body, (node) => {
        const bind = (name, value, atNode) => {
          if (!name || !value) return;
          const key = ownTokenBalanceKey(value, ctx);
          if (key) {
            snapshots.set(name, {
              tokenKey: key,
              order: order.get(atNode),
              tokenText: renderTokenExpr(value.callee.object, ctx),
            });
          }
        };
        if (node.type === 'VariableDeclarationStatement') {
          for (const declaration of node.declarations || []) {
            if (declaration) bind(declaration.name, declaration.initialValue, node);
          }
          if (node.initialValue) {
            for (const declaration of node.declarations || []) {
              if (declaration) bind(declaration.name, node.initialValue, node);
            }
          }
        }
        if (node.type === 'AssignmentExpression' && node.operator === '='
          && node.left && node.left.type === 'Identifier') {
          bind(node.left.name, node.right, node);
        }
      });
      if (snapshots.size === 0) continue;
      if (erc20PullRepayment(contract, entryFn, scope)) continue;

      // Group snapshot locals by token key; each token
      // is its own loan site candidate.
      const byToken = new Map();
      for (const [name, snapshot] of snapshots) {
        if (!byToken.has(snapshot.tokenKey)) byToken.set(snapshot.tokenKey, []);
        byToken.get(snapshot.tokenKey).push({ name, ...snapshot });
      }

      for (const [tokenKey, tokenSnapshots] of byToken) {
        const snapshotLocals = new Set(tokenSnapshots.map((s) => s.name));
        const firstSnapshot = Math.min(...tokenSnapshots.map((s) => s.order));
        const isBalance = (node) => ownTokenBalanceKey(node, ctx) === tokenKey;

        // Principal out + borrower callback, both after
        // the snapshot.
        let principalOrder = null;
        let callbackOrder = null;
        walkExpression(fn.body, (node) => {
          if (node.type !== 'CallExpression') return;
          const at = order.get(node);
          if (at === undefined || at <= firstSnapshot) return;
          const call = tokenCall(node, ctx);
          if (call && call.method === 'transfer'
            && tokensCompatible([call.tokenKey, tokenKey])) {
            if (principalOrder === null || at < principalOrder) principalOrder = at;
            return;
          }
          if (isCallbackCall(node, ctx, tokenKey)
            && (callbackOrder === null || at < callbackOrder)) {
            callbackOrder = at;
          }
        });
        if (principalOrder === null || callbackOrder === null) continue;
        const afterCallback = Math.max(principalOrder, callbackOrder);
        const lockNames = loanLockNames(scope, callbackOrder, boolVars);

        for (const guard of repaymentGuards(fn, order, snapshotLocals, afterCallback, isBalance)) {
          sites.push({
            loanFn: entryFn,
            loanScopeFn: fn,
            pathFns: chainFns(scope),
            guard,
            lockNames,
            tokenKey,
            tokenText: tokenSnapshots[0].tokenText,
          });
        }
      }
    }
  }
  return sites;
}

// --- contract analysis ---------------------------------------------------

function analyzeContract(contract) {
  const mappingNames = new Set((contract.stateVars || [])
    .filter((v) => v && v.name && /^mapping\(\s*address\s*=>\s*u?int/.test(v.typeText || ''))
    .map((v) => v.name));
  const perTokenMappingNames = new Set((contract.stateVars || [])
    .filter((v) => v && v.name
      && /^mapping\(\s*address\s*=>\s*mapping\(\s*address\s*=>\s*u?int/.test(v.typeText || ''))
    .map((v) => v.name));
  if (mappingNames.size === 0 && perTokenMappingNames.size === 0) return [];
  const boolVars = boolStateVars(contract);

  const findings = [];
  const seenGuards = new Set();

  // Native-ETH form (round 209).
  const deposits = mappingNames.size > 0
    ? findCreditingDeposits(contract, mappingNames) : [];
  const loanSites = deposits.length > 0 ? findLoanSites(contract, boolVars) : [];
  for (const site of loanSites) {
    if (seenGuards.has(site.guard)) continue;
    for (const deposit of deposits) {
      if (deposit.entryFn === site.loanFn) continue;
      if (sharedReentrancyGuard(site, deposit)) continue;
      if (lockSuppressed(contract, site, deposit, boolVars)) continue;
      const withdraws = findWithdraws(contract, deposit.mappingName, deposit.entryFn)
        .filter((fn) => fn !== site.loanFn);
      if (withdraws.length === 0) continue;
      seenGuards.add(site.guard);
      findings.push(makeFinding({
        guard: {
          text: renderExpression(site.guard),
          line: site.guard.line,
          column: site.guard.column,
        },
        loanFunction: site.loanFn.name,
        depositFunction: deposit.entryFn.name,
        withdrawFunction: withdraws[0].name,
        mappingName: deposit.mappingName,
        contractName: contract.name,
        variant: 'eth',
      }));
      break; // one finding per loan guard
    }
  }

  // ERC20 form (round 210): the token must be proven
  // the same across deposit, withdraw, and loan.
  const erc20Deposits = findErc20CreditingDeposits(
    contract, mappingNames, perTokenMappingNames);
  const erc20LoanSites = erc20Deposits.length > 0
    ? findErc20LoanSites(contract, boolVars) : [];
  for (const site of erc20LoanSites) {
    if (seenGuards.has(site.guard)) continue;
    for (const deposit of erc20Deposits) {
      if (deposit.entryFn === site.loanFn) continue;
      if (!tokensCompatible([site.tokenKey, deposit.tokenKey, deposit.mappingTokenKey])) continue;
      if (sharedReentrancyGuard(site, deposit)) continue;
      if (lockSuppressed(contract, site, deposit, boolVars)) continue;
      const withdraws = findErc20Withdraws(contract, deposit, deposit.entryFn)
        .filter((w) => w.fn !== site.loanFn
          && tokensCompatible([site.tokenKey, deposit.tokenKey,
            deposit.mappingTokenKey, w.tokenKey, w.mappingTokenKey]));
      if (withdraws.length === 0) continue;
      seenGuards.add(site.guard);
      findings.push(makeFinding({
        guard: {
          text: renderExpression(site.guard),
          line: site.guard.line,
          column: site.guard.column,
        },
        loanFunction: site.loanFn.name,
        depositFunction: deposit.entryFn.name,
        withdrawFunction: withdraws[0].fn.name,
        mappingName: deposit.mappingName,
        contractName: contract.name,
        variant: 'erc20',
        tokenText: site.tokenText || deposit.tokenText,
      }));
      break; // one finding per loan guard
    }
  }
  return findings;
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition'
    && node.kind !== 'interface' && node.kind !== 'library');
  const findings = [];
  for (const contract of contracts) {
    findings.push(...analyzeContract(contract));
  }
  return findings;
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned; the caller counts those in
// `skipped`. Returns { rawFindings, truncated }.
//
// This envelope follows the strict-balance-equality
// pattern (batch / single, content cap, finding cap, ids
// from the record, normalization through
// normalizeRawFinding) but it is its OWN function: those
// envelopes are specific to their detectors' analyses, and
// this detector's scanRecord parses Solidity and runs the
// flash-loan balance-repayment analysis instead.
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
function solidityFlashLoanBalanceRepaymentDetector(input, defaults) {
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

module.exports = solidityFlashLoanBalanceRepaymentDetector;
module.exports.solidityFlashLoanBalanceRepaymentDetector = solidityFlashLoanBalanceRepaymentDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
