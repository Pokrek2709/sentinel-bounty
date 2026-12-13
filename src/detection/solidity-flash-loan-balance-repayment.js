// Solidity flash-loan balance-repayment detector
// (round 209, F-04; ERC20 analogue round 210): flags
// a flash loan whose repayment is verified only by
// the contract's raw balance — snapshot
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
//      parameter) key — directly, or through one
//      internal helper the entry calls with
//      `msg.sender` and `msg.value`. A deposit gated
//      by an access modifier is not permissionless
//      and does not count.
//   2. A claimable withdraw: a different entry
//      function that reads the same mapping and sends
//      ETH out (a `{value: ...}` call, `.transfer`,
//      `.send`, or `safeTransferETH`), proving the
//      credited balance can be taken back out.
//   3. A balance-verified loan: an entry function
//      with no access modifier that, in source order,
//      snapshots `address(this).balance` into a
//      local, makes an external call carrying ETH
//      value (the borrower callback), and then guards
//      a revert on the raw balance being back at or
//      above the snapshot (`if (address(this).balance
//      < balanceBefore) revert`, the `require(... >=
//      balanceBefore)` form, and the mirrored
//      comparisons; a `+ fee` term on the snapshot
//      side still counts). A pull repayment
//      (`transferFrom(..., address(this), ...)` in
//      the loan function) suppresses the finding —
//      the loan is then repaid by transfer, not by
//      balance. A reentrancy-guard modifier shared by
//      the loan and the deposit also suppresses it:
//      the deposit cannot run inside the callback.
//
// One finding per balance-verified loan site. The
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
// pulls repayment, which suppresses).
//
// NOT modeled (pinned by tests, see the doc): loan
// logic in an internal helper behind an entry
// wrapper; a deposit credit more than one internal
// hop from the payable entry; a withdraw that pays
// out through an internal helper; a state-bool lock
// checked in the deposit instead of a shared
// reentrancy modifier; a balance guard whose snapshot
// is stored in state rather than a local. A finding
// here is a candidate for manual review — the same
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

// --- findings ------------------------------------------------------------

const IMPACT = 'The borrower can repay the flash loan by depositing the borrowed ETH back into the pool: the raw-balance repayment check passes, the deposit credits the borrower\'s internal balance, and the borrower then withdraws the same ETH a second time. Repeating this drains every wei the pool holds, including other depositors\' funds, in a single transaction.';
const REMEDIATION = 'Verify repayment by pulling the loan amount (plus fee) from the borrower with transferFrom, or by tracking the amount owed in accounting that a deposit cannot satisfy — never by the raw contract balance alone while a deposit path credits claimable balances. If the balance check must stay, block deposits during the loan callback (a reentrancy guard shared by the loan and the deposit) so borrowed ETH cannot re-enter as a credited deposit.';
const IMPACT_ERC20 = 'The borrower can repay the flash loan by depositing the borrowed tokens back into the pool: the raw token-balance repayment check passes, the deposit credits the borrower\'s internal balance, and the borrower then withdraws the same tokens a second time. Repeating this drains every token the pool holds, including other depositors\' funds, in a single transaction.';
const REMEDIATION_ERC20 = 'Verify repayment by pulling the loan amount (plus fee) from the borrower with transferFrom (the ERC3156 shape), or by tracking the amount owed in accounting that a deposit cannot satisfy — never by the raw token balance alone while a deposit path credits claimable balances. If the balance check must stay, block deposits during the loan callback (a reentrancy guard shared by the loan and the deposit) so borrowed tokens cannot re-enter as a credited deposit.';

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
      'Verify out of band whether deposits are blocked during the loan callback by a mechanism the detector does not model (a state-bool lock, a pause, a deposit cap of zero during loans) — any of those makes the finding a false positive, and the detector cannot prove them statically.',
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

// --- part 1: crediting deposit ------------------------------------------

// Is `node` a read of `mappingName[key]`?
function isMappingRead(node, mappingName) {
  return !!node && node.type === 'MemberExpression' && node.computed
    && node.object && node.object.type === 'Identifier'
    && node.object.name === mappingName;
}

// Credit assignments in one function body: returns
// [{ mappingName, keyNode, amountNode }] for
// `mapping[key] += amount` and
// `mapping[key] = mapping[key] + amount`.
function creditAssignments(fn, mappingNames) {
  const credits = [];
  walkExpression(fn.body, (node) => {
    if (node.type !== 'AssignmentExpression') return;
    const left = node.left;
    if (!left || left.type !== 'MemberExpression' || !left.computed) return;
    if (!left.object || left.object.type !== 'Identifier') return;
    const mappingName = left.object.name;
    if (!mappingNames.has(mappingName)) return;
    if (node.operator === '+=') {
      credits.push({ mappingName, keyNode: left.property, amountNode: node.right });
    } else if (node.operator === '='
      && node.right && node.right.type === 'BinaryExpression' && node.right.operator === '+') {
      const sides = [node.right.left, node.right.right];
      const readSide = sides.find((side) => isMappingRead(side, mappingName));
      const amountSide = sides.find((side) => side !== readSide);
      if (readSide && amountSide) {
        credits.push({ mappingName, keyNode: left.property, amountNode: amountSide });
      }
    }
  });
  return credits;
}

function amountIsMsgValue(node) {
  if (isMsgValue(node)) return true;
  // `msg.value - fee` / `msg.value + bonus` still credits
  // the deposited ETH (minus/plus an adjustment).
  return !!node && node.type === 'BinaryExpression'
    && (node.operator === '+' || node.operator === '-')
    && subtreeContains(node, isMsgValue);
}

// Crediting deposits: [{ mappingName, depositFn, entryFn }]
// where entryFn is the payable entry a borrower calls.
function findCreditingDeposits(contract, mappingNames) {
  const deposits = [];
  const functions = contract.functions || [];
  for (const fn of functions) {
    if (!isEntry(fn) || fn.mutability !== 'payable' || hasAccessModifier(fn)) continue;
    const params = paramNames(fn);
    for (const credit of creditAssignments(fn, mappingNames)) {
      const keyOk = isMsgSender(credit.keyNode)
        || (credit.keyNode && credit.keyNode.type === 'Identifier' && params.has(credit.keyNode.name));
      if (keyOk && amountIsMsgValue(credit.amountNode)) {
        deposits.push({ mappingName: credit.mappingName, depositFn: fn, entryFn: fn });
      }
    }
    // One internal hop: the payable entry calls an
    // internal helper with msg.sender and msg.value,
    // and the helper credits mapping[keyParam] by
    // amountParam.
    walkExpression(fn.body, (node) => {
      if (node.type !== 'CallExpression') return;
      const name = callName(node);
      if (!name) return;
      const helper = functions.find((f) => f.name === name && f !== fn && f.body
        && f.visibility !== 'external' && f.visibility !== 'public');
      if (!helper) return;
      const helperParams = (helper.params || []).map((p) => p && p.name);
      for (const credit of creditAssignments(helper, mappingNames)) {
        const keyIndex = credit.keyNode && credit.keyNode.type === 'Identifier'
          ? helperParams.indexOf(credit.keyNode.name) : -1;
        const amountIndex = credit.amountNode && credit.amountNode.type === 'Identifier'
          ? helperParams.indexOf(credit.amountNode.name) : -1;
        if (keyIndex < 0 || amountIndex < 0) continue;
        const args = node.arguments || [];
        if (isMsgSender(args[keyIndex]) && isMsgValue(args[amountIndex])) {
          deposits.push({ mappingName: credit.mappingName, depositFn: helper, entryFn: fn });
        }
      }
    });
  }
  return deposits;
}

// --- part 2: claimable withdraw -----------------------------------------

// Entry functions (other than the deposit entry) that
// read the mapping and send ETH out.
function findWithdraws(contract, mappingName, depositEntryFn) {
  const withdraws = [];
  for (const fn of contract.functions || []) {
    if (!isEntry(fn) || fn === depositEntryFn) continue;
    let readsMapping = false;
    let sendsEth = false;
    walkExpression(fn.body, (node) => {
      if (isMappingRead(node, mappingName)) readsMapping = true;
      if (node.type === 'CallExpression') {
        const name = callName(node);
        if (name && ETH_SEND_NAMES.has(name)) sendsEth = true;
        if ((node.options || []).some((opt) => opt && opt.key === 'value')) sendsEth = true;
      }
    });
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

function findLoanSites(contract) {
  const sites = [];
  for (const fn of contract.functions || []) {
    if (!isEntry(fn) || hasAccessModifier(fn)) continue;
    const order = orderIndex(fn.body);

    // Snapshot locals: local = address(this).balance.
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

    // Pull repayment suppresses: transferFrom(..., address(this), ...).
    let pullRepayment = false;
    walkExpression(fn.body, (node) => {
      if (node.type === 'CallExpression' && callName(node) === 'transferFrom'
        && isAddressThis((node.arguments || [])[1])) {
        pullRepayment = true;
      }
    });
    if (pullRepayment) continue;

    // Borrower callback: an external call carrying ETH
    // value, after the snapshot.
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

    // Repayment guard after the callback.
    const guards = [];
    walkExpression(fn.body, (node) => {
      if (node.type === 'IfStatement' && consequentReverts(node.consequent)) {
        walkExpression(node.test, (current) => {
          if (isRepaymentGuard(current, snapshotLocals, 'if-revert')
            && order.get(current) > callbackOrder) guards.push(current);
        });
      }
      if (node.type === 'CallExpression' && callName(node) === 'require') {
        walkExpression((node.arguments || [])[0], (current) => {
          if (isRepaymentGuard(current, snapshotLocals, 'require')
            && order.get(current) > callbackOrder) guards.push(current);
        });
      }
    });
    for (const guard of guards) {
      sites.push({ loanFn: fn, guard });
    }
  }
  return sites;
}

// --- ERC20 form (round 210) ---------------------------------------------
//
// The same conjunction with a token bound across the
// three legs. A token expression resolves to a key:
// `state:<name>` for a state variable (through a
// cast or a local alias), or `param` for a
// caller-chosen parameter — the attacker passes the
// pool's token to every entry, so a parameter binds
// to the other legs' token, while two different
// state-variable tokens never form the conjunction.

const TOKEN_METHODS = new Set([
  'transfer', 'transferFrom', 'balanceOf', 'approve', 'allowance',
  'safeTransfer', 'safeTransferFrom',
]);

function functionContext(contract, fn) {
  return {
    stateVars: new Set((contract.stateVars || []).map((v) => v && v.name).filter(Boolean)),
    params: paramNames(fn),
    aliases: new Map(),
  };
}

function tokenKeyOf(node, ctx) {
  if (!node) return null;
  if (node.type === 'Identifier') {
    if (ctx.aliases.has(node.name)) return ctx.aliases.get(node.name);
    if (ctx.params.has(node.name)) return 'param';
    if (ctx.stateVars.has(node.name)) return `state:${node.name}`;
    return null;
  }
  // Cast to a contract/interface type: IERC20(x),
  // IDVTToken(x). Numeric/address casts are lowercase
  // and never reach here as a token.
  if (node.type === 'CallExpression' && node.callee
    && node.callee.type === 'Identifier' && /^[A-Z]/.test(node.callee.name)
    && (node.arguments || []).length === 1) {
    return tokenKeyOf(node.arguments[0], ctx);
  }
  return null;
}

// Local aliases bound to a token expression
// (`IERC20 t = token;`). A name bound to two
// different keys is ambiguous and resolves to null.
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

function contextFor(contract, fn) {
  return collectAliases(fn, functionContext(contract, fn));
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
      tokenText: renderExpression(object), args: node.arguments || [],
    };
  }
  // Library form: SafeERC20.safeTransfer(token, ...)
  if (object && object.type === 'Identifier' && /SafeERC20/.test(object.name)
    && (node.arguments || []).length > 0) {
    const key = tokenKeyOf(node.arguments[0], ctx);
    if (key) {
      return {
        method: normalized, tokenKey: key,
        tokenText: renderExpression(node.arguments[0]),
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

// Substitute helper parameters with caller arguments
// (one level) for amount/key identity checks.
function substitute(node, subst) {
  if (!node || typeof node !== 'object') return node;
  if (node.type === 'Identifier' && subst.has(node.name)) return subst.get(node.name);
  return node;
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

// ERC20 crediting deposits: [{ mappingName, depositFn,
// entryFn, tokenKey, tokenText }]. The entry (or one
// internal helper it calls) pulls the token in with
// transferFrom to address(this) and credits the
// mapping by the pulled amount (or the measured
// delta) under a msg.sender / caller-chosen key.
function findErc20CreditingDeposits(contract, mappingNames) {
  const deposits = [];
  const functions = contract.functions || [];
  for (const fn of functions) {
    if (!isEntry(fn) || hasAccessModifier(fn)) continue;
    const entryParams = paramNames(fn);
    const scopes = [{ scopeFn: fn, subst: new Map() }];
    walkExpression(fn.body, (node) => {
      if (node.type !== 'CallExpression') return;
      const name = callName(node);
      if (!name) return;
      const helper = functions.find((f) => f.name === name && f !== fn && f.body
        && f.visibility !== 'external' && f.visibility !== 'public');
      if (!helper) return;
      const subst = new Map();
      (helper.params || []).forEach((param, index) => {
        if (param && param.name && (node.arguments || [])[index]) {
          subst.set(param.name, node.arguments[index]);
        }
      });
      scopes.push({ scopeFn: helper, subst });
    });

    // Pull-ins across the entry and its one-hop helpers,
    // amounts rendered in entry terms.
    const pullIns = [];
    for (const scope of scopes) {
      const ctx = contextFor(contract, scope.scopeFn);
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
      const ctx = contextFor(contract, scope.scopeFn);
      const snapshots = tokenSnapshotLocals(scope.scopeFn, ctx);
      for (const credit of creditAssignments(scope.scopeFn, mappingNames)) {
        const keyNode = substitute(credit.keyNode, scope.subst);
        const keyOk = isMsgSender(keyNode)
          || (keyNode && keyNode.type === 'Identifier' && entryParams.has(keyNode.name));
        if (!keyOk) continue;
        const amountRender = substitutedRender(credit.amountNode, scope.subst);
        const deltaKey = deltaCreditTokenKey(credit.amountNode, scope.scopeFn, ctx, snapshots);
        for (const pullIn of pullIns) {
          const amountMatches = amountRender !== '' && amountRender === pullIn.amountRender;
          const deltaMatches = deltaKey !== null
            && tokensCompatible([deltaKey, pullIn.tokenKey]);
          if (!amountMatches && !deltaMatches) continue;
          deposits.push({
            mappingName: credit.mappingName,
            depositFn: scope.scopeFn,
            entryFn: fn,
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
// than the deposit entry) that read the mapping and
// pay a token out. Returns [{ fn, tokenKey }].
function findErc20Withdraws(contract, mappingName, depositEntryFn) {
  const withdraws = [];
  for (const fn of contract.functions || []) {
    if (!isEntry(fn) || fn === depositEntryFn) continue;
    const ctx = contextFor(contract, fn);
    let readsMapping = false;
    const payOuts = [];
    walkExpression(fn.body, (node) => {
      if (isMappingRead(node, mappingName)) readsMapping = true;
      const call = tokenCall(node, ctx);
      if (call && call.method === 'transfer') payOuts.push(call.tokenKey);
    });
    if (readsMapping) {
      for (const tokenKey of payOuts) withdraws.push({ fn, tokenKey });
    }
  }
  return withdraws;
}

// Is this call a borrower callback? An external
// member call that is not a token method and not a
// library call: `IReceiver(msg.sender).onFlashLoan()`,
// `receiver.execute()`, `msg.sender.call(...)`.
function isCallbackCall(node, ctx) {
  if (!node || node.type !== 'CallExpression' || !node.callee
    || node.callee.type !== 'MemberExpression' || node.callee.computed) return false;
  const name = memberName(node.callee);
  if (!name || TOKEN_METHODS.has(name)) return false;
  const object = node.callee.object;
  if (!object) return false;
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

function findErc20LoanSites(contract) {
  const sites = [];
  for (const fn of contract.functions || []) {
    if (!isEntry(fn) || hasAccessModifier(fn)) continue;
    const ctx = contextFor(contract, fn);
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
            tokenText: renderExpression(value.callee.object),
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

    // Pull repayment suppresses: the loan is repaid by
    // transferFrom into the pool (ERC3156/Aave), not
    // by raw balance.
    let pullRepayment = false;
    walkExpression(fn.body, (node) => {
      const call = tokenCall(node, ctx);
      if (call && call.method === 'transferFrom' && isAddressThis(call.args[1])) {
        pullRepayment = true;
      }
    });
    if (pullRepayment) continue;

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
        if (isCallbackCall(node, ctx)
          && (callbackOrder === null || at < callbackOrder)) {
          callbackOrder = at;
        }
      });
      if (principalOrder === null || callbackOrder === null) continue;
      const afterCallback = Math.max(principalOrder, callbackOrder);

      const guards = [];
      walkExpression(fn.body, (node) => {
        if (node.type === 'IfStatement' && consequentReverts(node.consequent)) {
          walkExpression(node.test, (current) => {
            if (isRepaymentGuard(current, snapshotLocals, 'if-revert', isBalance)
              && order.get(current) > afterCallback) guards.push(current);
          });
        }
        if (node.type === 'CallExpression' && callName(node) === 'require') {
          walkExpression((node.arguments || [])[0], (current) => {
            if (isRepaymentGuard(current, snapshotLocals, 'require', isBalance)
              && order.get(current) > afterCallback) guards.push(current);
          });
        }
      });
      for (const guard of guards) {
        sites.push({
          loanFn: fn,
          guard,
          tokenKey,
          tokenText: tokenSnapshots[0].tokenText,
        });
      }
    }
  }
  return sites;
}

// A reentrancy guard shared by loan and deposit
// blocks the deposit inside the callback.
function sharedReentrancyGuard(loanFn, deposit) {
  const loanGuards = modifierNames(loanFn)
    .filter((name) => REENTRANCY_MODIFIER.test(name));
  const depositGuards = new Set([
    ...modifierNames(deposit.entryFn),
    ...modifierNames(deposit.depositFn),
  ].filter((name) => REENTRANCY_MODIFIER.test(name)));
  return loanGuards.some((name) => depositGuards.has(name));
}

// --- contract analysis ---------------------------------------------------

function analyzeContract(contract) {
  const mappingNames = new Set((contract.stateVars || [])
    .filter((v) => v && v.name && /^mapping\(\s*address\s*=>\s*u?int/.test(v.typeText || ''))
    .map((v) => v.name));
  if (mappingNames.size === 0) return [];

  const findings = [];

  // Native-ETH form (round 209).
  const deposits = findCreditingDeposits(contract, mappingNames);
  const loanSites = deposits.length > 0 ? findLoanSites(contract) : [];
  for (const site of loanSites) {
    for (const deposit of deposits) {
      if (deposit.entryFn === site.loanFn) continue;
      if (sharedReentrancyGuard(site.loanFn, deposit)) continue;
      const withdraws = findWithdraws(contract, deposit.mappingName, deposit.entryFn)
        .filter((fn) => fn !== site.loanFn);
      if (withdraws.length === 0) continue;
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
      break; // one finding per loan site
    }
  }

  // ERC20 form (round 210): the token must be proven
  // the same across deposit, withdraw, and loan.
  const erc20Deposits = findErc20CreditingDeposits(contract, mappingNames);
  const erc20LoanSites = erc20Deposits.length > 0 ? findErc20LoanSites(contract) : [];
  for (const site of erc20LoanSites) {
    for (const deposit of erc20Deposits) {
      if (deposit.entryFn === site.loanFn) continue;
      if (!tokensCompatible([site.tokenKey, deposit.tokenKey])) continue;
      if (sharedReentrancyGuard(site.loanFn, deposit)) continue;
      const withdraws = findErc20Withdraws(contract, deposit.mappingName, deposit.entryFn)
        .filter((w) => w.fn !== site.loanFn
          && tokensCompatible([site.tokenKey, deposit.tokenKey, w.tokenKey]));
      if (withdraws.length === 0) continue;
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
      break; // one finding per loan site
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
