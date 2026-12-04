// Round 188 — sol-loop-invariant.js unit tests (F-01):
// the loop-bounded settlement proof (V7) — a `-=`
// state write whose subtrahend is `B - R`, where `R`
// is a loop remainder provably bounded by the budget
// `B`, `B` is a conversion of exactly one entry
// parameter plus protocol state, that parameter is
// bounded by the owner's balance, and the function
// burns from the same owner with an allowance gate.
// The LidoLend `settle` / `fallbackExit` shape.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const parseSolidity = require('../src/detection/sol-parser.js');
const {
  pragmaCheckedArithmetic,
  proveLoopBoundedDecrement,
  analyzeBudgetParams,
} = require('../src/detection/sol-loop-invariant.js');

// Parse a contract, return { functionsByName, stateVars, contract }.
function unit(source) {
  const ast = parseSolidity(source);
  const contract = ast.body.find((n) => n.type === 'ContractDefinition');
  const functionsByName = new Map(
    (contract.functions || []).map((fn) => [fn.name, fn]),
  );
  const stateVars = new Set((contract.stateVars || []).map((v) => v.name));
  return { functionsByName, stateVars, contract };
}

// The `-=` / `+=` write to `_managedSupplyShares` in
// `fnName`, as the op proveLoopBoundedDecrement takes.
function writeOp(unitCtx, fnName, operator) {
  const fn = unitCtx.functionsByName.get(fnName);
  let op = null;
  const walk = (node) => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'AssignmentExpression' && node.operator === operator
      && node.left && node.left.type === 'Identifier' && node.left.name === '_managedSupplyShares') {
      op = {
        assignOp: operator, valueNode: node.right,
        line: node.line, column: node.column, via: [],
      };
    }
    for (const v of Object.values(node)) {
      if (Array.isArray(v)) v.forEach(walk);
      else if (v && typeof v === 'object' && v.type) walk(v);
    }
  };
  walk(fn.body);
  assert.ok(op, `no ${operator} write to _managedSupplyShares in ${fnName}`);
  return { fn, op };
}

const BOUNDS = new Set(['shares:owner']);
const GATES = [{ param: 'owner', quantities: ['settled'] }];

function prove(source, fnName, bounds, gates) {
  const ctx = unit(source);
  const { fn, op } = writeOp(ctx, fnName, '-=');
  return proveLoopBoundedDecrement({
    fn, op, functionsByName: ctx.functionsByName, stateVars: ctx.stateVars,
    bounds: bounds || BOUNDS, gates: gates || GATES, source,
  });
}

function settleContract({ pragma = 'pragma solidity 0.8.36;', body = SETTLE_BODY } = {}) {
  return `${pragma}
contract Vault {
  uint256 internal _managedSupplyShares;
  mapping(address => uint256) public balances;
  uint256 public totalSupply;
  function balanceOf(address a) public view returns (uint256) { return balances[a]; }
  function _double(uint256 x) internal pure returns (uint256) { return x * 2; }
  function _toShares(uint256 s) internal view returns (uint256) { return _double(s); }
  function _toShares2(uint256 a, uint256 b) internal view returns (uint256) { return a + b; }
  function _nextCut(uint256 r) internal pure returns (uint256) { return r / 2; }
${body}
}`;
}

const SETTLE_BODY = `
  function settle(uint256 shares, address owner) external {
    if (shares > balanceOf(owner)) revert();
    uint256 budget = _toShares(shares);
    uint256 remaining = budget;
    for (uint256 i = 0; i < 10 && remaining != 0; ++i) {
      uint256 cut = _nextCut(remaining);
      if (cut == 0) break;
      remaining -= cut;
    }
    uint256 settled = budget - remaining;
    _managedSupplyShares -= settled;
    address caller = _msgSender();
    if (caller != owner) _spendAllowance(owner, caller, settled);
    _burn(owner, settled);
  }
`;

// The fallbackExit shape: the subtrahend is the
// difference itself (no named settled local), and the
// entry parameter is reassigned before the budget call
// (`shares = shares - burned`) and accumulated after
// it (`sharesBurned += settled`) — the structural
// budget check must see only `shares` in both cases.
const EXIT_BODY = `
  function exit(uint256 shares, address owner) external {
    if (shares > balanceOf(owner)) revert();
    uint256 burned = 0;
    uint256 sharesBurned = burned;
    shares = shares - sharesBurned;
    uint256 budget = _toShares(shares);
    uint256 remaining = budget;
    for (uint256 i = 0; i < 10 && remaining != 0; ++i) {
      uint256 cut = _nextCut(remaining);
      if (cut == 0) break;
      remaining -= cut;
    }
    _managedSupplyShares -= budget - remaining;
    sharesBurned += shares;
    address caller = _msgSender();
    if (caller != owner) _spendAllowance(owner, caller, shares);
    _burn(owner, shares);
  }
`;

// --- positives -----------------------------------------------------------

test('loop-invariant: the settle shape proves (named settled local, budget via two internal calls)', () => {
  const result = prove(settleContract(), 'settle');
  assert.equal(result.proved, true, result.reason);
  assert.equal(result.evidence.param, 'shares');
  assert.equal(result.evidence.owner, 'owner');
  assert.equal(result.evidence.budget, 'budget');
  assert.equal(result.evidence.remainder, 'remaining');
  assert.equal(result.evidence.settled, 'settled');
  assert.equal(result.evidence.burn.form, '_burn');
});

test('loop-invariant: the fallbackExit shape proves (direct difference, parameter reassigned before and after the budget call)', () => {
  const result = prove(settleContract({ body: EXIT_BODY }), 'exit');
  assert.equal(result.proved, true, result.reason);
  assert.equal(result.evidence.param, 'shares');
  assert.equal(result.evidence.settled, null);
});

// --- negatives: one conjunct broken at a time ----------------------------

test('loop-invariant: a decrement inside unchecked does not prove', () => {
  const body = SETTLE_BODY.replace('remaining -= cut;', 'unchecked { remaining -= cut; }');
  const result = prove(settleContract({ body }), 'settle');
  assert.equal(result.proved, false);
  assert.match(result.reason, /checked loop decrement/);
});

test('loop-invariant: the remainder re-initialized after the loop does not prove', () => {
  const body = SETTLE_BODY.replace(
    'uint256 settled = budget - remaining;',
    'remaining = budget;\n    uint256 settled = budget - remaining;',
  );
  const result = prove(settleContract({ body }), 'settle');
  assert.equal(result.proved, false);
  assert.match(result.reason, /initialized from the budget more than once/);
});

test('loop-invariant: the remainder never decremented does not prove', () => {
  const body = SETTLE_BODY.replace('      remaining -= cut;\n', '');
  const result = prove(settleContract({ body }), 'settle');
  assert.equal(result.proved, false);
  assert.match(result.reason, /never decremented/);
});

test('loop-invariant: a 0.7 pragma does not prove (checked arithmetic is not enforced)', () => {
  const result = prove(settleContract({ pragma: 'pragma solidity 0.7.6;' }), 'settle');
  assert.equal(result.proved, false);
  assert.match(result.reason, /pragma does not imply/);
});

test('loop-invariant: a missing pragma does not prove', () => {
  const result = prove(settleContract({ pragma: '' }), 'settle');
  assert.equal(result.proved, false);
  assert.match(result.reason, /pragma does not imply/);
});

test('loop-invariant: a two-parameter budget does not prove', () => {
  const body = SETTLE_BODY
    .replace('function settle(uint256 shares, address owner)', 'function settle(uint256 shares, uint256 other, address owner)')
    .replace('uint256 budget = _toShares(shares);', 'uint256 budget = _toShares2(shares, other);');
  const result = prove(settleContract({ body }), 'settle');
  assert.equal(result.proved, false);
  assert.match(result.reason, /more than one entry parameter \(other, shares\)/);
});

test('loop-invariant: a budget under a caller-chosen key does not prove (the balances[victim] hole)', () => {
  const body = SETTLE_BODY
    .replace('function settle(uint256 shares, address owner)', 'function settle(uint256 shares, address victim, address owner)')
    .replace('uint256 budget = _toShares(shares);', 'uint256 budget = balances[victim];');
  const result = prove(settleContract({ body }), 'settle');
  assert.equal(result.proved, false);
  assert.match(result.reason, /caller-chosen/);
});

test('loop-invariant: a pure-state budget does not prove (no bounding parameter)', () => {
  const body = SETTLE_BODY.replace('uint256 budget = _toShares(shares);', 'uint256 budget = totalSupply;');
  const result = prove(settleContract({ body }), 'settle');
  assert.equal(result.proved, false);
  assert.match(result.reason, /pure protocol state/);
});

test('loop-invariant: no balance bound does not prove', () => {
  const result = prove(settleContract(), 'settle', new Set());
  assert.equal(result.proved, false);
  assert.match(result.reason, /no balance bound/);
});

test('loop-invariant: no burn does not prove', () => {
  const body = SETTLE_BODY.replace('    _burn(owner, settled);\n', '');
  const result = prove(settleContract({ body }), 'settle');
  assert.equal(result.proved, false);
  assert.match(result.reason, /no burn/);
});

test('loop-invariant: no allowance gate does not prove', () => {
  const result = prove(settleContract(), 'settle', BOUNDS, []);
  assert.equal(result.proved, false);
  assert.match(result.reason, /no allowance gate/);
});

test('loop-invariant: a += write does not prove (only -= is covered)', () => {
  const ctx = unit(settleContract());
  const { fn, op } = writeOp(ctx, 'settle', '-=');
  op.assignOp = '+=';
  const result = proveLoopBoundedDecrement({
    fn, op, functionsByName: ctx.functionsByName, stateVars: ctx.stateVars,
    bounds: BOUNDS, gates: GATES, source: settleContract(),
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /not '-='/);
});

// --- analyzeBudgetParams -------------------------------------------------

function budgetParams(source, fnName, budgetName, line) {
  const ctx = unit(source);
  return analyzeBudgetParams(
    ctx.functionsByName.get(fnName), budgetName,
    { line, column: 9 }, ctx.functionsByName, ctx.stateVars,
  );
}

test('loop-invariant: analyzeBudgetParams finds the single parameter through two internal calls', () => {
  // The settled assignment sits on line 21 of the source
  // (pragma 1, contract 2, state 3-5, helpers 6-10, body
  // starts line 12: settle 12, bound 13, budget 14,
  // remaining 15, loop 16-20, settled 21).
  const found = budgetParams(settleContract(), 'settle', 'budget', 21);
  assert.equal(found.param, 'shares');
  assert.equal(found.reason, null);
});

test('loop-invariant: analyzeBudgetParams ignores a reassignment after the read (flow-sensitive)', () => {
  const source = `pragma solidity 0.8.36;
contract Vault {
  function _toShares(uint256 s) internal pure returns (uint256) { return s * 2; }
  function f(uint256 shares, uint256 other) external returns (uint256) {
    uint256 budget = _toShares(shares);
    uint256 x = budget;
    shares = other;
    return x;
  }
}`;
  // The budget is read on line 6; the `shares = other`
  // reassignment on line 7 is after that read, so it
  // must not reach the budget — a flow-insensitive
  // analysis would report two parameters here.
  const found = budgetParams(source, 'f', 'budget', 6);
  assert.equal(found.param, 'shares');
});

test('loop-invariant: analyzeBudgetParams reports two parameters, not one', () => {
  const source = `pragma solidity 0.8.36;
contract Vault {
  function f(uint256 a, uint256 b) external returns (uint256) {
    uint256 budget = a + b;
    return budget;
  }
}`;
  const found = budgetParams(source, 'f', 'budget', 5);
  assert.equal(found.param, null);
  assert.match(found.reason, /more than one entry parameter \(a, b\)/);
});

test('loop-invariant: analyzeBudgetParams fails on a msg.sender-valued budget', () => {
  const source = `pragma solidity 0.8.36;
contract Vault {
  function f() external returns (uint256) {
    uint256 budget = uint256(uint160(msg.sender));
    return budget;
  }
}`;
  const found = budgetParams(source, 'f', 'budget', 5);
  assert.equal(found.param, null);
  assert.match(found.reason, /budget depends on msg\.sender/);
});

test('loop-invariant: analyzeBudgetParams reports a pure-state budget as out of scope', () => {
  const source = `pragma solidity 0.8.36;
contract Vault {
  uint256 public totalSupply;
  function f() external returns (uint256) {
    uint256 budget = totalSupply;
    return budget;
  }
}`;
  const found = budgetParams(source, 'f', 'budget', 6);
  assert.equal(found.param, null);
  assert.match(found.reason, /pure protocol state/);
});

// --- pragmaCheckedArithmetic ---------------------------------------------

test('loop-invariant: pragmaCheckedArithmetic accepts 0.8 pins and ranges, rejects 0.7 and missing', () => {
  assert.equal(pragmaCheckedArithmetic('pragma solidity 0.8.36;'), true);
  assert.equal(pragmaCheckedArithmetic('pragma solidity ^0.8.0;'), true);
  assert.equal(pragmaCheckedArithmetic('pragma solidity >=0.8.0 <0.9.0;'), true);
  assert.equal(pragmaCheckedArithmetic('pragma solidity 0.8.0;'), true);
  assert.equal(pragmaCheckedArithmetic('pragma solidity 0.7.6;'), false);
  assert.equal(pragmaCheckedArithmetic('pragma solidity >=0.8.0 <0.9.0 || >=0.7.0 <0.8.0;'), false);
  assert.equal(pragmaCheckedArithmetic('contract C {}'), false);
  assert.equal(pragmaCheckedArithmetic(null), false);
});
