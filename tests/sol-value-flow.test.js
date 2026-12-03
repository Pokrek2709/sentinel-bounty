// Round 181 — sol-value-flow.js unit tests (F-01): the
// taint analysis that lets detectors tell protocol-derived
// values from caller-chosen ones.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const parseSolidity = require('../src/detection/sol-parser.js');
const { traceValue, analyzeFunction, CONSTANT, STATE, TAINTED } = require('../src/detection/sol-value-flow.js');

// Parse a contract, return { functionsByName, stateVars, contract }.
function unit(source) {
  const ast = parseSolidity(source);
  const contract = ast.body[0];
  const functionsByName = new Map(
    (contract.functions || []).map((fn) => [fn.name, fn]),
  );
  const stateVars = new Set((contract.stateVars || []).map((v) => v.name));
  return { functionsByName, stateVars, contract };
}

// The taint of the expression assigned to `target` in
// `fnName`, traced from that function as entry.
function valueOf(unitCtx, fnName, target) {
  const fn = unitCtx.functionsByName.get(fnName);
  let valueNode = null;
  const walk = (node) => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'Identifier' && node.left.name === target) {
      valueNode = node.right;
    }
    if (node.type === 'VariableDeclarationStatement') {
      for (const d of node.declarations || []) {
        if (d && d.name === target && d.initialValue) valueNode = d.initialValue;
      }
    }
    for (const v of Object.values(node)) {
      if (Array.isArray(v)) v.forEach(walk);
      else if (v && typeof v === 'object' && v.type) walk(v);
    }
  };
  walk(fn.body);
  assert.ok(valueNode, `no assignment to ${target} in ${fnName}`);
  return traceValue(valueNode, fn, [], unitCtx.functionsByName, unitCtx.stateVars);
}

// The return taint of `fnName` when called from `entry`
// with the entry's source as the call site (one hop).
function returnVia(entryCtx, entryName, calleeName) {
  const entry = entryCtx.functionsByName.get(entryName);
  const via = [{ function: calleeName, callLine: 0, callColumn: 0 }];
  const callee = entryCtx.functionsByName.get(calleeName);
  let retNode = null;
  const walk = (node) => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'ReturnStatement' && node.argument) retNode = node.argument;
    for (const v of Object.values(node)) {
      if (Array.isArray(v)) v.forEach(walk);
      else if (v && typeof v === 'object' && v.type) walk(v);
    }
  };
  walk(callee.body);
  assert.ok(retNode, `no return in ${calleeName}`);
  return traceValue(retNode, entry, via, entryCtx.functionsByName, entryCtx.stateVars);
}

test('sol-value-flow: stored state + block clock is state-derived; a parameter is tainted (round 181)', () => {
  const ctx = unit(`contract C {
    uint256 public frontierTimestamp;
    uint256 public quorum;
    function f(uint256 id) external {
      uint256 x = frontierTimestamp + quorum;
      uint256 y = block.timestamp;
      uint256 z = id;
      uint256 w = id + 1;
    }
  }`);
  assert.equal(valueOf(ctx, 'f', 'x'), STATE);
  assert.equal(valueOf(ctx, 'f', 'y'), STATE);
  assert.equal(valueOf(ctx, 'f', 'z'), TAINTED);
  assert.equal(valueOf(ctx, 'f', 'w'), TAINTED);
});

test('sol-value-flow: msg.sender / tx.origin are tainted as values, clean as own-slot keys (round 181)', () => {
  const ctx = unit(`contract C {
    mapping(address => uint256) public balances;
    function f() external {
      uint256 own = balances[msg.sender];
      address who = msg.sender;
      uint256 origin = tx.origin;
    }
  }`);
  assert.equal(valueOf(ctx, 'f', 'own'), STATE);
  assert.equal(valueOf(ctx, 'f', 'who'), TAINTED);
  assert.equal(valueOf(ctx, 'f', 'origin'), TAINTED);
});

test('sol-value-flow: a stored-contract call with clean args is state-derived; a parameter-rooted call is tainted (round 181)', () => {
  const ctx = unit(`contract C {
    address public token;
    function f(uint256 shares) external {
      uint256 a = token.convertToShares(100);
      uint256 b = token.convertToShares(shares);
    }
  }`);
  assert.equal(valueOf(ctx, 'f', 'a'), STATE);
  assert.equal(valueOf(ctx, 'f', 'b'), TAINTED);
});

test('sol-value-flow: syncQuorumFrontier shape — the guardian set is stored state, so the frontier value is state-derived (round 181)', () => {
  const ctx = unit(`contract C {
    mapping(address => uint256) public heartbeats;
    uint256 public quorumFrontierTimestamp;
    uint256 public quorum;
    address[] public guardians;
    function syncQuorumFrontier() external {
      _syncQuorumFrontier();
    }
    function _syncQuorumFrontier() internal {
      uint256 n = guardians.length;
      uint256[] memory timestamps = new uint256[](n);
      for (uint256 i = 0; i < n; ++i) {
        timestamps[i] = heartbeats[guardians[i]];
      }
      uint256 frontierTimestamp = timestamps[n - quorum];
      if (frontierTimestamp > quorumFrontierTimestamp) {
        quorumFrontierTimestamp = frontierTimestamp;
      }
    }
  }`);
  // CORRECTED in round 181 (found by the FP sweep, not the
  // design): the real function takes NO parameters — the
  // guardian set comes from stored state
  // (`_guardians.values()` in the real code, a state-var
  // load here), and every heartbeat is a stored read. The
  // earlier design note assumed a caller-supplied
  // `guardians` parameter that does not exist; that
  // fictional shape is TAINTED, but the real shape is
  // STATE, and V3 closes the finding. The guard against
  // a looser bar still stands: a stored read under a
  // CALLER-CHOSEN key (a parameter as the index) is
  // TAINTED — see the settle / _accrueInterest tests
  // below — so this closure does not open the
  // `amount = balances[victim]` hole.
  assert.equal(valueOf(ctx, '_syncQuorumFrontier', 'frontierTimestamp'), STATE);
  assert.equal(valueOf(ctx, '_syncQuorumFrontier', 'quorumFrontierTimestamp'), STATE);
});

test('sol-value-flow: settle shape — a parameter reaching the subtrahend taints it (round 181)', () => {
  const ctx = unit(`contract C {
    uint256 public settlingSupplyShares;
    uint256 public settledSupplyShares;
    function settle(uint256 shares) external {
      uint256 remaining = previewRedeem(shares);
      settledSupplyShares = settlingSupplyShares - remaining;
    }
    function previewRedeem(uint256 s) public returns (uint256) {
      return s;
    }
  }`);
  assert.equal(valueOf(ctx, 'settle', 'settledSupplyShares'), TAINTED);
});

test('sol-value-flow: _accrueInterest shape — an IRM call on a parameter-rooted receiver is tainted (round 181)', () => {
  const ctx = unit(`contract C {
    struct MarketParams { address irm; }
    struct Market { uint256 totalBorrowAssets; }
    mapping(uint256 => Market) public market;
    uint256 public lastBorrowRate;
    function accrueInterest(MarketParams calldata marketParams, uint256 id) external {
      uint256 rate = Iirm(marketParams.irm).borrowRate(marketParams, market[id]);
      lastBorrowRate = rate;
    }
    function Iirm(address x) public returns (address) { return x; }
  }`);
  assert.equal(valueOf(ctx, 'accrueInterest', 'lastBorrowRate'), TAINTED);
});

test('sol-value-flow: withdrawUnlocked shape — a callee reading only the caller own slot + block time is state-derived (round 181)', () => {
  const ctx = unit(`contract C {
    struct Req { uint256 amount; uint256 time; }
    mapping(address => Req[]) public withdrawalRequests;
    function withdrawUnlocked() external {
      uint256 amount = calculateTotalUnfrozenBalance();
      uint256 paid = amount;
    }
    function calculateTotalUnfrozenBalance() internal view returns (uint256) {
      uint256 total = 0;
      Req[] memory requests = withdrawalRequests[msg.sender];
      for (uint256 i = 0; i < requests.length; i++) {
        if (block.timestamp >= requests[i].time) {
          total += requests[i].amount;
        }
      }
      return total;
    }
  }`);
  assert.equal(returnVia(ctx, 'withdrawUnlocked', 'calculateTotalUnfrozenBalance'), STATE);
  assert.equal(valueOf(ctx, 'withdrawUnlocked', 'paid'), STATE);
});

test('sol-value-flow: a no-arg unknown call is a state reader, not a constant — a storage load returns STATE (round 181)', () => {
  const ctx = unit(`contract C {
    struct S { uint256 amount; }
    function f() external {
      uint256 a = Lib.load();
      uint256 b = gasleft();
      uint256 c = keccak256(abi.encodePacked(a));
      uint256 d = Lib.hash(a, b);
    }
  }`);
  // `Lib.load()` has no arguments: it cannot compute its
  // return from arguments, so the return comes from state
  // (a storage load, a getter). The same holds for
  // `gasleft()`. This is the SSV `withdrawUnlocked`
  // shape: `SSVStorageStaking.load()` returns the stored
  // staking struct, and a value derived only from it (plus
  // the caller own slot and `block.timestamp`) is STATE.
  // A call WITH arguments is still a pure computation over
  // those arguments: `keccak256(...)` over a STATE input
  // is STATE, `Lib.hash(a, b)` over two STATE inputs is
  // STATE.
  assert.equal(valueOf(ctx, 'f', 'a'), STATE);
  assert.equal(valueOf(ctx, 'f', 'b'), STATE);
  assert.equal(valueOf(ctx, 'f', 'c'), STATE);
  assert.equal(valueOf(ctx, 'f', 'd'), STATE);
});

test('sol-value-flow: a recursive callee and a depth-exceeded chain report tainted, not clean (round 181)', () => {
  const ctx = unit(`contract C {
    function f(uint256 n) external {
      uint256 x = bump(n);
    }
    function bump(uint256 n) public returns (uint256) {
      if (n == 0) return 0;
      return bump(n - 1);
    }
  }`);
  assert.equal(valueOf(ctx, 'f', 'x'), TAINTED);
});

test('sol-value-flow: a local assigned from a parameter inside a loop stays tainted; from state stays clean (round 181)', () => {
  const ctx = unit(`contract C {
    uint256 public stored;
    function f(uint256 n) external {
      uint256 a = 0;
      uint256 b = 0;
      for (uint256 i = 0; i < 3; ++i) {
        a = stored + i;
        b = n + i;
      }
    }
  }`);
  assert.equal(valueOf(ctx, 'f', 'a'), STATE);
  assert.equal(valueOf(ctx, 'f', 'b'), TAINTED);
});

test('sol-value-flow: a super call and an unseen-base call are tainted (round 181)', () => {
  const ctx = unit(`contract C {
    uint256 public x;
    function f() external {
      uint256 a = super.getValue();
    }
  }`);
  assert.equal(valueOf(ctx, 'f', 'a'), TAINTED);
});

test('sol-value-flow: a literal is CONSTANT, not STATE — V3 / V6 must not suppress a fixed-value write or payout (round 181)', () => {
  const ctx = unit(`contract C {
    uint256 public totalSupply;
    uint256 public stored;
    function f() external {
      uint256 lit = 1;
      uint256 fixed = 1 + 2;
      uint256 derived = stored + 1;
    }
  }`);
  // A literal, and a computation that only ever
  // yields a literal, are CONSTANT: writing one is
  // a caller-triggered state change to a fixed
  // value, so the access-control detector must keep
  // flagging it. Only a value that actually reads
  // stored state is STATE.
  assert.equal(valueOf(ctx, 'f', 'lit'), CONSTANT);
  assert.equal(valueOf(ctx, 'f', 'fixed'), CONSTANT);
  assert.equal(valueOf(ctx, 'f', 'derived'), STATE);
});

test('sol-value-flow: analyzeFunction exposes the fixpoint taints and return taint (round 181)', () => {
  const ctx = unit(`contract C {
    uint256 public stored;
    function f(uint256 p) external returns (uint256) {
      uint256 clean = stored * 2;
      uint256 dirty = p + clean;
      return clean;
    }
  }`);
  const fn = ctx.functionsByName.get('f');
  const result = analyzeFunction(fn, ctx.functionsByName, ctx.stateVars,
    new Map([['p', TAINTED]]), 4, new Map(), []);
  assert.equal(result.taints.get('clean'), STATE);
  assert.equal(result.taints.get('dirty'), TAINTED);
  assert.equal(result.returnTaint, STATE);
});
