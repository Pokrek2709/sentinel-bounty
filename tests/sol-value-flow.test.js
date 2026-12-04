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

// --- round 188 (F-01 cross-file half) -------------------------------------
//
// Multi-file helpers: `files` maps a file path to its source; the
// index is built over them, and `unitAt` returns the contract
// unit (functionsByName / stateVars) for one contract in one file.

const { buildFileIndex } = require('../src/detection/sol-file-index.js');
const { traceValueWithProvenance } = require('../src/detection/sol-value-flow.js');

function multiUnit(file, contractName) {
  const record = multiUnit.index.getContract(file, contractName);
  assert.ok(record, `contract ${contractName} not indexed in ${file}`);
  return {
    functionsByName: record.functionsByName,
    stateVars: record.stateVars,
  };
}

// Trace `target` (the local assigned in `fnName`) from `fnName`
// with the file index, in the contract named by `context`.
function crossValueOf(file, contractName, fnName, target, rootContractName, rootFile) {
  const ctx = multiUnit(file, contractName);
  const fn = ctx.functionsByName.get(fnName);
  let valueNode = null;
  walkValue(fn.body, target, (node) => { valueNode = node; });
  assert.ok(valueNode, `no assignment to ${target} in ${fnName}`);
  return traceValue(valueNode, fn, [], ctx.functionsByName, ctx.stateVars,
    multiUnit.index,
    {
      file, contractName,
      rootFile: rootFile || file,
      rootContractName: rootContractName || contractName,
    });
}

function walkValue(node, target, found) {
  if (!node || typeof node !== 'object') return;
  if (node.type === 'AssignmentExpression' && node.operator === '='
    && node.left && node.left.type === 'Identifier' && node.left.name === target) {
    found(node.right);
  }
  if (node.type === 'VariableDeclarationStatement') {
    for (const d of node.declarations || []) {
      if (d && d.name === target && d.initialValue) found(d.initialValue);
    }
  }
  for (const v of Object.values(node)) {
    if (Array.isArray(v)) v.forEach((child) => walkValue(child, target, found));
    else if (v && typeof v === 'object' && v.type) walkValue(v, target, found);
  }
}

function crossProvenance(file, contractName, fnName, target, rootContractName, rootFile) {
  const ctx = multiUnit(file, contractName);
  const fn = ctx.functionsByName.get(fnName);
  let valueNode = null;
  walkValue(fn.body, target, (node) => { valueNode = node; });
  assert.ok(valueNode, `no assignment to ${target} in ${fnName}`);
  return traceValueWithProvenance(valueNode, fn, [], ctx.functionsByName, ctx.stateVars,
    multiUnit.index,
    {
      file, contractName,
      rootFile: rootFile || file,
      rootContractName: rootContractName || contractName,
    });
}

test('sol-value-flow: placeExitRequest id is state-derived across files — _createRequest in a base, add in a library (round 188)', () => {
  multiUnit.index = buildFileIndex([
    { file: 'book/Book.sol', content: `import {Base} from "./Base.sol";
    contract Book is Base {
      mapping(uint256 => address) public vaultOf;
      mapping(address => bool) public isVaultAllowed;
      function placeExitRequest(address vault) external returns (uint256 id) {
        if (!isVaultAllowed[vault]) revert VaultNotAllowed();
        id = _createRequest(msg.sender);
        vaultOf[id] = vault;
      }
    }` },
    { file: 'book/Base.sol', content: `import {BookLib} from "./lib/Lib.sol";
    abstract contract Base {
      BookLib.State internal _book;
      function _createRequest(address account) internal returns (uint256 id) {
        id = _book.add(account);
      }
    }` },
    { file: 'book/lib/Lib.sol', content: `library BookLib {
      struct State { uint256 nextId; }
      function add(State storage self, address owner) internal returns (uint256 id) {
        id = ++self.nextId;
      }
    }` },
  ]);
  // The book imports the base through the real import
  // graph (`import {Base} from "./Base.sol"`), and the
  // base imports the library the same way. The id is a
  // fresh monotonic stored counter — STATE, not
  // caller-chosen.
  assert.equal(crossValueOf('book/Book.sol', 'Book', 'placeExitRequest', 'id'), STATE);
  // ...while the written VALUE (the caller-chosen vault) stays
  // TAINTED: V3 cannot close the finding on the value bar, and
  // the cross-file proof must not be mistaken for one.
  const ctx = multiUnit('book/Book.sol', 'Book');
  const fn = ctx.functionsByName.get('placeExitRequest');
  let writeValue = null;
  const findWrite = (node) => {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'AssignmentExpression' && node.operator === '='
      && node.left && node.left.type === 'MemberExpression') writeValue = node.right;
    for (const v of Object.values(node)) {
      if (Array.isArray(v)) v.forEach(findWrite);
      else if (v && typeof v === 'object' && v.type) findWrite(v);
    }
  };
  findWrite(fn.body);
  assert.equal(
    traceValue(writeValue, fn, [], ctx.functionsByName, ctx.stateVars, multiUnit.index,
      { file: 'book/Book.sol', contractName: 'Book' }),
    TAINTED,
  );
  // The hop chain is the proof, in resolution order.
  const prov = crossProvenance('book/Book.sol', 'Book', 'placeExitRequest', 'id');
  assert.equal(prov.taint, STATE);
  assert.deepEqual(prov.hops, [
    { function: '_createRequest', contract: 'Base', file: 'book/Base.sol', via: 'base' },
    { function: 'add', contract: 'BookLib', file: 'book/lib/Lib.sol', via: 'library' },
  ]);
});

test('sol-value-flow: the same id is TAINTED without a file index (round 188)', () => {
  // No index at all: the base body is unseen, so the honest
  // answer is TAINTED — the round-181 behavior, unchanged.
  const ctx = unit(`contract Book {
    mapping(uint256 => address) public vaultOf;
    function placeExitRequest(address vault) external returns (uint256 id) {
      id = _createRequest(msg.sender);
      vaultOf[id] = vault;
    }
  }`);
  assert.equal(valueOf(ctx, 'placeExitRequest', 'id'), TAINTED);
});

test('sol-value-flow: a library call whose return IS a caller argument stays tainted (round 188)', () => {
  // Negative control for the library resolution: tracing into
  // the body must read it, not bless the call by name. Here
  // `add` returns its (caller-chosen) argument, not the
  // counter — so the id is TAINTED even with the index.
  multiUnit.index = buildFileIndex([
    { file: 'book/Book.sol', content: `contract Book is Base {
      function placeExitRequest(uint256 chosen) external returns (uint256 id) {
        id = _createRequest(chosen);
      }
    }` },
    { file: 'book/Base.sol', content: `import {BookLib} from "./lib/Lib.sol";
    abstract contract Base {
      BookLib.State internal _book;
      function _createRequest(uint256 chosen) internal returns (uint256 id) {
        id = _book.add(chosen);
      }
    }` },
    { file: 'book/lib/Lib.sol', content: `library BookLib {
      struct State { uint256 nextId; }
      function add(State storage self, uint256 chosen) internal returns (uint256 id) {
        id = chosen;
      }
    }` },
  ]);
  assert.equal(crossValueOf('book/Book.sol', 'Book', 'placeExitRequest', 'id'), TAINTED);
});

test('sol-value-flow: _metered divisor is state-derived through a virtual override in another file (round 188)', () => {
  // The F-01 canonical demo, faithful to the real chain
  // (ResourceMetering._metered -> _resourceConfig() virtual
  // -> OptimismPortal2 override -> stored-config getter),
  // with ONE documented simplification: the real override
  // assigns its named return in inline assembly
  // (`config_ := config`), which the parser treats as
  // opaque — so the real-file trace honestly reports
  // TAINTED at that wall (see the module doc). The fixture
  // below uses an explicit return of the same value, which
  // is semantics-preserving for taint: the returned value
  // IS the stored-config call's result.
  multiUnit.index = buildFileIndex([
    { file: 'rm/ResourceMetering.sol', content: `abstract contract ResourceMetering {
      struct ResourceConfig { uint256 maxResourceLimit; uint256 elasticityMultiplier; }
      struct ResourceParams { uint256 prevBoughtGas; }
      ResourceParams internal params;
      function _metered(uint64 amount) internal {
        ResourceConfig memory config = _resourceConfig();
        int256 targetResourceLimit =
          int256(uint256(config.maxResourceLimit)) / int256(uint256(config.elasticityMultiplier));
      }
      function _resourceConfig() internal virtual returns (ResourceConfig memory);
    }` },
    { file: 'rm/Portal.sol', content: `import {ResourceMetering} from "./ResourceMetering.sol";
    contract Portal is ResourceMetering {
      address public configSource;
      function _resourceConfig() internal view override returns (ResourceConfig memory) {
        return IConfig(configSource).resourceConfig();
      }
    }` },
  ]);
  // Entry in the base contract, most-derived contract Portal
  // (which lives in its own file): virtual dispatch resolves
  // the override.
  assert.equal(
    crossValueOf('rm/ResourceMetering.sol', 'ResourceMetering', '_metered', 'targetResourceLimit', 'Portal', 'rm/Portal.sol'),
    STATE,
  );
  const prov = crossProvenance('rm/ResourceMetering.sol', 'ResourceMetering', '_metered', 'targetResourceLimit', 'Portal', 'rm/Portal.sol');
  assert.equal(prov.taint, STATE);
  assert.deepEqual(prov.hops, [
    { function: '_resourceConfig', contract: 'Portal', file: 'rm/Portal.sol', via: 'override' },
  ]);
  // Without the most-derived contract the virtual stub cannot
  // resolve to an override: TAINTED, no hops — the honest
  // fallback for a caller that does not name the deployment.
  assert.equal(
    crossValueOf('rm/ResourceMetering.sol', 'ResourceMetering', '_metered', 'targetResourceLimit'),
    TAINTED,
  );
  const prov2 = crossProvenance('rm/ResourceMetering.sol', 'ResourceMetering', '_metered', 'targetResourceLimit');
  assert.deepEqual(prov2.hops, []);
});

test('sol-value-flow: super.foo() traces into a base in another file, and stays tainted when the base is unseen (round 188)', () => {
  multiUnit.index = buildFileIndex([
    { file: 'c/Child.sol', content: `import {Base} from "./Base.sol";
    contract Child is Base {
      function f() external returns (uint256 a) {
        a = super.getValue();
      }
    }` },
    { file: 'c/Base.sol', content: `contract Base {
      uint256 public stored;
      function getValue() internal returns (uint256) {
        return stored;
      }
    }` },
  ]);
  assert.equal(crossValueOf('c/Child.sol', 'Child', 'f', 'a'), STATE);
  // The same call with the base NOT indexed: the base body is
  // unseen, so TAINTED — never a guess.
  multiUnit.index = buildFileIndex([
    { file: 'c/Child.sol', content: `import {Base} from "./Base.sol";
    contract Child is Base {
      function f() external returns (uint256 a) {
        a = super.getValue();
      }
    }` },
  ]);
  assert.equal(crossValueOf('c/Child.sol', 'Child', 'f', 'a'), TAINTED);
  // And without any index: the round-181 pin still holds.
  const ctx = unit(`contract C {
    uint256 public x;
    function f() external {
      uint256 a = super.getValue();
    }
  }`);
  assert.equal(valueOf(ctx, 'f', 'a'), TAINTED);
});

test('sol-value-flow: named returns carry their assigned taint; an unassigned one is zero unless the body holds assembly (round 188)', () => {
  const ctx = unit(`contract C {
    uint256 public stored;
    function fromState() internal returns (uint256 id) {
      id = stored;
    }
    function fromParam(uint256 p) internal returns (uint256 id) {
      id = p;
    }
    function neverAssigned() internal returns (uint256 id) {
      uint256 x = 1;
    }
    function assemblyAssigned() internal returns (uint256 id) {
      assembly { id := 1 }
    }
    function f(uint256 p) external {
      uint256 a = fromState();
      uint256 b = fromParam(p);
      uint256 c = neverAssigned();
      uint256 d = assemblyAssigned();
    }
  }`);
  assert.equal(valueOf(ctx, 'f', 'a'), STATE);
  assert.equal(valueOf(ctx, 'f', 'b'), TAINTED);
  assert.equal(valueOf(ctx, 'f', 'c'), CONSTANT);
  assert.equal(valueOf(ctx, 'f', 'd'), TAINTED);
});

test('sol-value-flow: ++ / -- keep the operand taint (round 188)', () => {
  const ctx = unit(`contract C {
    uint256 public stored;
    uint256 public counter;
    function f(uint256 p) external {
      uint256 a = ++counter;
      uint256 b = stored++;
      uint256 c = ++p;
    }
  }`);
  assert.equal(valueOf(ctx, 'f', 'a'), STATE);
  assert.equal(valueOf(ctx, 'f', 'b'), STATE);
  assert.equal(valueOf(ctx, 'f', 'c'), TAINTED);
});

test('sol-value-flow: an ambiguous base name resolves to nothing without an importing file to select it (round 188)', () => {
  // Two files define `Base`; the child imports neither by
  // a path that resolves — the base is ambiguous, so the
  // call stays TAINTED rather than picking a definition.
  // (The call carries an argument, so the no-arg state-
  // reader rule cannot mask the ambiguity: with no
  // argument `_helper()` would report STATE by that rule,
  // which is correct for an unknown no-arg call but says
  // nothing about the base.)
  multiUnit.index = buildFileIndex([
    { file: 'a/Child.sol', content: `contract Child is Base {
      function f(uint256 p) external returns (uint256 v) {
        v = _helper(p);
      }
    }` },
    { file: 'a/Base1.sol', content: `contract Base {
      uint256 public stored;
      function _helper(uint256 x) internal returns (uint256) { return stored; }
    }` },
    { file: 'a/Base2.sol', content: `contract Base {
      function _helper(uint256 x) internal returns (uint256) { return x; }
    }` },
  ]);
  assert.equal(crossValueOf('a/Child.sol', 'Child', 'f', 'v'), TAINTED);
});

test('sol-value-flow: a library call on a PARAMETER receiver resolves cross-file — marketParams.id() (round 190, Worker B)', () => {
  // The real LidoLend shape: the hashed struct is the
  // entry's own parameter, not a state variable. The id
  // stays TAINTED as a value (the caller chooses the
  // params — the hash-commitment proof is a separate,
  // guard-based claim), but the trace now reaches the
  // library body and records both hops, including the
  // assembly-keccak step with its length evidence.
  multiUnit.index = buildFileIndex([
    { file: 'lend/IMorpho.sol', content: `struct MarketParams {
      address loanToken; address collateralToken; address oracle; address irm; uint256 lltv;
    }` },
    { file: 'lend/MarketParamsLib.sol', content: `import { MarketParams } from "./IMorpho.sol";
    library MarketParamsLib {
      uint256 internal constant MARKET_PARAMS_BYTES_LENGTH = 5 * 32;
      function id(MarketParams memory marketParams) internal pure returns (bytes32 marketParamsId) {
        assembly {
          marketParamsId := keccak256(marketParams, MARKET_PARAMS_BYTES_LENGTH)
        }
      }
    }` },
    { file: 'lend/Lend.sol', content: `import { MarketParamsLib } from "./MarketParamsLib.sol";
    import { MarketParams } from "./IMorpho.sol";
    contract Lend {
      using MarketParamsLib for MarketParams;
      function supply(MarketParams memory marketParams) external {
        bytes32 mid = marketParams.id();
      }
    }` },
  ]);
  assert.equal(crossValueOf('lend/Lend.sol', 'Lend', 'supply', 'mid'), TAINTED);
  const prov = crossProvenance('lend/Lend.sol', 'Lend', 'supply', 'mid');
  assert.equal(prov.taint, TAINTED);
  assert.equal(prov.hops.length, 2);
  assert.deepEqual(
    { function: prov.hops[0].function, contract: prov.hops[0].contract, file: prov.hops[0].file, via: prov.hops[0].via },
    { function: 'id', contract: 'MarketParamsLib', file: 'lend/MarketParamsLib.sol', via: 'library' },
  );
  assert.equal(prov.hops[1].via, 'assembly-keccak');
  assert.equal(prov.hops[1].hash.of, 'marketParams');
  assert.equal(prov.hops[1].hash.ofType, 'MarketParams');
  assert.equal(prov.hops[1].hash.lengthText, 'MARKET_PARAMS_BYTES_LENGTH');
});

test('sol-value-flow: a parameter-receiver library call traces its body — a state argument returns STATE (round 190, Worker B)', () => {
  // The resolution must read the body, not bless the
  // call by name: `score` returns its second argument,
  // so a stored value passed in comes back STATE even
  // though the struct receiver is caller-chosen.
  multiUnit.index = buildFileIndex([
    { file: 'lend/IMorpho.sol', content: `struct MarketParams { address irm; }` },
    { file: 'lend/MarketParamsLib.sol', content: `import { MarketParams } from "./IMorpho.sol";
    library MarketParamsLib {
      function score(MarketParams memory p, uint256 s) internal pure returns (uint256) {
        return s;
      }
    }` },
    { file: 'lend/Lend.sol', content: `import { MarketParamsLib } from "./MarketParamsLib.sol";
    import { MarketParams } from "./IMorpho.sol";
    contract Lend {
      using MarketParamsLib for MarketParams;
      uint256 public stored;
      function f(MarketParams memory marketParams) external {
        uint256 v = marketParams.score(stored);
      }
    }` },
  ]);
  assert.equal(crossValueOf('lend/Lend.sol', 'Lend', 'f', 'v'), STATE);
});

test('sol-value-flow: a library call on a LOCAL receiver stays tainted — locals carry no declared type (round 190, Worker B)', () => {
  // Negative control for the parameter-receiver branch:
  // `q` is a local copy of the parameter, and the parser
  // does not record a local's declared type, so the call
  // cannot resolve and fails closed (TAINTED, no hops).
  multiUnit.index = buildFileIndex([
    { file: 'lend/IMorpho.sol', content: `struct MarketParams { address irm; }` },
    { file: 'lend/MarketParamsLib.sol', content: `import { MarketParams } from "./IMorpho.sol";
    library MarketParamsLib {
      function id(MarketParams memory marketParams) internal pure returns (bytes32) {
        return keccak256(abi.encode(marketParams));
      }
    }` },
    { file: 'lend/Lend.sol', content: `import { MarketParamsLib } from "./MarketParamsLib.sol";
    import { MarketParams } from "./IMorpho.sol";
    contract Lend {
      using MarketParamsLib for MarketParams;
      function supply(MarketParams memory marketParams) external {
        MarketParams memory q = marketParams;
        bytes32 mid = q.id();
      }
    }` },
  ]);
  assert.equal(crossValueOf('lend/Lend.sol', 'Lend', 'supply', 'mid'), TAINTED);
  const prov = crossProvenance('lend/Lend.sol', 'Lend', 'supply', 'mid');
  assert.deepEqual(prov.hops, []);
});

test('sol-value-flow: an ambiguous parameter-receiver library call stays tainted (round 190, Worker B)', () => {
  // Two libraries define `id` for the same struct: the
  // type-directed scan finds two matches and fails
  // closed, exactly like the r188 base ambiguity.
  multiUnit.index = buildFileIndex([
    { file: 'lend/IMorpho.sol', content: `struct MarketParams { address irm; }` },
    { file: 'lend/LibA.sol', content: `import { MarketParams } from "./IMorpho.sol";
    library LibA {
      function id(MarketParams memory p) internal pure returns (bytes32) {
        return keccak256(abi.encode(p));
      }
    }` },
    { file: 'lend/LibB.sol', content: `import { MarketParams } from "./IMorpho.sol";
    library LibB {
      function id(MarketParams memory p) internal pure returns (bytes32) {
        return bytes32(uint256(1));
      }
    }` },
    { file: 'lend/Lend.sol', content: `import { LibA } from "./LibA.sol";
    import { LibB } from "./LibB.sol";
    import { MarketParams } from "./IMorpho.sol";
    contract Lend {
      function supply(MarketParams memory marketParams) external {
        bytes32 mid = marketParams.id();
      }
    }` },
  ]);
  assert.equal(crossValueOf('lend/Lend.sol', 'Lend', 'supply', 'mid'), TAINTED);
});

test('sol-value-flow: _metered divisor is STATE through the REAL _resourceConfig override with assembly copy (round 190, Worker B)', () => {
  // The F-01 canonical demo with the real shape
  // (OptimismPortal2 v9 :854-858): the override assigns
  // its named return only via assembly
  // (`config_ := config`). The r188 test used an explicit
  // return as a simplification; this one traces the
  // assembly copy itself. The divisor is protocol state:
  // `systemConfig` is a stored contract, the config is
  // set once at initialization (no runtime setter calls
  // `_setResourceConfig` in v9), and a zero elasticity
  // would revert the division rather than yield a
  // caller-chosen value — so the `_setResourceConfig`
  // requires (elasticity > 0, exact divisibility) are
  // write-path sanity invariants, not taint-relevant.
  multiUnit.index = buildFileIndex([
    { file: 'rm/ResourceMetering.sol', content: `abstract contract ResourceMetering {
      struct ResourceConfig { uint256 maxResourceLimit; uint256 elasticityMultiplier; }
      struct ResourceParams { uint256 prevBoughtGas; }
      ResourceParams internal params;
      function _metered(uint64 _amount, uint256 _initialGas) internal {
        ResourceConfig memory config = _resourceConfig();
        int256 targetResourceLimit =
          int256(uint256(config.maxResourceLimit)) / int256(uint256(config.elasticityMultiplier));
      }
      function _resourceConfig() internal virtual returns (ResourceConfig memory);
    }` },
    { file: 'rm/Portal.sol', content: `import {ResourceMetering} from "./ResourceMetering.sol";
    contract Portal is ResourceMetering {
      address public systemConfig;
      function _resourceConfig() internal view override returns (ResourceConfig memory config_) {
        ResourceConfig memory config = ISystemConfig(systemConfig).resourceConfig();
        assembly {
          config_ := config
        }
      }
    }` },
  ]);
  assert.equal(
    crossValueOf('rm/ResourceMetering.sol', 'ResourceMetering', '_metered', 'targetResourceLimit', 'Portal', 'rm/Portal.sol'),
    STATE,
  );
  const prov = crossProvenance('rm/ResourceMetering.sol', 'ResourceMetering', '_metered', 'targetResourceLimit', 'Portal', 'rm/Portal.sol');
  assert.equal(prov.taint, STATE);
  assert.deepEqual(prov.hops, [
    { function: '_resourceConfig', contract: 'Portal', file: 'rm/Portal.sol', via: 'override' },
  ]);
});

test('sol-value-flow: unrecognized assembly stays opaque, and a copy of a tainted value stays tainted (round 190, Worker B)', () => {
  // A copy of a caller-chosen value is tainted, and any
  // shape beyond the two recognized ones (a pure copy,
  // a keccak256 hash) leaves the named return unknown.
  const ctx = unit(`contract C {
    uint256 public stored;
    function copyState() internal returns (uint256 id) {
      uint256 x = stored;
      assembly { id := x }
    }
    function copyParam(uint256 p) internal returns (uint256 id) {
      assembly { id := p }
    }
    function opcode() internal returns (uint256 id) {
      assembly { id := add(1, 2) }
    }
    function mixed(uint256 p) internal returns (uint256 id) {
      uint256 x = stored;
      assembly { id := x sstore(0, 1) }
    }
    function f(uint256 p) external {
      uint256 a = copyState();
      uint256 b = copyParam(p);
      uint256 c = opcode();
      uint256 d = mixed(p);
    }
  }`);
  assert.equal(valueOf(ctx, 'f', 'a'), STATE);
  assert.equal(valueOf(ctx, 'f', 'b'), TAINTED);
  assert.equal(valueOf(ctx, 'f', 'c'), TAINTED);
  assert.equal(valueOf(ctx, 'f', 'd'), TAINTED);
});

test('sol-value-flow: a slice inherits its object taint; bounds join in (round 192)', () => {
  const ctx = unit(`contract C {
    uint256 public stored;
    function f(bytes calldata input, uint256 a, uint256 b) external {
      bytes memory s1 = input[4:];
      bytes memory s2 = input[:b];
      bytes memory s3 = input[a:b];
      uint256 c = stored;
      bytes memory s4 = abi.encode(c)[0:32];
    }
  }`);
  // Slices of a parameter (tainted) stay tainted, whatever the bounds.
  assert.equal(valueOf(ctx, 'f', 's1'), TAINTED);
  assert.equal(valueOf(ctx, 'f', 's2'), TAINTED);
  assert.equal(valueOf(ctx, 'f', 's3'), TAINTED);
  // A slice of a state-derived value stays state-derived, not tainted.
  assert.equal(valueOf(ctx, 'f', 's4'), STATE);
});
