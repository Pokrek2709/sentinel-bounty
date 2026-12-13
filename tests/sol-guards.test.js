// Round 109 — sol-guards.js unit tests (shared guard
// rule for the access-control and unprotected-initializer
// detectors).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const parseSolidity = require('../src/detection/sol-parser.js');
const { buildFileIndex } = require('../src/detection/sol-file-index.js');
const { hasAccessControl, effectiveStateVars, effectiveStateVarTypes, renderExpression } = require('../src/detection/sol-guards.js');

function fn(source) {
  const ast = parseSolidity(`contract C {
  address public owner;

${source}
}`);
  return ast.body[0].functions[0];
}

test('sol-guards: hasAccessControl reports the guard kind and the guard source (round 109)', () => {
  const guarded = fn(`
  function f() external onlyOwner {
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(guarded), { guarded: true, via: 'modifier:onlyOwner' });

  const required = fn(`
  function f() external {
    require(msg.sender == owner);
  }`);
  assert.deepEqual(hasAccessControl(required), { guarded: true, via: 'require:msg.sender' });

  const roleChecked = fn(`
  function f() external {
    require(hasRole(MINTER_ROLE, msg.sender));
  }`);
  assert.deepEqual(hasAccessControl(roleChecked), { guarded: true, via: 'require:hasRole' });

  const unguarded = fn(`
  function f() external {
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(unguarded), { guarded: false, via: null });
});

test('sol-guards: tx.origin, assert, nonReentrant, whenNotPaused, onlyInitializing are not guards (round 109)', () => {
  const cases = [
    'function f() external { require(tx.origin == owner); }',
    'function f() external { assert(msg.sender == owner); }',
    'function f() external nonReentrant {}',
    'function f() external whenNotPaused {}',
    'function f() external onlyInitializing {}',
  ];
  for (const source of cases) {
    assert.deepEqual(hasAccessControl(fn(source)), { guarded: false, via: null }, source);
  }
});

test('sol-guards: if (msg.sender != owner) revert(...) is a guard, the == form is not (round 109)', () => {
  const guard = fn(`
  function f() external {
    if (msg.sender != owner) revert NotOwner();
  }`);
  assert.equal(hasAccessControl(guard).guarded, true);
  assert.equal(hasAccessControl(guard).via, 'if-revert');

  const notGuard = fn(`
  function f() external {
    if (msg.sender == owner) revert NotOwner();
  }`);
  assert.equal(hasAccessControl(notGuard).guarded, false);
});

test('sol-guards: if (msg.sender != owner) revert("...") is a guard too (round 109)', () => {
  const guard = fn(`
  function f() external {
    if (msg.sender != owner) revert("not owner");
  }`);
  assert.deepEqual(hasAccessControl(guard), { guarded: true, via: 'if-revert' });
});

test('sol-guards: effectiveStateVars walks a same-file inheritance chain (round 109)', () => {
  const ast = parseSolidity(`contract Base {
  uint256 public totalSupply;
}
contract Middle is Base {
  address public admin;
}
contract Leaf is Middle {
  uint256 public leafVar;
}`);
  const byName = new Map(ast.body.map((c) => [c.name, c]));
  const leaf = byName.get('Leaf');
  const vars = effectiveStateVars(leaf, byName);
  assert.deepEqual([...vars].sort(), ['admin', 'leafVar', 'totalSupply']);
});

test('sol-guards: effectiveStateVars tolerates a missing base contract (round 109)', () => {
  const ast = parseSolidity(`contract Leaf is MissingBase {
  uint256 public leafVar;
}`);
  const byName = new Map(ast.body.map((c) => [c.name, c]));
  const vars = effectiveStateVars(byName.get('Leaf'), byName);
  assert.deepEqual([...vars], ['leafVar']);
});

// --- effectiveStateVarTypes (round 190, F-01) ---------------------------
// The name -> typeText map the V9/V10 rules use to resolve a
// library call's receiver type (for example a holder library
// call over an inherited state variable).

test('sol-guards: effectiveStateVarTypes walks a same-file inheritance chain (round 190)', () => {
  const ast = parseSolidity(`contract Base {
  uint256 public totalSupply;
}
contract Leaf is Base {
  Lib.State internal _book;
  address public feeRecipient;
}
library Lib {
  struct State { uint256 nextId; }
}`);
  const byName = new Map(ast.body.map((c) => [c.name, c]));
  const types = effectiveStateVarTypes(byName.get('Leaf'), byName);
  assert.equal(types.get('_book'), 'Lib.State');
  assert.equal(types.get('feeRecipient'), 'address');
  assert.equal(types.get('totalSupply'), 'uint256');
});

test('sol-guards: effectiveStateVarTypes resolves a cross-file base through the index (round 190)', () => {
  const leafSource = 'import { Base } from "./Base.sol";\ncontract Leaf is Base {\n  address public feeRecipient;\n}';
  const index = buildFileIndex([
    { file: 'Base.sol', content: 'contract Base { uint256 public totalSupply; }' },
    { file: 'Leaf.sol', content: leafSource },
  ]);
  assert.deepEqual(index.errors, []);
  const leafAst = parseSolidity(leafSource);
  const leaf = leafAst.body.find((c) => c.name === 'Leaf');
  const byName = new Map(leafAst.body.map((c) => [c.name, c]));
  const types = effectiveStateVarTypes(leaf, byName, index, 'Leaf.sol');
  assert.equal(types.get('feeRecipient'), 'address');
  assert.equal(types.get('totalSupply'), 'uint256');
});

test('sol-guards: effectiveStateVarTypes without an index resolves only same-file bases (round 190)', () => {
  // Same-file bases resolve through byName (the r128
  // behaviour); a base that lives in another file needs
  // the index — without it the cross-file type is absent
  // and the caller fails closed.
  const leafSource = 'import { Base } from "./Base.sol";\ncontract Leaf is Base {\n  address public feeRecipient;\n}';
  const index = buildFileIndex([
    { file: 'Base.sol', content: 'contract Base { uint256 public totalSupply; }' },
    { file: 'Leaf.sol', content: leafSource },
  ]);
  const leafAst = parseSolidity(leafSource);
  const leaf = leafAst.body.find((c) => c.name === 'Leaf');
  const byName = new Map(leafAst.body.map((c) => [c.name, c]));
  const withoutIndex = effectiveStateVarTypes(leaf, byName);
  assert.equal(withoutIndex.get('feeRecipient'), 'address');
  assert.equal(withoutIndex.has('totalSupply'), false);
  const withIndex = effectiveStateVarTypes(leaf, byName, index, 'Leaf.sol');
  assert.equal(withIndex.get('totalSupply'), 'uint256');
});

test('sol-guards: renderExpression renders binary, member, and call expressions for evidence (round 110)', () => {
  const ast = parseSolidity(`contract C {
  function f(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
    return a / b * c;
  }
}`);
  const ret = ast.body[0].functions[0].body.body[0];
  assert.equal(renderExpression(ret.argument), '(a / b) * c');
  const ast2 = parseSolidity(`contract C {
  function f(address who) external {
    who.call{value: 1}("");
  }
}`);
  const call = ast2.body[0].functions[0].body.body[0].expression;
  assert.equal(renderExpression(call), 'who.call(...)');
  const ast3 = parseSolidity(`contract C {
  function f() external {
    require(tx.origin == owner, "x");
  }
}`);
  const req = ast3.body[0].functions[0].body.body[0].expression;
  assert.equal(renderExpression(req.arguments[0]), 'tx.origin == owner');
});

test('sol-guards: renderExpression never crashes on an unknown node type (round 110)', () => {
  assert.equal(renderExpression({ type: 'MysteryNode' }), 'MysteryNode');
  assert.equal(renderExpression(null), '<unknown>');
});

// --- round 128: delegated guards -------------------------------------------
// Merkl Distributor (round 127) showed the guard rule
// missing three shapes: the `onlyGovernor` modifier,
// modifiers delegating to an internal auth helper
// (`_onlyGovernor()`), and in-body guards built on a
// negated role call (`!isGovernor(msg.sender)`).

function contractWith(source) {
  const ast = parseSolidity(source);
  const contracts = ast.body.filter((node) => node.type === 'ContractDefinition');
  const byName = new Map(contracts.map((c) => [c.name, c]));
  return { contracts, byName };
}

function fnIn(source, name) {
  const { contracts, byName } = contractWith(source);
  const contract = contracts[0];
  const fn = contract.functions.find((f) => f.name === name);
  return { fn, contract, byName };
}

const MERKL_HELPERS = `
  address public accessControlManager;
  function _onlyGovernor() internal view {
    if (!accessControlManager.isGovernor(msg.sender)) revert NotGovernor();
  }
  function _onlyGuardian() internal view {
    if (!accessControlManager.isGovernorOrGuardian(msg.sender)) revert NotGovernorOrGuardian();
  }
`;

test('sol-guards: onlyGovernor / onlyGuardian are access-control modifiers (round 128)', () => {
  const guarded = fn(`
  function f() external onlyGovernor {
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(guarded), { guarded: true, via: 'modifier:onlyGovernor' });

  const guarded2 = fn(`
  function f() external onlyGuardian {
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(guarded2), { guarded: true, via: 'modifier:onlyGuardian' });
});

test('sol-guards: a modifier delegating to a guarded internal auth helper guards (round 128)', () => {
  const { fn, contract, byName } = fnIn(`contract C {
  address public owner;
${MERKL_HELPERS}
  modifier onlyTrusted() {
    _onlyGovernor();
    _;
  }
  function setOwner(address next) external onlyTrusted {
    owner = next;
  }
}`, 'setOwner');
  assert.deepEqual(
    hasAccessControl(fn, { contract, byName }),
    { guarded: true, via: 'modifier:onlyTrusted (delegated)' },
  );
  // Without the contract context the delegation is
  // invisible — the old behavior is preserved.
  assert.deepEqual(hasAccessControl(fn), { guarded: false, via: null });
});

test('sol-guards: a modifier with an if-revert on a negated role call guards (round 128)', () => {
  const { fn, contract, byName } = fnIn(`contract C {
  address public owner;
  uint256 public upgradeabilityDeactivated;
  address public accessControlManager;
  modifier onlyUpgradeableInstance() {
    if (upgradeabilityDeactivated == 1) revert NotUpgradeable();
    else if (!accessControlManager.isGovernor(msg.sender)) revert NotGovernor();
    _;
  }
  function setOwner(address next) external onlyUpgradeableInstance {
    owner = next;
  }
}`, 'setOwner');
  assert.deepEqual(
    hasAccessControl(fn, { contract, byName }),
    { guarded: true, via: 'modifier:onlyUpgradeableInstance (delegated)' },
  );
});

test('sol-guards: a modifier delegating to an UNguarded helper does not guard (round 128)', () => {
  const { fn, contract, byName } = fnIn(`contract C {
  address public owner;
  modifier onlyTrusted() {
    _checkSomething();
    _;
  }
  function _checkSomething() internal view {
    if (block.timestamp > 0) revert TooEarly();
  }
  function setOwner(address next) external onlyTrusted {
    owner = next;
  }
}`, 'setOwner');
  assert.deepEqual(hasAccessControl(fn, { contract, byName }), { guarded: false, via: null });
});

test('sol-guards: a modifier with no definition in the contract does not guard (round 128)', () => {
  const { fn, contract, byName } = fnIn(`contract C {
  address public owner;
  function setOwner(address next) external onlySomething {
    owner = next;
  }
}`, 'setOwner');
  assert.deepEqual(hasAccessControl(fn, { contract, byName }), { guarded: false, via: null });
});

test('sol-guards: if (!isGovernor(msg.sender)) revert(...) is a guard; the alternate-only revert is not (round 128)', () => {
  const guard = fn(`
  function f() external {
    if (!accessControlManager.isGovernor(msg.sender)) revert NotGovernor();
  }`);
  assert.deepEqual(hasAccessControl(guard), { guarded: true, via: 'if-revert' });

  // The revert sits in the else branch: the ROLE HOLDER
  // reverts and everyone else proceeds — backwards, so
  // it is not a guard.
  const notGuard = fn(`
  function f() external {
    if (!accessControlManager.isGovernor(msg.sender)) { } else revert NotGovernor();
  }`);
  assert.deepEqual(hasAccessControl(notGuard), { guarded: false, via: null });
});

test('sol-guards: require(isGovernor(msg.sender)) is a guard (round 128)', () => {
  const guard = fn(`
  function f() external {
    require(accessControlManager.isGovernor(msg.sender));
  }`);
  assert.deepEqual(hasAccessControl(guard), { guarded: true, via: 'require:isGovernor' });
});

test('sol-guards: the updateTree compound if-revert guards (round 128)', () => {
  const { fn, contract, byName } = fnIn(`contract C {
  address public disputer;
  mapping(address => uint256) public canUpdateMerkleRoot;
  uint256 public endOfDisputePeriod;
  address public accessControlManager;
  function updateTree(uint256 x) external {
    if (
      disputer != address(0) ||
      ((canUpdateMerkleRoot[msg.sender] != 1 || block.timestamp < endOfDisputePeriod) && !accessControlManager.isGovernor(msg.sender))
    ) revert NotTrusted();
  }
}`, 'updateTree');
  assert.deepEqual(hasAccessControl(fn, { contract, byName }), { guarded: true, via: 'if-revert' });
});

test('sol-guards: an in-body auth-helper call on every path guards (round 128)', () => {
  const { fn, contract, byName } = fnIn(`contract C {
  address public owner;
${MERKL_HELPERS}
  function setOwner(address next) external {
    _onlyGovernor();
    owner = next;
  }
}`, 'setOwner');
  assert.deepEqual(
    hasAccessControl(fn, { contract, byName }),
    { guarded: true, via: 'auth-call:_onlyGovernor' },
  );

  // Both branches of an if/else call an auth helper.
  const both = fnIn(`contract C {
  address public owner;
${MERKL_HELPERS}
  function toggle(address token) external {
    if (token == address(0)) _onlyGovernor();
    else _onlyGuardian();
    owner = token;
  }
}`, 'toggle');
  assert.deepEqual(
    hasAccessControl(both.fn, { contract: both.contract, byName: both.byName }),
    { guarded: true, via: 'auth-call:_onlyGovernor' },
  );

  // Only one branch calls an auth helper: the other
  // branch proceeds unchecked.
  const one = fnIn(`contract C {
  address public owner;
${MERKL_HELPERS}
  function toggle(address token) external {
    if (token == address(0)) _onlyGovernor();
    owner = token;
  }
}`, 'toggle');
  assert.deepEqual(
    hasAccessControl(one.fn, { contract: one.contract, byName: one.byName }),
    { guarded: false, via: null },
  );
});

test('sol-guards: an auth-helper call inside a for/while body does not guard; a do-while does (round 128)', () => {
  const looped = fnIn(`contract C {
  address public owner;
${MERKL_HELPERS}
  function setOwner(address next) external {
    for (uint256 i = 0; i < 3; i++) { _onlyGovernor(); }
    owner = next;
  }
}`, 'setOwner');
  assert.deepEqual(
    hasAccessControl(looped.fn, { contract: looped.contract, byName: looped.byName }),
    { guarded: false, via: null },
  );

  const doWhile = fnIn(`contract C {
  address public owner;
${MERKL_HELPERS}
  function setOwner(address next) external {
    do { _onlyGovernor(); } while (false);
    owner = next;
  }
}`, 'setOwner');
  assert.deepEqual(
    hasAccessControl(doWhile.fn, { contract: doWhile.contract, byName: doWhile.byName }),
    { guarded: true, via: 'auth-call:_onlyGovernor' },
  );
});

// --- round 163 (G-12): sender-check helpers, _checkAuthorized, onlyRecoverer, ecrecover ---

const SENDER_HELPERS = `
  mapping(address => mapping(address => bool)) public isAuthorized;
  uint256 public totalSupply;
  function _isSenderAuthorized(address onBehalf) internal view returns (bool) {
    return msg.sender == onBehalf || isAuthorized[onBehalf][msg.sender];
  }
  function _isOpen() internal view returns (bool) {
    return totalSupply > 0;
  }
`;

test('sol-guards: require / if-revert on a sender-check helper guards; a negated require does not (round 163)', () => {
  const required = fnIn(`contract C {
  address public owner;
${SENDER_HELPERS}
  function withdraw(address onBehalf) external {
    require(_isSenderAuthorized(onBehalf));
    owner = onBehalf;
  }
}`, 'withdraw');
  assert.deepEqual(
    hasAccessControl(required.fn, { contract: required.contract, byName: required.byName }),
    { guarded: true, via: 'require:_isSenderAuthorized' },
  );

  const reverted = fnIn(`contract C {
  address public owner;
${SENDER_HELPERS}
  function heartbeat(address onBehalf) external {
    if (!_isSenderAuthorized(onBehalf)) revert Unauthorized();
    owner = onBehalf;
  }
}`, 'heartbeat');
  assert.deepEqual(
    hasAccessControl(reverted.fn, { contract: reverted.contract, byName: reverted.byName }),
    { guarded: true, via: 'if-revert' },
  );

  // Negated inside require: the require demands the
  // caller NOT pass the helper — backwards, not a guard.
  const negated = fnIn(`contract C {
  address public owner;
${SENDER_HELPERS}
  function withdraw(address onBehalf) external {
    require(!_isSenderAuthorized(onBehalf));
    owner = onBehalf;
  }
}`, 'withdraw');
  assert.deepEqual(
    hasAccessControl(negated.fn, { contract: negated.contract, byName: negated.byName }),
    { guarded: false, via: null },
  );

  // A helper whose body never mentions msg.sender is not
  // a sender-check helper — the body is examined, not
  // the name.
  const open = fnIn(`contract C {
  address public owner;
${SENDER_HELPERS}
  function withdraw(address onBehalf) external {
    require(_isOpen());
    owner = onBehalf;
  }
}`, 'withdraw');
  assert.deepEqual(
    hasAccessControl(open.fn, { contract: open.contract, byName: open.byName }),
    { guarded: false, via: null },
  );
});

test('sol-guards: a bare _checkAuthorized() call guards only when no same-file definition exists (round 163)', () => {
  // No definition in this file: the name-based rule
  // applies (the real definition lives in a base
  // contract in another file).
  const bare = fnIn(`contract C {
  address public owner;
  function setMarketIrm(address irm) external {
    _checkAuthorized();
    owner = irm;
  }
}`, 'setMarketIrm');
  assert.deepEqual(
    hasAccessControl(bare.fn, { contract: bare.contract, byName: bare.byName }),
    { guarded: true, via: 'auth-call:_checkAuthorized' },
  );

  // A visible same-file definition with a body that
  // does NOT check msg.sender wins over the name — the
  // call guards nothing.
  const defined = fnIn(`contract C {
  address public owner;
  function _checkAuthorized() internal {
  }
  function setMarketIrm(address irm) external {
    _checkAuthorized();
    owner = irm;
  }
}`, 'setMarketIrm');
  assert.deepEqual(
    hasAccessControl(defined.fn, { contract: defined.contract, byName: defined.byName }),
    { guarded: false, via: null },
  );
});

test('sol-guards: onlyRecoverer is an access-control modifier (round 163)', () => {
  const guarded = fn(`
  function f() external onlyRecoverer {
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(guarded), { guarded: true, via: 'modifier:onlyRecoverer' });
});

test('sol-guards: a require equating an ecrecover-recovered address guards; a bare != address(0) does not (round 163)', () => {
  const signed = fn(`
  function f(address authorizer) external {
    bytes32 hash = keccak256(abi.encode(authorizer));
    address signatory = ecrecover(hash, 27, bytes32(0), bytes32(0));
    require(signatory != address(0) && authorizer == signatory);
    owner = authorizer;
  }`);
  assert.deepEqual(hasAccessControl(signed), { guarded: true, via: 'require:ecrecover-signature' });

  // The != address(0) check alone only proves the
  // signature is well-formed, not whose it is.
  const bare = fn(`
  function f() external {
    bytes32 hash = keccak256(abi.encode(1));
    address signatory = ecrecover(hash, 27, bytes32(0), bytes32(0));
    require(signatory != address(0));
    owner = signatory;
  }`);
  assert.deepEqual(hasAccessControl(bare), { guarded: false, via: null });

  // ecrecover recovered in ANOTHER function does not
  // guard this one — the assignment must be in the same
  // body.
  const other = fnIn(`contract C {
  address public owner;
  function recover(bytes32 hash) internal returns (address) {
    address signatory = ecrecover(hash, 27, bytes32(0), bytes32(0));
    return signatory;
  }
  function f(address authorizer) external {
    address signatory = recover(keccak256(abi.encode(authorizer)));
    require(authorizer == signatory);
    owner = authorizer;
  }
}`, 'f');
  assert.deepEqual(
    hasAccessControl(other.fn, { contract: other.contract, byName: other.byName }),
    { guarded: false, via: null },
  );
});

// --- round 177: onlyOtherBridge modifier, _assertOnly* ProxyAdmin asserts ---

test('sol-guards: onlyOtherBridge is an access-control modifier (round 177)', () => {
  const guarded = fn(`
  function f() external onlyOtherBridge {
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(guarded), { guarded: true, via: 'modifier:onlyOtherBridge' });

  // The allow-list stays explicit: a time-lock-shaped
  // only* modifier is still not a guard.
  const timed = fn(`
  function f() external onlyAfter {
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(timed), { guarded: false, via: null });
});

test('sol-guards: a bare _assertOnly* call guards only when no same-file definition exists (round 177)', () => {
  // No definition in this file: the name-based rule
  // applies (the real definitions live in
  // ProxyAdminOwnedBase in another file).
  for (const helper of ['_assertOnlyProxyAdminOwner', '_assertOnlyProxyAdmin', '_assertOnlyProxyAdminOrProxyAdminOwner']) {
    const bare = fnIn(`contract C {
  address public owner;
  function migrate() external {
    ${helper}();
    owner = msg.sender;
  }
}`, 'migrate');
    assert.deepEqual(
      hasAccessControl(bare.fn, { contract: bare.contract, byName: bare.byName }),
      { guarded: true, via: `auth-call:${helper}` },
      helper,
    );
  }

  // A visible same-file definition with a body that
  // does NOT check msg.sender wins over the name — the
  // call guards nothing.
  const defined = fnIn(`contract C {
  address public owner;
  function _assertOnlyProxyAdminOwner() internal {
  }
  function migrate() external {
    _assertOnlyProxyAdminOwner();
    owner = msg.sender;
  }
}`, 'migrate');
  assert.deepEqual(
    hasAccessControl(defined.fn, { contract: defined.contract, byName: defined.byName }),
    { guarded: false, via: null },
  );

  // A visible same-file definition whose body DOES check
  // msg.sender guards through its own body, not the name.
  const definedGuarded = fnIn(`contract C {
  address public owner;
  function _assertOnlyProxyAdminOwner() internal view {
    if (msg.sender != owner) revert NotOwner();
  }
  function migrate() external {
    _assertOnlyProxyAdminOwner();
    owner = msg.sender;
  }
}`, 'migrate');
  assert.deepEqual(
    hasAccessControl(definedGuarded.fn, { contract: definedGuarded.contract, byName: definedGuarded.byName }),
    { guarded: true, via: 'auth-call:_assertOnlyProxyAdminOwner' },
  );

  // The call must guard every path: inside an if with no
  // else, the else path skips it, so it guards nothing.
  const conditional = fnIn(`contract C {
  address public owner;
  bool public flag;
  function migrate() external {
    if (flag) {
      _assertOnlyProxyAdminOwner();
    }
    owner = msg.sender;
  }
}`, 'migrate');
  assert.deepEqual(
    hasAccessControl(conditional.fn, { contract: conditional.contract, byName: conditional.byName }),
    { guarded: false, via: null },
  );
});

// --- round 181: registry-lookup guard (pattern 30) -------------------------

test('sol-guards: a registry lookup keyed by msg.sender with a zero-check and a key use is a guard (round 181)', () => {
  const { fn: f, contract, byName } = fnIn(`contract C {
  mapping(address => uint256) public rollupAddressToID;
  mapping(uint256 => uint256) public rollupData;
  function onSequenceBatches() external {
    uint256 rollupID = rollupAddressToID[msg.sender];
    if (rollupID == 0) revert RollupNotFound();
    rollupData[rollupID] = 1;
  }
}`, 'onSequenceBatches');
  assert.deepEqual(
    hasAccessControl(f, { contract, byName }),
    { guarded: true, via: 'registry-lookup' },
  );
});

test('sol-guards: a registry lookup without the key use is not a guard (round 181)', () => {
  const { fn: f, contract, byName } = fnIn(`contract C {
  mapping(address => uint256) public rollupAddressToID;
  uint256 public totalSupply;
  function f() external {
    uint256 rollupID = rollupAddressToID[msg.sender];
    if (rollupID == 0) revert RollupNotFound();
    totalSupply = 1;
  }
}`, 'f');
  assert.deepEqual(
    hasAccessControl(f, { contract, byName }),
    { guarded: false, via: null },
  );
});

test('sol-guards: a registry lookup keyed by a parameter is not a guard (round 181)', () => {
  const { fn: f, contract, byName } = fnIn(`contract C {
  mapping(address => uint256) public rollupAddressToID;
  mapping(uint256 => uint256) public rollupData;
  function f(address who) external {
    uint256 rollupID = rollupAddressToID[who];
    if (rollupID == 0) revert RollupNotFound();
    rollupData[rollupID] = 1;
  }
}`, 'f');
  assert.deepEqual(
    hasAccessControl(f, { contract, byName }),
    { guarded: false, via: null },
  );
});

// --- round 181: branch-chain guard (pattern 29) ---------------------------

test('sol-guards: an if / else-if chain of msg.sender == immutable with a final revert else is a guard (round 181)', () => {
  const { fn: f, contract, byName } = fnIn(`contract C {
  address public globalExitRootManager;
  address public polygonZkEVMaddress;
  uint256 public exitRoot;
  function updateExitRoot() external {
    if (msg.sender == globalExitRootManager) {
      exitRoot = 1;
    } else if (msg.sender == polygonZkEVMaddress) {
      exitRoot = 2;
    } else {
      revert Unauthorized();
    }
  }
}`, 'updateExitRoot');
  assert.deepEqual(
    hasAccessControl(f, { contract, byName }),
    { guarded: true, via: 'branch-chain' },
  );
});

test('sol-guards: a branch chain whose final else does not revert is not a guard (round 181)', () => {
  const { fn: f, contract, byName } = fnIn(`contract C {
  address public globalExitRootManager;
  address public polygonZkEVMaddress;
  uint256 public exitRoot;
  function updateExitRoot() external {
    if (msg.sender == globalExitRootManager) {
      exitRoot = 1;
    } else if (msg.sender == polygonZkEVMaddress) {
      exitRoot = 2;
    } else {
      exitRoot = 3;
    }
  }
}`, 'updateExitRoot');
  assert.deepEqual(
    hasAccessControl(f, { contract, byName }),
    { guarded: false, via: null },
  );
});

test('sol-guards: a branch chain comparing msg.sender to a parameter is not a guard (round 181)', () => {
  const { fn: f, contract, byName } = fnIn(`contract C {
  uint256 public exitRoot;
  function f(address who) external {
    if (msg.sender == who) {
      exitRoot = 1;
    } else {
      revert Unauthorized();
    }
  }
}`, 'f');
  assert.deepEqual(
    hasAccessControl(f, { contract, byName }),
    { guarded: false, via: null },
  );
});

test('sol-guards: a branch chain comparing msg.sender to tx.origin is not a guard (round 181)', () => {
  const { fn: f, contract, byName } = fnIn(`contract C {
  uint256 public exitRoot;
  function f() external {
    if (msg.sender == tx.origin) {
      exitRoot = 1;
    } else {
      revert Unauthorized();
    }
  }
}`, 'f');
  assert.deepEqual(
    hasAccessControl(f, { contract, byName }),
    { guarded: false, via: null },
  );
});

test('sol-guards: a branch chain that is not the first statement is not a guard (round 181)', () => {
  const { fn: f, contract, byName } = fnIn(`contract C {
  address public globalExitRootManager;
  uint256 public exitRoot;
  uint256 public totalSupply;
  function f() external {
    totalSupply = 1;
    if (msg.sender == globalExitRootManager) {
      exitRoot = 1;
    } else {
      revert Unauthorized();
    }
  }
}`, 'f');
  assert.deepEqual(
    hasAccessControl(f, { contract, byName }),
    { guarded: false, via: null },
  );
});

test('sol-guards: a branch chain after leading declarations WITHOUT an initializer is a guard — the real Agglayer GER shape (round 181)', () => {
  const { fn: f, contract, byName } = fnIn(`contract C {
  address public bridgeAddress;
  address public rollupManager;
  bytes32 public lastExitRoot;
  function updateExitRoot(bytes32 newRoot) external {
    bytes32 cacheLastRollupExitRoot;
    bytes32 cacheLastMainnetExitRoot;
    if (msg.sender == bridgeAddress) {
      lastExitRoot = newRoot;
    } else if (msg.sender == rollupManager) {
      lastExitRoot = newRoot;
    } else {
      revert OnlyAllowedContracts();
    }
  }
}`, 'updateExitRoot');
  // CORRECTED in round 181 (found by the r180 sweep, not the
  // design): the real GER `updateExitRoot` carries two inert
  // declarations before the chain, so the first version of
  // this guard — which required the chain to be the first
  // statement — left the real finding flagged. A declaration
  // without an initializer writes no state and calls nothing,
  // so it does not break the guard.
  assert.deepEqual(
    hasAccessControl(f, { contract, byName }),
    { guarded: true, via: 'branch-chain' },
  );
});

test('sol-guards: a branch chain after a declaration WITH an initializer is not a guard (round 181)', () => {
  const { fn: f, contract, byName } = fnIn(`contract C {
  address public globalExitRootManager;
  uint256 public exitRoot;
  function f() external {
    uint256 x = exitRoot + 1;
    if (msg.sender == globalExitRootManager) {
      exitRoot = 1;
    } else {
      revert Unauthorized();
    }
  }
}`, 'f');
  // The initializer could read state or call out before the
  // guard runs, so the chain is not the first effective
  // statement.
  assert.deepEqual(
    hasAccessControl(f, { contract, byName }),
    { guarded: false, via: null },
  );
});

// --- identity-registry conjunction guard (round 199) ---------------------

test('sol-guards: sender-keyed identity-registry conjunction is a guard (round 199)', () => {
  // Revert unless the caller is whitelisted AND has
  // signed the current terms: every conjunct is a
  // negative registry check keyed by msg.sender.
  const guarded = fn(`
  function f() external {
    if (
      whitelist[msg.sender] == 0 &&
      signatures[msg.sender] != messageHash
    ) revert NotSigned();
    owner = msg.sender;
  }`);
  assert.deepEqual(
    hasAccessControl(guarded),
    { guarded: true, via: 'if-revert:identity-registry' },
  );
});

test('sol-guards: hasSigned shape with tx.origin conjuncts is not a guard (round 199)', () => {
  // The Merkl DistributionCreator shape admits the
  // origin as an alternative identity; recognizing it
  // would bless tx.origin authorization (deliberate
  // round-181 decision, kept). The tx-origin detector
  // flags the modifier separately.
  const unguarded = fn(`
  function f() external {
    if (
      whitelist[msg.sender] == 0 &&
      whitelist[tx.origin] == 0 &&
      signatures[msg.sender] != messageHash &&
      signatures[tx.origin] != messageHash
    ) revert NotSigned();
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(unguarded), { guarded: false, via: null });
});

test('sol-guards: single sender-keyed registry check is a guard (round 199)', () => {
  const guarded = fn(`
  function f() external {
    if (whitelist[msg.sender] == 0) revert NotWhitelisted();
    owner = msg.sender;
  }`);
  assert.equal(hasAccessControl(guarded).guarded, true);
});

test('sol-guards: tx.origin-only registry conjunction is not a guard (round 199)', () => {
  const unguarded = fn(`
  function f() external {
    if (whitelist[tx.origin] == 0 && signatures[tx.origin] != messageHash) revert NotSigned();
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(unguarded), { guarded: false, via: null });
});

test('sol-guards: registry conjunction with a non-registry conjunct is not a guard (round 199)', () => {
  // Passing could be arranged via the boolean conjunct
  // without any registry entry.
  const unguarded = fn(`
  function f(bool flag) external {
    if (whitelist[msg.sender] == 0 && flag) revert NotWhitelisted();
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(unguarded), { guarded: false, via: null });
});

test('sol-guards: backwards registry polarity is not a guard (round 199)', () => {
  // Reverts for REGISTERED callers — the opposite gate.
  const unguarded = fn(`
  function f() external {
    if (whitelist[msg.sender] != 0) revert AlreadyWhitelisted();
    owner = msg.sender;
  }`);
  assert.deepEqual(hasAccessControl(unguarded), { guarded: false, via: null });
});
