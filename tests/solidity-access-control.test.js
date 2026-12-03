// Round 109 — solidity-access-control detector tests.
//
// The detector flags an external/public function that
// performs a sensitive operation (state write,
// fund-moving call, selfdestruct, delegatecall) with no
// access control (no onlyOwner/role modifier, no
// require(msg.sender == ...) check, no if-revert guard).
// CWE-862 (Missing Authorization).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-access-control');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function contract(body, extraState) {
  return `contract C {
  mapping(address => uint256) public balances;
  uint256 public totalSupply;
  address public owner;
${extraState || ''}

${body}
}`;
}

function finding(content) {
  const result = detect({ content, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  return result.findings[0];
}

function run(source) {
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  return result;
}

// --- positives -----------------------------------------------------------

test('access-control: external function writing state without a guard is flagged (round 109)', () => {
  const f = finding(contract(`
  function setOwner(address next) external {
    owner = next;
  }`));
  assert.equal(f.discovery_tool, 'solidity-access-control');
  assert.equal(f.cwe_id, 'CWE-862');
  assert.equal(f.vulnerability_type, 'broken access control');
  assert.equal(f.severity, 'high');
  assert.match(f.title, /setOwner/);
  assert.equal(f.evidence[0].kind, 'unprotected-sensitive-function');
  assert.equal(f.evidence[0].operation.type, 'state-write');
  assert.equal(f.evidence[0].operation.variable, 'owner');
  assert.match(f.finding_id, /^solidity-access-control-[0-9a-f]{16}$/);
});

test('access-control: external function calling out funds before a write is flagged on the call (round 109)', () => {
  const f = finding(contract(`
  function withdraw(uint256 amount) external {
    (bool ok, ) = msg.sender.call{value: amount}("");
    balances[msg.sender] -= amount;
  }`));
  assert.equal(f.evidence[0].operation.type, 'fund-call');
  assert.match(f.evidence[0].operation.sink, /msg\.sender\.call/);
});

test('access-control: external function calling selfdestruct is flagged (round 109)', () => {
  const f = finding(contract(`
  function kill() external {
    selfdestruct(payable(msg.sender));
  }`));
  assert.equal(f.evidence[0].operation.type, 'selfdestruct');
  assert.equal(f.evidence[0].operation.sink, 'selfdestruct');
});

test('access-control: external function calling delegatecall is flagged (round 109)', () => {
  const f = finding(contract(`
  function proxy(address target, bytes memory data) external {
    (bool ok, ) = target.delegatecall(data);
  }`));
  assert.equal(f.evidence[0].operation.type, 'delegatecall');
  assert.match(f.evidence[0].operation.sink, /target\.delegatecall/);
});

test('access-control: public function writing state is flagged (round 109)', () => {
  const f = finding(contract(`
  function mint(address to, uint256 amount) public {
    balances[to] += amount;
    totalSupply += amount;
  }`));
  assert.equal(f.evidence[0].operation.type, 'state-write');
  assert.equal(f.evidence[0].operation.variable, 'balances');
});

test('access-control: two unprotected sensitive functions produce two findings, one per function (round 109)', () => {
  const result = run(contract(`
  function setOwner(address next) external {
    owner = next;
  }
  function mint(uint256 amount) external {
    totalSupply += amount;
  }`));
  assert.equal(result.findings.length, 2);
  assert.deepEqual(
    result.findings.map((f) => f.evidence[0].function).sort(),
    ['mint', 'setOwner'],
  );
});

test('access-control: a state write in a nested branch is still flagged (round 109)', () => {
  const f = finding(contract(`
  function adjust(uint256 amount) external {
    if (amount > 0) {
      totalSupply += amount;
    } else {
      totalSupply -= amount;
    }
  }`));
  assert.equal(f.evidence[0].operation.variable, 'totalSupply');
});

test('access-control: a state write in a for-loop body is still flagged (round 109)', () => {
  const f = finding(contract(`
  function bump(uint256 n) external {
    for (uint256 i = 0; i < n; i++) {
      totalSupply += 1;
    }
  }`));
  assert.equal(f.evidence[0].operation.variable, 'totalSupply');
});

test('access-control: an inherited state variable written in the same file is flagged (round 109)', () => {
  const f = finding(`contract Base {
  uint256 public totalSupply;
}

contract C is Base {
  function mint(uint256 amount) external {
    totalSupply += amount;
  }
}`);
  assert.equal(f.evidence[0].operation.variable, 'totalSupply');
  assert.equal(f.evidence[0].contract, 'C');
});

// --- negatives: guards ---------------------------------------------------

test('access-control: onlyOwner is not flagged (round 109)', () => {
  const result = run(contract(`
  function setOwner(address next) external onlyOwner {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: require(msg.sender == owner) is not flagged (round 109)', () => {
  const result = run(contract(`
  function setOwner(address next) external {
    require(msg.sender == owner, "not owner");
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: require(owner == msg.sender) is not flagged (round 109)', () => {
  const result = run(contract(`
  function setOwner(address next) external {
    require(owner == msg.sender);
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: require(hasRole(...msg.sender)) is not flagged (round 109)', () => {
  const result = run(contract(`
  function mint(address to, uint256 amount) external {
    require(hasRole(MINTER_ROLE, msg.sender), "no role");
    balances[to] += amount;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: require(accessControl.hasRole(...msg.sender)) is not flagged (round 109)', () => {
  const result = run(contract(`
  function mint(address to, uint256 amount) external {
    require(accessControl.hasRole(MINTER_ROLE, msg.sender));
    balances[to] += amount;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: onlyRole modifier is not flagged (round 109)', () => {
  const result = run(contract(`
  function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) {
    balances[to] += amount;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: if (msg.sender != owner) revert(...) is not flagged (round 109)', () => {
  const result = run(contract(`
  function setOwner(address next) external {
    if (msg.sender != owner) revert NotOwner();
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: if (msg.sender == owner) revert(...) is not flagged as a guard? — no: it reverts the OWNER, so it IS flagged (round 109)', () => {
  // A guard that reverts on the OWNER passing the check is
  // backwards: it blocks the owner and lets everyone else
  // through, so it is not a guard at all. The detector must
  // still flag the function.
  const f = finding(contract(`
  function setOwner(address next) external {
    if (msg.sender == owner) revert NotOwner();
    owner = next;
  }`));
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

// --- negatives: not externally callable ---------------------------------

test('access-control: internal function writing state is not flagged (round 109)', () => {
  const result = run(contract(`
  function _setOwner(address next) internal {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: function with no visibility qualifier (internal by default) is not flagged (round 109)', () => {
  const result = run(contract(`
  function _setOwner(address next) {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: private function writing state is not flagged (round 109)', () => {
  const result = run(contract(`
  function _setOwner(address next) private {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: constructor writing state is not flagged (round 109)', () => {
  const result = run(contract(`
  constructor() {
    owner = msg.sender;
    totalSupply = 1000;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: interface function without a body is not flagged (round 109)', () => {
  const result = run(`interface IToken {
  function setOwner(address next) external;
}`);
  assert.equal(result.findings.length, 0);
});

// --- negatives: not sensitive -------------------------------------------

test('access-control: external function that only reads state is not flagged (round 109)', () => {
  const result = run(contract(`
  function getBalance(address who) external view returns (uint256) {
    return balances[who];
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: external function with no body statements is not flagged (round 109)', () => {
  const result = run(contract(`
  function noop() external {
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: local variable shadowing a state variable is not flagged (round 109)', () => {
  const result = run(contract(`
  function local(uint256 amount) external {
    uint256 totalSupply = 0;
    totalSupply = amount;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: parameter shadowing a state variable is not flagged (round 109)', () => {
  const result = run(contract(`
  function param(uint256 totalSupply) external {
    totalSupply = 1;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: indexed mapping write is flagged on the root variable name (round 109)', () => {
  const result = run(contract(`
  function indexed(address who, uint256 amount) external {
    balances[who] += amount;
  }`));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].operation.variable, 'balances');
});

// --- pins: patterns that are NOT guards ---------------------------------

test('access-control: a tx.origin-only check is NOT counted as a guard (round 109)', () => {
  // tx.origin authorization is its own class (round 110);
  // here it is pinned as not-a-guard, so the function is
  // still flagged.
  const f = finding(contract(`
  function setOwner(address next) external {
    require(tx.origin == owner);
    owner = next;
  }`));
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

test('access-control: an assert-only check is NOT counted as a guard (round 109)', () => {
  const f = finding(contract(`
  function setOwner(address next) external {
    assert(msg.sender == owner);
    owner = next;
  }`));
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

test('access-control: nonReentrant alone is NOT counted as a guard (round 109)', () => {
  const f = finding(contract(`
  function withdraw(uint256 amount) external nonReentrant {
    (bool ok, ) = msg.sender.call{value: amount}("");
    balances[msg.sender] -= amount;
  }`));
  assert.equal(f.evidence[0].operation.type, 'fund-call');
});

test('access-control: whenNotPaused alone is NOT counted as a guard (round 109)', () => {
  const f = finding(contract(`
  function setOwner(address next) external whenNotPaused {
    owner = next;
  }`));
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

test('access-control: onlyInitializing alone is NOT counted as a guard (round 109)', () => {
  const f = finding(contract(`
  function setOwner(address next) external onlyInitializing {
    owner = next;
  }`));
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

test('access-control: a guard placed AFTER the sensitive operation still counts (no reachability proof, round 109)', () => {
  // The detector does not prove the guard runs before the
  // write (no control-flow analysis); a guard anywhere in
  // the function counts. Pinned as a known limitation, not
  // a false negative.
  const result = run(contract(`
  function setOwner(address next) external {
    owner = next;
    require(msg.sender == owner);
  }`));
  assert.equal(result.findings.length, 0);
});

// --- envelope / errors ---------------------------------------------------

test('access-control: batch input scans each result and forces the batch tool (round 109)', () => {
  const result = detect({
    tool: 'scanner',
    results: [
      { content: contract(`
  function setOwner(address next) external {
    owner = next;
  }`), language: 'solidity', ...IDS },
      { content: contract(`
  function getBalance(address who) external view returns (uint256) {
    return balances[who];
  }`), language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'scanner');
  assert.equal(result.skipped, 0);
});

test('access-control: unparseable Solidity is skipped, not thrown (round 109)', () => {
  const result = detect({ content: 'contract C { function f( }', language: 'solidity', ...IDS });
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
  assert.match(result.errors[0], /failed to parse content as Solidity/);
});

test('access-control: content over the cap is skipped (round 109)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
  assert.match(result.errors[0], /exceeds the .* character limit/);
});

test('access-control: a non-Solidity language is skipped (round 109)', () => {
  const result = detect({ content: 'const x = 1;', language: 'javascript', ...IDS });
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
  assert.match(result.errors[0], /not Solidity/);
});

test('access-control: a non-object input throws DETECTOR_INVALID_INPUT (round 109)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('contract C {}'), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect([]), /DETECTOR_INVALID_INPUT/);
});

// --- round 128: delegated guards (Merkl Distributor, round 127) ------------

test('access-control: onlyGovernor / onlyGuardian functions are not flagged (round 128)', () => {
  const result = run(contract(`
  function setFee(uint256 fee) external onlyGovernor {
    totalSupply = fee;
  }
  function setGuardian(address who) external onlyGuardian {
    owner = who;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: a function guarded by a delegating modifier is not flagged (round 128)', () => {
  const result = run(`contract C {
  mapping(address => uint256) public balances;
  uint256 public totalSupply;
  address public owner;
  address public accessControlManager;

  modifier onlyTrusted() {
    _onlyGovernor();
    _;
  }

  function _onlyGovernor() internal view {
    if (!accessControlManager.isGovernor(msg.sender)) revert NotGovernor();
  }

  function setOwner(address next) external onlyTrusted {
    owner = next;
  }
}`);
  assert.equal(result.findings.length, 0);
});

test('access-control: a function calling an auth helper on every path is not flagged (round 128)', () => {
  const result = run(`contract C {
  mapping(address => uint256) public balances;
  uint256 public totalSupply;
  address public owner;
  address public accessControlManager;

  function _onlyGovernor() internal view {
    if (!accessControlManager.isGovernor(msg.sender)) revert NotGovernor();
  }
  function _onlyGuardian() internal view {
    if (!accessControlManager.isGovernorOrGuardian(msg.sender)) revert NotGovernorOrGuardian();
  }

  function toggle(address token) external {
    if (token == address(0)) _onlyGovernor();
    else _onlyGuardian();
    totalSupply = 1;
  }
}`);
  assert.equal(result.findings.length, 0);
});

test('access-control: a function calling an auth helper on one branch only IS flagged (round 128)', () => {
  const f = finding(`contract C {
  mapping(address => uint256) public balances;
  uint256 public totalSupply;
  address public owner;
  address public accessControlManager;

  function _onlyGovernor() internal view {
    if (!accessControlManager.isGovernor(msg.sender)) revert NotGovernor();
  }

  function toggle(address token) external {
    if (token == address(0)) _onlyGovernor();
    totalSupply = 1;
  }
}`);
  assert.equal(f.evidence[0].operation.variable, 'totalSupply');
});

test('access-control: an if-revert on a negated role call is not flagged (round 128)', () => {
  const result = run(contract(`
  function setOwner(address next) external {
    if (!accessControlManager.isGovernor(msg.sender)) revert NotGovernor();
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: an assembly block does not hide a surrounding unguarded write (round 128)', () => {
  const f = finding(contract(`
  function setOwner(address next) external {
    assembly { mstore(0, 1) }
    owner = next;
  }`));
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

// --- round 144: low-level calls on address(this) --------------------------

test('access-control: a low-level call on address(this) alone is not a sensitive call (round 144)', () => {
  // The Symbiotic `deallocatable` self-call: value moves to the
  // contract itself, never out of it, and the function writes no state.
  const result = run(contract(`
  function deallocatable() public returns (uint256) {
    (, bytes memory returnDataInternal) = address(this).call(abi.encodeCall(this.staticDelegateCall, (address(this), abi.encodeCall(this.__deallocateAll, ()))));
    (bool success, bytes memory returnData) = abi.decode(returnDataInternal, (bool, bytes));
    if (!success) revert();
    return abi.decode(returnData, (uint256));
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: address(this).transfer alone is not a sensitive call (round 144)', () => {
  const result = run(contract(`
  function refundSelf() external {
    address(this).transfer(1);
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: a self-call does not hide a surrounding unguarded state write (round 144)', () => {
  const f = finding(contract(`
  function setOwner(address next) external {
    address(this).call("");
    owner = next;
  }`));
  assert.equal(f.evidence[0].operation.type, 'state-write');
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

test('access-control: address(this).delegatecall is still a sensitive call (round 144)', () => {
  const f = finding(contract(`
  function exec(bytes memory data) external {
    address(this).delegatecall(data);
  }`));
  assert.equal(f.evidence[0].operation.type, 'delegatecall');
});

// --- round 144: `isEntity` is a role call ----------------------------------

test('access-control: a function gated by a registry isEntity check is not flagged (round 144)', () => {
  const result = run(contract(`
  function setMaxNetworkLimit(uint96 identifier, uint256 amount) external {
    if (!IRegistry(networkRegistry).isEntity(msg.sender)) revert NotNetwork();
    owner = amount;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: require(isEntity(msg.sender)) is not flagged (round 144)', () => {
  const result = run(contract(`
  function setMaxNetworkLimit(uint96 identifier, uint256 amount) external {
    require(IRegistry(networkRegistry).isEntity(msg.sender), "not network");
    owner = amount;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: isEntity without msg.sender is NOT a guard (round 144)', () => {
  const f = finding(contract(`
  function setMaxNetworkLimit(address who, uint256 amount) external {
    require(IRegistry(networkRegistry).isEntity(who), "not network");
    owner = amount;
  }`));
  assert.equal(f.evidence[0].operation.type, 'state-write');
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

// --- round 158: cross-function tracking (G-07) ---------------------------

test('access-control: three-hop dispatcher chain to a fund call is flagged on the entry, hops pinned (round 158)', () => {
  const f = finding(contract(`
  function dispatch(uint256 action) external {
    _route(action);
  }
  function _route(uint256 action) internal {
    _handle(action);
  }
  function _handle(uint256 action) internal {
    _sweep(action);
  }
  function _sweep(uint256 amount) internal {
    recipient.transfer(amount);
  }`, '  address payable public recipient;'));
  assert.equal(f.evidence[0].function, 'dispatch');
  assert.equal(f.evidence[0].operation.type, 'fund-call');
  assert.match(f.evidence[0].operation.sink, /recipient\.transfer/);
  assert.equal(f.evidence[0].operation.inFunction, '_sweep');
  assert.deepEqual(
    f.evidence[0].operation.via.map((hop) => hop.function),
    ['_route', '_handle', '_sweep'],
  );
  for (const hop of f.evidence[0].operation.via) {
    assert.equal(typeof hop.callLine, 'number');
    assert.ok(hop.callLine > 0);
    assert.equal(typeof hop.callColumn, 'number');
  }
  assert.match(f.proof_of_concept, /dispatch calls _route at line \d+/);
  assert.match(f.proof_of_concept, /_route calls _handle at line \d+/);
  assert.match(f.proof_of_concept, /_handle calls _sweep at line \d+/);
  assert.match(f.proof_of_concept, /operation sits in _sweep at line \d+/);
  assert.match(f.title, /dispatch/);
});

test('access-control: one-hop delegation of a state write and a fund call is flagged on the entry (round 158)', () => {
  // Round 163 (G-12): the callee's `balances[msg.sender]
  // += 1` is a self-keyed write of a fixed constant and
  // is filtered (R2, paid-only value), so the finding
  // lands on the fund call — the operation that actually
  // moves value to a fixed recipient.
  const f = finding(contract(`
  function execute() external {
    _pull();
  }
  function _pull() internal {
    balances[msg.sender] += 1;
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(f.evidence[0].function, 'execute');
  assert.equal(f.evidence[0].operation.type, 'fund-call');
  assert.equal(f.evidence[0].operation.inFunction, '_pull');
  assert.deepEqual(
    f.evidence[0].operation.via.map((hop) => hop.function),
    ['_pull'],
  );
  assert.match(f.proof_of_concept, /execute calls _pull at line \d+/);
});

test('access-control: a call cycle with no sensitive operation does not hang and is not flagged (round 158)', () => {
  const result = run(contract(`
  function start() external {
    _a();
  }
  function _a() internal {
    _b();
  }
  function _b() internal {
    _a();
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: an operation at the maximum depth (4 hops) is still caught (round 158)', () => {
  assert.equal(detect.MAX_CALL_DEPTH, 4);
  const f = finding(contract(`
  function entry() external {
    _a();
  }
  function _a() internal { _b(); }
  function _b() internal { _c(); }
  function _c() internal { _d(); }
  function _d() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(f.evidence[0].function, 'entry');
  assert.equal(f.evidence[0].operation.type, 'fund-call');
  assert.equal(f.evidence[0].operation.via.length, 4);
});

test('access-control: an operation one hop past the maximum depth is NOT caught (round 158)', () => {
  const result = run(contract(`
  function entry() external {
    _a();
  }
  function _a() internal { _b(); }
  function _b() internal { _c(); }
  function _c() internal { _d(); }
  function _d() internal { _e(); }
  function _e() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a guarded entry calling an internal fund-moving function is NOT flagged (round 158)', () => {
  const result = run(contract(`
  function drain() external onlyOwner {
    _sweep();
  }
  function _sweep() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a direct state write keeps the old finding-id semantics and an empty hop chain (round 158)', () => {
  const f = finding(contract(`
  function setOwner(address next) external {
    owner = next;
  }`));
  assert.equal(f.evidence[0].operation.type, 'state-write');
  assert.equal(f.evidence[0].operation.variable, 'owner');
  assert.deepEqual(f.evidence[0].operation.via, []);
  assert.equal(f.evidence[0].operation.inFunction, 'setOwner');
  const op = f.evidence[0].operation;
  assert.equal(
    f.finding_id,
    detect.findingIdFor('owner', op.line, op.column, 'unprotected-sensitive-function'),
  );
});

test('access-control: calls to functions not defined in the contract are ignored, not errors (round 158)', () => {
  const result = run(contract(`
  function entry() external {
    unknownFn(1);
    Lib.doThing();
    token.transfer(msg.sender, 0);
  }`, '  address public token;'));
  // token.transfer IS a direct fund call, so this entry
  // is flagged on the direct op — the unknown calls add
  // nothing and cause no error.
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].operation.type, 'fund-call');
  assert.deepEqual(result.findings[0].evidence[0].operation.via, []);
  const clean = run(contract(`
  function entry() external {
    unknownFn(1);
    Lib.doThing();
  }`));
  assert.equal(clean.findings.length, 0);
});

// --- round 163 (G-12): one-shot initialization (R1) ---------------------

test('access-control: an initialize function with the initializer modifier is not flagged (round 163)', () => {
  const result = run(contract(`
  function initialize(address next) external initializer {
    owner = next;
  }`));
  assert.equal(result.findings.length, 0);
});

test('access-control: an initialize function requiring a flag false and setting it true is not flagged (round 163)', () => {
  const result = run(contract(`
  function initialize(address next) external {
    require(!isInitialized);
    isInitialized = true;
    owner = next;
  }`, '  bool public isInitialized;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a fund call inside a one-shot initialize is not flagged either (round 163)', () => {
  const result = run(contract(`
  function initialize() external initializer {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: the one-shot rule needs the name initialize — other names stay flagged (round 163)', () => {
  const f = finding(contract(`
  function setup(address next) external initializer {
    owner = next;
  }`));
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

test('access-control: a plain initialize with no modifier and no flag stays flagged (round 163)', () => {
  const f = finding(contract(`
  function initialize(address next) external {
    owner = next;
  }`));
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

test('access-control: a flag require without the set-true, or a set-true without the require, stays flagged (round 163)', () => {
  const noSet = finding(contract(`
  function initialize(address next) external {
    require(!isInitialized);
    owner = next;
  }`, '  bool public isInitialized;'));
  assert.equal(noSet.evidence[0].operation.variable, 'owner');
  const noRequire = finding(contract(`
  function initialize(address next) external {
    isInitialized = true;
    owner = next;
  }`, '  bool public isInitialized;'));
  // Without the require the flag set is itself an
  // unguarded state write, so the finding pins on it —
  // the function is not one-shot.
  assert.equal(noRequire.evidence[0].operation.variable, 'isInitialized');
});

// --- round 163 (G-12): self-keyed state writes (R2) ----------------------

test('access-control: a write to the caller\'s own mapping slot is not flagged (round 163)', () => {
  const result = run(contract(`
  function acceptConditions(bytes32 messageHash) external {
    userSignatures[msg.sender] = messageHash;
  }`, '  mapping(address => bytes32) public userSignatures;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a write keyed by msg.sender in the second index is not flagged (round 163)', () => {
  const result = run(contract(`
  function setDelegatedSigner(address delegateTo, address signer) external {
    delegatedSigner[delegateTo][msg.sender] = signer;
  }`, '  mapping(address => mapping(address => address)) public delegatedSigner;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a self-keyed write through a callee parameter bound to msg.sender is not flagged (round 163)', () => {
  const result = run(contract(`
  function setClaimRecipient(address token, address recipient) external {
    _setClaimRecipient(msg.sender, token, recipient);
  }
  function _setClaimRecipient(address user, address token, address recipient) internal {
    claimRecipient[user][token] = recipient;
  }`, '  mapping(address => mapping(address => address)) public claimRecipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: Fallback.contribute stays flagged on the owner write (round 163)', () => {
  const f = finding(contract(`
  function contribute() external payable {
    contributions[msg.sender] += msg.value;
    owner = msg.sender;
  }`, '  mapping(address => uint256) public contributions;'));
  assert.equal(f.evidence[0].operation.variable, 'owner');
  assert.equal(f.evidence[0].operation.type, 'state-write');
});

test('access-control: a write keyed by an unbound parameter stays flagged (round 163)', () => {
  const f = finding(contract(`
  function cooldownAssets(address ownerAddr, uint256 amount) external {
    cooldowns[ownerAddr] = amount;
  }`, '  mapping(address => uint256) public cooldowns;'));
  assert.equal(f.evidence[0].operation.variable, 'cooldowns');
});

test('access-control: a write whose VALUE is msg.sender stays flagged (round 163)', () => {
  const f = finding(contract(`
  function setOwner() external {
    owner = msg.sender;
  }`));
  assert.equal(f.evidence[0].operation.variable, 'owner');
});

test('access-control: a callee parameter bound to a non-msg.sender argument stays flagged (round 163)', () => {
  const f = finding(contract(`
  function setFor(address user, address token, address recipient) external {
    _setClaimRecipient(user, token, recipient);
  }
  function _setClaimRecipient(address who, address token, address recipient) internal {
    claimRecipient[who][token] = recipient;
  }`, '  mapping(address => mapping(address => address)) public claimRecipient;'));
  assert.equal(f.evidence[0].operation.variable, 'claimRecipient');
  assert.equal(f.evidence[0].operation.inFunction, '_setClaimRecipient');
});

// --- round 163 (G-12): R2 refinement — mint accumulation stays flagged (coordinator second pass) ---

test('access-control: a self-keyed accumulation of a caller-chosen amount stays flagged (round 163)', () => {
  const f = finding(contract(`
  function mint(uint256 amount) external {
    balances[msg.sender] += amount;
  }`, '  mapping(address => uint256) public balances;'));
  assert.equal(f.evidence[0].operation.variable, 'balances');
  assert.equal(f.evidence[0].operation.type, 'state-write');
});

test('access-control: a self-keyed assignment adding a caller-chosen amount stays flagged (round 163)', () => {
  const f = finding(contract(`
  function mint(uint256 amount) external {
    balances[msg.sender] = balances[msg.sender] + amount;
  }`, '  mapping(address => uint256) public balances;'));
  assert.equal(f.evidence[0].operation.variable, 'balances');
});

test('access-control: a self-keyed increment stays flagged (round 163)', () => {
  const f = finding(contract(`
  function bump() external {
    counters[msg.sender]++;
  }`, '  mapping(address => uint256) public counters;'));
  assert.equal(f.evidence[0].operation.variable, 'counters');
});

test('access-control: a self-keyed accumulation of a fixed constant is not flagged (round 163)', () => {
  const result = run(contract(`
  function tick() external {
    counters[msg.sender] += 1;
  }`, '  mapping(address => uint256) public counters;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a self-keyed accumulation of paid ether is not flagged (round 163)', () => {
  const result = run(contract(`
  function topUp() external payable {
    credits[msg.sender] += msg.value;
  }`, '  mapping(address => uint256) public credits;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a direct assignment of a raw quantity to the caller\'s own slot is not flagged — documented residual (round 163)', () => {
  // Residual, pinned: no syntactic rule separates a
  // quantity parameter (`amount`) from a choice
  // parameter (`recipient`) without type analysis, so
  // `balances[msg.sender] = amount` is suppressed like
  // the choice writes. The mint blind spot is narrowed
  // to direct assignment, not closed (see the R2 note
  // in the detector header).
  const result = run(contract(`
  function setBalance(uint256 amount) external {
    balances[msg.sender] = amount;
  }`, '  mapping(address => uint256) public balances;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a saturating subtraction of the caller\'s own slot is not flagged (round 163)', () => {
  const result = run(contract(`
  function decreaseLimits(uint256 assets) external {
    absoluteLimitOf[msg.sender] = absoluteLimitOf[msg.sender].saturatingSub(assets);
  }`, '  mapping(address => uint256) public absoluteLimitOf;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: any other call on the caller\'s own slot stays flagged (round 163)', () => {
  const f = finding(contract(`
  function grow(uint256 amount) external {
    balances[msg.sender] = balances[msg.sender].add(amount);
  }`, '  mapping(address => uint256) public balances;'));
  assert.equal(f.evidence[0].operation.variable, 'balances');
});

test('access-control: a decrement of the caller\'s own slot stays flagged (round 163)', () => {
  // A bare `-=` also forgives the caller's own debt, so
  // it is not suppressible without a payout-aware rule.
  const f = finding(contract(`
  function withdraw(uint256 amount) external {
    balances[msg.sender] -= amount;
  }`, '  mapping(address => uint256) public balances;'));
  assert.equal(f.evidence[0].operation.variable, 'balances');
});

// --- round 163 (G-12): self-funded entries (R7) --------------------------

test('access-control: a direct write in an entry that pulls payment from the caller is not flagged (round 163)', () => {
  const result = run(contract(`
  function supply(address onBehalf, uint256 assets) external {
    token.safeTransferFrom(msg.sender, address(this), assets);
    shares[onBehalf] += assets;
  }`, '  address public token;\n  mapping(address => uint256) public shares;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a payment hidden inside an if does not make the entry self-funded (round 163)', () => {
  const f = finding(contract(`
  function deposit(address onBehalf, uint256 amount) external {
    if (amount > 0) {
      token.safeTransferFrom(msg.sender, address(this), amount);
    }
    shares[onBehalf] += amount;
  }`, '  address public token;\n  mapping(address => uint256) public shares;'));
  assert.equal(f.evidence[0].operation.variable, 'shares');
});

test('access-control: a self-funded entry that pays a third party stays flagged on the fund call (round 163)', () => {
  const f = finding(contract(`
  function supplyAndPay(address onBehalf, uint256 assets) external {
    token.safeTransferFrom(msg.sender, address(this), assets);
    recipient.transfer(1);
  }`, '  address public token;\n  address payable public recipient;'));
  assert.equal(f.evidence[0].operation.type, 'fund-call');
});

test('access-control: a self-funded entry with a payout to the caller stays flagged on the fund call (round 163)', () => {
  const f = finding(contract(`
  function liquidate(address borrower, uint256 amount) external {
    token.safeTransferFrom(msg.sender, address(this), amount);
    shares[borrower] -= amount;
    token.transfer(msg.sender, amount);
  }`, '  address public token;\n  mapping(address => uint256) public shares;'));
  assert.equal(f.evidence[0].operation.type, 'fund-call');
});

// --- round 163 (G-12): empty-slot deployment fills (R8) ------------------

test('access-control: an empty-slot deployment fill is not flagged (round 163)', () => {
  const result = run(contract(`
  function getOrDeploy(bytes32 paramsHash, uint256 params) external returns (address config) {
    config = configByHash[paramsHash];
    if (config == address(0)) {
      config = address(new Cfg(params));
      configByHash[paramsHash] = config;
    }
  }`, '  mapping(bytes32 => address) public configByHash;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a slot fill without the zero check stays flagged (round 163)', () => {
  const f = finding(contract(`
  function setConfig(bytes32 paramsHash, uint256 params) external returns (address config) {
    config = configByHash[paramsHash];
    config = address(new Cfg(params));
    configByHash[paramsHash] = config;
  }`, '  mapping(bytes32 => address) public configByHash;'));
  assert.equal(f.evidence[0].operation.variable, 'configByHash');
});

test('access-control: a zero-checked fill storing a caller-chosen address stays flagged (round 163)', () => {
  const f = finding(contract(`
  function setConfig(bytes32 paramsHash, address chosen) external returns (address config) {
    config = configByHash[paramsHash];
    if (config == address(0)) {
      config = chosen;
      configByHash[paramsHash] = config;
    }
  }`, '  mapping(bytes32 => address) public configByHash;'));
  assert.equal(f.evidence[0].operation.variable, 'configByHash');
});

// --- round 174: base-dispatcher bridge (uniswap-c1) ---------------------

test('access-control: pure dispatcher entry bridges through a base call to an override hook that sweeps (round 174)', () => {
  const f = finding(contract(`
  function modifyLiquiditiesWithoutUnlock(bytes calldata actions, bytes[] calldata params) external payable {
    _executeActionsWithoutUnlock(actions, params);
  }
  function _handleAction(uint256 action) internal virtual override {
    _sweep();
  }
  function _sweep() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(f.evidence[0].function, 'modifyLiquiditiesWithoutUnlock');
  assert.equal(f.evidence[0].operation.type, 'fund-call');
  assert.match(f.evidence[0].operation.sink, /recipient\.transfer/);
  assert.equal(f.evidence[0].operation.inFunction, '_sweep');
  assert.deepEqual(
    f.evidence[0].operation.via.map((hop) => hop.function),
    ['_handleAction', '_sweep'],
  );
  const hop0 = f.evidence[0].operation.via[0];
  assert.equal(hop0.bridge, true);
  assert.equal(hop0.bridgeFrom, '_executeActionsWithoutUnlock');
  assert.equal(typeof hop0.callLine, 'number');
  assert.ok(hop0.callLine > 0);
  assert.match(f.proof_of_concept, /calls _executeActionsWithoutUnlock at line \d+/);
  assert.match(f.proof_of_concept, /base-contract function whose body is not in this file/);
  assert.match(f.proof_of_concept, /may be reached from it through virtual dispatch/);
  assert.match(f.proof_of_concept, /_handleAction calls _sweep at line \d+/);
  assert.match(f.proof_of_concept, /operation sits in _sweep at line \d+/);
});

test('access-control: uniswap-c1 PositionManager modifyLiquiditiesWithoutUnlock is flagged on the _sweep transfer (round 174)', () => {
  const source = fs.readFileSync(
    path.join(__dirname, '..', 'corpus', 'uniswap-c1', 'PositionManager.sol'),
    'utf8',
  );
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  const flagged = result.findings.map((entry) => entry.evidence[0].function);
  assert.ok(flagged.includes('modifyLiquiditiesWithoutUnlock'), JSON.stringify(flagged));
  const f = result.findings.find((entry) => entry.evidence[0].function === 'modifyLiquiditiesWithoutUnlock');
  assert.equal(f.evidence[0].operation.type, 'fund-call');
  assert.equal(f.evidence[0].operation.inFunction, '_sweep');
  assert.equal(f.evidence[0].line, 501);
  assert.equal(f.evidence[0].operation.via[0].bridge, true);
  assert.equal(f.evidence[0].operation.via[0].bridgeFrom, '_executeActionsWithoutUnlock');
});

test('access-control: a bridged finding names the fund-moving operation, not an earlier state write (round 174)', () => {
  // Without fund-first ranking this finding would pin
  // the `_mint` counter write, which sits at an earlier
  // line than the `_sweep` transfer — the C-1 flaw is
  // the sweep, so the bridged phase ranks fund-moving
  // operations first.
  const f = finding(contract(`
  function dispatch(bytes calldata actions) external {
    _execute(actions);
  }
  function _handleAction(uint256 action) internal virtual override {
    _mint();
    _sweep();
  }
  function _mint() internal {
    totalSupply += 1;
  }
  function _sweep() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(f.evidence[0].operation.type, 'fund-call');
  assert.equal(f.evidence[0].operation.inFunction, '_sweep');
});

test('access-control: a bridged operation at the maximum depth (4 hops) is still caught (round 174)', () => {
  // entry -> unseen base call (1) -> _handleAction (2)
  // -> _a (3) -> _b (4, the operation).
  const f = finding(contract(`
  function dispatch(bytes calldata actions) external {
    _execute(actions);
  }
  function _handleAction(uint256 action) internal virtual override {
    _a();
  }
  function _a() internal { _b(); }
  function _b() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(f.evidence[0].operation.inFunction, '_b');
  assert.equal(f.evidence[0].operation.via.length, 3);
  assert.equal(f.evidence[0].operation.via[0].bridge, true);
});

test('access-control: a bridged operation one hop past the maximum depth is NOT caught (round 174)', () => {
  const result = run(contract(`
  function dispatch(bytes calldata actions) external {
    _execute(actions);
  }
  function _handleAction(uint256 action) internal virtual override {
    _a();
  }
  function _a() internal { _b(); }
  function _b() internal { _c(); }
  function _c() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a guarded pure-dispatcher entry is NOT flagged (round 174)', () => {
  const result = run(contract(`
  function dispatch(bytes calldata actions) external onlyOwner {
    _execute(actions);
  }
  function _handleAction(uint256 action) internal virtual override {
    _sweep();
  }
  function _sweep() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a dispatcher entry that does anything besides the single forward never bridges (round 174)', () => {
  const result = run(contract(`
  function dispatch(bytes calldata actions) external {
    require(actions.length > 0);
    _execute(actions);
  }
  function _handleAction(uint256 action) internal virtual override {
    _sweep();
  }
  function _sweep() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a view getter returning an unseen base call is NOT flagged (round 174)', () => {
  // The PositionManager.msgSender shape: `return
  // _getLocker();` forwards a value, not control, and
  // the entry is view — both exclusions apply.
  const result = run(contract(`
  function msgSender() public view override returns (address) {
    return _getLocker();
  }
  function _handleAction(uint256 action) internal virtual override {
    _sweep();
  }
  function _sweep() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a view entry forwarding to an unseen call is NOT flagged (round 174)', () => {
  const result = run(contract(`
  function peek(bytes calldata actions) external view {
    _fetch(actions);
  }
  function _handleAction(uint256 action) internal virtual override {
    _sweep();
  }
  function _sweep() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a pure dispatcher with no override hook in the contract is NOT flagged (round 174)', () => {
  // `_sweep` is internal but NOT an override, so the
  // bridge has no seed: the unseen base call cannot be
  // shown to dispatch back into this contract.
  const result = run(contract(`
  function dispatch(bytes calldata actions) external {
    _execute(actions);
  }
  function _sweep() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a public override is not a bridge seed, but is flagged on its own direct operation (round 174)', () => {
  const result = run(contract(`
  function dispatch(bytes calldata actions) external {
    _execute(actions);
  }
  function drain() public override {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'drain');
  assert.deepEqual(result.findings[0].evidence[0].operation.via, []);
});

test('access-control: an entry with a direct operation keeps it and never bridges (round 174)', () => {
  // The bridge runs only when the direct +
  // same-contract phase found nothing, so an existing
  // finding's operation never changes — even though
  // this contract also defines an override hook with a
  // fund call the bridge could have reached.
  const f = finding(contract(`
  function setOwner(address next) external {
    owner = next;
    _execute(next);
  }
  function _handleAction(uint256 action) internal virtual override {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(f.evidence[0].operation.type, 'state-write');
  assert.equal(f.evidence[0].operation.variable, 'owner');
  assert.deepEqual(f.evidence[0].operation.via, []);
});

test('access-control: a pure dispatcher forwarding only to a builtin never bridges (round 174)', () => {
  const result = run(contract(`
  function dispatch(bytes32 x) external {
    keccak256(abi.encodePacked(x));
  }
  function _handleAction(uint256 action) internal virtual override {
    _sweep();
  }
  function _sweep() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a pure dispatcher forwarding only to a type conversion never bridges (round 174)', () => {
  const result = run(contract(`
  function dispatch(uint256 x) external {
    uint256(x);
  }
  function _handleAction(uint256 action) internal virtual override {
    _sweep();
  }
  function _sweep() internal {
    recipient.transfer(1);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});

test('access-control: a pure dispatcher forwarding to a file-level free function never bridges (round 174)', () => {
  const result = run(`
contract C {
  mapping(address => uint256) public balances;
  uint256 public totalSupply;
  address public owner;
  address payable public recipient;
  function dispatch(uint256 x) external {
    helper(x);
  }
  function _handleAction(uint256 action) internal virtual override {
    _sweep();
  }
  function _sweep() internal {
    recipient.transfer(1);
  }
}
function helper(uint256 x) {
}`);
  assert.equal(result.findings.length, 0);
});

test('access-control: a call cycle reached through the bridge does not hang and is not flagged (round 174)', () => {
  const result = run(contract(`
  function dispatch(bytes calldata actions) external {
    _execute(actions);
  }
  function _handleAction(uint256 action) internal virtual override {
    _a();
  }
  function _a() internal {
    _handleAction(0);
  }`, '  address payable public recipient;'));
  assert.equal(result.findings.length, 0);
});
