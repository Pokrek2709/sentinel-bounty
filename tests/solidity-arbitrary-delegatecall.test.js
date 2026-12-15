// Round 241 — solidity-arbitrary-delegatecall detector
// tests.
//
// The detector flags an unguarded delegatecall whose
// target and/or calldata is caller-controlled (the
// Ethernaut Delegation fallback shape, corpus label
// ethernaut-delegation). Exemption is fail-closed only:
// effective access control dominating the site, a
// proven-fixed target (immutable/constant/literal/
// address(this)), or a dominating allowlist/pin check
// whose allowlist no unguarded entry can write. A
// reassuring name or comment, a locally defined empty
// onlyOwner, an OR-disjunct sender check, a check
// against a caller-supplied address, onlyEOA, a guard
// after the call, and a caller-writable allowlist never
// exempt — those dangerous twins are pinned below. The
// role-gated SparkLend ALMProxy shape is exempt by the
// access rule; revocation persistence is a different
// class and that label stays no-detector.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-arbitrary-delegatecall');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function run(content) {
  const result = detect({ content, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, result.errors.join('; '));
  return result.findings;
}

test('arbitrary-delegatecall: corpus Delegation fallback is flagged, ALMProxy role gate is exempt (round 241)', () => {
  const delegation = fs.readFileSync(
    path.join(__dirname, '..', 'corpus', 'ethernaut', 'delegation', 'Delegation.sol'), 'utf8',
  );
  const findings = run(delegation);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'critical');
  assert.equal(findings[0].cwe_id, 'CWE-829');
  assert.equal(findings[0].evidence[0].function, 'fallback');
  assert.equal(findings[0].evidence[0].kind, 'caller-controlled-calldata');
  // onlyRole(CONTROLLER) with no visible definition is
  // effective access control; the persistence flaw is
  // not this detector's class.
  const almProxy = fs.readFileSync(
    path.join(__dirname, '..', 'corpus', 'sparklend', 'ALMProxy.sol'), 'utf8',
  );
  assert.equal(run(almProxy).length, 0);
});

test('arbitrary-delegatecall: caller target, caller calldata, and both are flagged (round 241)', () => {
  // Both caller-chosen.
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data) external {
      target.delegatecall(data);
    }
  }`)[0].evidence[0].kind, 'caller-controlled-target-and-calldata');
  // Caller target with fixed calldata: attacker code
  // still runs in this storage.
  assert.equal(run(`contract C {
    function exec(address target) external {
      target.delegatecall(abi.encodeWithSelector(0x12345678));
    }
  }`)[0].evidence[0].kind, 'caller-controlled-target');
  // Caller calldata against a mutable stored target.
  assert.equal(run(`contract C {
    address delegate;
    constructor(address d) { delegate = d; }
    function exec(bytes calldata data) external { delegate.delegatecall(data); }
  }`)[0].evidence[0].kind, 'caller-controlled-calldata');
  // Derived locals, struct field of a parameter, and
  // the static Address library form.
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data) external {
      address t = target;
      bytes memory d = data;
      t.functionDelegateCall(d);
    }
  }`).length, 1);
  assert.equal(run(`contract C {
    struct Cfg { address target; }
    function exec(Cfg calldata cfg, bytes calldata data) external {
      cfg.target.delegatecall(data);
    }
  }`).length, 1);
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data) external {
      Address.functionDelegateCall(target, data);
    }
  }`).length, 1);
  // msg.sender as target: the caller delegatecalls
  // into itself in the victim's storage.
  assert.equal(run(`contract C {
    function exec(bytes calldata data) external { msg.sender.delegatecall(data); }
  }`).length, 1);
  // Stored target an unguarded setter controls is
  // caller-controlled across functions, even with
  // fixed calldata.
  assert.equal(run(`contract C {
    address impl;
    function setImpl(address i) external { impl = i; }
    function exec() external {
      impl.delegatecall(abi.encodeWithSelector(0x12345678));
    }
  }`)[0].evidence[0].kind, 'caller-controlled-target');
});

test('arbitrary-delegatecall: dangerous twins stay flagged — name, comment, fake guards (round 241)', () => {
  // Reassuring name + comment prove nothing.
  assert.equal(run(`contract SafeExecutor {
    // Audited: only trusted targets are passed here.
    function safeDelegatecall(address target, bytes calldata data) external {
      target.delegatecall(data);
    }
  }`).length, 1);
  // Locally defined onlyOwner whose body does not gate.
  assert.equal(run(`contract C {
    modifier onlyOwner() { _; }
    function exec(address target, bytes calldata data) external onlyOwner {
      target.delegatecall(data);
    }
  }`).length, 1);
  // Locally defined onlyOwner gating on a tautology.
  assert.equal(run(`contract C {
    modifier onlyOwner() { require(msg.sender == msg.sender); _; }
    function exec(address target, bytes calldata data) external onlyOwner {
      target.delegatecall(data);
    }
  }`).length, 1);
  // Guard after the placeholder runs after the call.
  assert.equal(run(`contract C {
    address owner;
    modifier onlyOwner() { _; require(msg.sender == owner); }
    function exec(address target, bytes calldata data) external onlyOwner {
      target.delegatecall(data);
    }
  }`).length, 1);
  // Sender check as one OR disjunct admits anyone who
  // satisfies the other disjunct.
  assert.equal(run(`contract C {
    address owner;
    function exec(address target, bytes calldata data, bool paid) external {
      require(paid || msg.sender == owner);
      target.delegatecall(data);
    }
  }`).length, 1);
  // Check against a caller-supplied address: the caller
  // passes their own.
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data, address caller) external {
      require(msg.sender == caller);
      target.delegatecall(data);
    }
  }`).length, 1);
  // tx.origin equality proves only an EOA.
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data) external {
      require(msg.sender == tx.origin);
      target.delegatecall(data);
    }
  }`).length, 1);
  // onlyEOA / nonReentrant are not authorization.
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data) external onlyEOA {
      target.delegatecall(data);
    }
  }`).length, 1);
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data) external nonReentrant {
      target.delegatecall(data);
    }
  }`).length, 1);
  // Guard after the delegatecall dominates nothing.
  assert.equal(run(`contract C {
    address owner;
    function exec(address target, bytes calldata data) external {
      target.delegatecall(data);
      require(msg.sender == owner);
    }
  }`).length, 1);
  // Guard in a branch that does not contain the call,
  // and a backwards if-revert.
  assert.equal(run(`contract C {
    address owner;
    function exec(address target, bytes calldata data, bool x) external {
      if (x) { require(msg.sender == owner); }
      target.delegatecall(data);
    }
  }`).length, 1);
  assert.equal(run(`contract C {
    address owner;
    function exec(address target, bytes calldata data) external {
      if (msg.sender == owner) revert();
      target.delegatecall(data);
    }
  }`).length, 1);
  // Role call on a caller-supplied account, not sender.
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data, address account) external {
      require(hasRole(0x01, account));
      target.delegatecall(data);
    }
  }`).length, 1);
});

test('arbitrary-delegatecall: allowlist twins stay flagged (round 241)', () => {
  // Allowlist anyone can join.
  assert.equal(run(`contract C {
    mapping(address => bool) allowed;
    function allow(address t) external { allowed[t] = true; }
    function exec(address target, bytes calldata data) external {
      require(allowed[target]);
      target.delegatecall(data);
    }
  }`).length, 1);
  // Self-allowlisting in the same function.
  assert.equal(run(`contract C {
    mapping(address => bool) allowed;
    function exec(address target, bytes calldata data) external {
      allowed[target] = true;
      require(allowed[target]);
      target.delegatecall(data);
    }
  }`).length, 1);
  // Check on a different variable than the target.
  assert.equal(run(`contract C {
    mapping(address => bool) allowed;
    address other;
    function exec(address target, bytes calldata data) external {
      require(allowed[other]);
      target.delegatecall(data);
    }
  }`).length, 1);
  // Allowlist check as one OR disjunct.
  assert.equal(run(`contract C {
    mapping(address => bool) allowed;
    function exec(address target, bytes calldata data, bool paid) external {
      require(allowed[target] || paid);
      target.delegatecall(data);
    }
  }`).length, 1);
  // Target reassigned after the check.
  assert.equal(run(`contract C {
    mapping(address => bool) allowed;
    function exec(address target, address evil, bytes calldata data) external {
      require(allowed[target]);
      target = evil;
      target.delegatecall(data);
    }
  }`).length, 1);
  // Pin to a trusted variable an unguarded setter moves.
  assert.equal(run(`contract C {
    address trusted;
    function setTrusted(address t) external { trusted = t; }
    function exec(address target, bytes calldata data) external {
      require(target == trusted);
      target.delegatecall(data);
    }
  }`).length, 1);
});

test('arbitrary-delegatecall: effective access control is not flagged (round 241)', () => {
  // Strong modifier, definition not visible (OZ shape).
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data) external onlyOwner {
      target.delegatecall(data);
    }
  }`).length, 0);
  // Visible gating modifier body.
  assert.equal(run(`contract C {
    address owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function exec(address target, bytes calldata data) external onlyOwner {
      target.delegatecall(data);
    }
  }`).length, 0);
  // Custom modifier whose body gates.
  assert.equal(run(`contract C {
    address keeper;
    modifier onlyKeeper() { if (msg.sender != keeper) revert(); _; }
    function exec(address target, bytes calldata data) external onlyKeeper {
      target.delegatecall(data);
    }
  }`).length, 0);
  // Dominating require / if-revert / role call.
  assert.equal(run(`contract C {
    address owner;
    function exec(address target, bytes calldata data) external {
      require(msg.sender == owner);
      target.delegatecall(data);
    }
  }`).length, 0);
  assert.equal(run(`contract C {
    address owner;
    function exec(address target, bytes calldata data) external {
      if (msg.sender != owner) revert();
      target.delegatecall(data);
    }
  }`).length, 0);
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data) external {
      require(hasRole(0x01, msg.sender));
      target.delegatecall(data);
    }
  }`).length, 0);
  // Sender check as a conjunction is necessary.
  assert.equal(run(`contract C {
    address owner;
    function exec(address target, bytes calldata data, bool paid) external {
      require(paid && msg.sender == owner);
      target.delegatecall(data);
    }
  }`).length, 0);
  // Branch-contained call under a sender check.
  assert.equal(run(`contract C {
    address owner;
    function exec(address target, bytes calldata data) external {
      if (msg.sender == owner) { target.delegatecall(data); }
    }
  }`).length, 0);
  // Internal auth helper whose body gates.
  assert.equal(run(`contract C {
    address owner;
    function _onlyOwner() internal view { require(msg.sender == owner); }
    function exec(address target, bytes calldata data) external {
      _onlyOwner();
      target.delegatecall(data);
    }
  }`).length, 0);
});

test('arbitrary-delegatecall: fixed target and fixed-selector shapes are not flagged (round 241)', () => {
  // Immutable implementation + msg.data: clone/proxy.
  assert.equal(run(`contract C {
    address public immutable impl;
    constructor(address i) { impl = i; }
    fallback() external { impl.delegatecall(msg.data); }
  }`).length, 0);
  // Constant target.
  assert.equal(run(`contract C {
    address public constant LIB = address(0x123);
    function exec(bytes calldata data) external { LIB.delegatecall(data); }
  }`).length, 0);
  // Address literal target.
  assert.equal(run(`contract C {
    function exec(bytes calldata data) external {
      address(0xabc).delegatecall(data);
    }
  }`).length, 0);
  // Stored target, code-chosen selector, caller-filled
  // arguments: the adapter pattern.
  assert.equal(run(`contract C {
    address adapter;
    function exec(uint256 amount) external {
      adapter.delegatecall(abi.encodeWithSelector(0x12345678, amount, msg.sender));
    }
  }`).length, 0);
  // Registry-indexed stored target with fixed calldata:
  // the parameter is a key, not the value.
  assert.equal(run(`contract C {
    mapping(uint256 => address) impls;
    function exec(uint256 id) external {
      impls[id].delegatecall(abi.encodeWithSelector(0x12345678));
    }
  }`).length, 0);
});

test('arbitrary-delegatecall: non-caller-writable allowlist and pin are not flagged (round 241)', () => {
  // Allowlist writable only through a guarded setter.
  assert.equal(run(`contract C {
    mapping(address => bool) allowed;
    function allow(address t) external onlyOwner { allowed[t] = true; }
    function exec(address target, bytes calldata data) external {
      require(allowed[target]);
      target.delegatecall(data);
    }
  }`).length, 0);
  // If-revert allowlist form, no writer at all.
  assert.equal(run(`contract C {
    mapping(address => bool) allowed;
    constructor(address t) { allowed[t] = true; }
    function exec(address target, bytes calldata data) external {
      if (!allowed[target]) revert();
      target.delegatecall(data);
    }
  }`).length, 0);
  // Pin to a stored trusted address with guarded setter.
  assert.equal(run(`contract C {
    address trusted;
    function setTrusted(address t) external onlyOwner { trusted = t; }
    function exec(address target, bytes calldata data) external {
      require(target == trusted);
      target.delegatecall(data);
    }
  }`).length, 0);
  // Branch-contained call under an allowlist check.
  assert.equal(run(`contract C {
    mapping(address => bool) allowed;
    function exec(address target, bytes calldata data) external {
      if (allowed[target]) { target.delegatecall(data); }
    }
  }`).length, 0);
});

test('arbitrary-delegatecall: non-entries and assembly are not flagged (round 241)', () => {
  // Internal helper: reachable only through entries.
  assert.equal(run(`contract C {
    function _exec(address target, bytes calldata data) internal {
      target.delegatecall(data);
    }
  }`).length, 0);
  // Constructor: deployer-chosen, not caller-chosen.
  assert.equal(run(`contract C {
    constructor(address target, bytes memory data) {
      target.delegatecall(data);
    }
  }`).length, 0);
  // Assembly delegatecall is unmodelled, never flagged.
  assert.equal(run(`contract C {
    address impl;
    fallback() external {
      assembly { let r := delegatecall(gas(), sload(0), 0, calldatasize(), 0, 0) }
    }
  }`).length, 0);
  // Mutually recursive internal helpers and cyclic
  // bool locals terminate (the AToken stack-overflow
  // shape) and prove no guard.
  assert.equal(run(`contract C {
    function _a() internal { _b(); }
    function _b() internal { _a(); }
    function exec(address target, bytes calldata data) external {
      _a();
      bool x = y;
      bool y = x;
      require(x);
      target.delegatecall(data);
    }
  }`).length, 1);
  // Plain call is arbitrary-call territory, not this.
  assert.equal(run(`contract C {
    function exec(address target, bytes calldata data) external {
      target.call(data);
    }
  }`).length, 0);
});

test('arbitrary-delegatecall: registered in getDetector and envelope rejects bad records (round 241)', () => {
  const { getDetector } = require('../src/detection/detector');
  const resolved = getDetector('solidity-arbitrary-delegatecall');
  assert.equal(resolved.source, 'solidity-arbitrary-delegatecall');
  const bad = detect({ content: 'contract C {', language: 'solidity', ...IDS });
  assert.equal(bad.skipped, 1);
  assert.equal(bad.findings.length, 0);
  const wrongLanguage = detect({ content: 'contract C {}', language: 'python', ...IDS });
  assert.equal(wrongLanguage.skipped, 1);
});
