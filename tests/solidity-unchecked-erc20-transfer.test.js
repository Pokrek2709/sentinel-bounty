// Round 139 — solidity-unchecked-erc20-transfer detector tests.
//
// The detector flags an ERC20 `transfer(to, amount)` (>= 2
// arguments) or `transferFrom(from, to, amount)` (>= 3
// arguments) call whose return value is never checked in
// the same function or modifier body. CWE-252 (Unchecked
// Return Value). The one-argument ETH `.transfer(x)`
// reverts on failure and is NOT a sink.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detect = require('../src/detection/solidity-unchecked-erc20-transfer');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function contract(body) {
  return `contract C {
  address public target;
  address public token;
  bool public ok;
  event Log(bool ok);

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

test('unchecked-erc20-transfer: bare ERC20 transfer is flagged (round 139)', () => {
  const f = finding(contract(`
  function f(address to, uint256 amount) external {
    token.transfer(to, amount);
  }`));
  assert.equal(f.discovery_tool, 'solidity-unchecked-erc20-transfer');
  assert.equal(f.cwe_id, 'CWE-252');
  assert.equal(f.vulnerability_type, 'unchecked return value');
  assert.equal(f.severity, 'high');
  assert.match(f.title, /Unchecked/);
  assert.equal(f.evidence[0].kind, 'unchecked-erc20-transfer');
  assert.match(f.evidence[0].sink, /token\.transfer/);
  assert.match(f.finding_id, /^solidity-unchecked-erc20-transfer-[0-9a-f]{16}$/);
});

test('unchecked-erc20-transfer: bare ERC20 transferFrom is flagged (round 139)', () => {
  const f = finding(contract(`
  function f(address from, address to, uint256 amount) external {
    token.transferFrom(from, to, amount);
  }`));
  assert.match(f.evidence[0].sink, /token\.transferFrom/);
});

test('unchecked-erc20-transfer: transfer with more than 2 arguments is still a sink (round 139)', () => {
  const f = finding(contract(`
  function f(address to, uint256 amount) external {
    token.transfer(to, amount, 0);
  }`));
  assert.match(f.evidence[0].sink, /token\.transfer/);
});

test('unchecked-erc20-transfer: transfer assigned and never checked is flagged (round 139)', () => {
  const f = finding(contract(`
  function f(address to, uint256 amount) external {
    bool ok = token.transfer(to, amount);
  }`));
  assert.match(f.evidence[0].sink, /token\.transfer/);
});

test('unchecked-erc20-transfer: transferFrom assigned and never checked is flagged (round 139)', () => {
  const f = finding(contract(`
  function f(address from, address to, uint256 amount) external {
    bool ok = token.transferFrom(from, to, amount);
  }`));
  assert.match(f.evidence[0].sink, /token\.transferFrom/);
});

test('unchecked-erc20-transfer: transfer result used but not checked is flagged (round 139)', () => {
  const f = finding(contract(`
  function f(address to, uint256 amount) external {
    bool ok = token.transfer(to, amount);
    emit Log(ok);
  }`));
  assert.match(f.evidence[0].sink, /token\.transfer/);
});

test('unchecked-erc20-transfer: transfer result used in a ternary is not a check (round 139)', () => {
  const f = finding(contract(`
  function f(address to, uint256 amount) external returns (uint256) {
    bool ok = token.transfer(to, amount);
    return ok ? 1 : 0;
  }`));
  assert.match(f.evidence[0].sink, /token\.transfer/);
});

test('unchecked-erc20-transfer: checking only the second element of a tuple does not check the transfer (round 139)', () => {
  // A tuple binds only its FIRST named element (the
  // bool) to the call — a check on `ret` does not check
  // whether the transfer worked.
  const f = finding(contract(`
  function f(address to, uint256 amount) external {
    (bool ok, bytes memory ret) = token.transfer(to, amount);
    require(ret.length > 0);
  }`));
  assert.match(f.evidence[0].sink, /token\.transfer/);
});

test('unchecked-erc20-transfer: two unchecked transfers are two findings (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    token.transfer(to, amount);
    token.transfer(to, amount);
  }`));
  assert.equal(result.findings.length, 2);
});

test('unchecked-erc20-transfer: unchecked transfer in a modifier body is flagged (round 139)', () => {
  const f = finding(contract(`
  modifier m(address to, uint256 amount) {
    token.transfer(to, amount);
    _;
  }
  function f(address to, uint256 amount) external m(to, amount) {
  }`));
  assert.equal(f.evidence[0].function, 'm');
});

test('unchecked-erc20-transfer: a check in another function does not count (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external returns (bool) {
    bool ok = token.transfer(to, amount);
    return ok;
  }
  function g(address to, uint256 amount) external {
    bool ok = f(to, amount);
    require(ok);
  }`));
  assert.equal(result.findings.length, 1);
  assert.match(result.findings[0].evidence[0].sink, /token\.transfer/);
});

// --- negatives -----------------------------------------------------------

test('unchecked-erc20-transfer: require around the transfer is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    require(token.transfer(to, amount), "transfer failed");
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: assert around transferFrom is clean (round 139)', () => {
  const result = run(contract(`
  function f(address from, address to, uint256 amount) external {
    assert(token.transferFrom(from, to, amount));
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transfer in an if test is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    if (!token.transfer(to, amount)) revert();
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transfer in a while test is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    while (!token.transfer(to, amount)) { break; }
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transfer result returned is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external returns (bool) {
    return token.transfer(to, amount);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: assigned result checked with require is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    bool ok = token.transfer(to, amount);
    require(ok);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: assigned result checked with if-revert is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    bool ok = token.transfer(to, amount);
    if (!ok) revert();
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: tuple result checked via the bool is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    (bool ok, bytes memory ret) = token.transfer(to, amount);
    require(ok);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: one-argument ETH transfer is not a sink — it reverts on failure (round 139)', () => {
  const result = run(contract(`
  function f() external {
    payable(target).transfer(1 ether);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transferFrom with only 2 arguments is not a sink (round 139)', () => {
  const result = run(contract(`
  function f(address from, address to) external {
    token.transferFrom(from, to);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: approve is out of scope (round 139)', () => {
  const result = run(contract(`
  function f(address spender, uint256 amount) external {
    token.approve(spender, amount);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: low-level .call is out of scope — it has its own detector (round 139)', () => {
  const result = run(contract(`
  function f() external {
    target.call{value: 1 ether}("");
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: low-level .send is out of scope — it has its own detector (round 139)', () => {
  const result = run(contract(`
  function f() external {
    payable(target).send(1 ether);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transfer inside a comment is not flagged (round 139)', () => {
  const result = run(contract(`
  // token.transfer(to, amount);
  function f(uint256 x) external pure returns (uint256) {
    return x;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transfer inside a string is not flagged (round 139)', () => {
  const result = run(contract(`
  function f() external pure returns (string memory) {
    return "token.transfer(to, amount)";
  }`));
  assert.equal(result.findings.length, 0);
});

// --- envelope ------------------------------------------------------------

test('unchecked-erc20-transfer: non-Solidity language is skipped (round 139)', () => {
  const result = detect({ content: 'x = token.transfer(a, b)', language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: empty content is skipped (round 139)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: unparseable content is skipped (round 139)', () => {
  const result = detect({ content: 'this is not solidity at all {{{', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: content over the cap is skipped (round 139)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: batch input scans each record (round 139)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: contract('  function f(address to, uint256 amount) external { token.transfer(to, amount); }'), language: 'solidity', ...IDS },
      { content: contract('  function g(uint256 x) external pure returns (uint256) { return x; }'), language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
});

test('unchecked-erc20-transfer: non-object input throws DETECTOR_INVALID_INPUT (round 139)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});

test('unchecked-erc20-transfer: finding_id is deterministic for the same input (round 139)', () => {
  const source = contract(`
  function f(address to, uint256 amount) external {
    token.transfer(to, amount);
  }`);
  const first = run(source);
  const second = run(source);
  assert.equal(first.findings.length, 1);
  assert.equal(second.findings.length, 1);
  assert.equal(first.findings[0].finding_id, second.findings[0].finding_id);
});
