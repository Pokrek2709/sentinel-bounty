// Round 110 — solidity-tx-origin detector tests.
//
// The detector flags `tx.origin` used in an authorization
// comparison — `require(tx.origin == owner)`,
// `if (tx.origin == ...)`, or the same shape inside a
// modifier body. CWE-862 (Missing Authorization), not
// CWE-477 (tx.origin is not an obsolete function).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detect = require('../src/detection/solidity-tx-origin');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function contract(body) {
  return `contract C {\n  uint256 public total;\n  address public owner;\n\n${body}\n}`;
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

test('tx-origin: require(tx.origin == owner) is flagged (round 110)', () => {
  const f = finding(contract(`
  function withdraw() external {
    require(tx.origin == owner, "not owner");
    total = 0;
  }`));
  assert.equal(f.discovery_tool, 'solidity-tx-origin');
  assert.equal(f.cwe_id, 'CWE-862');
  assert.equal(f.vulnerability_type, 'broken access control');
  assert.equal(f.severity, 'high');
  assert.match(f.title, /withdraw/);
  assert.equal(f.evidence[0].kind, 'tx-origin-comparison');
  assert.equal(f.evidence[0].comparison, 'tx.origin == owner');
  assert.match(f.finding_id, /^solidity-tx-origin-[0-9a-f]{16}$/);
});

test('tx-origin: reversed comparison owner == tx.origin is flagged (round 110)', () => {
  const f = finding(contract(`
  function withdraw() external {
    require(owner == tx.origin, "not owner");
    total = 0;
  }`));
  assert.equal(f.evidence[0].comparison, 'owner == tx.origin');
});

test('tx-origin: if (tx.origin == ...) is flagged (round 110)', () => {
  const f = finding(contract(`
  function withdraw() external {
    if (tx.origin == owner) {
      total = 0;
    }
  }`));
  assert.equal(f.evidence[0].comparison, 'tx.origin == owner');
});

test('tx-origin: != comparison is flagged (round 110)', () => {
  const f = finding(contract(`
  function withdraw() external {
    if (tx.origin != owner) revert("not owner");
    total = 0;
  }`));
  assert.equal(f.evidence[0].comparison, 'tx.origin != owner');
});

test('tx-origin: comparison inside a modifier body is flagged (round 110)', () => {
  const f = finding(contract(`
  modifier onlyOwner() {
    require(tx.origin == owner, "not owner");
    _;
  }
  function withdraw() external onlyOwner {
    total = 0;
  }`));
  assert.equal(f.evidence[0].function, 'modifier onlyOwner');
  assert.equal(f.evidence[0].comparison, 'tx.origin == owner');
});

test('tx-origin: null-check require(tx.origin != address(0)) is NOT flagged — deny-list (round 183)', () => {
  // Round 183 CORRECTS the round-110 deliberate exclusion: branch-effect
  // analysis proves `require(tx.origin != X)` is a deny-list — proceeding
  // requires tx.origin NOT to be X, which confers no privilege on any
  // specific originator — so a null-check and an attacker-blocklist are
  // both excused. (The round-110 doc's claim that `require(tx.origin !=
  // attacker)` "IS an authorization check" read the deny-list backwards.)
  const result = run(contract(`
  function f() external {
    require(tx.origin != address(0), "no origin");
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: two comparisons in one function are two findings (round 110)', () => {
  const result = run(contract(`
  function f() external {
    require(tx.origin == owner, "not owner");
    if (tx.origin != owner) revert("nope");
  }`));
  assert.equal(result.findings.length, 2);
});

test('tx-origin: nested comparison is flagged once, on the outermost (round 110)', () => {
  const result = run(contract(`
  function f() external returns (bool) {
    return (tx.origin == owner) == true;
  }`));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].comparison, '(tx.origin == owner) == true');
});

// --- negatives -----------------------------------------------------------

test('tx-origin: require(msg.sender == owner) is not flagged (round 110)', () => {
  const result = run(contract(`
  function withdraw() external {
    require(msg.sender == owner, "not owner");
    total = 0;
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: tx.origin only logged is not flagged (round 110)', () => {
  const result = run(contract(`
  event Log(address indexed origin);
  function f() external {
    emit Log(tx.origin);
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: tx.origin assigned to a variable is not flagged (round 110)', () => {
  const result = run(contract(`
  function f() external returns (address) {
    address a = tx.origin;
    return a;
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: tx.origin passed as a call argument is not flagged (round 110)', () => {
  const result = run(contract(`
  function g(address who) internal pure returns (address) {
    return who;
  }
  function f() external returns (address) {
    return g(tx.origin);
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: tx.origin in a comment is not flagged (round 110)', () => {
  const result = run(contract(`
  // require(tx.origin == owner) — the old check, removed
  function f() external {
    require(msg.sender == owner, "not owner");
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: tx.origin in a string literal is not flagged (round 110)', () => {
  const result = run(contract(`
  function f() external pure returns (string memory) {
    return "tx.origin == owner";
  }`));
  assert.equal(result.findings.length, 0);
});

// --- envelope ------------------------------------------------------------

test('tx-origin: non-Solidity language is skipped (round 110)', () => {
  const result = detect({ content: 'require(tx.origin == owner)', language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('tx-origin: empty content is skipped (round 110)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('tx-origin: assembly block is skipped, surrounding tx.origin comparison is still flagged (round 128)', () => {
  const f = finding(contract(`
  function withdraw() external {
    assembly { mstore(0, 1) }
    require(tx.origin == owner, "not owner");
    total = 0;
  }`));
  assert.equal(f.discovery_tool, 'solidity-tx-origin');
});

test('tx-origin: tx.origin only inside assembly is not analyzed (round 128)', () => {
  const result = detect({
    content: 'contract C { function f() external { assembly { mstore(0, 1) } } }',
    language: 'solidity',
    ...IDS,
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
  assert.deepEqual(result.errors, []);
});

test('tx-origin: content over the cap is skipped (round 110)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('tx-origin: batch input scans each record (round 110)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: contract('  function f() external { require(tx.origin == owner, "x"); }'), language: 'solidity', ...IDS },
      { content: contract('  function g() external { require(msg.sender == owner, "x"); }'), language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
});

test('tx-origin: non-object input throws DETECTOR_INVALID_INPUT (round 110)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});

// --- round 178: revert-only deny-list narrowing -------------------------
//
// A `tx.origin == <address>` comparison that only gates a revert —
// `if (tx.origin == X) revert(...);` with no else branch and a
// revert-only consequent — is a deny-list, not an authorization:
// falling through requires tx.origin NOT to be X, which confers no
// privilege on any specific originator. The two real shapes are the
// OP Stack gas-estimation branches (CrossDomainMessenger.sol:277,
// :303 and OptimismPortal2.sol:635, op-contracts/v9.0.0).

test('tx-origin: revert-only if (tx.origin == ESTIMATION_ADDRESS) is not flagged (round 178)', () => {
  const result = run(contract(`
  address public constant ESTIMATION_ADDRESS = address(0x0000000000000000000000000000000000000001);
  function relayMessage() external {
    if (tx.origin == ESTIMATION_ADDRESS) {
      revert("CrossDomainMessenger: failed to relay message");
    }
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: revert-only if without braces is not flagged (round 178)', () => {
  const result = run(contract(`
  address public constant ESTIMATION_ADDRESS = address(0x0000000000000000000000000000000000000001);
  function relayMessage() external {
    if (tx.origin == ESTIMATION_ADDRESS) revert("failed to relay message");
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: revert-only conjunct if (!success && tx.origin == ...) is not flagged (round 178)', () => {
  // The round-177 OptimismPortal2.sol:635 shape:
  // if (!success && tx.origin == Constants.ESTIMATION_ADDRESS) revert OptimismPortal_GasEstimation();
  const result = run(contract(`
  bool public success;
  address public constant ESTIMATION_ADDRESS = address(0x0000000000000000000000000000000000000001);
  function finalize() external {
    if (!success && tx.origin == ESTIMATION_ADDRESS) {
      revert("gas estimation");
    }
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: revert-only if with reversed operands is not flagged (round 178)', () => {
  const result = run(contract(`
  address public constant ESTIMATION_ADDRESS = address(0x0000000000000000000000000000000000000001);
  function f() external {
    if (ESTIMATION_ADDRESS == tx.origin) {
      revert("no estimation");
    }
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: revert-only if with != stays flagged — it is an allow-list (round 178)', () => {
  // Falling through requires tx.origin == owner: exactly the
  // phishing shape, so the narrowing never excuses `!=`.
  const f = finding(contract(`
  function f() external {
    if (tx.origin != owner) revert("not owner");
    total = 0;
  }`));
  assert.equal(f.evidence[0].comparison, 'tx.origin != owner');
});

test('tx-origin: revert-only if with an else branch is NOT flagged — deny-list (round 183)', () => {
  // Round 183 CORRECTS the round-178 pin: `if (tx.origin == X) revert;
  // else { ... }` proceeds only when tx.origin != X, so the else branch is
  // open to every originator except X — a missing-authorization shape for
  // the access-control detector, not a tx.origin one.
  const result = run(contract(`
  function f() external {
    if (tx.origin == owner) revert("no owner");
    else { total = 0; }
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: if whose consequent does more than revert stays flagged (round 178)', () => {
  const f = finding(contract(`
  function f() external {
    if (tx.origin == owner) {
      total = 0;
      revert("no owner");
    }
  }`));
  assert.equal(f.evidence[0].comparison, 'tx.origin == owner');
});

test('tx-origin: negated revert-only if !(tx.origin == owner) stays flagged (round 178)', () => {
  // !(tx.origin == owner) is the allow-list again: falling
  // through requires tx.origin == owner.
  const f = finding(contract(`
  function f() external {
    if (!(tx.origin == owner)) revert("not owner");
    total = 0;
  }`));
  assert.equal(f.evidence[0].comparison, 'tx.origin == owner');
});

test('tx-origin: membership test whitelist[tx.origin] == 0 in a revert-only if stays flagged (round 178)', () => {
  // FP-corpus pattern 03 (Merkl hasSigned whitelist half): tx.origin
  // is nested inside an index, not a direct operand — the comparison
  // tests membership of the originator, an allow-list half, so the
  // deny-list narrowing must not excuse it.
  const result = run(`contract C {
  mapping(address => uint256) public userSignatureWhitelist;
  modifier hasSigned() {
    if (userSignatureWhitelist[msg.sender] == 0 && userSignatureWhitelist[tx.origin] == 0) revert("not signed");
    _;
  }
  function createCampaign() external hasSigned returns (bytes32) {
    return bytes32(0);
  }
}`);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'modifier hasSigned');
});

test('tx-origin: one excused revert-only branch plus one require leaves exactly the require (round 178)', () => {
  const result = run(contract(`
  address public constant ESTIMATION_ADDRESS = address(0x0000000000000000000000000000000000000001);
  function f() external {
    if (tx.origin == ESTIMATION_ADDRESS) revert("gas estimation");
    require(tx.origin == owner, "not owner");
  }`));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].comparison, 'tx.origin == owner');
});

// --- round 183: branch-effect deny-list generalization ------------------
//
// The round-178 revert-only narrowing is generalized along the
// three axes the round-183 design named — position, else, and
// operand — under one proof: a comparison is excused only when
// execution proceeds past the check solely when `tx.origin != X`
// for a single address X (a deny-list), never when proceeding
// requires BEING X (an allow-list, the phishing shape).
//
//   - position: `require(...)` / `assert(...)` with an effective
//     `!=` argument is a deny-list (proceeding requires the
//     argument);
//   - else: an `if` with a revert-only consequent excuses `==`
//     whether or not it has an `else`, and an `if` with a
//     revert-only alternate excuses an effective `!=` in the
//     test (proceeding requires the test);
//   - operand: `tx.origin` must still be a DIRECT operand —
//     membership tests stay flagged, and a `!=` in a revert-only
//     `if` test never excuses (FP-corpus pattern 08 pins the
//     conjunct form as an OR-allowlist).
//
// Measured effect of the generalization: ZERO on every measured
// set — no require-form, else-form, or early-return deny-list
// shape exists in the corpus, the 118-file FP sweep, or the
// audit sweeps r177–r180 — so the FP count does not move. The
// rules are built anyway because the proof is airtight and the
// round-110 deliberate exclusion (`require(tx.origin !=
// address(0))` flagged "by design") is corrected by them; the
// FP floor of 3 tx.origin findings (patterns 03/04/08) is
// provably un-closable by branch analysis, and is documented
// as such in docs/detection-solidity-tx-origin-v1.md.

test('tx-origin: require(tx.origin != attacker) is not flagged — deny-list (round 183)', () => {
  const result = run(contract(`
  address public attacker;
  function f() external {
    require(tx.origin != attacker, "blocked");
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: require(!(tx.origin == owner)) is not flagged — deny-list (round 183)', () => {
  const result = run(contract(`
  function f() external {
    require(!(tx.origin == owner), "not owner");
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: assert(tx.origin != owner) is not flagged — deny-list (round 183)', () => {
  const result = run(contract(`
  function f() external {
    assert(tx.origin != owner);
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: require(!!(tx.origin != owner)) is not flagged — double negation (round 183)', () => {
  const result = run(contract(`
  function f() external {
    require(!!(tx.origin != owner), "blocked");
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: if (tx.origin != owner) { } else { revert } is not flagged — deny-list (round 183)', () => {
  // Proceeding requires the test: tx.origin != owner.
  const result = run(contract(`
  function f() external {
    if (tx.origin != owner) { total = 0; }
    else { revert("owner"); }
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: if (!(tx.origin == owner)) { } else { revert } is not flagged — deny-list (round 183)', () => {
  // Proceeding requires !(tx.origin == owner): tx.origin != owner.
  const result = run(contract(`
  function f() external {
    if (!(tx.origin == owner)) { total = 0; }
    else { revert("owner"); }
  }`));
  assert.equal(result.findings.length, 0);
});

test('tx-origin: if (tx.origin == owner) { } else { revert } stays flagged — allow-list (round 183)', () => {
  // Proceeding requires the test: tx.origin == owner.
  const f = finding(contract(`
  function f() external {
    if (tx.origin == owner) { total = 0; }
    else { revert("not owner"); }
  }`));
  assert.equal(f.evidence[0].comparison, 'tx.origin == owner');
});

test('tx-origin: if (tx.origin != owner) revert with an else branch stays flagged — allow-list (round 183)', () => {
  // Proceeding requires NOT the test: tx.origin == owner.
  const f = finding(contract(`
  function f() external {
    if (tx.origin != owner) revert("not owner");
    else { total = 0; }
  }`));
  assert.equal(f.evidence[0].comparison, 'tx.origin != owner');
});

test('tx-origin: if (!(tx.origin != owner)) revert stays flagged — allow-list (round 183)', () => {
  // !(tx.origin != owner) is tx.origin == owner in positive
  // position of the proceed-condition.
  const f = finding(contract(`
  function f() external {
    if (!(tx.origin != owner)) revert("not owner");
    total = 0;
  }`));
  assert.equal(f.evidence[0].comparison, 'tx.origin != owner');
});

test('tx-origin: FP-corpus pattern 08 conjunct != in a revert-only if stays flagged (round 183)', () => {
  // Merkl Distributor._claim: `msg.sender != user && tx.origin !=
  // user` — proceeding requires msg.sender == user OR tx.origin ==
  // user, an OR-allowlist, so the `!=` half is never a deny-list.
  const result = run(`contract C {
  mapping(address => mapping(address => uint256)) public claimedAmounts;
  function _claim(address user, address token, uint256 amount) internal {
    if (msg.sender != user && tx.origin != user) revert("not whitelisted");
    claimedAmounts[user][token] = amount;
  }
  function claim(address user, address token, uint256 amount) external {
    _claim(user, token, amount);
  }
}`);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, '_claim');
});

test('tx-origin: require(tx.origin == owner) still flagged alongside an excused require (round 183)', () => {
  const result = run(contract(`
  function f() external {
    require(tx.origin != address(0), "no origin");
    require(tx.origin == owner, "not owner");
  }`));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].comparison, 'tx.origin == owner');
});
