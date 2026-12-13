// Round 110 — solidity-rounding detector tests.
//
// The detector flags integer division BEFORE multiplication
// (`x / y * z` — the division truncates before the
// multiplication runs). CWE-682 (Incorrect Calculation).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detect = require('../src/detection/solidity-rounding');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function contract(body) {
  return `contract C {\n  uint256 public total;\n\n${body}\n}`;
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

test('rounding: division before multiplication is flagged (round 110)', () => {
  const f = finding(contract(`
  function price(uint256 x, uint256 y, uint256 z) external pure returns (uint256) {
    return x / y * z;
  }`));
  assert.equal(f.discovery_tool, 'solidity-rounding');
  assert.equal(f.cwe_id, 'CWE-682');
  assert.equal(f.vulnerability_type, 'integer precision loss');
  assert.equal(f.severity, 'medium');
  assert.match(f.title, /price/);
  assert.equal(f.evidence[0].kind, 'divide-before-multiply');
  assert.equal(f.evidence[0].division, 'x / y');
  assert.equal(f.evidence[0].multiplication, '(x / y) * z');
  assert.match(f.finding_id, /^solidity-rounding-[0-9a-f]{16}$/);
});

test('rounding: share-price shape amount / total * price is flagged (round 110)', () => {
  const f = finding(contract(`
  function share(uint256 amount, uint256 total, uint256 price) external pure returns (uint256) {
    return amount / total * price;
  }`));
  assert.equal(f.evidence[0].division, 'amount / total');
  assert.equal(f.evidence[0].multiplication, '(amount / total) * price');
});

test('rounding: parenthesized (a / b) * c is the same AST and is flagged (round 110)', () => {
  const f = finding(contract(`
  function f(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
    return (a / b) * c;
  }`));
  assert.equal(f.evidence[0].division, 'a / b');
});

test('rounding: division on the right of the multiplication is flagged (round 110)', () => {
  const f = finding(contract(`
  function f(uint256 x, uint256 y, uint256 z) external pure returns (uint256) {
    return z * (x / y);
  }`));
  assert.equal(f.evidence[0].division, 'x / y');
  assert.equal(f.evidence[0].multiplication, 'z * (x / y)');
});

test('rounding: pattern inside an if condition is flagged (round 110)', () => {
  const f = finding(contract(`
  function f(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
    if (a / b * c > 0) {
      return 1;
    }
    return 0;
  }`));
  assert.equal(f.evidence[0].division, 'a / b');
});

test('rounding: two separate sites are two findings (round 110)', () => {
  const result = run(contract(`
  function f(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
    uint256 x = a / b * c;
    uint256 y = a / c * b;
    return x + y;
  }`));
  assert.equal(result.findings.length, 2);
});

// --- negatives -----------------------------------------------------------

test('rounding: multiply first, divide last is safe and not flagged (round 110)', () => {
  const result = run(contract(`
  function price(uint256 x, uint256 y, uint256 z) external pure returns (uint256) {
    return x * y / z;
  }`));
  assert.equal(result.findings.length, 0);
});

test('rounding: bare division with no following multiplication is not flagged (round 110)', () => {
  const result = run(contract(`
  function f(uint256 x, uint256 y) external pure returns (uint256) {
    return x / y;
  }`));
  assert.equal(result.findings.length, 0);
});

test('rounding: pattern inside a comment is not flagged (round 110)', () => {
  const result = run(contract(`
  // return x / y * z; — the old formula, do not use
  function f(uint256 x) external pure returns (uint256) {
    return x;
  }`));
  assert.equal(result.findings.length, 0);
});

test('rounding: division inside a call argument of a multiplied value is not flagged (round 110)', () => {
  const result = run(contract(`
  function g(uint256 v) internal pure returns (uint256) {
    return v;
  }
  function f(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
    return g(a / b) * c;
  }`));
  assert.equal(result.findings.length, 0);
});

test('rounding: division before exponentiation is out of scope and not flagged (round 110)', () => {
  const result = run(contract(`
  function f(uint256 x, uint256 y) external pure returns (uint256) {
    return (x / y) ** 2;
  }`));
  assert.equal(result.findings.length, 0);
});

test('rounding: division and multiplication in separate statements are not tracked (round 110)', () => {
  const result = run(contract(`
  function f(uint256 x, uint256 y, uint256 w) external pure returns (uint256) {
    uint256 q = x / y;
    uint256 z = q * w;
    return z;
  }`));
  assert.equal(result.findings.length, 0);
});

test('rounding: pattern in a string literal is not flagged (round 110)', () => {
  const result = run(contract(`
  function f() external pure returns (string memory) {
    return "x / y * z";
  }`));
  assert.equal(result.findings.length, 0);
});

// --- envelope ------------------------------------------------------------

test('rounding: non-Solidity language is skipped (round 110)', () => {
  const result = detect({ content: 'x / y * z', language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('rounding: empty content is skipped (round 110)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('rounding: assembly block is skipped, surrounding division-before-multiplication is still flagged (round 128)', () => {
  const f = finding(contract(`
  function f(uint256 a, uint256 b, uint256 c) external pure returns (uint256) {
    assembly { mstore(0, 1) }
    return (a / b) * c;
  }`));
  assert.equal(f.discovery_tool, 'solidity-rounding');
});

test('rounding: division-before-multiplication only inside assembly is not analyzed (round 128)', () => {
  const result = detect({
    content: 'contract C { function f() external { assembly { mstore(0, 1) } } }',
    language: 'solidity',
    ...IDS,
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
  assert.deepEqual(result.errors, []);
});

test('rounding: content over the cap is skipped (round 110)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('rounding: batch input scans each record (round 110)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: contract('  function f(uint256 a, uint256 b, uint256 c) external pure returns (uint256) { return a / b * c; }'), language: 'solidity', ...IDS },
      { content: contract('  function g(uint256 a, uint256 b, uint256 c) external pure returns (uint256) { return a * b / c; }'), language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
});

test('rounding: non-object input throws DETECTOR_INVALID_INPUT (round 110)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});

// --- round 144: emit-only sites are not findings --------------------------

test('rounding: division before multiplication used only in an emit is not flagged (round 144)', () => {
  // The Merkl `_revokeTree` epoch floor: the truncated value flows
  // only into the event log, never into state or funds.
  const result = run(contract(`
  event TreeUpdated(bytes32 merkleRoot, string ipfsHash, uint256 endOfPeriod);
  function revokeTree(uint32 epochDuration) external {
    emit TreeUpdated(bytes32(0), "", (uint48(block.timestamp) / epochDuration) * epochDuration);
  }`));
  assert.equal(result.findings.length, 0);
});

test('rounding: emit-only suppression is per site — a state-write site in the same function is still flagged (round 144)', () => {
  const result = run(contract(`
  event TreeUpdated(bytes32 merkleRoot, string ipfsHash, uint256 endOfPeriod);
  function revokeTree(uint256 a, uint256 b, uint32 epochDuration) external {
    total = a / b * 2;
    emit TreeUpdated(bytes32(0), "", (uint48(block.timestamp) / epochDuration) * epochDuration);
  }`));
  assert.equal(result.findings.length, 1);
  assert.match(result.findings[0].evidence[0].multiplication, /\(a \/ b\) \* 2/);
});

// --- round 200: exact constant division is not a finding ------------------
//
// The SSV shape: DEFAULT_EB_PER_VALIDATOR (32 ether, file-level
// constant in SSVCoreTypes.sol) divided by 1 ether, then
// multiplied. Before round 200 the unit was never applied
// downstream, so the evidence read `... / 1` and the site was
// flagged. Exactness must be PROVEN from folded values —
// every control below that cannot prove it stays flagged.

test('rounding: imported file-level constant divided by 1 ether is exact, not flagged (round 200)', () => {
  const types = 'uint256 constant DEFAULT_EB_PER_VALIDATOR = 32 ether;\n'
    + 'uint256 constant MAX_EB_PER_VALIDATOR = 2048 ether;';
  const cluster = 'import {DEFAULT_EB_PER_VALIDATOR, MAX_EB_PER_VALIDATOR} from "../libraries/SSVCoreTypes.sol";\n'
    + 'library ClusterLib {\n'
    + '  function vUnitsToEB(uint256 vUnits) internal pure returns (uint256) {\n'
    + '    return uint256(vUnits) * (DEFAULT_EB_PER_VALIDATOR / 1 ether);\n'
    + '  }\n'
    + '  function maxEB(uint256 count) internal pure returns (uint256) {\n'
    + '    return count * (MAX_EB_PER_VALIDATOR / 1 ether);\n'
    + '  }\n'
    + '}';
  const result = detect({
    content: cluster,
    filename: 'ssv/libraries/ClusterLib.sol',
    files: [
      { filename: 'ssv/libraries/ClusterLib.sol', content: cluster },
      { filename: 'ssv/libraries/SSVCoreTypes.sol', content: types },
    ],
    ...IDS,
  });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.equal(result.findings.length, 0);
});

test('rounding: same SSV shape without the bundle stays flagged, evidence keeps the unit (round 200)', () => {
  const cluster = 'import {DEFAULT_EB_PER_VALIDATOR} from "../libraries/SSVCoreTypes.sol";\n'
    + 'library ClusterLib {\n'
    + '  function vUnitsToEB(uint256 vUnits) internal pure returns (uint256) {\n'
    + '    return uint256(vUnits) * (DEFAULT_EB_PER_VALIDATOR / 1 ether);\n'
    + '  }\n'
    + '}';
  const result = detect({ content: cluster, filename: 'ssv/libraries/ClusterLib.sol', ...IDS });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].division, 'DEFAULT_EB_PER_VALIDATOR / 1 ether');
});

test('rounding: exact literal division with units is not flagged (round 200)', () => {
  const result = run(contract(`
  function f(uint256 x) external pure returns (uint256) {
    return 32 ether / 1 ether * x + 1.5 ether / 0.5 ether * x + 2 gwei / 1 gwei * x;
  }`));
  assert.equal(result.findings.length, 0);
});

test('rounding: inexact constant division stays flagged (round 200)', () => {
  const f = finding(contract(`
  function f(uint256 x) external pure returns (uint256) {
    return 3 ether / 2 ether * x;
  }`));
  assert.equal(f.evidence[0].division, '3 ether / 2 ether');
});

test('rounding: variable divided by 1 ether stays flagged — the unit is not 1 (round 200)', () => {
  const f = finding(contract(`
  function f(uint256 amount, uint256 price) external pure returns (uint256) {
    return amount / 1 ether * price;
  }`));
  assert.equal(f.evidence[0].division, 'amount / 1 ether');
});

test('rounding: division by a literal 1 is exact, not flagged (round 200)', () => {
  const result = run(contract(`
  function f(uint256 x, uint256 z) external pure returns (uint256) {
    return x / 1 * z;
  }`));
  assert.equal(result.findings.length, 0);
});

test('rounding: contract constant and file-level constant in the same file fold (round 200)', () => {
  const result = run(`
uint256 constant FILE_K = 64 ether;
contract C {
  uint256 public constant K = 32 ether;
  function f(uint256 x) external pure returns (uint256) {
    return K / 1 ether * x + FILE_K / 2 ether * x;
  }
}`);
  assert.equal(result.findings.length, 0);
});

test('rounding: non-constant state variable and immutable do not fold (round 200)', () => {
  const result = run(`
contract C {
  uint256 public k = 32 ether;
  uint256 public immutable imm;
  constructor() { imm = 32 ether; }
  function f(uint256 x) external view returns (uint256) {
    return k / 1 ether * x + imm / 1 ether * x;
  }
}`);
  assert.equal(result.findings.length, 2);
});

test('rounding: a parameter or local shadowing a constant name vetoes folding (round 200)', () => {
  const result = run(`
uint256 constant K = 32 ether;
contract C {
  function f(uint256 K, uint256 x) external pure returns (uint256) {
    return K / 1 ether * x;
  }
  function g(uint256 x) external pure returns (uint256) {
    uint256 K = x;
    return K / 1 ether * x;
  }
}`);
  assert.equal(result.findings.length, 2);
});

test('rounding: constant arithmetic and casts fold; inexact result stays flagged (round 200)', () => {
  const exact = run(contract(`
  function f(uint256 x) external pure returns (uint256) {
    return uint256(2 * 16 ether) / 1 ether * x;
  }`));
  assert.equal(exact.findings.length, 0);
  const inexact = run(contract(`
  function f(uint256 x) external pure returns (uint256) {
    return (32 ether + 1) / 1 ether * x;
  }`));
  assert.equal(inexact.findings.length, 1);
});

test('rounding: library-qualified constant folds, unknown member stays flagged (round 200)', () => {
  const result = run(`
library Lib {
  uint256 internal constant K = 32 ether;
}
contract C {
  function f(uint256 x) external pure returns (uint256) {
    return Lib.K / 1 ether * x;
  }
  function g(uint256 x) external pure returns (uint256) {
    return Lib.MISSING / 1 ether * x;
  }
}`);
  assert.equal(result.findings.length, 1);
  assert.match(result.findings[0].evidence[0].division, /Lib\.MISSING/);
});

test('rounding: exact division on one side does not excuse a truncating division on the other (round 200)', () => {
  const result = run(contract(`
  function f(uint256 a, uint256 b) external pure returns (uint256) {
    return (32 ether / 1 ether) * (a / b);
  }`));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].division, 'a / b');
});
