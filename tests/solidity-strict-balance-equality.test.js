// Round 182 (G-22) — solidity-strict-balance-equality
// detector tests.
//
// The detector flags a revert guard that demands strict
// equality between the share supply and the contract's
// actual token balance. The confirmed shape is
// UnstoppableVault `flashLoan`:
// `if (convertToShares(totalSupply) != balanceBefore)
// revert InvalidBalance();` where `balanceBefore` is
// `totalAssets()`.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-strict-balance-equality');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function corpus(rel) {
  return fs.readFileSync(path.join(__dirname, '..', 'corpus', rel), 'utf8');
}

// The UnstoppableVault-shaped positive fixture.
const VAULT_SHAPE = `contract Vault {
  function flashLoan(uint256 amount) external returns (bool) {
    uint256 balanceBefore = totalAssets();
    if (convertToShares(totalSupply) != balanceBefore) revert InvalidBalance();
    return true;
  }
}`;

test('strict-balance-equality: Unstoppable-shaped flashLoan is flagged once, at the guard line (round 182)', () => {
  const result = detect({ content: VAULT_SHAPE, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.cwe_id, 'CWE-754');
  assert.equal(finding.evidence[0].function, 'flashLoan');
  assert.equal(finding.evidence[0].line, 4);
  assert.match(finding.title, /flashLoan/);
});

test('strict-balance-equality: real UnstoppableVault.sol flags flashLoan (round 182)', () => {
  const result = detect({ content: corpus('damn-vulnerable-defi/unstoppable/UnstoppableVault.sol'), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'flashLoan');
});

test('strict-balance-equality: a require-form guard is flagged (round 182)', () => {
  const source = `contract Vault {
  function check() external view {
    require(convertToShares(totalSupply) == totalAssets(), "mismatch");
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'check');
});

test('strict-balance-equality: a direct totalSupply/balanceOf guard is flagged (round 182)', () => {
  const source = `contract Vault {
  function check() external view {
    if (totalSupply() != token.balanceOf(address(this))) revert InvalidBalance();
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
});

test('strict-balance-equality: a non-strict comparison stays silent (round 182)', () => {
  const source = `contract Vault {
  function check() external view {
    if (totalAssets() < totalSupply) revert Insufficient();
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('strict-balance-equality: an equality that is not a guard stays silent (round 182)', () => {
  const source = `contract Vault {
  function synced() external view returns (bool) {
    return convertToShares(totalSupply) == totalAssets();
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('strict-balance-equality: supply against supply stays silent (round 182)', () => {
  const source = `contract Vault {
  function check() external view {
    if (totalSupply() != convertToShares(totalSupply)) revert InvalidBalance();
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('strict-balance-equality: balanceOf of another address stays silent (round 182)', () => {
  const source = `contract Vault {
  function check(address who) external view {
    if (totalSupply() != token.balanceOf(who)) revert InvalidBalance();
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('strict-balance-equality: a guarded equality against a literal stays silent (round 182)', () => {
  const source = `contract Vault {
  function check() external view {
    if (totalSupply() != 0) revert NotEmpty();
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

// --- envelope ------------------------------------------------------------

test('strict-balance-equality: non-Solidity language is skipped (round 182)', () => {
  const result = detect({ content: 'x != y', language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('strict-balance-equality: empty content is skipped (round 182)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('strict-balance-equality: content over the cap is skipped (round 182)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('strict-balance-equality: batch input scans each record (round 182)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: VAULT_SHAPE, language: 'solidity', ...IDS },
      { content: 'contract C { function g(uint256 x) external pure returns (uint256) { return x; } }', language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
});

test('strict-balance-equality: non-object input throws DETECTOR_INVALID_INPUT (round 182)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});
