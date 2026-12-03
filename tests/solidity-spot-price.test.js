// Round 182 (G-22) — solidity-spot-price detector tests.
//
// The detector flags a price computed as a ratio of the
// contract's OWN token balances for DIFFERENT tokens.
// The confirmed shape is Dex `getSwapPrice`:
// `(amount * IERC20(to).balanceOf(address(this))) /
// IERC20(from).balanceOf(address(this))`.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-spot-price');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function corpus(rel) {
  return fs.readFileSync(path.join(__dirname, '..', 'corpus', rel), 'utf8');
}

// The Dex-shaped positive fixture: the price is the
// ratio of the contract's own balances of two tokens.
const DEX_SHAPE = `contract Dex {
  function getSwapPrice(address from, address to, uint256 amount) public view returns (uint256) {
    return ((amount * IERC20(to).balanceOf(address(this))) / IERC20(from).balanceOf(address(this)));
  }
}`;

test('spot-price: Dex-shaped getSwapPrice is flagged once, at the division line (round 182)', () => {
  const result = detect({ content: DEX_SHAPE, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-829');
  assert.equal(finding.evidence[0].function, 'getSwapPrice');
  assert.equal(finding.evidence[0].line, 3);
  assert.match(finding.title, /getSwapPrice/);
});

test('spot-price: real Dex.sol flags getSwapPrice (round 182)', () => {
  const result = detect({ content: corpus('ethernaut/dex/Dex.sol'), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'getSwapPrice');
});

test('spot-price: a ratio through bound locals is flagged (round 182)', () => {
  const source = `contract Pricer {
  function price(address tokenA, address tokenB, uint256 amount) public view returns (uint256) {
    uint256 reserveA = IERC20(tokenA).balanceOf(address(this));
    uint256 reserveB = IERC20(tokenB).balanceOf(address(this));
    return (amount * reserveA) / reserveB;
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'price');
});

test('spot-price: a ratio of the same token on both sides stays silent (round 182)', () => {
  const source = `contract Pricer {
  function ratio(address token, uint256 amount) public view returns (uint256) {
    return (amount * IERC20(token).balanceOf(address(this))) / IERC20(token).balanceOf(address(this));
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('spot-price: a single own-balance denominator (share-price math) stays silent (round 182)', () => {
  const source = `contract Vault {
  function convertToShares(uint256 assets) public view returns (uint256) {
    return (assets * totalSupply) / token.balanceOf(address(this));
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('spot-price: a ratio used only in a require stays silent (round 182)', () => {
  const source = `contract Pricer {
  function check(address from, address to, uint256 amount) public view {
    require(((amount * IERC20(to).balanceOf(address(this))) / IERC20(from).balanceOf(address(this))) > 0, "bad price");
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('spot-price: a ratio used only in an if test stays silent (round 182)', () => {
  const source = `contract Pricer {
  function check(address from, address to, uint256 amount) public view returns (bool) {
    if (((amount * IERC20(to).balanceOf(address(this))) / IERC20(from).balanceOf(address(this))) > 0) {
      return true;
    }
    return false;
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('spot-price: balanceOf of another address stays silent (round 182)', () => {
  const source = `contract Pricer {
  function price(address from, address to, uint256 amount, address who) public view returns (uint256) {
    return ((amount * IERC20(to).balanceOf(who)) / IERC20(from).balanceOf(who));
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('spot-price: a ratio used only in an emit stays silent (round 182)', () => {
  const source = `contract Pricer {
  event Price(uint256 value);
  function report(address from, address to, uint256 amount) public {
    emit Price(((amount * IERC20(to).balanceOf(address(this))) / IERC20(from).balanceOf(address(this))));
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

// --- envelope ------------------------------------------------------------

test('spot-price: non-Solidity language is skipped (round 182)', () => {
  const result = detect({ content: 'x / y', language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('spot-price: empty content is skipped (round 182)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('spot-price: content over the cap is skipped (round 182)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('spot-price: batch input scans each record (round 182)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: DEX_SHAPE, language: 'solidity', ...IDS },
      { content: 'contract C { function g(uint256 x) external pure returns (uint256) { return x; } }', language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
});

test('spot-price: non-object input throws DETECTOR_INVALID_INPUT (round 182)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});
