// Round 206 — solidity-oracle-zero-answer detector tests.
//
// The detector flags a Chainlink feed answer that reaches
// a divisor with no dominating zero-excluding check.
// Confirmed shape: Chainlink VRF v2.5 F3
// (`VRFV2PlusWrapper._getFeedData` requires only
// `weiPerUnitLink >= 0`; the zero answer flows into
// `_calculateRequestPrice`, which divides by it). The
// sibling coordinator checks `weiPerUnitLink <= 0` in
// the caller before dividing and stays silent; F4
// (future feed timestamp underflow) is a different
// class and is not claimed.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-oracle-zero-answer');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function corpus(rel) {
  return fs.readFileSync(path.join(__dirname, '..', 'corpus', rel), 'utf8');
}

function run(content) {
  return detect({ content, language: 'solidity', ...IDS });
}

// Wrapper shape (F3): feed read in a helper behind a
// >= 0 require, division in a second helper, three
// unchecked callers.
const WRAPPER_SHAPE = `contract Wrapper {
  AggregatorV3Interface internal feed;
  int256 internal s_fallbackWeiPerUnitLink;

  function calculateRequestPrice(uint32 gas) external view returns (uint256) {
    (int256 weiPerUnitLink,) = _getFeedData();
    return _calculateRequestPrice(gas, weiPerUnitLink);
  }

  function estimateRequestPrice(uint32 gas) external view returns (uint256) {
    (int256 weiPerUnitLink,) = _getFeedData();
    return _calculateRequestPrice(gas, weiPerUnitLink);
  }

  function _calculateRequestPrice(uint256 gas, int256 _weiPerUnitLink) internal view returns (uint256) {
    return (1e18 * gas) / uint256(_weiPerUnitLink);
  }

  function _getFeedData() private view returns (int256 weiPerUnitLink, bool isFeedStale) {
    uint256 timestamp;
    (, weiPerUnitLink,, timestamp,) = feed.latestRoundData();
    if (isFeedStale) {
      weiPerUnitLink = s_fallbackWeiPerUnitLink;
    }
    require(weiPerUnitLink >= 0, "Invalid LINK wei price");
    return (weiPerUnitLink, isFeedStale);
  }
}`;

test('oracle-zero-answer: wrapper shape flags one finding naming source and callers (round 206)', () => {
  const result = run(WRAPPER_SHAPE);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.discovery_tool, 'solidity-oracle-zero-answer');
  assert.equal(finding.cwe_id, 'CWE-369');
  assert.equal(finding.severity, 'medium');
  assert.deepEqual(finding.evidence[0].sourceFunctions, ['_getFeedData']);
  assert.deepEqual(finding.evidence[0].viaFunctions,
    ['calculateRequestPrice', 'estimateRequestPrice']);
  assert.equal(finding.evidence[0].function, '_calculateRequestPrice');
  assert.equal(finding.evidence[0].divisor, 'uint256(_weiPerUnitLink)');
});

test('oracle-zero-answer: real VRFV2PlusWrapper.sol flags the F3 division (round 206)', () => {
  const result = run(corpus('chainlink-vrf/VRFV2PlusWrapper.sol'));
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].function, '_calculateRequestPrice');
  assert.deepEqual(finding.evidence[0].sourceFunctions, ['_getFeedData']);
  assert.deepEqual(finding.evidence[0].viaFunctions,
    ['calculateRequestPrice', 'estimateRequestPrice', 'onTokenTransfer']);
  assert.equal(finding.evidence[0].line, 481);
});

test('oracle-zero-answer: real VRFCoordinatorV2_5.sol stays silent — caller checks <= 0, F4 not claimed (round 206)', () => {
  const result = run(corpus('chainlink-vrf/VRFCoordinatorV2_5.sol'));
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: direct latestRoundData division in one function flags (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      return amount / uint256(answer);
    }
  }`);
  assert.equal(result.findings.length, 1);
  assert.deepEqual(result.findings[0].evidence[0].sourceFunctions, ['price']);
});

test('oracle-zero-answer: latestAnswer modulo flags (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function f(uint256 amount) external view returns (uint256) {
      int256 answer = feed.latestAnswer();
      return amount % uint256(answer);
    }
  }`);
  assert.equal(result.findings.length, 1);
});

test('oracle-zero-answer: getRoundData answer as mulDiv divisor flags (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function f(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.getRoundData(7);
      return Math.mulDiv(amount, 1e18, uint256(answer));
    }
  }`);
  assert.equal(result.findings.length, 1);
});

test('oracle-zero-answer: require(answer > 0) suppresses (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      require(answer > 0, "bad price");
      return amount / uint256(answer);
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: require(answer != 0) suppresses — zero class only (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      require(answer != 0);
      return amount / uint256(answer);
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: if (answer <= 0) revert suppresses (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    error BadPrice();
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      if (answer <= 0) revert BadPrice();
      return amount / uint256(answer);
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: division inside the answer > 0 branch suppresses (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      if (answer > 0) {
        return amount / uint256(answer);
      }
      return 0;
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: check inside the feed helper suppresses (round 206)', () => {
  const result = run(WRAPPER_SHAPE.replace(
    'require(weiPerUnitLink >= 0, "Invalid LINK wei price");',
    'require(weiPerUnitLink > 0, "Invalid LINK wei price");',
  ));
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: check in the caller before the dividing call suppresses (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount) external view returns (uint256) {
      (int256 answer,) = _getFeedData();
      if (answer <= 0) revert();
      return _divide(amount, answer);
    }
    function _divide(uint256 amount, int256 answer) internal pure returns (uint256) {
      return amount / uint256(answer);
    }
    function _getFeedData() private view returns (int256 answer, bool stale) {
      (, answer,,,) = feed.latestRoundData();
      return (answer, stale);
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: check in the dividing callee on its parameter suppresses (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      return _divide(amount, answer);
    }
    function _divide(uint256 amount, int256 answer) internal pure returns (uint256) {
      require(answer > 0);
      return amount / uint256(answer);
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: internal bool helper check suppresses (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      require(_isValid(answer));
      return amount / uint256(answer);
    }
    function _isValid(int256 answer) internal pure returns (bool) {
      return answer > 0;
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: internal revert helper check suppresses (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      _check(answer);
      return amount / uint256(answer);
    }
    function _check(int256 answer) internal pure {
      if (answer <= 0) revert();
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: require(answer >= 0) does NOT suppress — the F3 flaw (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      require(answer >= 0, "Invalid price");
      return amount / uint256(answer);
    }
  }`);
  assert.equal(result.findings.length, 1);
});

test('oracle-zero-answer: check after the division does NOT suppress (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      uint256 value = amount / uint256(answer);
      require(answer > 0);
      return value;
    }
  }`);
  assert.equal(result.findings.length, 1);
});

test('oracle-zero-answer: check on one branch only does NOT suppress (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function price(uint256 amount, bool flag) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      if (flag) {
        require(answer > 0);
      }
      return amount / uint256(answer);
    }
  }`);
  assert.equal(result.findings.length, 1);
});

test('oracle-zero-answer: answer as numerator only stays silent (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function value(uint256 collateral) external view returns (int256) {
      int256 answer = feed.latestAnswer();
      return answer * int256(collateral) / 1e18;
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: answer compared only stays silent (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function ok(int256 minPrice) external view returns (bool) {
      (, int256 answer,,,) = feed.latestRoundData();
      return answer >= minPrice;
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: constant divisor stays silent (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    function f() external view returns (int256) {
      (, int256 answer,,,) = feed.latestRoundData();
      return answer / 100;
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: guarded mulDiv divisor stays silent — UsdyStableOracle shape (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal stableUsdFeed;
    function price(uint256 navPrice, uint256 scale) external view returns (uint256) {
      (, int256 stableUsdPrice,,,) = stableUsdFeed.latestRoundData();
      if (stableUsdPrice <= 0) revert();
      return Math.mulDiv(navPrice, scale, uint256(stableUsdPrice));
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: answer reassigned from a clean value stays silent (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    int256 internal s_fallback;
    function price(uint256 amount) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      answer = s_fallback;
      return amount / uint256(answer);
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('oracle-zero-answer: conditional fallback assignment still flags (round 206)', () => {
  const result = run(`contract C {
    AggregatorV3Interface internal feed;
    int256 internal s_fallback;
    function price(uint256 amount, bool stale) external view returns (uint256) {
      (, int256 answer,,,) = feed.latestRoundData();
      if (stale) {
        answer = s_fallback;
      }
      return amount / uint256(answer);
    }
  }`);
  assert.equal(result.findings.length, 1);
});

test('oracle-zero-answer: non-Solidity language is skipped (round 206)', () => {
  const result = detect({ content: WRAPPER_SHAPE, language: 'javascript', ...IDS });
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
});

test('oracle-zero-answer: empty content is skipped (round 206)', () => {
  const result = run('   ');
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
});

test('oracle-zero-answer: content over the cap is skipped (round 206)', () => {
  const result = run(`contract C { /* ${'x'.repeat(MAX_CONTENT_CHARS)} */ }`);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
});

test('oracle-zero-answer: batch input scans each record (round 206)', () => {
  const result = detect({
    tool: 'solidity-oracle-zero-answer',
    results: [
      { content: WRAPPER_SHAPE, language: 'solidity', ...IDS },
      { content: corpus('chainlink-vrf/VRFCoordinatorV2_5.sol'), language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
});

test('oracle-zero-answer: non-object input throws DETECTOR_INVALID_INPUT (round 206)', () => {
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});

test('oracle-zero-answer: unchecked block does not crash the analysis (round 209)', () => {
  // Regression: an UncheckedBlock body is a
  // BlockStatement node, not an array; the
  // side-entrance corpus file crashed this detector
  // with "(statements || []) is not iterable".
  const result = run(corpus('damn-vulnerable-defi/side-entrance/SideEntranceLenderPool.sol'));
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('oracle-zero-answer: cross-contract callee does not crash the analysis (round 214)', () => {
  // Regression: resolveCall falls back to same-file
  // functions in other contracts, which have no summary
  // in this contract's analysis; 24 Circle module files
  // crashed with "Cannot read properties of undefined
  // (reading 'dividesByParam')". The callee is treated
  // as an unknown call: no crash, no finding claimed.
  const result = run(`contract Helper {
  function divide(uint256 a, uint256 b) internal pure returns (uint256) { return a / b; }
}
contract Main {
  AggregatorV3Interface feed;
  function price() external view returns (uint256) {
    (, int256 answer,,,) = feed.latestRoundData();
    return divide(1e18, uint256(answer));
  }
}`);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
  assert.deepEqual(result.errors, []);
});
