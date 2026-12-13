// Round 207 — solidity-oracle-staleness-underflow
// detector tests.
//
// The detector flags a Chainlink feed `updatedAt`
// subtracted from `block.timestamp` with no dominating
// not-in-the-future check. Confirmed shape: Chainlink
// VRF v2.5 F4 (`VRFCoordinatorV2_5._getFeedData` computes
// `stalenessSeconds < block.timestamp - timestamp`; a
// future-dated round underflows and panics). The sibling
// wrapper carries the identical subtraction and flags
// too — the same flaw class in the same corpus, pinned
// honestly; the label itself is the coordinator.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-oracle-staleness-underflow');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function corpus(rel) {
  return fs.readFileSync(path.join(__dirname, '..', 'corpus', rel), 'utf8');
}

function run(content) {
  return detect({ content, language: 'solidity', ...IDS });
}

// Coordinator shape (F4): feed read and staleness
// subtraction in one helper, max-age comparison only.
const COORDINATOR_SHAPE = `contract Coordinator {
  AggregatorV3Interface internal feed;
  uint32 internal stalenessSeconds;

  function _getFeedData() private view returns (bool isFeedStale) {
    uint256 timestamp;
    (,,, timestamp,) = feed.latestRoundData();
    isFeedStale = stalenessSeconds > 0 && stalenessSeconds < block.timestamp - timestamp;
    return isFeedStale;
  }
}`;

test('oracle-staleness-underflow: coordinator shape flags the subtraction (round 207)', () => {
  const result = run(COORDINATOR_SHAPE);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.discovery_tool, 'solidity-oracle-staleness-underflow');
  assert.equal(finding.cwe_id, 'CWE-191');
  assert.equal(finding.severity, 'medium');
  assert.deepEqual(finding.evidence[0].sourceFunctions, ['_getFeedData']);
  assert.equal(finding.evidence[0].function, '_getFeedData');
  assert.equal(finding.evidence[0].subtrahend, 'timestamp');
});

test('oracle-staleness-underflow: real VRFCoordinatorV2_5.sol flags F4 at line 622 (round 207)', () => {
  const result = run(corpus('chainlink-vrf/VRFCoordinatorV2_5.sol'));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, '_getFeedData');
  assert.equal(result.findings[0].evidence[0].line, 622);
});

test('oracle-staleness-underflow: real VRFV2PlusWrapper.sol flags the identical sibling subtraction (round 207)', () => {
  const result = run(corpus('chainlink-vrf/VRFV2PlusWrapper.sol'));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, '_getFeedData');
  assert.equal(result.findings[0].evidence[0].line, 675);
});

test('oracle-staleness-underflow: real SubscriptionAPI.sol is silent (round 207)', () => {
  const result = run(corpus('chainlink-vrf/SubscriptionAPI.sol'));
  assert.equal(result.findings.length, 0);
});

// --- guards that sanitize ---------------------------------------------

function guarded(guardLines, subtraction) {
  return `contract Guarded {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    ${guardLines}
    return ${subtraction || 'block.timestamp - updatedAt'};
  }
}`;
}

test('oracle-staleness-underflow: require(updatedAt <= block.timestamp) sanitizes (round 207)', () => {
  assert.equal(run(guarded('require(updatedAt <= block.timestamp, "future");')).findings.length, 0);
});

test('oracle-staleness-underflow: require(block.timestamp >= updatedAt) sanitizes (round 207)', () => {
  assert.equal(run(guarded('require(block.timestamp >= updatedAt, "future");')).findings.length, 0);
});

test('oracle-staleness-underflow: if-revert on future sanitizes (round 207)', () => {
  const src = guarded('if (updatedAt > block.timestamp) { revert Future(); }');
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: subtraction inside the guarded branch is silent (round 207)', () => {
  const src = `contract Branch {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    if (updatedAt <= block.timestamp) {
      return block.timestamp - updatedAt;
    }
    return 0;
  }
}`;
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: short-circuit guard sanitizes the right side (round 207)', () => {
  const src = guarded('', '0')
    .replace('return 0;',
      'require(updatedAt <= block.timestamp && block.timestamp - updatedAt <= 3600, "stale");\n    return block.timestamp - updatedAt;');
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: ternary guard sanitizes the alternate (round 207)', () => {
  const src = guarded('', 'updatedAt > block.timestamp ? 0 : block.timestamp - updatedAt');
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: guard in the feed helper sanitizes the caller (round 207)', () => {
  const src = `contract HelperGuard {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    uint256 updatedAt = _updatedAt();
    return block.timestamp - updatedAt;
  }

  function _updatedAt() private view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    require(updatedAt <= block.timestamp, "future");
    return updatedAt;
  }
}`;
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: guard in the caller sanitizes the subtracting callee (round 207)', () => {
  const src = `contract CallerGuard {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    require(updatedAt <= block.timestamp, "future");
    return _age(updatedAt);
  }

  function _age(uint256 updatedAt) private view returns (uint256) {
    return block.timestamp - updatedAt;
  }
}`;
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: guard in the subtracting callee sanitizes (round 207)', () => {
  const src = `contract CalleeGuard {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    return _age(updatedAt);
  }

  function _age(uint256 updatedAt) private view returns (uint256) {
    require(updatedAt <= block.timestamp, "future");
    return block.timestamp - updatedAt;
  }
}`;
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: bool helper guard sanitizes (round 207)', () => {
  const src = `contract BoolHelper {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    require(_isSane(updatedAt), "future");
    return block.timestamp - updatedAt;
  }

  function _isSane(uint256 updatedAt) private view returns (bool) {
    return updatedAt <= block.timestamp;
  }
}`;
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: revert helper guard sanitizes (round 207)', () => {
  const src = `contract RevertHelper {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    _check(updatedAt);
    return block.timestamp - updatedAt;
  }

  function _check(uint256 updatedAt) private view {
    if (updatedAt > block.timestamp) { revert Future(); }
  }
}`;
  assert.equal(run(src).findings.length, 0);
});

// --- shapes that do NOT sanitize ---------------------------------------

test('oracle-staleness-underflow: maximum-age check alone does not sanitize (round 207)', () => {
  const src = guarded('if (block.timestamp > updatedAt + 3600) { revert Stale(); }');
  assert.equal(run(src).findings.length, 1);
});

test('oracle-staleness-underflow: nonzero check does not sanitize (round 207)', () => {
  assert.equal(run(guarded('require(updatedAt != 0, "zero");')).findings.length, 1);
  assert.equal(run(guarded('require(updatedAt > 0, "zero");')).findings.length, 1);
});

test('oracle-staleness-underflow: guard after the subtraction does not sanitize (round 207)', () => {
  const src = `contract LateGuard {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    uint256 age_ = block.timestamp - updatedAt;
    require(updatedAt <= block.timestamp, "future");
    return age_;
  }
}`;
  assert.equal(run(src).findings.length, 1);
});

test('oracle-staleness-underflow: guard on one branch only does not sanitize the merge (round 207)', () => {
  const src = `contract OneBranch {
  AggregatorV3Interface internal feed;
  bool internal flag;

  function age() external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    if (flag) {
      require(updatedAt <= block.timestamp, "future");
    }
    return block.timestamp - updatedAt;
  }
}`;
  assert.equal(run(src).findings.length, 1);
});

test('oracle-staleness-underflow: subtraction inside the require condition itself flags (round 207)', () => {
  const src = guarded('require(block.timestamp - updatedAt <= 3600, "stale");');
  // The require-condition subtraction and the return
  // subtraction are two sites.
  assert.equal(run(src).findings.length, 2);
});

// --- negative controls: not findings -----------------------------------

test('oracle-staleness-underflow: staleness comparison without subtraction is silent (round 207)', () => {
  const src = guarded('if (block.timestamp > updatedAt + 3600) { revert Stale(); }', '0');
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: own stored timestamp duration is silent (round 207)', () => {
  const src = `contract Duration {
  uint256 internal startTime;

  function elapsed() external view returns (uint256) {
    return block.timestamp - startTime;
  }
}`;
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: constant subtrahend is silent (round 207)', () => {
  const src = `contract Constant {
  function f() external view returns (uint256) {
    return block.timestamp - 3600;
  }
}`;
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: unchecked subtraction does not panic and is silent (round 207)', () => {
  const src = `contract Unchecked {
  AggregatorV3Interface internal feed;

  function isStale() external view returns (bool) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    uint256 age_;
    unchecked {
      age_ = block.timestamp - updatedAt;
    }
    return age_ > 3600;
  }
}`;
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: answer and startedAt elements are not the source (round 207)', () => {
  const src = `contract OtherElements {
  AggregatorV3Interface internal feed;

  function f() external view returns (uint256) {
    (, int256 answer, uint256 startedAt,,) = feed.latestRoundData();
    return block.timestamp - startedAt + uint256(answer);
  }
}`;
  assert.equal(run(src).findings.length, 0);
});

test('oracle-staleness-underflow: reassignment from a clean value sanitizes (round 207)', () => {
  const src = guarded('updatedAt = block.timestamp;');
  assert.equal(run(src).findings.length, 0);
});

// --- propagation shapes --------------------------------------------------

test('oracle-staleness-underflow: helper return flows unchecked into the caller (round 207)', () => {
  const src = `contract HelperReturn {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    uint256 updatedAt = _updatedAt();
    return block.timestamp - updatedAt;
  }

  function _updatedAt() private view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    return updatedAt;
  }
}`;
  const result = run(src);
  assert.equal(result.findings.length, 1);
  assert.deepEqual(result.findings[0].evidence[0].sourceFunctions, ['_updatedAt']);
  assert.equal(result.findings[0].evidence[0].function, 'age');
});

test('oracle-staleness-underflow: unchecked caller into subtracting callee flags once naming the caller (round 207)', () => {
  const src = `contract ViaParam {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    return _age(updatedAt);
  }

  function _age(uint256 updatedAt) private view returns (uint256) {
    return block.timestamp - updatedAt;
  }
}`;
  const result = run(src);
  assert.equal(result.findings.length, 1);
  assert.deepEqual(result.findings[0].evidence[0].viaFunctions, ['age']);
  assert.equal(result.findings[0].evidence[0].function, '_age');
});

test('oracle-staleness-underflow: now passed into a feed-subtracting callee flags (round 207)', () => {
  const src = `contract NowParam {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    return _age(block.timestamp);
  }

  function _age(uint256 now_) private view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    return now_ - updatedAt;
  }
}`;
  const result = run(src);
  assert.equal(result.findings.length, 1);
  assert.deepEqual(result.findings[0].evidence[0].sourceFunctions, ['_age']);
});

test('oracle-staleness-underflow: local now variable is the minuend (round 207)', () => {
  const src = `contract LocalNow {
  AggregatorV3Interface internal feed;

  function age() external view returns (uint256) {
    uint256 now_ = block.timestamp;
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    return now_ - updatedAt;
  }
}`;
  assert.equal(run(src).findings.length, 1);
});

test('oracle-staleness-underflow: constant-shifted updatedAt still flags (round 207)', () => {
  assert.equal(run(guarded('', 'block.timestamp - (updatedAt + 60)')).findings.length, 1);
});

test('oracle-staleness-underflow: getRoundData updatedAt is a source (round 207)', () => {
  const src = `contract GetRound {
  AggregatorV3Interface internal feed;

  function age(uint80 roundId) external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.getRoundData(roundId);
    return block.timestamp - updatedAt;
  }
}`;
  assert.equal(run(src).findings.length, 1);
});

// --- envelope -------------------------------------------------------------

test('oracle-staleness-underflow: batch records and skipped counting (round 207)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: COORDINATOR_SHAPE, language: 'solidity', ...IDS },
      { content: 'not solidity at all {{{', language: 'solidity', ...IDS },
      { content: '', language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
  assert.equal(result.skipped, 2);
});

test('oracle-staleness-underflow: non-object input throws (round 207)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect([1, 2]), /DETECTOR_INVALID_INPUT/);
});

test('oracle-staleness-underflow: oversize content is skipped with a named error (round 207)', () => {
  const result = run('x'.repeat(MAX_CONTENT_CHARS + 1));
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
  assert.match(result.errors[0], /solidity-oracle-staleness-underflow/);
});

test('oracle-staleness-underflow: wrong language is skipped (round 207)', () => {
  const result = detect({ content: COORDINATOR_SHAPE, language: 'javascript', ...IDS });
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 1);
});

test('oracle-staleness-underflow: unchecked block does not crash the analysis (round 209)', () => {
  // Regression: an UncheckedBlock body is a
  // BlockStatement node, not an array; the
  // side-entrance corpus file crashed this detector
  // with "(statements || []) is not iterable".
  const result = run(corpus('damn-vulnerable-defi/side-entrance/SideEntranceLenderPool.sol'));
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('oracle-staleness-underflow: cross-contract callee does not crash the analysis (round 214)', () => {
  // Regression: resolveCall falls back to same-file
  // functions in other contracts, which have no summary
  // in this contract's analysis; 24 Circle module files
  // crashed with "Cannot read properties of undefined
  // (reading 'subtractsParamFromNow')". The callee is
  // treated as an unknown call: no crash, no finding.
  const result = run(`contract Helper {
  function age(uint256 t) internal view returns (uint256) { return block.timestamp - t; }
}
contract Main {
  AggregatorV3Interface feed;
  function check() external view returns (uint256) {
    (,,, uint256 updatedAt,) = feed.latestRoundData();
    return age(updatedAt);
  }
}`);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
  assert.deepEqual(result.errors, []);
});
