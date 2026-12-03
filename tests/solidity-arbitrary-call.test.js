// Round 182 (G-22) — solidity-arbitrary-call detector tests.
//
// The detector flags an external call in an unguarded
// entry function whose target and calldata are both
// caller-chosen. The confirmed shapes are Truster
// (`target.functionCall(data)` in an unguarded
// `flashLoan`) and ClimberTimelock
// (`targets[i].functionCallWithValue(dataElements[i],
// values[i])` in an unguarded `execute`).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-arbitrary-call');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function corpus(rel) {
  return fs.readFileSync(path.join(__dirname, '..', 'corpus', rel), 'utf8');
}

// The Truster-shaped positive fixture: `flashLoan` takes
// `target` and `data` as parameters and calls
// `target.functionCall(data)` with no access control —
// `nonReentrant` is not a guard.
const TRUSTER_SHAPE = `contract TrusterLenderPool {
  function flashLoan(uint256 amount, address borrower, address target, bytes calldata data)
    external
    returns (bool)
  {
    token.transfer(borrower, amount);
    target.functionCall(data);
    return true;
  }
}`;

// The ClimberTimelock-shaped positive fixture: `execute`
// forwards caller-supplied arrays, indexed, with no
// access control.
const CLIMBER_SHAPE = `contract ClimberTimelock {
  function execute(address[] calldata targets, uint256[] calldata values, bytes[] calldata dataElements, bytes32 salt)
    external
    payable
  {
    for (uint8 i = 0; i < targets.length; ++i) {
      targets[i].functionCallWithValue(dataElements[i], values[i]);
    }
  }
}`;

test('arbitrary-call: Truster-shaped flashLoan is flagged once, at the call line (round 182)', () => {
  const result = detect({ content: TRUSTER_SHAPE, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-470');
  assert.equal(finding.evidence[0].function, 'flashLoan');
  assert.equal(finding.evidence[0].line, 7);
  assert.match(finding.title, /flashLoan/);
});

test('arbitrary-call: Climber-shaped execute is flagged once (round 182)', () => {
  const result = detect({ content: CLIMBER_SHAPE, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'execute');
  assert.equal(result.findings[0].evidence[0].line, 7);
});

test('arbitrary-call: real TrusterLenderPool.sol flags flashLoan (round 182)', () => {
  const result = detect({ content: corpus('damn-vulnerable-defi/truster/TrusterLenderPool.sol'), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'flashLoan');
});

test('arbitrary-call: real ClimberTimelock.sol flags execute (round 182)', () => {
  const result = detect({ content: corpus('damn-vulnerable-defi/climber/ClimberTimelock.sol'), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'execute');
});

test('arbitrary-call: an onlyOwner arbitrary call stays silent (round 182)', () => {
  const source = `contract Executor {
  function execute(address target, bytes memory data) external onlyOwner {
    target.functionCall(data);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: a require sender check stays silent (round 182)', () => {
  const source = `contract Executor {
  function execute(address target, bytes memory data) external {
    require(msg.sender == owner, "not owner");
    target.functionCall(data);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: storage-sourced target and data stay silent (round 182)', () => {
  const source = `contract Governance {
  mapping(uint256 => Action) private actions;
  function executeAction(uint256 actionId) external payable returns (bytes memory) {
    Action storage actionToExecute = actions[actionId];
    return actionToExecute.target.functionCallWithValue(actionToExecute.data, actionToExecute.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: real SimpleGovernance.sol stays silent (round 182)', () => {
  const result = detect({ content: corpus('damn-vulnerable-defi/selfie/SimpleGovernance.sol'), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: a call to address(this) stays silent (round 182)', () => {
  const source = `contract Multicall {
  function multicall(bytes[] calldata data) external returns (bytes[] memory results) {
    results = new bytes[](data.length);
    for (uint256 i = 0; i < data.length; i++) {
      (bool success, bytes memory result) = address(this).delegatecall(data[i]);
      require(success);
      results[i] = result;
    }
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: literal calldata stays silent (round 182)', () => {
  const source = `contract Forwarder {
  function forward(address target) external {
    target.call{value: 1 ether}("");
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: parameter target with storage data stays silent (round 182)', () => {
  const source = `contract Caller {
  bytes private storedData;
  function callTarget(address target) external {
    target.functionCall(storedData);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: an internal function with an arbitrary call stays silent (round 182)', () => {
  const source = `contract Caller {
  function run(address target, bytes memory data) external {
    _call(target, data);
  }
  function _call(address target, bytes memory data) internal {
    target.functionCall(data);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: a local derived from a parameter target is flagged (round 182)', () => {
  const source = `contract Caller {
  function run(address target, bytes memory data) external {
    address t = target;
    t.functionCall(data);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
});

test('arbitrary-call: a local loaded from a storage mapping is not derived (round 182)', () => {
  const source = `contract Caller {
  mapping(uint256 => address) private targets;
  function run(uint256 id, bytes memory data) external {
    address t = targets[id];
    t.functionCall(data);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

// --- envelope ------------------------------------------------------------

test('arbitrary-call: non-Solidity language is skipped (round 182)', () => {
  const result = detect({ content: 'target.functionCall(data)', language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: empty content is skipped (round 182)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: content over the cap is skipped (round 182)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('arbitrary-call: batch input scans each record (round 182)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: TRUSTER_SHAPE, language: 'solidity', ...IDS },
      { content: 'contract C { function g(uint256 x) external pure returns (uint256) { return x; } }', language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
});

test('arbitrary-call: non-object input throws DETECTOR_INVALID_INPUT (round 182)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});
