// Round 183 (G-22) — solidity-vote-gated-action detector tests.
//
// The detector flags an entry function that schedules an
// arbitrary external call behind a governance-votes gate —
// the Selfie shape (Damn Vulnerable DeFi): a flash-loaned
// token balance passes a `getVotes` check on msg.sender,
// the caller queues an action naming any target and
// calldata, and a later execution runs that call with the
// contract's privileges. The confirmed shape is
// SimpleGovernance `queueAction` (gate in the same-file
// helper `_hasEnoughVotes`) + `executeAction` (stored
// arbitrary call from `_actions`).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-vote-gated-action');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function corpus(rel) {
  return fs.readFileSync(path.join(__dirname, '..', 'corpus', rel), 'utf8');
}

// The Selfie-shaped positive fixture: a votes gate in a
// same-file helper, a stored action, and a stored-action
// executor in the same contract.
const SELFIE_SHAPE = `contract SimpleGovernance {
  mapping(uint256 => Action) private actions;
  address public votingToken;
  uint256 private actionCounter;

  function queueAction(address target, uint128 value, bytes calldata data) external returns (uint256 actionId) {
    if (!_hasEnoughVotes(msg.sender)) {
      revert("not enough votes");
    }
    actionId = actionCounter;
    actions[actionId] = Action({target: target, value: value, data: data});
    actionCounter++;
  }

  function executeAction(uint256 actionId) external payable returns (bytes memory) {
    Action storage actionToExecute = actions[actionId];
    return actionToExecute.target.functionCallWithValue(actionToExecute.data, actionToExecute.value);
  }

  function _hasEnoughVotes(address who) private view returns (bool) {
    uint256 balance = IVotes(votingToken).getVotes(who);
    uint256 halfTotalSupply = IVotes(votingToken).totalSupply() / 2;
    return balance > halfTotalSupply;
  }
}`;

test('vote-gated-action: Selfie-shaped queueAction is flagged once, at the gate line (round 183)', () => {
  const result = detect({ content: SELFIE_SHAPE, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.severity, 'high');
  assert.equal(finding.cwe_id, 'CWE-284');
  assert.equal(finding.evidence[0].function, 'queueAction');
  assert.equal(finding.evidence[0].line, 7);
  assert.deepEqual(finding.evidence[0].helperChain, ['_hasEnoughVotes']);
  assert.equal(finding.evidence[0].stateVar, 'actions');
  assert.equal(finding.evidence[0].executor, 'executeAction');
  assert.match(finding.title, /queueAction/);
});

test('vote-gated-action: real SimpleGovernance.sol flags queueAction (round 183)', () => {
  const result = detect({ content: corpus('damn-vulnerable-defi/selfie/SimpleGovernance.sol'), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'queueAction');
});

test('vote-gated-action: real SelfiePool.sol stays silent — no getVotes in the file (round 183)', () => {
  // The pool half of the Selfie pair is cross-file: the flaw
  // spans two files and no per-file detector can see it. The
  // dvd-selfie-pool label stays no-detector.
  const result = detect({ content: corpus('damn-vulnerable-defi/selfie/SelfiePool.sol'), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: direct threshold gate require(getVotes(msg.sender) > 0) is flagged (round 183)', () => {
  const source = `contract Gov {
  mapping(uint256 => Action) private actions;
  address public token;
  function queueAction(address target, uint128 value, bytes calldata data) external returns (uint256) {
    require(IVotes(token).getVotes(msg.sender) > 0, "no votes");
    actions[1] = Action({target: target, value: value, data: data});
    return 1;
  }
  function executeAction(uint256 actionId) external payable returns (bytes memory) {
    Action storage a = actions[actionId];
    return a.target.functionCallWithValue(a.data, a.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'queueAction');
  assert.deepEqual(result.findings[0].evidence[0].helperChain, []);
});

test('vote-gated-action: votes gate under an OR is NOT a gate (round 183)', () => {
  // require(getVotes(...) > 0 || msg.sender == owner): the
  // owner disjunct lets execution proceed without votes, so
  // the votes check is an allow-list half, not a gate — the
  // pattern-08 lesson from the tx.origin detector.
  const source = `contract Gov {
  mapping(uint256 => Action) private actions;
  address public token;
  address public owner;
  function queueAction(address target, uint128 value, bytes calldata data) external returns (uint256) {
    require(IVotes(token).getVotes(msg.sender) > 0 || msg.sender == owner, "no votes");
    actions[1] = Action({target: target, value: value, data: data});
    return 1;
  }
  function executeAction(uint256 actionId) external payable returns (bytes memory) {
    Action storage a = actions[actionId];
    return a.target.functionCallWithValue(a.data, a.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: votes gate on someone else is not flagged (round 183)', () => {
  const source = SELFIE_SHAPE.replace('_hasEnoughVotes(msg.sender)', '_hasEnoughVotes(target)');
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: votes gate with no stored action is not flagged (round 183)', () => {
  const source = `contract Gov {
  address public token;
  function propose(address target, bytes calldata data) external {
    require(IVotes(token).getVotes(msg.sender) > 0, "no votes");
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: stored executor with no votes gate is not flagged (round 183)', () => {
  // A scheduled action executed after a delay is authorized
  // by the schedule — the arbitrary-call detector's
  // documented shape, not this detector's.
  const source = `contract Gov {
  mapping(uint256 => Action) private actions;
  function queueAction(address target, uint128 value, bytes calldata data) external returns (uint256) {
    actions[1] = Action({target: target, value: value, data: data});
    return 1;
  }
  function executeAction(uint256 actionId) external payable returns (bytes memory) {
    Action storage a = actions[actionId];
    return a.target.functionCallWithValue(a.data, a.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: gate and executor linked by different state vars are not flagged (round 183)', () => {
  const source = `contract Gov {
  mapping(uint256 => Action) private actions;
  mapping(uint256 => Action) private otherActions;
  address public token;
  function queueAction(address target, uint128 value, bytes calldata data) external returns (uint256) {
    require(IVotes(token).getVotes(msg.sender) > 0, "no votes");
    otherActions[1] = Action({target: target, value: value, data: data});
    return 1;
  }
  function executeAction(uint256 actionId) external payable returns (bytes memory) {
    Action storage a = actions[actionId];
    return a.target.functionCallWithValue(a.data, a.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: helper that ORs votes with another condition is not a gate (round 183)', () => {
  // _hasVotes returns getVotes(...) > 0 || isAdmin(who): the
  // helper can be true without votes, so its true-returning
  // paths are not all votes-dependent.
  const source = `contract Gov {
  mapping(uint256 => Action) private actions;
  address public token;
  function queueAction(address target, uint128 value, bytes calldata data) external returns (uint256) {
    if (!_hasVotes(msg.sender)) revert("no votes");
    actions[1] = Action({target: target, value: value, data: data});
    return 1;
  }
  function executeAction(uint256 actionId) external payable returns (bytes memory) {
    Action storage a = actions[actionId];
    return a.target.functionCallWithValue(a.data, a.value);
  }
  function _hasVotes(address who) private view returns (bool) {
    return IVotes(token).getVotes(who) > 0 || who == address(0x1);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: require(getVotes(msg.sender) == 0) is not a gate (round 183)', () => {
  // Proceeding requires ZERO votes — an anti-gate.
  const source = `contract Gov {
  mapping(uint256 => Action) private actions;
  address public token;
  function queueAction(address target, uint128 value, bytes calldata data) external returns (uint256) {
    require(IVotes(token).getVotes(msg.sender) == 0, "has votes");
    actions[1] = Action({target: target, value: value, data: data});
    return 1;
  }
  function executeAction(uint256 actionId) external payable returns (bytes memory) {
    Action storage a = actions[actionId];
    return a.target.functionCallWithValue(a.data, a.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: non-Solidity language is skipped (round 183)', () => {
  const result = detect({ content: SELFIE_SHAPE, language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: empty content is skipped (round 183)', () => {
  const result = detect({ content: '  ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: content over the cap is skipped (round 183)', () => {
  const result = detect({ content: ' '.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('vote-gated-action: batch input scans each record (round 183)', () => {
  const result = detect({ tool: 'test', results: [
    { content: SELFIE_SHAPE, language: 'solidity', ...IDS },
    { content: 'contract C { }', language: 'solidity', ...IDS },
  ] });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
});

test('vote-gated-action: non-object input throws DETECTOR_INVALID_INPUT (round 183)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
});
