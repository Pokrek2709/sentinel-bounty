// Round 205 — solidity-missing-code-check detector tests.
//
// The detector flags a callback/consumer address accepted
// and stored without a code check where fulfillment
// reverts for an address with no code. Confirmed shapes:
// Chainlink VRF v2.5 F1 (`SubscriptionAPI.addConsumer`,
// consumer-registry shape) and F2 (`VRFV2PlusWrapper`
// onTokenTransfer/requestRandomWordsInNative, stored
// callback target called through `_callWithExactGas`).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-missing-code-check');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function corpus(rel) {
  return fs.readFileSync(path.join(__dirname, '..', 'corpus', rel), 'utf8');
}

function run(content) {
  return detect({ content, language: 'solidity', ...IDS });
}

// Stored-callback-target shape (F2): payer stored as
// callbackAddress, fulfillment calls it through an
// extcodesize-reverting helper.
const WRAPPER_SHAPE = `contract Wrapper {
  struct Callback { address callbackAddress; uint32 callbackGasLimit; }
  mapping(uint256 => Callback) internal s_callbacks;

  function onTokenTransfer(address _sender, uint256 _amount, bytes calldata _data) external {
    uint256 requestId = _amount;
    s_callbacks[requestId] = Callback({callbackAddress: _sender, callbackGasLimit: 100000});
  }

  function requestInNative(uint32 _callbackGasLimit) external payable returns (uint256 requestId) {
    requestId = 1;
    s_callbacks[requestId] = Callback({callbackAddress: msg.sender, callbackGasLimit: _callbackGasLimit});
  }

  function fulfill(uint256 _requestId, bytes memory resp) internal {
    Callback memory callback = s_callbacks[_requestId];
    address callbackAddress = callback.callbackAddress;
    bool success = _callWithExactGas(callback.callbackGasLimit, callbackAddress, resp);
    require(success, "fulfill failed");
  }

  function _callWithExactGas(uint256 gasAmount, address target, bytes memory data) private returns (bool success) {
    assembly {
      if iszero(extcodesize(target)) { revert(0, 0) }
      success := call(gasAmount, target, 0, add(data, 0x20), mload(data), 0, 0)
    }
    return success;
  }
}`;

// Consumer-registry shape (F1): push + active flag,
// callback semantics in the names and the pending count.
const REGISTRY_SHAPE = `contract Subscriptions {
  struct ConsumerConfig { bool active; uint64 nonce; uint64 pendingReqCount; }
  struct SubscriptionConfig { address owner; address[] consumers; }
  mapping(address => mapping(uint256 => ConsumerConfig)) internal s_consumers;
  mapping(uint256 => SubscriptionConfig) internal s_subscriptionConfigs;

  function addConsumer(uint256 subId, address consumer) external onlySubOwner(subId) {
    ConsumerConfig storage consumerConfig = s_consumers[consumer][subId];
    if (consumerConfig.active) { return; }
    address[] storage consumers = s_subscriptionConfigs[subId].consumers;
    consumerConfig.active = true;
    consumers.push(consumer);
  }
}`;

test('missing-code-check: wrapper shape flags one finding naming both entries (round 205)', () => {
  const result = run(WRAPPER_SHAPE);
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.discovery_tool, 'solidity-missing-code-check');
  assert.equal(finding.cwe_id, 'CWE-754');
  assert.deepEqual(finding.evidence[0].entries, ['onTokenTransfer', 'requestInNative']);
  assert.equal(finding.evidence[0].shape, 'stored-callback-target');
  assert.equal(finding.evidence[0].useFunction, 'fulfill');
});

test('missing-code-check: registry shape flags addConsumer (round 205)', () => {
  const result = run(REGISTRY_SHAPE);
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].shape, 'consumer-registry');
  assert.equal(result.findings[0].evidence[0].function, 'addConsumer');
});

test('missing-code-check: real SubscriptionAPI.sol flags addConsumer — F1 (round 205)', () => {
  const result = run(corpus('chainlink-vrf/SubscriptionAPI.sol'));
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'addConsumer');
});

test('missing-code-check: real VRFV2PlusWrapper.sol flags the F2 entries (round 205)', () => {
  const result = run(corpus('chainlink-vrf/VRFV2PlusWrapper.sol'));
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.deepEqual(
    result.findings[0].evidence[0].entries,
    ['onTokenTransfer', 'requestRandomWordsInNative'],
  );
});

test('missing-code-check: real VRFCoordinatorV2_5.sol stays silent — commitment hash, no stored slot (round 205)', () => {
  const result = run(corpus('chainlink-vrf/VRFCoordinatorV2_5.sol'));
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

// --- code-check controls: registration WITH a check ---

function wrapperWithCheck(checkLine) {
  return WRAPPER_SHAPE.replace(
    'uint256 requestId = _amount;',
    `${checkLine}\n    uint256 requestId = _amount;`,
  ).replace(
    'requestId = 1;',
    `${checkLine.replaceAll('_sender', 'msg.sender')}\n    requestId = 1;`,
  );
}

test('missing-code-check: require(_sender.code.length > 0) suppresses (round 205)', () => {
  const result = run(wrapperWithCheck('require(_sender.code.length > 0, "no code");'));
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: require(isContract(_sender)) suppresses (round 205)', () => {
  const result = run(wrapperWithCheck('require(isContract(_sender), "no code");'));
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: require(Address.isContract(_sender)) suppresses (round 205)', () => {
  const result = run(wrapperWithCheck('require(Address.isContract(_sender), "no code");'));
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: if (_sender.code.length == 0) revert suppresses (round 205)', () => {
  const result = run(wrapperWithCheck('if (_sender.code.length == 0) { revert("no code"); }'));
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: assembly extcodesize guard suppresses (round 205)', () => {
  const result = run(wrapperWithCheck(
    'assembly { if iszero(extcodesize(_sender)) { revert(0, 0) } }',
  ));
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: internal helper code check suppresses (round 205)', () => {
  const source = WRAPPER_SHAPE
    .replace('uint256 requestId = _amount;', '_requireContract(_sender);\n    uint256 requestId = _amount;')
    .replace('requestId = 1;', '_requireContract(msg.sender);\n    requestId = 1;')
    .replace(
      'function _callWithExactGas',
      `function _requireContract(address who) internal view {
    require(who.code.length > 0, "no code");
  }

  function _callWithExactGas`,
    );
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: modifier code check suppresses the registry shape (round 205)', () => {
  const source = REGISTRY_SHAPE
    .replace('external onlySubOwner(subId)', 'external onlySubOwner(subId) onlyContract(consumer)')
    .replace(
      'function addConsumer',
      `modifier onlyContract(address who) {
    require(who.code.length > 0, "no code");
    _;
  }

  function addConsumer`,
    );
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: registry with require(consumer.code.length > 0) suppresses (round 205)', () => {
  const source = REGISTRY_SHAPE.replace(
    'ConsumerConfig storage consumerConfig',
    'require(consumer.code.length > 0, "no code");\n    ConsumerConfig storage consumerConfig',
  );
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: inverted check require(code.length == 0) does NOT suppress (round 205)', () => {
  const source = REGISTRY_SHAPE.replace(
    'ConsumerConfig storage consumerConfig',
    'require(consumer.code.length == 0, "eoa only");\n    ConsumerConfig storage consumerConfig',
  );
  const result = run(source);
  assert.equal(result.findings.length, 1);
});

// --- negative controls: no callback evidence ---

test('missing-code-check: whitelist registration stays silent (round 205)', () => {
  const source = `contract Gate {
  mapping(address => bool) public whitelisted;
  address[] public users;

  function addToWhitelist(address user) external onlyOwner {
    whitelisted[user] = true;
    users.push(user);
  }
}`;
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: non-owner whitelist-shaped registration without callback semantics stays silent (round 205)', () => {
  const source = `contract Gate {
  struct MemberConfig { bool active; uint64 nonce; }
  mapping(address => MemberConfig) internal s_members;
  address[] internal s_memberList;

  function addMember(address member) external {
    MemberConfig storage config = s_members[member];
    config.active = true;
    s_memberList.push(member);
  }
}`;
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: owner-only consumer registration stays silent (round 205)', () => {
  const source = REGISTRY_SHAPE.replace('onlySubOwner(subId)', 'onlyOwner');
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: stored payout recipient that only receives transfers stays silent (round 205)', () => {
  const source = `contract Payouts {
  mapping(uint256 => address) internal s_recipients;

  function registerRecipient(uint256 id, address recipient) external {
    s_recipients[id] = recipient;
  }

  function pay(uint256 id) external {
    address recipient = s_recipients[id];
    payable(recipient).transfer(1 ether);
  }
}`;
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: stored target called with plain .call stays silent — succeeds on an EOA (round 205)', () => {
  const source = `contract Notifier {
  mapping(uint256 => address) internal s_targets;

  function register(uint256 id, address target) external {
    s_targets[id] = target;
  }

  function notify(uint256 id, bytes memory data) external {
    address target = s_targets[id];
    (bool ok, ) = target.call(data);
    require(ok, "call failed");
  }
}`;
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: stored callback never called back stays silent (round 205)', () => {
  const source = `contract Book {
  struct Entry { address callbackAddress; }
  mapping(uint256 => Entry) internal s_entries;

  function register(uint256 id, address callbackAddress) external {
    s_entries[id] = Entry({callbackAddress: callbackAddress});
  }

  function lookup(uint256 id) external view returns (address) {
    return s_entries[id].callbackAddress;
  }
}`;
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: extcodesize helper called with a non-stored address stays silent (round 205)', () => {
  const source = `contract Caller {
  function poke(address target, bytes memory data) external {
    bool success = _callWithExactGas(100000, target, data);
    require(success, "failed");
  }

  function _callWithExactGas(uint256 gasAmount, address target, bytes memory data) private returns (bool success) {
    assembly {
      if iszero(extcodesize(target)) { revert(0, 0) }
      success := call(gasAmount, target, 0, add(data, 0x20), mload(data), 0, 0)
    }
    return success;
  }
}`;
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

// --- envelope ---

test('missing-code-check: non-Solidity language is skipped (round 205)', () => {
  const result = detect({ content: WRAPPER_SHAPE, language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: empty content is skipped (round 205)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: content over the cap is skipped (round 205)', () => {
  const result = detect({
    content: `contract C { ${'// x'.repeat(MAX_CONTENT_CHARS)} }`,
    language: 'solidity',
    ...IDS,
  });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('missing-code-check: batch input scans each record (round 205)', () => {
  const result = detect({
    tool: 'solidity-missing-code-check',
    results: [
      { content: REGISTRY_SHAPE, language: 'solidity', ...IDS },
      { content: 'contract Empty {}', language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
});

test('missing-code-check: non-object input throws DETECTOR_INVALID_INPUT (round 205)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
});
