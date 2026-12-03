// Round 182 (G-22) — solidity-push-payment-dos detector
// tests.
//
// The detector flags a `.transfer(...)` in an
// unrestricted payable function to a stored address any
// caller can become. The confirmed shape is King:
// `receive()` pays `payable(king).transfer(msg.value)`
// and then sets `king = msg.sender`.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-push-payment-dos');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function corpus(rel) {
  return fs.readFileSync(path.join(__dirname, '..', 'corpus', rel), 'utf8');
}

// The King-shaped positive fixture.
const KING_SHAPE = `contract King {
  address king;
  uint256 public prize;
  address public owner;

  constructor() payable {
    owner = msg.sender;
    king = msg.sender;
    prize = msg.value;
  }

  receive() external payable {
    require(msg.value >= prize || msg.sender == owner);
    payable(king).transfer(msg.value);
    king = msg.sender;
    prize = msg.value;
  }
}`;

test('push-payment-dos: King-shaped receive is flagged once, at the transfer line (round 182)', () => {
  const result = detect({ content: KING_SHAPE, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.cwe_id, 'CWE-400');
  assert.equal(finding.evidence[0].function, 'receive');
  assert.equal(finding.evidence[0].line, 14);
  assert.match(finding.title, /receive/);
});

test('push-payment-dos: real King.sol flags receive (round 182)', () => {
  const result = detect({ content: corpus('ethernaut/king/King.sol'), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'receive');
});

test('push-payment-dos: a recipient assigned in an onlyOwner function stays silent (round 182)', () => {
  const source = `contract Payout {
  address public recipient;
  function setRecipient(address next) external onlyOwner {
    recipient = next;
  }
  function pay() external payable {
    payable(recipient).transfer(msg.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: a recipient assigned only in the constructor stays silent (round 182)', () => {
  const source = `contract Payout {
  address public recipient;
  constructor(address first) payable {
    recipient = first;
  }
  function pay() external payable {
    payable(recipient).transfer(msg.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: a recipient assigned under require(msg.sender == owner) stays silent (round 182)', () => {
  const source = `contract Payout {
  address public recipient;
  address public owner;
  function claim() external payable {
    require(msg.sender == owner);
    recipient = msg.sender;
    payable(recipient).transfer(msg.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: a recipient assigned under a && sender check stays silent (round 182)', () => {
  const source = `contract Payout {
  address public recipient;
  address public owner;
  function claim() external payable {
    require(msg.value > 0 && msg.sender == owner);
    recipient = msg.sender;
    payable(recipient).transfer(msg.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: a recipient assigned under if (msg.sender != owner) revert stays silent (round 182)', () => {
  const source = `contract Payout {
  address public recipient;
  address public owner;
  function claim() external payable {
    if (msg.sender != owner) revert NotOwner();
    recipient = msg.sender;
    payable(recipient).transfer(msg.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: a transfer to msg.sender stays silent (round 182)', () => {
  const source = `contract Refund {
  address public last;
  function deposit() external payable {
    last = msg.sender;
    payable(msg.sender).transfer(msg.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: send instead of transfer stays silent (round 182)', () => {
  const source = `contract King {
  address king;
  uint256 public prize;
  receive() external payable {
    require(msg.value >= prize);
    payable(king).send(msg.value);
    king = msg.sender;
    prize = msg.value;
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: a transfer in a non-payable function stays silent (round 182)', () => {
  const source = `contract Payout {
  address public recipient;
  function claim() external {
    recipient = msg.sender;
  }
  function pay(uint256 amount) external {
    payable(recipient).transfer(amount);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: a transfer in a restricted payable function stays silent (round 182)', () => {
  const source = `contract Payout {
  address public recipient;
  address public owner;
  function claim() external payable {
    recipient = msg.sender;
  }
  function pay() external payable onlyOwner {
    payable(recipient).transfer(msg.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: a recipient assigned under if (msg.sender == owner) revert is still flagged (round 182)', () => {
  const source = `contract Payout {
  address public recipient;
  address public owner;
  function claim() external payable {
    if (msg.sender == owner) revert OwnerCannotClaim();
    recipient = msg.sender;
    payable(recipient).transfer(msg.value);
  }
}`;
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
});

// --- envelope ------------------------------------------------------------

test('push-payment-dos: non-Solidity language is skipped (round 182)', () => {
  const result = detect({ content: 'x.transfer(y)', language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: empty content is skipped (round 182)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: content over the cap is skipped (round 182)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('push-payment-dos: batch input scans each record (round 182)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: KING_SHAPE, language: 'solidity', ...IDS },
      { content: 'contract C { function g(uint256 x) external pure returns (uint256) { return x; } }', language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
});

test('push-payment-dos: non-object input throws DETECTOR_INVALID_INPUT (round 182)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});
