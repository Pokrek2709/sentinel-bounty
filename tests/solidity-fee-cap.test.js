// Round 172 (G-21) — solidity-fee-cap detector tests.
//
// The detector flags a fee field copied without an upper
// bound into a payload that a signed entry returns for
// signing. The confirmed shape is relay-b-01:
// `LighterVmPayloadBuilder.buildPayload` calls
// `_buildTransferPayload`, which decodes `params.data`
// into `LighterTransferInput` (carrying `usdcFee`),
// builds a `LighterTransferRequest` struct literal with
// `usdcFee: input.usdcFee` copied verbatim, and returns
// `abi.encode(LighterPayload({ ... parameters:
// abi.encode(request) }))`; `hashesToSign` signs that
// payload via EIP-191. CWE-770 (Allocation of Resources
// Without Limits or Throttling).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-fee-cap');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

// The Relay-shaped positive fixture: the builder decodes
// `data` into `input` (carrying `usdcFee`), builds a
// `Request` struct literal with `usdcFee: input.usdcFee`
// copied verbatim, and returns the encoded payload;
// `hashesToSign` signs it via EIP-191. `amount` passes
// through `_toUint64`, whose body holds a max check.
function relayShapeFixture(entryName, builderBody, signingBody) {
  return `contract Builder {
  function ${entryName}(bytes calldata data, uint256 amount) external returns (bytes memory payload) {
    return _buildTransfer(data, amount);
  }

${signingBody}

  function _buildTransfer(bytes calldata data, uint256 amount) internal returns (bytes memory payload) {
${builderBody}
  }

  function _toUint64(uint256 value) internal pure returns (uint64 decoded) {
    if (value > type(uint64).max) {
      revert ValueExceedsUint64(value);
    }
    return uint64(value);
  }
}`;
}

const POSITIVE_SIGNING = `  function hashesToSign(bytes calldata payload) external pure returns (bytes32 hash) {
    hash = MessageHashUtils.toEthSignedMessageHash(payload);
  }`;

const POSITIVE_BUILDER = `    Input memory input = abi.decode(data, (Input));
    Request memory request = Request({
      nonce: input.nonce,
      amount: _toUint64(amount),
      usdcFee: input.usdcFee
    });
    return abi.encode(Payload({ actionType: 0, parameters: abi.encode(request) }));`;

function positiveFixture(entryName) {
  return relayShapeFixture(entryName || 'build', POSITIVE_BUILDER, POSITIVE_SIGNING);
}

function run(source) {
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  return result;
}

function literalLine(source) {
  const line = source.split('\n').findIndex((text) => text.includes('Request({'));
  assert.notEqual(line, -1, 'fixture must define the Request struct literal');
  return line + 1;
}

// --- positives -----------------------------------------------------------

test('fee-cap: Relay-shaped builder copying usdcFee verbatim is flagged once, at the literal line (round 172)', () => {
  const source = positiveFixture('build');
  const result = run(source);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.discovery_tool, 'solidity-fee-cap');
  assert.equal(finding.cwe_id, 'CWE-770');
  assert.equal(finding.vulnerability_type, 'unbounded fee');
  assert.equal(finding.severity, 'high');
  assert.match(finding.title, /_buildTransfer/);
  assert.equal(finding.evidence[0].kind, 'unbounded-fee-field');
  assert.equal(finding.evidence[0].function, '_buildTransfer');
  assert.equal(finding.evidence[0].line, literalLine(source));
  assert.equal(finding.evidence[0].entry, 'build');
  assert.equal(finding.evidence[0].builder, '_buildTransfer');
  assert.equal(finding.evidence[0].feeField, 'usdcFee');
  assert.equal(finding.evidence[0].feeSource, 'input.usdcFee');
  assert.equal(finding.evidence[0].signingFunction, 'hashesToSign');
  assert.match(finding.finding_id, /^solidity-fee-cap-[0-9a-f]{16}$/);
  // The width-checked amount is not a finding.
  assert.ok(!result.findings.some((f) => f.evidence[0].feeField === 'amount'));
});

test('fee-cap: finding text names the signed entry buildPayload (round 172)', () => {
  const source = positiveFixture('buildPayload');
  const result = run(source);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].entry, 'buildPayload');
  assert.match(finding.title, /buildPayload/);
  assert.match(finding.description, /buildPayload/);
  assert.match(finding.proof_of_concept, /buildPayload/);
});

test('fee-cap: relay-b-01 flags usdcFee from input.usdcFee at line 283, not amount (round 172)', () => {
  const content = fs.readFileSync(
    path.join(__dirname, '..', 'corpus', 'relay', 'b-01', 'LighterVmPayloadBuilder.sol'),
    'utf8',
  );
  const result = run(content);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].function, '_buildTransferPayload');
  assert.equal(finding.evidence[0].line, 283);
  assert.equal(finding.evidence[0].entry, 'buildPayload');
  assert.equal(finding.evidence[0].builder, '_buildTransferPayload');
  assert.equal(finding.evidence[0].feeField, 'usdcFee');
  assert.equal(finding.evidence[0].feeSource, 'input.usdcFee');
  assert.equal(finding.evidence[0].signingFunction, 'hashesToSign');
  assert.match(finding.title, /buildPayload/);
  assert.match(finding.description, /buildPayload/);
  assert.ok(!result.findings.some((f) => f.evidence[0].feeField === 'amount'));
});

// --- negatives -----------------------------------------------------------

test('fee-cap: fee bound by require(fee <= cap) stays silent (round 172)', () => {
  const source = relayShapeFixture('buildPayload',
    `    Input memory input = abi.decode(data, (Input));
    require(input.usdcFee <= 1000);
    Request memory request = Request({
      nonce: input.nonce,
      amount: _toUint64(amount),
      usdcFee: input.usdcFee
    });
    return abi.encode(Payload({ actionType: 0, parameters: abi.encode(request) }));`,
    POSITIVE_SIGNING);
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('fee-cap: fee bound through a helper width check stays silent (round 172)', () => {
  const source = relayShapeFixture('buildPayload',
    `    Input memory input = abi.decode(data, (Input));
    Request memory request = Request({
      nonce: input.nonce,
      amount: _toUint64(amount),
      usdcFee: _toUint64(input.usdcFee)
    });
    return abi.encode(Payload({ actionType: 0, parameters: abi.encode(request) }));`,
    POSITIVE_SIGNING);
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('fee-cap: a builder with no fee field stays silent (round 172)', () => {
  const source = relayShapeFixture('buildPayload',
    `    Input memory input = abi.decode(data, (Input));
    Request memory request = Request({
      nonce: input.nonce,
      amount: _toUint64(amount)
    });
    return abi.encode(Payload({ actionType: 0, parameters: abi.encode(request) }));`,
    POSITIVE_SIGNING);
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('fee-cap: an unbounded numeric field that is not fee-named stays silent (round 172)', () => {
  const source = relayShapeFixture('buildPayload',
    `    Input memory input = abi.decode(data, (Input));
    Request memory request = Request({
      nonce: input.nonce,
      amount: input.amount,
      usdcFee: 0
    });
    return abi.encode(Payload({ actionType: 0, parameters: abi.encode(request) }));`,
    POSITIVE_SIGNING);
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('fee-cap: a builder with no signing surface anywhere stays silent (round 172)', () => {
  const source = relayShapeFixture('buildPayload', POSITIVE_BUILDER, '');
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

// --- envelope ------------------------------------------------------------

test('fee-cap: non-Solidity language is skipped (round 172)', () => {
  const result = detect({ content: 'abi.encode(x)', language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('fee-cap: empty content is skipped (round 172)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('fee-cap: content over the cap is skipped (round 172)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('fee-cap: batch input scans each record (round 172)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: positiveFixture('buildPayload'), language: 'solidity', ...IDS },
      { content: 'contract C { function g(uint256 x) external pure returns (uint256) { return x; } }', language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
});

test('fee-cap: non-object input throws DETECTOR_INVALID_INPUT (round 172)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});
