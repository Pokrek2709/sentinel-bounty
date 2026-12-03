// Round 171 (G-20) — solidity-digest-scope detector tests.
//
// The detector flags a signed entry parameter that moves
// value but is NOT bound by the signature digest that
// authorizes the entry. The confirmed shape is relay-r-e1:
// `RelayExecutor.execute` takes a signed request plus a
// solver-supplied `callResolver` address and
// `callResolverData` payload, and
// `_executeAndWithdrawRequestDigest` binds twelve request
// fields but neither the resolver address nor its payload.
// CWE-347 (Improper Verification of Cryptographic
// Signature).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-digest-scope');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

const REQUEST_STRUCT = `
  struct Request {
    uint256 inChainId;
    address inCurrency;
    uint256 outAmountMinimum;
    address orderAddress;
    uint256 nonce;
    uint256 deadline;
  }`;

// The Relay-shaped positive fixture: the digest binds
// six request fields (inChainId, inCurrency,
// outAmountMinimum, orderAddress, nonce, deadline) and
// the entry consumes callResolver + callResolverData
// through _runCalls, whose body moves funds with both.
function relayShapeFixture(digestBody, validatorBody, entryBody) {
  return `contract Vault {
  bytes32 private constant REQ_TYPEHASH = keccak256("Request(uint256 inChainId,address inCurrency,uint256 outAmountMinimum,address orderAddress,uint256 nonce,uint256 deadline)");
  address public token;
${REQUEST_STRUCT}
  event Executed(address resolver, bytes data);

  function execute(Request calldata request, address callResolver, bytes calldata callResolverData, address oracle, bytes calldata signature) external {
${entryBody}
  }

  function _validateRequest(Request calldata request, address oracle, bytes calldata signature) internal {
${validatorBody}
  }

  function _runCalls(address callResolver, bytes calldata callResolverData, Request calldata request) internal {
    token.transfer(callResolver, 1);
    IResolver(callResolver).execute(request, callResolverData);
  }

  function _requestDigest(Request calldata request) internal view returns (bytes32) {
${digestBody}
  }
}`;
}

const POSITIVE_DIGEST = `    return keccak256(abi.encode(REQ_TYPEHASH, request.inChainId, request.inCurrency, request.outAmountMinimum, request.orderAddress, request.nonce, request.deadline));`;

const POSITIVE_VALIDATOR = `    bytes32 digest = _requestDigest(request);
    require(block.timestamp <= request.deadline);
    if (!oracle.isValidSignatureNow(digest, signature)) {
      revert InvalidSignature();
    }`;

const POSITIVE_ENTRY = `    _validateRequest(request, oracle, signature);
    _runCalls(callResolver, callResolverData, request);`;

function positiveFixture() {
  return relayShapeFixture(POSITIVE_DIGEST, POSITIVE_VALIDATOR, POSITIVE_ENTRY);
}

function run(source) {
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  return result;
}

function helperLine(source) {
  const line = source.split('\n').findIndex((text) => text.includes('function _requestDigest'));
  assert.notEqual(line, -1, 'fixture must define _requestDigest');
  return line + 1;
}

// --- positives -----------------------------------------------------------

test('digest-scope: Relay-shaped digest missing resolver and payload is flagged twice, at the helper line (round 171)', () => {
  const source = positiveFixture();
  const result = run(source);
  assert.equal(result.findings.length, 2);
  const params = result.findings.map((f) => f.evidence[0].unboundParameter).sort();
  assert.deepEqual(params, ['callResolver', 'callResolverData']);
  for (const f of result.findings) {
    assert.equal(f.discovery_tool, 'solidity-digest-scope');
    assert.equal(f.cwe_id, 'CWE-347');
    assert.equal(f.vulnerability_type, 'digest scope');
    assert.equal(f.severity, 'high');
    assert.match(f.title, /_requestDigest/);
    assert.equal(f.evidence[0].kind, 'unbound-digest-parameter');
    assert.equal(f.evidence[0].function, '_requestDigest');
    assert.equal(f.evidence[0].line, helperLine(source));
    assert.equal(f.evidence[0].validator, '_validateRequest');
    assert.equal(f.evidence[0].entry, 'execute');
    assert.deepEqual(f.evidence[0].boundFields, [
      'inChainId', 'inCurrency', 'outAmountMinimum', 'orderAddress', 'nonce', 'deadline',
    ]);
    assert.match(f.finding_id, /^solidity-digest-scope-[0-9a-f]{16}$/);
  }
  const resolver = result.findings.find((f) => f.evidence[0].unboundParameter === 'callResolver');
  assert.match(resolver.evidence[0].consumingSite, /_runCalls/);
  assert.match(resolver.evidence[0].consumingSite, /transfer/);
  const payload = result.findings.find((f) => f.evidence[0].unboundParameter === 'callResolverData');
  assert.match(payload.evidence[0].consumingSite, /_runCalls/);
  assert.match(payload.evidence[0].consumingSite, /execute/);
});

test('digest-scope: ecrecover validator with a compared recovery is flagged the same way (round 171)', () => {
  const source = `contract Vault {
  bytes32 private constant REQ_TYPEHASH = keccak256("Request(uint256 inChainId,address inCurrency,uint256 outAmountMinimum,address orderAddress,uint256 nonce,uint256 deadline)");
  address public token;
${REQUEST_STRUCT}
  function execute(Request calldata request, address callResolver, bytes calldata callResolverData, uint8 v, bytes32 r, bytes32 s) external {
    _validateRequest(request, v, r, s);
    _runCalls(callResolver, callResolverData, request);
  }
  function _validateRequest(Request calldata request, uint8 v, bytes32 r, bytes32 s) internal {
    bytes32 digest = _requestDigest(request);
    address signer = ecrecover(digest, v, r, s);
    require(signer == request.orderAddress);
  }
  function _runCalls(address callResolver, bytes calldata callResolverData, Request calldata request) internal {
    token.transfer(callResolver, 1);
    IResolver(callResolver).execute(request, callResolverData);
  }
  function _requestDigest(Request calldata request) internal view returns (bytes32) {
${POSITIVE_DIGEST}
  }
}`;
  const result = run(source);
  assert.equal(result.findings.length, 2);
  assert.deepEqual(
    result.findings.map((f) => f.evidence[0].unboundParameter).sort(),
    ['callResolver', 'callResolverData'],
  );
});

test('digest-scope: relay-r-e1 flags callResolver and callResolverData at line 364 (round 171)', () => {
  const content = fs.readFileSync(
    path.join(__dirname, '..', 'corpus', 'relay', 'r-e1', 'RelayExecutor.sol'),
    'utf8',
  );
  const result = run(content);
  assert.equal(result.findings.length, 2);
  assert.deepEqual(
    result.findings.map((f) => f.evidence[0].unboundParameter).sort(),
    ['callResolver', 'callResolverData'],
  );
  for (const f of result.findings) {
    assert.equal(f.evidence[0].function, '_executeAndWithdrawRequestDigest');
    assert.equal(f.evidence[0].line, 364);
    assert.match(f.title, /_executeAndWithdrawRequestDigest/);
    assert.deepEqual(f.evidence[0].boundFields, [
      'inChainId', 'inCurrency', 'outChainId', 'outCurrency', 'outAmountMinimum',
      'depository', 'orderAddress', 'receiver', 'data', 'fees', 'nonce', 'deadline',
    ]);
  }
});

// --- negatives -----------------------------------------------------------

test('digest-scope: resolver and payload bound in the digest (nested shapes, helper parameter renamed) stay silent (round 171)', () => {
  const source = relayShapeFixture(
    `    return keccak256(abi.encode(REQ_TYPEHASH, req.inChainId, req.inCurrency, req.outAmountMinimum, req.orderAddress, req.nonce, req.deadline, req.callResolver, keccak256(req.callResolverData)));`,
    POSITIVE_VALIDATOR,
    POSITIVE_ENTRY,
  ).replace(
    'function _requestDigest(Request calldata request)',
    'function _requestDigest(Request calldata req)',
  );
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('digest-scope: digest helper with no signature verification anywhere stays silent (round 171)', () => {
  const source = relayShapeFixture(
    POSITIVE_DIGEST,
    `    bytes32 digest = _requestDigest(request);
    require(block.timestamp <= request.deadline);
    require(digest != bytes32(0));`,
    POSITIVE_ENTRY,
  );
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('digest-scope: consumed parameters used only in an event emit stay silent (round 171)', () => {
  const source = relayShapeFixture(
    POSITIVE_DIGEST,
    POSITIVE_VALIDATOR,
    `    _validateRequest(request, oracle, signature);
    emit Executed(callResolver, callResolverData);`,
  );
  const result = run(source);
  assert.equal(result.findings.length, 0);
});

test('digest-scope: request, oracle, and signature parameters are never flagged as unbound (round 171)', () => {
  // The positive fixture's request is bound field by
  // field and oracle/signature are validator inputs, so
  // the only findings are the two resolver parameters —
  // this pins that the exclusion list holds, not just
  // that something is flagged.
  const source = positiveFixture();
  const result = run(source);
  const params = result.findings.map((f) => f.evidence[0].unboundParameter);
  assert.ok(!params.includes('request'));
  assert.ok(!params.includes('oracle'));
  assert.ok(!params.includes('signature'));
});

test('digest-scope: digest helper inside a comment is not flagged (round 171)', () => {
  const result = run(`contract C {
  // function _requestDigest(Request calldata request) internal view returns (bytes32) {
  //   return keccak256(abi.encode(REQ_TYPEHASH, request.inChainId));
  // }
  function f(address x) external pure returns (address) {
    return x;
  }
}`);
  assert.equal(result.findings.length, 0);
});

// --- envelope ------------------------------------------------------------

test('digest-scope: non-Solidity language is skipped (round 171)', () => {
  const result = detect({ content: 'keccak256(abi.encode(x))', language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('digest-scope: empty content is skipped (round 171)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('digest-scope: content over the cap is skipped (round 171)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('digest-scope: batch input scans each record (round 171)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: positiveFixture(), language: 'solidity', ...IDS },
      { content: 'contract C { function g(uint256 x) external pure returns (uint256) { return x; } }', language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 2);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
});

test('digest-scope: non-object input throws DETECTOR_INVALID_INPUT (round 171)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});
