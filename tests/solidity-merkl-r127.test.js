// Round 128 — regression tests over the real Merkl
// sources fetched in round 127 (the first real fetch).
// The fixtures are byte-identical to the fetched files
// in ~/workspace/sentinel-bounty/r127-fetched/ (their
// git blob SHA-256 was verified against the GitHub
// contents API in round 127). Before round 128,
// DistributionCreator SKIPPED on all 10 Solidity
// detectors (one benign inline-assembly `mstore`), and
// Distributor carried 11 access-control findings that
// manual review showed were false positives on
// delegated guards.
//
// Expected counts after round 128 are the round-127
// manual-review verdicts, now produced by the
// detectors themselves: DistributionCreator —
// access-control 2 (initialize, acceptConditions: both
// genuine candidates — anyone-can-initialize-once, and
// a public-by-design self-service accept), tx-origin 2
// (the documented `hasSigned` OR-allowlist, reviewed
// benign in round 127), everything else 0. Distributor
// — access-control 2 (initialize, disputeTree:
// permissionless by design with a collateral deposit),
// tx-origin 1 (_claim: the OR-allowlist clause, reviewed
// benign), everything else 0. Rounding was 1 here
// (_revokeTree: the intentional floor-to-epoch, reviewed
// benign) until round 144, when the emit-only narrowing
// suppressed it: the truncated value flows only into the
// `TreeUpdated` event, never into state or funds (see
// docs/fp-regression-corpus-v1.md, pattern 07).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const DETECTORS = [
  'solidity-reentrancy',
  'solidity-access-control',
  'solidity-unprotected-initializer',
  'solidity-rounding',
  'solidity-tx-origin',
  'solidity-weak-randomness',
  'solidity-oracle-dependence',
  'solidity-signature-replay',
  'solidity-unchecked-call',
  'solidity-cross-function-reentrancy',
];

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function load(name) {
  return fs.readFileSync(path.join(__dirname, 'fixtures', name), 'utf8');
}

function runAll(content) {
  const out = {};
  for (const name of DETECTORS) {
    const detect = require(`../src/detection/${name}.js`);
    out[name] = detect({ content, language: 'solidity', ...IDS });
  }
  return out;
}

function functionsOf(result) {
  return result.findings.map((f) => f.evidence[0].function).sort();
}

test('merkl-r127: DistributionCreator parses for every Solidity detector (round 128)', () => {
  const results = runAll(load('merkl-DistributionCreator.sol'));
  for (const name of DETECTORS) {
    assert.equal(results[name].skipped, 0, `${name}: ${JSON.stringify(results[name].errors)}`);
    assert.deepEqual(results[name].errors, [], name);
  }
});

test('merkl-r127: DistributionCreator findings match the round-127 manual review (round 128)', () => {
  const results = runAll(load('merkl-DistributionCreator.sol'));
  assert.deepEqual(
    functionsOf(results['solidity-access-control']),
    ['acceptConditions', 'initialize'],
  );
  assert.equal(results['solidity-tx-origin'].findings.length, 2);
  assert.deepEqual(
    results['solidity-tx-origin'].findings.map((f) => f.evidence[0].function),
    ['modifier hasSigned', 'modifier hasSigned'],
  );
  for (const name of DETECTORS) {
    if (name === 'solidity-access-control' || name === 'solidity-tx-origin') continue;
    assert.equal(results[name].findings.length, 0, name);
  }
});

test('merkl-r127: Distributor parses for every Solidity detector (round 128)', () => {
  const results = runAll(load('merkl-Distributor.sol'));
  for (const name of DETECTORS) {
    assert.equal(results[name].skipped, 0, `${name}: ${JSON.stringify(results[name].errors)}`);
    assert.deepEqual(results[name].errors, [], name);
  }
});

test('merkl-r127: Distributor access-control is down to the 2 genuine candidates (round 128)', () => {
  const results = runAll(load('merkl-Distributor.sol'));
  assert.deepEqual(
    functionsOf(results['solidity-access-control']),
    ['disputeTree', 'initialize'],
  );
  // The 9 fixed false positives must NOT reappear:
  // the seven onlyGovernor functions, the in-body
  // auth-call toggle, and the compound if-revert update.
  const names = functionsOf(results['solidity-access-control']);
  for (const gone of [
    'toggleTrusted', 'revokeUpgradeability', 'setEpochDuration',
    'resolveDispute', 'setDisputePeriod', 'setDisputeToken',
    'setDisputeAmount', 'toggleMainOperatorStatus', 'updateTree',
  ]) {
    assert.ok(!names.includes(gone), `${gone} must not be flagged`);
  }
});

test('merkl-r127: Distributor other detectors match the round-127 manual review (round 128)', () => {
  const results = runAll(load('merkl-Distributor.sol'));
  // Round 144: the _revokeTree epoch floor is emit-only and no longer
  // flagged — the rounding detector suppresses divide-before-multiply
  // sites whose value flows only into an event log (see
  // docs/fp-regression-corpus-v1.md, pattern 07).
  assert.equal(results['solidity-rounding'].findings.length, 0, 'solidity-rounding');
  assert.deepEqual(functionsOf(results['solidity-tx-origin']), ['_claim']);
  for (const name of DETECTORS) {
    if (name === 'solidity-access-control' || name === 'solidity-tx-origin') continue;
    assert.equal(results[name].findings.length, 0, name);
  }
});
