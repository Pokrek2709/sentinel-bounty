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
//
// Round 158 (G-07) changes the access-control counts:
// the detector now follows internal calls, so four
// DistributionCreator entries reach a state write in an
// internal callee (_createCampaign writes _campaignLookup
// :582; _updateBalance writes creatorBalance :613) and
// one Distributor entry does (_setClaimRecipient writes
// claimRecipient :541). All five are public-by-design
// self-service functions — the same FP kind the detector
// already emits for direct public functions — so the
// counts move to 6 and 3, and the new findings are
// recorded here as the G-07 expectation, not as a
// regression. The nine fixed false positives listed in
// the Distributor test below must still NOT reappear.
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
  // Round 158 (G-07): the four new entries reach a state
  // write through an internal call — createCampaign,
  // signAndCreateCampaign, createCampaigns via
  // _createCampaign (_campaignLookup :582) and
  // increaseTokenBalance via _updateBalance
  // (creatorBalance :613). All four are public-by-design
  // self-service functions, the same FP kind as the two
  // direct ones.
  // Round 163 (G-12): `initialize` is a one-shot init
  // (R1) and `acceptConditions` writes only the caller's
  // own slot (R2), so both are suppressed; the four
  // cross-function entries stay flagged (no sound
  // suppression: the campaign create is gated only by a
  // tx.origin whitelist, and increaseTokenBalance pays
  // only on the non-governor branch).
  // Round 175 (G-12): R7b suppresses
  // `increaseTokenBalance` — every path to the
  // `_updateBalance` write either pays exactly the
  // credited amount (`safeTransferFrom(msg.sender,
  // address(this), amount)` on the non-governor
  // branch) or holds the governor role (the
  // `!isGovernor(msg.sender)` exemption). The three
  // campaign creates stay flagged (tx.origin
  // whitelist only).
  // Round 199: the identity-registry conjunction guard
  // in sol-guards.js recognizes sender-keyed registry
  // conjunctions, but `hasSigned` also admits tx.origin
  // conjuncts — recognizing it would bless tx.origin
  // authorization, so the round-181 decision stands and
  // the three campaign creates stay flagged here (and
  // the modifier stays flagged by tx-origin below).
  assert.deepEqual(
    functionsOf(results['solidity-access-control']),
    ['createCampaign', 'createCampaigns', 'signAndCreateCampaign'],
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

test('merkl-r127: Distributor access-control findings are all suppressed by the round-163 narrowing (round 163)', () => {
  const results = runAll(load('merkl-Distributor.sol'));
  // Round 158 (G-07): setClaimRecipient reached a state
  // write through an internal call — _setClaimRecipient
  // writes claimRecipient[msg.sender][token] :541.
  // Round 163 (G-12) suppresses all three: `initialize`
  // is a one-shot init (R1), `setClaimRecipient` writes
  // only the caller's own slot (R2, via the callee
  // parameter bound to msg.sender), and `disputeTree`
  // pulls the dispute stake from the caller up front
  // (R7) — its only remaining write is the disputer slot
  // the caller just paid for.
  assert.deepEqual(
    functionsOf(results['solidity-access-control']),
    [],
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
