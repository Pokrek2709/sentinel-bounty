// Round 144 — false-positive regression corpus (Track A).
//
// Minimal reproductions of the detector findings dismissed as false
// positives in the Track C audits (Merkl r129: 8, Ethena r138: 4,
// Symbiotic r134: 10, Coinbase r178: 4 of 7 — patterns 23, 24, 25,
// plus pattern 32 deferred to r181, Coinbase r179: 2 of 15 — patterns
// 26, 27, plus pattern 33 deferred to r181, Agglayer r180: 4 of 16 —
// patterns 28, 29, 30, 31, Lido r145: 1 of 10 — pattern 34 deferred
// to r188, suppressed in r190 (V9 fresh-key rule), Coinbase r179
// cross-file: pattern 35 deferred to r188,
// Lido r145 / r181 deferred items: patterns 36, 37, 38, 39 —
// 36 and 39 are Lido findings, 37 and 38 are the two deferred r181
// items with no live instance in the FP sweep;
// the other r178 findings, the other 13 r179 findings, and the
// other 12 r180 findings are
// permissionless-by-design entries with no detector change, so they
// have no fixture). One fixture per pattern
// in tests/fixtures/fp-corpus/ (patterns 14 and 15 share one fixture —
// the same function flagged by two detectors; pattern 24 covers two
// tx.origin sites in one fixture; pattern 35 spans two files — the
// child and its cross-file base). The full table, with the FP reason
// per pattern and the verdict per pattern, lives in
// docs/fp-regression-corpus-v1.md.
//
// Two verdicts exist in this corpus, and the test asserts them
// differently — deliberately, so nothing is hidden:
//
//   - suppressed: the round-144 narrowing in the detector suppresses
//     the pattern, and the test asserts 0 findings. (Patterns 07, 14,
//     and 22, plus the round-163 access-control narrowing, patterns
//     01, 02, 05, 06, 09, 10, 16, 17, 18, and 20, plus the round-175
//     access-control narrowing, patterns 11 and 12, plus the round-178
//     narrowings, patterns 24 and 25, plus the round-179
//     unprotected-initializer narrowing, pattern 26, plus the
//     round-180 unprotected-initializer narrowing, pattern 28.
//     Pattern 19 went back
//     to known limitation in the round-163 second pass: a bare `-=`
//     on the caller's own slot also forgives the caller's own debt,
//     and the withdrawal shape needs a payout-aware rule, plus the
//     round-181 narrowings: pattern 13 (V3 state-derived clock
//     write), patterns 29 and 30 (the branch-chain and
//     registry-lookup guards), and pattern 31 (the one-shot
//     initializer writer), plus the round-188 narrowings:
//     pattern 36 (V7 loop-bounded settlement), pattern 37
//     (V8 sender-bound payout), and pattern 38 (R7-entry
//     pull-in-entry / write-in-callee), plus the round-190
//     narrowing: pattern 34 (V9 fresh-key write — the id is
//     minted by a monotonic stored counter, so the write
//     creates a new slot).
//   - known limitation: the pattern still flags, because the narrowing
//     that would suppress it would also suppress true positives (the
//     pattern is structurally indistinguishable from a real finding),
//     or because the narrowing would need analysis the detector does
//     not do. The test asserts the finding STILL EXISTS — exactly one
//     finding, from the expected detector, on the expected function —
//     so a future detector change that silently suppresses (or
//     multiplies) it fails loudly here. The coordinator decides how
//     these patterns are asserted long-term; this file pins current
//     behavior until then. Never "fix" one of these tests by weakening
//     a detector without the analysis in the doc.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const IDS = { session_id: 'fp-corpus', target_id: 'fp-corpus', asset_id: 'fp-corpus' };
const FIXTURE_DIR = path.join(__dirname, 'fixtures', 'fp-corpus');

function load(name) {
  return fs.readFileSync(path.join(FIXTURE_DIR, name), 'utf8');
}

function run(detectorName, content) {
  const detect = require(`../src/detection/${detectorName}.js`);
  const result = detect({ content, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, `fixture skipped by ${detectorName}: ${JSON.stringify(result.errors)}`);
  assert.deepEqual(result.errors, []);
  return result;
}

// [pattern, fixture, detector, expected function, verdict]
// verdict 'suppressed' -> 0 findings; 'known limitation' -> exactly 1 finding.
const CASES = [
  // Merkl (r129) — 8
  ['01', '01-access-control-distribution-creator-initialize.sol', 'solidity-access-control', 'initialize', 'suppressed'],
  ['02', '02-access-control-accept-conditions.sol', 'solidity-access-control', 'acceptConditions', 'suppressed'],
  ['03', '03-tx-origin-has-signed-whitelist.sol', 'solidity-tx-origin', 'modifier hasSigned', 'known limitation'],
  ['04', '04-tx-origin-has-signed-signature.sol', 'solidity-tx-origin', 'modifier hasSigned', 'known limitation'],
  ['05', '05-access-control-distributor-initialize.sol', 'solidity-access-control', 'initialize', 'suppressed'],
  ['06', '06-access-control-dispute-tree.sol', 'solidity-access-control', 'disputeTree', 'suppressed'],
  ['07', '07-rounding-revoke-tree.sol', 'solidity-rounding', '_revokeTree', 'suppressed'],
  ['08', '08-tx-origin-distributor-claim.sol', 'solidity-tx-origin', '_claim', 'known limitation'],
  // Ethena (r138) — 4
  ['09', '09-access-control-set-delegated-signer.sol', 'solidity-access-control', 'setDelegatedSigner', 'suppressed'],
  ['10', '10-access-control-remove-delegated-signer.sol', 'solidity-access-control', 'removeDelegatedSigner', 'suppressed'],
  ['11', '11-access-control-cooldown-assets.sol', 'solidity-access-control', 'cooldownAssets', 'suppressed'],
  ['12', '12-access-control-cooldown-shares.sol', 'solidity-access-control', 'cooldownShares', 'suppressed'],
  // Symbiotic (r134) — 10
  ['13', '13-access-control-accrue-interest.sol', 'solidity-access-control', 'accrueInterest', 'suppressed'],
  ['14', '14-access-control-deallocatable.sol', 'solidity-access-control', 'deallocatable', 'suppressed'],
  ['15', '14-access-control-deallocatable.sol', 'solidity-unchecked-call', 'deallocatable', 'known limitation'],
  ['16', '16-access-control-decrease-limits.sol', 'solidity-access-control', 'decreaseLimits', 'suppressed'],
  ['17', '17-access-control-request-redeem.sol', 'solidity-access-control', 'requestRedeem', 'suppressed'],
  ['18', '18-access-control-set-receiver.sol', 'solidity-access-control', 'setReceiver', 'suppressed'],
  ['19', '19-access-control-withdraw-to-acquire.sol', 'solidity-access-control', 'withdrawToAcquire', 'known limitation'],
  ['20', '20-access-control-on-request-consumed.sol', 'solidity-access-control', 'onRequestConsumed', 'suppressed'],
  ['21', '21-access-control-finalize-request.sol', 'solidity-access-control', 'finalizeRequest', 'known limitation'],
  ['22', '22-access-control-set-max-network-limit.sol', 'solidity-access-control', 'setMaxNetworkLimit', 'suppressed'],
  // Coinbase (r178) — 3 patterns covering 4 findings
  ['23', '23-reentrancy-relay-message.sol', 'solidity-reentrancy', 'relayMessage', 'known limitation'],
  ['24', '24-tx-origin-relay-gas-estimation.sol', 'solidity-tx-origin', 'relayMessage', 'suppressed'],
  ['25', '25-access-control-bridge-erc20-only-eoa.sol', 'solidity-access-control', 'bridgeERC20', 'suppressed'],
  // Coinbase (r179) — 2 patterns covering 2 findings
  ['26', '26-unprotected-initializer-one-shot-flag.sol', 'solidity-unprotected-initializer', 'initialize', 'suppressed'],
  ['27', '27-tx-origin-permissioned-initialize.sol', 'solidity-tx-origin', 'initialize', 'known limitation'],
  // Agglayer (r180) — 4 patterns covering 4 findings
  ['28', '28-unprotected-initializer-only-initializing.sol', 'solidity-unprotected-initializer', 'initialize', 'suppressed'],
  ['29', '29-access-control-ger-update-exit-root.sol', 'solidity-access-control', 'updateExitRoot', 'suppressed'],
  ['30', '30-access-control-manager-on-sequence-batches.sol', 'solidity-access-control', 'onSequenceBatches', 'suppressed'],
  ['31', '31-cross-function-reentrancy-one-shot-initialize.sol', 'solidity-cross-function-reentrancy', 'claimAsset', 'suppressed'],
  // Coinbase (r178, deferred to r181) + Coinbase (r179, deferred to r181) — 2 patterns
  ['32', '32-access-control-bridge-erc20-to-cross-call.sol', 'solidity-access-control', 'bridgeERC20To', 'suppressed'],
  ['33', '33-unprotected-initializer-super-delegation.sol', 'solidity-unprotected-initializer', 'initialize', 'suppressed'],
  // Lido (r145, deferred to r188) — 1 pattern
  ['34', '34-access-control-place-exit-request-fresh-id.sol', 'solidity-access-control', 'placeExitRequest', 'suppressed'],
  // Lido (r145 / r181 deferred items, closed in r188) — 4 patterns
  ['36', '36-access-control-settle-loop-bounded.sol', 'solidity-access-control', 'settle', 'suppressed'],
  ['37', '37-access-control-pay-sender-bound.sol', 'solidity-access-control', 'pay', 'suppressed'],
  ['38', '38-access-control-entry-pull-callee-credit.sol', 'solidity-access-control', 'deposit', 'suppressed'],
  ['39', '39-access-control-accrue-interest-irm.sol', 'solidity-access-control', 'supply', 'known limitation'],
];

// Pattern 35 spans two fixture files (child + cross-file base);
// it is asserted by its own test below, not the table, because
// it needs a file index passed to the detector in-process.
const EXTRA_FIXTURES = [
  '35-unprotected-initializer-cross-file-delegation.sol',
  '35b-unprotected-initializer-cross-file-base.sol',
];

test('fp-corpus: the fixture directory holds exactly the expected files', () => {
  const expected = [...new Set([...CASES.map((c) => c[1]), ...EXTRA_FIXTURES])].sort();
  const actual = fs.readdirSync(FIXTURE_DIR).filter((f) => f.endsWith('.sol')).sort();
  assert.deepEqual(actual, expected);
});

for (const [num, file, detector, fn, verdict] of CASES) {
  test(`fp-corpus pattern ${num}: ${detector} on ${file} (${verdict})`, () => {
    const result = run(detector, load(file));
    if (verdict === 'suppressed') {
      assert.equal(result.findings.length, 0, `expected the r144 narrowing to suppress pattern ${num}, got ${result.findings.length} finding(s)`);
      return;
    }
    // Known limitation: pin the current behavior exactly — one finding,
    // from this detector, on this function. If a future detector change
    // suppresses it, this test fails and the doc verdict must be
    // revisited; it must never be "fixed" by deleting the case.
    assert.equal(result.findings.length, 1, `expected pattern ${num} to still flag exactly once, got ${result.findings.length}`);
    const finding = result.findings[0];
    assert.equal(finding.discovery_tool, detector);
    assert.equal(finding.evidence[0].function, fn);
  });
}

// Pattern 35 (round 188): the cross-file super.initialize()
// delegation needs a file index, so it cannot go through the
// single-file table above — the detector function is called
// directly in-process with the index attached to the record
// (the record path through runDetector / the CLI cannot carry
// a live index). Both halves are asserted: with the index the
// delegation is suppressed; without it the finding still exists,
// exactly once, on initialize.
test('fp-corpus pattern 35: solidity-unprotected-initializer on the cross-file delegation (suppressed with a file index)', () => {
  const { buildFileIndex } = require('../src/detection/sol-file-index.js');
  const childFile = '35-unprotected-initializer-cross-file-delegation.sol';
  const baseFile = '35b-unprotected-initializer-cross-file-base.sol';
  const index = buildFileIndex([
    { file: childFile, content: load(childFile) },
    { file: baseFile, content: load(baseFile) },
  ]);
  assert.deepEqual(index.errors, []);
  const detect = require('../src/detection/solidity-unprotected-initializer.js');
  const withIndex = detect({
    content: load(childFile), language: 'solidity', fileIndex: index, filename: childFile, ...IDS,
  });
  assert.equal(withIndex.skipped, 0, JSON.stringify(withIndex.errors));
  assert.deepEqual(withIndex.errors, []);
  assert.equal(withIndex.findings.length, 0, 'expected the r188 cross-file delegation to suppress pattern 35 with a file index');
  const withoutIndex = run('solidity-unprotected-initializer', load(childFile));
  assert.equal(withoutIndex.findings.length, 1, 'expected pattern 35 to still flag exactly once without a file index');
  assert.equal(withoutIndex.findings[0].evidence[0].function, 'initialize');
  // Round 190 (F-01 record path): the same suppression through
  // the JSON round-trip — `record.files` carries both files
  // serializably, so runDetector (which JSON-copies the record)
  // still suppresses; without `files` the finding stands; a
  // hostile `files` value is skipped without crashing and falls
  // back to single-file analysis (still flagged).
  const { runDetector } = require('../src/detection/detector.js');
  const viaFiles = runDetector(detect, {
    content: load(childFile), language: 'solidity', filename: childFile,
    files: [
      { filename: childFile, content: load(childFile) },
      { filename: baseFile, content: load(baseFile) },
    ],
    ...IDS,
  }, IDS);
  assert.equal(viaFiles.findings.length, 0, 'expected pattern 35 to suppress through the record path (files)');
  assert.deepEqual(viaFiles.errors, []);
  const hostile = runDetector(detect, {
    content: load(childFile), language: 'solidity', filename: childFile,
    files: [{ filename: baseFile, content: 42 }, 'not-an-entry', null],
    ...IDS,
  }, IDS);
  assert.equal(hostile.findings.length, 1, 'expected a hostile files value to fall back to single-file analysis (still flagged)');
  assert.equal(hostile.skipped, 0);
});
