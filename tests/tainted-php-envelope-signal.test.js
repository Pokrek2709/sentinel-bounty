// Tests for the PHP envelope signal (round 155, G-02).
//
// Every PHP detector carries `parsedStatementCount` in its
// envelope: the number of top-level statements in the parsed
// program. Content with no `<?` open tag parses to an empty
// program, so the count is 0 — the detector stays silent
// (skipped 0, errors []) and the count is the only trace that
// nothing was parsed. Real PHP with statements carries a
// count above 0. The field must be present on every
// invocation of every PHP detector, including through
// runDetector (which validates the envelope).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { getDetector, runDetector, validateDetectorResult } = require('../src/detection/detector');

const IDS = { session_id: 's1', target_id: 't1', asset_id: 'a1' };

const PHP_DETECTORS = [
  'tainted-php-command-execution',
  'tainted-php-file-upload',
  'tainted-php-sql-injection',
  'tainted-php-path-traversal',
  'tainted-include',
  'tainted-unserialize',
];

const RELAY_N1 = fs.readFileSync(
  path.join(__dirname, '..', 'corpus', 'relay', 'n1', 'solana-vm-index.ts'),
  'utf8',
);
const SOL = fs.readFileSync(
  path.join(__dirname, 'fixtures', 'merkl-DistributionCreator.sol'),
  'utf8',
);
const PLAIN = 'hello world, no php here at all, just plain text\nsecond line\n';

for (const name of PHP_DETECTORS) {
  test(`${name}: parsedStatementCount is 0 on non-PHP content`, () => {
    const detector = getDetector(name).detector;
    for (const [label, content] of [['relay-n1', RELAY_N1], ['solidity', SOL], ['plain text', PLAIN]]) {
      const report = detector({ content, ...IDS });
      assert.equal(typeof report.parsedStatementCount, 'number', `${label}: field must be present`);
      assert.equal(report.parsedStatementCount, 0, `${label}: expected 0, got ${report.parsedStatementCount}`);
      assert.equal(report.findings.length, 0, `${label}: expected no findings`);
      assert.equal(report.skipped, 0, `${label}: expected skipped 0`);
      assert.deepEqual(report.errors, [], `${label}: expected no errors`);
    }
  });

  test(`${name}: parsedStatementCount is above 0 on real PHP with statements`, () => {
    const detector = getDetector(name).detector;
    const one = detector({ content: '<?php $r = $db->query($_GET["q"]); ?>', ...IDS });
    assert.equal(one.parsedStatementCount, 1, 'one statement parses to count 1');
    const three = detector({ content: '<?php $a = 1; $b = 2; $c = 3; ?>', ...IDS });
    assert.equal(three.parsedStatementCount, 3, 'three statements parse to count 3');
    const fn = detector({ content: '<?php function f($x) { return $x; } ?>', ...IDS });
    assert.ok(fn.parsedStatementCount > 0, 'a function declaration counts as a statement');
  });

  test(`${name}: parsedStatementCount survives runDetector`, () => {
    const detector = getDetector(name).detector;
    const empty = runDetector(detector, { content: RELAY_N1, ...IDS }, IDS);
    assert.equal(empty.parsedStatementCount, 0, 'runDetector keeps the 0 signal');
    const php = runDetector(detector, { content: '<?php $a = 1; $b = 2; ?>', ...IDS }, IDS);
    assert.equal(php.parsedStatementCount, 2, 'runDetector keeps the positive signal');
  });

  test(`${name}: batch invocation sums the per-record counts`, () => {
    const detector = getDetector(name).detector;
    const report = detector({
      tool: 'batch',
      results: [
        { content: '<?php $a = 1; ?>', ...IDS },
        { content: RELAY_N1, ...IDS },
        { content: '<?php $a = 1; $b = 2; ?>', ...IDS },
      ],
    });
    assert.equal(report.parsedStatementCount, 3, '1 + 0 + 2 sums to 3');
  });
}

test('validateDetectorResult passes parsedStatementCount through and rejects a bad one', () => {
  const ok = validateDetectorResult({ findings: [], skipped: 0, errors: [], parsedStatementCount: 0 });
  assert.equal(ok.parsedStatementCount, 0);
  const absent = validateDetectorResult({ findings: [], skipped: 0, errors: [] });
  assert.equal('parsedStatementCount' in absent, false, 'absent stays absent');
  assert.throws(
    () => validateDetectorResult({ findings: [], skipped: 0, errors: [], parsedStatementCount: -1 }),
    /DETECTOR_INVALID_RESULT/,
  );
  assert.throws(
    () => validateDetectorResult({ findings: [], skipped: 0, errors: [], parsedStatementCount: 1.5 }),
    /DETECTOR_INVALID_RESULT/,
  );
});
