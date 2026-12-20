// Tests for scripts/measure-recall.cjs (round 149, Track A).
//
// The harness scores a labeled corpus in-process: caught when
// the expected detector names the labeled function, missed with
// reason no-finding (detector silent) or wrong-function
// (findings on other functions), and unknown for a finding that
// matches no label on its file — unknown is never a false
// positive on its own. Fixtures are three small Solidity files
// in tests/fixtures/measure-recall/ with a mini labels.json;
// nothing here depends on corpus/ (Builder A's collection).
'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const REPO_ROOT = path.resolve(__dirname, '..');
const HARNESS = path.join(REPO_ROOT, 'scripts', 'measure-recall.cjs');
const FIXTURES = path.join(__dirname, 'fixtures', 'measure-recall');
const LABELS = path.join(FIXTURES, 'labels.json');
const RUST_FIXTURES = path.join(__dirname, 'fixtures', 'measure-recall-rust');
const RUST_LABELS = path.join(RUST_FIXTURES, 'labels.json');

const {
  loadLabels,
  familyForLabel,
  findingMatchesLabel,
  classifyResult,
  measureRecall,
  renderTextTable,
  parseArgs,
} = require('../scripts/measure-recall.cjs');
const { makeTempDir } = require('./helpers/temp-dir');

function byId(result, id) {
  const entry = result.per_bug.find((row) => row.id === id);
  assert.ok(entry, `expected a per-bug row for ${id}`);
  return entry;
}

test('measure-recall: fixture corpus scores one caught, one missed no-finding, one missed wrong-function', () => {
  const labels = loadLabels(LABELS);
  assert.equal(labels.length, 3);
  const result = measureRecall(labels, { corpusDir: FIXTURES });

  assert.deepEqual(result.totals, {
    labels: 3,
    measured: 3,
    no_detector: 0,
    caught: 1,
    missed: 2,
    recall: 1 / 3,
  });
  assert.deepEqual(result.by_detector['solidity-reentrancy'], {
    total: 3,
    caught: 1,
    missed: 2,
    recall: 1 / 3,
  });
  assert.deepEqual(result.by_family.solidity, {
    total: 3,
    caught: 1,
    missed: 2,
    recall: 1 / 3,
  });

  const caught = byId(result, 'mr-01');
  assert.equal(caught.status, 'caught');
  assert.equal(caught.reason, null);
  assert.equal(caught.findings, 1);
  assert.equal(caught.matched_finding_ids.length, 1);

  const silent = byId(result, 'mr-02');
  assert.equal(silent.status, 'missed');
  assert.equal(silent.reason, 'no-finding');
  assert.equal(silent.findings, 0);

  const wrongFn = byId(result, 'mr-03');
  assert.equal(wrongFn.status, 'missed');
  assert.equal(wrongFn.reason, 'wrong-function');
  assert.equal(wrongFn.findings, 1);
  assert.deepEqual(wrongFn.matched_finding_ids, []);
});

test('measure-recall: the finding on the other function counts as unknown, never a false positive', () => {
  const labels = loadLabels(LABELS);
  const result = measureRecall(labels, { corpusDir: FIXTURES });

  assert.equal(result.unknown.length, 1);
  assert.equal(result.unknown[0].file, '03-reentrancy-other-function.sol');
  assert.equal(result.unknown[0].detector, 'solidity-reentrancy');
  assert.match(result.unknown[0].title, /payout/);
  assert.deepEqual(result.unknown_by_file, { '03-reentrancy-other-function.sol': 1 });
  assert.deepEqual(result.warnings, []);
});

test('measure-recall: a null detector-expected is no-detector, counted apart and never a miss', () => {
  const labels = loadLabels(path.join(FIXTURES, 'labels-no-detector.json'));
  const result = measureRecall(labels, { corpusDir: FIXTURES });

  assert.deepEqual(result.totals, {
    labels: 1,
    measured: 0,
    no_detector: 1,
    caught: 0,
    missed: 0,
    recall: null,
  });
  assert.equal(result.per_bug[0].status, 'no-detector');
  assert.deepEqual(result.by_detector, {});
  assert.deepEqual(result.unknown, []);
});

test('measure-recall: the text table carries the per-detector recall, the per-bug rows, and the unknown count', () => {
  const labels = loadLabels(LABELS);
  const result = measureRecall(labels, { corpusDir: FIXTURES });
  const table = renderTextTable(result);

  assert.match(table, /solidity-reentrancy: 1\/3 \(33\.3%\)/);
  assert.match(table, /solidity: 1\/3 \(33\.3%\)/);
  assert.match(table, /mr-01 \| solidity-reentrancy \| withdraw \| caught \| -/);
  assert.match(table, /mr-02 \| solidity-reentrancy \| withdraw \| missed \| no-finding/);
  assert.match(table, /mr-03 \| solidity-reentrancy \| withdraw \| missed \| wrong-function/);
  assert.match(table, /Unknown findings \(not a false positive — needs a manual verdict\): 1/);
  assert.match(table, /03-reentrancy-other-function\.sol: 1/);
});

test('measure-recall: family falls back from the file extension and then the detector name', () => {
  assert.equal(familyForLabel({ file: 'x.sol', 'detector-expected': 'secret-scan' }), 'solidity');
  assert.equal(familyForLabel({ file: 'x.py', 'detector-expected': 'secret-scan' }), 'py');
  assert.equal(familyForLabel({ file: 'x.php', 'detector-expected': 'secret-scan' }), 'php');
  assert.equal(familyForLabel({ file: 'x.rs', 'detector-expected': 'secret-scan' }), 'rust');
  assert.equal(familyForLabel({ file: 'x.go', 'detector-expected': 'secret-scan' }), 'go');
  assert.equal(familyForLabel({ file: 'x.txt', 'detector-expected': 'go-unsafe-patterns' }), 'go');
  assert.equal(familyForLabel({ file: 'x.txt', 'detector-expected': 'tainted-py-ldap' }), 'py');
  assert.equal(familyForLabel({ file: 'x.txt', 'detector-expected': 'rust-unwrap-expect' }), 'rust');
  assert.equal(familyForLabel({ file: 'x.txt', 'detector-expected': 'solidity-rounding' }), 'solidity');
  assert.equal(familyForLabel({ file: 'x.txt', 'detector-expected': 'tainted-sql', family: 'js' }), 'js');
  assert.throws(
    () => familyForLabel({ file: 'x.sol', 'detector-expected': 'solidity-reentrancy', family: 'kotlin' }),
    /MEASURE_RECALL_INVALID_LABEL/,
  );
});

test('measure-recall: a null function matches any finding from the expected detector', () => {
  const finding = {
    discovery_tool: 'solidity-reentrancy',
    title: 'Reentrancy: external call before state update in payout',
    description: '',
    evidence: [{ function: 'payout', notes: 'call then write' }],
  };
  assert.equal(findingMatchesLabel(finding, { 'detector-expected': 'solidity-reentrancy', function: null }), true);
  assert.equal(findingMatchesLabel(finding, { 'detector-expected': 'solidity-reentrancy', function: 'payout' }), true);
  assert.equal(findingMatchesLabel(finding, { 'detector-expected': 'solidity-reentrancy', function: 'WITHDRAW' }), false);
  assert.equal(findingMatchesLabel(finding, { 'detector-expected': 'solidity-rounding', function: 'payout' }), false);
});

test('measure-recall: classifyResult separates no-finding, wrong-function, oversize, and detector-error', () => {
  const label = { 'detector-expected': 'solidity-reentrancy', function: 'withdraw' };
  assert.deepEqual(classifyResult({ findings: [], skipped: 0, errors: [] }, label), {
    status: 'missed',
    reason: 'no-finding',
    matched: [],
  });
  const otherFn = {
    finding_id: 'solidity-reentrancy-0000000000000000',
    discovery_tool: 'solidity-reentrancy',
    title: 'Reentrancy: external call before state update in payout',
    description: '',
    evidence: [{ function: 'payout' }],
  };
  const wrong = classifyResult({ findings: [otherFn], skipped: 0, errors: [] }, label);
  assert.equal(wrong.status, 'missed');
  assert.equal(wrong.reason, 'wrong-function');
  const oversize = classifyResult(
    { findings: [], skipped: 1, errors: ['rust-unwrap-expect: content exceeds the 1000000 character limit.'] },
    { 'detector-expected': 'rust-unwrap-expect', function: null },
  );
  assert.equal(oversize.reason, 'oversize');
  assert.equal(oversize.limit, 1000000);
  const failed = classifyResult(
    { findings: [], skipped: 0, errors: ['detector error: boom'], error: 'boom' },
    label,
  );
  assert.equal(failed.reason, 'detector-error');
});

test('measure-recall: an unknown detector, a missing corpus file, and a bad label are harness errors', () => {
  const labels = loadLabels(LABELS);
  assert.throws(
    () => measureRecall([{ ...labels[0], 'detector-expected': 'no-such-detector' }], { corpusDir: FIXTURES }),
    /MEASURE_RECALL_UNKNOWN_DETECTOR/,
  );
  assert.throws(
    () => measureRecall([{ ...labels[0], file: 'does-not-exist.sol' }], { corpusDir: FIXTURES }),
    /MEASURE_RECALL_FILE_NOT_FOUND/,
  );
  assert.throws(
    () => measureRecall([{ ...labels[0], file: '../escape.sol' }], { corpusDir: FIXTURES }),
    /MEASURE_RECALL_FILE_OUTSIDE_CORPUS/,
  );
  assert.throws(
    () => measureRecall([{ id: 'bad', file: 'x.sol', 'detector-expected': 42 }], { corpusDir: FIXTURES }),
    /MEASURE_RECALL_INVALID_LABEL/,
  );
});

test('measure-recall: --detector runs one detector for every label and records the override', () => {
  const labels = loadLabels(LABELS);
  const result = measureRecall(labels, { corpusDir: FIXTURES, detectorOverride: 'solidity-reentrancy' });
  assert.equal(result.detector_override, 'solidity-reentrancy');
  assert.equal(result.totals.caught, 1);
});

test('measure-recall CLI: exit 0 with --out despite the misses, JSON file parses, table on stdout', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-measure-recall-cli-');
  const outPath = path.join(directory, 'result.json');
  const { stdout, stderr } = await execFileAsync(process.execPath, [
    HARNESS,
    '--labels', LABELS,
    '--corpus', FIXTURES,
    '--out', outPath,
  ]);
  assert.equal(stderr, '', 'with --out the table goes to stdout, nothing to stderr');
  assert.match(stdout, /Recall measurement/);
  assert.match(stdout, /solidity-reentrancy: 1\/3/);
  const result = JSON.parse(fs.readFileSync(outPath, 'utf8'));
  assert.equal(result.totals.caught, 1);
  assert.equal(result.totals.missed, 2);
  assert.equal(result.unknown.length, 1);
});

test('measure-recall CLI: JSON to stdout and the table to stderr by default; bad usage exits 2', async () => {
  const { stdout, stderr } = await execFileAsync(process.execPath, [
    HARNESS,
    '--labels', LABELS,
    '--corpus', FIXTURES,
  ]);
  const result = JSON.parse(stdout);
  assert.equal(result.totals.labels, 3);
  assert.match(stderr, /Recall measurement/);
  assert.match(stderr, /mr-01 \| solidity-reentrancy \| withdraw \| caught/);

  await assert.rejects(
    execFileAsync(process.execPath, [HARNESS, '--nope']),
    (error) => {
      assert.equal(error.code, 2);
      assert.match(error.stderr, /MEASURE_RECALL_USAGE/);
      return true;
    },
  );
  await assert.rejects(
    execFileAsync(process.execPath, [HARNESS, '--labels', path.join(FIXTURES, 'no-such.json')]),
    (error) => {
      assert.equal(error.code, 1);
      assert.match(error.stderr, /MEASURE_RECALL_LABELS_NOT_FOUND/);
      return true;
    },
  );
});

test('measure-recall: parseArgs accepts the long flags and the = form', () => {
  assert.deepEqual(parseArgs(['--labels', 'a.json', '--corpus', 'c', '--out', 'o.json', '--detector', 'd']), {
    labels: 'a.json',
    corpus: 'c',
    out: 'o.json',
    detector: 'd',
    help: false,
  });
  assert.deepEqual(parseArgs(['--labels=a.json', '--help']), {
    labels: 'a.json',
    corpus: null,
    out: null,
    detector: null,
    help: true,
  });
  assert.throws(() => parseArgs(['--labels']), /MEASURE_RECALL_USAGE/);
});

// Location-based match path (round 159, G-08), end to end over
// the Rust fixture corpus (verbatim copies of the three Rust
// corpus files, so the line numbers match the real run):
// transpose caught via name-text since round 160 (G-09 — the
// detector emits the enclosing function name, and name-text is
// checked before the location paths), mopa caught via
// name-text since round 161 (G-10 — the label now names
// `downcast_data_ptr`, which the detector emits), and
// http-reserve caught via name-text since round 166 (G-15 —
// the new wrapping-capacity-call pattern fires on line 17).
// No finding is left unknown.
test('measure-recall G-15: Rust fixture scores 3/3, all three now via name-text, unknown 0', () => {
  const labels = loadLabels(RUST_LABELS);
  assert.equal(labels.length, 3);
  const result = measureRecall(labels, { corpusDir: RUST_FIXTURES });

  assert.deepEqual(result.totals, {
    labels: 3,
    measured: 3,
    no_detector: 0,
    caught: 3,
    missed: 0,
    recall: 1,
  });
  assert.deepEqual(result.by_family.rust, {
    total: 3,
    caught: 3,
    missed: 0,
    recall: 1,
  });
  assert.deepEqual(result.unknown, []);
  assert.deepEqual(result.unknown_by_file, {});

  const transpose = byId(result, 'mr-rust-01');
  assert.equal(transpose.status, 'caught');
  assert.equal(transpose.reason, null);
  assert.equal(transpose.findings, 2);
  assert.equal(transpose.match_path, 'name-text');
  assert.deepEqual(transpose.matched_finding_lines, [19]);
  assert.equal(transpose.matched_finding_ids.length, 2);

  const reserve = byId(result, 'mr-rust-02');
  assert.equal(reserve.status, 'caught');
  assert.equal(reserve.reason, null);
  assert.equal(reserve.findings, 1);
  assert.equal(reserve.match_path, 'name-text');
  assert.deepEqual(reserve.matched_finding_lines, [17]);
  assert.equal(reserve.matched_finding_ids.length, 1);

  const mopa = byId(result, 'mr-rust-03');
  assert.equal(mopa.status, 'caught');
  assert.equal(mopa.reason, null);
  assert.equal(mopa.findings, 1);
  assert.equal(mopa.match_path, 'name-text');
  assert.deepEqual(mopa.matched_finding_lines, [23]);
  assert.equal(mopa.matched_finding_ids.length, 1);
});

// The harness passes the label file as `filename` (round 164,
// G-13), so the Rust language gate engages on the override
// path too. The fixture carries bracket arithmetic in code
// and its label carries function null, so without the gate
// the detector would fire and the row would read caught.
test('measure-recall G-13: override rust-unchecked-arithmetic over a .sol fixture is refused, not caught', () => {
  const labels = loadLabels(path.join(FIXTURES, 'labels-rust-override.json'));
  assert.equal(labels.length, 1);
  const result = measureRecall(labels, { corpusDir: FIXTURES, detectorOverride: 'rust-unchecked-arithmetic' });

  assert.deepEqual(result.totals, {
    labels: 1,
    measured: 1,
    no_detector: 0,
    caught: 0,
    missed: 1,
    recall: 0,
  });
  assert.deepEqual(result.unknown, []);
  assert.deepEqual(result.unknown_by_file, {});

  const row = byId(result, 'mr-rust-gate-01');
  assert.equal(row.status, 'missed');
  assert.equal(row.reason, 'language-mismatch');
  assert.equal(row.findings, 0);
  assert.equal(row.match_path, null);
  assert.deepEqual(row.matched_finding_lines, []);
});
