// Tests for the Rust language gate (round 164, G-13):
// src/detection/rust-language-gate.js, shared by the five
// regex-layer Rust detectors.
//
// The gate refuses non-Rust input with the shared G-03 reason
// name `language-mismatch`, on either of two signals: a set
// `language` that is not Rust, or a set `filename` that does
// not end in `.rs`. A record carrying neither signal scans as
// written. A refusal is a throw, counted in `skipped` with
// the reason in `errors` by the detector's own loop.
'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const CLI = path.resolve(__dirname, '..', 'bin', 'sentinel.js');
const { getDetector, runDetector } = require('../src/detection/detector');
const {
  checkRustLanguageGate,
  fileExtension,
  RUST_LANGUAGES,
  LANGUAGE_MISMATCH_REASON,
} = require('../src/detection/rust-language-gate');
const { makeTempDir } = require('./helpers/temp-dir');

const DEFAULTS = { session_id: 'sess-1', target_id: 'tgt-1', asset_id: 'ast-1' };
const RUST_DETECTORS = [
  'rust-unwrap-expect',
  'rust-unsafe-block',
  'rust-transmute',
  'rust-static-mut',
  'rust-unchecked-arithmetic',
];
// One true-positive input per detector, taken from the r152
// Contrast table (docs/recall-rust-v1.md).
const TRUE_POSITIVES = {
  'rust-unwrap-expect': 'opt.unwrap()',
  'rust-unsafe-block': 'unsafe { x }',
  'rust-transmute': 'mem::transmute(x)',
  'rust-static-mut': 'static mut COUNTER: u32 = 0;',
  'rust-unchecked-arithmetic': 'arr[i + 1]',
};

test('rust-language-gate: reason name is the shared G-03 vocabulary', () => {
  assert.equal(LANGUAGE_MISMATCH_REASON, 'language-mismatch');
  assert.deepEqual([...RUST_LANGUAGES].sort(), ['rs', 'rust']);
});

test('rust-language-gate: fileExtension reads the last segment only', () => {
  assert.equal(fileExtension('x.rs'), 'rs');
  assert.equal(fileExtension('dir/x.RS'), 'rs');
  assert.equal(fileExtension('a.b/x.sol'), 'sol');
  assert.equal(fileExtension('x'), '');
  assert.equal(fileExtension('.rs'), '');
  assert.equal(fileExtension('dir.with.dots/x'), '');
  assert.equal(fileExtension('C:\\code\\x.rs'), 'rs');
});

test('rust-language-gate: no signal scans as written (no throw)', () => {
  assert.doesNotThrow(() => checkRustLanguageGate({ content: 'arr[i + 1]' }, 'rust-unchecked-arithmetic'));
  assert.doesNotThrow(() => checkRustLanguageGate({}, 'rust-unchecked-arithmetic'));
});

test('rust-language-gate: a Rust language passes, any other language refuses with the G-03 reason', () => {
  for (const language of ['rust', 'rs', 'Rust', 'RS']) {
    assert.doesNotThrow(
      () => checkRustLanguageGate({ language }, 'rust-unchecked-arithmetic'),
      language,
    );
  }
  for (const language of ['solidity', 'javascript', 'js', 'python', 'py', 'php', 'typescript', 'ts']) {
    assert.throws(
      () => checkRustLanguageGate({ language }, 'rust-unchecked-arithmetic'),
      (error) => error.message.includes('language-mismatch')
        && error.message.includes('not Rust'),
      language,
    );
  }
  // A non-string language is a wrong language, not an absent one.
  assert.throws(
    () => checkRustLanguageGate({ language: 5 }, 'rust-unchecked-arithmetic'),
    (error) => error.message.includes('language-mismatch'),
  );
});

test('rust-language-gate: a .rs filename passes, any other filename refuses with the G-03 reason', () => {
  for (const filename of ['x.rs', 'dir/x.rs', 'dir/x.RS', 'transpose-overflow.rs']) {
    assert.doesNotThrow(
      () => checkRustLanguageGate({ filename }, 'rust-unchecked-arithmetic'),
      filename,
    );
  }
  for (const filename of ['x.sol', 'x.ts', 'x.js', 'x.py', 'x.php', 'x', 'x.txt']) {
    assert.throws(
      () => checkRustLanguageGate({ filename }, 'rust-unchecked-arithmetic'),
      (error) => error.message.includes('language-mismatch')
        && error.message.includes('not Rust source (.rs)'),
      filename,
    );
  }
  // A non-string or blank filename is a malformed signal, not
  // an absent one.
  assert.throws(
    () => checkRustLanguageGate({ filename: 5 }, 'rust-unchecked-arithmetic'),
    (error) => error.message.includes('language-mismatch'),
  );
  assert.throws(
    () => checkRustLanguageGate({ filename: '   ' }, 'rust-unchecked-arithmetic'),
    (error) => error.message.includes('language-mismatch'),
  );
});

test('rust-language-gate: the language signal is checked before the filename signal', () => {
  assert.throws(
    () => checkRustLanguageGate({ language: 'solidity', filename: 'x.rs' }, 'rust-unchecked-arithmetic'),
    (error) => error.message.includes('record language is "solidity"'),
  );
});

for (const name of RUST_DETECTORS) {
  test(`rust-language-gate: ${name} refuses a .sol file and fires on a .rs file`, () => {
    const { detector } = getDetector(name);
    const content = TRUE_POSITIVES[name];
    const refused = runDetector(detector, { content, filename: 'x.sol', ...DEFAULTS }, DEFAULTS);
    assert.equal(refused.findings.length, 0);
    assert.equal(refused.skipped, 1);
    assert.equal(refused.errors.length, 1);
    assert.match(refused.errors[0], /language-mismatch/);
    assert.match(refused.errors[0], new RegExp(`^${name}:`));

    const allowed = runDetector(detector, { content, filename: 'x.rs', ...DEFAULTS }, DEFAULTS);
    assert.equal(allowed.findings.length, 1);
    assert.equal(allowed.skipped, 0);

    const noSignal = runDetector(detector, { content, ...DEFAULTS }, DEFAULTS);
    assert.equal(noSignal.findings.length, 1);
    assert.equal(noSignal.skipped, 0);

    const wrongLanguage = runDetector(detector, { content, language: 'solidity', ...DEFAULTS }, DEFAULTS);
    assert.equal(wrongLanguage.findings.length, 0);
    assert.equal(wrongLanguage.skipped, 1);
    assert.match(wrongLanguage.errors[0], /language-mismatch/);
  });
}

test('rust-language-gate: the G-13 fixture fires without a filename and refuses with one', () => {
  const fixture = path.join(__dirname, 'fixtures', 'measure-recall', '04-rust-gate-bracket.sol');
  const content = fs.readFileSync(fixture, 'utf8');
  const { detector } = getDetector('rust-unchecked-arithmetic');
  const noSignal = runDetector(detector, { content, ...DEFAULTS }, DEFAULTS);
  assert.equal(noSignal.findings.length, 1, 'without the gate signal the bracket arithmetic fires');
  const withFilename = runDetector(
    detector,
    { content, filename: '04-rust-gate-bracket.sol', ...DEFAULTS },
    DEFAULTS,
  );
  assert.equal(withFilename.findings.length, 0);
  assert.equal(withFilename.skipped, 1);
  assert.match(withFilename.errors[0], /language-mismatch/);
});

test('rust-language-gate: CLI detect refuses a record carrying a .sol filename', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-rust-language-gate-cli-');
  const inputPath = path.join(directory, 'record.json');
  fs.writeFileSync(inputPath, JSON.stringify({
    content: TRUE_POSITIVES['rust-unchecked-arithmetic'],
    filename: 'x.sol',
  }), 'utf8');
  const { stdout } = await execFileAsync(process.execPath, [
    CLI, 'detect', '--detector', 'rust-unchecked-arithmetic', '--input', inputPath,
    '--session-id', 'sess-1', '--target-id', 'tgt-1', '--asset-id', 'ast-1',
  ]);
  const output = JSON.parse(stdout);
  assert.equal(output.detector, 'rust-unchecked-arithmetic');
  assert.equal(output.findings.length, 0);
  assert.equal(output.skipped, 1);
  assert.match(output.errors[0], /language-mismatch/);
  assert.equal('error' in output, false);
});
