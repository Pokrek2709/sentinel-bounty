'use strict';

// Python script tests in the Node suite (round 198).
//
// The repo's Python helpers (scripts/nim_draft.py r196,
// scripts/track_c_draft_annotate.py r197) carry offline unittest
// suites under tests/test_*.py. `npm test` is `node --test`, which
// only discovers *.test.js, so those 13 tests used to be run by hand
// each round — exactly the kind of step that gets forgotten. This
// wrapper spawns each Python module's unittest suite as one Node
// test, so `npm test` fails whenever a Python test fails.
//
// Rules kept deliberately:
// - Offline: the Python tests use --mock-response fixtures and
//   assert the default-OFF dry-run makes no call; nothing here
//   touches the network or any API key.
// - python3 missing is a HARD failure with a clear message, never a
//   silent skip: a skipped wrapper would hide the Python tests
//   again, which is the bug this round fixes.
// - The unittest "Ran N tests" line is parsed and N must be > 0, so
//   a renamed/emptied Python suite cannot pass vacuously.

const assert = require('node:assert/strict');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { test } = require('node:test');

const REPO = path.join(__dirname, '..');

const MODULES = [
  'tests.test_nim_draft',
  'tests.test_track_c_draft_annotate',
];

for (const mod of MODULES) {
  test(`python unittest ${mod} passes offline`, () => {
    const res = spawnSync(process.platform === 'win32' ? 'python' : 'python3', ['-m', 'unittest', mod, '-v'], {
      cwd: REPO,
      encoding: 'utf8',
      timeout: 120000,
    });
    if (res.error && res.error.code === 'ENOENT') {
      assert.fail(
        'python3 not found on PATH: the Python script tests ' +
        `(${mod}) cannot run. Install Python 3 (>=3.8, stdlib only) ` +
        'or the suite is incomplete — this is a hard failure by ' +
        'design (round 198), not a skip.'
      );
    }
    assert.ifError(res.error);
    const out = `${res.stdout || ''}\n${res.stderr || ''}`;
    const ran = out.match(/Ran (\d+) tests?/);
    assert.ok(ran, `unittest summary not found for ${mod}:\n${out}`);
    assert.ok(
      Number(ran[1]) > 0,
      `unittest ran 0 tests for ${mod} — suite renamed or emptied?\n${out}`
    );
    assert.equal(
      res.status, 0,
      `python3 -m unittest ${mod} exited ${res.status}:\n${out}`
    );
  });
}
