'use strict';
// Round 438: JS precision sweep of the r436 shapes over
// highlight.js. Added 5 vs pre-r436 detectors; the asciidoc
// dot-lazy heading grammar was a linear-scaling FP, so the
// lazy-backreference shape now requires the any-char
// [\s\S] span. This file pins the negative fixture
// corpus/npm-field-r438 (0/1 FP); field recall 18/20 stays
// pinned in tests/npm-field-recall.test.js.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detector = require('../src/detection/npm-unsafe-patterns');
const manifest = require('../corpus/npm-field-r438/manifest.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const ROOT = path.join(__dirname, '..', 'corpus', 'npm-field-r438');

test('r438 fixture negatives stay silent (0/1 FP)', () => {
  assert.equal(manifest.negative.length, 1);
  for (const entry of manifest.negative) {
    const content = fs.readFileSync(path.join(ROOT, entry.file), 'utf8');
    const result = detector({ content, filename: path.basename(entry.file), ...IDS }, IDS);
    assert.equal(result.errors.length, 0, entry.file);
    assert.deepEqual(result.findings.map((f) => f.evidence[0].pattern), [], entry.file);
  }
});
