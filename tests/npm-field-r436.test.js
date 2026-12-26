'use strict';
// Round 436: narrow shapes closing three of the five r369
// npm field misses (ansi-regex empty-able separator group,
// @peculiar/utils lazy any-char + backreference, axios
// protocol-relative first-segment template). Field recall
// on the same 20 excerpts is pinned in
// tests/npm-field-recall.test.js (18/20, patched FP 0/14);
// this file pins the synthetic fixture corpus
// corpus/npm-field-r436 (3 positive + 7 negative).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detector = require('../src/detection/npm-unsafe-patterns');
const manifest = require('../corpus/npm-field-r436/manifest.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const ROOT = path.join(__dirname, '..', 'corpus', 'npm-field-r436');

function patterns(file) {
  const content = fs.readFileSync(path.join(ROOT, file), 'utf8');
  const result = detector({ content, filename: path.basename(file), ...IDS }, IDS);
  assert.equal(result.errors.length, 0, file);
  return result.findings.map((f) => f.evidence[0].pattern);
}

test('r436 fixture positives hit their pattern (3/3)', () => {
  assert.equal(manifest.positive.length, 3);
  for (const entry of manifest.positive) {
    assert.ok(patterns(entry.file).includes(entry.pattern), entry.file);
  }
});

test('r436 fixture negatives stay silent (0/7 FP)', () => {
  assert.equal(manifest.negative.length, 7);
  for (const entry of manifest.negative) {
    assert.deepEqual(patterns(entry.file), [], entry.file);
  }
});
