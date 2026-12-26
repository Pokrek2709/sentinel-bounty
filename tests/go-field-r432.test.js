'use strict';
// Round 432: precision sweep of the three r431 Go shapes over
// Mattermost server/ (1,603 own-code non-test Go files, pin
// 681411d0 from r360). Six added hits vs pre-r431 detectors:
// 3 loopvar field-address FPs, 2 squirrel sq.Eq SQL FPs via
// same-name Get(...) caller collisions, 1 shape-true but
// test-only SQL helper (execAsRoot, below gate), 0 TOCTOU.
// Narrow fixes: direct &rangeVar only (not &rangeVar.Field),
// and squirrel builder predicates skipped in helper flow.
// These negatives pin the fixed forms; r431 positives and
// the 14/18 field recall stay pinned by go-field-r431 and
// go-field-recall tests.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detectors = {
  'go-unsafe-patterns': require('../src/detection/go-unsafe-patterns'),
  'go-race-patterns': require('../src/detection/go-race-patterns'),
};
const manifest = require('../corpus/go-field-r432/manifest.json');
const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const ROOT = path.join(__dirname, '..', 'corpus', 'go-field-r432');

test('r432 sweep negatives stay silent: 0/2 FP', () => {
  for (const entry of manifest.negative) {
    const content = fs.readFileSync(path.join(ROOT, entry.file), 'utf8');
    const detector = entry.pattern.startsWith('go-race')
      ? 'go-race-patterns' : 'go-unsafe-patterns';
    const result = detectors[detector](
      { content, filename: entry.file, ...IDS }, IDS);
    assert.equal(result.errors.length, 0);
    const pats = result.findings.map((f) => f.evidence[0].pattern);
    assert.ok(!pats.includes(entry.pattern),
      `${entry.file} still hits ${entry.pattern}: ${pats}`);
  }
});
