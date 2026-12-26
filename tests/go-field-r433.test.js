'use strict';
// Round 433: precision sweep of the r431/r432 Go shapes over
// Gitea (2,201 own-code non-test Go files, pin 8168d58).
// One added hit vs pre-r431 detectors: SQL helper-parameter
// FP on xorm builder.Eq{...}.And(cond) with caller
// builder.Or(builder.Like{...}) formatted bound value
// (models/repo/release.go:440); loopvar 0 added, quota
// TOCTOU 0 hits again. Narrow fix: xorm builder predicates
// skipped in helper flow like squirrel (r432). This negative
// pins the fixed form; r431 positives and 14/18 field recall
// stay pinned by go-field-r431/go-field-recall tests.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detector = require('../src/detection/go-unsafe-patterns');
const manifest = require('../corpus/go-field-r433/manifest.json');
const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const ROOT = path.join(__dirname, '..', 'corpus', 'go-field-r433');

test('r433 sweep negative stays silent: 0/1 FP', () => {
  for (const entry of manifest.negative) {
    const content = fs.readFileSync(path.join(ROOT, entry.file), 'utf8');
    const result = detector(
      { content, filename: entry.file, ...IDS }, IDS);
    assert.equal(result.errors.length, 0);
    const pats = result.findings.map((f) => f.evidence[0].pattern);
    assert.ok(!pats.includes(entry.pattern),
      `${entry.file} still hits ${entry.pattern}: ${pats}`);
  }
});
