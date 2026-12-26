'use strict';
// Round 369: non-synthetic field recall for npm-unsafe-patterns.
// Cases: corpus/npm-field/cases.json — 20 excerpts quoted from
// public advisories/write-ups (pinned by advisory id, affected/
// fixed versions, source URL, SHA-256 of excerpt), 2 per pattern
// for 10 of 12 patterns; npm-files-field-leak and
// npm-exports-bypass had no quotable published advisory case
// this round (0 cases, honestly unmeasured in the field).
// Baseline before r369 fixes: field recall 5/20, patched FP
// 0/14. After r369 in-pattern fixes: 15/20, patched FP 0/14,
// fixture corpus unchanged 24/24 recall, 0/24 FP. r436
// closes three of the five remaining misses with narrow
// shapes (ansi-regex, @peculiar/utils, axios): 18/20,
// patched FP still 0/14; decompress and event-stream stay
// structural misses.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const detector = require('../src/detection/npm-unsafe-patterns');
const data = require('../corpus/npm-field/cases.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

function patterns(content, filename) {
  const result = detector({ content, filename, ...IDS }, IDS);
  assert.equal(result.errors.length, 0);
  return result.findings.map((f) => f.evidence[0].pattern);
}

test('field cases are pinned: advisory, versions, source, sha256', () => {
  assert.equal(data.cases.length, 20);
  assert.deepEqual(data.no_case_patterns,
    ['npm-files-field-leak', 'npm-exports-bypass']);
  for (const c of data.cases) {
    assert.ok(c.advisory && c.affected && c.fixed, c.id);
    assert.match(c.source, /^https?:\/\//, c.id);
    assert.equal(sha(c.vulnerable), c.vulnerable_sha256, c.id);
    if (c.patched) assert.equal(sha(c.patched), c.patched_sha256, c.id);
    else assert.equal(c.patched_sha256, null, c.id);
  }
});

test('field recall 18/20 after r369+r436 fixes, per pattern', () => {
  const byPattern = {};
  let hits = 0;
  for (const c of data.cases) {
    const ok = patterns(c.vulnerable, c.filename).includes(c.pattern);
    byPattern[c.pattern] = byPattern[c.pattern] || [0, 0];
    byPattern[c.pattern][1] += 1;
    if (ok) { byPattern[c.pattern][0] += 1; hits += 1; }
  }
  assert.equal(hits, 18);
  assert.deepEqual(byPattern, {
    'npm-prototype-pollution': [2, 2],
    'npm-redos': [2, 2],
    'npm-path-traversal': [1, 2],
    'npm-command-injection': [2, 2],
    'npm-ssrf': [2, 2],
    'npm-unsafe-deserialization': [2, 2],
    'npm-postinstall-dangerous': [1, 2],
    'npm-typosquat-dependency-confusion': [2, 2],
    'npm-vm-eval-escape': [2, 2],
    'npm-timing-unsafe-compare': [2, 2],
  });
});

test('patched excerpts stay silent: field FP 0/14', () => {
  let patched = 0;
  for (const c of data.cases) {
    if (!c.patched) continue;
    patched += 1;
    assert.deepEqual(patterns(c.patched, c.filename), [], c.id);
  }
  assert.equal(patched, 14);
});

test('remaining misses are the two named structural cases', () => {
  const misses = data.cases
    .filter((c) => !patterns(c.vulnerable, c.filename).includes(c.pattern))
    .map((c) => c.id)
    .sort();
  assert.deepEqual(misses, [
    'decompress-zipslip', 'event-stream-dep',
  ]);
});
