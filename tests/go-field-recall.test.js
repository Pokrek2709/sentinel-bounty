'use strict';
// Round 370: non-synthetic field recall for go-unsafe-patterns
// (r364) + go-race-patterns (r365). Cases:
// corpus/go-field/cases.json — 18 excerpts quoted or
// shape-condensed from public advisories/write-ups (pinned by
// advisory id, affected/fixed versions, source URL, SHA-256 of
// excerpt; per-case note states verbatim vs condensed form),
// 2 per pattern for 7 patterns, 1 each for race-counter and
// race-loopvar; go-race-slot, go-race-chanclose and
// go-race-waitgroup had no quotable published advisory case
// this round (0 cases, honestly unmeasured in the field).
// Baseline before r370 fixes: field recall 6/18, patched FP
// 1/12. After in-pattern fixes: 11/18, patched FP 0/12,
// fixture corpora unchanged 14/14 + 0/14 and 12/12 + 0/12.
// Round 431 closes three of the seven r370 misses with narrow
// shapes (one-hop helper-parameter SQL, quota TOCTOU counter,
// range-variable address capture): field recall 14/18,
// patched FP still 0/12; the four remaining misses are
// structural excerpt limits (SSRF x2 and vendor path without
// caller/source, API-contract map without goroutine literal),
// pinned with context variants in tests/go-field-r431.test.js.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const detectors = {
  'go-unsafe-patterns': require('../src/detection/go-unsafe-patterns'),
  'go-race-patterns': require('../src/detection/go-race-patterns'),
};
const data = require('../corpus/go-field/cases.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

function patterns(c, content) {
  const result = detectors[c.detector]({ content, filename: c.filename, ...IDS }, IDS);
  assert.equal(result.errors.length, 0, c.id);
  return result.findings.map((f) => f.evidence[0].pattern);
}

test('field cases are pinned: advisory, versions, source, sha256', () => {
  assert.equal(data.cases.length, 18);
  assert.deepEqual(data.no_case_patterns,
    ['go-race-slot', 'go-race-chanclose', 'go-race-waitgroup']);
  for (const c of data.cases) {
    assert.ok(c.advisory && c.affected && c.fixed, c.id);
    assert.match(c.source, /^https?:\/\//, c.id);
    assert.equal(sha(c.vulnerable), c.vulnerable_sha256, c.id);
    if (c.patched) assert.equal(sha(c.patched), c.patched_sha256, c.id);
    else assert.equal(c.patched_sha256, null, c.id);
  }
});

test('field recall 14/18 after r370+r431 fixes, per pattern', () => {
  const byPattern = {};
  let hits = 0;
  for (const c of data.cases) {
    const ok = patterns(c, c.vulnerable).includes(c.pattern);
    byPattern[c.pattern] = byPattern[c.pattern] || [0, 0];
    byPattern[c.pattern][1] += 1;
    if (ok) { byPattern[c.pattern][0] += 1; hits += 1; }
  }
  assert.equal(hits, 14);
  assert.deepEqual(byPattern, {
    'go-sql-format': [2, 2],
    'go-command-exec': [2, 2],
    'go-path-traversal': [1, 2],
    'go-ssrf': [0, 2],
    'go-xss-template': [2, 2],
    'go-insecure-tls': [2, 2],
    'go-weak-rand': [2, 2],
    'go-race-map': [1, 2],
    'go-race-counter': [1, 1],
    'go-race-loopvar': [1, 1],
  });
});

test('patched excerpts stay silent: field FP 0/12', () => {
  let patched = 0;
  for (const c of data.cases) {
    if (!c.patched) continue;
    patched += 1;
    assert.deepEqual(patterns(c, c.patched), [], c.id);
  }
  assert.equal(patched, 12);
});

test('remaining misses are the four named structural cases', () => {
  const misses = data.cases
    .filter((c) => !patterns(c, c.vulnerable).includes(c.pattern))
    .map((c) => c.id)
    .sort();
  assert.deepEqual(misses, [
    'gitea-ssrf', 'hugo-vendor-path', 'otel-map-race',
    'zitadel-ssrf',
  ]);
});
