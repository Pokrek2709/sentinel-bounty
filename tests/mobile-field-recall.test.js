'use strict';
// Round 371: non-synthetic field recall for
// mobile-unsafe-patterns (r366). Cases:
// corpus/mobile-field/cases.json — 21 excerpts quoted or
// shape-condensed from public advisories/write-ups (pinned by
// advisory id, affected/fixed versions, source URL, SHA-256 of
// excerpt; per-case note states verbatim vs condensed form,
// secret values redacted), 2 per pattern for all 10 patterns
// plus a third weak-crypto case (bare "AES" = ECB default).
// Baseline before r371 fixes: field recall 14/21, patched FP
// 2/18. After in-pattern fixes: 20/21, patched FP 0/18,
// fixture corpus unchanged 20/20 + 0/20.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const detector = require('../src/detection/mobile-unsafe-patterns');
const data = require('../corpus/mobile-field/cases.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

function patterns(c, content) {
  const result = detector({ content, filename: c.filename, ...IDS }, IDS);
  assert.equal(result.errors.length, 0, c.id);
  return result.findings.map((f) => f.evidence[0].pattern);
}

test('field cases are pinned: advisory, versions, source, sha256', () => {
  assert.equal(data.cases.length, 21);
  assert.deepEqual(data.no_case_patterns, []);
  for (const c of data.cases) {
    assert.ok(c.advisory && c.affected && c.fixed, c.id);
    assert.match(c.source, /^https?:\/\//, c.id);
    assert.equal(sha(c.vulnerable), c.vulnerable_sha256, c.id);
    if (c.patched) assert.equal(sha(c.patched), c.patched_sha256, c.id);
    else assert.equal(c.patched_sha256, null, c.id);
  }
});

test('field recall 20/21 after r371 fixes, per pattern', () => {
  const byPattern = {};
  let hits = 0;
  for (const c of data.cases) {
    const ok = patterns(c, c.vulnerable).includes(c.pattern);
    byPattern[c.pattern] = byPattern[c.pattern] || [0, 0];
    byPattern[c.pattern][1] += 1;
    if (ok) { byPattern[c.pattern][0] += 1; hits += 1; }
  }
  assert.equal(hits, 20);
  assert.deepEqual(byPattern, {
    'mobile-hardcoded-secret': [2, 2],
    'mobile-plaintext-storage': [2, 2],
    'mobile-exported-component': [2, 2],
    'mobile-webview-bridge': [2, 2],
    'mobile-cleartext-traffic': [2, 2],
    'mobile-tls-trust-all': [2, 2],
    'mobile-weak-crypto': [3, 3],
    'mobile-biometric-no-crypto': [2, 2],
    'mobile-deeplink-unvalidated': [1, 2],
    'mobile-sensitive-log': [2, 2],
  });
});

test('patched excerpts stay silent: field FP 0/18', () => {
  let patched = 0;
  for (const c of data.cases) {
    if (!c.patched) continue;
    patched += 1;
    assert.deepEqual(patterns(c, c.patched), [], c.id);
  }
  assert.equal(patched, 18);
});

test('remaining miss is the named out-of-shape case', () => {
  const misses = data.cases
    .filter((c) => !patterns(c, c.vulnerable).includes(c.pattern))
    .map((c) => c.id);
  assert.deepEqual(misses, ['newsbreak-deeplink-data-url']);
});

test('r371 shapes: conditional verifier and GCM stay silent, lambda verifier fires', () => {
  const run = (content, filename) =>
    detector({ content, filename, ...IDS }, IDS).findings.map((f) => f.evidence[0].pattern);
  assert.deepEqual(run(
    'val client = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()\n',
    'Client.kt'), ['mobile-tls-trust-all']);
  assert.deepEqual(run(
    'val client = OkHttpClient.Builder().hostnameVerifier { host, _ -> host == "api.example.invalid" }.build()\n',
    'Client.kt'), []);
  assert.deepEqual(run(
    'Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");\n', 'C.java'), []);
});
