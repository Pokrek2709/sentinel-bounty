'use strict';
// Round 366: first mobile fixtures + detector.
// Corpus: corpus/mobile/{positive,negative} (20+20 synthetic
// Kotlin/Java Android + Swift iOS + manifest/plist fixtures,
// manifest.json). Gap measured before building: secret-scan
// 0/20, dangerous-call 0/20, hardcoded-credential 2/20,
// insecure-crypto 2/20, insecure-transport 3/20 with 3/20
// negatives flagged (XML namespace noise).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detector = require('../src/detection/mobile-unsafe-patterns');
const { getDetector } = require('../src/detection/detector');
const { buildCapabilityCurriculum } = require('../src/analysis/capability-curriculum');
const curriculumFixture = require('./fixtures/capability-curriculum-r366.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const CORPUS = path.join(__dirname, '..', 'corpus', 'mobile');
const manifest = require('../corpus/mobile/manifest.json');

function runFile(rel) {
  const content = fs.readFileSync(path.join(CORPUS, rel), 'utf8');
  return detector({ content, filename: rel, ...IDS }, IDS);
}

test('corpus positives: 20/20 caught, exactly its pattern family', () => {
  assert.equal(manifest.positive.length, 20);
  for (const entry of manifest.positive) {
    const result = runFile(entry.file);
    assert.equal(result.errors.length, 0, entry.file);
    assert.equal(result.findings.length, 1, `${entry.file} must be caught once`);
    assert.equal(result.findings[0].evidence[0].pattern, entry.pattern, entry.file);
    assert.equal(result.findings[0].confidence, 'potential', entry.file);
  }
});

test('corpus negatives: 20/20 silent (EncryptedSharedPreferences/Keychain/permission/pinning/GCM/CryptoObject/allowlist)', () => {
  assert.equal(manifest.negative.length, 20);
  for (const entry of manifest.negative) {
    const result = runFile(entry.file);
    assert.deepEqual(result.findings, [], `${entry.file} must stay silent`);
    assert.equal(result.errors.length, 0, entry.file);
  }
});

test('per-pattern recall is 2/2 for all ten mobile families', () => {
  const byPattern = {};
  for (const entry of manifest.positive) {
    for (const f of runFile(entry.file).findings) {
      const p = f.evidence[0].pattern;
      byPattern[p] = (byPattern[p] || 0) + 1;
    }
  }
  assert.deepEqual(byPattern, {
    'mobile-biometric-no-crypto': 2,
    'mobile-cleartext-traffic': 2,
    'mobile-deeplink-unvalidated': 2,
    'mobile-exported-component': 2,
    'mobile-hardcoded-secret': 2,
    'mobile-plaintext-storage': 2,
    'mobile-sensitive-log': 2,
    'mobile-tls-trust-all': 2,
    'mobile-weak-crypto': 2,
    'mobile-webview-bridge': 2,
  });
});

test('language gate refuses non-mobile input, scans Kotlin/Swift/XML/plist and unlabeled', () => {
  const content = 'class A { private val apiSecret = "fixture-secret-99" }\n';
  const refused = detector({ content, filename: 'x.sol', ...IDS }, IDS);
  assert.equal(refused.findings.length, 0);
  assert.equal(refused.skipped, 1);
  assert.match(refused.errors[0], /language-mismatch/);
  assert.equal(detector({ content, filename: 'x.kt', ...IDS }, IDS).findings.length, 1);
  assert.equal(detector({ content, language: 'swift', ...IDS }, IDS).findings.length, 1);
  assert.equal(detector({ content, ...IDS }, IDS).findings.length, 1);
});

test('evidence never prints the hardcoded secret value', () => {
  const result = runFile('positive/mobile-hardcoded-01.kt');
  const serialized = JSON.stringify(result.findings);
  assert.ok(!serialized.includes('fixture-keystore-pass-01'));
});

test('field regression: pin inside Stopping/skipping is not a sensitive log (Keeper sweep)', () => {
  const result = detector({
    content: 'import Foundation\nfunc stop() { print("BluetoothPlugin: Stopping scan") }\nfunc skip() { print("Device not connected, skipping") }\n',
    filename: 'BluetoothPlugin.swift', ...IDS,
  }, IDS);
  assert.deepEqual(result.findings, []);
  const real = detector({
    content: 'import Foundation\nfunc f(sessionToken: String) { NSLog("token=%@", sessionToken) }\n',
    filename: 'x.swift', ...IDS,
  }, IDS);
  assert.equal(real.findings.length, 1);
  assert.equal(real.findings[0].evidence[0].pattern, 'mobile-sensitive-log');
});

test('registered in detector registry as mobile-unsafe-patterns', () => {
  const resolved = getDetector('mobile-unsafe-patterns');
  assert.equal(resolved.source, 'mobile-unsafe-patterns');
  assert.equal(typeof resolved.detector, 'function');
});

test('deterministic finding ids; batch and bad-record discipline', () => {
  const content = fs.readFileSync(
    path.join(CORPUS, 'positive', 'mobile-cleartext-02.plist'), 'utf8');
  const one = detector({ content, filename: 'Info.plist', ...IDS }, IDS);
  const two = detector({ content, filename: 'Info.plist', ...IDS }, IDS);
  assert.equal(one.findings[0].finding_id, two.findings[0].finding_id);
  const batch = detector({
    tool: 'lab',
    results: [
      { content, filename: 'Info.plist', ...IDS },
      { filename: 'b.kt', ...IDS },
    ],
  }, IDS);
  assert.equal(batch.findings.length, 1);
  assert.equal(batch.findings[0].discovery_tool, 'lab');
  assert.equal(batch.skipped, 1);
  assert.throws(() => detector(null), /DETECTOR_INVALID_INPUT/);
});

test('curriculum r366: mobile measured fixture-proven, api/npm still unmeasured', () => {
  const result = buildCapabilityCurriculum(
    JSON.parse(JSON.stringify(curriculumFixture.cases.mobileMeasured.input)));
  const byClass = Object.fromEntries(result.classes.map((c) => [c.class, c]));
  assert.equal(byClass.mobile.measured, true);
  assert.equal(byClass.mobile.effectiveLevel, 'fixture-proven');
  assert.equal(byClass.mobile.score, 92);
  assert.deepEqual(byClass.mobile.recall, { caught: 20, total: 20 });
  assert.ok(byClass.mobile.gaps.some((g) => /mobile measured fixture-proven r366/.test(g)));
  assert.ok(byClass.mobile.gaps.some((g) => /runtime\/device/.test(g)));
  assert.equal(byClass.go.measured, true);
  assert.deepEqual(result.denominator.unmeasured, ['api', 'npm']);
  assert.deepEqual(result.priority.map((p) => p.class), ['api', 'npm']);
  assert.equal(result.verdict, 'gaps-open-unmeasured');
});
