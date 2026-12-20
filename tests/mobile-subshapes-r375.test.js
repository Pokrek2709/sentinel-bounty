'use strict';
// Round 375: fixture for the five mobile subshapes r371
// named field-unmeasured (implicit exported via
// intent-filter without android:exported, WebView
// onReceivedSslError handler.proceed(), hardcoded secret in
// strings.xml / manifest meta-data, iOS LAContext
// .evaluatePolicy event-bound biometric, and
// NSAllowsArbitraryLoadsInWebContent).
// Corpus: corpus/mobile-subshapes-r375/ (10 positive + 10
// negative synthetic fixtures, 2+2 per subshape,
// manifest.json). Baseline detector (r371) measured 0/10
// recall, 0/10 FP on this corpus before the extension.
// Fixture-proven only: field recall for the five subshapes
// stays unmeasured (no quotable field case in r371).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detector = require('../src/detection/mobile-unsafe-patterns');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const CORPUS = path.join(__dirname, '..', 'corpus', 'mobile-subshapes-r375');
const manifest = require('../corpus/mobile-subshapes-r375/manifest.json');

function runFile(rel) {
  const content = fs.readFileSync(path.join(CORPUS, rel), 'utf8');
  return detector({ content, filename: rel, ...IDS }, IDS);
}

function runInline(content, filename) {
  return detector({ content, filename, ...IDS }, IDS);
}

test('subshape positives: 10/10 caught, exactly its pattern family', () => {
  assert.equal(manifest.positive.length, 10);
  for (const entry of manifest.positive) {
    const result = runFile(entry.file);
    assert.equal(result.errors.length, 0, entry.file);
    assert.equal(result.findings.length, 1, `${entry.file} must be caught once`);
    assert.equal(result.findings[0].evidence[0].pattern, entry.pattern, entry.file);
    assert.equal(result.findings[0].confidence, 'potential', entry.file);
  }
});

test('subshape negatives: 10/10 silent (exported=false/permission, cancel, placeholder, access control, ATS exception domain)', () => {
  assert.equal(manifest.negative.length, 10);
  for (const entry of manifest.negative) {
    const result = runFile(entry.file);
    assert.deepEqual(result.findings, [], `${entry.file} must stay silent`);
    assert.equal(result.errors.length, 0, entry.file);
  }
});

test('per-subshape recall is 2/2 for all five r371 subshapes', () => {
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
    'mobile-exported-component': 2,
    'mobile-hardcoded-secret': 2,
    'mobile-tls-trust-all': 2,
  });
});

test('evidence never prints the strings.xml / meta-data secret value', () => {
  for (const rel of ['positive/mobile-secret-strings-01.xml',
    'positive/mobile-secret-metadata-02.xml']) {
    const serialized = JSON.stringify(runFile(rel).findings);
    assert.ok(!serialized.includes('fixture-strings-secret-01'), rel);
    assert.ok(!serialized.includes('fixture-metadata-secret-02'), rel);
  }
});

test('implicit-exported precision: launcher and internal components stay silent', () => {
  const launcher = runInline(
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application>'
    + '<activity android:name=".MainActivity"><intent-filter>'
    + '<action android:name="android.intent.action.MAIN" />'
    + '<category android:name="android.intent.category.LAUNCHER" />'
    + '</intent-filter></activity></application></manifest>',
    'AndroidManifest.xml');
  assert.deepEqual(launcher.findings, []);
  const internal = runInline(
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application>'
    + '<activity android:name=".SettingsActivity" /></application></manifest>',
    'AndroidManifest.xml');
  assert.deepEqual(internal.findings, []);
});

test('ssl-error precision: proceed() outside onReceivedSslError stays silent', () => {
  const result = runInline(
    'package fixture\n'
    + 'class C : WebViewClient() {\n'
    + '  override fun onReceivedSslError(v: WebView, h: SslErrorHandler, e: SslError) { h.cancel() }\n'
    + '  fun onProceedClicked(h: SslErrorHandler) { h.proceed() }\n'
    + '}\n',
    'C.kt');
  assert.deepEqual(result.findings, []);
});

test('xml-secret precision: @string reference and non-secret names stay silent', () => {
  const metaRef = runInline(
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application>'
    + '<meta-data android:name="fixture.api_key" android:value="@string/api_key" />'
    + '</application></manifest>',
    'AndroidManifest.xml');
  assert.deepEqual(metaRef.findings, []);
  const shipping = runInline(
    '<resources><string name="shipping_label">fixture-shipping-01</string></resources>',
    'strings.xml');
  assert.deepEqual(shipping.findings, []);
});
