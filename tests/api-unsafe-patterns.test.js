'use strict';
// Round 367: first API fixtures + detector.
// Corpus: corpus/api/{positive,negative} (24+24 synthetic
// Node/Express + Python FastAPI/Flask fixtures, manifest.json).
// Gap measured before building: five generic r337 detectors
// 0/24 each; tainted-ssrf 1/24 (+ allowlist negative flagged),
// tainted-sql 1/24, tainted-py-ssrf 0/24 (subset parser refuses
// decorators).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detector = require('../src/detection/api-unsafe-patterns');
const { getDetector } = require('../src/detection/detector');
const { buildCapabilityCurriculum } = require('../src/analysis/capability-curriculum');
const curriculumFixture = require('./fixtures/capability-curriculum-r367.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const CORPUS = path.join(__dirname, '..', 'corpus', 'api');
const manifest = require('../corpus/api/manifest.json');

function runFile(rel) {
  const content = fs.readFileSync(path.join(CORPUS, rel), 'utf8');
  return detector({ content, filename: rel, ...IDS }, IDS);
}

test('corpus positives: 24/24 caught, exactly its pattern family', () => {
  assert.equal(manifest.positive.length, 24);
  for (const entry of manifest.positive) {
    const result = runFile(entry.file);
    assert.equal(result.errors.length, 0, entry.file);
    assert.equal(result.findings.length, 1, `${entry.file} must be caught once`);
    assert.equal(result.findings[0].evidence[0].pattern, entry.pattern, entry.file);
    assert.equal(result.findings[0].confidence, 'potential', entry.file);
  }
});

test('corpus negatives: 24/24 silent (ownership/auth+role/allowlist/JWT verify/CORS allowlist/rate limit/signature/tenant scope)', () => {
  assert.equal(manifest.negative.length, 24);
  for (const entry of manifest.negative) {
    const result = runFile(entry.file);
    assert.deepEqual(result.findings, [], `${entry.file} must stay silent`);
    assert.equal(result.errors.length, 0, entry.file);
  }
});

test('per-pattern recall is 2/2 for all twelve API families', () => {
  const byPattern = {};
  for (const entry of manifest.positive) {
    for (const f of runFile(entry.file).findings) {
      const p = f.evidence[0].pattern;
      byPattern[p] = (byPattern[p] || 0) + 1;
    }
  }
  assert.deepEqual(byPattern, {
    'api-cors-wildcard-credentials': 2,
    'api-error-stack-leak': 2,
    'api-idor': 2,
    'api-injection': 2,
    'api-jwt-weak': 2,
    'api-mass-assignment': 2,
    'api-missing-auth': 2,
    'api-pagination-uncapped': 2,
    'api-rate-limit-missing': 2,
    'api-ssrf': 2,
    'api-tenant-filter-missing': 2,
    'api-webhook-no-signature': 2,
  });
});

test('language gate refuses non-API input, scans JS/TS/Python and unlabeled', () => {
  const content = "const jwt = require('jsonwebtoken');\nfunction v(t) { return jwt.verify(t, process.env.S, { algorithms: ['none'] }); }\n";
  const refused = detector({ content, filename: 'x.sol', ...IDS }, IDS);
  assert.equal(refused.findings.length, 0);
  assert.equal(refused.skipped, 1);
  assert.match(refused.errors[0], /language-mismatch/);
  assert.equal(detector({ content, filename: 'x.js', ...IDS }, IDS).findings.length, 1);
  assert.equal(detector({ content, language: 'fastapi', ...IDS }, IDS).findings.length, 1);
  assert.equal(detector({ content, ...IDS }, IDS).findings.length, 1);
});

test('evidence never prints the JWT secret value', () => {
  const result = detector({
    content: 'import jwt\ndef issue(uid):\n    return jwt.encode({"sub": uid, "exp": 9999999999}, "secret", algorithm="HS256")\n',
    filename: 'auth.py', ...IDS,
  }, IDS);
  assert.equal(result.findings.length, 1);
  assert.ok(!JSON.stringify(result.findings).includes('"secret"'));
});

test('field shape: client fetch of a fixed URL and auth-guarded mutating route stay silent (Keeper sweep shape)', () => {
  const client = detector({
    content: "export async function load() { const r = await fetch('https://api.example.com/items'); return r.json(); }\n",
    filename: 'client.ts', ...IDS,
  }, IDS);
  assert.deepEqual(client.findings, []);
  const guarded = detector({
    content: "router.delete('/api/admin/users/:id', requireAuth, requireRole('admin'), async (req, res) => { await User.deleteOne({ _id: req.params.id }); });\n",
    filename: 'admin.js', ...IDS,
  }, IDS);
  assert.deepEqual(guarded.findings, []);
});

test('registered in detector registry as api-unsafe-patterns', () => {
  const resolved = getDetector('api-unsafe-patterns');
  assert.equal(resolved.source, 'api-unsafe-patterns');
  assert.equal(typeof resolved.detector, 'function');
});

test('deterministic finding ids; batch and bad-record discipline', () => {
  const content = fs.readFileSync(
    path.join(CORPUS, 'positive', 'api-cors-01.js'), 'utf8');
  const one = detector({ content, filename: 'app.js', ...IDS }, IDS);
  const two = detector({ content, filename: 'app.js', ...IDS }, IDS);
  assert.equal(one.findings[0].finding_id, two.findings[0].finding_id);
  const batch = detector({
    tool: 'lab',
    results: [
      { content, filename: 'app.js', ...IDS },
      { filename: 'b.py', ...IDS },
    ],
  }, IDS);
  assert.equal(batch.findings.length, 1);
  assert.equal(batch.findings[0].discovery_tool, 'lab');
  assert.equal(batch.skipped, 1);
  assert.throws(() => detector(null), /DETECTOR_INVALID_INPUT/);
});

test('curriculum r367: api measured fixture-proven, npm sole unmeasured', () => {
  const result = buildCapabilityCurriculum(
    JSON.parse(JSON.stringify(curriculumFixture.cases.apiMeasured.input)));
  const byClass = Object.fromEntries(result.classes.map((c) => [c.class, c]));
  assert.equal(byClass.api.measured, true);
  assert.equal(byClass.api.effectiveLevel, 'fixture-proven');
  assert.equal(byClass.api.score, 92);
  assert.deepEqual(byClass.api.recall, { caught: 24, total: 24 });
  assert.ok(byClass.api.gaps.some((g) => /api measured fixture-proven r367/.test(g)));
  assert.ok(byClass.api.gaps.some((g) => /two-account/.test(g)));
  assert.equal(byClass.mobile.measured, true);
  assert.deepEqual(result.denominator.unmeasured, ['npm']);
  assert.deepEqual(result.priority.map((p) => p.class), ['npm']);
  assert.equal(result.verdict, 'gaps-open-unmeasured');
});
