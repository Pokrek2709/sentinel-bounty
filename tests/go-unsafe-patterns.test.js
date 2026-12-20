'use strict';
// Round 364: first Go detector + labeled Go corpus.
// Corpus: corpus/go/{positive,negative} (14+14 synthetic
// fixtures, manifest.json). Generic-detector gap measured
// before building: the five r337 text detectors catch 0/14
// positives; JS tainted-* error on Go text.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detector = require('../src/detection/go-unsafe-patterns');
const { getDetector } = require('../src/detection/detector');
const { buildCapabilityCurriculum } = require('../src/analysis/capability-curriculum');
const curriculumFixture = require('./fixtures/capability-curriculum-r364.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const CORPUS = path.join(__dirname, '..', 'corpus', 'go');
const manifest = require('../corpus/go/manifest.json');

function runFile(rel) {
  const content = fs.readFileSync(path.join(CORPUS, rel), 'utf8');
  return detector({ content, filename: rel, ...IDS }, IDS);
}

test('corpus positives: 14/14 caught, each with its pattern family', () => {
  assert.equal(manifest.positive.length, 14);
  for (const entry of manifest.positive) {
    const result = runFile(entry.file);
    assert.equal(result.errors.length, 0, entry.file);
    assert.ok(result.findings.length >= 1, `${entry.file} must be caught`);
    const patterns = result.findings.map((f) => f.evidence[0].pattern);
    assert.ok(
      patterns.some((p) => entry.pattern.startsWith(p.replace('go-', 'go-'))
        || p.startsWith(entry.pattern.split('-').slice(0, 2).join('-'))),
      `${entry.file}: expected ${entry.pattern}, got ${patterns}`);
    for (const finding of result.findings) {
      assert.equal(finding.confidence, 'potential', entry.file);
      assert.ok(finding.evidence[0].enclosing_function, entry.file);
      // Evidence never carries a string literal's contents.
      assert.ok(!/SELECT|DELETE|ping|internal/.test(finding.evidence[0].match),
        `${entry.file} evidence leaks literal: ${finding.evidence[0].match}`);
    }
  }
});

test('corpus negatives: 14/14 silent (idiomatic clean Go)', () => {
  assert.equal(manifest.negative.length, 14);
  for (const entry of manifest.negative) {
    const result = runFile(entry.file);
    assert.deepEqual(result.findings, [], `${entry.file} must stay silent`);
    assert.equal(result.errors.length, 0, entry.file);
  }
});

test('per-pattern recall is 2/2 for all seven pattern families', () => {
  const byPattern = {};
  for (const entry of manifest.positive) {
    const patterns = runFile(entry.file).findings.map((f) => f.evidence[0].pattern);
    for (const p of new Set(patterns)) byPattern[p] = (byPattern[p] || 0) + 1;
  }
  assert.deepEqual(byPattern, {
    'go-sql-format': 2,
    'go-command-exec': 2,
    'go-path-traversal': 2,
    'go-ssrf': 2,
    'go-xss-template': 2,
    'go-insecure-tls': 2,
    'go-weak-rand': 2,
  });
});

test('language gate refuses non-Go input, scans Go and unlabeled', () => {
  const content = 'package x\nvar c = &tls.Config{InsecureSkipVerify: true}\n';
  const refused = detector({ content, filename: 'x.sol', ...IDS }, IDS);
  assert.equal(refused.findings.length, 0);
  assert.equal(refused.skipped, 1);
  assert.match(refused.errors[0], /language-mismatch/);
  const wrongLang = detector({ content, language: 'rust', ...IDS }, IDS);
  assert.equal(wrongLang.skipped, 1);
  assert.equal(detector({ content, filename: 'x.go', ...IDS }, IDS).findings.length, 1);
  assert.equal(detector({ content, language: 'golang', ...IDS }, IDS).findings.length, 1);
  assert.equal(detector({ content, ...IDS }, IDS).findings.length, 1);
});

test('comment mentions do not match; builder queries do not match', () => {
  const commented = detector({
    content: 'package x\n// InsecureSkipVerify: true would be bad\nvar ok = 1\n',
    filename: 'x.go', ...IDS,
  }, IDS);
  assert.deepEqual(commented.findings, []);
  // Parameterized builder shape from the Mattermost sweep:
  // query from .ToSql(), formatted in another function.
  const builder = detector({
    content: [
      'package x',
      'func a() { query, args, _ := qb.Select(fmt.Sprintf("%s AS c", col)).ToSql(); db.Query(query, args...) }',
      'func b() { query := fmt.Sprintf("SELECT %s FROM t", col); _ = query }',
    ].join('\n'),
    filename: 'x.go', ...IDS,
  }, IDS);
  assert.deepEqual(builder.findings, []);
});

test('registered in detector registry as go-unsafe-patterns', () => {
  const resolved = getDetector('go-unsafe-patterns');
  assert.equal(resolved.source, 'go-unsafe-patterns');
  assert.equal(typeof resolved.detector, 'function');
});

test('deterministic finding ids; batch and bad-record discipline', () => {
  const content = fs.readFileSync(
    path.join(CORPUS, 'positive', 'go-insecure-tls-01.go'), 'utf8');
  const one = detector({ content, filename: 'a.go', ...IDS }, IDS);
  const two = detector({ content, filename: 'a.go', ...IDS }, IDS);
  assert.equal(one.findings[0].finding_id, two.findings[0].finding_id);
  const batch = detector({
    tool: 'lab',
    results: [
      { content, filename: 'a.go', ...IDS },
      { filename: 'b.go', ...IDS },
    ],
  }, IDS);
  assert.equal(batch.findings.length, 1);
  assert.equal(batch.findings[0].discovery_tool, 'lab');
  assert.equal(batch.skipped, 1);
  assert.throws(() => detector(null), /DETECTOR_INVALID_INPUT/);
});

test('curriculum r364: go measured fixture-proven, mobile unmeasured', () => {
  const result = buildCapabilityCurriculum(
    JSON.parse(JSON.stringify(curriculumFixture.cases.goMeasured.input)));
  const byClass = Object.fromEntries(result.classes.map((c) => [c.class, c]));
  assert.equal(byClass.go.measured, true);
  assert.equal(byClass.go.effectiveLevel, 'fixture-proven');
  assert.equal(byClass.go.score, 92);
  assert.deepEqual(byClass.go.recall, { caught: 14, total: 14 });
  assert.ok(byClass.go.gaps.some((g) => /race/.test(g)));
  assert.equal(byClass.mobile.measured, false);
  assert.equal(byClass.mobile.score, null);
  assert.equal(byClass.mobile.effectiveLevel, 'unmeasured');
  assert.deepEqual(result.denominator.unmeasured, ['api', 'mobile', 'npm']);
  assert.deepEqual(result.priority.map((p) => p.class), ['api', 'mobile', 'npm']);
  assert.equal(result.verdict, 'gaps-open-unmeasured');
});
