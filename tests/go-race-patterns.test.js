'use strict';
// Round 365: Go goroutine race fixtures + detector.
// Corpus: corpus/go-race/{positive,negative} (12+12 synthetic
// fixtures, manifest.json). Gap measured before building: the
// five r337 generic text detectors and go-unsafe-patterns each
// catch 0/12 positives.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detector = require('../src/detection/go-race-patterns');
const { getDetector } = require('../src/detection/detector');
const { buildCapabilityCurriculum } = require('../src/analysis/capability-curriculum');
const curriculumFixture = require('./fixtures/capability-curriculum-r365.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const CORPUS = path.join(__dirname, '..', 'corpus', 'go-race');
const manifest = require('../corpus/go-race/manifest.json');

function runFile(rel) {
  const content = fs.readFileSync(path.join(CORPUS, rel), 'utf8');
  return detector({ content, filename: rel, ...IDS }, IDS);
}

test('corpus positives: 12/12 caught, exactly its pattern family', () => {
  assert.equal(manifest.positive.length, 12);
  for (const entry of manifest.positive) {
    const result = runFile(entry.file);
    assert.equal(result.errors.length, 0, entry.file);
    assert.equal(result.findings.length, 1, `${entry.file} must be caught once`);
    assert.equal(result.findings[0].evidence[0].pattern, entry.pattern, entry.file);
    assert.equal(result.findings[0].confidence, 'potential', entry.file);
    assert.ok(result.findings[0].evidence[0].enclosing_function, entry.file);
  }
});

test('corpus negatives: 12/12 silent (mutex/atomic/channel-owned/Once/correct WaitGroup)', () => {
  assert.equal(manifest.negative.length, 12);
  for (const entry of manifest.negative) {
    const result = runFile(entry.file);
    assert.deepEqual(result.findings, [], `${entry.file} must stay silent`);
    assert.equal(result.errors.length, 0, entry.file);
  }
});

test('per-pattern recall is 2/2 for all six race families', () => {
  const byPattern = {};
  for (const entry of manifest.positive) {
    for (const f of runFile(entry.file).findings) {
      const p = f.evidence[0].pattern;
      byPattern[p] = (byPattern[p] || 0) + 1;
    }
  }
  assert.deepEqual(byPattern, {
    'go-race-chanclose': 2,
    'go-race-counter': 2,
    'go-race-loopvar': 2,
    'go-race-map': 2,
    'go-race-slot': 2,
    'go-race-waitgroup': 2,
  });
});

test('language gate refuses non-Go input, scans Go and unlabeled', () => {
  const content = 'package x\nvar hits int\nfunc f(n int) { for i := 0; i < n; i++ { go func() { hits++ }() } }\n';
  const refused = detector({ content, filename: 'x.sol', ...IDS }, IDS);
  assert.equal(refused.findings.length, 0);
  assert.equal(refused.skipped, 1);
  assert.match(refused.errors[0], /language-mismatch/);
  assert.equal(detector({ content, filename: 'x.go', ...IDS }, IDS).findings.length, 1);
  assert.equal(detector({ content, language: 'golang', ...IDS }, IDS).findings.length, 1);
});

test('field regressions: local channel names group per function, CAS close and closure Wait stay silent', () => {
  // Mattermost sweep shapes (r365): same local name closed in
  // two different functions is two different channels.
  const locals = detector({
    content: [
      'package x',
      'func a() { tchan := make(chan int, 1); go func() { close(tchan) }(); <-tchan }',
      'func b() { tchan := make(chan int, 1); go func() { close(tchan) }(); <-tchan }',
    ].join('\n'),
    filename: 'x.go', ...IDS,
  }, IDS);
  assert.deepEqual(locals.findings, []);
  // CAS-guarded double close site (websocket_client shape).
  const cas = detector({
    content: [
      'package x',
      'type c struct { closed int32; writeChan chan int }',
      'func (c *c) Close() { if !atomic.CompareAndSwapInt32(&c.closed, 0, 1) { return }; close(c.writeChan) }',
      'func (c *c) writer() { defer func() { if !atomic.CompareAndSwapInt32(&c.closed, 0, 1) { return }; close(c.writeChan) }() }',
    ].join('\n'),
    filename: 'x.go', ...IDS,
  }, IDS);
  assert.deepEqual(cas.findings, []);
  // Wait inside a drain closure defined before the Add loop
  // (import.go shape) runs after Add, not before.
  const drain = detector({
    content: [
      'package x',
      'import "sync"',
      'func run(items []string) { var wg sync.WaitGroup; drain := func() { wg.Wait() }; for _, it := range items { wg.Add(1); go func(it string) { defer wg.Done(); process(it) }(it) }; drain() }',
    ].join('\n'),
    filename: 'x.go', ...IDS,
  }, IDS);
  assert.deepEqual(drain.findings, []);
  // Atomic Add is not a WaitGroup.
  const atomicAdd = detector({
    content: 'package x\nimport "sync/atomic"\nvar hits atomic.Int64\nfunc f() { go func() { hits.Add(1) }() }\n',
    filename: 'x.go', ...IDS,
  }, IDS);
  assert.deepEqual(atomicAdd.findings, []);
});

test('registered in detector registry as go-race-patterns', () => {
  const resolved = getDetector('go-race-patterns');
  assert.equal(resolved.source, 'go-race-patterns');
  assert.equal(typeof resolved.detector, 'function');
});

test('deterministic finding ids; batch and bad-record discipline', () => {
  const content = fs.readFileSync(
    path.join(CORPUS, 'positive', 'go-race-slot-01.go'), 'utf8');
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

test('curriculum r365: go race measured fixture-proven, mobile unmeasured', () => {
  const result = buildCapabilityCurriculum(
    JSON.parse(JSON.stringify(curriculumFixture.cases.goMeasured.input)));
  const byClass = Object.fromEntries(result.classes.map((c) => [c.class, c]));
  assert.equal(byClass.go.measured, true);
  assert.equal(byClass.go.effectiveLevel, 'fixture-proven');
  assert.equal(byClass.go.score, 94);
  assert.deepEqual(byClass.go.recall, { caught: 26, total: 26 });
  assert.ok(byClass.go.gaps.some((g) => /race measured fixture-proven/.test(g)));
  assert.ok(byClass.go.gaps.some((g) => /cross-file/.test(g)));
  assert.equal(byClass.mobile.measured, false);
  assert.equal(byClass.mobile.score, null);
  assert.equal(byClass.mobile.effectiveLevel, 'unmeasured');
  assert.deepEqual(result.denominator.unmeasured, ['api', 'mobile', 'npm']);
  assert.deepEqual(result.priority.map((p) => p.class), ['api', 'mobile', 'npm']);
  assert.equal(result.verdict, 'gaps-open-unmeasured');
});
