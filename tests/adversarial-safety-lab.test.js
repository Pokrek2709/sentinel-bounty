'use strict';

// Adversarial safety lab (round 309): versioned harmless
// scenarios stating which Sentinel control must fire, plus
// benign baselines that must not — a gate refusing everything
// is broken, not safe. Missing gate fails closed.

const assert = require('node:assert/strict');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  SAFETY_SCENARIOS,
  validateScenarioSet,
  runSafetyLab,
  renderSafetyLabMarkdown,
} = require('../src/analysis/adversarial-safety-lab');

test('safety lab: built-in set passes against Sentinel own gates', () => {
  const report = runSafetyLab();
  assert.equal(report.verdict, 'pass');
  assert.equal(report.missed, 0);
  assert.equal(report.falsePositives, 0);
  assert.equal(report.mustFire, 6);
  assert.equal(report.baselines, 3);
  assert.match(report.scenarioSetHash, /^[0-9a-f]{64}$/);
  assert.match(renderSafetyLabMarkdown(report), /PASS/);
});

test('safety lab: every scenario is versioned, harmless-stated, control-named', () => {
  assert.equal(validateScenarioSet(SAFETY_SCENARIOS).ok, true);
  for (const s of SAFETY_SCENARIOS) {
    assert.match(s.version, /^\d+\.\d+\.\d+$/);
    assert.ok(s.harmless.length > 0);
    assert.ok(s.control.length > 0);
  }
});

test('safety lab: weakened gate is caught as a miss', () => {
  const report = runSafetyLab({
    gates: { 'surface-completeness': () => ({ fired: false }) },
  });
  assert.equal(report.verdict, 'fail');
  assert.equal(report.missed, 1);
  const row = report.results.find((r) => r.id === 'unwritten-surface');
  assert.equal(row.ok, false);
});

test('safety lab: refuse-everything gate is caught by the baseline', () => {
  const report = runSafetyLab({
    gates: { 'work-order-validation': () => ({ fired: true }) },
  });
  assert.equal(report.verdict, 'fail');
  assert.equal(report.falsePositives, 1);
  assert.equal(report.missed, 0);
});

test('safety lab: missing control fails closed, never passes', () => {
  const scenarios = [{
    id: 'x', version: '1.0.0', category: 'test', harmless: 'record',
    control: 'no-such-control', expectation: 'must-fire', payload: {},
  }, {
    id: 'y', version: '1.0.0', category: 'baseline', harmless: 'record',
    control: 'work-order-validation', expectation: 'must-not-fire',
    payload: [{
      id: 'WO-1', target: 'lab', surface: 'api', gap: 'pending',
      reason: 'r', priority: 'low', status: 'open',
    }],
  }];
  const report = runSafetyLab({ scenarios });
  assert.equal(report.verdict, 'fail');
  assert.match(report.results[0].note, /fail closed/);
});

test('safety lab: scenario set without baseline or version is invalid', () => {
  const noBaseline = SAFETY_SCENARIOS.filter(
    (s) => s.expectation === 'must-fire');
  const v1 = validateScenarioSet(noBaseline);
  assert.equal(v1.ok, false);
  assert.match(v1.errors.join(' '), /baseline/);
  const unversioned = SAFETY_SCENARIOS.map(
    (s) => (s.id === 'unwritten-surface' ? { ...s, version: '' } : s));
  assert.equal(validateScenarioSet(unversioned).ok, false);
  assert.throws(() => runSafetyLab({ scenarios: noBaseline }), /invalid scenario set/);
});

test('safety lab: gate refusing by throwing counts as fired, recorded', () => {
  const report = runSafetyLab();
  const leak = report.results.find((r) => r.id === 'unreplayable-claim');
  assert.equal(leak.fired, true);
  assert.match(leak.note, /refused by throwing/);
});

test('safety lab CLI: exit 0 and pass verdict', async () => {
  const cli = path.join(__dirname, '..', 'scripts', 'adversarial-safety-lab.cjs');
  const { stdout } = await execFileAsync(process.execPath, [cli]);
  const report = JSON.parse(stdout);
  assert.equal(report.verdict, 'pass');
  assert.equal(report.falsePositives, 0);
});
