'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const {
  buildHeatMapSelection,
} = require('../src/analysis/heat-map-selection');
const fixture = require('./fixtures/heat-map-selection-r357.json');

const clone = (v) => JSON.parse(JSON.stringify(v));
const mixed = () => buildHeatMapSelection(
  fixture.cases.mixedSelected.input);
const surface = (r, id) => r.surfaces.find((s) => s.id === id);

test('fixture cases build with expected verdicts and denominators', () => {
  for (const [name, c] of Object.entries(fixture.cases)) {
    const r = buildHeatMapSelection(c.input);
    assert.equal(r.verdict, c.expectedVerdict, name);
    assert.equal(r.selected ? r.selected.surfaceId : null,
      c.expectedSelected, name);
    for (const [k, v] of Object.entries(c.expected)) {
      assert.equal(r.denominator[k], v, `${name}.${k}`);
    }
    assert.equal(r.denominator.privateDuplicates.status, 'unreachable');
    assert.equal(
      r.denominator.honestSettled
        + r.denominator.honestUnprovenOrUnreachable,
      r.denominator.honestTotal, `${name} honest split`);
    assert.deepEqual(r.findings, [], `${name} findings always empty`);
    // Combined score exists only when a path is selected.
    assert.equal(r.combinedScore === null, r.selected === null, name);
  }
});

test('exactly one path, with falsifier, never a finding', () => {
  const r = mixed();
  assert.equal(r.summary.selected, 1);
  assert.equal(r.selected.surfaceId, 'export-api');
  assert.ok(r.selected.falsifier.length > 0);
  assert.ok(r.selected.hypothesis.length > 0);
  assert.equal(r.selected.finding, false);
  assert.equal(r.selected.severity, null);
  assert.equal(r.selected.touchAllowed, false);
  assert.equal(r.selected.marginOverRunnerUp, 27);
  assert.equal(r.selected.runnerUpSurfaceId, 'billing-web');
  assert.deepEqual(r.rankedSurfaceIds, ['export-api', 'billing-web']);
  for (const s of r.surfaces) {
    assert.equal(s.finding, false, s.id);
    assert.equal(s.severity, null, s.id);
    assert.equal(s.touchAllowed, false, s.id);
  }
});

test('smell and health combine into the combined score', () => {
  const r = mixed();
  assert.equal(r.smell.score, 63);
  assert.equal(r.smell.verdict, 'prioritas');
  assert.equal(r.smell.confidence, 0.9);
  assert.equal(r.health.score, 83.25);
  assert.equal(r.health.confidence, 1);
  assert.equal(r.selected.heatScore, 83.5);
  // 0.4*63 + 0.3*83.25 + 0.3*83.5
  assert.equal(r.combinedScore, 75.22);
  assert.equal(r.combinedConfidence, 0.9);
});

test('hottest surface loses when evidence is unreachable', () => {
  const r = mixed();
  const legacy = surface(r, 'legacy-import');
  assert.ok(legacy.score > r.selected.heatScore);
  assert.equal(legacy.eligible, false);
  assert.ok(legacy.blockers.some((b) => b.includes('evidenceReachability')));
  const cold = buildHeatMapSelection(fixture.cases.coldNoEligible.input);
  assert.equal(surface(cold, 'admin-console').eligible, false);
  assert.equal(cold.verdict, 'no-eligible-surface');
});

test('unknown signals are not zero: ceiling, confidence, cap', () => {
  const r = mixed();
  const mystery = surface(r, 'mystery-sync');
  assert.equal(mystery.score, 17);
  assert.equal(mystery.scoreCeiling, 97);
  assert.equal(mystery.confidence, 0.2);
  assert.equal(mystery.eligible, false);
  const unknown = mystery.signals.filter((s) => s.status === 'unknown');
  assert.equal(unknown.length, 5);
  for (const s of unknown) {
    assert.equal(s.points, 0);
    assert.ok(s.weight > 0);
    assert.ok(s.reason.includes('never read as zero'));
  }
  // Known 'none' is a checked zero and keeps confidence — the two
  // must not collapse.
  const cold = buildHeatMapSelection(fixture.cases.coldNoEligible.input);
  const statik = surface(cold, 'static-pages');
  assert.equal(statik.confidence, 1);
  assert.equal(statik.scoreCeiling, statik.score);
});

test('unknown evidence reachability alone blocks selection', () => {
  const input = clone(fixture.cases.mixedSelected.input);
  const s = input.surfaces[0];
  s.signals = {
    dataSensitivity: 'extreme', recentChange: 'extreme',
    stateComplexity: 'extreme', siblingDifference: 'extreme',
    classHistory: 'extreme',
    // evidenceReachability omitted = unknown, confidence 0.85
  };
  const r = buildHeatMapSelection(input);
  const top = surface(r, 'export-api');
  assert.equal(top.confidence, 0.85);
  assert.equal(top.eligible, false);
  assert.ok(top.blockers.some((b) => b.includes('unknown')));
  assert.equal(r.selected.surfaceId, 'billing-web');
});

test('anti-AI and capital are hard no-go however hot', () => {
  const anti = buildHeatMapSelection(fixture.cases.antiAiNoGo.input);
  assert.equal(anti.verdict, 'no-go');
  assert.equal(anti.selected, null);
  assert.ok(anti.gates[0].includes('prohibits AI'));
  const input = clone(fixture.cases.mixedSelected.input);
  input.program.capitalRequired = true;
  const cap = buildHeatMapSelection(input);
  assert.equal(cap.verdict, 'no-go');
  assert.equal(cap.selected, null);
  assert.ok(cap.gates[0].includes('capital required'));
});

test('unknown capital / unstated AI blocks as needs-evidence', () => {
  const cap = buildHeatMapSelection(fixture.cases.capitalUnknown.input);
  assert.equal(cap.verdict, 'needs-evidence');
  assert.equal(cap.selected, null);
  const input = clone(fixture.cases.mixedSelected.input);
  delete input.program.capitalRequired;
  assert.equal(buildHeatMapSelection(input).verdict, 'needs-evidence');
  const input2 = clone(fixture.cases.mixedSelected.input);
  input2.program.health.aiPolicy = 'unstated';
  const r2 = buildHeatMapSelection(input2);
  assert.equal(r2.verdict, 'needs-evidence');
  assert.ok(r2.gates[0].includes('never read as allowed'));
  const input3 = clone(fixture.cases.mixedSelected.input);
  delete input3.program.health.aiPolicy;
  assert.equal(buildHeatMapSelection(input3).verdict, 'needs-evidence');
});

test('missing smell / health data is needs-evidence, not zero', () => {
  const input = clone(fixture.cases.mixedSelected.input);
  delete input.smell;
  const r = buildHeatMapSelection(input);
  assert.equal(r.verdict, 'needs-evidence');
  assert.equal(r.smell.confidence, 0);
  assert.equal(r.smell.scoreCeiling, 100);
  const input2 = clone(fixture.cases.mixedSelected.input);
  input2.program.health = { aiPolicy: 'allowed' };
  const r2 = buildHeatMapSelection(input2);
  assert.equal(r2.verdict, 'needs-evidence');
  assert.ok(r2.health.unknownSignals.includes('triage'));
  assert.ok(r2.health.scoreCeiling > r2.health.score);
});

test('smell skip and poor health override a hot heat map', () => {
  const input = clone(fixture.cases.mixedSelected.input);
  input.smell = {
    programAgeDays: 900,
    audit: { depth: 'multiple-deep', completedCount: 5 },
    recentSourceChange: { level: 'none' },
    teamSize: 300,
    configHygiene: { level: 'tidy', discrepancies: 0 },
    rewardCrowding: { maxRewardUsd: 500, crowd: 'high', paidBands: 1 },
  };
  const r = buildHeatMapSelection(input);
  assert.equal(r.smell.verdict, 'skip');
  assert.equal(r.verdict, 'program-skip');
  assert.equal(r.selected, null);
  const input2 = clone(fixture.cases.mixedSelected.input);
  input2.program.health = {
    triage: 'unresponsive', scopeClarity: 'vague',
    chaining: 'prohibited', payout: 'unreliable',
    aiPolicy: 'allowed',
  };
  const r2 = buildHeatMapSelection(input2);
  assert.equal(r2.verdict, 'program-skip');
  assert.ok(r2.gates[0].includes('program health'));
});

test('out-of-scope is context only, unknown scope unreachable', () => {
  const r = mixed();
  const partner = surface(r, 'partner-feed');
  assert.equal(partner.score, 100);
  assert.equal(partner.eligible, false);
  assert.equal(r.denominator.surfacesOutContextOnly, 1);
  assert.equal(r.denominator.honestTotal, 6);
  const beta = surface(r, 'beta-search');
  assert.equal(beta.eligible, false);
  assert.ok(beta.blockers[0].includes('needsScopeDecision'));
  assert.ok(r.warnings.some((w) => w.includes('beta-search')));
});

test('health unknown levels: chaining unstated, payout no-history', () => {
  const input = clone(fixture.cases.mixedSelected.input);
  input.program.health.chaining = 'unstated';
  input.program.health.payout = 'no-history';
  const r = buildHeatMapSelection(input);
  assert.deepEqual(r.health.unknownSignals.sort(),
    ['chaining', 'payout']);
  assert.equal(r.health.confidence, 0.65);
  // Still selectable: confidence >= 0.6 and score stays healthy.
  assert.equal(r.verdict, 'selected');
});

test('tie broken deterministically by id and flagged', () => {
  const input = clone(fixture.cases.mixedSelected.input);
  input.surfaces = [input.surfaces[0], clone(input.surfaces[0])];
  input.surfaces[1].id = 'aaa-export';
  const r = buildHeatMapSelection(input);
  assert.equal(r.selected.surfaceId, 'aaa-export');
  assert.equal(r.selected.tie, true);
  assert.ok(r.gates.some((g) => g.includes('tie')));
});

test('caller claims and invalid input throw fail-closed', () => {
  const bad = (mutate, pattern) => {
    const input = clone(fixture.cases.mixedSelected.input);
    mutate(input);
    assert.throws(() => buildHeatMapSelection(input), pattern);
  };
  bad((i) => { i.surfaces[0].severity = 'high'; }, /caller claim/);
  bad((i) => { i.surfaces[0].selected = true; }, /caller claim/);
  bad((i) => { i.program.score = 99; }, /caller claim/);
  bad((i) => { i.smell.score = 99; }, /smell signals invalid/);
  bad((i) => { i.surfaces[0].signals.dataSensitivity = 'spicy'; },
    /dataSensitivity/);
  bad((i) => { i.surfaces[0].signals.bogus = 'high'; }, /unknown field/);
  bad((i) => { i.surfaces[1].id = i.surfaces[0].id; }, /duplicate/);
  bad((i) => { delete i.surfaces[0].falsifier; }, /falsifier/);
  bad((i) => { delete i.surfaces[0].hypothesis; }, /hypothesis/);
  bad((i) => { i.surfaces[0].scope = 'maybe'; }, /scope/);
  bad((i) => { i.program.health.aiPolicy = 'encouraged'; }, /aiPolicy/);
  bad((i) => { i.program.capitalRequired = 'cheap'; }, /capitalRequired/);
  bad((i) => { i.surfaces = []; }, /non-empty/);
  bad((i) => { i.smell.name = 'Other'; }, /contradicts/);
});

test('CLI exit codes: selected 0, no-selection 1, error 2', () => {
  const cli = path.join(__dirname, '..', 'scripts',
    'heat-map-selection.cjs');
  const fixturePath = path.join(__dirname, 'fixtures',
    'heat-map-selection-r357.json');
  const run = (args) => {
    try {
      const stdout = execFileSync('node', [cli, ...args],
        { encoding: 'utf8' });
      return { status: 0, stdout };
    } catch (error) {
      return { status: error.status, stdout: error.stdout || '' };
    }
  };
  const ok = run(['--input', fixturePath, '--case', 'mixedSelected']);
  assert.equal(ok.status, 0);
  assert.equal(JSON.parse(ok.stdout).selected.surfaceId, 'export-api');
  const noGo = run(['--input', fixturePath, '--case', 'antiAiNoGo']);
  assert.equal(noGo.status, 1);
  assert.equal(JSON.parse(noGo.stdout).verdict, 'no-go');
  assert.equal(run([]).status, 2);
  assert.equal(run(['--input', fixturePath]).status, 2);
});
