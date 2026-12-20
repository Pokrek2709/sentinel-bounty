'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const { scoreTarget, WEIGHTS } = require('../src/analysis/target-smell');
const fixture = require('./fixtures/target-smell-cases-r282.json');

// Retrospective discrimination (r282): signals encoded only from the
// round docs (see fixture notes). Maxy produced 12 submitted
// reports; Rysk/Zama/Aleo were honestly empty; Hookdeck/Ticko
// produced nothing confirmed but were not obviously dead targets.
test('retrospective: Maxy prioritas, Rysk/Zama/Aleo skip, Hookdeck/Ticko watchlist', () => {
  const results = {};
  for (const [name, c] of Object.entries(fixture.cases)) {
    results[name] = scoreTarget(c.input);
    assert.equal(results[name].verdict, c.expectedVerdict,
      `${name}: score ${results[name].score} conf ${results[name].confidence}`);
  }
  assert.ok(results.maxy.score >= 50);
  for (const low of ['rysk', 'zama', 'aleo']) {
    assert.ok(results[low].score < 30, `${low} score ${results[low].score}`);
    assert.ok(results[low].score < results.hookdeck.score);
    assert.ok(results[low].score < results.ticko.score);
  }
  assert.ok(results.maxy.score > results.ticko.score);
  assert.ok(results.maxy.score > results.hookdeck.score);
});

test('every signal carries points, weight, status, and a reason', () => {
  const r = scoreTarget(fixture.cases.maxy.input);
  assert.equal(r.signals.length, 7);
  for (const s of r.signals) {
    assert.equal(s.weight, WEIGHTS[s.signal]);
    assert.ok(s.reason.length > 0);
    if (s.status === 'known') assert.ok(s.points >= 0 && s.points <= s.weight);
    else assert.equal(s.points, 0);
  }
  assert.equal(Object.values(WEIGHTS).reduce((a, b) => a + b, 0), 100);
});

test('fail-closed: no signals at all is skip with confidence 0, ceiling 100', () => {
  const r = scoreTarget({ name: 'Unknown' });
  assert.equal(r.score, 0);
  assert.equal(r.scoreCeiling, 100);
  assert.equal(r.confidence, 0);
  assert.equal(r.verdict, 'skip');
  assert.ok(r.signals.every((s) => s.status === 'unknown'));
  assert.match(r.verdictReason, /insufficient data/);
});

test('fail-closed: unknown is not clean — missing signals cap prioritas at watchlist', () => {
  // audit 25 + config 15 + reward 15 = 55 points, but only 55% of
  // the scale is known, so this must not read as prioritas.
  const r = scoreTarget({
    name: 'Partial',
    audit: { depth: 'none', completedCount: 0 },
    configHygiene: { level: 'major-drift', discrepancies: 2 },
    rewardCrowding: { maxRewardUsd: 100000, crowd: 'low', paidBands: 4 },
  });
  assert.equal(r.score, 55);
  assert.equal(r.confidence, 0.55);
  assert.equal(r.verdict, 'watchlist');
  assert.match(r.verdictReason, /capped at watchlist/);
});

test('r362: one maximally strong signal alone is watchlist-capped, not auto-skip', () => {
  // Pre-r362 this was skip (confidence < 0.35 forced skip however
  // strong the known signal). Field calibration r362: missing
  // signals lower confidence and cap the verdict, they do not
  // erase a maximal known signal. Adjusted 25 + 75*0.25 = 43.75.
  const r = scoreTarget({ name: 'Thin', audit: { depth: 'none', completedCount: 0 } });
  assert.equal(r.score, 25);
  assert.equal(r.confidence, 0.25);
  assert.equal(r.adjustedScore, 43.75);
  assert.equal(r.verdict, 'watchlist');
});

test('known-clean signals score low with high confidence (not unknown)', () => {
  const r = scoreTarget({
    name: 'Fortress',
    programAgeDays: 900,
    audit: { depth: 'multiple-deep', completedCount: 6, monthsSinceLast: 3 },
    recentSourceChange: { level: 'none', daysAgo: 400 },
    tvl: { usd: 500000000, trendPct90d: 2 },
    teamSize: 300,
    configHygiene: { level: 'tidy', discrepancies: 0 },
    rewardCrowding: { maxRewardUsd: 500000, crowd: 'high', paidBands: 4 },
  });
  assert.equal(r.confidence, 1);
  assert.equal(r.scoreCeiling, r.score);
  assert.equal(r.verdict, 'skip');
  assert.ok(r.score < 30);
});

test('all-smell signals score prioritas at full confidence', () => {
  const r = scoreTarget({
    name: 'Smelly',
    programAgeDays: 10,
    audit: { depth: 'none', completedCount: 0 },
    recentSourceChange: { level: 'rewrite', daysAgo: 5 },
    tvl: { usd: 5000000, trendPct90d: 150 },
    teamSize: 3,
    configHygiene: { level: 'major-drift', discrepancies: 3 },
    rewardCrowding: { maxRewardUsd: 200000, crowd: 'low', paidBands: 4 },
  });
  assert.equal(r.confidence, 1);
  assert.ok(r.score >= 90);
  assert.equal(r.verdict, 'prioritas');
});

test('audit staleness raises smell; none-published is known, omission is unknown', () => {
  const fresh = scoreTarget({
    name: 'A', audit: { depth: 'deep', completedCount: 1, monthsSinceLast: 2 },
  });
  const stale = scoreTarget({
    name: 'A', audit: { depth: 'deep', completedCount: 1, monthsSinceLast: 30 },
  });
  assert.ok(stale.score > fresh.score);
  const checked = scoreTarget({ name: 'A', audit: { depth: 'none-published' } });
  const auditSignal = checked.signals.find((s) => s.signal === 'audit');
  assert.equal(auditSignal.status, 'known');
  assert.ok(auditSignal.points > 0 && auditSignal.points < 25);
});

test('TVL: fast growth smells, tiny TVL and mature flat TVL do not', () => {
  const growth = scoreTarget({ name: 'A', tvl: { usd: 5000000, trendPct90d: 120 } });
  const tiny = scoreTarget({ name: 'A', tvl: { usd: 5000, trendPct90d: 120 } });
  const mature = scoreTarget({ name: 'A', tvl: { usd: 500000000, trendPct90d: 120 } });
  const pts = (r) => r.signals.find((s) => s.signal === 'tvl').points;
  assert.equal(pts(growth), 10);
  assert.equal(pts(tiny), 1);
  assert.equal(pts(mature), 10); // fast growth still smells even when large
  const matureFlat = scoreTarget({ name: 'A', tvl: { usd: 500000000, trendPct90d: 5 } });
  assert.ok(pts(matureFlat) <= 3);
});

test('invalid input fails loud instead of scoring as unknown', () => {
  assert.throws(() => scoreTarget({}), /name/);
  assert.throws(() => scoreTarget({ name: 'A', programAgeDays: -1 }), /programAgeDays/);
  assert.throws(() => scoreTarget({ name: 'A', audit: { depth: 'great' } }), /audit\.depth/);
  assert.throws(() => scoreTarget({ name: 'A', bogusSignal: 1 }), /unknown field/);
  assert.throws(
    () => scoreTarget({ name: 'A', audit: { depth: 'none', completedCount: 2 } }),
    /contradicts/,
  );
  assert.throws(
    () => scoreTarget({ name: 'A', configHygiene: { level: 'tidy', discrepancies: 1 } }),
    /contradicts/,
  );
  assert.throws(() => scoreTarget({ name: 'A', tvl: {} }), /tvl needs/);
  assert.throws(
    () => scoreTarget({ name: 'A', rewardCrowding: { crowd: 'low' } }),
    /maxRewardUsd is required/,
  );
});

test('CLI: fixture case scores and exits by verdict; template prints', () => {
  const cli = path.join(__dirname, '..', 'scripts', 'target-smell.cjs');
  const fixturePath = path.join(__dirname, 'fixtures', 'target-smell-cases-r282.json');
  const out = execFileSync('node', [cli, '--input', fixturePath, '--case', 'maxy'],
    { encoding: 'utf8' });
  assert.equal(JSON.parse(out).verdict, 'prioritas');
  let skipExit = 0;
  try {
    execFileSync('node', [cli, '--input', fixturePath, '--case', 'zama'],
      { encoding: 'utf8' });
  } catch (error) { skipExit = error.status; }
  assert.equal(skipExit, 1);
  const template = execFileSync('node', [cli, '--template'], { encoding: 'utf8' });
  assert.match(template, /programAgeDays/);
});
