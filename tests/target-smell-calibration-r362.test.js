'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  scoreTarget, UNKNOWN_PRIOR, WATCHLIST_MIN_ADJUSTED,
  PRIORITAS_MIN_ADJUSTED, PRIORITAS_MIN_CONFIDENCE, MIN_CONFIDENCE,
} = require('../src/analysis/target-smell');
const field = require('./fixtures/target-smell-field-r362.json');

// r362 calibration: field cases pinned to round reports (fixture
// notes). Train = r282 + r291-r303, holdout = r314-r350 batch.
// The two proven miscalibrations: Hostinger formal 21 skip conf
// 0.30 vs manual 35-40 (r330) and Mattermost formal 18 skip conf
// 0.50 vs manual ~30 (r360/r336). The counter-evidence: manual
// estimates were inflated for BNB (~28 vs formal 12) and
// Patchstack (~30 vs formal 15), both honestly empty (r349/r350)
// — calibration must not simply chase manual numbers.

test('field inputs reproduce raw score/confidence, adjusted verdicts as calibrated', () => {
  for (const [name, c] of Object.entries(field.inputCases)) {
    const r = scoreTarget(c.input);
    assert.equal(r.score, c.expectedRaw, `${name} raw (${c.pin})`);
    assert.equal(r.confidence, c.expectedConfidence, `${name} conf`);
    assert.equal(r.adjustedScore, c.expectedAdjusted, `${name} adjusted`);
    assert.equal(r.verdict, c.expectedVerdict, `${name} verdict`);
  }
});

test('Hostinger: strong known signals reach watchlist at conf 0.30 (was skip)', () => {
  const r = scoreTarget(field.inputCases.hostinger.input);
  assert.equal(r.verdict, 'watchlist');
  assert.ok(r.adjustedScore >= 35 && r.adjustedScore <= 40,
    `adjusted ${r.adjustedScore} inside manual 35-40`);
  assert.ok(r.scoreDensity >= 65, 'known-signal density is high');
});

test('Mattermost: numeric gap closes (18 -> 30.5 ~ manual 30) but verdict stays skip', () => {
  // Known signals are mostly clean (deep audit 6/25, reward 3/15);
  // only program age smells. r336-r337 honestly empty supports
  // skip; calibration fixes the number, not into a promotion.
  const r = scoreTarget(field.inputCases.mattermost.input);
  assert.equal(r.adjustedScore, 30.5);
  assert.equal(r.verdict, 'skip');
});

test('manual-inflation trap stays closed: BNB/Patchstack/CAKE/Corporate stay skip', () => {
  for (const name of ['patchstack', 'cake', 'corporateTools']) {
    assert.equal(scoreTarget(field.inputCases[name].input).verdict, 'skip', name);
  }
  const bnb = field.scoreOnly.find((r) => r.name === 'BNB Chain');
  const bnbAdjusted = bnb.raw + (1 - bnb.confidence) * 100 * UNKNOWN_PRIOR;
  assert.ok(bnbAdjusted < WATCHLIST_MIN_ADJUSTED,
    `BNB adjusted ${bnbAdjusted} stays skip despite manual ~28`);
});

test('productive cases top the adjusted ranking in both splits', () => {
  const adjusted = (raw, conf) => raw + (1 - conf) * 100 * UNKNOWN_PRIOR;
  const rows = field.scoreOnly.filter((r) => r.confidence !== null)
    .map((r) => ({ ...r, adj: adjusted(r.raw, r.confidence) }));
  const maxy = rows.find((r) => r.name === 'Maxy');
  assert.ok(rows.every((r) => r.adj <= maxy.adj), 'Maxy adjusted is max');
  assert.ok(maxy.adj >= PRIORITAS_MIN_ADJUSTED
    && maxy.confidence >= PRIORITAS_MIN_CONFIDENCE);
  // Holdout productive (Keeper/Glow, input cases) outrank every
  // holdout empty/closed case except none: they are the top two.
  const holdout = Object.entries(field.inputCases)
    .filter(([, c]) => c.split === 'holdout')
    .map(([name, c]) => ({ name, adj: c.expectedAdjusted, outcome: c.outcome }))
    .sort((a, b) => b.adj - a.adj);
  assert.deepEqual(holdout.slice(0, 2).map((r) => r.outcome),
    ['productive', 'productive']);
});

test('train split: no empty case promoted to prioritas, skip cluster stays skip', () => {
  const adjusted = (raw, conf) => raw + (1 - conf) * 100 * UNKNOWN_PRIOR;
  for (const r of field.scoreOnly.filter((x) => x.split === 'train')) {
    const adj = adjusted(r.raw, r.confidence);
    if (r.name === 'Maxy') continue;
    assert.ok(adj < PRIORITAS_MIN_ADJUSTED, `${r.name} adj ${adj} not prioritas`);
  }
  for (const name of ['Aleo', 'Rysk', 'Zama']) {
    const r = field.scoreOnly.find((x) => x.name === name);
    assert.ok(adjusted(r.raw, r.confidence) < WATCHLIST_MIN_ADJUSTED,
      `${name} stays skip`);
  }
});

test('confidence still caps: prioritas needs conf >= 0.60, conf < 0.20 always skip', () => {
  const strongThin = scoreTarget({
    name: 'ThinStrong',
    audit: { depth: 'none', completedCount: 0 },
    configHygiene: { level: 'major-drift', discrepancies: 2 },
    rewardCrowding: { maxRewardUsd: 100000, crowd: 'low', paidBands: 4 },
  });
  assert.ok(strongThin.adjustedScore >= PRIORITAS_MIN_ADJUSTED);
  assert.equal(strongThin.verdict, 'watchlist'); // conf 0.55 caps
  const rewardOnly = scoreTarget({
    name: 'RewardOnly',
    rewardCrowding: { maxRewardUsd: 250000, crowd: 'low', paidBands: 4 },
  });
  assert.ok(rewardOnly.confidence < MIN_CONFIDENCE);
  assert.equal(rewardOnly.verdict, 'skip');
  assert.match(rewardOnly.verdictReason, /insufficient data/);
});

test('density is reported, never the verdict: gotranscript density 60, adjusted 39', () => {
  const r = scoreTarget(field.inputCases.gotranscript.input);
  assert.equal(r.scoreDensity, 60);
  assert.equal(r.adjustedScore, 39);
  assert.equal(r.verdict, 'watchlist'); // one honest holdout promotion; r333 empty
  const none = scoreTarget({ name: 'Unknown' });
  assert.equal(none.scoreDensity, null);
  assert.equal(none.adjustedScore, 25);
  assert.equal(none.verdict, 'skip');
});

// Heat-map propagation (r357/r361): a low-confidence watchlist
// smell (Hostinger shape) must not be re-blocked as
// needs-evidence, while capital/AI hard gates stay fail-closed.
const { buildHeatMapSelection } = require('../src/analysis/heat-map-selection');
const heatFixture = require('./fixtures/heat-map-selection-r357.json');

test('heat-map: Hostinger-shape smell (conf 0.30 watchlist) selects, capital still no-go', () => {
  const input = JSON.parse(JSON.stringify(
    heatFixture.cases.mixedSelected.input));
  input.smell = {
    recentSourceChange: { level: 'major', daysAgo: 25 },
    rewardCrowding: { maxRewardUsd: 25000, crowd: 'medium', paidBands: 4 },
  };
  const r = buildHeatMapSelection(input);
  assert.equal(r.smell.score, 21);
  assert.equal(r.smell.adjustedScore, 38.5);
  assert.equal(r.smell.confidence, 0.3);
  assert.equal(r.smell.verdict, 'watchlist');
  assert.equal(r.verdict, 'selected');
  const capital = JSON.parse(JSON.stringify(input));
  capital.program.capitalRequired = true;
  assert.equal(buildHeatMapSelection(capital).verdict, 'no-go');
});
