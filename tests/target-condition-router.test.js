'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const { routeTarget } = require('../src/analysis/target-condition-router');
const fixture = require('./fixtures/target-condition-router-r351.json');

test('fixture cases route to their expected modes', () => {
  for (const [name, c] of Object.entries(fixture.cases)) {
    const r = routeTarget(c.input);
    assert.equal(r.mode, c.expectedMode, `${name}: ${r.verdictReason}`);
  }
});

test('anti-AI is a hard no-go even with public source and accounts', () => {
  const r = routeTarget(fixture.cases.antiAiProgram.input);
  assert.equal(r.mode, 'no-go');
  assert.deepEqual(r.blockers.map((b) => b.code), ['AI_PROHIBITED']);
  assert.equal(r.huntingLimits.liveHuntingAllowed, false);
  assert.equal(r.submitAllowed, false);
  assert.equal(r.denominator.reachable, 0);
  assert.ok(r.denominator.blocked >= 2);
});

test('capital / paid account / non-refundable fee each block', () => {
  const r = routeTarget(fixture.cases.capitalRequired.input);
  assert.equal(r.mode, 'no-go');
  assert.deepEqual(
    r.blockers.map((b) => b.code).sort(),
    ['CAPITAL_REQUIRED', 'NON_REFUNDABLE_FEE']);
});

test('public packages + AI allowed-with-validation routes source-audit', () => {
  const r = routeTarget(fixture.cases.publicPackagesAiAllowed.input);
  assert.equal(r.mode, 'source-audit');
  assert.equal(r.submitAllowed, true);
  assert.equal(r.huntingLimits.liveHuntingAllowed, false);
  assert.ok(r.evidenceNeeded.some((e) => /own-validation/.test(e)));
  // automation unstated fails closed to manual-only
  assert.equal(r.huntingLimits.automation, 'manual-only');
});

test('AI unstated: source reading ok, hunting and submit blocked', () => {
  const r = routeTarget(fixture.cases.aiUnstatedExtension.input);
  assert.equal(r.mode, 'source-audit');
  assert.equal(r.submitAllowed, false);
  assert.equal(r.huntingLimits.liveHuntingAllowed, false);
  assert.ok(r.huntingLimits.huntingBlocks.some((b) => /AI rule/.test(b)));
  assert.equal(r.huntingLimits.automation, 'manual-only');
  const web = r.denominator.groups.find((g) => g.id === 'web');
  assert.equal(web.status, 'unreachable');
});

test('two legitimate accounts + all gates green routes manual-two-account', () => {
  const r = routeTarget(fixture.cases.closedSourceTwoAccounts.input);
  assert.equal(r.mode, 'manual-two-account');
  assert.equal(r.huntingLimits.liveHuntingAllowed, true);
  assert.equal(r.huntingLimits.automation, 'manual-only');
  assert.equal(r.huntingLimits.rateLimitPerSecond, 5);
  assert.ok(r.huntingLimits.conditions.some((c) => /5 req\/s/.test(c)));
  assert.equal(r.denominator.reachable, 2);
});

test('one account routes single; missing user word blocks hunting', () => {
  const base = structuredClone(fixture.cases.closedSourceTwoAccounts.input);
  base.accounts.count = 1;
  assert.equal(routeTarget(base).mode, 'manual-single-account');
  base.accounts.count = 2;
  base.authorization.hunting = 'not-granted';
  const r = routeTarget(base);
  assert.equal(r.huntingLimits.liveHuntingAllowed, false);
  assert.equal(r.mode, 'no-go'); // closed source, hunting blocked, nothing unknown
  assert.ok(r.huntingLimits.huntingBlocks.some((b) => /user hunting word/.test(b)));
});

test('safe harbor unstated blocks live hunting (fail-closed)', () => {
  const base = structuredClone(fixture.cases.closedSourceTwoAccounts.input);
  base.scope.safeHarbor = 'unstated';
  const r = routeTarget(base);
  assert.equal(r.huntingLimits.liveHuntingAllowed, false);
  assert.ok(r.huntingLimits.huntingBlocks.some((b) => /safe harbor/.test(b)));
});

test('unverified scope is recon-only with evidence list, never source-audit', () => {
  const r = routeTarget(fixture.cases.unverifiedScope.input);
  assert.equal(r.mode, 'recon-only');
  assert.equal(r.submitAllowed, false);
  assert.ok(r.evidenceNeeded.length >= 4);
});

test('denominator always carries private-duplicates as unreachable', () => {
  for (const c of Object.values(fixture.cases)) {
    const r = routeTarget(c.input);
    const dup = r.denominator.groups.find((g) => g.id === 'private-duplicates');
    assert.ok(dup);
    assert.equal(dup.status, 'unreachable');
    assert.equal(
      r.denominator.total,
      r.denominator.reachable + r.denominator.unreachable + r.denominator.blocked);
    for (const g of r.denominator.groups) assert.ok(g.reason.length > 0);
  }
});

test('unknown conditions never read as permissive', () => {
  const r = routeTarget({
    name: 'all-unknown',
    surfaces: [{ id: 'web', kind: 'web' }],
  });
  assert.equal(r.mode, 'recon-only');
  assert.equal(r.huntingLimits.liveHuntingAllowed, false);
  assert.equal(r.huntingLimits.automation, 'manual-only');
  assert.equal(r.submitAllowed, false);
});

test('invalid input throws loud instead of routing as unknown', () => {
  assert.throws(() => routeTarget({ name: 'x', surfaces: [] }), /non-empty/);
  assert.throws(
    () => routeTarget({ name: 'x', bogus: 1, surfaces: [{ id: 'a', kind: 'web' }] }),
    /unknown field/);
  assert.throws(
    () => routeTarget({
      name: 'x', rules: { ai: 'maybe' }, surfaces: [{ id: 'a', kind: 'web' }],
    }),
    /rules\.ai must be one of/);
  assert.throws(
    () => routeTarget({
      name: 'x',
      surfaces: [{ id: 'a', kind: 'web' }, { id: 'a', kind: 'api' }],
    }),
    /duplicate surface id/);
  assert.throws(
    () => routeTarget({
      name: 'x', accounts: { count: -1 }, surfaces: [{ id: 'a', kind: 'web' }],
    }),
    /accounts\.count/);
});

test('CLI routes a fixture case offline and exits 1 on no-go', () => {
  const cli = path.join(__dirname, '..', 'scripts', 'target-condition-router.cjs');
  const fixturePath = path.join(
    __dirname, 'fixtures', 'target-condition-router-r351.json');
  const out = execFileSync(
    process.execPath, [cli, '--input', fixturePath, '--case', 'publicPackagesAiAllowed'],
    { encoding: 'utf8' });
  assert.equal(JSON.parse(out).mode, 'source-audit');
  assert.throws(
    () => execFileSync(
      process.execPath, [cli, '--input', fixturePath, '--case', 'antiAiProgram'],
      { encoding: 'utf8' }),
    (err) => err.status === 1 && JSON.parse(err.stdout).mode === 'no-go');
});
