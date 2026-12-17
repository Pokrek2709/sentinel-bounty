'use strict';

// RoE/OPPLAN (round 312): written engagement rules, fresh
// context per objective, budget/noise governor enforced per
// action, composition with r288 preflight (neither overrides).

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  validateRoe,
  buildOpplan,
  createNoiseGovernor,
  validateOpplanWithPreflight,
} = require('../src/analysis/roe-opplan');

const NOW = '2026-12-17T06:00:00.000Z';
function roe() {
  return {
    program: 'lab-program',
    authorizationRef: 'program page rules, read 2026-12-17',
    scopeAssets: ['lab.example'],
    prohibitedActions: [
      'dos', 'third-party-data', 'social-engineering',
      'out-of-scope-assets', 'credential-stuffing',
    ],
    ownAccountsOnly: true,
    window: {
      startsAt: '2026-12-17T00:00:00.000Z',
      endsAt: '2026-12-18T00:00:00.000Z',
    },
    stopConditions: ['instability', 'third-party-data'],
    dataHandling: 'stop, record metadata only, report',
  };
}
function objectives() {
  return [{
    id: 'obj-api-auth',
    goal: 'sibling-account authorization checks',
    surface: 'api',
    budget: { maxRequests: 10, maxMinutes: 30, noise: 'low' },
    context: {
      contextId: 'ctx-1', createdAt: NOW,
      declaredInputs: ['roe', 'sibling ledger'],
    },
  }, {
    id: 'obj-frontend',
    goal: 'session handling review',
    surface: 'frontend',
    budget: { maxRequests: 5, maxMinutes: 15, noise: 'medium' },
    context: { contextId: 'ctx-2', createdAt: NOW },
  }];
}

test('roe: complete record passes, missing prohibitions/window fail', () => {
  assert.equal(validateRoe(roe(), NOW).ok, true);
  const noDos = roe();
  noDos.prohibitedActions = noDos.prohibitedActions.filter((p) => p !== 'dos');
  const check = validateRoe(noDos, NOW);
  assert.equal(check.ok, false);
  assert.match(check.errors.join(' '), /"dos"/);
  assert.equal(validateRoe(roe(), '2026-12-20T00:00:00.000Z').ok, false);
  const notOwn = roe(); notOwn.ownAccountsOnly = false;
  assert.equal(validateRoe(notOwn, NOW).ok, false);
});

test('opplan: builds with budgets, noise ceilings, total requests', () => {
  const plan = buildOpplan(roe(), objectives(), NOW);
  assert.equal(plan.totalMaxRequests, 15);
  assert.equal(plan.objectives[0].budget.noiseCeiling, 10);
  assert.equal(plan.objectives[1].budget.noiseCeiling, 25);
});

test('opplan: reused or inherited context is refused (fresh per objective)', () => {
  const reused = objectives();
  reused[1].context.contextId = 'ctx-1';
  assert.throws(() => buildOpplan(roe(), reused, NOW), /starts fresh/);
  const inherited = objectives();
  inherited[0].context.authorReasoning = 'previous objective concluded X';
  assert.throws(() => buildOpplan(roe(), inherited, NOW), /inherits prior context/);
  const stale = objectives();
  stale[0].context.createdAt = '2026-12-16T00:00:00.000Z';
  assert.throws(() => buildOpplan(roe(), stale, NOW), /predates the RoE window/);
});

test('opplan: high noise and missing budget are not plannable', () => {
  const loud = objectives();
  loud[0].budget.noise = 'high';
  assert.throws(() => buildOpplan(roe(), loud, NOW), /noise must be/);
  const noBudget = objectives();
  delete noBudget[0].budget.maxRequests;
  assert.throws(() => buildOpplan(roe(), noBudget, NOW), /maxRequests/);
});

test('governor: budget, noise, minutes, window, unknown objective enforced', () => {
  const governor = createNoiseGovernor(buildOpplan(roe(), objectives(), NOW));
  assert.equal(governor.recordAction('obj-api-auth', {
    requests: 4, at: NOW,
  }).allowed, true);
  const overBudget = governor.recordAction('obj-api-auth', {
    requests: 7, at: NOW,
  });
  assert.equal(overBudget.allowed, false);
  assert.match(overBudget.reason, /request budget/);
  // Medium-noise actions burn the low-noise ceiling faster.
  const overNoise = governor.recordAction('obj-api-auth', {
    requests: 2, noise: 'medium', at: NOW,
  });
  assert.equal(overNoise.allowed, false);
  assert.match(overNoise.reason, /noise ceiling/);
  const late = governor.recordAction('obj-api-auth', {
    requests: 1, at: '2026-12-17T06:31:00.000Z',
  });
  assert.equal(late.allowed, false);
  assert.match(late.reason, /minute budget/);
  const outside = governor.recordAction('obj-frontend', {
    requests: 1, at: '2026-12-19T00:00:00.000Z',
  });
  assert.equal(outside.allowed, false);
  assert.match(outside.reason, /outside the RoE window/);
  assert.equal(governor.recordAction('nope', {
    requests: 1, at: NOW,
  }).allowed, false);
  const status = governor.status().find((s) => s.objectiveId === 'obj-api-auth');
  assert.equal(status.requests, 4);
  assert.equal(status.denied, 3);
});

test('opplan+preflight: both must pass, neither overrides the other', () => {
  const fixture = JSON.parse(fs.readFileSync(
    path.join(__dirname, 'fixtures', 'live-preflight-cases-r288.json'), 'utf8'));
  const go = validateOpplanWithPreflight(
    roe(), objectives(), fixture.cases['hookdeck-like'], fixture.now);
  assert.equal(go.decision, 'go');
  const grey = validateOpplanWithPreflight(
    roe(), objectives(), fixture.cases['maxy-api-like'], fixture.now);
  assert.equal(grey.decision, 'no-go');
  assert.equal(grey.huntingAllowed, false);
  const brokenPlan = validateOpplanWithPreflight(
    { program: 'x' }, objectives(), fixture.cases['hookdeck-like'], fixture.now);
  assert.equal(brokenPlan.decision, 'no-go');
  assert.match(brokenPlan.planError, /invalid RoE/);
});

test('roe CLI: valid plan exits 0 with governor decisions, broken exits 1', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'roe-'));
  const file = path.join(dir, 'record.json');
  const cli = path.join(__dirname, '..', 'scripts', 'roe-opplan.cjs');
  fs.writeFileSync(file, JSON.stringify({
    roe: roe(), objectives: objectives(), now: NOW,
    actions: [
      { objectiveId: 'obj-api-auth', requests: 3, at: NOW },
      { objectiveId: 'obj-api-auth', requests: 99, at: NOW },
    ],
  }));
  const { stdout } = await execFileAsync(process.execPath, [cli, '--input', file]);
  const out = JSON.parse(stdout);
  assert.equal(out.decisions[0].allowed, true);
  assert.equal(out.decisions[1].allowed, false);
  fs.writeFileSync(file, JSON.stringify({ roe: {}, objectives: [] }));
  await assert.rejects(
    execFileAsync(process.execPath, [cli, '--input', file]),
    (err) => err.code === 1,
  );
});
