'use strict';
// r361: shared program-facts record (router r351 -> heat-map r357).
// Fixture is the r360 Mattermost field test verbatim: the router
// knew capital none / fee none / AI unstated / mode source-audit,
// the heat-map still answered needs-evidence for capital.
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  routeTarget, buildProgramFacts,
} = require('../src/analysis/target-condition-router');
const {
  normalizeProgramFacts,
} = require('../src/analysis/program-facts');
const {
  buildHeatMapSelection,
} = require('../src/analysis/heat-map-selection');
const fixture = require('./fixtures/gap-closure-r361.json');
const heatFixture = require('./fixtures/heat-map-selection-r357.json');

const clone = (v) => JSON.parse(JSON.stringify(v));
const mm = fixture.mattermost;

test('router emits the shared facts record', () => {
  const r = routeTarget(mm.routerInput);
  assert.equal(r.mode, 'source-audit');
  assert.equal(r.programFacts.capitalRequired, false);
  assert.equal(r.programFacts.submitFee, 'none');
  assert.equal(r.programFacts.aiPolicy, 'unstated');
  assert.equal(r.programFacts.routerMode, 'source-audit');
  assert.equal(r.programFacts.liveHuntingAllowed, false);
  assert.equal(r.programFacts.submitAllowed, false);
});

test('Mattermost r360: needs-evidence becomes reasoned program-skip', () => {
  const before = buildHeatMapSelection(clone(mm.heatInput));
  assert.equal(before.verdict, mm.expectedBefore);
  assert.match(before.gates[0], /capitalRequired unknown/);

  const facts = buildProgramFacts(mm.routerInput,
    { smell: mm.heatInput.smell });
  const input = clone(mm.heatInput);
  delete input.smell; // smell signals now ride the shared record
  input.programFacts = facts;
  const after = buildHeatMapSelection(input);
  // Not needs-evidence for a fact the router knew, and not a
  // selection either: the computed smell verdict (18, skip)
  // decides, with the eligible surface still ranked for the record.
  assert.equal(after.verdict, mm.expectedAfter);
  assert.match(after.gates[0], /smell verdict skip/);
  assert.equal(after.smell.score, mm.expectedSmellScore);
  assert.deepEqual(after.rankedSurfaceIds, ['plugin-ai']);
  assert.equal(after.selected, null);
  assert.deepEqual(after.findings, []);
  assert.ok(after.programFacts.applied.includes('capitalRequired'));
  assert.ok(after.programFacts.applied.includes('smell'));
  assert.equal(after.programFacts.routerMode, 'source-audit');
});

test('capital derivation: required/paid/non-refundable true, refundable unknown', () => {
  const base = clone(mm.routerInput);
  const withCapital = (capital, accounts) => buildProgramFacts({
    ...base, capital, accounts: accounts || base.accounts,
  }).capitalRequired;
  assert.equal(withCapital(
    { requirement: 'none', submitFee: 'none' }), false);
  assert.equal(withCapital(
    { requirement: 'required', submitFee: 'none' }), true);
  assert.equal(withCapital(
    { requirement: 'none', submitFee: 'non-refundable' }), true);
  assert.equal(withCapital(
    { requirement: 'none', submitFee: 'refundable' }), 'unknown');
  assert.equal(withCapital({ requirement: 'unknown' }), 'unknown');
  assert.equal(withCapital(
    { requirement: 'none', submitFee: 'none' },
    { availability: 'paid-required' }), true);
});

test('facts fill aiPolicy; source-audit selection is source-only', () => {
  const input = clone(heatFixture.cases.mixedSelected.input);
  delete input.program.capitalRequired;
  delete input.program.health.aiPolicy;
  input.programFacts = {
    name: input.program.name,
    capitalRequired: false,
    submitFee: 'none',
    aiPolicy: 'unstated',
    routerMode: 'source-audit',
  };
  const r = buildHeatMapSelection(input);
  assert.equal(r.verdict, 'selected');
  assert.ok(r.programFacts.applied.includes('capitalRequired'));
  assert.ok(r.programFacts.applied.includes('aiPolicy'));
  assert.ok(r.gates.some((g) => /source reading only/.test(g)));
  assert.match(r.selected.nextCheck, /source-audit only/);
  assert.equal(r.selected.touchAllowed, false);
});

test('unstated AI without router verdict stays needs-evidence', () => {
  const input = clone(heatFixture.cases.mixedSelected.input);
  delete input.program.capitalRequired;
  input.program.health.aiPolicy = 'unstated';
  input.programFacts = {
    name: input.program.name, capitalRequired: false,
    aiPolicy: 'unstated', routerMode: null,
  };
  assert.equal(buildHeatMapSelection(input).verdict, 'needs-evidence');
});

test('router no-go / recon-only verdicts bind the heat-map', () => {
  const mk = (routerMode, blockers) => {
    const input = clone(heatFixture.cases.mixedSelected.input);
    delete input.program.capitalRequired;
    delete input.program.health.aiPolicy;
    input.programFacts = {
      name: input.program.name, capitalRequired: false,
      aiPolicy: 'allowed', routerMode, routerBlockers: blockers,
    };
    return buildHeatMapSelection(input);
  };
  assert.equal(mk('no-go', ['AI_PROHIBITED']).verdict, 'no-go');
  assert.equal(mk('recon-only', []).verdict, 'needs-evidence');
});

test('contradictions and caller claims throw fail-closed', () => {
  const input = clone(mm.heatInput);
  input.program.capitalRequired = true; // facts say false
  input.programFacts = buildProgramFacts(mm.routerInput);
  assert.throws(() => buildHeatMapSelection(input), /contradicts/);

  const input2 = clone(mm.heatInput);
  input2.programFacts = buildProgramFacts(mm.routerInput,
    { smell: { programAgeDays: 1 } });
  assert.throws(() => buildHeatMapSelection(input2), /contradict/);

  assert.throws(() => normalizeProgramFacts(
    { name: 'x', score: 99 }), /unknown field/);
  assert.throws(() => normalizeProgramFacts(
    { name: 'x', capitalRequired: 'cheap' }), /capitalRequired/);
  assert.throws(() => normalizeProgramFacts(
    { name: 'Other' }, 'Mattermost'), /contradicts/);
  // Case-insensitive name match: router 'mattermost', heat
  // 'Mattermost' is the same program.
  assert.equal(normalizeProgramFacts(
    { name: 'mattermost' }, 'Mattermost').name, 'mattermost');
});

test('CLI --router-input shares facts end to end', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'r361-heat-'));
  const heatPath = path.join(dir, 'heat.json');
  const routerPath = path.join(dir, 'router.json');
  fs.writeFileSync(heatPath, JSON.stringify(mm.heatInput));
  fs.writeFileSync(routerPath, JSON.stringify(mm.routerInput));
  const cli = path.join(__dirname, '..', 'scripts',
    'heat-map-selection.cjs');
  let out;
  try {
    out = execFileSync('node',
      [cli, '--input', heatPath, '--router-input', routerPath],
      { encoding: 'utf8' });
    assert.fail('program-skip must exit 1');
  } catch (error) {
    assert.equal(error.status, 1);
    out = error.stdout;
  }
  const r = JSON.parse(out);
  assert.equal(r.verdict, 'program-skip');
  assert.equal(r.programFacts.capitalRequired, false);
  fs.rmSync(dir, { recursive: true, force: true });
});
