'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const { buildFeatureFlowGraph } = require('../src/analysis/feature-flow-graph');
const fixture = require('./fixtures/feature-flow-graph-r353.json');

const clone = (v) => JSON.parse(JSON.stringify(v));
const mixed = () => buildFeatureFlowGraph(fixture.cases.mixedSiblings.input);

test('fixture cases build with expected denominators and hypothesis counts', () => {
  for (const [name, c] of Object.entries(fixture.cases)) {
    const g = buildFeatureFlowGraph(c.input);
    for (const [k, v] of Object.entries(c.expected)) {
      assert.equal(g.denominator[k], v, `${name}.${k}`);
    }
    assert.equal(g.summary.hypotheses, c.expectedHypotheses, `${name} hypotheses`);
    assert.equal(g.denominator.privateDuplicates.status, 'unreachable');
    assert.equal(
      g.denominator.honestTested + g.denominator.honestUntestedOrUnreachable,
      g.denominator.honestTotal, `${name} honest split`);
    assert.deepEqual(g.findings, [], `${name} findings always empty`);
  }
});

test('flow graph chains actor->input->state->output->authorization->side-effect per sibling', () => {
  const g = mixed();
  assert.deepEqual(g.stages, [
    'actor', 'input', 'state', 'output', 'authorization', 'side-effect',
  ]);
  assert.deepEqual(g.surfaces, [
    'web', 'mobile', 'api', 'extension', 'sdk', 'contract',
  ]);
  const chain = g.graph.edges
    .filter((e) => e.kind === 'flow' && e.from.startsWith('display-name-update:web:'))
    .map((e) => `${e.from.split(':')[2]}->${e.to.split(':')[2]}`);
  assert.deepEqual(chain, [
    'actor->input', 'input->state', 'state->output',
    'output->authorization', 'authorization->side-effect',
  ]);
  assert.ok(g.graph.edges.some((e) => e.kind === 'sibling-stage'
    && e.from === 'display-name-update:web:authorization'
    && e.to === 'display-name-update:api:authorization'));
  // untested contract sibling: stage nodes exist but unmapped
  const contractStage = g.graph.nodes
    .find((n) => n.id === 'display-name-update:contract:actor');
  assert.equal(contractStage.mapped, false);
});

test('guard/state/render sibling differences are hypotheses, never findings', () => {
  const g = mixed();
  assert.deepEqual(g.summary.byKind, {
    'render-difference': 4,
    'flow-difference': 11,
    'guard-difference': 6,
    'state-difference': 4,
  });
  for (const h of g.hypotheses) {
    assert.equal(h.status, 'hypothesis');
    assert.equal(h.finding, false);
    assert.equal(h.severity, null);
    assert.match(h.nextCheck, /not a finding|may be design/);
  }
  // web guard present vs api guard absent on vault-withdraw: high
  // triage priority, still severity null
  const vault = g.hypotheses.find((h) => h.featureId === 'vault-withdraw'
    && h.kind === 'guard-difference'
    && h.surfaces.join('/') === 'web/api');
  assert.equal(vault.priority, 'high');
  assert.deepEqual(vault.values, { web: 'present', api: 'absent' });
  // mobile raw reflection vs web encoded
  const render = g.hypotheses.find((h) => h.kind === 'render-difference'
    && h.surfaces.join('/') === 'web/mobile');
  assert.equal(render.priority, 'high');
  assert.deepEqual(render.values, { web: 'encoded', mobile: 'raw' });
  // extension shared state vs web own state; extension is untested,
  // so the hypothesis itself records that it still needs testing
  const state = g.hypotheses.find((h) => h.kind === 'state-difference'
    && h.surfaces.join('/') === 'web/extension');
  assert.deepEqual(state.values, { web: 'own', extension: 'shared' });
  assert.deepEqual(state.needsSiblingTested, ['extension']);
});

test('untested/unreachable siblings count unreachable however complete the map', () => {
  const g = mixed();
  assert.equal(g.denominator.untestedCells, 2);
  assert.equal(g.denominator.honestTested, 5);
  assert.ok(g.gaps.some((x) => /'display-name-update' sibling 'extension' is untested/.test(x)));
  assert.ok(g.gaps.some((x) => /'display-name-update' sibling 'contract' is untested/.test(x)));
  const ext = g.features[0].siblings.find((s) => s.surface === 'extension');
  assert.equal(ext.reachable, false);
  // observed is mapped, not tested
  const sdk = g.features[0].siblings.find((s) => s.surface === 'sdk');
  assert.equal(sdk.reachable, false);
  assert.equal(g.denominator.observedCells, 2);
});

test('uniform siblings produce zero hypotheses', () => {
  const g = buildFeatureFlowGraph(fixture.cases.uniformSiblings.input);
  assert.equal(g.hypotheses.length, 0);
  assert.ok(g.gaps.some((x) => /not declared \(extension, sdk, contract\)/.test(x)));
});

test('uniform guard-absent / raw reflection are hypotheses about intent', () => {
  const g = buildFeatureFlowGraph(fixture.cases.uniformRiskShape.input);
  assert.deepEqual(g.hypotheses.map((h) => h.kind).sort(), [
    'uniform-guard-absent', 'uniform-reflection-raw',
  ]);
  assert.ok(g.hypotheses.every((h) => h.finding === false && h.severity === null));
});

test('unknown scope is context-only unreachable, out-of-scope excluded, neither diffed', () => {
  const g = buildFeatureFlowGraph(fixture.cases.unknownAndUntested.input);
  assert.equal(g.hypotheses.length, 0);
  const legacy = g.features.find((f) => f.id === 'legacy-export');
  assert.equal(legacy.class, 'context-only');
  assert.equal(legacy.touchAllowed, false);
  assert.ok(g.gaps.some((x) => /verify scope of feature 'legacy-export'/.test(x)));
  assert.equal(g.denominator.unknownScopeCells, 2);
  assert.equal(g.denominator.contextOnlyCells, 1);
  assert.equal(g.denominator.honestTotal, 5);
  assert.equal(g.denominator.testedCells, 0);
});

test('single-sibling feature warns no comparison is possible', () => {
  const input = clone(fixture.cases.uniformSiblings.input);
  input.features[0].siblings = input.features[0].siblings.slice(0, 1);
  const g = buildFeatureFlowGraph(input);
  assert.ok(g.warnings.some((x) => /single sibling \(web\)/.test(x)));
});

test('caller cannot self-promote a hypothesis to a finding', () => {
  const byFeature = clone(fixture.cases.uniformSiblings.input);
  byFeature.features[0].finding = true;
  assert.throws(() => buildFeatureFlowGraph(byFeature), /unknown field 'finding'/);
  const bySibling = clone(fixture.cases.uniformSiblings.input);
  bySibling.features[0].siblings[0].severity = 'high';
  assert.throws(() => buildFeatureFlowGraph(bySibling), /unknown field 'severity'/);
  const byStage = clone(fixture.cases.uniformSiblings.input);
  byStage.features[0].siblings[0].stages.actor.touchAllowed = true;
  assert.throws(() => buildFeatureFlowGraph(byStage), /unknown field 'touchAllowed'/);
});

test('invalid input fails closed: duplicates, unknown surface/stage/enum', () => {
  const dupFeature = clone(fixture.cases.uniformSiblings.input);
  dupFeature.features.push(clone(dupFeature.features[0]));
  assert.throws(() => buildFeatureFlowGraph(dupFeature), /duplicate feature id/);

  const dupSurface = clone(fixture.cases.uniformSiblings.input);
  dupSurface.features[0].siblings.push(clone(dupSurface.features[0].siblings[0]));
  assert.throws(() => buildFeatureFlowGraph(dupSurface), /duplicate sibling surface 'web'/);

  const surface = clone(fixture.cases.uniformSiblings.input);
  surface.features[0].siblings[0].surface = 'desktop';
  assert.throws(() => buildFeatureFlowGraph(surface), /siblings\[0\]\.surface must be one of/);

  const stage = clone(fixture.cases.uniformSiblings.input);
  stage.features[0].siblings[0].stages.telemetry = { signature: 'x' };
  assert.throws(() => buildFeatureFlowGraph(stage), /unknown field 'telemetry'/);

  const guard = clone(fixture.cases.uniformSiblings.input);
  guard.features[0].siblings[0].stages.authorization.guard = 'maybe';
  assert.throws(() => buildFeatureFlowGraph(guard), /guard must be one of/);

  assert.throws(() => buildFeatureFlowGraph({ name: 'x', features: [] }), /non-empty/);
  assert.throws(() => buildFeatureFlowGraph(null), /input must be an object/);
});

test('tested/observed sibling missing a stage throws; untested may be partial', () => {
  const tested = clone(fixture.cases.uniformSiblings.input);
  delete tested.features[0].siblings[0].stages.authorization;
  assert.throws(() => buildFeatureFlowGraph(tested), /missing stage\(s\): authorization/);

  const observed = clone(fixture.cases.mixedSiblings.input);
  delete observed.features[0].siblings[4].stages.state;
  assert.throws(() => buildFeatureFlowGraph(observed), /missing stage\(s\): state/);

  const untested = clone(fixture.cases.mixedSiblings.input);
  delete untested.features[0].siblings[3].stages.state;
  assert.doesNotThrow(() => buildFeatureFlowGraph(untested));
});

test('guard/stateScope/reflection on the wrong stage throws', () => {
  const guard = clone(fixture.cases.uniformSiblings.input);
  guard.features[0].siblings[0].stages.actor.guard = 'present';
  assert.throws(() => buildFeatureFlowGraph(guard),
    /guard belongs on the authorization stage, not actor/);

  const scope = clone(fixture.cases.uniformSiblings.input);
  scope.features[0].siblings[0].stages.output.stateScope = 'own';
  assert.throws(() => buildFeatureFlowGraph(scope),
    /stateScope belongs on the state stage, not output/);

  const refl = clone(fixture.cases.uniformSiblings.input);
  refl.features[0].siblings[0].stages.state.reflection = 'raw';
  assert.throws(() => buildFeatureFlowGraph(refl),
    /reflection belongs on the output stage, not state/);
});

test('non-token signature throws (prose is not a comparable signature)', () => {
  const input = clone(fixture.cases.uniformSiblings.input);
  input.features[0].siblings[0].stages.input.signature = 'Free Text!';
  assert.throws(() => buildFeatureFlowGraph(input), /signature must be a lowercase token/);
});

test('unknown attribute settles nothing: no hypothesis from unknown guard', () => {
  const input = clone(fixture.cases.uniformSiblings.input);
  input.features[0].siblings[0].stages.authorization.guard = 'unknown';
  const g = buildFeatureFlowGraph(input);
  assert.equal(g.hypotheses.filter((h) => h.kind === 'guard-difference').length, 0);
});

test('CLI: fixture case exits 0, nothing-tested exits 1, bad case exits 2', () => {
  const cli = path.join(__dirname, '..', 'scripts', 'feature-flow-graph.cjs');
  const input = path.join(__dirname, 'fixtures', 'feature-flow-graph-r353.json');
  const out = execFileSync('node', [cli, '--input', input, '--case', 'mixedSiblings'],
    { encoding: 'utf8' });
  const parsed = JSON.parse(out);
  assert.equal(parsed.denominator.testedCells, 5);
  assert.equal(parsed.summary.hypotheses, 25);
  assert.deepEqual(parsed.findings, []);

  let code = 0;
  try {
    execFileSync('node', [cli, '--input', input, '--case', 'unknownAndUntested'],
      { encoding: 'utf8' });
  } catch (err) { code = err.status; }
  assert.equal(code, 1);

  code = 0;
  try {
    execFileSync('node', [cli, '--input', input, '--case', 'nope'],
      { encoding: 'utf8' });
  } catch (err) { code = err.status; }
  assert.equal(code, 2);
});
