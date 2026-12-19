'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const { buildAssetGraph } = require('../src/analysis/asset-graph');
const fixture = require('./fixtures/asset-graph-r352.json');

const clone = (v) => JSON.parse(JSON.stringify(v));
const node = (g, id) => g.nodes.find((n) => n.id === id);

test('fixture cases build with their expected denominators', () => {
  for (const [name, c] of Object.entries(fixture.cases)) {
    const g = buildAssetGraph(c.input);
    for (const [k, v] of Object.entries(c.expected)) {
      assert.equal(g.denominator[k], v, `${name}.${k}`);
    }
    assert.equal(g.denominator.privateDuplicates.status, 'unreachable');
    assert.equal(
      g.denominator.honestReachable + g.denominator.honestUnreachable,
      g.denominator.honestTotal, `${name} honest split`);
  }
});

test('mixed program: every node kind classified, out-of-scope is context only', () => {
  const g = buildAssetGraph(fixture.cases.mixedProgram.input);
  assert.equal(node(g, 'core-repo').class, 'reachable-local');
  assert.equal(node(g, 'sdk-package').class, 'reachable-local');
  assert.equal(node(g, 'browser-extension').class, 'reachable-local');
  assert.equal(node(g, 'vault-contract').class, 'reachable-local');
  assert.equal(node(g, 'app-domain').class, 'reachable-manual');
  assert.match(node(g, 'api').reason, /cross-account/);
  assert.equal(node(g, 'mobile-app').class, 'reachable-manual');
  assert.equal(node(g, 'dev-docs').class, 'reachable-passive');
  assert.equal(node(g, 'dev-docs').touchAllowed, false);
  assert.equal(node(g, 'mainnet-deployment').class, 'reachable-passive');
  assert.equal(node(g, 'mainnet-deployment').touchAllowed, false);
  const third = node(g, 'third-party-auth');
  assert.equal(third.class, 'context-only');
  assert.equal(third.touchAllowed, false);
  assert.deepEqual(g.inventory.contextOnlyIds, ['third-party-auth']);
  // out-of-scope never enters the honest denominator
  assert.equal(g.denominator.honestTotal, 11);
});

test('unknown scope is context-only, counted unreachable, never assumed in', () => {
  const g = buildAssetGraph(fixture.cases.mixedProgram.input);
  const legacy = node(g, 'legacy-domain');
  assert.equal(legacy.class, 'unknown-scope');
  assert.equal(legacy.touchAllowed, false);
  assert.ok(g.inventory.unreachableIds.includes('legacy-domain'));
  assert.ok(g.gaps.some((x) => /verify scope of 'legacy-domain'/.test(x)));
  assert.ok(g.warnings.some((x) => /orphan node 'legacy-domain'/.test(x)));
});

test('shared-auth/shared-data in-scope are trust boundaries; into out-of-scope a stop line', () => {
  const g = buildAssetGraph(fixture.cases.mixedProgram.input);
  assert.deepEqual(g.inventory.trustBoundaryEdges.sort(), [
    'api -shared-data-> mobile-app',
    'app-domain -shared-auth-> api',
  ]);
  assert.deepEqual(g.inventory.boundaryEdges, [
    'app-domain -shared-auth-> third-party-auth',
  ]);
  assert.ok(g.warnings.some((x) => /stop line/.test(x)));
});

test('closed source + two accounts: account surfaces manual, repo unreachable', () => {
  const g = buildAssetGraph(fixture.cases.closedSourceTwoAccounts.input);
  assert.equal(node(g, 'server-repo').class, 'unreachable-source-closed');
  assert.equal(node(g, 'server-repo').touchAllowed, false);
  assert.equal(node(g, 'api').class, 'reachable-manual');
  assert.ok(g.gaps.some((x) => /server-repo/.test(x)));
});

test('public source + no account: source local, domain/api unreachable', () => {
  const g = buildAssetGraph(fixture.cases.publicSourceNoAccount.input);
  assert.equal(node(g, 'core-repo').class, 'reachable-local');
  assert.equal(node(g, 'app-domain').class, 'unreachable-no-account');
  assert.equal(node(g, 'api').class, 'unreachable-no-account');
  assert.equal(node(g, 'mainnet-deployment').class, 'reachable-passive');
});

test('partial source is reachable-partial; paid account is not a route', () => {
  const input = clone(fixture.cases.publicSourceNoAccount.input);
  input.conditions = {
    sourceAvailability: 'partial', accountAvailability: 'paid-required', accountCount: 1,
  };
  const g = buildAssetGraph(input);
  assert.equal(node(g, 'core-repo').class, 'reachable-local-partial');
  assert.equal(node(g, 'api').class, 'unreachable-no-account');
});

test('deployment without a deploys edge is an inventory gap', () => {
  const input = clone(fixture.cases.publicSourceNoAccount.input);
  input.edges = input.edges.filter((e) => e.kind !== 'deploys');
  const g = buildAssetGraph(input);
  assert.ok(g.gaps.some((x) => /no deploys edge/.test(x)));
});

test('in-scope node linked only from out-of-scope warns to re-verify scope', () => {
  const input = clone(fixture.cases.unknownScopeHeavy.input);
  input.nodes.push({
    id: 'claimed-api', kind: 'api', scope: 'in-scope', passiveSource: 'official-docs',
  });
  input.edges.push({
    from: 'partner-api', to: 'claimed-api', kind: 'calls', passiveSource: 'official-docs',
  });
  const g = buildAssetGraph(input);
  assert.ok(g.warnings.some((x) => /claimed-api.*re-verify/.test(x)));
});

test('active sources are rejected loud on nodes and edges', () => {
  const byNode = clone(fixture.cases.mixedProgram.input);
  byNode.nodes[1].passiveSource = 'scanner';
  assert.throws(() => buildAssetGraph(byNode), /active source/);
  const byEdge = clone(fixture.cases.mixedProgram.input);
  byEdge.edges[0].passiveSource = 'enumeration';
  assert.throws(() => buildAssetGraph(byEdge), /active source/);
});

test('invalid graph shapes throw: dup id, missing endpoint, self-edge, no program', () => {
  const dup = clone(fixture.cases.mixedProgram.input);
  dup.nodes.push(clone(dup.nodes[1]));
  assert.throws(() => buildAssetGraph(dup), /duplicate node id/);

  const missing = clone(fixture.cases.mixedProgram.input);
  missing.edges.push({
    from: 'api', to: 'ghost', kind: 'calls', passiveSource: 'official-docs',
  });
  assert.throws(() => buildAssetGraph(missing), /existing node id/);

  const self = clone(fixture.cases.mixedProgram.input);
  self.edges.push({
    from: 'api', to: 'api', kind: 'shared-auth', passiveSource: 'official-docs',
  });
  assert.throws(() => buildAssetGraph(self), /self-edge/);

  const noProgram = clone(fixture.cases.mixedProgram.input);
  noProgram.nodes = noProgram.nodes.filter((n) => n.kind !== 'program');
  noProgram.edges = noProgram.edges.filter((e) => e.from !== 'program');
  assert.throws(() => buildAssetGraph(noProgram), /exactly one program/);
});

test('unknown kind/field/enum throws instead of inventorying as unknown', () => {
  const kind = clone(fixture.cases.mixedProgram.input);
  kind.nodes[1].kind = 'subdomain-enumeration';
  assert.throws(() => buildAssetGraph(kind), /nodes\[1\]\.kind/);

  const field = clone(fixture.cases.mixedProgram.input);
  field.nodes[1].touchAllowed = true; // caller cannot self-authorize
  assert.throws(() => buildAssetGraph(field), /unknown field 'touchAllowed'/);

  const cond = clone(fixture.cases.mixedProgram.input);
  cond.conditions.accountCount = -1;
  assert.throws(() => buildAssetGraph(cond), /accountCount/);
});

test('CLI: fixture case exits 0, nothing-reachable exits 1, bad case exits 2', () => {
  const cli = path.join(__dirname, '..', 'scripts', 'asset-graph.cjs');
  const input = path.join(__dirname, 'fixtures', 'asset-graph-r352.json');
  const out = execFileSync('node', [cli, '--input', input, '--case', 'mixedProgram'],
    { encoding: 'utf8' });
  assert.equal(JSON.parse(out).denominator.reachable, 9);

  let code = 0;
  try {
    execFileSync('node', [cli, '--input', input, '--case', 'unknownScopeHeavy'],
      { encoding: 'utf8' });
  } catch (err) { code = err.status; }
  assert.equal(code, 1);

  code = 0;
  try {
    execFileSync('node', [cli, '--input', input, '--case', 'nope'], { encoding: 'utf8' });
  } catch (err) { code = err.status; }
  assert.equal(code, 2);
});
