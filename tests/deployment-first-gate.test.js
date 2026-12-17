'use strict';

// Deployment-first gate (round 298): a dynamic Web2 lab audit may
// start only after the lab service is proven alive (fresh probe,
// expected status + marker) and a baseline is recorded after the
// probe. Every negative shape fails closed: dead service, stale
// probe, missing/error-only baseline, non-loopback host,
// non-lab environment. Lab go never authorizes live hunting.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  evaluateDeploymentFirstGate,
  probeLabService,
  validateDynamicWeb2Start,
} = require('../src/analysis/deployment-first-gate');
const { createLab } = require('../lab/web2-lab-app');

const NOW = '2026-12-17T13:10:00.000Z';

function goodRecord() {
  return {
    target: 'web2-lab (r225 synthetic)',
    environment: 'lab',
    service: { name: 'web2-lab-app', kind: 'in-process' },
    liveness: {
      probedAt: '2026-12-17T13:05:00.000Z',
      method: 'GET',
      path: '/lab/session',
      expectedStatus: 200,
      expectedMarker: 'session',
      response: { status: 200, bodyMarker: '{"session":"lab"}' },
    },
    baseline: {
      recordedAt: '2026-12-17T13:06:00.000Z',
      requests: [
        { method: 'GET', path: '/lab/session', status: 200 },
        { method: 'GET', path: '/lab/whoami', status: 401 },
      ],
    },
  };
}

test('deployment-first: proven-alive lab service + baseline is a go', () => {
  const result = evaluateDeploymentFirstGate(goodRecord(), NOW);
  assert.equal(result.ok, true, result.errors.join('; '));
  assert.equal(result.decision, 'go');
  assert.equal(result.dynamicAuditAllowed, true);
  assert.deepEqual(result.baselineSummary, [
    'GET /lab/session -> 200', 'GET /lab/whoami -> 401',
  ]);
});

test('deployment-first: dead service (no answer / 503) is a no-go', () => {
  const silent = goodRecord();
  silent.liveness.response = { status: null };
  const r1 = evaluateDeploymentFirstGate(silent, NOW);
  assert.equal(r1.ok, false);
  assert.equal(r1.dynamicAuditAllowed, false);
  assert.match(r1.errors.join(' '), /dead service is a no-go/);

  const broken = goodRecord();
  broken.liveness.response = { status: 503, bodyMarker: 'session' };
  const r2 = evaluateDeploymentFirstGate(broken, NOW);
  assert.equal(r2.ok, false);
  assert.match(r2.errors.join(' '), /answered 503, expected 200/);
});

test('deployment-first: missing marker, stale probe, missing baseline fail', () => {
  const wrongService = goodRecord();
  wrongService.liveness.response = { status: 200, bodyMarker: '{"ok":true}' };
  assert.match(
    evaluateDeploymentFirstGate(wrongService, NOW).errors.join(' '),
    /expected marker/);

  const stale = goodRecord();
  stale.liveness.probedAt = '2026-12-17T12:00:00.000Z';
  stale.baseline.recordedAt = '2026-12-17T12:01:00.000Z';
  assert.match(
    evaluateDeploymentFirstGate(stale, NOW).errors.join(' '), /stale/);

  const noBaseline = goodRecord();
  delete noBaseline.baseline;
  const r = evaluateDeploymentFirstGate(noBaseline, NOW);
  assert.equal(r.ok, false);
  assert.match(r.errors.join(' '), /baseline missing/);

  const noProbe = goodRecord();
  delete noProbe.liveness;
  assert.match(
    evaluateDeploymentFirstGate(noProbe, NOW).errors.join(' '),
    /not proven alive/);
});

test('deployment-first: baseline order and shape are enforced', () => {
  const early = goodRecord();
  early.baseline.recordedAt = '2026-12-17T13:04:00.000Z';
  assert.match(
    evaluateDeploymentFirstGate(early, NOW).errors.join(' '),
    /deployment first, baseline second/);

  const errorOnly = goodRecord();
  errorOnly.baseline.requests = [
    { method: 'GET', path: '/lab/session', status: 500 },
  ];
  assert.match(
    evaluateDeploymentFirstGate(errorOnly, NOW).errors.join(' '),
    /no 2xx entry/);

  const incomplete = goodRecord();
  incomplete.baseline.requests = [{ method: 'GET', path: '/lab/session' }];
  assert.match(
    evaluateDeploymentFirstGate(incomplete, NOW).errors.join(' '),
    /incomplete/);
});

test('deployment-first: non-lab environment and non-loopback host rejected', () => {
  const prod = goodRecord();
  prod.environment = 'production';
  const r1 = evaluateDeploymentFirstGate(prod, NOW);
  assert.equal(r1.ok, false);
  assert.match(r1.errors.join(' '), /only ever blesses a local lab/);

  const remote = goodRecord();
  remote.service = { name: 'x', kind: 'loopback', host: '203.0.113.10', port: 443 };
  const r2 = evaluateDeploymentFirstGate(remote, NOW);
  assert.equal(r2.ok, false);
  assert.match(r2.errors.join(' '), /not loopback/);

  const loopback = goodRecord();
  loopback.service = { name: 'x', kind: 'loopback', host: '127.0.0.1', port: 8080 };
  assert.equal(evaluateDeploymentFirstGate(loopback, NOW).ok, true);
});

test('deployment-first: mechanical probe of the real r225 lab passes', async () => {
  const lab = createLab();
  const fragment = await probeLabService(lab.handle, {
    method: 'GET',
    path: '/lab/session',
    baseline: [
      { method: 'GET', path: '/lab/session' },
      { method: 'GET', path: '/lab/whoami' },
    ],
  }, NOW);
  assert.equal(fragment.liveness.response.status, 200);
  assert.match(fragment.liveness.response.bodySha256, /^[0-9a-f]{64}$/);
  const record = {
    target: 'web2-lab (r225 synthetic)',
    environment: 'lab',
    service: { name: 'web2-lab-app', kind: 'in-process' },
    ...fragment,
  };
  const result = evaluateDeploymentFirstGate(record, NOW);
  assert.equal(result.ok, true, result.errors.join('; '));
});

test('deployment-first: throwing handle yields a dead-service no-go', async () => {
  const fragment = await probeLabService(
    async () => { throw new Error('service down'); },
    { method: 'GET', path: '/lab/session' }, NOW);
  assert.equal(fragment.liveness.response.status, null);
  const record = {
    target: 'dead lab',
    environment: 'lab',
    service: { name: 'dead', kind: 'in-process' },
    ...fragment,
  };
  const result = evaluateDeploymentFirstGate(record, NOW);
  assert.equal(result.ok, false);
  assert.equal(result.dynamicAuditAllowed, false);
});

test('deployment-first: lab go never authorizes live hunting (r288 separate)', () => {
  const composed = validateDynamicWeb2Start(
    { deployment: goodRecord() }, NOW);
  assert.equal(composed.labDynamicAuditAllowed, true);
  assert.equal(composed.liveHuntingAllowed, false);
  assert.equal(composed.livePreflight, null);

  const fixtures = JSON.parse(fs.readFileSync(
    path.join(__dirname, 'fixtures', 'live-preflight-cases-r288.json'), 'utf8'));
  const withLive = validateDynamicWeb2Start(
    { deployment: goodRecord(), livePreflight: fixtures.cases['hookdeck-like'] },
    fixtures.now);
  // Deployment record is stale at the fixture clock, live record is
  // fresh: the two verdicts move independently.
  assert.equal(withLive.liveHuntingAllowed, true);
  assert.equal(withLive.labDynamicAuditAllowed, false);
});

test('deployment-first CLI: exit 0 go, 1 no-go, 2 usage', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-r298-'));
  const cli = path.join(__dirname, '..', 'scripts', 'deployment-first-gate.cjs');
  const good = path.join(dir, 'good.json');
  fs.writeFileSync(good, JSON.stringify(goodRecord()));
  const okRun = await execFileAsync('node', [cli, '--input', good, '--now', NOW]);
  assert.match(okRun.stdout, /decision: go/);

  const dead = goodRecord();
  dead.liveness.response = { status: null };
  const bad = path.join(dir, 'bad.json');
  fs.writeFileSync(bad, JSON.stringify(dead));
  await assert.rejects(
    execFileAsync('node', [cli, '--input', bad, '--now', NOW]),
    (err) => err.code === 1 && /decision: no-go/.test(err.stdout));

  await assert.rejects(
    execFileAsync('node', [cli]),
    (err) => err.code === 2);
});
