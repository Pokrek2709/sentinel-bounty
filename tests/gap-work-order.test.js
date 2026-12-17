'use strict';

// Gap-driven work orders + round trace (round 301): r286
// coverage gaps (pending/missing/unreachable remainder) become
// structured, prioritised work orders; incomplete work orders
// fail validation; the round trace is a stable record
// summarizeTraces can aggregate for calibration.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  deriveWorkOrders,
  validateWorkOrders,
  buildRoundTrace,
  renderRoundTraceMarkdown,
  summarizeTraces,
} = require('../src/analysis/gap-work-order');
const { evaluateSurfaceCompleteness } = require('../src/analysis/surface-completeness');

// Maxy-shaped: contracts/sdk assessed, api pending (the real
// remainder), frontend/relayer/keeper/deploy-scripts/docs not
// enumerated at all.
function maxyLike() {
  return {
    target: 'maxy-like',
    surfaces: [
      { surface: 'contracts', status: 'assessed', evidence: 'r219 doc' },
      { surface: 'sdk', status: 'assessed', evidence: 'r230 doc' },
      {
        surface: 'api', status: 'pending',
        reason: 'active HTTP API needs explicit user risk decision',
      },
    ],
  };
}

test('work orders: pending + missing surfaces become prioritised orders', () => {
  const { workOrders, complete } = deriveWorkOrders(maxyLike());
  assert.equal(complete, false);
  const api = workOrders.find((w) => w.surface === 'api');
  assert.equal(api.id, 'WO-maxy-like-api');
  assert.equal(api.priority, 'high');
  assert.equal(api.status, 'open');
  assert.match(api.reason, /risk decision/);
  const missing = workOrders.filter((w) => w.gap === 'missing');
  assert.deepEqual(missing.map((w) => w.surface).sort(),
    ['deploy-scripts', 'docs', 'frontend', 'keeper', 'relayer']);
  assert.ok(missing.every((w) => w.priority === 'high' && w.status === 'open'));
  assert.equal(workOrders.some((w) => w.surface === 'contracts'), false);
  assert.equal(validateWorkOrders(workOrders).ok, true);
});

test('work orders: honestly-empty remainder parks as low-priority orders', () => {
  const input = {
    target: 'rysk-like',
    assertedClaim: 'honestly-empty',
    surfaces: [
      { surface: 'contracts', status: 'assessed', evidence: 'r278 doc' },
      { surface: 'frontend', status: 'unreachable', reason: 'out of program scope' },
      { surface: 'api', status: 'unreachable', reason: 'RFQ API out of scope' },
      { surface: 'sdk', status: 'unreachable', reason: 'no public SDK in scope' },
      { surface: 'relayer', status: 'unreachable', reason: 'off-chain infra out of scope' },
      { surface: 'keeper', status: 'unreachable', reason: 'off-chain infra out of scope' },
      { surface: 'deploy-scripts', status: 'assessed', evidence: 'r278 doc' },
      { surface: 'docs', status: 'assessed', evidence: 'r278 doc' },
    ],
  };
  const result = evaluateSurfaceCompleteness(input);
  assert.equal(result.canClaimHonestlyEmpty, true);
  const { workOrders } = deriveWorkOrders(result);
  assert.equal(workOrders.length, 5);
  assert.ok(workOrders.every((w) => w.status === 'parked' && w.priority === 'low'));
  assert.ok(workOrders.every((w) => w.reason.length > 0));
});

test('work orders: incomplete orders fail validation field by field', () => {
  const good = deriveWorkOrders(maxyLike()).workOrders;
  const mutations = [
    [{ ...good[0], target: '' }, /target missing/],
    [{ ...good[0], surface: null }, /surface missing/],
    [{ ...good[0], reason: '' }, /reason missing/],
    [{ ...good[0], priority: 'urgent' }, /priority must be/],
    [{ ...good[0], status: 'later' }, /status must be/],
    [{ ...good[0], status: 'done' }, /done without an evidence pin/],
    [{ ...good[0], id: '' }, /id missing/],
  ];
  for (const [wo, pattern] of mutations) {
    const result = validateWorkOrders([wo]);
    assert.equal(result.ok, false);
    assert.match(result.errors.join(' '), pattern);
  }
  const dup = validateWorkOrders([good[0], good[0]]);
  assert.match(dup.errors.join(' '), /duplicate work-order id/);
  assert.equal(validateWorkOrders('nope').ok, false);
  const done = { ...good[0], status: 'done', evidence: 'r301 follow-up doc' };
  assert.equal(validateWorkOrders([done]).ok, true);
});

test('round trace: structured record with gates, orders, metrics', () => {
  const { workOrders } = deriveWorkOrders(maxyLike());
  const trace = buildRoundTrace({
    round: 'r301',
    target: 'maxy-like',
    outcome: 'parked',
    recordedAt: '2026-12-17T13:40:00.000Z',
    gates: [
      { gate: 'surface-completeness', verdict: 'blocked', errors: ['api pending'] },
      { gate: 'pre-draft', verdict: 'not-run' },
    ],
    workOrders,
    metrics: { recall: '43/43', fp: 12, suiteTests: 3797 },
  });
  assert.equal(trace.workOrders.total, workOrders.length);
  assert.ok(trace.workOrders.openIds.includes('WO-maxy-like-api'));
  assert.equal(trace.gates[0].errorCount, 1);
  const md = renderRoundTraceMarkdown(trace);
  assert.match(md, /Round trace r301 — maxy-like/);
  assert.match(md, /gate surface-completeness: blocked/);
});

test('round trace: malformed records throw, never silently aggregate', () => {
  assert.throws(
    () => buildRoundTrace({ round: '301', target: 'x', outcome: 'parked' }),
    /rNNN/);
  assert.throws(
    () => buildRoundTrace({ round: 'r301', target: 'x', outcome: 'great' }),
    /outcome must be/);
  assert.throws(
    () => buildRoundTrace({
      round: 'r301', target: 'x', outcome: 'parked',
      gates: [{ gate: 'vibes', verdict: 'ok' }],
    }),
    /gate must be one of/);
  assert.throws(
    () => buildRoundTrace({
      round: 'r301', target: 'x', outcome: 'parked',
      gates: [{ gate: 'falsifier' }],
    }),
    /verdict missing/);
  assert.throws(
    () => buildRoundTrace({
      round: 'r301', target: 'x', outcome: 'parked',
      workOrders: [{ id: 'WO-1' }],
    }),
    /invalid work orders/);
  assert.throws(() => summarizeTraces([{ round: 'r1' }]), /malformed trace/);
});

test('summarizeTraces: calibration aggregate across rounds', () => {
  const traces = [
    buildRoundTrace({
      round: 'r298', target: 'lab', outcome: 'incomplete',
      gates: [{ gate: 'deployment-first', verdict: 'go' }],
      workOrders: [],
    }),
    buildRoundTrace({
      round: 'r300', target: 'lab', outcome: 'confirmed',
      gates: [
        { gate: 'pre-draft', verdict: 'pass' },
        { gate: 'falsifier', verdict: 'survived' },
      ],
      workOrders: deriveWorkOrders(maxyLike()).workOrders,
    }),
    buildRoundTrace({
      round: 'r301', target: 'rysk-like', outcome: 'honestly-empty',
      gates: [{ gate: 'surface-completeness', verdict: 'complete' }],
      workOrders: [],
    }),
  ];
  const summary = summarizeTraces(traces);
  assert.equal(summary.rounds, 3);
  assert.deepEqual(summary.outcomes,
    { incomplete: 1, confirmed: 1, 'honestly-empty': 1 });
  assert.equal(summary.gateVerdicts.falsifier.survived, 1);
  assert.ok(summary.openWorkOrders > 0);
});

test('gap-work-order CLI: derives orders + trace, invalid input exit 1', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-r301-'));
  const cli = path.join(__dirname, '..', 'scripts', 'gap-work-order.cjs');
  const input = path.join(dir, 'in.json');
  fs.writeFileSync(input, JSON.stringify({
    surface: maxyLike(),
    trace: { round: 'r301', target: 'maxy-like', outcome: 'parked', gates: [] },
  }));
  const run = await execFileAsync('node', [cli, '--input', input]);
  const out = JSON.parse(run.stdout);
  assert.equal(out.validation.ok, true);
  assert.ok(out.workOrders.some((w) => w.id === 'WO-maxy-like-api'));
  assert.equal(out.trace.round, 'r301');

  const bad = path.join(dir, 'bad.json');
  fs.writeFileSync(bad, JSON.stringify({ surface: { surfaces: [] } }));
  await assert.rejects(
    execFileAsync('node', [cli, '--input', bad]),
    (err) => err.code === 1);

  await assert.rejects(execFileAsync('node', [cli]), (err) => err.code === 2);
});
