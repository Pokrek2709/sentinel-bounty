'use strict';
// Gap-driven work orders + structured round trace (round 301):
// "celahnya jadi pekerjaan tertulis, rondenya jadi data."
//
// Idea adopted from Plumb (Exploit-Garbage/Plumb, Apache-2.0) as
// an idea only, reimplemented here: coverage gaps become
// structured work orders instead of prose remainders, and each
// round leaves a structured trace the next calibration can
// consume instead of re-reading narrative reports. Plumb itself
// is not installed or run; its autonomous agents, public-target
// probing/exploit chaining, SSH lab and closed-source focus are
// rejected (see docs/gap-work-order-r301.md).
//
// Why: the r286 surface-completeness gate already names every
// gap — pending surfaces block, missing surfaces block,
// unreachable surfaces stay visible as notes, and an
// honestly-empty verdict carries its remainder in prose. Prose
// remainders get lost between rounds: the next round re-derives
// what is still open from the capability report, or worse,
// forgets it. This module turns the r286 result into work
// orders { id, target, surface, gap, reason, priority, status }
// with stated priority rules, validates work-order records
// fail-closed (an incomplete work order is not a work order),
// and defines the per-round trace record — gates run with their
// verdicts, work-order counts, outcome, metrics — in a stable
// shape summarizeTraces can aggregate for calibration (which
// gates actually block, which surfaces keep coming back).
//
// Priority rules (stated, not learned): contracts/api/sdk gaps
// are high (the surfaces findings actually came from — Maxy SDK
// 5 of 12 reports), frontend/relayer/keeper and discovered
// extras medium, deploy-scripts/docs low; a mandatory surface
// not even enumerated (missing) is always high. Unreachable
// surfaces become parked work orders at low priority: the
// honestly-empty remainder, visible and revisit-able if scope
// changes, never silently dropped. Assessed surfaces produce no
// work order.

const { evaluateSurfaceCompleteness } = require('./surface-completeness');

const PRIORITIES = Object.freeze(['high', 'medium', 'low']);
const WORK_ORDER_STATUSES = Object.freeze([
  'open', 'in-progress', 'done', 'parked', 'blocked',
]);
const TRACE_OUTCOMES = Object.freeze([
  'confirmed', 'honestly-empty', 'not-a-finding', 'parked', 'incomplete',
]);
const TRACE_GATES = Object.freeze([
  'deployment-first', 'surface-completeness', 'pre-draft',
  'evidence-receipt', 'falsifier', 'live-preflight',
]);
const SURFACE_PRIORITY = Object.freeze({
  contracts: 'high', api: 'high', sdk: 'high',
  frontend: 'medium', relayer: 'medium', keeper: 'medium',
  'deploy-scripts': 'low', docs: 'low',
});

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function slug(text) {
  return String(text || 'target').toLowerCase()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'target';
}

// deriveWorkOrders(surfaceInputOrResult, options?) — accepts an
// r286 input record (evaluated here) or an evaluateSurface-
// Completeness result. Returns { target, workOrders, complete }.
function deriveWorkOrders(input, options = {}) {
  const result = isObj(input) && Array.isArray(input.surfaces) &&
    typeof input.complete === 'boolean'
    ? input
    : evaluateSurfaceCompleteness(input, options);
  const target = nonEmptyString(result.target) ? result.target
    : (nonEmptyString(options.target) ? options.target : null);
  if (!target) {
    throw new Error('gap-work-order: target is required — a work order without a target is not actionable');
  }
  const workOrders = [];
  for (const surface of result.surfaces) {
    if (surface.status === 'assessed' && !surface.blocking) continue;
    let status;
    let priority = SURFACE_PRIORITY[surface.surface] || 'medium';
    let reason = surface.reason || null;
    if (surface.status === 'missing') {
      status = 'open';
      priority = 'high';
      reason = reason || 'mandatory surface not enumerated in the r286 checklist';
    } else if (surface.status === 'pending') {
      status = 'open';
      reason = reason || 'surface pending assessment (r286 blocker)';
    } else if (surface.status === 'unreachable') {
      status = surface.blocking ? 'open' : 'parked';
      if (!surface.blocking) priority = 'low';
      reason = reason || 'unreachable claimed without a reason (r286 error)';
    } else if (surface.status === 'assessed' && surface.blocking) {
      status = 'open';
      reason = 'assessed claimed without an evidence pin (r286 error)';
    } else {
      continue;
    }
    workOrders.push({
      id: `WO-${slug(target)}-${slug(surface.surface)}`,
      target,
      surface: surface.surface,
      gap: surface.status,
      reason,
      priority,
      status,
      source: 'surface-completeness-r286',
      phase: result.phase,
    });
  }
  const rank = { high: 0, medium: 1, low: 2 };
  workOrders.sort((a, b) =>
    rank[a.priority] - rank[b.priority] || a.surface.localeCompare(b.surface));
  return { target, complete: result.complete, workOrders };
}

// validateWorkOrders(list) -> { ok, errors } — fail-closed on
// any incomplete work order: target, surface, reason, priority
// and status are all required; done needs an evidence pin;
// ids must be unique.
function validateWorkOrders(list) {
  const errors = [];
  if (!Array.isArray(list)) {
    return { ok: false, errors: ['work orders must be an array'] };
  }
  const seen = new Set();
  list.forEach((wo, i) => {
    const label = isObj(wo) && nonEmptyString(wo.id) ? wo.id : `workOrders[${i}]`;
    if (!isObj(wo)) {
      errors.push(`${label}: not an object`);
      return;
    }
    if (!nonEmptyString(wo.id)) errors.push(`${label}: id missing`);
    else if (seen.has(wo.id)) errors.push(`${label}: duplicate work-order id`);
    else seen.add(wo.id);
    if (!nonEmptyString(wo.target)) errors.push(`${label}: target missing`);
    if (!nonEmptyString(wo.surface)) errors.push(`${label}: surface missing`);
    if (!nonEmptyString(wo.reason)) {
      errors.push(`${label}: reason missing — a gap without a stated reason cannot be prioritised or closed`);
    }
    if (!PRIORITIES.includes(wo.priority)) {
      errors.push(`${label}: priority must be one of ${PRIORITIES.join('/')}, got ${JSON.stringify(wo.priority)}`);
    }
    if (!WORK_ORDER_STATUSES.includes(wo.status)) {
      errors.push(`${label}: status must be one of ${WORK_ORDER_STATUSES.join('/')}, got ${JSON.stringify(wo.status)}`);
    }
    if (wo.status === 'done' && !nonEmptyString(wo.evidence)) {
      errors.push(`${label}: done without an evidence pin — closing a gap needs the same proof as assessing a surface`);
    }
  });
  return { ok: errors.length === 0, errors };
}

// buildRoundTrace(record) — validates and normalises the
// structured per-round trace. record: { round: 'rNNN', target,
// outcome, gates: [{gate, verdict, errors?}], workOrders?,
// metrics?: {recall, fp, suiteTests}, notes? }
function buildRoundTrace(record) {
  if (!isObj(record)) throw new Error('round-trace: record must be an object');
  if (!/^r\d+$/.test(String(record.round || ''))) {
    throw new Error(`round-trace: round must look like rNNN, got ${JSON.stringify(record.round)}`);
  }
  if (!nonEmptyString(record.target)) throw new Error('round-trace: target is required');
  if (!TRACE_OUTCOMES.includes(record.outcome)) {
    throw new Error(`round-trace: outcome must be one of ${TRACE_OUTCOMES.join('/')}, got ${JSON.stringify(record.outcome)}`);
  }
  const gatesIn = Array.isArray(record.gates) ? record.gates : [];
  const gates = gatesIn.map((g, i) => {
    if (!isObj(g) || !TRACE_GATES.includes(g.gate)) {
      throw new Error(`round-trace: gates[${i}].gate must be one of ${TRACE_GATES.join('/')}`);
    }
    if (!nonEmptyString(g.verdict)) {
      throw new Error(`round-trace: gates[${i}] (${g.gate}) verdict missing — a gate run without a verdict is not calibration data`);
    }
    return {
      gate: g.gate,
      verdict: g.verdict,
      errorCount: Array.isArray(g.errors) ? g.errors.length
        : (typeof g.errorCount === 'number' ? g.errorCount : 0),
    };
  });
  const workOrders = Array.isArray(record.workOrders) ? record.workOrders : [];
  const woCheck = validateWorkOrders(workOrders);
  if (!woCheck.ok) {
    throw new Error(`round-trace: invalid work orders: ${woCheck.errors.join('; ')}`);
  }
  const byStatus = {};
  const byPriority = {};
  for (const wo of workOrders) {
    byStatus[wo.status] = (byStatus[wo.status] || 0) + 1;
    byPriority[wo.priority] = (byPriority[wo.priority] || 0) + 1;
  }
  return {
    round: record.round,
    target: record.target,
    outcome: record.outcome,
    recordedAt: record.recordedAt || new Date().toISOString(),
    gates,
    workOrders: {
      total: workOrders.length,
      byStatus,
      byPriority,
      openIds: workOrders.filter((w) => w.status === 'open').map((w) => w.id),
    },
    metrics: isObj(record.metrics) ? { ...record.metrics } : {},
    ...(nonEmptyString(record.notes) ? { notes: record.notes } : {}),
  };
}

function renderRoundTraceMarkdown(trace) {
  const lines = [
    `## Round trace ${trace.round} — ${trace.target}`,
    '',
    `- outcome: ${trace.outcome}`,
    `- recordedAt: ${trace.recordedAt}`,
  ];
  for (const g of trace.gates) {
    lines.push(`- gate ${g.gate}: ${g.verdict} (${g.errorCount} error(s))`);
  }
  lines.push(
    `- work orders: ${trace.workOrders.total} total, ` +
    `open: ${trace.workOrders.openIds.join(', ') || 'none'}`);
  const metricText = Object.entries(trace.metrics)
    .map(([k, v]) => `${k}=${v}`).join(', ');
  if (metricText) lines.push(`- metrics: ${metricText}`);
  lines.push('');
  return lines.join('\n');
}

// summarizeTraces(traces) — calibration aggregate over round
// traces: outcome counts, per-gate verdict counts, open work
// orders carried forward. Throws on a malformed trace rather
// than silently skipping it.
function summarizeTraces(traces) {
  if (!Array.isArray(traces)) throw new Error('round-trace: traces must be an array');
  const outcomes = {};
  const gateVerdicts = {};
  let openWorkOrders = 0;
  for (const trace of traces) {
    if (!isObj(trace) || !/^r\d+$/.test(String(trace.round || '')) ||
        !TRACE_OUTCOMES.includes(trace.outcome) || !Array.isArray(trace.gates)) {
      throw new Error('round-trace: malformed trace in summarizeTraces — refusing to aggregate silently');
    }
    outcomes[trace.outcome] = (outcomes[trace.outcome] || 0) + 1;
    for (const g of trace.gates) {
      gateVerdicts[g.gate] = gateVerdicts[g.gate] || {};
      gateVerdicts[g.gate][g.verdict] = (gateVerdicts[g.gate][g.verdict] || 0) + 1;
    }
    if (isObj(trace.workOrders) && Array.isArray(trace.workOrders.openIds)) {
      openWorkOrders += trace.workOrders.openIds.length;
    }
  }
  return { rounds: traces.length, outcomes, gateVerdicts, openWorkOrders };
}

module.exports = {
  PRIORITIES,
  WORK_ORDER_STATUSES,
  TRACE_OUTCOMES,
  TRACE_GATES,
  deriveWorkOrders,
  validateWorkOrders,
  buildRoundTrace,
  renderRoundTraceMarkdown,
  summarizeTraces,
};
