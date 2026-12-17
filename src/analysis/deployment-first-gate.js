'use strict';
// Deployment-first gate for dynamic Web2 lab audits (round 298):
// "servis lab-nya hidup dulu, baru audit dinamis."
//
// Idea adopted from Plumb (Exploit-Garbage/Plumb, Apache-2.0) as
// an idea only, reimplemented here: prove the deployment is up
// and record a baseline BEFORE any dynamic testing, so a dead or
// half-started service is never mistaken for a finding (every
// request failing reads exactly like "the control held") and a
// later response can be diffed against the recorded baseline
// instead of against memory. Plumb itself is not installed or
// run; its autonomous agents, public-target probing/exploit
// chaining, SSH lab and closed-source RCE focus are rejected
// (see docs/deployment-first-gate-r298.md).
//
// This gate sits in front of the dynamic lab work that already
// exists — the in-process Web2 lab (lab/web2-lab-app.js, r225),
// the deep lab (r260) and the funds lab (r271) — and does not
// duplicate the r288 live-hunting pre-flight
// (src/analysis/live-hunting-preflight.js): r288 judges whether
// a program's written rules permit a live session; this gate
// judges whether a LOCAL lab service is demonstrably alive with
// a recorded baseline. A lab `go` never authorizes live hunting,
// and an r288 `go` never substitutes for a live lab service:
// validateDynamicWeb2Start composes the two and keeps them
// separate.
//
// Fail-closed, all of:
//   environment   must be 'lab'. Anything else (public, live,
//                 staging, production, missing) is rejected
//                 outright — this gate cannot bless a real
//                 target, whatever the record claims.
//   service       named; kind 'in-process' (the r225 lab shape:
//                 a handle(request) function, no socket) or
//                 'loopback' with a loopback host only
//                 (127.0.0.1 / localhost / ::1). A non-loopback
//                 host is rejected: no network scanner, no
//                 public target, by construction.
//   liveness      a probe record { probedAt, method, path,
//                 expectedStatus, expectedMarker?, response:
//                 { status, bodyMarker?, bodySha256? } } — fresh
//                 (<= 30 min, not future), response status equal
//                 to the expected status, and the expected
//                 marker, when stated, present in the recorded
//                 response. A probe that got 503, timed out, or
//                 answered without the marker is a dead service,
//                 not a pass.
//   baseline      recorded AFTER the liveness probe (deployment
//                 first, baseline second, audit third — the
//                 order is the point), at least one request
//                 entry { method, path, status } with a numeric
//                 status each, and at least one 2xx entry: a
//                 baseline of pure errors proves nothing about
//                 normal behaviour.
//   ordering      when a planned dynamic-audit start is stated
//                 it must not precede the baseline.
//
// probeLabService(handle, probe) is the mechanical half: it runs
// one probe plus the baseline requests through an in-process lab
// handle and returns the record fragment with SHA-256 body
// hashes, so the record is produced by the host, not typed by
// the operator. A handle that throws or answers without a
// numeric status yields a dead-service fragment that the gate
// rejects — never an exception swallowed into a pass.

const crypto = require('node:crypto');
const { evaluateLiveHuntingPreflight } = require('./live-hunting-preflight');

const LOOPBACK_HOSTS = Object.freeze(['127.0.0.1', 'localhost', '::1']);
const SERVICE_KINDS = Object.freeze(['in-process', 'loopback']);
const PROBE_MAX_AGE_MS = 30 * 60 * 1000;

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function sha256(text) {
  return crypto.createHash('sha256').update(String(text), 'utf8').digest('hex');
}

function gateEnvironment(record) {
  const reasons = [];
  if (record.environment !== 'lab') {
    reasons.push(
      `environment must be "lab", got ${JSON.stringify(record.environment)} — ` +
      'the deployment-first gate only ever blesses a local lab service; ' +
      'a real target goes through the r288 live-hunting pre-flight and ' +
      "the user's word, never through this gate");
  }
  return reasons;
}

function gateService(record) {
  const reasons = [];
  const service = isObj(record.service) ? record.service : {};
  if (!nonEmptyString(service.name)) {
    reasons.push('service.name missing: name the lab service being proven alive');
  }
  if (!SERVICE_KINDS.includes(service.kind)) {
    reasons.push(
      `service.kind must be one of ${SERVICE_KINDS.join('/')}, ` +
      `got ${JSON.stringify(service.kind)}`);
  }
  if (service.kind === 'loopback') {
    if (!LOOPBACK_HOSTS.includes(service.host)) {
      reasons.push(
        `service.host ${JSON.stringify(service.host)} is not loopback ` +
        `(${LOOPBACK_HOSTS.join('/')}) — a non-loopback host is a real ` +
        'target, rejected outright');
    }
    if (typeof service.port !== 'number' || !(service.port > 0)) {
      reasons.push('service.port must be a positive number for a loopback service');
    }
  }
  if (nonEmptyString(service.host) && !LOOPBACK_HOSTS.includes(service.host)) {
    reasons.push(
      `service.host ${JSON.stringify(service.host)} is not loopback — ` +
      'rejected whatever the kind claims');
  }
  return reasons;
}

function gateLiveness(record, now) {
  const reasons = [];
  const live = isObj(record.liveness) ? record.liveness : null;
  if (live === null) {
    return ['liveness missing: no probe record — a service nobody probed ' +
      'is not proven alive, dynamic audit may not start'];
  }
  const probedAt = Date.parse(live.probedAt);
  if (Number.isNaN(probedAt)) {
    reasons.push('liveness.probedAt must be an ISO 8601 timestamp');
  } else if (probedAt > now) {
    reasons.push('liveness.probedAt is in the future');
  } else if (now - probedAt > PROBE_MAX_AGE_MS) {
    reasons.push('liveness probe is stale (>30 min) — re-probe the lab service');
  }
  if (!nonEmptyString(live.method) || !nonEmptyString(live.path)) {
    reasons.push('liveness probe must state method and path');
  }
  const expectedStatus = typeof live.expectedStatus === 'number'
    ? live.expectedStatus : 200;
  const response = isObj(live.response) ? live.response : {};
  if (typeof response.status !== 'number') {
    reasons.push(
      'liveness.response.status missing — the probe got no answer; ' +
      'a dead service is a no-go, not a finding');
  } else if (response.status !== expectedStatus) {
    reasons.push(
      `liveness probe answered ${response.status}, expected ${expectedStatus} — ` +
      'service not proven alive in its expected state');
  }
  if (nonEmptyString(live.expectedMarker)) {
    const seen = nonEmptyString(response.bodyMarker) &&
      response.bodyMarker.includes(live.expectedMarker);
    if (!seen) {
      reasons.push(
        `liveness response does not carry the expected marker ` +
        `${JSON.stringify(live.expectedMarker)} — whatever answered is ` +
        'not proven to be the lab service');
    }
  }
  return reasons;
}

function gateBaseline(record) {
  const reasons = [];
  const baseline = isObj(record.baseline) ? record.baseline : null;
  if (baseline === null) {
    return ['baseline missing: record the initial status/responses before ' +
      'the dynamic audit, or later responses have nothing to diff against'];
  }
  const recordedAt = Date.parse(baseline.recordedAt);
  const probedAt = isObj(record.liveness) ? Date.parse(record.liveness.probedAt) : NaN;
  if (Number.isNaN(recordedAt)) {
    reasons.push('baseline.recordedAt must be an ISO 8601 timestamp');
  } else if (!Number.isNaN(probedAt) && recordedAt < probedAt) {
    reasons.push(
      'baseline recorded before the liveness probe — deployment first, ' +
      'baseline second; a baseline from before the service was proven ' +
      'alive proves nothing');
  }
  const requests = Array.isArray(baseline.requests) ? baseline.requests : [];
  if (requests.length === 0) {
    reasons.push('baseline.requests must record at least one initial response');
  }
  let hasSuccess = false;
  requests.forEach((entry, i) => {
    if (!isObj(entry) || !nonEmptyString(entry.method) ||
        !nonEmptyString(entry.path) || typeof entry.status !== 'number') {
      reasons.push(
        `baseline.requests[${i}] incomplete: method, path and numeric ` +
        'status are all required');
      return;
    }
    if (entry.status >= 200 && entry.status < 300) hasSuccess = true;
  });
  if (requests.length > 0 && !hasSuccess) {
    reasons.push(
      'baseline has no 2xx entry — a baseline of pure errors does not ' +
      'establish normal behaviour');
  }
  const plannedStart = Date.parse(record.plannedAuditStartAt);
  if (!Number.isNaN(plannedStart) && !Number.isNaN(recordedAt) &&
      plannedStart < recordedAt) {
    reasons.push('planned dynamic-audit start precedes the baseline recording');
  }
  return reasons;
}

// evaluateDeploymentFirstGate(record, nowIso) -> { ok, decision,
// dynamicAuditAllowed, gates, errors, baselineSummary, note }
function evaluateDeploymentFirstGate(record, nowIso) {
  const now = Date.parse(nowIso);
  if (Number.isNaN(now)) {
    return {
      ok: false, decision: 'no-go', dynamicAuditAllowed: false,
      gates: [], errors: ['now must be ISO 8601'],
    };
  }
  if (!isObj(record)) {
    return {
      ok: false, decision: 'no-go', dynamicAuditAllowed: false,
      gates: [], errors: ['deployment record is not an object'],
    };
  }
  const gates = [];
  const push = (gate, reasons) => gates.push({ gate, ok: reasons.length === 0, reasons });
  if (!nonEmptyString(record.target)) {
    push('target', ['target missing: name the lab target']);
  }
  push('environment', gateEnvironment(record));
  push('service', gateService(record));
  push('liveness', gateLiveness(record, now));
  push('baseline', gateBaseline(record));
  const errors = gates.flatMap((g) => g.reasons.map((r) => `${g.gate}: ${r}`));
  const ok = gates.every((g) => g.ok);
  const requests = isObj(record.baseline) && Array.isArray(record.baseline.requests)
    ? record.baseline.requests : [];
  return {
    ok,
    decision: ok ? 'go' : 'no-go',
    dynamicAuditAllowed: ok,
    target: nonEmptyString(record.target) ? record.target : null,
    gates,
    errors,
    baselineSummary: requests
      .filter(isObj)
      .map((e) => `${e.method} ${e.path} -> ${e.status}`),
    note: ok
      ? 'lab service proven alive with a recorded baseline — dynamic lab ' +
        'audit may start; this go covers the local lab only and authorizes ' +
        'no live hunting (that is the r288 pre-flight plus the user\'s word)'
      : 'no-go: dynamic audit may not start until the lab service is ' +
        'proven alive and a baseline is recorded — a dead service must ' +
        'never be read as a control holding',
  };
}

// Mechanical probe of an in-process lab handle (r225 shape:
// handle({method, path, body}) -> {status, headers, body}).
// Returns { liveness, baseline } record fragments with SHA-256
// body hashes. A throwing / status-less handle produces a
// dead-service fragment the gate rejects.
async function probeLabService(handle, probe, nowIso) {
  if (typeof handle !== 'function') {
    throw new TypeError('probeLabService expects the lab handle function');
  }
  const spec = isObj(probe) ? probe : {};
  const method = nonEmptyString(spec.method) ? spec.method : 'GET';
  const path = nonEmptyString(spec.path) ? spec.path : '/';
  const now = nonEmptyString(nowIso) ? nowIso : new Date().toISOString();
  async function call(m, p, body) {
    try {
      const res = await handle({ method: m, path: p, body: body || {} });
      if (!isObj(res) || typeof res.status !== 'number') {
        return { status: null, bodyMarker: null, bodySha256: null };
      }
      const text = typeof res.body === 'string' ? res.body : JSON.stringify(res.body ?? '');
      return {
        status: res.status,
        bodyMarker: text.slice(0, 200),
        bodySha256: sha256(text),
      };
    } catch (error) {
      return {
        status: null, bodyMarker: null, bodySha256: null,
        probeError: String(error && error.message ? error.message : error),
      };
    }
  }
  const response = await call(method, path, spec.body);
  const baselineRequests = [];
  const baselineSpec = Array.isArray(spec.baseline) && spec.baseline.length > 0
    ? spec.baseline : [{ method, path }];
  for (const entry of baselineSpec) {
    const r = await call(entry.method || 'GET', entry.path || '/', entry.body);
    baselineRequests.push({
      method: entry.method || 'GET',
      path: entry.path || '/',
      status: r.status,
      bodySha256: r.bodySha256,
    });
  }
  return {
    liveness: {
      probedAt: now,
      method,
      path,
      expectedStatus: typeof spec.expectedStatus === 'number' ? spec.expectedStatus : 200,
      ...(nonEmptyString(spec.expectedMarker)
        ? { expectedMarker: spec.expectedMarker } : {}),
      response,
    },
    baseline: { recordedAt: now, requests: baselineRequests },
  };
}

// Compose with the r288 live-hunting pre-flight without merging
// the two: a dynamic LAB audit needs this gate's go; LIVE
// hunting needs the r288 go, and a lab go can never stand in
// for it (nor an r288 go for a proven-alive lab service).
function validateDynamicWeb2Start(input, nowIso) {
  const record = isObj(input) ? input : {};
  const deployment = evaluateDeploymentFirstGate(record.deployment, nowIso);
  const live = record.livePreflight
    ? evaluateLiveHuntingPreflight(record.livePreflight, nowIso)
    : null;
  return {
    labDynamicAuditAllowed: deployment.ok,
    liveHuntingAllowed: live !== null && live.ok,
    deployment,
    livePreflight: live,
    note: 'lab go and live go are separate verdicts: the deployment-first ' +
      'gate proves a local service alive, the r288 pre-flight judges ' +
      'written rules for a live session; neither substitutes for the other',
  };
}

module.exports = {
  LOOPBACK_HOSTS,
  SERVICE_KINDS,
  PROBE_MAX_AGE_MS,
  evaluateDeploymentFirstGate,
  probeLabService,
  validateDynamicWeb2Start,
};
