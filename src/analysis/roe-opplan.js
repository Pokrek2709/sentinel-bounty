'use strict';
// RoE / OPPLAN + fresh context per objective + budget/noise
// governor (round 312):
// "aturan mainnya tertulis, tiap objective mulai dari konteks
// segar, dan kebisingannya ada governor-nya."
//
// Idea adopted from ARTEX / Decepticon / ARTEX-Ultra as an idea
// only, reimplemented here from scratch (no AGPL code copied,
// none of those tools installed or run): a written rules-of-
// engagement record and an operations plan where every
// objective gets a fresh context and a stated budget/noise
// ceiling enforced by a governor. Rejected, not implemented:
// installing those tools, offensive C2/lateral-movement/
// privesc chains, Kali scanners, MITM browser-session capture,
// wireless/hardware attacks, paid LLM APIs. Local lab only;
// this module plans and governs, it sends nothing
// (docs/roe-opplan-r312.md).
//
// Why: r288 preflight decides go/no-go from written rules, but
// after "go" nothing records the engagement rules as one
// object, objectives inherit whatever context the previous
// objective accumulated (author reasoning included — the exact
// contamination r300 strips for falsification), and the rate
// budget is a plan-time number nobody enforces action by
// action. This module completes r288: RoE validation
// (scope, prohibitions, window, own-accounts, stop conditions),
// OPPLAN objectives each with a unique fresh context (no
// inherited findings/reasoning unless declared as inputs) and
// a budget, and a stateful governor that allows/denies each
// recorded action against budget, noise ceiling and window —
// fail-closed on unknown objectives and expired windows.

const { evaluateLiveHuntingPreflight } = require('./live-hunting-preflight');

const REQUIRED_PROHIBITIONS = Object.freeze([
  'dos', 'third-party-data', 'social-engineering',
  'out-of-scope-assets', 'credential-stuffing',
]);
const NOISE_LEVELS = Object.freeze(['low', 'medium']);
const NOISE_UNITS = Object.freeze({ low: 1, medium: 5 });
const INHERITED_CONTEXT_KEYS = Object.freeze([
  'authorReasoning', 'reasoning', 'authorNotes', 'notes',
  'verdict', 'confidence', 'inheritedFindings', 'priorContext',
]);

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function fail(message) {
  throw new Error(`roe-opplan: ${message}`);
}

// validateRoe(roe, nowIso?) -> { ok, errors } — the engagement
// rules as one fail-closed record.
function validateRoe(roe, nowIso) {
  const errors = [];
  if (!isObj(roe)) return { ok: false, errors: ['roe must be an object'] };
  if (!nonEmptyString(roe.program)) errors.push('roe.program missing');
  if (!nonEmptyString(roe.authorizationRef)) {
    errors.push('roe.authorizationRef missing — which written rules authorize this');
  }
  if (!Array.isArray(roe.scopeAssets) || roe.scopeAssets.length === 0
      || !roe.scopeAssets.every(nonEmptyString)) {
    errors.push('roe.scopeAssets must be a non-empty list of in-scope assets');
  }
  const prohibitions = Array.isArray(roe.prohibitedActions)
    ? roe.prohibitedActions : [];
  for (const required of REQUIRED_PROHIBITIONS) {
    if (!prohibitions.includes(required)) {
      errors.push(`roe.prohibitedActions must explicitly include "${required}"`);
    }
  }
  if (roe.ownAccountsOnly !== true) {
    errors.push('roe.ownAccountsOnly must be true');
  }
  const window = isObj(roe.window) ? roe.window : {};
  const starts = Date.parse(window.startsAt);
  const ends = Date.parse(window.endsAt);
  if (Number.isNaN(starts) || Number.isNaN(ends) || ends <= starts) {
    errors.push('roe.window needs startsAt < endsAt (ISO dates)');
  } else if (nonEmptyString(nowIso)) {
    const now = Date.parse(nowIso);
    if (Number.isNaN(now)) errors.push('now must be ISO 8601');
    else if (now < starts || now > ends) {
      errors.push('now is outside the RoE window — engagement not open');
    }
  }
  if (!Array.isArray(roe.stopConditions) || roe.stopConditions.length === 0
      || !roe.stopConditions.every(nonEmptyString)) {
    errors.push('roe.stopConditions must state when work stops');
  }
  if (!nonEmptyString(roe.dataHandling)) {
    errors.push('roe.dataHandling missing — what happens to any data encountered');
  }
  return { ok: errors.length === 0, errors };
}

function findInheritedContext(value, trail = '') {
  const hits = [];
  if (Array.isArray(value)) {
    value.forEach((v, i) => hits.push(...findInheritedContext(v, `${trail}[${i}]`)));
  } else if (isObj(value)) {
    for (const [key, v] of Object.entries(value)) {
      if (INHERITED_CONTEXT_KEYS.includes(key)) hits.push(`${trail}.${key}`);
      hits.push(...findInheritedContext(v, `${trail}.${key}`));
    }
  }
  return hits;
}

// buildOpplan(roe, objectives, nowIso?) -> plan. Throws on an
// invalid RoE or objective: a plan built on broken rules is
// not a plan. Each objective: { id, goal, surface, budget:
// {maxRequests, maxMinutes, noise}, context: {contextId,
// createdAt, declaredInputs?} }.
function buildOpplan(roe, objectives, nowIso) {
  const roeCheck = validateRoe(roe, nowIso);
  if (!roeCheck.ok) fail(`invalid RoE: ${roeCheck.errors.join('; ')}`);
  if (!Array.isArray(objectives) || objectives.length === 0) {
    fail('objectives must be a non-empty array');
  }
  const ids = new Set();
  const contextIds = new Set();
  const starts = Date.parse(roe.window.startsAt);
  const planned = objectives.map((objective, i) => {
    if (!isObj(objective)) fail(`objectives[${i}] must be an object`);
    if (!nonEmptyString(objective.id)) fail(`objectives[${i}] needs an id`);
    const id = objective.id.trim();
    if (ids.has(id)) fail(`duplicate objective id "${id}"`);
    ids.add(id);
    if (!nonEmptyString(objective.goal)) fail(`objective "${id}" needs a goal`);
    if (!nonEmptyString(objective.surface)) fail(`objective "${id}" needs a surface`);
    const budget = isObj(objective.budget) ? objective.budget : {};
    if (!Number.isInteger(budget.maxRequests) || budget.maxRequests < 1) {
      fail(`objective "${id}" budget.maxRequests must be a positive integer`);
    }
    if (!Number.isInteger(budget.maxMinutes) || budget.maxMinutes < 1) {
      fail(`objective "${id}" budget.maxMinutes must be a positive integer`);
    }
    if (!NOISE_LEVELS.includes(budget.noise)) {
      fail(`objective "${id}" budget.noise must be ${NOISE_LEVELS.join('|')} `
        + '(high-noise work is not plannable here)');
    }
    const context = isObj(objective.context) ? objective.context : {};
    if (!nonEmptyString(context.contextId)) {
      fail(`objective "${id}" needs a fresh context.contextId`);
    }
    if (contextIds.has(context.contextId)) {
      fail(`context "${context.contextId}" reused — each objective starts fresh`);
    }
    contextIds.add(context.contextId);
    const created = Date.parse(context.createdAt);
    if (Number.isNaN(created)) {
      fail(`objective "${id}" context.createdAt must be an ISO date`);
    }
    if (created < starts) {
      fail(`objective "${id}" context predates the RoE window — not fresh for this engagement`);
    }
    const inherited = findInheritedContext(context);
    const declared = Array.isArray(context.declaredInputs)
      ? context.declaredInputs : [];
    if (inherited.length > 0) {
      fail(`objective "${id}" context inherits prior context at `
        + `${inherited.join(', ')} — declare inputs explicitly instead`);
    }
    if (!declared.every(nonEmptyString)) {
      fail(`objective "${id}" context.declaredInputs must be named inputs`);
    }
    return {
      id,
      goal: objective.goal.trim(),
      surface: objective.surface.trim(),
      budget: {
        maxRequests: budget.maxRequests,
        maxMinutes: budget.maxMinutes,
        noise: budget.noise,
        noiseCeiling: budget.maxRequests * NOISE_UNITS[budget.noise],
      },
      context: {
        contextId: context.contextId,
        createdAt: context.createdAt,
        declaredInputs: declared,
      },
    };
  });
  return {
    program: roe.program,
    window: roe.window,
    objectives: planned,
    totalMaxRequests: planned.reduce((sum, o) => sum + o.budget.maxRequests, 0),
  };
}

// createNoiseGovernor(plan) -> { recordAction, status }.
// recordAction(objectiveId, {requests, noise?, at}) allows or
// denies against the objective budget, its noise ceiling, its
// minute budget (first action starts the clock) and the RoE
// window. Denied actions consume nothing. Unknown objective,
// malformed action, outside window: denied, fail-closed.
function createNoiseGovernor(plan) {
  if (!isObj(plan) || !Array.isArray(plan.objectives)) {
    fail('a built opplan is required');
  }
  const starts = Date.parse(plan.window.startsAt);
  const ends = Date.parse(plan.window.endsAt);
  const state = new Map(plan.objectives.map((o) => [o.id, {
    objective: o, requests: 0, noiseUnits: 0, firstAt: null, denied: 0,
  }]));

  function recordAction(objectiveId, action) {
    const entry = state.get(objectiveId);
    if (!entry) {
      return { allowed: false, reason: `unknown objective "${objectiveId}" — fail closed` };
    }
    const record = isObj(action) ? action : {};
    const requests = record.requests === undefined ? 1 : record.requests;
    const noise = record.noise === undefined
      ? entry.objective.budget.noise : record.noise;
    const at = Date.parse(record.at);
    const deny = (reason) => {
      entry.denied += 1;
      return { allowed: false, reason };
    };
    if (!Number.isInteger(requests) || requests < 1) {
      return deny('requests must be a positive integer');
    }
    if (!NOISE_LEVELS.includes(noise)) {
      return deny(`noise must be ${NOISE_LEVELS.join('|')}`);
    }
    if (Number.isNaN(at)) return deny('action "at" must be an ISO date');
    if (at < starts || at > ends) return deny('outside the RoE window');
    if (entry.firstAt !== null
        && at - entry.firstAt > entry.objective.budget.maxMinutes * 60_000) {
      return deny(`objective minute budget ${entry.objective.budget.maxMinutes} exhausted`);
    }
    if (entry.requests + requests > entry.objective.budget.maxRequests) {
      return deny(`objective request budget ${entry.objective.budget.maxRequests} exhausted`);
    }
    const units = requests * NOISE_UNITS[noise];
    if (entry.noiseUnits + units > entry.objective.budget.noiseCeiling) {
      return deny(`objective noise ceiling ${entry.objective.budget.noiseCeiling} exhausted`);
    }
    if (entry.firstAt === null) entry.firstAt = at;
    entry.requests += requests;
    entry.noiseUnits += units;
    return {
      allowed: true,
      remainingRequests: entry.objective.budget.maxRequests - entry.requests,
      remainingNoise: entry.objective.budget.noiseCeiling - entry.noiseUnits,
    };
  }

  function status() {
    return [...state.values()].map((entry) => ({
      objectiveId: entry.objective.id,
      requests: entry.requests,
      maxRequests: entry.objective.budget.maxRequests,
      noiseUnits: entry.noiseUnits,
      noiseCeiling: entry.objective.budget.noiseCeiling,
      denied: entry.denied,
    }));
  }

  return { recordAction, status };
}

// Compose with r288: plan validity never overrides preflight.
// Hunting requires both; either failing is a no-go.
function validateOpplanWithPreflight(roe, objectives, preflightRecord, nowIso) {
  let plan = null;
  let planError = null;
  try {
    plan = buildOpplan(roe, objectives, nowIso);
  } catch (err) {
    planError = err.message;
  }
  const preflight = evaluateLiveHuntingPreflight(preflightRecord, nowIso);
  const ok = plan !== null && preflight.ok;
  return {
    ok,
    decision: ok ? 'go' : 'no-go',
    huntingAllowed: ok,
    plan,
    planError,
    preflight,
    note: ok
      ? 'RoE/OPPLAN valid and r288 preflight go — governor enforces budget/noise per action'
      : 'no-go: a valid plan never overrides a failing preflight, and a go preflight never cures a broken plan',
  };
}

module.exports = {
  REQUIRED_PROHIBITIONS,
  NOISE_LEVELS,
  NOISE_UNITS,
  validateRoe,
  buildOpplan,
  createNoiseGovernor,
  validateOpplanWithPreflight,
};
