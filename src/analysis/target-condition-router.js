'use strict';
// Target-condition router (round 351): decide HOW a bounty target may
// be worked before a round is spent on it, from the conditions an
// experienced hunter checks first — verified scope, source
// availability, account availability, capital requirement, the
// program's AI rule, its automation rule, and the surfaces on offer.
//
// Pure functions, zero I/O, zero network, no scanner. The operator
// supplies conditions read verbatim from the official program page;
// this module never fetches anything and never grants authorization.
// Its output is a routing decision plus the initial coverage
// denominator, the evidence still needed, and the hunting limits
// that follow from the stated rules.
//
// Fail-closed rules (the point of the design, from standing user
// rules and prior rounds):
//   - AI use prohibited by the program  -> no-go, however good the
//     surface looks (r349 BNB Chain pattern: agent work would itself
//     break the rules).
//   - Capital required (deposit, paid account, paid valuable
//     surface, non-refundable submit fee) -> no-go (standing rule
//     17 Dec 2026: skip capital-requiring bounties).
//   - Scope not verified verbatim -> recon-only; nothing is hunted
//     or claimed in-scope on an aggregator summary.
//   - AI rule unstated/unknown -> live hunting and submit blocked
//     until verified; local source reading may proceed with the
//     block recorded (r347 CAKE pattern).
//   - Automation unstated -> manual-only by default; automation
//     prohibited/manual-only -> manual-only, no scanner, ever.
//   - Live hunting additionally needs explicit safe harbor, an
//     account the operator legitimately holds, and the user's word
//     (authorization.hunting === 'granted'); any one missing blocks
//     it while leaving source/recon routes open.
// Unknown is never treated as permissive. Invalid input (unknown
// field, unknown enum, duplicate surface id) throws — a typo must
// fail loud, not route as unknown.
//
// Modes: 'source-audit' (public source/package/contract surface),
// 'manual-two-account' / 'manual-single-account' (closed source,
// legitimate accounts, all hunting gates green), 'recon-only'
// (verify conditions first), 'no-go' (hard blocker). Principles
// reimplemented from public hunter methodology (scope-first,
// account-condition routing, manual-vs-automation discipline);
// no third-party text, code, or toolchain is copied.

const { deriveProgramFacts } = require('./program-facts');

const SCOPE_STATUS = ['verified', 'unverified', 'unknown'];
const SAFE_HARBOR = ['explicit', 'unstated', 'none', 'unknown'];
const SOURCE_AVAILABILITY = ['public', 'partial', 'closed', 'unknown'];
const ACCOUNT_AVAILABILITY = [
  'free-self-serve', 'provided', 'paid-required', 'unavailable', 'unknown',
];
const CAPITAL = ['none', 'required', 'unknown'];
const AI_RULE = ['allowed', 'allowed-with-validation', 'prohibited', 'unstated', 'unknown'];
const AUTOMATION_RULE = ['allowed', 'limited', 'manual-only', 'prohibited', 'unstated', 'unknown'];
const HUNTING_AUTH = ['granted', 'not-granted', 'unknown'];
const SURFACE_KIND = [
  'source', 'package', 'contract', 'web', 'api', 'mobile', 'extension', 'infra',
];
const SOURCE_KINDS = ['source', 'package', 'contract', 'extension'];
const ACCOUNT_KINDS = ['web', 'api', 'mobile'];

function fail(message) {
  throw new Error(`target-condition-router: ${message}`);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function checkEnum(value, field, allowed) {
  if (!allowed.includes(value)) {
    fail(`${field} must be one of ${allowed.join('|')}`);
  }
  return value;
}

function checkNoUnknownFields(obj, field, allowed) {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) fail(`${field} has unknown field '${key}'`);
  }
}

function section(input, name, allowedFields) {
  const value = input[name];
  if (value === undefined) return {};
  if (!isPlainObject(value)) fail(`${name} must be an object`);
  checkNoUnknownFields(value, name, allowedFields);
  return value;
}

function normalize(input) {
  if (!isPlainObject(input)) fail('input must be an object');
  checkNoUnknownFields(input, 'input', [
    'name', 'scope', 'source', 'accounts', 'capital', 'rules',
    'authorization', 'surfaces',
  ]);
  if (typeof input.name !== 'string' || input.name.trim() === '') {
    fail('name must be a non-empty string');
  }

  const scope = section(input, 'scope', ['status', 'safeHarbor']);
  const source = section(input, 'source', ['availability']);
  const accounts = section(input, 'accounts', ['availability', 'count']);
  const capital = section(input, 'capital', ['requirement', 'submitFee']);
  const rules = section(input, 'rules', ['ai', 'automation', 'rateLimitPerSecond']);
  const authorization = section(input, 'authorization', ['hunting']);

  if (accounts.count !== undefined
      && (!Number.isInteger(accounts.count) || accounts.count < 0)) {
    fail('accounts.count must be a non-negative integer');
  }
  if (capital.submitFee !== undefined
      && !['none', 'refundable', 'non-refundable', 'unknown'].includes(capital.submitFee)) {
    fail('capital.submitFee must be one of none|refundable|non-refundable|unknown');
  }
  if (rules.rateLimitPerSecond !== undefined
      && (typeof rules.rateLimitPerSecond !== 'number'
        || !Number.isFinite(rules.rateLimitPerSecond)
        || rules.rateLimitPerSecond <= 0)) {
    fail('rules.rateLimitPerSecond must be a positive finite number');
  }

  if (!Array.isArray(input.surfaces) || input.surfaces.length === 0) {
    fail('surfaces must be a non-empty array');
  }
  const seen = new Set();
  const surfaces = input.surfaces.map((s, i) => {
    if (!isPlainObject(s)) fail(`surfaces[${i}] must be an object`);
    checkNoUnknownFields(s, `surfaces[${i}]`, ['id', 'kind']);
    if (typeof s.id !== 'string' || s.id.trim() === '') {
      fail(`surfaces[${i}].id must be a non-empty string`);
    }
    if (seen.has(s.id)) fail(`duplicate surface id '${s.id}'`);
    seen.add(s.id);
    return { id: s.id, kind: checkEnum(s.kind, `surfaces[${i}].kind`, SURFACE_KIND) };
  });

  return {
    name: input.name,
    scopeStatus: checkEnum(scope.status ?? 'unknown', 'scope.status', SCOPE_STATUS),
    safeHarbor: checkEnum(scope.safeHarbor ?? 'unknown', 'scope.safeHarbor', SAFE_HARBOR),
    sourceAvailability: checkEnum(
      source.availability ?? 'unknown', 'source.availability', SOURCE_AVAILABILITY),
    accountAvailability: checkEnum(
      accounts.availability ?? 'unknown', 'accounts.availability', ACCOUNT_AVAILABILITY),
    accountCount: accounts.count ?? null,
    capital: checkEnum(capital.requirement ?? 'unknown', 'capital.requirement', CAPITAL),
    submitFee: capital.submitFee ?? 'unknown',
    aiRule: checkEnum(rules.ai ?? 'unknown', 'rules.ai', AI_RULE),
    automationRule: checkEnum(
      rules.automation ?? 'unknown', 'rules.automation', AUTOMATION_RULE),
    rateLimitPerSecond: rules.rateLimitPerSecond ?? null,
    huntingAuth: checkEnum(
      authorization.hunting ?? 'unknown', 'authorization.hunting', HUNTING_AUTH),
    surfaces,
  };
}

function routeTarget(input) {
  const c = normalize(input);
  const blockers = []; // hard: force no-go
  const huntingBlocks = []; // block live hunting only
  const warnings = [];
  const evidenceNeeded = [];

  // --- Hard blockers, fail-closed -------------------------------------
  if (c.aiRule === 'prohibited') {
    blockers.push({
      code: 'AI_PROHIBITED',
      reason: 'program prohibits AI/automated-agent work; agent audit itself would break the rules',
    });
  }
  if (c.capital === 'required' || c.accountAvailability === 'paid-required') {
    blockers.push({
      code: 'CAPITAL_REQUIRED',
      reason: 'valuable surface needs capital or a paid account; standing rule is skip',
    });
  }
  if (c.submitFee === 'non-refundable') {
    blockers.push({
      code: 'NON_REFUNDABLE_FEE',
      reason: 'submit carries a non-refundable fee; needs the user word before any work is spent',
    });
  }

  // --- Evidence still needed for every unknown/unstated condition -----
  if (c.scopeStatus !== 'verified') {
    evidenceNeeded.push('scope verbatim from the official program page (assets, exclusions, submit channel)');
  }
  if (c.safeHarbor !== 'explicit') {
    evidenceNeeded.push('safe-harbor wording verbatim, or its confirmed absence');
  }
  if (c.aiRule === 'unstated' || c.aiRule === 'unknown') {
    evidenceNeeded.push('AI-use rule verbatim before any hunting or submit');
  }
  if (c.aiRule === 'allowed-with-validation') {
    evidenceNeeded.push('own-validation evidence for every finding (program requires it)');
  }
  if (c.automationRule === 'unstated' || c.automationRule === 'unknown') {
    evidenceNeeded.push('automation/rate rule verbatim; manual-only until verified');
  }
  if (c.capital === 'unknown') {
    evidenceNeeded.push('capital requirement (deposit, paid tier, submit fee) verified');
  }
  if (c.sourceAvailability === 'unknown') {
    evidenceNeeded.push('public source availability and pin (commit/tag) if any');
  }
  if (c.accountAvailability === 'unknown') {
    evidenceNeeded.push('account route: free self-serve, provided test accounts, or paid');
  }

  // --- Live-hunting gates ----------------------------------------------
  if (c.scopeStatus !== 'verified') huntingBlocks.push('scope not verified verbatim');
  if (c.safeHarbor !== 'explicit') huntingBlocks.push('safe harbor not explicit');
  if (c.aiRule === 'unstated' || c.aiRule === 'unknown') {
    huntingBlocks.push('AI rule unstated/unknown');
  }
  if (c.huntingAuth !== 'granted') huntingBlocks.push('user hunting word not granted');
  const hasAccount = ['free-self-serve', 'provided'].includes(c.accountAvailability)
    && (c.accountCount === null || c.accountCount >= 1);
  if (!hasAccount) huntingBlocks.push('no legitimate account route');
  const liveHuntingAllowed = blockers.length === 0 && huntingBlocks.length === 0;

  const automationLimit = ['allowed', 'limited'].includes(c.automationRule)
    ? c.automationRule
    : 'manual-only';
  if (automationLimit === 'manual-only' && c.automationRule !== 'manual-only'
      && c.automationRule !== 'prohibited') {
    warnings.push('automation rule unstated/unknown: manual-only assumed fail-closed');
  }

  // --- Initial denominator ---------------------------------------------
  const groups = c.surfaces.map((s) => {
    let status;
    let reason;
    if (blockers.length > 0) {
      status = 'blocked';
      reason = `hard blocker: ${blockers.map((b) => b.code).join(', ')}`;
    } else if (SOURCE_KINDS.includes(s.kind)) {
      if (c.sourceAvailability === 'public') {
        status = 'reachable';
        reason = 'public source: local lab clone+sweep and text review';
      } else if (c.sourceAvailability === 'partial') {
        status = 'reachable';
        reason = 'partial public source: reachable part only, remainder unreachable';
      } else {
        status = 'unreachable';
        reason = `source ${c.sourceAvailability}: no local source surface`;
      }
    } else if (ACCOUNT_KINDS.includes(s.kind)) {
      if (liveHuntingAllowed) {
        status = 'reachable';
        reason = 'manual hunting gates green (scope, safe harbor, AI rule, account, user word)';
      } else {
        status = 'unreachable';
        reason = `live hunting blocked: ${huntingBlocks.join('; ')}`;
      }
    } else { // infra
      status = 'unreachable';
      reason = 'infra surface is never touched from the local lab';
    }
    return { id: s.id, kind: s.kind, status, reason };
  });
  // Private duplicate/triage state is always part of the honest
  // denominator and always unreachable from outside.
  groups.push({
    id: 'private-duplicates',
    kind: 'process',
    status: 'unreachable',
    reason: 'private duplicate/triage status cannot be checked before submit',
  });
  const denominator = {
    total: groups.length,
    reachable: groups.filter((g) => g.status === 'reachable').length,
    unreachable: groups.filter((g) => g.status === 'unreachable').length,
    blocked: groups.filter((g) => g.status === 'blocked').length,
    groups,
  };

  // --- Mode --------------------------------------------------------------
  let mode;
  let verdictReason;
  const reachableSource = groups.some(
    (g) => g.status === 'reachable' && SOURCE_KINDS.includes(g.kind));
  const reachableAccount = groups.some(
    (g) => g.status === 'reachable' && ACCOUNT_KINDS.includes(g.kind));

  if (blockers.length > 0) {
    mode = 'no-go';
    verdictReason = `hard blocker(s): ${blockers.map((b) => b.code).join(', ')}`;
  } else if (c.scopeStatus !== 'verified') {
    mode = 'recon-only';
    verdictReason = 'scope not verified verbatim: verify conditions before any audit claim';
  } else if (reachableSource) {
    mode = 'source-audit';
    verdictReason = 'public source surface reachable in the local lab';
  } else if (reachableAccount) {
    mode = (c.accountCount !== null && c.accountCount >= 2)
      ? 'manual-two-account'
      : 'manual-single-account';
    verdictReason = mode === 'manual-two-account'
      ? 'closed source, two legitimate accounts: cross-account (IDOR) manual route'
      : 'closed source, one legitimate account: own-account manual route';
  } else if (c.capital === 'unknown' || c.accountAvailability === 'unknown'
      || c.sourceAvailability === 'unknown') {
    mode = 'recon-only';
    verdictReason = 'no reachable surface yet and conditions still unknown: verify first';
  } else {
    mode = 'no-go';
    verdictReason = 'no reachable surface under current conditions';
  }

  if (mode === 'source-audit' && (c.aiRule === 'unstated' || c.aiRule === 'unknown')) {
    warnings.push('source reading may proceed locally; hunting and submit stay blocked until the AI rule is verified');
  }
  if (mode.startsWith('manual') && c.accountCount === null) {
    warnings.push('account count unstated: single-account route assumed fail-closed');
  }

  const submitAllowed = blockers.length === 0
    && c.scopeStatus === 'verified'
    && ['allowed', 'allowed-with-validation'].includes(c.aiRule);

  const result = {
    name: c.name,
    mode,
    verdictReason,
    blockers,
    warnings,
    denominator,
    evidenceNeeded,
    huntingLimits: {
      liveHuntingAllowed,
      huntingBlocks,
      automation: automationLimit,
      rateLimitPerSecond: c.rateLimitPerSecond,
      conditions: [
        'own legitimate accounts only',
        'no scanner/fuzzer/enumeration unless the program explicitly allows it',
        ...(c.rateLimitPerSecond
          ? [`stay at or below ${c.rateLimitPerSecond} req/s`]
          : ['rate limit unstated: low manual rate only']),
        'stop at any out-of-scope asset or third-party data',
      ],
    },
    submitAllowed,
  };
  // r361: one shared program-facts record so downstream modules
  // (r357 heat-map) never re-ask for capital/fee/AI facts the
  // router already verified.
  result.programFacts = deriveProgramFacts(c, result);
  return result;
}

// Build the shared record directly from router conditions, carrying
// the r282 smell signals alongside (score still computed by the
// consumer via scoreTarget, never carried as a number).
function buildProgramFacts(routerInput, options = {}) {
  const result = routeTarget(routerInput);
  const facts = { ...result.programFacts };
  if (options.smell !== undefined) facts.smell = options.smell;
  const { normalizeProgramFacts } = require('./program-facts');
  return normalizeProgramFacts(facts);
}

module.exports = { routeTarget, buildProgramFacts };
