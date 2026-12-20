'use strict';
// Shared program-facts record (round 361): the r360 Mattermost field
// test proved the r351 router and the r357 heat-map each held their
// own copy of the program facts, so the heat-map answered
// 'needs-evidence' for capital the router had already verified as
// none. This module is the one record both sides share: capital,
// submit fee, AI policy, automation rule, scope/safe-harbor, source
// and account availability, the router mode + blockers (computed by
// r351, never caller-claimed), and the r282 smell *signals* (the
// score is still computed by scoreTarget wherever it is consumed,
// never carried as a number).
//
// Pure validation/derivation, zero I/O, zero network. Unknown stays
// unknown: capital 'unknown' is never read as free, AI 'unstated'
// is never read as allowed, and a facts record contradicting an
// explicit module input throws fail-closed instead of silently
// winning.

const FACT_FIELDS = Object.freeze([
  'schemaVersion', 'name', 'capitalRequired', 'submitFee',
  'aiPolicy', 'automation', 'scopeStatus', 'safeHarbor',
  'sourceAvailability', 'accountAvailability', 'routerMode',
  'routerBlockers', 'liveHuntingAllowed', 'submitAllowed', 'smell',
]);
const SUBMIT_FEES = Object.freeze([
  'none', 'refundable', 'non-refundable', 'unknown',
]);
const AI_POLICIES = Object.freeze([
  'allowed', 'allowed-with-validation', 'prohibited', 'unstated',
]);
const AUTOMATION = Object.freeze([
  'allowed', 'limited', 'manual-only', 'prohibited', 'unstated',
  'unknown',
]);
const SCOPE_STATUS = Object.freeze(['verified', 'unverified', 'unknown']);
const SAFE_HARBOR = Object.freeze([
  'explicit', 'unstated', 'none', 'unknown',
]);
const SOURCE_AVAILABILITY = Object.freeze([
  'public', 'partial', 'closed', 'unknown',
]);
const ACCOUNT_AVAILABILITY = Object.freeze([
  'free-self-serve', 'provided', 'paid-required', 'unavailable',
  'unknown',
]);
const ROUTER_MODES = Object.freeze([
  'source-audit', 'manual-two-account', 'manual-single-account',
  'recon-only', 'no-go',
]);

function fail(message) {
  throw new Error(`program-facts: ${message}`);
}
function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function enumOf(value, list, field, fallback) {
  const v = value === undefined ? fallback : value;
  if (!list.includes(v)) {
    fail(`${field} must be one of ${list.join('|')}, got ${JSON.stringify(v)}`);
  }
  return v;
}
function boolOr(value, field, fallback) {
  const v = value === undefined ? fallback : value;
  if (typeof v !== 'boolean') fail(`${field} must be a boolean`);
  return v;
}

// Derive the shared record from the router's normalized conditions
// plus its computed result. Capital is true when the valuable
// surface needs funds / a paid account / a non-refundable fee, false
// only when both requirement and fee are verified none, and
// 'unknown' otherwise (a refundable fee is still capital at risk
// until it comes back, so it never reads as free).
function deriveProgramFacts(conditions, routerResult, smell) {
  const capitalRequired = (
    conditions.capital === 'required'
    || conditions.accountAvailability === 'paid-required'
    || conditions.submitFee === 'non-refundable')
    ? true
    : (conditions.capital === 'none' && conditions.submitFee === 'none')
      ? false
      : 'unknown';
  return normalizeProgramFacts({
    schemaVersion: 1,
    name: conditions.name,
    capitalRequired,
    submitFee: conditions.submitFee,
    aiPolicy: conditions.aiRule === 'unknown'
      ? 'unstated' : conditions.aiRule,
    automation: conditions.automationRule,
    scopeStatus: conditions.scopeStatus,
    safeHarbor: conditions.safeHarbor,
    sourceAvailability: conditions.sourceAvailability,
    accountAvailability: conditions.accountAvailability,
    routerMode: routerResult.mode,
    routerBlockers: routerResult.blockers.map((b) => b.code),
    liveHuntingAllowed: routerResult.huntingLimits.liveHuntingAllowed,
    submitAllowed: routerResult.submitAllowed,
    smell: smell === undefined ? null : smell,
  });
}

function normalizeProgramFacts(raw, expectedName) {
  if (!isPlainObject(raw)) fail('programFacts must be an object');
  for (const key of Object.keys(raw)) {
    if (!FACT_FIELDS.includes(key)) {
      // A caller-supplied score/verdict/finding lands here too: the
      // record carries facts and the computed router mode, never a
      // promoted conclusion.
      fail(`programFacts has unknown field '${key}'`);
    }
  }
  if (raw.schemaVersion !== undefined && raw.schemaVersion !== 1) {
    fail('programFacts.schemaVersion must be 1');
  }
  if (typeof raw.name !== 'string' || raw.name.trim() === '') {
    fail('programFacts.name must be a non-empty string');
  }
  if (expectedName !== undefined
      && raw.name.toLowerCase() !== String(expectedName).toLowerCase()) {
    fail(`programFacts.name '${raw.name}' contradicts program name `
      + `'${expectedName}'`);
  }
  const capital = raw.capitalRequired === undefined
    ? 'unknown' : raw.capitalRequired;
  if (capital !== true && capital !== false && capital !== 'unknown') {
    fail("programFacts.capitalRequired must be true|false|'unknown'");
  }
  const blockers = raw.routerBlockers === undefined
    ? [] : raw.routerBlockers;
  if (!Array.isArray(blockers)
      || blockers.some((b) => typeof b !== 'string' || b === '')) {
    fail('programFacts.routerBlockers must be an array of codes');
  }
  const smell = raw.smell === undefined ? null : raw.smell;
  if (smell !== null && !isPlainObject(smell)) {
    fail('programFacts.smell must be a signals object or null');
  }
  if (smell !== null && smell.name !== undefined
      && String(smell.name).toLowerCase() !== raw.name.toLowerCase()) {
    fail('programFacts.smell.name contradicts programFacts.name');
  }
  return {
    schemaVersion: 1,
    name: raw.name,
    capitalRequired: capital,
    submitFee: enumOf(raw.submitFee, SUBMIT_FEES,
      'programFacts.submitFee', 'unknown'),
    aiPolicy: enumOf(raw.aiPolicy, AI_POLICIES,
      'programFacts.aiPolicy', 'unstated'),
    automation: enumOf(raw.automation, AUTOMATION,
      'programFacts.automation', 'unknown'),
    scopeStatus: enumOf(raw.scopeStatus, SCOPE_STATUS,
      'programFacts.scopeStatus', 'unknown'),
    safeHarbor: enumOf(raw.safeHarbor, SAFE_HARBOR,
      'programFacts.safeHarbor', 'unknown'),
    sourceAvailability: enumOf(raw.sourceAvailability,
      SOURCE_AVAILABILITY, 'programFacts.sourceAvailability', 'unknown'),
    accountAvailability: enumOf(raw.accountAvailability,
      ACCOUNT_AVAILABILITY, 'programFacts.accountAvailability',
      'unknown'),
    routerMode: raw.routerMode === undefined || raw.routerMode === null
      ? null
      : enumOf(raw.routerMode, ROUTER_MODES, 'programFacts.routerMode'),
    routerBlockers: [...blockers].sort(),
    liveHuntingAllowed: boolOr(raw.liveHuntingAllowed,
      'programFacts.liveHuntingAllowed', false),
    submitAllowed: boolOr(raw.submitAllowed,
      'programFacts.submitAllowed', false),
    smell,
  };
}

module.exports = {
  deriveProgramFacts,
  normalizeProgramFacts,
  FACT_FIELDS,
  ROUTER_MODES,
};
