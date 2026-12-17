'use strict';
// Live-hunting pre-flight gate (round 288): "aturan tertulisnya
// bilang apa, persisnya?"
//
// Round 239 built validatePreflightGate (src/web2/hunting-kit.js):
// a fail-closed go/no-go over the session mechanics — scope read
// live within 24h, two enrolled own accounts, blackout, kill
// switch, rate budget, stop triggers, the user's word. Its weak
// joint is two booleans: safeHarborRecorded and
// automatedToolsRuleRecorded say a wording was written down
// somewhere; they do not say what the wording IS, whether it
// permits the planned method, or whether the program states a
// rule at all. A program silent on automated/AI assistance and a
// program explicitly permitting it both record as `true` once an
// operator ticks the box — and silence is exactly the Maxy-API /
// Bullpen shape that keeps those tracks parked pending an
// explicit user risk decision.
//
// This gate closes that joint. Before any live hunting request,
// the program's written rules are verified verbatim on six
// dimensions, and every dimension must be EXPLICIT and compatible
// with the planned method:
//
//   scope          in-scope assets + out-of-scope list stated
//   own-accounts   testing restricted to / permitted on accounts
//                  the researcher owns, stated
//   rate-limit     a stated request-rate / volume limit (or a
//                  stated manual-pace expectation)
//   scanner-dos    scanner / DoS / load-testing rule stated
//   safe-harbor    safe-harbor wording stated
//   automated-ai   automated-tools / AI-assistance rule stated
//
// Each dimension carries { state, quote, source, readAt }:
//   explicit-compliant       rule stated verbatim (quote + source
//                            pin required — a claim of explicitness
//                            without the words is not explicit)
//                            and the planned method complies
//   explicit-prohibits-plan  rule stated verbatim and it forbids
//                            the planned method (e.g. automated/AI
//                            assistance banned while the session
//                            is AI-assisted) — no-go, by the
//                            program's own words
//   unknown                  rule not stated / not found / not
//                            read — no-go. Unwritten is unknown,
//                            unknown is rejected, never passed:
//                            absence of a prohibition is not
//                            permission, and this gate never
//                            converts silence into consent.
//
// Around the verbatim core sit the session gates: scope assets
// enumerated and fresh, enroll/own accounts confirmed (including
// a stated KYC tier where the program requires one — an unmet or
// unknown tier is a no-go, not a detail to sort out mid-session),
// a written rate budget that does not exceed the stated limit,
// explicit stop conditions (the three r239 triggers plus a stated
// stop action), a planned sibling ledger (expected sibling set
// enumerated before the first request, omission/padding fail —
// the r225/r239 ledger discipline moved to pre-flight), and the
// r239 session gate itself folded in unchanged.
//
// Hunting is allowed only when EVERY gate passes. The verdict
// names each gate pass/fail with its reasons, so a rejection says
// exactly which written rule is missing or prohibiting — the
// input a user risk decision needs, instead of a bare no-go.
//
// Hard boundaries this gate cannot waive, whatever the program
// page says: a planned method involving a scanner sweep or DoS /
// load testing is rejected outright; third-party accounts/data
// are rejected outright. Program permission does not expand our
// own rules. And a `go` here authorizes nothing by itself: the
// user's word for the round is a gate input, not an output.

const { validatePreflightGate } = require('../web2/hunting-kit.js');

const RULE_DIMENSIONS = Object.freeze([
  'scope', 'own-accounts', 'rate-limit',
  'scanner-dos', 'safe-harbor', 'automated-ai',
]);
const DIMENSION_STATES = Object.freeze([
  'explicit-compliant', 'explicit-prohibits-plan', 'unknown',
]);
const REQUIRED_STOP_TRIGGERS = Object.freeze([
  'third-party-data', 'instability', 'scope-ambiguity',
]);
const RULES_MAX_AGE_MS = 24 * 60 * 60 * 1000;

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

// Gate 1: verbatim written rules, six dimensions, unknown rejects.
function gateVerbatimRules(record, now) {
  const reasons = [];
  const rules = isObj(record.rules) ? record.rules : {};
  for (const dim of RULE_DIMENSIONS) {
    const entry = rules[dim];
    if (!isObj(entry)) {
      reasons.push(
        `rules.${dim}: unknown — no written rule recorded; ` +
        'unwritten is unknown and unknown is rejected');
      continue;
    }
    if (!DIMENSION_STATES.includes(entry.state)) {
      reasons.push(
        `rules.${dim}: state must be one of ${DIMENSION_STATES.join('/')}, ` +
        `got ${JSON.stringify(entry.state)} — treated as unknown, rejected`);
      continue;
    }
    if (entry.state === 'unknown') {
      reasons.push(
        `rules.${dim}: unknown — the program does not state this rule ` +
        'explicitly; silence is not permission, rejected');
      continue;
    }
    // Explicit claims must carry the words: quote + source pin +
    // fresh read. Without them the claim is unverifiable prose.
    if (!nonEmptyString(entry.quote)) {
      reasons.push(
        `rules.${dim}: claimed ${entry.state} without a verbatim quote — ` +
        'explicitness without the words is not explicit, rejected');
    }
    if (!nonEmptyString(entry.source)) {
      reasons.push(
        `rules.${dim}: claimed ${entry.state} without a source pin ` +
        '(program page / section), rejected');
    }
    const readAt = Date.parse(entry.readAt);
    if (Number.isNaN(readAt)) {
      reasons.push(`rules.${dim}: readAt must be an ISO 8601 timestamp`);
    } else if (readAt > now) {
      reasons.push(`rules.${dim}: readAt is in the future`);
    } else if (now - readAt > RULES_MAX_AGE_MS) {
      reasons.push(
        `rules.${dim}: wording read >24h ago — re-read the program page live`);
    }
    if (entry.state === 'explicit-prohibits-plan') {
      reasons.push(
        `rules.${dim}: the written rule prohibits the planned method ` +
        `("${String(entry.quote || '').trim()}") — no-go by the program's own words`);
    }
  }
  // Cross-check the planned method against the dimensions it
  // touches: an AI-assisted session needs the automated-ai rule
  // explicit-compliant, not merely present in some form.
  const plan = isObj(record.plannedMethod) ? record.plannedMethod : {};
  if (plan.scanner === true || plan.dos === true || plan.loadTesting === true) {
    reasons.push(
      'plannedMethod: scanner/DoS/load testing is outside our own rules ' +
      'regardless of program wording — rejected outright');
  }
  if (plan.thirdPartyAccounts === true || plan.thirdPartyData === true) {
    reasons.push(
      'plannedMethod: third-party accounts/data are outside our own rules ' +
      'regardless of program wording — rejected outright');
  }
  if ((plan.automated === true || plan.aiAssisted === true) &&
      isObj(rules['automated-ai']) &&
      rules['automated-ai'].state !== 'explicit-compliant') {
    reasons.push(
      'plannedMethod is automated/AI-assisted but rules.automated-ai is ' +
      'not explicit-compliant — the method needs explicit permission, ' +
      'not absence of a ban');
  }
  return reasons;
}

// Gate 2: scope assets enumerated, out-of-scope checked, fresh.
function gateScope(record, now) {
  const reasons = [];
  if (!Array.isArray(record.scopeAssets) || record.scopeAssets.length === 0 ||
      !record.scopeAssets.every(nonEmptyString)) {
    reasons.push('scopeAssets must enumerate the in-scope assets read live');
  }
  if (record.outOfScopeChecked !== true) {
    reasons.push('out-of-scope list not checked against the written rules');
  }
  const at = Date.parse(record.scopeVerifiedAt);
  if (Number.isNaN(at)) {
    reasons.push('scopeVerifiedAt must be an ISO 8601 timestamp');
  } else if (at > now || now - at > RULES_MAX_AGE_MS) {
    reasons.push('scope verification is stale (>24h) or in the future: re-read live');
  }
  return reasons;
}

// Gate 3: enroll + own accounts confirmed, KYC tier met if stated.
function gateEnroll(record) {
  const reasons = [];
  const enrollments = Array.isArray(record.enrollments) ? record.enrollments : [];
  const confirmed = enrollments.filter((e) => isObj(e) &&
    e.enrolled === true && e.ownAccount === true &&
    nonEmptyString(e.account) && nonEmptyString(e.confirmedAt) &&
    !Number.isNaN(Date.parse(e.confirmedAt)));
  if (confirmed.length < 2) {
    reasons.push(
      'at least two own accounts must be enrolled and confirmed ' +
      '(enrolled + ownAccount + confirmedAt each)');
  }
  if (new Set(confirmed.map((e) => e.account)).size !== confirmed.length) {
    reasons.push('enrolled own accounts must be distinct');
  }
  for (const e of enrollments) {
    if (isObj(e) && e.ownAccount !== true && e.enrolled === true) {
      reasons.push(
        `enrollment ${JSON.stringify(e.account)} is not confirmed as an ` +
        'own account — testing accounts must be ours');
    }
  }
  const requiredTier = record.requiredKycTier;
  if (requiredTier !== undefined && requiredTier !== null) {
    if (typeof requiredTier !== 'number' || !(requiredTier >= 0)) {
      reasons.push('requiredKycTier must be a number when the program states one');
    } else {
      for (const e of confirmed) {
        if (typeof e.kycTier !== 'number') {
          reasons.push(
            `account ${e.account}: KYC tier unknown, program requires ` +
            `tier ${requiredTier} — unknown tier is rejected, not assumed met`);
        } else if (e.kycTier < requiredTier) {
          reasons.push(
            `account ${e.account}: KYC tier ${e.kycTier} below the ` +
            `program's required tier ${requiredTier}`);
        }
      }
    }
  }
  return reasons;
}

// Gate 4: written rate budget, within the stated limit.
function gateRateBudget(record) {
  const reasons = [];
  const budget = isObj(record.rateBudget) ? record.rateBudget : {};
  const hasNumeric = typeof budget.maxRequestsPerMinute === 'number' &&
    budget.maxRequestsPerMinute > 0;
  if (!hasNumeric && budget.manualPace !== true) {
    reasons.push('rate budget missing: maxRequestsPerMinute or explicit manualPace');
  }
  const stated = isObj(record.rules) && isObj(record.rules['rate-limit'])
    ? record.rules['rate-limit'].statedMaxRequestsPerMinute : undefined;
  if (typeof stated === 'number' && stated > 0) {
    if (!hasNumeric) {
      reasons.push(
        `program states a numeric limit (${stated}/min) but the budget ` +
        'is manual-pace only — write the numeric budget');
    } else if (budget.maxRequestsPerMinute > stated) {
      reasons.push(
        `rate budget ${budget.maxRequestsPerMinute}/min exceeds the ` +
        `program's stated limit ${stated}/min`);
    }
  }
  return reasons;
}

// Gate 5: explicit stop conditions + stated stop action.
function gateStopConditions(record) {
  const reasons = [];
  const triggers = Array.isArray(record.stopConditions) ? record.stopConditions : [];
  for (const trigger of REQUIRED_STOP_TRIGGERS) {
    if (!triggers.includes(trigger)) {
      reasons.push(`stop condition not stated explicitly: ${trigger}`);
    }
  }
  if (!nonEmptyString(record.stopAction)) {
    reasons.push(
      'stopAction missing: state what happens on a trigger ' +
      '(halt requests, preserve evidence, report to user)');
  }
  return reasons;
}

// Gate 6: sibling ledger planned before the first request.
function gateSiblingLedger(record) {
  const reasons = [];
  const ledger = isObj(record.siblingLedger) ? record.siblingLedger : null;
  if (ledger === null) {
    return ['siblingLedger missing: enumerate the planned sibling set ' +
      'before hunting (seed + expected sibling ids)'];
  }
  if (!nonEmptyString(ledger.seedId)) {
    reasons.push('siblingLedger.seedId missing (seed class/finding id)');
  }
  const expected = Array.isArray(ledger.expectedIds) ? ledger.expectedIds : [];
  if (expected.length === 0 || !expected.every(nonEmptyString)) {
    reasons.push('siblingLedger.expectedIds must enumerate the planned siblings');
  }
  const entries = Array.isArray(ledger.entries) ? ledger.entries : [];
  const entryIds = entries.filter(isObj).map((e) => e.id);
  for (const id of expected) {
    if (!entryIds.includes(id)) {
      reasons.push(`siblingLedger: planned sibling ${id} has no entry (omission)`);
    }
  }
  for (const id of entryIds) {
    if (!expected.includes(id)) {
      reasons.push(`siblingLedger: entry ${id} is outside the expected set (padding)`);
    }
  }
  if (entryIds.includes(ledger.seedId)) {
    reasons.push('siblingLedger: seed is never its own sibling');
  }
  for (const e of entries) {
    if (isObj(e) && !nonEmptyString(e.relation)) {
      reasons.push(`siblingLedger entry ${e.id}: relation not named`);
    }
  }
  return reasons;
}

// Gate 7: r239 session mechanics, folded in unchanged. The two
// r239 booleans are derived from the verbatim record so the old
// gate can never pass on a ticked box the new gate rejected.
function gateSession(record, nowIso) {
  const rules = isObj(record.rules) ? record.rules : {};
  const derived = {
    ...record,
    safeHarborRecorded: isObj(rules['safe-harbor']) &&
      rules['safe-harbor'].state === 'explicit-compliant',
    automatedToolsRuleRecorded: isObj(rules['automated-ai']) &&
      rules['automated-ai'].state === 'explicit-compliant',
    stopConditionsAcknowledged: Array.isArray(record.stopConditions)
      ? record.stopConditions : [],
  };
  return validatePreflightGate(derived, nowIso).errors
    .map((e) => `session (r239): ${e}`);
}

const GATES = Object.freeze([
  ['verbatim-rules', gateVerbatimRules],
  ['scope', gateScope],
  ['enroll-own-accounts', gateEnroll],
  ['rate-budget', gateRateBudget],
  ['stop-conditions', gateStopConditions],
  ['sibling-ledger', gateSiblingLedger],
]);

function evaluateLiveHuntingPreflight(record, nowIso) {
  const now = Date.parse(nowIso);
  if (Number.isNaN(now)) {
    return {
      ok: false, decision: 'no-go', huntingAllowed: false,
      gates: [], errors: ['now must be ISO 8601'],
    };
  }
  if (!isObj(record)) {
    return {
      ok: false, decision: 'no-go', huntingAllowed: false,
      gates: [], errors: ['preflight record is not an object'],
    };
  }
  const gates = [];
  if (!nonEmptyString(record.program)) {
    gates.push({ gate: 'program', ok: false, reasons: ['program missing'] });
  }
  for (const [name, fn] of GATES) {
    const reasons = fn(record, now);
    gates.push({ gate: name, ok: reasons.length === 0, reasons });
  }
  const sessionReasons = gateSession(record, nowIso);
  gates.push({
    gate: 'session-readiness', ok: sessionReasons.length === 0,
    reasons: sessionReasons,
  });
  const errors = gates.flatMap((g) => g.reasons.map((r) => `${g.gate}: ${r}`));
  const ok = gates.every((g) => g.ok);
  return {
    ok,
    decision: ok ? 'go' : 'no-go',
    huntingAllowed: ok,
    program: nonEmptyString(record.program) ? record.program : null,
    gates,
    errors,
    note: ok
      ? 'all gates pass — hunting may proceed inside the written rules, ' +
        'own accounts only; this verdict authorizes nothing beyond the ' +
        "user's word already recorded as a gate input"
      : 'no-go: every failing gate above must be cured by an explicit ' +
        'written rule, a confirmed enrollment, or an explicit user risk ' +
        'decision — silence never cures a gate',
  };
}

module.exports = {
  RULE_DIMENSIONS,
  DIMENSION_STATES,
  REQUIRED_STOP_TRIGGERS,
  evaluateLiveHuntingPreflight,
};
