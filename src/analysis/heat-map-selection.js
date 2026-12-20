'use strict';
// Heat-map + one-path selection (round 357): where to spend the next
// hunting hour, decided from three offline inputs the operator
// already holds — the target-smell score (r282, computed here from
// its signals, never caller-supplied), program health (triage,
// scope clarity, chaining, payout, AI policy), and a per-surface
// heat map (data sensitivity, recent change, state complexity,
// sibling difference, bug-class history, evidence reachability).
// Output is exactly one selected path with its falsifier, or an
// explicit no-selection verdict naming why.
//
// Pure functions, zero I/O, zero network. This module never touches
// a target and never authorizes hunting: a selected path is a
// prioritization hint for the operator's next check (r351 router /
// r353 sibling matrix / r354 notebook own the follow-up), not a
// finding, not severity, not permission. `findings` is always [].
//
// Fail-closed data rule (inherited from r282): an unknown signal is
// NOT zero and NOT clean. It earns 0 points, is reported status
// 'unknown' with its weight, lowers confidence (knownWeight / 100),
// widens scoreCeiling, and caps eligibility — a surface below 0.60
// confidence can never be selected however hot its known signals
// are, and unknown evidence-reachability can never be selected at
// all (heat you cannot prove is not a path). The same rule applies
// to program health and to the smell score: unknown capital or
// unstated AI policy blocks selection as 'needs-evidence', it is
// never silently read as free/allowed.
//
// Hard no-go gates (standing rules): capital required (funds, paid
// account, deposit, non-refundable fee) or AI prohibited by the
// program => verdict 'no-go', no path selected, however hot the
// heat map. Caller-supplied finding/severity/confirmed/score/
// selected/touchAllowed claims throw — the caller cannot promote
// its own surface.

const { scoreTarget } = require('./target-smell');
const { normalizeProgramFacts } = require('./program-facts');

const SURFACE_WEIGHTS = Object.freeze({
  dataSensitivity: 20,
  recentChange: 20,
  stateComplexity: 15,
  siblingDifference: 15,
  classHistory: 15,
  evidenceReachability: 15,
});

// Fraction of the signal weight each known level earns. 'none' is a
// checked-and-absent signal (known zero); omitting the signal or
// 'unknown' is unchecked (unknown, lowers confidence). The two must
// never collapse into each other.
const LEVEL_FRACTION = Object.freeze({
  none: 0, low: 0.25, medium: 0.55, high: 0.85, extreme: 1,
});

const HEALTH_WEIGHTS = Object.freeze({
  triage: 25,
  scopeClarity: 25,
  chaining: 15,
  payout: 20,
  aiPolicy: 15,
});

// Health levels are program quality, not heat: higher = healthier
// program to hunt. aiPolicy is special-cased (gate + unknown).
const HEALTH_LEVELS = Object.freeze({
  triage: Object.freeze({
    unresponsive: 0, slow: 0.35, responsive: 0.75, fast: 1,
  }),
  scopeClarity: Object.freeze({
    vague: 0.1, partial: 0.45, clear: 0.85, 'clear-with-examples': 1,
  }),
  chaining: Object.freeze({
    prohibited: 0, unstated: null, partial: 0.55, allowed: 1,
  }),
  payout: Object.freeze({
    unreliable: 0, slow: 0.4, 'no-history': null, reliable: 0.85,
    'reliable-fast': 1,
  }),
});

const AI_POLICIES = Object.freeze([
  'allowed', 'allowed-with-validation', 'unstated', 'prohibited',
]);

const SCOPES = Object.freeze(['in', 'out', 'unknown']);

const MIN_SURFACE_CONFIDENCE = 0.6;
const MIN_HEALTH_CONFIDENCE = 0.6;
const MIN_HEALTH_SCORE = 35;
const MIN_HEAT_SCORE = 40;

const FORBIDDEN_CLAIMS = Object.freeze([
  'finding', 'findings', 'severity', 'confirmed', 'score',
  'selected', 'touchAllowed', 'verdict', 'eligible', 'rank',
]);

function fail(message) {
  throw new Error(`heat-map-selection: ${message}`);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function checkNoUnknownFields(obj, field, allowed) {
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_CLAIMS.includes(key)) {
      fail(`${field}.${key} is a caller claim — scores, selection and `
        + 'findings are computed here, never supplied');
    }
    if (!allowed.includes(key)) fail(`${field} has unknown field '${key}'`);
  }
}

function checkString(value, field) {
  if (typeof value !== 'string' || value.trim() === '') {
    fail(`${field} must be a non-empty string`);
  }
  return value;
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

// One scored signal. `level === undefined || level === 'unknown'`
// (or a level whose fraction is null, e.g. chaining 'unstated')
// means unchecked: 0 points, status unknown, weight unjudged.
function scoredSignal(signal, weight, level, fraction, reason) {
  if (fraction === null || fraction === undefined) {
    return {
      signal,
      status: 'unknown',
      level: level === undefined ? 'unknown' : level,
      points: 0,
      weight,
      reason: 'unknown (not checked / not stated) — earns 0, lowers '
        + 'confidence, never read as zero or clean',
    };
  }
  return {
    signal,
    status: 'known',
    level,
    points: round2(weight * fraction),
    weight,
    reason,
  };
}

function summarize(signals) {
  const score = round2(signals.reduce((sum, s) => sum + s.points, 0));
  const knownWeight = signals
    .filter((s) => s.status === 'known')
    .reduce((sum, s) => sum + s.weight, 0);
  const unknownWeight = 100 - knownWeight;
  return {
    score,
    scoreCeiling: round2(score + unknownWeight),
    confidence: knownWeight / 100,
    knownWeight,
    unknownWeight,
    unknownSignals: signals
      .filter((s) => s.status === 'unknown')
      .map((s) => s.signal),
  };
}

function scoreSurface(surface, index) {
  const field = `surfaces[${index}]`;
  if (!isPlainObject(surface)) fail(`${field} must be an object`);
  checkNoUnknownFields(surface, field, [
    'id', 'label', 'scope', 'signals', 'hypothesis', 'falsifier',
    'nextCheck',
  ]);
  const id = checkString(surface.id, `${field}.id`);
  const label = checkString(surface.label, `${field}.label`);
  if (!SCOPES.includes(surface.scope)) {
    fail(`${field}.scope must be one of ${SCOPES.join('|')}`);
  }
  // A path without a falsifier is not selectable later, so require
  // it up front for in-scope surfaces (r354 notebook discipline).
  const hypothesis = surface.scope === 'in'
    ? checkString(surface.hypothesis, `${field}.hypothesis`)
    : (surface.hypothesis === undefined
      ? null : checkString(surface.hypothesis, `${field}.hypothesis`));
  const falsifier = surface.scope === 'in'
    ? checkString(surface.falsifier, `${field}.falsifier`)
    : (surface.falsifier === undefined
      ? null : checkString(surface.falsifier, `${field}.falsifier`));
  const nextCheck = surface.nextCheck === undefined
    ? null : checkString(surface.nextCheck, `${field}.nextCheck`);

  const raw = surface.signals === undefined ? {} : surface.signals;
  if (!isPlainObject(raw)) fail(`${field}.signals must be an object`);
  checkNoUnknownFields(raw, `${field}.signals`,
    Object.keys(SURFACE_WEIGHTS));

  const signals = Object.entries(SURFACE_WEIGHTS).map(([signal, weight]) => {
    const level = raw[signal];
    if (level !== undefined && level !== 'unknown'
      && !(level in LEVEL_FRACTION)) {
      fail(`${field}.signals.${signal} must be one of `
        + `${Object.keys(LEVEL_FRACTION).join('|')}|unknown`);
    }
    const fraction = (level === undefined || level === 'unknown')
      ? null : LEVEL_FRACTION[level];
    return scoredSignal(signal, weight, level, fraction,
      `${signal} '${level}'`);
  });
  const summary = summarize(signals);
  const evidence = signals.find((s) => s.signal === 'evidenceReachability');

  const blockers = [];
  if (surface.scope === 'out') blockers.push('out-of-scope: context only, never touched, outside the denominator');
  if (surface.scope === 'unknown') blockers.push('scope unknown: needsScopeDecision from the official scope page before any touch');
  if (summary.confidence < MIN_SURFACE_CONFIDENCE) {
    blockers.push(`confidence ${summary.confidence.toFixed(2)} < ${MIN_SURFACE_CONFIDENCE} — unknown signals (${summary.unknownSignals.join(', ') || 'none'}) cap eligibility, heat ceiling ${summary.scoreCeiling} is unjudged, not earned`);
  }
  if (evidence.status === 'unknown') {
    blockers.push('evidenceReachability unknown — a path whose proof route is unchecked is not selectable');
  } else if (evidence.level === 'none' || evidence.level === 'low') {
    blockers.push(`evidenceReachability '${evidence.level}' — heat without a reachable proof route is not a path`);
  }
  if (summary.score < MIN_HEAT_SCORE) {
    blockers.push(`heat ${summary.score} < ${MIN_HEAT_SCORE} minimum for selection`);
  }

  return {
    id,
    label,
    scope: surface.scope,
    hypothesis,
    falsifier,
    nextCheck,
    signals,
    ...summary,
    eligible: blockers.length === 0,
    blockers,
    finding: false,
    severity: null,
    touchAllowed: false,
  };
}

function scoreHealth(program) {
  const raw = program.health === undefined ? {} : program.health;
  if (!isPlainObject(raw)) fail('program.health must be an object');
  checkNoUnknownFields(raw, 'program.health', Object.keys(HEALTH_WEIGHTS));

  const signals = [];
  for (const [signal, weight] of Object.entries(HEALTH_WEIGHTS)) {
    const level = raw[signal];
    if (signal === 'aiPolicy') {
      if (level !== undefined && !AI_POLICIES.includes(level)) {
        fail(`program.health.aiPolicy must be one of ${AI_POLICIES.join('|')}`);
      }
      // 'unstated' is unknown, not allowed; 'prohibited' is the hard
      // gate handled by the caller, scored known-zero here.
      const fraction = level === 'allowed' ? 1
        : level === 'allowed-with-validation' ? 0.75
          : level === 'prohibited' ? 0 : null;
      signals.push(scoredSignal(signal, weight,
        level === undefined ? 'unstated' : level, fraction,
        `aiPolicy '${level}'`));
      continue;
    }
    const levels = HEALTH_LEVELS[signal];
    if (level !== undefined && level !== 'unknown' && !(level in levels)) {
      fail(`program.health.${signal} must be one of `
        + `${Object.keys(levels).join('|')}|unknown`);
    }
    const fraction = (level === undefined || level === 'unknown')
      ? null : levels[level];
    signals.push(scoredSignal(signal, weight, level, fraction,
      `${signal} '${level}'`));
  }
  return { signals, ...summarize(signals) };
}

function buildHeatMapSelection(input) {
  if (!isPlainObject(input)) fail('input must be an object');
  checkNoUnknownFields(input, 'input', ['program', 'smell', 'surfaces', 'programFacts']);
  if (!isPlainObject(input.program)) fail('program must be an object');
  checkNoUnknownFields(input.program, 'program', [
    'name', 'capitalRequired', 'health', 'notes',
  ]);
  const name = checkString(input.program.name, 'program.name');
  let capital = input.program.capitalRequired;
  if (capital !== undefined && capital !== true && capital !== false
    && capital !== 'unknown') {
    fail("program.capitalRequired must be true|false|'unknown'");
  }
  // r361 shared program facts (r351 router): capital / fee / AI
  // policy / router mode / smell signals arrive once, in one
  // record, instead of being re-typed per module — the r360
  // Mattermost run answered needs-evidence for capital the router
  // had already verified as none. Explicit module input that
  // contradicts the record throws; it never silently wins.
  const facts = input.programFacts === undefined
    ? null : normalizeProgramFacts(input.programFacts, name);
  const factsApplied = [];
  if (facts) {
    if (capital === undefined) {
      capital = facts.capitalRequired;
      factsApplied.push('capitalRequired');
    } else if (capital !== facts.capitalRequired) {
      fail('program.capitalRequired contradicts '
        + 'programFacts.capitalRequired');
    }
    const healthAi = isPlainObject(input.program.health)
      ? input.program.health.aiPolicy : undefined;
    if (healthAi !== undefined && healthAi !== facts.aiPolicy) {
      fail('program.health.aiPolicy contradicts programFacts.aiPolicy');
    }
  }
  if (!Array.isArray(input.surfaces) || input.surfaces.length === 0) {
    fail('surfaces must be a non-empty array');
  }

  // Smell is computed from r282 signals, never supplied as a score.
  // Omitting smell entirely = every smell signal unknown (confidence
  // 0), which blocks selection as needs-evidence below.
  let smell;
  const smellInput = input.smell === undefined && facts && facts.smell
    ? facts.smell : input.smell;
  if (input.smell !== undefined && facts && facts.smell
      && JSON.stringify(input.smell) !== JSON.stringify(facts.smell)) {
    fail('smell signals contradict programFacts.smell');
  }
  if (smellInput === undefined) {
    smell = scoreTarget({ name });
  } else {
    if (input.smell === undefined) factsApplied.push('smell');
    if (!isPlainObject(smellInput)) fail('smell must be an object');
    if (smellInput.name !== undefined
        && String(smellInput.name).toLowerCase() !== name.toLowerCase()) {
      fail('smell.name contradicts program.name');
    }
    try {
      smell = scoreTarget({ ...smellInput, name });
    } catch (error) {
      fail(`smell signals invalid: ${error.message}`);
    }
  }

  const programForHealth = facts
    && (input.program.health === undefined
      || input.program.health.aiPolicy === undefined)
    ? {
      ...input.program,
      health: {
        ...(input.program.health || {}),
        aiPolicy: facts.aiPolicy,
      },
    }
    : input.program;
  if (facts && programForHealth !== input.program) {
    factsApplied.push('aiPolicy');
  }
  const health = scoreHealth(programForHealth);
  const aiPolicy = health.signals.find((s) => s.signal === 'aiPolicy');

  const surfaces = input.surfaces.map(scoreSurface);
  const seen = new Set();
  for (const s of surfaces) {
    if (seen.has(s.id)) fail(`duplicate surface id '${s.id}'`);
    seen.add(s.id);
  }

  const inScope = surfaces.filter((s) => s.scope === 'in');
  const unknownScope = surfaces.filter((s) => s.scope === 'unknown');
  const outScope = surfaces.filter((s) => s.scope === 'out');
  const ranked = inScope.filter((s) => s.eligible)
    .sort((a, b) => (b.score - a.score)
      || (b.confidence - a.confidence)
      || a.id.localeCompare(b.id));

  // Verdict ladder, fail-closed in order: hard gates first, then
  // unknown-gate / low-confidence evidence gaps, then program
  // quality, then surface eligibility. Exactly one path or none.
  const gates = [];
  let verdict;
  let selected = null;

  // AI unstated blocks hunting/submit, but when the shared record
  // says the router already routed this program to source-audit,
  // selecting the next *source-reading* path is exactly what r351
  // allowed — the block is recorded on the gate, not re-asked as
  // needs-evidence (r360 Mattermost). Without that router verdict,
  // unstated stays needs-evidence, never read as allowed.
  const sourceAuditOnly = Boolean(facts
    && facts.routerMode === 'source-audit'
    && aiPolicy.status === 'unknown');
  if (capital === true) {
    verdict = 'no-go';
    gates.push('capital required (funds / paid account / deposit / fee) — standing rule: skip, however hot the heat map');
  } else if (aiPolicy.level === 'prohibited') {
    verdict = 'no-go';
    gates.push('program prohibits AI/automated research — hard no-go, however hot the heat map');
  } else if (facts && facts.routerMode === 'no-go') {
    verdict = 'no-go';
    gates.push(`router verdict no-go (${facts.routerBlockers.join(', ') || 'hard blocker'}) — shared program facts, heat does not override r351`);
  } else if (capital === undefined || capital === 'unknown') {
    verdict = 'needs-evidence';
    gates.push('capitalRequired unknown — never read as free; verify fee/deposit/paid-account on the official page first');
  } else if (facts && facts.routerMode === 'recon-only') {
    verdict = 'needs-evidence';
    gates.push('router verdict recon-only — verify scope/conditions verbatim (r351) before selecting a path');
  } else if (aiPolicy.status === 'unknown' && !sourceAuditOnly) {
    verdict = 'needs-evidence';
    gates.push('aiPolicy unstated — never read as allowed; verify the AI rule verbatim first');
  } else if (smell.confidence < 0.35 && smell.verdict === 'skip') {
    // r362: low confidence alone no longer forces needs-evidence
    // when the known smell signals are strong enough for a
    // watchlist verdict (Hostinger shape, conf 0.30). A low-
    // confidence skip still means the evidence is too thin to
    // select a path on; capital/fee/AI gates above are unchanged.
    verdict = 'needs-evidence';
    gates.push(`smell confidence ${smell.confidence.toFixed(2)} < 0.35 with verdict skip — insufficient data, unknown smell signals are not zero smell`);
  } else if (smell.verdict === 'skip') {
    // A computed smell-skip is a decided rejection: unknown
    // program-health signals cannot un-skip it, so it outranks
    // the health-confidence needs-evidence below (r361; before,
    // Mattermost r360 hid its skip behind needs-evidence).
    verdict = 'program-skip';
    gates.push(`smell verdict skip (${smell.verdictReason}) — heat does not override a skipped program`);
  } else if (health.confidence < MIN_HEALTH_CONFIDENCE) {
    verdict = 'needs-evidence';
    gates.push(`program-health confidence ${health.confidence.toFixed(2)} < ${MIN_HEALTH_CONFIDENCE} — unknown health signals (${health.unknownSignals.join(', ')}) are not healthy-by-default`);
  } else if (health.score < MIN_HEALTH_SCORE) {
    verdict = 'program-skip';
    gates.push(`program health ${health.score} < ${MIN_HEALTH_SCORE} — triage/scope/chaining/payout too poor to spend the hour here`);
  } else if (ranked.length === 0) {
    verdict = 'no-eligible-surface';
    gates.push('no in-scope surface is eligible — see per-surface blockers; unknown/low-evidence heat is not a path');
  } else {
    verdict = 'selected';
    const top = ranked[0];
    const runnerUp = ranked[1] || null;
    const topSignals = top.signals
      .filter((s) => s.status === 'known' && s.points > 0)
      .sort((a, b) => b.points - a.points)
      .slice(0, 3)
      .map((s) => `${s.signal}=${s.level} (${s.points}/${s.weight})`);
    selected = {
      surfaceId: top.id,
      label: top.label,
      heatScore: top.score,
      heatCeiling: top.scoreCeiling,
      confidence: top.confidence,
      hypothesis: top.hypothesis,
      falsifier: top.falsifier,
      nextCheck: top.nextCheck
        || 'route via r351, diff siblings via r353, record in r354 notebook before any touch',
      rationale: `hottest eligible surface: ${topSignals.join(', ')}; `
        + `smell ${smell.score} (${smell.verdict}, confidence `
        + `${smell.confidence.toFixed(2)}), program health `
        + `${health.score} (confidence ${health.confidence.toFixed(2)})`,
      marginOverRunnerUp: runnerUp
        ? round2(top.score - runnerUp.score) : null,
      runnerUpSurfaceId: runnerUp ? runnerUp.id : null,
      tie: runnerUp !== null && runnerUp.score === top.score
        && runnerUp.confidence === top.confidence,
      finding: false,
      severity: null,
      touchAllowed: false,
    };
    if (sourceAuditOnly) {
      gates.push('aiPolicy unstated + router source-audit: selected path is local source reading only — hunting and submit stay blocked until the AI rule is verified (r351)');
      selected.nextCheck = 'source-audit only (AI rule unstated): '
        + selected.nextCheck;
    }
    if (selected.tie) {
      gates.push(`tie with '${runnerUp.id}' on heat+confidence — broken deterministically by id, operator should re-check both falsifiers before spending the hour`);
    }
  }

  // Combined score only when a path is actually selected; otherwise
  // null, so a no-go/needs-evidence program never carries a number
  // that looks like a recommendation.
  const combinedScore = selected
    ? round2(0.4 * smell.score + 0.3 * health.score
      + 0.3 * selected.heatScore)
    : null;
  const combinedConfidence = selected
    ? round2(Math.min(smell.confidence, health.confidence,
      selected.confidence))
    : null;

  const warnings = [];
  for (const s of unknownScope) {
    warnings.push(`surface '${s.id}' scope unknown — needsScopeDecision, counted unreachable`);
  }
  for (const s of inScope) {
    if (s.unknownSignals.length > 0) {
      warnings.push(`surface '${s.id}' unknown signals: ${s.unknownSignals.join(', ')} — ceiling ${s.scoreCeiling} is unjudged, not earned`);
    }
  }
  if (health.unknownSignals.length > 0) {
    warnings.push(`program-health unknown signals: ${health.unknownSignals.join(', ')}`);
  }
  if (smell.unknownWeight > 0) {
    warnings.push(`smell unknown weight ${smell.unknownWeight} — ceiling ${smell.scoreCeiling} is unjudged, not earned`);
  }

  const denominator = {
    surfacesIn: inScope.length,
    surfacesUnknownScope: unknownScope.length,
    surfacesOutContextOnly: outScope.length,
    eligible: ranked.length,
    ineligibleInScope: inScope.length - ranked.length,
    privateDuplicates: { status: 'unreachable', count: 1 },
    // Honest total: in-scope + unknown-scope + private-duplicates.
    // Out-of-scope is context only and excluded. Settled = in-scope
    // surfaces judged at full confidence; everything else (partial
    // confidence, unknown scope, private duplicates) is unproven
    // or unreachable, never silently settled.
    honestTotal: inScope.length + unknownScope.length + 1,
    honestSettled: inScope.filter((s) => s.confidence === 1).length,
  };
  denominator.honestUnprovenOrUnreachable =
    denominator.honestTotal - denominator.honestSettled;

  return {
    program: name,
    verdict,
    gates,
    // Shared-facts provenance: which gate facts came from the
    // r351 record instead of being re-typed here (r361).
    programFacts: facts
      ? { ...facts, smell: facts.smell ? 'signals-carried' : null, applied: factsApplied }
      : null,
    smell: {
      score: smell.score,
      adjustedScore: smell.adjustedScore,
      scoreDensity: smell.scoreDensity,
      scoreCeiling: smell.scoreCeiling,
      confidence: smell.confidence,
      verdict: smell.verdict,
      verdictReason: smell.verdictReason,
      signals: smell.signals,
    },
    health,
    surfaces,
    rankedSurfaceIds: ranked.map((s) => s.id),
    selected,
    combinedScore,
    combinedConfidence,
    warnings,
    denominator,
    findings: [],
    summary: {
      surfaces: surfaces.length,
      eligible: ranked.length,
      selected: selected ? 1 : 0,
    },
  };
}

module.exports = {
  buildHeatMapSelection,
  SURFACE_WEIGHTS,
  HEALTH_WEIGHTS,
  LEVEL_FRACTION,
  AI_POLICIES,
  MIN_SURFACE_CONFIDENCE,
  MIN_HEALTH_CONFIDENCE,
  MIN_HEALTH_SCORE,
  MIN_HEAT_SCORE,
};
