'use strict';
// Target-smell scoring (round 282): offline triage of a bug-bounty
// target BEFORE a round is spent on it, from structured signals an
// experienced hunter reads first — program age, last audit + depth,
// recent source change, TVL/trend (when given), team size, config
// hygiene (docs claim vs live state), reward vs crowding.
//
// Pure functions, zero I/O, zero network. The operator supplies the
// signals from public program pages / prior round docs; this module
// never fetches anything and never decides authorization — a high
// score is a prioritization hint, not permission to hunt.
//
// Fail-closed data rule, calibrated r362 (20 Dec 2026, user word
// "Kalibrasi skor bau r282"): an unknown signal is NOT zero smell
// and NOT clean. It earns 0 raw points, is reported as status
// 'unknown' with its weight, and lowers `confidence`
// (knownWeight / 100). The r282 rule also let missing signals
// suppress the verdict directly (raw score on the full scale,
// confidence < 0.35 always skip), which field rounds proved
// miscalibrated both ways: Hostinger formal 21 skip conf 0.30 vs
// manual 35-40 (r330; known signals strong: scope change 11/15,
// reward 10/15) and Mattermost formal 18 skip conf 0.50 vs manual
// ~30 (r360/r336), while manual estimates elsewhere were the
// inflated side (BNB manual ~28 vs formal 12, Patchstack manual
// ~30 vs formal 15; both honestly empty, r349/r350). Pure
// density normalization (score/knownWeight) was rejected on the
// same data: it promotes gotranscript to 60 and CAKE.com to 40,
// both empty after manual hunting (r333/r348), because operators
// record smelly signals first (selection bias) and unknown
// signals in the field tended clean, not average.
//
// Calibration: `adjustedScore` = score + unknownWeight *
// UNKNOWN_PRIOR (0.25). The prior credits an unjudged signal
// with a quarter of its weight — above the r282 implicit 0,
// well below the known-signal density of field cases
// (0.30-0.90, median ~0.62). Sensitivity on the pinned field
// dataset (docs/target-smell-calibration-r362.md): prior 0.15
// leaves Hostinger at 31.5 skip; prior 0.40 promotes CAKE.com,
// BNB, Patchstack, Mattermost and Corporate Tools to watchlist
// (all empty or untested — the manual-inflation trap); 0.25 is
// the middle value that separates the productive cases
// (Maxy/Keeper/Glow) from the empty skip cluster while letting
// strong known signals reach watchlist at low confidence.
// Missing data still lowers confidence and caps the verdict:
// confidence < 0.60 can never be 'prioritas', confidence < 0.20
// is always 'skip' (insufficient data — e.g. reward-only
// CAKE.com conf 0.15), but confidence alone no longer forces
// skip when the known signals are strong. `score` stays raw
// earned points (field history comparable), `scoreCeiling` =
// score + unknownWeight still shows the unjudged share, and
// `scoreDensity` (score/knownWeight, null when nothing known)
// is reported for transparency, never used for the verdict.
// Invalid input (negative numbers, unknown enum, unknown field,
// self-contradictory audit record) throws — a typo must fail
// loud, not score as unknown. Capital/fee/AI-prohibition gates
// are NOT here and stay fail-closed in the router/heat-map
// (r351/r357/r361); this module only ranks smell.
//
// One deliberate distinction: audit depth 'none-published' means
// the operator checked and found no published audit (moderate
// smell, known signal), while omitting `audit` means not checked
// (unknown, fail-closed). 'none' / 'in-progress' mean the program
// itself says no completed independent audit exists yet.
//
// Verdicts (r362): 'prioritas' (adjustedScore >= 55, confidence
// >= 0.60), 'watchlist' (adjustedScore >= 35, confidence
// >= 0.20, or capped from prioritas by confidence), 'skip'
// (everything else, including insufficient data).
//
// Retrospective validation: tests/fixtures/target-smell-cases-r282.json
// encodes Maxy / Rysk / Zama / Aleo / Hookdeck / Ticko from their
// round docs; Maxy must land prioritas, Rysk/Zama/Aleo skip,
// Hookdeck/Ticko watchlist. Field calibration r362:
// tests/fixtures/target-smell-field-r362.json +
// docs/target-smell-calibration-r362.md.

const WEIGHTS = Object.freeze({
  programAge: 10,
  audit: 25,
  recentSourceChange: 15,
  tvl: 10,
  teamSize: 10,
  configHygiene: 15,
  rewardCrowding: 15,
});

// r362 calibration constants (see header + calibration doc).
const UNKNOWN_PRIOR = 0.25;
const PRIORITAS_MIN_ADJUSTED = 55;
const WATCHLIST_MIN_ADJUSTED = 35;
const PRIORITAS_MIN_CONFIDENCE = 0.60;
const MIN_CONFIDENCE = 0.20;

const SIGNAL_FIELDS = Object.freeze({
  programAgeDays: 'programAge',
  audit: 'audit',
  recentSourceChange: 'recentSourceChange',
  tvl: 'tvl',
  teamSize: 'teamSize',
  configHygiene: 'configHygiene',
  rewardCrowding: 'rewardCrowding',
});

const AUDIT_DEPTH_BASE = Object.freeze({
  none: 25,
  'in-progress': 22,
  light: 18,
  'none-published': 14,
  standard: 12,
  deep: 6,
  'multiple-deep': 3,
});

const CHANGE_LEVEL_BASE = Object.freeze({
  none: 1, minor: 5, major: 11, rewrite: 15,
});

const CONFIG_LEVEL_BASE = Object.freeze({
  tidy: 1, 'minor-drift': 5, 'major-drift': 14,
});

function fail(message) {
  throw new Error(`target-smell: ${message}`);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function checkNumber(value, field, { min = 0, integer = false } = {}) {
  if (typeof value !== 'number' || !Number.isFinite(value)) {
    fail(`${field} must be a finite number`);
  }
  if (value < min) fail(`${field} must be >= ${min}`);
  if (integer && !Number.isInteger(value)) fail(`${field} must be an integer`);
  return value;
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

function known(signal, points, reason) {
  return {
    signal, status: 'known', points, weight: WEIGHTS[signal], reason,
  };
}

function unknown(signal) {
  return {
    signal,
    status: 'unknown',
    points: 0,
    weight: WEIGHTS[signal],
    reason: 'unknown (not checked / not given) — earns 0 raw points, lowers confidence, credited only the r362 prior in adjustedScore, never read as clean',
  };
}

function scoreProgramAge(days) {
  checkNumber(days, 'programAgeDays', { integer: true });
  let points;
  if (days <= 30) points = 9;
  else if (days <= 90) points = 7;
  else if (days <= 180) points = 5;
  else if (days <= 365) points = 3;
  else points = 1;
  return known('programAge', points,
    `program age ${days}d — ${days <= 90 ? 'young program, little picked over' : 'established program, surface likely picked over'}`);
}

function scoreAudit(audit) {
  if (!isPlainObject(audit)) fail('audit must be an object');
  checkNoUnknownFields(audit, 'audit', ['depth', 'completedCount', 'monthsSinceLast']);
  const depth = checkEnum(audit.depth, 'audit.depth', Object.keys(AUDIT_DEPTH_BASE));
  let points = AUDIT_DEPTH_BASE[depth];
  const notes = [`audit depth '${depth}'`];
  if (audit.completedCount !== undefined) {
    checkNumber(audit.completedCount, 'audit.completedCount', { integer: true });
    if ((depth === 'none' || depth === 'in-progress') && audit.completedCount > 0) {
      fail(`audit.depth '${depth}' contradicts completedCount ${audit.completedCount}`);
    }
    if (depth === 'multiple-deep' && audit.completedCount < 2) {
      fail('audit.depth multiple-deep requires completedCount >= 2');
    }
    notes.push(`${audit.completedCount} completed`);
  }
  if (audit.monthsSinceLast !== undefined) {
    checkNumber(audit.monthsSinceLast, 'audit.monthsSinceLast');
    if (depth === 'none' || depth === 'in-progress' || depth === 'none-published') {
      fail(`audit.monthsSinceLast contradicts depth '${depth}' (no completed audit to date)`);
    }
    if (audit.monthsSinceLast > 24) { points += 6; notes.push('last audit >24mo ago (+6 staleness)'); }
    else if (audit.monthsSinceLast > 12) { points += 3; notes.push('last audit >12mo ago (+3 staleness)'); }
    else notes.push(`last audit ${audit.monthsSinceLast}mo ago`);
  }
  points = Math.min(points, WEIGHTS.audit);
  return known('audit', points, notes.join(', '));
}

function scoreRecentSourceChange(change) {
  if (!isPlainObject(change)) fail('recentSourceChange must be an object');
  checkNoUnknownFields(change, 'recentSourceChange', ['level', 'daysAgo']);
  const level = checkEnum(change.level, 'recentSourceChange.level',
    Object.keys(CHANGE_LEVEL_BASE));
  let points = CHANGE_LEVEL_BASE[level];
  const notes = [`source change '${level}'`];
  if (change.daysAgo !== undefined) {
    checkNumber(change.daysAgo, 'recentSourceChange.daysAgo', { integer: true });
    notes.push(`${change.daysAgo}d ago`);
    if (change.daysAgo > 365) points = Math.min(points, 3);
    else if (change.daysAgo > 180) points = Math.min(points, 7);
  }
  return known('recentSourceChange', points, notes.join(', '));
}

function scoreTvl(tvl) {
  if (!isPlainObject(tvl)) fail('tvl must be an object');
  checkNoUnknownFields(tvl, 'tvl', ['usd', 'trendPct90d']);
  if (tvl.usd === undefined && tvl.trendPct90d === undefined) {
    fail('tvl needs usd and/or trendPct90d (omit tvl entirely when unknown)');
  }
  let points;
  const notes = [];
  if (tvl.usd !== undefined) {
    checkNumber(tvl.usd, 'tvl.usd');
    notes.push(`TVL $${tvl.usd}`);
  }
  if (tvl.trendPct90d !== undefined) {
    checkNumber(tvl.trendPct90d, 'tvl.trendPct90d', { min: -100 });
    notes.push(`90d trend ${tvl.trendPct90d}%`);
    if (tvl.trendPct90d >= 100) points = 10;
    else if (tvl.trendPct90d >= 50) points = 8;
    else if (tvl.trendPct90d >= 25) points = 6;
    else if (tvl.trendPct90d >= 0) points = 4;
    else points = 2;
  } else {
    points = 4;
    notes.push('trend unknown, neutral points');
  }
  if (tvl.usd !== undefined && tvl.usd < 10000) {
    points = Math.min(points, 1);
    notes.push('TVL <$10k — little at stake, payout credibility low');
  }
  if (tvl.usd !== undefined && tvl.usd >= 100000000
    && (tvl.trendPct90d === undefined || tvl.trendPct90d < 25)) {
    points = Math.min(points, 3);
    notes.push('mature >=$100M TVL without fast growth — heavily watched');
  }
  return known('tvl', points, notes.join(', '));
}

function scoreTeamSize(teamSize) {
  checkNumber(teamSize, 'teamSize', { integer: true });
  if (teamSize < 1) fail('teamSize must be >= 1');
  let points;
  if (teamSize <= 5) points = 9;
  else if (teamSize <= 15) points = 7;
  else if (teamSize <= 50) points = 4;
  else if (teamSize <= 200) points = 2;
  else points = 1;
  return known('teamSize', points,
    `team size ${teamSize} — ${teamSize <= 15 ? 'small team, thin review capacity' : 'larger team, more review capacity'}`);
}

function scoreConfigHygiene(config) {
  if (!isPlainObject(config)) fail('configHygiene must be an object');
  checkNoUnknownFields(config, 'configHygiene', ['level', 'discrepancies']);
  const level = checkEnum(config.level, 'configHygiene.level',
    Object.keys(CONFIG_LEVEL_BASE));
  let points = CONFIG_LEVEL_BASE[level];
  const notes = [`config hygiene '${level}'`];
  if (config.discrepancies !== undefined) {
    checkNumber(config.discrepancies, 'configHygiene.discrepancies', { integer: true });
    if (level === 'tidy' && config.discrepancies > 0) {
      fail('configHygiene tidy contradicts discrepancies > 0');
    }
    if (config.discrepancies > 1) points += 1;
    notes.push(`${config.discrepancies} docs-vs-live discrepanc${config.discrepancies === 1 ? 'y' : 'ies'}`);
  }
  points = Math.min(points, WEIGHTS.configHygiene);
  return known('configHygiene', points, notes.join(', '));
}

function scoreRewardCrowding(reward) {
  if (!isPlainObject(reward)) fail('rewardCrowding must be an object');
  checkNoUnknownFields(reward, 'rewardCrowding',
    ['maxRewardUsd', 'crowd', 'paidBands']);
  if (reward.maxRewardUsd === undefined) fail('rewardCrowding.maxRewardUsd is required');
  checkNumber(reward.maxRewardUsd, 'rewardCrowding.maxRewardUsd');
  const crowd = checkEnum(reward.crowd, 'rewardCrowding.crowd',
    ['low', 'medium', 'high']);
  let points;
  if (reward.maxRewardUsd >= 100000) points = 8;
  else if (reward.maxRewardUsd >= 25000) points = 6;
  else if (reward.maxRewardUsd >= 5000) points = 4;
  else if (reward.maxRewardUsd >= 1000) points = 2;
  else points = 1;
  const notes = [`max reward $${reward.maxRewardUsd}`, `crowd ${crowd}`];
  points += { low: 6, medium: 3, high: 0 }[crowd];
  if (reward.paidBands !== undefined) {
    checkNumber(reward.paidBands, 'rewardCrowding.paidBands', { integer: true });
    if (reward.paidBands < 1) fail('rewardCrowding.paidBands must be >= 1');
    if (reward.paidBands >= 4) { points += 1; notes.push(`${reward.paidBands} paid bands (+1)`); }
    else if (reward.paidBands <= 2) { points -= 1; notes.push(`only ${reward.paidBands} paid bands (-1)`); }
    else notes.push(`${reward.paidBands} paid bands`);
  }
  points = Math.max(0, Math.min(points, WEIGHTS.rewardCrowding));
  return known('rewardCrowding', points, notes.join(', '));
}

const SCORERS = {
  programAgeDays: scoreProgramAge,
  audit: scoreAudit,
  recentSourceChange: scoreRecentSourceChange,
  tvl: scoreTvl,
  teamSize: scoreTeamSize,
  configHygiene: scoreConfigHygiene,
  rewardCrowding: scoreRewardCrowding,
};

function scoreTarget(input) {
  if (!isPlainObject(input)) fail('input must be an object');
  checkNoUnknownFields(input, 'input', ['name', 'notes', ...Object.keys(SIGNAL_FIELDS)]);
  if (typeof input.name !== 'string' || input.name.trim() === '') {
    fail('name must be a non-empty string');
  }
  if (input.notes !== undefined && typeof input.notes !== 'string') {
    fail('notes must be a string when given');
  }
  const signals = Object.keys(SIGNAL_FIELDS).map((field) => (
    input[field] === undefined
      ? unknown(SIGNAL_FIELDS[field])
      : SCORERS[field](input[field])
  ));
  const score = signals.reduce((sum, s) => sum + s.points, 0);
  const knownWeight = signals
    .filter((s) => s.status === 'known')
    .reduce((sum, s) => sum + s.weight, 0);
  const unknownWeight = 100 - knownWeight;
  const confidence = knownWeight / 100;

  const adjustedScore = Math.round(
    (score + unknownWeight * UNKNOWN_PRIOR) * 100) / 100;
  const scoreDensity = knownWeight === 0
    ? null
    : Math.round((score / knownWeight) * 10000) / 100;

  let verdict;
  let verdictReason;
  if (confidence < MIN_CONFIDENCE) {
    verdict = 'skip';
    verdictReason = `insufficient data: confidence ${confidence.toFixed(2)} < ${MIN_CONFIDENCE} — fail-closed skip regardless of adjusted score ${adjustedScore}`;
  } else if (adjustedScore >= PRIORITAS_MIN_ADJUSTED
    && confidence >= PRIORITAS_MIN_CONFIDENCE) {
    verdict = 'prioritas';
    verdictReason = `adjusted score ${adjustedScore} >= ${PRIORITAS_MIN_ADJUSTED} with confidence ${confidence.toFixed(2)} >= ${PRIORITAS_MIN_CONFIDENCE} (raw ${score}, ceiling ${score + unknownWeight})`;
  } else if (adjustedScore >= PRIORITAS_MIN_ADJUSTED) {
    verdict = 'watchlist';
    verdictReason = `adjusted score ${adjustedScore} >= ${PRIORITAS_MIN_ADJUSTED} but confidence ${confidence.toFixed(2)} < ${PRIORITAS_MIN_CONFIDENCE} — capped at watchlist until missing signals are checked`;
  } else if (adjustedScore >= WATCHLIST_MIN_ADJUSTED) {
    verdict = 'watchlist';
    verdictReason = `adjusted score ${adjustedScore} in ${WATCHLIST_MIN_ADJUSTED}-${PRIORITAS_MIN_ADJUSTED - 1} with confidence ${confidence.toFixed(2)} (raw ${score}, density ${scoreDensity})`;
  } else {
    verdict = 'skip';
    verdictReason = `adjusted score ${adjustedScore} < ${WATCHLIST_MIN_ADJUSTED} with confidence ${confidence.toFixed(2)} (raw ${score}, ceiling ${score + unknownWeight})`;
  }

  return {
    name: input.name,
    score,
    adjustedScore,
    scoreDensity,
    scoreCeiling: score + unknownWeight,
    confidence,
    knownWeight,
    unknownWeight,
    verdict,
    verdictReason,
    signals,
  };
}

const TARGET_SMELL_TEMPLATE = `${JSON.stringify({
  name: '<program name>',
  notes: '<where each signal was read; omit a signal entirely when unknown — never guess>',
  programAgeDays: 30,
  audit: { depth: 'none|in-progress|light|none-published|standard|deep|multiple-deep', completedCount: 0, monthsSinceLast: 6 },
  recentSourceChange: { level: 'none|minor|major|rewrite', daysAgo: 30 },
  tvl: { usd: 1000000, trendPct90d: 25 },
  teamSize: 10,
  configHygiene: { level: 'tidy|minor-drift|major-drift', discrepancies: 0 },
  rewardCrowding: { maxRewardUsd: 50000, crowd: 'low|medium|high', paidBands: 4 },
}, null, 2)}\n`;

module.exports = {
  scoreTarget,
  WEIGHTS,
  UNKNOWN_PRIOR,
  PRIORITAS_MIN_ADJUSTED,
  WATCHLIST_MIN_ADJUSTED,
  PRIORITAS_MIN_CONFIDENCE,
  MIN_CONFIDENCE,
  TARGET_SMELL_TEMPLATE,
};
