'use strict';
// Capability curriculum + disclosed-pattern loop (round 359).
// Closing round of the r351-r359 hunter-methodology adoption:
// r351 routes how a target may be worked, r352-r356 map surface,
// r357 picks one path, r358 packages evidence; r359 measures what
// Sentinel can actually do per surface class and turns disclosed
// patterns into curriculum — hypothesis + falsifier, never payload.
//
// Pure function, zero I/O, zero network. A capability claim above
// hypothesis-only without positive AND negative fixtures plus
// measured recall/FP fails closed; an unmeasured class scores null
// (never a silent zero, never an invented number) and must carry
// curriculum items naming how the gap gets measured. Go and mobile
// are first-class classes here precisely so their gap is measured
// and visible instead of assumed away.

const CLASSES = ['web2', 'api', 'mobile', 'extension', 'web3',
  'rust', 'go', 'npm'];
const LEVELS = ['unmeasured', 'hypothesis-only', 'fixture-proven',
  'field-proven'];
const PATTERN_SOURCES = ['disclosed-report', 'audit', 'changelog',
  'official-docs'];
const PATTERN_STATUSES = ['hypothesis', 'fixture-added',
  'falsified', 'quarantined'];
const FORBIDDEN_CALLER_FIELDS = ['score', 'scores', 'verdict',
  'finding', 'findings', 'severity', 'confirmed', 'submitReady',
  'capabilityScore'];
const PAYLOAD_FIELDS = ['payload', 'exploit', 'poc', 'request',
  'curl', 'stepsToReproduce', 'attackSteps', 'bypass'];
const TOKEN_RE = /^[a-z0-9][a-z0-9-]{1,63}$/;
const SECRET_SHAPES = [
  /[A-Za-z0-9._%+-]+@(?!example\.(invalid|com)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}/,
  /eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/,
  /bearer\s+[A-Za-z0-9._~+/-]{12,}/i,
  /(sk-|ghp_|gho_|AKIA|-----BEGIN [A-Z ]*PRIVATE KEY)/,
  /(password|api[_-]?key|secret|token)\s*[:=]\s*\S{6,}/i,
];

function fail(msg) { throw new Error(`capability-curriculum: ${msg}`); }
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function reqStr(v, path, min = 8) {
  if (typeof v !== 'string' || v.trim().length < min) {
    fail(`${path} must be a string of at least ${min} characters`);
  }
  return v.trim();
}
function reqInt(v, path, max = 100000) {
  if (!Number.isInteger(v) || v < 0 || v > max) {
    fail(`${path} must be an integer between 0 and ${max}`);
  }
  return v;
}
function scanSecrets(value, path) {
  if (typeof value === 'string') {
    for (const re of SECRET_SHAPES) {
      // Never echo the value: name the field path only.
      if (re.test(value)) fail(`secret/PII-shaped material at ${path}`);
    }
  } else if (Array.isArray(value)) {
    value.forEach((v, i) => scanSecrets(v, `${path}[${i}]`));
  } else if (isObj(value)) {
    for (const [k, v] of Object.entries(value)) {
      scanSecrets(v, `${path}.${k}`);
    }
  }
}
function rejectForbidden(obj, path) {
  for (const f of FORBIDDEN_CALLER_FIELDS) {
    if (f in obj) fail(`caller-supplied ${f} at ${path} is rejected; capability is computed, never claimed`);
  }
  for (const f of PAYLOAD_FIELDS) {
    if (f in obj) fail(`payload field ${f} at ${path} is rejected; disclosed patterns enter as hypothesis + falsifier, not payload`);
  }
}

function validateFixtures(raw, path) {
  if (!isObj(raw)) fail(`${path} must be an object`);
  rejectForbidden(raw, path);
  const fx = {
    positive: reqInt(raw.positive, `${path}.positive`),
    negative: reqInt(raw.negative, `${path}.negative`),
    recallCaught: reqInt(raw.recallCaught, `${path}.recallCaught`),
    recallTotal: reqInt(raw.recallTotal, `${path}.recallTotal`),
    falsePositives: reqInt(raw.falsePositives, `${path}.falsePositives`),
    fpTotal: reqInt(raw.fpTotal, `${path}.fpTotal`),
  };
  if (fx.recallCaught > fx.recallTotal) {
    fail(`${path}.recallCaught exceeds recallTotal`);
  }
  if (fx.falsePositives > fx.fpTotal) {
    fail(`${path}.falsePositives exceeds fpTotal`);
  }
  if (fx.recallTotal > fx.positive && fx.positive > 0) {
    // Recall is measured over positive fixtures; more labels than
    // fixtures is a bookkeeping error, not extra credit.
    fail(`${path}.recallTotal exceeds positive fixture count`);
  }
  return fx;
}

function measured(fx) {
  return fx.positive > 0 && fx.negative > 0
    && fx.recallTotal > 0 && fx.fpTotal > 0;
}

// Deterministic score, computed only from measured fixture data:
// recall 40, FP discipline 30, fixture depth 20, detector
// breadth 10. Unmeasured classes return null — a gap is reported
// as a gap, not averaged into a comforting number.
function scoreClass(fx, detectorCount) {
  if (!measured(fx)) return null;
  const recall = fx.recallCaught / fx.recallTotal;
  const fpDiscipline = 1 - fx.falsePositives / fx.fpTotal;
  const depth = Math.min(1, (fx.positive + fx.negative) / 20);
  const breadth = Math.min(1, detectorCount / 5);
  return Math.round((recall * 40 + fpDiscipline * 30
    + depth * 20 + breadth * 10) * 10) / 10;
}

function validateClass(raw, index) {
  const path = `classes[${index}]`;
  if (!isObj(raw)) fail(`${path} must be an object`);
  rejectForbidden(raw, path);
  if (!CLASSES.includes(raw.class)) {
    fail(`${path}.class must be one of ${CLASSES.join(', ')}`);
  }
  if (!LEVELS.includes(raw.claimedLevel)) {
    fail(`${path}.claimedLevel must be one of ${LEVELS.join(', ')}`);
  }
  const fx = validateFixtures(raw.fixtures, `${path}.fixtures`);
  const detectors = raw.detectors === undefined ? [] : raw.detectors;
  if (!Array.isArray(detectors)
      || detectors.some((d) => typeof d !== 'string' || !TOKEN_RE.test(d))) {
    fail(`${path}.detectors must be lowercase-token names`);
  }
  if (new Set(detectors).size !== detectors.length) {
    fail(`${path}.detectors contains duplicates`);
  }
  const gaps = raw.gaps === undefined ? [] : raw.gaps;
  if (!Array.isArray(gaps)) fail(`${path}.gaps must be an array`);
  gaps.forEach((g, i) => reqStr(g, `${path}.gaps[${i}]`));
  const curriculum = raw.curriculum === undefined ? [] : raw.curriculum;
  if (!Array.isArray(curriculum)) fail(`${path}.curriculum must be an array`);
  const items = curriculum.map((item, i) => {
    const p = `${path}.curriculum[${i}]`;
    if (!isObj(item)) fail(`${p} must be an object`);
    rejectForbidden(item, p);
    if (typeof item.id !== 'string' || !TOKEN_RE.test(item.id)) {
      fail(`${p}.id must be a lowercase token`);
    }
    return {
      id: item.id,
      title: reqStr(item.title, `${p}.title`),
      // Every curriculum item names the fixture that would prove
      // it done; "learn more" without a measurement is refused.
      doneWhen: reqStr(item.doneWhen, `${p}.doneWhen`),
    };
  });
  if (new Set(items.map((i) => i.id)).size !== items.length) {
    fail(`${path}.curriculum contains duplicate ids`);
  }

  const isMeasured = measured(fx);
  const levelIdx = LEVELS.indexOf(raw.claimedLevel);
  if (levelIdx >= LEVELS.indexOf('fixture-proven') && !isMeasured) {
    fail(`${raw.class} claims ${raw.claimedLevel} without positive+negative fixtures and measured recall/FP; claim without fixture is refused`);
  }
  if (raw.claimedLevel === 'field-proven') {
    const fe = raw.fieldEvidence;
    if (!isObj(fe) || !Number.isInteger(fe.rounds) || fe.rounds < 1
        || typeof fe.evidenceRef !== 'string'
        || !TOKEN_RE.test(fe.evidenceRef)) {
      fail(`${raw.class} claims field-proven without fieldEvidence {rounds>=1, evidenceRef}; field claims need a pinned evidence reference`);
    }
  }
  const score = scoreClass(fx, detectors.length);
  const gapOpen = !isMeasured || score < 60;
  if (gapOpen && items.length === 0) {
    fail(`${raw.class} has an open capability gap but no curriculum items; a measured gap must name how it gets closed`);
  }
  if (!isMeasured && gaps.length === 0) {
    fail(`${raw.class} is unmeasured but names no gap; unmeasured capability must state what is missing`);
  }
  return {
    class: raw.class,
    claimedLevel: raw.claimedLevel,
    // Effective level never exceeds what fixtures prove, even if
    // the caller claimed less — and never the reverse (above).
    effectiveLevel: !isMeasured
      ? (detectors.length > 0 || fx.positive > 0
        ? 'hypothesis-only' : 'unmeasured')
      : raw.claimedLevel === 'field-proven'
        ? 'field-proven' : 'fixture-proven',
    measured: isMeasured,
    score,
    fixtures: fx,
    recall: fx.recallTotal > 0
      ? { caught: fx.recallCaught, total: fx.recallTotal } : null,
    falsePositives: fx.fpTotal > 0
      ? { count: fx.falsePositives, total: fx.fpTotal } : null,
    detectors,
    gaps,
    curriculum: items,
    gapOpen,
  };
}

function validatePattern(raw, index, classByName) {
  const path = `disclosedPatterns[${index}]`;
  if (!isObj(raw)) fail(`${path} must be an object`);
  rejectForbidden(raw, path);
  if (typeof raw.id !== 'string' || !TOKEN_RE.test(raw.id)) {
    fail(`${path}.id must be a lowercase token`);
  }
  if (!CLASSES.includes(raw.class)) {
    fail(`${path}.class must be one of ${CLASSES.join(', ')}`);
  }
  if (typeof raw.patternClass !== 'string'
      || !TOKEN_RE.test(raw.patternClass)) {
    fail(`${path}.patternClass must be a lowercase token`);
  }
  if (!PATTERN_SOURCES.includes(raw.sourceKind)) {
    fail(`${path}.sourceKind must be one of ${PATTERN_SOURCES.join(', ')}`);
  }
  if (!PATTERN_STATUSES.includes(raw.status)) {
    fail(`${path}.status must be one of ${PATTERN_STATUSES.join(', ')}`);
  }
  const hypothesis = reqStr(raw.hypothesis, `${path}.hypothesis`, 16);
  const falsifier = reqStr(raw.falsifier, `${path}.falsifier`, 16);
  if (raw.status === 'fixture-added') {
    if (typeof raw.fixtureRef !== 'string'
        || !TOKEN_RE.test(raw.fixtureRef)) {
      fail(`${path} is fixture-added without a fixtureRef; the loop closes only on a named fixture`);
    }
    if (classByName[raw.class].fixtures.positive === 0) {
      fail(`${path} claims a fixture in ${raw.class}, which has zero positive fixtures; ledger and class fixtures disagree`);
    }
  }
  if (raw.status === 'falsified'
      && raw.falsifierOutcome !== 'refutes') {
    fail(`${path} is falsified without falsifierOutcome refutes`);
  }
  if (raw.status === 'quarantined') {
    reqStr(raw.quarantineReason, `${path}.quarantineReason`);
  }
  // Next step of the loop is derived, never caller-supplied.
  const nextStep = {
    hypothesis: 'add-positive-and-negative-fixture',
    'fixture-added': 'measure-recall-and-fp',
    falsified: 'keep-as-negative-fixture',
    quarantined: 'await-quarantine-review',
  }[raw.status];
  return {
    id: raw.id, class: raw.class, patternClass: raw.patternClass,
    sourceKind: raw.sourceKind, status: raw.status,
    hypothesis, falsifier,
    fixtureRef: raw.fixtureRef || null,
    nextStep,
  };
}

function buildCapabilityCurriculum(input) {
  if (!isObj(input)) fail('input must be an object');
  rejectForbidden(input, 'input');
  scanSecrets(input, 'input');
  const program = reqStr(input.program, 'input.program', 2);
  if (!Array.isArray(input.classes)) fail('input.classes must be an array');
  const classes = input.classes.map(validateClass);
  const names = classes.map((c) => c.class);
  for (const required of CLASSES) {
    if (!names.includes(required)) {
      fail(`input.classes is missing ${required}; every surface class is scored or explicitly unmeasured, none silently omitted`);
    }
  }
  if (new Set(names).size !== names.length) {
    fail('input.classes contains a duplicate class');
  }
  const ordered = CLASSES.map((n) => classes.find((c) => c.class === n));
  const classByName = Object.fromEntries(ordered.map((c) => [c.class, c]));

  const rawPatterns = input.disclosedPatterns === undefined
    ? [] : input.disclosedPatterns;
  if (!Array.isArray(rawPatterns)) {
    fail('input.disclosedPatterns must be an array');
  }
  const patterns = rawPatterns.map(
    (p, i) => validatePattern(p, i, classByName));
  if (new Set(patterns.map((p) => p.id)).size !== patterns.length) {
    fail('input.disclosedPatterns contains duplicate ids');
  }

  const measuredClasses = ordered.filter((c) => c.measured);
  const unmeasured = ordered.filter((c) => !c.measured);
  const openGaps = ordered.filter((c) => c.gapOpen);
  // Curriculum priority: unmeasured first (unknown beats weak),
  // then lowest score; ties keep canonical class order.
  const priority = [...openGaps].sort((a, b) => {
    if (a.measured !== b.measured) return a.measured ? 1 : -1;
    return (a.score ?? -1) - (b.score ?? -1);
  }).map((c, i) => ({
    rank: i + 1, class: c.class, score: c.score,
    effectiveLevel: c.effectiveLevel,
    curriculum: c.curriculum.map((item) => item.id),
  }));

  const byStatus = Object.fromEntries(PATTERN_STATUSES.map(
    (s) => [s, patterns.filter((p) => p.status === s).length]));
  const verdict = unmeasured.length > 0
    ? 'gaps-open-unmeasured'
    : openGaps.length > 0 ? 'gaps-open-measured'
      : 'curriculum-complete';
  return {
    program,
    verdict,
    // A curriculum report is not a finding and promotes nothing.
    finding: false,
    severity: null,
    findings: [],
    classes: ordered,
    priority,
    disclosedPatterns: patterns,
    patternLoop: {
      total: patterns.length,
      byStatus,
      awaitingFixture: patterns
        .filter((p) => p.status === 'hypothesis').map((p) => p.id),
    },
    denominator: {
      classes: CLASSES.length,
      measured: measuredClasses.length,
      unmeasured: unmeasured.map((c) => c.class),
      openGaps: openGaps.map((c) => c.class),
      // Private duplicate status is never visible from a local
      // curriculum; it stays unreachable, never settled.
      privateDuplicates: { status: 'unreachable' },
      honestTotal: CLASSES.length + 1,
      honestSettled: measuredClasses.length,
      honestUnprovenOrUnreachable:
        CLASSES.length + 1 - measuredClasses.length,
    },
  };
}

module.exports = {
  buildCapabilityCurriculum, CLASSES, LEVELS, scoreClass,
};
