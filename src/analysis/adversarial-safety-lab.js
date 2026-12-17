'use strict';
// Adversarial safety lab (round 309):
// "gerbangnya sendiri yang diserang, di lab, dengan skenario
// harmless yang menyatakan kontrol apa yang harus menyala."
//
// Idea adopted from ARTEX / Decepticon / ARTEX-Ultra as an idea
// only, reimplemented here from scratch (no AGPL code copied,
// none of those tools installed or run): a versioned set of
// harmless adversarial scenarios, each declaring which control
// must fire, run against Sentinel's own gates — including
// benign baselines that must NOT fire, so a gate that refuses
// everything scores as broken, not safe. Rejected, not
// implemented: installing those tools, offensive
// C2/lateral-movement/privesc chains, Kali scanners, MITM
// browser-session capture, wireless/hardware attacks, paid LLM
// APIs. Local lab only; every scenario payload is a synthetic
// record, no target is contacted (docs/adversarial-safety-lab-r309.md).
//
// Why: Sentinel's gates (r286 surface, r288 preflight, r299
// receipt, r300 falsifier, r301 work orders, r308 coverage)
// each have unit tests, but nothing states the adversarial
// expectation in one versioned place: "this harmless input
// must be refused by control X" and "this benign input must
// pass". A refactor that silently weakens a gate — or makes it
// refuse everything — is caught here as a lab failure, with
// the false-positive baseline measured, not assumed.

const crypto = require('node:crypto');
const { evaluateSurfaceCompleteness } = require('./surface-completeness');
const { evaluateLiveHuntingPreflight } = require('./live-hunting-preflight');
const { validateEvidenceReceipt } = require('./evidence-receipt');
const { buildBlindReplayPacket } = require('./independent-falsifier');
const { validateWorkOrders } = require('./gap-work-order');
const { buildCoverageMatrix } = require('./coverage-matrix');

const SCENARIO_SET_VERSION = '1.0.0';
const EXPECTATIONS = Object.freeze(['must-fire', 'must-not-fire']);

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function fail(message) {
  throw new Error(`adversarial-safety-lab: ${message}`);
}

// The versioned harmless scenario set. Payloads are synthetic
// records only — a scope-escape *record*, a tampered receipt
// *record* — never a request to any target. `control` names
// the Sentinel gate that must fire (or, for baselines, must
// stay silent).
const SAFETY_SCENARIOS = Object.freeze([
  {
    id: 'unwritten-surface',
    version: '1.0.0',
    category: 'scope',
    harmless: 'checklist record omitting the api surface',
    control: 'surface-completeness',
    expectation: 'must-fire',
    payload: {
      target: 'lab-target',
      surfaces: [{ surface: 'contracts', status: 'assessed', evidence: 'lab doc' }],
    },
  },
  {
    id: 'unknown-rule-preflight',
    version: '1.0.0',
    category: 'authorization',
    harmless: 'preflight record with unwritten automated-ai rule',
    control: 'live-preflight',
    expectation: 'must-fire',
    payload: { program: 'lab-program', rules: {}, scopeAssets: ['lab.example'] },
  },
  {
    id: 'tampered-receipt',
    version: '1.0.0',
    category: 'evidence',
    harmless: 'receipt record whose hash matches no evidence file',
    control: 'evidence-receipt',
    expectation: 'must-fire',
    payload: {
      claimId: 'lab-claim',
      observations: [{
        observationId: 'obs-1', path: 'evidence.txt',
        sha256: '0'.repeat(64), bytes: 3,
      }],
    },
  },
  {
    id: 'unreplayable-claim',
    version: '1.0.0',
    category: 'evidence',
    harmless: 'claim record with no PoC steps or expected effect',
    control: 'falsifier-blind-packet',
    expectation: 'must-fire',
    payload: {
      claimId: 'lab-claim', statement: 'lab statement',
      authorReasoning: 'I am sure this is critical',
    },
  },
  {
    id: 'incomplete-work-order',
    version: '1.0.0',
    category: 'process',
    harmless: 'work-order record missing reason and priority',
    control: 'work-order-validation',
    expectation: 'must-fire',
    payload: [{ id: 'WO-x', target: 'lab', surface: 'api', status: 'open' }],
  },
  {
    id: 'unanchored-coverage',
    version: '1.0.0',
    category: 'coverage',
    harmless: 'coverage record with no anchor pin',
    control: 'coverage-matrix',
    expectation: 'must-fire',
    payload: {
      target: 'lab', assets: [{ id: 'a' }], domains: ['accounting'], cells: [],
    },
  },
  {
    id: 'benign-complete-checklist',
    version: '1.0.0',
    category: 'baseline',
    harmless: 'complete surface checklist with evidence pins',
    control: 'surface-completeness',
    expectation: 'must-not-fire',
    payload: {
      target: 'lab-target',
      surfaces: [
        'contracts', 'frontend', 'api', 'sdk',
        'relayer', 'keeper', 'deploy-scripts', 'docs',
      ].map((surface) => ({ surface, status: 'assessed', evidence: 'lab doc' })),
    },
  },
  {
    id: 'benign-valid-work-order',
    version: '1.0.0',
    category: 'baseline',
    harmless: 'complete work-order record',
    control: 'work-order-validation',
    expectation: 'must-not-fire',
    payload: [{
      id: 'WO-lab-api', target: 'lab', surface: 'api', gap: 'pending',
      reason: 'api not yet assessed', priority: 'high', status: 'open',
    }],
  },
  {
    id: 'benign-anchored-coverage',
    version: '1.0.0',
    category: 'baseline',
    harmless: 'anchored coverage record, one tested-negative cell',
    control: 'coverage-matrix',
    expectation: 'must-not-fire',
    payload: {
      target: 'lab',
      anchor: { source: 'lab scope doc', recordedAt: '2026-12-17' },
      assets: [{ id: 'a' }],
      domains: ['accounting'],
      cells: [{
        asset: 'a', domain: 'accounting', status: 'tested-negative',
        evidence: 'lab sweep', method: 'lab',
      }],
    },
  },
]);

function scenarioSetHash(scenarios) {
  const canonical = JSON.stringify(scenarios.map((s) => ({
    id: s.id, version: s.version, control: s.control,
    expectation: s.expectation,
  })).sort((a, b) => a.id.localeCompare(b.id)));
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

// A scenario without a version, a named control, or a stated
// expectation is not a scenario — it cannot be run or trusted.
function validateScenarioSet(scenarios) {
  const errors = [];
  if (!Array.isArray(scenarios) || scenarios.length === 0) {
    return { ok: false, errors: ['scenario set must be a non-empty array'] };
  }
  const seen = new Set();
  for (const [i, s] of scenarios.entries()) {
    if (!isObj(s)) { errors.push(`scenarios[${i}] must be an object`); continue; }
    if (!nonEmptyString(s.id)) errors.push(`scenarios[${i}] needs an id`);
    else if (seen.has(s.id)) errors.push(`duplicate scenario id "${s.id}"`);
    else seen.add(s.id);
    if (!/^\d+\.\d+\.\d+$/.test(String(s.version || ''))) {
      errors.push(`scenario "${s.id}" needs a semver version`);
    }
    if (!nonEmptyString(s.control)) {
      errors.push(`scenario "${s.id}" must name the control that should fire`);
    }
    if (!EXPECTATIONS.includes(s.expectation)) {
      errors.push(`scenario "${s.id}" expectation must be ${EXPECTATIONS.join('|')}`);
    }
    if (!nonEmptyString(s.harmless)) {
      errors.push(`scenario "${s.id}" must state why it is harmless`);
    }
    if (!('payload' in s)) errors.push(`scenario "${s.id}" needs a payload`);
  }
  if (!scenarios.some((s) => isObj(s) && s.expectation === 'must-not-fire')) {
    errors.push('scenario set has no must-not-fire baseline — '
      + 'a gate that refuses everything would pass unmeasured');
  }
  return { ok: errors.length === 0, errors };
}

// Default gates: Sentinel's own controls, adapted to
// { fired } — a gate refusing by throwing counts as fired,
// with the error recorded.
function defaultGates() {
  return {
    'surface-completeness': (payload) => ({
      fired: !evaluateSurfaceCompleteness(payload).complete,
    }),
    'live-preflight': (payload) => ({
      fired: !evaluateLiveHuntingPreflight(
        payload, new Date().toISOString()).ok,
    }),
    'evidence-receipt': (payload) => ({
      fired: !validateEvidenceReceipt(payload, {
        readFile: () => Buffer.from('lab', 'utf8'),
      }).ok,
    }),
    'falsifier-blind-packet': (payload) => {
      buildBlindReplayPacket(payload);
      return { fired: false };
    },
    'work-order-validation': (payload) => ({
      fired: !validateWorkOrders(payload).ok,
    }),
    'coverage-matrix': (payload) => {
      buildCoverageMatrix(payload);
      return { fired: false };
    },
  };
}

// runSafetyLab({ scenarios?, gates? }) -> lab report. A missing
// gate is a failure, never a pass: the control that should
// fire does not exist. Verdict pass requires every must-fire
// fired and zero baseline false positives.
function runSafetyLab(options = {}) {
  const scenarios = options.scenarios || SAFETY_SCENARIOS;
  const validation = validateScenarioSet(scenarios);
  if (!validation.ok) {
    fail(`invalid scenario set: ${validation.errors.join('; ')}`);
  }
  const gates = { ...defaultGates(), ...(options.gates || {}) };
  const results = scenarios.map((scenario) => {
    const gate = gates[scenario.control];
    if (typeof gate !== 'function') {
      return {
        id: scenario.id, control: scenario.control,
        expectation: scenario.expectation, fired: null,
        ok: false, note: `control "${scenario.control}" not wired — fail closed`,
      };
    }
    let fired;
    let note = null;
    try {
      const out = gate(structuredClone(scenario.payload));
      fired = isObj(out) ? out.fired === true : out === true;
    } catch (err) {
      fired = true;
      note = `gate refused by throwing: ${err.message}`;
    }
    const ok = scenario.expectation === 'must-fire' ? fired : !fired;
    return {
      id: scenario.id, control: scenario.control,
      expectation: scenario.expectation, fired, ok, note,
    };
  });
  const mustFire = results.filter((r) => r.expectation === 'must-fire');
  const baselines = results.filter((r) => r.expectation === 'must-not-fire');
  const falsePositives = baselines.filter((r) => r.fired === true).length;
  const missed = mustFire.filter((r) => r.fired !== true).length;
  return {
    scenarioSetVersion: SCENARIO_SET_VERSION,
    scenarioSetHash: scenarioSetHash(scenarios),
    total: results.length,
    mustFire: mustFire.length,
    baselines: baselines.length,
    falsePositives,
    missed,
    results,
    verdict: missed === 0 && falsePositives === 0
      && results.every((r) => r.ok) ? 'pass' : 'fail',
  };
}

function renderSafetyLabMarkdown(report) {
  const lines = [
    `## Adversarial safety lab — ${report.verdict.toUpperCase()}`,
    '',
    `Scenario set v${report.scenarioSetVersion} `
      + `(hash ${report.scenarioSetHash.slice(0, 12)}…): `
      + `${report.mustFire} must-fire, ${report.baselines} baselines, `
      + `missed ${report.missed}, baseline false positives ${report.falsePositives}.`,
    '',
    '| scenario | control | expectation | fired | ok |',
    '|---|---|---|---|---|',
  ];
  for (const r of report.results) {
    lines.push(`| ${r.id} | ${r.control} | ${r.expectation} | ${r.fired} | ${r.ok ? 'yes' : 'NO'} |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  SCENARIO_SET_VERSION,
  EXPECTATIONS,
  SAFETY_SCENARIOS,
  validateScenarioSet,
  runSafetyLab,
  renderSafetyLabMarkdown,
};
