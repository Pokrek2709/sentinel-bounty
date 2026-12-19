'use strict';
// Feature-flow graph + sibling matrix (round 353): map HOW one
// feature flows — actor -> input -> state -> output/reflection ->
// authorization -> side-effect — on every sibling surface that
// exposes it (web / mobile / api / extension / sdk / contract),
// then diff the siblings stage by stage. Third round of the
// r351-r359 hunter-methodology adoption; principles reimplemented,
// no third-party text, code, or toolchain copied. Builds on r351
// (how a target may be worked) and r352 (what the program consists
// of): r353 is where a feature's guard/state/render behaviour can
// quietly diverge between surfaces.
//
// Pure functions, zero I/O, zero network, no scanner, no live
// target. The operator supplies the flow signatures read from
// source/docs or observed on their own account; this module never
// probes and never grants authorization.
//
// A sibling difference is a HYPOTHESIS, never a finding: a guard
// present on web and absent on api may be enforced upstream, a raw
// reflection on mobile may be rendered inert by the native view, a
// shared state scope may be keyed per tenant downstream. Every
// hypothesis carries finding:false, severity:null, and the next
// check that would settle it. `findings` is always empty here —
// confirmation belongs to the pre-draft gate (r237), not the map.
//
// Fail-closed rules:
//   - unknown scope feature -> context-only, cells counted in the
//     honest denominator as unreachable, no hypotheses generated.
//   - out-of-scope feature -> context-only, excluded from the
//     denominator, no hypotheses generated.
//   - untested / unreachable sibling -> counted unreachable in the
//     denominator even when declared stage signatures exist; a
//     diff against it is a hypothesis that still needs that
//     sibling tested before it means anything.
//   - private duplicate/triage state is always in the denominator
//     and always unreachable (same honesty rule as r351/r352).
// Invalid input throws: unknown field (incl. a caller-supplied
// `finding`/`severity`/`touchAllowed` — nobody self-promotes a
// hypothesis), duplicate feature id or sibling surface, unknown
// surface/stage/enum, a tested/observed sibling missing any of the
// six stages, guard/stateScope/reflection fields on the wrong
// stage, or a non-token signature.

const SURFACE = ['web', 'mobile', 'api', 'extension', 'sdk', 'contract'];
const STAGE = [
  'actor', 'input', 'state', 'output', 'authorization', 'side-effect',
];
const SCOPE = ['in-scope', 'out-of-scope', 'unknown'];
const STATUS = ['tested', 'observed', 'untested', 'unreachable'];
const GUARD = ['present', 'partial', 'absent', 'unknown'];
const STATE_SCOPE = ['own', 'shared', 'global', 'none', 'unknown'];
const REFLECTION = ['encoded', 'raw', 'none', 'unknown'];
const SIGNATURE = /^[a-z0-9][a-z0-9._-]*$/;

function fail(message) {
  throw new Error(`feature-flow-graph: ${message}`);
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

function normalizeStage(raw, field, stage) {
  if (!isPlainObject(raw)) fail(`${field} must be an object`);
  checkNoUnknownFields(raw, field, ['signature', 'guard', 'stateScope', 'reflection']);
  if (typeof raw.signature !== 'string' || !SIGNATURE.test(raw.signature)) {
    fail(`${field}.signature must be a lowercase token (a-z0-9._-)`);
  }
  const out = { signature: raw.signature };
  // The three diff-critical attributes each live on exactly one
  // stage; putting one elsewhere is a mapping error, not data.
  const placement = [
    ['guard', 'authorization', GUARD],
    ['stateScope', 'state', STATE_SCOPE],
    ['reflection', 'output', REFLECTION],
  ];
  for (const [key, home, allowed] of placement) {
    if (raw[key] === undefined) continue;
    if (stage !== home) {
      fail(`${field}.${key} belongs on the ${home} stage, not ${stage}`);
    }
    out[key] = checkEnum(raw[key], `${field}.${key}`, allowed);
  }
  return out;
}

function normalizeSibling(raw, field) {
  if (!isPlainObject(raw)) fail(`${field} must be an object`);
  checkNoUnknownFields(raw, field, ['surface', 'status', 'stages']);
  const surface = checkEnum(raw.surface, `${field}.surface`, SURFACE);
  const status = checkEnum(raw.status ?? 'untested', `${field}.status`, STATUS);
  const rawStages = raw.stages === undefined ? {} : raw.stages;
  if (!isPlainObject(rawStages)) fail(`${field}.stages must be an object`);
  checkNoUnknownFields(rawStages, `${field}.stages`, STAGE);
  const stages = {};
  for (const stage of STAGE) {
    if (rawStages[stage] !== undefined) {
      stages[stage] = normalizeStage(rawStages[stage], `${field}.stages.${stage}`, stage);
    }
  }
  // A sibling claimed tested or observed (source/docs read) must
  // map the whole flow; a partial map claimed as coverage is how
  // a missing authorization stage hides. Untested/unreachable
  // siblings may declare partial signatures from docs — they stay
  // unreachable in the denominator regardless.
  if (status === 'tested' || status === 'observed') {
    const missing = STAGE.filter((s) => stages[s] === undefined);
    if (missing.length > 0) {
      fail(`${field} is ${status} but missing stage(s): ${missing.join(', ')}`);
    }
  }
  return { surface, status, stages };
}

function normalize(input) {
  if (!isPlainObject(input)) fail('input must be an object');
  checkNoUnknownFields(input, 'input', ['name', 'features']);
  if (typeof input.name !== 'string' || input.name.trim() === '') {
    fail('name must be a non-empty string');
  }
  if (!Array.isArray(input.features) || input.features.length === 0) {
    fail('features must be a non-empty array');
  }
  const seen = new Set();
  const features = input.features.map((f, i) => {
    const field = `features[${i}]`;
    if (!isPlainObject(f)) fail(`${field} must be an object`);
    checkNoUnknownFields(f, field, ['id', 'label', 'scope', 'siblings']);
    if (typeof f.id !== 'string' || !SIGNATURE.test(f.id)) {
      fail(`${field}.id must be a lowercase token (a-z0-9._-)`);
    }
    if (seen.has(f.id)) fail(`duplicate feature id '${f.id}'`);
    seen.add(f.id);
    if (f.label !== undefined && typeof f.label !== 'string') {
      fail(`${field}.label must be a string`);
    }
    if (!Array.isArray(f.siblings) || f.siblings.length === 0) {
      fail(`${field}.siblings must be a non-empty array`);
    }
    const surfaces = new Set();
    const siblings = f.siblings.map((s, j) => {
      const sib = normalizeSibling(s, `${field}.siblings[${j}]`);
      if (surfaces.has(sib.surface)) {
        fail(`${field} has duplicate sibling surface '${sib.surface}'`);
      }
      surfaces.add(sib.surface);
      return sib;
    });
    return {
      id: f.id,
      ...(f.label !== undefined ? { label: f.label } : {}),
      scope: checkEnum(f.scope ?? 'unknown', `${field}.scope`, SCOPE),
      siblings,
    };
  });
  return { name: input.name, features };
}

// Which attribute of a stage drives the hypothesis kind. A guard
// difference is the authorization question, a stateScope difference
// is the state question, a reflection difference is the render
// question; a bare signature difference elsewhere is a flow diff.
function diffKind(stage, attr) {
  if (stage === 'authorization' && attr === 'guard') return 'guard-difference';
  if (stage === 'state' && attr === 'stateScope') return 'state-difference';
  if (stage === 'output' && attr === 'reflection') return 'render-difference';
  return 'flow-difference';
}

function diffPriority(kind, a, b) {
  // Triage order only — explicitly not a severity claim.
  const pair = [a, b].sort().join('/');
  if (kind === 'guard-difference' && pair === 'absent/present') return 'high';
  if (kind === 'render-difference' && pair === 'encoded/raw') return 'high';
  if (kind === 'guard-difference' || kind === 'render-difference') return 'medium';
  if (kind === 'state-difference' && /global|shared/.test(pair)) return 'medium';
  return 'low';
}

const NEXT_CHECK = {
  'guard-difference':
    'verify on own accounts whether the weaker-guard sibling enforces the same check upstream/downstream; difference alone is not a finding',
  'state-difference':
    'verify whether the wider state scope is keyed/isolated per owner downstream; difference alone is not a finding',
  'render-difference':
    'verify whether the raw-reflecting sibling renders the value inert in its own view layer; difference alone is not a finding',
  'flow-difference':
    'read both sibling flows end to end and confirm the signature difference is behavioural, not naming; difference alone is not a finding',
  'uniform-guard-absent':
    'verify the feature is intended public on every sibling; uniform absence may be design, not a finding',
  'uniform-reflection-raw':
    'verify every sibling renders the reflected value inert; uniform raw reflection may be design, not a finding',
};

function hypothesesFor(feature, nextId) {
  const out = [];
  const push = (h) => {
    out.push({
      id: `H${nextId.value}`,
      featureId: feature.id,
      status: 'hypothesis',
      finding: false,
      severity: null,
      nextCheck: NEXT_CHECK[h.kind],
      ...h,
    });
    nextId.value += 1;
  };
  const sibs = feature.siblings;
  for (let i = 0; i < sibs.length; i += 1) {
    for (let j = i + 1; j < sibs.length; j += 1) {
      const a = sibs[i];
      const b = sibs[j];
      for (const stage of STAGE) {
        const sa = a.stages[stage];
        const sb = b.stages[stage];
        if (!sa || !sb) continue;
        for (const attr of ['signature', 'guard', 'stateScope', 'reflection']) {
          const va = sa[attr];
          const vb = sb[attr];
          if (va === undefined || vb === undefined || va === vb) continue;
          // An unknown attribute settles nothing either way.
          if (va === 'unknown' || vb === 'unknown') continue;
          const kind = diffKind(stage, attr);
          push({
            kind,
            stage,
            attribute: attr,
            surfaces: [a.surface, b.surface],
            values: { [a.surface]: va, [b.surface]: vb },
            siblingStatus: { [a.surface]: a.status, [b.surface]: b.status },
            priority: diffPriority(kind, va, vb),
            needsSiblingTested: [a, b]
              .filter((s) => s.status === 'untested' || s.status === 'unreachable')
              .map((s) => s.surface),
          });
        }
      }
    }
  }
  // Uniform risk shapes are hypotheses too: no sibling disagrees,
  // so the question is whether the shape is intended at all.
  const mapped = sibs.filter((s) => s.stages.authorization);
  if (mapped.length > 0
      && mapped.every((s) => s.stages.authorization.guard === 'absent')) {
    push({
      kind: 'uniform-guard-absent', stage: 'authorization', attribute: 'guard',
      surfaces: mapped.map((s) => s.surface),
      values: Object.fromEntries(mapped.map((s) => [s.surface, 'absent'])),
      siblingStatus: Object.fromEntries(mapped.map((s) => [s.surface, s.status])),
      priority: 'medium',
      needsSiblingTested: mapped
        .filter((s) => s.status === 'untested' || s.status === 'unreachable')
        .map((s) => s.surface),
    });
  }
  const reflected = sibs.filter((s) => s.stages.output);
  if (reflected.length > 0
      && reflected.every((s) => s.stages.output.reflection === 'raw')) {
    push({
      kind: 'uniform-reflection-raw', stage: 'output', attribute: 'reflection',
      surfaces: reflected.map((s) => s.surface),
      values: Object.fromEntries(reflected.map((s) => [s.surface, 'raw'])),
      siblingStatus: Object.fromEntries(reflected.map((s) => [s.surface, s.status])),
      priority: 'medium',
      needsSiblingTested: reflected
        .filter((s) => s.status === 'untested' || s.status === 'unreachable')
        .map((s) => s.surface),
    });
  }
  return out;
}

function buildFeatureFlowGraph(input) {
  const c = normalize(input);

  const nodes = [];
  const edges = [];
  const features = [];
  const hypotheses = [];
  const warnings = [];
  const gaps = [];
  const nextId = { value: 1 };

  let inScopeCells = 0;
  let unknownScopeCells = 0;
  let contextOnlyCells = 0;
  let testedCells = 0;
  let observedCells = 0;
  let untestedCells = 0;

  for (const feature of c.features) {
    const contextOnly = feature.scope !== 'in-scope';
    nodes.push({
      id: feature.id, kind: 'feature', scope: feature.scope,
      touchAllowed: false,
      class: contextOnly ? 'context-only' : 'mapped',
    });
    if (feature.scope === 'unknown') {
      gaps.push(`verify scope of feature '${feature.id}' on the official scope page before any contact`);
    }
    if (feature.scope === 'in-scope' && feature.siblings.length === 1) {
      warnings.push(
        `feature '${feature.id}' has a single sibling (${feature.siblings[0].surface}): no sibling comparison possible`);
    }
    const declared = new Set(feature.siblings.map((s) => s.surface));
    const undeclared = SURFACE.filter((s) => !declared.has(s));
    if (feature.scope === 'in-scope' && undeclared.length > 0) {
      gaps.push(
        `feature '${feature.id}': sibling surface(s) not declared (${undeclared.join(', ')}): confirm the feature does not exist there`);
    }

    const siblings = feature.siblings.map((sib) => {
      // Denominator accounting: untested/unreachable siblings are
      // unreachable however complete their declared signatures are.
      if (feature.scope === 'out-of-scope') contextOnlyCells += 1;
      else if (feature.scope === 'unknown') unknownScopeCells += 1;
      else {
        inScopeCells += 1;
        if (sib.status === 'tested') testedCells += 1;
        else if (sib.status === 'observed') observedCells += 1;
        else untestedCells += 1;
      }
      if (feature.scope === 'in-scope'
          && (sib.status === 'untested' || sib.status === 'unreachable')) {
        gaps.push(
          `feature '${feature.id}' sibling '${sib.surface}' is ${sib.status}: counted unreachable until tested`);
      }
      // Flow chain nodes/edges: actor -> ... -> side-effect.
      let prev = feature.id;
      for (const stage of STAGE) {
        const nodeId = `${feature.id}:${sib.surface}:${stage}`;
        nodes.push({
          id: nodeId, kind: 'stage', featureId: feature.id,
          surface: sib.surface, stage, status: sib.status,
          mapped: sib.stages[stage] !== undefined,
          ...(sib.stages[stage] || {}),
        });
        edges.push({
          from: prev, to: nodeId,
          kind: prev === feature.id ? 'contains' : 'flow',
        });
        prev = nodeId;
      }
      return {
        surface: sib.surface,
        status: sib.status,
        reachable: feature.scope === 'in-scope' && sib.status === 'tested',
        stages: sib.stages,
      };
    });

    // Sibling-stage edges link the same stage across surfaces —
    // the matrix rows the diff runs over.
    for (let i = 0; i < feature.siblings.length; i += 1) {
      for (let j = i + 1; j < feature.siblings.length; j += 1) {
        for (const stage of STAGE) {
          edges.push({
            from: `${feature.id}:${feature.siblings[i].surface}:${stage}`,
            to: `${feature.id}:${feature.siblings[j].surface}:${stage}`,
            kind: 'sibling-stage',
          });
        }
      }
    }

    // Hypotheses only for in-scope features; unknown/out-of-scope
    // flows are context, and diffing them would launder scope.
    const featureHypotheses = feature.scope === 'in-scope'
      ? hypothesesFor(feature, nextId)
      : [];
    hypotheses.push(...featureHypotheses);

    features.push({
      id: feature.id,
      ...(feature.label !== undefined ? { label: feature.label } : {}),
      scope: feature.scope,
      class: contextOnly ? 'context-only' : 'mapped',
      touchAllowed: false,
      siblings,
      hypothesisIds: featureHypotheses.map((h) => h.id),
    });
  }

  const byKind = {};
  const byPriority = {};
  for (const h of hypotheses) {
    byKind[h.kind] = (byKind[h.kind] || 0) + 1;
    byPriority[h.priority] = (byPriority[h.priority] || 0) + 1;
  }

  // Honest denominator: in-scope sibling cells + unknown-scope
  // cells + the always-unreachable private-duplicates group.
  // Only a tested in-scope cell counts as reached; observed is
  // mapped-not-tested, untested/unreachable stays unreachable.
  const denominator = {
    features: features.length,
    cells: inScopeCells + unknownScopeCells + contextOnlyCells,
    inScopeCells,
    unknownScopeCells,
    contextOnlyCells,
    testedCells,
    observedCells,
    untestedCells,
    privateDuplicates: {
      id: 'private-duplicates', status: 'unreachable',
      reason: 'private duplicate/triage status cannot be checked before submit',
    },
    honestTotal: inScopeCells + unknownScopeCells + 1,
    honestTested: testedCells,
    honestUntestedOrUnreachable:
      observedCells + untestedCells + unknownScopeCells + 1,
  };

  return {
    name: c.name,
    stages: [...STAGE],
    surfaces: [...SURFACE],
    features,
    graph: { nodes, edges },
    hypotheses,
    // The map never confirms anything. Confirmation is the
    // pre-draft gate's job (r237) after a hypothesis is checked.
    findings: [],
    summary: {
      hypotheses: hypotheses.length,
      byKind,
      byPriority,
      findings: 0,
    },
    denominator,
    warnings,
    gaps,
  };
}

module.exports = { buildFeatureFlowGraph };
