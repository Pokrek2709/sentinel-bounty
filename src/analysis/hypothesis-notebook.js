'use strict';
// Hypothesis notebook + target memory (round 354): the persistent
// record of unproven candidates and what is known about a target,
// so a later round starts from evidence instead of re-deriving it.
// Fourth round of the r351-r359 hunter-methodology adoption;
// principles reimplemented, no third-party text, code, or
// toolchain copied. Builds on r351 (how a target may be worked),
// r352 (what the program consists of), and r353 (how a feature
// flows per sibling): r354 is where the hypotheses those rounds
// produce are kept, with what was already tried against them.
//
// Pure functions, zero I/O, zero network, no scanner, no live
// target. The operator supplies the notebook JSON read from their
// own prior rounds; persistence is the file the operator keeps —
// this module validates, normalizes, merges append-only, and
// decides what a real change reopens. It never probes and never
// grants authorization.
//
// Every entry is a HYPOTHESIS, never a finding: observation,
// hypothesis, tried (with outcomes), falsifier (what would kill
// it), reopenWhen (the real change that would justify looking
// again), and status. `findings` is always empty and every entry
// carries finding:false / severity:null — even a `confirmed`
// entry, which is only a record that the pre-draft gate (r237) +
// evidence receipt (r299) + blind falsifier replay (r300) already
// passed elsewhere; the notebook itself confirms and submits
// nothing.
//
// Fail-closed rules:
//   - duplicate entry id, duplicate memory id, unknown
//     status/enum/field (incl. a caller-supplied
//     finding/severity/touchAllowed — nobody self-promotes),
//     empty observation/hypothesis/falsifier: throw.
//   - `confirmed` without all three gate records passed: throw.
//     A confirmed claim is a gate outcome, not a notebook opinion.
//   - `falsified` without a refuting attempt, or an open/parked
//     entry that already has one: throw (status must match the
//     tried evidence).
//   - `duplicate` without duplicateOf naming another entry, or
//     duplicateOf on a non-duplicate: throw.
//   - `parked`/`falsified`/`duplicate` without reopenWhen: throw —
//     a closed candidate with no stated reopen condition is how
//     real changes get missed.
//   - merge is append-only: entries/memory may be added, never
//     silently dropped; observation/hypothesis/falsifier are
//     immutable; tried history is a preserved prefix; status
//     transitions follow the allowed map, and a falsified entry
//     reopens only when a matching real change is declared.
//   - reaudit is triggered by a real change (patch / feature /
//     scope / deployment / dependency), never by re-sweeping an
//     unchanged surface: `resweep`, `docs-only`, and `no-change`
//     changes are recorded and explicitly trigger nothing.
//   - private duplicate/triage state is always in the denominator
//     and always unreachable (same honesty rule as r351-r353).

const STATUS = [
  'open', 'parked', 'falsified', 'duplicate',
  'source-proven-runtime-unconfirmed', 'confirmed',
];
const OUTCOME = ['inconclusive', 'supports', 'refutes', 'blocked'];
const CHANGE_KIND = [
  'patch', 'feature', 'scope', 'deployment', 'dependency',
  'docs-only', 'no-change', 'resweep',
];
const REAL_CHANGE = ['patch', 'feature', 'scope', 'deployment', 'dependency'];
const FEATURE_STATUS = ['touched', 'untouched'];
const TOKEN = /^[a-z0-9][a-z0-9._-]*$/;
const CONDITION = /^[a-z0-9][a-z0-9._:-]*$/;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
// Status transitions allowed across a merge. `duplicate` and
// `confirmed` are terminal records; `falsified` may reopen to
// `open` only with a matching real change (checked in merge).
const TRANSITIONS = {
  open: STATUS,
  parked: ['open', 'parked', 'falsified', 'duplicate',
    'source-proven-runtime-unconfirmed', 'confirmed'],
  falsified: ['falsified', 'open'],
  duplicate: ['duplicate'],
  'source-proven-runtime-unconfirmed': [
    'source-proven-runtime-unconfirmed', 'open', 'parked',
    'falsified', 'duplicate', 'confirmed'],
  confirmed: ['confirmed'],
};

function fail(message) {
  throw new Error(`hypothesis-notebook: ${message}`);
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

function checkToken(value, field) {
  if (typeof value !== 'string' || !TOKEN.test(value)) {
    fail(`${field} must be a lowercase token (a-z0-9._-)`);
  }
  return value;
}

function checkText(value, field) {
  if (typeof value !== 'string' || value.trim() === '') {
    fail(`${field} must be a non-empty string`);
  }
  return value;
}

function checkStringList(value, field, pattern) {
  if (!Array.isArray(value)) fail(`${field} must be an array`);
  const seen = new Set();
  for (const item of value) {
    if (typeof item !== 'string' || !pattern.test(item)) {
      fail(`${field} entries must match ${pattern}`);
    }
    if (seen.has(item)) fail(`${field} has duplicate '${item}'`);
    seen.add(item);
  }
  return [...value];
}

function normalizeGate(raw, field) {
  if (raw === undefined) return undefined;
  if (!isPlainObject(raw)) fail(`${field} must be an object`);
  checkNoUnknownFields(raw, field,
    ['preDraftGate', 'evidenceReceipt', 'falsifierReplay']);
  const gate = {};
  for (const key of ['preDraftGate', 'falsifierReplay']) {
    if (raw[key] !== undefined) {
      gate[key] = checkEnum(raw[key], `${field}.${key}`,
        ['passed', 'failed', 'not-run']);
    }
  }
  if (raw.evidenceReceipt !== undefined) {
    gate.evidenceReceipt = checkToken(raw.evidenceReceipt,
      `${field}.evidenceReceipt`);
  }
  return gate;
}

function normalizeEntry(raw, field) {
  if (!isPlainObject(raw)) fail(`${field} must be an object`);
  checkNoUnknownFields(raw, field, [
    'id', 'surface', 'observation', 'hypothesis', 'tried',
    'falsifier', 'reopenWhen', 'status', 'duplicateOf', 'gate',
  ]);
  const id = checkToken(raw.id, `${field}.id`);
  const status = checkEnum(raw.status ?? 'open', `${field}.status`, STATUS);
  const triedRaw = raw.tried === undefined ? [] : raw.tried;
  if (!Array.isArray(triedRaw)) fail(`${field}.tried must be an array`);
  const tried = triedRaw.map((t, i) => {
    const tf = `${field}.tried[${i}]`;
    if (!isPlainObject(t)) fail(`${tf} must be an object`);
    checkNoUnknownFields(t, tf, ['action', 'outcome', 'note']);
    const out = {
      action: checkText(t.action, `${tf}.action`),
      outcome: checkEnum(t.outcome, `${tf}.outcome`, OUTCOME),
    };
    if (t.note !== undefined) out.note = checkText(t.note, `${tf}.note`);
    return out;
  });
  const reopenWhen = raw.reopenWhen === undefined
    ? [] : checkStringList(raw.reopenWhen, `${field}.reopenWhen`, CONDITION);
  const gate = normalizeGate(raw.gate, `${field}.gate`);

  // Status must match the tried evidence — fail-closed both ways.
  const hasRefutes = tried.some((t) => t.outcome === 'refutes');
  const hasSupports = tried.some((t) => t.outcome === 'supports');
  // The latest attempt decides: a refuted entry reopened after a
  // real change keeps its refuting attempt in history, followed by
  // newer attempts — that is the persistent record working. What
  // is forbidden is a status the newest evidence contradicts.
  const lastOutcome = tried.length ? tried[tried.length - 1].outcome : null;
  if (status === 'falsified' && !hasRefutes) {
    fail(`${field} is falsified but no tried attempt refutes it`);
  }
  if (status === 'falsified' && lastOutcome !== 'refutes') {
    fail(`${field} is falsified but its latest tried attempt is `
      + `${lastOutcome} — reopen it or record the refuting attempt last`);
  }
  if ((status === 'open' || status === 'parked')
      && lastOutcome === 'refutes') {
    fail(`${field} is ${status} but its latest tried attempt already `
      + 'refutes it — mark it falsified, do not keep hunting a dead '
      + 'hypothesis');
  }
  if (['parked', 'falsified', 'duplicate'].includes(status)
      && reopenWhen.length === 0) {
    fail(`${field} is ${status} but declares no reopenWhen condition`);
  }
  if (status === 'duplicate') {
    if (raw.duplicateOf === undefined) {
      fail(`${field} is duplicate but names no duplicateOf entry`);
    }
    checkToken(raw.duplicateOf, `${field}.duplicateOf`);
    if (raw.duplicateOf === id) fail(`${field} cannot duplicate itself`);
  } else if (raw.duplicateOf !== undefined) {
    fail(`${field}.duplicateOf only belongs on a duplicate entry`);
  }
  if (status === 'source-proven-runtime-unconfirmed' && !hasSupports) {
    fail(`${field} is source-proven but no tried attempt supports it`);
  }
  if (status === 'confirmed') {
    // A confirmed claim is a gate outcome (r237 + r299 + r300),
    // never a notebook opinion. All three records, all passed.
    if (!gate || gate.preDraftGate !== 'passed'
        || gate.falsifierReplay !== 'passed' || !gate.evidenceReceipt) {
      fail(`${field} claims confirmed without the full gate `
        + '(preDraftGate passed + evidenceReceipt + falsifierReplay passed)');
    }
    if (!hasSupports) {
      fail(`${field} claims confirmed but no tried attempt supports it`);
    }
  }

  const entry = {
    id,
    observation: checkText(raw.observation, `${field}.observation`),
    hypothesis: checkText(raw.hypothesis, `${field}.hypothesis`),
    tried,
    falsifier: checkText(raw.falsifier, `${field}.falsifier`),
    reopenWhen,
    status,
    // A notebook entry is never a finding, whatever its status.
    finding: false,
    severity: null,
  };
  if (raw.surface !== undefined) {
    entry.surface = checkToken(raw.surface, `${field}.surface`);
  }
  if (raw.duplicateOf !== undefined) entry.duplicateOf = raw.duplicateOf;
  if (gate !== undefined) entry.gate = gate;
  return entry;
}

function normalizeMemory(raw) {
  const memory = { patches: [], features: [], untouchedSurfaces: [], teamPatterns: [] };
  if (raw === undefined) return memory;
  if (!isPlainObject(raw)) fail('memory must be an object');
  checkNoUnknownFields(raw, 'memory',
    ['patches', 'features', 'untouchedSurfaces', 'teamPatterns']);

  const seen = { patches: new Set(), features: new Set(), teamPatterns: new Set() };
  const list = (value, field) => {
    if (value === undefined) return [];
    if (!Array.isArray(value)) fail(`${field} must be an array`);
    return value;
  };
  memory.patches = list(raw.patches, 'memory.patches').map((p, i) => {
    const f = `memory.patches[${i}]`;
    if (!isPlainObject(p)) fail(`${f} must be an object`);
    checkNoUnknownFields(p, f, ['id', 'summary', 'surfaces', 'landedAt']);
    const id = checkToken(p.id, `${f}.id`);
    if (seen.patches.has(id)) fail(`memory.patches has duplicate id '${id}'`);
    seen.patches.add(id);
    const out = { id, summary: checkText(p.summary, `${f}.summary`) };
    out.surfaces = p.surfaces === undefined
      ? [] : checkStringList(p.surfaces, `${f}.surfaces`, TOKEN);
    if (p.landedAt !== undefined) {
      if (typeof p.landedAt !== 'string' || !DATE.test(p.landedAt)) {
        fail(`${f}.landedAt must be YYYY-MM-DD`);
      }
      out.landedAt = p.landedAt;
    }
    return out;
  });
  memory.features = list(raw.features, 'memory.features').map((p, i) => {
    const f = `memory.features[${i}]`;
    if (!isPlainObject(p)) fail(`${f} must be an object`);
    checkNoUnknownFields(p, f, ['id', 'surface', 'status']);
    const id = checkToken(p.id, `${f}.id`);
    if (seen.features.has(id)) fail(`memory.features has duplicate id '${id}'`);
    seen.features.add(id);
    return {
      id,
      surface: checkToken(p.surface, `${f}.surface`),
      status: checkEnum(p.status ?? 'untouched', `${f}.status`, FEATURE_STATUS),
    };
  });
  memory.untouchedSurfaces = raw.untouchedSurfaces === undefined
    ? [] : checkStringList(raw.untouchedSurfaces, 'memory.untouchedSurfaces', TOKEN);
  memory.teamPatterns = list(raw.teamPatterns, 'memory.teamPatterns').map((p, i) => {
    const f = `memory.teamPatterns[${i}]`;
    if (!isPlainObject(p)) fail(`${f} must be an object`);
    checkNoUnknownFields(p, f, ['id', 'pattern', 'watchFor']);
    const id = checkToken(p.id, `${f}.id`);
    if (seen.teamPatterns.has(id)) {
      fail(`memory.teamPatterns has duplicate id '${id}'`);
    }
    seen.teamPatterns.add(id);
    return {
      id,
      pattern: checkText(p.pattern, `${f}.pattern`),
      watchFor: checkText(p.watchFor, `${f}.watchFor`),
    };
  });
  return memory;
}

function normalizeChanges(raw, entryIds) {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) fail('changes must be an array');
  const seen = new Set();
  return raw.map((c, i) => {
    const f = `changes[${i}]`;
    if (!isPlainObject(c)) fail(`${f} must be an object`);
    checkNoUnknownFields(c, f,
      ['id', 'kind', 'summary', 'affectsEntries', 'affectsSurfaces']);
    const id = checkToken(c.id, `${f}.id`);
    if (seen.has(id)) fail(`changes has duplicate id '${id}'`);
    seen.add(id);
    const affectsEntries = c.affectsEntries === undefined
      ? [] : checkStringList(c.affectsEntries, `${f}.affectsEntries`, TOKEN);
    for (const entryId of affectsEntries) {
      if (!entryIds.has(entryId)) {
        fail(`${f}.affectsEntries names unknown entry '${entryId}'`);
      }
    }
    return {
      id,
      kind: checkEnum(c.kind, `${f}.kind`, CHANGE_KIND),
      summary: checkText(c.summary, `${f}.summary`),
      affectsEntries,
      affectsSurfaces: c.affectsSurfaces === undefined
        ? [] : checkStringList(c.affectsSurfaces, `${f}.affectsSurfaces`, TOKEN),
    };
  });
}

// Does a real change match an entry's reopen condition? Conditions
// are tokens: a change kind ('patch'), a specific change
// ('patch:<change-id>'), or a surface ('surface:<surface>').
function changeMatchesEntry(change, entry) {
  if (!REAL_CHANGE.includes(change.kind)) return false;
  if (change.affectsEntries.includes(entry.id)) return true;
  if (entry.surface && change.affectsSurfaces.includes(entry.surface)
      && entry.reopenWhen.some((cond) => cond === change.kind
        || cond === `${change.kind}:${change.id}`
        || cond === `surface:${entry.surface}`)) return true;
  return entry.reopenWhen.some((cond) => cond === change.kind
    || cond === `${change.kind}:${change.id}`);
}

function buildHypothesisNotebook(input) {
  if (!isPlainObject(input)) fail('input must be an object');
  checkNoUnknownFields(input, 'input',
    ['target', 'asOf', 'entries', 'memory', 'changes']);
  const target = checkToken(input.target, 'target');
  if (input.asOf !== undefined
      && (typeof input.asOf !== 'string' || !DATE.test(input.asOf))) {
    fail('asOf must be YYYY-MM-DD');
  }
  if (!Array.isArray(input.entries)) fail('entries must be an array');
  const entries = input.entries.map((e, i) => normalizeEntry(e, `entries[${i}]`));
  const entryIds = new Set();
  for (const entry of entries) {
    if (entryIds.has(entry.id)) fail(`duplicate entry id '${entry.id}'`);
    entryIds.add(entry.id);
  }
  for (const entry of entries) {
    if (entry.duplicateOf && !entryIds.has(entry.duplicateOf)) {
      fail(`entry '${entry.id}' duplicateOf names unknown entry `
        + `'${entry.duplicateOf}'`);
    }
  }
  const memory = normalizeMemory(input.memory);
  const changes = normalizeChanges(input.changes, entryIds);

  const warnings = [];
  const touchedSurfaces = new Set(memory.features
    .filter((f) => f.status === 'touched').map((f) => f.surface));
  for (const surface of memory.untouchedSurfaces) {
    if (touchedSurfaces.has(surface)) {
      warnings.push(`surface '${surface}' is listed untouched but a `
        + 'touched feature sits on it — memory may be stale');
    }
  }
  for (const entry of entries) {
    if (entry.status === 'open' && entry.tried.length === 0) {
      warnings.push(`entry '${entry.id}' is open with nothing tried yet`);
    }
  }

  // Reaudit triggers: real change only. A re-sweep of an unchanged
  // surface is recorded and explicitly triggers nothing — it is
  // how rounds burn themselves re-proving the same negative.
  const reaudit = changes.map((change) => {
    const real = REAL_CHANGE.includes(change.kind);
    const reopenCandidates = real
      ? entries
        .filter((e) => ['parked', 'falsified', 'duplicate'].includes(e.status)
          && changeMatchesEntry(change, e))
        .map((e) => ({
          entryId: e.id,
          fromStatus: e.status,
          finding: false,
          nextCheck: `re-check '${e.id}' against its falsifier after `
            + `${change.kind} '${change.id}'; status changes only on `
            + 'new tried evidence, never on the change alone',
        }))
      : [];
    const untouchedHits = real
      ? change.affectsSurfaces.filter((s) => memory.untouchedSurfaces.includes(s))
      : [];
    return {
      changeId: change.id,
      kind: change.kind,
      realChange: real,
      reauditTriggered: real
        && (reopenCandidates.length > 0 || untouchedHits.length > 0
          || change.affectsEntries.length > 0),
      reopenCandidates,
      untouchedSurfacesHit: untouchedHits,
      reason: real
        ? 'real change — reaudit only the entries/surfaces it touches'
        : `${change.kind} is not a real change — re-sweeping an `
          + 'unchanged surface is not a reaudit and reopens nothing',
    };
  });

  const byStatus = {};
  for (const status of STATUS) byStatus[status] = 0;
  for (const entry of entries) byStatus[entry.status] += 1;
  const unproven = byStatus.open + byStatus.parked
    + byStatus['source-proven-runtime-unconfirmed'];

  return {
    target,
    ...(input.asOf ? { asOf: input.asOf } : {}),
    entries,
    memory,
    changes,
    reaudit,
    // The notebook never confirms or submits anything; even a
    // gate-passed `confirmed` entry is a record, not a finding.
    findings: [],
    summary: {
      entries: entries.length,
      byStatus,
      unproven,
      findings: 0,
      reauditTriggers: reaudit.filter((r) => r.reauditTriggered).length,
      reopenCandidates: reaudit
        .reduce((n, r) => n + r.reopenCandidates.length, 0),
      untouchedSurfaces: memory.untouchedSurfaces.length,
      teamPatterns: memory.teamPatterns.length,
    },
    denominator: {
      entries: entries.length,
      unproven,
      settled: entries.length - unproven,
      privateDuplicates: { group: 'private-duplicates', status: 'unreachable' },
      honestTotal: entries.length + 1,
      honestSettled: entries.length - unproven,
      honestUnprovenOrUnreachable: unproven + 1,
    },
    warnings,
  };
}

// Append-only merge of two notebook revisions (raw inputs). The
// persistent record may grow and statuses may move along the
// allowed map; history is never rewritten or silently dropped.
function mergeHypothesisNotebook(previousInput, nextInput) {
  const previous = buildHypothesisNotebook(previousInput);
  const next = buildHypothesisNotebook(nextInput);
  if (previous.target !== next.target) {
    fail(`cannot merge notebooks for different targets `
      + `('${previous.target}' vs '${next.target}')`);
  }
  const prevById = new Map(previous.entries.map((e) => [e.id, e]));
  const nextById = new Map(next.entries.map((e) => [e.id, e]));
  for (const id of prevById.keys()) {
    if (!nextById.has(id)) {
      fail(`entry '${id}' disappeared in the merge — the notebook is `
        + 'append-only; park/falsify/duplicate it instead of deleting');
    }
  }
  const transitions = [];
  for (const [id, prev] of prevById) {
    const cur = nextById.get(id);
    for (const key of ['observation', 'hypothesis', 'falsifier']) {
      if (prev[key] !== cur[key]) {
        fail(`entry '${id}' ${key} was rewritten — history is immutable; `
          + 'add a new entry instead');
      }
    }
    const prefix = prev.tried.every((t, i) => cur.tried[i]
      && cur.tried[i].action === t.action
      && cur.tried[i].outcome === t.outcome);
    if (!prefix) {
      fail(`entry '${id}' tried history is not preserved as a prefix — `
        + 'attempts are append-only');
    }
    if (!TRANSITIONS[prev.status].includes(cur.status)) {
      fail(`entry '${id}' status transition ${prev.status} -> `
        + `${cur.status} is not allowed`);
    }
    if (prev.status === 'falsified' && cur.status === 'open') {
      const reopened = next.changes.some((c) => changeMatchesEntry(c, prev));
      if (!reopened) {
        fail(`entry '${id}' reopens from falsified without a matching `
          + 'real change — a re-sweep is not a reason');
      }
    }
    if (prev.status !== cur.status) {
      transitions.push({ entryId: id, from: prev.status, to: cur.status });
    }
  }
  for (const kind of ['patches', 'features', 'teamPatterns']) {
    const nextIds = new Set(next.memory[kind].map((m) => m.id));
    for (const item of previous.memory[kind]) {
      if (!nextIds.has(item.id)) {
        fail(`memory.${kind} '${item.id}' disappeared in the merge — `
          + 'target memory is append-only');
      }
    }
  }
  return {
    ...next,
    merge: {
      addedEntries: [...nextById.keys()].filter((id) => !prevById.has(id)),
      transitions,
    },
  };
}

module.exports = { buildHypothesisNotebook, mergeHypothesisNotebook };
