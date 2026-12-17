'use strict';
// Team-pattern ledger (round 287): "tim ini ceroboh di mana?"
// Experienced hunters carry a memory of the team behind the
// program: where its audits were shallow, which bug classes
// already escaped once, which areas are sloppy, and where the
// live configuration contradicts the documented claim. Ours
// lived in round docs and prose memory, so a later round had to
// rediscover it — or didn't. This ledger makes it a record the
// next round reads before recon, per program:
//
//   shallow-audit      audit dangkal — a prior audit (theirs or
//                      ours) covered the area thinly, so thin
//                      coverage itself is the pattern to re-check
//                      (Exponent r234: audit PDFs listed, unread;
//                      Certora L-02 had covered the exact lines).
//   escaped-bug-class  kelas bug yang pernah lolos — a bug class
//                      that shipped past review once tends to
//                      ship again in a sibling function
//                      (Chainlink F1/F2 missing code check,
//                      F3/F4 oracle edge inputs).
//   sloppy-area        area ceroboh — a surface/component where
//                      findings cluster (Maxy SDK: 5 of the 12
//                      submitted reports, r230).
//   config-vs-claim    konfigurasi vs klaim — live configuration
//                      contradicting the documented claim (Maxy
//                      governance: documented 48h timelock +
//                      multisig vs delay 0 and Safe 1-of-1).
//
// Format: { schema_version: 1, entries: [...] }. Each entry pins
// program, pattern_kind, bug_class, area, observation (what
// happened), check (what the next round must examine — a pattern
// without a check is trivia), evidence (round doc / report pin —
// a pattern without evidence is rumor), confidence
// (confirmed|observed|inferred), impact, occurrences.
//
// Identity is program + pattern_kind + bug_class + area. Writing
// is deduped and fail-closed:
//   added      no identity match — appended.
//   duplicate  identity match, substantive fields equal (case /
//              whitespace / trailing punctuation ignored) —
//              ledger unchanged, occurrences NOT inflated.
//   merged     identity match, same observation/check, new
//              evidence pin — evidence pins combined, still one
//              entry, occurrences/last_seen advanced.
//   conflict   identity match but observation, check, confidence
//              or impact materially differs — NOT written; the
//              conflict is declared field by field so a human
//              resolves it. Only an explicit supersede replaces
//              the old entry (first_seen preserved).
// A ledger file that already contains a duplicate identity is
// corrupt and fails validation — dedupe is a property of the
// record, not just of the write path.
//
// Query is per program and/or bug class (kind/area/tag narrow
// further). Relevance is program match OR class match: a class
// that escaped on another program is still a team-pattern
// lesson for this one, ranked below the program's own history.
// Every result carries a priority weight with its breakdown, so
// the next round reads checks in a defensible order instead of
// alphabetical prose. An empty result means "no pattern
// recorded", never "this team is clean".
//
// Pure module: zero I/O, zero network. It judges the record, not
// the team: a stale pattern can mislead, which is why evidence
// pins and conflicts are mandatory rather than optional.

const PATTERN_KINDS = Object.freeze([
  'shallow-audit', 'escaped-bug-class', 'sloppy-area', 'config-vs-claim',
]);
const CONFIDENCES = Object.freeze(['confirmed', 'observed', 'inferred']);
const IMPACTS = Object.freeze(['critical', 'high', 'medium', 'low', 'info']);

// Priority-weight components. Deliberately coarse and stated, so
// a ranking can be argued with: what kind of pattern, how bad,
// how sure, how often — plus how relevant to this query.
const KIND_WEIGHT = Object.freeze({
  'config-vs-claim': 40, 'escaped-bug-class': 40,
  'shallow-audit': 30, 'sloppy-area': 25,
});
const IMPACT_WEIGHT = Object.freeze({
  critical: 30, high: 22, medium: 14, low: 7, info: 3,
});
const CONFIDENCE_WEIGHT = Object.freeze({
  confirmed: 15, observed: 10, inferred: 4,
});
const RELEVANCE_WEIGHT = Object.freeze({
  program: 25, bugClass: 20, patternKind: 10, area: 10, tag: 5,
});
const OCCURRENCE_CAP = 5;
const OCCURRENCE_WEIGHT = 3;

const LEDGER_TEMPLATE = [
  '## Pola tim (r287) — satu entri per pola, dibaca ronde berikut',
  '## sebelum recon program yang sama / kelas bug yang sama:',
  '',
  '- program: <slug program>',
  '- pattern_kind: shallow-audit|escaped-bug-class|sloppy-area|config-vs-claim',
  '- bug_class: <slug kelas, mis. missing-code-check>',
  '- area: <permukaan/komponen, mis. sdk, governance>',
  '- observation: <apa yang terjadi, faktual>',
  '- check: <yang wajib diperiksa ronde berikut>',
  '- evidence: <pin doc ronde/report, wajib>',
  '- confidence: confirmed|observed|inferred',
  '- impact: critical|high|medium|low|info',
  '- occurrences: <berapa kali pola ini menghasilkan temuan/kejadian>',
  '',
  'Identitas = program+pattern_kind+bug_class+area. Entri sama',
  'tidak dobel (duplicate = no-op); bukti baru pada observasi yang',
  'sama digabung (merged); observasi/check yang bertentangan',
  'dinyatakan sebagai conflict dan tidak ditulis sampai manusia',
  'memutuskan supersede.',
  '',
].join('\n');

function fail(message) {
  throw new Error(`team-pattern-ledger: ${message}`);
}

function isNonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

// Slugs compare equal across case, spacing and separator style:
// "Missing Code_Check" and "missing-code-check" are one class.
function slug(v) {
  return String(v).trim().toLowerCase()
    .replace(/[\s_]+/g, '-').replace(/[^a-z0-9-]/g, '')
    .replace(/-+/g, '-').replace(/^-|-$/g, '');
}

// Substantive-text comparison for dedupe: case, whitespace runs
// and trailing punctuation do not make a new pattern.
function normalizeText(v) {
  return String(v).trim().toLowerCase()
    .replace(/\s+/g, ' ').replace(/[.;]+$/, '');
}

function normalizeEntry(raw, index) {
  const where = index === undefined ? 'entry' : `entries[${index}]`;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    fail(`${where} must be an object`);
  }
  const program = isNonEmptyString(raw.program) ? slug(raw.program) : '';
  if (!program) fail(`${where} needs a program`);
  const patternKind = raw.pattern_kind || raw.patternKind;
  if (!PATTERN_KINDS.includes(patternKind)) {
    fail(`${where} (${program}) pattern_kind must be ${PATTERN_KINDS.join('|')}, got "${patternKind}"`);
  }
  const bugClassRaw = raw.bug_class || raw.bugClass;
  const bugClass = isNonEmptyString(bugClassRaw) ? slug(bugClassRaw) : '';
  if (!bugClass) fail(`${where} (${program}) needs a bug_class`);
  const area = isNonEmptyString(raw.area) ? slug(raw.area) : '';
  if (!area) fail(`${where} (${program}) needs an area`);
  if (!isNonEmptyString(raw.observation)) {
    fail(`${where} (${program}/${bugClass}) needs an observation — apa yang terjadi`);
  }
  if (!isNonEmptyString(raw.check)) {
    fail(`${where} (${program}/${bugClass}) needs a check — pola tanpa pemeriksaan adalah trivia`);
  }
  if (!isNonEmptyString(raw.evidence)) {
    fail(`${where} (${program}/${bugClass}) needs an evidence pin — pola tanpa bukti adalah rumor`);
  }
  const confidence = raw.confidence || 'observed';
  if (!CONFIDENCES.includes(confidence)) {
    fail(`${where} (${program}/${bugClass}) confidence must be ${CONFIDENCES.join('|')}, got "${confidence}"`);
  }
  const impact = raw.impact || 'medium';
  if (!IMPACTS.includes(impact)) {
    fail(`${where} (${program}/${bugClass}) impact must be ${IMPACTS.join('|')}, got "${impact}"`);
  }
  const occurrences = raw.occurrences === undefined ? 1 : raw.occurrences;
  if (!Number.isInteger(occurrences) || occurrences < 1) {
    fail(`${where} (${program}/${bugClass}) occurrences must be an integer >= 1, got "${occurrences}"`);
  }
  const tags = raw.tags === undefined ? [] : raw.tags;
  if (!Array.isArray(tags) || tags.some((t) => !isNonEmptyString(t))) {
    fail(`${where} (${program}/${bugClass}) tags must be an array of strings`);
  }
  const entry = {
    // Ids keep their `--` separators across re-parse (slug()
    // would collapse them and the id would drift every read).
    id: isNonEmptyString(raw.id)
      ? raw.id.trim().toLowerCase().replace(/[\s_]+/g, '-')
        .replace(/[^a-z0-9-]/g, '').replace(/^-|-$/g, '')
      : `${program}--${patternKind}--${bugClass}--${area}`,
    program,
    pattern_kind: patternKind,
    bug_class: bugClass,
    area,
    observation: raw.observation.trim(),
    check: raw.check.trim(),
    evidence: raw.evidence.trim(),
    confidence,
    impact,
    occurrences,
    tags: [...new Set(tags.map(slug).filter(Boolean))],
  };
  if (isNonEmptyString(raw.first_seen)) entry.first_seen = raw.first_seen.trim();
  if (isNonEmptyString(raw.last_seen)) entry.last_seen = raw.last_seen.trim();
  return entry;
}

function identityOf(entry) {
  return [entry.program, entry.pattern_kind, entry.bug_class, entry.area].join('|');
}

// parseLedger(input) -> { schema_version: 1, entries: [...] }
// Accepts the object or its JSON text. Structural nonsense and
// duplicate identities throw; an empty entries list is a valid
// (if uninformative) ledger.
function parseLedger(input) {
  let raw = input;
  if (typeof input === 'string') {
    try { raw = JSON.parse(input); } catch (err) {
      fail(`ledger is not valid JSON: ${err.message}`);
    }
  }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    fail('ledger must be an object {schema_version, entries}');
  }
  if (raw.schema_version !== 1) {
    fail(`schema_version must be 1, got "${raw.schema_version}"`);
  }
  if (!Array.isArray(raw.entries)) fail('entries must be an array');
  const entries = raw.entries.map((e, i) => normalizeEntry(e, i));
  const seen = new Map();
  for (const entry of entries) {
    const identity = identityOf(entry);
    if (seen.has(identity)) {
      fail(`duplicate identity "${identity}" in ledger — dedupe is a property of the record; merge or supersede explicitly`);
    }
    seen.set(identity, entry);
  }
  return { schema_version: 1, entries };
}

function cloneLedger(ledger) {
  return JSON.parse(JSON.stringify(ledger));
}

// addEntry(ledger, rawEntry, options?) -> {
//   ledger, action: 'added'|'duplicate'|'merged'|'conflict'|'superseded',
//   entry, conflicts: [{field, existing, incoming}] }
// The input ledger is never mutated. Conflict writes nothing;
// options.supersede is the explicit human resolution.
function addEntry(ledgerInput, rawEntry, options = {}) {
  const ledger = parseLedger(cloneLedger(parseLedger(ledgerInput)));
  const incoming = normalizeEntry(rawEntry);
  const identity = identityOf(incoming);
  const index = ledger.entries.findIndex((e) => identityOf(e) === identity);

  if (index === -1) {
    ledger.entries.push(incoming);
    return { ledger, action: 'added', entry: incoming, conflicts: [] };
  }

  const existing = ledger.entries[index];
  const conflicts = [];
  for (const field of ['observation', 'check']) {
    if (normalizeText(existing[field]) !== normalizeText(incoming[field])) {
      conflicts.push({ field, existing: existing[field], incoming: incoming[field] });
    }
  }
  for (const field of ['confidence', 'impact']) {
    if (existing[field] !== incoming[field]) {
      conflicts.push({ field, existing: existing[field], incoming: incoming[field] });
    }
  }

  if (conflicts.length > 0) {
    if (!options.supersede) {
      // Declared, not written: the old record stands until a
      // human says the new observation replaces it.
      return { ledger, action: 'conflict', entry: existing, conflicts };
    }
    const replaced = {
      ...incoming,
      id: existing.id,
      first_seen: existing.first_seen || incoming.first_seen,
    };
    if (!replaced.first_seen) delete replaced.first_seen;
    ledger.entries[index] = replaced;
    return { ledger, action: 'superseded', entry: replaced, conflicts };
  }

  // Same substance. A new evidence pin merges into the one
  // entry; identical evidence is a plain duplicate no-op.
  const pins = existing.evidence.split(';').map((p) => p.trim());
  const newPins = incoming.evidence.split(';').map((p) => p.trim())
    .filter((p) => p && !pins.some((pin) => normalizeText(pin) === normalizeText(p)));
  const advanced = incoming.occurrences > existing.occurrences
    || (incoming.last_seen && incoming.last_seen !== existing.last_seen);
  if (newPins.length === 0 && !advanced) {
    return { ledger, action: 'duplicate', entry: existing, conflicts: [] };
  }
  const merged = {
    ...existing,
    evidence: [...pins, ...newPins].join('; '),
    occurrences: Math.max(existing.occurrences, incoming.occurrences),
    tags: [...new Set([...existing.tags, ...incoming.tags])],
  };
  if (incoming.last_seen) merged.last_seen = incoming.last_seen;
  if (!merged.first_seen && incoming.first_seen) merged.first_seen = incoming.first_seen;
  ledger.entries[index] = merged;
  return { ledger, action: 'merged', entry: merged, conflicts: [] };
}

function weightOf(entry, relevance) {
  const components = {
    kind: KIND_WEIGHT[entry.pattern_kind],
    impact: IMPACT_WEIGHT[entry.impact],
    confidence: CONFIDENCE_WEIGHT[entry.confidence],
    occurrences: Math.min(entry.occurrences, OCCURRENCE_CAP) * OCCURRENCE_WEIGHT,
    relevance: Object.values(relevance).reduce((a, b) => a + b, 0),
  };
  const weight = Object.values(components).reduce((a, b) => a + b, 0);
  const reasons = [
    `${entry.pattern_kind} +${components.kind}`,
    `impact ${entry.impact} +${components.impact}`,
    `${entry.confidence} +${components.confidence}`,
    `occurrences ${entry.occurrences} +${components.occurrences}`,
  ];
  for (const [key, value] of Object.entries(relevance)) {
    if (value > 0) reasons.push(`${key} match +${value}`);
  }
  return { weight, components, reasons };
}

// queryLedger(ledger, query?) -> { query, total, results, summary, note }
// query: { program?, bugClass?|bug_class?, patternKind?|pattern_kind?,
//          area?, tag?, limit? }. With no filter, every pattern is
// returned ranked (the next-round briefing). With program/class,
// relevance is OR: own history first, transferred class lessons
// after. Kind/area/tag, when given, must also match.
function queryLedger(ledgerInput, query = {}) {
  const ledger = parseLedger(ledgerInput);
  const program = isNonEmptyString(query.program) ? slug(query.program) : null;
  const bugClassRaw = query.bugClass || query.bug_class;
  const bugClass = isNonEmptyString(bugClassRaw) ? slug(bugClassRaw) : null;
  const patternKind = query.patternKind || query.pattern_kind || null;
  if (patternKind !== null && !PATTERN_KINDS.includes(patternKind)) {
    fail(`pattern_kind must be ${PATTERN_KINDS.join('|')}, got "${patternKind}"`);
  }
  const area = isNonEmptyString(query.area) ? slug(query.area) : null;
  const tag = isNonEmptyString(query.tag) ? slug(query.tag) : null;
  const limit = query.limit === undefined ? null : query.limit;
  if (limit !== null && (!Number.isInteger(limit) || limit < 1)) {
    fail(`limit must be an integer >= 1, got "${limit}"`);
  }

  const results = [];
  for (const entry of ledger.entries) {
    const relevance = {
      program: program && entry.program === program ? RELEVANCE_WEIGHT.program : 0,
      bugClass: bugClass && entry.bug_class === bugClass ? RELEVANCE_WEIGHT.bugClass : 0,
      patternKind: patternKind && entry.pattern_kind === patternKind
        ? RELEVANCE_WEIGHT.patternKind : 0,
      area: area && entry.area === area ? RELEVANCE_WEIGHT.area : 0,
      tag: tag && entry.tags.includes(tag) ? RELEVANCE_WEIGHT.tag : 0,
    };
    // Program/class are the OR relevance axis; kind/area/tag narrow.
    if ((program || bugClass) && relevance.program === 0 && relevance.bugClass === 0) continue;
    if (patternKind && relevance.patternKind === 0) continue;
    if (area && relevance.area === 0) continue;
    if (tag && relevance.tag === 0) continue;
    const { weight, components, reasons } = weightOf(entry, relevance);
    results.push({ ...entry, weight, components, reasons });
  }
  results.sort((a, b) => b.weight - a.weight
    || a.program.localeCompare(b.program) || a.id.localeCompare(b.id));

  const limited = limit === null ? results : results.slice(0, limit);
  const byKind = {};
  const programs = new Set();
  for (const r of results) {
    byKind[r.pattern_kind] = (byKind[r.pattern_kind] || 0) + 1;
    programs.add(r.program);
  }
  return {
    query: { program, bug_class: bugClass, pattern_kind: patternKind, area, tag, limit },
    total: results.length,
    results: limited,
    summary: { programs: [...programs].sort(), by_kind: byKind },
    note: results.length === 0
      ? 'no pattern recorded for this query — absence of a record is not evidence the team is clean'
      : 'ranked by priority weight; read the check lines in order before recon',
  };
}

function renderLedgerMarkdown(result) {
  const q = result.query;
  const scope = [
    q.program ? `program ${q.program}` : null,
    q.bug_class ? `class ${q.bug_class}` : null,
    q.pattern_kind ? `kind ${q.pattern_kind}` : null,
    q.area ? `area ${q.area}` : null,
  ].filter(Boolean).join(', ') || 'all recorded patterns';
  const lines = [
    `## Team-pattern briefing — ${scope}`,
    '',
    result.total === 0
      ? `No pattern recorded (${result.note}).`
      : `${result.total} pattern(s), ranked by priority weight. `
        + 'Read the check lines in order before recon.',
    '',
  ];
  for (const r of result.results) {
    lines.push(
      `### [${r.weight}] ${r.program} — ${r.pattern_kind} / ${r.bug_class} / ${r.area}`,
      '',
      `- Observation: ${r.observation}`,
      `- Check: ${r.check}`,
      `- Evidence: ${r.evidence}`,
      `- Confidence ${r.confidence}, impact ${r.impact}, occurrences ${r.occurrences}`
      + ` — weight: ${r.reasons.join('; ')}`,
      '',
    );
  }
  return lines.join('\n');
}

module.exports = {
  PATTERN_KINDS,
  CONFIDENCES,
  IMPACTS,
  KIND_WEIGHT,
  IMPACT_WEIGHT,
  CONFIDENCE_WEIGHT,
  RELEVANCE_WEIGHT,
  LEDGER_TEMPLATE,
  slug,
  normalizeEntry,
  identityOf,
  parseLedger,
  addEntry,
  queryLedger,
  renderLedgerMarkdown,
};
