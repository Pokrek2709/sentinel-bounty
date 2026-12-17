'use strict';
// Detector-pattern quarantine (round 311):
// "pola baru masuk karantina dulu; aktif hanya setelah approval
// orang lain; rollback itu append, bukan edit sejarah."
//
// Idea adopted from ARTEX / Decepticon / ARTEX-Ultra as an idea
// only, reimplemented here from scratch (no AGPL code copied,
// none of those tools installed or run): new detector patterns
// (the r287 team-pattern ledger is the feed) enter an immutable
// versioned quarantine and become active only after approval by
// someone other than the submitter; rollback appends a new
// version instead of rewriting history. Rejected, not
// implemented: installing those tools, offensive
// C2/lateral-movement/privesc chains, Kali scanners, MITM
// browser-session capture, wireless/hardware attacks, paid LLM
// APIs. Local lab only (docs/pattern-quarantine-r311.md).
//
// Why: a pattern learned from one audit (r287) silently
// steering the next round is how a wrong lesson becomes
// permanent. The ledger already dedupes and surfaces conflicts,
// but a written entry is immediately queryable. Quarantine adds
// the missing state machine: submitted -> quarantined (visible,
// never active) -> approved by a second person -> active;
// rejected stays on record; rollback to an earlier approved
// version appends a new event. Every event is hash-chained, so
// editing history is detectable, and activePatterns() can only
// ever return approved, non-rolled-back versions.

const crypto = require('node:crypto');

const ACTIONS = Object.freeze(['submit', 'approve', 'reject', 'rollback']);
const SCHEMA_VERSION = 1;

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function fail(message) {
  throw new Error(`pattern-quarantine: ${message}`);
}
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (isObj(value)) {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = canonical(value[key]);
    return out;
  }
  return value;
}
function sha256(value) {
  return crypto.createHash('sha256')
    .update(JSON.stringify(canonical(value)), 'utf8').digest('hex');
}

function emptyQuarantine() {
  return { schema_version: SCHEMA_VERSION, events: [] };
}

function parseQuarantine(input) {
  let raw = input;
  if (typeof input === 'string') {
    try { raw = JSON.parse(input); } catch (err) {
      fail(`quarantine store is not valid JSON: ${err.message}`);
    }
  }
  if (raw === undefined || raw === null) return emptyQuarantine();
  if (!isObj(raw) || raw.schema_version !== SCHEMA_VERSION
      || !Array.isArray(raw.events)) {
    fail('quarantine store must be {schema_version: 1, events: [...]}');
  }
  const check = verifyQuarantineChain(raw);
  if (!check.ok) fail(`quarantine chain broken: ${check.errors.join('; ')}`);
  return JSON.parse(JSON.stringify(raw));
}

function eventHash(event) {
  const { hash, ...rest } = event;
  return sha256(rest);
}

// verifyQuarantineChain(store) -> { ok, errors } — sequence,
// prev-hash linkage, and per-event hash recomputation.
function verifyQuarantineChain(store) {
  const errors = [];
  if (!isObj(store) || !Array.isArray(store.events)) {
    return { ok: false, errors: ['store.events must be an array'] };
  }
  let prevHash = null;
  store.events.forEach((event, i) => {
    if (!isObj(event)) { errors.push(`events[${i}] must be an object`); return; }
    if (event.seq !== i + 1) errors.push(`events[${i}] seq ${event.seq} != ${i + 1}`);
    if (!ACTIONS.includes(event.action)) {
      errors.push(`events[${i}] unknown action "${event.action}"`);
    }
    if (event.prevHash !== prevHash) {
      errors.push(`events[${i}] prevHash does not match the previous event hash`);
    }
    if (event.hash !== eventHash(event)) {
      errors.push(`events[${i}] hash mismatch — history was edited`);
    }
    prevHash = event.hash;
  });
  return { ok: errors.length === 0, errors };
}

function appendEvent(store, fields) {
  const events = store.events;
  const event = {
    seq: events.length + 1,
    prevHash: events.length > 0 ? events[events.length - 1].hash : null,
    ...fields,
  };
  event.hash = eventHash(event);
  return { schema_version: SCHEMA_VERSION, events: [...events, event] };
}

function patternVersions(store, patternId) {
  return store.events.filter(
    (e) => e.patternId === patternId && e.action === 'submit');
}

// Current state per pattern, derived only from the event log.
function patternState(store, patternId) {
  const versions = patternVersions(store, patternId);
  if (versions.length === 0) return null;
  const latest = versions[versions.length - 1];
  const decisions = store.events.filter(
    (e) => e.patternId === patternId && e.version === latest.version
      && (e.action === 'approve' || e.action === 'reject'));
  const decision = decisions.length > 0 ? decisions[decisions.length - 1] : null;
  // Active = latest approved version not superseded by a later
  // rollback deactivation; a rollback event names the version
  // it restores (or null = deactivate).
  let activeVersion = null;
  for (const event of store.events) {
    if (event.patternId !== patternId) continue;
    if (event.action === 'approve') activeVersion = event.version;
    if (event.action === 'rollback') activeVersion = event.restoresVersion;
  }
  return {
    patternId,
    latestVersion: latest.version,
    status: decision === null ? 'quarantined'
      : decision.action === 'approve' ? 'approved' : 'rejected',
    activeVersion,
    submitter: latest.submittedBy,
    entry: latest.entry,
    entryHash: latest.entryHash,
  };
}

// submitPattern(store, {patternId, entry, submittedBy, at})
// -> { store, version, status: 'quarantined' }. Resubmitting
// identical content is a no-op; changed content is a new
// quarantined version — the old version stays immutable.
function submitPattern(storeInput, input) {
  const store = parseQuarantine(storeInput);
  if (!isObj(input) || !nonEmptyString(input.patternId)) {
    fail('patternId is required');
  }
  if (!isObj(input.entry) || Object.keys(input.entry).length === 0) {
    fail('entry (the pattern record) is required');
  }
  if (!nonEmptyString(input.submittedBy)) fail('submittedBy is required');
  if (!nonEmptyString(input.at) || Number.isNaN(Date.parse(input.at))) {
    fail('at must be an ISO date');
  }
  const patternId = input.patternId.trim();
  const entryHash = sha256(input.entry);
  const versions = patternVersions(store, patternId);
  const identical = versions.find((v) => v.entryHash === entryHash);
  if (identical) {
    return { store, version: identical.version, status: 'duplicate', entryHash };
  }
  const version = versions.length + 1;
  const next = appendEvent(store, {
    action: 'submit', patternId, version,
    entry: JSON.parse(JSON.stringify(input.entry)), entryHash,
    submittedBy: input.submittedBy.trim(), at: input.at,
  });
  return { store: next, version, status: 'quarantined', entryHash };
}

function decidePattern(storeInput, input, action) {
  const store = parseQuarantine(storeInput);
  if (!isObj(input) || !nonEmptyString(input.patternId)) {
    fail('patternId is required');
  }
  if (!nonEmptyString(input.by)) fail('by (approver/rejecter) is required');
  if (!nonEmptyString(input.at) || Number.isNaN(Date.parse(input.at))) {
    fail('at must be an ISO date');
  }
  const state = patternState(store, input.patternId.trim());
  if (state === null) fail(`pattern "${input.patternId}" was never submitted`);
  if (state.status !== 'quarantined') {
    fail(`pattern "${state.patternId}" v${state.latestVersion} is already `
      + `${state.status} — submit a new version instead of re-deciding`);
  }
  if (input.by.trim() === state.submitter) {
    fail('approver must differ from submitter — self-approval is not approval');
  }
  const next = appendEvent(store, {
    action, patternId: state.patternId, version: state.latestVersion,
    by: input.by.trim(), at: input.at,
    note: nonEmptyString(input.note) ? input.note.trim() : null,
  });
  return {
    store: next, version: state.latestVersion,
    status: action === 'approve' ? 'approved' : 'rejected',
  };
}

function approvePattern(store, input) {
  return decidePattern(store, input, 'approve');
}
function rejectPattern(store, input) {
  return decidePattern(store, input, 'reject');
}

// rollbackPattern(store, {patternId, by, at, reason}) — appends
// a rollback event restoring the previous approved version, or
// deactivating when there is none. History is never edited.
function rollbackPattern(storeInput, input) {
  const store = parseQuarantine(storeInput);
  if (!isObj(input) || !nonEmptyString(input.patternId)) {
    fail('patternId is required');
  }
  if (!nonEmptyString(input.by)) fail('by is required');
  if (!nonEmptyString(input.reason)) fail('rollback reason is required');
  if (!nonEmptyString(input.at) || Number.isNaN(Date.parse(input.at))) {
    fail('at must be an ISO date');
  }
  const patternId = input.patternId.trim();
  const state = patternState(store, patternId);
  if (state === null) fail(`pattern "${patternId}" was never submitted`);
  if (state.activeVersion === null) {
    fail(`pattern "${patternId}" has no active version to roll back`);
  }
  const approvedVersions = store.events
    .filter((e) => e.patternId === patternId && e.action === 'approve')
    .map((e) => e.version);
  const earlier = approvedVersions.filter((v) => v < state.activeVersion);
  const restoresVersion = earlier.length > 0
    ? Math.max(...earlier) : null;
  const next = appendEvent(store, {
    action: 'rollback', patternId,
    version: state.activeVersion, restoresVersion,
    by: input.by.trim(), at: input.at, reason: input.reason.trim(),
  });
  return { store: next, rolledBackFrom: state.activeVersion, restoresVersion };
}

// activePatterns(store) -> only approved, currently-active
// versions. Quarantined/rejected/rolled-back never appear.
function activePatterns(storeInput) {
  const store = parseQuarantine(storeInput);
  const ids = [...new Set(store.events.map((e) => e.patternId))];
  const active = [];
  for (const patternId of ids) {
    const state = patternState(store, patternId);
    if (state.activeVersion === null) continue;
    const versionEvent = patternVersions(store, patternId)
      .find((v) => v.version === state.activeVersion);
    active.push({
      patternId, version: state.activeVersion,
      entry: versionEvent.entry, entryHash: versionEvent.entryHash,
    });
  }
  return active.sort((a, b) => a.patternId.localeCompare(b.patternId));
}

function quarantineStatus(storeInput) {
  const store = parseQuarantine(storeInput);
  const ids = [...new Set(store.events.map((e) => e.patternId))];
  return ids.map((id) => patternState(store, id))
    .sort((a, b) => a.patternId.localeCompare(b.patternId));
}

module.exports = {
  SCHEMA_VERSION,
  ACTIONS,
  emptyQuarantine,
  parseQuarantine,
  verifyQuarantineChain,
  submitPattern,
  approvePattern,
  rejectPattern,
  rollbackPattern,
  activePatterns,
  quarantineStatus,
};
