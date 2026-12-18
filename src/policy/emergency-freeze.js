'use strict';
// Emergency-stop freeze wiring (round 324): the r313 freeze
// (src/policy/credential-isolation.js createEmergencyStop) was
// in-memory only and bound only callers that checked it — its
// own doc named "wiring it into every tool-call path" as future
// work. This module is that wiring's persistent half: the
// freeze state lives in <state-dir>/emergency-stop.json so a
// freeze survives across CLI processes, and every reachable
// tool-call path checks it before doing work:
//
//   - bin/sentinel.js: one choke point in main() classifies
//     every CLI route (classifyCliRoute below) and refuses
//     non-exempt routes while frozen, recording the refusal in
//     the operator audit log (EMERGENCY_STOP_REFUSAL).
//   - scripts/*.cjs / *.py: a shared gate at process start
//     (scripts/freeze-gate.cjs, scripts/freeze_gate.py).
//   - src/http/public-fetch.js: resolveFetchContext refuses
//     preview/mint/run while frozen (module-level, so direct
//     callers are bound too, not only the CLI).
//   - src/execution/controlled-wrapper.js: optional
//     emergencyStop dep checked before execution and polled
//     during it, mirroring the kill-switch checks.
//
// Semantics follow r313: freeze blocks tool calls, no exception
// overrides it, unfreeze requires a different actor than the
// freezer plus a stated reason, revoked sessions stay revoked
// after unfreeze, and the freeze/unfreeze audit trail inside
// the state file is append-only and hash-chained. A corrupt or
// symlinked state file is fail-closed: non-exempt routes are
// refused with EMERGENCY_STOP_STATE_CORRUPT rather than
// silently treated as "not frozen".
//
// Exempt routes are only safety inspection and access removal:
// status, kill-switch status/audit-health/trigger (stopping
// more is always allowed), audit verify, session list/status/
// revoke, verify-install without --fix, and the emergency-stop
// command itself (status/freeze/unfreeze — the way out must
// stay reachable). Everything else — fetch, detect, report,
// scope/target mutation and listing, session start/heartbeat/
// rotate, backup/restore/state export, drill, check-env,
// check-scope, policy, audit export/retention, kill-switch
// reset/token ops, verify-install --fix — is refused while
// frozen. Read-only alone does not exempt a route: r313 froze
// tool calls, not only mutations.
//
// What this cannot bind (recorded in
// docs/emergency-freeze-wiring-r324.md, not claimed closed):
// agent/host tool calls outside this skill's processes, direct
// require() of detector/analysis modules by a caller that does
// not check the freeze, and any process that deletes or
// rewrites the state file with filesystem access. The freeze
// is a mechanical stop for the skill's own paths, not a host
// sandbox.

const crypto = require('node:crypto');
const fsSync = require('node:fs');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { ensurePrivateDir } = require('./state-permissions');
const { revokeOperatorSession, storePathFor: sessionStorePathFor } = require('./operator-sessions');

const FREEZE_FILE_NAME = 'emergency-stop.json';
const DEFAULT_STATE_DIRECTORY = path.join(os.homedir(), 'workspace', 'sentinel-bounty', 'state');

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

function freezePathFor(stateDir) {
  return path.join(path.resolve(stateDir), FREEZE_FILE_NAME);
}

// State-dir resolution shared by the CLI choke point and the
// script gates: an explicit --state-dir in argv wins, then
// SENTINEL_STATE_DIR, then the canonical default. Commands
// without a --state-dir option (detect, report, check-env,
// check-scope, policy, report-diff) therefore consult
// SENTINEL_STATE_DIR or the default state dir — the same dir
// `sentinel emergency-stop freeze` writes to by default.
function resolveFreezeStateDir(argv = [], env = process.env) {
  const index = argv.indexOf('--state-dir');
  if (index !== -1 && nonEmptyString(argv[index + 1])) return path.resolve(argv[index + 1]);
  if (nonEmptyString(env.SENTINEL_STATE_DIR)) return path.resolve(env.SENTINEL_STATE_DIR);
  return DEFAULT_STATE_DIRECTORY;
}

function emptyState() {
  return { version: 1, frozen: null, revokedSessionIds: [], audit: [] };
}

function auditHash(entry) {
  const { hash, ...rest } = entry;
  return crypto.createHash('sha256').update(JSON.stringify(rest), 'utf8').digest('hex');
}

function validateState(parsed) {
  if (!isObj(parsed) || parsed.version !== 1) throw new Error('EMERGENCY_STOP_STATE_CORRUPT');
  if (parsed.frozen !== null) {
    const f = parsed.frozen;
    if (!isObj(f) || !nonEmptyString(f.actor) || !nonEmptyString(f.reason)
        || Number.isNaN(Date.parse(f.at))) {
      throw new Error('EMERGENCY_STOP_STATE_CORRUPT');
    }
  }
  if (!Array.isArray(parsed.revokedSessionIds)
      || !parsed.revokedSessionIds.every(nonEmptyString)) {
    throw new Error('EMERGENCY_STOP_STATE_CORRUPT');
  }
  if (!Array.isArray(parsed.audit)) throw new Error('EMERGENCY_STOP_STATE_CORRUPT');
  let prevHash = null;
  for (const [i, entry] of parsed.audit.entries()) {
    if (!isObj(entry) || entry.seq !== i + 1
        || !['freeze', 'unfreeze'].includes(entry.action)
        || !nonEmptyString(entry.actor) || !nonEmptyString(entry.reason)
        || Number.isNaN(Date.parse(entry.at))
        || entry.prevHash !== prevHash
        || entry.hash !== auditHash(entry)) {
      throw new Error('EMERGENCY_STOP_STATE_CORRUPT');
    }
    prevHash = entry.hash;
  }
  return parsed;
}

// Synchronous read: the script gates run before any async work.
// Missing file = never frozen. Symlink, unreadable shape, or a
// broken hash chain = EMERGENCY_STOP_STATE_CORRUPT (fail-closed
// at the gate, never "not frozen").
function readFreezeStateSync(stateDir) {
  const file = freezePathFor(stateDir);
  let stat;
  try {
    stat = fsSync.lstatSync(file);
  } catch (error) {
    if (error.code === 'ENOENT') return emptyState();
    throw new Error('EMERGENCY_STOP_STATE_CORRUPT');
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error('EMERGENCY_STOP_STATE_CORRUPT');
  }
  let parsed;
  try {
    parsed = JSON.parse(fsSync.readFileSync(file, 'utf8'));
  } catch {
    throw new Error('EMERGENCY_STOP_STATE_CORRUPT');
  }
  return validateState(parsed);
}

// The gate every wired path calls. Returns { allowed: true }
// or a refusal carrying the recorded freeze reason.
function assertNotFrozenSync(stateDir, route) {
  let state;
  try {
    state = readFreezeStateSync(stateDir);
  } catch {
    return Object.freeze({
      allowed: false, reason: 'EMERGENCY_STOP_STATE_CORRUPT', route: route || null,
    });
  }
  if (state.frozen === null) return Object.freeze({ allowed: true });
  return Object.freeze({
    allowed: false,
    reason: 'EMERGENCY_STOP_FROZEN',
    route: route || null,
    frozenBy: state.frozen.actor,
    freezeReason: state.frozen.reason,
    frozenAt: state.frozen.at,
  });
}

async function assertNotFrozen(stateDir, route) {
  return assertNotFrozenSync(stateDir, route);
}

async function writeState(stateDir, state) {
  await ensurePrivateDir(path.resolve(stateDir));
  const file = freezePathFor(stateDir);
  const temporary = `${file}.${process.pid}.${crypto.randomUUID()}.tmp`;
  try {
    await fs.writeFile(temporary, `${JSON.stringify(state, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    await fs.chmod(temporary, 0o600);
    await fs.rename(temporary, file);
    await fs.chmod(file, 0o600);
  } catch (error) {
    await fs.unlink(temporary).catch(() => {});
    throw error;
  }
}

function appendAudit(state, action, actor, reason, at) {
  const entry = {
    seq: state.audit.length + 1,
    action,
    actor,
    reason,
    at,
    prevHash: state.audit.length > 0 ? state.audit[state.audit.length - 1].hash : null,
  };
  entry.hash = auditHash(entry);
  state.audit.push(entry);
  return entry;
}

function statusOf(state) {
  return Object.freeze({
    frozen: state.frozen !== null,
    frozenBy: state.frozen ? state.frozen.actor : null,
    freezeReason: state.frozen ? state.frozen.reason : null,
    frozenAt: state.frozen ? state.frozen.at : null,
    revokedSessionIds: Object.freeze([...state.revokedSessionIds]),
    auditEntries: state.audit.length,
  });
}

async function freezeStatus(stateDir) {
  return statusOf(readFreezeStateSync(stateDir));
}

// freezePersistent({ stateDir, actor, reason, at?, sessionIds? })
// Persists the freeze first, then applies session revocations
// to the real operator-session store (r313 semantics: unknown
// ids are reported, not fatal — the stop must complete).
async function freezePersistent({ stateDir, actor, reason, at, sessionIds = [] } = {}) {
  if (!nonEmptyString(actor)) throw new Error('emergency-stop freeze requires --actor.');
  if (!nonEmptyString(reason)) throw new Error('emergency-stop freeze requires --reason.');
  if (!Array.isArray(sessionIds) || !sessionIds.every(nonEmptyString)) {
    throw new Error('sessionIds must be a list of session ids to revoke.');
  }
  const when = at || new Date().toISOString();
  if (Number.isNaN(Date.parse(when))) throw new Error('freeze at must be an ISO date.');
  const state = readFreezeStateSync(stateDir);
  if (state.frozen !== null) {
    return Object.freeze({
      frozen: false, reason: 'EMERGENCY_STOP_ALREADY_FROZEN', ...statusOf(state),
    });
  }
  state.frozen = { actor: actor.trim(), reason: reason.trim(), at: when };
  for (const id of sessionIds) {
    if (!state.revokedSessionIds.includes(id)) state.revokedSessionIds.push(id);
  }
  appendAudit(state, 'freeze', state.frozen.actor, state.frozen.reason, when);
  await writeState(stateDir, state);
  const revocations = [];
  for (const sessionId of sessionIds) {
    try {
      await revokeOperatorSession({ storePath: sessionStorePathFor(path.resolve(stateDir)), sessionId });
      revocations.push({ sessionId, revoked: true });
    } catch (error) {
      revocations.push({ sessionId, revoked: false, error: error.code || error.message });
    }
  }
  return Object.freeze({ frozen: true, ...statusOf(state), revocations: Object.freeze(revocations) });
}

async function unfreezePersistent({ stateDir, actor, reason, at } = {}) {
  if (!nonEmptyString(actor)) throw new Error('emergency-stop unfreeze requires --actor.');
  if (!nonEmptyString(reason)) throw new Error('emergency-stop unfreeze requires --reason.');
  const when = at || new Date().toISOString();
  if (Number.isNaN(Date.parse(when))) throw new Error('unfreeze at must be an ISO date.');
  const state = readFreezeStateSync(stateDir);
  if (state.frozen === null) {
    return Object.freeze({ unfrozen: false, reason: 'EMERGENCY_STOP_NOT_FROZEN', ...statusOf(state) });
  }
  if (actor.trim() === state.frozen.actor) {
    return Object.freeze({
      unfrozen: false, reason: 'EMERGENCY_STOP_UNFREEZE_SAME_ACTOR', ...statusOf(state),
    });
  }
  appendAudit(state, 'unfreeze', actor.trim(), reason.trim(), when);
  state.frozen = null;
  await writeState(stateDir, state);
  return Object.freeze({ unfrozen: true, ...statusOf(state) });
}

// --- CLI route classification (the enumeration) -------------
// Every route bin/sentinel.js dispatches, classified once.
// `exempt: true` = safety inspection / access removal / the
// unfreeze path itself; everything else is refused while
// frozen. The r324 test walks this table against the dispatch
// in bin/sentinel.js so a new command cannot silently bypass
// the freeze by being unclassified (unknown = refused).
const CLI_ROUTES = Object.freeze([
  { route: 'help', exempt: true, why: 'usage text only, no tool call' },
  { route: 'status', exempt: true, why: 'read-only safety inspection' },
  { route: 'kill-switch status', exempt: true, why: 'read-only safety inspection' },
  { route: 'kill-switch audit-health', exempt: true, why: 'read-only safety inspection' },
  { route: 'kill-switch trigger', exempt: true, why: 'stopping more is always allowed' },
  { route: 'kill-switch reset', exempt: false, why: 're-enables work; unfreeze first' },
  { route: 'kill-switch rotate-token', exempt: false, why: 'credential mutation' },
  { route: 'kill-switch revoke-token', exempt: false, why: 'credential mutation' },
  { route: 'audit verify', exempt: true, why: 'read-only safety inspection' },
  { route: 'audit export', exempt: false, why: 'dumps the audit trail to a file/stdout' },
  { route: 'audit retention', exempt: false, why: 'operator config write (and --show is not safety inspection)' },
  { route: 'session list', exempt: true, why: 'read-only safety inspection' },
  { route: 'session status', exempt: true, why: 'read-only safety inspection' },
  { route: 'session revoke', exempt: true, why: 'access removal' },
  { route: 'session start', exempt: false, why: 'creates access' },
  { route: 'session heartbeat', exempt: false, why: 'extends access' },
  { route: 'session rotate', exempt: false, why: 'refreshes access' },
  { route: 'emergency-stop status', exempt: true, why: 'the freeze control itself' },
  { route: 'emergency-stop freeze', exempt: true, why: 'the freeze control itself' },
  { route: 'emergency-stop unfreeze', exempt: true, why: 'the way out must stay reachable' },
  { route: 'verify-install', exempt: true, why: 'read-only safety inspection without --fix' },
  { route: 'verify-install --fix', exempt: false, why: 'chmod mutation in the state dir' },
  { route: 'check-env', exempt: false, why: 'environment probe / optional file write' },
  { route: 'check-scope', exempt: false, why: 'scope evaluation tool call' },
  { route: 'scope add', exempt: false, why: 'scope mutation' },
  { route: 'scope remove', exempt: false, why: 'scope mutation' },
  { route: 'scope list', exempt: false, why: 'tool call; freeze is not mutation-only' },
  { route: 'target add', exempt: false, why: 'target mutation' },
  { route: 'target remove', exempt: false, why: 'target mutation' },
  { route: 'target list', exempt: false, why: 'tool call; freeze is not mutation-only' },
  { route: 'fetch', exempt: false, why: 'network egress / approval minting' },
  { route: 'detect', exempt: false, why: 'detector run' },
  { route: 'report', exempt: false, why: 'report generation/transform/write' },
  { route: 'report-diff', exempt: false, why: 'report transform/write' },
  { route: 'backup', exempt: false, why: 'copies operator state out' },
  { route: 'restore', exempt: false, why: 'overwrites operator state' },
  { route: 'state export', exempt: false, why: 'dumps operator state' },
  { route: 'drill', exempt: false, why: 'incident drill mutates state' },
  { route: 'policy', exempt: false, why: 'tool call; not safety inspection' },
  { route: 'unknown', exempt: false, why: 'unclassified commands fail closed' },
].map((entry) => Object.freeze(entry)));

const SUBCOMMAND_ROUTES = Object.freeze({
  scope: ['add', 'remove', 'list'],
  target: ['add', 'remove', 'list'],
  session: ['start', 'heartbeat', 'list', 'status', 'revoke', 'rotate'],
  'kill-switch': ['status', 'trigger', 'reset', 'audit-health', 'rotate-token', 'revoke-token'],
  audit: ['verify', 'export', 'retention'],
  'emergency-stop': ['status', 'freeze', 'unfreeze'],
  state: ['export'],
});

// classifyCliRoute(command, args) -> { route, exempt, why }
// Unknown commands/subcommands classify as 'unknown' (refused
// while frozen; the handler still prints usage when not frozen).
function classifyCliRoute(command, args = []) {
  let route;
  if (!command) route = 'help';
  else if (command === 'verify-install') route = args.includes('--fix') ? 'verify-install --fix' : 'verify-install';
  else if (SUBCOMMAND_ROUTES[command]) {
    route = SUBCOMMAND_ROUTES[command].includes(args[0]) ? `${command} ${args[0]}` : 'unknown';
  } else if (['status', 'check-env', 'check-scope', 'fetch', 'detect', 'report',
    'report-diff', 'backup', 'restore', 'drill', 'policy'].includes(command)) {
    route = command;
  } else route = 'unknown';
  const entry = CLI_ROUTES.find((candidate) => candidate.route === route);
  return entry || CLI_ROUTES[CLI_ROUTES.length - 1];
}

module.exports = {
  FREEZE_FILE_NAME,
  DEFAULT_STATE_DIRECTORY,
  CLI_ROUTES,
  freezePathFor,
  resolveFreezeStateDir,
  readFreezeStateSync,
  assertNotFrozenSync,
  assertNotFrozen,
  freezeStatus,
  freezePersistent,
  unfreezePersistent,
  classifyCliRoute,
};
