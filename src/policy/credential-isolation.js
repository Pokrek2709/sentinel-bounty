'use strict';
// Credential env isolation + time-boxed exception + emergency
// stop / session revocation (round 313):
// "kredensial tidak ikut ke env anak, pengecualian ada jam
// kedaluwarsanya, dan stop darurat benar-benar mencabut sesi."
//
// Idea adopted from ARTEX / Decepticon / ARTEX-Ultra as an idea
// only, reimplemented here from scratch (no AGPL code copied,
// none of those tools installed or run): child-process
// environments built from an allowlist with secrets present
// only as references, exceptions that expire, and an emergency
// stop that freezes tool calls and revokes operator sessions
// instead of being a static flag. Rejected, not implemented:
// installing those tools, offensive C2/lateral-movement/
// privesc chains, Kali scanners, MITM browser-session capture,
// wireless/hardware attacks, paid LLM APIs. Local lab only;
// no credential value is read, printed or stored here
// (docs/credential-isolation-r313.md).
//
// Why: the kill switch refuses new work, but three gaps
// remained. (1) A child process inheriting the whole parent
// environment inherits every secret in it. (2) An exception
// ("just this once, wider scope") with no expiry becomes the
// permanent rule. (3) Triggering the kill switch did not by
// itself revoke live operator sessions or freeze tool calls
// already planned — the flag was static. This module closes
// the three mechanically: allowlist env construction with
// secret-shaped names/values refused, time-boxed exceptions
// granted by a second person with a hard duration cap, and an
// emergency-stop state machine whose freeze is checked before
// every tool call and whose revocation list is applied to the
// real operator-session store.

const crypto = require('node:crypto');
const { revokeOperatorSession } = require('./operator-sessions');

const SECRET_NAME = /(KEY|TOKEN|SECRET|PASSWORD|PASSWD|AUTH|CREDENTIAL|PRIVATE|BEARER|SESSION|COOKIE|SEED|MNEMONIC)/i;
const SECRET_VALUE_SHAPES = Object.freeze([
  { name: 'private-key-block', pattern: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { name: 'bearer-token', pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{16,}/ },
  { name: 'aws-access-key', pattern: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'github-token', pattern: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
  { name: 'hex-private-key', pattern: /\b0x[0-9a-fA-F]{64}\b/ },
]);
const MAX_EXCEPTION_MINUTES = 60;
const DEFAULT_ENV_ALLOWLIST = Object.freeze([
  'PATH', 'HOME', 'LANG', 'LC_ALL', 'TZ', 'TERM', 'NODE_ENV',
]);

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function fail(message) {
  throw new Error(`credential-isolation: ${message}`);
}

// scanForSecretShapes(text) -> [{shape, index}] — names and
// positions only, never the matched value.
function scanForSecretShapes(text) {
  if (typeof text !== 'string') return [];
  const hits = [];
  for (const { name, pattern } of SECRET_VALUE_SHAPES) {
    const match = pattern.exec(text);
    if (match) hits.push({ shape: name, index: match.index });
  }
  return hits;
}

function redactSecretShapes(text) {
  let out = String(text);
  for (const { name, pattern } of SECRET_VALUE_SHAPES) {
    out = out.replace(new RegExp(pattern.source, 'g'), `[redacted:${name}]`);
  }
  return out;
}

// buildIsolatedEnv(baseEnv, {allowlist?, secretRefs?}) ->
// { env, included, dropped, refs }. Only allowlisted,
// non-secret-shaped variables pass. A secret-named variable is
// dropped even if allowlisted; a secret-shaped value is
// dropped even under an innocent name. Secrets the child
// genuinely needs are passed as references
// ({NAME: 'vault:...'}), never values — a ref that looks like
// a value is refused.
function buildIsolatedEnv(baseEnv, options = {}) {
  if (!isObj(baseEnv)) fail('baseEnv must be an object');
  const allowlist = options.allowlist || DEFAULT_ENV_ALLOWLIST;
  if (!Array.isArray(allowlist) || !allowlist.every(nonEmptyString)) {
    fail('allowlist must be a list of variable names');
  }
  const env = {};
  const included = [];
  const dropped = [];
  for (const name of allowlist) {
    if (!(name in baseEnv)) continue;
    const value = String(baseEnv[name]);
    if (SECRET_NAME.test(name)) {
      dropped.push({ name, reason: 'secret-shaped name, never inherited' });
      continue;
    }
    const shapes = scanForSecretShapes(value);
    if (shapes.length > 0) {
      dropped.push({
        name,
        reason: `value matches secret shape ${shapes[0].shape}`,
      });
      continue;
    }
    env[name] = value;
    included.push(name);
  }
  for (const name of Object.keys(baseEnv)) {
    if (!allowlist.includes(name)) {
      dropped.push({ name, reason: 'not on the allowlist' });
    }
  }
  const refs = {};
  const secretRefs = isObj(options.secretRefs) ? options.secretRefs : {};
  for (const [name, ref] of Object.entries(secretRefs)) {
    if (!nonEmptyString(ref) || !/^(vault|secret|ref):[A-Za-z0-9._/-]+$/.test(ref)) {
      fail(`secretRef for ${name} must be a reference like vault:<path>, never a value`);
    }
    if (scanForSecretShapes(ref).length > 0) {
      fail(`secretRef for ${name} looks like a secret value, refused`);
    }
    refs[name] = ref;
    env[name] = ref;
  }
  return { env, included, dropped, refs };
}

// grantException({id, scope, reason, requestedBy, grantedBy,
// grantedAt, minutes}) -> exception record. Second-person
// grant, narrow stated scope, hard duration cap: an exception
// that cannot expire is a policy change wearing a costume.
function grantException(input) {
  if (!isObj(input)) fail('exception record must be an object');
  for (const field of ['id', 'scope', 'reason', 'requestedBy', 'grantedBy']) {
    if (!nonEmptyString(input[field])) fail(`exception.${field} is required`);
  }
  if (input.requestedBy.trim() === input.grantedBy.trim()) {
    fail('exception must be granted by someone other than the requester');
  }
  if (input.scope.trim() === '*' || input.scope.trim().toLowerCase() === 'all') {
    fail('exception scope must be narrow and named, not * / all');
  }
  const grantedAt = Date.parse(input.grantedAt);
  if (Number.isNaN(grantedAt)) fail('exception.grantedAt must be an ISO date');
  if (!Number.isInteger(input.minutes) || input.minutes < 1
      || input.minutes > MAX_EXCEPTION_MINUTES) {
    fail(`exception.minutes must be 1..${MAX_EXCEPTION_MINUTES} — longer needs a policy change, not an exception`);
  }
  return {
    id: input.id.trim(),
    scope: input.scope.trim(),
    reason: input.reason.trim(),
    requestedBy: input.requestedBy.trim(),
    grantedBy: input.grantedBy.trim(),
    grantedAt: new Date(grantedAt).toISOString(),
    expiresAt: new Date(grantedAt + input.minutes * 60_000).toISOString(),
    minutes: input.minutes,
  };
}

function isExceptionActive(exception, nowIso, scope) {
  if (!isObj(exception)) return false;
  const now = Date.parse(nowIso);
  if (Number.isNaN(now)) return false;
  if (now < Date.parse(exception.grantedAt)
      || now >= Date.parse(exception.expiresAt)) return false;
  if (scope !== undefined && exception.scope !== scope) return false;
  return true;
}

// Emergency stop: freeze tool calls + revoke sessions, with an
// append-only hash-chained audit log. Unfreezing requires a
// different actor than the freezer and a stated reason — the
// person who panicked does not silently un-panic.
function createEmergencyStop() {
  let frozen = null;
  const revokedSessionIds = new Set();
  const audit = [];

  function log(action, actor, reason, at) {
    const entry = {
      seq: audit.length + 1, action, actor, reason, at,
      prevHash: audit.length > 0 ? audit[audit.length - 1].hash : null,
    };
    entry.hash = crypto.createHash('sha256')
      .update(JSON.stringify(entry), 'utf8').digest('hex');
    audit.push(entry);
    return entry;
  }

  function freeze({ actor, reason, at, sessionIds = [] } = {}) {
    if (!nonEmptyString(actor)) fail('freeze actor is required');
    if (!nonEmptyString(reason)) fail('freeze reason is required');
    if (Number.isNaN(Date.parse(at))) fail('freeze at must be an ISO date');
    if (!Array.isArray(sessionIds) || !sessionIds.every(nonEmptyString)) {
      fail('sessionIds must be a list of session ids to revoke');
    }
    frozen = { actor: actor.trim(), reason: reason.trim(), at };
    for (const id of sessionIds) revokedSessionIds.add(id);
    log('freeze', frozen.actor, frozen.reason, at);
    return status();
  }

  function unfreeze({ actor, reason, at } = {}) {
    if (frozen === null) fail('not frozen — nothing to unfreeze');
    if (!nonEmptyString(actor)) fail('unfreeze actor is required');
    if (!nonEmptyString(reason)) fail('unfreeze reason is required');
    if (actor.trim() === frozen.actor) {
      fail('unfreeze actor must differ from the freezer');
    }
    log('unfreeze', actor.trim(), reason.trim(), at);
    frozen = null;
    return status();
  }

  // Checked before every tool call. A live exception never
  // overrides a freeze.
  function assertToolCallAllowed({ tool, sessionId, exception, now } = {}) {
    if (frozen !== null) {
      fail(`tool call ${tool || '(unnamed)'} frozen by emergency stop `
        + `(${frozen.actor}: ${frozen.reason})`);
    }
    if (nonEmptyString(sessionId) && revokedSessionIds.has(sessionId)) {
      fail(`session ${sessionId} was revoked by emergency stop`);
    }
    if (exception !== undefined
        && !isExceptionActive(exception, now, exception.scope)) {
      fail(`exception ${exception.id || '(unnamed)'} is not active — expired exceptions grant nothing`);
    }
    return { allowed: true };
  }

  // Apply the revocation list to the real operator-session
  // store. Already-revoked/unknown ids are reported, not fatal:
  // the stop must complete.
  async function applyRevocations(storePath) {
    const results = [];
    for (const sessionId of revokedSessionIds) {
      try {
        await revokeOperatorSession({ storePath, sessionId });
        results.push({ sessionId, revoked: true });
      } catch (err) {
        results.push({ sessionId, revoked: false, error: err.code || err.message });
      }
    }
    return results;
  }

  function status() {
    return {
      frozen: frozen !== null,
      frozenBy: frozen ? frozen.actor : null,
      freezeReason: frozen ? frozen.reason : null,
      revokedSessionIds: [...revokedSessionIds],
      audit: audit.map((entry) => ({ ...entry })),
    };
  }

  return { freeze, unfreeze, assertToolCallAllowed, applyRevocations, status };
}

module.exports = {
  DEFAULT_ENV_ALLOWLIST,
  MAX_EXCEPTION_MINUTES,
  scanForSecretShapes,
  redactSecretShapes,
  buildIsolatedEnv,
  grantException,
  isExceptionActive,
  createEmergencyStop,
};
