'use strict';
// Evidence pack for Web2 / mobile / extension (round 358,
// 20 Dec 2026).
//
// Eighth round of the r351-r359 hunter-methodology adoption:
// r351 routes a target, r352 maps its assets, r353 diffs feature
// siblings, r354 keeps unproven candidates, r355 mines history,
// r356 mines artifacts, r357 picks one path. r358 defines the
// pack that path must produce before anyone may call it a
// finding: redacted request/response pairs, screenshot/video
// metadata pinned by hash (media content itself never enters
// the pack), a dummy account/workspace map, ordered reproduction
// steps, an explicit falsifier with its control, timestamps on
// everything, and a hash chain binding the evidence in capture
// order. Pure and offline: zero I/O, zero network, no target,
// no account, no submit. The caller supplies the pack; this
// module judges its shape and refuses, fail-closed, when
// evidence is unpinned, redaction is missing or unproven,
// secret/PII-shaped material appears anywhere, the dummy map
// does not resolve, timestamps run backwards, the chain head
// does not recompute, or the word "confirmed" is claimed
// without the r237 pre-draft gate + r299 evidence receipt +
// r300 blind falsifier all recorded passed. Secret/PII values
// are never echoed, including in error messages: errors name
// the field path only. A pack is evidence packaging, not a
// finding: `finding: false`, `severity: null`, `findings: []`.

const crypto = require('node:crypto');

const SURFACE_KINDS = Object.freeze(['web2', 'mobile', 'extension']);
const CLAIM_STATUSES = Object.freeze([
  'hypothesis', 'needs-evidence', 'source-proven-runtime-unconfirmed',
  'confirmed',
]);
const ACCOUNT_MODELS = Object.freeze([
  'single-account', 'two-account', 'cross-workspace',
]);
const EVIDENCE_KINDS = Object.freeze([
  'request-response', 'screenshot', 'video',
]);
const FALSIFIER_OUTCOMES = Object.freeze([
  'not-run', 'supports', 'refutes', 'inconclusive',
]);
const GATE_STATES = Object.freeze(['passed', 'pending', 'failed', 'not-run']);
const METHODS = Object.freeze([
  'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS',
]);
const MEDIA_FORMATS = Object.freeze({
  screenshot: Object.freeze(['png', 'jpg', 'webp']),
  video: Object.freeze(['mp4', 'webm', 'mov']),
});
const SHA256_HEX = /^[0-9a-f]{64}$/;
const REDACTED = /^\[redacted(?::sha256:[0-9a-f]{8,16})?\]$/;
const DUMMY_ID = /^dummy-[a-z0-9][a-z0-9-]*$/;

// Header/body key names whose values must be redacted, never raw.
const SENSITIVE_KEYS = new Set([
  'authorization', 'cookie', 'set-cookie', 'x-api-key', 'api-key',
  'apikey', 'api_key', 'password', 'passwd', 'secret', 'token',
  'access-token', 'access_token', 'accesstoken', 'refresh-token',
  'refresh_token', 'session', 'session-id', 'sessionid', 'csrf',
  'x-csrf-token', 'private-key', 'private_key', 'otp', 'pin',
]);

// Secret/PII shapes scanned in every string. A match is refused
// by field path only; the matched value is never printed.
const SECRET_PATTERNS = Object.freeze([
  ['email address (PII)', /[A-Za-z0-9._%+-]+@(?!(?:[A-Za-z0-9-]+\.)*example\.(?:invalid|com)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}/],
  ['JWT-shaped token', /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/],
  ['bearer token', /\bbearer\s+(?!\[redacted\])\S+/i],
  ['known API-key prefix', /\b(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[A-Z0-9]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b/],
  ['private key block', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ['secret assignment', /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token)\s*[:=]\s*(?!\[redacted\])\S+/i],
  ['card-number shape (PII)', /\b(?:\d{4}[ -]){3}\d{4}\b/],
]);

function fail(msg) { throw new Error(`evidence-pack: ${msg}`); }
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function reqStr(v, what) {
  if (typeof v !== 'string' || v.trim() === '') fail(`${what} must be a non-empty string`);
  return v;
}
function optStr(v, what) {
  if (v === undefined || v === null) return null;
  return reqStr(v, what);
}
function enumOf(v, list, what) {
  if (!list.includes(v)) fail(`${what} must be one of ${list.join('/')}`);
  return v;
}
function rejectUnknown(obj, allowed, what) {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) {
      // Caller-supplied finding/severity/submitReady lands here
      // too: a pack never promotes itself.
      fail(`${what} has unknown field ${JSON.stringify(k)}`);
    }
  }
}
function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}
function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (isObj(value)) {
    const out = {};
    for (const k of Object.keys(value).sort()) out[k] = canonical(value[k]);
    return out;
  }
  return value;
}
// The pin hash a request/response item must carry: sha256 of the
// canonical JSON of the redacted pair exactly as supplied.
function requestResponseHash(request, response) {
  return sha256Hex(JSON.stringify(canonical({ request, response })));
}
function parseTimestamp(v, what) {
  reqStr(v, what);
  const t = Date.parse(v);
  if (!Number.isFinite(t) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}/.test(v)) {
    fail(`${what} must be an ISO-8601 timestamp`);
  }
  return t;
}

// Scan one string for secret/PII shapes; refuse by path only.
function scanString(value, pathLabel) {
  for (const [label, re] of SECRET_PATTERNS) {
    if (re.test(value)) {
      fail(`${pathLabel} contains unredacted ${label}; `
        + 'secret/PII values are never carried in a pack');
    }
  }
}
// Deep scan: sensitive keys must hold a redaction marker, every
// other string is shape-scanned. Returns sensitive field paths
// found (for the redaction-coverage check).
function scanValue(value, pathLabel, sensitivePaths) {
  if (typeof value === 'string') { scanString(value, pathLabel); return; }
  if (Array.isArray(value)) {
    value.forEach((v, i) => scanValue(v, `${pathLabel}[${i}]`, sensitivePaths));
    return;
  }
  if (isObj(value)) {
    for (const [k, v] of Object.entries(value)) {
      const child = `${pathLabel}.${k}`;
      if (SENSITIVE_KEYS.has(k.toLowerCase())) {
        sensitivePaths.push(child);
        if (typeof v !== 'string' || !REDACTED.test(v)) {
          fail(`${child} is a sensitive field and must be "[redacted]"`);
        }
      } else {
        scanValue(v, child, sensitivePaths);
      }
    }
  }
}

function validateRedaction(ev, label, sensitivePaths) {
  const r = ev.redaction;
  if (!isObj(r)) {
    fail(`${label}.redaction is missing: redaction must be `
      + 'recorded per evidence item, never assumed');
  }
  rejectUnknown(r, ['applied', 'fields', 'piiChecked', 'secretsChecked'],
    `${label}.redaction`);
  if (r.applied !== true) fail(`${label}.redaction.applied must be true`);
  if (r.piiChecked !== true) fail(`${label}.redaction.piiChecked must be true`);
  if (r.secretsChecked !== true) {
    fail(`${label}.redaction.secretsChecked must be true`);
  }
  if (!Array.isArray(r.fields)
    || !r.fields.every((f) => typeof f === 'string' && f.trim() !== '')) {
    fail(`${label}.redaction.fields must list the redacted field paths`);
  }
  // Every sensitive field present must be named as redacted:
  // a redaction block that does not cover the item is missing
  // redaction, however tidy it looks.
  for (const p of sensitivePaths) {
    const rel = p.slice(label.length + 1);
    const covered = r.fields.some(
      (f) => rel === f || rel.startsWith(`${f}.`));
    if (!covered) {
      fail(`${label}.redaction.fields does not cover sensitive `
        + `field ${rel}`);
    }
  }
  return [...r.fields];
}

function validatePin(ev, label) {
  if (!isObj(ev.pin)) {
    fail(`${label}.pin is missing: unpinned evidence is refused`);
  }
  rejectUnknown(ev.pin, ['ref', 'sha256'], `${label}.pin`);
  reqStr(ev.pin.ref, `${label}.pin.ref`);
  scanString(ev.pin.ref, `${label}.pin.ref`);
  if (typeof ev.pin.sha256 !== 'string' || !SHA256_HEX.test(ev.pin.sha256)) {
    fail(`${label}.pin.sha256 must be 64 lowercase hex`);
  }
  return { ref: ev.pin.ref, sha256: ev.pin.sha256 };
}

function validateUrl(url, label, sensitivePaths) {
  reqStr(url, label);
  let parsed;
  try { parsed = new URL(url); } catch { fail(`${label} must be a valid URL`); }
  if (parsed.username || parsed.password) {
    fail(`${label} carries userinfo; credentials never ride in a pack URL`);
  }
  for (const [k, v] of parsed.searchParams.entries()) {
    if (SENSITIVE_KEYS.has(k.toLowerCase())) {
      sensitivePaths.push(`${label}?${k}`);
      if (!REDACTED.test(v)) {
        fail(`${label} query parameter ${k} must be "[redacted]"`);
      }
    } else {
      scanString(v, `${label}?${k}`);
    }
  }
  for (const seg of parsed.pathname.split('/')) {
    if (seg.length >= 32 && /^[A-Za-z0-9_-]+$/.test(seg)) {
      fail(`${label} path carries a token-like segment; redact it`);
    }
  }
  scanString(`${parsed.origin}${parsed.pathname}`, label);
}

function validateRequestResponse(ev, label) {
  const sensitivePaths = [];
  if (!isObj(ev.request)) fail(`${label}.request is required`);
  if (!isObj(ev.response)) fail(`${label}.response is required`);
  rejectUnknown(ev.request, ['method', 'url', 'headers', 'body'],
    `${label}.request`);
  rejectUnknown(ev.response, ['status', 'headers', 'body'],
    `${label}.response`);
  enumOf(ev.request.method, METHODS, `${label}.request.method`);
  validateUrl(ev.request.url, `${label}.request.url`, sensitivePaths);
  for (const side of ['request', 'response']) {
    const headers = ev[side].headers;
    if (!isObj(headers)) fail(`${label}.${side}.headers must be an object`);
    for (const [k, v] of Object.entries(headers)) {
      if (typeof v !== 'string') {
        fail(`${label}.${side}.headers values must be strings`);
      }
      if (SENSITIVE_KEYS.has(k.toLowerCase())) {
        sensitivePaths.push(`${label}.${side}.headers.${k}`);
        if (!REDACTED.test(v)) {
          fail(`${label}.${side}.headers.${k} must be "[redacted]"`);
        }
      } else {
        scanString(v, `${label}.${side}.headers.${k}`);
      }
    }
    if (ev[side].body !== undefined && ev[side].body !== null) {
      scanValue(ev[side].body, `${label}.${side}.body`, sensitivePaths);
    }
  }
  if (!Number.isInteger(ev.response.status)
    || ev.response.status < 100 || ev.response.status > 599) {
    fail(`${label}.response.status must be an HTTP status integer`);
  }
  const fields = validateRedaction(ev, label, sensitivePaths);
  const computed = requestResponseHash(ev.request, ev.response);
  if (computed !== ev.pin.sha256) {
    fail(`${label}.pin.sha256 does not recompute over the redacted `
      + 'request/response pair; the pin does not bind this content');
  }
  return {
    method: ev.request.method,
    url: ev.request.url,
    status: ev.response.status,
    redactedFields: fields,
    contentVerified: true,
  };
}

function validateMedia(ev, label) {
  // Metadata + hash only: media bytes/base64 in the pack are
  // refused by the unknown-field check on the item itself.
  if (!isObj(ev.metadata)) fail(`${label}.metadata is required`);
  rejectUnknown(ev.metadata,
    ['format', 'width', 'height', 'durationSec', 'fps', 'filename'],
    `${label}.metadata`);
  enumOf(ev.metadata.format, MEDIA_FORMATS[ev.kind],
    `${label}.metadata.format`);
  for (const dim of ['width', 'height']) {
    if (!Number.isInteger(ev.metadata[dim]) || ev.metadata[dim] <= 0) {
      fail(`${label}.metadata.${dim} must be a positive integer`);
    }
  }
  if (ev.kind === 'video') {
    if (typeof ev.metadata.durationSec !== 'number'
      || !(ev.metadata.durationSec > 0)) {
      fail(`${label}.metadata.durationSec must be positive for video`);
    }
  } else if (ev.metadata.durationSec !== undefined) {
    fail(`${label}.metadata.durationSec applies to video only`);
  }
  if (ev.metadata.fps !== undefined
    && (typeof ev.metadata.fps !== 'number' || !(ev.metadata.fps > 0))) {
    fail(`${label}.metadata.fps must be positive`);
  }
  const filename = optStr(ev.metadata.filename, `${label}.metadata.filename`);
  if (filename) scanString(filename, `${label}.metadata.filename`);
  const fields = validateRedaction(ev, label, []);
  return {
    format: ev.metadata.format,
    width: ev.metadata.width,
    height: ev.metadata.height,
    durationSec: ev.kind === 'video' ? ev.metadata.durationSec : null,
    redactedFields: fields,
    // The hash pins media held outside the pack; the pack binds
    // it into the chain but cannot recompute bytes it must not
    // carry. Stated, never silently upgraded to verified.
    contentVerified: false,
  };
}

function validateEnvironment(env, surfaceKind) {
  if (!isObj(env)) fail('environment is required');
  rejectUnknown(env,
    ['surfaceKind', 'client', 'platform', 'browser', 'browserVersion',
      'appVersion', 'extensionVersion', 'os'],
    'environment');
  if (env.surfaceKind !== surfaceKind) {
    fail('environment.surfaceKind must match program.surfaceKind');
  }
  for (const k of ['client', 'platform', 'browser', 'browserVersion',
    'appVersion', 'extensionVersion', 'os']) {
    if (env[k] !== undefined) {
      reqStr(env[k], `environment.${k}`);
      scanString(env[k], `environment.${k}`);
    }
  }
  if (surfaceKind === 'web2' && !env.browser) {
    fail('environment.browser is required for web2 packs');
  }
  if (surfaceKind === 'mobile') {
    enumOf(env.platform, ['ios', 'android'], 'environment.platform');
    if (!env.appVersion) fail('environment.appVersion is required for mobile packs');
  }
  if (surfaceKind === 'extension') {
    if (!env.browser) fail('environment.browser is required for extension packs');
    if (!env.extensionVersion) {
      fail('environment.extensionVersion is required for extension packs');
    }
  }
  return { ...env };
}

function validateDummyMap(input, accountModel) {
  if (!Array.isArray(input.accounts) || input.accounts.length === 0) {
    fail('accounts must list at least one dummy account');
  }
  if (!Array.isArray(input.workspaces) || input.workspaces.length === 0) {
    fail('workspaces must list at least one dummy workspace');
  }
  const accounts = new Map();
  for (const [i, a] of input.accounts.entries()) {
    const label = `accounts[${i}]`;
    if (!isObj(a)) fail(`${label} must be an object`);
    rejectUnknown(a, ['id', 'role', 'ownership'], label);
    if (typeof a.id !== 'string' || !DUMMY_ID.test(a.id)) {
      fail(`${label}.id must be a dummy-* alias, never a real identifier`);
    }
    if (accounts.has(a.id)) fail(`duplicate account id ${a.id}`);
    reqStr(a.role, `${label}.role`);
    scanString(a.role, `${label}.role`);
    if (a.ownership !== 'own-dummy') {
      fail(`${label}.ownership must be "own-dummy": packs are built `
        + 'from own dummy accounts only');
    }
    accounts.set(a.id, { id: a.id, role: a.role, workspaceIds: [] });
  }
  const workspaces = new Map();
  for (const [i, w] of input.workspaces.entries()) {
    const label = `workspaces[${i}]`;
    if (!isObj(w)) fail(`${label} must be an object`);
    rejectUnknown(w, ['id', 'label', 'ownerAccountId', 'memberAccountIds'],
      label);
    if (typeof w.id !== 'string' || !DUMMY_ID.test(w.id)) {
      fail(`${label}.id must be a dummy-* alias, never a real identifier`);
    }
    if (workspaces.has(w.id)) fail(`duplicate workspace id ${w.id}`);
    reqStr(w.label, `${label}.label`);
    scanString(w.label, `${label}.label`);
    if (!accounts.has(w.ownerAccountId)) {
      fail(`${label}.ownerAccountId does not resolve to a dummy account`);
    }
    if (!Array.isArray(w.memberAccountIds) || w.memberAccountIds.length === 0) {
      fail(`${label}.memberAccountIds must be a non-empty array`);
    }
    const members = [...new Set(w.memberAccountIds)];
    if (members.length !== w.memberAccountIds.length) {
      fail(`${label}.memberAccountIds has duplicates`);
    }
    for (const m of members) {
      if (!accounts.has(m)) {
        fail(`${label}.memberAccountIds does not resolve: ${JSON.stringify(m)}`);
      }
      accounts.get(m).workspaceIds.push(w.id);
    }
    if (!members.includes(w.ownerAccountId)) {
      fail(`${label} owner must be a member of the workspace`);
    }
    workspaces.set(w.id, {
      id: w.id, label: w.label, ownerAccountId: w.ownerAccountId,
      memberAccountIds: members,
    });
  }
  if (accountModel === 'two-account' && accounts.size < 2) {
    fail('claim.accountModel two-account needs at least two dummy accounts');
  }
  if (accountModel === 'cross-workspace') {
    if (workspaces.size < 2) {
      fail('claim.accountModel cross-workspace needs at least two dummy workspaces');
    }
    const hasNonMember = [...accounts.values()].some(
      (a) => a.workspaceIds.length < workspaces.size);
    if (!hasNonMember) {
      fail('cross-workspace pack needs an account that is a '
        + 'non-member of some workspace, else nothing crosses');
    }
  }
  return { accounts, workspaces };
}

function buildEvidencePack(input) {
  if (!isObj(input)) fail('input must be an object');
  rejectUnknown(input,
    ['program', 'claim', 'environment', 'accounts', 'workspaces',
      'reproductionSteps', 'falsifier', 'evidence', 'createdAt',
      'expectedChainHead'],
    'input');
  const createdAtMs = parseTimestamp(input.createdAt, 'createdAt');

  if (!isObj(input.program)) fail('program is required');
  rejectUnknown(input.program, ['name', 'surfaceKind'], 'program');
  reqStr(input.program.name, 'program.name');
  scanString(input.program.name, 'program.name');
  enumOf(input.program.surfaceKind, SURFACE_KINDS, 'program.surfaceKind');
  const environment = validateEnvironment(
    input.environment, input.program.surfaceKind);

  if (!isObj(input.claim)) fail('claim is required');
  rejectUnknown(input.claim,
    ['id', 'statement', 'status', 'accountModel', 'gate', 'runtimeNote'],
    'claim');
  reqStr(input.claim.id, 'claim.id');
  scanString(input.claim.id, 'claim.id');
  reqStr(input.claim.statement, 'claim.statement');
  scanString(input.claim.statement, 'claim.statement');
  enumOf(input.claim.status, CLAIM_STATUSES, 'claim.status');
  enumOf(input.claim.accountModel, ACCOUNT_MODELS, 'claim.accountModel');
  const runtimeNote = optStr(input.claim.runtimeNote, 'claim.runtimeNote');
  if (runtimeNote) scanString(runtimeNote, 'claim.runtimeNote');

  if (!isObj(input.claim.gate)) {
    fail('claim.gate is required: gate state is recorded, never assumed');
  }
  rejectUnknown(input.claim.gate,
    ['preDraftGate', 'evidenceReceipt', 'blindFalsifier'], 'claim.gate');
  const gate = {};
  for (const k of ['preDraftGate', 'evidenceReceipt', 'blindFalsifier']) {
    gate[k] = enumOf(input.claim.gate[k], GATE_STATES, `claim.gate.${k}`);
  }

  const { accounts, workspaces } = validateDummyMap(
    input, input.claim.accountModel);

  // Evidence items, in capture order = chain order.
  if (!Array.isArray(input.evidence) || input.evidence.length === 0) {
    fail('evidence must list at least one pinned item');
  }
  const evidence = [];
  const evidenceIds = new Set();
  let prevCapturedMs = -Infinity;
  input.evidence.forEach((ev, i) => {
    const label = `evidence[${i}]`;
    if (!isObj(ev)) fail(`${label} must be an object`);
    rejectUnknown(ev,
      ['id', 'kind', 'seq', 'capturedAt', 'pin', 'redaction',
        'request', 'response', 'metadata', 'note'],
      label);
    reqStr(ev.id, `${label}.id`);
    scanString(ev.id, `${label}.id`);
    if (evidenceIds.has(ev.id)) fail(`duplicate evidence id ${ev.id}`);
    evidenceIds.add(ev.id);
    enumOf(ev.kind, EVIDENCE_KINDS, `${label}.kind`);
    if (ev.seq !== undefined && ev.seq !== i + 1) {
      fail(`${label}.seq must equal its chain position ${i + 1}`);
    }
    const capturedMs = parseTimestamp(ev.capturedAt, `${label}.capturedAt`);
    if (capturedMs > createdAtMs) {
      fail(`${label}.capturedAt is after pack createdAt`);
    }
    if (capturedMs < prevCapturedMs) {
      fail(`${label}.capturedAt runs backwards against chain order`);
    }
    prevCapturedMs = capturedMs;
    const pin = validatePin(ev, label);
    const note = optStr(ev.note, `${label}.note`);
    if (note) scanString(note, `${label}.note`);
    let detail;
    if (ev.kind === 'request-response') {
      if (ev.metadata !== undefined) {
        fail(`${label}.metadata applies to media evidence only`);
      }
      detail = validateRequestResponse(ev, label);
    } else {
      if (ev.request !== undefined || ev.response !== undefined) {
        fail(`${label} media evidence carries metadata+hash only`);
      }
      detail = validateMedia(ev, label);
    }
    evidence.push({
      id: ev.id, kind: ev.kind, seq: i + 1,
      capturedAt: ev.capturedAt, pin, note, ...detail,
      finding: false, severity: null,
    });
  });

  // Hash chain over the pinned items in capture order.
  let prevChainHash = sha256Hex(
    `evidence-pack:${input.claim.id}:${input.program.name}`);
  const chain = evidence.map((ev) => {
    const chainHash = sha256Hex(
      [prevChainHash, ev.seq, ev.id, ev.kind, ev.pin.sha256,
        ev.capturedAt].join(':'));
    const entry = {
      seq: ev.seq, evidenceId: ev.id, pinSha256: ev.pin.sha256,
      capturedAt: ev.capturedAt, prevChainHash, chainHash,
    };
    prevChainHash = chainHash;
    return entry;
  });
  const chainHead = prevChainHash;
  if (input.expectedChainHead !== undefined) {
    if (typeof input.expectedChainHead !== 'string'
      || !SHA256_HEX.test(input.expectedChainHead)) {
      fail('expectedChainHead must be 64 lowercase hex');
    }
    if (input.expectedChainHead !== chainHead) {
      fail('expectedChainHead does not recompute: the evidence '
        + 'chain was altered after it was sealed');
    }
  }

  // Reproduction steps.
  if (!Array.isArray(input.reproductionSteps)
    || input.reproductionSteps.length < 2) {
    fail('reproductionSteps needs at least two ordered steps');
  }
  const referenced = new Set();
  let prevStepMs = -Infinity;
  const steps = input.reproductionSteps.map((s, i) => {
    const label = `reproductionSteps[${i}]`;
    if (!isObj(s)) fail(`${label} must be an object`);
    rejectUnknown(s,
      ['step', 'actorAccountId', 'workspaceId', 'action', 'expected',
        'evidenceIds', 'at'],
      label);
    if (s.step !== i + 1) fail(`${label}.step must be ${i + 1} (ordered)`);
    if (!accounts.has(s.actorAccountId)) {
      fail(`${label}.actorAccountId does not resolve to a dummy account`);
    }
    if (s.workspaceId !== undefined && !workspaces.has(s.workspaceId)) {
      fail(`${label}.workspaceId does not resolve to a dummy workspace`);
    }
    reqStr(s.action, `${label}.action`);
    scanString(s.action, `${label}.action`);
    reqStr(s.expected, `${label}.expected`);
    scanString(s.expected, `${label}.expected`);
    if (!Array.isArray(s.evidenceIds)) {
      fail(`${label}.evidenceIds must be an array`);
    }
    for (const id of s.evidenceIds) {
      if (!evidenceIds.has(id)) {
        fail(`${label}.evidenceIds does not resolve: ${JSON.stringify(id)}`);
      }
      referenced.add(id);
    }
    let at = null;
    if (s.at !== undefined) {
      const ms = parseTimestamp(s.at, `${label}.at`);
      if (ms > createdAtMs) fail(`${label}.at is after pack createdAt`);
      if (ms < prevStepMs) fail(`${label}.at runs backwards`);
      prevStepMs = ms;
      at = s.at;
    }
    return {
      step: s.step, actorAccountId: s.actorAccountId,
      workspaceId: s.workspaceId || null, action: s.action,
      expected: s.expected, evidenceIds: [...s.evidenceIds], at,
    };
  });
  if (steps[steps.length - 1].evidenceIds.length === 0) {
    fail('final reproduction step must point at its evidence');
  }

  // Falsifier: the control that would kill the claim.
  if (!isObj(input.falsifier)) {
    fail('falsifier is required: a pack without its kill '
      + 'condition proves only that the author narrated it');
  }
  rejectUnknown(input.falsifier,
    ['statement', 'control', 'expectedIfFalse', 'outcome',
      'evidenceIds', 'runAt'],
    'falsifier');
  for (const k of ['statement', 'control', 'expectedIfFalse']) {
    reqStr(input.falsifier[k], `falsifier.${k}`);
    scanString(input.falsifier[k], `falsifier.${k}`);
  }
  enumOf(input.falsifier.outcome, FALSIFIER_OUTCOMES, 'falsifier.outcome');
  if (!Array.isArray(input.falsifier.evidenceIds)) {
    fail('falsifier.evidenceIds must be an array');
  }
  for (const id of input.falsifier.evidenceIds) {
    if (!evidenceIds.has(id)) {
      fail(`falsifier.evidenceIds does not resolve: ${JSON.stringify(id)}`);
    }
    referenced.add(id);
  }
  if (['supports', 'refutes'].includes(input.falsifier.outcome)
    && input.falsifier.evidenceIds.length === 0) {
    fail(`falsifier outcome ${input.falsifier.outcome} must point `
      + 'at its evidence');
  }
  let falsifierRunAt = null;
  if (input.falsifier.runAt !== undefined) {
    const ms = parseTimestamp(input.falsifier.runAt, 'falsifier.runAt');
    if (ms > createdAtMs) fail('falsifier.runAt is after pack createdAt');
    falsifierRunAt = input.falsifier.runAt;
  }

  const orphans = evidence.filter((ev) => !referenced.has(ev.id));
  if (orphans.length > 0) {
    fail(`evidence not referenced by any step or the falsifier: `
      + orphans.map((ev) => ev.id).join(', '));
  }

  // Claim-status discipline, fail-closed.
  const hasRequestResponse = evidence.some(
    (ev) => ev.kind === 'request-response');
  const hasMedia = evidence.some((ev) => ev.kind !== 'request-response');
  const status = input.claim.status;
  if (status === 'confirmed') {
    const unpassed = Object.entries(gate)
      .filter(([, v]) => v !== 'passed').map(([k]) => k);
    if (unpassed.length > 0) {
      fail(`claim.status confirmed without the gate: ${unpassed.join(', ')} `
        + 'not passed (r237 pre-draft + r299 receipt + r300 blind '
        + 'falsifier all required)');
    }
    if (input.falsifier.outcome !== 'supports') {
      fail('claim.status confirmed needs a falsifier outcome of supports');
    }
    if (!hasRequestResponse || !hasMedia) {
      fail('claim.status confirmed needs at least one redacted '
        + 'request/response pair and one screenshot/video item');
    }
  }
  if (status === 'source-proven-runtime-unconfirmed') {
    if (gate.preDraftGate !== 'passed' || gate.evidenceReceipt !== 'passed') {
      fail('source-proven-runtime-unconfirmed needs preDraftGate and '
        + 'evidenceReceipt passed');
    }
    if (!runtimeNote) {
      fail('source-proven-runtime-unconfirmed needs claim.runtimeNote '
        + 'naming the untested runtime condition');
    }
    if (input.falsifier.outcome === 'refutes') {
      fail('falsifier refutes the claim; it cannot stay '
        + 'source-proven-runtime-unconfirmed');
    }
  }
  if (input.falsifier.outcome === 'refutes' && status === 'confirmed') {
    fail('falsifier refutes a confirmed claim');
  }

  const missingClasses = [];
  if (!hasRequestResponse) missingClasses.push('request-response');
  if (!hasMedia) missingClasses.push('screenshot-or-video');
  let verdict;
  if (input.falsifier.outcome === 'refutes') verdict = 'falsified';
  else if (missingClasses.length > 0
    || ['not-run', 'inconclusive'].includes(input.falsifier.outcome)
    || status === 'needs-evidence') verdict = 'needs-evidence';
  else if (status === 'confirmed') verdict = 'confirmed-pack-ready';
  else verdict = 'pack-ready-for-gate';

  const checklist = [
    { item: 'redacted-request-response', ok: hasRequestResponse },
    { item: 'screenshot-or-video-metadata-hash', ok: hasMedia },
    { item: 'dummy-account-workspace-map', ok: true },
    { item: 'reproduction-steps', ok: true },
    { item: 'falsifier-with-control',
      ok: input.falsifier.outcome === 'supports' },
    { item: 'timestamps', ok: true },
    { item: 'evidence-chain', ok: true },
    { item: 'gate-recorded',
      ok: Object.values(gate).every((v) => v === 'passed') },
  ];

  return {
    program: { name: input.program.name, surfaceKind: input.program.surfaceKind },
    claim: {
      id: input.claim.id, statement: input.claim.statement,
      status, accountModel: input.claim.accountModel,
      runtimeConfirmed: status === 'confirmed',
      runtimeNote,
      finding: false, severity: null,
    },
    environment,
    createdAt: input.createdAt,
    verdict,
    gate,
    dummyMap: {
      accounts: [...accounts.values()],
      workspaces: [...workspaces.values()],
    },
    reproductionSteps: steps,
    falsifier: {
      statement: input.falsifier.statement,
      control: input.falsifier.control,
      expectedIfFalse: input.falsifier.expectedIfFalse,
      outcome: input.falsifier.outcome,
      evidenceIds: [...input.falsifier.evidenceIds],
      runAt: falsifierRunAt,
    },
    evidence,
    chain,
    chainHead,
    checklist,
    missingClasses,
    denominator: {
      evidenceItems: evidence.length,
      requestResponse: evidence.filter(
        (ev) => ev.kind === 'request-response').length,
      media: evidence.filter((ev) => ev.kind !== 'request-response').length,
      missingClasses: missingClasses.length,
      // Private duplicate status is unreachable from a local pack.
      privateDuplicates: { count: 1, status: 'unreachable' },
      honestTotal: evidence.length + missingClasses.length + 1,
      honestSettled: evidence.length,
      honestUnprovenOrUnreachable: missingClasses.length + 1,
    },
    summary: {
      accounts: accounts.size,
      workspaces: workspaces.size,
      steps: steps.length,
      evidenceItems: evidence.length,
      redactedFieldCount: evidence.reduce(
        (n, ev) => n + ev.redactedFields.length, 0),
    },
    findings: [],
  };
}

module.exports = {
  buildEvidencePack,
  requestResponseHash,
  SURFACE_KINDS,
  CLAIM_STATUSES,
  EVIDENCE_KINDS,
};
