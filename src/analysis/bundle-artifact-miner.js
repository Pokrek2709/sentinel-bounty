'use strict';
// Bundle / JS / API artifact miner (round 356, 20 Dec 2026).
//
// Sixth round of the r351-r359 hunter-methodology adoption:
// r351 routes a target, r352 maps its assets, r353 diffs feature
// siblings, r354 keeps unproven candidates, r355 mines history.
// r356 mines the artifacts themselves — JS bundles, HTML, JSON
// config, OpenAPI, GraphQL schema, source maps the operator
// already holds locally, pinned by ref + sha256 — and extracts
// the surface they name: routes, parameters, roles, feature
// flags, GraphQL operations, WebSocket endpoints/events, and
// API bases. Interesting surface (privileged or legacy route,
// client-side role gate, hidden flag, GraphQL mutation,
// non-production API base, secret-like material) comes back as
// a hypothesis (finding: false, severity: null, nextCheck
// attached), never a finding; `findings` is always empty and
// confirmation belongs to the r237 pre-draft gate + r299
// receipt + r300 blind falsifier elsewhere. Pure and offline:
// zero I/O, zero network, no crawling, no live target. The
// caller supplies artifact content; this module verifies the
// pin against that content and refuses unpinned or mismatched
// sources fail-closed. Secret-like values are never echoed:
// only a redaction marker, a sha256 prefix, and a length.

const crypto = require('node:crypto');

const ARTIFACT_KINDS = Object.freeze([
  'js-bundle', 'html', 'json-config', 'openapi', 'graphql-schema',
  'source-map', 'source-file',
]);
// Kinds a caller-supplied bundle is expected to cover by default.
// A local directory inventory (r361) declares its own expectation
// (source files), so missing-kind accounting stays honest per
// acquisition mode instead of penalizing a source tree for lacking
// a source map.
const DEFAULT_EXPECTED_KINDS = Object.freeze([
  'js-bundle', 'html', 'json-config', 'openapi', 'graphql-schema',
  'source-map',
]);
const MAX_PROVENANCE_IDS = 25;
const MAX_DETAIL_CONTEXTS = 25;
const CATEGORIES = Object.freeze([
  'route', 'parameter', 'role', 'feature-flag', 'graphql',
  'websocket', 'api-base', 'secret-like',
]);
const SCOPES = Object.freeze(['in', 'unknown', 'out']);
// Passive acquisition only. Anything that touched a live target
// to get the artifact is refused by name, not silently accepted.
const SOURCES = Object.freeze([
  'public-bundle', 'public-docs', 'package-registry', 'store-listing',
  'operator-supplied-local',
]);
const ACTIVE_SOURCES = Object.freeze([
  'crawler', 'crawling', 'scanner', 'enumeration', 'live-probe',
  'brute-force', 'fuzzing', 'port-scan', 'active-recon',
]);
const MAX_CONTENT_CHARS = 5000000;

const PRIVILEGED_SEGMENTS = new Set([
  'admin', 'superadmin', 'internal', 'debug', 'legacy', 'private',
  'staff', 'impersonate', 'act-as', 'backoffice', 'console',
]);
const PRIVILEGED_ROLES = new Set([
  'admin', 'superadmin', 'superuser', 'owner', 'staff', 'internal',
  'root', 'operator', 'support', 'moderator',
]);
const SENSITIVE_PARAMS = new Set([
  'userid', 'user_id', 'accountid', 'account_id', 'tenantid',
  'tenant_id', 'workspaceid', 'workspace_id', 'orgid', 'org_id',
  'ownerid', 'owner_id', 'customerid', 'customer_id', 'debug',
  'impersonate', 'actas', 'act_as', 'role', 'isadmin', 'is_admin',
  'admin', 'bypass', 'override',
]);
const ASSET_EXT = /\.(?:js|mjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|mp4|webm|pdf|zip|gz|txt|xml)$/i;

const NEXT_CHECK = Object.freeze({
  'privileged-or-legacy-route':
    'read current docs/source for the server-side guard on this route; '
    + 'a client-only gate is the falsifier to chase (r353), do not probe '
    + 'it without scope + user word (r351)',
  'sensitive-parameter':
    'check in pinned source/docs whether the server derives this '
    + 'identifier from the session or trusts the client value; record '
    + 'the untested case in the notebook (r354)',
  'client-side-role-gate':
    'diff the role check across siblings (r353) and look for the '
    + 'matching server-side authorization in pinned source/docs',
  'hidden-feature-flag':
    'map the flagged feature flow per sibling (r353) before touching '
    + 'anything; a flag that only hides UI is not an authorization',
  'graphql-mutation-surface':
    'read the pinned schema/docs for per-field authorization on this '
    + 'operation; record untested sibling operations in the notebook (r354)',
  'websocket-surface':
    'read pinned source/docs for handshake auth and per-channel '
    + 'authorization; do not connect without scope + user word (r351)',
  'non-production-api-base':
    'confirm from the official scope page whether this host is in '
    + 'scope at all (r351); non-production surface is context until then',
  'embedded-secret-like-material':
    'verify from vendor docs whether this key class is publishable or '
    + 'privileged; if privileged, treat as exposed and report the '
    + 'redacted hash only, never the value',
});

function fail(msg) { throw new Error(`bundle-artifact-miner: ${msg}`); }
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
  if (!list.includes(v)) fail(`${what} must be one of ${list.join('/')}, got ${JSON.stringify(v)}`);
  return v;
}
function rejectUnknown(obj, allowed, what) {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) {
      // Caller-supplied finding/severity/confirmed lands here too:
      // nobody self-promotes mined surface into a finding.
      fail(`${what} has unknown field ${JSON.stringify(k)}`);
    }
  }
}
function sha256Hex(content) {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

// Metadata is echoed in the output, so secret material smuggled
// into a title/ref/target is refused instead of republished.
const SECRET_ECHO = /\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}|(?:api[_-]?key|secret|token|password)\s*[:=]\s*\S{8,}/i;
function checkMetadata(value, what) {
  if (value !== null && SECRET_ECHO.test(value)) {
    fail(`${what} appears to contain secret material; redact it before supplying`);
  }
  return value;
}

function normalizeArtifact(raw, seen) {
  if (!isObj(raw)) fail('artifact must be an object');
  rejectUnknown(raw, [
    'id', 'kind', 'pin', 'content', 'scope', 'source', 'observedAt',
    'title',
  ], 'artifact');
  const id = reqStr(raw.id, 'artifact.id');
  if (seen.has(id)) fail(`duplicate artifact id ${id}`);
  seen.add(id);
  const kind = enumOf(raw.kind, ARTIFACT_KINDS, `artifact ${id}.kind`);
  if (!isObj(raw.pin)) fail(`artifact ${id} is unpinned: pin {ref, sha256} is required`);
  rejectUnknown(raw.pin, ['ref', 'sha256'], `artifact ${id}.pin`);
  const ref = checkMetadata(
    reqStr(raw.pin.ref, `artifact ${id}.pin.ref`), `artifact ${id}.pin.ref`);
  const sha = reqStr(raw.pin.sha256, `artifact ${id}.pin.sha256`).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha)) fail(`artifact ${id}.pin.sha256 must be 64 hex chars`);
  const content = reqStr(raw.content, `artifact ${id}.content`);
  if (content.includes('\0')) fail(`artifact ${id}.content contains NUL bytes (binary?)`);
  if (content.length > MAX_CONTENT_CHARS) {
    fail(`artifact ${id}.content exceeds ${MAX_CONTENT_CHARS} chars; split the artifact`);
  }
  const actual = sha256Hex(content);
  if (actual !== sha) {
    fail(`artifact ${id} hash mismatch: pin ${sha} != content ${actual}`);
  }
  const source = raw.source === undefined
    ? 'operator-supplied-local' : raw.source;
  if (ACTIVE_SOURCES.includes(source)) {
    fail(`artifact ${id}.source ${JSON.stringify(source)} is active acquisition; `
      + 'this miner only accepts passive local artifacts');
  }
  return {
    id,
    kind,
    pin: { ref, sha256: sha },
    pinned: true,
    scope: enumOf(raw.scope === undefined ? 'unknown' : raw.scope,
      SCOPES, `artifact ${id}.scope`),
    source: enumOf(source, SOURCES, `artifact ${id}.source`),
    observedAt: optStr(raw.observedAt, `artifact ${id}.observedAt`),
    title: checkMetadata(
      optStr(raw.title, `artifact ${id}.title`), `artifact ${id}.title`),
    content,
  };
}

// --- extraction helpers -------------------------------------------

function isTokenLikeSegment(seg) {
  return /^[0-9a-f]{32,}$/i.test(seg)
    || /^[A-Za-z0-9_-]{40,}$/.test(seg)
    || /^eyJ[A-Za-z0-9_-]{10,}/.test(seg);
}

// Normalize a raw path: template holes become :param, the query
// string is split off (parameter names kept, values never kept),
// token-like segments are redacted, trailing slash trimmed.
function normalizePath(raw) {
  let p = raw.trim();
  p = p.replace(/\$\{([^}]*)\}/g, (m, expr) => {
    const name = expr.trim().split('.').pop().replace(/[^A-Za-z0-9_]/g, '');
    return `:${name || 'param'}`;
  });
  p = p.replace(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g, ':$1');
  const qIndex = p.indexOf('?');
  const query = qIndex >= 0 ? p.slice(qIndex + 1) : '';
  if (qIndex >= 0) p = p.slice(0, qIndex);
  const hashIndex = p.indexOf('#');
  if (hashIndex >= 0) p = p.slice(0, hashIndex);
  p = p.split('/').map(
    (seg) => (isTokenLikeSegment(seg) ? '[redacted]' : seg)).join('/');
  if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
  const queryParams = query === '' ? [] : query.split('&')
    .map((kv) => kv.split('=')[0].trim())
    .filter((k) => /^[A-Za-z_][A-Za-z0-9_-]*$/.test(k));
  return { path: p, queryParams };
}

function looksLikeRoute(p) {
  if (!p.startsWith('/') || p.startsWith('//')) return false;
  if (p.length < 2 || p.length > 200) return false;
  if (/[\s<>"'`\\]/.test(p)) return false;
  if (ASSET_EXT.test(p)) return false;
  if (p.includes('..')) return false;
  if (!/[A-Za-z]/.test(p)) return false;
  return true;
}

function pathParamsOf(p) {
  const names = [];
  for (const m of p.matchAll(/:([A-Za-z_][A-Za-z0-9_]*)/g)) names.push(m[1]);
  for (const m of p.matchAll(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g)) names.push(m[1]);
  return names;
}

// Strip userinfo/query and redact token-like path segments from
// any URL before it is stored as a value.
function sanitizeUrl(raw) {
  try {
    const u = new URL(raw);
    const path = u.pathname.split('/').map(
      (seg) => (isTokenLikeSegment(seg) ? '[redacted]' : seg)).join('/');
    return `${u.protocol}//${u.host}${path === '/' ? '' : path}`;
  } catch {
    return null;
  }
}

function apiBaseOf(url) {
  try {
    const u = new URL(url);
    const segs = u.pathname.split('/').filter(Boolean);
    let prefix = '';
    if (segs[0] === 'api') {
      prefix = '/api';
      if (/^v\d+$/.test(segs[1] || '')) prefix += `/${segs[1]}`;
    } else if (/^v\d+$/.test(segs[0] || '')) {
      prefix = `/${segs[0]}`;
    }
    return `${u.protocol}//${u.host}${prefix}`;
  } catch {
    return null;
  }
}

const PLACEHOLDER = /^(?:x+|\*+|your[-_]|example|placeholder|changeme|redacted|undefined|null|true|false|test[-_]?token|sample|dummy)/i;

function extractSecrets(content, add) {
  const seenValues = new Set();
  const record = (secretKind, value, keyName) => {
    if (!value || value.length < 8 || PLACEHOLDER.test(value)) return;
    if (value.includes('${') || value.includes('process.env')) return;
    if (seenValues.has(value)) return;
    seenValues.add(value);
    const publishable = /^pk_(?:live|test)_/.test(value)
      || /publishable/i.test(keyName || '');
    add('secret-like', '[redacted]', {
      secretKind,
      classification: publishable ? 'publishable-like' : 'secret-like',
      valueSha256: sha256Hex(value).slice(0, 16),
      valueLength: value.length,
    }, `secret:${sha256Hex(value)}`);
  };
  const assign = /\b(api[_-]?key|apikey|publishable[_-]?key|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|password|passwd|secret|token)\b\s*[:=]\s*["'`]([^"'`\s]{8,})["'`]/gi;
  for (const m of content.matchAll(assign)) record(m[1].toLowerCase(), m[2], m[1]);
  for (const m of content.matchAll(/\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/g)) {
    record('bearer-token', m[1], 'bearer');
  }
  for (const m of content.matchAll(/\b(AKIA[0-9A-Z]{16})\b/g)) {
    record('aws-access-key-id', m[1], 'aws');
  }
  for (const m of content.matchAll(/\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g)) {
    record('github-token', m[1], 'github');
  }
  for (const m of content.matchAll(/\b(sk-(?:live|test|proj)-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/g)) {
    record('provider-token', m[1], 'provider');
  }
  for (const m of content.matchAll(/-----BEGIN [A-Z ]*PRIVATE KEY-----/g)) {
    // Marker only: the key body is never captured or hashed.
    record('private-key-marker', m[0], 'private-key');
  }
}

function extractFromArtifact(artifact, add) {
  const { content } = artifact;

  const addRoute = (rawPath, method) => {
    const { path, queryParams } = normalizePath(rawPath);
    if (!looksLikeRoute(path)) return;
    if (/^\/api(?:\/v\d+)?$/.test(path)) {
      add('api-base', path, { relative: true }, `api-base:${path}`);
      return;
    }
    const params = [...pathParamsOf(path), ...queryParams];
    add('route', path, {
      methods: method ? [method.toUpperCase()] : [],
      parameters: params,
    }, `route:${path}`);
    for (const name of pathParamsOf(path)) {
      add('parameter', name,
        { locations: ['path'], contexts: [path] }, `parameter:${name}`);
    }
    for (const name of queryParams) {
      add('parameter', name,
        { locations: ['query'], contexts: [path] }, `parameter:${name}`);
    }
  };

  const addAbsoluteUrl = (raw) => {
    if (raw.includes('${')) return; // template hole, not a real origin
    const clean = sanitizeUrl(raw);
    if (!clean) return;
    const base = apiBaseOf(raw);
    if (base) add('api-base', base, { relative: false }, `api-base:${base}`);
    try {
      const u = new URL(raw);
      const basePath = base ? new URL(base).pathname : '';
      if (u.pathname && u.pathname !== '/' && u.pathname !== basePath) {
        addRoute(u.pathname + (u.search || ''), null);
      }
    } catch { /* sanitizeUrl already validated */ }
  };

  // Method-bearing calls first, so the method lands on the route.
  const callRe = /\b(?:fetch|axios|api|client|http|request)\s*(?:\.\s*(get|post|put|patch|delete|head|options))?\s*\(\s*["'`]([^"'`]+)["'`]/gi;
  for (const m of content.matchAll(callRe)) {
    let method = m[1] || null;
    if (!method) {
      const tail = content.slice(m.index, m.index + 200);
      const mm = tail.match(/method\s*:\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["']/i);
      if (mm) method = mm[1];
    }
    if (/^https?:\/\//i.test(m[2])) addAbsoluteUrl(m[2]);
    else if (m[2].startsWith('/')) addRoute(m[2], method);
  }

  // Every quoted path / absolute URL string.
  const quoted = /(["'`])((?:\\.|(?!\1)[^\\])*?)\1/g;
  for (const m of content.matchAll(quoted)) {
    const s = m[2];
    if (s.length > 300) continue;
    if (/^https?:\/\//i.test(s)) addAbsoluteUrl(s);
    else if (s.startsWith('/')) addRoute(s, null);
  }
  // HTML attributes and OpenAPI path keys (unquoted in YAML).
  for (const m of content.matchAll(/(?:href|action)\s*=\s*["'](\/[^"']+)["']/gi)) {
    addRoute(m[1], null);
  }
  for (const m of content.matchAll(/^\s*["']?(\/[A-Za-z0-9_:{}\-/]+)["']?\s*:/gm)) {
    addRoute(m[1], null);
  }

  // Parameters read from the URL / query object.
  const paramRead = /\b(?:searchParams|params|query|urlParams)\s*\.\s*get\s*\(\s*["'`]([A-Za-z_][A-Za-z0-9_-]*)["'`]\s*\)/g;
  for (const m of content.matchAll(paramRead)) {
    add('parameter', m[1], { locations: ['query'], contexts: [] },
      `parameter:${m[1]}`);
  }
  const openApiParam = /["']?name["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_-]*)["']\s*,\s*["']?in["']?\s*:\s*["'](query|path|header)["']/g;
  for (const m of content.matchAll(openApiParam)) {
    add('parameter', m[1], { locations: [m[2]], contexts: [] },
      `parameter:${m[1]}`);
  }

  // Roles and permissions named in client-side gates.
  const addRole = (raw, kind) => {
    const name = raw.trim().toLowerCase().replace(/^role[_-]/, '');
    if (!/^[a-z][a-z0-9_:*-]*$/.test(name) || name.length > 60) return;
    add('role', name, { kinds: [kind] }, `role:${name}`);
  };
  for (const m of content.matchAll(/\b(?:hasRole|checkRole|requireRole|isRole|hasPermission|can)\s*\(\s*["'`]([A-Za-z][A-Za-z0-9_:*-]*)["'`]\s*\)/g)) {
    addRole(m[1], /permission|can/.test(m[0]) ? 'permission' : 'role');
  }
  for (const m of content.matchAll(/["']?\b(?:requiredRole|role|userRole)["']?\s*(?:={1,3}|:)\s*["'`]([A-Za-z][A-Za-z0-9_-]*)["'`]/g)) {
    addRole(m[1], 'role');
  }
  for (const m of content.matchAll(/["']?\broles["']?\s*:\s*\[([^\]]{0,300})\]/g)) {
    for (const r of m[1].matchAll(/["'`]([A-Za-z][A-Za-z0-9_-]*)["'`]/g)) {
      addRole(r[1], 'role');
    }
  }
  for (const m of content.matchAll(/\bROLE_([A-Z][A-Z0-9_]*)\b/g)) {
    addRole(m[1], 'role');
  }

  // Feature flags: lookups, flag maps, and constants.
  const addFlag = (name, state) => {
    if (!/^[A-Za-z][A-Za-z0-9_-]*$/.test(name) || name.length > 80) return;
    add('feature-flag', name, { states: [state] }, `feature-flag:${name}`);
  };
  for (const m of content.matchAll(/\b(?:isEnabled|featureFlag|flagEnabled|useFlag|isFeatureEnabled)\s*\(\s*["'`]([A-Za-z][A-Za-z0-9_-]*)["'`]\s*\)/g)) {
    addFlag(m[1], 'unknown');
  }
  for (const m of content.matchAll(/["']?\b(?:featureFlags|feature_flags|flags|features)["']?\s*[:=]\s*\{([^}]{0,3000})\}/g)) {
    for (const f of m[1].matchAll(/["']?([A-Za-z][A-Za-z0-9_-]*)["']?\s*:\s*(true|false|["'](?:on|off|enabled|disabled)["'])/g)) {
      const on = f[2] === 'true' || /on|enabled/.test(f[2]);
      addFlag(f[1], on ? 'enabled' : 'disabled');
    }
  }
  for (const m of content.matchAll(/\b(FF_[A-Z][A-Z0-9_]*|FEATURE_[A-Z][A-Z0-9_]*|ENABLE_[A-Z][A-Z0-9_]*)\b/g)) {
    addFlag(m[1], 'unknown');
  }

  // GraphQL operations and variables; schema Mutation fields.
  for (const m of content.matchAll(/\b(query|mutation|subscription)\s+([A-Z][A-Za-z0-9_]*)/g)) {
    add('graphql', m[2], { operations: [m[1]] }, `graphql:${m[1]}:${m[2]}`);
  }
  for (const m of content.matchAll(/["']?\boperationName["']?\s*:\s*["'`]([A-Za-z][A-Za-z0-9_]*)["'`]/g)) {
    add('graphql', m[1], { operations: ['unknown'] },
      `graphql:unknown:${m[1]}`);
  }
  for (const m of content.matchAll(/\btype\s+(Mutation|Subscription)\s*\{([^}]{0,3000})\}/g)) {
    const op = m[1].toLowerCase();
    const fieldsOnly = m[2].replace(/\([^)]*\)/g, ' ');
    for (const f of fieldsOnly.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*:/g)) {
      add('graphql', f[1], { operations: [op] }, `graphql:${op}:${f[1]}`);
    }
  }
  for (const m of content.matchAll(/\$([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[A-Za-z[]/g)) {
    add('parameter', m[1], { locations: ['graphql-variable'], contexts: [] },
      `parameter:${m[1]}`);
  }

  // WebSocket endpoints, namespaces, and events.
  for (const m of content.matchAll(/\bwss?:\/\/[^\s"'`<>\\)]+/g)) {
    const clean = sanitizeUrl(m[0]);
    if (clean) {
      add('websocket', clean, { kinds: ['endpoint'] },
        `websocket:endpoint:${clean}`);
    }
  }
  for (const m of content.matchAll(/\bnew\s+WebSocket\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g)) {
    const clean = /^wss?:\/\//i.test(m[1])
      ? sanitizeUrl(m[1]) : normalizePath(m[1]).path;
    if (clean) {
      add('websocket', clean, { kinds: ['endpoint'] },
        `websocket:endpoint:${clean}`);
    }
  }
  for (const m of content.matchAll(/\bio(?:\.connect)?\s*\(\s*["'`]([^"'`]+)["'`]\s*\)/g)) {
    const clean = /^https?:\/\//i.test(m[1])
      ? sanitizeUrl(m[1]) : normalizePath(m[1]).path;
    if (clean) {
      add('websocket', clean, { kinds: ['namespace'] },
        `websocket:namespace:${clean}`);
    }
  }
  for (const m of content.matchAll(/\b(?:socket|ws|channel)\s*\.\s*(?:emit|on|once)\s*\(\s*["'`]([A-Za-z][A-Za-z0-9_:.-]*)["'`]/g)) {
    add('websocket', m[1], { kinds: ['event'] },
      `websocket:event:${m[1]}`);
  }

  // Explicit API base configuration.
  const baseRe = /["']?\b(?:baseURL|baseUrl|apiBase|apiBaseUrl|api_base_url|API_BASE_URL|API_URL|apiUrl)["']?\s*[:=]\s*["'`]([^"'`]+)["'`]/g;
  for (const m of content.matchAll(baseRe)) {
    if (/^https?:\/\//i.test(m[1])) {
      const base = apiBaseOf(m[1]) || sanitizeUrl(m[1]);
      if (base) add('api-base', base, { relative: false }, `api-base:${base}`);
    } else if (m[1].startsWith('/') && m[1].length > 1) {
      const { path } = normalizePath(m[1]);
      add('api-base', path, { relative: true }, `api-base:${path}`);
    }
  }

  // --- TypeScript/TSX source patterns (r361) ----------------------
  // A source tree names surface differently from a bundle: routes
  // hang off a route-builder call, permissions are constants, role
  // names are string literals, flags are read through a selector,
  // and WebSocket events are an enum. The r360 Mattermost webapp
  // (4,518 TS/TSX) used all five; the bundle patterns above saw
  // almost none of it.
  const addBuilderRoute = (builder, suffix) => {
    const { path, queryParams } = normalizePath(suffix);
    if (!looksLikeRoute(path)) return;
    const value = `${builder}()${path}`;
    const params = [...pathParamsOf(path), ...queryParams];
    add('route', value, {
      methods: [], parameters: params, routeBuilders: [builder],
    }, `route:${value}`);
    for (const name of params) {
      add('parameter', name,
        { locations: ['path'], contexts: [value] },
        `parameter:${name}`);
    }
  };
  // `${Client4.getBaseRoute()}/channels/${channelId}/members`
  for (const m of content.matchAll(
    /\$\{[^}]*?\b(get[A-Za-z0-9]*Route)\s*\([^}]*\)\s*\}(\/[A-Za-z0-9_\-./${}]+)/g)) {
    addBuilderRoute(m[1], m[2]);
  }
  // `Client4.getUserRoute(userID) + '/custom_profile_attributes'`
  for (const m of content.matchAll(
    /\b(get[A-Za-z0-9]*Route)\s*\([^)]*\)\s*\+\s*["'`](\/[A-Za-z0-9_\-./${}]+)["'`]/g)) {
    addBuilderRoute(m[1], m[2]);
  }
  // Permission constants: `Permissions.CREATE_POST`.
  for (const m of content.matchAll(
    /\bPermissions\.([A-Z][A-Z0-9_]{2,})\b/g)) {
    addRole(m[1], 'permission');
  }
  // Role literals: 'system_admin', 'channel_user', 'team_guest'.
  for (const m of content.matchAll(
    /["'`]([a-z][a-z0-9]*_(?:admin|user|guest|member|owner))["'`]/g)) {
    addRole(m[1], 'role');
  }
  // Flag reads: getFeatureFlagValue(state, 'X'),
  // isFeatureFlagEnabled('X'), config.FeatureFlagX,
  // FeatureFlags.IsXEnabled().
  for (const m of content.matchAll(
    /\b(?:getFeatureFlagValue|isFeatureFlagEnabled|featureFlagEnabled)\s*\([^)]*?["'`]([A-Za-z][A-Za-z0-9_-]*)["'`]/g)) {
    addFlag(m[1], 'unknown');
  }
  for (const m of content.matchAll(
    /\.FeatureFlag([A-Z][A-Za-z0-9]*)\b/g)) {
    addFlag(m[1], 'unknown');
  }
  for (const m of content.matchAll(
    /\bFeatureFlags\.Is([A-Z][A-Za-z0-9]*)Enabled\s*\(/g)) {
    addFlag(m[1], 'unknown');
  }
  // WebSocket event enum: `WebSocketEvents.Posted`.
  for (const m of content.matchAll(
    /\bWeb[Ss]ocketEvents\.([A-Z][A-Za-z0-9]*)\b/g)) {
    add('websocket', m[1], { kinds: ['event'] },
      `websocket:event:${m[1]}`);
  }

  extractSecrets(content, add);
}

// --- merge + hypothesis classification ----------------------------

const SCOPE_RANK = { out: 0, unknown: 1, in: 2 };

function mergeDetail(target, extra) {
  for (const [k, v] of Object.entries(extra)) {
    if (Array.isArray(v)) {
      const cur = new Set(target[k] || []);
      for (const x of v) cur.add(x);
      target[k] = [...cur].sort();
    } else if (target[k] === undefined) {
      target[k] = v;
    }
  }
}

function hypothesisReasons(item) {
  const reasons = [];
  const v = item.value;
  const d = item.detail;
  if (item.category === 'route') {
    const segs = v.split('/').filter(Boolean)
      .map((s) => s.replace(/^:/, '').toLowerCase());
    if (segs.some((s) => PRIVILEGED_SEGMENTS.has(s))) {
      reasons.push({ kind: 'privileged-or-legacy-route', priority: 'high' });
    }
    if ((d.parameters || []).some(
      (p) => SENSITIVE_PARAMS.has(p.toLowerCase()))) {
      reasons.push({ kind: 'sensitive-parameter', priority: 'normal' });
    }
  } else if (item.category === 'parameter') {
    if (SENSITIVE_PARAMS.has(v.toLowerCase())) {
      reasons.push({ kind: 'sensitive-parameter', priority: 'normal' });
    }
  } else if (item.category === 'role') {
    if (PRIVILEGED_ROLES.has(v)
      || /(?:admin|delete|manage|impersonate|\*)/.test(v)) {
      const kinds = d.kinds || [];
      const permissionOnly = kinds.includes('permission')
        && !kinds.includes('role');
      reasons.push({
        kind: 'client-side-role-gate',
        // A permission constant alone (r361 source inventory) is
        // triage-normal; an actual role gate stays high.
        priority: permissionOnly && !/(?:admin|impersonate)/.test(v)
          ? 'normal' : 'high',
      });
    }
  } else if (item.category === 'feature-flag') {
    const states = d.states || [];
    if (states.includes('disabled')
      || (states.includes('enabled') && states.includes('disabled'))
      || /(?:beta|internal|admin|hidden|experimental)/i.test(v)) {
      reasons.push({ kind: 'hidden-feature-flag', priority: 'normal' });
    }
  } else if (item.category === 'graphql') {
    if ((d.operations || []).some(
      (o) => o === 'mutation' || o === 'subscription')) {
      reasons.push({ kind: 'graphql-mutation-surface', priority: 'normal' });
    }
  } else if (item.category === 'websocket') {
    const kinds = d.kinds || [];
    if (kinds.includes('endpoint') || kinds.includes('namespace')) {
      reasons.push({ kind: 'websocket-surface', priority: 'normal' });
    } else if (/(?:admin|private|room|join|impersonate)/i.test(v)) {
      reasons.push({ kind: 'websocket-surface', priority: 'high' });
    }
  } else if (item.category === 'api-base') {
    if (/(?:staging|stage|dev|test|internal|localhost|127\.0\.0\.1|\.local\b)/i.test(v)) {
      reasons.push({ kind: 'non-production-api-base', priority: 'high' });
    }
  } else if (item.category === 'secret-like') {
    if (d.classification === 'secret-like') {
      reasons.push({ kind: 'embedded-secret-like-material', priority: 'high' });
    }
  }
  return reasons;
}

function buildBundleArtifactMining(input) {
  if (!isObj(input)) fail('input must be an object');
  rejectUnknown(input, ['target', 'artifacts', 'expectedArtifactKinds'],
    'input');
  let expectedKinds = DEFAULT_EXPECTED_KINDS;
  if (input.expectedArtifactKinds !== undefined) {
    if (!Array.isArray(input.expectedArtifactKinds)
        || input.expectedArtifactKinds.length === 0) {
      fail('input.expectedArtifactKinds must be a non-empty array');
    }
    expectedKinds = [...new Set(input.expectedArtifactKinds.map(
      (k) => enumOf(k, ARTIFACT_KINDS, 'input.expectedArtifactKinds')))];
  }
  const target = checkMetadata(optStr(input.target, 'input.target'),
    'input.target');
  if (!Array.isArray(input.artifacts) || input.artifacts.length === 0) {
    fail('input.artifacts must be a non-empty array of pinned artifacts');
  }

  const seen = new Set();
  const artifacts = input.artifacts.map((a) => normalizeArtifact(a, seen));

  const byKey = new Map();
  const perArtifactCounts = new Map(artifacts.map((a) => [a.id, 0]));
  for (const artifact of artifacts) {
    const add = (category, value, detail, key) => {
      perArtifactCounts.set(artifact.id,
        perArtifactCounts.get(artifact.id) + 1);
      const existing = byKey.get(key);
      if (existing) {
        existing.occurrences += 1;
        if (!existing.artifactIdSet.has(artifact.id)) {
          existing.artifactIdSet.add(artifact.id);
          existing.artifactCount += 1;
          if (existing.artifactIds.length < MAX_PROVENANCE_IDS) {
            existing.artifactIds.push(artifact.id);
          }
        }
        if (SCOPE_RANK[artifact.scope] > SCOPE_RANK[existing.scope]) {
          existing.scope = artifact.scope;
        }
        mergeDetail(existing.detail, detail);
      } else {
        byKey.set(key, {
          category,
          value,
          detail: JSON.parse(JSON.stringify(detail)),
          artifactIds: [artifact.id],
          artifactIdSet: new Set([artifact.id]),
          artifactCount: 1,
          occurrences: 1,
          scope: artifact.scope,
        });
      }
    };
    extractFromArtifact(artifact, add);
  }

  const items = [...byKey.values()].sort((a, b) => {
    const c = CATEGORIES.indexOf(a.category) - CATEGORIES.indexOf(b.category);
    return c !== 0 ? c : a.value.localeCompare(b.value);
  });
  items.forEach((item, i) => {
    item.id = `item-${i + 1}`;
    item.artifactIdsTruncated =
      item.artifactCount > item.artifactIds.length;
    delete item.artifactIdSet;
    if (Array.isArray(item.detail.contexts)
        && item.detail.contexts.length > MAX_DETAIL_CONTEXTS) {
      item.detail.contexts =
        item.detail.contexts.slice(0, MAX_DETAIL_CONTEXTS);
      item.detail.contextsTruncated = true;
    }
  });

  const hypotheses = [];
  const contextOnly = [];
  for (const item of items) {
    const reasons = hypothesisReasons(item);
    if (item.scope === 'out') {
      item.disposition = 'context-only';
      contextOnly.push({
        itemId: item.id,
        reason: 'out of scope: context only, never touched',
      });
      continue;
    }
    item.needsScopeDecision = item.scope === 'unknown';
    if (reasons.length === 0) {
      item.disposition = 'inventory';
      continue;
    }
    item.disposition = 'hypothesis';
    const priority = reasons.some((r) => r.priority === 'high')
      ? 'high' : 'normal';
    hypotheses.push({
      id: `bundle-${item.id}`,
      itemId: item.id,
      artifactIds: item.artifactIds,
      category: item.category,
      value: item.value,
      kinds: reasons.map((r) => r.kind),
      observation:
        `${item.category} ${item.value} named in pinned artifact(s) `
        + item.artifactIds.join(', '),
      hypothesis:
        `mined ${reasons.map((r) => r.kind).join(' + ')} surface may `
        + 'be reachable or weakly guarded in current; the artifact '
        + 'alone proves neither',
      finding: false,
      severity: null,
      // Triage order only, never a severity.
      priority,
      scope: item.scope,
      needsScopeDecision: item.needsScopeDecision,
      touchAllowed: false,
      nextCheck: item.needsScopeDecision
        ? 'settle scope from the official page first (r351); then: '
          + reasons.map((r) => NEXT_CHECK[r.kind]).join('; ')
        : reasons.map((r) => NEXT_CHECK[r.kind]).join('; '),
      falsifier:
        'current pinned source/docs show the surface absent, '
        + 'server-side guarded on every sibling, or the key class '
        + 'publishable by design',
    });
  }

  const kindsPresent = [...new Set(artifacts.map((a) => a.kind))].sort();
  const missingKinds = expectedKinds.filter(
    (k) => !kindsPresent.includes(k));

  const warnings = [];
  if (missingKinds.length > 0) {
    warnings.push(
      `no pinned artifact for: ${missingKinds.join(', ')} — surface `
      + 'coverage is partial, counted unreachable in the denominator');
  }
  const emptyArtifacts = artifacts
    .filter((a) => perArtifactCounts.get(a.id) === 0).map((a) => a.id);
  if (emptyArtifacts.length > 0) {
    const listed = emptyArtifacts.slice(0, 10).join(', ');
    const more = emptyArtifacts.length > 10
      ? ` (+${emptyArtifacts.length - 10} more)` : '';
    warnings.push(
      `${emptyArtifacts.length} pinned artifact(s) with no surface `
      + `extracted: ${listed}${more}`);
  }
  if (artifacts.some((a) => a.kind === 'source-map')) {
    warnings.push(
      'source-map artifact present: original source may be recoverable '
      + 'from it; mine it as source, do not republish it');
  }
  const secretCount = items.filter(
    (i) => i.category === 'secret-like'
      && i.detail.classification === 'secret-like').length;
  if (secretCount > 0) {
    warnings.push(
      `${secretCount} secret-like value(s) redacted (hash only in output): `
      + 'verify publishable vs privileged before any other step');
  }
  const conflictingFlags = items.filter(
    (i) => i.category === 'feature-flag'
      && (i.detail.states || []).includes('enabled')
      && (i.detail.states || []).includes('disabled')).map((i) => i.value);
  if (conflictingFlags.length > 0) {
    warnings.push(
      `feature flag(s) both enabled and disabled across artifacts: `
      + conflictingFlags.join(', '));
  }
  const unknownScopeItems = items.filter((i) => i.scope === 'unknown').length;
  if (unknownScopeItems > 0) {
    warnings.push(
      `${unknownScopeItems} extracted item(s) have unknown scope: `
      + 'context until the official scope page decides them (r351)');
  }

  const inScope = items.filter((i) => i.scope === 'in').length;
  const unknownScope = unknownScopeItems;
  const denominator = {
    artifacts: artifacts.length,
    extractedItems: items.length,
    inScopeItems: inScope,
    unknownScopeItems: unknownScope,
    outOfScopeContextOnly: contextOnly.length,
    missingArtifactKinds: missingKinds.length,
    privateDuplicates: { status: 'unreachable' },
    // Honest total: every in/unknown item, every artifact kind not
    // yet mined, and the always-unreachable private duplicates.
    honestTotal: inScope + unknownScope + missingKinds.length + 1,
    // Settled = in-scope inventory with nothing to chase. Hypothesis
    // items, unknown-scope items, missing kinds, and private
    // duplicates stay unproven-or-unreachable.
    honestSettled: items.filter(
      (i) => i.scope === 'in' && i.disposition === 'inventory').length,
  };
  denominator.honestUnprovenOrUnreachable =
    denominator.honestTotal - denominator.honestSettled;

  const byCategory = {};
  for (const c of CATEGORIES) {
    byCategory[c] = items.filter((i) => i.category === c).length;
  }

  return {
    target,
    // Content is never echoed back: pins and metadata only.
    artifacts: artifacts.map(({ content, ...rest }) => rest),
    artifactKindsPresent: kindsPresent,
    missingArtifactKinds: missingKinds,
    items,
    hypotheses,
    contextOnly,
    findings: [],
    warnings,
    denominator,
    summary: {
      artifacts: artifacts.length,
      items: items.length,
      byCategory,
      hypotheses: hypotheses.length,
      highPriority: hypotheses.filter((h) => h.priority === 'high').length,
      contextOnly: contextOnly.length,
      needsScopeDecision: hypotheses.filter(
        (h) => h.needsScopeDecision).length,
      secretLikeRedacted: items.filter(
        (i) => i.category === 'secret-like').length,
    },
  };
}

module.exports = {
  buildBundleArtifactMining,
  ARTIFACT_KINDS, DEFAULT_EXPECTED_KINDS, CATEGORIES, SOURCES,
  ACTIVE_SOURCES, MAX_CONTENT_CHARS, MAX_PROVENANCE_IDS, sha256Hex,
};
