// Public-fetch invocation path (Phase 4, round 93): the CLI-facing
// orchestration for `sentinel fetch`.
//
// The adapter (`src/http/public-http-adapter.js`, round 90) is the
// gate and the transport. This module is the human-facing half: it
// resolves a URL against the public-target store, shows the preview,
// obtains the explicit human approval, and only then hands the
// request to the adapter. The order is the approved design, and the
// first failing step decides:
//
//   1. The URL parses as http(s) without credentials or an IP host
//      (INVALID_URL) — the same normalization the scope rule uses,
//      so `//` and `/../` tricks cannot escape the scope prefix.
//   2. The hostname is a registered public target
//      (PUBLIC_TARGET_NOT_REGISTERED) — unregistered, refused
//      outright, before any approval is spent or any DNS happens.
//   3. The kill switch is not triggered (KILL_SWITCH_ACTIVE).
//   4. The request path falls inside the target's registered scope
//      prefix (PUBLIC_HTTP_OUT_OF_SCOPE).
//   5. The preview is shown: GET only, no headers/body/credentials,
//      timeout and body cap. Nothing is executed yet.
//   6. When the operator presents a session token
//      (`--session-token`, round 98), the token is validated
//      against the local operator-session store (live: active,
//      inside its TTL, inside its lease) BEFORE the approval step
//      — so a dead session can never burn a one-time approval
//      token. A failure here is audited as
//      PUBLIC_FETCH_SESSION_INVALID (never the token); a success
//      is audited as PUBLIC_FETCH_SESSION_BOUND (session id,
//      target, URL — metadata only) and the session id rides the
//      result. No session token presented means no session check:
//      a fetch without --session-token behaves exactly as before.
//   7. Explicit human approval — exactly one of:
//      (a) interactive confirmation: the CLI's `confirm` callback
//          asks the operator (type YA); anything else denies, and
//          nothing is executed;
//      (b) a one-time token minted earlier by `fetch --mint-approval`,
//          bound to this exact URL/target/fingerprint, 5-minute
//          TTL, consumed BEFORE the adapter runs — so a fetch that
//          then fails (DNS included) still burns the approval.
//      There is deliberately no `--yes` flag: a standing approval
//      would defeat the gate this module exists to enforce.
//   7b. When the operator passes `--proxy host:port` (round 127,
//      docs/proxy-aware-fetch-v1.md), the value is parsed and
//      validated HERE, before the approval step — a misconfigured
//      proxy is refused as PROXY_CONFIG_INVALID and never burns
//      a one-time token. The adapter then runs in proxy mode:
//      no direct DNS resolution of the target, CONNECT + TLS
//      for https, absolute-form GET for http. Without --proxy
//      the adapter runs exactly as before (direct mode).
//   8. The adapter runs (its own gate re-validates everything:
//      kill switch, hostname, authorization reference, scope,
//      method, fingerprint, governor, the single-use in-process
//      approval, then DNS resolution AFTER the approval, refusing
//      non-public resolved addresses — or, in proxy mode, the
//      CONNECT/TLS step in place of DNS). A redirect is never followed:
//      a 3xx is returned as-is with `redirected: true`.
//
// Audit: this module appends metadata-only events for the steps the
// adapter does not cover — PUBLIC_FETCH_APPROVAL_MINTED (targetId,
// url, expiresAt; never the token), PUBLIC_FETCH_APPROVAL_DENIED,
// PUBLIC_FETCH_TOKEN_INVALID (never the presented token), and
// PUBLIC_FETCH_BLOCKED (pre-adapter refusals). The adapter's own
// PUBLIC_HTTP_REQUEST_ALLOWED / PUBLIC_HTTP_RESPONSE events are the
// record of the request itself. No event carries the response body,
// response headers, or the authorization reference. An audit-append
// failure never blocks the refusal it reports, but the result
// carries `auditLogged: false` so the CLI can exit 4 (audit
// integrity incident, the kill-switch/scope pattern).
//
// No function here touches a real socket or real DNS by itself:
// the transport and resolver are the adapter's injectable defaults
// (real `https.get` / `dns.promises.lookup`), and tests inject
// stubs. Nothing in this module is invoked against a real target in
// round 93 — the CLI is built and tested with stubs and fixtures
// only.
'use strict';

const path = require('node:path');
const { AuditLog } = require('../audit/audit-log');
const { ApprovalGate } = require('../policy/approval-gate');
const { PersistentKillSwitch } = require('../policy/persistent-kill-switch');
const { assertNotFrozenSync } = require('../policy/emergency-freeze');
const { RequestGovernor } = require('../policy/request-governor');
const { TargetRegistry, normalizeUrl } = require('../scope/target-registry');
const { PublicHttpAdapter } = require('./public-http-adapter');
const {
  storePathFor: publicTargetStorePathFor,
  findPublicTarget,
  buildTargetForAdapter,
  scopePrefixMatches,
} = require('../scope/public-target-store');
const {
  storePathFor: approvalStorePathFor,
  mintPublicFetchApproval,
  consumePublicFetchApproval,
  TOKEN_TTL_MS,
} = require('./public-fetch-approvals');
const {
  validateOperatorSession,
  storePathFor: sessionStorePathFor,
} = require('../policy/operator-sessions');

const SKILL_DIRECTORY = path.resolve(__dirname, '..', '..');
const PUBLIC_FETCH_TIMEOUT_MS = 5_000;
const PUBLIC_FETCH_MAX_BODY_BYTES = 1_048_576;
const MAX_TIMEOUT_MS = 60_000;
const MAX_BODY_BYTES = 10_485_760;
const FETCH_ACTION = 'http_probing';

function result(fetched, reason, detail = {}) {
  return { fetched, reason, ...detail };
}

function normalizeFetchLimits({ timeoutMs = PUBLIC_FETCH_TIMEOUT_MS, maxBodyBytes = PUBLIC_FETCH_MAX_BODY_BYTES } = {}) {
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new RangeError(`timeoutMs must be an integer from 1 to ${MAX_TIMEOUT_MS}.`);
  }
  if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1 || maxBodyBytes > MAX_BODY_BYTES) {
    throw new RangeError(`maxBodyBytes must be an integer from 1 to ${MAX_BODY_BYTES}.`);
  }
  return { timeoutMs, maxBodyBytes };
}

async function appendFetchAudit(auditLog, event, details) {
  try {
    await auditLog.append(event, details);
    return true;
  } catch {
    return false;
  }
}

// Validates an operator session token presented for this fetch.
// Returns { valid: true, sessionId, auditLogged } or
// { valid: false, reason, auditLogged }. A dead session is refused
// BEFORE the approval step, so it can never burn a one-time
// approval token. The audit event names the refusal or the
// binding; the token itself is never logged. An absent token
// (undefined/null/empty) means no session was presented and is not
// an error — the caller decides whether a token was presented.
async function validateFetchSession({ stateDir, sessionToken, auditLog, targetId, url, now }) {
  let validated;
  try {
    validated = await validateOperatorSession({ storePath: sessionStorePathFor(stateDir), token: sessionToken, now });
  } catch (error) {
    const reason = typeof error.code === 'string' ? error.code : 'OPERATOR_SESSION_NOT_FOUND';
    const auditLogged = await appendFetchAudit(auditLog, 'PUBLIC_FETCH_SESSION_INVALID', { targetId, url, reason });
    return { valid: false, reason, auditLogged };
  }
  const auditLogged = await appendFetchAudit(auditLog, 'PUBLIC_FETCH_SESSION_BOUND', { sessionId: validated.sessionId, targetId, url });
  return { valid: true, sessionId: validated.sessionId, auditLogged };
}

function sessionTokenPresented(sessionToken) {
  return typeof sessionToken === 'string' && sessionToken.trim() !== '';
}

function defaultDeps(stateDir, deps = {}) {
  return {
    killSwitch: deps.killSwitch || new PersistentKillSwitch({
      stateFile: path.join(stateDir, 'kill-switch.json'),
      skillDirectory: SKILL_DIRECTORY,
    }),
    auditLog: deps.auditLog || new AuditLog({
      logFile: path.join(stateDir, 'audit.jsonl'),
      skillDirectory: SKILL_DIRECTORY,
    }),
    requestGet: deps.requestGet,
    resolveHost: deps.resolveHost,
    proxyConnect: deps.proxyConnect,
    clock: deps.clock || (() => Date.now()),
  };
}

// Parses a --proxy value into { host, port }. The value is an
// explicit opt-in to proxy mode — but the endpoint itself is
// PINNED: only the platform egress proxy
// (hatch-egress-proxy:3128) is accepted (round 127, B2). A flag
// is not a pin: accepting any host:port would let a typo — or a
// hostile value — redirect every fetch (target hostname via
// CONNECT + SNI, full URL for HTTP) to an arbitrary proxy,
// including loopback (`localhost:3128`) or the metadata address
// (`169.254.169.254:80`). The VM has exactly one egress proxy;
// pointing at another one needs a code change and a review,
// not a flag typo. The value carries only host:port — never
// credentials, never a path: a value containing '@' or '/' is
// refused outright, so a platform credential from the
// environment proxy URL can never be pasted into argv (argv is
// visible in ps) or forwarded by the adapter.
// Throws RangeError on any malformed or non-allowlisted value;
// callers validate before the approval step so a typo never
// burns a token.
const EGRESS_PROXY_HOST = 'hatch-egress-proxy';
const EGRESS_PROXY_PORT = 3128;

function parseProxyEndpoint(value) {
  if (typeof value !== 'string' || value.trim() === '') throw new RangeError('fetch --proxy must be hatch-egress-proxy:3128.');
  const text = value.trim();
  if (text.includes('@') || text.includes('/')) throw new RangeError('fetch --proxy must be hatch-egress-proxy:3128 without credentials or a path.');
  const colon = text.lastIndexOf(':');
  if (colon <= 0 || colon === text.length - 1) throw new RangeError('fetch --proxy must be hatch-egress-proxy:3128.');
  let host = text.slice(0, colon);
  const portText = text.slice(colon + 1);
  if (!/^\d+$/.test(portText)) throw new RangeError('fetch --proxy must be hatch-egress-proxy:3128.');
  const port = Number(portText);
  if (host.startsWith('[')) {
    if (!host.endsWith(']')) throw new RangeError('fetch --proxy must be hatch-egress-proxy:3128.');
    host = host.slice(1, -1);
  }
  if (host === '' || /\s/.test(host)) throw new RangeError('fetch --proxy must be hatch-egress-proxy:3128.');
  if (host.toLowerCase() !== EGRESS_PROXY_HOST || port !== EGRESS_PROXY_PORT) {
    throw new RangeError('fetch --proxy must be hatch-egress-proxy:3128 (the platform egress proxy).');
  }
  return { host: EGRESS_PROXY_HOST, port: EGRESS_PROXY_PORT };
}

function renderPreviewText(preview) {
  return [
    'Public fetch preview — nothing has been sent yet.',
    `  Method: GET (only)`,
    `  URL: ${preview.url}`,
    `  Target: ${preview.targetId} (host ${preview.host}, scope ${preview.scope})`,
    `  Purpose: ${preview.purpose}`,
    `  Timeout: ${preview.timeoutMs} ms — body cap: ${preview.maxBodyBytes} bytes`,
    `  Estimated requests: ${preview.estimatedRequests} — headers: none — credentials: none`,
    `  Proxy: ${preview.proxy ? `${preview.proxy.host}:${preview.proxy.port} (operator-configured egress)` : 'direct (no proxy)'}`,
  ].join('\n');
}

// Resolves a URL to its fetch context: registered target, kill
// switch, scope prefix. Returns `{ allowed: true, context }` or
// `{ allowed: false, reason, targetId }`. The adapter re-validates
// every one of these rules itself; these pre-checks exist so the
// preview and the approval step never run for a request the gate
// would refuse anyway.
async function resolveFetchContext({ stateDir, url, timeoutMs, maxBodyBytes, proxy, deps }) {
  const limits = normalizeFetchLimits({ timeoutMs, maxBodyBytes });
  let normalized;
  try {
    normalized = normalizeUrl(url, 'request URL');
  } catch {
    return { allowed: false, reason: 'INVALID_URL', targetId: null };
  }
  const entry = await findPublicTarget(publicTargetStorePathFor(stateDir), normalized.hostname);
  if (!entry) {
    return { allowed: false, reason: 'PUBLIC_TARGET_NOT_REGISTERED', targetId: null };
  }
  const { killSwitch } = deps;
  const guard = await killSwitch.assertNotTriggered();
  if (!guard.allowed) {
    return { allowed: false, reason: guard.reason, targetId: entry.target_id };
  }
  // Emergency-stop freeze (round 324): module-level, so preview,
  // mint, and run refuse while frozen even for direct callers,
  // not only via the CLI choke point. Checked before any
  // approval token is minted or spent.
  const freeze = assertNotFrozenSync(stateDir, 'fetch');
  if (!freeze.allowed) {
    return { allowed: false, reason: freeze.reason, targetId: entry.target_id, freeze };
  }
  // Non-default ports are refused before any approval is spent
  // (round 127, B3): scope ignores the port, so without this a
  // URL like https://host:6379/ would make the adapter CONNECT
  // to an arbitrary port on a registered host (a TCP port-scan
  // oracle), or — if the port were forced to 443 — execute a
  // fetch to a port the approval was never bound to. WHATWG
  // parsing already strips the scheme's default port, so a
  // non-empty port here is always non-default.
  if (normalized.port !== '') {
    return { allowed: false, reason: 'NON_DEFAULT_PORT', targetId: entry.target_id };
  }
  if (!scopePrefixMatches(entry.scope, normalized.path)) {
    return { allowed: false, reason: 'PUBLIC_HTTP_OUT_OF_SCOPE', targetId: entry.target_id };
  }
  const registry = new TargetRegistry();
  const target = registry.register(buildTargetForAdapter(entry));
  const fingerprint = registry.getScopeFingerprint(target.targetId);
  const preview = {
    method: 'GET',
    url: normalized.normalized,
    targetId: target.targetId,
    host: entry.host,
    scope: entry.scope,
    purpose: entry.purpose,
    timeoutMs: limits.timeoutMs,
    maxBodyBytes: limits.maxBodyBytes,
    estimatedRequests: 1,
    scopeFingerprint: fingerprint,
    ...(proxy ? { proxy } : {}),
  };
  return {
    allowed: true,
    context: {
      entry, registry, target, fingerprint, preview,
      killSwitch, normalizedUrl: normalized.normalized,
    },
  };
}

async function previewPublicFetch({ stateDir, url, timeoutMs, maxBodyBytes, proxy, ...deps }) {
  const resolvedDeps = defaultDeps(stateDir, deps);
  let parsedProxy = null;
  if (proxy !== undefined && proxy !== null) {
    try {
      parsedProxy = parseProxyEndpoint(proxy);
    } catch {
      return { allowed: false, reason: 'PROXY_CONFIG_INVALID', targetId: null };
    }
  }
  const resolved = await resolveFetchContext({ stateDir, url, timeoutMs, maxBodyBytes, proxy: parsedProxy, deps: resolvedDeps });
  if (!resolved.allowed) return { allowed: false, reason: resolved.reason, targetId: resolved.targetId };
  return { allowed: true, preview: resolved.context.preview };
}

// Mints a one-time approval token for one exact URL, after the
// preview checks pass. The token is returned ONCE (the caller
// prints it to the operator); the store holds only its hash.
// When `sessionToken` is presented, the session is validated first:
// a dead session refuses the mint before any token exists.
async function mintPublicFetchApprovalFor({ stateDir, url, timeoutMs, maxBodyBytes, sessionToken, proxy, ...deps }) {
  const resolvedDeps = defaultDeps(stateDir, deps);
  let parsedProxy = null;
  if (proxy !== undefined && proxy !== null) {
    try {
      parsedProxy = parseProxyEndpoint(proxy);
    } catch {
      return { minted: false, reason: 'PROXY_CONFIG_INVALID', targetId: null, auditLogged: await appendFetchAudit(resolvedDeps.auditLog, 'PUBLIC_FETCH_BLOCKED', { targetId: null, url, reason: 'PROXY_CONFIG_INVALID' }) };
    }
  }
  const resolved = await resolveFetchContext({ stateDir, url, timeoutMs, maxBodyBytes, proxy: parsedProxy, deps: resolvedDeps });
  if (!resolved.allowed) {
    const auditLogged = await appendFetchAudit(resolvedDeps.auditLog, 'PUBLIC_FETCH_BLOCKED', { targetId: resolved.targetId, url, reason: resolved.reason });
    return { minted: false, reason: resolved.reason, targetId: resolved.targetId, auditLogged };
  }
  const { preview, fingerprint, target } = resolved.context;
  const now = resolvedDeps.clock();
  if (sessionTokenPresented(sessionToken)) {
    const session = await validateFetchSession({ stateDir, sessionToken, auditLog: resolvedDeps.auditLog, targetId: target.targetId, url: preview.url, now });
    if (!session.valid) {
      return { minted: false, reason: session.reason, targetId: target.targetId, auditLogged: session.auditLogged };
    }
  }
  const minted = await mintPublicFetchApproval({
    storePath: approvalStorePathFor(stateDir),
    targetId: target.targetId,
    url: preview.url,
    scopeFingerprint: fingerprint,
    proxy: parsedProxy,
    now,
  });
  const auditLogged = await appendFetchAudit(resolvedDeps.auditLog, 'PUBLIC_FETCH_APPROVAL_MINTED', { targetId: target.targetId, url: preview.url, expiresAt: new Date(minted.expiresAt).toISOString() });
  return { minted: true, token: minted.token, expiresAt: minted.expiresAt, preview, auditLogged };
}

// Runs a public fetch end to end. `approval` is exactly one of:
//   { kind: 'interactive', confirm } — confirm(preview) asks the
//     operator and resolves to true only on an explicit yes.
//   { kind: 'token', token } — a one-time token minted earlier.
// The token is consumed before the adapter runs; a fetch that then
// fails still burns it. The in-process ApprovalGate approval the
// adapter requires is created and approved here, bound to the same
// target/action/fingerprint — it is the mechanical half of the
// human approval above, not a second approval.
async function runPublicFetch({ stateDir, url, approval, timeoutMs, maxBodyBytes, sessionToken, proxy, ...deps }) {
  const resolvedDeps = defaultDeps(stateDir, deps);
  const limits = normalizeFetchLimits({ timeoutMs, maxBodyBytes });
  // Proxy validation comes FIRST, before the context resolves and
  // before any approval is spent: a misconfigured --proxy value
  // must never burn a one-time token (round 127).
  let parsedProxy = null;
  if (proxy !== undefined && proxy !== null) {
    try {
      parsedProxy = parseProxyEndpoint(proxy);
    } catch {
      const auditLogged = await appendFetchAudit(resolvedDeps.auditLog, 'PUBLIC_FETCH_BLOCKED', { targetId: null, url, reason: 'PROXY_CONFIG_INVALID' });
      return result(false, 'PROXY_CONFIG_INVALID', { targetId: null, auditLogged });
    }
  }
  const resolved = await resolveFetchContext({ stateDir, url, timeoutMs: limits.timeoutMs, maxBodyBytes: limits.maxBodyBytes, proxy: parsedProxy, deps: resolvedDeps });
  if (!resolved.allowed) {
    const auditLogged = await appendFetchAudit(resolvedDeps.auditLog, 'PUBLIC_FETCH_BLOCKED', { targetId: resolved.targetId, url, reason: resolved.reason });
    return result(false, resolved.reason, { targetId: resolved.targetId, auditLogged });
  }
  const { preview, fingerprint, target, registry, entry } = resolved.context;
  // A presented session token is validated BEFORE the approval
  // step, so a dead session refuses the fetch without spending a
  // one-time approval token (and, on the interactive path, the
  // refusal still comes after the operator typed YA — the YA is
  // not a stored credential, so nothing is lost but a keystroke;
  // documented as a known limitation in the session doc).
  let sessionId;
  if (sessionTokenPresented(sessionToken)) {
    const session = await validateFetchSession({ stateDir, sessionToken, auditLog: resolvedDeps.auditLog, targetId: target.targetId, url: preview.url, now: resolvedDeps.clock() });
    if (!session.valid) {
      return result(false, session.reason, { targetId: target.targetId, auditLogged: session.auditLogged });
    }
    sessionId = session.sessionId;
  }
  if (!approval || (approval.kind !== 'interactive' && approval.kind !== 'token')) {
    return result(false, 'PUBLIC_HTTP_APPROVAL_REQUIRED', { targetId: target.targetId });
  }
  if (approval.kind === 'interactive') {
    if (typeof approval.confirm !== 'function') {
      return result(false, 'PUBLIC_HTTP_APPROVAL_REQUIRED', { targetId: target.targetId });
    }
    let confirmed = false;
    try {
      confirmed = await approval.confirm(preview);
    } catch {
      confirmed = false;
    }
    if (!confirmed) {
      const auditLogged = await appendFetchAudit(resolvedDeps.auditLog, 'PUBLIC_FETCH_APPROVAL_DENIED', { targetId: target.targetId, url: preview.url });
      return result(false, 'PUBLIC_HTTP_APPROVAL_DENIED', { targetId: target.targetId, auditLogged });
    }
  } else {
    try {
      await consumePublicFetchApproval({
        storePath: approvalStorePathFor(stateDir),
        token: approval.token,
        targetId: target.targetId,
        url: preview.url,
        scopeFingerprint: fingerprint,
        proxy: parsedProxy,
        now: resolvedDeps.clock(),
      });
    } catch (error) {
      const reason = typeof error.code === 'string' ? error.code : 'PUBLIC_FETCH_TOKEN_NOT_FOUND';
      const auditLogged = await appendFetchAudit(resolvedDeps.auditLog, 'PUBLIC_FETCH_TOKEN_INVALID', { targetId: target.targetId, url: preview.url, reason });
      return result(false, reason, { targetId: target.targetId, auditLogged });
    }
  }
  const gate = new ApprovalGate({ clock: resolvedDeps.clock });
  const pending = gate.request({
    targetId: target.targetId,
    action: FETCH_ACTION,
    estimatedRequests: 1,
    scopeFingerprint: fingerprint,
    reason: 'public-fetch',
  });
  const approved = gate.approve(pending.requestId, { approver: approval.kind === 'token' ? 'operator-token' : 'operator' });
  if (!approved.allowed) {
    return result(false, approved.reason, { targetId: target.targetId });
  }
  const governor = RequestGovernor.fromTarget(target);
  const adapter = new PublicHttpAdapter({
    registry,
    approvalGate: gate,
    governor,
    killSwitch: resolvedDeps.killSwitch,
    auditLog: resolvedDeps.auditLog,
    timeoutMs: limits.timeoutMs,
    maxBodyBytes: limits.maxBodyBytes,
    ...(resolvedDeps.requestGet ? { requestGet: resolvedDeps.requestGet } : {}),
    ...(resolvedDeps.resolveHost ? { resolveHost: resolvedDeps.resolveHost } : {}),
    ...(parsedProxy ? { proxy: parsedProxy } : {}),
    ...(resolvedDeps.proxyConnect ? { proxyConnect: resolvedDeps.proxyConnect } : {}),
  });
  const response = await adapter.get({
    targetId: target.targetId,
    url: preview.url,
    authorizationRef: entry.authorization_reference,
    approvalId: approved.approvalId,
    estimatedRequests: 1,
    scopeFingerprint: fingerprint,
  });
  if (!response.allowed) {
    // The adapter's refusal carries a `cancellation` detail when the
    // kill switch aborted a request in flight (round 94 drill
    // finding: the orchestration dropped it, so the operator saw a
    // bare PROCESS_FAILED and could not tell a kill-switch abort
    // from any other process failure). Propagate it so the CLI
    // result — and the audit trail the operator reads — names the
    // cause. The same applies to `errorCode` (round 127 live-fetch
    // finding: a bare HTTP_ERROR with no code is undiagnosable —
    // ECONNRESET, ETIMEDOUT, and EPIPE tell very different
    // stories). No other adapter detail is forwarded: the refusal
    // reason stays the contract.
    return result(false, response.reason, {
      targetId: target.targetId,
      ...(sessionId ? { sessionId } : {}),
      ...(response.cancellation ? { cancellation: response.cancellation } : {}),
      ...(response.errorCode ? { errorCode: response.errorCode } : {}),
    });
  }
  return result(true, 'HTTP_COMPLETED', {
    targetId: target.targetId,
    url: preview.url,
    ...(sessionId ? { sessionId } : {}),
    statusCode: response.statusCode,
    contentLength: response.contentLength,
    truncated: response.truncated,
    redirected: response.redirected,
    headers: response.headers,
    body: response.body,
  });
}

module.exports = {
  PUBLIC_FETCH_TIMEOUT_MS,
  PUBLIC_FETCH_MAX_BODY_BYTES,
  MAX_TIMEOUT_MS,
  MAX_BODY_BYTES,
  TOKEN_TTL_MS,
  EGRESS_PROXY_HOST,
  EGRESS_PROXY_PORT,
  normalizeFetchLimits,
  parseProxyEndpoint,
  renderPreviewText,
  previewPublicFetch,
  mintPublicFetchApprovalFor,
  runPublicFetch,
};
