// Public HTTP adapter (Phase 4 groundwork, round 90): the
// GET-only adapter for PUBLIC targets, behind the same
// activation gate as the local adapter — plus two rules the
// local adapter does not need.
//
// This module is the gate and the transport. It is invoked by
// exactly one command — `sentinel fetch` (round 93,
// src/http/public-fetch.js) — which resolves the target, shows the
// preview, and obtains the explicit human approval before calling
// get(). Nothing else calls it, and nothing in this round runs it
// against a real target: there is no registered target with a
// verified authorization reference, and the tests use a stub
// transport and a stub resolver only (no real socket, no real DNS).
// See docs/public-http-adapter-v1.md and
// docs/public-http-invocation-v1.md.
//
// The gate, in order — the first failing rule decides, the
// rest are never evaluated:
//   1. Kill switch not triggered (assertNotTriggered).
//   2. The URL parses and is http(s) (INVALID_URL).
//   3. The hostname is public: not localhost, not a
//      loopback name (NON_PUBLIC_HOST). IP-literal hosts
//      are refused later by the scope rule (URL_VALID: no
//      IP host), so a public target must be named by
//      domain.
//   4. The caller presents the target's authorization
//      reference and it matches the reference recorded at
//      registration (AUTHORIZATION_REFERENCE_MISMATCH; the
//      values are never logged — audit events carry
//      targetId and url only). An unregistered target
//      fails here as TARGET_NOT_REGISTERED.
//   5. Scope accepts the exact URL (SCOPE_*).
//   6. The target allows the http_probing method
//      (ACTION_NOT_ALLOWED).
//   7. The scope fingerprint matches (SCOPE_FINGERPRINT_MISMATCH).
//   8. Governor acquires a reservation for the hostname
//      (GOVERNOR_*).
//   9. The approval gate authorizes the single-use approval
//      (approval.reason).
//  10. DNS resolution of the hostname, AFTER the approval
//      (the lookup is part of the gated operation, not a
//      pre-gate probe): failure is DNS_RESOLUTION_FAILED;
//      any resolved address that is not public is
//      RESOLVED_NON_PUBLIC_HOST. The approval is consumed
//      by the attempt even when resolution fails — that is
//      the fail-closed cost of a single-use approval, and
//      the governor reservation is released.
//      In proxy mode (round 127, docs/proxy-aware-fetch-v1.md)
//      this step is replaced: the target hostname is NOT
//      resolved directly at all (the VM's DNS mapping is
//      synthetic CGNAT and meaningless) — instead the adapter
//      opens a CONNECT tunnel to the target through the
//      operator-configured egress proxy, then a TLS handshake
//      over the tunnel (servername = target hostname, default
//      CA verification). A CONNECT non-200 is
//      PROXY_CONNECT_FAILED; a TLS failure is
//      PROXY_TLS_FAILED. Both burn the approval the same way
//      a DNS failure does. The direct DNS gate is unchanged
//      and still refuses CGNAT — there is no CGNAT exemption
//      anywhere; proxy mode is a separate, explicitly opted-in
//      path, and the proxy itself never receives a credential
//      (none is needed from this VM).
//  11. Audit append HTTP_REQUEST_ALLOWED (AUDIT_UNAVAILABLE
//      on failure).
//  12. Worker lease, then the request itself: GET-only,
//      5 s timeout by default, 1 MiB body cap, headers
//      redacted, redirects recorded but NEVER followed,
//      kill-switch polling every 100 ms, cleanup awaited
//      (the unregister discipline of the local adapter,
//      round 47).
//
// Node stdlib only. Invoked only by `sentinel fetch` (round 93).
'use strict';

const dns = require('node:dns');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const { redact } = require('../audit/audit-log');

function result(allowed, reason, detail = {}) {
  return Object.freeze({ allowed, reason, ...detail });
}

// Is an IPv4 address public (globally routable)? Refuses
// loopback, private (RFC 1918), link-local (incl. the cloud
// metadata address 169.254.169.254), CGNAT, documentation /
// benchmarking / TEST-NET ranges, multicast, and reserved
// space. The check is on the address the hostname resolved
// to — a DNS name that resolves to a private address is an
// SSRF attempt, not a public target.
function isPublicIpv4(address) {
  const parts = address.split('.').map((part) => Number(part));
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  const [a, b] = parts;
  if (a === 0) return false;
  if (a === 10) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0 && parts[2] === 0) return false;
  if (a === 192 && b === 0 && parts[2] === 2) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && parts[2] === 100) return false;
  if (a === 203 && b === 0 && parts[2] === 113) return false;
  if (a >= 224) return false;
  return true;
}

// Is an IPv6 address public? Refuses loopback, unspecified,
// link-local, unique-local, IPv4-mapped (checked against the
// embedded IPv4 rules), documentation, and multicast.
function isPublicIpv6(address) {
  const lower = address.toLowerCase();
  if (lower === '::1' || lower === '::') return false;
  if (lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) return false;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return false;
  if (lower.startsWith('ff')) return false;
  if (lower.startsWith('2001:db8')) return false;
  const mapped = lower.match(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/);
  if (mapped) return isPublicIpv4(mapped[1]);
  return true;
}

function isPublicAddress(address) {
  if (typeof address !== 'string' || address === '') return false;
  if (net.isIP(address) === 4) return isPublicIpv4(address);
  if (net.isIP(address) === 6) return isPublicIpv6(address);
  return false;
}

// Is a hostname public by name alone (before DNS)? Refuses
// localhost in any case. IP literals are left to the scope
// rule (URL_VALID refuses IP hosts) and to the resolved-
// address check below.
function isPublicHostname(hostname) {
  return hostname.toLowerCase() !== 'localhost';
}

// Proxy-mode target hostnames (round 127, B1). Direct mode's DNS
// gate refuses loopback and IP-literal hosts after resolution;
// proxy mode skips direct resolution, so this pre-transport check
// is the control that replaces it: a bracketed IPv6 literal
// ([::1], [::ffff:7f00:1]) or a *.localhost name must never
// become a CONNECT target — the proxy would dial its own
// loopback. Unbracketed IP literals are refused by the scope
// rule (normalizeUrl) before this point, and 'localhost' itself
// by isPublicHostname above; this function only adds what those
// two miss.
function isProxyTargetHostname(hostname) {
  if (typeof hostname !== 'string' || hostname === '') return false;
  const lower = hostname.toLowerCase();
  if (lower === 'localhost' || lower.endsWith('.localhost')) return false;
  const bare = lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
  if (net.isIP(bare)) return false;
  return true;
}

// Is a proxy endpoint well-formed? A proxy is { host, port }:
// a non-empty hostname (no userinfo, no path, no whitespace)
// and a port 1-65535. The endpoint is operator-configured
// egress infrastructure: the invocation layer pins it to the
// exact egress proxy (hatch-egress-proxy:3128, round 127, B2)
// — never by the URL, never by environment. No credential is
// ever attached: the egress proxy needs no authentication from
// this VM (verified round 127), and the
// platform credential in the environment proxy URL must never
// be read, passed, or logged.
function isValidProxyEndpoint(proxy) {
  if (!proxy || typeof proxy !== 'object' || Array.isArray(proxy)) return false;
  if (typeof proxy.host !== 'string' || proxy.host.trim() === '') return false;
  if (/\s/.test(proxy.host) || proxy.host.includes('@') || proxy.host.includes('/')) return false;
  if (!Number.isInteger(proxy.port) || proxy.port < 1 || proxy.port > 65535) return false;
  return true;
}

// Default CONNECT + TLS step for proxy mode (round 127).
// Opens a CONNECT tunnel to targetHost:targetPort through the
// proxy, then a TLS handshake over the tunnel with servername
// = target hostname and Node's default CA verification
// (rejectUnauthorized: true — never disabled, no custom CA).
// The proxy therefore cannot silently substitute a certificate:
// an untrusted issuer fails the handshake here, before any
// request bytes are sent. Calls onSocket(tlsSocket) on success
// or onError(error) with error.code PROXY_CONNECT_FAILED
// (CONNECT non-200 / request error / unexpected pre-tunnel
// data) or PROXY_TLS_FAILED (handshake failure). Returns the
// in-flight CONNECT request so the caller can destroy it on
// timeout or kill-switch cancel. Never sends credentials.
function defaultProxyConnect({ proxy, targetHost, targetPort, onSocket, onError }) {
  const connectReq = http.request({
    host: proxy.host,
    port: proxy.port,
    method: 'CONNECT',
    path: `${targetHost}:${targetPort}`,
    headers: { Host: `${targetHost}:${targetPort}` },
  });
  let settled = false;
  const fail = (code, cause, extras) => {
    if (settled) return;
    settled = true;
    const error = new Error(code === 'PROXY_TLS_FAILED' ? 'proxy TLS handshake failed' : 'proxy CONNECT failed');
    error.code = code;
    if (cause && typeof cause.code === 'string') error.causeCode = cause.code;
    if (extras && typeof extras === 'object') Object.assign(error, extras);
    try { connectReq.destroy(); } catch { /* already gone */ }
    onError(error);
  };
  connectReq.once('error', (error) => fail('PROXY_CONNECT_FAILED', error));
  connectReq.once('connect', (res, socket, head) => {
    if (res.statusCode !== 200) {
      try { socket.destroy(); } catch { /* already gone */ }
      // A 407 here is the proxy asking for credentials: the
      // answer is never to send any — the adapter has none
      // and never reads HTTP_PROXY/HTTPS_PROXY (round 127,
      // M3). The status code is the only proxy response
      // detail that reaches the audit event (round 127, M4);
      // headers and body are discarded unread.
      fail('PROXY_CONNECT_FAILED', null, { proxyStatusCode: res.statusCode });
      return;
    }
    if (head && head.length > 0) {
      try { socket.destroy(); } catch { /* already gone */ }
      fail('PROXY_CONNECT_FAILED');
      return;
    }
    const tlsSocket = tls.connect({ socket, servername: targetHost, rejectUnauthorized: true });
    tlsSocket.once('secureConnect', () => {
      if (settled) {
        try { tlsSocket.destroy(); } catch { /* already gone */ }
        return;
      }
      settled = true;
      onSocket(tlsSocket);
    });
    tlsSocket.once('error', (error) => fail('PROXY_TLS_FAILED', error));
  });
  connectReq.end();
  return connectReq;
}

// Default GET transport. Direct mode is unchanged: (https|http).get
// on the URL. Proxy mode (transport.proxy set): HTTP targets use
// an absolute-form GET sent to the proxy; HTTPS targets use the
// already-established tunnel socket via createConnection (the
// socket is a TLSSocket verified in the CONNECT step, so no
// second handshake happens). Only Host and Connection headers
// are sent — no credentials, no user-agent, nothing else.
function defaultRequestGet(requestUrl, callback, transport) {
  if (!transport || !transport.proxy) {
    return (requestUrl.protocol === 'https:' ? https : http).get(requestUrl, callback);
  }
  const { proxy, socket } = transport;
  if (requestUrl.protocol === 'https:') {
    // The tunnel socket is passed straight through: it is already
    // a verified TLSSocket for the target (servername checked in
    // the CONNECT step). Do NOT pass `agent: false` here — with
    // agent:false Node ignores the socket from createConnection
    // and wraps it in a second TLS layer, which fails with
    // EPROTO "wrong version number" on the first write (round
    // 127 live-fetch finding, reproduced and pinned by the
    // real-transport test below). Do NOT pass `servername`
    // either: the name was already verified in the CONNECT step,
    // and nothing here re-verifies it.
    const req = https.request({
      host: requestUrl.hostname,
      port: requestUrl.port ? Number(requestUrl.port) : 443,
      path: `${requestUrl.pathname}${requestUrl.search}`,
      method: 'GET',
      headers: { Host: requestUrl.host, Connection: 'close' },
      createConnection: () => socket,
    }, callback);
    req.end();
    return req;
  }
  const req = http.request({
    host: proxy.host,
    port: proxy.port,
    method: 'GET',
    path: requestUrl.toString(),
    headers: { Host: requestUrl.host, Connection: 'close' },
  }, callback);
  req.end();
  return req;
}

class PublicHttpAdapter {
  #registry;
  #approvalGate;
  #governor;
  #killSwitch;
  #audit;
  #timeoutMs;
  #maxBodyBytes;
  #pollIntervalMs;
  #requestGet;
  #resolveHost;
  #proxy;
  #proxyConnect;

  constructor({ registry, approvalGate, governor, killSwitch, auditLog, timeoutMs = 5_000, maxBodyBytes = 1_048_576, pollIntervalMs = 100, requestGet, resolveHost, proxy = null, proxyConnect } = {}) {
    if (!registry || typeof registry.evaluate !== 'function' || typeof registry.getScopeFingerprint !== 'function' || typeof registry.getAuthorizationReference !== 'function') throw new TypeError('registry is required.');
    if (!approvalGate || typeof approvalGate.authorize !== 'function') throw new TypeError('approvalGate is required.');
    if (!governor || typeof governor.acquire !== 'function' || typeof governor.release !== 'function') throw new TypeError('governor is required.');
    if (!killSwitch || typeof killSwitch.assertNotTriggered !== 'function' || typeof killSwitch.registerWorker !== 'function') throw new TypeError('killSwitch is required.');
    if (!auditLog || typeof auditLog.append !== 'function') throw new TypeError('auditLog is required.');
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1) throw new RangeError('timeoutMs must be a positive integer.');
    if (!Number.isInteger(maxBodyBytes) || maxBodyBytes < 1) throw new RangeError('maxBodyBytes must be a positive integer.');
    if (!Number.isInteger(pollIntervalMs) || pollIntervalMs < 10) throw new RangeError('pollIntervalMs must be at least 10ms.');
    if (proxy !== null && !isValidProxyEndpoint(proxy)) throw new TypeError('proxy must be { host, port } with port 1-65535, no userinfo.');
    if (proxyConnect !== undefined && typeof proxyConnect !== 'function') throw new TypeError('proxyConnect must be a function.');
    this.#registry = registry;
    this.#approvalGate = approvalGate;
    this.#governor = governor;
    this.#killSwitch = killSwitch;
    this.#audit = auditLog;
    this.#timeoutMs = timeoutMs;
    this.#maxBodyBytes = maxBodyBytes;
    this.#pollIntervalMs = pollIntervalMs;
    this.#requestGet = requestGet || defaultRequestGet;
    this.#resolveHost = resolveHost || ((hostname) => dns.promises.lookup(hostname, { all: true }));
    this.#proxy = proxy === null ? null : { host: proxy.host, port: proxy.port };
    this.#proxyConnect = proxyConnect || defaultProxyConnect;
  }

  async get({ targetId, url, authorizationRef, approvalId, estimatedRequests = 1, scopeFingerprint }) {
    const kill = await this.#killSwitch.assertNotTriggered();
    if (!kill.allowed) return result(false, kill.reason);
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      return result(false, 'INVALID_URL');
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      await this.#audit.append('PUBLIC_HTTP_BLOCKED', { targetId, url, reason: 'INVALID_URL' });
      return result(false, 'INVALID_URL');
    }
    if (!isPublicHostname(parsed.hostname)) {
      await this.#audit.append('PUBLIC_HTTP_BLOCKED', { targetId, url, reason: 'NON_PUBLIC_HOST' });
      return result(false, 'NON_PUBLIC_HOST');
    }
    // Non-default ports are refused before any approval is spent
    // (round 127, B3): scope ignores the port, so without this a
    // URL like https://host:6379/ would make the adapter CONNECT
    // to an arbitrary port on a registered host (a TCP port-scan
    // oracle), or — if the port were forced to 443 — execute a
    // fetch to a port the approval was never bound to. WHATWG
    // parsing already strips the scheme's default port, so a
    // non-empty port here is always non-default.
    if (parsed.port !== '') {
      await this.#audit.append('PUBLIC_HTTP_BLOCKED', { targetId, url, reason: 'NON_DEFAULT_PORT' });
      return result(false, 'NON_DEFAULT_PORT');
    }
    // Proxy mode only: the target hostname must be a plain domain
    // (round 127, B1) — see isProxyTargetHostname.
    if (this.#proxy && !isProxyTargetHostname(parsed.hostname)) {
      await this.#audit.append('PUBLIC_HTTP_BLOCKED', { targetId, url, reason: 'NON_PUBLIC_HOST' });
      return result(false, 'NON_PUBLIC_HOST');
    }
    const storedRef = this.#registry.getAuthorizationReference(targetId);
    if (storedRef === null) {
      await this.#audit.append('PUBLIC_HTTP_BLOCKED', { targetId, url, reason: 'TARGET_NOT_REGISTERED' });
      return result(false, 'TARGET_NOT_REGISTERED');
    }
    if (typeof authorizationRef !== 'string' || authorizationRef === '' || authorizationRef !== storedRef) {
      await this.#audit.append('PUBLIC_HTTP_BLOCKED', { targetId, url, reason: 'AUTHORIZATION_REFERENCE_MISMATCH' });
      return result(false, 'AUTHORIZATION_REFERENCE_MISMATCH');
    }
    const scope = this.#registry.evaluate(targetId, parsed.toString());
    if (!scope.allowed) {
      await this.#audit.append('PUBLIC_HTTP_BLOCKED', { targetId, url, reason: `SCOPE_${scope.reason}` });
      return result(false, `SCOPE_${scope.reason}`);
    }
    if (!this.#registry.isMethodAllowed(targetId, 'http_probing')) return result(false, 'ACTION_NOT_ALLOWED');
    const fingerprint = this.#registry.getScopeFingerprint(targetId);
    if (scopeFingerprint !== fingerprint) return result(false, 'SCOPE_FINGERPRINT_MISMATCH');
    const reservation = this.#governor.acquire(parsed.hostname);
    if (!reservation.allowed) return result(false, `GOVERNOR_${reservation.reason}`);
    const approval = this.#approvalGate.authorize(approvalId, { targetId, action: 'http_probing', estimatedRequests, scopeFingerprint: fingerprint });
    if (!approval.allowed) {
      this.#governor.release(reservation.reservationId);
      return result(false, approval.reason);
    }
    // DNS resolution happens AFTER the approval: the lookup is
    // part of the gated operation, not a pre-gate probe. The
    // approval is consumed by the attempt even when resolution
    // fails; the governor reservation is released. This block is
    // direct mode only. In proxy mode the target hostname is
    // NOT resolved directly at all — the CONNECT tunnel takes
    // the DNS step's place, and it runs inside the run promise
    // below, under the same timeout and kill-switch poller as
    // the GET (round 127, B4): a CONNECT that hangs is killed
    // by the shared timer, and a kill-switch trigger cancels
    // it via cancel(). A CONNECT or TLS failure burns the
    // approval and releases the reservation, exactly like a
    // DNS failure.
    if (!this.#proxy) {
      let resolved;
      try {
        resolved = await this.#resolveHost(parsed.hostname);
      } catch {
        this.#governor.release(reservation.reservationId);
        await this.#audit.append('PUBLIC_HTTP_BLOCKED', { targetId, url, reason: 'DNS_RESOLUTION_FAILED' });
        return result(false, 'DNS_RESOLUTION_FAILED');
      }
      const addresses = (Array.isArray(resolved) ? resolved : [resolved])
        .map((entry) => (typeof entry === 'string' ? entry : entry && entry.address))
        .filter((address) => typeof address === 'string');
      if (addresses.length === 0 || addresses.some((address) => !isPublicAddress(address))) {
        this.#governor.release(reservation.reservationId);
        await this.#audit.append('PUBLIC_HTTP_BLOCKED', { targetId, url, reason: 'RESOLVED_NON_PUBLIC_HOST' });
        return result(false, 'RESOLVED_NON_PUBLIC_HOST');
      }
    }

    let request;
    let timer;
    let poller;
    let settled = false;
    let finishRun;
    // The tunnel socket and the in-flight CONNECT request (proxy
    // mode only): both must be destroyable by cancel() and by the
    // timeout handler, so a kill-switch trigger or a timeout
    // during CONNECT kills the tunnel instead of stranding it
    // (round 127, B4).
    let tunnelSocket = null;
    let pendingConnectRequest = null;
    const workerId = `public-http-${reservation.reservationId}`;
    // cleanup() is async: unregister() writes the kill-switch state
    // under a lock, and calling it fire-and-forget could strand the
    // worker record until lease expiry (blocking reset() with
    // WORKERS_STILL_REGISTERED) and turn a write rejection into an
    // unhandled rejection — there is no unhandledRejection handler
    // anywhere in src/ or bin/, so Node would crash the process.
    // finishRun therefore awaits cleanup and never rejects: a cleanup
    // failure resolves with the real HTTP result plus
    // unregisterFailed: true, so the outcome stays honest.
    const cleanup = async () => {
      if (timer) clearTimeout(timer);
      if (poller) clearInterval(poller);
      // The tunnel socket (proxy mode) must be destroyed here:
      // without this, a finished proxy fetch leaves the TLS
      // tunnel open and the CLI process never exits (round 127
      // live-fetch finding — the first real fetch wrote its
      // result and then hung for minutes on the open socket).
      // The same applies to an in-flight CONNECT request.
      try { tunnelSocket?.destroy(); } catch { /* already gone */ }
      try { pendingConnectRequest?.destroy(); } catch { /* already gone */ }
      this.#governor.release(reservation.reservationId);
      await unregister();
    };
    let unregister = () => {};
    const run = new Promise((resolve) => {
      const body = [];
      let bytes = 0;
      // Never rejects by construction: cleanup() failures are
      // converted to a resolved value (see cleanup above), so the two
      // synchronous call sites (the 'error' handler and the timeout)
      // may call it with `void` — the guard test enforces that every
      // other call site awaits it.
      finishRun = (value) => {
        if (settled) return Promise.resolve();
        settled = true;
        return Promise.resolve(cleanup()).then(
          () => resolve(value),
          () => resolve({ ...value, unregisterFailed: true }),
        );
      };
      const cancel = async () => {
        try {
          request?.destroy();
        } catch {
          // Already destroyed; the finish below still runs.
        }
        try {
          pendingConnectRequest?.destroy();
        } catch {
          // Already destroyed; the finish below still runs.
        }
        try {
          tunnelSocket?.destroy();
        } catch {
          // Already destroyed; the finish below still runs.
        }
        await finishRun(result(false, 'PROCESS_FAILED', { cancellation: 'KILL_SWITCH_ACTIVE' }));
      };
      Promise.resolve(this.#killSwitch.registerWorker({ workerId, cancel })).then(async (registration) => {
        if (!registration.registered) {
          this.#governor.release(reservation.reservationId);
          void finishRun(result(false, registration.reason));
          return;
        }
        unregister = registration.unregister || (() => {});
        // One shared deadline for the whole run — CONNECT, TLS,
        // and GET (round 127, B4). The timer is armed before the
        // CONNECT below, so a hung CONNECT is killed by it; the
        // poller is armed too, so a kill-switch trigger during
        // CONNECT cancels via cancel() above.
        timer = setTimeout(() => {
          try {
            request?.destroy();
          } catch {
            // Already destroyed; the finish below still runs.
          }
          try {
            pendingConnectRequest?.destroy();
          } catch {
            // Already destroyed; the finish below still runs.
          }
          try {
            tunnelSocket?.destroy();
          } catch {
            // Already destroyed; the finish below still runs.
          }
          void finishRun(result(false, 'HTTP_TIMEOUT', { timeoutMs: this.#timeoutMs }));
        }, this.#timeoutMs);
        poller = setInterval(async () => {
          if (settled) return;
          try {
            const current = await this.#killSwitch.assertNotTriggered();
            if (!current.allowed) await cancel();
          } catch {
            // cancel() is non-rejecting by construction (finishRun
            // converts cleanup failures to a resolved value and
            // destroy() is guarded above), but a rejection escaping
            // this interval callback would be unhandled and crash the
            // process — there is no unhandledRejection handler. Never
            // let it escape: a second cancel attempt is best-effort.
            try {
              await cancel();
            } catch {
              // Already finishing; the timeout is the backstop.
            }
          }
        }, this.#pollIntervalMs);
        // Proxy transport establishment (step 10-proxy), inside
        // the shared timeout and kill-switch coverage above.
        // HTTP targets need no tunnel: the absolute-form GET goes
        // straight to the proxy (see defaultRequestGet). The
        // CONNECT target port is always 443 here: non-default
        // ports are refused before the approval (B3), and WHATWG
        // parsing strips the default port, so parsed.port is
        // empty whenever this line runs.
        let transport;
        if (this.#proxy) {
          if (parsed.protocol === 'https:') {
            const connectOutcome = await new Promise((resolveConnect) => {
              try {
                pendingConnectRequest = this.#proxyConnect({
                  proxy: this.#proxy,
                  targetHost: parsed.hostname,
                  targetPort: 443,
                  onSocket: (socket) => resolveConnect({ ok: true, socket }),
                  onError: (error) => resolveConnect({
                    ok: false,
                    code: error && error.code === 'PROXY_TLS_FAILED' ? 'PROXY_TLS_FAILED' : 'PROXY_CONNECT_FAILED',
                    ...(error && error.causeCode ? { causeCode: error.causeCode } : {}),
                    ...(error && error.proxyStatusCode ? { proxyStatusCode: error.proxyStatusCode } : {}),
                  }),
                });
              } catch {
                resolveConnect({ ok: false, code: 'PROXY_CONNECT_FAILED' });
              }
            });
            pendingConnectRequest = null;
            // The timer or the kill switch may have settled the
            // run while the CONNECT was in flight: never send a
            // GET after that, and destroy a late socket.
            if (settled) {
              try { connectOutcome.socket?.destroy(); } catch { /* already gone */ }
              return;
            }
            if (!connectOutcome.ok) {
              await this.#audit.append('PUBLIC_HTTP_BLOCKED', { targetId, url, reason: connectOutcome.code, proxyMode: true, proxyHost: this.#proxy.host, ...(connectOutcome.causeCode ? { errorCode: connectOutcome.causeCode } : {}), ...(connectOutcome.proxyStatusCode ? { proxyStatusCode: connectOutcome.proxyStatusCode } : {}) });
              // The detail object is built first: spreading a plain
              // object in a call argument list is not valid JS
              // (objects are not iterable), so the conditional
              // spreads live in the literal below, not in the call.
              const failureDetail = {
                ...(connectOutcome.causeCode ? { errorCode: connectOutcome.causeCode } : {}),
                ...(connectOutcome.proxyStatusCode ? { proxyStatusCode: connectOutcome.proxyStatusCode } : {}),
              };
              await finishRun(result(false, connectOutcome.code, failureDetail));
              return;
            }
            tunnelSocket = connectOutcome.socket;
          }
          transport = { proxy: this.#proxy, socket: tunnelSocket || undefined };
        }
        // REQUEST_ALLOWED is audited after transport establishment
        // in both modes (direct: DNS already done above; proxy:
        // CONNECT just done), before any request bytes are sent.
        // A CONNECT/TLS failure burns the approval and releases
        // the reservation via finishRun -> cleanup, exactly like
        // a DNS failure in direct mode.
        try {
          await this.#audit.append('PUBLIC_HTTP_REQUEST_ALLOWED', { targetId, url, method: 'GET', estimatedRequests, ...(this.#proxy ? { proxyMode: true, proxyHost: this.#proxy.host } : {}) });
        } catch {
          await finishRun(result(false, 'AUDIT_UNAVAILABLE'));
          return;
        }
        if (settled) return;
        request = this.#requestGet(parsed, (response) => {
          response.setEncoding('utf8');
          response.on('data', (chunk) => {
            bytes += Buffer.byteLength(chunk);
            if (bytes <= this.#maxBodyBytes) body.push(chunk);
          });
          response.once('end', async () => {
            try {
              const pressure = typeof this.#governor.recordResponse === 'function'
                ? this.#governor.recordResponse(parsed.hostname, response.statusCode)
                : { action: 'UNSUPPORTED' };
              await this.#audit.append('PUBLIC_HTTP_RESPONSE', { targetId, url, statusCode: response.statusCode, contentLength: bytes, redirected: [301, 302, 303, 307, 308].includes(response.statusCode), pressureAction: pressure.action, ...(this.#proxy ? { proxyMode: true, proxyHost: this.#proxy.host } : {}) });
              const headers = Object.fromEntries(Object.entries(response.headers).map(([key, value]) => [key, redact(value, key)]));
              // Proxy mode only (round 127, M4): strip the proxy's
              // own topology headers (Via, X-Forwarded-*) from the
              // headers returned to the caller — they describe the
              // proxy, not the target, and the fetch result can be
              // stored in logs. The audit event above carries only
              // metadata, never proxy response headers.
              const returnedHeaders = this.#proxy
                ? Object.fromEntries(Object.entries(headers).filter(([key]) => key.toLowerCase() !== 'via' && !key.toLowerCase().startsWith('x-forwarded-')))
                : headers;
              await finishRun(result(true, 'HTTP_COMPLETED', { statusCode: response.statusCode, contentLength: bytes, redirected: [301, 302, 303, 307, 308].includes(response.statusCode), headers: returnedHeaders, body: body.join(''), truncated: bytes > this.#maxBodyBytes }));
            } catch {
              await finishRun(result(false, 'AUDIT_UNAVAILABLE'));
            }
          });
        }, transport);
        request.once('error', (error) => void finishRun(result(false, 'HTTP_ERROR', { errorCode: error.code || 'HTTP_ERROR' })));
      }).catch(() => void finishRun(result(false, 'PROCESS_ERROR')));
    });
    return run;
  }
}

module.exports = { PublicHttpAdapter, isPublicAddress, isPublicHostname, isValidProxyEndpoint, defaultProxyConnect, defaultRequestGet };
