// Public HTTP adapter (round 90, Phase 4 groundwork): the
// GET-only adapter for PUBLIC targets, behind the activation
// gate (kill switch, public hostname, authorization
// reference match, scope, method, fingerprint, governor,
// approval, DNS resolution to a public address). No test
// here touches a real socket or real DNS: the transport and
// the resolver are both stubs. The adapter has no CLI
// command yet — nothing invokes it outside these tests.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const { EventEmitter } = require('node:events');
const path = require('node:path');
const test = require('node:test');
const { makeTempDir } = require('./helpers/temp-dir');
const { AuditLog } = require('../src/audit/audit-log');
const { ApprovalGate } = require('../src/policy/approval-gate');
const { PublicHttpAdapter, isPublicAddress, isPublicHostname } = require('../src/http/public-http-adapter');
const { KillSwitch } = require('../src/policy/kill-switch');
const { RequestGovernor } = require('../src/policy/request-governor');
const { TargetRegistry } = require('../src/scope/target-registry');

function fakeTransport({ statusCode = 200, body = JSON.stringify({ status: 'public-ok' }), headers = { 'content-type': 'application/json', 'set-cookie': 'session=secret' } } = {}) {
  let requests = 0;
  const transports = [];
  const requestGet = (url, callback, transport) => {
    requests += 1;
    transports.push(transport === undefined ? null : transport);
    const request = new EventEmitter();
    request.destroy = () => { request.destroyed = true; request.emit('error', Object.assign(new Error('cancelled'), { code: 'ECONNRESET' })); };
    process.nextTick(() => {
      const response = new EventEmitter();
      response.statusCode = statusCode;
      response.headers = headers;
      response.setEncoding = () => {};
      callback(response);
      process.nextTick(() => { response.emit('data', body); response.emit('end'); });
    });
    return request;
  };
  return { requestGet, get requests() { return requests; }, get transports() { return transports; } };
}

// Stub CONNECT step for proxy mode (round 127): records the call
// and either hands back a fake tunnel socket or fails with the
// given reason code. The fake socket only needs destroy(). With
// hang: true it never calls back at all (for the timeout and
// kill-switch-during-CONNECT tests, round 127 B4).
function fakeProxyConnect({ errorCode = null, hang = false } = {}) {
  let calls = 0;
  const seen = [];
  const sockets = [];
  const requests = [];
  const proxyConnect = ({ proxy, targetHost, targetPort, onSocket, onError }) => {
    calls += 1;
    seen.push({ proxy, targetHost, targetPort });
    const request = new EventEmitter();
    request.destroy = () => { request.destroyed = true; };
    requests.push(request);
    if (hang) return request;
    process.nextTick(() => {
      if (errorCode) {
        const error = new Error(errorCode === 'PROXY_TLS_FAILED' ? 'proxy TLS handshake failed' : 'proxy CONNECT failed');
        error.code = errorCode;
        onError(error);
      } else {
        const fakeSocket = new EventEmitter();
        fakeSocket.destroy = () => { fakeSocket.destroyed = true; };
        sockets.push(fakeSocket);
        onSocket(fakeSocket);
      }
    });
    return request;
  };
  return { proxyConnect, get calls() { return calls; }, get seen() { return seen; }, get sockets() { return sockets; }, get requests() { return requests; } };
}

function stubResolver(addresses = ['93.184.216.34']) {
  let calls = 0;
  const resolveHost = async (hostname) => {
    calls += 1;
    return addresses.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
  };
  return { resolveHost, get calls() { return calls; } };
}

async function harness(directory, { transport = fakeTransport(), resolver = stubResolver(), killSwitch = new KillSwitch(), proxy = null, proxyConnect = null, timeoutMs, pollIntervalMs } = {}) {
  const registry = new TargetRegistry();
  registry.register({ target_id: 'public-lab', program_name: 'Public HTTP lab', authorization_reference: 'REF-PUBLIC-1', allowed_domains: ['example.com'], request_budget: 10 });
  const fingerprint = registry.getScopeFingerprint('public-lab');
  const approvals = new ApprovalGate({ clock: () => Date.now() });
  const pending = approvals.request({ targetId: 'public-lab', action: 'http_probing', estimatedRequests: 1, scopeFingerprint: fingerprint, reason: 'GET-only public lab' });
  const approved = approvals.approve(pending.requestId, { approver: 'local-human' });
  const audit = new AuditLog({ logFile: path.join(directory, 'state', 'audit.jsonl'), skillDirectory: path.join(directory, 'skill') });
  const governor = new RequestGovernor({ requestBudget: 10 });
  return {
    fingerprint,
    approvalId: approved.approvalId,
    approvals,
    audit,
    governor,
    transport,
    resolver,
    adapter: new PublicHttpAdapter({
      registry, approvalGate: approvals, governor, killSwitch, auditLog: audit,
      requestGet: transport.requestGet, resolveHost: resolver.resolveHost,
      ...(proxy ? { proxy } : {}),
      ...(proxyConnect ? { proxyConnect } : {}),
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      ...(pollIntervalMs !== undefined ? { pollIntervalMs } : {}),
    }),
  };
}

const BASE = {
  targetId: 'public-lab',
  url: 'https://example.com/health',
  authorizationRef: 'REF-PUBLIC-1',
  estimatedRequests: 1,
};

test('isPublicAddress refuses private, loopback, link-local, and reserved addresses', () => {
  for (const address of [
    '127.0.0.1', '10.0.0.1', '172.16.0.1', '172.31.255.255', '192.168.1.1',
    '169.254.169.254', '100.64.0.1', '0.0.0.0', '192.0.2.1', '198.51.100.1',
    '203.0.113.1', '224.0.0.1', '255.255.255.255', '::1', '::', 'fe80::1',
    'fc00::1', 'fd00::1', 'ff02::1', '2001:db8::1', '::ffff:10.0.0.1',
  ]) {
    assert.equal(isPublicAddress(address), false, address);
  }
  for (const address of ['93.184.216.34', '8.8.8.8', '1.1.1.1', '2001:4860:4860::8888', '2606:4700:4700::1111']) {
    assert.equal(isPublicAddress(address), true, address);
  }
  assert.equal(isPublicAddress('not-an-ip'), false);
  assert.equal(isPublicAddress(''), false);
  assert.equal(isPublicHostname('localhost'), false);
  assert.equal(isPublicHostname('LOCALHOST'), false);
  assert.equal(isPublicHostname('example.com'), true);
});

test('getAuthorizationReference returns the registered reference, null when unregistered', () => {
  const registry = new TargetRegistry();
  assert.equal(registry.getAuthorizationReference('nope'), null);
  registry.register({ target_id: 't', program_name: 'P', authorization_reference: 'REF-X', allowed_domains: ['example.com'] });
  assert.equal(registry.getAuthorizationReference('t'), 'REF-X');
});

test('happy path: a public target completes through the stub transport, headers redacted', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-ok-');
  try {
    const context = await harness(directory);
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, true);
    assert.equal(response.reason, 'HTTP_COMPLETED');
    assert.equal(response.statusCode, 200);
    assert.equal(response.body, JSON.stringify({ status: 'public-ok' }));
    assert.equal(context.transport.requests, 1);
    assert.equal(context.resolver.calls, 1);
    assert.equal(response.headers['set-cookie'], '[REDACTED]');
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('localhost is refused before any transport or resolver call', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-localhost-');
  try {
    const context = await harness(directory);
    const response = await context.adapter.get({ ...BASE, url: 'http://localhost/health', approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'NON_PUBLIC_HOST');
    assert.equal(context.transport.requests, 0);
    assert.equal(context.resolver.calls, 0);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('an IP-literal URL is refused by the scope rule, never resolved', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-ip-');
  try {
    const context = await harness(directory);
    const response = await context.adapter.get({ ...BASE, url: 'http://93.184.216.34/health', approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'SCOPE_INVALID_URL');
    assert.equal(context.transport.requests, 0);
    assert.equal(context.resolver.calls, 0);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('a wrong authorization reference is refused and never logged', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-authref-');
  try {
    const context = await harness(directory);
    const response = await context.adapter.get({ ...BASE, authorizationRef: 'WRONG-REF', approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'AUTHORIZATION_REFERENCE_MISMATCH');
    assert.equal(context.transport.requests, 0);
    assert.equal(context.resolver.calls, 0);
    const events = context.audit.readAllEvents();
    const serialized = JSON.stringify(events);
    assert.ok(!serialized.includes('WRONG-REF'), 'the presented reference must never reach the audit log');
    assert.ok(!serialized.includes('REF-PUBLIC-1'), 'the stored reference must never reach the audit log');
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('an unregistered target is refused', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-unreg-');
  try {
    const context = await harness(directory);
    const response = await context.adapter.get({ ...BASE, targetId: 'nope', approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'TARGET_NOT_REGISTERED');
    assert.equal(context.transport.requests, 0);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('a domain outside the allowlist is refused by scope', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-scope-');
  try {
    const context = await harness(directory);
    const response = await context.adapter.get({ ...BASE, url: 'https://other.com/health', approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'SCOPE_HOST_OUT_OF_SCOPE');
    assert.equal(context.transport.requests, 0);
    assert.equal(context.resolver.calls, 0);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('a hostname resolving to a private address is refused (SSRF guard)', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-ssrf-');
  try {
    const context = await harness(directory, { resolver: stubResolver(['10.0.0.5']) });
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'RESOLVED_NON_PUBLIC_HOST');
    assert.equal(context.transport.requests, 0);
    assert.equal(context.resolver.calls, 1);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('a hostname resolving to the cloud metadata address is refused', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-metadata-');
  try {
    const context = await harness(directory, { resolver: stubResolver(['169.254.169.254']) });
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'RESOLVED_NON_PUBLIC_HOST');
    assert.equal(context.transport.requests, 0);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('a DNS failure is refused and releases the governor reservation', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-dnsfail-');
  try {
    const failing = { resolveHost: async () => { throw Object.assign(new Error('ENOTFOUND'), { code: 'ENOTFOUND' }); }, get calls() { return 1; } };
    const context = await harness(directory, { resolver: failing });
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'DNS_RESOLUTION_FAILED');
    assert.equal(context.transport.requests, 0);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('a triggered kill switch refuses before anything else', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-kill-');
  try {
    const killSwitch = {
      assertNotTriggered: async () => ({ allowed: false, reason: 'KILL_SWITCH_ACTIVE' }),
      registerWorker: async () => ({ registered: false, reason: 'KILL_SWITCH_ACTIVE' }),
    };
    const context = await harness(directory, { killSwitch });
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'KILL_SWITCH_ACTIVE');
    assert.equal(context.transport.requests, 0);
    assert.equal(context.resolver.calls, 0);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('a wrong scope fingerprint is refused', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-fp-');
  try {
    const context = await harness(directory);
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: 'deadbeef' });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'SCOPE_FINGERPRINT_MISMATCH');
    assert.equal(context.transport.requests, 0);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

// --- proxy mode (round 127) ---------------------------------------------

const EGRESS_PROXY = { host: 'hatch-egress-proxy', port: 3128 };

test('proxy http: absolute-form GET through the proxy, resolver never called', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-proxy-http-');
  try {
    const connector = fakeProxyConnect();
    const context = await harness(directory, { proxy: EGRESS_PROXY, proxyConnect: connector.proxyConnect });
    const response = await context.adapter.get({ ...BASE, url: 'http://example.com/health', approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, true);
    assert.equal(response.reason, 'HTTP_COMPLETED');
    assert.equal(response.body, JSON.stringify({ status: 'public-ok' }));
    assert.equal(connector.calls, 0, 'HTTP needs no CONNECT tunnel');
    assert.equal(context.resolver.calls, 0, 'proxy mode never resolves the target directly');
    assert.deepEqual(context.transport.transports[0].proxy, EGRESS_PROXY);
    assert.equal(context.transport.transports[0].socket, undefined);
    const events = await context.audit.readAllEvents();
    const allowed = events.find((event) => event.event === 'PUBLIC_HTTP_REQUEST_ALLOWED');
    assert.equal(allowed.details.proxyMode, true);
    assert.equal(allowed.details.proxyHost, 'hatch-egress-proxy');
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('proxy https: CONNECT to port 443 with the tunnel socket, CGNAT resolver never called', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-proxy-https-');
  try {
    const connector = fakeProxyConnect();
    // The VM's synthetic mapping: every hostname resolves to
    // 198.18.108.x. Proxy mode must never consult it at all.
    const context = await harness(directory, { resolver: stubResolver(['198.18.108.1']), proxy: EGRESS_PROXY, proxyConnect: connector.proxyConnect });
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, true);
    assert.equal(response.reason, 'HTTP_COMPLETED');
    assert.equal(connector.calls, 1);
    assert.deepEqual(connector.seen[0], { proxy: EGRESS_PROXY, targetHost: 'example.com', targetPort: 443 });
    assert.equal(context.transport.transports[0].socket, connector.sockets[0]);
    assert.equal(connector.sockets[0].destroyed, true, 'cleanup destroys the tunnel socket, or the CLI process never exits (round 127 live-fetch finding)');
    assert.equal(context.resolver.calls, 0);
    const events = await context.audit.readAllEvents();
    const allowed = events.find((event) => event.event === 'PUBLIC_HTTP_REQUEST_ALLOWED');
    assert.equal(allowed.details.proxyMode, true);
    assert.equal(allowed.details.proxyHost, 'hatch-egress-proxy');
    const responded = events.find((event) => event.event === 'PUBLIC_HTTP_RESPONSE');
    assert.equal(responded.details.proxyMode, true);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('proxy CONNECT failure burns the approval, exactly like a DNS failure', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-proxy-conn-fail-');
  try {
    const connector = fakeProxyConnect({ errorCode: 'PROXY_CONNECT_FAILED' });
    const context = await harness(directory, { proxy: EGRESS_PROXY, proxyConnect: connector.proxyConnect });
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'PROXY_CONNECT_FAILED');
    assert.equal(context.transport.requests, 0);
    const events = await context.audit.readAllEvents();
    const blocked = events.find((event) => event.event === 'PUBLIC_HTTP_BLOCKED');
    assert.equal(blocked.details.reason, 'PROXY_CONNECT_FAILED');
    assert.equal(blocked.details.proxyMode, true);
    // The approval is spent: a second attempt with the same id
    // is refused as consumed, not re-run.
    const retry = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(retry.allowed, false);
    assert.equal(retry.reason, 'APPROVAL_CONSUMED');
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('proxy TLS failure burns the approval', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-proxy-tls-fail-');
  try {
    const connector = fakeProxyConnect({ errorCode: 'PROXY_TLS_FAILED' });
    const context = await harness(directory, { proxy: EGRESS_PROXY, proxyConnect: connector.proxyConnect });
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'PROXY_TLS_FAILED');
    assert.equal(context.transport.requests, 0);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('constructor refuses a malformed proxy endpoint', () => {
  const registry = new TargetRegistry();
  const approvals = new ApprovalGate({ clock: () => Date.now() });
  const governor = new RequestGovernor({ requestBudget: 10 });
  const killSwitch = new KillSwitch();
  const audit = new AuditLog({ logFile: '/tmp/sentinel-proxy-ctor-audit.jsonl', skillDirectory: '/tmp/sentinel-proxy-ctor-skill' });
  for (const badProxy of [
    { host: 'bad host', port: 3128 },
    { host: 'hatch-egress-proxy', port: 0 },
    { host: 'hatch-egress-proxy', port: 70000 },
    { host: '', port: 3128 },
    { host: 'user@hatch-egress-proxy', port: 3128 },
  ]) {
    assert.throws(
      () => new PublicHttpAdapter({ registry, approvalGate: approvals, governor, killSwitch, auditLog: audit, proxy: badProxy }),
      TypeError,
      JSON.stringify(badProxy),
    );
  }
});

test('proxy mode: bracketed IPv6 literal and *.localhost refused before any proxy call (B1)', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-proxy-b1-');
  try {
    const connector = fakeProxyConnect();
    const context = await harness(directory, { proxy: EGRESS_PROXY, proxyConnect: connector.proxyConnect });
    for (const url of ['https://[::1]/health', 'https://[::ffff:7f00:1]/health', 'https://x.localhost/health']) {
      const response = await context.adapter.get({ ...BASE, url, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
      assert.equal(response.allowed, false, url);
      assert.equal(response.reason, 'NON_PUBLIC_HOST', url);
    }
    assert.equal(connector.calls, 0);
    assert.equal(context.resolver.calls, 0);
    assert.equal(context.transport.requests, 0);
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('proxy mode: non-default port refused before approval, token survives (B3)', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-proxy-b3-');
  try {
    const connector = fakeProxyConnect();
    const context = await harness(directory, { proxy: EGRESS_PROXY, proxyConnect: connector.proxyConnect });
    const refused = await context.adapter.get({ ...BASE, url: 'https://example.com:8443/health', approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(refused.allowed, false);
    assert.equal(refused.reason, 'NON_DEFAULT_PORT');
    assert.equal(connector.calls, 0);
    assert.equal(context.transport.requests, 0);
    // The approval was never spent: the same id still works.
    const ok = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(ok.allowed, true);
    assert.equal(ok.reason, 'HTTP_COMPLETED');
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('proxy mode: Via and X-Forwarded-* headers stripped from the result (M4)', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-proxy-m4-');
  try {
    const proxiedHeaders = {
      'content-type': 'application/json',
      via: '1.1 hatch-egress-proxy',
      'x-forwarded-for': '198.19.0.1',
      'x-forwarded-proto': 'https',
    };
    const connector = fakeProxyConnect();
    const context = await harness(directory, {
      transport: fakeTransport({ headers: proxiedHeaders }),
      proxy: EGRESS_PROXY,
      proxyConnect: connector.proxyConnect,
    });
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, true);
    assert.equal(response.headers.via, undefined);
    assert.equal(response.headers['x-forwarded-for'], undefined);
    assert.equal(response.headers['x-forwarded-proto'], undefined);
    assert.equal(response.headers['content-type'], 'application/json');
    // Direct mode keeps the same headers (they are the target's
    // own there, not the proxy's topology).
    const direct = await harness(directory, { transport: fakeTransport({ headers: proxiedHeaders }) });
    const directResponse = await direct.adapter.get({ ...BASE, approvalId: direct.approvalId, scopeFingerprint: direct.fingerprint });
    assert.equal(directResponse.headers.via, '1.1 hatch-egress-proxy');
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('proxy mode: a hung CONNECT is killed by the shared timeout (B4)', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-proxy-timeout-');
  try {
    const connector = fakeProxyConnect({ hang: true });
    const context = await harness(directory, { proxy: EGRESS_PROXY, proxyConnect: connector.proxyConnect, timeoutMs: 60, pollIntervalMs: 10 });
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'HTTP_TIMEOUT');
    assert.equal(connector.requests[0].destroyed, true, 'the in-flight CONNECT request is destroyed on timeout');
    assert.equal(context.transport.requests, 0, 'no GET is sent after the timeout');
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('proxy mode: kill switch during CONNECT cancels the tunnel (B4)', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-public-http-proxy-kill-');
  try {
    const killSwitch = new KillSwitch();
    const connector = fakeProxyConnect({ hang: true });
    const context = await harness(directory, { killSwitch, proxy: EGRESS_PROXY, proxyConnect: connector.proxyConnect, timeoutMs: 5000, pollIntervalMs: 10 });
    setTimeout(() => { void killSwitch.trigger({ triggeredBy: 'test', reason: 'kill during CONNECT' }); }, 25);
    const response = await context.adapter.get({ ...BASE, approvalId: context.approvalId, scopeFingerprint: context.fingerprint });
    assert.equal(response.allowed, false);
    assert.equal(response.reason, 'PROCESS_FAILED');
    assert.equal(response.cancellation, 'KILL_SWITCH_ACTIVE');
    assert.equal(connector.requests[0].destroyed, true, 'the in-flight CONNECT request is destroyed by cancel()');
    assert.equal(context.transport.requests, 0, 'no GET is sent after the kill switch');
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});
