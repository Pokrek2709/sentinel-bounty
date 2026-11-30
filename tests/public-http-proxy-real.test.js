// Proxy-aware fetch, real transport (round 127): the CONNECT +
// TLS step and the absolute-form GET against a local CONNECT
// proxy and local target servers. Nothing here touches the
// public internet or the real egress proxy: the proxy and the
// targets are loopback fixtures on ephemeral ports, and the
// adapter is exercised through its exported primitives
// (defaultProxyConnect / defaultRequestGet), not through
// adapter.get() — adapter.get() refuses non-default target
// ports by design (round 127, B3), and a local fixture cannot
// bind port 80/443.
'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const fs = require('node:fs/promises');
const path = require('node:path');
const test = require('node:test');
const tls = require('node:tls');
const { makeTempDir } = require('./helpers/temp-dir');
const { defaultProxyConnect, defaultRequestGet } = require('../src/http/public-http-adapter');

const TARGET_BODY = JSON.stringify({ status: 'public-ok' });

// A minimal forwarding proxy: absolute-form GETs are forwarded
// to the origin named in the URL; CONNECT opens a TCP tunnel
// to the requested host:port. Records what it saw so tests can
// assert the exact request shape (absolute-form URL, no
// Proxy-Authorization header).
function makeProxy({ connectStatus = 200 } = {}) {
  const seen = { absoluteFormUrls: [], connectRequests: [] };
  const server = http.createServer((req, res) => {
    seen.absoluteFormUrls.push(req.url);
    let target;
    try {
      target = new URL(req.url);
    } catch {
      res.writeHead(400);
      res.end();
      return;
    }
    const upstream = http.request({
      host: target.hostname,
      port: target.port ? Number(target.port) : 80,
      path: `${target.pathname}${target.search}`,
      method: req.method,
      headers: { host: target.host },
    }, (upstreamRes) => {
      res.writeHead(upstreamRes.statusCode, upstreamRes.headers);
      upstreamRes.pipe(res);
    });
    upstream.on('error', () => { res.writeHead(502); res.end(); });
    req.pipe(upstream);
  });
  server.on('connect', (req, socket, head) => {
    seen.connectRequests.push({ url: req.url, headers: { ...req.headers } });
    if (connectStatus !== 200) {
      socket.write(`HTTP/1.1 ${connectStatus} Proxy Authentication Required\r\n\r\n`);
      socket.end();
      return;
    }
    const [host, portText] = req.url.split(':');
    const upstream = net.connect(Number(portText), host, () => {
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length > 0) upstream.write(head);
      socket.pipe(upstream);
      upstream.pipe(socket);
    });
    upstream.on('error', () => { socket.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); socket.end(); });
  });
  return { server, seen };
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => resolve(server.address().port));
  });
}

function close(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

function requestViaProxy({ proxy, url }) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const request = defaultRequestGet(parsed, (response) => {
      let body = '';
      response.setEncoding('utf8');
      response.on('data', (chunk) => { body += chunk; });
      response.once('end', () => resolve({ statusCode: response.statusCode, body }));
      response.once('error', reject);
    }, { proxy });
    request.once('error', reject);
  });
}

function connectViaProxy({ proxy, targetHost, targetPort }) {
  return new Promise((resolve) => {
    defaultProxyConnect({
      proxy,
      targetHost,
      targetPort,
      onSocket: (socket) => resolve({ ok: true, socket }),
      onError: (error) => resolve({ ok: false, error }),
    });
  });
}

test('real transport: HTTP target via absolute-form GET through a local proxy', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-proxy-real-http-');
  try {
    const target = http.createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(TARGET_BODY);
    });
    const targetPort = await listen(target);
    const { server: proxyServer, seen } = makeProxy();
    const proxyPort = await listen(proxyServer);
    try {
      const proxy = { host: '127.0.0.1', port: proxyPort };
      const result = await requestViaProxy({ proxy, url: `http://127.0.0.1:${targetPort}/api/health` });
      assert.equal(result.statusCode, 200);
      assert.equal(result.body, TARGET_BODY);
      assert.equal(seen.absoluteFormUrls.length, 1);
      assert.ok(seen.absoluteFormUrls[0].startsWith('http://127.0.0.1:'), 'the proxy receives the absolute-form URL');
      assert.equal(seen.absoluteFormUrls[0], `http://127.0.0.1:${targetPort}/api/health`);
      assert.equal(seen.connectRequests.length, 0, 'HTTP needs no CONNECT');
    } finally {
      await close(proxyServer);
      await close(target);
    }
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('real transport: CONNECT to a self-signed HTTPS target fails closed (PROXY_TLS_FAILED)', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-proxy-real-tls-');
  try {
    let keyPem;
    let certPem;
    try {
      execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', path.join(directory, 'key.pem'), '-out', path.join(directory, 'cert.pem'), '-days', '1', '-nodes', '-subj', '/CN=localhost'], { stdio: 'pipe' });
      keyPem = await fs.readFile(path.join(directory, 'key.pem'));
      certPem = await fs.readFile(path.join(directory, 'cert.pem'));
    } catch {
      t.skip('openssl is not available to mint a self-signed fixture certificate');
      return;
    }
    const target = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
      res.writeHead(200);
      res.end(TARGET_BODY);
    });
    const targetPort = await listen(target);
    const { server: proxyServer } = makeProxy();
    const proxyPort = await listen(proxyServer);
    // Spy on tls.connect: pin the exact call shape (round 127, M2).
    const originalConnect = tls.connect;
    const tlsCalls = [];
    tls.connect = (...args) => {
      tlsCalls.push(args[0]);
      return originalConnect(...args);
    };
    try {
      const outcome = await connectViaProxy({ proxy: { host: '127.0.0.1', port: proxyPort }, targetHost: 'localhost', targetPort });
      assert.equal(outcome.ok, false, 'a self-signed certificate must fail the handshake');
      assert.equal(outcome.error.code, 'PROXY_TLS_FAILED');
      assert.equal(typeof outcome.error.causeCode, 'string');
      assert.equal(tlsCalls.length, 1);
      assert.equal(tlsCalls[0].servername, 'localhost', 'SNI/verifies the TARGET hostname, never the proxy host');
      assert.equal(tlsCalls[0].rejectUnauthorized, true, 'verification is never disabled');
      assert.equal(tlsCalls[0].socket instanceof net.Socket, true, 'the handshake runs over the CONNECT tunnel socket');
    } finally {
      tls.connect = originalConnect;
      await close(proxyServer);
      await close(target);
    }
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('real transport: a 407 from the proxy fails without ever answering with credentials (M3)', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-proxy-real-407-');
  try {
    const { server: proxyServer, seen } = makeProxy({ connectStatus: 407 });
    const proxyPort = await listen(proxyServer);
    try {
      const outcome = await connectViaProxy({ proxy: { host: '127.0.0.1', port: proxyPort }, targetHost: 'example.com', targetPort: 443 });
      assert.equal(outcome.ok, false);
      assert.equal(outcome.error.code, 'PROXY_CONNECT_FAILED');
      assert.equal(outcome.error.proxyStatusCode, 407, 'the audit event carries the status code only (M4)');
      assert.equal(seen.connectRequests.length, 1);
      assert.equal(seen.connectRequests[0].headers['proxy-authorization'], undefined, 'no Proxy-Authorization header is ever sent');
    } finally {
      await close(proxyServer);
    }
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('real transport: an https GET over a pre-established tunnel socket is not double-wrapped (round 127)', async (t) => {
  // Regression test for the live-fetch EPROTO finding: with
  // `agent: false` in the https branch, Node ignored the socket
  // from createConnection and wrapped the already-secure tunnel
  // in a second TLS layer, failing with EPROTO "wrong version
  // number" on the first write. The tunnel here is a direct
  // tls.connect to a local self-signed server (rejectUnauthorized
  // is test-only: the point is the request construction, not
  // verification — verification is pinned by the CONNECT test
  // above). The proxy field is unused by the https branch.
  const directory = await makeTempDir(t, 'sentinel-proxy-real-tunnel-');
  try {
    let keyPem;
    let certPem;
    try {
      execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', path.join(directory, 'key.pem'), '-out', path.join(directory, 'cert.pem'), '-days', '1', '-nodes', '-subj', '/CN=localhost'], { stdio: 'pipe' });
      keyPem = await fs.readFile(path.join(directory, 'key.pem'));
      certPem = await fs.readFile(path.join(directory, 'cert.pem'));
    } catch {
      t.skip('openssl is not available to mint a self-signed fixture certificate');
      return;
    }
    const target = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(TARGET_BODY);
    });
    const targetPort = await listen(target);
    try {
      const tunnel = await new Promise((resolve, reject) => {
        const s = tls.connect({ host: '127.0.0.1', port: targetPort, servername: 'localhost', rejectUnauthorized: false });
        s.once('secureConnect', () => resolve(s));
        s.once('error', reject);
      });
      try {
        const result = await new Promise((resolve, reject) => {
          const parsed = new URL(`https://localhost:${targetPort}/api/health`);
          const request = defaultRequestGet(parsed, (response) => {
            let body = '';
            response.setEncoding('utf8');
            response.on('data', (chunk) => { body += chunk; });
            response.once('end', () => resolve({ statusCode: response.statusCode, body }));
            response.once('error', reject);
          }, { proxy: { host: '127.0.0.1', port: 1 }, socket: tunnel });
          request.once('error', reject);
        });
        assert.equal(result.statusCode, 200);
        assert.equal(result.body, TARGET_BODY);
      } finally {
        tunnel.destroy();
      }
    } finally {
      await close(target);
    }
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});
