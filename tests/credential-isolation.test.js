'use strict';

// Credential isolation (round 313): allowlist env with secrets
// as references only, time-boxed second-person exceptions,
// emergency stop freezing tool calls and revoking real
// operator sessions. No real credential anywhere in fixtures.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  buildIsolatedEnv,
  scanForSecretShapes,
  redactSecretShapes,
  grantException,
  isExceptionActive,
  createEmergencyStop,
} = require('../src/policy/credential-isolation');
const {
  storePathFor,
  startOperatorSession,
  validateOperatorSession,
} = require('../src/policy/operator-sessions');

const FAKE_BEARER = `Bearer ${'a'.repeat(24)}`;

test('env isolation: allowlist only, secret names/values dropped even if listed', () => {
  const { env, included, dropped } = buildIsolatedEnv({
    PATH: '/usr/bin',
    LANG: 'C.UTF-8',
    API_KEY: 'should-not-pass',
    INNOCENT: FAKE_BEARER,
    RANDOM_VAR: 'x',
  }, { allowlist: ['PATH', 'LANG', 'API_KEY', 'INNOCENT'] });
  assert.deepEqual(included.sort(), ['LANG', 'PATH']);
  assert.equal(env.API_KEY, undefined);
  assert.equal(env.INNOCENT, undefined);
  assert.equal(env.RANDOM_VAR, undefined);
  assert.ok(dropped.some((d) => d.name === 'API_KEY'
    && /secret-shaped name/.test(d.reason)));
  assert.ok(dropped.some((d) => d.name === 'INNOCENT'
    && /secret shape/.test(d.reason)));
});

test('env isolation: secret refs pass as references, values refused', () => {
  const { env, refs } = buildIsolatedEnv(
    { PATH: '/usr/bin' },
    { secretRefs: { SERVICE_TOKEN: 'vault:lab/service' } },
  );
  assert.equal(env.SERVICE_TOKEN, 'vault:lab/service');
  assert.deepEqual(refs, { SERVICE_TOKEN: 'vault:lab/service' });
  assert.throws(() => buildIsolatedEnv({}, {
    secretRefs: { SERVICE_TOKEN: 'plain-value-here' },
  }), /never a value/);
});

test('secret shapes: scan names positions, redaction removes values', () => {
  const text = `auth failed for ${FAKE_BEARER} retry`;
  const hits = scanForSecretShapes(text);
  assert.equal(hits.length, 1);
  assert.equal(hits[0].shape, 'bearer-token');
  const redacted = redactSecretShapes(text);
  assert.ok(!redacted.includes('a'.repeat(24)));
  assert.match(redacted, /\[redacted:bearer-token\]/);
});

test('exception: second-person, narrow, capped, expires', () => {
  const exception = grantException({
    id: 'exc-1', scope: 'lab-surface:api', reason: 'one wider check',
    requestedBy: 'hunter-a', grantedBy: 'reviewer-b',
    grantedAt: '2026-12-17T06:00:00.000Z', minutes: 30,
  });
  assert.equal(exception.expiresAt, '2026-12-17T06:30:00.000Z');
  assert.equal(isExceptionActive(
    exception, '2026-12-17T06:15:00.000Z', 'lab-surface:api'), true);
  assert.equal(isExceptionActive(
    exception, '2026-12-17T06:30:00.000Z', 'lab-surface:api'), false);
  assert.equal(isExceptionActive(
    exception, '2026-12-17T06:15:00.000Z', 'other-scope'), false);
  assert.throws(() => grantException({
    id: 'x', scope: 's', reason: 'r', requestedBy: 'a', grantedBy: 'a',
    grantedAt: '2026-12-17T06:00:00.000Z', minutes: 10,
  }), /other than the requester/);
  assert.throws(() => grantException({
    id: 'x', scope: '*', reason: 'r', requestedBy: 'a', grantedBy: 'b',
    grantedAt: '2026-12-17T06:00:00.000Z', minutes: 10,
  }), /narrow/);
  assert.throws(() => grantException({
    id: 'x', scope: 's', reason: 'r', requestedBy: 'a', grantedBy: 'b',
    grantedAt: '2026-12-17T06:00:00.000Z', minutes: 61,
  }), /policy change/);
});

test('emergency stop: freeze blocks tool calls, exception cannot override', () => {
  const stop = createEmergencyStop();
  assert.equal(stop.assertToolCallAllowed({ tool: 'detect' }).allowed, true);
  stop.freeze({
    actor: 'operator', reason: 'scope ambiguity',
    at: '2026-12-17T06:00:00.000Z', sessionIds: ['ses-abc'],
  });
  assert.throws(
    () => stop.assertToolCallAllowed({ tool: 'detect' }), /frozen/);
  const exception = grantException({
    id: 'exc-2', scope: 'detect', reason: 'r',
    requestedBy: 'a', grantedBy: 'b',
    grantedAt: '2026-12-17T06:00:00.000Z', minutes: 30,
  });
  assert.throws(() => stop.assertToolCallAllowed({
    tool: 'detect', exception, now: '2026-12-17T06:10:00.000Z',
  }), /frozen/);
  assert.throws(() => stop.unfreeze({
    actor: 'operator', reason: 'looks fine', at: '2026-12-17T06:20:00.000Z',
  }), /differ from the freezer/);
  stop.unfreeze({
    actor: 'reviewer-b', reason: 'scope clarified in writing',
    at: '2026-12-17T06:20:00.000Z',
  });
  // Revoked session stays revoked after unfreeze.
  assert.throws(() => stop.assertToolCallAllowed({
    tool: 'detect', sessionId: 'ses-abc',
  }), /revoked/);
  assert.equal(stop.assertToolCallAllowed({ tool: 'detect' }).allowed, true);
  const { audit } = stop.status();
  assert.equal(audit.length, 2);
  assert.equal(audit[1].prevHash, audit[0].hash);
});

test('emergency stop: expired exception grants nothing', () => {
  const stop = createEmergencyStop();
  const exception = grantException({
    id: 'exc-3', scope: 'detect', reason: 'r',
    requestedBy: 'a', grantedBy: 'b',
    grantedAt: '2026-12-17T06:00:00.000Z', minutes: 10,
  });
  assert.throws(() => stop.assertToolCallAllowed({
    tool: 'detect', exception, now: '2026-12-17T07:00:00.000Z',
  }), /not active/);
});

test('emergency stop: revocation applies to the real session store', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-iso-'));
  const storePath = storePathFor(dir);
  const started = await startOperatorSession({
    storePath, label: 'lab shift', now: Date.now(),
  });
  const stop = createEmergencyStop();
  stop.freeze({
    actor: 'operator', reason: 'lab drill',
    at: new Date().toISOString(),
    sessionIds: [started.sessionId, 'ses-000000000000000000000000'],
  });
  const results = await stop.applyRevocations(storePath);
  assert.equal(results.find(
    (r) => r.sessionId === started.sessionId).revoked, true);
  await assert.rejects(
    validateOperatorSession({ storePath, token: started.token }),
    /revoked/i,
  );
});

test('credential CLI: names and drop reasons only, no values echoed', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cred-cli-'));
  const file = path.join(dir, 'record.json');
  const cli = path.join(__dirname, '..', 'scripts', 'credential-isolation.cjs');
  fs.writeFileSync(file, JSON.stringify({
    baseEnv: { PATH: '/usr/bin', API_KEY: 'should-not-appear' },
  }));
  const { stdout } = await execFileAsync(process.execPath, [cli, '--input', file]);
  assert.ok(!stdout.includes('should-not-appear'));
  const out = JSON.parse(stdout);
  assert.deepEqual(out.included, ['PATH']);
  assert.ok(out.dropped.some((d) => d.name === 'API_KEY'));
});
