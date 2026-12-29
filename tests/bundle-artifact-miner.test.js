'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const {
  buildBundleArtifactMining, sha256Hex, MAX_CONTENT_CHARS,
} = require('../src/analysis/bundle-artifact-miner');
const fixture = require('./fixtures/bundle-artifact-miner-r356.json');

const clone = (v) => JSON.parse(JSON.stringify(v));
const mixed = () => buildBundleArtifactMining(
  fixture.cases.mixedBundle.input);
const artifact = (content, extra = {}) => ({
  id: 'a1',
  kind: 'js-bundle',
  pin: { ref: 'a.js', sha256: sha256Hex(content) },
  content,
  scope: 'in',
  source: 'public-bundle',
  ...extra,
});

test('fixture cases build with expected denominators and hypotheses', () => {
  for (const [name, c] of Object.entries(fixture.cases)) {
    const r = buildBundleArtifactMining(c.input);
    for (const [k, v] of Object.entries(c.expected)) {
      assert.equal(r.denominator[k], v, `${name}.${k}`);
    }
    assert.equal(r.summary.hypotheses, c.expectedHypotheses, name);
    assert.equal(r.summary.highPriority, c.expectedHighPriority, name);
    assert.equal(r.denominator.privateDuplicates.status, 'unreachable');
    assert.equal(
      r.denominator.honestSettled
        + r.denominator.honestUnprovenOrUnreachable,
      r.denominator.honestTotal, `${name} honest split`);
    assert.deepEqual(r.findings, [], `${name} findings always empty`);
    // Artifact content is never echoed back.
    for (const a of r.artifacts) assert.equal(a.content, undefined);
  }
});

test('mined surface is hypotheses, never findings', () => {
  for (const c of Object.values(fixture.cases)) {
    const r = buildBundleArtifactMining(c.input);
    for (const h of r.hypotheses) {
      assert.equal(h.finding, false, h.id);
      assert.equal(h.severity, null, h.id);
      assert.equal(h.touchAllowed, false, h.id);
      assert.ok(h.observation && h.hypothesis && h.falsifier, h.id);
      assert.ok(h.nextCheck.length > 0, h.id);
    }
  }
});

test('mixed bundle extracts every category', () => {
  const r = mixed();
  assert.deepEqual(r.summary.byCategory, {
    route: 6, parameter: 4, role: 3, 'feature-flag': 4, graphql: 2,
    websocket: 3, 'api-base': 2, 'secret-like': 2,
    chunk: 0, 'source-map': 0, 'dom-sink': 0, 'crypto-sink': 0,
  });
  assert.deepEqual(r.artifactKindsPresent,
    ['html', 'js-bundle', 'json-config', 'openapi']);
  assert.deepEqual(r.missingArtifactKinds,
    ['graphql-schema', 'source-map']);
  const values = (cat) => r.items.filter((i) => i.category === cat)
    .map((i) => i.value);
  assert.ok(values('route').includes('/api/v2/admin/users/:userId/impersonate'));
  assert.ok(values('route').includes('/legacy/v1/export'));
  assert.ok(values('parameter').includes('userId'));
  assert.ok(values('role').includes('staff'));
  assert.ok(values('feature-flag').includes('internalTools'));
  assert.ok(values('graphql').includes('UpdateDocument'));
  assert.ok(values('websocket').includes('wss://rt.example.com/socket'));
  assert.ok(values('api-base')
    .includes('https://staging.internal.example.com/api/v2'));
});

test('methods, dedupe, and provenance merge across artifacts', () => {
  const r = mixed();
  const doc = r.items.find(
    (i) => i.value === '/api/v2/documents/:documentId');
  // Bundle ':documentId' and OpenAPI '{documentId}' are one item.
  assert.deepEqual(doc.artifactIds, ['app-bundle', 'api-spec']);
  assert.ok(doc.occurrences >= 2);
  const members = r.items.find(
    (i) => i.value === '/api/v2/workspaces/:workspaceId/members');
  assert.deepEqual(members.detail.methods, ['DELETE']);
  const admin = r.items.find(
    (i) => i.category === 'role' && i.value === 'admin');
  assert.deepEqual(admin.artifactIds, ['app-bundle', 'app-config']);
  const beta = r.items.find(
    (i) => i.category === 'feature-flag' && i.value === 'betaSearch');
  assert.deepEqual(beta.detail.states, ['disabled', 'enabled']);
  assert.ok(r.warnings.some((w) => /both enabled and disabled/.test(w)));
});

test('secret-like values are redacted, hash only, never echoed', () => {
  const r = mixed();
  const out = JSON.stringify(r);
  assert.ok(!out.includes('synthetic-secret-value-1234567890'));
  assert.ok(!out.includes('synthetic-ws-token-value'));
  assert.ok(!out.includes('pk_test_syntheticpublishable123'));
  const secrets = r.items.filter((i) => i.category === 'secret-like');
  assert.equal(secrets.length, 2);
  for (const s of secrets) {
    assert.equal(s.value, '[redacted]');
    assert.match(s.detail.valueSha256, /^[0-9a-f]{16}$/);
  }
  const real = secrets.find(
    (s) => s.detail.classification === 'secret-like');
  assert.equal(real.detail.valueSha256,
    sha256Hex('synthetic-secret-value-1234567890').slice(0, 16));
  assert.equal(real.disposition, 'hypothesis');
  const publishable = secrets.find(
    (s) => s.detail.classification === 'publishable-like');
  assert.equal(publishable.disposition, 'inventory');
});

test('public clean bundle yields zero hypotheses', () => {
  const r = buildBundleArtifactMining(fixture.cases.publicClean.input);
  assert.equal(r.summary.hypotheses, 0);
  assert.equal(r.denominator.honestSettled, r.denominator.inScopeItems);
});

test('unknown scope hypotheses need a scope decision first', () => {
  const r = buildBundleArtifactMining(
    fixture.cases.unknownScopeBundle.input);
  assert.equal(r.summary.needsScopeDecision, 2);
  assert.ok(r.hypotheses.every((h) => h.needsScopeDecision));
  assert.match(r.hypotheses[0].nextCheck, /settle scope/);
  assert.equal(r.denominator.honestSettled, 0);
});

test('out-of-scope surface is context only, secret still redacted', () => {
  const r = buildBundleArtifactMining(
    fixture.cases.outOfScopePartner.input);
  assert.equal(r.summary.hypotheses, 0);
  assert.equal(r.summary.contextOnly, 2);
  assert.ok(!JSON.stringify(r).includes('synthetic-partner-token'));
  assert.equal(r.denominator.honestTotal,
    r.denominator.missingArtifactKinds + 1);
});

test('unpinned artifact throws', () => {
  const input = clone(fixture.cases.publicClean.input);
  delete input.artifacts[0].pin;
  assert.throws(() => buildBundleArtifactMining(input), /unpinned/);
  const noRef = clone(fixture.cases.publicClean.input);
  noRef.artifacts[0].pin.ref = '';
  assert.throws(() => buildBundleArtifactMining(noRef), /pin\.ref/);
});

test('hash mismatch throws, correct pin passes', () => {
  const input = clone(fixture.cases.publicClean.input);
  input.artifacts[0].content += ' tampered';
  assert.throws(() => buildBundleArtifactMining(input), /hash mismatch/);
  const bad = clone(fixture.cases.publicClean.input);
  bad.artifacts[0].pin.sha256 = 'zz';
  assert.throws(() => buildBundleArtifactMining(bad), /64 hex/);
  assert.equal(sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('caller cannot claim confirmed or supply finding/severity', () => {
  for (const field of ['finding', 'severity', 'confirmed', 'status',
    'touchAllowed']) {
    const input = clone(fixture.cases.publicClean.input);
    input.artifacts[0][field] = field === 'severity' ? 'high' : true;
    assert.throws(() => buildBundleArtifactMining(input),
      /unknown field/, field);
    const top = clone(fixture.cases.publicClean.input);
    top[field] = true;
    assert.throws(() => buildBundleArtifactMining(top),
      /unknown field/, `top.${field}`);
  }
});

test('active acquisition sources are refused by name', () => {
  for (const source of ['crawler', 'scanner', 'live-probe',
    'enumeration']) {
    assert.throws(
      () => buildBundleArtifactMining({
        artifacts: [artifact("fetch('/api/v2/x');", { source })],
      }),
      /active acquisition/, source);
  }
  assert.throws(
    () => buildBundleArtifactMining({
      artifacts: [artifact("fetch('/api/v2/x');", { source: 'magic' })],
    }),
    /\.source/);
});

test('duplicate ids, unknown kinds and enums throw', () => {
  const dup = clone(fixture.cases.mixedBundle.input);
  dup.artifacts.push(clone(dup.artifacts[0]));
  assert.throws(() => buildBundleArtifactMining(dup),
    /duplicate artifact id/);
  const kind = clone(fixture.cases.publicClean.input);
  kind.artifacts[0].kind = 'tweet';
  assert.throws(() => buildBundleArtifactMining(kind), /\.kind/);
  const scope = clone(fixture.cases.publicClean.input);
  scope.artifacts[0].scope = 'maybe';
  assert.throws(() => buildBundleArtifactMining(scope), /\.scope/);
  assert.throws(
    () => buildBundleArtifactMining({ artifacts: [] }),
    /non-empty array/);
});

test('token-like route segments and query values never survive', () => {
  const hex = 'a'.repeat(40);
  const r = buildBundleArtifactMining({
    artifacts: [artifact(
      `fetch('/api/v2/reset/${hex}?token=synthetic-query-token');`)],
  });
  const out = JSON.stringify(r);
  assert.ok(!out.includes(hex));
  assert.ok(!out.includes('synthetic-query-token'));
  assert.ok(r.items.some(
    (i) => i.value === '/api/v2/reset/[redacted]'));
});

test('secret material in echoed metadata is refused', () => {
  assert.throws(
    () => buildBundleArtifactMining({
      target: 'Bearer syntheticbearertokenvalue123',
      artifacts: [artifact("fetch('/api/v2/x');")],
    }),
    /secret material/);
});

test('binary and oversized content throw', () => {
  assert.throws(
    () => buildBundleArtifactMining({
      artifacts: [artifact('a\0b')],
    }),
    /NUL/);
  assert.throws(
    () => buildBundleArtifactMining({
      artifacts: [artifact('x'.repeat(MAX_CONTENT_CHARS + 1))],
    }),
    /exceeds/);
});

test('graphql schema mutation fields and ws namespace extract', () => {
  const schema = 'type Query { viewer: User }\n'
    + 'type Mutation { deleteAccount(id: ID!): Boolean '
    + 'updateProfile(name: String): User }';
  const r = buildBundleArtifactMining({
    artifacts: [
      artifact(schema, { id: 'schema', kind: 'graphql-schema' }),
      artifact("io('/admin');", { id: 'ws' }),
    ],
  });
  const gql = r.items.filter((i) => i.category === 'graphql');
  assert.deepEqual(gql.map((i) => i.value).sort(),
    ['deleteAccount', 'updateProfile']);
  assert.ok(gql.every((i) => i.disposition === 'hypothesis'));
  assert.ok(r.items.some(
    (i) => i.category === 'websocket' && i.value === '/admin'));
});

test('CLI exit codes: hypotheses 0, clean 1, invalid 2, no secret leak', () => {
  const cli = path.join(__dirname, '..', 'scripts',
    'bundle-artifact-miner.cjs');
  const fix = path.join(__dirname, 'fixtures',
    'bundle-artifact-miner-r356.json');
  const out = execFileSync(process.execPath,
    [cli, '--input', fix, '--case', 'mixedBundle'],
    { encoding: 'utf8' });
  assert.equal(JSON.parse(out).summary.hypotheses, 15);
  assert.ok(!out.includes('synthetic-secret-value-1234567890'));
  assert.throws(
    () => execFileSync(process.execPath,
      [cli, '--input', fix, '--case', 'publicClean'],
      { encoding: 'utf8' }),
    (e) => e.status === 1);
  assert.throws(
    () => execFileSync(process.execPath,
      [cli, '--input', fix, '--case', 'nope'], { encoding: 'utf8' }),
    (e) => e.status === 2);
  assert.throws(
    () => execFileSync(process.execPath, [cli], { encoding: 'utf8' }),
    (e) => e.status === 2);
});

// --- r478 JS methodology subset -----------------------------------
const {
  diffChunkSnapshots,
} = require('../src/analysis/bundle-artifact-miner');
const mine = (content, extra) => buildBundleArtifactMining({
  target: 'fixture', artifacts: [artifact(content, extra)],
  expectedArtifactKinds: ['js-bundle'],
});
const kindsOf = (r) => r.hypotheses.flatMap((h) => h.kinds);

test('r478 chunk registry: features, orphan map name, diff', () => {
  const r = mine(
    'const m={"admin-panel":"a1b2c3d4e5","main":"0011223344"};'
    + 'load("static/chunks/billing-checkout.9f8e7d.js");'
    + 'x="static/chunks/"+id+".js";/* webpack */');
  const chunks = r.items.filter((i) => i.category === 'chunk');
  assert.ok(chunks.some((c) => c.value === 'admin-panel'
    && c.detail.features.includes('admin')));
  assert.ok(chunks.some((c) => c.value.includes('billing-checkout')
    && c.detail.orphanMapCandidate.endsWith('.js.map')));
  assert.ok(kindsOf(r).includes('hidden-or-privileged-chunk'));
  assert.deepEqual(diffChunkSnapshots(
    [{ name: 'a', hash: '1' }, { name: 'b', hash: '2' }],
    { b: '3', c: '4' }),
  { added: ['c'], removed: ['a'],
    changed: [{ name: 'b', before: '2', after: '3' }] });
});

test('r478 source-map deep: markers hash-only, content never echoed', () => {
  const body = 'const k=process.env.STRIPE_SECRET_KEY; // TODO rotate'
    + ' fetch("https://billing.internal.example/x")';
  const content = JSON.stringify({
    version: 3,
    sources: ['webpack:///./src/server/billing.ts', './src/ui/app.tsx'],
    sourcesContent: [body, 'export const x=1;'],
  });
  const r = buildBundleArtifactMining({
    artifacts: [artifact(content, { kind: 'source-map' })],
    expectedArtifactKinds: ['source-map'],
  });
  const sm = r.items.filter((i) => i.category === 'source-map');
  assert.equal(sm.length, 2);
  const srv = sm.find((i) => i.value.includes('server/billing'));
  assert.ok(srv.detail.markers.includes('server-only-path'));
  assert.ok(srv.detail.envNames.includes('STRIPE_SECRET_KEY'));
  assert.ok(srv.detail.contentSha256);
  assert.ok(!JSON.stringify(r).includes('STRIPE_SECRET_KEY;'));
  assert.ok(!JSON.stringify(r).includes('billing.internal.example'));
  assert.ok(kindsOf(r).includes('source-map-server-only-marker'));
});

test('r478 sink-backward literal exposure is hash-only', () => {
  const secret = 's3cr3t-signing-value-123456';
  const r = mine(
    `const K="${secret}";createHmac("sha256",K);`
    + 'fetch("/api/auth/token").then(t=>'
    + 'localStorage.setItem("access_token",t));');
  assert.ok(kindsOf(r).includes('logic-defined-exposure'));
  assert.ok(!JSON.stringify(r).includes(secret));
  const cs = r.items.filter((i) => i.category === 'crypto-sink');
  assert.ok(cs.some((i) => i.detail.sinks.includes('createHmac')));
  assert.ok(cs.some((i) => i.detail.sinks
    .includes('token-issuer-stored')));
});

test('r478 dom sinks + postMessage; clean shapes stay inventory', () => {
  const dirty = mine(
    'el.innerHTML=userInput;'
    + 'window.addEventListener("message",e=>{apply(e.data)});');
  assert.ok(kindsOf(dirty).includes('dangerous-dom-sink'));
  assert.ok(kindsOf(dirty).includes('postmessage-no-origin-check'));
  const clean = mine(
    'el.innerHTML="<b>static</b>";'
    + 'window.addEventListener("message",e=>{'
    + 'if(e.origin!=="https://app.example.com")return;apply(e.data)});'
    + 'const m={"main":"0011223344"};load("static/chunks/main.1.js");');
  assert.deepEqual(kindsOf(clean), []);
});
