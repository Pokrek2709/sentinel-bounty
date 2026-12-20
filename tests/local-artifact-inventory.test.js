'use strict';
// r361: local directory artifact inventory. The fixture tree is
// synthetic but built from the exact patterns the r360 Mattermost
// webapp uses (route-builder suffixes, Permissions constants, role
// literals, getFeatureFlagValue, WebSocketEvents, /api/v4 base) —
// the surface the operator-supplied sample in r360 missed.
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {
  inventoryLocalDirectory,
} = require('../src/analysis/local-artifact-inventory');

function makeTree() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'r361-tree-'));
  const write = (rel, content) => {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  };
  write('src/client.ts', [
    "const base = '/api/v4';",
    'export const channels = (id) =>',
    '  `${Client4.getBaseRoute()}/channels/${id}/members`;',
    "export const attrs = (userID) => Client4.getUserRoute(userID)"
      + " + '/custom_profile_attributes';",
    "fetch('/api/v4/users/me');",
  ].join('\n'));
  write('src/permissions.tsx', [
    "const isAdmin = role === 'system_admin';",
    'const canPost = hasPermission(Permissions.CREATE_POST);',
    'const canDelete = Permissions.DELETE_PUBLIC_CHANNEL;',
    "const flag = getFeatureFlagValue(state, 'ChannelAttributes');",
    'const flag2 = config.FeatureFlagDiscoverableChannels;',
    'socket.on(WebSocketEvents.Posted, handler);',
    "const q = 'query GetViewer { viewer { id } }';",
  ].join('\n'));
  write('src/admin.test.ts',
    "fetch('/api/v4/test-only-route');\n");
  write('src/big.ts', `const x = '${'a'.repeat(5000)}';\n`);
  write('src/empty.ts', '   \n');
  write('src/logo.png', 'not really a png');
  write('node_modules/pkg/index.js', "fetch('/api/v4/evil');\n");
  return root;
}
const opts = (root, extra = {}) => ({
  root, pinRef: '681411d0', scope: 'in', target: 'fixture-webapp',
  ...extra,
});

test('inventories the tree itself: routes, roles, flags, ws, api base', () => {
  const root = makeTree();
  const r = inventoryLocalDirectory(opts(root, { excludeTests: true }));
  const values = (cat) => r.items.filter((i) => i.category === cat)
    .map((i) => i.value);
  assert.ok(values('route').includes(
    'getBaseRoute()/channels/:id/members'));
  assert.ok(values('route').includes(
    'getUserRoute()/custom_profile_attributes'));
  assert.ok(values('route').includes('/api/v4/users/me'));
  assert.ok(values('parameter').includes('id'));
  assert.ok(values('role').includes('system_admin'));
  assert.ok(values('role').includes('create_post'));
  assert.ok(values('role').includes('delete_public_channel'));
  assert.ok(values('feature-flag').includes('ChannelAttributes'));
  assert.ok(values('feature-flag').includes('DiscoverableChannels'));
  assert.ok(values('websocket').includes('Posted'));
  assert.ok(values('graphql').includes('GetViewer'));
  assert.ok(values('api-base').includes('/api/v4'));
  // Excluded test file and node_modules never mined.
  assert.ok(!values('route').includes('/api/v4/test-only-route'));
  assert.ok(!values('route').includes('/api/v4/evil'));
  assert.equal(r.summary.filesMined, 3); // client, permissions, big
  assert.ok(r.inventory.skipped.some(
    (s) => s.reason === 'test-file-excluded'));
  assert.ok(r.inventory.skipped.some(
    (s) => s.reason === 'unsupported-extension'));
  assert.ok(r.inventory.skipped.some(
    (s) => s.reason === 'empty-file'));
  assert.deepEqual(r.findings, []);
  for (const h of r.hypotheses) {
    assert.equal(h.finding, false);
    assert.equal(h.touchAllowed, false);
  }
  // Every artifact pinned to the tree pin + its own path.
  for (const a of r.artifacts) {
    assert.ok(a.pin.ref.startsWith('681411d0:'), a.pin.ref);
    assert.match(a.pin.sha256, /^[0-9a-f]{64}$/);
    assert.equal(a.content, undefined);
  }
  fs.rmSync(root, { recursive: true, force: true });
});

test('deterministic: same tree, byte-identical output', () => {
  const root = makeTree();
  const a = inventoryLocalDirectory(opts(root));
  const b = inventoryLocalDirectory(opts(root));
  assert.equal(JSON.stringify(a), JSON.stringify(b));
  // Without excludeTests the test file is mined and counted.
  assert.ok(a.items.some(
    (i) => i.value === '/api/v4/test-only-route'));
  fs.rmSync(root, { recursive: true, force: true });
});

test('bounds fail closed: count/total throw, oversized file skipped', () => {
  const root = makeTree();
  assert.throws(() => inventoryLocalDirectory(
    opts(root, { maxFiles: 2 })), /maxFiles/);
  assert.throws(() => inventoryLocalDirectory(
    opts(root, { maxTotalBytes: 100 })), /maxTotalBytes/);
  const r = inventoryLocalDirectory(opts(root, { maxFileBytes: 1000 }));
  assert.ok(r.inventory.skipped.some(
    (s) => s.path === 'src/big.ts' && /oversized/.test(s.reason)));
  // Skipped minable files widen the honest denominator.
  assert.ok(r.denominator.filesSkippedInDenominator >= 1);
  assert.equal(
    r.denominator.honestSettled
      + r.denominator.honestUnprovenOrUnreachable,
    r.denominator.honestTotal);
  fs.rmSync(root, { recursive: true, force: true });
});

test('unpinned, missing, symlinked roots and files fail closed', () => {
  const root = makeTree();
  assert.throws(() => inventoryLocalDirectory(
    { root, scope: 'in' }), /pinRef is required/);
  assert.throws(() => inventoryLocalDirectory(
    opts(path.join(root, 'nope'))), /does not exist/);
  fs.symlinkSync(path.join(root, 'src/client.ts'),
    path.join(root, 'src/link.ts'));
  const r = inventoryLocalDirectory(opts(root));
  assert.ok(r.inventory.skipped.some(
    (s) => s.path === 'src/link.ts'
      && s.reason === 'symlink-not-followed'));
  assert.throws(() => inventoryLocalDirectory(
    opts(root, { bogus: 1 })), /unknown field/);
  fs.rmSync(root, { recursive: true, force: true });
});

test('secret-like values in the tree are hash-only, never echoed', () => {
  const root = makeTree();
  fs.writeFileSync(path.join(root, 'src/config.ts'),
    "const apiKey = 'synthetic-tree-secret-123456';\n");
  const r = inventoryLocalDirectory(opts(root));
  assert.ok(!JSON.stringify(r).includes('synthetic-tree-secret'));
  const secret = r.items.find((i) => i.category === 'secret-like');
  assert.equal(secret.value, '[redacted]');
  assert.match(secret.detail.valueSha256, /^[0-9a-f]{16}$/);
  fs.rmSync(root, { recursive: true, force: true });
});

test('provenance ids capped with honest artifactCount', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'r361-many-'));
  for (let i = 0; i < 30; i += 1) {
    fs.writeFileSync(path.join(root, `f${String(i).padStart(2, '0')}.ts`),
      "const r = role === 'system_admin';\n");
  }
  const r = inventoryLocalDirectory(opts(root));
  const item = r.items.find(
    (i) => i.category === 'role' && i.value === 'system_admin');
  assert.equal(item.artifactCount, 30);
  assert.equal(item.artifactIds.length, 25);
  assert.equal(item.artifactIdsTruncated, true);
  assert.equal(item.artifactIds[0], 'f00.ts');
  fs.rmSync(root, { recursive: true, force: true });
});

test('CLI --dir inventories offline, exit reflects hypotheses', () => {
  const root = makeTree();
  const cli = path.join(__dirname, '..', 'scripts',
    'bundle-artifact-miner.cjs');
  const out = execFileSync('node',
    [cli, '--dir', root, '--pin-ref', '681411d0', '--scope', 'in',
      '--exclude-tests'],
    { encoding: 'utf8' });
  const r = JSON.parse(out);
  assert.equal(r.inventory.pinRef, '681411d0');
  assert.ok(r.summary.items > 10);
  assert.throws(
    () => execFileSync('node', [cli, '--dir', root],
      { encoding: 'utf8' }),
    (e) => e.status === 2); // no pin-ref: fail closed
  fs.rmSync(root, { recursive: true, force: true });
});
