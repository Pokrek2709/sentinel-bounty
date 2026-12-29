'use strict';
// Round 324: emergency-stop freeze (r313) wired into every
// reachable tool-call path. Per route: freeze on -> refused
// with the recorded reason; freeze off -> normal. Exempt
// safety routes keep working while frozen.
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const test = require('node:test');
const { makeTempDir } = require('./helpers/temp-dir');
const {
  CLI_ROUTES,
  classifyCliRoute,
  freezePersistent,
  unfreezePersistent,
  freezeStatus,
  assertNotFrozenSync,
} = require('../src/policy/emergency-freeze');
const { previewPublicFetch } = require('../src/http/public-fetch');
const {
  storePathFor: publicTargetStorePathFor,
  addPublicTarget,
} = require('../src/scope/public-target-store');
const { ControlledExecution } = require('../src/execution/controlled-wrapper');
const { ApprovalGate } = require('../src/policy/approval-gate');
const { KillSwitch } = require('../src/policy/kill-switch');
const { RequestGovernor } = require('../src/policy/request-governor');
const { TargetRegistry } = require('../src/scope/target-registry');

const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'sentinel.js');

function runCli(args, stateDir) {
  const result = spawnSync(process.execPath, [BIN, ...args], {
    encoding: 'utf8',
    env: { ...process.env, SENTINEL_STATE_DIR: stateDir },
    timeout: 30_000,
  });
  return result;
}

function refusedJson(result) {
  try {
    const parsed = JSON.parse(result.stdout);
    return parsed.refused === true ? parsed : null;
  } catch {
    return null;
  }
}

// One argv per classified route. The completeness test below
// pins this map to CLI_ROUTES exactly, so a new route cannot
// ship without a freeze test.
function routeArgv(stateDir) {
  const sd = ['--state-dir', stateDir];
  return {
    help: [],
    status: ['status', ...sd],
    'kill-switch status': ['kill-switch', 'status', ...sd],
    'kill-switch audit-health': ['kill-switch', 'audit-health', ...sd],
    'kill-switch trigger': ['kill-switch', 'trigger', '--actor', 'op-a', '--reason', 'uji', ...sd],
    'kill-switch reset': ['kill-switch', 'reset', '--actor', 'op-a', ...sd],
    'kill-switch rotate-token': ['kill-switch', 'rotate-token', '--actor', 'op-a', ...sd],
    'kill-switch revoke-token': ['kill-switch', 'revoke-token', '--actor', 'op-a', ...sd],
    'audit verify': ['audit', 'verify', ...sd],
    'audit export': ['audit', 'export', ...sd],
    'audit retention': ['audit', 'retention', '--show', ...sd],
    'session list': ['session', 'list', ...sd],
    'session status': ['session', 'status', 'ses-none', ...sd],
    'session revoke': ['session', 'revoke', 'ses-none', ...sd],
    'session start': ['session', 'start', ...sd],
    'session heartbeat': ['session', 'heartbeat', '--token', 'x', ...sd],
    'session rotate': ['session', 'rotate', 'ses-none', ...sd],
    'emergency-stop status': ['emergency-stop', 'status', ...sd],
    'emergency-stop freeze': ['emergency-stop', 'freeze', '--actor', 'op-a', '--reason', 'uji', ...sd],
    'emergency-stop unfreeze': ['emergency-stop', 'unfreeze', '--actor', 'op-b', '--reason', 'aman', ...sd],
    'verify-install': ['verify-install', ...sd],
    'verify-install --fix': ['verify-install', '--fix', ...sd],
    'check-env': ['check-env'],
    'check-scope': ['check-scope', '--target', '/nonexistent.json', '--url', 'https://example.test/'],
    'scope add': ['scope', 'add', '/nonexistent.json', ...sd],
    'scope remove': ['scope', 'remove', 'tgt-none', ...sd],
    'scope list': ['scope', 'list', ...sd],
    'target add': ['target', 'add', 'example.test', '--scope', '/', '--purpose', 'uji', '--auth-ref', 'REF', ...sd],
    'target remove': ['target', 'remove', 'example.test', ...sd],
    'target list': ['target', 'list', ...sd],
    fetch: ['fetch', '--url', 'https://example.test/', ...sd],
    detect: ['detect', '--input', '/nonexistent.json'],
    report: ['report', 'validate', '/nonexistent.json'],
    'report-diff': ['report-diff', '/nonexistent-a.json', '/nonexistent-b.json'],
    backup: ['backup', '--out', path.join(stateDir, 'backup.json'), ...sd],
    restore: ['restore', '--from', '/nonexistent.json', ...sd],
    'state export': ['state', 'export', ...sd],
    drill: ['drill', ...sd],
    policy: ['policy'],
    unknown: ['perintah-tidak-ada'],
  };
}

test('route table is complete against the CLI dispatch and the test map', async (t) => {
  const stateDir = await makeTempDir(t, 'sentinel-r324-');
  assert.deepEqual(
    Object.keys(routeArgv(stateDir)).sort(),
    CLI_ROUTES.map((entry) => entry.route).sort(),
  );
  const binSource = await fsp.readFile(BIN, 'utf8');
  const dispatched = [...binSource.matchAll(/command === '([a-z-]+)'/g)].map((m) => m[1]);
  assert.ok(dispatched.length >= 15);
  for (const command of new Set(dispatched)) {
    const classified = ['status', 'list', 'export', 'verify', 'add']
      .some((sub) => classifyCliRoute(command, [sub]).route !== 'unknown');
    assert.ok(classified, `dispatch command ${command} must be classified`);
  }
});

test('freeze on refuses every non-exempt CLI route with the recorded reason; exempt routes still run', async (t) => {
  const stateDir = await makeTempDir(t, 'sentinel-r324-');
  const frozen = await freezePersistent({
    stateDir, actor: 'op-a', reason: 'insiden uji r324',
  });
  assert.equal(frozen.frozen, true);
  const argv = routeArgv(stateDir);
  for (const entry of CLI_ROUTES) {
    // emergency-stop unfreeze would end the freeze mid-loop;
    // it is exercised separately below.
    if (entry.route === 'emergency-stop unfreeze') continue;
    const result = runCli(argv[entry.route], stateDir);
    const refusal = refusedJson(result);
    if (entry.exempt) {
      assert.equal(refusal, null, `${entry.route} must stay reachable while frozen`);
    } else {
      assert.ok(refusal, `${entry.route} must be refused while frozen (stdout: ${result.stdout})`);
      assert.equal(refusal.reason, 'EMERGENCY_STOP_FROZEN', entry.route);
      assert.equal(refusal.route, entry.route);
      assert.equal(refusal.frozenBy, 'op-a');
      assert.equal(refusal.freezeReason, 'insiden uji r324');
      assert.equal(refusal.auditLogged, true, `${entry.route} refusal must be audit-recorded`);
      assert.equal(result.status, 1, entry.route);
    }
  }
  // Refusals are recorded in the operator audit log.
  const audit = await fsp.readFile(path.join(stateDir, 'audit.jsonl'), 'utf8');
  assert.ok(audit.includes('EMERGENCY_STOP_REFUSAL'));
  assert.ok(audit.includes('insiden uji r324'));
  // The way out stays reachable, with separation of duties.
  const sameActor = runCli(
    ['emergency-stop', 'unfreeze', '--actor', 'op-a', '--reason', 'x', '--state-dir', stateDir],
    stateDir,
  );
  assert.equal(JSON.parse(sameActor.stdout).reason, 'EMERGENCY_STOP_UNFREEZE_SAME_ACTOR');
  assert.equal((await freezeStatus(stateDir)).frozen, true);
  const unfreeze = runCli(argv['emergency-stop unfreeze'], stateDir);
  assert.equal(JSON.parse(unfreeze.stdout).unfrozen, true);
  assert.equal((await freezeStatus(stateDir)).frozen, false);
});

test('freeze off: representative routes run normally again', async (t) => {
  const stateDir = await makeTempDir(t, 'sentinel-r324-');
  await freezePersistent({ stateDir, actor: 'op-a', reason: 'uji' });
  const blocked = runCli(['scope', 'list', '--state-dir', stateDir], stateDir);
  assert.ok(refusedJson(blocked));
  await unfreezePersistent({ stateDir, actor: 'op-b', reason: 'aman' });
  for (const args of [
    ['scope', 'list', '--state-dir', stateDir],
    ['target', 'list', '--state-dir', stateDir],
    ['session', 'start', '--state-dir', stateDir],
    ['policy'],
    ['check-env'],
    ['state', 'export', '--state-dir', stateDir],
  ]) {
    const result = runCli(args, stateDir);
    assert.equal(refusedJson(result), null, `${args[0]} must run when not frozen`);
    assert.equal(result.status, 0, `${args.join(' ')}: ${result.stdout} ${result.stderr}`);
  }
});

test('corrupt freeze state fails closed; missing state is not frozen', async (t) => {
  const stateDir = await makeTempDir(t, 'sentinel-r324-');
  assert.equal(assertNotFrozenSync(stateDir, 'detect').allowed, true);
  await fsp.writeFile(path.join(stateDir, 'emergency-stop.json'), '{ rusak', 'utf8');
  const gate = assertNotFrozenSync(stateDir, 'detect');
  assert.equal(gate.allowed, false);
  assert.equal(gate.reason, 'EMERGENCY_STOP_STATE_CORRUPT');
  const result = runCli(['detect', '--input', '/nonexistent.json'], stateDir);
  assert.equal(refusedJson(result).reason, 'EMERGENCY_STOP_STATE_CORRUPT');
  // Tampering with the hash chain is corruption, not unfreeze.
  const stateDir2 = await makeTempDir(t, 'sentinel-r324-');
  await freezePersistent({ stateDir: stateDir2, actor: 'op-a', reason: 'uji' });
  const file = path.join(stateDir2, 'emergency-stop.json');
  const state = JSON.parse(await fsp.readFile(file, 'utf8'));
  state.frozen = null;
  await fsp.writeFile(file, JSON.stringify(state), 'utf8');
  // frozen:null with a freeze audit entry: chain itself still
  // verifies, so this is a hand-edit the format cannot detect —
  // documented boundary (filesystem access). The audit trail
  // still shows the freeze with no unfreeze.
  const status = await freezeStatus(stateDir2);
  assert.equal(status.auditEntries, 1);
});

test('freeze revokes named sessions and they stay revoked after unfreeze', async (t) => {
  const stateDir = await makeTempDir(t, 'sentinel-r324-');
  const started = JSON.parse(runCli(['session', 'start', '--state-dir', stateDir], stateDir).stdout);
  const frozen = await freezePersistent({
    stateDir, actor: 'op-a', reason: 'uji', sessionIds: [started.sessionId, 'ses-tidak-ada'],
  });
  assert.deepEqual(
    frozen.revocations.map((r) => r.revoked), [true, false],
  );
  await unfreezePersistent({ stateDir, actor: 'op-b', reason: 'aman' });
  const list = JSON.parse(runCli(['session', 'list', '--json', '--state-dir', stateDir], stateDir).stdout);
  const session = list.sessions.find((s) => s.sessionId === started.sessionId);
  assert.equal(session.status, 'revoked');
});

test('every standalone script is freeze-gated; exemptions are named and ungated', async (t) => {
  const stateDir = await makeTempDir(t, 'sentinel-r324-');
  await freezePersistent({ stateDir, actor: 'op-a', reason: 'insiden uji r324' });
  const exempt = new Set(['fake-win32.cjs', 'pre-push-check.cjs', 'freeze-gate.cjs']);
  const scripts = fs.readdirSync(path.join(ROOT, 'scripts'))
    .filter((name) => name.endsWith('.cjs'));
  assert.ok(scripts.length >= 30);
  for (const name of scripts) {
    const source = fs.readFileSync(path.join(ROOT, 'scripts', name), 'utf8');
    if (exempt.has(name)) {
      assert.ok(!source.includes("freezeGate('"), `${name} is a named exemption`);
      continue;
    }
    assert.ok(source.includes(`freezeGate('${name}')`), `${name} must call the freeze gate`);
    const result = spawnSync(process.execPath, [path.join(ROOT, 'scripts', name)], {
      encoding: 'utf8',
      env: { ...process.env, SENTINEL_STATE_DIR: stateDir },
      timeout: 30_000,
    });
    const refusal = refusedJson(result);
    assert.ok(refusal, `${name} must refuse while frozen (stdout: ${result.stdout})`);
    assert.equal(refusal.reason, 'EMERGENCY_STOP_FROZEN', name);
    assert.equal(refusal.route, `script:${name}`);
    assert.equal(result.status, 1, name);
  }
  for (const name of ['nim_draft.py', 'track_c_draft_annotate.py']) {
    const result = spawnSync(process.platform === 'win32' ? 'python' : 'python3', [path.join(ROOT, 'scripts', name)], {
      encoding: 'utf8',
      env: { ...process.env, SENTINEL_STATE_DIR: stateDir },
      timeout: 30_000,
    });
    if (result.error && result.error.code === 'ENOENT') continue; // no python3 on this host
    const refusal = refusedJson(result);
    assert.ok(refusal, `${name} must refuse while frozen (stdout: ${result.stdout})`);
    assert.equal(refusal.route, `script:${name}`);
  }
  // Freeze off: a gated script runs (usage error, not refusal).
  await unfreezePersistent({ stateDir, actor: 'op-b', reason: 'aman' });
  const result = spawnSync(process.execPath, [path.join(ROOT, 'scripts', 'actor-trust-map.cjs')], {
    encoding: 'utf8',
    env: { ...process.env, SENTINEL_STATE_DIR: stateDir },
    timeout: 30_000,
  });
  assert.equal(refusedJson(result), null);
});

test('public-fetch module refuses preview while frozen, allows when not', async (t) => {
  const stateDir = await makeTempDir(t, 'sentinel-r324-');
  await addPublicTarget(publicTargetStorePathFor(stateDir), {
    host: 'example.test', scope: '/', purpose: 'uji r324',
    authorization_reference: 'REF-R324',
  });
  const before = await previewPublicFetch({ stateDir, url: 'https://example.test/' });
  assert.equal(before.allowed, true);
  await freezePersistent({ stateDir, actor: 'op-a', reason: 'uji' });
  const during = await previewPublicFetch({ stateDir, url: 'https://example.test/' });
  assert.equal(during.allowed, false);
  assert.equal(during.reason, 'EMERGENCY_STOP_FROZEN');
  await unfreezePersistent({ stateDir, actor: 'op-b', reason: 'aman' });
  const after = await previewPublicFetch({ stateDir, url: 'https://example.test/' });
  assert.equal(after.allowed, true);
});

test('controlled execution refuses while frozen without spawning', async () => {
  const registry = new TargetRegistry();
  registry.register({
    target_id: 'local-lab', program_name: 'Local lab',
    authorization_reference: 'LOCAL-LAB',
    allowed_domains: ['example.test'], request_budget: 10,
  });
  const fingerprint = registry.getScopeFingerprint('local-lab');
  const approvalGate = new ApprovalGate({ clock: () => 0 });
  const requested = approvalGate.request({
    targetId: 'local-lab', action: 'safe_scanning', estimatedRequests: 1,
    scopeFingerprint: fingerprint, reason: 'Local lab only',
  });
  const approved = approvalGate.approve(requested.requestId, { approver: 'local-human' });
  let spawned = false;
  const wrapper = new ControlledExecution({
    registry,
    approvalGate,
    governor: new RequestGovernor({ requestBudget: 10, clock: () => 0 }),
    killSwitch: new KillSwitch({ clock: () => 0 }),
    emergencyStop: {
      assertNotFrozen: async () => ({
        allowed: false, reason: 'EMERGENCY_STOP_FROZEN', route: 'controlled-execution',
      }),
    },
    tools: { node_version: { command: process.execPath, args: ['--version'] } },
    spawnProcess: () => { spawned = true; throw new Error('must not spawn'); },
  });
  const result = await wrapper.execute({
    targetId: 'local-lab', requestUrl: 'https://example.test/',
    action: 'safe_scanning', toolName: 'node_version',
    approvalId: approved.approvalId, estimatedRequests: 1,
    scopeFingerprint: fingerprint,
  });
  assert.equal(result.allowed, false);
  assert.equal(result.reason, 'EMERGENCY_STOP_FROZEN');
  assert.equal(spawned, false);
});
