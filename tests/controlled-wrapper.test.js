const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const fs = require('node:fs/promises');
const path = require('node:path');
const test = require('node:test');
const { makeTempDir } = require('./helpers/temp-dir');
const { ApprovalGate } = require('../src/policy/approval-gate');
const { ControlledExecution } = require('../src/execution/controlled-wrapper');
const { KillSwitch } = require('../src/policy/kill-switch');
const { PersistentKillSwitch } = require('../src/policy/persistent-kill-switch');
const { RequestGovernor } = require('../src/policy/request-governor');
const { TargetRegistry } = require('../src/scope/target-registry');

const FINGERPRINT_PLACEHOLDER = '0'.repeat(64);

function setup({ spawnProcess, killSwitch = new KillSwitch({ clock: () => 0 }), killPollIntervalMs = 100, timeoutMs = 60_000, cancellationGraceMs = 1_000 } = {}) {
  const registry = new TargetRegistry();
  registry.register({
    target_id: 'local-lab', program_name: 'Local lab', authorization_reference: 'LOCAL-LAB',
    allowed_domains: ['example.test'], request_budget: 10,
  });
  const fingerprint = registry.getScopeFingerprint('local-lab');
  const approvalGate = new ApprovalGate({ clock: () => 0 });
  const requested = approvalGate.request({ targetId: 'local-lab', action: 'safe_scanning', estimatedRequests: 1, scopeFingerprint: fingerprint, reason: 'Local lab only' });
  const approved = approvalGate.approve(requested.requestId, { approver: 'local-human' });
  const governor = new RequestGovernor({ requestBudget: 10, clock: () => 0 });
  const wrapper = new ControlledExecution({
    registry, approvalGate, governor, killSwitch,
    tools: { node_version: { command: process.execPath, args: ['--version'] } },
    spawnProcess,
    killPollIntervalMs,
    timeoutMs,
    cancellationGraceMs,
  });
  return { wrapper, killSwitch, fingerprint, approvalId: approved.approvalId };
}

function fakeProcess({ exitCode = 0, stdout = 'ok\n' } = {}) {
  const child = new EventEmitter();
  child.stdout = new EventEmitter();
  child.stderr = new EventEmitter();
  child.exitCode = null;
  child.signalCode = null;
  child.kill = (signal) => {
    child.signalCode = signal;
    child.exitCode = exitCode;
    child.stdout.emit('data', stdout);
    child.emit('close', exitCode, signal);
    return true;
  };
  process.nextTick(() => {
    child.exitCode = exitCode;
    child.stdout.emit('data', stdout);
    child.emit('close', exitCode, null);
  });
  return child;
}

test('refuses unregistered tools and out-of-scope URLs before spawning', async () => {
  let spawned = false;
  const context = setup({ spawnProcess: () => { spawned = true; return fakeProcess(); } });
  const deniedTool = await context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'shell', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
  assert.equal(deniedTool.reason, 'TOOL_NOT_ALLOWLISTED');
  const deniedScope = await context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://outside.test/', action: 'safe_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
  assert.match(deniedScope.reason, /^SCOPE_/);
  assert.equal(spawned, false);
});

test('refuses an action that the target registration does not allow', async () => {
  let spawned = false;
  const context = setup({ spawnProcess: () => { spawned = true; return fakeProcess(); } });
  const result = await context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'active_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
  assert.deepEqual(result, { allowed: false, reason: 'ACTION_NOT_ALLOWED', action: 'active_scanning' });
  assert.equal(spawned, false);
});

test('releases policy state when spawning the fixed command throws', async () => {
  const context = setup({ spawnProcess: () => { throw new Error('spawn denied'); } });
  const result = await context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
  assert.deepEqual(result, { allowed: false, reason: 'PROCESS_ERROR', error: 'Tool process failed to start.', errorCode: 'SPAWN_FAILED' });
  assert.equal(context.killSwitch.snapshot().registeredWorkers, 0);
});

test('reports timeout even when the child exits after the timeout SIGTERM', async () => {
  const context = setup({ timeoutMs: 10, cancellationGraceMs: 20, spawnProcess: () => {
    const child = new EventEmitter();
    child.stdout = new EventEmitter(); child.stderr = new EventEmitter(); child.exitCode = null; child.signalCode = null;
    child.kill = (signal) => { child.signalCode = signal; child.exitCode = 143; child.emit('close', 143, signal); return true; };
    return child;
  } });
  const result = await context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
  assert.equal(result.reason, 'EXECUTION_TIMEOUT');
});

test('requires exact approval and executes one fixed command without a shell', async () => {
  let received;
  const context = setup({ spawnProcess: (command, args, options) => { received = { command, args, options }; return fakeProcess(); } });
  const result = await context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
  assert.equal(result.reason, 'EXECUTED');
  assert.equal(received.options.shell, false);
  assert.equal(received.options.detached, process.platform !== 'win32');
  assert.equal(received.command, process.execPath);
  assert.deepEqual(received.args, ['--version']);
});

test('polls persistent kill state so a fresh controller can cancel this process', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-wrapper-');
  try {
    const stateFile = path.join(directory, 'kill-switch.json');
    const skillDirectory = path.join(directory, 'skill');
    const localKillSwitch = new PersistentKillSwitch({ stateFile, skillDirectory, resetToken: 'local-reset-token-1234' });
    const remoteKillSwitch = new PersistentKillSwitch({ stateFile, skillDirectory, resetToken: 'local-reset-token-1234' });
    let child;
    const context = setup({
      killSwitch: localKillSwitch,
      killPollIntervalMs: 10,
      spawnProcess: () => {
        child = new EventEmitter();
        child.stdout = new EventEmitter(); child.stderr = new EventEmitter(); child.exitCode = null; child.signalCode = null;
        child.kill = (signal) => { child.signalCode = signal; child.exitCode = 143; child.emit('close', 143, signal); return true; };
        return child;
      },
    });
    const execution = context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
    for (let attempt = 0; attempt < 100 && !child; attempt += 1) await new Promise((resolve) => setTimeout(resolve, 10));
    assert.ok(child, 'wrapper child should be spawned before remote cancellation');
    await remoteKillSwitch.trigger({ triggeredBy: 'remote-human', reason: 'Cross-process lab stop' });
    const result = await execution;
    assert.equal(child.signalCode, 'SIGTERM');
    assert.equal(result.reason, 'PROCESS_FAILED');
    assert.equal(result.cancellation, 'KILL_SWITCH_ACTIVE');
  } finally {
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('kill switch cancels an active wrapper worker and prevents future execution', async () => {
  let child;
  const context = setup({ spawnProcess: () => {
    child = new EventEmitter();
    child.stdout = new EventEmitter(); child.stderr = new EventEmitter(); child.exitCode = null; child.signalCode = null;
    child.kill = (signal) => { child.signalCode = signal; child.exitCode = 143; child.emit('close', 143, signal); return true; };
    return child;
  } });
  const execution = context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
  await new Promise((resolve) => setImmediate(resolve));
  const trigger = await context.killSwitch.trigger({ triggeredBy: 'local-human', reason: 'Stop lab execution' });
  const result = await execution;
  assert.equal(trigger.triggered, true);
  assert.equal(child.signalCode, 'SIGTERM');
  assert.equal(result.reason, 'PROCESS_FAILED');
  assert.equal(result.cancellation, 'KILL_SWITCH_ACTIVE');
  const blocked = await context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
  assert.equal(blocked.reason, 'KILL_SWITCH_ACTIVE');
  assert.equal(blocked.cancellation, 'KILL_SWITCH_ACTIVE');
});

// A child that can never be killed: kill() throws an error the
// termination code does not classify (EPERM), so terminate() throws.
// Round 47: the timeout path and the kill poller must both survive
// that — the run settles by its timeout, the failure is reported,
// and nothing escapes as an unhandled rejection.
function unkillableProcess() {
  const child = new EventEmitter();
  child.stdout = new EventEmitter();
  child.stderr = new EventEmitter();
  child.stdout.setEncoding = () => {};
  child.stderr.setEncoding = () => {};
  child.pid = 999999;
  child.exitCode = null;
  child.signalCode = null;
  child.kill = () => { throw Object.assign(new Error('operation not permitted'), { code: 'EPERM' }); };
  return child;
}

test('a throwing terminate() still settles the run by timeout and reports terminationFailed', async () => {
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on('unhandledRejection', onUnhandled);
  try {
    const context = setup({ timeoutMs: 50, cancellationGraceMs: 0, spawnProcess: () => unkillableProcess() });
    const result = await context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
    assert.equal(result.reason, 'EXECUTION_TIMEOUT');
    assert.equal(result.terminationFailed, true);
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.deepEqual(unhandled, []);
  } finally {
    process.removeListener('unhandledRejection', onUnhandled);
  }
});

test('a throwing terminate() in the kill poller never escapes and the run still settles', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-wrapper-unkillable-');
  const unhandled = [];
  const onUnhandled = (reason) => unhandled.push(reason);
  process.on('unhandledRejection', onUnhandled);
  try {
    const stateFile = path.join(directory, 'kill-switch.json');
    const skillDirectory = path.join(directory, 'skill');
    const localKillSwitch = new PersistentKillSwitch({ stateFile, skillDirectory, resetToken: 'local-reset-token-1234' });
    const remoteKillSwitch = new PersistentKillSwitch({ stateFile, skillDirectory, resetToken: 'local-reset-token-1234' });
    const context = setup({
      killSwitch: localKillSwitch,
      killPollIntervalMs: 10,
      timeoutMs: 500,
      cancellationGraceMs: 0,
      spawnProcess: () => unkillableProcess(),
    });
    const execution = context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
    // The remote trigger fires while the run is active: the poller
    // sees the armed switch and calls terminate(), which throws on
    // the unkillable child — twice per tick (try, then the catch
    // retry). The run must still settle by its timeout.
    await new Promise((resolve) => setTimeout(resolve, 150));
    await remoteKillSwitch.trigger({ triggeredBy: 'remote-human', reason: 'Cross-process lab stop' });
    const result = await execution;
    assert.equal(result.reason, 'EXECUTION_TIMEOUT');
    assert.equal(result.terminationFailed, true);
    await new Promise((resolve) => setTimeout(resolve, 50));
    assert.deepEqual(unhandled, []);
  } finally {
    process.removeListener('unhandledRejection', onUnhandled);
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test('a denied or mismatched approval blocks execution before spawning (round 118, F3 tail)', async () => {
  // Round 118: the approval-denied branch of execute() was uncovered
  // — a stale or forged approval id must fail closed, and the
  // governor reservation it consumed must be released.
  let spawned = false;
  const context = setup({ spawnProcess: () => { spawned = true; return fakeProcess(); } });
  const base = { targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'node_version', estimatedRequests: 1, scopeFingerprint: context.fingerprint };

  const unknown = await context.wrapper.execute({ ...base, approvalId: 'no-such-approval' });
  assert.deepEqual(unknown, { allowed: false, reason: 'APPROVAL_NOT_FOUND' });

  const mismatched = await context.wrapper.execute({ ...base, approvalId: context.approvalId, estimatedRequests: 2 });
  assert.deepEqual(mismatched, { allowed: false, reason: 'APPROVAL_BINDING_MISMATCH' });

  assert.equal(spawned, false);
  // The two refused attempts released their reservations: the real
  // approval still executes cleanly afterwards.
  const executed = await context.wrapper.execute({ ...base, approvalId: context.approvalId });
  assert.equal(executed.reason, 'EXECUTED');
});

test('worker registration refused while the kill switch is armed (round 118, F3 tail)', async () => {
  // Round 118: the registerWorker-refused branch of execute() was
  // uncovered — a plain armed switch returns at the top guard
  // (assertNotTriggered), so this pins the registration branch with
  // a stub switch that passes the guard but refuses registration:
  // the run must be refused without spawning anything.
  let spawned = false;
  const refusingSwitch = {
    assertNotTriggered: async () => ({ allowed: true }),
    registerWorker: async () => ({ registered: false, reason: 'KILL_SWITCH_ACTIVE' }),
  };
  const context = setup({ killSwitch: refusingSwitch, spawnProcess: () => { spawned = true; return fakeProcess(); } });
  const result = await context.wrapper.execute({ targetId: 'local-lab', requestUrl: 'https://example.test/', action: 'safe_scanning', toolName: 'node_version', approvalId: context.approvalId, estimatedRequests: 1, scopeFingerprint: context.fingerprint });
  assert.equal(result.allowed, false);
  assert.equal(result.reason, 'KILL_SWITCH_ACTIVE');
  assert.equal(result.cancellation, 'KILL_SWITCH_ACTIVE');
  assert.equal(spawned, false);
});
