'use strict';

// Pattern quarantine (round 311): new patterns quarantined as
// immutable versions, active only after non-submitter approval,
// rollback appends a new event, hash chain detects edits.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  submitPattern,
  approvePattern,
  rejectPattern,
  rollbackPattern,
  activePatterns,
  quarantineStatus,
  verifyQuarantineChain,
  parseQuarantine,
} = require('../src/analysis/pattern-quarantine');

const ENTRY = {
  program: 'lab', pattern_kind: 'escaped-bug-class',
  bug_class: 'missing-code-check', area: 'wrapper',
  observation: 'lab observation', next_check: 'check code existence',
};
const submit = (store, entry = ENTRY, by = 'hunter-a') => submitPattern(store, {
  patternId: 'lab-pattern', entry, submittedBy: by, at: '2026-12-17',
});

test('quarantine: submitted pattern is visible but never active', () => {
  const { store, version, status } = submit(null);
  assert.equal(version, 1);
  assert.equal(status, 'quarantined');
  assert.deepEqual(activePatterns(store), []);
  assert.equal(quarantineStatus(store)[0].status, 'quarantined');
});

test('quarantine: approval by another person activates; self-approval refused', () => {
  const { store } = submit(null);
  assert.throws(() => approvePattern(store, {
    patternId: 'lab-pattern', by: 'hunter-a', at: '2026-12-17',
  }), /self-approval/);
  const approved = approvePattern(store, {
    patternId: 'lab-pattern', by: 'reviewer-b', at: '2026-12-17',
  });
  assert.equal(approved.status, 'approved');
  const active = activePatterns(approved.store);
  assert.equal(active.length, 1);
  assert.equal(active[0].version, 1);
  assert.deepEqual(active[0].entry, ENTRY);
});

test('quarantine: rejected pattern stays on record, never active', () => {
  const { store } = submit(null);
  const rejected = rejectPattern(store, {
    patternId: 'lab-pattern', by: 'reviewer-b', at: '2026-12-17',
    note: 'duplicate of existing lesson',
  });
  assert.deepEqual(activePatterns(rejected.store), []);
  assert.equal(quarantineStatus(rejected.store)[0].status, 'rejected');
  assert.throws(() => approvePattern(rejected.store, {
    patternId: 'lab-pattern', by: 'reviewer-c', at: '2026-12-18',
  }), /already rejected/);
});

test('quarantine: identical resubmit is a no-op, changed content is a new version', () => {
  const first = submit(null);
  const dup = submit(first.store);
  assert.equal(dup.status, 'duplicate');
  assert.equal(dup.store.events.length, 1);
  const changed = submit(first.store, { ...ENTRY, observation: 'revised' });
  assert.equal(changed.version, 2);
  assert.equal(changed.status, 'quarantined');
  // v1 remains immutable in the log.
  assert.equal(changed.store.events[0].entry.observation, 'lab observation');
});

test('quarantine: rollback appends, restores earlier approved, then deactivates', () => {
  let { store } = submit(null);
  store = approvePattern(store, {
    patternId: 'lab-pattern', by: 'reviewer-b', at: '2026-12-17',
  }).store;
  store = submit(store, { ...ENTRY, observation: 'v2' }).store;
  // v2 quarantined; v1 still active until v2 is approved.
  assert.equal(activePatterns(store)[0].version, 1);
  store = approvePattern(store, {
    patternId: 'lab-pattern', by: 'reviewer-b', at: '2026-12-18',
  }).store;
  assert.equal(activePatterns(store)[0].version, 2);
  const rolled = rollbackPattern(store, {
    patternId: 'lab-pattern', by: 'reviewer-b', at: '2026-12-19',
    reason: 'v2 lesson was wrong',
  });
  assert.equal(rolled.rolledBackFrom, 2);
  assert.equal(rolled.restoresVersion, 1);
  assert.equal(activePatterns(rolled.store)[0].version, 1);
  const deactivated = rollbackPattern(rolled.store, {
    patternId: 'lab-pattern', by: 'reviewer-b', at: '2026-12-20',
    reason: 'pattern retired',
  });
  assert.equal(deactivated.restoresVersion, null);
  assert.deepEqual(activePatterns(deactivated.store), []);
  assert.throws(() => rollbackPattern(deactivated.store, {
    patternId: 'lab-pattern', by: 'reviewer-b', at: '2026-12-21',
    reason: 'again',
  }), /no active version/);
});

test('quarantine: edited history breaks the hash chain and is refused', () => {
  const { store } = submit(null);
  assert.equal(verifyQuarantineChain(store).ok, true);
  const tampered = JSON.parse(JSON.stringify(store));
  tampered.events[0].entry.observation = 'rewritten lesson';
  assert.equal(verifyQuarantineChain(tampered).ok, false);
  assert.throws(() => parseQuarantine(tampered), /chain broken/);
  assert.throws(() => activePatterns(tampered), /chain broken/);
});

test('quarantine: unknown pattern and missing fields fail closed', () => {
  assert.throws(() => approvePattern(null, {
    patternId: 'nope', by: 'reviewer-b', at: '2026-12-17',
  }), /never submitted/);
  assert.throws(() => submitPattern(null, {
    patternId: 'x', entry: ENTRY, at: '2026-12-17',
  }), /submittedBy/);
});

test('quarantine CLI: submit+approve activates, self-approve exits 1', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quarantine-'));
  const file = path.join(dir, 'record.json');
  const cli = path.join(__dirname, '..', 'scripts', 'pattern-quarantine.cjs');
  fs.writeFileSync(file, JSON.stringify({
    operations: [
      {
        op: 'submit', patternId: 'lab-pattern', entry: ENTRY,
        submittedBy: 'hunter-a', at: '2026-12-17',
      },
      {
        op: 'approve', patternId: 'lab-pattern',
        by: 'reviewer-b', at: '2026-12-17',
      },
    ],
  }));
  const { stdout } = await execFileAsync(process.execPath, [cli, '--input', file]);
  assert.equal(JSON.parse(stdout).active.length, 1);
  fs.writeFileSync(file, JSON.stringify({
    operations: [
      {
        op: 'submit', patternId: 'lab-pattern', entry: ENTRY,
        submittedBy: 'hunter-a', at: '2026-12-17',
      },
      {
        op: 'approve', patternId: 'lab-pattern',
        by: 'hunter-a', at: '2026-12-17',
      },
    ],
  }));
  await assert.rejects(
    execFileAsync(process.execPath, [cli, '--input', file]),
    (err) => err.code === 1,
  );
});
