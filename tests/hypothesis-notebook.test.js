'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const {
  buildHypothesisNotebook, mergeHypothesisNotebook,
} = require('../src/analysis/hypothesis-notebook');
const fixture = require('./fixtures/hypothesis-notebook-r354.json');

const clone = (v) => JSON.parse(JSON.stringify(v));
const mixed = () => buildHypothesisNotebook(fixture.cases.mixedNotebook.input);

test('fixture cases build with expected denominators and triggers', () => {
  for (const [name, c] of Object.entries(fixture.cases)) {
    const nb = buildHypothesisNotebook(c.input);
    for (const [k, v] of Object.entries(c.expected)) {
      assert.equal(nb.denominator[k], v, `${name}.${k}`);
    }
    assert.equal(nb.summary.reauditTriggers, c.expectedReauditTriggers, name);
    assert.equal(nb.summary.reopenCandidates, c.expectedReopenCandidates, name);
    assert.equal(nb.denominator.privateDuplicates.status, 'unreachable');
    assert.equal(
      nb.denominator.honestSettled + nb.denominator.honestUnprovenOrUnreachable,
      nb.denominator.honestTotal, `${name} honest split`);
    assert.deepEqual(nb.findings, [], `${name} findings always empty`);
  }
});

test('entries are hypotheses, never findings, whatever the status', () => {
  for (const c of Object.values(fixture.cases)) {
    const nb = buildHypothesisNotebook(c.input);
    for (const e of nb.entries) {
      assert.equal(e.finding, false, e.id);
      assert.equal(e.severity, null, e.id);
      assert.ok(e.observation && e.hypothesis && e.falsifier, e.id);
      assert.ok(Array.isArray(e.tried) && Array.isArray(e.reopenWhen), e.id);
    }
  }
  const confirmed = buildHypothesisNotebook(
    fixture.cases.confirmedRecord.input).entries[0];
  assert.equal(confirmed.status, 'confirmed');
  assert.equal(confirmed.finding, false);
});

test('target memory carries patches, untouched surfaces, team patterns', () => {
  const nb = mixed();
  assert.equal(nb.memory.patches[0].id, 'webhook-sibling-fix');
  assert.deepEqual(nb.memory.untouchedSurfaces, ['mobile', 'sdk']);
  assert.equal(nb.memory.features.find((f) => f.id === 'share-sheet').status,
    'untouched');
  assert.equal(nb.memory.teamPatterns[0].id, 'sibling-fixes-together');
  assert.equal(nb.summary.untouchedSurfaces, 2);
  assert.equal(nb.summary.teamPatterns, 1);
});

test('reaudit triggers on real change only, never on a re-sweep', () => {
  const nb = mixed();
  const byChange = Object.fromEntries(nb.reaudit.map((r) => [r.changeId, r]));
  assert.equal(byChange['authz-rework'].reauditTriggered, true);
  assert.deepEqual(
    byChange['authz-rework'].reopenCandidates.map((c) => c.entryId),
    ['web-idor']);
  assert.equal(byChange['authz-rework'].reopenCandidates[0].fromStatus,
    'falsified');
  assert.equal(byChange['mobile-editor'].reauditTriggered, true);
  assert.deepEqual(
    byChange['mobile-editor'].reopenCandidates.map((c) => c.entryId),
    ['mobile-raw-render']);
  assert.deepEqual(byChange['mobile-editor'].untouchedSurfacesHit, ['mobile']);
  const resweep = byChange['weekly-resweep'];
  assert.equal(resweep.realChange, false);
  assert.equal(resweep.reauditTriggered, false);
  assert.deepEqual(resweep.reopenCandidates, []);
  assert.match(resweep.reason, /not a real change/);
  // A docs-only change reopens nothing either.
  const settled = buildHypothesisNotebook(fixture.cases.settledNotebook.input);
  assert.equal(settled.reaudit[0].reauditTriggered, false);
});

test('reopen candidates do not change status by themselves', () => {
  const nb = mixed();
  assert.equal(nb.entries.find((e) => e.id === 'web-idor').status, 'falsified');
  assert.equal(nb.entries.find((e) => e.id === 'mobile-raw-render').status,
    'parked');
});

test('confirmed without the full gate throws', () => {
  const base = clone(fixture.cases.confirmedRecord.input);
  for (const mutate of [
    (i) => { delete i.entries[0].gate; },
    (i) => { i.entries[0].gate.preDraftGate = 'not-run'; },
    (i) => { i.entries[0].gate.falsifierReplay = 'failed'; },
    (i) => { delete i.entries[0].gate.evidenceReceipt; },
    (i) => { i.entries[0].tried = []; },
  ]) {
    const input = clone(base);
    mutate(input);
    assert.throws(() => buildHypothesisNotebook(input), /confirmed/);
  }
});

test('status must match tried evidence, both ways', () => {
  const falsifiedNoRefute = clone(fixture.cases.settledNotebook.input);
  falsifiedNoRefute.entries[0].tried[0].outcome = 'inconclusive';
  assert.throws(() => buildHypothesisNotebook(falsifiedNoRefute),
    /falsified but no tried attempt refutes/);
  const openButRefuted = clone(fixture.cases.mixedNotebook.input);
  openButRefuted.entries[0].tried[0].outcome = 'refutes';
  assert.throws(() => buildHypothesisNotebook(openButRefuted),
    /already refutes/);
  const sourceProvenNoSupport = clone(fixture.cases.mixedNotebook.input);
  sourceProvenNoSupport.entries[4].tried[0].outcome = 'inconclusive';
  assert.throws(() => buildHypothesisNotebook(sourceProvenNoSupport),
    /source-proven but no tried attempt supports/);
});

test('duplicate and reopenWhen rules are fail-closed', () => {
  const noDupOf = clone(fixture.cases.mixedNotebook.input);
  delete noDupOf.entries[3].duplicateOf;
  assert.throws(() => buildHypothesisNotebook(noDupOf), /duplicateOf/);
  const unknownDupOf = clone(fixture.cases.mixedNotebook.input);
  unknownDupOf.entries[3].duplicateOf = 'no-such-entry';
  assert.throws(() => buildHypothesisNotebook(unknownDupOf),
    /unknown entry/);
  const dupOfOnOpen = clone(fixture.cases.mixedNotebook.input);
  dupOfOnOpen.entries[0].duplicateOf = 'web-idor';
  assert.throws(() => buildHypothesisNotebook(dupOfOnOpen),
    /only belongs on a duplicate/);
  const parkedNoReopen = clone(fixture.cases.mixedNotebook.input);
  parkedNoReopen.entries[1].reopenWhen = [];
  assert.throws(() => buildHypothesisNotebook(parkedNoReopen), /reopenWhen/);
});

test('duplicate ids, invalid status, caller promotion all throw', () => {
  const dupId = clone(fixture.cases.mixedNotebook.input);
  dupId.entries[1].id = 'api-guard-gap';
  assert.throws(() => buildHypothesisNotebook(dupId), /duplicate entry id/);
  const badStatus = clone(fixture.cases.mixedNotebook.input);
  badStatus.entries[0].status = 'probably-a-bug';
  assert.throws(() => buildHypothesisNotebook(badStatus), /status must be/);
  for (const field of ['finding', 'severity', 'touchAllowed']) {
    const promoted = clone(fixture.cases.mixedNotebook.input);
    promoted.entries[0][field] = true;
    assert.throws(() => buildHypothesisNotebook(promoted),
      /unknown field/, field);
  }
  const dupPatch = clone(fixture.cases.mixedNotebook.input);
  dupPatch.memory.patches.push(clone(dupPatch.memory.patches[0]));
  assert.throws(() => buildHypothesisNotebook(dupPatch), /duplicate id/);
  const unknownAffects = clone(fixture.cases.mixedNotebook.input);
  unknownAffects.changes[0].affectsEntries = ['ghost'];
  assert.throws(() => buildHypothesisNotebook(unknownAffects),
    /unknown entry/);
  const emptyObs = clone(fixture.cases.bareOpenEntry.input);
  emptyObs.entries[0].observation = '  ';
  assert.throws(() => buildHypothesisNotebook(emptyObs), /observation/);
});

test('merge is append-only: added entries and transitions recorded', () => {
  const prev = clone(fixture.cases.mixedNotebook.input);
  const next = clone(prev);
  next.entries[0].tried.push(
    { action: 'two own accounts against api route', outcome: 'supports' });
  next.entries[0].status = 'source-proven-runtime-unconfirmed';
  next.entries.push({
    id: 'sdk-export', surface: 'sdk',
    observation: 'sdk export helper skips the role argument',
    hypothesis: 'export through sdk ignores workspace role',
    tried: [], falsifier: 'role rejection through the sdk path',
    reopenWhen: ['patch'], status: 'open',
  });
  const merged = mergeHypothesisNotebook(prev, next);
  assert.deepEqual(merged.merge.addedEntries, ['sdk-export']);
  assert.deepEqual(merged.merge.transitions, [{
    entryId: 'api-guard-gap', from: 'open',
    to: 'source-proven-runtime-unconfirmed',
  }]);
  assert.deepEqual(merged.findings, []);
});

test('merge rejects dropped entries, rewritten history, lost attempts', () => {
  const prev = clone(fixture.cases.mixedNotebook.input);
  const dropped = clone(prev);
  dropped.entries = dropped.entries.filter((e) => e.id !== 'web-idor');
  dropped.changes = dropped.changes
    .filter((c) => c.id !== 'authz-rework');
  assert.throws(() => mergeHypothesisNotebook(prev, dropped),
    /append-only/);
  const rewritten = clone(prev);
  rewritten.entries[0].hypothesis = 'a different story now';
  assert.throws(() => mergeHypothesisNotebook(prev, rewritten),
    /immutable/);
  const lostAttempt = clone(prev);
  lostAttempt.entries[0].tried = [];
  assert.throws(() => mergeHypothesisNotebook(prev, lostAttempt),
    /prefix/);
  const droppedMemory = clone(prev);
  droppedMemory.memory.teamPatterns = [];
  assert.throws(() => mergeHypothesisNotebook(prev, droppedMemory),
    /append-only/);
  const otherTarget = clone(prev);
  otherTarget.target = 'other-target';
  assert.throws(() => mergeHypothesisNotebook(prev, otherTarget),
    /different targets/);
});

test('falsified reopens only on a matching real change', () => {
  const prev = clone(fixture.cases.settledNotebook.input);
  const resweepOnly = clone(prev);
  resweepOnly.entries[0].status = 'open';
  resweepOnly.entries[0].tried.push(
    { action: 're-ran the same check', outcome: 'inconclusive' });
  resweepOnly.changes = [{
    id: 'again', kind: 'resweep', summary: 'same surface again',
    affectsEntries: ['docs-xss'],
  }];
  assert.throws(() => mergeHypothesisNotebook(prev, resweepOnly),
    /without a matching real change/);
  const realChange = clone(resweepOnly);
  realChange.changes = [{
    id: 'renderer-swap', kind: 'patch', summary: 'renderer replaced',
    affectsEntries: ['docs-xss'],
  }];
  const merged = mergeHypothesisNotebook(prev, realChange);
  assert.deepEqual(merged.merge.transitions, [
    { entryId: 'docs-xss', from: 'falsified', to: 'open' }]);
});

test('terminal statuses do not transition in a merge', () => {
  const prev = clone(fixture.cases.confirmedRecord.input);
  const next = clone(prev);
  next.entries[0].status = 'open';
  assert.throws(() => mergeHypothesisNotebook(prev, next),
    /transition confirmed -> open is not allowed/);
});

test('warnings flag stale memory and untried open entries', () => {
  const stale = clone(fixture.cases.mixedNotebook.input);
  stale.memory.untouchedSurfaces = ['web'];
  assert.ok(buildHypothesisNotebook(stale).warnings
    .some((w) => /listed untouched/.test(w)));
  const bare = buildHypothesisNotebook(fixture.cases.bareOpenEntry.input);
  assert.ok(bare.warnings.some((w) => /nothing tried yet/.test(w)));
});

test('CLI builds a fixture case offline and exits by liveness', () => {
  const script = path.join(__dirname, '..', 'scripts', 'hypothesis-notebook.cjs');
  const file = path.join(__dirname, 'fixtures', 'hypothesis-notebook-r354.json');
  const out = execFileSync(process.execPath,
    [script, '--input', file, '--case', 'mixedNotebook'],
    { encoding: 'utf8' });
  const parsed = JSON.parse(out);
  assert.equal(parsed.summary.unproven, 3);
  assert.deepEqual(parsed.findings, []);
  // Settled notebook, nothing triggered: exit 1, still prints JSON.
  let settledOut;
  try {
    execFileSync(process.execPath,
      [script, '--input', file, '--case', 'settledNotebook'],
      { encoding: 'utf8' });
    assert.fail('settled case should exit 1');
  } catch (error) {
    assert.equal(error.status, 1);
    settledOut = JSON.parse(error.stdout);
  }
  assert.equal(settledOut.summary.unproven, 0);
  // Invalid input: exit 2.
  assert.throws(() => execFileSync(process.execPath,
    [script, '--input', file, '--case', 'no-such-case'],
    { encoding: 'utf8', stdio: 'pipe' }),
  (error) => error.status === 2);
});
