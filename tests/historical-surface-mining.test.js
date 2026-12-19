'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const {
  buildHistoricalSurfaceMining, sha256Hex,
} = require('../src/analysis/historical-surface-mining');
const fixture = require('./fixtures/historical-surface-mining-r355.json');

const clone = (v) => JSON.parse(JSON.stringify(v));
const mixed = () => buildHistoricalSurfaceMining(
  fixture.cases.mixedHistory.input);

test('fixture cases build with expected denominators and hypotheses', () => {
  for (const [name, c] of Object.entries(fixture.cases)) {
    const r = buildHistoricalSurfaceMining(c.input);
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
  }
});

test('historical signals are hypotheses, never findings', () => {
  for (const c of Object.values(fixture.cases)) {
    const r = buildHistoricalSurfaceMining(c.input);
    for (const h of r.hypotheses) {
      assert.equal(h.finding, false, h.id);
      assert.equal(h.severity, null, h.id);
      assert.equal(h.touchAllowed, false, h.id);
      assert.ok(h.observation && h.hypothesis && h.falsifier, h.id);
      assert.ok(h.nextCheck.length > 0, h.id);
    }
  }
});

test('mixed history: guard removal + unpatched sibling are high priority', () => {
  const r = mixed();
  assert.deepEqual(r.hypotheses.map((h) => h.signalId),
    ['guard-export', 'share-editor', 'mobile-idor-sibling', 'legacy-export']);
  assert.deepEqual(
    r.hypotheses.filter((h) => h.priority === 'high').map((h) => h.signalId),
    ['guard-export', 'mobile-idor-sibling']);
  assert.deepEqual(r.artifactKindsPresent, [
    'advisory', 'changelog', 'docs-archive', 'package-version',
    'release-diff']);
  assert.deepEqual(r.missingArtifactKinds, []);
  assert.equal(r.summary.contextOnly, 1);
  assert.equal(r.contextOnly[0].signalId, 'partner-docs');
});

test('settled history yields zero hypotheses', () => {
  const r = buildHistoricalSurfaceMining(fixture.cases.settledHistory.input);
  assert.equal(r.summary.hypotheses, 0);
  assert.deepEqual(r.settled.map((s) => s.signalId),
    ['legacy-gone', 'sibling-patched', 'bump']);
  assert.match(r.settled[1].reason, /patched in 3\.0\.0/);
  assert.equal(r.missingArtifactKinds.length, 3);
});

test('unknown scope hypothesis needs a scope decision first', () => {
  const r = buildHistoricalSurfaceMining(
    fixture.cases.unknownScopeHistory.input);
  assert.equal(r.hypotheses[0].needsScopeDecision, true);
  assert.match(r.hypotheses[0].nextCheck, /settle scope/);
  assert.equal(r.summary.needsScopeDecision, 1);
  assert.ok(r.warnings.some((w) => /no pinned artifact/.test(w)));
  assert.ok(r.warnings.some((w) => /presentInCurrent=unknown/.test(w)));
});

test('patch without a sibling check warns; with one it does not', () => {
  // Mixed: web-idor-patch component document-fetch has a sibling signal.
  assert.ok(!mixed().warnings.some((w) => /no sibling check/.test(w)));
  const input = clone(fixture.cases.mixedHistory.input);
  input.signals = input.signals.filter(
    (s) => s.id !== 'mobile-idor-sibling');
  const r = buildHistoricalSurfaceMining(input);
  assert.ok(r.warnings.some((w) => /no sibling check recorded/.test(w)));
});

test('unpinned artifact throws', () => {
  const input = clone(fixture.cases.bareGuardRemoval.input);
  delete input.artifacts[0].pin;
  assert.throws(() => buildHistoricalSurfaceMining(input), /unpinned/);
  const noRef = clone(fixture.cases.bareGuardRemoval.input);
  noRef.artifacts[0].pin.ref = '';
  assert.throws(() => buildHistoricalSurfaceMining(noRef), /pin\.ref/);
});

test('hash mismatch throws, correct pin passes', () => {
  const input = clone(fixture.cases.bareGuardRemoval.input);
  input.artifacts[0].content += ' tampered';
  assert.throws(() => buildHistoricalSurfaceMining(input), /hash mismatch/);
  const bad = clone(fixture.cases.bareGuardRemoval.input);
  bad.artifacts[0].pin.sha256 = 'zz';
  assert.throws(() => buildHistoricalSurfaceMining(bad), /64 hex/);
  assert.equal(sha256Hex('abc'),
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('caller cannot claim confirmed or supply finding/severity', () => {
  for (const field of ['finding', 'severity', 'confirmed', 'status',
    'touchAllowed']) {
    const input = clone(fixture.cases.bareGuardRemoval.input);
    input.signals[0][field] = field === 'severity' ? 'high' : true;
    assert.throws(() => buildHistoricalSurfaceMining(input),
      /unknown field/, field);
  }
  const top = clone(fixture.cases.bareGuardRemoval.input);
  top.confirmed = true;
  assert.throws(() => buildHistoricalSurfaceMining(top), /unknown field/);
});

test('duplicate ids and unknown artifact references throw', () => {
  const dup = clone(fixture.cases.mixedHistory.input);
  dup.signals.push(clone(dup.signals[0]));
  assert.throws(() => buildHistoricalSurfaceMining(dup),
    /duplicate signal id/);
  const dupArt = clone(fixture.cases.mixedHistory.input);
  dupArt.artifacts.push(clone(dupArt.artifacts[0]));
  assert.throws(() => buildHistoricalSurfaceMining(dupArt),
    /duplicate artifact id/);
  const orphan = clone(fixture.cases.bareGuardRemoval.input);
  orphan.signals[0].artifactId = 'nope';
  assert.throws(() => buildHistoricalSurfaceMining(orphan),
    /unknown artifact/);
});

test('unknown kinds and enums throw', () => {
  const a = clone(fixture.cases.bareGuardRemoval.input);
  a.artifacts[0].kind = 'tweet';
  assert.throws(() => buildHistoricalSurfaceMining(a), /artifact .*\.kind/);
  const s = clone(fixture.cases.bareGuardRemoval.input);
  s.signals[0].kind = 'vulnerability';
  assert.throws(() => buildHistoricalSurfaceMining(s), /signal .*\.kind/);
  const sc = clone(fixture.cases.bareGuardRemoval.input);
  sc.signals[0].scope = 'maybe';
  assert.throws(() => buildHistoricalSurfaceMining(sc), /\.scope/);
  const pr = clone(fixture.cases.bareGuardRemoval.input);
  pr.signals[0].presentInCurrent = 'probably';
  assert.throws(() => buildHistoricalSurfaceMining(pr),
    /\.presentInCurrent/);
});

test('sibling rules are enforced both ways', () => {
  const noSiblingOf = clone(fixture.cases.mixedHistory.input);
  delete noSiblingOf.signals.find(
    (s) => s.id === 'mobile-idor-sibling').siblingOf;
  assert.throws(() => buildHistoricalSurfaceMining(noSiblingOf),
    /requires siblingOf/);
  const stray = clone(fixture.cases.bareGuardRemoval.input);
  stray.signals[0].siblingOf = 'web';
  assert.throws(() => buildHistoricalSurfaceMining(stray),
    /only applies to unpatched-sibling/);
  const contra = clone(fixture.cases.settledHistory.input);
  contra.signals.find((s) => s.id === 'sibling-patched')
    .presentInCurrent = 'present';
  assert.throws(() => buildHistoricalSurfaceMining(contra), /contradicts/);
});

test('empty artifacts and empty detail throw', () => {
  assert.throws(
    () => buildHistoricalSurfaceMining({ artifacts: [], signals: [] }),
    /non-empty array/);
  const input = clone(fixture.cases.bareGuardRemoval.input);
  input.signals[0].detail = '  ';
  assert.throws(() => buildHistoricalSurfaceMining(input), /\.detail/);
});

test('out-of-scope signal is context only, outside the denominator', () => {
  const r = mixed();
  assert.ok(!r.hypotheses.some((h) => h.signalId === 'partner-docs'));
  assert.equal(r.denominator.honestTotal,
    r.denominator.inScopeSignals + r.denominator.unknownScopeSignals
      + r.denominator.missingArtifactKinds + 1);
});

test('CLI exit codes: hypotheses 0, settled 1, invalid 2', () => {
  const cli = path.join(__dirname, '..', 'scripts',
    'historical-surface-mining.cjs');
  const fix = path.join(__dirname, 'fixtures',
    'historical-surface-mining-r355.json');
  const out = execFileSync(process.execPath,
    [cli, '--input', fix, '--case', 'mixedHistory'],
    { encoding: 'utf8' });
  assert.equal(JSON.parse(out).summary.hypotheses, 4);
  assert.throws(
    () => execFileSync(process.execPath,
      [cli, '--input', fix, '--case', 'settledHistory'],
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
