'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const {
  buildEvidencePack, requestResponseHash,
} = require('../src/analysis/evidence-pack');
const fixture = require('./fixtures/evidence-pack-r358.json');

const clone = (v) => JSON.parse(JSON.stringify(v));
const web2 = () => buildEvidencePack(
  clone(fixture.cases.web2Confirmed.input));
const web2Input = () => clone(fixture.cases.web2Confirmed.input);

test('positive fixture cases build with expected verdicts', () => {
  for (const [name, c] of Object.entries(fixture.cases)) {
    if (!c.expectedVerdict) continue;
    const r = buildEvidencePack(clone(c.input));
    assert.equal(r.verdict, c.expectedVerdict, name);
    for (const [k, v] of Object.entries(c.expected)) {
      assert.equal(r.denominator[k], v, `${name}.${k}`);
    }
    assert.equal(r.denominator.privateDuplicates.status, 'unreachable');
    assert.equal(
      r.denominator.honestSettled
        + r.denominator.honestUnprovenOrUnreachable,
      r.denominator.honestTotal, `${name} honest split`);
    assert.deepEqual(r.findings, [], `${name} findings always empty`);
    assert.equal(r.claim.finding, false, name);
    assert.equal(r.claim.severity, null, name);
    assert.match(r.chainHead, /^[0-9a-f]{64}$/, name);
    assert.equal(r.chain.length, r.evidence.length, name);
  }
});

test('negative fixture cases all fail closed', () => {
  let negatives = 0;
  for (const [name, c] of Object.entries(fixture.cases)) {
    if (!c.expectError) continue;
    negatives += 1;
    assert.throws(
      () => buildEvidencePack(clone(c.input)),
      (err) => err.message.includes(c.expectError),
      name);
  }
  assert.equal(negatives, 10);
});

test('web2 confirmed pack: dummy map, steps, falsifier, chain', () => {
  const r = web2();
  assert.equal(r.verdict, 'confirmed-pack-ready');
  assert.equal(r.claim.runtimeConfirmed, true);
  assert.deepEqual(
    r.dummyMap.accounts.map((a) => [a.id, a.workspaceIds]),
    [['dummy-a', ['dummy-ws-a']], ['dummy-b', ['dummy-ws-b']]]);
  assert.equal(r.reproductionSteps.length, 3);
  assert.equal(r.falsifier.outcome, 'supports');
  assert.deepEqual(r.falsifier.evidenceIds, ['ev-control']);
  // Chain links in capture order and seals at the pinned head.
  assert.equal(r.chain[1].prevChainHash, r.chain[0].chainHash);
  assert.equal(r.chain[2].prevChainHash, r.chain[1].chainHash);
  assert.equal(r.chainHead, r.chain[2].chainHash);
  assert.equal(
    r.chainHead, fixture.cases.web2Confirmed.input.expectedChainHead);
  assert.ok(r.checklist.every((c) => c.ok));
});

test('request/response pin recomputes over the redacted pair', () => {
  const input = web2Input();
  const ev = input.evidence[0];
  assert.equal(
    requestResponseHash(ev.request, ev.response), ev.pin.sha256);
  const r = web2();
  const attack = r.evidence.find((e) => e.id === 'ev-attack');
  assert.equal(attack.contentVerified, true);
  assert.equal(attack.method, 'GET');
  assert.equal(attack.status, 200);
  assert.ok(attack.redactedFields.includes(
    'request.headers.authorization'));
  // Tampering with the pair after pinning breaks the pin.
  const tampered = web2Input();
  tampered.evidence[0].response.status = 403;
  assert.throws(() => buildEvidencePack(tampered),
    /does not recompute over the redacted/);
});

test('media is metadata+hash only, never content-verified', () => {
  const r = web2();
  const shot = r.evidence.find((e) => e.id === 'ev-shot');
  assert.equal(shot.kind, 'screenshot');
  assert.equal(shot.format, 'png');
  assert.equal(shot.contentVerified, false);
  const mobile = buildEvidencePack(
    clone(fixture.cases.mobileNeedsEvidence.input));
  const video = mobile.evidence.find((e) => e.kind === 'video');
  assert.equal(video.durationSec, 18.5);
  assert.equal(video.contentVerified, false);
  const noDuration = clone(fixture.cases.mobileNeedsEvidence.input);
  delete noDuration.evidence[1].metadata.durationSec;
  assert.throws(() => buildEvidencePack(noDuration), /durationSec/);
});

test('secret and PII values are never echoed in errors or output', () => {
  const secret = fixture.cases.secretHeaderUnredacted.input
    .evidence[0].request.headers.authorization;
  assert.throws(
    () => buildEvidencePack(
      clone(fixture.cases.secretHeaderUnredacted.input)),
    (err) => !err.message.includes('synthetic-token-value-123')
      && !err.message.includes(secret));
  assert.throws(
    () => buildEvidencePack(clone(fixture.cases.piiEmailInNote.input)),
    (err) => !err.message.includes('someone@corp.example.org'));
  const jwt = web2Input();
  jwt.claim.statement = 'token eyJabcdefghij.klmnopqrst.uvwxyz12 leaked';
  assert.throws(() => buildEvidencePack(jwt),
    (err) => err.message.includes('JWT-shaped')
      && !err.message.includes('eyJabcdefghij'));
  const out = JSON.stringify(web2());
  assert.ok(!out.includes('synthetic-token'));
  assert.ok(out.includes('[redacted]') === false
    || out.includes('redactedFields'));
});

test('confirmed without the full gate is refused, each leg named', () => {
  for (const leg of ['preDraftGate', 'evidenceReceipt', 'blindFalsifier']) {
    const input = web2Input();
    input.claim.gate[leg] = 'pending';
    assert.throws(() => buildEvidencePack(input),
      new RegExp(`confirmed without the gate: ${leg}`), leg);
  }
  const noFalsifierRun = web2Input();
  noFalsifierRun.falsifier.outcome = 'not-run';
  noFalsifierRun.falsifier.evidenceIds = [];
  assert.throws(() => buildEvidencePack(noFalsifierRun),
    /falsifier outcome of supports/);
  const missingGate = web2Input();
  delete missingGate.claim.gate;
  assert.throws(() => buildEvidencePack(missingGate),
    /gate state is recorded, never assumed/);
});

test('source-proven runtime-unconfirmed stays unconfirmed', () => {
  const r = buildEvidencePack(
    clone(fixture.cases.extensionSourceProven.input));
  assert.equal(r.verdict, 'pack-ready-for-gate');
  assert.equal(r.claim.runtimeConfirmed, false);
  assert.match(r.claim.runtimeNote, /not confirmed/);
  const noNote = clone(fixture.cases.extensionSourceProven.input);
  delete noNote.claim.runtimeNote;
  assert.throws(() => buildEvidencePack(noNote), /runtimeNote/);
  const noReceipt = clone(fixture.cases.extensionSourceProven.input);
  noReceipt.claim.gate.evidenceReceipt = 'pending';
  assert.throws(() => buildEvidencePack(noReceipt),
    /preDraftGate and evidenceReceipt passed/);
});

test('mobile pack with falsifier not run is needs-evidence', () => {
  const r = buildEvidencePack(
    clone(fixture.cases.mobileNeedsEvidence.input));
  assert.equal(r.verdict, 'needs-evidence');
  assert.equal(r.environment.platform, 'android');
  assert.equal(
    r.checklist.find((c) => c.item === 'falsifier-with-control').ok,
    false);
  assert.equal(r.checklist.find((c) => c.item === 'gate-recorded').ok,
    false);
});

test('missing evidence class caps the pack at needs-evidence', () => {
  const input = clone(fixture.cases.mobileNeedsEvidence.input);
  input.evidence = input.evidence.filter(
    (e) => e.kind === 'request-response');
  input.reproductionSteps[1].evidenceIds = ['ev-mobile-req'];
  const r = buildEvidencePack(input);
  assert.equal(r.verdict, 'needs-evidence');
  assert.deepEqual(r.missingClasses, ['screenshot-or-video']);
  assert.equal(r.denominator.missingClasses, 1);
  // But a confirmed claim may not skip the class at all.
  const confirmed = web2Input();
  delete confirmed.expectedChainHead;
  confirmed.evidence = confirmed.evidence.filter(
    (e) => e.kind === 'request-response');
  confirmed.reproductionSteps[1].evidenceIds = ['ev-attack'];
  assert.throws(() => buildEvidencePack(confirmed),
    /confirmed needs at least one redacted/);
});

test('dummy map resolves or the pack is refused', () => {
  const badRef = web2Input();
  badRef.reproductionSteps[1].actorAccountId = 'dummy-ghost';
  assert.throws(() => buildEvidencePack(badRef),
    /actorAccountId does not resolve/);
  const realOwner = web2Input();
  realOwner.accounts[0].ownership = 'real-account';
  assert.throws(() => buildEvidencePack(realOwner), /own-dummy/);
  const noCrossing = web2Input();
  noCrossing.workspaces[0].memberAccountIds = ['dummy-a', 'dummy-b'];
  noCrossing.workspaces[1].memberAccountIds = ['dummy-b', 'dummy-a'];
  assert.throws(() => buildEvidencePack(noCrossing),
    /non-member of some workspace/);
  const oneAccount = web2Input();
  oneAccount.claim.accountModel = 'two-account';
  oneAccount.accounts = oneAccount.accounts.slice(0, 1);
  oneAccount.workspaces = oneAccount.workspaces.slice(0, 1);
  oneAccount.reproductionSteps[1].actorAccountId = 'dummy-a';
  oneAccount.reproductionSteps[1].workspaceId = 'dummy-ws-a';
  oneAccount.reproductionSteps[2].actorAccountId = 'dummy-a';
  oneAccount.reproductionSteps[2].workspaceId = 'dummy-ws-a';
  assert.throws(() => buildEvidencePack(oneAccount),
    /at least two dummy accounts/);
});

test('orphan evidence and unresolved step evidence are refused', () => {
  const orphan = web2Input();
  orphan.reproductionSteps[1].evidenceIds = ['ev-attack'];
  assert.throws(() => buildEvidencePack(orphan),
    /not referenced by any step or the falsifier: ev-shot/);
  const ghost = web2Input();
  ghost.reproductionSteps[1].evidenceIds = ['ev-attack', 'ev-ghost'];
  assert.throws(() => buildEvidencePack(ghost),
    /evidenceIds does not resolve/);
});

test('timestamps: future, backwards, and malformed all refuse', () => {
  const future = web2Input();
  future.evidence[2].capturedAt = '2026-12-20T01:11:00Z';
  assert.throws(() => buildEvidencePack(future),
    /after pack createdAt/);
  const malformed = web2Input();
  malformed.createdAt = '20 Dec 2026';
  assert.throws(() => buildEvidencePack(malformed),
    /ISO-8601 timestamp/);
  const stepBack = web2Input();
  stepBack.reproductionSteps[2].at = '2026-12-20T01:01:00Z';
  assert.throws(() => buildEvidencePack(stepBack), /runs backwards/);
});

test('caller cannot self-promote: finding/severity/submit fields throw', () => {
  for (const field of ['finding', 'severity', 'submitReady', 'confirmed']) {
    const input = web2Input();
    input.claim[field] = true;
    assert.throws(() => buildEvidencePack(input),
      new RegExp(`unknown field "${field}"`), field);
  }
  const topLevel = web2Input();
  topLevel.verdict = 'confirmed-pack-ready';
  assert.throws(() => buildEvidencePack(topLevel),
    /unknown field "verdict"/);
});

test('environment must match the surface kind', () => {
  const mobile = clone(fixture.cases.mobileNeedsEvidence.input);
  delete mobile.environment.appVersion;
  assert.throws(() => buildEvidencePack(mobile), /appVersion/);
  const ext = clone(fixture.cases.extensionSourceProven.input);
  delete ext.environment.extensionVersion;
  assert.throws(() => buildEvidencePack(ext), /extensionVersion/);
  const mismatch = web2Input();
  mismatch.environment.surfaceKind = 'mobile';
  assert.throws(() => buildEvidencePack(mismatch),
    /must match program.surfaceKind/);
});

test('refuting falsifier falsifies a non-confirmed pack', () => {
  const input = clone(fixture.cases.mobileNeedsEvidence.input);
  input.claim.status = 'hypothesis';
  input.falsifier.outcome = 'refutes';
  input.falsifier.evidenceIds = ['ev-mobile-req'];
  const r = buildEvidencePack(input);
  assert.equal(r.verdict, 'falsified');
  assert.deepEqual(r.findings, []);
});

test('CLI: exit 0 ready, 1 needs-evidence, 2 validation error', () => {
  const cli = path.join(__dirname, '..', 'scripts', 'evidence-pack.cjs');
  const fixturePath = path.join(
    __dirname, 'fixtures', 'evidence-pack-r358.json');
  const ready = JSON.parse(execFileSync(
    'node', [cli, '--input', fixturePath, '--case', 'web2Confirmed'],
    { encoding: 'utf8' }));
  assert.equal(ready.verdict, 'confirmed-pack-ready');
  let needsCode = 0;
  let needsOut = '';
  try {
    needsOut = execFileSync(
      'node',
      [cli, '--input', fixturePath, '--case', 'mobileNeedsEvidence'],
      { encoding: 'utf8' });
  } catch (err) { needsCode = err.status; needsOut = err.stdout; }
  assert.equal(needsCode, 1);
  assert.equal(JSON.parse(needsOut).verdict, 'needs-evidence');
  let errCode = 0;
  let errText = '';
  try {
    execFileSync(
      'node',
      [cli, '--input', fixturePath, '--case', 'secretHeaderUnredacted'],
      { encoding: 'utf8' });
  } catch (err) { errCode = err.status; errText = err.stderr; }
  assert.equal(errCode, 2);
  assert.match(errText, /must be "\[redacted\]"/);
  assert.ok(!errText.includes('synthetic-token-value-123'));
});
