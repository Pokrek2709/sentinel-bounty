'use strict';

// Independent falsifier (round 300): blind replay (claim +
// evidence only, author reasoning stripped and leak-checked)
// plus a negative A/B control. Treatment not reproducing,
// control positive, author replaying own claim, missing control
// all fail closed; composed with r237+r299 for "confirmed".

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  buildBlindReplayPacket,
  runFalsifier,
  evaluateFalsifier,
  validateConfirmedClaim,
} = require('../src/analysis/independent-falsifier');
const { buildEvidenceReceipt } = require('../src/analysis/evidence-receipt');
const { createLab } = require('../lab/web2-lab-app');

const FIXTURES = path.join(__dirname, 'fixtures', 'pre-draft-gate');
const complete = fs.readFileSync(path.join(FIXTURES, 'complete-draft.md'), 'utf8');
const cleanLedger = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'audit-duplicate-cases-r256.json'), 'utf8')).cases.clean;

function claim() {
  return {
    claimId: 'claim-lab-idor',
    statement: 'Authenticated user A can read user B invoice by id swap',
    pocSteps: ['login as A', 'GET /lab/invoices/2002 with A session'],
    expectedEffect: 'canary invoice marker in response',
    author: 'author-a',
    authorReasoning: 'the handler surely skips the ownership check',
    verdict: 'confirmed',
    confidence: 'high',
  };
}

test('falsifier: blind packet strips author context, leak-checked', () => {
  const packet = buildBlindReplayPacket(claim());
  assert.deepEqual(Object.keys(packet).sort(), [
    'claimId', 'expectedEffect', 'observationIds', 'packetSha256',
    'pocSteps', 'statement',
  ]);
  assert.equal(JSON.stringify(packet).includes('ownership check'), false);
  assert.match(packet.packetSha256, /^[0-9a-f]{64}$/);
  assert.throws(() => buildBlindReplayPacket({ claimId: 'x' }), /statement/);
  assert.throws(
    () => buildBlindReplayPacket({ ...claim(), pocSteps: [] }), /pocSteps/);
  assert.throws(
    () => buildBlindReplayPacket({ ...claim(), expectedEffect: '' }),
    /expectedEffect/);
});

test('falsifier: real lab A/B — IDOR treatment reproduces, control clean', async () => {
  const lab = createLab();
  async function loginA() {
    const res = await lab.handle({
      method: 'POST', path: '/lab/login',
      body: { username: 'alice-lab', password: 'alice-lab-password' },
    });
    return JSON.parse(res.body).sessionId;
  }
  const record = await runFalsifier({
    claim: claim(),
    replayedBy: 'falsifier-b',
    treatmentCondition: 'authenticated as A, id swapped to B invoice',
    controlCondition: 'unauthenticated, same invoice id',
    treatment: async (packet) => {
      assert.equal(packet.authorReasoning, undefined);
      const session = await loginA();
      const res = await lab.handle({
        method: 'GET', path: '/lab/invoices/2002',
        headers: { cookie: `session=${session}` },
      });
      const seen = res.body.includes(lab.markers.canaryInvoice);
      return {
        effectObserved: seen,
        observedEffect: seen ? 'canary invoice marker in response' : `status ${res.status}`,
      };
    },
    control: async () => {
      const res = await lab.handle({ method: 'GET', path: '/lab/invoices/2002' });
      const seen = res.body.includes(lab.markers.canaryInvoice);
      return { effectObserved: seen, observedEffect: `status ${res.status}` };
    },
  });
  const result = evaluateFalsifier(record);
  assert.equal(result.ok, true, result.errors.join('; '));
  assert.equal(result.verdict, 'survived');
});

test('falsifier: control positive falsifies the claim shape', async () => {
  const record = await runFalsifier({
    claim: claim(),
    replayedBy: 'falsifier-b',
    controlCondition: 'unauthenticated, same invoice id',
    treatment: async () => ({
      effectObserved: true, observedEffect: 'canary invoice marker in response',
    }),
    control: async () => ({
      effectObserved: true, observedEffect: 'canary invoice marker in response',
    }),
  });
  const result = evaluateFalsifier(record);
  assert.equal(result.ok, false);
  assert.equal(result.verdict, 'falsified');
  assert.match(result.errors.join(' '), /negative control POSITIVE/);
});

test('falsifier: treatment not reproducing blind is falsified', async () => {
  const record = await runFalsifier({
    claim: claim(),
    replayedBy: 'falsifier-b',
    controlCondition: 'unauthenticated',
    treatment: async () => ({ effectObserved: false, observedEffect: '403 forbidden' }),
    control: async () => ({ effectObserved: false, observedEffect: '401' }),
  });
  const result = evaluateFalsifier(record);
  assert.equal(result.ok, false);
  assert.equal(result.verdict, 'falsified');
  assert.match(result.errors.join(' '), /did NOT observe/);
});

test('falsifier: author replay, unblinded replay, missing control fail', async () => {
  const base = await runFalsifier({
    claim: claim(),
    replayedBy: 'falsifier-b',
    controlCondition: 'unauthenticated',
    treatment: async () => ({
      effectObserved: true, observedEffect: 'canary invoice marker in response',
    }),
    control: async () => ({ effectObserved: false, observedEffect: '401' }),
  });
  const ownReplay = structuredClone(base);
  ownReplay.blindReplay.replayedBy = 'author-a';
  assert.match(evaluateFalsifier(ownReplay).errors.join(' '), /not independent/);

  const unblinded = structuredClone(base);
  unblinded.blindReplay.authorContextWithheld = false;
  assert.match(evaluateFalsifier(unblinded).errors.join(' '), /not blind/);

  const noControl = structuredClone(base);
  delete noControl.negativeControl;
  const r = evaluateFalsifier(noControl);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'incomplete');
  assert.match(r.errors.join(' '), /negative control missing/);

  assert.equal(evaluateFalsifier(null).ok, false);
  await assert.rejects(
    runFalsifier({ claim: claim(), treatment: async () => ({}) }),
    /both required/);
});

test('falsifier: runner throwing fails closed, never a clean verdict', async () => {
  const record = await runFalsifier({
    claim: claim(),
    replayedBy: 'falsifier-b',
    controlCondition: 'unauthenticated',
    treatment: async () => { throw new Error('lab down'); },
    control: async () => ({ effectObserved: false, observedEffect: '401' }),
  });
  const result = evaluateFalsifier(record);
  assert.equal(result.ok, false);
  assert.equal(result.verdict, 'incomplete');
  assert.match(result.errors.join(' '), /no verdict \(lab down\)/);
});

test('confirmed claim: r237 + r299 receipt + r300 falsifier all required', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-r300-'));
  fs.writeFileSync(path.join(dir, 'poc.log'), 'canary observed\n');
  const receipt = buildEvidenceReceipt('claim-lab-idor',
    [{ observationId: 'obs-1', path: 'poc.log' }], { baseDir: dir });
  const falsifier = await runFalsifier({
    claim: { ...claim(), evidenceReceipt: receipt },
    replayedBy: 'falsifier-b',
    controlCondition: 'unauthenticated',
    treatment: async () => ({
      effectObserved: true, observedEffect: 'canary invoice marker in response',
    }),
    control: async () => ({ effectObserved: false, observedEffect: '401' }),
  });
  const ok = validateConfirmedClaim({
    draftText: complete, auditDuplicate: cleanLedger,
    receipt, receiptOptions: { baseDir: dir }, falsifier,
  });
  assert.equal(ok.ok, true, ok.errors.join('; '));
  assert.equal(ok.confirmed, true);

  const noFalsifier = validateConfirmedClaim({
    draftText: complete, auditDuplicate: cleanLedger,
    receipt, receiptOptions: { baseDir: dir }, falsifier: null,
  });
  assert.equal(noFalsifier.confirmed, false);
  assert.match(noFalsifier.errors.join(' '), /falsifier:.*not confirmed/);

  const wrongClaim = structuredClone(falsifier);
  wrongClaim.claimId = 'claim-other';
  const mismatch = validateConfirmedClaim({
    draftText: complete, auditDuplicate: cleanLedger,
    receipt, receiptOptions: { baseDir: dir }, falsifier: wrongClaim,
  });
  assert.equal(mismatch.confirmed, false);
  assert.match(mismatch.errors.join(' '), /claimId mismatch/);
});

test('falsifier CLI: survived exit 0, falsified exit 1, usage 2', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-r300-cli-'));
  const cli = path.join(__dirname, '..', 'scripts', 'independent-falsifier.cjs');
  const record = await runFalsifier({
    claim: claim(),
    replayedBy: 'falsifier-b',
    controlCondition: 'unauthenticated',
    treatment: async () => ({
      effectObserved: true, observedEffect: 'canary invoice marker in response',
    }),
    control: async () => ({ effectObserved: false, observedEffect: '401' }),
  });
  const good = path.join(dir, 'good.json');
  fs.writeFileSync(good, JSON.stringify(record));
  const okRun = await execFileAsync('node', [cli, '--input', good]);
  assert.match(okRun.stdout, /verdict: survived/);

  record.negativeControl.effectObserved = true;
  const bad = path.join(dir, 'bad.json');
  fs.writeFileSync(bad, JSON.stringify(record));
  await assert.rejects(
    execFileAsync('node', [cli, '--input', bad]),
    (err) => err.code === 1 && /verdict: falsified/.test(err.stdout));

  await assert.rejects(execFileAsync('node', [cli]), (err) => err.code === 2);
});
