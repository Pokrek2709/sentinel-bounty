'use strict';

// Evidence receipt (round 299): every claim carries observation
// IDs + SHA-256 of the evidence files, checked mechanically by
// recomputation. Wrong hash, missing file, duplicate ID, empty
// receipt all fail closed; composed with the r237 pre-draft gate
// so a passing draft with broken evidence is not confirmed.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  buildEvidenceReceipt,
  validateEvidenceReceipt,
  validatePreDraftGateWithReceipt,
} = require('../src/analysis/evidence-receipt');

const FIXTURES = path.join(__dirname, 'fixtures', 'pre-draft-gate');
const complete = fs.readFileSync(path.join(FIXTURES, 'complete-draft.md'), 'utf8');
const cleanLedger = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'audit-duplicate-cases-r256.json'), 'utf8')).cases.clean;

function evidenceDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-r299-'));
  fs.writeFileSync(path.join(dir, 'poc.log'), 'lab poc output: effect observed\n');
  fs.writeFileSync(path.join(dir, 'trace.json'), '{"steps":[1,2,3]}\n');
  return dir;
}

function goodReceipt(dir) {
  return buildEvidenceReceipt('claim-lab-1', [
    { observationId: 'obs-poc', path: 'poc.log', kind: 'poc-output' },
    { observationId: 'obs-trace', path: 'trace.json' },
  ], { baseDir: dir, nowIso: '2026-12-17T13:20:00.000Z' });
}

test('evidence receipt: host-built receipt validates, hashes are real', () => {
  const dir = evidenceDir();
  const receipt = goodReceipt(dir);
  const expected = crypto.createHash('sha256')
    .update(fs.readFileSync(path.join(dir, 'poc.log'))).digest('hex');
  assert.equal(receipt.observations[0].sha256, expected);
  const result = validateEvidenceReceipt(receipt, { baseDir: dir });
  assert.equal(result.ok, true, result.errors.join('; '));
  assert.deepEqual(result.checked.map((c) => c.hashMatches), [true, true]);
});

test('evidence receipt: wrong hash fails even though the file exists', () => {
  const dir = evidenceDir();
  const receipt = goodReceipt(dir);
  receipt.observations[0].sha256 = '0'.repeat(64);
  const result = validateEvidenceReceipt(receipt, { baseDir: dir });
  assert.equal(result.ok, false);
  assert.match(result.errors.join(' '), /SHA-256 mismatch/);
  assert.equal(result.checked[0].exists, true);
  assert.equal(result.checked[0].hashMatches, false);
});

test('evidence receipt: changed evidence file after issuance fails', () => {
  const dir = evidenceDir();
  const receipt = goodReceipt(dir);
  fs.writeFileSync(path.join(dir, 'poc.log'), 'rewritten after the run\n');
  const result = validateEvidenceReceipt(receipt, { baseDir: dir });
  assert.equal(result.ok, false);
  assert.match(result.errors.join(' '), /changed after the receipt/);
});

test('evidence receipt: missing file fails closed, never skipped', () => {
  const dir = evidenceDir();
  const receipt = goodReceipt(dir);
  fs.rmSync(path.join(dir, 'trace.json'));
  const result = validateEvidenceReceipt(receipt, { baseDir: dir });
  assert.equal(result.ok, false);
  assert.match(result.errors.join(' '), /missing\/unreadable/);
  assert.throws(
    () => buildEvidenceReceipt('c', [{ observationId: 'o', path: 'nope.log' }], { baseDir: dir }),
    /unreadable/);
});

test('evidence receipt: shape failures — no claim, empty, duplicate, bad hash, escape', () => {
  const dir = evidenceDir();
  assert.equal(validateEvidenceReceipt(null, { baseDir: dir }).ok, false);
  assert.match(
    validateEvidenceReceipt({ observations: [] }, { baseDir: dir }).errors.join(' '),
    /claimId missing/);
  assert.match(
    validateEvidenceReceipt({ claimId: 'c', observations: [] }, { baseDir: dir })
      .errors.join(' '),
    /no observations/);

  const dup = goodReceipt(dir);
  dup.observations[1].observationId = 'obs-poc';
  assert.match(
    validateEvidenceReceipt(dup, { baseDir: dir }).errors.join(' '),
    /duplicate observation ID/);
  assert.throws(
    () => buildEvidenceReceipt('c', [
      { observationId: 'o', path: 'poc.log' },
      { observationId: 'o', path: 'trace.json' },
    ], { baseDir: dir }),
    /duplicate observationId/);

  const badHash = goodReceipt(dir);
  badHash.observations[0].sha256 = 'not-a-hash';
  assert.match(
    validateEvidenceReceipt(badHash, { baseDir: dir }).errors.join(' '),
    /64 lowercase hex/);

  const escape = goodReceipt(dir);
  escape.observations[0].path = '../outside.log';
  assert.match(
    validateEvidenceReceipt(escape, { baseDir: dir }).errors.join(' '),
    /escapes the base directory/);
});

test('evidence receipt + r237 gate: both must pass for confirmed', () => {
  const dir = evidenceDir();
  const receipt = goodReceipt(dir);
  const ok = validatePreDraftGateWithReceipt(
    complete, cleanLedger, receipt, { baseDir: dir });
  assert.equal(ok.ok, true, ok.errors.join('; '));
  assert.equal(ok.confirmed, true);

  const broken = goodReceipt(dir);
  broken.observations[0].sha256 = 'f'.repeat(64);
  const bad = validatePreDraftGateWithReceipt(
    complete, cleanLedger, broken, { baseDir: dir });
  assert.equal(bad.preDraftGate.ok, true); // draft alone passes r237
  assert.equal(bad.ok, false); // receipt kills the confirmed claim
  assert.equal(bad.confirmed, false);
  assert.match(bad.errors.join(' '), /evidence-receipt:.*SHA-256 mismatch/);

  const none = validatePreDraftGateWithReceipt(
    complete, cleanLedger, null, { baseDir: dir });
  assert.equal(none.ok, false);
  assert.match(none.errors.join(' '), /without a receipt is not confirmed/);
});

test('evidence receipt CLI: create, validate exit 0, tampered exit 1, usage 2', async () => {
  const dir = evidenceDir();
  const cli = path.join(__dirname, '..', 'scripts', 'evidence-receipt.cjs');
  const created = await execFileAsync('node', [
    cli, '--create', '--claim-id', 'claim-lab-1',
    '--obs', 'obs-poc=poc.log', '--base-dir', dir,
  ]);
  const receipt = JSON.parse(created.stdout);
  assert.equal(receipt.claimId, 'claim-lab-1');
  const receiptPath = path.join(dir, 'receipt.json');
  fs.writeFileSync(receiptPath, JSON.stringify(receipt));

  const valid = await execFileAsync('node', [
    cli, '--input', receiptPath, '--base-dir', dir,
  ]);
  assert.match(valid.stdout, /receipt: VALID/);

  fs.writeFileSync(path.join(dir, 'poc.log'), 'tampered\n');
  await assert.rejects(
    execFileAsync('node', [cli, '--input', receiptPath, '--base-dir', dir]),
    (err) => err.code === 1 && /receipt: INVALID/.test(err.stdout));

  await assert.rejects(execFileAsync('node', [cli]), (err) => err.code === 2);
});
