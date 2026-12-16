'use strict';

// Round 260: deep Web2 lab validation (lab/web2-lab-deep.js) —
// sibling IDOR across two own accounts, stored XSS that actually
// executes in a vm sandbox victim context, deterministic-gate race,
// plus negative controls and safe siblings. Evidence-pair and
// sibling-ledger validators (round 239) judge every unit. Local
// only: in-process lab, no socket, no external network, no target.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const {
  createDeepLab, executePage, runDeepLabValidation, runDeepLabTwice,
  EXPECTED, MARKERS,
} = require('../lab/web2-lab-deep');
const {
  validateEvidencePair, validateSiblingLedger,
} = require('../src/web2/hunting-kit');

test('deep lab: per-class recall and false positives', async () => {
  const result = await runDeepLabTwice();
  assert.equal(result.ok, true);
  assert.deepEqual(result.perClass, {
    'idor-access-control': { planted: 3, detected: 3, negatives: 3, falsePositives: 0 },
    xss: { planted: 2, detected: 2, negatives: 2, falsePositives: 0 },
    'race-condition': { planted: 2, detected: 2, negatives: 2, falsePositives: 0 },
  });
  assert.deepEqual(result.totals, {
    planted: 7, detected: 7, negatives: 7, falsePositives: 0,
  });
  for (const [id, expected] of Object.entries(EXPECTED)) {
    assert.equal(result.units[id].verdict, expected, id);
  }
});

test('deep lab: IDOR siblings — cross-account read/update vs safe and public', async () => {
  const { units } = await runDeepLabValidation();
  assert.equal(units['idor-invoice-read'].detail.proofStatus, 200);
  assert.equal(units['idor-receipt-read'].detail.visibility, 'private');
  assert.equal(units['idor-invoice-update'].detail.readbackNote,
    'LAB-R260-INVOICE-B-MUTATED-BY-A');
  assert.equal(units['idor-notes-read'].detail.proofStatus, 403);
  assert.equal(units['idor-documents-read'].detail.proofStatus, 403);
  // Intended-public: cross-account 200 is not a finding.
  assert.equal(units['idor-public-profile'].detail.proofStatus, 200);
  assert.equal(units['idor-public-profile'].detail.visibility, 'public');
  assert.equal(units['idor-public-profile'].verdict, 'killed');
});

test('deep lab: stored XSS actually executes in the victim context', async () => {
  const { units } = await runDeepLabValidation();
  const displayName = units['xss-display-name'];
  assert.equal(displayName.detail.victim, 'B');
  assert.deepEqual(displayName.detail.executions, ['script']);
  assert.equal(displayName.detail.marker, MARKERS.xssScript);
  assert.equal(displayName.detail.controlExecutions, 0);
  const comment = units['xss-comment'];
  assert.deepEqual(comment.detail.executions, ['onerror']);
  assert.equal(comment.detail.marker, MARKERS.xssHandler);
  assert.equal(units['xss-bio-encoded'].detail.encodedInPage, true);
  assert.equal(units['xss-search-reflection'].detail.executions, 0);
});

test('executePage: encoded payload executes nothing, raw payload runs sandboxed', () => {
  const encoded = executePage(
    '<html><body>&lt;script&gt;window.__labXssScript=\'x\'&lt;/script&gt;</body></html>', 'B');
  assert.deepEqual(encoded.executions, []);
  assert.equal(encoded.scriptMarker, null);
  const raw = executePage(
    `<html><body><script>window.__labXssScript='${MARKERS.xssScript}'</script></body></html>`, 'B');
  assert.deepEqual(raw.executions, ['script']);
  assert.equal(raw.scriptMarker, MARKERS.xssScript);
  // Sandbox has no require/process: a payload reaching for them dies.
  assert.throws(() => executePage(
    '<script>require("node:fs")</script>', 'B'), /require is not defined/);
});

test('deep lab: race parallel double-credits, sequential and atomic credit once', async () => {
  const { units } = await runDeepLabValidation();
  for (const id of ['race-coupon', 'race-gift-card']) {
    assert.deepEqual(units[id].detail.parallelStatuses, [200, 200], id);
    assert.deepEqual(units[id].detail.sequentialStatuses, [200, 409], id);
    assert.equal(units[id].detail.parkedAtGate, 2, id);
  }
  assert.deepEqual(
    [...units['race-voucher-atomic'].detail.parallelStatuses].sort(), [200, 409]);
  assert.equal(units['race-voucher-atomic'].detail.parkedAtGate, 0);
  assert.deepEqual(units['race-coupon-sequential'].detail.sequentialStatuses, [200, 409]);
});

test('deep lab: race gate is deterministic — both parked before release', async () => {
  const lab = createDeepLab();
  const login = await lab.handle({
    method: 'POST', path: '/lab2/login',
    body: { username: 'alice-lab', password: 'alice-lab-password-r260' },
  });
  const headers = { cookie: `session=${JSON.parse(login.body).sessionId}` };
  const first = lab.handle({ method: 'POST', path: '/lab2/coupon/redeem', headers, body: { code: 'PARALLEL' } });
  const second = lab.handle({ method: 'POST', path: '/lab2/coupon/redeem', headers, body: { code: 'PARALLEL' } });
  assert.equal(lab.gateDepth('coupon:PARALLEL'), 2);
  assert.equal(lab.releaseGate('coupon:PARALLEL'), 2);
  const [r1, r2] = await Promise.all([first, second]);
  assert.deepEqual([r1.status, r2.status], [200, 200]);
  assert.equal(lab.gateDepth('coupon:PARALLEL'), 0);
});

test('deep lab: every evidence pair and sibling ledger validates', async () => {
  const result = await runDeepLabValidation();
  assert.equal(result.validatorsOk, true);
  for (const [id, evidence] of Object.entries(result.evidenceResults)) {
    assert.deepEqual(evidence, { ok: true, errors: [] }, id);
  }
  for (const [seed, ledger] of Object.entries(result.siblingLedgers)) {
    assert.deepEqual(ledger, { ok: true, errors: [] }, seed);
  }
  assert.deepEqual(result.coverage, { ok: true, errors: [] });
  for (const [id, gate] of Object.entries(result.findingGates)) {
    assert.equal(gate.verdict,
      result.units[id].verdict === 'confirmed' ? 'reportable' : 'kill', id);
  }
});

test('validators bite: tampered pair and omitted sibling fail', async () => {
  const result = await runDeepLabValidation();
  assert.equal(result.validatorsOk, true);
  // A status differential claimed on equal statuses fails.
  const pair = {
    id: 'tampered', class: 'race-condition',
    proof: {
      accountRole: 'A', request: 'POST /lab2/coupon/redeem HTTP/1.1',
      response: 'HTTP/1.1 200 X\n\n{}', status: 200,
      timestamp: '2026-12-16T09:00:00.000Z',
    },
    control: {
      accountRole: 'A', request: 'POST /lab2/coupon/redeem HTTP/1.1',
      response: 'HTTP/1.1 200 X\n\n{}', status: 200,
      timestamp: '2026-12-16T09:00:01.000Z',
    },
    differential: { kind: 'status' },
  };
  assert.equal(validateEvidencePair(pair).ok, false);
  // Omitting a planned sibling fails the ledger.
  const ledger = validateSiblingLedger('race-coupon', [
    { id: 'race-gift-card', relation: 'sibling-endpoint', verdict: 'confirmed', evidenceRef: 'evidence/race-gift-card' },
  ], ['race-gift-card', 'race-voucher-atomic', 'race-coupon-sequential']);
  assert.equal(ledger.ok, false);
  assert.match(ledger.errors.join(' '), /missing expected sibling/);
});

test('deep lab: deterministic across fresh runs, scanner run verified', async () => {
  const result = await runDeepLabTwice();
  assert.equal(result.agreement, true);
  assert.equal(result.canaryDetected, true);
  assert.deepEqual(result.scannerRun, { ok: true, status: 'verified', errors: [] });
  const again = await runDeepLabValidation();
  assert.deepEqual(
    Object.fromEntries(Object.values(again.units).map((u) => [u.id, u.verdict])),
    Object.fromEntries(Object.values(result.units).map((u) => [u.id, u.verdict])));
});

test('deep lab: no network surface in lab or CLI source', () => {
  for (const file of ['lab/web2-lab-deep.js', 'scripts/web2-lab-deep.cjs']) {
    const source = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
    assert.doesNotMatch(source, /require\(['"]node:(http|https|net|dns)['"]\)/, file);
    assert.doesNotMatch(source, /\bfetch\s*\(/, file);
  }
});
