'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  CLAIM_TEMPLATE,
  validateClaimGate,
  claimsFromGovernanceEnumeration,
  validateDraftWithClaimGate,
} = require('../src/verification/claim-vs-live');
const { evaluateGovernance } = require('../src/verification/governance-enumeration');

// Recorded cases transcribed from the round docs (no network):
// Maxy r229, PROM r252/r253, Exponent r233/r236.
const CASES = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'claim-cases-r255.json'), 'utf8')).cases;
const GOV = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'governance-cases-r254.json'), 'utf8')).cases;
const completeDraft = fs.readFileSync(
  path.join(__dirname, 'fixtures', 'pre-draft-gate', 'complete-draft.md'), 'utf8');
// Round 256: pre-draft gate requires the prior-audit duplicate
// ledger; the clean synthetic case matches complete-draft.md.
const cleanLedger = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'audit-duplicate-cases-r256.json'), 'utf8')).cases.clean;

test('r229 Maxy fixture: kontradiksi with both numbers pinned (48h vs 0, multisig vs 1-of-1)', () => {
  const r = validateClaimGate(CASES.maxy);
  assert.equal(r.ok, true);
  assert.equal(r.verdict, 'kontradiksi');
  assert.equal(r.claims.filter((c) => c.verdict === 'kontradiksi').length, 3);
  const delay = r.claims.find((c) => c.id === 'timelock-delay-bnb');
  assert.ok(delay.reasons[0].includes('172800'));
  assert.ok(delay.reasons[0].includes('reading 0'));
  assert.ok(delay.reasons[0].includes('48-hour timelock'));
});

test('r253 PROM fixture: tidak-ada-klaim, reading still pinned, not a discrepancy', () => {
  const r = validateClaimGate(CASES.prom);
  assert.equal(r.ok, true);
  assert.equal(r.verdict, 'tidak-ada-klaim');
  assert.ok(r.claims[0].reasons[0].includes('3600'));
  assert.ok(r.claims[0].reasons[0].includes('not a discrepancy'));
});

test('r233 Exponent fixture: cocok (threshold 3 against multisig claim)', () => {
  const r = validateClaimGate(CASES.exponent);
  assert.equal(r.ok, true);
  assert.equal(r.verdict, 'cocok');
  assert.equal(r.claims.filter((c) => c.verdict === 'cocok').length, 2);
});

test('dangerous twin: claim without quote, source, or date is unverified, never kontradiksi', () => {
  for (const field of ['quote', 'source', 'date']) {
    const twin = structuredClone(CASES.maxy);
    twin.claims[0].claim[field] = field === 'date' ? 'recently' : '';
    delete twin.claims[0].assertedVerdict;
    const r = validateClaimGate(twin);
    assert.equal(r.ok, false, field);
    assert.equal(r.claims[0].verdict, 'unverified', field);
  }
});

test('dangerous twin: reading without time or source is unverified', () => {
  for (const field of ['observedAt', 'source']) {
    const twin = structuredClone(CASES.maxy);
    twin.claims[0].reading[field] = null;
    delete twin.claims[0].assertedVerdict;
    const r = validateClaimGate(twin);
    assert.equal(r.ok, false, field);
    assert.equal(r.claims[0].verdict, 'unverified', field);
  }
});

test('dangerous twin: kontradiksi without numbers does not pass', () => {
  const twin = structuredClone(CASES.maxy);
  twin.claims[0].claimed.value = null;
  const r = validateClaimGate(twin);
  assert.equal(r.ok, false);
  assert.equal(r.claims[0].verdict, 'unverified');
  assert.match(r.errors.join(' '), /tanpa angka/);
  const twin2 = structuredClone(CASES.maxy);
  twin2.claims[0].reading.value = 'zero-ish';
  assert.equal(validateClaimGate(twin2).claims[0].verdict, 'unverified');
});

test('dangerous twin: asserted kontradiksi where numbers match fails (cocok derived)', () => {
  const twin = structuredClone(CASES.exponent);
  twin.claims[0].assertedVerdict = 'kontradiksi';
  const r = validateClaimGate(twin);
  assert.equal(r.ok, false);
  assert.equal(r.claims[0].verdict, 'unverified');
  assert.match(r.errors.join(' '), /disagrees with derived verdict "cocok"/);
});

test('dangerous twin: tidak-ada-klaim without a search record is unverified', () => {
  const twin = structuredClone(CASES.prom);
  twin.claims[0].noClaimSearch = null;
  delete twin.claims[0].assertedVerdict;
  const r = validateClaimGate(twin);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'unverified');
  assert.match(r.errors.join(' '), /harus dicari/);
});

test('r254 adapter: governance fixtures map flagged->kontradiksi, informational->tidak-ada-klaim, clean->cocok', () => {
  const maxy = validateClaimGate(claimsFromGovernanceEnumeration(
    GOV.maxy, { claimDate: '2026-12-14' }));
  assert.equal(evaluateGovernance(GOV.maxy).verdict, 'flagged');
  assert.equal(maxy.ok, true);
  assert.equal(maxy.verdict, 'kontradiksi');
  // 5 chains x (delay + threshold); delay kontradiksi only BNB/Avalanche.
  assert.equal(maxy.claims.length, 10);
  assert.equal(maxy.claims.filter((c) => c.verdict === 'kontradiksi').length, 7);
  assert.equal(maxy.claims.filter((c) => c.verdict === 'cocok').length, 3);

  const prom = validateClaimGate(claimsFromGovernanceEnumeration(GOV.prom, {
    noClaimSearch: {
      sources: ['docs-archive/prom-audit-r253.md'],
      searchedAt: '2026-12-16',
      result: 'no official multisig/timelock claim',
    },
  }));
  assert.equal(evaluateGovernance(GOV.prom).verdict, 'informational');
  assert.equal(prom.ok, true);
  assert.equal(prom.verdict, 'tidak-ada-klaim');

  const exponent = validateClaimGate(claimsFromGovernanceEnumeration(
    GOV.exponent, { claimDate: '2026-11-24' }));
  assert.equal(evaluateGovernance(GOV.exponent).verdict, 'clean');
  assert.equal(exponent.ok, true);
  assert.equal(exponent.verdict, 'cocok');
});

test('r254 adapter fails closed: r254 pins alone (no claim date) are unverified under r255', () => {
  const r = validateClaimGate(claimsFromGovernanceEnumeration(GOV.maxy));
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'unverified');
  assert.ok(r.claims.every((c) => c.verdict === 'unverified'));
  assert.match(r.errors.join(' '), /tanpa tanggal/);
});

test('r237 composition: discrepancy draft needs pre-draft pass AND pinned kontradiksi', () => {
  assert.equal(validateDraftWithClaimGate(completeDraft, CASES.maxy, cleanLedger).ok, true);
  const prom = validateDraftWithClaimGate(completeDraft, CASES.prom, cleanLedger);
  assert.equal(prom.ok, false);
  assert.equal(prom.verdict, 'tidak-ada-klaim');
  const exponent = validateDraftWithClaimGate(completeDraft, CASES.exponent, cleanLedger);
  assert.equal(exponent.ok, false);
  assert.equal(exponent.verdict, 'cocok');
  const unpinned = structuredClone(CASES.maxy);
  unpinned.claims[0].reading.observedAt = null;
  delete unpinned.claims[0].assertedVerdict;
  const blocked = validateDraftWithClaimGate(completeDraft, unpinned, cleanLedger);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.verdict, 'claim-unverified');
});

test('template pins quote/source/date, reading/time, verdict; malformed input throws', () => {
  for (const needle of ['verbatim', 'Sumber klaim', 'Tanggal klaim', 'Waktu bacaan',
    'cocok | kontradiksi | tidak-ada-klaim | unverified', 'tanpa dua angka']) {
    assert.ok(CLAIM_TEMPLATE.includes(needle), needle);
  }
  assert.throws(() => validateClaimGate({ claims: [] }), /non-empty/);
  assert.throws(() => validateClaimGate(null), /object/);
});
