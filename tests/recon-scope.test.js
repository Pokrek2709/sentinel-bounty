'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  RECON_TEMPLATE,
  validateReconScope,
  validateReconWithGovernance,
} = require('../src/verification/recon-scope');

// Recorded cases transcribed from the round docs (no network):
// PROM r252 recon, Ticko r248 hunting preparation.
const CASES = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'recon-cases-r259.json'), 'utf8')).cases;
const GOV = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'governance-cases-r254.json'), 'utf8')).cases;
const clone = (v) => JSON.parse(JSON.stringify(v));

test('r252 PROM fixture: siap-audit — generic scope pinned, surface reconstructed from explorer/RPC with origins, value sized', () => {
  const r = validateReconScope(CASES.prom);
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.equal(r.verdict, 'siap-audit');
  assert.equal(r.caps.length, 0);
});

test('r248 Ticko fixture: recon-lanjut — black-box testnet record complete but access gates pending and a blocking item unverified', () => {
  const r = validateReconScope(CASES.ticko);
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.equal(r.verdict, 'recon-lanjut');
  assert.ok(r.caps.some((c) => /prerequisite pending: Access code/.test(c.why)));
  assert.ok(r.caps.some((c) => /blocking unverified item/.test(c.why)));
});

test('template carries the full checklist', () => {
  for (const needle of ['Scope verbatim', 'asal pin', 'Bridge:', 'Governance:',
    'Admin:', 'Nilai terkunci', 'Tidak terverifikasi', 'Stop condition',
    'siap-audit | recon-lanjut | parkir']) {
    assert.ok(RECON_TEMPLATE.includes(needle), `template missing ${needle}`);
  }
});

test('twin: scope wording removed fails closed to parkir', () => {
  const input = clone(CASES.prom);
  delete input.scope.wording;
  const r = validateReconScope(input);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'parkir');
  assert.ok(r.errors.some((e) => /scope wording not pinned verbatim/.test(e)));
});

test('twin: no official list asserted without a search record fails closed', () => {
  const input = clone(CASES.prom);
  delete input.scope.noOfficialListSearch;
  const r = validateReconScope(input);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'parkir');
  assert.ok(r.errors.some((e) => /without a search record/.test(e)));
});

test('twin: pin without origin or evidence fails closed', () => {
  const noOrigin = clone(CASES.prom);
  delete noOrigin.pins[0].pinOrigin;
  const r1 = validateReconScope(noOrigin);
  assert.equal(r1.ok, false);
  assert.equal(r1.verdict, 'parkir');
  assert.ok(r1.errors.some((e) => /pin origin not pinned/.test(e)));

  const noEvidence = clone(CASES.prom);
  delete noEvidence.pins[3].evidence;
  const r2 = validateReconScope(noEvidence);
  assert.equal(r2.ok, false);
  assert.ok(r2.errors.some((e) => /pin evidence not pinned/.test(e)));
});

test('twin: pin without source-verified status fails closed', () => {
  const input = clone(CASES.ticko);
  delete input.pins[0].sourceVerified;
  const r = validateReconScope(input);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'parkir');
  assert.ok(r.errors.some((e) => /sourceVerified missing/.test(e)));
});

test('twin: unverified list omitted or emptied without a none-search fails closed', () => {
  const omitted = clone(CASES.prom);
  delete omitted.unverified;
  const r1 = validateReconScope(omitted);
  assert.equal(r1.ok, false);
  assert.ok(r1.errors.some((e) => /unverified must be an array/.test(e)));

  const emptied = clone(CASES.prom);
  emptied.unverified = [];
  const r2 = validateReconScope(emptied);
  assert.equal(r2.ok, false);
  assert.ok(r2.errors.some((e) => /empty without a none-search/.test(e)));

  const proven = clone(CASES.prom);
  proven.unverified = [];
  proven.unverifiedNoneSearch = {
    sources: ['promscan.io verified source pages', 'public RPC reads'],
    searchedAt: '2026-12-16',
  };
  assert.equal(validateReconScope(proven).ok, true);
});

test('twin: no stop conditions fails closed', () => {
  const input = clone(CASES.ticko);
  input.stopConditions = [];
  const r = validateReconScope(input);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'parkir');
  assert.ok(r.errors.some((e) => /stopConditions must be a non-empty list/.test(e)));
});

test('twin: bridge/governance/admin section missing or detail-free fails closed', () => {
  const missing = clone(CASES.prom);
  delete missing.bridgeGovernanceAdmin.governance;
  const r1 = validateReconScope(missing);
  assert.equal(r1.ok, false);
  assert.ok(r1.errors.some((e) => /bridgeGovernanceAdmin\.governance missing/.test(e)));

  const bare = clone(CASES.ticko);
  bare.bridgeGovernanceAdmin.bridge = { status: 'not-applicable' };
  const r2 = validateReconScope(bare);
  assert.equal(r2.ok, false);
  assert.ok(r2.errors.some((e) => /without detail/.test(e)));
});

test('twin: value locked unknown caps a complete record to recon-lanjut; asserting siap-audit then fails', () => {
  const input = clone(CASES.prom);
  input.valueLocked = { status: 'unknown', reason: 'escrow balance not read yet' };
  input.assertedVerdict = 'recon-lanjut';
  const r1 = validateReconScope(input);
  assert.equal(r1.ok, true, r1.errors.join('; '));
  assert.equal(r1.verdict, 'recon-lanjut');

  input.assertedVerdict = 'siap-audit';
  const r2 = validateReconScope(input);
  assert.equal(r2.ok, false);
  assert.equal(r2.verdict, 'parkir');
  assert.ok(r2.errors.some((e) => /disagrees with derived verdict "recon-lanjut"/.test(e)));
});

test('twin: source-audit method with no verified source caps to recon-lanjut (Ticko shape)', () => {
  const input = clone(CASES.ticko);
  input.method = 'source-audit';
  for (const gate of input.gates) gate.status = 'met';
  for (const item of input.unverified) item.blocking = false;
  const r = validateReconScope(input);
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.equal(r.verdict, 'recon-lanjut');
  assert.ok(r.caps.some((c) => /no pin has verified source/.test(c.why)));
});

test('twin: blocked prerequisite gate parks a complete record, honestly ok', () => {
  const input = clone(CASES.ticko);
  input.gates[0].status = 'blocked';
  input.assertedVerdict = 'parkir';
  const r = validateReconScope(input);
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.equal(r.verdict, 'parkir');
});

test('twin: every access surface unpublished/unknown fails closed', () => {
  const input = clone(CASES.ticko);
  input.surfaces.docs = { status: 'unknown', reason: 'docs not located' };
  const r = validateReconScope(input);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => /no usable access surface/.test(e)));
});

test('compose r254: PROM governance informational leaves siap-audit standing', () => {
  const r = validateReconWithGovernance(CASES.prom, GOV.prom);
  assert.equal(r.governance.verdict, 'informational');
  assert.equal(r.ok, true, r.errors.join('; '));
  assert.equal(r.verdict, 'siap-audit');
});

test('compose r254 twin: unverified governance enumeration caps siap-audit to recon-lanjut', () => {
  const gov = clone(GOV.prom);
  gov.deployments = [gov.deployments[1]];
  gov.deployments[0].timelock.delaySeconds = null;
  gov.claims = {
    timelockDelaySeconds: 86400,
    multisig: false,
    noSingleKey: false,
    quotes: ['timelock delay 24 hours'],
    claimSource: 'synthetic twin of the r254 PROM fixture',
  };
  const r = validateReconWithGovernance(CASES.prom, gov);
  assert.equal(r.governance.verdict, 'unverified');
  assert.equal(r.verdict, 'recon-lanjut');
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => /governance-capped/.test(e)));
});
