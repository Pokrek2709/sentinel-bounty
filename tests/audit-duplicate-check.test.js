'use strict';
// Prior-audit duplicate check (round 256): ledger + recorded
// search per contract/function/line, mandatory in the r237
// pre-draft gate. The Exponent r234 fixture MUST fail (Certora
// L-02, same lines, opposite conclusion); the clean synthetic
// example must pass. Dangerous twins pin the fail-closed edges.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {
  AUDIT_DUPLICATE_TEMPLATE,
  validateAuditDuplicateCheck,
} = require('../src/analysis/audit-duplicate-check');
const { validatePreDraftGate } = require('../src/analysis/pre-draft-gate');

const CASES = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'audit-duplicate-cases-r256.json'), 'utf8')).cases;
const completeDraft = fs.readFileSync(
  path.join(__dirname, 'fixtures', 'pre-draft-gate', 'complete-draft.md'), 'utf8');
const r234Draft = fs.readFileSync(
  path.join(__dirname, 'fixtures', 'pre-draft-gate', 'r234-draft.md'), 'utf8');

test('r234 Exponent fixture FAILS: Certora L-02 same lines, opposite conclusion = duplicate', () => {
  const r = validateAuditDuplicateCheck(CASES.exponentR234);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'duplicate');
  assert.deepEqual(r.errors, []);
  assert.equal(r.matches.length, 1);
  assert.equal(r.matches[0].auditor, 'Certora');
  assert.match(r.reasons.join(' '), /opposite conclusion/);
  assert.match(r.reasons.join(' '), /134-144/);
});

test('clean synthetic example passes: no-coverage-found with recorded search', () => {
  const r = validateAuditDuplicateCheck(CASES.clean);
  assert.equal(r.ok, true);
  assert.equal(r.verdict, 'no-coverage-found');
  assert.deepEqual(r.errors, []);
  assert.equal(r.searchesRecorded, 1);
});

test('covered-distinct passes only with a written distinction', () => {
  const r = validateAuditDuplicateCheck(CASES.coveredDistinct);
  assert.equal(r.ok, true);
  assert.equal(r.verdict, 'covered-distinct');
  const twin = structuredClone(CASES.coveredDistinct);
  delete twin.ledger[0].distinction;
  const blocked = validateAuditDuplicateCheck(twin);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.verdict, 'unverified');
  assert.match(blocked.errors.join(' '), /without a written distinction/);
});

test('dangerous twin: no recorded search is unverified, even with a clean ledger', () => {
  const twin = structuredClone(CASES.clean);
  delete twin.searches;
  const r = validateAuditDuplicateCheck(twin);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'unverified');
  assert.match(r.errors.join(' '), /pencarian tidak tercatat/);
});

test('dangerous twin: search without query, sources, or date is unverified', () => {
  for (const drop of ['query', 'sources', 'searchedAt']) {
    const twin = structuredClone(CASES.clean);
    delete twin.searches[0][drop];
    const r = validateAuditDuplicateCheck(twin);
    assert.equal(r.ok, false, drop);
    assert.equal(r.verdict, 'unverified', drop);
  }
});

test('dangerous twin: recorded search not mentioning contract/function/file is unverified', () => {
  const twin = structuredClone(CASES.clean);
  twin.searches[0].query = 'audit reports 2025';
  const r = validateAuditDuplicateCheck(twin);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'unverified');
  assert.match(r.errors.join(' '), /not per contract\/function\/line/);
});

test('dangerous twin: incomplete ledger entry (auditor/date/conclusion/source) is unverified', () => {
  for (const drop of ['auditor', 'date', 'conclusion', 'source', 'contract', 'function', 'lines']) {
    const twin = structuredClone(CASES.exponentR234);
    delete twin.ledger[0][drop];
    const r = validateAuditDuplicateCheck(twin);
    assert.equal(r.ok, false, drop);
    assert.equal(r.verdict, 'unverified', drop);
  }
});

test('dangerous twin: overlapping entry without pinned relation is unverified', () => {
  const twin = structuredClone(CASES.exponentR234);
  delete twin.ledger[0].relation;
  const r = validateAuditDuplicateCheck(twin);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'unverified');
  assert.match(r.errors.join(' '), /no pinned relation/);
});

test('same-flaw overlap is duplicate; asserted no-coverage over Certora fails', () => {
  const same = structuredClone(CASES.exponentR234);
  same.ledger[0].relation = 'same';
  const r = validateAuditDuplicateCheck(same);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'duplicate');
  assert.match(r.reasons.join(' '), /same flaw/);
  const asserted = structuredClone(CASES.exponentR234);
  asserted.assertedVerdict = 'no-coverage-found';
  const blocked = validateAuditDuplicateCheck(asserted);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.verdict, 'unverified');
  assert.match(blocked.errors.join(' '), /disagrees with derived verdict "duplicate"/);
});

test('dangerous twin: search older than a ledger entry is stale and unverified', () => {
  const twin = structuredClone(CASES.clean);
  twin.searches[0].searchedAt = '2025-01-15';
  const r = validateAuditDuplicateCheck(twin);
  assert.equal(r.ok, false);
  assert.equal(r.verdict, 'unverified');
  assert.match(r.errors.join(' '), /search is stale/);
});

test('pre-draft gate integration: ledger mandatory, duplicate ledger blocks a complete draft', () => {
  assert.equal(validatePreDraftGate(completeDraft, CASES.clean).ok, true);
  assert.equal(validatePreDraftGate(completeDraft, CASES.coveredDistinct).ok, true);
  const noLedger = validatePreDraftGate(completeDraft);
  assert.equal(noLedger.ok, false);
  assert.equal(noLedger.checks.auditDuplicate.verdict, 'unverified');
  assert.match(noLedger.errors.join(' '), /no prior-audit duplicate ledger supplied/);
  const dup = validatePreDraftGate(completeDraft, CASES.exponentR234);
  assert.equal(dup.ok, false);
  assert.equal(dup.checks.auditDuplicate.verdict, 'duplicate');
  assert.equal(validatePreDraftGate(r234Draft, CASES.exponentR234).ok, false);
});

test('template pins candidate, recorded search, ledger fields, verdicts; malformed input throws', () => {
  for (const needle of ['Kontrak/fungsi/baris', 'Pencarian tercatat', 'Query:',
    'Sumber dicari', 'Tanggal pencarian', 'Auditor:', 'Kesimpulan auditor',
    'same | opposite | distinct', 'URL/sumber',
    'duplicate | covered-distinct | no-coverage-found | unverified',
    'fail-closed']) {
    assert.ok(AUDIT_DUPLICATE_TEMPLATE.includes(needle), needle);
  }
  assert.throws(() => validateAuditDuplicateCheck(null), /must be an object/);
  assert.throws(() => validateAuditDuplicateCheck({ ledger: {} }), /ledger must be an array/);
  assert.throws(() => validateAuditDuplicateCheck({ searches: {} }), /searches must be an array/);
});
