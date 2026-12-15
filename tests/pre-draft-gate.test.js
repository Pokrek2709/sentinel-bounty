// Pre-draft gate (round 237): reachable-sequence pins,
// duplicate-check record, explicit verdict — validated on the
// draft text before polish. The r234 Exponent draft fixture must
// FAIL (its two r235 killers are visible in its own text); the
// complete synthetic draft must pass.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const {
  validatePreDraftGate,
  validateFindingWithPreDraft,
} = require('../src/analysis/pre-draft-gate');
const { FINDING_GATE_QUESTIONS } = require('../src/web2/hunting-kit');

const FIXTURES = path.join(__dirname, 'fixtures', 'pre-draft-gate');
const r234 = fs.readFileSync(path.join(FIXTURES, 'r234-draft.md'), 'utf8');
const complete = fs.readFileSync(path.join(FIXTURES, 'complete-draft.md'), 'utf8');

test('pre-draft gate: the r234 draft FAILS on reachable sequence, duplicate check, and verdict', () => {
  const result = validatePreDraftGate(r234);
  assert.equal(result.ok, false);
  assert.equal(result.checks.reachableSequence.ok, false);
  assert.match(result.checks.reachableSequence.errors.join(' '), /no "Reachable sequence" section/);
  assert.equal(result.checks.duplicateCheck.ok, false);
  assert.match(result.checks.duplicateCheck.errors.join(' '), /not read\/checked/);
  assert.match(result.checks.duplicateCheck.errors.join(' '), /search terms/);
  assert.equal(result.checks.verdict.ok, false);
  assert.equal(result.verdict, null);
});

test('pre-draft gate: a complete draft passes', () => {
  const result = validatePreDraftGate(complete);
  assert.deepEqual(result.errors, []);
  assert.equal(result.ok, true);
  assert.equal(result.verdict, 'confirmed');
});

test('pre-draft gate: unpinned steps and a missing precondition fail', () => {
  const draft = complete
    .replace('`contracts/Oracle.sol:104`', 'the oracle storage')
    .replace(/Precondition \/ initial state:[^\n]*\n[^\n]*/, 'Setup is as usual.');
  const result = validatePreDraftGate(draft);
  assert.equal(result.ok, false);
  assert.match(result.errors.join(' '), /without a file:line pin/);
  assert.match(result.errors.join(' '), /precondition/);
});

test('pre-draft gate: an unread-source admission fails even with terms, date, and result', () => {
  const draft = complete.replace('read in full;', 'listed; the report PDFs were not read in this pass;');
  const result = validatePreDraftGate(draft);
  assert.equal(result.ok, false);
  assert.match(result.errors.join(' '), /not read\/checked/);
});

test('pre-draft gate: a non-confirmed verdict is recorded, never submit-ready', () => {
  const draft = complete.replace('Verdict: confirmed', 'Verdict: not-a-finding');
  const result = validatePreDraftGate(draft);
  assert.equal(result.ok, false);
  assert.equal(result.verdict, 'not-a-finding');
  assert.equal(result.checks.verdict.ok, true);
  assert.match(result.errors.join(' '), /not "confirmed"/);
});

test('pre-draft gate: unknown verdict and non-string input fail loudly', () => {
  const draft = complete.replace('Verdict: confirmed', 'Verdict: probably');
  assert.equal(validatePreDraftGate(draft).ok, false);
  assert.throws(() => validatePreDraftGate(null), TypeError);
});

test('validateFindingWithPreDraft: both gates must pass', () => {
  const allYes = Object.fromEntries(FINDING_GATE_QUESTIONS.map((q) => [q, true]));
  assert.equal(validateFindingWithPreDraft(allYes, complete).ok, true);
  const blocked = validateFindingWithPreDraft(allYes, r234);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.verdict, 'pre-draft-incomplete');
  assert.equal(blocked.findingGate.ok, true);
});
