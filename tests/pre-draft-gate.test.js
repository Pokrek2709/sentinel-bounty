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
  SOURCE_PROVEN_VERDICT,
} = require('../src/analysis/pre-draft-gate');
const { validatePreDraftGateWithReceipt } = require('../src/analysis/evidence-receipt');
const { FINDING_GATE_QUESTIONS } = require('../src/web2/hunting-kit');

const FIXTURES = path.join(__dirname, 'fixtures', 'pre-draft-gate');
const r234 = fs.readFileSync(path.join(FIXTURES, 'r234-draft.md'), 'utf8');
const complete = fs.readFileSync(path.join(FIXTURES, 'complete-draft.md'), 'utf8');
const sourceProven = fs.readFileSync(path.join(FIXTURES, 'source-proven-draft.md'), 'utf8');
// Round 256: the prior-audit duplicate ledger is mandatory in the
// gate; the clean synthetic case matches complete-draft.md.
const AUDIT_CASES = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'audit-duplicate-cases-r256.json'), 'utf8')).cases;
const cleanLedger = AUDIT_CASES.clean;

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
  const result = validatePreDraftGate(complete, cleanLedger);
  assert.deepEqual(result.errors, []);
  assert.equal(result.ok, true);
  assert.equal(result.verdict, 'confirmed');
});

test('pre-draft gate: unpinned steps and a missing precondition fail', () => {
  const draft = complete
    .replace('`contracts/Oracle.sol:104`', 'the oracle storage')
    .replace(/Precondition \/ initial state:[^\n]*\n[^\n]*/, 'Setup is as usual.');
  const result = validatePreDraftGate(draft, cleanLedger);
  assert.equal(result.ok, false);
  assert.match(result.errors.join(' '), /without a file:line pin/);
  assert.match(result.errors.join(' '), /precondition/);
});

test('pre-draft gate: an unread-source admission fails even with terms, date, and result', () => {
  const draft = complete.replace('read in full;', 'listed; the report PDFs were not read in this pass;');
  const result = validatePreDraftGate(draft, cleanLedger);
  assert.equal(result.ok, false);
  assert.match(result.errors.join(' '), /not read\/checked/);
});

test('pre-draft gate: a non-confirmed verdict is recorded, never submit-ready', () => {
  const draft = complete.replace('Verdict: confirmed', 'Verdict: not-a-finding');
  const result = validatePreDraftGate(draft, cleanLedger);
  assert.equal(result.ok, false);
  assert.equal(result.verdict, 'not-a-finding');
  assert.equal(result.checks.verdict.ok, true);
  assert.match(result.errors.join(' '), /not "confirmed"/);
});

test('pre-draft gate: unknown verdict and non-string input fail loudly', () => {
  const draft = complete.replace('Verdict: confirmed', 'Verdict: probably');
  assert.equal(validatePreDraftGate(draft, cleanLedger).ok, false);
  assert.throws(() => validatePreDraftGate(null), TypeError);
});

test('validateFindingWithPreDraft: both gates must pass', () => {
  const allYes = Object.fromEntries(FINDING_GATE_QUESTIONS.map((q) => [q, true]));
  assert.equal(validateFindingWithPreDraft(allYes, complete, cleanLedger).ok, true);
  const blocked = validateFindingWithPreDraft(allYes, r234);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.verdict, 'pre-draft-incomplete');
  assert.equal(blocked.findingGate.ok, true);
});

// Round 322: source-proven, runtime-unconfirmed — the Keeper
// r319 shape. Entry passes, submit-readiness never does.
test('source-proven: fixture passes entry, never ok/submit-ready, submit needs user word', () => {
  const result = validatePreDraftGate(sourceProven, cleanLedger);
  assert.deepEqual(result.errors, []);
  assert.equal(result.verdict, SOURCE_PROVEN_VERDICT);
  assert.equal(result.gatePassed, true);
  assert.equal(result.ok, false);
  assert.equal(result.submitReady, false);
  assert.equal(result.submitRequiresUserWord, true);
  assert.match(result.blocking, /separate explicit user word/);
  // .tsx pins in the reachable sequence are recognised (r322).
  assert.equal(result.checks.reachableSequence.ok, true);
  assert.equal(result.checks.labModelPoc.ok, true);
  assert.equal(result.checks.publicDuplicate.ok, true);
  assert.equal(result.checks.runtimeFalsifier.ok, true);
});

test('source-proven: hyphenated verdict form is the same verdict', () => {
  const draft = sourceProven.replace(
    'Verdict: source-proven, runtime-unconfirmed',
    'Verdict: source-proven-runtime-unconfirmed');
  const result = validatePreDraftGate(draft, cleanLedger);
  assert.equal(result.verdict, SOURCE_PROVEN_VERDICT);
  assert.equal(result.gatePassed, true);
});

test('source-proven: no runtime falsifier section is rejected', () => {
  const draft = sourceProven.replace(/## Runtime falsifier[\s\S]*?(?=## Not checked)/, '');
  const result = validatePreDraftGate(draft, cleanLedger);
  assert.equal(result.gatePassed, false);
  assert.match(result.errors.join(' '), /no "Runtime falsifier" section/);
});

test('source-proven: falsifier without untested marker or kill condition is rejected', () => {
  const noMarker = sourceProven
    .replace('Runtime falsifier (untested):', 'Runtime falsifier:')
    .replace('This condition has\nnot been tested on a device.', 'This condition is open.');
  assert.match(
    validatePreDraftGate(noMarker, cleanLedger).errors.join(' '),
    /not stated untested/);
  const noKill = sourceProven.replace(
    /if the native layer[\s\S]*?claim dies\./,
    'the native layer may suspend background-tab JavaScript.');
  assert.match(
    validatePreDraftGate(noKill, cleanLedger).errors.join(' '),
    /no conditional kill condition/);
});

test('source-proven: no lab model PoC, or a model without controls, is rejected', () => {
  const noLab = sourceProven.replace(/## Lab PoC model[\s\S]*?(?=## References)/, '');
  assert.match(
    validatePreDraftGate(noLab, cleanLedger).errors.join(' '),
    /no lab model PoC section/);
  const noControl = sourceProven.replace(
    'single-request and serial controls resolve to\nthe correct origin;',
    'the concurrent case runs;');
  assert.match(
    validatePreDraftGate(noControl, cleanLedger).errors.join(' '),
    /names no control/);
});

test('source-proven: duplicate check must be public-scoped with private status unknown', () => {
  const noPrivate = sourceProven.replace(
    /Private duplicate status is unknown;[\s\S]*?this check\./,
    'No duplicate exists.');
  assert.match(
    validatePreDraftGate(noPrivate, cleanLedger).errors.join(' '),
    /private duplicate status unknown/);
  const noPublic = sourceProven
    .replace('Public duplicate check,', 'Duplicate check,')
    .replace('searched in public sources;', 'searched;')
    .replace('no prior public report', 'no prior report');
  assert.match(
    validatePreDraftGate(noPublic, cleanLedger).errors.join(' '),
    /not scoped to public sources/);
});

test('source-proven: borrowed confirmed/device/submit-ready language is rejected', () => {
  for (const [claim, pattern] of [
    ['This finding is confirmed.', /claims "confirmed"/],
    ['The flaw is device-verified.', /claims device verification/],
    ['It was reproduced on a device.', /claims device verification/],
    ['This report is submit-ready.', /claims "submit-ready"/],
    ['It is exploitable in production today.', /production exploitability/],
  ]) {
    const result = validatePreDraftGate(`${sourceProven}\n${claim}\n`, cleanLedger);
    assert.equal(result.gatePassed, false, claim);
    assert.match(result.errors.join(' '), pattern, claim);
  }
});

test('source-proven: body must state runtime not confirmed, verdict line alone fails', () => {
  const draft = sourceProven.replace(
    'Runtime is not confirmed: no device test has been run. What is\nproven is the source-level sequence and the lab model below.',
    'What is proven is the source-level sequence and the lab model below.');
  const result = validatePreDraftGate(draft, cleanLedger);
  assert.equal(result.gatePassed, false);
  assert.match(result.errors.join(' '), /body does not state runtime is not confirmed/);
});

test('source-proven: severity needs the program definition quoted verbatim', () => {
  const draft = sourceProven.replace(
    /Program severity definition, quoted verbatim:\n"Medium:[\s\S]*?itself\."/,
    'This is clearly a medium-severity issue.');
  const result = validatePreDraftGate(draft, cleanLedger);
  assert.equal(result.gatePassed, false);
  assert.match(result.errors.join(' '), /without quoting the program severity definition/);
  // With the verbatim definition (the fixture) severity stands.
  assert.equal(validatePreDraftGate(sourceProven, cleanLedger).gatePassed, true);
});

test('source-proven: unpinned reachable steps still fail entry', () => {
  const draft = sourceProven.replace(
    '`src/TonConnectSubscription.tsx:38`', 'the subscription module');
  const result = validatePreDraftGate(draft, cleanLedger);
  assert.equal(result.gatePassed, false);
  assert.match(result.errors.join(' '), /without a file:line pin/);
});

test('confirmed claim admitting runtime unconfirmed is rejected, told to downgrade', () => {
  const draft = sourceProven.replace(
    'Verdict: source-proven, runtime-unconfirmed', 'Verdict: confirmed');
  const result = validatePreDraftGate(draft, cleanLedger);
  assert.equal(result.ok, false);
  assert.equal(result.gatePassed, false);
  assert.match(result.errors.join(' '), /downgrade to "source-proven, runtime-unconfirmed"/);
  // The honest confirmed fixture is unaffected.
  assert.equal(validatePreDraftGate(complete, cleanLedger).ok, true);
});

test('source-proven: compositions never read it as confirmed or submit-ready', () => {
  const allYes = Object.fromEntries(FINDING_GATE_QUESTIONS.map((q) => [q, true]));
  const composed = validateFindingWithPreDraft(allYes, sourceProven, cleanLedger);
  assert.equal(composed.ok, false);
  assert.equal(composed.verdict, SOURCE_PROVEN_VERDICT);
  assert.equal(composed.submitRequiresUserWord, true);
  const withReceipt = validatePreDraftGateWithReceipt(sourceProven, cleanLedger, null);
  assert.equal(withReceipt.ok, false);
  assert.equal(withReceipt.confirmed, false);
  assert.match(withReceipt.errors.join(' '), /not a confirmed claim/);
});
