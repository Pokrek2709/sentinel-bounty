'use strict';

// Web2 lab validation (round 225): the checklist + round-224 gates
// run against the synthetic in-process lab (lab/web2-lab-app.js),
// scored against the corpus expected-verdict key
// (corpus/web2-hunting/labels.json). Purely local: no socket, no
// DNS, no outbound network, no real target imitated.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const { runHunt, EXPECTED_UNIT_IDS } = require('../lab/web2-lab-hunt');
const { FINDING_CLASSES } = require('../src/web2/hunting-kit');

const LABELS = JSON.parse(fs.readFileSync(
  path.resolve(__dirname, '..', 'corpus', 'web2-hunting', 'labels.json'),
  'utf8'));

test('lab hunt: recall per class against corpus key', async () => {
  const result = await runHunt();
  const findingClasses = [...new Set(
    LABELS.filter((l) => l['expected-verdict'] !== 'not-a-finding')
      .map((l) => l.class))];
  assert.deepEqual(findingClasses.sort(), [...FINDING_CLASSES].sort());
  assert.equal(result.recall.total, 10);
  assert.equal(result.recall.found, 10,
    `missed: ${result.recall.missed.join(', ')}`);
  for (const unit of result.units.filter((u) => FINDING_CLASSES.includes(u.id))) {
    assert.equal(unit.gateVerdict, 'reportable', `${unit.id}: ${unit.detail}`);
  }
});

test('lab hunt: negative controls and safe siblings killed by gate', async () => {
  const result = await runHunt();
  assert.deepEqual(result.falsePositives.negatives, []);
  assert.deepEqual(result.falsePositives.siblings, []);
  for (const id of ['negative-xss-encoded-reflection',
    'negative-rate-limit-lockout',
    'sibling-notes-idor',
    'sibling-profile-bio-xss']) {
    const unit = result.units.find((u) => u.id === id);
    assert.equal(unit.gateVerdict, 'kill', `${id}: ${unit.detail}`);
    assert.ok(unit.gateFailed.includes('impact-proven-beyond-possible'));
  }
});

test('lab hunt: scanner canary, second check, coverage ledger', async () => {
  const result = await runHunt();
  assert.equal(result.canaryDetected, true);
  assert.equal(result.secondCheckDone, true);
  assert.equal(result.scannerRun.status, 'verified');
  assert.equal(result.coverage.ok, true, result.coverage.errors.join('; '));
  assert.deepEqual(
    result.units.map((u) => u.id).sort(), [...EXPECTED_UNIT_IDS].sort());
});

test('lab hunt: redacted evidence carries no secret values', async () => {
  const result = await runHunt();
  assert.deepEqual(result.redactionLeaks, []);
  const all = result.transcripts.map((t) => t.text).join('\n');
  assert.doesNotMatch(all, /lab-session-\d|lab-access-token|lab-password/);
});

test('lab hunt: pre-submit checklist blocks lab findings', async () => {
  const result = await runHunt();
  assert.equal(result.preSubmit.ok, false);
  for (const item of ['scope-verified-live', 'severity-quotes-program-band',
    'duplicate-search-recorded', 'blackout-and-enroll-checked']) {
    assert.ok(result.preSubmit.failed.includes(item), item);
  }
  assert.ok(!result.preSubmit.failed.includes('evidence-pinned-and-redacted'));
});
