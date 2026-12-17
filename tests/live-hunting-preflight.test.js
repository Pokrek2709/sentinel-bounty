'use strict';
// Round 288: live-hunting pre-flight gate. Explicit written rules
// (Hookdeck/Ticko/MAXXING-shaped fixtures) pass; grey postures
// (Maxy-API-shaped: safe harbor + automated/AI unstated;
// Bullpen-shaped: production, automated unstated, KYC tier unmet)
// are rejected with per-gate reasons. Unwritten = unknown =
// rejected, never passed.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const test = require('node:test');

const {
  RULE_DIMENSIONS,
  evaluateLiveHuntingPreflight,
} = require('../src/analysis/live-hunting-preflight.js');

const FIXTURE = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'live-preflight-cases-r288.json'), 'utf8'));
const NOW = FIXTURE.now;
const clone = (v) => JSON.parse(JSON.stringify(v));
const gate = (r, name) => r.gates.find((g) => g.gate === name);

test('explicit complete rules pass: hookdeck/ticko/maxxing-shaped fixtures go', () => {
  for (const name of ['hookdeck-like', 'ticko-like', 'maxxing-like']) {
    const r = evaluateLiveHuntingPreflight(clone(FIXTURE.cases[name]), NOW);
    assert.equal(r.decision, 'go', name);
    assert.equal(r.huntingAllowed, true, name);
    assert.ok(r.gates.every((g) => g.ok), `${name}: ${r.errors.join('; ')}`);
  }
});

test('maxy-api-shaped grey posture rejected: safe-harbor + automated-ai unknown', () => {
  const r = evaluateLiveHuntingPreflight(clone(FIXTURE.cases['maxy-api-like']), NOW);
  assert.equal(r.decision, 'no-go');
  assert.equal(r.huntingAllowed, false);
  const reasons = gate(r, 'verbatim-rules').reasons.join('\n');
  assert.match(reasons, /rules\.safe-harbor: unknown/);
  assert.match(reasons, /rules\.automated-ai: unknown/);
  assert.match(reasons, /silence is not permission/);
  // Everything else was in order: the rejection is the missing
  // written rules, not session mechanics.
  assert.equal(gate(r, 'enroll-own-accounts').ok, true);
  assert.equal(gate(r, 'sibling-ledger').ok, true);
  assert.equal(gate(r, 'stop-conditions').ok, true);
});

test('bullpen-shaped posture rejected: automated unknown + KYC tier unmet', () => {
  const r = evaluateLiveHuntingPreflight(clone(FIXTURE.cases['bullpen-like']), NOW);
  assert.equal(r.decision, 'no-go');
  assert.match(gate(r, 'verbatim-rules').reasons.join('\n'),
    /rules\.automated-ai: unknown/);
  const enroll = gate(r, 'enroll-own-accounts').reasons.join('\n');
  assert.match(enroll, /KYC tier 1 below the program's required tier 2/);
});

test('each single dimension unknown rejects, naming that dimension', () => {
  for (const dim of RULE_DIMENSIONS) {
    const record = clone(FIXTURE.cases['hookdeck-like']);
    record.rules[dim] = { state: 'unknown', readAt: NOW };
    const r = evaluateLiveHuntingPreflight(record, NOW);
    assert.equal(r.decision, 'no-go', dim);
    assert.match(gate(r, 'verbatim-rules').reasons.join('\n'),
      new RegExp(`rules\\.${dim}: unknown`), dim);
  }
});

test('a dimension absent from the record is unknown, not passed', () => {
  const record = clone(FIXTURE.cases['hookdeck-like']);
  delete record.rules['safe-harbor'];
  const r = evaluateLiveHuntingPreflight(record, NOW);
  assert.equal(r.decision, 'no-go');
  assert.match(gate(r, 'verbatim-rules').reasons.join('\n'),
    /rules\.safe-harbor: unknown — no written rule recorded/);
});

test('explicit claim without verbatim quote or source pin is rejected', () => {
  const noQuote = clone(FIXTURE.cases['hookdeck-like']);
  delete noQuote.rules['safe-harbor'].quote;
  assert.match(
    gate(evaluateLiveHuntingPreflight(noQuote, NOW), 'verbatim-rules')
      .reasons.join('\n'),
    /without a verbatim quote/);
  const noSource = clone(FIXTURE.cases['hookdeck-like']);
  delete noSource.rules['automated-ai'].source;
  const r = evaluateLiveHuntingPreflight(noSource, NOW);
  assert.equal(r.decision, 'no-go');
  assert.match(gate(r, 'verbatim-rules').reasons.join('\n'),
    /without a source pin/);
});

test('explicit prohibition of the planned method is no-go by the program words', () => {
  const record = clone(FIXTURE.cases['hookdeck-like']);
  record.rules['automated-ai'] = {
    state: 'explicit-prohibits-plan',
    quote: 'fixture wording: AI-assisted testing is prohibited',
    source: 'fixture program page, rules section',
    readAt: NOW,
  };
  const r = evaluateLiveHuntingPreflight(record, NOW);
  assert.equal(r.decision, 'no-go');
  assert.match(gate(r, 'verbatim-rules').reasons.join('\n'),
    /prohibits the planned method/);
});

test('stale verbatim read (>24h) rejects until re-read live', () => {
  const record = clone(FIXTURE.cases['hookdeck-like']);
  record.rules.scope.readAt = '2026-12-15T05:30:00.000Z';
  const r = evaluateLiveHuntingPreflight(record, NOW);
  assert.equal(r.decision, 'no-go');
  assert.match(gate(r, 'verbatim-rules').reasons.join('\n'), />24h ago/);
});

test('scanner/DoS or third-party plan rejected even if program allowed it', () => {
  for (const key of ['scanner', 'dos', 'loadTesting', 'thirdPartyData']) {
    const record = clone(FIXTURE.cases['hookdeck-like']);
    record.plannedMethod[key] = true;
    const r = evaluateLiveHuntingPreflight(record, NOW);
    assert.equal(r.decision, 'no-go', key);
    assert.match(gate(r, 'verbatim-rules').reasons.join('\n'),
      /outside our own rules/, key);
  }
});

test('enroll gate: unconfirmed, non-own, duplicate, unknown KYC tier all reject', () => {
  const one = clone(FIXTURE.cases['hookdeck-like']);
  one.enrollments = one.enrollments.slice(0, 1);
  assert.equal(evaluateLiveHuntingPreflight(one, NOW).decision, 'no-go');

  const notOwn = clone(FIXTURE.cases['hookdeck-like']);
  notOwn.enrollments[1].ownAccount = false;
  const rNotOwn = evaluateLiveHuntingPreflight(notOwn, NOW);
  assert.equal(rNotOwn.decision, 'no-go');
  assert.match(gate(rNotOwn, 'enroll-own-accounts').reasons.join('\n'),
    /not confirmed as an own account/);

  const dup = clone(FIXTURE.cases['hookdeck-like']);
  dup.enrollments[1].account = dup.enrollments[0].account;
  assert.match(
    gate(evaluateLiveHuntingPreflight(dup, NOW), 'enroll-own-accounts')
      .reasons.join('\n'), /must be distinct/);

  const kycUnknown = clone(FIXTURE.cases['bullpen-like']);
  for (const e of kycUnknown.enrollments) delete e.kycTier;
  assert.match(
    gate(evaluateLiveHuntingPreflight(kycUnknown, NOW), 'enroll-own-accounts')
      .reasons.join('\n'), /KYC tier unknown/);
});

test('rate budget must exist and stay within the stated limit', () => {
  const over = clone(FIXTURE.cases['hookdeck-like']);
  over.rateBudget.maxRequestsPerMinute = 600;
  const r = evaluateLiveHuntingPreflight(over, NOW);
  assert.equal(r.decision, 'no-go');
  assert.match(gate(r, 'rate-budget').reasons.join('\n'),
    /exceeds the program's stated limit 60\/min/);

  const manualOnly = clone(FIXTURE.cases['hookdeck-like']);
  manualOnly.rateBudget = { manualPace: true };
  assert.match(
    gate(evaluateLiveHuntingPreflight(manualOnly, NOW), 'rate-budget')
      .reasons.join('\n'), /write the numeric budget/);
});

test('stop conditions: missing trigger or missing stop action rejects', () => {
  const noTrigger = clone(FIXTURE.cases['hookdeck-like']);
  noTrigger.stopConditions = ['third-party-data', 'instability'];
  const r = evaluateLiveHuntingPreflight(noTrigger, NOW);
  assert.equal(r.decision, 'no-go');
  assert.match(gate(r, 'stop-conditions').reasons.join('\n'),
    /scope-ambiguity/);

  const noAction = clone(FIXTURE.cases['hookdeck-like']);
  delete noAction.stopAction;
  assert.match(
    gate(evaluateLiveHuntingPreflight(noAction, NOW), 'stop-conditions')
      .reasons.join('\n'), /stopAction missing/);
});

test('sibling ledger planned: omission, padding, seed-as-sibling reject', () => {
  const omitted = clone(FIXTURE.cases['hookdeck-like']);
  omitted.siblingLedger.entries = omitted.siblingLedger.entries.slice(0, 2);
  assert.match(
    gate(evaluateLiveHuntingPreflight(omitted, NOW), 'sibling-ledger')
      .reasons.join('\n'), /omission/);

  const padded = clone(FIXTURE.cases['hookdeck-like']);
  padded.siblingLedger.entries.push({ id: 'extra', relation: 'variant-class' });
  assert.match(
    gate(evaluateLiveHuntingPreflight(padded, NOW), 'sibling-ledger')
      .reasons.join('\n'), /padding/);

  const absent = clone(FIXTURE.cases['hookdeck-like']);
  delete absent.siblingLedger;
  const r = evaluateLiveHuntingPreflight(absent, NOW);
  assert.equal(r.decision, 'no-go');
  assert.match(gate(r, 'sibling-ledger').reasons.join('\n'),
    /siblingLedger missing/);
});

test('session gate folded in: blackout, kill switch, missing user word reject', () => {
  const blackout = clone(FIXTURE.cases['hookdeck-like']);
  blackout.blackoutWindows = [{
    start: '2026-12-17T00:00:00.000Z', end: '2026-12-18T00:00:00.000Z',
  }];
  const rB = evaluateLiveHuntingPreflight(blackout, NOW);
  assert.equal(rB.decision, 'no-go');
  assert.match(gate(rB, 'session-readiness').reasons.join('\n'), /blackout/);

  const noWord = clone(FIXTURE.cases['hookdeck-like']);
  noWord.userWord = false;
  assert.equal(evaluateLiveHuntingPreflight(noWord, NOW).decision, 'no-go');

  // The r239 booleans are derived from the verbatim record: a
  // record claiming safeHarborRecorded cannot override unknown.
  const ticked = clone(FIXTURE.cases['maxy-api-like']);
  ticked.safeHarborRecorded = true;
  ticked.automatedToolsRuleRecorded = true;
  assert.equal(evaluateLiveHuntingPreflight(ticked, NOW).decision, 'no-go');
});

test('CLI: go exits 0, no-go exits 1 with per-gate reasons', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'r288-'));
  const cli = path.join(__dirname, '..', 'scripts', 'live-hunting-preflight.cjs');
  const write = (name, record) => {
    const p = path.join(dir, name);
    fs.writeFileSync(p, JSON.stringify(record));
    return p;
  };
  const goOut = execFileSync('node',
    [cli, '--input', write('go.json', FIXTURE.cases['hookdeck-like']),
     '--now', NOW], { encoding: 'utf8' });
  assert.match(goOut, /decision: go/);
  assert.match(goOut, /\[PASS\] verbatim-rules/);

  let err = null;
  try {
    execFileSync('node',
      [cli, '--input', write('nogo.json', FIXTURE.cases['maxy-api-like']),
       '--now', NOW], { encoding: 'utf8' });
  } catch (e) { err = e; }
  assert.ok(err, 'no-go must exit nonzero');
  assert.equal(err.status, 1);
  assert.match(String(err.stdout), /decision: no-go/);
  assert.match(String(err.stdout), /rules\.safe-harbor: unknown/);
});
