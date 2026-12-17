// Deep-dive chain digging (round 283): anomaly selection must
// pick the weird functions (not the noisy or the boring ones),
// and the chain verdict must discriminate intact from broken /
// unknown — a broken chain is never a candidate, even with a
// draft that would pass the round-237 pre-draft gate alone.
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { execFileSync } = require('node:child_process');
const {
  scoreAnomaly,
  selectAnomalies,
  validateChainDig,
  renderReachableSequence,
  renderChainDigTemplate,
  validateChainWithPreDraft,
} = require('../src/analysis/chain-dig');
const { validatePreDraftGate } = require('../src/analysis/pre-draft-gate');

const FIXTURE = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'chain-dig-cases-r283.json'), 'utf8',
));
const AUDIT_CASES = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'audit-duplicate-cases-r256.json'), 'utf8',
)).cases;
const completeDraft = fs.readFileSync(
  path.join(__dirname, 'fixtures', 'pre-draft-gate', 'complete-draft.md'), 'utf8',
);
const clone = (value) => JSON.parse(JSON.stringify(value));

test('anomaly selection: weird functions dig, boring and merely noisy ones do not', () => {
  const { selected, ranked } = selectAnomalies(FIXTURE.sweep);
  assert.deepEqual(selected.map((s) => s.name), ['settle', 'rotateRelayer']);
  assert.equal(selected[0].score, 94);
  assert.equal(selected[0].band, 'dig');
  assert.equal(selected[1].score, 59);
  const byName = Object.fromEntries(ranked.map((r) => [r.name, r]));
  // withdraw is the normal shape (strong guards, checked write,
  // checked transfer) despite 9 detector findings: skip.
  assert.equal(byName.withdraw.score, 32);
  assert.equal(byName.withdraw.band, 'skip');
  assert.equal(byName.name.band, 'skip');
  // mystery has the most detector findings and no checked
  // fields: fail-closed 0 with a ceiling of 100, never selected.
  assert.equal(byName.mystery.score, 0);
  assert.equal(byName.mystery.scoreCeiling, 100);
  assert.equal(byName.mystery.confidence, 0);
});

test('anomaly signals discriminate each oddness shape', () => {
  const base = {
    name: 'f', file: 'contracts/Vault.sol', line: 1, visibility: 'external',
    guards: [{ kind: 'access-control' }], stateWrites: [], externalCalls: [],
    movesFunds: false,
  };
  const guardPoints = (guards) => scoreAnomaly({ ...base, guards })
    .signals.find((s) => s.signal === 'guard').points;
  assert.equal(guardPoints([]), 30);
  assert.equal(guardPoints([{ kind: 'custom', unusual: true }]), 24);
  assert.equal(guardPoints([{ kind: 'input-validation' }]), 12);
  assert.equal(guardPoints([{ kind: 'access-control' }, { kind: 'reentrancy' }]), 4);

  const writePoints = (stateWrites) => scoreAnomaly({ ...base, stateWrites })
    .signals.find((s) => s.signal === 'stateWrite').points;
  assert.equal(writePoints([{ variable: 'credit', checked: false, valueBearing: true }]), 30);
  assert.equal(writePoints([{ variable: 'credit', checked: false }]), 26);
  assert.equal(writePoints([{ variable: 'credit', checked: null }]), 15);
  assert.equal(writePoints([{ variable: 'credit', checked: true }]), 4);
  assert.equal(writePoints([]), 0);

  const callPoints = (externalCalls) => scoreAnomaly({ ...base, externalCalls })
    .signals.find((s) => s.signal === 'externalCall').points;
  assert.equal(callPoints([{ kind: 'callback', inFundPath: true, checkedReturn: false }]), 30);
  assert.equal(callPoints([{ kind: 'transfer', inFundPath: true, checkedReturn: null }]), 22);
  assert.equal(callPoints([{ kind: 'transfer', inFundPath: true, checkedReturn: true }]), 14);
  assert.equal(callPoints([{ kind: 'oracle-read', inFundPath: false }]), 5);
  assert.equal(callPoints([]), 0);
});

test('unknown fields fail closed: 0 points, lower confidence, wider ceiling, band capped', () => {
  const partial = scoreAnomaly({
    name: 'half', file: 'contracts/Vault.sol', line: 9, visibility: 'external',
    guards: [], movesFunds: true,
  });
  assert.equal(partial.score, 40);
  assert.equal(partial.confidence, 0.4);
  assert.equal(partial.scoreCeiling, 100);
  assert.equal(partial.band, 'watch');
  const checkedNone = scoreAnomaly({
    name: 'clean', file: 'contracts/Vault.sol', line: 9, visibility: 'external',
    guards: [{ kind: 'access-control' }], stateWrites: [], externalCalls: [],
    movesFunds: false,
  });
  assert.equal(checkedNone.confidence, 1);
  assert.equal(checkedNone.scoreCeiling, checkedNone.score);
});

test('selection caps at three, honors limit/minScore, and can honestly select none', () => {
  const weird = (i) => ({
    name: `weird${i}`, file: 'contracts/Vault.sol', line: i, visibility: 'external',
    guards: [], stateWrites: [{ variable: 'x', checked: false }],
    externalCalls: [], movesFunds: true,
  });
  const five = [1, 2, 3, 4, 5].map(weird);
  assert.equal(selectAnomalies(five).selected.length, 3);
  assert.equal(selectAnomalies(five, { limit: 1 }).selected.length, 1);
  assert.throws(() => selectAnomalies(five, { limit: 4 }), /limit must be an integer 1-3/);
  assert.throws(() => selectAnomalies(five, { limit: 0 }), /limit/);
  const none = selectAnomalies(FIXTURE.sweep, { minScore: 95 });
  assert.deepEqual(none.selected, []);
  assert.match(none.note, /do not force a dig/);
  assert.deepEqual(selectAnomalies([]).selected, []);
});

test('selection is deterministic on ties and invalid input throws', () => {
  const a = {
    name: 'bFn', file: 'contracts/B.sol', line: 5, visibility: 'external',
    guards: [], stateWrites: [], externalCalls: [], movesFunds: false,
  };
  const b = { ...a, name: 'aFn', file: 'contracts/A.sol' };
  assert.deepEqual(
    selectAnomalies([a, b]).ranked.map((r) => r.name),
    selectAnomalies([b, a]).ranked.map((r) => r.name),
  );
  assert.throws(() => scoreAnomaly({ ...a, bogus: 1 }), /unknown field 'bogus'/);
  assert.throws(() => scoreAnomaly({ ...a, guards: [{ kind: 'magic' }] }), /guards\[0\]\.kind/);
  assert.throws(() => scoreAnomaly({ ...a, line: 0 }), /line/);
  assert.throws(() => selectAnomalies('nope'), /array/);
});

test('intact chain: candidate-eligible, renders a gate-compatible reachable sequence', () => {
  const result = validateChainDig(FIXTURE.intactChain);
  assert.equal(result.verdict, 'chain-intact');
  assert.equal(result.ok, true);
  assert.equal(result.candidateEligible, true);
  assert.deepEqual(result.errors, []);
  assert.deepEqual(result.breakReasons, []);

  const section = renderReachableSequence(FIXTURE.intactChain);
  assert.match(section, /## Reachable sequence/);
  assert.match(section, /Precondition \/ initial state:/);
  // Splice the rendered section into an otherwise complete
  // draft: the pre-draft gate must accept its pins/steps.
  const draft = completeDraft.replace(
    /## Reachable sequence[\s\S]*?(?=\n## References)/,
    section.trim(),
  );
  const gate = validatePreDraftGate(draft, AUDIT_CASES.clean);
  assert.deepEqual(gate.errors, []);
  assert.equal(gate.ok, true);
});

test('broken chain (r234 shape): forced step + proven break point, never a candidate', () => {
  const result = validateChainDig(FIXTURE.brokenChain);
  assert.equal(result.verdict, 'chain-broken');
  assert.equal(result.ok, false);
  assert.equal(result.candidateEligible, false);
  assert.match(result.breakReasons.join(' '), /unreachable\/forced/);
  assert.match(result.breakReasons.join(' '), /break point proven broken/);
  assert.throws(() => renderReachableSequence(FIXTURE.brokenChain), /refusing to render/);
});

test('broken chain blocks the pre-draft gate even when the draft alone would pass', () => {
  // The complete draft + clean ledger pass the gate by themselves.
  assert.equal(validatePreDraftGate(completeDraft, AUDIT_CASES.clean).ok, true);
  const blocked = validateChainWithPreDraft(
    FIXTURE.brokenChain, completeDraft, AUDIT_CASES.clean,
  );
  assert.equal(blocked.ok, false);
  assert.equal(blocked.verdict, 'chain-broken');
  assert.equal(blocked.candidateEligible, false);
  assert.equal(blocked.preDraftGate, null);
  assert.match(blocked.errors.join(' '), /not a candidate/);
});

test('privileged-only caller with unmovable state is broken, not unknown', () => {
  const result = validateChainWithPreDraft(
    FIXTURE.privilegedChain, completeDraft, AUDIT_CASES.clean,
  );
  assert.equal(result.verdict, 'chain-broken');
  assert.match(result.chain.breakReasons.join(' '), /privileged-only/);
  assert.match(result.chain.breakReasons.join(' '), /no lever/);
  assert.equal(result.candidateEligible, false);
});

test('unknown chain: missing pins / unchecked reachability are not candidates either', () => {
  const unpinned = clone(FIXTURE.intactChain);
  unpinned.txSequence[1].evidence = null;
  unpinned.caller.reachableByUnprivileged = null;
  const result = validateChainWithPreDraft(unpinned, completeDraft, AUDIT_CASES.clean);
  assert.equal(result.verdict, 'chain-unknown');
  assert.equal(result.candidateEligible, false);
  assert.equal(result.preDraftGate, null);
  assert.match(result.errors.join(' '), /no evidence pin/);
  assert.match(result.errors.join(' '), /not checked/);
  assert.throws(() => renderReachableSequence(unpinned), /refusing to render/);

  const noBreakPoint = clone(FIXTURE.intactChain);
  noBreakPoint.breakPoints = [];
  assert.equal(validateChainDig(noBreakPoint).verdict, 'chain-unknown');
  const unknownBreak = clone(FIXTURE.intactChain);
  unknownBreak.breakPoints[0].status = 'unknown';
  assert.equal(validateChainDig(unknownBreak).verdict, 'chain-unknown');
  assert.equal(validateChainDig({}).verdict, 'chain-unknown');
  assert.throws(() => validateChainDig(null), /chain record/);
  assert.throws(
    () => validateChainDig({ ...clone(FIXTURE.intactChain), bogus: 1 }),
    /unknown field 'bogus'/,
  );
});

test('intact chain passes TO the gate; gate failure is pre-draft-incomplete, not ok', () => {
  const passed = validateChainWithPreDraft(
    FIXTURE.intactChain, completeDraft, AUDIT_CASES.clean,
  );
  assert.equal(passed.ok, true);
  assert.equal(passed.verdict, 'candidate');
  assert.equal(passed.candidateEligible, true);

  const noLedger = validateChainWithPreDraft(FIXTURE.intactChain, completeDraft);
  assert.equal(noLedger.ok, false);
  assert.equal(noLedger.verdict, 'pre-draft-incomplete');
  assert.equal(noLedger.candidateEligible, true);
  assert.match(noLedger.errors.join(' '), /duplicate ledger/);
});

test('dig template asks caller/state/sequence/break-point and itself fails the gate', () => {
  const { selected } = selectAnomalies(FIXTURE.sweep, { limit: 1 });
  const template = renderChainDigTemplate(selected[0]);
  assert.match(template, /Chain dig: settle \(contracts\/Vault\.sol:210\)/);
  assert.match(template, /Caller \(pemanggil\)/);
  assert.match(template, /Manipulable state/);
  assert.match(template, /Break point \(titik putus\)/);
  assert.match(template, /NOT a candidate/);
  const gate = validatePreDraftGate(template, AUDIT_CASES.clean);
  assert.equal(gate.ok, false);
  assert.equal(gate.verdict, 'needs-evidence');
});

test('CLI: select, dig-template, chain verdicts, and exit codes', () => {
  const cli = path.join(__dirname, '..', 'scripts', 'chain-dig.cjs');
  const fixture = path.join(__dirname, 'fixtures', 'chain-dig-cases-r283.json');
  const selected = JSON.parse(execFileSync(
    process.execPath, [cli, '--input', fixture], { encoding: 'utf8' },
  ));
  assert.deepEqual(selected.selected.map((s) => s.name), ['settle', 'rotateRelayer']);

  const template = execFileSync(
    process.execPath, [cli, '--input', fixture, '--limit', '1', '--dig-template'],
    { encoding: 'utf8' },
  );
  assert.match(template, /Chain dig: settle/);

  const intact = JSON.parse(execFileSync(
    process.execPath, [cli, '--chain', fixture, '--case', 'intactChain'],
    { encoding: 'utf8' },
  ));
  assert.equal(intact.verdict, 'chain-intact');

  let brokenStatus = 0;
  let brokenOut = '';
  try {
    execFileSync(process.execPath, [cli, '--chain', fixture, '--case', 'brokenChain'], { encoding: 'utf8' });
  } catch (error) {
    brokenStatus = error.status;
    brokenOut = error.stdout;
  }
  assert.equal(brokenStatus, 1);
  assert.equal(JSON.parse(brokenOut).verdict, 'chain-broken');

  let usageStatus = 0;
  try {
    execFileSync(process.execPath, [cli, '--limit', '9', '--input', fixture], { encoding: 'utf8' });
  } catch (error) {
    usageStatus = error.status;
  }
  assert.equal(usageStatus, 2);
});
