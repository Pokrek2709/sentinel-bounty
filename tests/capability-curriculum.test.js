'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const {
  buildCapabilityCurriculum, CLASSES, scoreClass,
} = require('../src/analysis/capability-curriculum');
const fixture = require('./fixtures/capability-curriculum-r359.json');

const clone = (v) => JSON.parse(JSON.stringify(v));
const mixed = () => buildCapabilityCurriculum(
  clone(fixture.cases.mixedGaps.input));
const byClass = (r) => Object.fromEntries(
  r.classes.map((c) => [c.class, c]));

test('positive fixture cases build with expected verdicts', () => {
  for (const [name, c] of Object.entries(fixture.cases)) {
    if (!c.expectedVerdict) continue;
    const r = buildCapabilityCurriculum(clone(c.input));
    assert.equal(r.verdict, c.expectedVerdict, name);
    for (const [k, v] of Object.entries(c.expected)) {
      assert.equal(r.denominator[k], v, `${name}.${k}`);
    }
    assert.equal(r.denominator.privateDuplicates.status, 'unreachable');
    assert.equal(
      r.denominator.honestSettled
        + r.denominator.honestUnprovenOrUnreachable,
      r.denominator.honestTotal, `${name} honest split`);
    assert.deepEqual(r.findings, [], `${name} findings always empty`);
    assert.equal(r.finding, false, name);
    assert.equal(r.severity, null, name);
    assert.deepEqual(r.classes.map((x) => x.class), CLASSES, name);
  }
});

test('negative fixture cases all fail closed', () => {
  let negatives = 0;
  for (const [name, c] of Object.entries(fixture.cases)) {
    if (!c.expectError) continue;
    negatives += 1;
    assert.throws(
      () => buildCapabilityCurriculum(clone(c.input)),
      (err) => err.message.includes(c.expectError),
      name);
  }
  assert.equal(negatives, 10);
});

test('go and mobile gaps are measured as null score, not zero', () => {
  const c = byClass(mixed());
  for (const name of ['go', 'mobile']) {
    assert.equal(c[name].score, null, name);
    assert.equal(c[name].measured, false, name);
    assert.equal(c[name].effectiveLevel, 'unmeasured', name);
    assert.ok(c[name].gaps.length > 0, name);
    assert.ok(c[name].curriculum.length > 0, name);
    assert.equal(c[name].recall, null, name);
  }
  assert.deepEqual(mixed().denominator.unmeasured,
    ['api', 'mobile', 'go', 'npm']);
});

test('scores come only from fixture recall, FP, depth, breadth', () => {
  const c = byClass(mixed());
  assert.equal(c.web3.score, 94);
  assert.equal(c.rust.score, 91);
  assert.equal(c.web2.score, 76.3);
  assert.equal(c.extension.score, 70);
  assert.equal(scoreClass({
    positive: 0, negative: 0, recallCaught: 0, recallTotal: 0,
    falsePositives: 0, fpTotal: 0,
  }, 5), null);
});

test('effective level never exceeds fixture proof', () => {
  const c = byClass(mixed());
  assert.equal(c.api.effectiveLevel, 'hypothesis-only');
  assert.equal(c.npm.effectiveLevel, 'hypothesis-only');
  assert.equal(c.web3.effectiveLevel, 'field-proven');
  assert.equal(c.rust.effectiveLevel, 'fixture-proven');
});

test('priority puts unmeasured classes before weak measured ones', () => {
  const r = mixed();
  assert.deepEqual(r.priority.map((p) => p.class),
    ['api', 'mobile', 'go', 'npm']);
  assert.deepEqual(r.priority.map((p) => p.rank), [1, 2, 3, 4]);
});

test('disclosed-pattern loop derives next step from status', () => {
  const r = mixed();
  const byId = Object.fromEntries(
    r.disclosedPatterns.map((p) => [p.id, p]));
  assert.equal(byId['pattern-sibling-guard'].nextStep,
    'add-positive-and-negative-fixture');
  assert.equal(byId['pattern-async-slot'].nextStep,
    'measure-recall-and-fp');
  assert.equal(byId['pattern-falsified-cache'].nextStep,
    'keep-as-negative-fixture');
  assert.deepEqual(r.patternLoop.awaitingFixture,
    ['pattern-sibling-guard']);
  assert.equal(r.patternLoop.byStatus['fixture-added'], 2);
});

test('ledger fixture claim must agree with class fixtures', () => {
  const input = clone(fixture.cases.mixedGaps.input);
  input.disclosedPatterns[0].status = 'fixture-added';
  input.disclosedPatterns[0].fixtureRef = 'mobile-fixture';
  assert.throws(() => buildCapabilityCurriculum(input),
    /zero positive fixtures/);
});

test('quarantined pattern needs a reason', () => {
  const input = clone(fixture.cases.mixedGaps.input);
  input.disclosedPatterns[0].status = 'quarantined';
  assert.throws(() => buildCapabilityCurriculum(input),
    /quarantineReason/);
});

test('secret-shaped material is refused without echoing it', () => {
  const input = clone(fixture.cases.secretShape.input);
  assert.throws(() => buildCapabilityCurriculum(input), (err) => {
    assert.ok(!err.message.includes('realmail'), err.message);
    return true;
  });
});

test('duplicate class and duplicate pattern id are refused', () => {
  const a = clone(fixture.cases.mixedGaps.input);
  a.classes.push(clone(a.classes[0]));
  assert.throws(() => buildCapabilityCurriculum(a), /duplicate class/);
  const b = clone(fixture.cases.mixedGaps.input);
  b.disclosedPatterns.push(clone(b.disclosedPatterns[0]));
  assert.throws(() => buildCapabilityCurriculum(b), /duplicate ids/);
});

test('CLI exit codes: gaps 1, complete 0, invalid 2', () => {
  const cli = path.join(__dirname, '..', 'scripts',
    'capability-curriculum.cjs');
  const fx = path.join(__dirname, 'fixtures',
    'capability-curriculum-r359.json');
  const run = (caseName) => {
    try {
      const out = execFileSync('node',
        [cli, '--input', fx, '--case', caseName],
        { encoding: 'utf8' });
      return { code: 0, out };
    } catch (err) {
      return { code: err.status, out: err.stdout || '' };
    }
  };
  assert.equal(run('complete').code, 0);
  const gaps = run('mixedGaps');
  assert.equal(gaps.code, 1);
  assert.equal(JSON.parse(gaps.out).verdict, 'gaps-open-unmeasured');
  assert.equal(run('payloadInLedger').code, 2);
});
