'use strict';
// Round 290: risk-decision document generator. Explicit verbatim
// rules + pre-flight go recommend buka; grey (assessed unknown)
// rules recommend tetap-watchlist; a written prohibition
// recommends skip; missing data is unknown, fail-closed, never a
// manufactured recommendation. Retrospective Bullpen/WhiteBIT/
// Flexa records come only from dated recorded data (no target
// fetched/logged into/hunted) and all stay watchlist with the
// r288 verdict embedded as no-go.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const test = require('node:test');

const {
  generateRiskDecision,
  classifyDimension,
} = require('../src/analysis/risk-decision.js');

const FIXTURE = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'risk-decision-cases-r290.json'), 'utf8'));
const NOW = FIXTURE.now;
const clone = (v) => JSON.parse(JSON.stringify(v));
const run = (name) => generateRiskDecision(clone(FIXTURE.cases[name]), NOW);

test('explicit complete rules + preflight go recommend buka', () => {
  const r = run('explicit-complete');
  assert.equal(r.recommendation, 'buka');
  assert.equal(r.ok, true);
  assert.equal(r.preflight.decision, 'go');
  assert.deepEqual(r.grey, []);
  assert.deepEqual(r.blockers, []);
  assert.match(r.markdown, /Yang aturan tertulis izinkan \(verbatim\)/);
  assert.match(r.markdown, /fixture wording: automated-ai rule stated/);
  assert.match(r.markdown, /"Buka Explicit Fixture"/);
  assert.match(r.markdown, /"Tetap watchlist Explicit Fixture"/);
  assert.match(r.markdown, /"Skip Explicit Fixture"/);
  assert.match(r.markdown, /tidak mengotorisasi hunting/);
});

test('grey automated-ai unknown recommends tetap-watchlist, unlike explicit', () => {
  const explicit = run('explicit-complete');
  const grey = run('grey-automated-unknown');
  assert.equal(grey.recommendation, 'tetap-watchlist');
  assert.notEqual(grey.recommendation, explicit.recommendation);
  assert.equal(grey.dimensions['automated-ai'], 'unknown-assessed');
  assert.equal(grey.preflight.decision, 'no-go');
  assert.ok(grey.blockers.some((b) => /rules\.automated-ai/.test(b)));
  assert.match(grey.markdown, /keputusan risiko eksplisit pengguna/);
  assert.match(grey.markdown, /melawan verdict no-go r288/);
});

test('written prohibition of the planned method recommends skip', () => {
  const r = run('prohibits-plan');
  assert.equal(r.recommendation, 'skip');
  assert.equal(r.dimensions['automated-ai'],
    'explicit-verbatim-prohibits-plan');
  assert.match(r.markdown, /\*\*Skip\*\*/);
});

test('missing data is unknown, fail-closed, with every gap named', () => {
  const r = run('incomplete-data');
  assert.equal(r.recommendation, 'unknown');
  assert.equal(r.ok, false);
  assert.ok(r.missing.includes('rules.automated-ai'));
  assert.ok(r.missing.includes('consequences.kyc'));
  assert.equal(r.preflight.decision, 'not-run');
  assert.match(r.markdown, /Unknown \(fail-closed\)/);
  assert.match(r.markdown, /data kurang: rules\.automated-ai/);
  assert.match(r.markdown, /tetap watchlist sampai data/);
});

test('recorded summary is never upgraded to verbatim permission', () => {
  const rec = clone(FIXTURE.cases['explicit-complete']);
  for (const dim of Object.keys(rec.rules)) {
    rec.rules[dim].quoteKind = 'recorded-summary';
  }
  const r = generateRiskDecision(rec, NOW);
  assert.equal(r.recommendation, 'tetap-watchlist');
  assert.equal(r.dimensions.scope, 'explicit-recorded-compliant');
  assert.ok(r.grey.every((g) => /kutipan verbatim belum dipegang/.test(g)));
  assert.match(r.markdown, /Tidak ada kutipan verbatim yang dipegang/);
  // A claimed explicit rule without quote/pin is missing, not grey.
  assert.equal(classifyDimension({ state: 'explicit-compliant' }), 'missing');
  assert.equal(classifyDimension({ state: 'unknown' }), 'missing');
});

test('unknown consequence blocks buka; missing consequence is unknown', () => {
  const rec = clone(FIXTURE.cases['explicit-complete']);
  rec.consequences.kyc = {
    assessment: 'unknown', detail: 'KYC not stated', pin: 'fixture page',
  };
  const blocked = generateRiskDecision(rec, NOW);
  assert.equal(blocked.recommendation, 'tetap-watchlist');
  assert.ok(blocked.blockers.some((b) => /consequences\.kyc/.test(b)));

  const rec2 = clone(FIXTURE.cases['explicit-complete']);
  delete rec2.consequences.legal;
  const missing = generateRiskDecision(rec2, NOW);
  assert.equal(missing.recommendation, 'unknown');
  assert.ok(missing.missing.includes('consequences.legal'));
});

test('unmet opening condition and absent preflight each block buka', () => {
  const rec = clone(FIXTURE.cases['explicit-complete']);
  rec.openingConditions[0].status = 'unmet';
  const unmet = generateRiskDecision(rec, NOW);
  assert.equal(unmet.recommendation, 'tetap-watchlist');
  assert.ok(unmet.blockers.some((b) => /syarat membuka/.test(b)));

  const rec2 = clone(FIXTURE.cases['explicit-complete']);
  delete rec2.preflightRecord;
  const notRun = generateRiskDecision(rec2, NOW);
  assert.equal(notRun.recommendation, 'tetap-watchlist');
  assert.equal(notRun.preflight.decision, 'not-run');
  assert.match(notRun.markdown, /not-run/);
  assert.match(notRun.markdown, /tidak boleh diasumsikan/);
});

test('retrospective Bullpen/WhiteBIT/Flexa: tetap watchlist, dated, no-go', () => {
  const expected = {
    'bullpen-retrospective': ['Bullpen', '2026-12-14'],
    'whitebit-retrospective': ['WhiteBIT', '2026-12-15'],
    'flexa-retrospective': ['Flexa', '2026-12-16'],
  };
  for (const [name, [program, asOf]] of Object.entries(expected)) {
    const r = run(name);
    assert.equal(r.recommendation, 'tetap-watchlist', name);
    assert.deepEqual(r.missing, [], name);
    assert.equal(r.preflight.decision, 'no-go', name);
    assert.equal(r.dimensions['automated-ai'], 'unknown-assessed', name);
    assert.ok(!Object.values(r.dimensions)
      .some((d) => d.startsWith('explicit-verbatim-')), name);
    assert.match(r.markdown, new RegExp(`Data tercatat per: ${asOf}`), name);
    assert.match(r.markdown, /bukan bacaan live/, name);
    assert.match(r.markdown, /Tidak ada kutipan verbatim/, name);
    assert.match(r.markdown, new RegExp(`"Tetap watchlist ${program}"`), name);
    assert.match(r.markdown, /Web2 Sentinel terbukti di lapangan/, name);
  }
});

test('retrospective consequence profiles differ per program', () => {
  const bullpen = run('bullpen-retrospective');
  assert.equal(bullpen.consequences.kyc, 'possible'); // KYC mungkin tier tinggi
  assert.match(bullpen.markdown, /kanal|channel inconsistent/);
  const whitebit = run('whitebit-retrospective');
  assert.equal(whitebit.consequences['reward-forfeit'], 'stated');
  assert.equal(whitebit.consequences.kyc, 'unknown');
  assert.equal(whitebit.dimensions['safe-harbor'],
    'explicit-recorded-compliant');
  const flexa = run('flexa-retrospective');
  assert.equal(flexa.consequences.kyc, 'unknown');
  assert.match(flexa.markdown, /full Flexa discretion|diskresi|discretion/);
});

test('checked-in example documents match the generator output', () => {
  for (const program of ['bullpen', 'whitebit', 'flexa']) {
    const file = path.join(__dirname, '..', 'docs', 'examples',
      `risk-decision-${program}-r290.md`);
    const r = run(`${program}-retrospective`);
    assert.equal(fs.readFileSync(file, 'utf8'), r.markdown, program);
  }
});

test('invalid record is unknown, never throws, never recommends buka', () => {
  for (const bad of [null, undefined, 42, {}, { program: 'X' }]) {
    const r = generateRiskDecision(bad, NOW);
    assert.equal(r.recommendation, 'unknown');
    assert.equal(r.ok, false);
  }
  const badNow = generateRiskDecision(
    clone(FIXTURE.cases['explicit-complete']), 'not-a-date');
  assert.equal(badNow.recommendation, 'unknown');
});

test('stale recorded data states its age in the document', () => {
  const r = run('bullpen-retrospective');
  assert.match(r.markdown, /2026-12-14 \(3 hari sebelum dokumen ini dibuat\)/);
});

test('CLI exit codes: decisive 0, unknown 1, usage 2; --out writes doc', () => {
  const cli = path.join(__dirname, '..', 'scripts', 'risk-decision.cjs');
  const fixture = path.join(__dirname, 'fixtures',
    'risk-decision-cases-r290.json');
  const invoke = (args) => {
    try {
      const stdout = execFileSync(process.execPath, [cli, ...args],
        { encoding: 'utf8' });
      return { status: 0, stdout };
    } catch (err) {
      return { status: err.status, stdout: String(err.stdout || '') };
    }
  };
  const base = ['--input', fixture, '--now', NOW];
  assert.equal(invoke([...base, '--case', 'explicit-complete']).status, 0);
  assert.equal(invoke([...base, '--case', 'bullpen-retrospective']).status, 0);
  assert.equal(invoke([...base, '--case', 'incomplete-data']).status, 1);
  assert.equal(invoke([]).status, 2);
  assert.equal(invoke([...base, '--case', 'nope']).status, 2);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'risk-decision-'));
  const out = path.join(dir, 'doc.md');
  const written = invoke([...base, '--case', 'flexa-retrospective',
    '--out', out]);
  assert.equal(written.status, 0);
  assert.match(written.stdout, /recommendation: tetap-watchlist/);
  assert.match(fs.readFileSync(out, 'utf8'),
    /Dokumen keputusan risiko — Flexa/);
  fs.rmSync(dir, { recursive: true, force: true });
});
