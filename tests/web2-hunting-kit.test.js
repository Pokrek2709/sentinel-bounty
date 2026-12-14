'use strict';

// Web2 hunting kit (round 220): offline helpers only — evidence
// redaction, pre-submit checklist validation, corpus-label
// validation, and integrity of the synthetic Web2 hunting corpus.
// No network, no target interaction.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const {
  FINDING_CLASSES,
  CHECKLIST_ITEMS,
  redactEvidence,
  validateChecklist,
  validateCorpusLabel,
} = require('../src/web2/hunting-kit');

const CORPUS_DIR = path.resolve(__dirname, '..', 'corpus', 'web2-hunting');

test('redactEvidence strips secret headers and keeps the rest', () => {
  const input = [
    'GET /api/invoices/1002 HTTP/1.1',
    'Host: app.example.test',
    'Authorization: Bearer abc.def.ghi',
    'Cookie: session=xyz',
    'X-Api-Key: hunter2',
  ].join('\n');
  const out = redactEvidence(input);
  assert.match(out, /Authorization: \[REDACTED\]/);
  assert.match(out, /Cookie: \[REDACTED\]/);
  assert.match(out, /X-Api-Key: \[REDACTED\]/);
  assert.match(out, /Host: app\.example\.test/);
  assert.doesNotMatch(out, /hunter2|abc\.def|session=xyz/);
});

test('redactEvidence strips JSON and form secret fields', () => {
  const json = '{"username":"own-test","password":"p@ss","amount":"5.00"}';
  const outJson = redactEvidence(json);
  assert.match(outJson, /"password":"\[REDACTED\]"/);
  assert.match(outJson, /"amount":"5\.00"/);
  assert.doesNotMatch(outJson, /p@ss/);

  const form = 'POST /login\n\nusername=own-test&password=p@ss&next=/home';
  const outForm = redactEvidence(form);
  assert.match(outForm, /password=\[REDACTED\]/);
  assert.match(outForm, /next=\/home/);
  assert.doesNotMatch(outForm, /p@ss/);
});

test('redactEvidence strips JWT-shaped and long-hex secrets', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart';
  const hex = 'a'.repeat(64);
  const out = redactEvidence(`token seen: ${jwt} and key ${hex} end`);
  assert.doesNotMatch(out, /eyJhbGci/);
  assert.doesNotMatch(out, new RegExp(hex));
  assert.match(out, /token seen: \[REDACTED\] and key \[REDACTED\] end/);
});

test('redactEvidence rejects non-strings', () => {
  assert.throws(() => redactEvidence(null), TypeError);
  assert.throws(() => redactEvidence(42), TypeError);
});

test('validateChecklist passes only when every item is true', () => {
  const full = Object.fromEntries(CHECKLIST_ITEMS.map((i) => [i, true]));
  assert.deepEqual(validateChecklist(full), { ok: true, missing: [], failed: [] });

  const oneFalse = { ...full, 'duplicate-search-recorded': false };
  const result = validateChecklist(oneFalse);
  assert.equal(result.ok, false);
  assert.deepEqual(result.failed, ['duplicate-search-recorded']);
  assert.deepEqual(result.missing, []);

  const empty = validateChecklist({});
  assert.equal(empty.ok, false);
  assert.deepEqual(empty.missing, [...CHECKLIST_ITEMS]);
});

test('validateCorpusLabel enforces class, synthetic flag, provenance', () => {
  const good = {
    id: 'x-01',
    class: 'idor-access-control',
    file: 'fixtures/x-01.txt',
    flaw: 'shape',
    synthetic: true,
    'label-source': 'synthetic fixture',
  };
  assert.deepEqual(validateCorpusLabel(good), { ok: true, errors: [] });

  const badClass = validateCorpusLabel({ ...good, class: 'nope' });
  assert.equal(badClass.ok, false);

  const realNoProvenance = validateCorpusLabel({ ...good, synthetic: false });
  assert.equal(realNoProvenance.ok, false);
  assert.match(realNoProvenance.errors.join(' '), /provenance/);

  const escape = validateCorpusLabel({ ...good, file: '../labels.json' });
  assert.equal(escape.ok, false);

  const negative = validateCorpusLabel({
    ...good,
    'expected-verdict': 'not-a-finding',
  });
  assert.deepEqual(negative, { ok: true, errors: [] });

  const badVerdict = validateCorpusLabel({
    ...good,
    'expected-verdict': 'maybe',
  });
  assert.equal(badVerdict.ok, false);
  assert.match(badVerdict.errors.join(' '), /expected-verdict/);
});

test('synthetic Web2 hunting corpus is internally consistent', () => {
  const labels = JSON.parse(
    fs.readFileSync(path.join(CORPUS_DIR, 'labels.json'), 'utf8'),
  );
  assert.ok(labels.length >= 6, 'corpus holds at least six labels');
  const ids = new Set();
  for (const label of labels) {
    const { ok, errors } = validateCorpusLabel(label);
    assert.ok(ok, `${label.id}: ${errors.join('; ')}`);
    assert.equal(label.synthetic, true, `${label.id} must be labeled synthetic`);
    assert.ok(FINDING_CLASSES.includes(label.class), label.id);
    assert.ok(!ids.has(label.id), `duplicate id ${label.id}`);
    ids.add(label.id);
    const fixture = fs.readFileSync(path.join(CORPUS_DIR, label.file), 'utf8');
    assert.match(fixture, /SYNTHETIC FIXTURE/, label.id);
    assert.match(fixture, /example\.test/, label.id);
    if (label['expected-verdict'] === 'not-a-finding') {
      assert.match(fixture, /Expected verdict: not a finding/, label.id);
    } else if (label['expected-verdict'] === 'finding') {
      assert.match(fixture, /Expected verdict: confirmed finding/, label.id);
    }
  }
});

test('synthetic Web2 hunting corpus covers all ten finding classes', () => {
  const labels = JSON.parse(
    fs.readFileSync(path.join(CORPUS_DIR, 'labels.json'), 'utf8'),
  );
  const covered = new Set(
    labels
      .filter((label) => label['expected-verdict'] !== 'not-a-finding')
      .map((label) => label.class),
  );
  for (const findingClass of FINDING_CLASSES) {
    assert.ok(covered.has(findingClass), `no finding fixture for ${findingClass}`);
  }
  const negatives = labels.filter(
    (label) => label['expected-verdict'] === 'not-a-finding',
  );
  assert.ok(negatives.length >= 2, 'corpus holds negative fixtures');
});

// Round 224 adoptions: finding gate, scanner-run trust, coverage ledger.
const {
  FINDING_GATE_QUESTIONS,
  validateFindingGate,
  validateScannerRun,
  validateCoverageLedger,
} = require('../src/web2/hunting-kit');

test('validateFindingGate: all yes is reportable, any no kills', () => {
  const all = Object.fromEntries(FINDING_GATE_QUESTIONS.map((q) => [q, true]));
  assert.equal(validateFindingGate(all).verdict, 'reportable');
  const killed = { ...all, 'root-cause-in-scope': false };
  const out = validateFindingGate(killed);
  assert.equal(out.verdict, 'kill');
  assert.deepEqual(out.failed, ['root-cause-in-scope']);
  assert.equal(validateFindingGate({}).verdict, 'incomplete');
});

test('validateScannerRun: clean without canary is not-assessed', () => {
  const base = {
    tool: 'sentinel-detect', canaryPlanted: true, canaryDetected: true,
    suppressionsReviewed: true, secondCheckDone: true, findings: 0,
  };
  assert.equal(validateScannerRun(base).status, 'clean');
  assert.equal(
    validateScannerRun({ ...base, canaryDetected: false }).status,
    'not-assessed');
  assert.equal(
    validateScannerRun({ ...base, suppressionsReviewed: false }).status,
    'not-assessed');
  assert.equal(
    validateScannerRun({ ...base, findings: 3, secondCheckDone: false }).status,
    'unverified');
  assert.equal(validateScannerRun({ ...base, findings: 3 }).status, 'verified');
});

test('validateCoverageLedger: pending units block coverage claim', () => {
  const ok = validateCoverageLedger([
    { id: 'idor', state: 'checked-clean' },
    { id: 'ssrf', state: 'not-assessed', reason: 'no URL-fetch feature' },
  ]);
  assert.equal(ok.ok, true);
  const pending = validateCoverageLedger([{ id: 'xss', state: 'pending' }]);
  assert.equal(pending.ok, false);
  const noReason = validateCoverageLedger([{ id: 'xss', state: 'not-assessed' }]);
  assert.equal(noReason.ok, false);
});

test('redactEvidence: camelCase JSON fields and numeric secrets (r225 lab leak)', () => {
  const out = redactEvidence(
    '{"sessionId":"lab-session-1","accessToken":"tok-1","otp":731905,' +
    '"resetToken":"rt-1","amount":25,"seededRows":3}');
  assert.doesNotMatch(out, /lab-session-1|tok-1|731905|rt-1/);
  assert.match(out, /"amount":25/);
  assert.match(out, /"seededRows":3/);
});

test('redactEvidence: secret-shaped headers and form fields by segment', () => {
  const out = redactEvidence([
    'X-Session-Id: abc123',
    'X-Api-Key: hunter2',
    'Host: lab.invalid',
    'sessionId=abc123&amount=5',
  ].join('\n'));
  assert.doesNotMatch(out, /abc123|hunter2/);
  assert.match(out, /Host: lab\.invalid/);
  assert.match(out, /amount=5/);
});

test('validateCoverageLedger: expected set blocks coverage by omission (r225)', () => {
  const partial = validateCoverageLedger(
    [{ id: 'xss', state: 'checked-clean' }],
    ['xss', 'ssrf', 'idor-access-control']);
  assert.equal(partial.ok, false);
  assert.match(partial.errors.join(';'), /missing expected unit: ssrf/);
  const padded = validateCoverageLedger(
    [{ id: 'xss', state: 'checked-clean' },
     { id: 'made-up', state: 'checked-clean' }],
    ['xss']);
  assert.equal(padded.ok, false);
  assert.match(padded.errors.join(';'), /unexpected unit: made-up/);
  const full = validateCoverageLedger(
    [{ id: 'xss', state: 'checked-clean' }], ['xss']);
  assert.equal(full.ok, true);
});

test('redactEvidence: URL userinfo password in connection strings (r225)', () => {
  const out = redactEvidence(
    'db: postgres://lab-user:lab-password@lab-db.internal:5432/lab');
  assert.doesNotMatch(out, /lab-password/);
  assert.match(out, /postgres:\/\/lab-user:\[REDACTED\]@lab-db\.internal/);
});
