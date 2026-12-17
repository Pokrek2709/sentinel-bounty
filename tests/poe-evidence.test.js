'use strict';

// POE level + verbatim quote + retest (round 310): cumulative
// level requirements fail closed, quotes checked mechanically
// against source text, latest retest can retire a claim.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  checkVerbatimQuote,
  validatePoeClaim,
  recordRetest,
} = require('../src/analysis/poe-evidence');

const SOURCE = 'function withdraw() external {\n  balances[msg.sender] = 0;\n  msg.sender.call{value: amount}("");\n}';
const QUOTE = 'balances[msg.sender] = 0;';

function receiptFor(claimId) {
  const content = Buffer.from('lab evidence', 'utf8');
  return {
    claimId,
    observations: [{
      observationId: 'obs-1', path: 'evidence.txt',
      sha256: crypto.createHash('sha256').update(content).digest('hex'),
      bytes: content.length,
    }],
  };
}
const receiptOptions = { readFile: () => Buffer.from('lab evidence', 'utf8') };

function claimAt(level, extra = {}) {
  return {
    claimId: 'lab-claim',
    statement: 'withdraw zeroes balance before call',
    level,
    quotes: [{ quote: QUOTE, sourcePin: 'Vault.sol:2' }],
    receipt: receiptFor('lab-claim'),
    falsifierVerdict: 'survived',
    fieldPin: 'lab deployment pin',
    ...extra,
  };
}
const opts = { sourceTexts: { 'Vault.sol:2': SOURCE }, receiptOptions };

test('poe: verbatim quote exact, whitespace-normalized only when declared', () => {
  assert.equal(checkVerbatimQuote({ quote: QUOTE, sourceText: SOURCE }).ok, true);
  const spaced = 'balances[msg.sender]  =\n 0;';
  assert.equal(checkVerbatimQuote({ quote: spaced, sourceText: SOURCE }).ok, false);
  const normalized = checkVerbatimQuote({
    quote: spaced, sourceText: SOURCE, whitespaceNormalized: true,
  });
  assert.equal(normalized.ok, true);
  assert.equal(normalized.mode, 'whitespace-normalized');
});

test('poe: paraphrase and ellipsis quotes fail mechanically', () => {
  assert.equal(checkVerbatimQuote({
    quote: 'balance is zeroed', sourceText: SOURCE,
  }).ok, false);
  const ellipsis = checkVerbatimQuote({
    quote: 'balances[...] = 0;', sourceText: SOURCE,
  });
  assert.equal(ellipsis.ok, false);
  assert.match(ellipsis.error, /ellipsis/);
  assert.equal(checkVerbatimQuote({ quote: QUOTE }).ok, false);
});

test('poe: level ladder cumulative — asserted needs nothing, observed needs quote', () => {
  assert.equal(validatePoeClaim(
    { claimId: 'c', statement: 's', level: 'asserted' }).ok, true);
  const noQuote = validatePoeClaim(
    { claimId: 'c', statement: 's', level: 'observed' }, opts);
  assert.equal(noQuote.ok, false);
  assert.match(noQuote.errors.join(' '), /verbatim quote/);
  const observed = validatePoeClaim(claimAt('observed'), opts);
  assert.equal(observed.ok, true);
  assert.equal(observed.confirmed, false);
});

test('poe: lab-reproduced needs valid receipt with matching claimId', () => {
  const good = validatePoeClaim(claimAt('lab-reproduced'), opts);
  assert.equal(good.ok, true);
  assert.equal(good.confirmed, true);
  const mismatched = validatePoeClaim(
    claimAt('lab-reproduced', { receipt: receiptFor('other-claim') }), opts);
  assert.equal(mismatched.ok, false);
  assert.match(mismatched.errors.join(' '), /does not match/);
  const missing = validatePoeClaim(
    claimAt('lab-reproduced', { receipt: null }), opts);
  assert.equal(missing.ok, false);
});

test('poe: effect-proven needs falsifier survived, field needs pin', () => {
  assert.equal(validatePoeClaim(claimAt('lab-effect-proven'), opts).confirmed, true);
  const falsified = validatePoeClaim(
    claimAt('lab-effect-proven', { falsifierVerdict: 'falsified' }), opts);
  assert.equal(falsified.ok, false);
  const noPin = validatePoeClaim(
    claimAt('field-confirmed', { fieldPin: null }), opts);
  assert.equal(noPin.ok, false);
  assert.match(noPin.errors.join(' '), /fieldPin/);
});

test('poe: quote not in pinned source fails at observed and above', () => {
  const bad = claimAt('observed', {
    quotes: [{ quote: 'owner can drain everything', sourcePin: 'Vault.sol:2' }],
  });
  const verdict = validatePoeClaim(bad, opts);
  assert.equal(verdict.ok, false);
  assert.match(verdict.errors.join(' '), /does not appear verbatim/);
});

test('poe: retest fixed/cannot-confirm retires, still-reproducible restores', () => {
  let claim = claimAt('lab-effect-proven');
  claim = recordRetest(claim, {
    status: 'fixed', evidencePin: 'retest lab 2026-12-17',
    at: '2026-12-17', by: 'operator',
  });
  let verdict = validatePoeClaim(claim, opts);
  assert.equal(verdict.ok, true);
  assert.equal(verdict.retired, true);
  assert.equal(verdict.confirmed, false);
  claim = recordRetest(claim, {
    status: 'still-reproducible', evidencePin: 'regression lab',
    at: '2026-12-18', by: 'operator',
  });
  assert.equal(claim.retests[1].regression, true);
  verdict = validatePoeClaim(claim, opts);
  assert.equal(verdict.confirmed, true);
  claim = recordRetest(claim, {
    status: 'cannot-confirm', evidencePin: 'lab env gone',
    at: '2026-12-19', by: 'operator',
  });
  assert.equal(validatePoeClaim(claim, opts).confirmed, false);
});

test('poe: retest without evidence or out of order fails closed', () => {
  const claim = claimAt('observed');
  assert.throws(() => recordRetest(claim, {
    status: 'fixed', at: '2026-12-17', by: 'operator',
  }), /evidencePin/);
  const dated = recordRetest(claim, {
    status: 'fixed', evidencePin: 'pin', at: '2026-12-17', by: 'operator',
  });
  assert.throws(() => recordRetest(dated, {
    status: 'fixed', evidencePin: 'pin', at: '2026-12-16', by: 'operator',
  }), /append-only/);
  assert.equal(claim.retests, undefined);
});

test('poe CLI: valid observed claim exits 0, paraphrase exits 1', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'poe-'));
  const file = path.join(dir, 'record.json');
  const cli = path.join(__dirname, '..', 'scripts', 'poe-evidence.cjs');
  fs.writeFileSync(file, JSON.stringify({
    claim: claimAt('observed'),
    sourceTexts: { 'Vault.sol:2': SOURCE },
  }));
  const { stdout } = await execFileAsync(process.execPath, [cli, '--input', file]);
  assert.equal(JSON.parse(stdout).ok, true);
  fs.writeFileSync(file, JSON.stringify({
    claim: claimAt('observed', {
      quotes: [{ quote: 'paraphrased line', sourcePin: 'Vault.sol:2' }],
    }),
    sourceTexts: { 'Vault.sol:2': SOURCE },
  }));
  await assert.rejects(
    execFileAsync(process.execPath, [cli, '--input', file]),
    (err) => err.code === 1,
  );
});
