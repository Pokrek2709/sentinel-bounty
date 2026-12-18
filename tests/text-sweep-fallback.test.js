'use strict';

// Jalur sweep-teks cadangan ter-pin (round 321): pin + sha256 per
// file, klasifikasi sweep-penuh/sweep-teks/0-invokasi weakest-
// link, hash mismatch fail-closed = unreachable, 0-invokasi
// jujur tidak pernah jadi klaim bersih.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  pinFile,
  sha256Hex,
  classifySweep,
  runTextSweep,
  deriveSweepCoverageCells,
  renderSweepMarkdown,
} = require('../src/analysis/text-sweep-fallback');
const { ALTERNATIVE_SOURCE_ORDER, buildCoverageMatrix } = require('../src/analysis/coverage-matrix');

const VAULT = 'contract Vault { function withdraw() external {} }\n';
const TOKEN = 'contract Token { function mint() external {} }\n';

function base(files) {
  return {
    target: 'lab-vault',
    pin: { source: 'github.com/example/lab', ref: 'abc1234', recordedAt: '2026-12-18' },
    files,
  };
}
function pinned(pathName, content, extra = {}) {
  return { path: pathName, sha256: sha256Hex(content), content, ...extra };
}

test('text-sweep: pinFile hashes exact bytes (known sha256 vector)', () => {
  const pin = pinFile('a.txt', 'abc');
  assert.equal(
    pin.sha256,
    'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(pin.bytes, 3);
  assert.throws(() => pinFile('a.txt'), /needs content/);
  assert.throws(() => pinFile('', 'abc'), /non-empty path/);
});

test('text-sweep: hash match + invocations -> sweep-penuh, coverage claimable', () => {
  const r = classifySweep(base([
    pinned('Vault.sol', VAULT, { detectorInvocations: 63 }),
    pinned('Token.sol', TOKEN, { detectorInvocations: 63 }),
  ]));
  assert.equal(r.classification, 'sweep-penuh');
  assert.equal(r.counts['sweep-penuh'], 2);
  assert.equal(r.totalInvocations, 126);
  assert.equal(r.canClaimCoverage, true);
  assert.equal(r.canClaimHonestlyEmpty, true);
});

test('text-sweep: hash match + text review, 0 invocations -> sweep-teks', () => {
  const r = classifySweep(base([
    pinned('Vault.sol', VAULT, { textReviewed: true }),
  ]));
  assert.equal(r.classification, 'sweep-teks');
  assert.equal(r.totalInvocations, 0);
  assert.equal(r.canClaimCoverage, true);
  // Honestly-empty only at text strength; the label travels.
  assert.equal(r.canClaimHonestlyEmpty, true);
  assert.match(renderSweepMarkdown(r), /sweep-teks.*strength only/);
});

test('text-sweep: verified bytes, no sweep no review -> 0-invokasi jujur', () => {
  const r = classifySweep(base([pinned('Vault.sol', VAULT)]));
  assert.equal(r.classification, '0-invokasi');
  assert.equal(r.counts['0-invokasi'], 1);
  assert.equal(r.canClaimCoverage, false);
  assert.equal(r.canClaimHonestlyEmpty, false);
  assert.match(r.files[0].reason, /neither detector-swept nor text-reviewed/);
});

test('text-sweep: hash mismatch fail-closed unreachable, claimed work uncredited', () => {
  const r = classifySweep(base([
    // Pin taken at abc1234, bytes obtained differ (re-fetch drift).
    {
      path: 'Vault.sol', sha256: sha256Hex(VAULT),
      content: `${VAULT}// tampered\n`,
      detectorInvocations: 63, textReviewed: true, findings: 0,
    },
    pinned('Token.sol', TOKEN, { detectorInvocations: 63 }),
  ]));
  assert.equal(r.files[0].status, 'unreachable');
  assert.match(r.files[0].reason, /sha256 mismatch.*fail-closed/);
  assert.equal(r.classification, '0-invokasi');
  assert.equal(r.canClaimCoverage, false);
  // Only the verified file's invocations are credited.
  assert.equal(r.totalInvocations, 63);
});

test('text-sweep: bytes never obtained -> unreachable, overall 0-invokasi', () => {
  const r = classifySweep(base([
    { path: 'Vault.sol', sha256: sha256Hex(VAULT), textReviewed: true },
  ]));
  assert.equal(r.files[0].status, 'unreachable');
  assert.match(r.files[0].reason, /bytes never obtained/);
  assert.equal(r.classification, '0-invokasi');
  assert.equal(r.canClaimHonestlyEmpty, false);
});

test('text-sweep: mixed full + text classifies sweep-teks, never upgraded', () => {
  const r = classifySweep(base([
    pinned('Vault.sol', VAULT, { detectorInvocations: 63 }),
    pinned('Token.sol', TOKEN, { textReviewed: true }),
  ]));
  assert.equal(r.classification, 'sweep-teks');
  assert.deepEqual(r.counts, {
    'sweep-penuh': 1, 'sweep-teks': 1, '0-invokasi': 0, unreachable: 0,
  });
  assert.equal(r.canClaimCoverage, true);
});

test('text-sweep: one unreviewed file drags text sweep to 0-invokasi', () => {
  const r = classifySweep(base([
    pinned('Vault.sol', VAULT, { textReviewed: true }),
    pinned('Token.sol', TOKEN),
  ]));
  assert.equal(r.classification, '0-invokasi');
  assert.equal(r.canClaimCoverage, false);
  // Partial progress stays visible in counts, label stays honest.
  assert.equal(r.counts['sweep-teks'], 1);
});

test('text-sweep: unpinned/duplicate/empty/unanchored input throws', () => {
  assert.throws(() => classifySweep(base([
    { path: 'Vault.sol', content: VAULT, textReviewed: true },
  ])), /pinned sha256/);
  assert.throws(() => classifySweep(base([
    pinned('Vault.sol', VAULT), pinned('Vault.sol', VAULT),
  ])), /duplicate pinned file/);
  assert.throws(() => classifySweep(base([])), /non-empty array/);
  const noPin = base([pinned('Vault.sol', VAULT)]);
  delete noPin.pin;
  assert.throws(() => classifySweep(noPin), /pin\.source/);
  assert.throws(() => classifySweep(base([
    pinned('Vault.sol', VAULT, { detectorInvocations: -1 }),
  ])), /non-negative integer/);
});

test('text-sweep: actualSha256 alone verifies without carrying content', () => {
  const r = classifySweep(base([
    {
      path: 'Vault.sol', sha256: sha256Hex(VAULT),
      actualSha256: sha256Hex(VAULT), textReviewed: true,
    },
  ]));
  assert.equal(r.classification, 'sweep-teks');
  assert.equal(r.files[0].content, undefined);
});

test('text-sweep: runTextSweep hits only on hash-verified files, with lines', () => {
  const r = runTextSweep(base([
    pinned('Vault.sol', VAULT),
    {
      path: 'Token.sol', sha256: sha256Hex(TOKEN),
      content: 'contract Token { function mint() external { /* changed */ } }\n',
    },
  ]), [{ id: 'external-fn', pattern: 'function \\w+\\(\\) external' }]);
  // Vault verified + searched; Token mismatched -> unreachable,
  // its would-be hit is neither returned nor counted.
  assert.equal(r.files[0].status, 'sweep-teks');
  assert.deepEqual(r.files[0].hits.map((h) => [h.pattern, h.line]),
    [['external-fn', 1]]);
  assert.equal(r.files[1].status, 'unreachable');
  assert.deepEqual(r.files[1].hits, []);
  assert.equal(r.totalFindings, 1);
  assert.equal(r.classification, '0-invokasi');
});

test('text-sweep: pattern hits block honestly-empty; bad pattern throws', () => {
  const r = runTextSweep(base([pinned('Vault.sol', VAULT)]),
    [{ id: 'withdraw', pattern: 'withdraw' }]);
  assert.equal(r.classification, 'sweep-teks');
  assert.equal(r.totalFindings, 1);
  assert.equal(r.canClaimHonestlyEmpty, false);
  assert.throws(() => runTextSweep(base([pinned('Vault.sol', VAULT)]),
    [{ id: 'bad', pattern: '(' }]), /invalid regex/);
  assert.throws(() => runTextSweep(base([pinned('Vault.sol', VAULT)]), []),
    /non-empty array/);
});

test('text-sweep: coverage cells keep text vs detector method distinct (r308)', () => {
  const r = classifySweep(base([
    pinned('Vault.sol', VAULT, { detectorInvocations: 63 }),
    pinned('Token.sol', TOKEN, { textReviewed: true }),
    { path: 'Ghost.sol', sha256: sha256Hex('ghost'), textReviewed: true },
    pinned('Idle.sol', 'contract Idle {}\n'),
  ]));
  const cells = deriveSweepCoverageCells(r, 'access-control');
  const byAsset = new Map(cells.map((c) => [c.asset, c]));
  assert.match(byAsset.get('Vault.sol').method, /^detector-sweep/);
  assert.match(byAsset.get('Token.sol').method, /^text-sweep-fallback/);
  // r326: sweep-unreachable without the mitigation record is
  // pending mitigation, not a coverage-unreachable cell.
  assert.equal(byAsset.get('Ghost.sol').status, 'pending');
  assert.match(byAsset.get('Ghost.sol').reason, /r326 mitigation record missing/);
  assert.equal(byAsset.get('Idle.sol').status, 'pending');
  // With cause + ordered attempt record it derives unreachable.
  const mitigated = classifySweep(base([{
    path: 'Ghost.sol', sha256: sha256Hex('ghost'),
    unreachableCause: 'source-not-public',
    alternativeSourceAttempts: ALTERNATIVE_SOURCE_ORDER.map((source) => ({
      source, outcome: 'not-found',
      evidence: `lab check ${source}`, attemptedAt: '2026-12-18',
    })),
  }]));
  assert.equal(deriveSweepCoverageCells(mitigated, 'access-control')[0].status,
    'unreachable');
  // The cells feed the r308 matrix unchanged.
  const matrix = buildCoverageMatrix({
    target: 'lab-vault',
    anchor: { source: 'github.com/example/lab @ abc1234', recordedAt: '2026-12-18' },
    assets: cells.map((c) => ({ id: c.asset })),
    domains: ['access-control'],
    cells,
  });
  assert.equal(matrix.denominator, 4);
  assert.equal(matrix.counts['tested-negative'], 2);
  assert.equal(matrix.canClaimHonestlyEmpty, false);
});

test('text-sweep CLI: contentFile pin verifies; mismatch/missing exit 1', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'text-sweep-'));
  const cli = path.join(__dirname, '..', 'scripts', 'text-sweep-fallback.cjs');
  fs.writeFileSync(path.join(dir, 'Vault.sol'), VAULT);
  const record = base([{
    path: 'Vault.sol', sha256: sha256Hex(VAULT),
    contentFile: 'Vault.sol', textReviewed: true,
  }]);
  const file = path.join(dir, 'record.json');
  fs.writeFileSync(file, JSON.stringify(record));
  const { stdout } = await execFileAsync(process.execPath, [cli, '--input', file]);
  assert.equal(JSON.parse(stdout).classification, 'sweep-teks');

  // Bytes on disk drift from the pin -> unreachable, exit 1.
  fs.writeFileSync(path.join(dir, 'Vault.sol'), `${VAULT}// drift\n`);
  await assert.rejects(
    execFileAsync(process.execPath, [cli, '--input', file]),
    (err) => err.code === 1
      && JSON.parse(err.stdout).files[0].status === 'unreachable',
  );

  // contentFile missing -> bytes never obtained, exit 1.
  fs.rmSync(path.join(dir, 'Vault.sol'));
  await assert.rejects(
    execFileAsync(process.execPath, [cli, '--input', file]),
    (err) => err.code === 1
      && JSON.parse(err.stdout).classification === '0-invokasi',
  );

  // Usage error exits 2.
  await assert.rejects(
    execFileAsync(process.execPath, [cli]),
    (err) => err.code === 2,
  );
});
