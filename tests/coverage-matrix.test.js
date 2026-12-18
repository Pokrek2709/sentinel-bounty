'use strict';

// Coverage denominator ter-anchor (round 308): in-scope assets x
// problem domains, anchored by source pin + hash; negative
// results recorded as tested cells with evidence; gaps become
// r301 work orders; honestly-empty only over a full denominator.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);
const {
  ALTERNATIVE_SOURCE_ORDER,
  buildCoverageMatrix,
  verifyCoverageAnchor,
  deriveCoverageWorkOrders,
  deriveUnreachableMitigationWorkOrders,
  validateCoverageClaim,
  renderCoverageMarkdown,
} = require('../src/analysis/coverage-matrix');

// r326: a complete ordered alternative-source attempt record.
function attempts() {
  return ALTERNATIVE_SOURCE_ORDER.map((source) => ({
    source,
    outcome: source === 'explorer-verified-source' ? 'not-found' : 'not-applicable',
    evidence: `lab check ${source}: nothing public found`,
    attemptedAt: '2026-12-18',
  }));
}
function unreachableCell(asset, domain, reason, cause = 'source-not-public') {
  return {
    asset, domain, status: 'unreachable', reason,
    unreachableCause: cause, alternativeSourceAttempts: attempts(),
  };
}
const { validateWorkOrders } = require('../src/analysis/gap-work-order');

function base() {
  return {
    target: 'lab-vault',
    anchor: { source: 'docs/scope.md @ abc123', recordedAt: '2026-12-17' },
    assets: [
      { id: 'Vault.sol', surface: 'contracts' },
      { id: 'api', surface: 'api' },
      { id: 'legacy', inScope: false, exclusionReason: 'program page: out of scope' },
    ],
    domains: ['access-control', 'accounting', 'oracle'],
    cells: [
      {
        asset: 'Vault.sol', domain: 'access-control',
        status: 'tested-negative', evidence: 'sweep r308 #1', method: 'detector+manual',
      },
      {
        asset: 'Vault.sol', domain: 'accounting',
        status: 'tested-negative', evidence: 'forge lab 4/4', method: 'lab PoC attempt',
      },
      unreachableCell('Vault.sol', 'oracle',
        'no oracle in this contract, checked imports'),
      {
        asset: 'api', domain: 'access-control',
        status: 'tested-negative', evidence: 'lab sibling A/B', method: 'lab IDOR A/B',
      },
    ],
  };
}

test('coverage: denominator is in-scope assets x domains, negatives recorded', () => {
  const m = buildCoverageMatrix(base());
  assert.equal(m.denominator, 6);
  assert.deepEqual(m.excludedAssets, ['legacy']);
  assert.equal(m.counts['tested-negative'], 3);
  assert.equal(m.counts.unreachable, 1);
  assert.equal(m.counts.missing, 2);
  assert.equal(m.tested, 3);
  assert.equal(m.coverageRatio, 0.5);
  assert.equal(m.complete, false);
  assert.equal(m.canClaimHonestlyEmpty, false);
  assert.match(m.anchor.hash, /^[0-9a-f]{64}$/);
});

test('coverage: full denominator, no positive -> honestly-empty allowed', () => {
  const input = base();
  input.cells.push(
    {
      asset: 'api', domain: 'accounting', status: 'tested-negative',
      evidence: 'lab ledger check', method: 'lab',
    },
    unreachableCell('api', 'oracle',
      'api serves no price data, checked routes', 'backend-service'),
  );
  const m = buildCoverageMatrix(input);
  assert.equal(m.complete, true);
  assert.equal(m.canClaimHonestlyEmpty, true);
  assert.equal(m.accountedRatio, 1);
  assert.match(renderCoverageMarkdown(m), /Honestly empty over denominator 6 cells/);
});

test('coverage: a positive cell blocks honestly-empty even when complete', () => {
  const input = base();
  input.cells[0] = {
    asset: 'Vault.sol', domain: 'access-control', status: 'tested-positive',
    evidence: 'lab PoC drain', method: 'lab PoC',
  };
  input.cells.push(
    {
      asset: 'api', domain: 'accounting', status: 'tested-negative',
      evidence: 'lab', method: 'lab',
    },
    {
      asset: 'api', domain: 'oracle', status: 'tested-negative',
      evidence: 'lab', method: 'lab',
    },
  );
  const m = buildCoverageMatrix(input);
  assert.equal(m.complete, true);
  assert.equal(m.canClaimHonestlyEmpty, false);
});

test('coverage: unanchored or denominator-shrinking input fails closed', () => {
  const noAnchor = base(); delete noAnchor.anchor;
  assert.throws(() => buildCoverageMatrix(noAnchor), /anchor\.source/);
  const noReason = base();
  noReason.assets[2] = { id: 'legacy', inScope: false };
  assert.throws(() => buildCoverageMatrix(noReason), /exclusionReason/);
  const empty = base();
  empty.assets = [{ id: 'x', inScope: false, exclusionReason: 'out' }];
  empty.cells = [];
  assert.throws(() => buildCoverageMatrix(empty), /denominator 0/);
});

test('coverage: tested cell without evidence/method, unknown cell, duplicate throw', () => {
  const noEvidence = base();
  noEvidence.cells[0] = {
    asset: 'Vault.sol', domain: 'access-control',
    status: 'tested-negative', method: 'manual',
  };
  assert.throws(() => buildCoverageMatrix(noEvidence), /evidence pin/);
  const unknown = base();
  unknown.cells.push({
    asset: 'nope', domain: 'oracle', status: 'pending',
  });
  assert.throws(() => buildCoverageMatrix(unknown), /not in the anchored/);
  const excluded = base();
  excluded.cells.push({
    asset: 'legacy', domain: 'oracle', status: 'tested-negative',
    evidence: 'x', method: 'y',
  });
  assert.throws(() => buildCoverageMatrix(excluded), /excluded from the denominator/);
  const dup = base();
  dup.cells.push({ ...dup.cells[0] });
  assert.throws(() => buildCoverageMatrix(dup), /duplicate cell/);
});

test('coverage: anchor drift is detected, same denominator verifies', () => {
  const m = buildCoverageMatrix(base());
  const same = verifyCoverageAnchor(m, base().assets, base().domains);
  assert.equal(same.ok, true);
  const drifted = verifyCoverageAnchor(
    m, [...base().assets, { id: 'new-asset' }], base().domains);
  assert.equal(drifted.ok, false);
  assert.match(drifted.note, /drifted/);
});

test('coverage: gaps become valid r301 work orders with domain priority', () => {
  const m = buildCoverageMatrix(base());
  const orders = deriveCoverageWorkOrders(m);
  assert.equal(orders.length, 2);
  assert.equal(validateWorkOrders(orders).ok, true);
  const accounting = orders.find((o) => o.surface === 'accounting');
  assert.equal(accounting.priority, 'high');
  assert.equal(accounting.status, 'open');
  assert.match(accounting.id, /^WO-lab-vault-api-accounting$/);
});

test('coverage CLI: incomplete matrix exits 1, complete exits 0', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'coverage-'));
  const file = path.join(dir, 'record.json');
  const cli = path.join(__dirname, '..', 'scripts', 'coverage-matrix.cjs');
  fs.writeFileSync(file, JSON.stringify(base()));
  await assert.rejects(
    execFileAsync(process.execPath, [cli, '--input', file]),
    (err) => err.code === 1 && JSON.parse(err.stdout).denominator === 6,
  );
  const full = base();
  full.cells.push(
    {
      asset: 'api', domain: 'accounting', status: 'tested-negative',
      evidence: 'lab', method: 'lab',
    },
    {
      asset: 'api', domain: 'oracle', status: 'tested-negative',
      evidence: 'lab', method: 'lab',
    },
  );
  fs.writeFileSync(file, JSON.stringify(full));
  const { stdout } = await execFileAsync(process.execPath, [cli, '--input', file]);
  assert.equal(JSON.parse(stdout).canClaimHonestlyEmpty, true);
});

// --- r326 unreachable-denominator mitigation ---

function fullMatrix(unreachableCount) {
  // 2 assets x 3 domains = 6; first N cells unreachable.
  const cells = [];
  let n = 0;
  for (const asset of ['Vault.sol', 'api']) {
    for (const domain of ['access-control', 'accounting', 'oracle']) {
      n += 1;
      cells.push(n <= unreachableCount
        ? unreachableCell(asset, domain, `lab unreachable ${n}`,
          n % 2 ? 'source-not-public' : 'runtime-device')
        : {
          asset, domain, status: 'tested-negative',
          evidence: 'lab pin', method: 'lab',
        });
    }
  }
  return buildCoverageMatrix({
    target: 'lab-vault',
    anchor: { source: 'docs/scope.md @ abc123', recordedAt: '2026-12-18' },
    assets: [{ id: 'Vault.sol' }, { id: 'api' }],
    domains: ['access-control', 'accounting', 'oracle'],
    cells,
  });
}

test('r326: unreachable without cause/attempts, wrong order, no evidence pin throw', () => {
  const noAttempts = base();
  noAttempts.cells[2] = {
    asset: 'Vault.sol', domain: 'oracle', status: 'unreachable',
    reason: 'checked imports', unreachableCause: 'source-not-public',
  };
  assert.throws(() => buildCoverageMatrix(noAttempts),
    /without alternativeSourceAttempts/);
  const noCause = base();
  noCause.cells[2] = {
    asset: 'Vault.sol', domain: 'oracle', status: 'unreachable',
    reason: 'checked imports', alternativeSourceAttempts: attempts(),
  };
  assert.throws(() => buildCoverageMatrix(noCause), /unreachableCause/);
  const short = base();
  short.cells[2].alternativeSourceAttempts = attempts().slice(0, 5);
  assert.throws(() => buildCoverageMatrix(short), /account for all 6 sources/);
  const swapped = base();
  const list = attempts();
  [list[0], list[1]] = [list[1], list[0]];
  swapped.cells[2].alternativeSourceAttempts = list;
  assert.throws(() => buildCoverageMatrix(swapped), /fixed mitigation order/);
  const noPin = base();
  noPin.cells[2].alternativeSourceAttempts = attempts()
    .map((a) => ({ ...a, evidence: '' }));
  assert.throws(() => buildCoverageMatrix(noPin), /evidence pin/);
  const stray = base();
  stray.cells[0].unreachableCause = 'backend-service';
  assert.throws(() => buildCoverageMatrix(stray), /only unreachable cells/);
});

test('r326: honestly-empty claim without denominator+unreachable in same sentence rejected', () => {
  const m = fullMatrix(1); // 1/6 unreachable, noted
  assert.equal(m.canClaimHonestlyEmpty, true);
  assert.equal(validateCoverageClaim(null, 'Honestly empty.').ok, false);
  assert.match(validateCoverageClaim(null, 'Honestly empty.').errors[0],
    /without an anchored denominator/);
  assert.equal(validateCoverageClaim(m, 'Audit honestly empty, nothing found.').ok,
    false);
  // Numbers in a different sentence do not count.
  assert.equal(validateCoverageClaim(m,
    'Denominator 6 cells, unreachable 1. Honestly empty.').ok, false);
  assert.equal(validateCoverageClaim(m,
    'Honestly empty over denominator 6 cells (5 tested-negative, '
    + '1 unreachable, 0 positive).').ok, true);
  // Wrong numbers are rejected too.
  assert.equal(validateCoverageClaim(m,
    'Honestly empty over denominator 56 cells (1 unreachable).').ok, false);
});

test('r326: clean claim with unreachable > 0 rejected, negated clean accepted', () => {
  const m = fullMatrix(1);
  assert.equal(m.canClaimClean, false);
  for (const claim of [
    'The vault is clean.',
    'Kontrak ini bersih.',
    'No findings in this audit.',
    'Tidak ada temuan pada audit ini.',
  ]) {
    assert.equal(validateCoverageClaim(m, claim).ok, false, claim);
  }
  assert.equal(validateCoverageClaim(m,
    'Honestly empty over denominator 6 cells (1 unreachable); '
    + 'not proof the vault is clean, bukan bukti bersih.').ok, true);
  const allTested = fullMatrix(0);
  assert.equal(allTested.canClaimClean, true);
  assert.equal(validateCoverageClaim(allTested, 'The vault is clean.').ok, true);
});

test('r326: elevated needs remainder note, dominant blocks honestly-empty', () => {
  const elevated = fullMatrix(2); // 2/6 = 33% > 25%
  assert.equal(elevated.unreachableLevel, 'elevated');
  assert.equal(elevated.escalationRequired, true);
  assert.equal(elevated.canClaimHonestlyEmpty, true);
  assert.equal(validateCoverageClaim(elevated,
    'Honestly empty over denominator 6 cells (2 unreachable).').ok, false);
  assert.equal(validateCoverageClaim(elevated,
    'Honestly empty over denominator 6 cells (2 unreachable) — '
    + 'coverage-limited, remainder unexamined.').ok, true);
  const dominant = fullMatrix(3); // 3/6 = 50%
  assert.equal(dominant.unreachableLevel, 'dominant');
  assert.equal(dominant.canClaimHonestlyEmpty, false);
  assert.equal(validateCoverageClaim(dominant,
    'Honestly empty over denominator 6 cells (3 unreachable) — '
    + 'coverage-limited, remainder unexamined.').ok, false);
  assert.match(renderCoverageMarkdown(dominant), /partial verdict only/);
  assert.deepEqual(dominant.unreachableByCause,
    { 'source-not-public': 2, 'runtime-device': 1 });
});

test('r326: mitigation work orders per unreachable cell, open when escalated', () => {
  const noted = deriveUnreachableMitigationWorkOrders(fullMatrix(1));
  assert.equal(noted.length, 1);
  assert.equal(noted[0].status, 'parked');
  assert.match(noted[0].reason, /source-not-public/);
  assert.match(noted[0].reason, /explorer-verified-source:not-found/);
  assert.match(noted[0].reason, /next step:/);
  assert.equal(validateWorkOrders(noted).ok, true);
  const escalated = deriveUnreachableMitigationWorkOrders(fullMatrix(3));
  assert.equal(escalated.length, 3);
  assert.ok(escalated.every((wo) => wo.status === 'open'));
  assert.equal(validateWorkOrders(escalated).ok, true);
});

test('r326: rendered verdict obeys the reporting validator', () => {
  for (const n of [0, 1, 2, 3]) {
    const m = fullMatrix(n);
    const rendered = renderCoverageMarkdown(m);
    assert.equal(validateCoverageClaim(m, rendered).ok, true,
      `rendered n=${n}: ${validateCoverageClaim(m, rendered).errors}`);
  }
});
