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
  buildCoverageMatrix,
  verifyCoverageAnchor,
  deriveCoverageWorkOrders,
  renderCoverageMarkdown,
} = require('../src/analysis/coverage-matrix');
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
      {
        asset: 'Vault.sol', domain: 'oracle',
        status: 'unreachable', reason: 'no oracle in this contract, checked imports',
      },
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
    {
      asset: 'api', domain: 'oracle', status: 'unreachable',
      reason: 'api serves no price data, checked routes',
    },
  );
  const m = buildCoverageMatrix(input);
  assert.equal(m.complete, true);
  assert.equal(m.canClaimHonestlyEmpty, true);
  assert.equal(m.accountedRatio, 1);
  assert.match(renderCoverageMarkdown(m), /Honestly-empty claim allowed/);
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
