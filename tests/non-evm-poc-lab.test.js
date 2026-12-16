'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { runNonEvmPocLab } = require('../lab/non-evm-poc-lab');

test('all four non-EVM scenarios discriminate vulnerable vs safe twin', () => {
  const r = runNonEvmPocLab();
  assert.equal(r.total, 4);
  assert.equal(r.discriminating, 4);
  for (const s of r.scenarios) {
    assert.equal(s.vulnerableVerdict, 'invariant-violated', `${s.chain} ${s.name}`);
    assert.equal(s.safeVerdict, 'not-reachable', `${s.chain} ${s.name}`);
    assert.equal(s.safeSearchFound, false, `${s.chain} ${s.name} BFS control`);
  }
});

test('coverage spans Solana authority/replay and Sui capability/threshold', () => {
  const names = runNonEvmPocLab().scenarios.map((s) => `${s.chain}:${s.name}`).sort();
  assert.deepEqual(names, [
    'solana:authority-takeover',
    'solana:redeem-replay',
    'sui:release-replay',
    'sui:threshold-duplicate-vote',
  ]);
});

test('lab is deterministic across runs', () => {
  assert.deepEqual(runNonEvmPocLab(), runNonEvmPocLab());
});
