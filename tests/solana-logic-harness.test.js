'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { defineHarness, runSequence, searchReachable } = require('../src/analysis/solana-logic-harness');
const { vaultHarness, CANDIDATES } = require('../examples/solana-vault-emission-harness.cjs');

test('instruction without source pin is refused', () => {
  assert.throws(() => defineHarness({
    initialState: {}, instructions: { ix: { apply() {} } },
  }), /no source pin/);
});

test('r234 draft sequence is not-reachable at add_emission', () => {
  const r = runSequence(vaultHarness(), [
    { ix: 'initialize_vault' }, { ix: 'strip' },
    { ix: 'add_emission', args: { index: 50 } },
    { ix: 'raise_index', args: { index: 60 } }, { ix: 'stage_yt_yield' },
  ]);
  assert.equal(r.verdict, 'not-reachable');
  const blocked = r.steps.find((s) => s.status === 'blocked');
  assert.equal(blocked.ix, 'add_emission');
  assert.match(blocked.reason, /423-430/);
  assert.equal(r.finalState.staged, 0);
});

test('legitimate sequence reaches intended credit exactly', () => {
  const r = runSequence(vaultHarness(), [
    { ix: 'initialize_vault' },
    { ix: 'add_emission', args: { index: 50 } },
    { ix: 'deposit_yt' }, // earn at balance 0 seeds tracker at 50
    { ix: 'raise_index', args: { index: 60 } },
    { ix: 'stage_yt_yield' },
  ]);
  assert.equal(r.verdict, 'reachable');
  assert.equal(r.finalState.staged, 100000); // (0.60-0.50)*1,000,000
});

test('bounded search finds no over-credit in the real model', () => {
  const r = searchReachable(vaultHarness(), CANDIDATES, { maxDepth: 7 });
  assert.equal(r.found, false);
  assert.ok(r.explored > 10);
});

test('counterfactual draft assumption DOES over-credit (harness discriminates)', () => {
  const r = searchReachable(
    vaultHarness({ withStripGuard: false, stripFundsPosition: true }),
    CANDIDATES, { maxDepth: 7 });
  assert.equal(r.found, true);
  assert.equal(r.finalState.staged, 500000);
  assert.ok(r.witness.length >= 3);
});

test('invariant violation mid-sequence stops with verdict', () => {
  const h = defineHarness({
    initialState: { n: 0 },
    instructions: {
      inc: { pin: 'a.rs:1', apply: (s) => { s.n += 1; } },
    },
    invariants: [{ name: 'n<2', check: (s) => s.n < 2 || `n=${s.n}` }],
  });
  const r = runSequence(h, [{ ix: 'inc' }, { ix: 'inc' }, { ix: 'inc' }]);
  assert.equal(r.verdict, 'invariant-violated');
  assert.equal(r.steps.length, 2);
});

test('unknown instruction throws; search is deterministic', () => {
  assert.throws(() => runSequence(vaultHarness(), [{ ix: 'nope' }]), /unknown instruction/);
  const a = searchReachable(vaultHarness(), CANDIDATES, { maxDepth: 6 });
  const b = searchReachable(vaultHarness(), CANDIDATES, { maxDepth: 6 });
  assert.deepEqual(a, b);
});
