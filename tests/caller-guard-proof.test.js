'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { evaluateCallerGuardProof } = require('../src/verification/caller-guard-proof');

// Aave r257 recorded shape: Pool.flashLoan builds FlashloanParams and
// ValidationLogic.validateFlashloan proves assets == amounts;
// interestRateModes is length-checked nowhere in the fetched tree.
function aaveCase() {
  return {
    library: 'FlashLoanLogic', function: 'executeFlashLoan',
    arrays: ['params.assets', 'params.amounts', 'params.interestRateModes'],
    callers: [{
      contract: 'Pool', function: 'flashLoan',
      pin: 'tests/fixtures/aave-v3.7.0-Pool.sol:376-389',
      guards: [{
        kind: 'length-equality',
        arrays: ['params.assets', 'params.amounts'],
        pin: 'tests/fixtures/aave-v3.7.0-ValidationLogic.sol:210-220',
      }],
    }],
  };
}

test('Aave shape: not-protected, interestRateModes named unguarded', () => {
  const r = evaluateCallerGuardProof(aaveCase());
  assert.equal(r.verdict, 'not-protected');
  assert.deepEqual(r.unguarded, ['params.interestRateModes']);
});

test('caller guarding every array is protected', () => {
  const input = aaveCase();
  input.callers[0].guards[0].arrays.push('params.interestRateModes');
  const r = evaluateCallerGuardProof(input);
  assert.equal(r.verdict, 'protected');
  assert.deepEqual(r.unguarded, []);
});

test('one unguarded caller among guarded ones is not-protected', () => {
  const input = aaveCase();
  input.callers[0].guards[0].arrays.push('params.interestRateModes');
  input.callers.push({
    contract: 'OtherPool', function: 'flashLoan',
    pin: 'OtherPool.sol:10', guards: [],
  });
  const r = evaluateCallerGuardProof(input);
  assert.equal(r.verdict, 'not-protected');
  assert.equal(r.unguarded.length, 3);
});

test('no callers enumerated is unverified, never protected', () => {
  const input = aaveCase();
  input.callers = [];
  assert.equal(evaluateCallerGuardProof(input).verdict, 'unverified');
});

test('unpinned caller or guard is unverified', () => {
  const a = aaveCase();
  a.callers[0].guards[0].arrays.push('params.interestRateModes');
  delete a.callers[0].pin;
  assert.equal(evaluateCallerGuardProof(a).verdict, 'unverified');
  const b = aaveCase();
  b.callers[0].guards[0].arrays.push('params.interestRateModes');
  delete b.callers[0].guards[0].pin;
  assert.equal(evaluateCallerGuardProof(b).verdict, 'not-protected');
});

test('malformed input fails loudly', () => {
  assert.throws(() => evaluateCallerGuardProof({ arrays: ['a'], callers: [] }), /at least two/);
});
