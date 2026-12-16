'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { runOffchainRuntimeLab } = require('../lab/offchain-runtime-lab');

test('all off-chain runtime scenarios discriminate', () => {
  const r = runOffchainRuntimeLab();
  assert.equal(r.total, 5);
  assert.equal(r.discriminating, 5);
  for (const s of r.scenarios) assert.equal(s.safe.verdict, 'safe', s.name);
});

test('attacker shell input injects, operator input is classified separately', () => {
  const r = runOffchainRuntimeLab();
  const attacker = r.scenarios.find((s) => s.name === 'shell-interpolation-attacker');
  assert.equal(attacker.vulnerable.verdict, 'exploitable');
  assert.ok(attacker.vulnerable.ran.length > 1);
  assert.equal(attacker.safe.ran.length, 1);
  const operator = r.scenarios.find((s) => s.name === 'shell-interpolation-operator');
  assert.equal(operator.vulnerable.verdict, 'operator-input');
});

test('tampered update executes only without the pinned hash', () => {
  const s = runOffchainRuntimeLab().scenarios.find((x) => x.name === 'update-integrity');
  assert.equal(s.vulnerable.executed, true);
  assert.equal(s.safe.executed, false);
});

test('key export leaks only in the vulnerable twin', () => {
  const s = runOffchainRuntimeLab().scenarios.find((x) => x.name === 'key-disclosure');
  assert.equal(s.vulnerable.leaked, true);
  assert.equal(s.safe.leaked, false);
  assert.ok(!s.safe.output.includes('lab-secret'));
});

test('relayer replay processes duplicates only without dedupe', () => {
  const s = runOffchainRuntimeLab().scenarios.find((x) => x.name === 'relayer-replay');
  assert.equal(s.vulnerable.processed, 3);
  assert.equal(s.safe.processed, 2);
});
