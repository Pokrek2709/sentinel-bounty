'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { runWeb2FundsLab } = require('../lab/web2-funds-lab');

test('all Web2 funds scenarios discriminate', async () => {
  const r = await runWeb2FundsLab();
  assert.equal(r.total, 3);
  assert.equal(r.discriminating, 3);
});

test('balance race overdraws only without atomic debit', async () => {
  const s = (await runWeb2FundsLab()).scenarios.find((x) => x.name === 'balance-race');
  assert.deepEqual(s.vulnerable.results, [200, 200]);
  assert.equal(s.vulnerable.balance, -60);
  assert.deepEqual(s.safe.results.sort(), [200, 409]);
  assert.equal(s.safe.balance, 20);
});

test('funds IDOR sibling drains A only without ownership check', async () => {
  const s = (await runWeb2FundsLab()).scenarios.find((x) => x.name === 'funds-idor-sibling');
  assert.equal(s.vulnerable.status, 200);
  assert.equal(s.vulnerable.aBalance, 0);
  assert.equal(s.vulnerable.bBalance, 510);
  assert.equal(s.safe.status, 403);
  assert.equal(s.safe.aBalance, 500);
});

test('conditional overcommit exceeds balance only without margin freeze', async () => {
  const s = (await runWeb2FundsLab()).scenarios
    .find((x) => x.name === 'conditional-overcommit');
  assert.equal(s.vulnerable.committed, 240);
  assert.equal(s.safe.committed, 80);
  assert.deepEqual(s.safe.results, [200, 409, 409]);
});
