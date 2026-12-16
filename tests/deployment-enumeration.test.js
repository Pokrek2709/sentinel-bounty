'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  evaluateDeploymentEnumeration, liveEnumerationPlan,
} = require('../src/verification/deployment-enumeration');

// Wormhole r265 recorded sample: Ethereum core bridge read read-only
// (chainId 2, guardian set index 7, cocok). Other in-scope chains had
// no pinned official address/readings in that round, so the honest
// verdict for the enumeration as a whole is unverified, not clean.
function wormholeSample() {
  return {
    program: 'Wormhole',
    addressList: {
      source: 'wormhole-foundation/wormhole main 6c77a63b + r265 recorded reads',
      date: '2026-12-16',
      chains: [
        { chain: 'Ethereum', contracts: [{
          name: 'core-bridge',
          address: '0x98f3c9e6E3fAce36bAAd05FE09d375Ef1464288B',
          requiredFields: ['chainId', 'guardianSetIndex'],
        }] },
        { chain: 'Solana', contracts: [] },
        { chain: 'Sui', contracts: [] },
      ],
    },
    readings: [
      { chain: 'Ethereum', contract: 'core-bridge', field: 'chainId',
        value: 2, expected: 2, readAt: '2026-12-16', source: 'r265 read-only eth_call' },
      { chain: 'Ethereum', contract: 'core-bridge', field: 'guardianSetIndex',
        value: 7, expected: 7, readAt: '2026-12-16', source: 'r265 read-only eth_call' },
    ],
  };
}

test('r265 Wormhole sample: Ethereum clean, enumeration overall unverified', () => {
  const r = evaluateDeploymentEnumeration(wormholeSample());
  assert.equal(r.chains.find((c) => c.chain === 'Ethereum').verdict, 'clean');
  assert.equal(r.verdict, 'unverified');
  assert.deepEqual(r.coverage, {
    chainsListed: 3, chainsClean: 1, fieldsRequired: 2, fieldsRead: 2,
  });
  assert.equal(r.reasons.filter((x) => x.code === 'no-official-address-pinned').length, 2);
});

test('complete enumeration with matching readings is clean', () => {
  const input = wormholeSample();
  input.addressList.chains = input.addressList.chains.slice(0, 1);
  const r = evaluateDeploymentEnumeration(input);
  assert.equal(r.verdict, 'clean');
  assert.equal(r.gaps.length, 0);
});

test('reading contradicting the documented value flags its chain', () => {
  const input = wormholeSample();
  input.addressList.chains = input.addressList.chains.slice(0, 1);
  input.readings[1].value = 6;
  const r = evaluateDeploymentEnumeration(input);
  assert.equal(r.verdict, 'flagged');
  assert.ok(r.reasons[0].detail.includes('read 6, documented 7'));
});

test('missing field reading is unverified, never clean', () => {
  const input = wormholeSample();
  input.addressList.chains = input.addressList.chains.slice(0, 1);
  input.readings = input.readings.slice(0, 1);
  const r = evaluateDeploymentEnumeration(input);
  assert.equal(r.verdict, 'unverified');
  assert.ok(r.gaps.some((g) => g.includes('guardianSetIndex')));
});

test('reading without time/source does not count as read', () => {
  const input = wormholeSample();
  input.addressList.chains = input.addressList.chains.slice(0, 1);
  delete input.readings[0].readAt;
  const r = evaluateDeploymentEnumeration(input);
  assert.equal(r.verdict, 'unverified');
  assert.equal(r.coverage.fieldsRead, 1);
});

test('unpinned address list caps every chain at unverified', () => {
  const input = wormholeSample();
  input.addressList.chains = input.addressList.chains.slice(0, 1);
  delete input.addressList.source;
  const r = evaluateDeploymentEnumeration(input);
  assert.equal(r.verdict, 'unverified');
  assert.ok(r.reasons.some((x) => x.code === 'address-list-unpinned'));
});

test('unlisted reading is reported and never counts toward completeness', () => {
  const input = wormholeSample();
  input.addressList.chains = input.addressList.chains.slice(0, 1);
  input.readings.push({ chain: 'Ethereum', contract: 'other', field: 'owner',
    value: '0x0', readAt: '2026-12-16', source: 'test' });
  const r = evaluateDeploymentEnumeration(input);
  assert.equal(r.verdict, 'clean');
  assert.ok(r.gaps.some((g) => g.includes('unlisted reading ignored')));
});

test('live plan lists every required field and every unpinned chain', () => {
  const plan = liveEnumerationPlan(wormholeSample().addressList);
  assert.equal(plan.length, 4);
  assert.ok(plan.some((l) => l.includes('Ethereum core-bridge')
    && l.includes('guardianSetIndex')));
  assert.ok(plan.some((l) => l.startsWith('Solana: pin the official')));
});

test('malformed input fails loudly', () => {
  assert.throws(() => evaluateDeploymentEnumeration({}), /addressList/);
  assert.throws(() => evaluateDeploymentEnumeration({
    addressList: { chains: [{ chain: 'X', contracts: [{ name: 'a', address: '0x1', requiredFields: [] }] }] },
  }), /requiredFields/);
});
