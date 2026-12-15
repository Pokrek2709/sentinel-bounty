'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {
  hashBytecode, stringsSubset, parseRegistryResponse,
  verifyDeployedVsSource, liveReadPlan,
} = require('../src/verification/deployed-vs-source');

// r235 Exponent fixture (saved registry values, no network in tests).
const DEPLOYED = '165608ddaf16ae20d69ec95e9ec386b37f2a30a4c6b01b1a2c037d2d5cac4d23';
const README = 'a76706a183793c7f95f4e9fa98fcfeff829f16acab994eaa82f3b157732b8899';

test('solana hash trims zero padding, sha256 known vector', () => {
  const r = hashBytecode(Buffer.from('abc\0\0\0'), 'solana');
  assert.equal(r.algorithm, 'sha256');
  assert.equal(r.hash, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(r.trimmedByteLength, 3);
});

test('evm hash is keccak256, empty-input vector, no trim by default', () => {
  assert.equal(hashBytecode(Buffer.from(''), 'evm').hash,
    'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.notEqual(hashBytecode(Buffer.from([1, 0]), 'evm').hash,
    hashBytecode(Buffer.from([1]), 'evm').hash);
});

test('unknown chain throws', () => {
  assert.throws(() => hashBytecode(Buffer.from('x'), 'bitcoin'), /unknown chain/);
});

test('r235 Exponent fixture: mismatch + not verified', () => {
  const r = verifyDeployedVsSource({
    chain: 'solana', deployedHash: DEPLOYED, claimedHash: README,
    registry: {
      is_verified: false, on_chain_hash: DEPLOYED, executable_hash: '',
      commit: 'a5ffb39ac886e954be641a3411b4626a28cf98c6',
    },
  });
  assert.equal(r.verdict, 'mismatch');
  assert.equal(r.verified, false);
  assert.ok(r.evidence.some((e) => e.detail.includes('is_verified:false')));
});

test('r235 resolve shape: claimed build matches_deployed:false is mismatch', () => {
  const r = verifyDeployedVsSource({
    chain: 'solana', deployedHash: DEPLOYED, claimedHash: README,
    registry: {
      executable_hash: README,
      builds: [{ commit: 'f78b6818e8445b47b113abdf435f018ef1e4a8d6', matches_deployed: false, trusted: true }],
    },
  });
  assert.equal(r.verdict, 'mismatch');
});

test('verified registry tie is match', () => {
  const r = verifyDeployedVsSource({
    chain: 'solana', deployedHash: DEPLOYED, claimedHash: DEPLOYED,
    registry: { is_verified: true, on_chain_hash: DEPLOYED, executable_hash: DEPLOYED },
  });
  assert.equal(r.verdict, 'match');
  assert.equal(r.verified, true);
});

test('claimed-hash equality alone is unverified, never match', () => {
  const r = verifyDeployedVsSource({
    chain: 'evm', deployedHash: DEPLOYED, claimedHash: DEPLOYED,
  });
  assert.equal(r.verdict, 'unverified');
});

test('no claim and no registry is unverified', () => {
  assert.equal(verifyDeployedVsSource({ chain: 'solana', deployedHash: DEPLOYED }).verdict,
    'unverified');
});

test('stale registry on_chain_hash is mismatch', () => {
  const r = verifyDeployedVsSource({
    chain: 'solana', deployedHash: DEPLOYED,
    registry: { is_verified: true, on_chain_hash: README, executable_hash: README },
  });
  assert.equal(r.verdict, 'mismatch');
});

test('bytecode/hash disagreement throws instead of guessing', () => {
  assert.throws(() => verifyDeployedVsSource({
    chain: 'solana', deployedBytecode: Buffer.from('abc'), deployedHash: DEPLOYED,
  }), /not supplied deployedHash/);
});

test('strings subset: deployed paths explained by source', () => {
  const bc = Buffer.concat([
    Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0]),
    Buffer.from('programs/exponent_core/src/state/vault.rs\0'),
    Buffer.from('programs/exponent_core/src/instructions/vault/collect_emission.rs\0'),
    Buffer.from('some runtime string not in source\0'),
  ]);
  const ok = stringsSubset(bc, [
    'programs/exponent_core/src/state/vault.rs',
    'repo/programs/exponent_core/src/instructions/vault/collect_emission.rs',
  ]);
  assert.equal(ok.checked, 2);
  assert.equal(ok.subset, true);
  const bad = stringsSubset(bc, ['programs/exponent_core/src/state/vault.rs']);
  assert.equal(bad.subset, false);
  assert.deepEqual(bad.missing,
    ['programs/exponent_core/src/instructions/vault/collect_emission.rs']);
});

test('strings mismatch drives verdict mismatch even with verified registry absent', () => {
  const bc = Buffer.from('programs/other/src/evil.rs\0');
  const r = verifyDeployedVsSource({
    chain: 'solana', deployedBytecode: bc,
    sourcePaths: ['programs/exponent_core/src/state/vault.rs'],
  });
  assert.equal(r.verdict, 'mismatch');
});

test('parseRegistryResponse normalises generic shape, rejects junk hashes', () => {
  const r = parseRegistryResponse({ verified: true, deployedHash: DEPLOYED, sourceHash: 'nope' });
  assert.equal(r.isVerified, true);
  assert.equal(r.onChainHash, DEPLOYED);
  assert.equal(r.executableHash, null);
  assert.equal(parseRegistryResponse(null), null);
});

test('liveReadPlan is a plan only, per chain', () => {
  assert.ok(liveReadPlan('solana', 'Prog111').join(' ').includes('getAccountInfo'));
  assert.ok(liveReadPlan('evm', '0xabc').join(' ').includes('eth_getCode'));
  assert.throws(() => liveReadPlan('bitcoin', 'x'), /unknown chain/);
});
