'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { evaluateGovernance, liveReadPlan } = require('../src/verification/governance-enumeration');

// Recorded cases transcribed from the round docs (no network in tests):
// Maxy r229, PROM r252/r253, Exponent r233.
const CASES = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'governance-cases-r254.json'), 'utf8')).cases;

function codes(result, verdict) {
  return result.reasons.filter((r) => !verdict || r.verdict === verdict).map((r) => r.code);
}

test('r229 Maxy fixture: flagged (delay 0 BNB/Avalanche, Safe 1-of-1 vs docs claim)', () => {
  const r = evaluateGovernance(CASES.maxy);
  assert.equal(r.verdict, 'flagged');
  const delayFlags = r.reasons.filter((x) => x.code === 'timelock-delay-below-claim');
  assert.deepEqual(delayFlags.map((x) => x.chain).sort(), ['Avalanche', 'BNB Chain']);
  assert.ok(delayFlags.every((x) => x.detail.includes('delay 0s')
    && x.detail.includes('documented 172800s')));
  // 1-of-1 contradicts the multisig claim on all five chains, even
  // where the 48-hour delay itself is met.
  assert.equal(r.reasons.filter((x) => x.code === 'multisig-threshold-1').length, 5);
  assert.equal(r.deployments.filter((d) => d.verdict === 'flagged').length, 5);
  // Open executor (address(0)) is not itself a concentration reason.
  assert.ok(!codes(r).some((c) => c.includes('open')));
  // Unpinned initializer/proxy data stays a listed gap, not a verdict.
  assert.ok(r.gaps.some((g) => g.includes('initializer state not pinned')));
});

test('r253 PROM fixture: informational (one EOA, 1-hour timelock, no claim contradicted)', () => {
  const r = evaluateGovernance(CASES.prom);
  assert.equal(r.verdict, 'informational');
  assert.equal(codes(r, 'flagged').length, 0);
  const concentration = r.reasons.find((x) => x.code === 'single-eoa-all-timelock-roles');
  assert.ok(concentration);
  assert.equal(concentration.verdict, 'informational');
  assert.ok(concentration.detail.includes('0x423545f72645811e49af907436bfbf0bc4a9a4c2'));
  assert.ok(concentration.detail.includes('no official multisig/timelock claim'));
  assert.ok(codes(r).includes('timelock-delay-short'));
  assert.ok(codes(r).includes('timelock-emergency-zero-delay'));
  // The 24-hour Hyperlane timelock deployment is clean on its own.
  const hyperlane = r.deployments.find((d) => d.chain.includes('Hyperlane'));
  assert.equal(hyperlane.verdict, 'clean');
});

test('r233 Exponent fixture: clean (Squads threshold 3, time_lock 4-10h, claim met)', () => {
  const r = evaluateGovernance(CASES.exponent);
  assert.equal(r.verdict, 'clean');
  assert.equal(codes(r, 'flagged').length, 0);
  assert.equal(codes(r, 'informational').length, 0);
  assert.equal(r.reasons.filter((x) => x.code === 'multisig-threshold-meets-claim').length, 2);
  // Short time_lock under a genuine multisig is not an observation.
  assert.ok(!codes(r).includes('timelock-delay-short'));
});

test('dangerous twin: same PROM concentration plus a multisig claim flags', () => {
  const twin = structuredClone(CASES.prom);
  twin.claims.multisig = true;
  twin.claims.noSingleKey = true;
  const r = evaluateGovernance(twin);
  assert.equal(r.verdict, 'flagged');
  assert.ok(r.reasons.some((x) => x.code === 'single-eoa-all-timelock-roles'
    && x.verdict === 'flagged'));
});

test('dangerous twin: 1-of-1 and zero delay with no claim is informational, never flagged', () => {
  const r = evaluateGovernance({
    program: 'twin',
    claims: { timelockDelaySeconds: null, multisig: false, noSingleKey: false },
    deployments: [{
      chain: 'X',
      timelock: { delaySeconds: 0 },
      multisig: { kind: 'safe', threshold: 1, owners: 1 },
      initializer: { proxyInitialized: true, implementationLocked: true },
    }],
  });
  assert.equal(r.verdict, 'informational');
  assert.ok(codes(r).includes('multisig-threshold-1-no-claim'));
});

test('fail-closed: claim with unpinned value is unverified, never clean', () => {
  const r = evaluateGovernance({
    program: 'twin',
    claims: { timelockDelaySeconds: 172800, multisig: true, noSingleKey: true },
    deployments: [{ chain: 'X', initializer: 'not-applicable' }],
  });
  assert.equal(r.verdict, 'unverified');
  assert.ok(codes(r).includes('timelock-delay-unpinned'));
  assert.ok(codes(r).includes('multisig-threshold-unpinned'));
});

test('uninitialized proxy flags on its own, claim or no claim', () => {
  const r = evaluateGovernance({
    program: 'twin',
    claims: {},
    deployments: [{
      chain: 'X',
      timelock: { delaySeconds: 172800 },
      multisig: { kind: 'safe', threshold: 3, owners: 5 },
      initializer: { proxyInitialized: false, implementationLocked: true },
    }],
  });
  assert.equal(r.verdict, 'flagged');
  assert.ok(codes(r).includes('proxy-uninitialized'));
});

test('unlocked implementation alone is informational; open executor alone is clean', () => {
  const base = {
    program: 'twin',
    claims: { timelockDelaySeconds: 172800, multisig: true, noSingleKey: true },
    deployments: [{
      chain: 'X',
      timelock: { delaySeconds: 172800 },
      multisig: { kind: 'safe', threshold: 3, owners: 5 },
      roles: [{ role: 'EXECUTOR', holders: [{ address: '0x0000000000000000000000000000000000000000', kind: 'open' }] }],
      initializer: { proxyInitialized: true, implementationLocked: true },
    }],
  };
  assert.equal(evaluateGovernance(base).verdict, 'clean');
  const unlocked = structuredClone(base);
  unlocked.deployments[0].initializer.implementationLocked = false;
  const r = evaluateGovernance(unlocked);
  assert.equal(r.verdict, 'informational');
  assert.ok(codes(r).includes('implementation-unlocked'));
});

test('single-EOA upgrade authority against a no-single-key claim flags (Solana shape)', () => {
  const r = evaluateGovernance({
    program: 'twin',
    claims: { multisig: true, noSingleKey: true },
    deployments: [{
      chain: 'Solana',
      upgradeAuthority: { holder: 'SomeKey', kind: 'eoa', threshold: 1, members: 1, timeLockSeconds: 0 },
      initializer: 'not-applicable',
    }],
  });
  assert.equal(r.verdict, 'flagged');
  assert.ok(codes(r).includes('upgrade-authority-single-eoa'));
});

test('malformed enumerations throw instead of judging', () => {
  assert.throws(() => evaluateGovernance({ deployments: [] }), /non-empty/);
  assert.throws(() => evaluateGovernance({
    deployments: [{ chain: 'X', multisig: { threshold: 4, owners: 3 } }],
  }), /exceeds/);
  assert.throws(() => evaluateGovernance({
    deployments: [{ chain: 'X', timelock: { delaySeconds: -1 } }],
  }), /non-negative/);
  assert.throws(() => evaluateGovernance({
    deployments: [{ chain: 'X', roles: [{ role: 'PROPOSER', holders: [{ address: '0x1', kind: 'robot' }] }] }],
  }), /unknown holder kind/);
});

test('liveReadPlan is a printed plan, evm and solana, unknown kind throws', () => {
  const evm = liveReadPlan('evm', '0x19Cc29954A602761aa3180cd0A33752DcBF4c290').join('\n');
  assert.ok(evm.includes('getMinDelay'));
  assert.ok(evm.includes('getThreshold'));
  assert.ok(evm.includes('never invoke initialize'));
  const sol = liveReadPlan('solana', 'ExponentnaRg3CQbW6dqQNZKXp7gtZ9DGMp1cwC4HAS7').join('\n');
  assert.ok(sol.includes('programdata'));
  assert.ok(sol.includes('threshold'));
  assert.throws(() => liveReadPlan('bitcoin', 'x'), /unknown chain kind/);
});
