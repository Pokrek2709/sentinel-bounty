// Round 131 — regression tests over the real Aave v3.7.0
// sources fetched in round 131 (the first real fetch of
// the Aave target, via the proxy-aware fetch mode from
// round 127). The fixtures are byte-identical to the
// fetched files in ~/workspace/sentinel-bounty/r131-fetched/.
//
// Before round 131, EVERY Aave file SKIPPED on all 10
// Solidity detectors: three parser gaps in the first
// sweep (abstract contracts, member-access types
// `DataTypes.*`, try/catch), two more in the second
// sweep (struct-constructor literals `{ key: value }`,
// tuple assignments with elisions `(a, , , d)`), and
// one in the batch-2 sweep (named mapping keys
// `mapping(address user => ...)`). All six are fixed in
// this round, and this file pins the result: every
// detector parses every file, with zero findings — the
// round-131 audit found nothing the detectors flag, and
// the manual review (see docs-archive/aave-v3-audit-r131.md)
// confirmed no PoC-able finding either.
//
// Blob SHA-1 (git hash-object) of the fetched files,
// verified against the GitHub contents API where the
// API was not rate-limited (SupplyLogic, PoolStorage,
// and the five batch-1 files); the remaining five
// batch-2 files are recorded by SHA-256 in
// docs-archive/aave-v3-audit-r131.md for later re-verification
// (the contents API rate-limited at 403 during the
// round, and was not retried).
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const DETECTORS = [
  'solidity-reentrancy',
  'solidity-access-control',
  'solidity-unprotected-initializer',
  'solidity-rounding',
  'solidity-tx-origin',
  'solidity-weak-randomness',
  'solidity-oracle-dependence',
  'solidity-signature-replay',
  'solidity-unchecked-call',
  'solidity-cross-function-reentrancy',
];

const FILES = [
  'Pool',
  'BorrowLogic',
  'LiquidationLogic',
  'FlashLoanLogic',
  'ValidationLogic',
  'SupplyLogic',
  'ReserveLogic',
  'PoolLogic',
  'GenericLogic',
  'PoolStorage',
  'VariableDebtToken',
  'AToken',
  'L2Pool',
  'CalldataLogic',
];

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function load(name) {
  return fs.readFileSync(path.join(__dirname, 'fixtures', `aave-v3.7.0-${name}.sol`), 'utf8');
}

function runAll(content) {
  const out = {};
  for (const name of DETECTORS) {
    const detect = require(`../src/detection/${name}.js`);
    out[name] = detect({ content, language: 'solidity', ...IDS });
  }
  return out;
}

for (const file of FILES) {
  test(`aave-r131: ${file} parses for every Solidity detector (round 131)`, () => {
    const results = runAll(load(file));
    for (const name of DETECTORS) {
      assert.equal(results[name].skipped, 0, `${name}: ${JSON.stringify(results[name].errors)}`);
      assert.deepEqual(results[name].errors, [], name);
    }
  });

  test(`aave-r131: ${file} carries zero detector findings (round 131)`, () => {
    const results = runAll(load(file));
    for (const name of DETECTORS) {
      assert.equal(results[name].findings.length, 0, name);
    }
  });
}
