// Round 323 — caller-guard proof (r268) wired into the
// solidity-parallel-array-length detector. Protected +
// exact match suppresses with the reason recorded in
// result.suppressed; not-protected (Aave shape),
// unknown/unverified, mismatched, malformed, incomplete
// and count-bound cases keep the finding annotated —
// fail-closed, absence of proof suppresses nothing.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detect = require('../src/detection/solidity-parallel-array-length');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };

// Aave FlashLoanLogic shape: bound params.assets, group
// params.amounts + params.modes (r268 interestRateModes
// analogue), no in-file length proof.
const SRC = `contract FlashLoanLogic {
  struct Params { address[] assets; uint256[] amounts; uint256[] modes; }
  function executeFlashLoan(Params memory params) external {
    for (uint256 i = 0; i < params.assets.length; ++i) {
      params.amounts[i] += params.modes[i];
    }
  }
}`;

function proof(guardedArrays, extra = {}) {
  return {
    library: 'FlashLoanLogic',
    function: 'executeFlashLoan',
    arrays: ['params.assets', 'params.amounts', 'params.modes'],
    callers: [{
      contract: 'Pool', function: 'flashLoan', pin: 'Pool.sol:376-389',
      guards: [{ kind: 'length-equality', arrays: guardedArrays, pin: 'ValidationLogic.sol:210-220' }],
    }],
    ...extra,
  };
}
const ALL = ['params.assets', 'params.amounts', 'params.modes'];

function run(caller_guard_proof, content = SRC) {
  const result = detect({ content, language: 'solidity', caller_guard_proof, ...IDS });
  assert.equal(result.skipped, 0, result.errors.join('; '));
  return result;
}
function annotation(finding) {
  return finding.evidence.find((e) => e.type === 'caller-guard-proof');
}

test('r323: protected proof suppresses, reason + pins recorded', () => {
  const r = run(proof(ALL));
  assert.equal(r.findings.length, 0);
  assert.equal(r.suppressed.length, 1);
  assert.equal(r.suppressed[0].verdict, 'protected');
  assert.equal(r.suppressed[0].contract, 'FlashLoanLogic');
  assert.equal(r.suppressed[0].function, 'executeFlashLoan');
  assert.match(r.suppressed[0].reason, /every enumerated caller/);
  assert.equal(r.suppressed[0].callers[0].pin, 'Pool.sol:376-389');
  assert.equal(r.suppressed[0].callers[0].guards[0].pin, 'ValidationLogic.sol:210-220');
  assert.ok(r.suppressed[0].finding_id);
});

test('r323: Aave not-protected shape keeps the finding, annotated', () => {
  const r = run(proof(['params.assets', 'params.amounts']));
  assert.equal(r.findings.length, 1);
  assert.equal(r.suppressed.length, 0);
  const note = annotation(r.findings[0]);
  assert.equal(note.verdict, 'not-protected');
  assert.deepEqual(note.unguarded, ['params.modes']);
  assert.match(note.notes, /finding stands/);
});

test('r323: unknown (no callers enumerated) keeps the finding, fail-closed', () => {
  const p = proof(ALL); p.callers = [];
  const r = run(p);
  assert.equal(r.findings.length, 1);
  assert.equal(r.suppressed.length, 0);
  assert.equal(annotation(r.findings[0]).verdict, 'unknown');
  assert.match(annotation(r.findings[0]).notes, /fail-closed/);
});

test('r323: unpinned guard is unknown, never suppressed', () => {
  const p = proof(ALL); delete p.callers[0].guards[0].pin;
  const r = run(p);
  assert.equal(r.findings.length, 1);
  assert.equal(r.suppressed.length, 0);
});

test('r323: mismatched library/function or incomplete arrays suppress nothing', () => {
  for (const p of [
    proof(ALL, { library: 'OtherLogic' }),
    proof(ALL, { function: 'executeOther' }),
    // group covered but bound array missing from proof arrays
    proof(['params.amounts', 'params.modes'], { arrays: ['params.amounts', 'params.modes'] }),
    proof(ALL, { library: undefined }),
  ]) {
    const r = run(p);
    assert.equal(r.findings.length, 1);
    assert.equal(r.suppressed.length, 0);
    assert.equal(annotation(r.findings[0]).verdict, 'unknown');
  }
});

test('r323: malformed proof keeps the finding, does not skip the record', () => {
  for (const p of ['nonsense', 42, { library: 'FlashLoanLogic', function: 'executeFlashLoan', arrays: ['only-one'], callers: [] }]) {
    const r = run(p);
    assert.equal(r.findings.length, 1);
    assert.equal(r.suppressed.length, 0);
    assert.equal(annotation(r.findings[0]).verdict, 'unknown');
  }
});

test('r323: one unguarded caller among guarded ones keeps the finding', () => {
  const p = proof(ALL);
  p.callers.push({ contract: 'OtherPool', function: 'flashLoan', pin: 'OtherPool.sol:10', guards: [] });
  const r = run(p);
  assert.equal(r.findings.length, 1);
  assert.equal(annotation(r.findings[0]).verdict, 'not-protected');
});

test('r323: count bound is not proven by array equality — finding stands', () => {
  const counted = `contract FlashLoanLogic {
    struct Params { address[] assets; uint256[] amounts; uint256[] modes; }
    function executeFlashLoan(Params memory params, uint256 n) external {
      for (uint256 i = 0; i < n; ++i) { params.amounts[i] += params.modes[i]; }
    }
  }`;
  const r = run(proof(ALL), counted);
  assert.equal(r.findings.length, 1);
  assert.equal(r.suppressed.length, 0);
  assert.equal(annotation(r.findings[0]).verdict, 'unknown');
  assert.equal(annotation(r.findings[0]).reasons[0].code, 'bound-not-array-length');
});

test('r323: array of proofs — a later protected match suppresses', () => {
  const r = run([proof(['params.assets', 'params.amounts']), proof(ALL)]);
  assert.equal(r.findings.length, 0);
  assert.equal(r.suppressed.length, 1);
});

test('r323: no proof supplied — behaviour unchanged, no annotation', () => {
  const result = detect({ content: SRC, language: 'solidity', ...IDS });
  assert.equal(result.findings.length, 1);
  assert.deepEqual(result.suppressed, []);
  assert.equal(annotation(result.findings[0]), undefined);
});
