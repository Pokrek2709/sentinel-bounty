// Round 240 — solidity-noop-verifier detector tests.
//
// The detector flags a verify / validate / check
// function whose success is reachable with no effective
// check of its evidence parameter: empty body (the
// Across SP1AutoVerifier shape, corpus label
// across-d-01), constant true, a discarded check
// result, or access/emit-only bodies. Exemption is
// fail-closed only: a real require / if-revert /
// returned check / void delegation / verification
// modifier with a gating body, an always-reverting
// void verifier, and a bool verifier that can only
// return false are not flagged. Names, comments,
// onlyOwner, require(true), and mock naming never
// exempt — those dangerous twins are pinned below.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-noop-verifier');
const { getDetector } = require('../src/detection/detector');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function run(content) {
  const result = detect({ content, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, result.errors.join('; '));
  return result.findings;
}

test('noop-verifier: corpus SP1AutoVerifier empty verifyProof is flagged (round 240)', () => {
  const source = fs.readFileSync(path.join(__dirname, '..', 'corpus', 'across', 'SP1AutoVerifier.sol'), 'utf8');
  const findings = run(source);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].severity, 'high');
  assert.equal(findings[0].cwe_id, 'CWE-347');
  assert.equal(findings[0].evidence[0].function, 'verifyProof');
  assert.equal(findings[0].evidence[0].kind, 'empty-body');
});

test('noop-verifier: constant-true and named-return-true are flagged (round 240)', () => {
  assert.equal(run(`contract C {
    function verifyProof(bytes calldata proof) external pure returns (bool) { return true; }
  }`)[0].evidence[0].kind, 'constant-true');
  assert.equal(run(`contract C {
    function isValidSignature(bytes32 hash, bytes memory sig) public pure returns (bool ok) { ok = true; }
  }`).length, 1);
  assert.equal(run(`contract C {
    function validateAttestation(bytes calldata attestation) external pure returns (bool) { return true; }
  }`).length, 1);
});

test('noop-verifier: discarded check results are flagged (round 240)', () => {
  // Assigned but never read.
  const assigned = run(`contract C {
    function checkSignature(bytes32 hash, bytes memory sig) public view returns (bool) {
      bool ok = ecrecover(hash, 27, bytes32(0), bytes32(0)) != address(0);
      return true;
    }
  }`);
  assert.equal(assigned.length, 1);
  assert.equal(assigned[0].evidence[0].kind, 'discarded-result');
  // Hash computed and thrown away.
  assert.equal(run(`contract C {
    function verifyData(bytes calldata proof) external pure returns (bool) {
      keccak256(proof);
      return true;
    }
  }`)[0].evidence[0].kind, 'discarded-result');
  // Bare ecrecover in a void verifier: never reverts.
  assert.equal(run(`contract C {
    function verifySigner(bytes32 hash) external view {
      ecrecover(hash, 27, bytes32(0), bytes32(0));
    }
  }`).length, 1);
  // Check result overwritten with literal true.
  assert.equal(run(`contract C {
    function checkProof(bytes calldata proof) public view returns (bool ok) {
      ok = proof.length > 0;
      ok = true;
    }
  }`).length, 1);
});

test('noop-verifier: dangerous twins stay flagged — name, comment, access, emit, tautology (round 240)', () => {
  // Mock naming is not an exemption: deployment context
  // decides, the shape is flagged either way.
  assert.equal(run(`contract MockVerifier {
    // Audited: the caller already checked the proof.
    function verifyProof(bytes calldata proof) external pure returns (bool) { return true; }
  }`).length, 1);
  // onlyOwner gates the caller, not the proof.
  assert.equal(run(`contract C {
    address owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function verifyProof(bytes calldata proof) external onlyOwner {}
  }`).length, 1);
  // Access-only require, evidence never examined.
  assert.equal(run(`contract C {
    address owner;
    function verifyProof(bytes calldata proof) external view {
      require(msg.sender == owner);
    }
  }`)[0].evidence[0].kind, 'no-effective-check');
  // Emitting Verified verifies nothing.
  assert.equal(run(`contract C {
    event Verified(bytes proof);
    function verifyProof(bytes calldata proof) external { emit Verified(proof); }
  }`).length, 1);
  // Tautological requires cannot fail.
  assert.equal(run(`contract C {
    function validateProof(bytes calldata proof) external pure returns (bool) {
      require(true);
      require(proof.length >= 0);
      return true;
    }
  }`).length, 1);
});

test('noop-verifier: real checks are not flagged (round 240)', () => {
  // require on ecrecover result.
  assert.equal(run(`contract C {
    address signer;
    function verifySignature(bytes32 hash) public view {
      require(ecrecover(hash, 27, bytes32(0), bytes32(0)) == signer);
    }
  }`).length, 0);
  // if-revert on a library verify.
  assert.equal(run(`contract C {
    function verifyMerkle(bytes32 root, bytes32 leaf, bytes32[] calldata proof) public pure returns (bool) {
      if (!MerkleProof.verify(proof, root, leaf)) return false;
      return true;
    }
  }`).length, 0);
  // Returned delegation result.
  assert.equal(run(`contract C {
    function isValidSignature(bytes32 hash, bytes memory sig) public view returns (bool) {
      return signer.isValidSignature(hash, sig);
    }
    ISigner signer;
  }
  interface ISigner { function isValidSignature(bytes32, bytes memory) external view returns (bool); }`).length, 0);
  // Void delegation: failure signals by reverting.
  assert.equal(run(`contract C {
    function verifyProof(bytes32 vk, bytes calldata pv, bytes calldata proof) external view {
      verifier.verifyProof(vk, pv, proof);
    }
    IVerifier verifier;
  }
  interface IVerifier { function verifyProof(bytes32, bytes calldata, bytes calldata) external view; }`).length, 0);
  // Derived local read by require.
  assert.equal(run(`contract C {
    mapping(bytes32 => bool) roots;
    function checkRoot(bytes32 root) public view {
      bool known = roots[root];
      require(known);
    }
  }`).length, 0);
  // Verification modifier with a gating body.
  assert.equal(run(`contract C {
    mapping(bytes32 => bool) roots;
    modifier onlyVerified(bytes32 root) { require(roots[root]); _; }
    function verifyRoot(bytes32 root) external view onlyVerified(root) {}
  }`).length, 0);
});

test('noop-verifier: fail-closed shapes are not flagged (round 240)', () => {
  // Always reverts: every call fails closed.
  assert.equal(run(`contract C {
    function verifyProof(bytes calldata proof) external pure { revert(); }
  }`).length, 0);
  // Empty bool body returns the default false.
  assert.equal(run(`contract C {
    function verifyProof(bytes calldata proof) external pure returns (bool) {}
  }`).length, 0);
  // Only false is reachable.
  assert.equal(run(`contract C {
    function checkProof(bytes calldata proof) external pure returns (bool) {
      if (proof.length == 0) return false;
      return false;
    }
  }`).length, 0);
});

test('noop-verifier: non-candidates are not flagged (round 240)', () => {
  // No verifier segment in the name.
  assert.equal(run(`contract C {
    function ping(bytes calldata data) external {}
  }`).length, 0);
  // Interface declaration: no body to judge.
  assert.equal(run(`interface I {
    function verifyProof(bytes calldata proof) external;
  }`).length, 0);
  // No parameter and no evidence in the name: a health
  // check shape, pinned as a limit.
  assert.equal(run(`contract C {
    function check() external pure returns (bool) { return true; }
  }`).length, 0);
  // Assembly is unmodelled, never flagged.
  assert.equal(run(`contract C {
    function verifyProof(bytes calldata proof) external view {
      assembly { let x := calldataload(0) }
    }
  }`).length, 0);
});

test('noop-verifier: registered in getDetector and envelope rejects bad records (round 240)', () => {
  const resolved = getDetector('solidity-noop-verifier');
  assert.equal(resolved.source, 'solidity-noop-verifier');
  const bad = detect({ content: 'contract C {', language: 'solidity', ...IDS });
  assert.equal(bad.skipped, 1);
  assert.equal(bad.findings.length, 0);
  const wrongLanguage = detect({ content: 'contract C {}', language: 'python', ...IDS });
  assert.equal(wrongLanguage.skipped, 1);
});
