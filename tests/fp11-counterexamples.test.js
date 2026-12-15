'use strict';

// Round 239: why FP 11 stays 11. Each remaining false-positive site
// (docs/web2-evidence-fp11-r239.md) sits in a shape that also admits
// a real flaw with the same local syntax, so a shape-only exemption
// would be unsound (not fail-closed, unlike r201/r202). These tests
// pin the dangerous twins: they must stay flagged. If a future
// narrowing excuses the Merkl/Ethena/Usual sites, it must keep
// flagging every contract below.

const test = require('node:test');
const assert = require('node:assert/strict');
const detectTxOrigin = require('../src/detection/solidity-tx-origin');
const detectAccessControl = require('../src/detection/solidity-access-control');
const detectUncheckedErc20 = require('../src/detection/solidity-unchecked-erc20-transfer');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function findings(detect, content) {
  const result = detect({ content, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  return result.findings;
}

test('fp11 twin: msg.sender OR tx.origin guard paying msg.sender stays flagged', () => {
  // Same OR-widening shape as Merkl hasSigned / Distributor._claim,
  // but the payout goes to the caller: a contract the owner is
  // tricked into calling passes via tx.origin and drains to itself.
  // The Merkl sites are safe because of where funds can go
  // (recipient forced to the user's own / attacker's own tokens),
  // a fact the local guard shape does not carry.
  const found = findings(detectTxOrigin, `
contract Vault {
  address public owner;
  function withdraw() external {
    if (msg.sender != owner && tx.origin != owner) revert();
    payable(msg.sender).transfer(address(this).balance);
  }
}`);
  assert.ok(found.length >= 1);
});

test('fp11 twin: hasSigned-shaped modifier on a fund-moving function stays flagged', () => {
  // Same modifier shape as Merkl createCampaign x3 (terms-acceptance
  // mapping checked for msg.sender and tx.origin), but here anyone
  // who once accepted terms can move the contract's tokens to an
  // arbitrary recipient. Recognising the modifier shape as access
  // control would excuse this; Merkl is safe because campaign
  // creation is permissionless by design and pulls the creator's
  // own tokens — intent the detector cannot see.
  const found = findings(detectAccessControl, `
interface IERC20 { function transfer(address to, uint256 amount) external returns (bool); }
contract Treasury {
  mapping(address => uint256) public userSignatures;
  uint256 public messageHash;
  IERC20 public token;
  modifier hasSigned() {
    if (userSignatures[msg.sender] != messageHash &&
        userSignatures[tx.origin] != messageHash) revert();
    _;
  }
  function sweep(address to, uint256 amount) external hasSigned {
    token.transfer(to, amount);
  }
}`);
  assert.ok(found.length >= 1);
});

test('fp11 twin: interface-typed unchecked transfer with known-behaviour comment stays flagged', () => {
  // Same shape as UsualM/UsualMV2 _wrap/_unwrap and Ethena
  // USDeSilo.withdraw: interface receiver, reassuring comment,
  // discarded bool. The implementation is absent from the bundle,
  // so r202's revert proof cannot run; a comment is not proof
  // (hostile-repo rule: read the guard, never the claim).
  const found = findings(detectUncheckedErc20, `
interface ITokenLike { function transfer(address to, uint256 amount) external returns (bool); }
contract Wrapper {
  ITokenLike public token;
  mapping(address => uint256) public credited;
  function deposit(uint256 amount) external {
    // NOTE: the behaviour of ITokenLike.transfer is known, so its return can be ignored.
    token.transfer(address(this), amount);
    credited[msg.sender] += amount;
  }
}`);
  assert.ok(found.length >= 1);
});
