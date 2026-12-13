// Round 209 — solidity-flash-loan-balance-repayment
// detector tests.
//
// The detector flags the conjunction that makes the
// SideEntranceLenderPool flaw (Damn Vulnerable DeFi,
// corpus label dvd-side-entrance): a native-ETH flash
// loan whose repayment is verified only by the raw
// contract balance, in a contract whose deposit
// credits a claimable internal balance the borrower
// can withdraw after "repaying" by depositing.
// Neither half alone flags.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const detect = require('../src/detection/solidity-flash-loan-balance-repayment');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function corpus(rel) {
  return fs.readFileSync(path.join(__dirname, '..', 'corpus', rel), 'utf8');
}

function run(content) {
  return detect({ content, language: 'solidity', ...IDS });
}

const POOL = `interface IReceiver { function execute() external payable; }
contract Pool {
  mapping(address => uint256) public balances;
  function deposit() external payable { balances[msg.sender] += msg.value; }
  function withdraw() external {
    uint256 amount = balances[msg.sender];
    delete balances[msg.sender];
    (bool ok, ) = msg.sender.call{value: amount}("");
    require(ok);
  }
  function flashLoan(uint256 amount) external {
    uint256 balanceBefore = address(this).balance;
    IReceiver(msg.sender).execute{value: amount}();
    if (address(this).balance < balanceBefore) { revert(); }
  }
}`;

test('flash-loan-balance-repayment: side-entrance shape flags the guard (round 209)', () => {
  const result = run(POOL);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.discovery_tool, 'solidity-flash-loan-balance-repayment');
  assert.equal(finding.cwe_id, 'CWE-841');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.evidence[0].function, 'flashLoan');
  assert.equal(finding.evidence[0].depositFunction, 'deposit');
  assert.equal(finding.evidence[0].withdrawFunction, 'withdraw');
  assert.equal(finding.evidence[0].mapping, 'balances');
});

test('flash-loan-balance-repayment: real SideEntranceLenderPool.sol flags at line 40 (round 209)', () => {
  const result = run(corpus('damn-vulnerable-defi/side-entrance/SideEntranceLenderPool.sol'));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].line, 40);
});

test('flash-loan-balance-repayment: require form with fee term flags (round 209)', () => {
  const result = run(POOL.replace(
    'if (address(this).balance < balanceBefore) { revert(); }',
    'require(address(this).balance >= balanceBefore + fee);',
  ).replace('function flashLoan(uint256 amount)', 'function flashLoan(uint256 amount, uint256 fee)'));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: mirrored comparison flags (round 209)', () => {
  const result = run(POOL.replace(
    'if (address(this).balance < balanceBefore) { revert(); }',
    'if (balanceBefore > address(this).balance) { revert(); }',
  ));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: deposit through one internal helper flags (round 209)', () => {
  const result = run(POOL.replace(
    'function deposit() external payable { balances[msg.sender] += msg.value; }',
    'function deposit() external payable { _deposit(msg.sender, msg.value); }\n'
    + '  function _deposit(address who, uint256 amount) internal { balances[who] += amount; }',
  ));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: balance check without crediting deposit is silent (round 209)', () => {
  // The EthenaMinting-style legitimate balance guard:
  // no deposit ledger to re-enter through.
  const result = run(`contract Guard {
    function flashLoan(uint256 amount) external {
      uint256 balanceBefore = address(this).balance;
      (bool ok, ) = msg.sender.call{value: amount}("");
      require(ok);
      if (address(this).balance < balanceBefore) { revert(); }
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: deposit ledger without balance-verified loan is silent (round 209)', () => {
  const result = run(POOL.replace(
    'if (address(this).balance < balanceBefore) { revert(); }',
    'require(amount > 0);',
  ));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: pull repayment suppresses (round 209)', () => {
  // ERC3156/Aave shape: repayment pulled from the
  // borrower, even beside a balance check.
  const result = run(POOL.replace(
    'if (address(this).balance < balanceBefore) { revert(); }',
    'token.transferFrom(msg.sender, address(this), amount);\n'
    + '    if (address(this).balance < balanceBefore) { revert(); }',
  ).replace('mapping(address => uint256) public balances;',
    'mapping(address => uint256) public balances;\n  IERC20 token;'));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: shared reentrancy guard suppresses (round 209)', () => {
  const result = run(POOL
    .replace('function deposit() external payable', 'function deposit() external payable nonReentrant')
    .replace('function flashLoan(uint256 amount) external', 'function flashLoan(uint256 amount) external nonReentrant'));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: reentrancy guard on the loan alone does not suppress (round 209)', () => {
  const result = run(POOL.replace(
    'function flashLoan(uint256 amount) external',
    'function flashLoan(uint256 amount) external nonReentrant',
  ));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: access-controlled deposit is silent (round 209)', () => {
  const result = run(POOL.replace(
    'function deposit() external payable',
    'function deposit() external payable onlyOwner',
  ));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: access-controlled loan is silent (round 209)', () => {
  const result = run(POOL.replace(
    'function flashLoan(uint256 amount) external',
    'function flashLoan(uint256 amount) external onlyOwner',
  ));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: no withdraw path is silent (round 209)', () => {
  const result = run(POOL.replace(/function withdraw\(\)[\s\S]*?\n  \}/, ''));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: guard before the callback is silent (round 209)', () => {
  const result = run(POOL.replace(
    'IReceiver(msg.sender).execute{value: amount}();\n    if (address(this).balance < balanceBefore) { revert(); }',
    'if (address(this).balance < balanceBefore) { revert(); }\n    IReceiver(msg.sender).execute{value: amount}();',
  ));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: strict-equality balance guard is a different class (round 209)', () => {
  const result = run(POOL.replace(
    'if (address(this).balance < balanceBefore) { revert(); }',
    'if (address(this).balance != balanceBefore) { revert(); }',
  ));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: other F-04 corpus files are silent (round 209)', () => {
  for (const rel of [
    'damn-vulnerable-defi/naive-receiver/NaiveReceiverPool.sol',
    'damn-vulnerable-defi/selfie/SelfiePool.sol',
    'damn-vulnerable-defi/climber/ClimberVault.sol',
    'ethernaut/delegation/Delegation.sol',
    'ethernaut/force/Force.sol',
  ]) {
    const result = run(corpus(rel));
    assert.equal(result.findings.length, 0, rel);
    assert.equal(result.skipped, 0, rel);
  }
});
