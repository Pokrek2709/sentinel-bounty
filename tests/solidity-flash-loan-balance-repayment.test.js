// Round 209 — solidity-flash-loan-balance-repayment
// detector tests. Round 210 adds the ERC20 analogue:
// snapshot token.balanceOf(address(this)), deposit
// crediting after transferFrom, token withdraw, with
// the token proven the same across all three legs.
// Round 212 adds the remaining shapes: loan logic in
// an internal helper, deposit credit up to two hops,
// withdraw through a helper, config.token token
// expressions, per-token claimable mappings, a
// state-bool lock suppression, and a state snapshot.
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

// --- ERC20 form (round 210) ----------------------------------------------
// Synthetic fixtures only: no corpus label carries a
// verified ERC20 side-entrance case, so none is
// invented; the shape is pinned here instead.

const TOKEN_POOL = `interface IReceiver { function onFlashLoan(uint256 amount) external; }
contract TokenPool {
  IERC20 public token;
  mapping(address => uint256) public balances;
  function deposit(uint256 amount) external {
    token.transferFrom(msg.sender, address(this), amount);
    balances[msg.sender] += amount;
  }
  function withdraw() external {
    uint256 amount = balances[msg.sender];
    delete balances[msg.sender];
    token.transfer(msg.sender, amount);
  }
  function flashLoan(uint256 amount) external {
    uint256 balanceBefore = token.balanceOf(address(this));
    token.transfer(msg.sender, amount);
    IReceiver(msg.sender).onFlashLoan(amount);
    if (token.balanceOf(address(this)) < balanceBefore) { revert(); }
  }
}`;

test('flash-loan-balance-repayment: ERC20 side-entrance shape flags the guard (round 210)', () => {
  const result = run(TOKEN_POOL);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.cwe_id, 'CWE-841');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.evidence[0].variant, 'erc20');
  assert.equal(finding.evidence[0].token, 'token');
  assert.equal(finding.evidence[0].function, 'flashLoan');
  assert.equal(finding.evidence[0].depositFunction, 'deposit');
  assert.equal(finding.evidence[0].withdrawFunction, 'withdraw');
  assert.equal(finding.evidence[0].mapping, 'balances');
});

test('flash-loan-balance-repayment: ERC20 require form with fee term flags (round 210)', () => {
  const result = run(TOKEN_POOL.replace(
    'if (token.balanceOf(address(this)) < balanceBefore) { revert(); }',
    'require(token.balanceOf(address(this)) >= balanceBefore + fee);',
  ).replace('function flashLoan(uint256 amount)', 'function flashLoan(uint256 amount, uint256 fee)'));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: ERC20 deposit through one internal helper flags (round 210)', () => {
  const result = run(TOKEN_POOL.replace(
    'token.transferFrom(msg.sender, address(this), amount);\n    balances[msg.sender] += amount;',
    '_deposit(msg.sender, amount);',
  ).replace(
    'function withdraw()',
    'function _deposit(address who, uint256 amount) internal {\n'
    + '    token.transferFrom(who, address(this), amount);\n'
    + '    balances[who] += amount;\n  }\n  function withdraw()',
  ));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: ERC20 safeTransfer forms flag (round 210)', () => {
  const result = run(TOKEN_POOL
    .replace('token.transferFrom', 'token.safeTransferFrom')
    .replace('token.transfer(msg.sender, amount);\n  }\n  function flashLoan',
      'token.safeTransfer(msg.sender, amount);\n  }\n  function flashLoan')
    .replace('token.transfer(msg.sender, amount);\n    IReceiver',
      'token.safeTransfer(msg.sender, amount);\n    IReceiver'));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: ERC20 cast token flags (round 210)', () => {
  const result = run(TOKEN_POOL
    .replace('IERC20 public token;', 'address public tokenAddress;')
    .replaceAll('token.', 'IERC20(tokenAddress).'));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: ERC20 parameter token binds across legs (round 210)', () => {
  // The attacker passes the pool token to every entry.
  const result = run(TOKEN_POOL
    .replace('IERC20 public token;\n', '')
    .replace('function deposit(uint256 amount)', 'function deposit(IERC20 token, uint256 amount)')
    .replace('function withdraw()', 'function withdraw(IERC20 token)')
    .replace('function flashLoan(uint256 amount)', 'function flashLoan(IERC20 token, uint256 amount)'));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: ERC20 measured-delta credit still flags (round 210)', () => {
  // Crediting the measured balance delta credits the
  // same claimable amount the borrower deposited; it
  // does not break the conjunction.
  const result = run(TOKEN_POOL.replace(
    'token.transferFrom(msg.sender, address(this), amount);\n    balances[msg.sender] += amount;',
    'uint256 beforeBal = token.balanceOf(address(this));\n'
    + '    token.transferFrom(msg.sender, address(this), amount);\n'
    + '    uint256 received = token.balanceOf(address(this)) - beforeBal;\n'
    + '    balances[msg.sender] += received;',
  ));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: ERC20 balance check without crediting deposit is silent (round 210)', () => {
  const result = run(`interface IReceiver { function onFlashLoan(uint256 amount) external; }
  contract Guard {
    IERC20 public token;
    function flashLoan(uint256 amount) external {
      uint256 balanceBefore = token.balanceOf(address(this));
      token.transfer(msg.sender, amount);
      IReceiver(msg.sender).onFlashLoan(amount);
      if (token.balanceOf(address(this)) < balanceBefore) { revert(); }
    }
  }`);
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: ERC20 deposit ledger without balance-verified loan is silent (round 210)', () => {
  const result = run(TOKEN_POOL.replace(
    'if (token.balanceOf(address(this)) < balanceBefore) { revert(); }',
    'require(amount > 0);',
  ));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: ERC20 pull repayment suppresses (round 210)', () => {
  // ERC3156/Aave shape: repayment pulled from the
  // borrower, even beside a balance check.
  const result = run(TOKEN_POOL.replace(
    'if (token.balanceOf(address(this)) < balanceBefore) { revert(); }',
    'token.transferFrom(msg.sender, address(this), amount);\n'
    + '    if (token.balanceOf(address(this)) < balanceBefore) { revert(); }',
  ));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: ERC20 different token in deposit/withdraw is silent (round 210)', () => {
  const result = run(TOKEN_POOL
    .replace('IERC20 public token;', 'IERC20 public token;\n  IERC20 public other;')
    .replace('token.transferFrom', 'other.transferFrom')
    .replace('token.transfer(msg.sender, amount);\n  }\n  function flashLoan',
      'other.transfer(msg.sender, amount);\n  }\n  function flashLoan'));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: ERC20 different token in withdraw alone is silent (round 210)', () => {
  const result = run(TOKEN_POOL
    .replace('IERC20 public token;', 'IERC20 public token;\n  IERC20 public other;')
    .replace('token.transfer(msg.sender, amount);\n  }\n  function flashLoan',
      'other.transfer(msg.sender, amount);\n  }\n  function flashLoan'));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: ERC20 share accounting is silent (round 210)', () => {
  // ERC4626 shape: deposit mints shares instead of
  // crediting a claimable 1:1 mapping balance.
  const minted = run(TOKEN_POOL.replace(
    'balances[msg.sender] += amount;',
    '_mint(msg.sender, amount);',
  ));
  assert.equal(minted.findings.length, 0);
  // Crediting a computed share amount is not a 1:1
  // claim on the deposited tokens either.
  const shareCredit = run(TOKEN_POOL.replace(
    'balances[msg.sender] += amount;',
    'uint256 shares = amount * totalSupply / totalAssets;\n    balances[msg.sender] += shares;',
  ).replace('mapping(address => uint256) public balances;',
    'mapping(address => uint256) public balances;\n  uint256 public totalSupply;\n  uint256 public totalAssets;'));
  assert.equal(shareCredit.findings.length, 0);
});

test('flash-loan-balance-repayment: ERC20 shared reentrancy guard suppresses, loan-only does not (round 210)', () => {
  const shared = run(TOKEN_POOL
    .replace('function deposit(uint256 amount) external', 'function deposit(uint256 amount) external nonReentrant')
    .replace('function flashLoan(uint256 amount) external', 'function flashLoan(uint256 amount) external nonReentrant'));
  assert.equal(shared.findings.length, 0);
  const loanOnly = run(TOKEN_POOL.replace(
    'function flashLoan(uint256 amount) external',
    'function flashLoan(uint256 amount) external nonReentrant',
  ));
  assert.equal(loanOnly.findings.length, 1);
});

test('flash-loan-balance-repayment: ERC20 access-controlled deposit or loan is silent (round 210)', () => {
  const depositGated = run(TOKEN_POOL.replace(
    'function deposit(uint256 amount) external',
    'function deposit(uint256 amount) external onlyOwner',
  ));
  assert.equal(depositGated.findings.length, 0);
  const loanGated = run(TOKEN_POOL.replace(
    'function flashLoan(uint256 amount) external',
    'function flashLoan(uint256 amount) external onlyOwner',
  ));
  assert.equal(loanGated.findings.length, 0);
});

test('flash-loan-balance-repayment: ERC20 no withdraw path is silent (round 210)', () => {
  const result = run(TOKEN_POOL.replace(/function withdraw\(\)[\s\S]*?\n  \}/, ''));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: ERC20 guard before the callback is silent (round 210)', () => {
  const result = run(TOKEN_POOL.replace(
    'token.transfer(msg.sender, amount);\n    IReceiver(msg.sender).onFlashLoan(amount);\n    if (token.balanceOf(address(this)) < balanceBefore) { revert(); }',
    'if (token.balanceOf(address(this)) < balanceBefore) { revert(); }\n    token.transfer(msg.sender, amount);\n    IReceiver(msg.sender).onFlashLoan(amount);',
  ));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: ERC20 loan without a borrower callback is silent (round 210)', () => {
  const result = run(TOKEN_POOL.replace('IReceiver(msg.sender).onFlashLoan(amount);\n    ', ''));
  assert.equal(result.findings.length, 0);
});

// --- Round 212: remaining shapes ----------------------------------------
// Loan logic in an internal helper, deposit credit up
// to two internal hops, withdraw through a helper,
// `config.token` token expressions, per-token
// claimable mappings, a state-bool lock as a
// suppression, and a snapshot stored in state (the
// last was already reached by the round-209
// assignment rule; round 212 pins it and its
// negatives).

const LOAN_HELPER = `function flashLoan(uint256 amount) external { _flashLoan(amount); }
  function _flashLoan(uint256 amount) internal {
    uint256 balanceBefore = address(this).balance;
    IReceiver(msg.sender).execute{value: amount}();
    if (address(this).balance < balanceBefore) { revert(); }
  }`;
const LOAN_INLINE = `function flashLoan(uint256 amount) external {
    uint256 balanceBefore = address(this).balance;
    IReceiver(msg.sender).execute{value: amount}();
    if (address(this).balance < balanceBefore) { revert(); }
  }`;

test('flash-loan-balance-repayment: loan logic in an internal helper flags (round 212)', () => {
  const result = run(POOL.replace(LOAN_INLINE, LOAN_HELPER));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].function, 'flashLoan');
});

test('flash-loan-balance-repayment: pull repayment in the loan wrapper suppresses the helper loan (round 212)', () => {
  const result = run(POOL
    .replace('mapping(address => uint256) public balances;',
      'mapping(address => uint256) public balances;\n  IERC20 token;')
    .replace(LOAN_INLINE, LOAN_HELPER.replace(
      'function flashLoan(uint256 amount) external { _flashLoan(amount); }',
      'function flashLoan(uint256 amount) external {\n'
      + '    _flashLoan(amount);\n'
      + '    token.transferFrom(msg.sender, address(this), amount);\n  }',
    )));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: access-gated loan or deposit helper is silent (round 212)', () => {
  const loanGated = run(POOL.replace(LOAN_INLINE,
    LOAN_HELPER.replace('internal {', 'internal onlyOwner {')));
  assert.equal(loanGated.findings.length, 0);
  const depositGated = run(POOL.replace(
    'function deposit() external payable { balances[msg.sender] += msg.value; }',
    'function deposit() external payable { _deposit(msg.sender, msg.value); }\n'
    + '  function _deposit(address who, uint256 amount) internal onlyOwner { balances[who] += amount; }',
  ));
  assert.equal(depositGated.findings.length, 0);
});

test('flash-loan-balance-repayment: deposit credit two internal hops away flags, three does not (round 212)', () => {
  const twoHop = run(POOL.replace(
    'function deposit() external payable { balances[msg.sender] += msg.value; }',
    'function deposit() external payable { _depositA(msg.sender, msg.value); }\n'
    + '  function _depositA(address who, uint256 amount) internal { _depositB(who, amount); }\n'
    + '  function _depositB(address who, uint256 amount) internal { balances[who] += amount; }',
  ));
  assert.equal(twoHop.findings.length, 1);
  const threeHop = run(POOL.replace(
    'function deposit() external payable { balances[msg.sender] += msg.value; }',
    'function deposit() external payable { _a(msg.sender, msg.value); }\n'
    + '  function _a(address who, uint256 amount) internal { _b(who, amount); }\n'
    + '  function _b(address who, uint256 amount) internal { _c(who, amount); }\n'
    + '  function _c(address who, uint256 amount) internal { balances[who] += amount; }',
  ));
  assert.equal(threeHop.findings.length, 0);
});

test('flash-loan-balance-repayment: withdraw through an internal helper flags (round 212)', () => {
  const result = run(POOL
    .replace('(bool ok, ) = msg.sender.call{value: amount}("");\n    require(ok);',
      '_pay(msg.sender, amount);')
    .replace('function flashLoan',
      'function _pay(address to, uint256 amount) internal {\n'
      + '    (bool ok, ) = to.call{value: amount}("");\n'
      + '    require(ok);\n  }\n  function flashLoan'));
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].withdrawFunction, 'withdraw');
});

test('flash-loan-balance-repayment: access-controlled withdraw is silent (round 212)', () => {
  // The borrower cannot take the credited balance out.
  const result = run(POOL.replace(
    'function withdraw() external', 'function withdraw() external onlyOwner'));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: snapshot stored in state flags (round 212)', () => {
  const result = run(POOL
    .replace('mapping(address => uint256) public balances;',
      'mapping(address => uint256) public balances;\n  uint256 public balanceBefore;')
    .replace('uint256 balanceBefore = address(this).balance;',
      'balanceBefore = address(this).balance;'));
  assert.equal(result.findings.length, 1);
});

test('flash-loan-balance-repayment: state snapshot assigned outside the loan is silent (round 212)', () => {
  const result = run(POOL
    .replace('mapping(address => uint256) public balances;',
      'mapping(address => uint256) public balances;\n  uint256 public balanceBefore;')
    .replace('uint256 balanceBefore = address(this).balance;\n    ', '')
    .replace('function flashLoan',
      'function poke() external { balanceBefore = address(this).balance; }\n  function flashLoan'));
  assert.equal(result.findings.length, 0);
  const afterCallback = run(POOL
    .replace('mapping(address => uint256) public balances;',
      'mapping(address => uint256) public balances;\n  uint256 public balanceBefore;')
    .replace('uint256 balanceBefore = address(this).balance;\n    IReceiver(msg.sender).execute{value: amount}();',
      'IReceiver(msg.sender).execute{value: amount}();\n    balanceBefore = address(this).balance;'));
  assert.equal(afterCallback.findings.length, 0);
});

const LOCKED_POOL = POOL
  .replace('mapping(address => uint256) public balances;',
    'mapping(address => uint256) public balances;\n  bool public locked;')
  .replace('function deposit() external payable { balances[msg.sender] += msg.value; }',
    'function deposit() external payable { require(!locked); balances[msg.sender] += msg.value; }')
  .replace('uint256 balanceBefore = address(this).balance;',
    'locked = true;\n    uint256 balanceBefore = address(this).balance;')
  .replace('if (address(this).balance < balanceBefore) { revert(); }',
    'if (address(this).balance < balanceBefore) { revert(); }\n    locked = false;');

test('flash-loan-balance-repayment: state-bool lock suppresses (round 212)', () => {
  assert.equal(run(LOCKED_POOL).findings.length, 0);
  // Modifier form: the check lives in a modifier
  // defined in the contract, applied to the deposit.
  const modifierForm = run(LOCKED_POOL.replace(
    'function deposit() external payable { require(!locked); balances[msg.sender] += msg.value; }',
    'modifier notLocked() { require(!locked); _; }\n'
    + '  function deposit() external payable notLocked { balances[msg.sender] += msg.value; }',
  ));
  assert.equal(modifierForm.findings.length, 0);
  // Lock set in the wrapper, loan in the helper.
  const wrapperLock = run(LOCKED_POOL.replace(
    'function flashLoan(uint256 amount) external {\n'
    + '    locked = true;\n'
    + '    uint256 balanceBefore = address(this).balance;\n'
    + '    IReceiver(msg.sender).execute{value: amount}();\n'
    + '    if (address(this).balance < balanceBefore) { revert(); }\n'
    + '    locked = false;\n  }',
    'function flashLoan(uint256 amount) external {\n'
    + '    locked = true;\n'
    + '    _flashLoan(amount);\n'
    + '    locked = false;\n  }\n'
    + '  function _flashLoan(uint256 amount) internal {\n'
    + '    uint256 balanceBefore = address(this).balance;\n'
    + '    IReceiver(msg.sender).execute{value: amount}();\n'
    + '    if (address(this).balance < balanceBefore) { revert(); }\n  }',
  ));
  assert.equal(wrapperLock.findings.length, 0);
});

test('flash-loan-balance-repayment: ineffective locks still flag (round 212)', () => {
  // Deposit checks a different bool than the loan sets.
  const differentBool = run(LOCKED_POOL
    .replace('bool public locked;', 'bool public locked;\n  bool public paused;')
    .replace('require(!locked)', 'require(!paused)'));
  assert.equal(differentBool.findings.length, 1);
  // Lock set only after the callback.
  const lateLock = run(LOCKED_POOL
    .replace('locked = true;\n    uint256 balanceBefore', 'uint256 balanceBefore')
    .replace('IReceiver(msg.sender).execute{value: amount}();',
      'IReceiver(msg.sender).execute{value: amount}();\n    locked = true;'));
  assert.equal(lateLock.findings.length, 1);
  // Lock check after the credit can be skipped by an
  // intervening return, so it does not suppress.
  const lateCheck = run(LOCKED_POOL.replace(
    '{ require(!locked); balances[msg.sender] += msg.value; }',
    '{ balances[msg.sender] += msg.value; require(!locked); }',
  ));
  assert.equal(lateCheck.findings.length, 1);
  // Loan sets the lock but the deposit never checks it.
  const unchecked = run(LOCKED_POOL.replace(
    '{ require(!locked); balances[msg.sender] += msg.value; }',
    '{ balances[msg.sender] += msg.value; }',
  ));
  assert.equal(unchecked.findings.length, 1);
});

test('flash-loan-balance-repayment: ERC20 loan in a helper and deposit two hops away flag (round 212)', () => {
  const loanHelper = run(TOKEN_POOL.replace(
    'function flashLoan(uint256 amount) external {\n'
    + '    uint256 balanceBefore = token.balanceOf(address(this));\n'
    + '    token.transfer(msg.sender, amount);\n'
    + '    IReceiver(msg.sender).onFlashLoan(amount);\n'
    + '    if (token.balanceOf(address(this)) < balanceBefore) { revert(); }\n  }',
    'function flashLoan(uint256 amount) external { _flashLoan(amount); }\n'
    + '  function _flashLoan(uint256 amount) internal {\n'
    + '    uint256 balanceBefore = token.balanceOf(address(this));\n'
    + '    token.transfer(msg.sender, amount);\n'
    + '    IReceiver(msg.sender).onFlashLoan(amount);\n'
    + '    if (token.balanceOf(address(this)) < balanceBefore) { revert(); }\n  }',
  ));
  assert.equal(loanHelper.findings.length, 1);
  const depositTwoHop = run(TOKEN_POOL
    .replace('token.transferFrom(msg.sender, address(this), amount);\n    balances[msg.sender] += amount;',
      '_depositA(msg.sender, amount);')
    .replace('function withdraw()',
      'function _depositA(address who, uint256 amount) internal { _depositB(who, amount); }\n'
      + '  function _depositB(address who, uint256 amount) internal {\n'
      + '    token.transferFrom(who, address(this), amount);\n'
      + '    balances[who] += amount;\n  }\n  function withdraw()'));
  assert.equal(depositTwoHop.findings.length, 1);
});

test('flash-loan-balance-repayment: ERC20 withdraw helper binds the call-site token (round 212)', () => {
  const bound = run(TOKEN_POOL.replace(
    'token.transfer(msg.sender, amount);\n  }\n  function flashLoan',
    '_pay(token, msg.sender, amount);\n  }\n'
    + '  function _pay(IERC20 t, address to, uint256 amount) internal { t.transfer(to, amount); }\n'
    + '  function flashLoan',
  ));
  assert.equal(bound.findings.length, 1);
  // The same helper bound to a different token at the
  // call site never binds as a caller-chosen parameter.
  const other = run(TOKEN_POOL
    .replace('IERC20 public token;', 'IERC20 public token;\n  IERC20 public other;')
    .replace('token.transfer(msg.sender, amount);\n  }\n  function flashLoan',
      '_pay(other, msg.sender, amount);\n  }\n'
      + '  function _pay(IERC20 t, address to, uint256 amount) internal { t.transfer(to, amount); }\n'
      + '  function flashLoan'));
  assert.equal(other.findings.length, 0);
});

const CONFIG_POOL = `interface IReceiver { function onFlashLoan(uint256 amount) external; }
contract TokenPool {
  struct Config { IERC20 token; uint256 fee; }
  Config public config;
  mapping(address => uint256) public balances;
  function deposit(uint256 amount) external {
    config.token.transferFrom(msg.sender, address(this), amount);
    balances[msg.sender] += amount;
  }
  function withdraw() external {
    uint256 amount = balances[msg.sender];
    delete balances[msg.sender];
    config.token.transfer(msg.sender, amount);
  }
  function flashLoan(uint256 amount) external {
    uint256 balanceBefore = config.token.balanceOf(address(this));
    config.token.transfer(msg.sender, amount);
    IReceiver(msg.sender).onFlashLoan(amount);
    if (config.token.balanceOf(address(this)) < balanceBefore) { revert(); }
  }
}`;

test('flash-loan-balance-repayment: config.token token expression flags (round 212)', () => {
  const result = run(CONFIG_POOL);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].token, 'config.token');
  const cast = run(CONFIG_POOL
    .replace('struct Config { IERC20 token; uint256 fee; }',
      'struct Config { address tokenAddress; uint256 fee; }')
    .replaceAll('config.token.', 'IERC20(config.tokenAddress).'));
  assert.equal(cast.findings.length, 1);
});

test('flash-loan-balance-repayment: different config token in withdraw is silent (round 212)', () => {
  const result = run(CONFIG_POOL
    .replace('Config public config;', 'Config public config;\n  Config public otherConfig;')
    .replace('config.token.transfer(msg.sender, amount);\n  }\n  function flashLoan',
      'otherConfig.token.transfer(msg.sender, amount);\n  }\n  function flashLoan'));
  assert.equal(result.findings.length, 0);
});

const PER_TOKEN_POOL = TOKEN_POOL
  .replace('mapping(address => uint256) public balances;',
    'mapping(address => mapping(address => uint256)) public balances;')
  .replace('balances[msg.sender] += amount;',
    'balances[address(token)][msg.sender] += amount;')
  .replace('uint256 amount = balances[msg.sender];\n    delete balances[msg.sender];',
    'uint256 amount = balances[address(token)][msg.sender];\n'
    + '    delete balances[address(token)][msg.sender];');

test('flash-loan-balance-repayment: per-token claimable mapping flags in either key order (round 212)', () => {
  assert.equal(run(PER_TOKEN_POOL).findings.length, 1);
  const userFirst = run(PER_TOKEN_POOL.replaceAll(
    'balances[address(token)][msg.sender]', 'balances[msg.sender][address(token)]'));
  assert.equal(userFirst.findings.length, 1);
});

test('flash-loan-balance-repayment: per-token mapping keyed by a different token is silent (round 212)', () => {
  const result = run(PER_TOKEN_POOL
    .replace('IERC20 public token;', 'IERC20 public token;\n  IERC20 public other;')
    .replaceAll('balances[address(token)][msg.sender]', 'balances[address(other)][msg.sender]'));
  assert.equal(result.findings.length, 0);
});

test('flash-loan-balance-repayment: ERC20 state-bool lock suppresses and state snapshot flags (round 212)', () => {
  const locked = run(TOKEN_POOL
    .replace('mapping(address => uint256) public balances;',
      'mapping(address => uint256) public balances;\n  bool public locked;')
    .replace('token.transferFrom(msg.sender, address(this), amount);',
      'require(!locked);\n    token.transferFrom(msg.sender, address(this), amount);')
    .replace('uint256 balanceBefore = token.balanceOf(address(this));',
      'locked = true;\n    uint256 balanceBefore = token.balanceOf(address(this));'));
  assert.equal(locked.findings.length, 0);
  const stateSnapshot = run(TOKEN_POOL
    .replace('mapping(address => uint256) public balances;',
      'mapping(address => uint256) public balances;\n  uint256 public balanceBefore;')
    .replace('uint256 balanceBefore = token.balanceOf(address(this));',
      'balanceBefore = token.balanceOf(address(this));'));
  assert.equal(stateSnapshot.findings.length, 1);
});

test('flash-loan-balance-repayment: ERC20 measured-delta credit through a helper flags (round 212)', () => {
  const result = run(TOKEN_POOL
    .replace('token.transferFrom(msg.sender, address(this), amount);\n    balances[msg.sender] += amount;',
      'uint256 beforeBal = token.balanceOf(address(this));\n'
      + '    token.transferFrom(msg.sender, address(this), amount);\n'
      + '    uint256 received = token.balanceOf(address(this)) - beforeBal;\n'
      + '    _credit(msg.sender, received);')
    .replace('function withdraw()',
      'function _credit(address who, uint256 amount) internal { balances[who] += amount; }\n'
      + '  function withdraw()'));
  assert.equal(result.findings.length, 1);
});
