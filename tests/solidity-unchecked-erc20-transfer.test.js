// Round 139 — solidity-unchecked-erc20-transfer detector tests.
//
// The detector flags an ERC20 `transfer(to, amount)` (>= 2
// arguments) or `transferFrom(from, to, amount)` (>= 3
// arguments) call whose return value is never checked in
// the same function or modifier body. CWE-252 (Unchecked
// Return Value). The one-argument ETH `.transfer(x)`
// reverts on failure and is NOT a sink.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const detect = require('../src/detection/solidity-unchecked-erc20-transfer');
const { MAX_CONTENT_CHARS } = require('../src/detection/taint-engine');

const IDS = { session_id: 'session-1', target_id: 'target-1', asset_id: 'asset-1' };

function contract(body) {
  return `contract C {
  address public target;
  address public token;
  bool public ok;
  event Log(bool ok);

${body}
}`;
}

function finding(content) {
  const result = detect({ content, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  return result.findings[0];
}

function run(source) {
  const result = detect({ content: source, language: 'solidity', ...IDS });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  assert.deepEqual(result.errors, []);
  return result;
}

// --- positives -----------------------------------------------------------

test('unchecked-erc20-transfer: bare ERC20 transfer is flagged (round 139)', () => {
  const f = finding(contract(`
  function f(address to, uint256 amount) external {
    token.transfer(to, amount);
  }`));
  assert.equal(f.discovery_tool, 'solidity-unchecked-erc20-transfer');
  assert.equal(f.cwe_id, 'CWE-252');
  assert.equal(f.vulnerability_type, 'unchecked return value');
  assert.equal(f.severity, 'high');
  assert.match(f.title, /Unchecked/);
  assert.equal(f.evidence[0].kind, 'unchecked-erc20-transfer');
  assert.match(f.evidence[0].sink, /token\.transfer/);
  assert.match(f.finding_id, /^solidity-unchecked-erc20-transfer-[0-9a-f]{16}$/);
});

test('unchecked-erc20-transfer: bare ERC20 transferFrom is flagged (round 139)', () => {
  const f = finding(contract(`
  function f(address from, address to, uint256 amount) external {
    token.transferFrom(from, to, amount);
  }`));
  assert.match(f.evidence[0].sink, /token\.transferFrom/);
});

test('unchecked-erc20-transfer: transfer with more than 2 arguments is still a sink (round 139)', () => {
  const f = finding(contract(`
  function f(address to, uint256 amount) external {
    token.transfer(to, amount, 0);
  }`));
  assert.match(f.evidence[0].sink, /token\.transfer/);
});

test('unchecked-erc20-transfer: transfer assigned and never checked is flagged (round 139)', () => {
  const f = finding(contract(`
  function f(address to, uint256 amount) external {
    bool ok = token.transfer(to, amount);
  }`));
  assert.match(f.evidence[0].sink, /token\.transfer/);
});

test('unchecked-erc20-transfer: transferFrom assigned and never checked is flagged (round 139)', () => {
  const f = finding(contract(`
  function f(address from, address to, uint256 amount) external {
    bool ok = token.transferFrom(from, to, amount);
  }`));
  assert.match(f.evidence[0].sink, /token\.transferFrom/);
});

test('unchecked-erc20-transfer: transfer result used but not checked is flagged (round 139)', () => {
  const f = finding(contract(`
  function f(address to, uint256 amount) external {
    bool ok = token.transfer(to, amount);
    emit Log(ok);
  }`));
  assert.match(f.evidence[0].sink, /token\.transfer/);
});

test('unchecked-erc20-transfer: transfer result used in a ternary is not a check (round 139)', () => {
  const f = finding(contract(`
  function f(address to, uint256 amount) external returns (uint256) {
    bool ok = token.transfer(to, amount);
    return ok ? 1 : 0;
  }`));
  assert.match(f.evidence[0].sink, /token\.transfer/);
});

test('unchecked-erc20-transfer: checking only the second element of a tuple does not check the transfer (round 139)', () => {
  // A tuple binds only its FIRST named element (the
  // bool) to the call — a check on `ret` does not check
  // whether the transfer worked.
  const f = finding(contract(`
  function f(address to, uint256 amount) external {
    (bool ok, bytes memory ret) = token.transfer(to, amount);
    require(ret.length > 0);
  }`));
  assert.match(f.evidence[0].sink, /token\.transfer/);
});

test('unchecked-erc20-transfer: two unchecked transfers are two findings (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    token.transfer(to, amount);
    token.transfer(to, amount);
  }`));
  assert.equal(result.findings.length, 2);
});

test('unchecked-erc20-transfer: unchecked transfer in a modifier body is flagged (round 139)', () => {
  const f = finding(contract(`
  modifier m(address to, uint256 amount) {
    token.transfer(to, amount);
    _;
  }
  function f(address to, uint256 amount) external m(to, amount) {
  }`));
  assert.equal(f.evidence[0].function, 'm');
});

test('unchecked-erc20-transfer: a check in another function does not count (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external returns (bool) {
    bool ok = token.transfer(to, amount);
    return ok;
  }
  function g(address to, uint256 amount) external {
    bool ok = f(to, amount);
    require(ok);
  }`));
  assert.equal(result.findings.length, 1);
  assert.match(result.findings[0].evidence[0].sink, /token\.transfer/);
});

// --- negatives -----------------------------------------------------------

test('unchecked-erc20-transfer: require around the transfer is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    require(token.transfer(to, amount), "transfer failed");
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: assert around transferFrom is clean (round 139)', () => {
  const result = run(contract(`
  function f(address from, address to, uint256 amount) external {
    assert(token.transferFrom(from, to, amount));
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transfer in an if test is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    if (!token.transfer(to, amount)) revert();
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transfer in a while test is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    while (!token.transfer(to, amount)) { break; }
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transfer result returned is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external returns (bool) {
    return token.transfer(to, amount);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: assigned result checked with require is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    bool ok = token.transfer(to, amount);
    require(ok);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: assigned result checked with if-revert is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    bool ok = token.transfer(to, amount);
    if (!ok) revert();
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: tuple result checked via the bool is clean (round 139)', () => {
  const result = run(contract(`
  function f(address to, uint256 amount) external {
    (bool ok, bytes memory ret) = token.transfer(to, amount);
    require(ok);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: one-argument ETH transfer is not a sink — it reverts on failure (round 139)', () => {
  const result = run(contract(`
  function f() external {
    payable(target).transfer(1 ether);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transferFrom with only 2 arguments is not a sink (round 139)', () => {
  const result = run(contract(`
  function f(address from, address to) external {
    token.transferFrom(from, to);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: approve is out of scope (round 139)', () => {
  const result = run(contract(`
  function f(address spender, uint256 amount) external {
    token.approve(spender, amount);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: low-level .call is out of scope — it has its own detector (round 139)', () => {
  const result = run(contract(`
  function f() external {
    target.call{value: 1 ether}("");
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: low-level .send is out of scope — it has its own detector (round 139)', () => {
  const result = run(contract(`
  function f() external {
    payable(target).send(1 ether);
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transfer inside a comment is not flagged (round 139)', () => {
  const result = run(contract(`
  // token.transfer(to, amount);
  function f(uint256 x) external pure returns (uint256) {
    return x;
  }`));
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: transfer inside a string is not flagged (round 139)', () => {
  const result = run(contract(`
  function f() external pure returns (string memory) {
    return "token.transfer(to, amount)";
  }`));
  assert.equal(result.findings.length, 0);
});

// --- envelope ------------------------------------------------------------

test('unchecked-erc20-transfer: non-Solidity language is skipped (round 139)', () => {
  const result = detect({ content: 'x = token.transfer(a, b)', language: 'javascript', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: empty content is skipped (round 139)', () => {
  const result = detect({ content: '   ', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: unparseable content is skipped (round 139)', () => {
  const result = detect({ content: 'this is not solidity at all {{{', language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: content over the cap is skipped (round 139)', () => {
  const result = detect({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1), language: 'solidity', ...IDS });
  assert.equal(result.skipped, 1);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: batch input scans each record (round 139)', () => {
  const result = detect({
    tool: 'batch-tool',
    results: [
      { content: contract('  function f(address to, uint256 amount) external { token.transfer(to, amount); }'), language: 'solidity', ...IDS },
      { content: contract('  function g(uint256 x) external pure returns (uint256) { return x; }'), language: 'solidity', ...IDS },
    ],
  });
  assert.equal(result.skipped, 0);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
});

test('unchecked-erc20-transfer: non-object input throws DETECTOR_INVALID_INPUT (round 139)', () => {
  assert.throws(() => detect(null), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => detect('nope'), /DETECTOR_INVALID_INPUT/);
});

test('unchecked-erc20-transfer: finding_id is deterministic for the same input (round 139)', () => {
  const source = contract(`
  function f(address to, uint256 amount) external {
    token.transfer(to, amount);
  }`);
  const first = run(source);
  const second = run(source);
  assert.equal(first.findings.length, 1);
  assert.equal(second.findings.length, 1);
  assert.equal(first.findings[0].finding_id, second.findings[0].finding_id);
});

// --- revert proof (round 202) ---------------------------------------------
//
// An unchecked transfer is excused only when the receiver's
// static type resolves in the record's file bundle to a
// contract whose implementation provably never returns
// false. Interface receivers, known names, and SafeERC20
// `using` are not proof.

const REVERTING_TOKEN = `contract Token {
  mapping(address => uint256) public balanceOf;
  function transfer(address to, uint256 amount) public returns (bool) {
    _move(msg.sender, to, amount);
    return true;
  }
  function transferFrom(address from, address to, uint256 amount) public returns (bool) {
    _move(from, to, amount);
    return true;
  }
  function _move(address from, address to, uint256 amount) internal {
    if (balanceOf[from] < amount) revert();
    balanceOf[from] -= amount;
    balanceOf[to] += amount;
  }
}`;

function bundled(payerSource, files) {
  const result = detect({
    content: payerSource,
    filename: 'p/Payer.sol',
    files: [{ filename: 'p/Payer.sol', content: payerSource }, ...files],
    language: 'solidity',
    ...IDS,
  });
  assert.equal(result.skipped, 0, JSON.stringify(result.errors));
  return result;
}

test('unchecked-erc20-transfer: cross-file reverting token is excused (round 202)', () => {
  const payer = `import { Token } from './Token.sol';
contract Payer {
  Token public tok;
  function pay(address to, uint256 amount) external { tok.transfer(to, amount); }
  function payFrom(address from, address to, uint256 amount) external {
    tok.transferFrom(from, to, amount);
  }
}`;
  const result = bundled(payer, [{ filename: 'p/Token.sol', content: REVERTING_TOKEN }]);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: same-file reverting token is excused without a bundle (round 202)', () => {
  const result = run(`${REVERTING_TOKEN}
contract Payer {
  Token public tok;
  function pay(address to, uint256 amount) external { tok.transfer(to, amount); }
}`);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: cast, parameter, and local-cast receivers resolve (round 202)', () => {
  const payer = `import { Token } from './Token.sol';
contract Payer {
  function payCast(address t, address to, uint256 amount) external {
    Token(t).transfer(to, amount);
  }
  function payParam(Token tok, address to, uint256 amount) external {
    tok.transfer(to, amount);
  }
  function payLocal(address t, address to, uint256 amount) external {
    Token tok = Token(t);
    tok.transfer(to, amount);
  }
}`;
  const result = bundled(payer, [{ filename: 'p/Token.sol', content: REVERTING_TOKEN }]);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: inherited implementation and named-return pattern are excused (round 202)', () => {
  const token = `contract BaseToken {
  function transfer(address to, uint256 amount) public virtual returns (bool success) {
    success = true;
    if (amount == 0) return success;
  }
}
contract Token is BaseToken {}`;
  const payer = `import { Token } from './Token.sol';
contract Payer {
  Token public tok;
  function pay(address to, uint256 amount) external { tok.transfer(to, amount); }
}`;
  const result = bundled(payer, [{ filename: 'p/Token.sol', content: token }]);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: modifier reaching _ unconditionally keeps the proof (round 202)', () => {
  const token = `contract Token {
  bool public paused;
  modifier whenNotPaused() { if (paused) revert(); _; }
  function transfer(address to, uint256 amount) public whenNotPaused returns (bool) {
    return true;
  }
}`;
  const payer = `import { Token } from './Token.sol';
contract Payer {
  Token public tok;
  function pay(address to, uint256 amount) external { tok.transfer(to, amount); }
}`;
  const result = bundled(payer, [{ filename: 'p/Token.sol', content: token }]);
  assert.equal(result.findings.length, 0);
});

test('unchecked-erc20-transfer: return-false and mixed implementations stay flagged (round 202)', () => {
  const token = `contract Token {
  function transfer(address to, uint256 amount) public returns (bool) {
    if (amount == 0) return false;
    return true;
  }
  function transferFrom(address from, address to, uint256 amount) public returns (bool) {
    return false;
  }
}`;
  const payer = `import { Token } from './Token.sol';
contract Payer {
  Token public tok;
  function pay(address to, uint256 amount) external { tok.transfer(to, amount); }
  function payFrom(address from, address to, uint256 amount) external {
    tok.transferFrom(from, to, amount);
  }
}`;
  const result = bundled(payer, [{ filename: 'p/Token.sol', content: token }]);
  assert.equal(result.findings.length, 2);
});

test('unchecked-erc20-transfer: interface receiver stays flagged even with the implementation in the bundle (round 202)', () => {
  // The Ethena USDeSilo shape: the receiver is typed as an
  // interface and set from a constructor address; the token
  // implementation existing elsewhere in the bundle binds
  // nothing.
  const payer = `import { IERC20 } from './IERC20.sol';
contract Silo {
  IERC20 public immutable USDE;
  constructor(address usde) { USDE = IERC20(usde); }
  function withdraw(address to, uint256 amount) external { USDE.transfer(to, amount); }
}`;
  const iface = `interface IERC20 {
  function transfer(address to, uint256 amount) external returns (bool);
}`;
  const usde = REVERTING_TOKEN.replace('contract Token', 'contract USDe');
  const result = bundled(payer, [
    { filename: 'p/IERC20.sol', content: iface },
    { filename: 'p/USDe.sol', content: usde },
  ]);
  assert.equal(result.findings.length, 1);
});

test('unchecked-erc20-transfer: interface-cast receiver stays flagged (round 202)', () => {
  // The Usual shape: IWrappedMLike(x).transferFrom(...) with
  // only the interface in the bundle.
  const payer = `import { IWrappedMLike } from './interfaces/IWrappedMLike.sol';
contract UsualLike {
  address public wrappedM;
  function wrap(address account, uint256 amount) external {
    IWrappedMLike(wrappedM).transferFrom(account, address(this), amount);
  }
}`;
  const iface = `interface IWrappedMLike {
  function transferFrom(address from, address to, uint256 amount) external returns (bool success);
}`;
  const result = bundled(payer, [
    { filename: 'p/interfaces/IWrappedMLike.sol', content: iface },
  ]);
  assert.equal(result.findings.length, 1);
});

test('unchecked-erc20-transfer: implementation outside the bundle stays flagged (round 202)', () => {
  const payer = `import { Token } from './Token.sol';
contract Payer {
  Token public tok;
  function pay(address to, uint256 amount) external { tok.transfer(to, amount); }
}`;
  const result = bundled(payer, []);
  assert.equal(result.findings.length, 1);
});

test('unchecked-erc20-transfer: ambiguous token name stays flagged (round 202)', () => {
  const payer = `import { Token } from './a/Token.sol';
import { Token as OtherToken } from './b/Token.sol';
contract Payer {
  Token public tok;
  function pay(address to, uint256 amount) external { tok.transfer(to, amount); }
}`;
  // Two files define Token. The index records the original
  // symbol name for an aliased import, so a named import
  // plus an aliased import of the same name is ambiguous
  // to the resolver and fails closed; two side-effect
  // imports are ambiguous outright. Both stay flagged:
  const ambiguous = `import './a/Token.sol';
import './b/Token.sol';
contract Payer {
  Token public tok;
  function pay(address to, uint256 amount) external { tok.transfer(to, amount); }
}`;
  const other = REVERTING_TOKEN;
  assert.equal(bundled(payer, [
    { filename: 'p/a/Token.sol', content: REVERTING_TOKEN },
    { filename: 'p/b/Token.sol', content: other },
  ]).findings.length, 1);
  assert.equal(bundled(ambiguous, [
    { filename: 'p/a/Token.sol', content: REVERTING_TOKEN },
    { filename: 'p/b/Token.sol', content: other },
  ]).findings.length, 1);
});

test('unchecked-erc20-transfer: using SafeERC20 without safeTransfer stays flagged (round 202)', () => {
  const result = run(`interface IERC20 {
  function transfer(address to, uint256 amount) external returns (bool);
}
library SafeERC20 {
  function safeTransfer(IERC20 token, address to, uint256 amount) internal {}
}
contract Payer {
  using SafeERC20 for IERC20;
  IERC20 public tok;
  function pay(address to, uint256 amount) external { tok.transfer(to, amount); }
}`);
  assert.equal(result.findings.length, 1);
});

test('unchecked-erc20-transfer: fall-off-end, assembly, and conditional placeholder stay flagged (round 202)', () => {
  const shapes = [
    // Unnamed return, body falls off the end: default false.
    `contract Token {
  function transfer(address to, uint256 amount) public returns (bool) {
    if (amount == 0) return true;
  }
}`,
    // Assembly can return anything.
    `contract Token {
  function transfer(address to, uint256 amount) public returns (bool) {
    assembly { }
    return true;
  }
}`,
    // Modifier reaches _ only conditionally.
    `contract Token {
  bool public paused;
  modifier maybe() { if (!paused) { _; } }
  function transfer(address to, uint256 amount) public maybe returns (bool) {
    return true;
  }
}`,
    // Named return pinned only after a bare return.
    `contract Token {
  function transfer(address to, uint256 amount) public returns (bool success) {
    if (amount == 0) return;
    success = true;
  }
}`,
    // Unresolvable base could hide the implementation.
    `import { Missing } from './Missing.sol';
contract Token is Missing {}`,
  ];
  for (const token of shapes) {
    const payer = `import { Token } from './Token.sol';
contract Payer {
  Token public tok;
  function pay(address to, uint256 amount) external { tok.transfer(to, amount); }
}`;
    const result = bundled(payer, [{ filename: 'p/Token.sol', content: token }]);
    assert.equal(result.findings.length, 1, token);
  }
});

test('unchecked-erc20-transfer: reassigned local receiver stays flagged (round 202)', () => {
  const payer = `import { Token } from './Token.sol';
contract Payer {
  function pay(address t, address u, address to, uint256 amount) external {
    Token tok = Token(t);
    tok = Token(u);
    tok.transfer(to, amount);
  }
}`;
  const result = bundled(payer, [{ filename: 'p/Token.sol', content: REVERTING_TOKEN }]);
  assert.equal(result.findings.length, 1);
});
