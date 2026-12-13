// Tests for the Solidity subset parser
// (src/detection/sol-parser.js, round 108).
// The parser is tested on its own: valid contracts parse
// to the expected AST shape, and unsupported syntax fails
// loudly with a SolParseError — never silently skipped.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const parseSolidity = require('../src/detection/sol-parser.js');
const { SolParseError } = require('../src/detection/sol-parser.js');

function parse(source) {
  return parseSolidity(source);
}

test('parser: empty program and pragma-only program parse', () => {
  const empty = parse('');
  assert.equal(empty.type, 'Program');
  assert.deepEqual(empty.body, []);
  const pragma = parse('pragma solidity ^0.8.20;');
  assert.equal(pragma.body.length, 1);
  assert.equal(pragma.body[0].type, 'PragmaDirective');
});

test('parser: contract with state variables, mapping, and visibility', () => {
  const ast = parse(`
    contract Vault {
      mapping(address => uint256) public balances;
      uint256 public totalSupply;
      address private owner;
      bool internal paused;
    }
  `);
  const contract = ast.body[0];
  assert.equal(contract.type, 'ContractDefinition');
  assert.equal(contract.name, 'Vault');
  assert.deepEqual(
    contract.stateVars.map((v) => v.name),
    ['balances', 'totalSupply', 'owner', 'paused'],
  );
  assert.equal(contract.stateVars[0].typeText, 'mapping(address => uint256)');
});

test('parser: inheritance list with constructor arguments', () => {
  const ast = parse(`
    contract Token is ERC20("My Token", "MTK"), Ownable {
      uint256 public x;
    }
  `);
  const contract = ast.body[0];
  assert.deepEqual(contract.bases, ['ERC20', 'Ownable']);
});

test('parser: function header with visibility, mutability, modifiers, returns', () => {
  const ast = parse(`
    contract C {
      function f(uint256 a) external payable nonReentrant returns (uint256) {
        return a;
      }
    }
  `);
  const fn = ast.body[0].functions[0];
  assert.equal(fn.name, 'f');
  // Round 190 (F-01): params carry `location` (null for
  // value types) — the fresh-key rule needs it to tell a
  // `storage` parameter from a memory copy.
  assert.deepEqual(fn.params, [{ name: 'a', type: 'uint256', location: null }]);
  assert.deepEqual(fn.modifiers, ['nonReentrant']);
});

test('parser: function visibility is recorded (round 109)', () => {
  const ast = parse(`
    contract C {
      function a() external {}
      function b() public {}
      function c() internal {}
      function d() private {}
      function e() {}
    }
  `);
  const fns = ast.body[0].functions;
  assert.deepEqual(
    fns.map((f) => f.visibility),
    ['external', 'public', 'internal', 'private', null],
  );
});

test('parser: visibility is recorded when a modifier comes first (round 109)', () => {
  const ast = parse(`
    contract C {
      function f() nonReentrant external {}
      function g() public override {}
    }
  `);
  const fns = ast.body[0].functions;
  assert.deepEqual(fns.map((f) => f.visibility), ['external', 'public']);
  assert.deepEqual(fns[0].modifiers, ['nonReentrant']);
});

test('parser: revert statements — custom error, string reason, empty call (round 109)', () => {
  const ast = parse(`
    contract C {
      function f() external {
        if (msg.sender != owner) revert NotOwner();
        revert("failed");
        revert();
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  assert.equal(body[0].type, 'IfStatement');
  assert.equal(body[0].consequent.type, 'RevertStatement');
  assert.equal(body[0].consequent.argument.type, 'CallExpression');
  assert.equal(body[0].consequent.argument.callee.name, 'NotOwner');
  assert.equal(body[1].type, 'RevertStatement');
  // `revert("failed")` is a call to `revert` with the
  // reason string as its argument.
  assert.equal(body[1].argument.type, 'CallExpression');
  assert.equal(body[1].argument.callee.name, 'revert');
  assert.equal(body[1].argument.arguments[0].type, 'Literal');
  assert.equal(body[1].argument.arguments[0].value, 'failed');
  assert.equal(body[2].type, 'RevertStatement');
  assert.equal(body[2].argument.type, 'CallExpression');
  assert.equal(body[2].argument.callee.name, 'revert');
});

test('parser: constructor, receive, fallback', () => {
  const ast = parse(`
    contract C {
      constructor(address _owner) { owner = _owner; }
      receive() external payable {}
      fallback() external payable {}
    }
  `);
  const kinds = ast.body[0].functions.map((f) => f.kind);
  assert.deepEqual(kinds, ['constructor', 'receive', 'fallback']);
});

test('parser: interface functions without bodies are skipped', () => {
  const ast = parse(`
    interface IERC20 {
      function transfer(address to, uint256 amount) external returns (bool);
      function balanceOf(address account) external view returns (uint256);
    }
  `);
  const functions = ast.body[0].functions;
  assert.equal(functions.length, 2);
  assert.equal(functions[0].body, null);
  assert.equal(functions[1].body, null);
});

test('parser: call with value options parses to a CallExpression with options', () => {
  const ast = parse(`
    contract C {
      function f() external {
        (bool ok, ) = msg.sender.call{value: 1 ether}("");
        require(ok);
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  assert.equal(body.length, 2);
  const first = body[0];
  assert.equal(first.type, 'VariableDeclarationStatement');
  assert.deepEqual(first.declarations.map((d) => d.name), ['ok']);
  const call = first.initialValue;
  assert.equal(call.type, 'CallExpression');
  assert.equal(call.options.length, 1);
  assert.equal(call.options[0].key, 'value');
  assert.equal(call.options[0].value.unit, 'ether');
});

test('parser: tuple declaration and compound assignment', () => {
  const ast = parse(`
    contract C {
      uint256 public x;
      function f() external {
        (uint256 a, uint256 b) = (1, 2);
        x += a + b;
        x++;
        delete x;
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  assert.equal(body[0].type, 'VariableDeclarationStatement');
  assert.deepEqual(body[0].declarations.map((d) => d.name), ['a', 'b']);
  assert.equal(body[1].expression.type, 'AssignmentExpression');
  assert.equal(body[1].expression.operator, '+=');
  assert.equal(body[2].expression.type, 'UpdateExpression');
  assert.equal(body[3].expression.type, 'UnaryExpression');
  assert.equal(body[3].expression.operator, 'delete');
});

test('parser: if / for / while / do-while / unchecked / emit', () => {
  const ast = parse(`
    contract C {
      uint256 public x;
      event Done(uint256 value);
      function f() external {
        if (x > 0) { x -= 1; } else { x += 1; }
        for (uint256 i = 0; i < 3; i++) { x += i; }
        while (x < 10) { x++; }
        do { x++; } while (x < 5);
        unchecked { x += 1; }
        emit Done(x);
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  assert.deepEqual(
    body.map((s) => s.type),
    ['IfStatement', 'ForStatement', 'WhileStatement', 'DoWhileStatement', 'UncheckedBlock', 'EmitStatement'],
  );
});

test('parser: comments and strings never leak tokens', () => {
  const ast = parse(`
    contract C {
      // function fake() external { msg.sender.call{value: 1}(""); }
      /* balances[msg.sender] = 0; */
      string public s = "call{value: 1} transfer send";
      function f() external {}
    }
  `);
  const contract = ast.body[0];
  assert.equal(contract.stateVars.length, 1);
  assert.equal(contract.stateVars[0].name, 's');
  assert.equal(contract.functions.length, 1);
});

test('parser: msg.sender / msg.value / block.timestamp / tx.origin parse', () => {
  const ast = parse(`
    contract C {
      function f() external payable {
        require(msg.value > 0);
        require(block.timestamp > 0);
        require(tx.origin != address(0));
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  assert.equal(body.length, 3);
});

test('parser: struct / enum / event / error / using / import are structural', () => {
  const ast = parse(`
    import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
    using SafeMath for uint256;
    contract C {
      struct Point { uint256 x; uint256 y; }
      enum State { Open, Closed }
      event Done(uint256 value);
      error NotAllowed();
    }
  `);
  assert.equal(ast.body.length, 3);
  assert.deepEqual(
    ast.body.map((node) => node.type),
    ['ImportDirective', 'UsingDirective', 'ContractDefinition'],
  );
});

test('parser: inline assembly parses as an AssemblyStatement, contents skipped (round 128)', () => {
  const ast = parse('contract C { function f() external { assembly { mstore(0, 1) } } }');
  const body = ast.body[0].functions[0].body.body;
  assert.equal(body.length, 1);
  assert.equal(body[0].type, 'AssemblyStatement');
  // The Merkl shape (round 127): a benign mstore inside a
  // function that keeps parsing after the block.
  const ast2 = parse(`contract C {
    function f() external returns (uint256) {
      uint256 length = 3;
      assembly {
        mstore(0, length)
      }
      return length;
    }
  }`);
  const body2 = ast2.body[0].functions[0].body.body;
  assert.deepEqual(body2.map((node) => node.type), [
    'VariableDeclarationStatement',
    'AssemblyStatement',
    'ReturnStatement',
  ]);
});

test('parser: inline assembly with dialect, flags, nested braces, and a brace in a string (round 128)', () => {
  const ast = parse(`contract C {
    function f() external {
      assembly "evm" ("memory-safe") {
        function store(slot, value) {
          mstore(slot, value)
        }
        let s := "a } b"
        store(0, 1)
      }
    }
  }`);
  const body = ast.body[0].functions[0].body.body;
  assert.equal(body.length, 1);
  assert.equal(body[0].type, 'AssemblyStatement');
});

test('parser: try/catch with call options on the tried call (round 131)', () => {
  // The `{` after the tried call is call options ONLY when
  // a `(` follows its closing brace; the try body `{ }`
  // after the call is NOT options. Both forms must parse.
  const ast = parse('contract C { function f() external { try this.g{value: 1}() {} catch {} } }');
  const statement = ast.body[0].functions[0].body.body[0];
  assert.equal(statement.type, 'TryStatement');
  assert.equal(statement.expression.type, 'CallExpression');
  assert.ok(statement.expression.options);
  assert.equal(statement.expression.options[0].key, 'value');
});

test('parser: unbalanced braces fail loudly', () => {
  assert.throws(
    () => parse('contract C { function f() external { uint256 x = 1; }'),
    (error) => error instanceof SolParseError,
  );
});

test('parser: unterminated string fails loudly', () => {
  assert.throws(
    () => parse('contract C { string public s = "abc; }'),
    (error) => error instanceof SolParseError && /unterminated string/.test(error.message),
  );
});

test('parser: a bare type name as a statement is an expression, not a declaration', () => {
  const ast = parse(`
    contract C {
      function f() external {
        uint256(1);
      }
    }
  `);
  const statement = ast.body[0].functions[0].body.body[0];
  assert.equal(statement.type, 'ExpressionStatement');
  assert.equal(statement.expression.type, 'CallExpression');
});

test('parser: modifier definitions are kept on the contract (round 110)', () => {
  const ast = parse(`
    contract C {
      address public owner;
      modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
      }
      function f() external onlyOwner {
        total = 1;
      }
    }
  `);
  const contract = ast.body[0];
  assert.equal(contract.modifiers.length, 1);
  assert.equal(contract.modifiers[0].type, 'ModifierDefinition');
  assert.equal(contract.modifiers[0].name, 'onlyOwner');
  assert.equal(contract.modifiers[0].body.type, 'BlockStatement');
  // A contract without modifiers carries an empty array,
  // not an absent field.
  const bare = parse('contract D { function g() external {} }');
  assert.deepEqual(bare.body[0].modifiers, []);
});

test('parser: abstract contract parses like a contract (round 131)', () => {
  const ast = parse(`
    abstract contract Pool is VersionedInitializable, IPool {
      uint256 public x;
      function f() external virtual {}
    }
  `);
  const contract = ast.body[0];
  assert.equal(contract.type, 'ContractDefinition');
  assert.equal(contract.name, 'Pool');
  assert.equal(contract.functions.length, 1);
  assert.equal(contract.functions[0].name, 'f');
});

test('parser: member-access types in mappings and parameters (round 131)', () => {
  const ast = parse(`
    contract C {
      mapping(address => DataTypes.ReserveData) internal reserves;
      function f(DataTypes.ReserveCache memory cache, DataTypes.ReserveData storage reserve) external {
        uint256 y = cache.a;
      }
    }
  `);
  const contract = ast.body[0];
  assert.equal(contract.stateVars[0].typeText, 'mapping(address => DataTypes.ReserveData)');
  assert.deepEqual(
    contract.functions[0].params.map((p) => p.type),
    ['DataTypes.ReserveCache', 'DataTypes.ReserveData'],
  );
});

test('parser: try/catch parses, try body kept, catch bodies skipped (round 131)', () => {
  const ast = parse(`
    contract C {
      function f() external {
        try token.permit(msg.sender, address(this), 1, 0, 0, 0, 0) {
          uint256 ok = 1;
        } catch {}
        try other.call(abi.encode(1)) returns (bool success) {
        } catch Error(string memory reason) {
          total = 2;
        } catch (bytes memory data) {
          total = 3;
        }
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  assert.equal(body.length, 2);
  assert.equal(body[0].type, 'TryStatement');
  assert.equal(body[0].expression.type, 'CallExpression');
  assert.equal(body[0].body.body.length, 1);
  assert.equal(body[1].type, 'TryStatement');
  assert.equal(body[1].body.body.length, 0);
  // The catch bodies are skipped, not analyzed: the
  // `total = 2` / `total = 3` writes inside them are
  // not in the AST — a documented miss, same class as
  // the assembly skip (round 128).
  assert.equal(JSON.stringify(ast).includes('total = 2'), false);
});

test('parser: struct-constructor literals as call arguments (round 131)', () => {
  const ast = parse(`
    contract C {
      function f() external {
        DataTypes.ExecuteSupplyParams({
          user: msg.sender,
          amount: 1
        });
      }
    }
  `);
  const statement = ast.body[0].functions[0].body.body[0];
  assert.equal(statement.type, 'ExpressionStatement');
  assert.equal(statement.expression.type, 'CallExpression');
  const arg = statement.expression.arguments[0];
  assert.equal(arg.type, 'ObjectExpression');
  assert.deepEqual(arg.properties.map((p) => p.key), ['user', 'amount']);
});

test('parser: tuple assignments with elided elements (round 131)', () => {
  const ast = parse(`
    contract C {
      function f() external {
        (a, , , d) = getFlags();
        (, b) = getOther();
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  assert.equal(body.length, 2);
  const first = body[0].expression.left;
  assert.equal(first.type, 'TupleExpression');
  assert.equal(first.elements.length, 4);
  assert.equal(first.elements[0].name, 'a');
  assert.equal(first.elements[1], null);
  assert.equal(first.elements[2], null);
  assert.equal(first.elements[3].name, 'd');
  const second = body[1].expression.left;
  assert.equal(second.type, 'TupleExpression');
  assert.equal(second.elements[0], null);
  assert.equal(second.elements[1].name, 'b');
});

test('parser: named mapping keys parse (round 131)', () => {
  const ast = parse(`
    contract C {
      mapping(address user => mapping(address permittedPositionManager => bool)) internal positionManager;
      mapping(address => uint256) internal plain;
    }
  `);
  const contract = ast.body[0];
  assert.equal(contract.stateVars[0].typeText, 'mapping(address => mapping(address => bool))');
  assert.equal(contract.stateVars[1].typeText, 'mapping(address => uint256)');
});

test('parser: named mapping values parse (round 134)', () => {
  const ast = parse(`
    contract C {
      mapping(address account => bool value) public isDepositorWhitelisted;
      mapping(uint16 index => address adapter) public indexToAdapter;
      mapping(address vault => mapping(address adapter => bool status)) public isWhitelisted;
      mapping(address => uint256) internal plain;
    }
  `);
  const contract = ast.body[0];
  assert.equal(contract.stateVars[0].typeText, 'mapping(address => bool)');
  assert.equal(contract.stateVars[1].typeText, 'mapping(uint16 => address)');
  assert.equal(contract.stateVars[2].typeText, 'mapping(address => mapping(address => bool))');
  assert.equal(contract.stateVars[3].typeText, 'mapping(address => uint256)');
});

test('parser: array literal in expression parses (round 134)', () => {
  const ast = parse(`
    contract C {
      function f(uint256 idx) public returns (uint256[] memory) {
        uint256[] storage s;
        return idx > 0 ? s[idx] : [uint256(0), 0];
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  const ret = body[1].argument;
  assert.equal(ret.type, 'ConditionalExpression');
  assert.equal(ret.alternate.type, 'ArrayExpression');
  assert.equal(ret.alternate.elements.length, 2);
});

test('parser: tuple declaration parses (round 134)', () => {
  const ast = parse(`
    contract C {
      function f() public {
        (, bytes memory returnDataInternal) = address(this).call("");
        (uint256 a, bool b) = (1, true);
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  // A tuple declaration is a VariableDeclarationStatement
  // (see tryParseTupleDecl), not an assignment expression.
  assert.equal(body[0].type, 'VariableDeclarationStatement');
  assert.equal(body[0].declarations[0].name, null);
  assert.equal(body[0].declarations[1].name, 'returnDataInternal');
  assert.equal(body[1].declarations[0].name, 'a');
  assert.equal(body[1].declarations[1].name, 'b');
});

test('parser: empty tuple parses (round 134)', () => {
  const ast = parse(`
    contract C {
      function f() public {
        (bool s, bytes memory d) = abi.decode(new bytes(0), (bool, bytes));
        bytes memory e = abi.encodeCall(this.g, ());
      }
      function g() public {}
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  const call = body[1].declarations[0].initialValue;
  assert.equal(call.arguments[1].type, 'TupleExpression');
  assert.equal(call.arguments[1].elements.length, 0);
});

test('parser: modifier with override parses (round 156)', () => {
  // The exact PositionManager.sol:156,162 shapes (G-04a).
  const ast = parse(`
    contract C is Base {
      modifier onlyIfApproved(address caller, uint256 tokenId) override {
        _;
      }
      modifier onlyIfPoolManagerLocked() override {
        _;
      }
    }
  `);
  const modifiers = ast.body[0].modifiers;
  assert.equal(modifiers.length, 2);
  assert.equal(modifiers[0].name, 'onlyIfApproved');
  assert.equal(modifiers[0].override, true);
  assert.ok(modifiers[0].body);
  assert.equal(modifiers[1].name, 'onlyIfPoolManagerLocked');
  assert.equal(modifiers[1].override, true);
  assert.ok(modifiers[1].body);
});

test('parser: modifier with override and base list parses (round 156)', () => {
  const ast = parse(`
    contract C is Base {
      modifier m() override(Base, Other);
      modifier n() override(Base) {
        _;
      }
    }
  `);
  const modifiers = ast.body[0].modifiers;
  assert.equal(modifiers.length, 2);
  assert.equal(modifiers[0].name, 'm');
  assert.equal(modifiers[0].override, true);
  assert.equal(modifiers[0].body, null);
  assert.equal(modifiers[1].name, 'n');
  assert.equal(modifiers[1].override, true);
  assert.ok(modifiers[1].body);
});

test('parser: function virtual / override / mutability are recorded (round 174)', () => {
  // The base-dispatcher bridge (round 174) seeds from
  // same-contract internal functions declared `override`
  // and never fires on a view/pure entry, so the parser
  // must record all three flags on FunctionDefinition
  // nodes — before this round `virtual` and `override`
  // were consumed and dropped (modifiers already
  // recorded `override` since round 156).
  const ast = parse(`
    contract C is Base {
      function _handleAction(uint256 action) internal virtual override {}
      function _pay(uint256 amount) internal virtual override {}
      function _setSubscribed(uint256 tokenId) internal override {}
      function msgSender() public view override returns (address) { return address(0); }
      function plain() external {}
      function paid() external payable {}
      function pureFn() external pure returns (uint256) { return 1; }
    }
  `);
  const fns = ast.body[0].functions;
  const byName = Object.fromEntries(fns.map((fn) => [fn.name, fn]));
  assert.equal(byName._handleAction.virtual, true);
  assert.equal(byName._handleAction.override, true);
  assert.equal(byName._handleAction.visibility, 'internal');
  assert.equal(byName._handleAction.mutability, null);
  assert.equal(byName._pay.virtual, true);
  assert.equal(byName._pay.override, true);
  assert.equal(byName._setSubscribed.virtual, false);
  assert.equal(byName._setSubscribed.override, true);
  assert.equal(byName.msgSender.virtual, false);
  assert.equal(byName.msgSender.override, true);
  assert.equal(byName.msgSender.mutability, 'view');
  assert.equal(byName.plain.virtual, false);
  assert.equal(byName.plain.override, false);
  assert.equal(byName.plain.mutability, null);
  assert.equal(byName.paid.mutability, 'payable');
  assert.equal(byName.pureFn.mutability, 'pure');
});

test('parser: tuple type list with array types in abi.decode parses (round 156)', () => {
  // The exact BasicCallResolver.sol:80-83 shape (G-04b).
  const ast = parse(`
    contract C {
      function execute(bytes calldata data) external {
        (Call[] memory calls, Sweep[] memory sweeps) = abi.decode(data, (Call[], Sweep[]));
        (Call[][] memory nested) = abi.decode(data, (Call[][]));
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  assert.equal(body[0].type, 'VariableDeclarationStatement');
  assert.deepEqual(body[0].declarations.map((d) => d.name), ['calls', 'sweeps']);
  const decode = body[0].initialValue;
  assert.equal(decode.arguments[1].type, 'TupleExpression');
  assert.equal(decode.arguments[1].elements[0].type, 'TypeExpression');
  assert.equal(decode.arguments[1].elements[0].typeText, 'Call[]');
  assert.equal(decode.arguments[1].elements[1].typeText, 'Sweep[]');
  assert.equal(body[1].declarations[0].name, 'nested');
  const nestedDecode = body[1].initialValue;
  assert.equal(nestedDecode.arguments[1].type, 'TypeExpression');
  assert.equal(nestedDecode.arguments[1].typeText, 'Call[][]');
});

test('parser: member-access array type in a tuple type list parses (round 156)', () => {
  // Coordinator integration fix: the builder's G-04b check
  // only covered a bare name before `[` — a member-access
  // type (`DataTypes.X[]`) failed with the same `"]"` error.
  // The lookahead now walks `.name` segments first.
  const ast = parse(`
    contract C {
      function f(bytes calldata data) external {
        (DataTypes.X[] memory a, uint[] memory b) = abi.decode(data, (DataTypes.X[], uint[]));
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  const decode = body[0].initialValue;
  assert.equal(decode.arguments[1].type, 'TupleExpression');
  assert.equal(decode.arguments[1].elements[0].type, 'TypeExpression');
  assert.equal(decode.arguments[1].elements[0].typeText, 'DataTypes.X[]');
  assert.equal(decode.arguments[1].elements[1].typeText, 'uint[]');
  // A member-access index stays an index, not a type.
  const indexed = parse(`
    contract C {
      function f() public {
        (uint256 x, uint256 y) = (a.b[0], c.d[1]);
      }
    }
  `);
  const tuple = indexed.body[0].functions[0].body.body[0].initialValue;
  assert.equal(tuple.elements[0].type, 'MemberExpression');
  assert.equal(tuple.elements[0].computed, true);
  assert.equal(tuple.elements[1].type, 'MemberExpression');
});

test('parser: sized index in a tuple stays an index expression (round 156)', () => {
  // Only EMPTY brackets mark a type-list element (G-04b):
  // `[n]` must still parse as an index, never as a type.
  const ast = parse(`
    contract C {
      function f() public {
        (uint256 x, uint256 y) = (a[0], b[1]);
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  const tuple = body[0].initialValue;
  assert.equal(tuple.type, 'TupleExpression');
  assert.equal(tuple.elements[0].type, 'MemberExpression');
  assert.equal(tuple.elements[0].computed, true);
  assert.equal(tuple.elements[1].type, 'MemberExpression');
  assert.equal(tuple.elements[1].computed, true);
});

test('parser: layout at erc7201 on one line parses (round 156)', () => {
  // The exact IrmRouter.sol:18 shape (G-05a), plus a
  // numeric-slot form.
  const ast = parse(`
    contract IrmRouter layout at erc7201("lido.lend.storage.IrmRouter") is IIrmRouter, OwnerManagerBase {
      uint256 public x;
    }
    contract Slot layout at 0 is Base {
    }
  `);
  const router = ast.body[0];
  assert.equal(router.layoutAt.type, 'CallExpression');
  assert.equal(router.layoutAt.callee.name, 'erc7201');
  assert.equal(router.layoutAt.arguments[0].value, 'lido.lend.storage.IrmRouter');
  assert.deepEqual(router.bases, ['IIrmRouter', 'OwnerManagerBase']);
  const slot = ast.body[1];
  assert.equal(slot.layoutAt.type, 'Literal');
  assert.equal(slot.layoutAt.value, '0');
  assert.deepEqual(slot.bases, ['Base']);
});

test('parser: layout at erc7201 multi-line with bases parses (round 156)', () => {
  // The exact GuardianSignals.sol:29-32 shape (G-05a):
  // `layout at ...` on the declaration line, `is` and the
  // bases on the following lines.
  const ast = parse(`
    contract GuardianSignals layout at erc7201("lido.lend.storage.GuardianSignals")
        is
        AccessControlEnumerableUpgradeable,
        IGuardianSignals
    {
    }
  `);
  const contract = ast.body[0];
  assert.equal(contract.layoutAt.type, 'CallExpression');
  assert.equal(contract.layoutAt.callee.name, 'erc7201');
  assert.deepEqual(contract.bases, ['AccessControlEnumerableUpgradeable', 'IGuardianSignals']);
});

test('parser: free file-level constants parse (round 156)', () => {
  // The exact Constants.sol:5, MathLib.sol:4,6,
  // ConstantsLib.sol:17, SSVCoreTypes.sol:7,12 shapes (G-05b).
  const ast = parse(`
    type PackedETH is uint64;
    uint256 constant WAD = 1e18;
    int256 constant WAD_INT = int256(WAD);
    bytes32 constant DOMAIN_TYPEHASH = keccak256("EIP712Domain(uint256 chainId,address verifyingContract)");
    PackedETH constant PACKED_ETH_ZERO = PackedETH.wrap(0);
    uint8 constant VERSION_UNDEFINED = type(uint8).max;
  `);
  assert.equal(ast.body[0].type, 'UserDefinedValueTypeDefinition');
  const constants = ast.body.slice(1);
  assert.deepEqual(
    constants.map((c) => c.name),
    ['WAD', 'WAD_INT', 'DOMAIN_TYPEHASH', 'PACKED_ETH_ZERO', 'VERSION_UNDEFINED'],
  );
  assert.ok(constants.every((c) => c.type === 'StateVariableDeclaration'));
  assert.deepEqual(
    constants.map((c) => c.typeText),
    ['uint256', 'int256', 'bytes32', 'PackedETH', 'uint8'],
  );
  assert.equal(constants[0].initialValue.type, 'Literal');
  assert.equal(constants[0].initialValue.value, '1e18');
  assert.equal(constants[1].initialValue.type, 'CallExpression');
  assert.equal(constants[4].initialValue.type, 'MemberExpression');
});

test('parser: state variable with public override parses (round 156)', () => {
  // The exact OwnerManagerBase.sol:19,22 shapes (G-05c) —
  // the third `override` position found in the r153 set.
  const ast = parse(`
    contract C is Base {
      address public override owner;
      address public override manager;
      uint256 public override(Base) x;
    }
  `);
  assert.deepEqual(
    ast.body[0].stateVars.map((v) => v.name),
    ['owner', 'manager', 'x'],
  );
});

test('parser: user-defined value type inside a contract parses (round 156)', () => {
  // `type PackedSSV is uint64;` inside a contract (G-05d)
  // — mirrors the top-level case; the part carries no
  // analyzable code, so the contract parses and the state
  // variable after it is kept.
  const ast = parse(`
    contract C {
      type PackedSSV is uint64;
      PackedSSV public x;
    }
  `);
  assert.equal(ast.body[0].type, 'ContractDefinition');
  assert.deepEqual(ast.body[0].stateVars.map((v) => v.name), ['x']);
  assert.equal(ast.body[0].stateVars[0].typeText, 'PackedSSV');
});

test('parser: malformed new shapes still fail loudly (round 156)', () => {
  // Negative tests: syntax outside the subset still fails
  // with a SolParseError, never silently skipped.
  assert.throws(
    () => parse('contract C layout erc7201("x") {}'),
    (error) => error instanceof SolParseError,
  );
  assert.throws(
    () => parse('contract C { modifier m() overrides {} }'),
    (error) => error instanceof SolParseError,
  );
  assert.throws(
    () => parse('uint256 constant WAD = 1e18'),
    (error) => error instanceof SolParseError,
  );
});

test('parser: function type with visibility qualifier parses (round 180)', () => {
  // The exact VaultBridgeToken.sol:402 shape — a
  // `function(address, uint256) internal` callback passed
  // as a parameter. Before the fix the whole file failed
  // to parse (`expected ')' after parameters but found
  // "internal"`) and all 13 detectors errored on it.
  const ast = parse(`
    contract C {
      function _deposit(
        function(address, uint256) internal receiveUnderlyingToken,
        uint256 assets,
        uint32 destinationNetworkId
      ) internal returns (uint256 shares) {
        return assets;
      }
    }
  `);
  const fn = ast.body[0].functions[0];
  assert.equal(fn.name, '_deposit');
  assert.deepEqual(
    fn.params.map((p) => p.name),
    ['receiveUnderlyingToken', 'assets', 'destinationNetworkId'],
  );
  assert.equal(fn.params[0].type, 'function');
});

test('parser: function type with external, mutability, and returns parses (round 180)', () => {
  const ast = parse(`
    contract C {
      function g(function(uint256) external pure returns (bool) cb) external returns (bool) {
        return cb(1);
      }
      function h() internal returns (function(uint256) internal) {
        return _cb;
      }
      function(uint256) internal _cb;
    }
  `);
  const fns = ast.body[0].functions;
  assert.equal(fns[0].params[0].name, 'cb');
  assert.equal(fns[0].params[0].type, 'function');
  assert.equal(fns[1].name, 'h');
  assert.deepEqual(ast.body[0].stateVars.map((v) => v.name), ['_cb']);
  assert.equal(ast.body[0].stateVars[0].typeText, 'function');
});

test('parser: Solidity slices parse to SliceExpression — all four forms (round 192)', () => {
  const ast = parse(`
    contract C {
      bytes public data;
      function f(bytes calldata extraArgs, uint256 a, uint256 b) external returns (bytes memory) {
        bytes memory s1 = extraArgs[4:];
        bytes memory s2 = extraArgs[:b];
        bytes memory s3 = extraArgs[a:b];
        bytes memory s4 = extraArgs[:];
        return s1;
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  assert.equal(body.length, 5);
  const [s1, s2, s3, s4] = body.slice(0, 4).map((st) => st.declarations[0].initialValue);
  for (const s of [s1, s2, s3, s4]) assert.equal(s.type, 'SliceExpression');
  assert.equal(s1.object.name, 'extraArgs');
  assert.equal(s1.start.value, '4');
  assert.equal(s1.end, null);
  assert.equal(s2.start, null);
  assert.equal(s2.end.name, 'b');
  assert.equal(s3.start.name, 'a');
  assert.equal(s3.end.name, 'b');
  assert.equal(s4.start, null);
  assert.equal(s4.end, null);
});

test('parser: slice inside abi.decode call and chained slice-then-index parse (round 192)', () => {
  const ast = parse(`
    contract C {
      function g(bytes calldata extraArgs) external returns (uint256) {
        uint256 v = abi.decode(extraArgs[4:], (uint256));
        uint8 b = extraArgs[4:][0];
        return v + b;
      }
    }
  `);
  const body = ast.body[0].functions[0].body.body;
  const decodeCall = body[0].declarations[0].initialValue;
  assert.equal(decodeCall.type, 'CallExpression');
  assert.equal(decodeCall.arguments[0].type, 'SliceExpression');
  assert.equal(decodeCall.arguments[0].start.value, '4');
  assert.equal(decodeCall.arguments[0].end, null);
  const chained = body[1].declarations[0].initialValue;
  assert.equal(chained.type, 'MemberExpression');
  assert.equal(chained.computed, true);
  assert.equal(chained.object.type, 'SliceExpression');
});

test('parser: plain index access still parses to MemberExpression, not a slice (round 192)', () => {
  const ast = parse(`
    contract C {
      function f(uint256[] memory arr, uint256 i) external returns (uint256) {
        return arr[i];
      }
    }
  `);
  const ret = ast.body[0].functions[0].body.body[0].argument;
  assert.equal(ret.type, 'MemberExpression');
  assert.equal(ret.computed, true);
  assert.equal(ret.property.name, 'i');
});

// --- round 200: unit scaling + state-variable qualifiers ------------------

const { scaledLiteralValue } = require('../src/detection/sol-parser.js');

function literalOf(expr) {
  const ast = parse(`contract C { uint256 x = ${expr}; }`);
  return ast.body[0].stateVars[0].initialValue;
}

test('parser: scaledLiteralValue applies ether denominations (round 200)', () => {
  assert.equal(scaledLiteralValue(literalOf('1 wei')), 1n);
  assert.equal(scaledLiteralValue(literalOf('2 gwei')), 2n * 10n ** 9n);
  assert.equal(scaledLiteralValue(literalOf('1 ether')), 10n ** 18n);
  assert.equal(scaledLiteralValue(literalOf('32 ether')), 32n * 10n ** 18n);
  assert.equal(scaledLiteralValue(literalOf('1.5 ether')), 15n * 10n ** 17n);
  assert.equal(scaledLiteralValue(literalOf('0.5 gwei')), 5n * 10n ** 8n);
});

test('parser: scaledLiteralValue applies time units (round 200)', () => {
  assert.equal(scaledLiteralValue(literalOf('30 seconds')), 30n);
  assert.equal(scaledLiteralValue(literalOf('2 minutes')), 120n);
  assert.equal(scaledLiteralValue(literalOf('1 hours')), 3600n);
  assert.equal(scaledLiteralValue(literalOf('1 days')), 86400n);
  assert.equal(scaledLiteralValue(literalOf('1 weeks')), 604800n);
  assert.equal(scaledLiteralValue(literalOf('1 years')), 31536000n);
});

test('parser: scaledLiteralValue handles plain, exponent, hex, separators (round 200)', () => {
  assert.equal(scaledLiteralValue(literalOf('42')), 42n);
  assert.equal(scaledLiteralValue(literalOf('1e18')), 10n ** 18n);
  assert.equal(scaledLiteralValue(literalOf('1_000_000')), 1000000n);
  assert.equal(scaledLiteralValue(literalOf('0x10')), 16n);
  assert.equal(scaledLiteralValue(literalOf('2.5e2')), 250n);
});

test('parser: scaledLiteralValue fails closed on non-integer values (round 200)', () => {
  assert.equal(scaledLiteralValue(literalOf('1.5')), null);
  assert.equal(scaledLiteralValue(literalOf('1.5 wei')), null);
  assert.equal(scaledLiteralValue(literalOf('1e-3')), null);
  assert.equal(scaledLiteralValue(null), null);
  assert.equal(scaledLiteralValue({ type: 'Identifier', name: 'x' }), null);
});

test('parser: state-variable qualifiers are recorded (round 200)', () => {
  const ast = parse(`
    uint256 constant FILE_CONST = 32 ether;
    contract C {
      uint256 public constant K = 1 ether;
      uint256 immutable imm;
      uint256 plain;
    }
  `);
  assert.deepEqual(ast.body[0].qualifiers, ['constant']);
  const vars = ast.body[1].stateVars;
  assert.deepEqual(vars[0].qualifiers, ['public', 'constant']);
  assert.deepEqual(vars[1].qualifiers, ['immutable']);
  assert.deepEqual(vars[2].qualifiers, []);
});

test('parser: `error` usable as tuple-declaration name (round 216)', () => {
  const ast = parse(`
    contract C {
      function f(bytes32 h, bytes memory sig) public pure returns (bool) {
        (address recovered, ECDSA.RecoverError error,) = ECDSA.tryRecover(h, sig);
        return error == ECDSA.RecoverError.NoError && recovered != address(0);
      }
    }
  `);
  const fn = ast.body[0].functions[0];
  assert.equal(fn.body.body[0].declarations[1].name, 'error');
});

test('parser: `error` usable as variable name and identifier (round 216)', () => {
  const ast = parse(`
    contract C {
      function f() public pure returns (uint256) {
        uint256 error = 1;
        return error + 1;
      }
    }
  `);
  const fn = ast.body[0].functions[0];
  assert.equal(fn.body.body[0].declarations[0].name, 'error');
});

test('parser: adjacent string literals concatenate (round 217)', () => {
  const ast = parse(`
    contract C {
      string public constant S = "BatchPaymentIntent witness)"
        "BatchPaymentIntent(address from)"
        "Payment(address to)" "TokenPermissions(address token)";
      function f() public pure returns (string memory) {
        return "a" "b";
      }
    }
  `);
  const c = ast.body[0];
  assert.equal(c.stateVars[0].initialValue.value,
    'BatchPaymentIntent witness)BatchPaymentIntent(address from)Payment(address to)TokenPermissions(address token)');
});

test('parser: virtual modifier definition (round 217)', () => {
  const ast = parse(`
    contract C {
      modifier onlyFeeCaller() virtual {
        require(msg.sender == address(1), "no");
        _;
      }
      modifier m2() virtual override;
    }
  `);
  const mods = ast.body[0].modifiers;
  assert.equal(mods[0].virtual, true);
  assert.equal(mods[1].virtual, true);
  assert.equal(mods[1].override, true);
});
