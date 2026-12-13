// Round 190 (F-01) — hash-commitment binding proof.
//
// The module proves that an entry function's struct parameter
// is registration-bound: the id is the keccak256 of the whole
// struct, the entry requires the slot non-empty before the
// op, a single creation function binds the id under an
// empty-slot require, and no other function can mint a
// binding. Positive cases use the real LidoLend shapes (the
// same-file Solidity keccak form and the cross-file assembly
// keccak form); negative cases each break exactly one
// conjunct, so a future change that weakens the proof fails
// loudly here.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const parseSolidity = require('../src/detection/sol-parser.js');
const { buildFileIndex } = require('../src/detection/sol-file-index.js');
const {
  proveHashCommitmentBound,
  proveValueBoundToParams,
  keyIsBoundId,
  analyzeHashCallee,
} = require('../src/detection/sol-hash-commitment.js');
const { walkExpression } = require('../src/detection/sol-guards.js');

// Contract maps for one parsed contract: functionsByName
// (last overload wins, the detector's convention),
// stateVars, and the state-variable nodes (constant lookup).
function contractMaps(contract) {
  return {
    functionsByName: new Map(
      (contract.functions || [])
        .filter((fn) => fn.kind === 'function' && fn.body)
        .map((fn) => [fn.name, fn]),
    ),
    stateVars: new Set((contract.stateVars || []).map((v) => v.name)),
    stateVarNodes: contract.stateVars || [],
  };
}

function parseContract(source, name) {
  const ast = parseSolidity(source);
  const contract = ast.body.find(
    (n) => n.type === 'ContractDefinition' && n.name === name,
  );
  assert.ok(contract, `contract ${name} not found`);
  return { contract, ...contractMaps(contract) };
}

// The same-file positive shape: the hash is a same-file
// `keccak256(abi.encode(p))`, the guard and the creation
// live in the same contract, and the accrual writes the
// guard field under the bound id (the H4 path).
const SAME_FILE = `
contract Lend {
    struct Params { address irm; address oracle; }
    struct Market { uint256 totalBorrowAssets; uint256 lastUpdate; }
    mapping(bytes32 => Market) public markets;
    mapping(bytes32 => Params) public idToParams;
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function id(Params memory p) internal pure returns (bytes32) {
        return keccak256(abi.encode(p));
    }
    function createMarket(Params memory p) external onlyOwner {
        bytes32 mid = id(p);
        require(markets[mid].lastUpdate == 0);
        markets[mid].lastUpdate = uint128(block.timestamp);
        idToParams[mid] = p;
    }
    function supply(Params memory p) external {
        bytes32 mid = id(p);
        require(markets[mid].lastUpdate != 0);
        _accrueInterest(p, mid);
    }
    function _accrueInterest(Params memory p, bytes32 mid) internal {
        uint256 rate = markets[mid].totalBorrowAssets;
        markets[mid].totalBorrowAssets += rate;
        markets[mid].lastUpdate = uint128(block.timestamp);
    }
}
`;

// Options for the positive same-file proof. `isGuarded`
// answers from the onlyOwner modifier — the production
// caller is the detector's hasAccessControl; here the
// modifier is the ground truth for the fixture.
function sameFileOptions(overrides) {
  const { contract, functionsByName, stateVars, stateVarNodes } = parseContract(SAME_FILE, 'Lend');
  void contract;
  return {
    fileIndex: null,
    file: 'Lend.sol',
    contractName: 'Lend',
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
    paramName: 'p',
    idName: 'mid',
    firstHopFunction: '_accrueInterest',
    isGuarded: (name) => name === 'createMarket',
    ...overrides,
  };
}

test('sol-hash-commitment: same-file hash proves the bound (round 190)', () => {
  const result = proveHashCommitmentBound(sameFileOptions());
  assert.equal(result.proved, true, result.reason);
  assert.equal(result.details.hash.form, 'solidity-abi-encode');
  assert.equal(result.details.hash.structType, 'Params');
  assert.equal(result.details.guard.map, 'markets');
  assert.equal(result.details.guard.field, 'lastUpdate');
  assert.equal(result.details.creation.function, 'createMarket');
  assert.equal(result.details.creation.bindingMap, 'idToParams');
  assert.deepEqual(result.details.creation.entries, ['createMarket']);
  assert.deepEqual(result.details.writers, [{ function: '_accrueInterest', key: 'mid' }]);
});

// The cross-file positive shape, faithful to the real
// LidoLend code: the hash lives in a library file and is
// computed in assembly over the whole 5-field struct
// (`keccak256(p, 5 * 32)`), the struct lives in an
// interface file, and the entry calls `p.id()`.
const IMORPHO = `
struct MarketParams {
    address loanToken;
    address collateralToken;
    address oracle;
    address irm;
    uint256 lltv;
}
type Id is bytes32;
`;

const MARKET_PARAMS_LIB = `
import { MarketParams } from "./IMorpho.sol";
library MarketParamsLib {
    uint256 internal constant MARKET_PARAMS_BYTES_LENGTH = 5 * 32;
    function id(MarketParams memory marketParams) internal pure returns (bytes32 marketParamsId) {
        assembly {
            marketParamsId := keccak256(marketParams, MARKET_PARAMS_BYTES_LENGTH)
        }
    }
}
`;

const LEND_CROSS_FILE = `
import { MarketParamsLib } from "./MarketParamsLib.sol";
import { MarketParams } from "./IMorpho.sol";
contract Lend {
    using MarketParamsLib for MarketParams;
    struct Market { uint256 totalBorrowAssets; uint256 lastUpdate; }
    mapping(bytes32 => Market) public market;
    mapping(bytes32 => MarketParams) public idToMarketParams;
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function _createMarket(MarketParams memory marketParams) internal {
        bytes32 id = marketParams.id();
        require(market[id].lastUpdate == 0);
        market[id].lastUpdate = uint128(block.timestamp);
        idToMarketParams[id] = marketParams;
    }
    function createMarket(MarketParams memory marketParams) external onlyOwner {
        _createMarket(marketParams);
    }
    function supply(MarketParams memory marketParams) external {
        bytes32 id = marketParams.id();
        require(market[id].lastUpdate != 0);
        _accrueInterest(marketParams, id);
    }
    function _accrueInterest(MarketParams memory marketParams, bytes32 id) internal {
        uint256 elapsed = block.timestamp - market[id].lastUpdate;
        if (marketParams.irm != address(0)) {
            uint256 rate = 7;
            market[id].totalBorrowAssets += rate;
        }
        market[id].lastUpdate = uint128(block.timestamp);
    }
}
`;

function crossFileOptions(overrides) {
  const index = buildFileIndex([
    { file: 'IMorpho.sol', content: IMORPHO },
    { file: 'MarketParamsLib.sol', content: MARKET_PARAMS_LIB },
    { file: 'Lend.sol', content: LEND_CROSS_FILE },
  ]);
  assert.deepEqual(index.errors, []);
  const { functionsByName, stateVars, stateVarNodes } = parseContract(LEND_CROSS_FILE, 'Lend');
  return {
    fileIndex: index,
    file: 'Lend.sol',
    contractName: 'Lend',
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
    paramName: 'marketParams',
    idName: 'id',
    firstHopFunction: '_accrueInterest',
    isGuarded: (name) => name === 'createMarket',
    ...overrides,
  };
}

test('sol-hash-commitment: cross-file assembly keccak proves the bound (round 190)', () => {
  const result = proveHashCommitmentBound(crossFileOptions());
  assert.equal(result.proved, true, result.reason);
  assert.equal(result.details.hash.form, 'assembly-keccak');
  assert.equal(result.details.hash.structType, 'MarketParams');
  assert.equal(result.details.hash.fieldCount, 5);
  assert.equal(result.details.hash.lengthBytes, '160');
  assert.deepEqual(result.details.hash.callee, {
    file: 'MarketParamsLib.sol', contract: 'MarketParamsLib', fn: 'id',
  });
  assert.equal(result.details.guard.map, 'market');
  assert.equal(result.details.guard.line, 22);
  assert.equal(result.details.creation.function, '_createMarket');
  assert.equal(result.details.creation.bindingMap, 'idToMarketParams');
  assert.deepEqual(result.details.writers, [{ function: '_accrueInterest', key: 'id' }]);
});

test('sol-hash-commitment: corpus fixture 39 honestly fails — it has the hash but no guard and no creation (round 190)', () => {
  const fixture = fs.readFileSync(
    path.join(__dirname, 'fixtures', 'fp-corpus', '39-access-control-accrue-interest-irm.sol'),
    'utf8',
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(fixture, 'LidoLend');
  const result = proveHashCommitmentBound({
    fileIndex: null,
    file: '39-access-control-accrue-interest-irm.sol',
    contractName: 'LidoLend',
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
    paramName: 'p',
    idName: 'mid',
    firstHopFunction: '_accrueInterest',
    isGuarded: () => true,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /no top-level require/);
});

// --- negative controls: each breaks exactly one conjunct ---

test('sol-hash-commitment: no entry guard fails H2 (round 190)', () => {
  const source = SAME_FILE.replace(
    '        require(markets[mid].lastUpdate != 0);\n', '',
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /no top-level require/);
});

test('sol-hash-commitment: unguarded creation fails H3 (round 190)', () => {
  const result = proveHashCommitmentBound(sameFileOptions({ isGuarded: () => false }));
  assert.equal(result.proved, false);
  assert.match(result.reason, /unguarded entry createMarket/);
});

test('sol-hash-commitment: no guard predicate fails H3 (round 190)', () => {
  const opts = sameFileOptions();
  delete opts.isGuarded;
  const result = proveHashCommitmentBound(opts);
  assert.equal(result.proved, false);
  assert.match(result.reason, /no guard predicate/);
});

test('sol-hash-commitment: a hash over one field fails H1 (round 190)', () => {
  const source = SAME_FILE.replace(
    'return keccak256(abi.encode(p));',
    'return keccak256(abi.encode(p.irm));',
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /hash shape not proved/);
});

test('sol-hash-commitment: an id taken straight from a caller parameter fails H1 (round 190)', () => {
  const source = SAME_FILE.replace(
    '    function supply(Params memory p) external {\n        bytes32 mid = id(p);',
    '    function supply(Params memory p, bytes32 mid) external {',
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /no assignment of mid/);
});

test('sol-hash-commitment: a second writer of the binding map fails H4 (round 190)', () => {
  const source = SAME_FILE.replace(
    '    function _accrueInterest(Params memory p, bytes32 mid) internal {',
    `    function rebind(Params memory p, bytes32 mid) external {
        idToParams[mid] = p;
    }
    function _accrueInterest(Params memory p, bytes32 mid) internal {`,
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /second writer of the binding map idToParams in rebind/);
});

test('sol-hash-commitment: a writer that computes its own key fails H4 (round 190)', () => {
  const source = SAME_FILE.replace(
    '    function _accrueInterest(Params memory p, bytes32 mid) internal {',
    `    function sneaky(Params memory p) external {
        bytes32 mid = id(p);
        markets[mid].lastUpdate = 1;
    }
    function _accrueInterest(Params memory p, bytes32 mid) internal {`,
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  // Round 203: the reason names both legitimate shapes;
  // `sneaky` has neither (its own id, but no slot guard).
  assert.match(result.reason, /neither one of its parameters nor its own hash-bound id behind a slot guard/);
});

test('sol-hash-commitment: a writer reachable from an unguarded entry fails H4 (round 190)', () => {
  const source = SAME_FILE.replace(
    '    function _accrueInterest(Params memory p, bytes32 mid) internal {',
    `    function poke(Params memory p) external {
        bytes32 mid = id(p);
        _accrueInterest(p, mid);
    }
    function _accrueInterest(Params memory p, bytes32 mid) internal {`,
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /reachable from poke, which fails the entry guard/);
});

test('sol-hash-commitment: an assembly keccak with a short length fails H1 (round 190)', () => {
  const lib = MARKET_PARAMS_LIB.replace('5 * 32', '4 * 32');
  const index = buildFileIndex([
    { file: 'IMorpho.sol', content: IMORPHO },
    { file: 'MarketParamsLib.sol', content: lib },
    { file: 'Lend.sol', content: LEND_CROSS_FILE },
  ]);
  assert.deepEqual(index.errors, []);
  const { functionsByName, stateVars, stateVarNodes } = parseContract(LEND_CROSS_FILE, 'Lend');
  const result = proveHashCommitmentBound({
    ...crossFileOptions(),
    fileIndex: index,
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /does not cover the whole struct/);
});

test('sol-hash-commitment: analyzeHashCallee on the assembly forms (round 190)', () => {
  const index = buildFileIndex([
    { file: 'IMorpho.sol', content: IMORPHO },
    { file: 'MarketParamsLib.sol', content: MARKET_PARAMS_LIB },
    { file: 'Lend.sol', content: LEND_CROSS_FILE },
  ]);
  const shape = index.resolveLibraryCall('Lend.sol', 'MarketParams', 'id');
  assert.ok(shape);
  const constantsOfFor = (anIndex) => (contractFile, contract) => {
    const rec = anIndex.getContract(contractFile, contract);
    if (!rec) return new Map();
    return new Map((rec.stateVarNodes || [])
      .filter((v) => v && v.name && v.initialValue)
      .map((v) => [v.name, v.initialValue]));
  };
  const ctx = { fileIndex: index, constantsOf: constantsOfFor(index) };
  const ok = analyzeHashCallee(shape, ctx);
  assert.equal(ok.ok, true);
  assert.equal(ok.form, 'assembly-keccak');
  assert.equal(ok.fieldCount, 5);
  assert.equal(ok.lengthBytes, '160');

  // A literal length is evaluated directly.
  const literalLib = MARKET_PARAMS_LIB.replace(
    'marketParamsId := keccak256(marketParams, MARKET_PARAMS_BYTES_LENGTH)',
    'marketParamsId := keccak256(marketParams, 160)',
  );
  const index2 = buildFileIndex([
    { file: 'IMorpho.sol', content: IMORPHO },
    { file: 'MarketParamsLib.sol', content: literalLib },
    { file: 'Lend.sol', content: LEND_CROSS_FILE },
  ]);
  const shape2 = index2.resolveLibraryCall('Lend.sol', 'MarketParams', 'id');
  const ok2 = analyzeHashCallee(shape2, { fileIndex: index2, constantsOf: constantsOfFor(index2) });
  assert.equal(ok2.ok, true);
  assert.equal(ok2.lengthBytes, '160');

  // An inline arithmetic length is evaluated too.
  const arithLib = MARKET_PARAMS_LIB.replace(
    'marketParamsId := keccak256(marketParams, MARKET_PARAMS_BYTES_LENGTH)',
    'marketParamsId := keccak256(marketParams, 5 * 32)',
  );
  const index3 = buildFileIndex([
    { file: 'IMorpho.sol', content: IMORPHO },
    { file: 'MarketParamsLib.sol', content: arithLib },
    { file: 'Lend.sol', content: LEND_CROSS_FILE },
  ]);
  const shape3 = index3.resolveLibraryCall('Lend.sol', 'MarketParams', 'id');
  const ok3 = analyzeHashCallee(shape3, { fileIndex: index3, constantsOf: constantsOfFor(index3) });
  assert.equal(ok3.ok, true);
  assert.equal(ok3.lengthBytes, '160');
});

// --- the value side ---

function findFirstWriteValue(fn) {
  let value = null;
  let lvalue = null;
  walkExpression(fn.body, (node) => {
    if (value !== null) return;
    if (node && node.type === 'AssignmentExpression' && node.operator === '+='
      && node.left && node.left.type === 'MemberExpression') {
      lvalue = node.left;
      value = node.right;
    }
  });
  return { lvalue, value };
}

test('sol-hash-commitment: the accrual value is bound to the bound params (round 190)', () => {
  const { functionsByName, stateVars } = parseContract(SAME_FILE, 'Lend');
  const accrue = functionsByName.get('_accrueInterest');
  const { lvalue, value } = findFirstWriteValue(accrue);
  assert.equal(keyIsBoundId(lvalue, 'mid'), true);
  const result = proveValueBoundToParams({
    fn: accrue, valueNode: value, functionsByName, stateVars,
    boundParamName: 'p', boundIdName: 'mid',
  });
  assert.equal(result.proved, true, result.reason);
  assert.equal(result.taint, 'state');
});

test('sol-hash-commitment: a value from an unbound parameter is not bound (round 190)', () => {
  const source = `
contract C {
    struct Params { address irm; }
    struct Market { uint256 totalBorrowAssets; uint256 lastUpdate; }
    mapping(bytes32 => Market) public markets;
    function _accrueInterest(Params memory p, bytes32 mid, uint256 amount) internal {
        markets[mid].totalBorrowAssets += amount;
    }
}
`;
  const { functionsByName, stateVars } = parseContract(source, 'C');
  const accrue = functionsByName.get('_accrueInterest');
  const { value } = findFirstWriteValue(accrue);
  const result = proveValueBoundToParams({
    fn: accrue, valueNode: value, functionsByName, stateVars,
    boundParamName: 'p', boundIdName: 'mid',
  });
  assert.equal(result.proved, false);
  assert.equal(result.taint, 'tainted');
});

test('sol-hash-commitment: a value through _msgSender refuses the proof (round 190)', () => {
  const source = `
contract C {
    struct Params { address irm; }
    struct Market { uint256 totalBorrowAssets; uint256 lastUpdate; }
    mapping(bytes32 => Market) public markets;
    function _accrueInterest(Params memory p, bytes32 mid) internal {
        uint256 amount = uint256(uint160(_msgSender()));
        markets[mid].totalBorrowAssets += amount;
    }
}
`;
  const { functionsByName, stateVars } = parseContract(source, 'C');
  const accrue = functionsByName.get('_accrueInterest');
  const { value } = findFirstWriteValue(accrue);
  const result = proveValueBoundToParams({
    fn: accrue, valueNode: value, functionsByName, stateVars,
    boundParamName: 'p', boundIdName: 'mid',
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /_msgSender/);
});

test('sol-hash-commitment: keyIsBoundId accepts only the bound id as key (round 190)', () => {
  const source = `
contract C {
    mapping(bytes32 => uint256) public m;
    mapping(address => uint256) public n;
    function f(bytes32 mid, bytes32 other) internal {
        m[mid] = 1;
        m[other] = 2;
        n[msg.sender] = 3;
    }
}
`;
  const { functionsByName } = parseContract(source, 'C');
  const fn = functionsByName.get('f');
  const lvalues = [];
  walkExpression(fn.body, (node) => {
    if (node && node.type === 'AssignmentExpression' && node.operator === '=') {
      lvalues.push(node.left);
    }
  });
  assert.equal(lvalues.length, 3);
  assert.equal(keyIsBoundId(lvalues[0], 'mid'), true);
  assert.equal(keyIsBoundId(lvalues[1], 'mid'), false);
  assert.equal(keyIsBoundId(lvalues[2], 'mid'), false);
  assert.equal(keyIsBoundId(lvalues[0], ''), false);
});

test('sol-hash-commitment: an id reassigned in the entry fails H1 (round 190)', () => {
  // The wiring hardening: a later reassignment could swap
  // the hashed id for a caller-chosen one between the guard
  // and the call, and the proof reads the first assignment.
  const source = SAME_FILE.replace(
    '        bytes32 mid = id(p);\n        require(markets[mid].lastUpdate != 0);',
    '        bytes32 mid = id(p);\n        mid = bytes32(0);\n        require(markets[mid].lastUpdate != 0);',
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /mid is assigned 2 times in the entry function/);
});

test('sol-hash-commitment: the hashed parameter reassigned in the entry fails H1 (round 190)', () => {
  // The call would then carry different params than the
  // ones that were hashed, so the binding no longer holds.
  const source = SAME_FILE.replace(
    '        bytes32 mid = id(p);\n        require(markets[mid].lastUpdate != 0);',
    '        bytes32 mid = id(p);\n        p = Params(address(0), address(0));\n        require(markets[mid].lastUpdate != 0);',
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /entry parameter p is reassigned/);
});

// --- round 203 (F-01): V10 coverage gaps --------------------------------
// The direct entry write (no hop), compound/delete
// guard-field writers, and a second direct entry writer.

test('sol-hash-commitment: a write directly in the entry proves with opPosition (round 203)', () => {
  // supply writes the guard field itself, behind the slot
  // guard — no hop toward a callee. H2 is proved against
  // the write's position, and H4 accepts supply as a
  // direct entry writer.
  const source = SAME_FILE.replace(
    '        _accrueInterest(p, mid);',
    '        markets[mid].lastUpdate = uint128(block.timestamp);',
  ).replace(`    function _accrueInterest(Params memory p, bytes32 mid) internal {
        uint256 rate = markets[mid].totalBorrowAssets;
        markets[mid].totalBorrowAssets += rate;
        markets[mid].lastUpdate = uint128(block.timestamp);
    }
`, '');
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const lines = source.split('\n');
  const supplyAt = lines.findIndex((x) => x.includes('function supply'));
  const writeLine = lines.findIndex((l, i) => i > supplyAt
    && l.includes('markets[mid].lastUpdate = uint128(block.timestamp);')) + 1;
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
    firstHopFunction: null,
    opPosition: { line: writeLine, column: 9 },
  });
  assert.equal(result.proved, true, result.reason);
  assert.deepEqual(result.details.directWriters, [{ function: 'supply', key: 'mid' }]);
});

test('sol-hash-commitment: a direct write before the slot guard fails H2 (round 203)', () => {
  const source = SAME_FILE.replace(
    '        require(markets[mid].lastUpdate != 0);\n        _accrueInterest(p, mid);',
    '        markets[mid].lastUpdate = uint128(block.timestamp);\n        require(markets[mid].lastUpdate != 0);',
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const lines = source.split('\n');
  const supplyAt = lines.findIndex((x) => x.includes('function supply'));
  const writeLine = lines.findIndex((l, i) => i > supplyAt
    && l.includes('markets[mid].lastUpdate = uint128(block.timestamp);')) + 1;
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
    firstHopFunction: null,
    opPosition: { line: writeLine, column: 9 },
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /entry guard does not precede the write in the entry/);
});

test('sol-hash-commitment: a second direct entry writer behind its own guard is legitimate (round 203)', () => {
  const source = SAME_FILE.replace(
    '    function _accrueInterest(Params memory p, bytes32 mid) internal {',
    `    function touch(Params memory p) external {
        bytes32 mid = id(p);
        require(markets[mid].lastUpdate != 0);
        markets[mid].lastUpdate = uint128(block.timestamp);
    }
    function _accrueInterest(Params memory p, bytes32 mid) internal {`,
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, true, result.reason);
  assert.deepEqual(result.details.directWriters, [{ function: 'touch', key: 'mid' }]);
});

test('sol-hash-commitment: a compound guard-field writer without a guard fails H4 (round 203)', () => {
  // Before round 203 findGuardFieldWrites collected only
  // `=` writes, so this `+=` mint was invisible to H4.
  const source = SAME_FILE.replace(
    '    function _accrueInterest(Params memory p, bytes32 mid) internal {',
    `    function sneaky(Params memory p) external {
        bytes32 mid = id(p);
        markets[mid].lastUpdate += 1;
    }
    function _accrueInterest(Params memory p, bytes32 mid) internal {`,
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /neither one of its parameters nor its own hash-bound id behind a slot guard/);
});

test('sol-hash-commitment: a delete of the guard field fails H4 (round 203)', () => {
  const source = SAME_FILE.replace(
    '    function _accrueInterest(Params memory p, bytes32 mid) internal {',
    `    function wipe(bytes32 mid) external {
        delete markets[mid].lastUpdate;
    }
    function _accrueInterest(Params memory p, bytes32 mid) internal {`,
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /operator delete, which can zero or reopen the slot/);
});

test('sol-hash-commitment: a -= guard-field write in the accrual fails H4 (round 203)', () => {
  const source = SAME_FILE.replace(
    '        markets[mid].lastUpdate = uint128(block.timestamp);\n    }\n}\n',
    '        markets[mid].lastUpdate -= 1;\n    }\n}\n',
  );
  const { functionsByName, stateVars, stateVarNodes } = parseContract(source, 'Lend');
  const result = proveHashCommitmentBound({
    ...sameFileOptions(),
    entryFn: functionsByName.get('supply'),
    functionsByName,
    stateVars,
    stateVarNodes,
  });
  assert.equal(result.proved, false);
  assert.match(result.reason, /operator -=, which can zero or reopen the slot/);
});
