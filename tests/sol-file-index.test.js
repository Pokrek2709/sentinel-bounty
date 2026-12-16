// Round 188 (F-01 cross-file half) — sol-file-index.js unit tests:
// the import-graph index the value-flow analysis resolves
// cross-file calls through. Every test pins a soundness rule:
// resolution follows real import statements and relative paths,
// never a guessed file name; ambiguity and unresolvable imports
// fail closed (null) instead of picking a definition.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const {
  buildFileIndex,
  scanImports,
  resolveImportPath,
  normalizePosix,
} = require('../src/detection/sol-file-index.js');

test('sol-file-index: scanImports reads every import form from the real tokenizer', () => {
  const imports = scanImports(`pragma solidity ^0.8.0;
// import {Ghost} from "./ghost.sol";
import {A, B} from "./a.sol";
import * as NS from "./b.sol";
import "./c.sol";
import {D as E} from './d.sol';
import "./e.sol" as F;
`);
  assert.deepEqual(imports.map((i) => i.path), [
    './a.sol', './b.sol', './c.sol', './d.sol', './e.sol',
  ]);
  assert.deepEqual(imports[0].symbols, ['A', 'B']);
  assert.equal(imports[0].namespace, null);
  assert.equal(imports[0].sideEffect, false);
  assert.equal(imports[1].namespace, 'NS');
  assert.equal(imports[1].symbols, null);
  assert.equal(imports[2].sideEffect, true);
  // `{D as E}` imports D (E is the local alias).
  assert.deepEqual(imports[3].symbols, ['D']);
  assert.equal(imports[4].namespace, 'F');
});

test('sol-file-index: resolveImportPath handles relative, root-relative, and remapped paths', () => {
  assert.equal(resolveImportPath('a/b/C.sol', './D.sol'), 'a/b/D.sol');
  assert.equal(resolveImportPath('a/b/C.sol', '../lib/D.sol'), 'a/lib/D.sol');
  assert.equal(resolveImportPath('a/b/C.sol', '../../D.sol'), 'D.sol');
  assert.equal(resolveImportPath('a/b/C.sol', 'src/lib/D.sol'), 'src/lib/D.sol');
  assert.equal(resolveImportPath('a/b/C.sol', '/src/D.sol'), 'src/D.sol');
  assert.equal(resolveImportPath('a/b/C.sol', '@oz/D.sol'), null);
  assert.equal(
    resolveImportPath('a/b/C.sol', '@oz/D.sol', [['@oz/', 'vendor/oz/']]),
    'vendor/oz/D.sol',
  );
  assert.equal(normalizePosix('./a/./b/../c'), 'a/c');
});

test('sol-file-index: resolveImport returns the target file contracts; single-contract files also expose functionsByName', () => {
  const index = buildFileIndex([
    { file: 'a/A.sol', content: 'import {B} from "./B.sol"; contract A is B { function f() external {} }' },
    { file: 'a/B.sol', content: 'contract B { uint256 public x; function g() internal returns (uint256) { return x; } }' },
  ]);
  assert.deepEqual(index.errors, []);
  const resolved = index.resolveImport('a/A.sol', './B.sol');
  assert.equal(resolved.file, 'a/B.sol');
  assert.equal(resolved.contractName, 'B');
  assert.equal(resolved.functionsByName.get('g').name, 'g');
  assert.ok(resolved.stateVars.has('x'));
  assert.equal(index.resolveImport('a/A.sol', './Missing.sol'), null);
  assert.equal(index.resolveImport('a/A.sol', '@oz/X.sol'), null);
  assert.deepEqual(index.listImports('a/A.sol'), ['./B.sol']);
});

test('sol-file-index: getBaseContract is unique-only globally, import-selected with a file', () => {
  const index = buildFileIndex([
    { file: 'v9/Foo.sol', content: 'contract Foo { function f() internal returns (uint256) { return 1; } }' },
    { file: 'anchor/Foo.sol', content: 'contract Foo { function f() internal returns (uint256) { return 2; } }' },
    { file: 'c/Child.sol', content: 'import {Foo} from "../v9/Foo.sol"; contract Child is Foo {}' },
  ]);
  // Two files define Foo: the global lookup is ambiguous.
  assert.equal(index.getBaseContract('Foo'), null);
  // The child's own import selects the v9 copy.
  const selected = index.getBaseContract('Foo', 'c/Child.sol');
  assert.equal(selected.file, 'v9/Foo.sol');
  // An unknown name resolves to nothing.
  assert.equal(index.getBaseContract('Nope'), null);
  assert.equal(index.getBaseContract('Foo', 'c/Unknown.sol'), null);
});

test('sol-file-index: resolveSymbol follows named and side-effect imports, never a namespace import', () => {
  const index = buildFileIndex([
    { file: 'a/A.sol', content: 'import {B} from "./B.sol"; import "./C.sol"; import * as NS from "./D.sol"; contract A {}' },
    { file: 'a/B.sol', content: 'contract B {}' },
    { file: 'a/C.sol', content: 'contract C {}' },
    { file: 'a/D.sol', content: 'contract D {}' },
  ]);
  assert.equal(index.resolveSymbol('a/A.sol', 'B').file, 'a/B.sol');
  assert.equal(index.resolveSymbol('a/A.sol', 'C').file, 'a/C.sol');
  // A namespace import does not bring the bare name in.
  assert.equal(index.resolveSymbol('a/A.sol', 'D'), null);
  // The file itself wins over its imports.
  assert.equal(index.resolveSymbol('a/A.sol', 'A').file, 'a/A.sol');
});

test('sol-file-index: resolveLibraryCall matches the receiver struct type, and fails on ambiguity or unresolvable imports', () => {
  const index = buildFileIndex([
    { file: 'b/Book.sol', content: 'import {Lib} from "./Lib.sol"; contract Book { Lib.State internal book; }' },
    { file: 'b/Lib.sol', content: 'library Lib { struct State { uint256 n; } function add(State storage self) internal returns (uint256 id) { id = ++self.n; } }' },
  ]);
  const shape = index.resolveLibraryCall('b/Book.sol', 'Lib.State', 'add');
  assert.equal(shape.fn.name, 'add');
  assert.equal(shape.contractName, 'Lib');
  assert.equal(shape.via, 'library');
  // A receiver of a different struct type does not match.
  assert.equal(index.resolveLibraryCall('b/Book.sol', 'Lib.Other', 'add'), null);
  // A method the library does not define does not resolve.
  assert.equal(index.resolveLibraryCall('b/Book.sol', 'Lib.State', 'nope'), null);
  // An unresolvable import fails the name-scan path closed.
  const index2 = buildFileIndex([
    { file: 'b/Book.sol', content: 'import {Lib} from "./Lib.sol"; import "@oz/X.sol"; contract Book { Lib.State internal book; }' },
    { file: 'b/Lib.sol', content: 'library Lib { struct State { uint256 n; } function add(State storage self) internal returns (uint256 id) { id = ++self.n; } }' },
  ]);
  // Type-directed (qualified) resolution still works: the
  // qualifier names the library exactly, so the unresolvable
  // @ import cannot hide a second `add`.
  assert.equal(index2.resolveLibraryCall('b/Book.sol', 'Lib.State', 'add').fn.name, 'add');
  // But the unqualified scan fails closed when any import is
  // unresolvable: a second matching library could hide there.
  assert.equal(index2.resolveLibraryCall('b/Book.sol', 'State', 'add'), null);
});

test('sol-file-index: resolveSuperFunction follows bases in linearization order', () => {
  const index = buildFileIndex([
    { file: 'c/Child.sol', content: 'import {A} from "./A.sol"; import {B} from "./B.sol"; contract Child is A, B { function f() external {} }' },
    { file: 'c/A.sol', content: 'contract A { function v() internal returns (uint256) { return 1; } }' },
    { file: 'c/B.sol', content: 'contract B { function v() internal returns (uint256) { return 2; } }' },
  ]);
  // `is A, B` linearizes Child, B, A: super.v() is B's v.
  // The bases resolve through the child's own imports.
  const shape = index.resolveSuperFunction('c/Child.sol', 'Child', 'v');
  assert.equal(shape.contractName, 'B');
  assert.equal(index.resolveSuperFunction('c/Child.sol', 'Child', 'missing'), null);
});

test('sol-file-index: a file that fails to parse is skipped, not fatal', () => {
  const index = buildFileIndex([
    { file: 'a/Good.sol', content: 'contract Good {}' },
    { file: 'a/Bad.sol', content: 'contract Bad { function f( }' },
  ]);
  assert.equal(index.errors.length, 1);
  assert.equal(index.errors[0].file, 'a/Bad.sol');
  assert.equal(index.getContract('a/Bad.sol', 'Bad'), null);
  assert.ok(index.getContract('a/Good.sol', 'Good'));
});

test('sol-file-index: resolveQualifiedCall resolves Lib.fn(...) through imports', () => {
  const index = buildFileIndex([
    { file: 'a/A.sol', content: 'import {Math} from "./Math.sol"; contract A {}' },
    { file: 'a/Math.sol', content: 'library Math { function max(uint256 a, uint256 b) internal returns (uint256) { return a; } }' },
  ]);
  const shape = index.resolveQualifiedCall('a/A.sol', 'Math', 'max');
  assert.equal(shape.fn.name, 'max');
  assert.equal(shape.via, 'library-qualified');
  assert.equal(index.resolveQualifiedCall('a/A.sol', 'Math', 'missing'), null);
  assert.equal(index.resolveQualifiedCall('a/A.sol', 'Nope', 'max'), null);
});

test('sol-file-index: resolveQualifiedCall with argc fails closed on ambiguous overloads (round 257)', () => {
  const index = buildFileIndex([
    { file: 'a/A.sol', content: 'import {Math} from "./Math.sol"; contract A {}' },
    {
      file: 'a/Math.sol',
      content: 'library Math {'
        + ' function max(uint256 a, uint256 b) internal pure returns (uint256) { return a; }'
        + ' function max(address a, address b) internal pure returns (address) { return a; }'
        + ' function min(uint256 a) internal pure returns (uint256) { return a; } }',
    },
  ]);
  // Unique at its arity resolves; ambiguous at its
  // arity and wrong arity resolve to null, while the
  // legacy no-argc lookup keeps its collapsed answer.
  assert.equal(index.resolveQualifiedCall('a/A.sol', 'Math', 'min', 1).fn.name, 'min');
  assert.equal(index.resolveQualifiedCall('a/A.sol', 'Math', 'max', 2), null);
  assert.equal(index.resolveQualifiedCall('a/A.sol', 'Math', 'min', 2), null);
  assert.equal(index.resolveQualifiedCall('a/A.sol', 'Math', 'max').fn.name, 'max');
  // The record keeps every overload for such consumers.
  assert.equal(index.getContract('a/Math.sol', 'Math').functions.length, 3);
});

// --- round 200: file-level constants --------------------------------------

test('sol-file-index: resolveFileConstant follows named imports (round 200)', () => {
  const index = buildFileIndex([
    { file: 'ssv/libraries/ClusterLib.sol', content: 'import {DEFAULT_EB_PER_VALIDATOR} from "../libraries/SSVCoreTypes.sol"; library ClusterLib {}' },
    { file: 'ssv/libraries/SSVCoreTypes.sol', content: 'uint256 constant DEFAULT_EB_PER_VALIDATOR = 32 ether;' },
  ]);
  const resolved = index.resolveFileConstant('ssv/libraries/ClusterLib.sol', 'DEFAULT_EB_PER_VALIDATOR');
  assert.equal(resolved.file, 'ssv/libraries/SSVCoreTypes.sol');
  assert.equal(resolved.declaration.name, 'DEFAULT_EB_PER_VALIDATOR');
});

test('sol-file-index: resolveFileConstant own file wins, non-constant not indexed (round 200)', () => {
  const index = buildFileIndex([
    { file: 'a/A.sol', content: 'uint256 constant K = 1; uint256 notConst = 2; contract A {}' },
  ]);
  assert.equal(index.resolveFileConstant('a/A.sol', 'K').file, 'a/A.sol');
  assert.equal(index.resolveFileConstant('a/A.sol', 'notConst'), null);
  assert.equal(index.resolveFileConstant('a/A.sol', 'missing'), null);
});

test('sol-file-index: resolveFileConstant fails closed on ambiguity and unresolvable imports (round 200)', () => {
  const ambiguous = buildFileIndex([
    { file: 'a/A.sol', content: 'import "./B.sol"; import "./C.sol"; contract A {}' },
    { file: 'a/B.sol', content: 'uint256 constant K = 1;' },
    { file: 'a/C.sol', content: 'uint256 constant K = 2;' },
  ]);
  assert.equal(ambiguous.resolveFileConstant('a/A.sol', 'K'), null);
  const unresolvable = buildFileIndex([
    { file: 'a/A.sol', content: 'import {K} from "./Missing.sol"; contract A {}' },
  ]);
  assert.equal(unresolvable.resolveFileConstant('a/A.sol', 'K'), null);
  const vetoed = buildFileIndex([
    { file: 'a/A.sol', content: 'import "./Missing.sol"; contract A {}' },
  ]);
  assert.equal(vetoed.resolveFileConstant('a/A.sol', 'K'), null);
});
