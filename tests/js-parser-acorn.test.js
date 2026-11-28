// Tests for round 119 (Phase 5): the JavaScript parser is Acorn 8.19.0,
// vendored at `vendor/acorn/acorn.js`, behind a thin adapter in
// `src/detection/js-parser.js` that converts Acorn's ESTree output into
// the node shapes the taint engine consumes.
//
// These tests pin the decision: the constructs the hand-written subset
// parser could not parse (and therefore skipped, i.e. missed findings
// for) now parse; the adapter's shape contract holds; errors stay
// positioned JSParseErrors; parsing stays deterministic.
'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseJavaScript, JSParseError } = require('../src/detection/js-parser');
const vendoredAcorn = require('../vendor/acorn/acorn.js');

function collectTypes(node, out = new Set()) {
  if (!node || typeof node !== 'object') return out;
  if (typeof node.type === 'string') out.add(node.type);
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) value.forEach((child) => collectTypes(child, out));
    else collectTypes(value, out);
  }
  return out;
}

function findAll(node, type, out = []) {
  if (!node || typeof node !== 'object') return out;
  if (node.type === type) out.push(node);
  for (const value of Object.values(node)) {
    if (Array.isArray(value)) value.forEach((child) => findAll(child, type, out));
    else findAll(value, type, out);
  }
  return out;
}

// ------------------------------------------------------- previously unparsable

test('parser: constructs the subset parser skipped now parse', () => {
  const sources = [
    // Static blocks (ES2022).
    'class C { static { init(); } }',
    // Nested template literals (the most common real-world failure:
    // 7 repo files failed on this alone).
    'const s = `a${`b${c}d`}e`;',
    // Dynamic import.
    'async function f() { const m = await import("m"); return m; }',
    // Object getters and setters.
    'const o = { get x() { return 1; }, set x(v) {} };',
    // Bare `get` / `set` identifiers (round-101 keyword pins, retired).
    'const get = 1; const set = 2; get(o);',
    // import.meta.
    'const u = import.meta.url;',
    // debugger.
    'debugger;',
    // Export (module grammar).
    'const a = 1; export const x = 1; export default function f() {}; export { a };',
  ];
  for (const source of sources) {
    const program = parseJavaScript(source);
    assert.equal(program.type, 'Program', `parses: ${source}`);
  }
});

test('parser: module-only and script-only records both parse (grammar fallback)', () => {
  // Top-level await: module grammar.
  assert.equal(parseJavaScript('const x = await fetch(u);').type, 'Program');
  // `with`: rejected in strict (module) mode, accepted as a script.
  assert.equal(parseJavaScript('with (o) { f(x); }').type, 'Program');
  // Top-level return: script only.
  assert.equal(parseJavaScript('function f() { return 1; } return f();').type, 'Program');
});

// ------------------------------------------------------- adapter shape contract

test('parser: optional chains unwrap to plain MemberExpressions (no ChainExpression)', () => {
  const program = parseJavaScript('const x = a?.b?.c; const y = a?.();');
  assert.equal(collectTypes(program).has('ChainExpression'), false, 'no ChainExpression nodes survive');
  const members = findAll(program, 'MemberExpression');
  assert.ok(members.length >= 2, 'members present');
  assert.ok(members.every((m) => m.optional === true), 'chain members carry optional: true');
});

test('parser: class bodies unwrap to member arrays; fields become ClassFields', () => {
  const program = parseJavaScript('class C { x = 1; static y = 2; #p = 3; m() { return this.#p; } }');
  const cls = findAll(program, 'ClassDeclaration')[0];
  assert.ok(Array.isArray(cls.body), 'class body is the member array directly');
  assert.equal(collectTypes(program).has('ClassBody'), false, 'no ClassBody nodes survive');
  assert.equal(collectTypes(program).has('PropertyDefinition'), false, 'no PropertyDefinition nodes survive');
  const fields = findAll(program, 'ClassField');
  assert.equal(fields.length, 3, 'three class fields');
  assert.equal(fields[0].init.value, 1, 'field init kept as init');
  assert.equal(fields[1].static, true, 'static flag kept');
  assert.equal(fields[2].key.type, 'PrivateIdentifier', 'private field key kept');
});

test('parser: MethodDefinition carries async/generator from its function value', () => {
  const program = parseJavaScript('class C { async m() {} *g() {} }');
  const methods = findAll(program, 'MethodDefinition');
  assert.equal(methods.length, 2);
  assert.equal(methods[0].async, true, 'async copied up');
  assert.equal(methods[1].generator, true, 'generator copied up');
});

test('parser: positions are 1-based line and column on every node', () => {
  const program = parseJavaScript('function h(d) {\n  const s = `a${yaml.load(d)}b`;\n}');
  assert.equal(program.line, 1);
  assert.equal(program.column, 1);
  const call = findAll(program, 'CallExpression')[0];
  assert.equal(call.line, 2, 'interpolation call line');
  assert.equal(call.column, 17, 'interpolation call column (1-based)');
});

test('parser: regex and BigInt literal values are strings (hand-parser behavior)', () => {
  const regex = parseJavaScript('const r = /a+b/g;').body[0].declarations[0].init;
  assert.equal(regex.type, 'Literal');
  assert.equal(regex.value, '/a+b/g', 'regex value is its source text');
  const big = parseJavaScript('const x = 10n;').body[0].declarations[0].init;
  assert.equal(big.value, '10n', 'BigInt value is its source text');
});

test('parser: adapter output carries no loc/start/end (round 120 fresh objects)', () => {
  // The round-120 adapter builds fresh objects instead of mutating
  // Acorn's nodes, and drops loc/start/end rather than deleting
  // them: no consumer reads them (the engine reads only
  // line/column). Every node in the tree must be free of them,
  // and the returned AST must share nothing with Acorn's output
  // (mutating the returned tree must not affect a fresh parse).
  const program = parseJavaScript('class C { x = 1; async m() { return /a/; } } const y = 10n;');
  const seen = new Set();
  (function walk(node) {
    if (!node || typeof node !== 'object' || seen.has(node)) return;
    seen.add(node);
    assert.equal('loc' in node, false, `no loc on ${node.type}`);
    assert.equal('start' in node, false, `no start on ${node.type}`);
    assert.equal('end' in node, false, `no end on ${node.type}`);
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) value.forEach(walk);
      else walk(value);
    }
  })(program);
  const first = parseJavaScript('const a = 1;');
  first.body[0].declarations[0].id.name = 'MUTATED';
  assert.equal(parseJavaScript('const a = 1;').body[0].declarations[0].id.name, 'a');
});

// ------------------------------------------------------- safety properties

test('parser: malformed input still throws a positioned JSParseError', () => {
  for (const source of ['const x = ;', 'function f( {', 'const a = [1, 2;', 'if (x) { yaml.load(x); ']) {
    assert.throws(() => parseJavaScript(source), (error) => {
      assert.ok(error instanceof JSParseError, 'must be a JSParseError');
      assert.ok(Number.isInteger(error.line) && error.line >= 1, 'must carry a line');
      assert.ok(Number.isInteger(error.column) && error.column >= 1, 'must carry a column');
      return true;
    }, `should reject: ${source}`);
  }
});

test('parser: parsing is deterministic, including for BigInt (JSON-serializable AST)', () => {
  for (const source of [
    'const x = a?.b ?? c; class C { #p = 1; m() { return this.#p; } }',
    'const x = 10n; const r = /a+b/g;',
    'import def, { load } from "yaml"; const f = async (d) => { const y = await load(d); return y; };',
  ]) {
    const first = JSON.stringify(parseJavaScript(source));
    const second = JSON.stringify(parseJavaScript(source));
    assert.equal(first, second, `deterministic: ${source}`);
  }
});

test('parser: the vendored Acorn copy loads and parses standalone', () => {
  assert.equal(typeof vendoredAcorn.parse, 'function', 'vendored Acorn exposes parse');
  const program = vendoredAcorn.parse('const x = 1;', { ecmaVersion: 'latest' });
  assert.equal(program.type, 'Program', 'vendored Acorn parses on its own');
  assert.equal(program.body[0].type, 'VariableDeclaration');
});
