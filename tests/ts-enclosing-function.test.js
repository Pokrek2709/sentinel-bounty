// Enclosing TypeScript / JavaScript function spans (round
// 165, G-14): the span scanner behind
// ts-attestor-balance-delta. It finds function definitions
// (class methods with return types, arrow assignments,
// function declarations, plain methods, getters) and
// brace-matches each body while blanking strings, template
// literals, regex literals, and comments — so a brace inside
// any of those never moves a span.
//
// Test code excerpts only; no snippet here is executed by
// the scanner or the tests — the scanner matches text.
'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const {
  parseTsFunctionSpans,
  enclosingTsFunction,
  enclosingFunctionInSpans,
} = require('../src/detection/ts-enclosing-function');

test('ts-enclosing-function: a class method with a multi-line signature and a return type spans its body', () => {
  const content = [
    'export class SolanaVm {',
    '  public async getSolverPaidAmount(',
    '    chainId: string,',
    '    payment: {',
    '      currency: string;',
    '      orderId: string;',
    '    },',
    '  ): Promise<bigint> {',
    '    const x = 1;',
    '    return 0n;',
    '  }',
    '}',
    '',
  ].join('\n');
  const spans = parseTsFunctionSpans(content);
  assert.deepEqual(spans, [{ name: 'getSolverPaidAmount', start: 2, end: 11 }]);
  assert.equal(enclosingTsFunction(content, 9), 'getSolverPaidAmount');
  assert.equal(enclosingTsFunction(content, 1), null);
});

test('ts-enclosing-function: an object-type return annotation does not confuse the body brace', () => {
  const content = [
    'function describe(id: string): { label: string } {',
    '  return { label: id };',
    '}',
    '',
  ].join('\n');
  const spans = parseTsFunctionSpans(content);
  assert.deepEqual(spans, [{ name: 'describe', start: 1, end: 3 }]);
});

test('ts-enclosing-function: a generic return type with a comma spans the body', () => {
  const content = [
    'async function load(key: string): Promise<Map<string, number>> {',
    '  return new Map();',
    '}',
    '',
  ].join('\n');
  const spans = parseTsFunctionSpans(content);
  assert.deepEqual(spans, [{ name: 'load', start: 1, end: 3 }]);
});

test('ts-enclosing-function: arrow assignments, function expressions, and plain functions span their bodies', () => {
  const content = [
    'const getAmount = async (tx: any) => {',
    '  return 1n;',
    '};',
    'const handler = (e: any) => {',
    '  return e;',
    '};',
    'const run = function (x: number) {',
    '  return x;',
    '};',
    'function plain(a: number, b: number) {',
    '  return a + b;',
    '}',
    '',
  ].join('\n');
  const spans = parseTsFunctionSpans(content);
  assert.deepEqual(spans, [
    { name: 'getAmount', start: 1, end: 3 },
    { name: 'handler', start: 4, end: 6 },
    { name: 'run', start: 7, end: 9 },
    { name: 'plain', start: 10, end: 12 },
  ]);
});

test('ts-enclosing-function: getters, setters, and a one-line function span their bodies', () => {
  const content = [
    'class Box {',
    '  get size() {',
    '    return this.items.length;',
    '  }',
    '  set size(n: number) {',
    '    this.items.length = n;',
    '  }',
    '  one() { return 1; }',
    '}',
    '',
  ].join('\n');
  const spans = parseTsFunctionSpans(content);
  assert.deepEqual(spans, [
    { name: 'size', start: 2, end: 4 },
    { name: 'size', start: 5, end: 7 },
    { name: 'one', start: 8, end: 8 },
  ]);
});

test('ts-enclosing-function: nested functions report the innermost name', () => {
  const content = [
    'function outer() {',
    '  const inner = () => {',
    '    return 1;',
    '  };',
    '  return inner();',
    '}',
    '',
  ].join('\n');
  const spans = parseTsFunctionSpans(content);
  assert.deepEqual(spans, [
    { name: 'inner', start: 2, end: 4 },
    { name: 'outer', start: 1, end: 6 },
  ]);
  assert.equal(enclosingTsFunction(content, 3), 'inner');
  assert.equal(enclosingTsFunction(content, 5), 'outer');
  assert.equal(enclosingFunctionInSpans(spans, 3), 'inner');
  assert.equal(enclosingFunctionInSpans([], 3), null);
  assert.equal(enclosingTsFunction('', 1), null);
});

test('ts-enclosing-function: braces in strings, templates, regex literals, and comments never move a span', () => {
  const content = [
    'function withNoise() {',
    '  const s = "} { {";',
    '  const t = `} ${x} {`;',
    '  const r = /0x[0-9a-fA-F]{64}/g;',
    '  // } { comment',
    '  /* { block',
    '     } comment */',
    '  return s + t;',
    '}',
    '',
  ].join('\n');
  const spans = parseTsFunctionSpans(content);
  assert.deepEqual(spans, [{ name: 'withNoise', start: 1, end: 9 }]);
});

test('ts-enclosing-function: calls are not definitions, and a function type in a parameter list is not one either', () => {
  const content = [
    'function register(cb: (x: number) => void) {',
    '  cb(1);',
    '  const out = compute(',
    '    1,',
    '    2,',
    '  );',
    '  return out;',
    '}',
    '',
  ].join('\n');
  const spans = parseTsFunctionSpans(content);
  assert.deepEqual(spans, [{ name: 'register', start: 1, end: 8 }]);
});

test('ts-enclosing-function: a declaration without a body yields no span', () => {
  const content = [
    'declare function external(x: string): void;',
    'function real(x: string): void {',
    '  return;',
    '}',
    '',
  ].join('\n');
  const spans = parseTsFunctionSpans(content);
  assert.deepEqual(spans, [{ name: 'real', start: 2, end: 4 }]);
});
