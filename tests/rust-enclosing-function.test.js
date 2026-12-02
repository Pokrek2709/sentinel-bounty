// Enclosing Rust function name (round 160, G-09): the
// helper behind the `enclosing_function` field the five
// regex-layer Rust detectors emit on each finding. The scan
// mirrors the harness span parser (round 159) with two
// deliberate differences: a one-line function yields a span,
// and a nested function reports its innermost name.
'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const {
  enclosingRustFunction,
  enclosingFunctionInSpans,
  parseRustFunctionSpans,
} = require('../src/detection/rust-enclosing-function');

test('rust-enclosing-function: a plain function encloses its body lines', () => {
  const content = [
    'fn alpha() {',
    '    let x = 1;',
    '}',
  ].join('\n');
  assert.equal(enclosingRustFunction(content, 1), 'alpha');
  assert.equal(enclosingRustFunction(content, 2), 'alpha');
  assert.equal(enclosingRustFunction(content, 3), 'alpha');
});

test('rust-enclosing-function: a match outside every function yields null', () => {
  const content = [
    'static FOO: u32 = 0;',
    'fn alpha() {',
    '    let x = 1;',
    '}',
    'static BAR: u32 = 0;',
  ].join('\n');
  assert.equal(enclosingRustFunction(content, 1), null);
  assert.equal(enclosingRustFunction(content, 5), null);
});

test('rust-enclosing-function: visibility and qualifiers (pub, pub(crate), unsafe, async, extern "C", const)', () => {
  const content = [
    'pub fn public_one() {',
    '    let a = 1;',
    '}',
    'pub(crate) unsafe fn crate_unsafe() {',
    '    let b = 1;',
    '}',
    'pub async fn async_one() {',
    '    let c = 1;',
    '}',
    'pub unsafe extern "C" fn foreign() {',
    '    let d = 1;',
    '}',
    'const fn const_one() {',
    '    let e = 1;',
    '}',
  ].join('\n');
  assert.equal(enclosingRustFunction(content, 2), 'public_one');
  assert.equal(enclosingRustFunction(content, 5), 'crate_unsafe');
  assert.equal(enclosingRustFunction(content, 8), 'async_one');
  assert.equal(enclosingRustFunction(content, 11), 'foreign');
  assert.equal(enclosingRustFunction(content, 14), 'const_one');
});

test('rust-enclosing-function: a generic function with a where clause spanning lines', () => {
  const content = [
    'fn generic_one<T>(x: T) -> T',
    'where',
    '    T: Clone,',
    '{',
    '    x',
    '}',
  ].join('\n');
  assert.equal(enclosingRustFunction(content, 5), 'generic_one');
  const spans = parseRustFunctionSpans(content);
  assert.deepEqual(spans, [{ name: 'generic_one', start: 1, end: 6 }]);
});

test('rust-enclosing-function: a function inside an impl block', () => {
  const content = [
    'impl Widget {',
    '    pub fn render(&self) {',
    '        let x = 1;',
    '    }',
    '}',
  ].join('\n');
  assert.equal(enclosingRustFunction(content, 3), 'render');
  assert.equal(enclosingRustFunction(content, 1), null);
});

test('rust-enclosing-function: a one-line function encloses its own line', () => {
  const content = 'fn one_liner() { let x = 1; }';
  assert.equal(enclosingRustFunction(content, 1), 'one_liner');
  assert.deepEqual(parseRustFunctionSpans(content), [
    { name: 'one_liner', start: 1, end: 1 },
  ]);
});

test('rust-enclosing-function: a nested function reports the innermost name', () => {
  const content = [
    'fn outer() {',
    '    fn inner() {',
    '        let x = 1;',
    '    }',
    '    let y = 2;',
    '}',
  ].join('\n');
  assert.equal(enclosingRustFunction(content, 3), 'inner');
  assert.equal(enclosingRustFunction(content, 5), 'outer');
});

test('rust-enclosing-function: comment lines never yield a definition or move braces', () => {
  const content = [
    '// fn fake() {',
    '/// fn doc_fake() {',
    'fn real() {',
    '    // } closes nothing here',
    '    let x = 1;',
    '}',
  ].join('\n');
  assert.equal(enclosingRustFunction(content, 1), null);
  assert.equal(enclosingRustFunction(content, 5), 'real');
  assert.deepEqual(parseRustFunctionSpans(content), [
    { name: 'real', start: 3, end: 6 },
  ]);
});

test('rust-enclosing-function: strings and char literals holding fn or braces are ignored', () => {
  const content = [
    'fn real() {',
    '    let s = "fn not_a_fn() { }";',
    "    let c = '{';",
    '    let t = "}";',
    '    let x = 1;',
    '}',
  ].join('\n');
  assert.equal(enclosingRustFunction(content, 5), 'real');
  assert.deepEqual(parseRustFunctionSpans(content), [
    { name: 'real', start: 1, end: 6 },
  ]);
});

test('rust-enclosing-function: block comments holding fn or braces are ignored across lines', () => {
  const content = [
    '/* fn fake() {',
    '   still a comment } */',
    'fn real() {',
    '    let x = 1;',
    '}',
  ].join('\n');
  assert.equal(enclosingRustFunction(content, 4), 'real');
  assert.deepEqual(parseRustFunctionSpans(content), [
    { name: 'real', start: 3, end: 5 },
  ]);
});

test('rust-enclosing-function: a lifetime is not a char literal', () => {
  const content = [
    "fn with_lifetime<'a>(x: &'a str) -> &'a str {",
    '    x',
    '}',
  ].join('\n');
  assert.equal(enclosingRustFunction(content, 2), 'with_lifetime');
});

test('rust-enclosing-function: a trait declaration without a body yields no span', () => {
  const content = [
    'trait Shape {',
    '    fn area(&self) -> f64;',
    '    fn name(&self) -> &str { "shape" }',
    '}',
  ].join('\n');
  assert.deepEqual(parseRustFunctionSpans(content), [
    { name: 'name', start: 3, end: 3 },
  ]);
  assert.equal(enclosingRustFunction(content, 2), null);
  assert.equal(enclosingRustFunction(content, 3), 'name');
});

test('rust-enclosing-function: a foreign fn declaration in an extern block yields no span', () => {
  const content = [
    'extern "C" {',
    '    fn foreign_call(x: i32) -> i32;',
    '}',
    'fn real() {',
    '    let x = 1;',
    '}',
  ].join('\n');
  assert.deepEqual(parseRustFunctionSpans(content), [
    { name: 'real', start: 4, end: 6 },
  ]);
  assert.equal(enclosingRustFunction(content, 2), null);
});

test('rust-enclosing-function: invalid inputs yield null, never a throw', () => {
  assert.equal(enclosingRustFunction(null, 1), null);
  assert.equal(enclosingRustFunction('', 1), null);
  assert.equal(enclosingRustFunction('fn a() {\n}\n', 0), null);
  assert.equal(enclosingRustFunction('fn a() {\n}\n', 3), null);
  assert.equal(enclosingRustFunction('fn a() {\n}\n', 1.5), null);
  assert.equal(enclosingRustFunction('fn a() {\n}\n', '1'), null);
  assert.deepEqual(parseRustFunctionSpans(null), []);
  assert.deepEqual(parseRustFunctionSpans(''), []);
  assert.equal(enclosingFunctionInSpans(null, 1), null);
  assert.equal(enclosingFunctionInSpans([], 1), null);
});

test('rust-enclosing-function: spans are found from precomputed spans without re-scanning', () => {
  const content = [
    'fn alpha() {',
    '    let x = 1;',
    '}',
    'fn beta() {',
    '    let y = 2;',
    '}',
  ].join('\n');
  const spans = parseRustFunctionSpans(content);
  assert.deepEqual(spans, [
    { name: 'alpha', start: 1, end: 3 },
    { name: 'beta', start: 4, end: 6 },
  ]);
  assert.equal(enclosingFunctionInSpans(spans, 2), 'alpha');
  assert.equal(enclosingFunctionInSpans(spans, 5), 'beta');
});
