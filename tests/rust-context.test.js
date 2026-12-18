// Rust context exemptions (round 237, from the r234
// exponent_core sweep: 142 findings, all false positives).
// Attribute spans and test code never flag; unwrap/expect is
// exempt only for provably fail-closed shapes (checked
// arithmetic, sysvar get, literal, guarded) — and the
// checked-arithmetic exemption is withheld after a CPI in the
// same function. Everything else still fires.
'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { rustAttributeSpans, matchInAttribute, rustTestLines, cfgRequiresTest } = require('../src/detection/rust-context');
const { rustUnwrapExpectDetector } = require('../src/detection/rust-unwrap-expect');
const { rustUncheckedArithmeticDetector } = require('../src/detection/rust-unchecked-arithmetic');
const { getDetector } = require('../src/detection/detector');

const DEFAULTS = { session_id: 'sess-1', target_id: 'tgt-1', asset_id: 'ast-1' };
function unwrapCount(content, filename = 'src/lib.rs') {
  return rustUnwrapExpectDetector({ content, filename }, DEFAULTS).findings.length;
}
function arithCount(content, filename = 'src/lib.rs') {
  return rustUncheckedArithmeticDetector({ content, filename }, DEFAULTS).findings.length;
}

test('rust-context: cfg attribute lines are attribute spans, code after them is not', () => {
  const spans = rustAttributeSpans('#[cfg(not(feature = "no-entrypoint"))]\npub mod x;');
  assert.equal(matchInAttribute(spans, 1, 1), true);
  assert.equal(matchInAttribute(spans, 2, 1), false);
});

test('rust-context: cfgRequiresTest is fail-closed', () => {
  assert.equal(cfgRequiresTest('cfg(test)'), true);
  assert.equal(cfgRequiresTest('cfg(all(test, feature = "x"))'), true);
  assert.equal(cfgRequiresTest('cfg(not(test))'), false);
  assert.equal(cfgRequiresTest('cfg(any(test, feature = "x"))'), false);
  assert.equal(cfgRequiresTest('cfg(feature = "x")'), false);
});

test('rust-context: test spans cover cfg(test) modules and #[test] fns, not cfg(not(test))', () => {
  const src = [
    '#[cfg(test)]', 'mod tests {', '  fn t() { x.unwrap() }', '}',
    '#[cfg(not(test))]', 'fn prod() { x.unwrap() }',
    '#[test]', 'fn t2() { x.unwrap() }',
  ].join('\n');
  const lines = rustTestLines(src, 'src/lib.rs');
  assert.equal(lines.has(3), true);
  assert.equal(lines.has(6), false);
  assert.equal(lines.has(8), true);
  assert.equal(rustTestLines('fn t() {}', 'tests/integration.rs').has(1), true);
});

test('rust-unwrap-expect r237: fail-closed shapes are exempt', () => {
  assert.equal(unwrapCount('fn f() { let x = a.checked_add(b).unwrap(); }'), 0);
  assert.equal(unwrapCount('fn f() { a.checked_sub(b).ok_or(E::X).unwrap() }'), 0);
  assert.equal(unwrapCount('fn f() { a.checked_mul(&Number::from(Self::DENOM)).unwrap() }'), 0);
  assert.equal(unwrapCount('fn f() { Clock::get().unwrap().unix_timestamp }'), 0);
  assert.equal(unwrapCount('fn f() { PreciseNumber::new(0).unwrap() }'), 0);
  assert.equal(unwrapCount('fn f() { if x.is_some() { x.unwrap() } }'), 0);
  assert.equal(unwrapCount('#[cfg(test)]\nmod tests { fn t() { x.unwrap() } }'), 0);
});

test('rust-unwrap-expect r237: dangerous shapes still fire', () => {
  assert.equal(unwrapCount('fn f() { x.unwrap() }'), 1);
  assert.equal(unwrapCount('fn f() { x.try_into().unwrap() }'), 1);
  assert.equal(unwrapCount('fn f() { get_return_data().unwrap().1 }'), 1);
  assert.equal(unwrapCount('fn f() { state.proposed.as_ref().unwrap() }'), 1);
  assert.equal(unwrapCount('#[cfg(not(test))]\nfn f() { x.unwrap() }'), 1);
  // Checked arithmetic AFTER a CPI in the same function: the
  // exemption is withheld, manual verdict required.
  const afterCpi = 'fn handler() {\n  invoke(&ix, &accs)?;\n  let x = a.checked_sub(b).unwrap();\n}';
  assert.equal(unwrapCount(afterCpi), 1);
  const beforeCpi = 'fn handler() {\n  let x = a.checked_sub(b).unwrap();\n  invoke(&ix, &accs)?;\n}';
  assert.equal(unwrapCount(beforeCpi), 0);
});

test('rust-unwrap-expect r258: unreachable/input-independent shapes are exempt', () => {
  // Early-return guard, same receiver (exponent_admin shape).
  assert.equal(unwrapCount([
    'fn f() {',
    '  if admin.proposed.is_none() {',
    '    return err!(ErrorCode::NoProposedAdmin);',
    '  }',
    '  admin.current = *admin.proposed.as_ref().unwrap();',
    '}',
  ].join('\n')), 0);
  assert.equal(unwrapCount('fn f() { if x.is_err() { return Err(E); } x.unwrap() }'), 0);
  // Decimal widening: i64/u64 always fit the 96-bit mantissa.
  assert.equal(unwrapCount('fn f() { Decimal::from_i64(value).unwrap() }'), 0);
  assert.equal(unwrapCount('fn f() { Decimal::from_u64(n).unwrap() / Decimal::from_u64(d).unwrap() }'), 0);
  // Const-path constructor argument: input-independent.
  assert.equal(unwrapCount('fn f() { Decimal::from_u128(Number::DENOM).expect("denom") }'), 0);
  // Borsh size idiom.
  assert.equal(unwrapCount('fn f() { self.try_to_vec().unwrap().len() }'), 0);
  assert.equal(unwrapCount('fn f() { cpi_accounts.try_to_vec().expect("ser").len() }'), 0);
});

test('rust-unwrap-expect r258: dangerous twins still fire', () => {
  // Guard on a different receiver, guard without return, inverted
  // guard, receiver reset between guard and unwrap, guard nested
  // in a conditional the unwrap sits outside of.
  assert.equal(unwrapCount('fn f() {\n  if y.is_none() { return; }\n  x.unwrap()\n}'), 1);
  assert.equal(unwrapCount('fn f() {\n  if x.is_none() { log("none"); }\n  x.unwrap()\n}'), 1);
  assert.equal(unwrapCount('fn f() {\n  if x.is_some() { return; }\n  x.unwrap()\n}'), 1);
  assert.equal(unwrapCount('fn f() {\n  if x.is_none() { return; }\n  x = None;\n  x.unwrap()\n}'), 1);
  assert.equal(unwrapCount('fn f() {\n  if x.is_none() { return; }\n  x.take();\n  x.unwrap()\n}'), 1);
  assert.equal(unwrapCount('fn f() {\n  if cond {\n    if x.is_none() { return; }\n  }\n  x.unwrap()\n}'), 1);
  assert.equal(unwrapCount('fn f() { foo().bar.unwrap() }'), 1);
  // Non-widening Decimal constructors and non-const arguments.
  assert.equal(unwrapCount('fn f() { Decimal::from_u128(value).unwrap() }'), 1);
  assert.equal(unwrapCount('fn f() { Decimal::from_f64(value).unwrap() }'), 1);
  assert.equal(unwrapCount('fn f() { Decimal::from_f64(SOME_CONST).unwrap() }'), 1);
  assert.equal(unwrapCount('fn f() { Decimal::from_u128(compute()).unwrap() }'), 1);
  assert.equal(unwrapCount('fn f() { Decimal::from_u128(DENOM + 1).unwrap() }'), 1);
  // try_to_vec data use, not the size idiom.
  assert.equal(unwrapCount('fn f() { self.try_to_vec().unwrap() }'), 1);
  assert.equal(unwrapCount('fn f() { self.try_to_vec().unwrap().clone() }'), 1);
  assert.equal(unwrapCount('fn f() { T::try_from_slice(&d).unwrap().len() }'), 1);
});

test('rust-unchecked-arithmetic r237: cfg attributes and test code do not flag, real indexing does', () => {
  assert.equal(arithCount('#[cfg(not(feature = "no-entrypoint"))]\npub mod x;'), 0);
  assert.equal(arithCount('#[cfg(all(not(feature = "idl-build"), not(test)))]\npub mod x;'), 0);
  assert.equal(arithCount('#[cfg(test)]\nmod tests { fn t() { let y = arr[i + 1]; } }'), 0);
  assert.equal(arithCount('fn f() { let y = arr[i + 1]; }'), 1);
});

test('rust detectors r237: attribute spans exempt every rust-* detector', () => {
  for (const name of ['rust-unsafe-block', 'rust-transmute', 'rust-static-mut']) {
    const { detector } = getDetector(name);
    const inAttr = detector(
      { content: '#[cfg(feature = "unsafe-block")]\npub mod x;', filename: 'src/lib.rs' }, DEFAULTS);
    assert.equal(inAttr.findings.length, 0, name);
  }
});

test('rust-unwrap-expect r269: PreciseNumber widening from typed parameter is exempt', () => {
  const fromU64 = [
    'impl From<u64> for Number {',
    '    fn from(value: u64) -> Self {',
    '        let pn = PreciseNumber::new(value.into()).unwrap();',
    '        Number(pn.value.0)',
    '    }',
    '}',
  ].join('\n');
  assert.equal(unwrapCount(fromU64), 0);
  const fromRatio = [
    'pub fn from_ratio(num: u128, den: u128) -> Self {',
    '    let num = PreciseNumber::new(num).unwrap();',
    '    let den = PreciseNumber::new(den).unwrap();',
    '}',
  ].join('\n');
  assert.equal(unwrapCount(fromRatio), 0);
});

test('rust-unwrap-expect r269: PreciseNumber dangerous twins still fire', () => {
  // Parameter typed wider than u128.
  assert.equal(unwrapCount(
    'pub fn f(value: U256) {\n    let pn = PreciseNumber::new(value).unwrap();\n}'), 1);
  // Shadowed by a let before the unwrap.
  assert.equal(unwrapCount(
    'pub fn f(value: u128) {\n    let value = compute();\n    let pn = PreciseNumber::new(value).unwrap();\n}'), 1);
  // Expression argument, not a plain identifier.
  assert.equal(unwrapCount(
    'pub fn f(value: u128) {\n    let pn = PreciseNumber::new(value + 1).unwrap();\n}'), 1);
  // Identifier is not a typed parameter of the enclosing function.
  assert.equal(unwrapCount(
    'pub fn f(other: u128) {\n    let pn = PreciseNumber::new(value).unwrap();\n}'), 1);
});

test('rust-unwrap-expect r325: loop-bound and trunc-to-u128 shapes are exempt', () => {
  // dec_num from_precise_number shape: loop exit bounds num by an
  // in-file const proven <= 2^96-1.
  assert.equal(unwrapCount([
    'const MAX_U96: u128 = (1 << 96) - 1;',
    'fn f(pn: &Number) -> Decimal {',
    '    let mut num = pn.value.as_u128();',
    '    let mut n = 0;',
    '    while num > MAX_U96 {',
    '        n += 1;',
    '        num /= 10;',
    '    }',
    '    let num = Decimal::from_u128(num).unwrap();',
    '    num',
    '}',
  ].join('\n')), 0);
  // dec_num to_precise_number shape: Decimal field, sign assert,
  // trunc, then to_u128.
  assert.equal(unwrapCount([
    'pub struct DNum { pub value: Decimal }',
    'impl DNum {',
    '    fn to_precise_number(&self) -> u128 {',
    '        let d = self.value;',
    '        assert!(d.is_sign_positive());',
    '        let int_part = d.trunc();',
    '        Number::from(int_part.to_u128().unwrap())',
    '    }',
    '}',
  ].join('\n')), 0);
  // Decimal-typed parameter root also proves the trunc shape.
  assert.equal(unwrapCount([
    'fn f(d: Decimal) -> u128 {',
    '    assert!(!d.is_sign_negative());',
    '    let int_part = d.trunc();',
    '    int_part.to_u128().unwrap()',
    '}',
  ].join('\n')), 0);
});

test('rust-unwrap-expect r325: dangerous twins still fire', () => {
  const loopHead = [
    'const MAX_U96: u128 = (1 << 96) - 1;',
    'fn f() {',
    '    let mut num = compute();',
  ];
  // Break can exit the loop above the bound.
  assert.equal(unwrapCount([...loopHead,
    '    while num > MAX_U96 { if stop() { break; } num /= 10; }',
    '    let num = Decimal::from_u128(num).unwrap();',
    '}'].join('\n')), 1);
  // Reassignment after the loop voids the bound.
  assert.equal(unwrapCount([...loopHead,
    '    while num > MAX_U96 { num /= 10; }',
    '    num = compute();',
    '    let num = Decimal::from_u128(num).unwrap();',
    '}'].join('\n')), 1);
  // Division by 1 makes no progress; bound const too large;
  // const not defined in-file (cross-crate DENOM shape).
  assert.equal(unwrapCount([...loopHead,
    '    while num > MAX_U96 { num /= 1; }',
    '    Decimal::from_u128(num).unwrap()',
    '}'].join('\n')), 1);
  assert.equal(unwrapCount([
    'const BIG: u128 = (1 << 100) - 1;',
    'fn f() {',
    '    let mut num = compute();',
    '    while num > BIG { num /= 10; }',
    '    Decimal::from_u128(num).unwrap()',
    '}',
  ].join('\n')), 1);
  assert.equal(unwrapCount([
    'fn f() {',
    '    let mut den = Number::DENOM;',
    '    let den = den / 10u128.pow(n as u32);',
    '    Decimal::from_u128(den).unwrap()',
    '}',
  ].join('\n')), 1);
  // f64 root: positive trunc can still exceed u128.
  assert.equal(unwrapCount([
    'fn f(d: f64) -> u128 {',
    '    assert!(d.is_sign_positive());',
    '    let int_part = d.trunc();',
    '    int_part.to_u128().unwrap()',
    '}',
  ].join('\n')), 1);
  // No sign assert; wrong-direction assert; reassigned ident;
  // trunc of a product (scaled-frac shape) is range dataflow.
  assert.equal(unwrapCount([
    'fn f(d: Decimal) -> u128 {',
    '    let int_part = d.trunc();',
    '    int_part.to_u128().unwrap()',
    '}',
  ].join('\n')), 1);
  assert.equal(unwrapCount([
    'fn f(d: Decimal) -> u128 {',
    '    assert!(d.is_sign_negative());',
    '    let int_part = d.trunc();',
    '    int_part.to_u128().unwrap()',
    '}',
  ].join('\n')), 1);
  assert.equal(unwrapCount([
    'fn f(d: Decimal) -> u128 {',
    '    assert!(d.is_sign_positive());',
    '    let mut int_part = d.trunc();',
    '    int_part = compute();',
    '    int_part.to_u128().unwrap()',
    '}',
  ].join('\n')), 1);
  assert.equal(unwrapCount([
    'fn f(d: Decimal) -> u128 {',
    '    assert!(d.is_sign_positive());',
    '    let scaled = (d * scale).trunc();',
    '    scaled.to_u128().unwrap()',
    '}',
  ].join('\n')), 1);
});
