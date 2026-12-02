// First Rust detector family (round 143, Track A, regex layer 1):
// rust-unchecked-arithmetic scans operator-supplied local text
// for arithmetic in two directly risky contexts — inside square
// brackets (index / repeat-count) and as an allocation-sizing
// argument — and reports one finding per distinct site, never
// executing the code it scans. No toolchain, no parser, no
// network, no target: every finding is confidence `potential`.
//
// SCOPE (deliberate, by design): general arithmetic such as
// `let x = a + b;` is NOT flagged — a regex layer 1 cannot know
// a value's type, and flagging every `+` would be noise. Only
// the two contexts above are in scope until a parser / type
// layer exists.
'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { promisify } = require('node:util');
const {
  rustUncheckedArithmeticDetector,
  PATTERNS,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('../src/detection/rust-unchecked-arithmetic');
const { getDetector, runDetector } = require('../src/detection/detector');
const { validateFinding, dedupeFindings, evidenceChecklistForClass } = require('../src/analysis/validator');
const { generateReport } = require('../src/report/generator');
const { makeTempDir } = require('./helpers/temp-dir');

const execFileAsync = promisify(execFile);
const CLI = path.resolve(__dirname, '..', 'bin', 'sentinel.js');
const DEFAULTS = { session_id: 'sess-1', target_id: 'tgt-1', asset_id: 'ast-1' };

// Test code excerpts only; no snippet here is executed by the
// detector or the tests — the detector matches arithmetic text.
const BRACKET_ADD = 'let y = arr[i + 1];';
const BRACKET_SUB = 'let y = buf[offset - 1];';
const BRACKET_MUL = 'let y = v[a * b];';
const BRACKET_LEN = 'let y = data[idx + len];';
const VEC_MACRO = 'let v = vec![0; n + 1];';
const WITH_CAPACITY = 'let v = Vec::with_capacity(n + 1);';
const RESERVE = 'v.reserve(x * 2);';
const RESIZE = 'buf.resize(len + 1, 0);';
const REPEAT = 'let s = s.repeat(n - 1);';

function scan(content, defaults = DEFAULTS, extra = {}) {
  return rustUncheckedArithmeticDetector({ content, ...extra }, defaults);
}

test('rust-unchecked-arithmetic: arithmetic inside brackets yields one medium-severity integer-overflow finding', () => {
  const result = scan(`fn main() {\n${BRACKET_ADD}\n}`);
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
  const finding = result.findings[0];
  assert.equal(finding.vulnerability_type, 'integer overflow');
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.confidence, 'potential');
  assert.equal(finding.discovery_tool, 'rust-unchecked-arithmetic');
  assert.equal(finding.cwe_id, 'CWE-190');
  assert.equal(finding.evidence[0].pattern, 'bracket-arithmetic');
  assert.equal(finding.evidence[0].line, 2);
  assert.equal(finding.evidence[0].column, 12);
  assert.equal(finding.evidence[0].match, '[i + 1]');
  assert.equal(finding.proof_of_concept, 'Matched bracket-arithmetic at line 2, column 12: [i + 1]');
  assert.match(finding.description, /line 2, column 12/);
  // Integer overflow has no dedicated evidence class, so the
  // validator resolves it to the generic checklist.
  assert.equal(evidenceChecklistForClass(finding).classId, 'generic');
});

test('rust-unchecked-arithmetic: each bracket-arithmetic true positive is detected with its own match', () => {
  const cases = [
    [BRACKET_ADD, '[i + 1]'],
    [BRACKET_SUB, '[offset - 1]'],
    [BRACKET_MUL, '[a * b]'],
    [BRACKET_LEN, '[idx + len]'],
  ];
  for (const [code, match] of cases) {
    const result = scan(code);
    assert.equal(result.findings.length, 1, code);
    const finding = result.findings[0];
    assert.equal(finding.evidence[0].pattern, 'bracket-arithmetic');
    assert.equal(finding.vulnerability_type, 'integer overflow');
    assert.equal(finding.severity, 'medium');
    assert.equal(finding.cwe_id, 'CWE-190');
    assert.equal(finding.evidence[0].match, match);
  }
});

test('rust-unchecked-arithmetic: vec![0; n + 1] yields exactly one finding, under bracket-arithmetic only', () => {
  const result = scan(VEC_MACRO);
  assert.equal(result.findings.length, 1, 'the allocation pattern never touches the vec![...] form — its argument sits in brackets, not call parentheses');
  assert.equal(result.findings[0].evidence[0].pattern, 'bracket-arithmetic');
  assert.equal(result.findings[0].evidence[0].match, '[0; n + 1]');
});

test('rust-unchecked-arithmetic: each allocation-arithmetic true positive is detected with its own match', () => {
  const cases = [
    [WITH_CAPACITY, 'with_capacity(n + 1)'],
    [RESERVE, 'reserve(x * 2)'],
    [RESIZE, 'resize(len + 1, 0)'],
    [REPEAT, 'repeat(n - 1)'],
    // The allocation regex allows commas inside the argument list.
    ['buf.resize(n + 1, v);', 'resize(n + 1, v)'],
  ];
  for (const [code, match] of cases) {
    const result = scan(code);
    assert.equal(result.findings.length, 1, code);
    const finding = result.findings[0];
    assert.equal(finding.evidence[0].pattern, 'allocation-arithmetic');
    assert.equal(finding.vulnerability_type, 'integer overflow');
    assert.equal(finding.severity, 'medium');
    assert.equal(finding.cwe_id, 'CWE-190');
    assert.equal(finding.evidence[0].match, match);
  }
});

test('rust-unchecked-arithmetic: line numbers are 1-based and the source label is carried into description and evidence', () => {
  const content = ['first line', 'second line', `run ${BRACKET_ADD}`, 'last line'].join('\n');
  const result = scan(content, DEFAULTS, { source: 'lab-code.rs' });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].line, 3);
  assert.equal(result.findings[0].evidence[0].column, 16);
  assert.equal(result.findings[0].evidence[0].source, 'lab-code.rs');
  assert.match(result.findings[0].description, /source "lab-code.rs", line 3, column 16/);
});

test('rust-unchecked-arithmetic: identity is per site (pattern, line, column, match) — two bracket sites on one line are two findings', () => {
  const twoSites = scan(`let a = arr[i + 1]; let b = buf[j - 1];`);
  assert.equal(twoSites.findings.length, 2, 'two arithmetic sites at two columns');
  assert.equal(twoSites.findings[0].evidence[0].column, 12);
  assert.equal(twoSites.findings[1].evidence[0].column, 32);
  const twoLines = scan(`arr[i + 1]\narr[i + 1]`);
  assert.equal(twoLines.findings.length, 2, 'same arithmetic text on two lines is two sites');
  assert.notEqual(twoLines.findings[0].finding_id, twoLines.findings[1].finding_id);
  const mixed = scan(`arr[i + 1]; v.reserve(x * 2)`);
  assert.equal(mixed.findings.length, 2, 'different patterns on one line are distinct findings');
});

test('rust-unchecked-arithmetic: finding_id is deterministic per site and stable across runs', () => {
  const first = scan(BRACKET_ADD);
  const second = scan(BRACKET_ADD);
  assert.equal(first.findings[0].finding_id, second.findings[0].finding_id);
  assert.equal(first.findings[0].finding_id, findingIdFor('bracket-arithmetic', 1, 12, '[i + 1]'));
  assert.match(first.findings[0].finding_id, /^rust-unchecked-arithmetic-[0-9a-f]{16}$/);
  const otherLine = scan(`line one\n${BRACKET_ADD}`);
  assert.notEqual(first.findings[0].finding_id, otherLine.findings[0].finding_id, 'line is part of the identity');
  const otherColumn = scan(`  ${BRACKET_ADD}`);
  assert.notEqual(first.findings[0].finding_id, otherColumn.findings[0].finding_id, 'column is part of the identity');
});

test('rust-unchecked-arithmetic: a record without usable content is skipped, never thrown; a non-object input throws', () => {
  for (const bad of [{}, { content: '' }, { content: '   ' }, { content: 42 }]) {
    const result = rustUncheckedArithmeticDetector(bad, DEFAULTS);
    assert.equal(result.findings.length, 0);
    assert.equal(result.skipped, 1);
    assert.equal(result.errors.length, 1);
    assert.match(result.errors[0], /content/);
  }
  assert.throws(() => rustUncheckedArithmeticDetector(null, DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => rustUncheckedArithmeticDetector('not an object', DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => rustUncheckedArithmeticDetector([{}], DEFAULTS), /DETECTOR_INVALID_INPUT/);
});

test('rust-unchecked-arithmetic: a record missing its ids is skipped without defaults and filled from defaults', () => {
  const noDefaults = rustUncheckedArithmeticDetector({ content: BRACKET_ADD }, {});
  assert.equal(noDefaults.findings.length, 0);
  assert.equal(noDefaults.skipped, 1);
  assert.match(noDefaults.errors[0], /session_id|target_id|asset_id/);
  const withDefaults = rustUncheckedArithmeticDetector({ content: BRACKET_ADD }, DEFAULTS);
  assert.equal(withDefaults.findings.length, 1);
  assert.equal(withDefaults.findings[0].session_id, 'sess-1');
  assert.equal(withDefaults.findings[0].target_id, 'tgt-1');
  assert.equal(withDefaults.findings[0].asset_id, 'ast-1');
  const perRecord = rustUncheckedArithmeticDetector(
    { content: BRACKET_ADD, session_id: 's-9', target_id: 't-9', asset_id: 'a-9' },
    DEFAULTS,
  );
  assert.equal(perRecord.findings[0].session_id, 's-9', 'record ids win over defaults');
});

test('rust-unchecked-arithmetic: oversized content is skipped, not scanned', () => {
  const big = rustUncheckedArithmeticDetector({ content: `x${' '.repeat(MAX_CONTENT_CHARS)}` }, DEFAULTS);
  assert.equal(big.findings.length, 0);
  assert.equal(big.skipped, 1);
  assert.match(big.errors[0], /exceeds the 1000000 character limit/);
});

test('rust-unchecked-arithmetic: the per-record cap truncates visibly, never silently', () => {
  const lines = [];
  for (let index = 0; index < MAX_FINDINGS_PER_RECORD + 5; index += 1) {
    lines.push(`arr[i${index} + 1]`);
  }
  const result = scan(lines.join('\n'));
  assert.equal(result.findings.length, MAX_FINDINGS_PER_RECORD);
  assert.equal(result.skipped, 0);
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0], /5 additional matches truncated/);
  assert.match(result.errors[0], /first 100 reported/);
});

test('rust-unchecked-arithmetic: batch records follow the stub convention — batch tool is authoritative, bad results skipped', () => {
  const batch = {
    tool: 'lab-capture',
    results: [
      { content: BRACKET_ADD },
      { content: '' },
      { content: WITH_CAPACITY },
    ],
  };
  const result = rustUncheckedArithmeticDetector(batch, DEFAULTS);
  assert.equal(result.findings.length, 2);
  assert.equal(result.skipped, 1);
  assert.equal(result.findings[0].discovery_tool, 'lab-capture');
  assert.equal(result.findings[1].discovery_tool, 'lab-capture');
  assert.throws(
    () => rustUncheckedArithmeticDetector({ tool: '  ', results: [{ content: BRACKET_ADD }] }, DEFAULTS),
    /DETECTOR_INVALID_INPUT: batch tool must be a non-empty string/,
  );
});

test('rust-unchecked-arithmetic: getDetector resolves the built-in name and runDetector validates its envelope', () => {
  const resolved = getDetector('rust-unchecked-arithmetic');
  assert.equal(resolved.source, 'rust-unchecked-arithmetic');
  assert.equal(typeof resolved.detector, 'function');
  const result = runDetector(resolved.detector, { content: BRACKET_ADD }, DEFAULTS);
  assert.equal(result.findings.length, 1);
  assert.equal('error' in result, false);
});

test('rust-unchecked-arithmetic: findings carry the generic checklist, validate as valid, and dedupe per site', () => {
  const finding = scan(BRACKET_ADD).findings[0];
  assert.equal(evidenceChecklistForClass(finding).classId, 'generic');
  assert.equal(validateFinding(finding).verdict, 'valid');
  const deduped = dedupeFindings([finding, finding]);
  assert.equal(deduped.groups.length, 1, 'the same arithmetic site dedupes to one finding');
  assert.equal(deduped.duplicates, 1);
});

test('rust-unchecked-arithmetic: detect -> validate -> report end to end, JSON carries the evidence checklists', () => {
  const result = runDetector(rustUncheckedArithmeticDetector, { content: `a\n${BRACKET_ADD}\n${WITH_CAPACITY}` }, DEFAULTS);
  assert.equal(result.findings.length, 2);
  const json = generateReport(result.findings, {
    programName: 'Lab Program',
    generatedAt: '2026-12-02T10:00:00+07:00',
    format: 'json',
  });
  const report = JSON.parse(json);
  assert.equal(report.findings.length, 2);
  const byPattern = {};
  for (const finding of report.findings) {
    byPattern[finding.evidence[0].pattern] = finding.evidence_checklist.classId;
  }
  assert.equal(byPattern['bracket-arithmetic'], 'generic');
  assert.equal(byPattern['allocation-arithmetic'], 'generic');
  const markdown = generateReport(result.findings, {
    programName: 'Lab Program',
    generatedAt: '2026-12-02T10:00:00+07:00',
  });
  assert.match(markdown, /integer overflow/i);
});

test('CLI detect with rust-unchecked-arithmetic over a local record: JSON output, detector named, code never executed', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-rust-unchecked-arithmetic-cli-');
  const inputPath = path.join(directory, 'record.json');
  fs.writeFileSync(inputPath, JSON.stringify({ content: `notes\n${BRACKET_ADD}\n${WITH_CAPACITY}\n`, source: 'lab.rs' }), 'utf8');
  const { stdout } = await execFileAsync(process.execPath, [
    CLI, 'detect', '--detector', 'rust-unchecked-arithmetic', '--input', inputPath,
    '--session-id', 'sess-1', '--target-id', 'tgt-1', '--asset-id', 'ast-1',
  ]);
  const output = JSON.parse(stdout);
  assert.equal(output.detector, 'rust-unchecked-arithmetic');
  assert.equal(output.findings.length, 2);
  assert.equal(output.skipped, 0);
  assert.equal('error' in output, false);
  assert.equal(output.findings[0].evidence[0].source, 'lab.rs');
});

test('rust-unchecked-arithmetic: checked arithmetic, plain arithmetic, and bare indices do not match', () => {
  const lookalikes = [
    'let c = a.checked_add(b);', // overflow handled — explicitly out of scope
    'let c = a.saturating_add(b);', // overflow handled — explicitly out of scope
    'let c = a.wrapping_mul(b);', // overflow handled — explicitly out of scope
    // General arithmetic is DELIBERATELY out of scope: a regex
    // layer 1 cannot know the operand types, and flagging every
    // `+` would be noise. Only bracket and allocation contexts
    // are flagged until a parser / type layer exists.
    'let x = a + b;',
    'let x = a - b;',
    'let x = a * b;',
    'vec![0; 10]', // a repeat-count with no arithmetic
    'let y = arr[i];', // a bare index with no arithmetic
    'let v = Vec::with_capacity(10);', // allocation sizing with no arithmetic
    'the sum a + b is large', // prose, not code — no brackets, no allocation call
  ];
  for (const lookalike of lookalikes) {
    const result = scan(lookalike);
    assert.equal(result.findings.length, 0, lookalike);
  }
  assert.equal(PATTERNS.length, 3, 'the documented pattern set');
});

test('rust-unchecked-arithmetic: a finding inside a function carries enclosing_function and names it in the description', () => {
  const content = [
    'fn transpose(m: &mut [[i32; 3]; 3]) {',
    '    let v = m[i + 1][j];',
    '}',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].enclosing_function, 'transpose');
  assert.match(finding.description, /inside function `transpose`/);
  // The enclosing name never feeds the identity.
  assert.equal(finding.finding_id, findingIdFor('bracket-arithmetic', 2, 14, '[i + 1]'));
});

test('rust-unchecked-arithmetic: a finding outside every function carries no enclosing_function field', () => {
  const result = scan('let v = m[i + 1];');
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal('enclosing_function' in finding.evidence[0], false);
  assert.equal(finding.description.includes('inside function'), false);
  assert.equal(finding.finding_id, findingIdFor('bracket-arithmetic', 1, 10, '[i + 1]'));
});

test('rust-unchecked-arithmetic G-13: a bracket-arithmetic match inside a comment does not fire', () => {
  const commented = [
    '// arr[i + 1]', // line comment
    '/// arr[i + 1]', // doc comment
    '//! arr[i + 1]', // module doc comment
    '/* arr[i + 1] */', // block comment, one line
    '// let v = vec![0; n + 1];', // vec! form in a comment
  ];
  // A block comment spanning lines is one content, not three
  // scans: the block state carries across lines of one record.
  for (const line of commented) {
    const result = scan(line, DEFAULTS, { filename: 'x.rs' });
    assert.equal(result.findings.length, 0, line);
    assert.equal(result.skipped, 0, line);
  }
  const multiLine = '/*\narr[i + 1]\n*/';
  assert.equal(scan(multiLine, DEFAULTS, { filename: 'x.rs' }).findings.length, 0);
});

test('rust-unchecked-arithmetic G-13: code around a comment still fires — trailing comment, string with //, comment inside brackets', () => {
  // Bracket arithmetic in code with a trailing comment fires.
  assert.equal(scan('let y = arr[i + 1]; // note', DEFAULTS, { filename: 'x.rs' }).findings.length, 1);
  // `//` inside a string literal never starts a comment, so the
  // bracket arithmetic after the string still fires.
  assert.equal(scan('let s = "http://x"; let y = arr[i + 1];', DEFAULTS, { filename: 'x.rs' }).findings.length, 1);
  // A match whose bracket opens in code fires even when a comment
  // follows inside the brackets; only the match start decides.
  assert.equal(scan('let y = arr[i + 1 /* pad */];', DEFAULTS, { filename: 'x.rs' }).findings.length, 1);
  // A lifetime is not a char literal: the `//` after it still
  // starts a comment, and the code bracket on the next line fires.
  const lifetime = "fn f<'a>(x: &'a [u8]) -> u8 {\n    x[0 + 1]\n}";
  assert.equal(scan(lifetime, DEFAULTS, { filename: 'x.rs' }).findings.length, 1);
});

test('rust-unchecked-arithmetic G-13: the comment exclusion covers bracket-arithmetic only', () => {
  // Allocation-arithmetic in a comment still fires — out of
  // scope for this round, documented in the detector header.
  const commented = scan('// Vec::with_capacity(n + 1)', DEFAULTS, { filename: 'x.rs' });
  assert.equal(commented.findings.length, 1);
  assert.equal(commented.findings[0].evidence[0].pattern, 'allocation-arithmetic');
  // A match in a string literal still fires for both patterns.
  const stringed = scan('let s = "[i + 1]";', DEFAULTS, { filename: 'x.rs' });
  assert.equal(stringed.findings.length, 1);
  assert.equal(stringed.findings[0].evidence[0].pattern, 'bracket-arithmetic');
});

// --- wrapping-capacity-call (round 166, G-15) ---

const CORPUS_RESERVE = [
  'pub fn reserve(current_cap: usize, additional: usize) -> usize {',
  '    let wanted = current_cap + additional;',
  '    wanted.next_power_of_two()',
  '}',
].join('\n');

test('rust-unchecked-arithmetic G-15: the corpus shape fires — wanted.next_power_of_two() as the tail of fn reserve', () => {
  const result = scan(CORPUS_RESERVE, DEFAULTS, { filename: 'x.rs' });
  assert.equal(result.findings.length, 1, 'the line-14 addition is general arithmetic and stays out of scope; only the line-17 call fires');
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].pattern, 'wrapping-capacity-call');
  assert.equal(finding.evidence[0].line, 3);
  assert.equal(finding.evidence[0].column, 5);
  assert.equal(finding.evidence[0].match, 'wanted.next_power_of_two()');
  assert.equal(finding.evidence[0].enclosing_function, 'reserve');
  assert.match(finding.description, /inside function `reserve`/);
  assert.equal(finding.vulnerability_type, 'integer overflow');
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.cwe_id, 'CWE-190');
  assert.equal(finding.finding_id, findingIdFor('wrapping-capacity-call', 3, 5, 'wanted.next_power_of_two()'));
});

test('rust-unchecked-arithmetic G-15: the real corpus file yields exactly one finding, on line 17', () => {
  const content = fs.readFileSync(
    path.join(__dirname, '..', 'corpus', 'rust', 'RUSTSEC-2019-0033', 'http-reserve-overflow.rs'),
    'utf8',
  );
  const result = rustUncheckedArithmeticDetector(
    { content, filename: 'http-reserve-overflow.rs' },
    DEFAULTS,
  );
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].pattern, 'wrapping-capacity-call');
  assert.equal(finding.evidence[0].line, 17);
  assert.equal(finding.evidence[0].column, 5);
  assert.equal(finding.evidence[0].match, 'wanted.next_power_of_two()');
  assert.equal(finding.evidence[0].enclosing_function, 'reserve');
  // The header comment's `usize::next_power_of_two()` (`::`,
  // not `.`) never matches the dot-call pattern — verified
  // here end to end, not assumed.
  assert.equal(finding.finding_id, findingIdFor('wrapping-capacity-call', 17, 5, 'wanted.next_power_of_two()'));
});

test('rust-unchecked-arithmetic G-15: guard leg (a1) — assigned to a cap/capacity/size/grow name fires', () => {
  const cases = [
    ['let cap = wanted.next_power_of_two();', 'wanted.next_power_of_two()'],
    ['let capacity = n.next_power_of_two();', 'n.next_power_of_two()'],
    ['let size = n.next_power_of_two();', 'n.next_power_of_two()'],
    ['let mut grow = n.next_power_of_two();', 'n.next_power_of_two()'],
    ['let cap: usize = n.next_power_of_two();', 'n.next_power_of_two()'],
    ['self.cap = n.next_power_of_two();', 'n.next_power_of_two()'],
  ];
  for (const [code, match] of cases) {
    const result = scan(code, DEFAULTS, { filename: 'x.rs' });
    assert.equal(result.findings.length, 1, code);
    assert.equal(result.findings[0].evidence[0].pattern, 'wrapping-capacity-call');
    assert.equal(result.findings[0].evidence[0].match, match);
  }
  // A plain assignment to an unrelated name does NOT fire
  // under the AND guard: leg (a) fails (assigned to `n`,
  // not a capacity name) even though the receiver is not a
  // small literal. Leg (b) alone never fires.
  const unrelated = scan('let n = wanted.next_power_of_two();', DEFAULTS, { filename: 'x.rs' });
  assert.equal(unrelated.findings.length, 0);
});

test('rust-unchecked-arithmetic G-15: guard leg (a2) — an argument of an allocation call fires, exactly once', () => {
  for (const code of [
    'Vec::with_capacity(n.next_power_of_two())',
    'v.reserve(n.next_power_of_two())',
    'buf.resize(n.next_power_of_two(), 0)',
    's.repeat(n.next_power_of_two())',
  ]) {
    const result = scan(code, DEFAULTS, { filename: 'x.rs' });
    assert.equal(result.findings.length, 1, `${code} — the allocation pattern needs an operator, so only wrapping-capacity-call fires`);
    assert.equal(result.findings[0].evidence[0].pattern, 'wrapping-capacity-call');
  }
  // The allocation call AFTER the call does not count: the
  // call is not its argument, and no other leg holds, so
  // under the AND guard nothing fires.
  const after = scan('let x = wanted.next_power_of_two(); v.reserve(10);', DEFAULTS, { filename: 'x.rs' });
  assert.equal(after.findings.length, 0);
});

test('rust-unchecked-arithmetic G-15: guard leg (a3) — a small literal as the tail of a reserve/capacity/grow function does NOT fire under AND', () => {
  // Under the AND guard leg (a) alone never fires: the small
  // literal fails leg (b), so the call stays suppressed even
  // when it is the tail of a capacity function — the value is
  // a deterministic constant, not a runtime wrap risk.
  const inReserve = scan('fn reserve() -> usize {\n    8usize.next_power_of_two()\n}', DEFAULTS, { filename: 'x.rs' });
  assert.equal(inReserve.findings.length, 0);
  const inGrow = scan('fn grow_buffer(n: usize) -> usize {\n    return 8usize.next_power_of_two();\n}', DEFAULTS, { filename: 'x.rs' });
  assert.equal(inGrow.findings.length, 0, 'the explicit return form counts as a tail expression, but leg (b) still fails');
  // A runtime receiver as the tail of a reserve function fires
  // (both legs hold) — the corpus shape.
  const inReserveVar = scan('fn reserve(n: usize) -> usize {\n    n.next_power_of_two()\n}', DEFAULTS, { filename: 'x.rs' });
  assert.equal(inReserveVar.findings.length, 1);
  assert.equal(inReserveVar.findings[0].evidence[0].enclosing_function, 'reserve');
  // The same small literal as the tail of an unrelated
  // function stays suppressed.
  const inCompute = scan('fn compute() -> usize {\n    8usize.next_power_of_two()\n}', DEFAULTS, { filename: 'x.rs' });
  assert.equal(inCompute.findings.length, 0);
});

test('rust-unchecked-arithmetic G-15: guard leg (b) — a small literal receiver is suppressed, and a non-small receiver without capacity-feeding is suppressed too', () => {
  const suppressed = [
    'let n = 8usize.next_power_of_two();',
    'let n = 8.next_power_of_two();',
    'let n = 1023usize.next_power_of_two();',
    'let n = 0x10.next_power_of_two();',
    'let n = (8).next_power_of_two();',
    'let n = 1_000usize.next_power_of_two();',
  ];
  for (const code of suppressed) {
    const result = scan(code, DEFAULTS, { filename: 'x.rs' });
    assert.equal(result.findings.length, 0, code);
  }
  // 1024 is not < 1024, so it is not a small literal — but
  // leg (a) fails here (assigned to `n`, no allocation call,
  // no enclosing capacity function), so under the AND guard
  // it still does not fire. Leg (b) alone never fires.
  const boundary = scan('let n = 1024usize.next_power_of_two();', DEFAULTS, { filename: 'x.rs' });
  assert.equal(boundary.findings.length, 0);
  // A small literal feeding a capacity decision still does
  // NOT fire under AND: leg (a) holds but leg (b) fails.
  assert.equal(scan('let cap = 8usize.next_power_of_two();', DEFAULTS, { filename: 'x.rs' }).findings.length, 0);
  assert.equal(scan('Vec::with_capacity(8usize.next_power_of_two())', DEFAULTS, { filename: 'x.rs' }).findings.length, 0);
});

test('rust-unchecked-arithmetic G-15: kin — checked_next_power_of_two never matches, even capacity-feeding', () => {
  const cases = [
    'let n = x.checked_next_power_of_two();',
    'let cap = n.checked_next_power_of_two().unwrap_or(0);',
    'Vec::with_capacity(n.checked_next_power_of_two().unwrap_or(0))',
    'fn reserve(n: usize) -> usize {\n    n.checked_next_power_of_two().unwrap_or(0)\n}',
  ];
  for (const code of cases) {
    const result = scan(code, DEFAULTS, { filename: 'x.rs' });
    assert.equal(result.findings.length, 0, `${code} — the checked kin returns Option, so the overflow is handled explicitly`);
  }
});

test('rust-unchecked-arithmetic G-15: receiver shapes — field access, call results, parenthesised expressions fire when capacity-feeding; :: path form never matches', () => {
  // Each shape feeds a capacity decision (assigned to `cap`)
  // with a non-small-literal receiver, so both AND legs hold.
  for (const code of [
    'let cap = self.cap.next_power_of_two();',
    'let cap = x.len().next_power_of_two();',
    'let cap = (a + b).next_power_of_two();',
    'let cap = foo(bar).next_power_of_two();',
  ]) {
    const result = scan(code, DEFAULTS, { filename: 'x.rs' });
    assert.equal(result.findings.length, 1, code);
    assert.equal(result.findings[0].evidence[0].pattern, 'wrapping-capacity-call');
  }
  // The same shapes assigned to an unrelated name do NOT fire
  // under AND: leg (a) fails.
  for (const code of [
    'let n = self.cap.next_power_of_two();',
    'let n = x.len().next_power_of_two();',
    'let n = (a + b).next_power_of_two();',
  ]) {
    const result = scan(code, DEFAULTS, { filename: 'x.rs' });
    assert.equal(result.findings.length, 0, code);
  }
  // The path form uses `::`, not `.`, so the dot-call pattern
  // never touches it.
  assert.equal(scan('let n = usize::next_power_of_two(x);', DEFAULTS, { filename: 'x.rs' }).findings.length, 0);
  assert.equal(scan('// usize::next_power_of_two() wraps', DEFAULTS, { filename: 'x.rs' }).findings.length, 0);
});

test('rust-unchecked-arithmetic G-15: comment exclusion covers wrapping-capacity-call — code around a comment still fires', () => {
  for (const line of [
    '// wanted.next_power_of_two()',
    '/// wanted.next_power_of_two()',
    '/* wanted.next_power_of_two() */',
    '// let cap = wanted.next_power_of_two();',
  ]) {
    const result = scan(line, DEFAULTS, { filename: 'x.rs' });
    assert.equal(result.findings.length, 0, line);
    assert.equal(result.skipped, 0, line);
  }
  const multiLine = '/*\nwanted.next_power_of_two()\n*/';
  assert.equal(scan(multiLine, DEFAULTS, { filename: 'x.rs' }).findings.length, 0);
  // A match whose call starts in code fires even with a
  // trailing comment.
  assert.equal(scan('let cap = wanted.next_power_of_two(); // grow', DEFAULTS, { filename: 'x.rs' }).findings.length, 1);
});

test('rust-unchecked-arithmetic G-15: the language gate does not block the pattern on .rs input and refuses .sol input', () => {
  const rust = rustUncheckedArithmeticDetector(
    { content: 'let cap = wanted.next_power_of_two();', filename: 'x.rs', language: 'rust' },
    DEFAULTS,
  );
  assert.equal(rust.findings.length, 1);
  assert.equal(rust.skipped, 0);
  const sol = rustUncheckedArithmeticDetector(
    { content: 'let cap = wanted.next_power_of_two();', filename: 'x.sol' },
    DEFAULTS,
  );
  assert.equal(sol.findings.length, 0);
  assert.equal(sol.skipped, 1);
  assert.match(sol.errors[0], /language-mismatch/);
});

test('rust-unchecked-arithmetic G-15: noise review — the clean fixture yields exactly the two AND-guarded findings', () => {
  const content = fs.readFileSync(
    path.join(__dirname, 'fixtures', 'rust-next-power-of-two-clean.rs'),
    'utf8',
  );
  const result = rustUncheckedArithmeticDetector({ content, filename: 'rust-next-power-of-two-clean.rs' }, DEFAULTS);
  assert.equal(result.findings.length, 2, 'AND guard: only the two capacity-feeding uses on runtime values — the constant, assert, and log uses stay silent, as do the small literal and the checked kin');
  assert.equal(result.skipped, 0);
  const byLine = {};
  for (const finding of result.findings) {
    assert.equal(finding.evidence[0].pattern, 'wrapping-capacity-call');
    byLine[finding.evidence[0].line] = finding.evidence[0];
  }
  assert.deepEqual(Object.keys(byLine).map(Number).sort((a, b) => a - b), [63, 71]);
  assert.equal(byLine[63].match, 'wanted.next_power_of_two()');
  assert.equal(byLine[63].enclosing_function, 'grow_buffer');
  assert.equal(byLine[71].match, 'n.next_power_of_two()');
  assert.equal(byLine[71].enclosing_function, 'reserve_more');
});
