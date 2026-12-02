// Tests for the round-155 classifier reasons in
// scripts/measure-recall.cjs (G-01 parse-failure, G-02
// silent-empty, G-03 language-mismatch).
//
// classifyResult(result, label, options) — the third argument
// is optional ({ content, parsedStatementCount }); every test
// below that omits it proves the old 2-argument call still
// works. Error strings used here are the strings the detectors
// actually emit ('<name>: failed to parse content as
// <Language>: ...'), pinned in docs/recall-solidity-v1.md and
// docs/recall-web-v1.md.
'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');

const { classifyResult, findingMatchesLabel, findingMatchPath, parseRustFunctionSpans } = require('../scripts/measure-recall.cjs');

function label(file, detector, fn) {
  return { file, 'detector-expected': detector, function: fn === undefined ? null : fn };
}

const EMPTY = { findings: [], skipped: 0, errors: [] };

test('classifier G-01: same-family parse failures are parse-failure, not no-finding', () => {
  // uniswap-c1 (docs/recall-solidity-v1.md, Miss analysis).
  const c1 = classifyResult(
    { findings: [], skipped: 1, errors: ['solidity-access-control: failed to parse content as Solidity: expected \'{\' but found "override" (line 156, column 62)'] },
    label('uniswap-c1/PositionManager.sol', 'solidity-access-control', 'modifyLiquiditiesWithoutUnlock'),
  );
  assert.equal(c1.status, 'missed');
  assert.equal(c1.reason, 'parse-failure');

  // relay-d-01 (docs/recall-solidity-v1.md, Miss analysis).
  const d01 = classifyResult(
    { findings: [], skipped: 1, errors: ['solidity-access-control: failed to parse content as Solidity: unexpected token "]" in expression (line 80, column 11)'] },
    label('relay/d-01/BasicCallResolver.sol', 'solidity-access-control', 'execute'),
  );
  assert.equal(d01.reason, 'parse-failure');

  // JavaScript parse failure on a same-family .js file.
  const js = classifyResult(
    { findings: [], skipped: 1, errors: ['tainted-xss: failed to parse content as JavaScript: Unexpected token (1:1)'] },
    label('app.js', 'tainted-xss', 'h'),
  );
  assert.equal(js.reason, 'parse-failure');

  // Python parse failure on a same-family .py file.
  const py = classifyResult(
    { findings: [], skipped: 1, errors: ['tainted-py-ssrf: failed to parse content as Python: unexpected character "`"'] },
    label('app.py', 'tainted-py-ssrf', 'h'),
  );
  assert.equal(py.reason, 'parse-failure');

  // Case-insensitive match on the pattern.
  const upper = classifyResult(
    { findings: [], skipped: 1, errors: ['FAILED TO PARSE content as Solidity: boom'] },
    label('x.sol', 'solidity-rounding', null),
  );
  assert.equal(upper.reason, 'parse-failure');
});

test('classifier G-02: silent-empty fires on a PHP detector with count 0 and no <? tag', () => {
  // relay-n1 content shape: TypeScript, no '<?' anywhere.
  const tsContent = 'import type { TxHints } from "../..";\nfunction getSolverPaidAmount() { return 0n; }\n';
  const viaEnvelope = classifyResult(
    { findings: [], skipped: 0, errors: [], parsedStatementCount: 0 },
    label('relay/n1/solana-vm-index.ts', 'tainted-php-sql-injection', 'getSolverPaidAmount'),
    { content: tsContent },
  );
  assert.equal(viaEnvelope.reason, 'silent-empty');

  // The count may also arrive in the options argument.
  const viaOptions = classifyResult(
    { findings: [], skipped: 0, errors: [] },
    label('relay/r-e1/RelayExecutor.sol', 'tainted-php-sql-injection', 'execute'),
    { content: 'pragma solidity ^0.8.28;\ncontract X {}\n', parsedStatementCount: 0 },
  );
  assert.equal(viaOptions.reason, 'silent-empty');
});

test('classifier G-02: real PHP content with statements does not trigger silent-empty', () => {
  // Content carries a '<?' tag: not silent-empty even with count 0.
  const withTag = classifyResult(
    { findings: [], skipped: 0, errors: [], parsedStatementCount: 0 },
    label('app.php', 'tainted-php-sql-injection', null),
    { content: '<?php $r = $db->query($_GET["q"]); ?>\n' },
  );
  assert.equal(withTag.reason, 'no-finding');

  // Count above zero: not silent-empty even with no '<?' tag.
  const withStatements = classifyResult(
    { findings: [], skipped: 0, errors: [], parsedStatementCount: 3 },
    label('app.php', 'tainted-php-sql-injection', null),
    { content: 'plain text, no php tag\n' },
  );
  assert.equal(withStatements.reason, 'no-finding');

  // No content supplied (old 2-argument call): the '<?' check
  // cannot run, so silent-empty cannot fire.
  const noContent = classifyResult(
    { findings: [], skipped: 0, errors: [], parsedStatementCount: 0 },
    label('app.php', 'tainted-php-sql-injection', null),
  );
  assert.equal(noContent.reason, 'no-finding');
});

test('classifier G-03: cross-family files are language-mismatch', () => {
  // .sol under a JS, a Python, and a PHP detector.
  for (const detector of ['tainted-xss', 'tainted-py-ssrf', 'tainted-php-sql-injection']) {
    const row = classifyResult(EMPTY, label('relay/r-e1/RelayExecutor.sol', detector, 'execute'));
    assert.equal(row.reason, 'language-mismatch', detector);
  }
  // .ts under a JS detector: .ts maps to no family at all.
  assert.equal(
    classifyResult(EMPTY, label('relay/n1/solana-vm-index.ts', 'tainted-xss', 'getSolverPaidAmount')).reason,
    'language-mismatch',
  );
  // .ts under a PHP detector too.
  assert.equal(
    classifyResult(EMPTY, label('relay/n1/solana-vm-index.ts', 'tainted-php-sql-injection', 'getSolverPaidAmount')).reason,
    'language-mismatch',
  );
  // .rs under a Solidity detector.
  assert.equal(
    classifyResult(EMPTY, label('rust/RUSTSEC-2021-0095/mopa-transmute.rs', 'solidity-access-control', 'downcast_data_ptr')).reason,
    'language-mismatch',
  );
  // .py under a JS detector and .js under a Python detector.
  assert.equal(
    classifyResult(EMPTY, label('app.py', 'tainted-xss', 'h')).reason,
    'language-mismatch',
  );
  assert.equal(
    classifyResult(EMPTY, label('app.js', 'tainted-py-ssrf', 'h')).reason,
    'language-mismatch',
  );
});

test('classifier G-03: same-family and unknown extensions are not a mismatch', () => {
  // tainted-pickle is a Python detector (py-parser.js), so a .py
  // file under it is same-family, not a mismatch.
  assert.equal(
    classifyResult(EMPTY, label('app.py', 'tainted-pickle', null)).reason,
    'no-finding',
  );
  // tainted-include / tainted-unserialize are PHP detectors
  // (php-parser.js), so a .php file under them is same-family.
  assert.equal(
    classifyResult(EMPTY, label('app.php', 'tainted-include', null)).reason,
    'no-finding',
  );
  assert.equal(
    classifyResult(EMPTY, label('app.php', 'tainted-unserialize', null)).reason,
    'no-finding',
  );
  // Unknown extension: not a mismatch, falls through.
  assert.equal(
    classifyResult(EMPTY, label('notes.txt', 'tainted-xss', null)).reason,
    'no-finding',
  );
  // No file on the label: not a mismatch, falls through.
  assert.equal(
    classifyResult(EMPTY, { 'detector-expected': 'tainted-xss', function: null }).reason,
    'no-finding',
  );
});

test('classifier: a detector that fired keeps caught / wrong-function whatever the language', () => {
  // rust-unchecked-arithmetic firing on a .sol file (the r152
  // cross-language artifact) stays wrong-function, not mismatch.
  const otherFn = {
    finding_id: 'rust-unchecked-arithmetic-0000000000000000',
    discovery_tool: 'rust-unchecked-arithmetic',
    title: 'Unchecked arithmetic in vec allocation',
    description: '',
    evidence: [{ line: 5 }],
  };
  const wrong = classifyResult(
    { findings: [otherFn], skipped: 0, errors: [] },
    label('x.sol', 'rust-unchecked-arithmetic', 'reserve'),
  );
  assert.equal(wrong.status, 'missed');
  assert.equal(wrong.reason, 'wrong-function');

  // A matching finding on a cross-family file is still caught.
  const match = {
    finding_id: 'rust-unchecked-arithmetic-0000000000000001',
    discovery_tool: 'rust-unchecked-arithmetic',
    title: 'Unchecked arithmetic in reserve',
    description: '',
    evidence: [{ line: 5 }],
  };
  const caught = classifyResult(
    { findings: [match], skipped: 0, errors: [] },
    label('x.sol', 'rust-unchecked-arithmetic', 'reserve'),
  );
  assert.equal(caught.status, 'caught');
  assert.equal(caught.reason, null);
});

test('classifier precedence: silent-empty > language-mismatch > parse-failure > oversize', () => {
  // Mismatch beats parse-failure on a cross-family file.
  const mismatchWins = classifyResult(
    { findings: [], skipped: 1, errors: ['tainted-xss: failed to parse content as JavaScript: Unexpected token (2:7)'] },
    label('relay/r-e1/RelayExecutor.sol', 'tainted-xss', 'execute'),
  );
  assert.equal(mismatchWins.reason, 'language-mismatch');

  // Silent-empty beats mismatch on a PHP detector.
  const silentWins = classifyResult(
    { findings: [], skipped: 0, errors: [], parsedStatementCount: 0 },
    label('relay/r-e1/RelayExecutor.sol', 'tainted-php-sql-injection', 'execute'),
    { content: 'pragma solidity ^0.8.28;\ncontract X {}\n' },
  );
  assert.equal(silentWins.reason, 'silent-empty');

  // Parse-failure beats the old reasons: errors[] carries both a
  // parse failure and a detector error string, and the run is
  // still parse-failure.
  const parseWins = classifyResult(
    { findings: [], skipped: 1, errors: ['solidity-access-control: failed to parse content as Solidity: boom'], error: 'boom' },
    label('x.sol', 'solidity-access-control', null),
  );
  assert.equal(parseWins.reason, 'parse-failure');

  // Oversize stays oversize when no new reason applies.
  const oversize = classifyResult(
    { findings: [], skipped: 1, errors: ['rust-unwrap-expect: content exceeds the 1000000 character limit.'] },
    label('x.rs', 'rust-unwrap-expect', null),
  );
  assert.equal(oversize.reason, 'oversize');
  assert.equal(oversize.limit, 1000000);
});

// Location-based match path (round 159, G-08). The location
// path sits beside name-text, never instead of it: a finding
// matches when an evidence line falls inside the labeled
// function's span, or — gated on the file holding exactly one
// function — inside the file's single function span.

const MULTI_FN = [
  'pub fn alpha(x: usize) -> usize {',
  '    x + 1',
  '}',
  '',
  'pub fn beta(arr: &[u8], i: usize) -> u8 {',
  '    arr[i + 1]',
  '}',
  '',
].join('\n');

const SINGLE_FN_RESERVE = [
  '/// Grow a header map capacity.',
  'pub fn reserve(current_cap: usize, additional: usize) -> usize {',
  '    let wanted = current_cap + additional;',
  '    wanted.next_power_of_two()',
  '}',
  '',
].join('\n');

function rustFinding(detector, line, extra) {
  return {
    finding_id: 'rust-test-0000000000000000',
    discovery_tool: detector,
    title: 'Rust arithmetic inside square brackets in supplied text',
    description: '',
    evidence: [{ type: 'pattern-match', pattern: 'bracket-arithmetic', line, column: 1, match: '[i + 1]' }],
    ...(extra || {}),
  };
}

test('location G-08: span scan finds definitions with qualifiers and generics, ignores comment lines', () => {
  const content = [
    '// fn fake() {',
    '// }',
    '/// fn doc_fake() {',
    'pub(crate) async fn real_one<T: Copy>(x: T) -> T {',
    '    x',
    '}',
    '',
    'pub unsafe extern "C" fn real_two(x: usize) -> usize {',
    '    x',
    '}',
    '',
  ].join('\n');
  assert.deepEqual(parseRustFunctionSpans(content), [
    { name: 'real_one', start: 4, end: 6 },
    { name: 'real_two', start: 8, end: 10 },
  ]);
});

test('location G-08: a body-less trait declaration yields no span', () => {
  const content = [
    'trait T {',
    '    fn no_body(&self);',
    '    fn with_body(&self) -> u8 {',
    '        1',
    '    }',
    '}',
    '',
  ].join('\n');
  assert.deepEqual(parseRustFunctionSpans(content), [
    { name: 'with_body', start: 3, end: 5 },
  ]);
});

test('location G-08: transpose-style finding matches by location-span', () => {
  const finding = rustFinding('rust-unchecked-arithmetic', 6);
  const label = { file: 'x.rs', 'detector-expected': 'rust-unchecked-arithmetic', function: 'beta' };
  assert.equal(findingMatchPath(finding, label, MULTI_FN), 'location-span');
  assert.equal(findingMatchesLabel(finding, label, MULTI_FN), true);
  // Qualified label names match on the last segment.
  const qualified = { file: 'x.rs', 'detector-expected': 'rust-unchecked-arithmetic', function: 'HeaderMap::reserve' };
  assert.equal(
    findingMatchPath(rustFinding('rust-unchecked-arithmetic', 4), qualified, SINGLE_FN_RESERVE),
    'location-span',
  );
});

test('location G-08: mopa-style finding matches by single-function when the label name is absent', () => {
  const content = [
    'pub struct TraitObject {',
    '    pub data: *mut (),',
    '}',
    '',
    '/// VULNERABLE: transmutes to read the data pointer.',
    'pub unsafe fn downcast_data_ptr<T: ?Sized>(t: &T) -> *mut () {',
    '    let obj: TraitObject = core::mem::transmute(t);',
    '    obj.data',
    '}',
    '',
  ].join('\n');
  const finding = {
    finding_id: 'rust-transmute-0000000000000000',
    discovery_tool: 'rust-transmute',
    title: 'Rust transmute() call in supplied text',
    description: '',
    evidence: [{ type: 'pattern-match', pattern: 'transmute', line: 7, column: 39, match: 'transmute(' }],
  };
  // The label names downcast_ref_unchecked; the file defines
  // downcast_data_ptr, so no span lookup can find it — only
  // the single-function gate catches it.
  const label = { file: 'x.rs', 'detector-expected': 'rust-transmute', function: 'downcast_ref_unchecked' };
  assert.deepEqual(parseRustFunctionSpans(content), [{ name: 'downcast_data_ptr', start: 6, end: 9 }]);
  assert.equal(findingMatchPath(finding, label, content), 'location-single-function');
  assert.equal(findingMatchesLabel(finding, label, content), true);
});

test('location G-08 NEGATIVE: a finding inside another function on a multi-function file does not match', () => {
  // The single-function gate must not fire: the file holds two
  // spans, and the finding sits in beta, not in alpha.
  const finding = rustFinding('rust-unchecked-arithmetic', 6);
  const label = { file: 'x.rs', 'detector-expected': 'rust-unchecked-arithmetic', function: 'alpha' };
  assert.equal(findingMatchPath(finding, label, MULTI_FN), null);
  assert.equal(findingMatchesLabel(finding, label, MULTI_FN), false);
  const classified = classifyResult({ findings: [finding], skipped: 0, errors: [] }, label, { content: MULTI_FN });
  assert.equal(classified.status, 'missed');
  assert.equal(classified.reason, 'wrong-function');
});

test('location G-08 NEGATIVE: a finding whose line sits outside the labeled span does not match', () => {
  // Line 4 is the blank line between the two functions; line 8
  // is past the end of the file. Neither sits inside alpha.
  const label = { file: 'x.rs', 'detector-expected': 'rust-unchecked-arithmetic', function: 'alpha' };
  assert.equal(findingMatchPath(rustFinding('rust-unchecked-arithmetic', 4), label, MULTI_FN), null);
  assert.equal(findingMatchPath(rustFinding('rust-unchecked-arithmetic', 8), label, MULTI_FN), null);
  // A finding with no numeric evidence line cannot match by
  // location either.
  const noLine = rustFinding('rust-unchecked-arithmetic', undefined);
  delete noLine.evidence[0].line;
  assert.equal(findingMatchPath(noLine, label, MULTI_FN), null);
});

test('location G-08 NEGATIVE: a finding from a different detector does not match', () => {
  // The discovery_tool gate stays whole: a rust-transmute
  // finding on the transpose span never matches a
  // rust-unchecked-arithmetic label, whatever its line.
  const finding = rustFinding('rust-transmute', 6);
  const label = { file: 'x.rs', 'detector-expected': 'rust-unchecked-arithmetic', function: 'beta' };
  assert.equal(findingMatchPath(finding, label, MULTI_FN), null);
  assert.equal(findingMatchesLabel(finding, label, MULTI_FN), false);
});

test('location G-08: name-text still works, and the 2-argument call is unchanged', () => {
  // A finding whose text names the function matches by
  // name-text with no content at all.
  const named = rustFinding('rust-unchecked-arithmetic', 6, { title: 'Unchecked arithmetic in beta' });
  const label = { file: 'x.rs', 'detector-expected': 'rust-unchecked-arithmetic', function: 'beta' };
  assert.equal(findingMatchPath(named, label), 'name-text');
  assert.equal(findingMatchesLabel(named, label), true);
  // A finding whose text names no function does NOT match
  // without content — the old 2-argument behavior is intact.
  const unnamed = rustFinding('rust-unchecked-arithmetic', 6);
  assert.equal(findingMatchesLabel(unnamed, label), false);
  assert.equal(findingMatchPath(unnamed, label), null);
  // classifyResult without content keeps the old verdict.
  const wrong = classifyResult({ findings: [unnamed], skipped: 0, errors: [] }, label);
  assert.equal(wrong.status, 'missed');
  assert.equal(wrong.reason, 'wrong-function');
  assert.equal('match_path' in wrong, false);
});

test('location G-08: classifyResult with content returns match_path and matched_finding_lines on a catch', () => {
  const finding = rustFinding('rust-unchecked-arithmetic', 6);
  const label = { file: 'x.rs', 'detector-expected': 'rust-unchecked-arithmetic', function: 'beta' };
  const caught = classifyResult({ findings: [finding], skipped: 0, errors: [] }, label, { content: MULTI_FN });
  assert.equal(caught.status, 'caught');
  assert.equal(caught.reason, null);
  assert.equal(caught.match_path, 'location-span');
  assert.deepEqual(caught.matched_finding_lines, [6]);
  // A name-text catch reports its own path.
  const named = rustFinding('rust-unchecked-arithmetic', 6, { title: 'Unchecked arithmetic in beta' });
  const namedCaught = classifyResult({ findings: [named], skipped: 0, errors: [] }, label, { content: MULTI_FN });
  assert.equal(namedCaught.match_path, 'name-text');
  assert.deepEqual(namedCaught.matched_finding_lines, [6]);
});
