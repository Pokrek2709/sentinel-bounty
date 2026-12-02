// First Rust detector family (round 143, Track A, regex layer 1):
// rust-unsafe-block scans operator-supplied local text for Rust
// `unsafe` blocks and unsafe fn/items and reports one finding
// per distinct site — never executing the code it scans. No
// toolchain, no parser: every finding is confidence `potential`.
'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { promisify } = require('node:util');
const {
  rustUnsafeBlockDetector,
  PATTERNS,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('../src/detection/rust-unsafe-block');
const { getDetector, runDetector } = require('../src/detection/detector');
const { validateFinding, dedupeFindings, evidenceChecklistForClass } = require('../src/analysis/validator');
const { generateReport } = require('../src/report/generator');
const { makeTempDir } = require('./helpers/temp-dir');

const execFileAsync = promisify(execFile);
const CLI = path.resolve(__dirname, '..', 'bin', 'sentinel.js');
const DEFAULTS = { session_id: 'sess-1', target_id: 'tgt-1', asset_id: 'ast-1' };

// Test code excerpts only; no snippet here is executed by the
// detector or the tests — the detector matches `unsafe` text.
const UNSAFE_BLOCK = 'unsafe { x }';
const UNSAFE_FN = 'unsafe fn foo() {}';

function scan(content, defaults = DEFAULTS, extra = {}) {
  return rustUnsafeBlockDetector({ content, ...extra }, defaults);
}

test('rust-unsafe-block: an unsafe block yields one medium-severity protection-mechanism-failure finding', () => {
  const result = scan(`const a = 1\n${UNSAFE_BLOCK}\nend`);
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
  const finding = result.findings[0];
  assert.equal(finding.vulnerability_type, 'protection mechanism failure');
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.confidence, 'potential');
  assert.equal(finding.discovery_tool, 'rust-unsafe-block');
  assert.equal(finding.cwe_id, 'CWE-693');
  assert.equal(finding.evidence[0].pattern, 'unsafe-block');
  assert.equal(finding.evidence[0].line, 2);
  assert.equal(finding.evidence[0].column, 1);
  assert.equal(finding.evidence[0].match, 'unsafe {');
  assert.equal(finding.proof_of_concept, 'Matched unsafe-block at line 2, column 1: unsafe {');
  assert.match(finding.description, /line 2, column 1/);
  // Protection mechanism failure has no dedicated evidence
  // class, so the validator resolves it to the generic
  // checklist.
  assert.equal(evidenceChecklistForClass(finding).classId, 'generic');
  // The generic checklist's required items are all present, so
  // a complete finding validates — the `potential` confidence
  // is what marks it as a lead, not a verdict.
  assert.equal(validateFinding(finding).verdict, 'valid');
});

test('rust-unsafe-block: each pattern is detected with its own pattern id, class, and severity', () => {
  const cases = [
    ['unsafe { x }', 'unsafe-block', 'protection mechanism failure', 'medium', 'CWE-693', 'unsafe {'],
    ['unsafe{ x }', 'unsafe-block', 'protection mechanism failure', 'medium', 'CWE-693', 'unsafe{'],
    ['unsafe fn foo() {}', 'unsafe-fn', 'protection mechanism failure', 'medium', 'CWE-693', 'unsafe fn'],
    ['unsafe extern "C" fn foo()', 'unsafe-fn', 'protection mechanism failure', 'medium', 'CWE-693', 'unsafe extern'],
    ['unsafe impl Send for Foo {}', 'unsafe-fn', 'protection mechanism failure', 'medium', 'CWE-693', 'unsafe impl'],
    ['unsafe trait Foo {}', 'unsafe-fn', 'protection mechanism failure', 'medium', 'CWE-693', 'unsafe trait'],
  ];
  for (const [code, patternId, vulnType, severity, cwe, match] of cases) {
    const result = scan(`prefix ${code} suffix`);
    assert.equal(result.findings.length, 1, patternId);
    const finding = result.findings[0];
    assert.equal(finding.evidence[0].pattern, patternId);
    assert.equal(finding.vulnerability_type, vulnType);
    assert.equal(finding.severity, severity);
    assert.equal(finding.cwe_id, cwe);
    assert.equal(finding.evidence[0].match, match);
  }
});

test('rust-unsafe-block: `unsafe fn foo() {}` yields exactly one finding — the unsafe-fn pattern only', () => {
  const result = scan(UNSAFE_FN);
  assert.equal(result.findings.length, 1, 'unsafe-block must not also match: `{` does not follow `unsafe` directly');
  assert.equal(result.findings[0].evidence[0].pattern, 'unsafe-fn');
  assert.equal(result.findings[0].evidence[0].match, 'unsafe fn');
});

test('rust-unsafe-block: line numbers are 1-based and the source label is carried into description and evidence', () => {
  const content = ['first line', 'second line', `run ${UNSAFE_BLOCK}`, 'last line'].join('\n');
  const result = scan(content, DEFAULTS, { source: 'lab-code.rs' });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].line, 3);
  assert.equal(result.findings[0].evidence[0].column, 5);
  assert.equal(result.findings[0].evidence[0].source, 'lab-code.rs');
  assert.match(result.findings[0].description, /source "lab-code.rs", line 3, column 5/);
});

test('rust-unsafe-block: identity is per site (pattern, line, column, match) — two unsafe blocks on one line are two findings', () => {
  const twoBlocks = scan(`unsafe { a }; unsafe { b }; unsafe { a }`);
  assert.equal(twoBlocks.findings.length, 3, 'three sites at three columns, even with repeated text');
  assert.equal(twoBlocks.findings[0].evidence[0].column, 1);
  assert.equal(twoBlocks.findings[1].evidence[0].column, 15);
  assert.equal(twoBlocks.findings[2].evidence[0].column, 29);
  const twoLines = scan(`unsafe { a }\nunsafe { a }`);
  assert.equal(twoLines.findings.length, 2, 'same text on two lines is two sites');
  assert.notEqual(twoLines.findings[0].finding_id, twoLines.findings[1].finding_id);
  const mixed = scan(`unsafe { a }; unsafe fn foo() {}`);
  assert.equal(mixed.findings.length, 2, 'different patterns on one line are distinct findings');
});

test('rust-unsafe-block: finding_id is deterministic per site and stable across runs', () => {
  const first = scan(UNSAFE_BLOCK);
  const second = scan(UNSAFE_BLOCK);
  assert.equal(first.findings[0].finding_id, second.findings[0].finding_id);
  assert.equal(first.findings[0].finding_id, findingIdFor('unsafe-block', 1, 1, 'unsafe {'));
  assert.match(first.findings[0].finding_id, /^rust-unsafe-block-[0-9a-f]{16}$/);
  const otherLine = scan(`line one\n${UNSAFE_BLOCK}`);
  assert.notEqual(first.findings[0].finding_id, otherLine.findings[0].finding_id, 'line is part of the identity');
  const otherColumn = scan(`  ${UNSAFE_BLOCK}`);
  assert.notEqual(first.findings[0].finding_id, otherColumn.findings[0].finding_id, 'column is part of the identity');
});

test('rust-unsafe-block: a record without usable content is skipped, never thrown; a non-object input throws', () => {
  for (const bad of [{}, { content: '' }, { content: '   ' }, { content: 42 }]) {
    const result = rustUnsafeBlockDetector(bad, DEFAULTS);
    assert.equal(result.findings.length, 0);
    assert.equal(result.skipped, 1);
    assert.equal(result.errors.length, 1);
    assert.match(result.errors[0], /content/);
  }
  assert.throws(() => rustUnsafeBlockDetector(null, DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => rustUnsafeBlockDetector('not an object', DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => rustUnsafeBlockDetector([{}], DEFAULTS), /DETECTOR_INVALID_INPUT/);
});

test('rust-unsafe-block: a record missing its ids is skipped without defaults and filled from defaults', () => {
  const noDefaults = rustUnsafeBlockDetector({ content: UNSAFE_BLOCK }, {});
  assert.equal(noDefaults.findings.length, 0);
  assert.equal(noDefaults.skipped, 1);
  assert.match(noDefaults.errors[0], /session_id|target_id|asset_id/);
  const withDefaults = rustUnsafeBlockDetector({ content: UNSAFE_BLOCK }, DEFAULTS);
  assert.equal(withDefaults.findings.length, 1);
  assert.equal(withDefaults.findings[0].session_id, 'sess-1');
  assert.equal(withDefaults.findings[0].target_id, 'tgt-1');
  assert.equal(withDefaults.findings[0].asset_id, 'ast-1');
  const perRecord = rustUnsafeBlockDetector(
    { content: UNSAFE_BLOCK, session_id: 's-9', target_id: 't-9', asset_id: 'a-9' },
    DEFAULTS,
  );
  assert.equal(perRecord.findings[0].session_id, 's-9', 'record ids win over defaults');
});

test('rust-unsafe-block: oversized content is skipped, not scanned', () => {
  const big = rustUnsafeBlockDetector({ content: `x${' '.repeat(MAX_CONTENT_CHARS)}` }, DEFAULTS);
  assert.equal(big.findings.length, 0);
  assert.equal(big.skipped, 1);
  assert.match(big.errors[0], /exceeds the 1000000 character limit/);
});

test('rust-unsafe-block: the per-record cap truncates visibly, never silently', () => {
  const lines = [];
  for (let index = 0; index < MAX_FINDINGS_PER_RECORD + 5; index += 1) {
    lines.push(`unsafe { x }`);
  }
  const result = scan(lines.join('\n'));
  assert.equal(result.findings.length, MAX_FINDINGS_PER_RECORD);
  assert.equal(result.skipped, 0);
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0], /5 additional matches truncated/);
  assert.match(result.errors[0], /first 100 reported/);
});

test('rust-unsafe-block: batch records follow the stub convention — batch tool is authoritative, bad results skipped', () => {
  const batch = {
    tool: 'lab-capture',
    results: [
      { content: UNSAFE_BLOCK },
      { content: '' },
      { content: UNSAFE_FN },
    ],
  };
  const result = rustUnsafeBlockDetector(batch, DEFAULTS);
  assert.equal(result.findings.length, 2);
  assert.equal(result.skipped, 1);
  assert.equal(result.findings[0].discovery_tool, 'lab-capture');
  assert.equal(result.findings[1].discovery_tool, 'lab-capture');
  assert.throws(
    () => rustUnsafeBlockDetector({ tool: '  ', results: [{ content: UNSAFE_BLOCK }] }, DEFAULTS),
    /DETECTOR_INVALID_INPUT: batch tool must be a non-empty string/,
  );
});

// PENDING INTEGRATION (round 143 coordinator): getDetector()
// only resolves 'rust-unsafe-block' once the coordinator
// registers it in src/detection/detector.js. Until then this
// test fails with DETECTOR_NOT_FOUND — that is expected, not a
// defect in this detector.
test('rust-unsafe-block: getDetector resolves the built-in name and runDetector validates its envelope', () => {
  const resolved = getDetector('rust-unsafe-block');
  assert.equal(resolved.source, 'rust-unsafe-block');
  assert.equal(typeof resolved.detector, 'function');
  const result = runDetector(resolved.detector, { content: UNSAFE_BLOCK }, DEFAULTS);
  assert.equal(result.findings.length, 1);
  assert.equal('error' in result, false);
});

test('rust-unsafe-block: findings carry the generic checklist and dedupe per site', () => {
  const finding = scan(UNSAFE_BLOCK).findings[0];
  assert.equal(evidenceChecklistForClass(finding).classId, 'generic');
  const deduped = dedupeFindings([finding, finding]);
  assert.equal(deduped.groups.length, 1, 'the same site dedupes to one finding');
  assert.equal(deduped.duplicates, 1);
});

test('rust-unsafe-block: detect -> validate -> report end to end, JSON carries the evidence checklists', () => {
  const result = runDetector(rustUnsafeBlockDetector, { content: `a\n${UNSAFE_BLOCK}\n${UNSAFE_FN}` }, DEFAULTS);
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
  assert.equal(byPattern['unsafe-block'], 'generic');
  assert.equal(byPattern['unsafe-fn'], 'generic');
  const markdown = generateReport(result.findings, {
    programName: 'Lab Program',
    generatedAt: '2026-12-02T10:00:00+07:00',
  });
  assert.match(markdown, /protection mechanism failure/i);
});

// PENDING INTEGRATION (round 143 coordinator): the CLI only
// accepts --detector rust-unsafe-block once the coordinator
// registers it in src/detection/detector.js and bin/sentinel.js.
// Until then this test fails — that is expected, not a defect
// in this detector.
test('CLI detect with rust-unsafe-block over a local record: JSON output, detector named, code never executed', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-rust-unsafe-block-cli-');
  const inputPath = path.join(directory, 'record.json');
  fs.writeFileSync(inputPath, JSON.stringify({ content: `notes\n${UNSAFE_BLOCK}\n${UNSAFE_FN}\n`, source: 'lab.rs' }), 'utf8');
  const { stdout } = await execFileAsync(process.execPath, [
    CLI, 'detect', '--detector', 'rust-unsafe-block', '--input', inputPath,
    '--session-id', 'sess-1', '--target-id', 'tgt-1', '--asset-id', 'ast-1',
  ]);
  const output = JSON.parse(stdout);
  assert.equal(output.detector, 'rust-unsafe-block');
  assert.equal(output.findings.length, 2);
  assert.equal(output.skipped, 0);
  assert.equal('error' in output, false);
  assert.equal(output.findings[0].evidence[0].source, 'lab.rs');
});

test('rust-unsafe-block: patterns are strict syntax — lookalikes do not match', () => {
  const lookalikes = [
    'safe {', // no `unsafe` at all
    'just unsafe in prose', // bare word, no block or keyword
    'let unsafe_code = 1;', // identifier, not the keyword
    'fn foo() {', // a plain function, no unsafe
    'let x = unsafe;', // bare word, no block or keyword
  ];
  for (const lookalike of lookalikes) {
    const result = scan(lookalike);
    assert.equal(result.findings.length, 0, lookalike);
  }
  assert.equal(PATTERNS.length, 2, 'the documented pattern set');
});

test('rust-unsafe-block: a finding inside a function carries enclosing_function and names it in the description', () => {
  const content = [
    'fn touch() {',
    `    ${UNSAFE_BLOCK}`,
    '}',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].enclosing_function, 'touch');
  assert.match(finding.description, /inside function `touch`/);
  // The enclosing name never feeds the identity.
  assert.equal(finding.finding_id, findingIdFor('unsafe-block', 2, 5, 'unsafe {'));
});

test('rust-unsafe-block: a finding outside every function carries no enclosing_function field', () => {
  const result = scan(UNSAFE_BLOCK);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal('enclosing_function' in finding.evidence[0], false);
  assert.equal(finding.description.includes('inside function'), false);
  assert.equal(finding.finding_id, findingIdFor('unsafe-block', 1, 1, 'unsafe {'));
});
