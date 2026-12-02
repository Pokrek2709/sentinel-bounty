// First Rust detector family (round 143, Track A, regex layer 1):
// rust-unwrap-expect scans operator-supplied local text for
// panicking Rust accessors (.unwrap() / .expect()) and reports
// one finding per distinct call site — never executing the code
// it scans. No toolchain, no parser: every finding is
// confidence `potential`.
'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { promisify } = require('node:util');
const {
  rustUnwrapExpectDetector,
  PATTERNS,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('../src/detection/rust-unwrap-expect');
const { getDetector, runDetector } = require('../src/detection/detector');
const { validateFinding, dedupeFindings, evidenceChecklistForClass } = require('../src/analysis/validator');
const { generateReport } = require('../src/report/generator');
const { makeTempDir } = require('./helpers/temp-dir');

const execFileAsync = promisify(execFile);
const CLI = path.resolve(__dirname, '..', 'bin', 'sentinel.js');
const DEFAULTS = { session_id: 'sess-1', target_id: 'tgt-1', asset_id: 'ast-1' };

// Test code excerpts only; no snippet here is executed by the
// detector or the tests — the detector matches call text.
const UNWRAP_CALL = 'opt.unwrap()';
const EXPECT_CALL = 'x.expect("boom")';

function scan(content, defaults = DEFAULTS, extra = {}) {
  return rustUnwrapExpectDetector({ content, ...extra }, defaults);
}

test('rust-unwrap-expect: an .unwrap() call yields one medium-severity unhandled-exception finding', () => {
  const result = scan(`const a = 1\n${UNWRAP_CALL}\nend`);
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
  const finding = result.findings[0];
  assert.equal(finding.vulnerability_type, 'unhandled exception');
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.confidence, 'potential');
  assert.equal(finding.discovery_tool, 'rust-unwrap-expect');
  assert.equal(finding.cwe_id, 'CWE-754');
  assert.equal(finding.evidence[0].pattern, 'unwrap-call');
  assert.equal(finding.evidence[0].line, 2);
  assert.equal(finding.evidence[0].column, 4);
  assert.equal(finding.evidence[0].match, '.unwrap()');
  assert.equal(finding.proof_of_concept, 'Matched unwrap-call at line 2, column 4: .unwrap()');
  assert.match(finding.description, /line 2, column 4/);
  // Unhandled exception has no dedicated evidence class, so the
  // validator resolves it to the generic checklist.
  assert.equal(evidenceChecklistForClass(finding).classId, 'generic');
  // The generic checklist's required items are all present, so
  // a complete finding validates — the `potential` confidence
  // is what marks it as a lead, not a verdict.
  assert.equal(validateFinding(finding).verdict, 'valid');
});

test('rust-unwrap-expect: each pattern is detected with its own pattern id, class, and severity', () => {
  const cases = [
    ['opt.unwrap()', 'unwrap-call', 'unhandled exception', 'medium', 'CWE-754', '.unwrap()'],
    ['res.unwrap()', 'unwrap-call', 'unhandled exception', 'medium', 'CWE-754', '.unwrap()'],
    ['foo.bar.unwrap()', 'unwrap-call', 'unhandled exception', 'medium', 'CWE-754', '.unwrap()'],
    ['x.expect("boom")', 'expect-call', 'unhandled exception', 'medium', 'CWE-754', '.expect('],
    ['res.expect(&msg)', 'expect-call', 'unhandled exception', 'medium', 'CWE-754', '.expect('],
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

test('rust-unwrap-expect: line numbers are 1-based and the source label is carried into description and evidence', () => {
  const content = ['first line', 'second line', `run ${UNWRAP_CALL}`, 'last line'].join('\n');
  const result = scan(content, DEFAULTS, { source: 'lab-code.rs' });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].line, 3);
  assert.equal(result.findings[0].evidence[0].column, 8);
  assert.equal(result.findings[0].evidence[0].source, 'lab-code.rs');
  assert.match(result.findings[0].description, /source "lab-code.rs", line 3, column 8/);
});

test('rust-unwrap-expect: identity is per call site (pattern, line, column, match) — two .unwrap() calls on one line are two findings', () => {
  const twoCalls = scan(`a.unwrap(); b.unwrap(); a.unwrap()`);
  assert.equal(twoCalls.findings.length, 3, 'three call sites at three columns, even with repeated text');
  assert.equal(twoCalls.findings[0].evidence[0].column, 2);
  assert.equal(twoCalls.findings[1].evidence[0].column, 14);
  assert.equal(twoCalls.findings[2].evidence[0].column, 26);
  const twoLines = scan(`opt.unwrap()\nopt.unwrap()`);
  assert.equal(twoLines.findings.length, 2, 'same call text on two lines is two code sites');
  assert.notEqual(twoLines.findings[0].finding_id, twoLines.findings[1].finding_id);
  const mixed = scan(`opt.unwrap(); x.expect("boom")`);
  assert.equal(mixed.findings.length, 2, 'different patterns on one line are distinct findings');
});

test('rust-unwrap-expect: finding_id is deterministic per call site and stable across runs', () => {
  const first = scan(UNWRAP_CALL);
  const second = scan(UNWRAP_CALL);
  assert.equal(first.findings[0].finding_id, second.findings[0].finding_id);
  assert.equal(first.findings[0].finding_id, findingIdFor('unwrap-call', 1, 4, '.unwrap()'));
  assert.match(first.findings[0].finding_id, /^rust-unwrap-expect-[0-9a-f]{16}$/);
  const otherLine = scan(`line one\n${UNWRAP_CALL}`);
  assert.notEqual(first.findings[0].finding_id, otherLine.findings[0].finding_id, 'line is part of the identity');
  const otherColumn = scan(`  ${UNWRAP_CALL}`);
  assert.notEqual(first.findings[0].finding_id, otherColumn.findings[0].finding_id, 'column is part of the identity');
});

test('rust-unwrap-expect: a record without usable content is skipped, never thrown; a non-object input throws', () => {
  for (const bad of [{}, { content: '' }, { content: '   ' }, { content: 42 }]) {
    const result = rustUnwrapExpectDetector(bad, DEFAULTS);
    assert.equal(result.findings.length, 0);
    assert.equal(result.skipped, 1);
    assert.equal(result.errors.length, 1);
    assert.match(result.errors[0], /content/);
  }
  assert.throws(() => rustUnwrapExpectDetector(null, DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => rustUnwrapExpectDetector('not an object', DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => rustUnwrapExpectDetector([{}], DEFAULTS), /DETECTOR_INVALID_INPUT/);
});

test('rust-unwrap-expect: a record missing its ids is skipped without defaults and filled from defaults', () => {
  const noDefaults = rustUnwrapExpectDetector({ content: UNWRAP_CALL }, {});
  assert.equal(noDefaults.findings.length, 0);
  assert.equal(noDefaults.skipped, 1);
  assert.match(noDefaults.errors[0], /session_id|target_id|asset_id/);
  const withDefaults = rustUnwrapExpectDetector({ content: UNWRAP_CALL }, DEFAULTS);
  assert.equal(withDefaults.findings.length, 1);
  assert.equal(withDefaults.findings[0].session_id, 'sess-1');
  assert.equal(withDefaults.findings[0].target_id, 'tgt-1');
  assert.equal(withDefaults.findings[0].asset_id, 'ast-1');
  const perRecord = rustUnwrapExpectDetector(
    { content: UNWRAP_CALL, session_id: 's-9', target_id: 't-9', asset_id: 'a-9' },
    DEFAULTS,
  );
  assert.equal(perRecord.findings[0].session_id, 's-9', 'record ids win over defaults');
});

test('rust-unwrap-expect: oversized content is skipped, not scanned', () => {
  const big = rustUnwrapExpectDetector({ content: `x${' '.repeat(MAX_CONTENT_CHARS)}` }, DEFAULTS);
  assert.equal(big.findings.length, 0);
  assert.equal(big.skipped, 1);
  assert.match(big.errors[0], /exceeds the 1000000 character limit/);
});

test('rust-unwrap-expect: the per-record cap truncates visibly, never silently', () => {
  const lines = [];
  for (let index = 0; index < MAX_FINDINGS_PER_RECORD + 5; index += 1) {
    lines.push(`opt.unwrap()`);
  }
  const result = scan(lines.join('\n'));
  assert.equal(result.findings.length, MAX_FINDINGS_PER_RECORD);
  assert.equal(result.skipped, 0);
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0], /5 additional matches truncated/);
  assert.match(result.errors[0], /first 100 reported/);
});

test('rust-unwrap-expect: batch records follow the stub convention — batch tool is authoritative, bad results skipped', () => {
  const batch = {
    tool: 'lab-capture',
    results: [
      { content: UNWRAP_CALL },
      { content: '' },
      { content: EXPECT_CALL },
    ],
  };
  const result = rustUnwrapExpectDetector(batch, DEFAULTS);
  assert.equal(result.findings.length, 2);
  assert.equal(result.skipped, 1);
  assert.equal(result.findings[0].discovery_tool, 'lab-capture');
  assert.equal(result.findings[1].discovery_tool, 'lab-capture');
  assert.throws(
    () => rustUnwrapExpectDetector({ tool: '  ', results: [{ content: UNWRAP_CALL }] }, DEFAULTS),
    /DETECTOR_INVALID_INPUT: batch tool must be a non-empty string/,
  );
});

// PENDING INTEGRATION (round 143 coordinator): getDetector()
// only resolves 'rust-unwrap-expect' once the coordinator
// registers it in src/detection/detector.js. Until then this
// test fails with DETECTOR_NOT_FOUND — that is expected, not a
// defect in this detector.
test('rust-unwrap-expect: getDetector resolves the built-in name and runDetector validates its envelope', () => {
  const resolved = getDetector('rust-unwrap-expect');
  assert.equal(resolved.source, 'rust-unwrap-expect');
  assert.equal(typeof resolved.detector, 'function');
  const result = runDetector(resolved.detector, { content: UNWRAP_CALL }, DEFAULTS);
  assert.equal(result.findings.length, 1);
  assert.equal('error' in result, false);
});

test('rust-unwrap-expect: findings carry the generic checklist and dedupe per call site', () => {
  const finding = scan(UNWRAP_CALL).findings[0];
  assert.equal(evidenceChecklistForClass(finding).classId, 'generic');
  const deduped = dedupeFindings([finding, finding]);
  assert.equal(deduped.groups.length, 1, 'the same call site dedupes to one finding');
  assert.equal(deduped.duplicates, 1);
});

test('rust-unwrap-expect: detect -> validate -> report end to end, JSON carries the evidence checklists', () => {
  const result = runDetector(rustUnwrapExpectDetector, { content: `a\n${UNWRAP_CALL}\n${EXPECT_CALL}` }, DEFAULTS);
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
  assert.equal(byPattern['unwrap-call'], 'generic');
  assert.equal(byPattern['expect-call'], 'generic');
  const markdown = generateReport(result.findings, {
    programName: 'Lab Program',
    generatedAt: '2026-12-02T10:00:00+07:00',
  });
  assert.match(markdown, /unhandled exception/i);
});

// PENDING INTEGRATION (round 143 coordinator): the CLI only
// accepts --detector rust-unwrap-expect once the coordinator
// registers it in src/detection/detector.js and bin/sentinel.js.
// Until then this test fails — that is expected, not a defect
// in this detector.
test('CLI detect with rust-unwrap-expect over a local record: JSON output, detector named, code never executed', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-rust-unwrap-expect-cli-');
  const inputPath = path.join(directory, 'record.json');
  fs.writeFileSync(inputPath, JSON.stringify({ content: `notes\n${UNWRAP_CALL}\n${EXPECT_CALL}\n`, source: 'lab.rs' }), 'utf8');
  const { stdout } = await execFileAsync(process.execPath, [
    CLI, 'detect', '--detector', 'rust-unwrap-expect', '--input', inputPath,
    '--session-id', 'sess-1', '--target-id', 'tgt-1', '--asset-id', 'ast-1',
  ]);
  const output = JSON.parse(stdout);
  assert.equal(output.detector, 'rust-unwrap-expect');
  assert.equal(output.findings.length, 2);
  assert.equal(output.skipped, 0);
  assert.equal('error' in output, false);
  assert.equal(output.findings[0].evidence[0].source, 'lab.rs');
});

test('rust-unwrap-expect: patterns are strict call-site syntax — lookalikes do not match', () => {
  const lookalikes = [
    'opt.unwrap_or(0)', // a safe fallback, not a panic
    'opt.unwrap_or_else(|| 0)', // a safe fallback, not a panic
    'opt.unwrap_or_default()', // a safe fallback, not a panic
    'my_unwrap()', // no leading dot — a different function
    'just unwrap in prose', // bare word, no call
    'just expect in prose', // bare word, no call
    'let x = unwrap;', // bare word, no call
  ];
  for (const lookalike of lookalikes) {
    const result = scan(lookalike);
    assert.equal(result.findings.length, 0, lookalike);
  }
  assert.equal(PATTERNS.length, 2, 'the documented pattern set');
});

test('rust-unwrap-expect: a finding inside a function carries enclosing_function and names it in the description', () => {
  const content = [
    'fn load() {',
    `    ${UNWRAP_CALL}`,
    '}',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].enclosing_function, 'load');
  assert.match(finding.description, /inside function `load`/);
  // The enclosing name never feeds the identity.
  assert.equal(finding.finding_id, findingIdFor('unwrap-call', 2, 8, '.unwrap()'));
});

test('rust-unwrap-expect: a finding outside every function carries no enclosing_function field', () => {
  const result = scan(UNWRAP_CALL);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal('enclosing_function' in finding.evidence[0], false);
  assert.equal(finding.description.includes('inside function'), false);
  assert.equal(finding.finding_id, findingIdFor('unwrap-call', 1, 4, '.unwrap()'));
});
