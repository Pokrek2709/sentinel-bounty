// First Rust detector family (round 143, Track A, regex layer 1):
// rust-transmute scans operator-supplied local text for Rust
// transmute() / transmute_copy() calls and reports one finding
// per distinct call site — never executing the code it scans.
// No toolchain, no parser: every finding is confidence
// `potential`.
'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { promisify } = require('node:util');
const {
  rustTransmuteDetector,
  PATTERNS,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('../src/detection/rust-transmute');
const { getDetector, runDetector } = require('../src/detection/detector');
const { validateFinding, dedupeFindings, evidenceChecklistForClass } = require('../src/analysis/validator');
const { generateReport } = require('../src/report/generator');
const { makeTempDir } = require('./helpers/temp-dir');

const execFileAsync = promisify(execFile);
const CLI = path.resolve(__dirname, '..', 'bin', 'sentinel.js');
const DEFAULTS = { session_id: 'sess-1', target_id: 'tgt-1', asset_id: 'ast-1' };

// Test code excerpts only; no snippet here is executed by the
// detector or the tests — the detector matches call text.
const TRANSMUTE_CALL = 'mem::transmute(x)';
const TRANSMUTE_COPY_CALL = 'transmute_copy(&x)';

function scan(content, defaults = DEFAULTS, extra = {}) {
  return rustTransmuteDetector({ content, ...extra }, defaults);
}

test('rust-transmute: a transmute() call yields one high-severity incorrect-type-conversion finding', () => {
  const result = scan(`const a = 1\n${TRANSMUTE_CALL}\nend`);
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
  const finding = result.findings[0];
  assert.equal(finding.vulnerability_type, 'incorrect type conversion');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.confidence, 'potential');
  assert.equal(finding.discovery_tool, 'rust-transmute');
  assert.equal(finding.cwe_id, 'CWE-704');
  assert.equal(finding.evidence[0].pattern, 'transmute');
  assert.equal(finding.evidence[0].line, 2);
  assert.equal(finding.evidence[0].column, 6);
  assert.equal(finding.evidence[0].match, 'transmute(');
  assert.equal(finding.proof_of_concept, 'Matched transmute at line 2, column 6: transmute(');
  assert.match(finding.description, /line 2, column 6/);
  // Incorrect type conversion has no dedicated evidence class,
  // so the validator resolves it to the generic checklist.
  assert.equal(evidenceChecklistForClass(finding).classId, 'generic');
  // The generic checklist's required items are all present, so
  // a complete finding validates — the `potential` confidence
  // is what marks it as a lead, not a verdict.
  assert.equal(validateFinding(finding).verdict, 'valid');
});

test('rust-transmute: each pattern is detected with its own pattern id, class, and severity', () => {
  const cases = [
    ['mem::transmute(x)', 'transmute', 'incorrect type conversion', 'high', 'CWE-704', 'transmute('],
    ['std::mem::transmute::<u32, f32>(x)', 'transmute', 'incorrect type conversion', 'high', 'CWE-704', 'transmute::<u32, f32>('],
    ['transmute::<A, B>(v)', 'transmute', 'incorrect type conversion', 'high', 'CWE-704', 'transmute::<A, B>('],
    ['transmute_copy(&x)', 'transmute-copy', 'incorrect type conversion', 'high', 'CWE-704', 'transmute_copy('],
    ['core::mem::transmute(y)', 'transmute', 'incorrect type conversion', 'high', 'CWE-704', 'transmute('],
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

test('rust-transmute: line numbers are 1-based and the source label is carried into description and evidence', () => {
  const content = ['first line', 'second line', `run ${TRANSMUTE_CALL}`, 'last line'].join('\n');
  const result = scan(content, DEFAULTS, { source: 'lab-code.rs' });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].line, 3);
  assert.equal(result.findings[0].evidence[0].column, 10);
  assert.equal(result.findings[0].evidence[0].source, 'lab-code.rs');
  assert.match(result.findings[0].description, /source "lab-code.rs", line 3, column 10/);
});

test('rust-transmute: identity is per call site (pattern, line, column, match) — two transmute() calls on one line are two findings', () => {
  const twoCalls = scan(`transmute(a); transmute(b); transmute(a)`);
  assert.equal(twoCalls.findings.length, 3, 'three call sites at three columns, even with repeated text');
  assert.equal(twoCalls.findings[0].evidence[0].column, 1);
  assert.equal(twoCalls.findings[1].evidence[0].column, 15);
  assert.equal(twoCalls.findings[2].evidence[0].column, 29);
  const twoLines = scan(`transmute(a)\ntransmute(a)`);
  assert.equal(twoLines.findings.length, 2, 'same call text on two lines is two code sites');
  assert.notEqual(twoLines.findings[0].finding_id, twoLines.findings[1].finding_id);
  const mixed = scan(`transmute(a); transmute_copy(&b)`);
  assert.equal(mixed.findings.length, 2, 'different patterns on one line are distinct findings');
});

test('rust-transmute: finding_id is deterministic per call site and stable across runs', () => {
  const first = scan(TRANSMUTE_CALL);
  const second = scan(TRANSMUTE_CALL);
  assert.equal(first.findings[0].finding_id, second.findings[0].finding_id);
  assert.equal(first.findings[0].finding_id, findingIdFor('transmute', 1, 6, 'transmute('));
  assert.match(first.findings[0].finding_id, /^rust-transmute-[0-9a-f]{16}$/);
  const otherLine = scan(`line one\n${TRANSMUTE_CALL}`);
  assert.notEqual(first.findings[0].finding_id, otherLine.findings[0].finding_id, 'line is part of the identity');
  const otherColumn = scan(`  ${TRANSMUTE_CALL}`);
  assert.notEqual(first.findings[0].finding_id, otherColumn.findings[0].finding_id, 'column is part of the identity');
});

test('rust-transmute: a record without usable content is skipped, never thrown; a non-object input throws', () => {
  for (const bad of [{}, { content: '' }, { content: '   ' }, { content: 42 }]) {
    const result = rustTransmuteDetector(bad, DEFAULTS);
    assert.equal(result.findings.length, 0);
    assert.equal(result.skipped, 1);
    assert.equal(result.errors.length, 1);
    assert.match(result.errors[0], /content/);
  }
  assert.throws(() => rustTransmuteDetector(null, DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => rustTransmuteDetector('not an object', DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => rustTransmuteDetector([{}], DEFAULTS), /DETECTOR_INVALID_INPUT/);
});

test('rust-transmute: a record missing its ids is skipped without defaults and filled from defaults', () => {
  const noDefaults = rustTransmuteDetector({ content: TRANSMUTE_CALL }, {});
  assert.equal(noDefaults.findings.length, 0);
  assert.equal(noDefaults.skipped, 1);
  assert.match(noDefaults.errors[0], /session_id|target_id|asset_id/);
  const withDefaults = rustTransmuteDetector({ content: TRANSMUTE_CALL }, DEFAULTS);
  assert.equal(withDefaults.findings.length, 1);
  assert.equal(withDefaults.findings[0].session_id, 'sess-1');
  assert.equal(withDefaults.findings[0].target_id, 'tgt-1');
  assert.equal(withDefaults.findings[0].asset_id, 'ast-1');
  const perRecord = rustTransmuteDetector(
    { content: TRANSMUTE_CALL, session_id: 's-9', target_id: 't-9', asset_id: 'a-9' },
    DEFAULTS,
  );
  assert.equal(perRecord.findings[0].session_id, 's-9', 'record ids win over defaults');
});

test('rust-transmute: oversized content is skipped, not scanned', () => {
  const big = rustTransmuteDetector({ content: `x${' '.repeat(MAX_CONTENT_CHARS)}` }, DEFAULTS);
  assert.equal(big.findings.length, 0);
  assert.equal(big.skipped, 1);
  assert.match(big.errors[0], /exceeds the 1000000 character limit/);
});

test('rust-transmute: the per-record cap truncates visibly, never silently', () => {
  const lines = [];
  for (let index = 0; index < MAX_FINDINGS_PER_RECORD + 5; index += 1) {
    lines.push(`transmute(x${index})`);
  }
  const result = scan(lines.join('\n'));
  assert.equal(result.findings.length, MAX_FINDINGS_PER_RECORD);
  assert.equal(result.skipped, 0);
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0], /5 additional matches truncated/);
  assert.match(result.errors[0], /first 100 reported/);
});

test('rust-transmute: batch records follow the stub convention — batch tool is authoritative, bad results skipped', () => {
  const batch = {
    tool: 'lab-capture',
    results: [
      { content: TRANSMUTE_CALL },
      { content: '' },
      { content: TRANSMUTE_COPY_CALL },
    ],
  };
  const result = rustTransmuteDetector(batch, DEFAULTS);
  assert.equal(result.findings.length, 2);
  assert.equal(result.skipped, 1);
  assert.equal(result.findings[0].discovery_tool, 'lab-capture');
  assert.equal(result.findings[1].discovery_tool, 'lab-capture');
  assert.throws(
    () => rustTransmuteDetector({ tool: '  ', results: [{ content: TRANSMUTE_CALL }] }, DEFAULTS),
    /DETECTOR_INVALID_INPUT: batch tool must be a non-empty string/,
  );
});

// PENDING INTEGRATION (round 143 coordinator): getDetector()
// only resolves 'rust-transmute' once the coordinator registers
// it in src/detection/detector.js. Until then this test fails
// with DETECTOR_NOT_FOUND — that is expected, not a defect in
// this detector.
test('rust-transmute: getDetector resolves the built-in name and runDetector validates its envelope', () => {
  const resolved = getDetector('rust-transmute');
  assert.equal(resolved.source, 'rust-transmute');
  assert.equal(typeof resolved.detector, 'function');
  const result = runDetector(resolved.detector, { content: TRANSMUTE_CALL }, DEFAULTS);
  assert.equal(result.findings.length, 1);
  assert.equal('error' in result, false);
});

test('rust-transmute: findings carry the generic checklist and dedupe per call site', () => {
  const finding = scan(TRANSMUTE_CALL).findings[0];
  assert.equal(evidenceChecklistForClass(finding).classId, 'generic');
  const deduped = dedupeFindings([finding, finding]);
  assert.equal(deduped.groups.length, 1, 'the same call site dedupes to one finding');
  assert.equal(deduped.duplicates, 1);
});

test('rust-transmute: detect -> validate -> report end to end, JSON carries the evidence checklists', () => {
  const result = runDetector(rustTransmuteDetector, { content: `a\n${TRANSMUTE_CALL}\n${TRANSMUTE_COPY_CALL}` }, DEFAULTS);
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
  assert.equal(byPattern['transmute'], 'generic');
  assert.equal(byPattern['transmute-copy'], 'generic');
  const markdown = generateReport(result.findings, {
    programName: 'Lab Program',
    generatedAt: '2026-12-02T10:00:00+07:00',
  });
  assert.match(markdown, /incorrect type conversion/i);
});

// PENDING INTEGRATION (round 143 coordinator): the CLI only
// accepts --detector rust-transmute once the coordinator
// registers it in src/detection/detector.js and bin/sentinel.js.
// Until then this test fails — that is expected, not a defect
// in this detector.
test('CLI detect with rust-transmute over a local record: JSON output, detector named, code never executed', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-rust-transmute-cli-');
  const inputPath = path.join(directory, 'record.json');
  fs.writeFileSync(inputPath, JSON.stringify({ content: `notes\n${TRANSMUTE_CALL}\n${TRANSMUTE_COPY_CALL}\n`, source: 'lab.rs' }), 'utf8');
  const { stdout } = await execFileAsync(process.execPath, [
    CLI, 'detect', '--detector', 'rust-transmute', '--input', inputPath,
    '--session-id', 'sess-1', '--target-id', 'tgt-1', '--asset-id', 'ast-1',
  ]);
  const output = JSON.parse(stdout);
  assert.equal(output.detector, 'rust-transmute');
  assert.equal(output.findings.length, 2);
  assert.equal(output.skipped, 0);
  assert.equal('error' in output, false);
  assert.equal(output.findings[0].evidence[0].source, 'lab.rs');
});

test('rust-transmute: patterns are strict call-site syntax — lookalikes do not match', () => {
  const lookalikes = [
    'my_transmute(x)', // no word boundary before transmute
    'transmute in prose', // bare word, no call paren
    'let transmuted = 1;', // transmute followed by 'd', not '('
    'let x = transmute;', // bare word, no call paren
    'my_transmute_copy(&x)', // no word boundary before transmute_copy
  ];
  for (const lookalike of lookalikes) {
    const result = scan(lookalike);
    assert.equal(result.findings.length, 0, lookalike);
  }
  assert.equal(PATTERNS.length, 2, 'the documented pattern set');
});

test('rust-transmute: a finding inside a function carries enclosing_function and names it in the description', () => {
  const content = [
    'fn convert(x: u32) -> f32 {',
    `    ${TRANSMUTE_CALL}`,
    '}',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].enclosing_function, 'convert');
  assert.match(finding.description, /inside function `convert`/);
  // The enclosing name never feeds the identity: the id is
  // the same as for the same call site outside any function
  // body, apart from the line/column of the site itself.
  assert.equal(finding.finding_id, findingIdFor('transmute', 2, 10, 'transmute('));
});

test('rust-transmute: a finding outside every function carries no enclosing_function field', () => {
  const result = scan(TRANSMUTE_CALL);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal('enclosing_function' in finding.evidence[0], false);
  assert.equal(finding.description.includes('inside function'), false);
  assert.equal(finding.finding_id, findingIdFor('transmute', 1, 6, 'transmute('));
});
