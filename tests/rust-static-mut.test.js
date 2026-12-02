// First Rust detector family (round 143, Track A, regex layer 1):
// rust-static-mut scans operator-supplied local text for
// `static mut` declarations (mutable globals — a data-race /
// undefined-behaviour risk when accessed concurrently) and
// reports one finding per distinct declaration site — never
// executing the code it scans. No toolchain, no parser, no
// network, no target: every finding is confidence `potential`.
'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { promisify } = require('node:util');
const {
  rustStaticMutDetector,
  PATTERNS,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('../src/detection/rust-static-mut');
const { getDetector, runDetector } = require('../src/detection/detector');
const { validateFinding, dedupeFindings, evidenceChecklistForClass } = require('../src/analysis/validator');
const { generateReport } = require('../src/report/generator');
const { makeTempDir } = require('./helpers/temp-dir');

const execFileAsync = promisify(execFile);
const CLI = path.resolve(__dirname, '..', 'bin', 'sentinel.js');
const DEFAULTS = { session_id: 'sess-1', target_id: 'tgt-1', asset_id: 'ast-1' };

// Test code excerpts only; no snippet here is executed by the
// detector or the tests — the detector matches declaration text.
const STATIC_MUT = 'static mut COUNTER: u32 = 0;';
const STATIC_MUT_BUF = 'static mut BUFFER: [u8; 1024] = [0; 1024];';
const PUB_STATIC_MUT = 'pub static mut FOO: i32 = 0;';
const EXTERN_STATIC_MUT = 'extern "C" {\n    static mut FOO: i32 = 0;\n}';

function scan(content, defaults = DEFAULTS, extra = {}) {
  return rustStaticMutDetector({ content, ...extra }, defaults);
}

test('rust-static-mut: a static mut declaration yields one medium-severity race-condition finding', () => {
  const result = scan(`fn main() {\n${STATIC_MUT}\n}`);
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
  const finding = result.findings[0];
  assert.equal(finding.vulnerability_type, 'race condition');
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.confidence, 'potential');
  assert.equal(finding.discovery_tool, 'rust-static-mut');
  assert.equal(finding.cwe_id, 'CWE-362');
  assert.equal(finding.evidence[0].pattern, 'static-mut');
  assert.equal(finding.evidence[0].line, 2);
  assert.equal(finding.evidence[0].column, 1);
  assert.equal(finding.evidence[0].match, 'static mut');
  assert.equal(finding.proof_of_concept, 'Matched static-mut at line 2, column 1: static mut');
  assert.match(finding.description, /line 2, column 1/);
  // Race condition has no dedicated evidence class, so the
  // validator resolves it to the generic checklist.
  assert.equal(evidenceChecklistForClass(finding).classId, 'generic');
});

test('rust-static-mut: each true-positive form is detected with pattern id, class, and severity', () => {
  const cases = [
    [STATIC_MUT, 1],
    [STATIC_MUT_BUF, 1],
    [PUB_STATIC_MUT, 5],
    [EXTERN_STATIC_MUT, 5],
  ];
  for (const [code, column] of cases) {
    const result = scan(code);
    assert.equal(result.findings.length, 1, code);
    const finding = result.findings[0];
    assert.equal(finding.evidence[0].pattern, 'static-mut');
    assert.equal(finding.vulnerability_type, 'race condition');
    assert.equal(finding.severity, 'medium');
    assert.equal(finding.cwe_id, 'CWE-362');
    assert.equal(finding.evidence[0].column, column, code);
    assert.equal(finding.evidence[0].match, 'static mut');
  }
});

test('rust-static-mut: line numbers are 1-based and the source label is carried into description and evidence', () => {
  const content = ['first line', 'second line', `run ${STATIC_MUT}`, 'last line'].join('\n');
  const result = scan(content, DEFAULTS, { source: 'lab-code.rs' });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].line, 3);
  assert.equal(result.findings[0].evidence[0].column, 5);
  assert.equal(result.findings[0].evidence[0].source, 'lab-code.rs');
  assert.match(result.findings[0].description, /source "lab-code.rs", line 3, column 5/);
});

test('rust-static-mut: identity is per declaration site (pattern, line, column, match) — two declarations on one line are two findings', () => {
  const twoDecls = scan(`static mut A: u32 = 0; static mut B: u32 = 0;`);
  assert.equal(twoDecls.findings.length, 2, 'two declaration sites at two columns');
  assert.equal(twoDecls.findings[0].evidence[0].column, 1);
  assert.equal(twoDecls.findings[1].evidence[0].column, 24);
  const twoLines = scan(`static mut A: u32 = 0;\nstatic mut A: u32 = 0;`);
  assert.equal(twoLines.findings.length, 2, 'same declaration text on two lines is two sites');
  assert.notEqual(twoLines.findings[0].finding_id, twoLines.findings[1].finding_id);
});

test('rust-static-mut: finding_id is deterministic per declaration site and stable across runs', () => {
  const first = scan(STATIC_MUT);
  const second = scan(STATIC_MUT);
  assert.equal(first.findings[0].finding_id, second.findings[0].finding_id);
  assert.equal(first.findings[0].finding_id, findingIdFor('static-mut', 1, 1, 'static mut'));
  assert.match(first.findings[0].finding_id, /^rust-static-mut-[0-9a-f]{16}$/);
  const otherLine = scan(`line one\n${STATIC_MUT}`);
  assert.notEqual(first.findings[0].finding_id, otherLine.findings[0].finding_id, 'line is part of the identity');
  const otherColumn = scan(`  ${STATIC_MUT}`);
  assert.notEqual(first.findings[0].finding_id, otherColumn.findings[0].finding_id, 'column is part of the identity');
});

test('rust-static-mut: a record without usable content is skipped, never thrown; a non-object input throws', () => {
  for (const bad of [{}, { content: '' }, { content: '   ' }, { content: 42 }]) {
    const result = rustStaticMutDetector(bad, DEFAULTS);
    assert.equal(result.findings.length, 0);
    assert.equal(result.skipped, 1);
    assert.equal(result.errors.length, 1);
    assert.match(result.errors[0], /content/);
  }
  assert.throws(() => rustStaticMutDetector(null, DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => rustStaticMutDetector('not an object', DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => rustStaticMutDetector([{}], DEFAULTS), /DETECTOR_INVALID_INPUT/);
});

test('rust-static-mut: a record missing its ids is skipped without defaults and filled from defaults', () => {
  const noDefaults = rustStaticMutDetector({ content: STATIC_MUT }, {});
  assert.equal(noDefaults.findings.length, 0);
  assert.equal(noDefaults.skipped, 1);
  assert.match(noDefaults.errors[0], /session_id|target_id|asset_id/);
  const withDefaults = rustStaticMutDetector({ content: STATIC_MUT }, DEFAULTS);
  assert.equal(withDefaults.findings.length, 1);
  assert.equal(withDefaults.findings[0].session_id, 'sess-1');
  assert.equal(withDefaults.findings[0].target_id, 'tgt-1');
  assert.equal(withDefaults.findings[0].asset_id, 'ast-1');
  const perRecord = rustStaticMutDetector(
    { content: STATIC_MUT, session_id: 's-9', target_id: 't-9', asset_id: 'a-9' },
    DEFAULTS,
  );
  assert.equal(perRecord.findings[0].session_id, 's-9', 'record ids win over defaults');
});

test('rust-static-mut: oversized content is skipped, not scanned', () => {
  const big = rustStaticMutDetector({ content: `x${' '.repeat(MAX_CONTENT_CHARS)}` }, DEFAULTS);
  assert.equal(big.findings.length, 0);
  assert.equal(big.skipped, 1);
  assert.match(big.errors[0], /exceeds the 1000000 character limit/);
});

test('rust-static-mut: the per-record cap truncates visibly, never silently', () => {
  const lines = [];
  for (let index = 0; index < MAX_FINDINGS_PER_RECORD + 5; index += 1) {
    lines.push(`static mut X${index}: u32 = 0;`);
  }
  const result = scan(lines.join('\n'));
  assert.equal(result.findings.length, MAX_FINDINGS_PER_RECORD);
  assert.equal(result.skipped, 0);
  assert.equal(result.errors.length, 1);
  assert.match(result.errors[0], /5 additional matches truncated/);
  assert.match(result.errors[0], /first 100 reported/);
});

test('rust-static-mut: batch records follow the stub convention — batch tool is authoritative, bad results skipped', () => {
  const batch = {
    tool: 'lab-capture',
    results: [
      { content: STATIC_MUT },
      { content: '' },
      { content: STATIC_MUT_BUF },
    ],
  };
  const result = rustStaticMutDetector(batch, DEFAULTS);
  assert.equal(result.findings.length, 2);
  assert.equal(result.skipped, 1);
  assert.equal(result.findings[0].discovery_tool, 'lab-capture');
  assert.equal(result.findings[1].discovery_tool, 'lab-capture');
  assert.throws(
    () => rustStaticMutDetector({ tool: '  ', results: [{ content: STATIC_MUT }] }, DEFAULTS),
    /DETECTOR_INVALID_INPUT: batch tool must be a non-empty string/,
  );
});

test('rust-static-mut: getDetector resolves the built-in name and runDetector validates its envelope', () => {
  const resolved = getDetector('rust-static-mut');
  assert.equal(resolved.source, 'rust-static-mut');
  assert.equal(typeof resolved.detector, 'function');
  const result = runDetector(resolved.detector, { content: STATIC_MUT }, DEFAULTS);
  assert.equal(result.findings.length, 1);
  assert.equal('error' in result, false);
});

test('rust-static-mut: findings carry the generic checklist, validate as valid, and dedupe per site', () => {
  const finding = scan(STATIC_MUT).findings[0];
  assert.equal(evidenceChecklistForClass(finding).classId, 'generic');
  assert.equal(validateFinding(finding).verdict, 'valid');
  const deduped = dedupeFindings([finding, finding]);
  assert.equal(deduped.groups.length, 1, 'the same declaration site dedupes to one finding');
  assert.equal(deduped.duplicates, 1);
});

test('rust-static-mut: detect -> validate -> report end to end, JSON carries the evidence checklists', () => {
  const result = runDetector(rustStaticMutDetector, { content: `a\n${STATIC_MUT}\n${STATIC_MUT_BUF}` }, DEFAULTS);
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
  assert.equal(byPattern['static-mut'], 'generic');
  const markdown = generateReport(result.findings, {
    programName: 'Lab Program',
    generatedAt: '2026-12-02T10:00:00+07:00',
  });
  assert.match(markdown, /race condition/i);
});

test('CLI detect with rust-static-mut over a local record: JSON output, detector named, code never executed', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-rust-static-mut-cli-');
  const inputPath = path.join(directory, 'record.json');
  fs.writeFileSync(inputPath, JSON.stringify({ content: `notes\n${STATIC_MUT}\n${STATIC_MUT_BUF}\n`, source: 'lab.rs' }), 'utf8');
  const { stdout } = await execFileAsync(process.execPath, [
    CLI, 'detect', '--detector', 'rust-static-mut', '--input', inputPath,
    '--session-id', 'sess-1', '--target-id', 'tgt-1', '--asset-id', 'ast-1',
  ]);
  const output = JSON.parse(stdout);
  assert.equal(output.detector, 'rust-static-mut');
  assert.equal(output.findings.length, 2);
  assert.equal(output.skipped, 0);
  assert.equal('error' in output, false);
  assert.equal(output.findings[0].evidence[0].source, 'lab.rs');
});

test('rust-static-mut: patterns are strict declaration syntax — lookalikes do not match', () => {
  const lookalikes = [
    'static FOO: u32 = 0;', // immutable static — no `mut`
    'let mut x = 0;', // a mutable binding, not a mutable static
    'mut static FOO: u32 = 0;', // reversed order — not valid Rust
    'staticmut FOO: u32 = 0;', // no word boundary between static and mut
    'STATIC MUT FOO: u32 = 0;', // uppercase — the detector is case-sensitive by design
    'static  mutx: u32 = 0;', // `mut` followed by `x`, not a word boundary
  ];
  for (const lookalike of lookalikes) {
    const result = scan(lookalike);
    assert.equal(result.findings.length, 0, lookalike);
  }
  assert.equal(PATTERNS.length, 1, 'the documented pattern set');
});

test('rust-static-mut: a finding inside a function carries enclosing_function and names it in the description', () => {
  const content = [
    'fn touch() {',
    `    ${STATIC_MUT}`,
    '}',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].enclosing_function, 'touch');
  assert.match(finding.description, /inside function `touch`/);
  // The enclosing name never feeds the identity.
  assert.equal(finding.finding_id, findingIdFor('static-mut', 2, 5, 'static mut'));
});

test('rust-static-mut: a finding outside every function carries no enclosing_function field', () => {
  const result = scan(STATIC_MUT);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal('enclosing_function' in finding.evidence[0], false);
  assert.equal(finding.description.includes('inside function'), false);
  assert.equal(finding.finding_id, findingIdFor('static-mut', 1, 1, 'static mut'));
});
