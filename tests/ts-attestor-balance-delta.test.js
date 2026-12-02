// First TypeScript detector (round 165, Track A, G-14):
// ts-attestor-balance-delta scans operator-supplied local
// text for a function that collects order-id tokens into an
// orderId-named collection, only warns when more than one is
// present, and then returns the recipient's full balance
// delta with no split and no rejection — and reports one
// finding per function, never executing the code it scans.
// Every finding is confidence `potential`.
//
// Test code excerpts only; no snippet here is executed by
// the detector or the tests — the detector matches text.
'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { promisify } = require('node:util');
const {
  tsAttestorBalanceDeltaDetector,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('../src/detection/ts-attestor-balance-delta');
const { getDetector, runDetector } = require('../src/detection/detector');
const { validateFinding, evidenceChecklistForClass } = require('../src/analysis/validator');
const { makeTempDir } = require('./helpers/temp-dir');

const execFileAsync = promisify(execFile);
const CLI = path.resolve(__dirname, '..', 'bin', 'sentinel.js');
const DEFAULTS = { session_id: 'sess-1', target_id: 'tgt-1', asset_id: 'ast-1' };
const CORPUS_FILE = path.resolve(__dirname, '..', 'corpus', 'relay', 'n1', 'solana-vm-index.ts');

function scan(content, defaults = DEFAULTS, extra = {}) {
  return tsAttestorBalanceDeltaDetector({ content, ...extra }, defaults);
}

// The pinned Relay N1 shape, trimmed to the three parts:
// a memo scan into an orderId-named Set, a warn-only
// multi-order branch, and a full balance-delta return.
const POSITIVE_SOL = [
  'const ORDER_ID_SCAN_REGEX = /0x[0-9a-fA-F]{64}/g;',
  '',
  'export class Attestor {',
  '  public async getPaidAmount(tx: any, payment: { orderId: string }): Promise<bigint> {',
  '    const referencedOrderIds = new Set<string>();',
  '    for (const instruction of tx.instructions) {',
  '      const ixData = Buffer.from(instruction.data).toString();',
  '      for (const [match] of ixData.matchAll(ORDER_ID_SCAN_REGEX)) {',
  '        referencedOrderIds.add(match.toLowerCase());',
  '      }',
  '    }',
  '    if (referencedOrderIds.size > 1) {',
  '      logger.warn("multiple order ids", { orderId: payment.orderId });',
  '    }',
  '    const preBalance = tx.meta.preBalances[0] || 0;',
  '    const postBalance = tx.meta.postBalances[0] || 0;',
  '    return BigInt(postBalance) - BigInt(preBalance);',
  '  }',
  '}',
  '',
].join('\n');

// The same shape with the plain SPL return form.
const POSITIVE_SPL = [
  'export async function getSPLPaidAmount(tx: any): Promise<bigint> {',
  '  const orderIds = new Set<string>();',
  '  for (const memo of tx.memos) {',
  '    for (const [m] of memo.matchAll(/0x[0-9a-fA-F]{64}/g)) {',
  '      orderIds.add(m);',
  '    }',
  '  }',
  '  if (orderIds.size > 1) {',
  '    console.warn("tx references multiple order ids");',
  '  }',
  '  const preAmount = tx.preTokenAmount;',
  '  const postAmount = tx.postTokenAmount;',
  '  return postAmount - preAmount;',
  '}',
  '',
].join('\n');

// Counterexample 1 — single-order return: a delta return
// with no multi-order collection at all.
const SINGLE_ORDER = [
  'export async function getPaid(tx: any): Promise<bigint> {',
  '  const preBalance = tx.meta.preBalances[0] || 0;',
  '  const postBalance = tx.meta.postBalances[0] || 0;',
  '  return BigInt(postBalance) - BigInt(preBalance);',
  '}',
  '',
].join('\n');

// Counterexample 2 — multi-order reject: the size > 1
// branch throws instead of warning.
const MULTI_ORDER_REJECT_THROW = [
  'export async function getPaid(tx: any): Promise<bigint> {',
  '  const referencedOrderIds = new Set<string>();',
  '  for (const ix of tx.instructions) {',
  '    for (const [m] of ix.data.matchAll(/0x[0-9a-fA-F]{64}/g)) {',
  '      referencedOrderIds.add(m);',
  '    }',
  '  }',
  '  if (referencedOrderIds.size > 1) {',
  '    throw new Error("multiple order ids");',
  '  }',
  '  const preBalance = tx.meta.preBalances[0] || 0;',
  '  const postBalance = tx.meta.postBalances[0] || 0;',
  '  return BigInt(postBalance) - BigInt(preBalance);',
  '}',
  '',
].join('\n');

// Counterexample 2b — multi-order reject: the size > 1
// branch returns early instead of warning.
const MULTI_ORDER_REJECT_RETURN = MULTI_ORDER_REJECT_THROW.replace(
  '    throw new Error("multiple order ids");',
  '    return 0n;',
);

// Counterexample 2c — warn-then-reject: the branch warns
// AND throws, so the transaction never reaches the return.
const WARN_THEN_REJECT = MULTI_ORDER_REJECT_THROW.replace(
  '    throw new Error("multiple order ids");',
  '    logger.warn("multiple order ids");\n    throw new Error("multiple order ids");',
);

// Counterexample 3 — multi-order split: the delta is
// divided by the order count before it is returned.
const MULTI_ORDER_SPLIT = [
  'export async function getPaid(tx: any): Promise<bigint> {',
  '  const referencedOrderIds = new Set<string>();',
  '  for (const ix of tx.instructions) {',
  '    for (const [m] of ix.data.matchAll(/0x[0-9a-fA-F]{64}/g)) {',
  '      referencedOrderIds.add(m);',
  '    }',
  '  }',
  '  if (referencedOrderIds.size > 1) {',
  '    logger.warn("multiple order ids");',
  '  }',
  '  const preAmount = tx.preAmount;',
  '  const postAmount = tx.postAmount;',
  '  return (postAmount - preAmount) / referencedOrderIds.size;',
  '}',
  '',
].join('\n');

// Counterexample 3b — split through a variable: the delta
// is divided before the return, so the return itself is
// not a full delta.
const MULTI_ORDER_SPLIT_VAR = MULTI_ORDER_SPLIT.replace(
  '  return (postAmount - preAmount) / referencedOrderIds.size;',
  '  const share = (postAmount - preAmount) / referencedOrderIds.size;\n  return share;',
);

// Counterexample 3c — bound to one order: the amount is
// taken from a per-order map, not from the whole delta.
const BOUND_TO_ONE_ORDER = [
  'export async function getPaid(tx: any, payment: { orderId: string }): Promise<bigint> {',
  '  const referencedOrderIds = new Set<string>();',
  '  for (const ix of tx.instructions) {',
  '    for (const [m] of ix.data.matchAll(/0x[0-9a-fA-F]{64}/g)) {',
  '      referencedOrderIds.add(m);',
  '    }',
  '  }',
  '  if (referencedOrderIds.size > 1) {',
  '    logger.warn("multiple order ids");',
  '  }',
  '  return tx.amountsByOrder.get(payment.orderId);',
  '}',
  '',
].join('\n');

// Negative — a delta return with no order-id collection.
const DELTA_NO_COLLECTION = [
  'export async function getPaid(tx: any): Promise<bigint> {',
  '  if (tx.memos.length > 1) {',
  '    logger.warn("multiple memos");',
  '  }',
  '  return tx.postAmount - tx.preAmount;',
  '}',
  '',
].join('\n');

// Negative — a collection and a warn branch, but no delta
// return.
const COLLECTION_NO_DELTA = [
  'export async function getPaid(tx: any): Promise<bigint> {',
  '  const referencedOrderIds = new Set<string>();',
  '  for (const ix of tx.instructions) {',
  '    for (const [m] of ix.data.matchAll(/0x[0-9a-fA-F]{64}/g)) {',
  '      referencedOrderIds.add(m);',
  '    }',
  '  }',
  '  if (referencedOrderIds.size > 1) {',
  '    logger.warn("multiple order ids");',
  '  }',
  '  return 0n;',
  '}',
  '',
].join('\n');

// Negative — the delta return sits BEFORE the warn branch,
// so the warn cannot guard it.
const DELTA_BEFORE_WARN = [
  'export async function getPaid(tx: any): Promise<bigint> {',
  '  const referencedOrderIds = new Set<string>();',
  '  for (const ix of tx.instructions) {',
  '    for (const [m] of ix.data.matchAll(/0x[0-9a-fA-F]{64}/g)) {',
  '      referencedOrderIds.add(m);',
  '    }',
  '  }',
  '  if (tx.meta.preBalances[0] === 0) {',
  '    return BigInt(tx.meta.postBalances[0]) - BigInt(tx.meta.preBalances[0]);',
  '  }',
  '  if (referencedOrderIds.size > 1) {',
  '    logger.warn("multiple order ids");',
  '  }',
  '  return 0n;',
  '}',
  '',
].join('\n');

test('ts-attestor-balance-delta: the pinned SOL shape yields one high-severity business-logic finding with pinned lines', () => {
  const result = scan(POSITIVE_SOL);
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
  const finding = result.findings[0];
  assert.equal(finding.vulnerability_type, 'business logic flaw');
  assert.equal(finding.severity, 'high');
  assert.equal(finding.confidence, 'potential');
  assert.equal(finding.discovery_tool, 'ts-attestor-balance-delta');
  assert.equal(finding.cwe_id, 'CWE-841');
  assert.equal(finding.title, 'Attestor balance-delta in function `getPaidAmount`');
  assert.match(finding.description, /getPaidAmount/);
  assert.match(finding.description, /line 9/);
  assert.match(finding.description, /line 12/);
  assert.match(finding.description, /line 17/);
  const evidence = finding.evidence[0];
  assert.equal(evidence.pattern, 'attestor-balance-delta');
  assert.equal(evidence.function, 'getPaidAmount');
  assert.equal(evidence.enclosing_function, 'getPaidAmount');
  assert.equal(evidence.collection, 'referencedOrderIds');
  assert.equal(evidence.collectionLine, 9);
  assert.equal(evidence.scanLine, 8);
  assert.equal(evidence.warnLine, 12);
  assert.equal(evidence.line, 12);
  assert.equal(evidence.returnLine, 17);
  assert.equal(evidence.match, 'if (referencedOrderIds.size > 1)');
  assert.equal(evidence.returnMatch, 'return BigInt(postBalance) - BigInt(preBalance)');
  assert.equal(finding.finding_id, findingIdFor('getPaidAmount', 9, 12, 17));
  assert.equal(finding.proof_of_concept,
    'Matched attestor-balance-delta in function `getPaidAmount` at collection line 9, warn line 12, return line 17: if (referencedOrderIds.size > 1); return BigInt(postBalance) - BigInt(preBalance)');
  const validation = validateFinding(finding);
  assert.equal(validation.verdict, 'valid', JSON.stringify(validation.reasons));
  assert.equal(evidenceChecklistForClass(finding).classId, 'business logic flaw');
});

test('ts-attestor-balance-delta: the SPL plain-subtraction shape fires, with a literal hex-64 regex', () => {
  const result = scan(POSITIVE_SPL);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.evidence[0].function, 'getSPLPaidAmount');
  assert.equal(finding.evidence[0].collection, 'orderIds');
  assert.equal(finding.evidence[0].collectionLine, 5);
  assert.equal(finding.evidence[0].scanLine, 4);
  assert.equal(finding.evidence[0].warnLine, 8);
  assert.equal(finding.evidence[0].returnLine, 13);
  assert.equal(finding.evidence[0].returnMatch, 'return postAmount - preAmount');
});

test('ts-attestor-balance-delta: the labeled Relay N1 file fires exactly once, with the pinned lines', () => {
  const content = fs.readFileSync(CORPUS_FILE, 'utf8');
  const result = scan(content, DEFAULTS, { filename: 'relay/n1/solana-vm-index.ts' });
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
  const finding = result.findings[0];
  assert.equal(finding.finding_id, 'ts-attestor-balance-delta-9d3f9dad54ae8687');
  assert.equal(finding.evidence[0].enclosing_function, 'getSolverPaidAmount');
  assert.equal(finding.evidence[0].collectionLine, 609);
  assert.equal(finding.evidence[0].scanLine, 608);
  assert.equal(finding.evidence[0].warnLine, 618);
  assert.equal(finding.evidence[0].returnLine, 641);
});

test('ts-attestor-balance-delta: counterexample 1 — a single-order return stays silent', () => {
  const result = scan(SINGLE_ORDER);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: counterexample 2 — a multi-order reject (throw) stays silent', () => {
  const result = scan(MULTI_ORDER_REJECT_THROW);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: counterexample 2b — a multi-order reject (early return) stays silent', () => {
  const result = scan(MULTI_ORDER_REJECT_RETURN);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: warn-then-reject in the branch stays silent', () => {
  const result = scan(WARN_THEN_REJECT);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: counterexample 3 — a multi-order split (division on the return) stays silent', () => {
  const result = scan(MULTI_ORDER_SPLIT);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: counterexample 3b — a split through a variable stays silent', () => {
  const result = scan(MULTI_ORDER_SPLIT_VAR);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: an amount bound to one order stays silent', () => {
  const result = scan(BOUND_TO_ONE_ORDER);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: a delta return with no order-id collection stays silent', () => {
  const result = scan(DELTA_NO_COLLECTION);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: a collection and a warn branch with no delta return stays silent', () => {
  const result = scan(COLLECTION_NO_DELTA);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: a delta return before the warn branch stays silent', () => {
  const result = scan(DELTA_BEFORE_WARN);
  assert.equal(result.findings.length, 0);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: a memo-loop fill without matchAll fires', () => {
  const content = [
    'export async function getPaid(tx: any): Promise<bigint> {',
    '  const orderIds = new Set<string>();',
    '  for (const memo of tx.memos) {',
    '    const found = memo.data.match(/0x[0-9a-fA-F]{64}/g) || [];',
    '    for (const id of found) {',
    '      orderIds.add(id);',
    '    }',
    '  }',
    '  if (orderIds.size > 1) {',
    '    log.warn("multiple order ids");',
    '  }',
    '  const preAmount = tx.preAmount;',
    '  const postAmount = tx.postAmount;',
    '  return postAmount - preAmount;',
    '}',
    '',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].collectionLine, 6);
  assert.equal(result.findings[0].evidence[0].warnLine, 9);
  assert.equal(result.findings[0].evidence[0].returnLine, 14);
});

test('ts-attestor-balance-delta: a zero return between the warn branch and the delta return does not break the chain', () => {
  const content = POSITIVE_SOL.replace(
    '    const preBalance = tx.meta.preBalances[0] || 0;',
    '    if (tx.meta.preBalances[0] === undefined) { return 0n; }\n    const preBalance = tx.meta.preBalances[0] || 0;',
  );
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].returnLine, 18);
});

test('ts-attestor-balance-delta: a non-zero return between the warn branch and the delta return breaks the chain', () => {
  const content = POSITIVE_SOL.replace(
    '    const preBalance = tx.meta.preBalances[0] || 0;',
    '    if (tx.meta.preBalances[0] === undefined) { return 1n; }\n    const preBalance = tx.meta.preBalances[0] || 0;',
  );
  const result = scan(content);
  assert.equal(result.findings.length, 0);
});

test('ts-attestor-balance-delta: a throw between the warn branch and the delta return breaks the chain', () => {
  const content = POSITIVE_SOL.replace(
    '    const preBalance = tx.meta.preBalances[0] || 0;',
    '    if (tx.meta.preBalances[0] === undefined) { throw new Error("no balance"); }\n    const preBalance = tx.meta.preBalances[0] || 0;',
  );
  const result = scan(content);
  assert.equal(result.findings.length, 0);
});

test('ts-attestor-balance-delta: one finding per function — two flawed functions yield two findings', () => {
  const second = POSITIVE_SPL.replace('getSPLPaidAmount', 'getSecondPaidAmount');
  const result = scan(`${POSITIVE_SOL}\n${second}`);
  assert.equal(result.findings.length, 2);
  const names = result.findings.map((finding) => finding.evidence[0].function).sort();
  assert.deepEqual(names, ['getPaidAmount', 'getSecondPaidAmount']);
});

test('ts-attestor-balance-delta: the language gate refuses non-TypeScript records and accepts TypeScript ones', () => {
  const solidity = scan(POSITIVE_SOL, DEFAULTS, { language: 'solidity' });
  assert.equal(solidity.findings.length, 0);
  assert.equal(solidity.skipped, 1);
  assert.match(solidity.errors[0], /language-mismatch/);
  const solFile = scan(POSITIVE_SOL, DEFAULTS, { filename: 'Vault.sol' });
  assert.equal(solFile.findings.length, 0);
  assert.equal(solFile.skipped, 1);
  assert.match(solFile.errors[0], /language-mismatch/);
  const tsFile = scan(POSITIVE_SOL, DEFAULTS, { filename: 'index.ts', language: 'TypeScript' });
  assert.equal(tsFile.findings.length, 1);
  assert.equal(tsFile.skipped, 0);
  const jsxFile = scan(POSITIVE_SOL, DEFAULTS, { filename: 'index.jsx', language: 'javascript' });
  assert.equal(jsxFile.findings.length, 1);
  assert.equal(jsxFile.skipped, 0);
  const noSignal = scan(POSITIVE_SOL);
  assert.equal(noSignal.findings.length, 1);
});

test('ts-attestor-balance-delta: getDetector resolves the built-in name and runDetector validates its envelope', () => {
  const resolved = getDetector('ts-attestor-balance-delta');
  assert.equal(resolved.source, 'ts-attestor-balance-delta');
  const result = runDetector(resolved.detector, { content: POSITIVE_SOL, ...DEFAULTS }, DEFAULTS);
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: determinism — two runs over the same record are identical', () => {
  const first = scan(POSITIVE_SOL);
  const second = scan(POSITIVE_SOL);
  assert.deepEqual(second, first);
});

test('ts-attestor-balance-delta: a batch record scans each result with the batch tool forced', () => {
  const result = tsAttestorBalanceDeltaDetector({
    tool: 'batch-tool',
    results: [{ content: POSITIVE_SOL, ...DEFAULTS }, { content: SINGLE_ORDER, ...DEFAULTS }],
  }, DEFAULTS);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'batch-tool');
  assert.equal(result.skipped, 0);
});

test('ts-attestor-balance-delta: bad records are skipped, never thrown, and a non-object input throws', () => {
  const empty = tsAttestorBalanceDeltaDetector({ content: '   ' }, DEFAULTS);
  assert.equal(empty.findings.length, 0);
  assert.equal(empty.skipped, 1);
  const oversized = tsAttestorBalanceDeltaDetector({ content: 'x'.repeat(MAX_CONTENT_CHARS + 1) }, DEFAULTS);
  assert.equal(oversized.findings.length, 0);
  assert.equal(oversized.skipped, 1);
  assert.match(oversized.errors[0], /exceeds the 1000000 character limit/);
  const missingIds = tsAttestorBalanceDeltaDetector({ content: POSITIVE_SOL }, {});
  assert.equal(missingIds.findings.length, 0);
  assert.equal(missingIds.skipped, 1);
  assert.throws(() => tsAttestorBalanceDeltaDetector(null, DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.throws(() => tsAttestorBalanceDeltaDetector([], DEFAULTS), /DETECTOR_INVALID_INPUT/);
  assert.equal(MAX_FINDINGS_PER_RECORD, 100);
});

test('ts-attestor-balance-delta: CLI detect runs the detector over a record file', async (t) => {
  const dir = await makeTempDir(t, 'sentinel-ts-attestor-balance-delta-cli-');
  const inputPath = path.join(dir, 'record.json');
  const outPath = path.join(dir, 'findings.json');
  fs.writeFileSync(inputPath, JSON.stringify({ content: POSITIVE_SOL, filename: 'index.ts', ...DEFAULTS }), 'utf8');
  const { stdout } = await execFileAsync('node', [CLI, 'detect', '--detector', 'ts-attestor-balance-delta', '--input', inputPath, '--out', outPath]);
  assert.match(stdout, /Findings written to/);
  const output = JSON.parse(fs.readFileSync(outPath, 'utf8'));
  assert.equal(output.detector, 'ts-attestor-balance-delta');
  assert.equal(output.findings.length, 1);
  assert.equal(output.findings[0].evidence[0].enclosing_function, 'getPaidAmount');
  assert.equal(output.skipped, 0);
});
