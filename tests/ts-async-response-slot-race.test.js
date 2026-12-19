// Second TypeScript detector (round 320):
// ts-async-response-slot-race scans operator-supplied local
// text for a single-slot promise bridge that rejects the
// previous request and overwrites the slot before the new
// request is displayed, then resolves whatever promise
// currently sits in the slot on approval — and reports one
// finding per slot, never executing the code it scans.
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
  tsAsyncResponseSlotRaceDetector,
  MAX_CONTENT_CHARS,
  findingIdFor,
} = require('../src/detection/ts-async-response-slot-race');
const { getDetector, runDetector } = require('../src/detection/detector');
const { makeTempDir } = require('./helpers/temp-dir');

const execFileAsync = promisify(execFile);
const CLI = path.resolve(__dirname, '..', 'bin', 'sentinel.js');
const DEFAULTS = { session_id: 'sess-1', target_id: 'tgt-1', asset_id: 'ast-1' };
const CORPUS_FILE = path.resolve(
  __dirname, '..', 'corpus', 'synthetic', 'ts-async-response-slot-race-01.ts',
);
const FIXTURE_DIR = path.resolve(__dirname, 'fixtures', 'ts-async-response-slot-race');

function scan(content, defaults = DEFAULTS, extra = {}) {
  return tsAsyncResponseSlotRaceDetector({ content, ...extra }, defaults);
}

function fixture(name) {
  return fs.readFileSync(path.join(FIXTURE_DIR, name), 'utf8');
}

// The Keeper shape, trimmed: reject previous, overwrite
// the slot, unawaited dispatch, current-slot resolve with
// the displayed response and no id check.
const POSITIVE = [
  'const responseRef: { current: any } = { current: null };',
  'declare function onTransaction(request: any): Promise<void>;',
  '',
  'export function handleInjectedRequest(request: any): Promise<any> {',
  '  return new Promise((resolve, reject) => {',
  "    responseRef.current?.reject(new Error('Request Cancelled'));",
  '    responseRef.current = { resolve, reject };',
  '    onTransaction(request);',
  '  });',
  '}',
  '',
  'export function handleClose(response: any): void {',
  '  responseRef.current?.resolve(response);',
  '  responseRef.current = null;',
  '}',
  '',
].join('\n');

test('ts-async-response-slot-race: the Keeper shape yields one medium-severity finding with pinned lines', () => {
  const result = scan(POSITIVE, DEFAULTS, { filename: 'TonConnectSubscription.tsx' });
  assert.equal(result.skipped, 0);
  assert.deepEqual(result.errors, []);
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.severity, 'medium');
  assert.equal(finding.confidence, 'potential');
  assert.equal(finding.cwe_id, 'CWE-362');
  assert.equal(finding.discovery_tool, 'ts-async-response-slot-race');
  assert.match(finding.title, /handleInjectedRequest/);
  const evidence = finding.evidence[0];
  assert.equal(evidence.pattern, 'async-response-slot-race');
  assert.equal(evidence.slot, 'responseRef.current');
  assert.equal(evidence.enclosing_function, 'handleInjectedRequest');
  assert.equal(evidence.resolve_function, 'handleClose');
  assert.equal(evidence.rejectLine, 6);
  assert.equal(evidence.overwriteLine, 7);
  assert.equal(evidence.dispatchLine, 8);
  assert.equal(evidence.dispatchCallee, 'onTransaction');
  assert.equal(evidence.resolveLine, 13);
  assert.equal(
    finding.finding_id,
    findingIdFor('responseRef.current', 6, 7, 13),
  );
});

test('ts-async-response-slot-race: the labeled corpus fixture fires exactly once, with the pinned lines', () => {
  const content = fs.readFileSync(CORPUS_FILE, 'utf8');
  const result = scan(content, DEFAULTS, {
    filename: 'synthetic/ts-async-response-slot-race-01.ts',
  });
  assert.equal(result.findings.length, 1);
  const finding = result.findings[0];
  assert.equal(finding.finding_id, 'ts-async-response-slot-race-9a6da3108f47d32d');
  const evidence = finding.evidence[0];
  assert.equal(evidence.slot, 'injectedBridgeResponseRef.current');
  assert.equal(evidence.enclosing_function, 'useInjectedBridgeRequestsSubscription');
  assert.equal(evidence.resolve_function, 'handleClose');
  assert.equal(evidence.rejectLine, 42);
  assert.equal(evidence.overwriteLine, 43);
  assert.equal(evidence.dispatchLine, 44);
  assert.equal(evidence.resolveLine, 55);
});

test('ts-async-response-slot-race: counterexample 1 — queue/serialization stays silent', () => {
  const result = scan(fixture('queue-serialization.ts'), DEFAULTS, {
    filename: 'queue-serialization.ts',
  });
  assert.equal(result.findings.length, 0);
});

test('ts-async-response-slot-race: counterexample 2 — resolve by request id stays silent', () => {
  const result = scan(fixture('resolve-by-request-id.ts'), DEFAULTS, {
    filename: 'resolve-by-request-id.ts',
  });
  assert.equal(result.findings.length, 0);
});

test('ts-async-response-slot-race: counterexample 3 — reject the new request while busy stays silent', () => {
  const result = scan(fixture('reject-new-when-busy.ts'), DEFAULTS, {
    filename: 'reject-new-when-busy.ts',
  });
  assert.equal(result.findings.length, 0);
});

test('ts-async-response-slot-race: counterexample 4 — a single normal request stays silent', () => {
  const result = scan(fixture('single-request-normal.ts'), DEFAULTS, {
    filename: 'single-request-normal.ts',
  });
  assert.equal(result.findings.length, 0);
});

test('ts-async-response-slot-race: a keyed Map bridge stays silent (no single slot)', () => {
  const content = [
    'const pendingById = new Map<string, any>();',
    'declare function onTransaction(request: any): Promise<void>;',
    '',
    'export function handleInjectedRequest(request: any): Promise<any> {',
    '  return new Promise((resolve, reject) => {',
    '    pendingById.set(request.id, { resolve, reject });',
    '    onTransaction(request);',
    '  });',
    '}',
    '',
    'export function handleClose(response: any): void {',
    '  pendingById.get(response.id)?.resolve(response);',
    '  pendingById.delete(response.id);',
    '}',
    '',
  ].join('\n');
  assert.equal(scan(content).findings.length, 0);
});

test('ts-async-response-slot-race: alias reject and alias resolve still fire', () => {
  const content = [
    'const responseRef: { current: any } = { current: null };',
    'declare function onTransaction(request: any): Promise<void>;',
    '',
    'export function handleInjectedRequest(request: any): Promise<any> {',
    '  return new Promise((resolve, reject) => {',
    '    const previous = responseRef.current;',
    "    previous?.reject(new Error('Request Cancelled'));",
    '    responseRef.current = { resolve, reject };',
    '    onTransaction(request);',
    '  });',
    '}',
    '',
    'export function handleClose(response: any): void {',
    '  const slot = responseRef.current;',
    '  slot?.resolve(response);',
    '}',
    '',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].rejectLine, 7);
  assert.equal(result.findings[0].evidence[0].resolveLine, 15);
});

test('ts-async-response-slot-race: a this.<name> class-field slot fires', () => {
  const content = [
    'export class Bridge {',
    '  private pendingResponse: any = null;',
    '',
    '  handleInjectedRequest(request: any): Promise<any> {',
    '    return new Promise((resolve, reject) => {',
    "      this.pendingResponse?.reject(new Error('Request Cancelled'));",
    '      this.pendingResponse = { resolve, reject };',
    '      this.onTransaction(request);',
    '    });',
    '  }',
    '',
    '  handleClose(response: any): void {',
    '    this.pendingResponse?.resolve(response);',
    '  }',
    '}',
    '',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].slot, 'this.pendingResponse');
});

test('ts-async-response-slot-race: an "already in progress" throw is dispatch evidence even when the call is awaited', () => {
  const content = [
    'const responseRef: { current: any } = { current: null };',
    'let displayed: any = null;',
    '',
    'async function onTransaction(request: any): Promise<void> {',
    '  if (displayed !== null) {',
    "    throw new Error('Request already in progress');",
    '  }',
    '  displayed = request;',
    '}',
    '',
    'export async function handleInjectedRequest(request: any): Promise<any> {',
    '  const response = new Promise((resolve, reject) => {',
    "    responseRef.current?.reject(new Error('Request Cancelled'));",
    '    responseRef.current = { resolve, reject };',
    '  });',
    '  await onTransaction(request);',
    '  return response;',
    '}',
    '',
    'export function handleClose(response: any): void {',
    '  responseRef.current?.resolve(response);',
    '}',
    '',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].guardLine, 6);
  assert.equal(result.findings[0].evidence[0].dispatchLine, undefined);
});

test('ts-async-response-slot-race: a .catch-chained dispatch with no guard text stays silent', () => {
  const content = POSITIVE.replace(
    '    onTransaction(request);',
    '    onTransaction(request).catch(() => {',
  ).replace(
    '  });\n}\n\nexport function handleClose',
    '      responseRef.current = null;\n    });\n  });\n}\n\nexport function handleClose',
  );
  assert.equal(scan(content).findings.length, 0);
});

test('ts-async-response-slot-race: a resolve inside the same function stays silent', () => {
  const content = [
    'const responseRef: { current: any } = { current: null };',
    'declare function onTransaction(request: any): Promise<void>;',
    '',
    'export function handleInjectedRequest(request: any, response: any): Promise<any> {',
    '  return new Promise((resolve, reject) => {',
    "    responseRef.current?.reject(new Error('Request Cancelled'));",
    '    responseRef.current = { resolve, reject };',
    '    onTransaction(request);',
    '    responseRef.current?.resolve(response);',
    '  });',
    '}',
    '',
  ].join('\n');
  assert.equal(scan(content).findings.length, 0);
});

test('ts-async-response-slot-race: a shape present only in strings and comments stays silent', () => {
  const content = [
    '// responseRef.current?.reject(new Error("Request Cancelled"));',
    '// responseRef.current = { resolve, reject };',
    'export const note = "responseRef.current?.resolve(response)";',
    'export function handleClose(): void {',
    '  // onTransaction(request);',
    '}',
    '',
  ].join('\n');
  assert.equal(scan(content).findings.length, 0);
});

test('ts-async-response-slot-race: two flawed slots yield two findings', () => {
  const second = POSITIVE.replace(/responseRef/g, 'signDataRef')
    .replace(/handleInjectedRequest/g, 'handleSignDataRequest')
    .replace(/handleClose/g, 'handleSignDataClose');
  const result = scan(`${POSITIVE}\n${second}`);
  assert.equal(result.findings.length, 2);
  const slots = result.findings.map((finding) => finding.evidence[0].slot).sort();
  assert.deepEqual(slots, ['responseRef.current', 'signDataRef.current']);
});

test('ts-async-response-slot-race: the language gate refuses non-TypeScript records and accepts TypeScript ones', () => {
  const solidity = scan(POSITIVE, DEFAULTS, { language: 'solidity' });
  assert.equal(solidity.findings.length, 0);
  assert.equal(solidity.skipped, 1);
  assert.match(solidity.errors[0], /language-mismatch/);
  const solFile = scan(POSITIVE, DEFAULTS, { filename: 'Vault.sol' });
  assert.equal(solFile.findings.length, 0);
  assert.equal(solFile.skipped, 1);
  assert.equal(scan(POSITIVE, DEFAULTS, { language: 'typescript' }).findings.length, 1);
  assert.equal(scan(POSITIVE, DEFAULTS, { filename: 'bridge.tsx' }).findings.length, 1);
  assert.equal(scan(POSITIVE).findings.length, 1);
});

test('ts-async-response-slot-race: getDetector resolves the built-in name and runDetector validates its envelope', () => {
  const resolved = getDetector('ts-async-response-slot-race');
  assert.equal(resolved.source, 'ts-async-response-slot-race');
  const result = runDetector(
    resolved.detector,
    { content: POSITIVE, ...DEFAULTS },
    DEFAULTS,
  );
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 0);
});

test('ts-async-response-slot-race: determinism — two runs over the same record are identical', () => {
  const first = scan(POSITIVE);
  const second = scan(POSITIVE);
  assert.deepEqual(first, second);
});

test('ts-async-response-slot-race: a batch record scans each result with the batch tool forced', () => {
  const result = tsAsyncResponseSlotRaceDetector(
    {
      tool: 'lab-scan',
      results: [
        { content: POSITIVE, ...DEFAULTS },
        { content: 'export const x = 1;\n', ...DEFAULTS },
      ],
    },
    DEFAULTS,
  );
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].discovery_tool, 'lab-scan');
  assert.equal(result.skipped, 0);
});

test('ts-async-response-slot-race: bad records are skipped, never thrown, and a non-object input throws', () => {
  const result = tsAsyncResponseSlotRaceDetector(
    {
      results: [
        { content: '', ...DEFAULTS },
        { content: 'x'.repeat(MAX_CONTENT_CHARS + 1), ...DEFAULTS },
        { content: POSITIVE, source: 42, ...DEFAULTS },
        'not-a-record',
        { content: POSITIVE, ...DEFAULTS },
      ],
    },
    DEFAULTS,
  );
  assert.equal(result.findings.length, 1);
  assert.equal(result.skipped, 4);
  assert.equal(result.errors.length, 4);
  assert.throws(
    () => tsAsyncResponseSlotRaceDetector(null, DEFAULTS),
    /DETECTOR_INVALID_INPUT/,
  );
  assert.throws(
    () => tsAsyncResponseSlotRaceDetector([], DEFAULTS),
    /DETECTOR_INVALID_INPUT/,
  );
});

test('ts-async-response-slot-race: CLI detect runs the detector over a record file', async (t) => {
  const dir = await makeTempDir(t, 'sentinel-ts-async-response-slot-race-cli-');
  const inputPath = path.join(dir, 'record.json');
  const outPath = path.join(dir, 'findings.json');
  fs.writeFileSync(inputPath, JSON.stringify({
    content: POSITIVE,
    filename: 'TonConnectSubscription.tsx',
    ...DEFAULTS,
  }));
  const { stdout } = await execFileAsync('node', [
    CLI, 'detect', '--detector', 'ts-async-response-slot-race',
    '--input', inputPath, '--out', outPath,
  ]);
  assert.match(stdout, /Findings written to/);
  const output = JSON.parse(fs.readFileSync(outPath, 'utf8'));
  assert.equal(output.detector, 'ts-async-response-slot-race');
  assert.equal(output.findings.length, 1);
  assert.equal(output.findings[0].evidence[0].slot, 'responseRef.current');
});

test('ts-async-response-slot-race: hook-return rename alias fires (round 338 Keeper miss, round 345 fix)', () => {
  const result = scan(fixture('hook-return-alias.ts'), DEFAULTS, {
    filename: 'hook-return-alias.ts',
  });
  assert.equal(result.findings.length, 1);
  const evidence = result.findings[0].evidence[0];
  assert.equal(evidence.slot, 'ref.current');
  assert.deepEqual(evidence.slot_aliases, [
    'ref.current',
    'injectedBridgeResponseRef.current',
  ]);
  assert.equal(evidence.resolve_slot, 'injectedBridgeResponseRef.current');
  assert.equal(evidence.enclosing_function, 'useInjectedBridgeRequestsSubscription');
  assert.equal(evidence.rejectLine, 37);
  assert.equal(evidence.overwriteLine, 38);
  assert.equal(evidence.dispatchLine, 39);
  assert.equal(evidence.dispatchCallee, 'setRequest');
  assert.equal(evidence.resolveLine, 62);
});

test('ts-async-response-slot-race: a two-level direct rename chain still fires', () => {
  const content = [
    'const ref: { current: any } = { current: null };',
    'const bridgeRef = ref;',
    'const injectedBridgeResponseRef = bridgeRef;',
    'declare function onTransaction(request: any): Promise<void>;',
    '',
    'export function handleInjectedRequest(request: any): Promise<any> {',
    '  return new Promise((resolve, reject) => {',
    "    ref.current?.reject(new Error('Request Cancelled'));",
    '    ref.current = { resolve, reject };',
    '    onTransaction(request);',
    '  });',
    '}',
    '',
    'export function handleClose(response: any): void {',
    '  injectedBridgeResponseRef.current?.resolve(response);',
    '}',
    '',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  assert.equal(
    result.findings[0].evidence[0].resolve_slot,
    'injectedBridgeResponseRef.current',
  );
});

test('ts-async-response-slot-race: reverse hook rename (overwrite under caller name, resolve under hook name) fires', () => {
  const content = [
    'declare function useRef(initial: any): { current: any };',
    'declare function onTransaction(request: any): Promise<void>;',
    '',
    'export function useBridgeSubscription(): { current: any } {',
    '  const ref = useRef(null);',
    '  function closeFromHook(response: any): void {',
    '    ref.current?.resolve(response);',
    '  }',
    '  void closeFromHook;',
    '  return ref;',
    '}',
    '',
    'const injectedBridgeResponseRef = useBridgeSubscription();',
    '',
    'export function handleInjectedRequest(request: any): Promise<any> {',
    '  return new Promise((resolve, reject) => {',
    "    injectedBridgeResponseRef.current?.reject(new Error('Request Cancelled'));",
    '    injectedBridgeResponseRef.current = { resolve, reject };',
    '    onTransaction(request);',
    '  });',
    '}',
    '',
  ].join('\n');
  const result = scan(content);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].resolve_slot, 'ref.current');
});

test('ts-async-response-slot-race: resolve through a DIFFERENT hook\'s renamed ref stays silent', () => {
  const content = [
    'declare function useRef(initial: any): { current: any };',
    'declare function onTransaction(request: any): Promise<void>;',
    '',
    'export function useBridgeSubscription(): { current: any } {',
    '  const ref = useRef(null);',
    '  subscribe((request: any) => new Promise((resolve, reject) => {',
    "    ref.current?.reject(new Error('Request Cancelled'));",
    '    ref.current = { resolve, reject };',
    '    onTransaction(request);',
    '  }));',
    '  return ref;',
    '}',
    '',
    'export function useOtherSubscription(): { current: any } {',
    '  const ref = useRef(null);',
    '  return ref;',
    '}',
    '',
    'const otherRef = useOtherSubscription();',
    '',
    'export function handleClose(response: any): void {',
    '  otherRef.current?.resolve(response);',
    '}',
    '',
  ].join('\n');
  assert.equal(scan(content).findings.length, 0);
});

test('ts-async-response-slot-race: resolve by request id through the alias stays silent', () => {
  const content = fixture('hook-return-alias.ts').replace(
    '    injectedBridgeResponseRef.current?.resolve(response);',
    [
      '    if (response.id !== request.id) {',
      '      return;',
      '    }',
      '    injectedBridgeResponseRef.current?.resolve(response);',
    ].join('\n'),
  );
  assert.equal(scan(content, DEFAULTS, { filename: 'hook-return-alias.ts' }).findings.length, 0);
});

test('ts-async-response-slot-race: unrelated .id equality in the component does not suppress (round 346 Keeper file)', () => {
  const content = fixture('hook-return-alias.ts').replace(
    '    injectedBridgeResponseRef.current?.resolve(response);',
    [
      '    const active = connections?.find(c => c.wallet.id === wallet.id);',
      '    void active;',
      '    injectedBridgeResponseRef.current?.resolve(response);',
    ].join('\n'),
  );
  const result = scan(content, DEFAULTS, { filename: 'hook-return-alias.ts' });
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].evidence[0].resolve_slot, 'injectedBridgeResponseRef.current');
});
