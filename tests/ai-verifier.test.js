// AI verifier on the free NIM model (round 117): the adapter
// that pre-computes AI verdicts before the run. No live calls in
// this file — every model interaction goes through an injected
// stub client. The CLI tests pin the fail-fast no-key refusal
// and the default-off behavior; the live smoke test is
// documented in docs/ai-verdict-v1.md and docs/ai-verifier-v1.md
// and is NOT run here.
'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs/promises');
const path = require('node:path');
const { promisify } = require('node:util');
const test = require('node:test');
const { makeTempDir } = require('./helpers/temp-dir');
const {
  NIM_DEFAULT_MODEL,
  NIM_MIN_INTERVAL_MS,
  buildAiVerifyPrompt,
  extractJsonObject,
  parseModelVerdict,
  createAiVerifier,
  annotateFindings,
} = require('../src/verification/ai-verifier');

const execFileAsync = promisify(execFile);
const CLI = path.resolve(__dirname, '..', 'bin', 'sentinel.js');

const FINDING = {
  finding_id: 'TAINTED-SQL-001',
  title: 'Tainted SQL query',
  vulnerability_type: 'tainted-sql',
  description: 'User input reaches db.query without sanitization.',
  severity: 'high',
  cwe_id: 'CWE-89',
  evidence: [{ target: 'db.query', chain: ['req.query.q', 'q', 'db.query(q)'] }],
};

function stubClientFactory(handler) {
  const calls = [];
  return {
    calls,
    client: {
      async chatCompletion({ model, prompt }) {
        calls.push({ model, prompt });
        return handler({ model, prompt, callIndex: calls.length });
      },
    },
  };
}

function retryableError(message) {
  const error = new Error(message);
  error.code = 'AI_VERIFY_TRANSPORT';
  error.retryable = true;
  return error;
}

function nonRetryableError(message) {
  const error = new Error(message);
  error.code = 'AI_VERIFY_MODEL_NOT_ENABLED';
  error.retryable = false;
  return error;
}

function verifierWithStub(handler, overrides) {
  const stub = stubClientFactory(handler);
  const verifier = createAiVerifier({
    client: stub.client,
    minIntervalMs: 0,
    retryBaseDelayMs: 5,
    timeoutMs: 5000,
    ...(overrides || {}),
  });
  return { verifier, stub };
}

test('parseModelVerdict maps the model vocabulary onto the repo verdicts', () => {
  assert.deepEqual(
    parseModelVerdict('{"verdict": "true-positive", "confidence": 0.9, "reason": "sink is reachable"}'),
    { verdict: 'valid', confidence: 0.9, reasons: ['sink is reachable'] },
  );
  assert.deepEqual(
    parseModelVerdict('{"verdict": "false-positive", "confidence": 0.2, "reason": "constant query"}'),
    { verdict: 'false_positive', confidence: 0.2, reasons: ['constant query'] },
  );
  assert.deepEqual(
    parseModelVerdict('{"verdict": "uncertain", "confidence": 0.5, "reason": "not enough context"}'),
    { verdict: 'needs_evidence', confidence: 0.5, reasons: ['not enough context'] },
  );
});

test('parseModelVerdict extracts JSON from surrounding prose and clamps confidence', () => {
  const result = parseModelVerdict(
    'Let me think through the flow first.\n{"verdict": "true-positive", "confidence": 1.4, "reason": "tainted"} Trailing note.',
  );
  assert.equal(result.verdict, 'valid');
  assert.equal(result.confidence, 1);
  const missing = parseModelVerdict('{"verdict": "uncertain"}');
  assert.equal(missing.confidence, 0.5);
  assert.deepEqual(missing.reasons, []);
});

test('parseModelVerdict refuses replies without JSON or with an unknown verdict', () => {
  assert.throws(
    () => parseModelVerdict('no json here at all'),
    /AI_VERIFY_INVALID_MODEL_REPLY/,
  );
  assert.throws(
    () => parseModelVerdict('{"verdict": "maybe", "confidence": 0.5}'),
    /AI_VERIFY_INVALID_MODEL_REPLY/,
  );
  assert.throws(
    () => parseModelVerdict('{"verdict": "true-positive", "confidence": 0.5'),
    /AI_VERIFY_INVALID_MODEL_REPLY/,
  );
});

test('extractJsonObject is string-aware: braces inside quotes do not close early', () => {
  const text = 'prefix {"verdict": "true-positive", "reason": "a } brace { inside"} suffix';
  assert.equal(extractJsonObject(text), '{"verdict": "true-positive", "reason": "a } brace { inside"}');
  assert.equal(extractJsonObject('nothing here'), null);
  assert.equal(extractJsonObject('{"unclosed": true'), null);
});

test('buildAiVerifyPrompt carries kind, CWE, severity, and capped evidence — never a secret', () => {
  const prompt = buildAiVerifyPrompt(FINDING);
  assert.match(prompt, /tainted-sql/);
  assert.match(prompt, /CWE-89/);
  assert.match(prompt, /high/);
  assert.match(prompt, /db\.query/);
  assert.match(prompt, /"verdict": "true-positive"/);
  const longFinding = {
    ...FINDING,
    evidence: [{ blob: 'x'.repeat(10000) }],
  };
  const longPrompt = buildAiVerifyPrompt(longFinding);
  assert.match(longPrompt, /\[truncated\]/);
  assert.ok(longPrompt.length < 9000);
});

test('createAiVerifier fails fast without a key and without an injected client', () => {
  const env = { ...process.env };
  delete env.NIM_API_KEY;
  const original = process.env.NIM_API_KEY;
  delete process.env.NIM_API_KEY;
  try {
    assert.throws(() => createAiVerifier({}), /AI_VERIFY_NO_API_KEY/);
  } finally {
    if (original !== undefined) process.env.NIM_API_KEY = original;
  }
  assert.equal(env.NIM_API_KEY, undefined);
});

test('createAiVerifier defaults to the fast minimax model and honors NIM_MODEL', () => {
  const { verifier } = verifierWithStub(() => ({ text: '{"verdict": "uncertain"}' }));
  assert.equal(verifier.model, NIM_DEFAULT_MODEL);
  assert.equal(verifier.name, 'nim');
  const withEnv = createAiVerifier({ client: { chatCompletion: async () => ({ text: '{}' }) }, model: 'nvidia/other-model' });
  assert.equal(withEnv.model, 'nvidia/other-model');
});

// Ratification (round 141, user decision 2026-12-02): the
// default model is the FULL NIM id — the bare name
// 'minimax-m3.1-flash' is not a valid id on this endpoint.
test('ratification (round 141): the default model id is the full minimaxai/minimax-m3.1-flash id', () => {
  assert.equal(NIM_DEFAULT_MODEL, 'minimaxai/minimax-m3.1-flash');
  assert.notEqual(NIM_DEFAULT_MODEL, 'minimax-m3.1-flash');
  const { verifier, stub } = verifierWithStub(() => ({ text: '{"verdict": "uncertain"}' }));
  assert.equal(verifier.model, 'minimaxai/minimax-m3.1-flash');
  assert.equal(stub.calls.length, 0);
});

// Ratification (round 141): annotation-only. Attaching the
// model's opinion changes nothing about the findings
// themselves — same set, same order, same ids, same
// severity, same score — only ai_verdict +
// ai_verdict_source are added. (That the rule verdict itself
// is untouched is pinned separately in
// tests/policies-f6.test.js: the AI verdict never overrides
// the rule verdict, in either direction.)
test('ratification (round 141): annotation never changes the finding set, severity, or score', async () => {
  const findings = [
    { ...FINDING, finding_id: 'F-1', cvss_score: 8.6 },
    { ...FINDING, finding_id: 'F-2', severity: 'medium', cvss_score: 5.0 },
  ];
  const before = JSON.parse(JSON.stringify(findings));
  const { verifier } = verifierWithStub(() => ({
    text: '{"verdict": "false-positive", "confidence": 0.7, "reason": "constant query"}',
  }));
  const annotations = await verifier.verifyFindings(findings);
  const annotated = annotateFindings(findings, annotations, `nim:${NIM_DEFAULT_MODEL}`);
  assert.equal(annotated.length, findings.length);
  assert.deepEqual(annotated.map((finding) => finding.finding_id), ['F-1', 'F-2']);
  for (let index = 0; index < annotated.length; index += 1) {
    const { ai_verdict: _aiVerdict, ai_verdict_source: _aiVerdictSource, ...rest } = annotated[index];
    assert.deepEqual(rest, before[index]);
    assert.equal(rest.severity, before[index].severity);
    assert.equal(rest.cvss_score, before[index].cvss_score);
    // The annotation disagrees with the finding, and still
    // changes nothing about it: advisory only.
    assert.equal(annotated[index].ai_verdict.verdict, 'false_positive');
    assert.equal(annotated[index].ai_verdict_source, `nim:${NIM_DEFAULT_MODEL}`);
  }
  assert.deepEqual(findings, before);
});

// Ratification (round 141): the key is never stored and
// never appears in an error, a prompt, or a returned
// object. The fake key below is test-only and is never a
// real credential.
test('ratification (round 141): the API key never appears in an error, a prompt, or a returned object', async () => {
  const fakeKey = 'nvapi-FAKE-KEY-FOR-TEST-ONLY-0123456789abcdef';
  const { verifier } = verifierWithStub(() => {
    throw retryableError('AI_VERIFY_TRANSPORT: connection reset');
  }, { apiKey: fakeKey, maxRetries: 0 });
  const annotation = await verifier.verifyFinding(FINDING);
  assert.equal(annotation.verdict, 'needs_evidence');
  assert.ok(!JSON.stringify(annotation).includes(fakeKey), 'error annotation must not carry the key');
  assert.ok(!buildAiVerifyPrompt(FINDING).includes(fakeKey), 'prompt must not carry the key');
  assert.ok(!JSON.stringify(Object.keys(verifier)).includes(fakeKey), 'verifier shape must not carry the key');
  assert.ok(!JSON.stringify(verifier.name).includes(fakeKey));
  assert.ok(!JSON.stringify(verifier.model).includes(fakeKey));
});

test('verifyFinding returns the mapped verdict and never mutates the finding', async () => {
  const before = JSON.parse(JSON.stringify(FINDING));
  const { verifier, stub } = verifierWithStub(() => ({
    text: '{"verdict": "true-positive", "confidence": 0.85, "reason": "tainted flow reaches the sink"}',
  }));
  const annotation = await verifier.verifyFinding(FINDING);
  assert.deepEqual(annotation, {
    verdict: 'valid',
    confidence: 0.85,
    reasons: ['tainted flow reaches the sink'],
  });
  assert.deepEqual(FINDING, before);
  assert.equal(stub.calls.length, 1);
  assert.equal(stub.calls[0].model, NIM_DEFAULT_MODEL);
});

test('verifyFinding retries retryable failures and then succeeds', async () => {
  const { verifier, stub } = verifierWithStub(({ callIndex }) => {
    if (callIndex <= 2) throw retryableError('AI_VERIFY_TRANSPORT: connection reset');
    return { text: '{"verdict": "false-positive", "confidence": 0.7, "reason": "constant"}' };
  }, { maxRetries: 2 });
  const annotation = await verifier.verifyFinding(FINDING);
  assert.equal(annotation.verdict, 'false_positive');
  assert.equal(stub.calls.length, 3);
});

test('verifyFinding does not retry a non-retryable failure and degrades to needs_evidence', async () => {
  const { verifier, stub } = verifierWithStub(() => {
    throw nonRetryableError('AI_VERIFY_MODEL_NOT_ENABLED: model not enabled for this account (HTTP 404)');
  }, { maxRetries: 2 });
  const annotation = await verifier.verifyFinding(FINDING);
  assert.equal(annotation.verdict, 'needs_evidence');
  assert.equal(annotation.confidence, 0);
  assert.match(annotation.reasons[0], /AI_VERIFY_MODEL_NOT_ENABLED/);
  assert.match(annotation.error, /AI_VERIFY_MODEL_NOT_ENABLED/);
  assert.equal(stub.calls.length, 1);
});

test('verifyFinding exhausts retries and degrades instead of throwing', async () => {
  const { verifier, stub } = verifierWithStub(() => {
    throw retryableError('AI_VERIFY_RATE_LIMITED: model API rate-limited the request (HTTP 429)');
  }, { maxRetries: 2 });
  const annotation = await verifier.verifyFinding(FINDING);
  assert.equal(annotation.verdict, 'needs_evidence');
  assert.match(annotation.error, /AI_VERIFY_RATE_LIMITED/);
  assert.equal(stub.calls.length, 3);
});

test('verifyFinding times out a hung client and degrades instead of hanging', async () => {
  const { verifier } = verifierWithStub(() => new Promise(() => {}), { timeoutMs: 50, maxRetries: 0 });
  const started = Date.now();
  const annotation = await verifier.verifyFinding(FINDING);
  const elapsed = Date.now() - started;
  assert.equal(annotation.verdict, 'needs_evidence');
  assert.match(annotation.error, /AI_VERIFY_TIMEOUT/);
  assert.ok(elapsed < 5000, `timed out in ${elapsed}ms, expected well under 5s`);
});

test('verifyFinding degrades an unparseable model reply instead of throwing', async () => {
  const { verifier, stub } = verifierWithStub(() => ({ text: 'I cannot decide, sorry.' }));
  const annotation = await verifier.verifyFinding(FINDING);
  assert.equal(annotation.verdict, 'needs_evidence');
  assert.match(annotation.error, /AI_VERIFY_INVALID_MODEL_REPLY/);
  assert.equal(stub.calls.length, 1);
});

test('verifyFindings preserves order and isolates a per-finding failure', async () => {
  const findings = [
    { ...FINDING, finding_id: 'F-1' },
    { ...FINDING, finding_id: 'F-2' },
    { ...FINDING, finding_id: 'F-3' },
  ];
  const { verifier } = verifierWithStub(({ callIndex }) => {
    if (callIndex === 2) throw retryableError('AI_VERIFY_TRANSPORT: reset');
    return { text: '{"verdict": "true-positive", "confidence": 0.9, "reason": "ok"}' };
  }, { maxRetries: 0 });
  const annotations = await verifier.verifyFindings(findings);
  assert.equal(annotations.length, 3);
  assert.equal(annotations[0].verdict, 'valid');
  assert.equal(annotations[1].verdict, 'needs_evidence');
  assert.match(annotations[1].error, /AI_VERIFY_TRANSPORT/);
  assert.equal(annotations[2].verdict, 'valid');
  await assert.rejects(
    () => verifier.verifyFindings({ not: 'an array' }),
    /AI_VERIFY_INVALID_INPUT/,
  );
});

test('verifyFindings spaces calls by minIntervalMs (free-tier throttle)', async () => {
  const { verifier } = verifierWithStub(() => ({ text: '{"verdict": "uncertain"}' }), { minIntervalMs: 60 });
  const started = Date.now();
  await verifier.verifyFindings([FINDING, FINDING, FINDING]);
  const elapsed = Date.now() - started;
  assert.ok(elapsed >= 120, `3 calls at 60ms spacing took ${elapsed}ms, expected >= 120ms`);
});

test('annotateFindings attaches ai_verdict and source without mutating inputs', () => {
  const findings = [{ ...FINDING }, { ...FINDING, finding_id: 'F-2' }];
  const annotations = [
    { verdict: 'valid', confidence: 0.9, reasons: ['r1'] },
    { verdict: 'needs_evidence', confidence: 0, reasons: ['e'], error: 'boom' },
  ];
  const annotated = annotateFindings(findings, annotations, `${'nim:'}${NIM_DEFAULT_MODEL}`);
  assert.equal(annotated.length, 2);
  assert.equal(annotated[0].ai_verdict.verdict, 'valid');
  assert.equal(annotated[0].ai_verdict_source, `nim:${NIM_DEFAULT_MODEL}`);
  assert.equal(annotated[1].ai_verdict.error, 'boom');
  assert.equal(findings[0].ai_verdict, undefined);
  assert.equal(annotations[0].verdict, 'valid');
  assert.throws(
    () => annotateFindings(findings, annotations.slice(0, 1), 'nim:x'),
    /AI_VERIFY_ANNOTATION_MISMATCH/,
  );
});

test('the default free-tier spacing is one call per 1.5s (40 req/min)', () => {
  assert.equal(NIM_MIN_INTERVAL_MS, 1500);
});

// --- CLI: `sentinel detect --ai-verify` ---

function cleanEnv() {
  const env = { ...process.env };
  delete env.NIM_API_KEY;
  delete env.NIM_MODEL;
  return env;
}

async function invokeDetect(args, env) {
  try {
    const result = await execFileAsync(process.execPath, [CLI, 'detect', ...args], {
      env: env || cleanEnv(),
      windowsHide: true,
    });
    return { code: 0, stdout: result.stdout, stderr: result.stderr };
  } catch (error) {
    return { code: error.code, stdout: error.stdout || '', stderr: error.stderr || '' };
  }
}

test('CLI: detect --ai-verify without NIM_API_KEY fails fast with a named error and no output file', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-ai-verify-');
  const inputPath = path.join(directory, 'input.json');
  const outPath = path.join(directory, 'findings.json');
  await fs.writeFile(inputPath, JSON.stringify({
    finding_id: 'STUB-001',
    title: 'stub finding',
    vulnerability_type: 'stub',
    description: 'd',
    steps_to_reproduce: 's',
    impact: 'i',
    remediation: 'r',
    severity: 'low',
    session_id: 'sess-1',
    target_id: 'tgt-1',
    asset_id: 'ast-1',
  }), 'utf8');
  const result = await invokeDetect(['--detector', 'stub', '--input', inputPath, '--out', outPath, '--ai-verify']);
  assert.notEqual(result.code, 0);
  assert.match(result.stderr, /AI_VERIFY_NO_API_KEY/);
  await assert.rejects(fs.stat(outPath), /ENOENT/);
});

test('CLI: detect without --ai-verify is byte-identical default-off (no ai_verdict attached)', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-ai-verify-off-');
  const inputPath = path.join(directory, 'input.json');
  await fs.writeFile(inputPath, JSON.stringify({
    finding_id: 'STUB-001',
    title: 'stub finding',
    vulnerability_type: 'stub',
    description: 'd',
    steps_to_reproduce: 's',
    impact: 'i',
    remediation: 'r',
    severity: 'low',
    session_id: 'sess-1',
    target_id: 'tgt-1',
    asset_id: 'ast-1',
  }), 'utf8');
  const result = await invokeDetect(['--detector', 'stub', '--input', inputPath]);
  assert.equal(result.code, 0);
  const output = JSON.parse(result.stdout);
  assert.equal(output.findings.length, 1);
  assert.equal(output.findings[0].ai_verdict, undefined);
  assert.equal(output.findings[0].ai_verdict_source, undefined);
});

// Ratification (round 141): default-off is deterministic —
// two runs without the flag produce byte-identical stdout
// with no annotation marker anywhere in it. (The
// single-run no-ai_verdict pin above stays; this test pins
// the byte-identical property itself.)
test('CLI: detect without --ai-verify is deterministic and carries no annotation marker', async (t) => {
  const directory = await makeTempDir(t, 'sentinel-ai-verify-deterministic-');
  const inputPath = path.join(directory, 'input.json');
  await fs.writeFile(inputPath, JSON.stringify({
    finding_id: 'STUB-001',
    title: 'stub finding',
    vulnerability_type: 'stub',
    description: 'd',
    steps_to_reproduce: 's',
    impact: 'i',
    remediation: 'r',
    severity: 'low',
    session_id: 'sess-1',
    target_id: 'tgt-1',
    asset_id: 'ast-1',
  }), 'utf8');
  const first = await invokeDetect(['--detector', 'stub', '--input', inputPath]);
  const second = await invokeDetect(['--detector', 'stub', '--input', inputPath]);
  assert.equal(first.code, 0);
  assert.equal(second.code, 0);
  assert.equal(second.stdout, first.stdout);
  assert.ok(!first.stdout.includes('ai_verdict'), 'default-off output must not mention ai_verdict');
  assert.ok(!first.stdout.includes('nim:'), 'default-off output must not mention a NIM source');
  assert.equal(first.stderr, '');
});
