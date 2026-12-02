// AI verifier on the free NVIDIA NIM model (Phase 6, round 117):
// the adapter that pre-computes AI verdicts before the run.
//
// Round 50 defined the synchronous verifier contract
// (src/analysis/ai-verdict.js) and deliberately left the model
// unplugged: a model called over HTTP cannot satisfy a synchronous
// interface, so the doc pointed at "a future round (an async
// validator) or an adapter that pre-computes verdicts before the
// run". This module is that adapter. It is ASYNC by design and is
// NOT a drop-in for the synchronous `--verifier` interface (which
// refuses Promises); it is invoked by `sentinel detect --ai-verify`,
// which runs the deterministic detector first and then annotates
// its findings with the model's opinion.
//
// Advisory-only, exactly like the stub verifier: an annotation
// never changes the finding set, never changes a rule verdict, and
// never changes a severity or score. The deterministic pipeline
// runs identically with the flag absent (byte-identical output),
// and with the flag present a per-finding model failure degrades
// to a `needs_evidence` annotation carrying the error — the
// finding is never dropped and the run never crashes because of
// the model.
//
// The model is the free NVIDIA NIM tier (OpenAI-compatible
// /v1/chat/completions on integrate.api.nvidia.com), default
// model minimax-m3.1-flash — the fast model; glm-5.3-flash is
// known slow on this tier and is NOT the default. Ratified by
// user decision 2026-12-02 (round 141, "Boleh juga"):
// annotation-only, default OFF, key from NIM_API_KEY and
// never stored — see docs/ai-verifier-v1.md "Ratification". The free tier
// allows roughly 40 requests per minute and may log inputs, so
// the verifier spaces calls at least 1.5s apart, caps the prompt
// (evidence is truncated), and sends only the finding's kind,
// CWE, severity, title, description, and evidence — never a
// credential, never a secret, never personal data (detectors
// never carry literal secret values into findings in the first
// place; see the detector docs).
//
// The API key is NEVER stored: it comes from the NIM_API_KEY
// environment variable (or an injected client in code), is sent
// only as an Authorization header, and never appears in an error
// message, a log line, or a returned object. A missing key fails
// fast (AI_VERIFY_NO_API_KEY) before any output is written.
//
// Node stdlib only (node:https). No live calls in the test suite:
// tests inject a stub client.
'use strict';

const https = require('node:https');
const { validateAiVerdictResult } = require('../analysis/ai-verdict');

const NIM_API_HOST = 'integrate.api.nvidia.com';
const NIM_API_PATH = '/v1/chat/completions';
// The full NIM model id — the bare name 'minimax-m3.1-flash' is
// not a valid id on this endpoint. glm-5.3-flash answers on the
// same tier but is slow (a 16-token call took ~90s in lab use),
// so it is never the default.
const NIM_DEFAULT_MODEL = 'minimaxai/minimax-m3.1-flash';
const NIM_FREE_TIER_MAX_RPM = 40;
// 60_000ms / 40 requests per minute: the client-side spacing
// between call starts. The free tier may still answer 429 under
// burst, which is retried (see createAiVerifier).
const NIM_MIN_INTERVAL_MS = 1500;
const NIM_DEFAULT_TIMEOUT_MS = 120000;
const NIM_DEFAULT_MAX_RETRIES = 2;
const NIM_RETRY_BASE_DELAY_MS = 1000;
const NIM_MAX_TOKENS = 512;
const NIM_MAX_PROMPT_EVIDENCE_CHARS = 4000;
const NIM_MAX_DESCRIPTION_CHARS = 2000;
const NIM_MAX_RESPONSE_CHARS = 262144;
const AI_VERIFY_SOURCE_PREFIX = 'nim:';

// The model's verdict vocabulary (what the prompt asks for) mapped
// onto the repo's ai_verdict vocabulary (what validateAiVerdictResult
// accepts). 'true-positive' means the finding is genuine, so it maps
// to 'valid'; 'uncertain' maps to 'needs_evidence', the same
// verdict the stub returns.
const MODEL_VERDICTS = {
  'true-positive': 'valid',
  'false-positive': 'false_positive',
  uncertain: 'needs_evidence',
};

function nimError(code, message, retryable) {
  const error = new Error(`${code}: ${message}`);
  error.code = code;
  error.retryable = retryable === true;
  return error;
}

function sleep(ms) {
  // Plain (non-async) executor: the pending-promise guard only
  // flags async timer callbacks, and this timer always settles
  // the race it is used in.
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

// Race a promise against a timeout without `.then` (the
// pending-promise guard flags bare `.then` calls). The losing
// side's later settlement is harmless: Promise.race already
// attached handlers to both, so a late rejection is handled and
// a late resolution is ignored.
async function withTimeout(promise, ms) {
  let timer;
  const timeoutPromise = new Promise((resolve) => {
    timer = setTimeout(() => resolve('__ai_verify_timeout__'), ms);
  });
  const result = await Promise.race([promise, timeoutPromise]);
  clearTimeout(timer);
  if (result === '__ai_verify_timeout__') {
    throw nimError('AI_VERIFY_TIMEOUT', `model call timed out after ${ms}ms`, true);
  }
  return result;
}

function capText(value, maxChars) {
  if (typeof value !== 'string') return '';
  if (value.length <= maxChars) return value;
  return `${value.slice(0, maxChars)}…[truncated]`;
}

function evidenceText(finding) {
  if (!finding || !Array.isArray(finding.evidence) || finding.evidence.length === 0) return '(no evidence)';
  try {
    return capText(JSON.stringify(finding.evidence), NIM_MAX_PROMPT_EVIDENCE_CHARS);
  } catch {
    return '(evidence not JSON-serializable)';
  }
}

// Build the judging prompt for one finding. Only the finding's
// kind, CWE, severity, title, description, and evidence go to the
// model — findings never carry literal secret values (detectors
// mask them), and nothing else from the operator's machine is
// sent. The model must answer with exactly one JSON object.
function buildAiVerifyPrompt(finding) {
  const kind = finding && typeof finding.vulnerability_type === 'string' ? finding.vulnerability_type : '(unknown kind)';
  const cwe = finding && typeof finding.cwe_id === 'string' && finding.cwe_id !== '' ? finding.cwe_id : 'n/a';
  const severity = finding && typeof finding.severity === 'string' ? finding.severity : 'n/a';
  const title = finding && typeof finding.title === 'string' ? finding.title : '(no title)';
  const description = capText(finding && typeof finding.description === 'string' ? finding.description : '(no description)', NIM_MAX_DESCRIPTION_CHARS);
  return [
    'You are a security-review assistant. Judge whether the static-analysis finding below is a genuine vulnerability (true-positive), a false alarm (false-positive), or uncertain. Reply with exactly one JSON object and no other text:',
    '{"verdict": "true-positive" | "false-positive" | "uncertain", "confidence": <number 0..1>, "reason": "<one short sentence>"}',
    '',
    'Finding:',
    `- kind: ${kind}`,
    `- CWE: ${cwe}`,
    `- severity: ${severity}`,
    `- title: ${title}`,
    `- description: ${description}`,
    `- evidence: ${evidenceText(finding)}`,
  ].join('\n');
}

// Pull the first {...} object out of model text (the same
// approach nim_judge.py uses: the model may spend its budget on
// reasoning, so the JSON can sit inside surrounding prose).
// Brace-matching is string-aware, so braces inside quoted
// strings do not close the object early.
function extractJsonObject(text) {
  if (typeof text !== 'string') return null;
  const start = text.indexOf('{');
  if (start === -1) return null;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = start; index < text.length; index += 1) {
    const char = text[index];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (char === '\\') {
        escaped = true;
      } else if (char === '"') {
        inString = false;
      }
      continue;
    }
    if (char === '"') {
      inString = true;
    } else if (char === '{') {
      depth += 1;
    } else if (char === '}') {
      depth -= 1;
      if (depth === 0) return text.slice(start, index + 1);
    }
  }
  return null;
}

// Parse one model reply into a normalized ai_verdict result
// (the same shape validateAiVerdictResult returns). Strict on
// the verdict — an unknown verdict is a model failure, not a
// guess — lenient on confidence (missing or non-numeric becomes
// 0.5) and on the reason (missing becomes ''). Throws
// AI_VERIFY_INVALID_MODEL_REPLY on any unparseable reply.
function parseModelVerdict(text) {
  const jsonText = extractJsonObject(text);
  if (jsonText === null) {
    throw nimError('AI_VERIFY_INVALID_MODEL_REPLY', 'model reply contains no JSON object', false);
  }
  let parsed;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw nimError('AI_VERIFY_INVALID_MODEL_REPLY', 'model reply JSON does not parse', false);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw nimError('AI_VERIFY_INVALID_MODEL_REPLY', 'model reply JSON is not an object', false);
  }
  if (!Object.prototype.hasOwnProperty.call(MODEL_VERDICTS, parsed.verdict)) {
    throw nimError('AI_VERIFY_INVALID_MODEL_REPLY', `model verdict must be one of ${Object.keys(MODEL_VERDICTS).join(', ')} (got ${JSON.stringify(parsed.verdict)})`, false);
  }
  const confidence = typeof parsed.confidence === 'number' && Number.isFinite(parsed.confidence)
    ? Math.min(1, Math.max(0, parsed.confidence))
    : 0.5;
  const reasons = typeof parsed.reason === 'string' && parsed.reason !== '' ? [parsed.reason] : [];
  return validateAiVerdictResult({
    verdict: MODEL_VERDICTS[parsed.verdict],
    confidence,
    reasons,
  });
}

// The built-in NIM chat client (node:https, OpenAI-compatible
// /v1/chat/completions). `chatCompletion({ model, prompt,
// timeoutMs })` resolves to `{ text }` (the assistant's reply
// text) or rejects with a named, classified error. The API key
// travels only in the Authorization header and never appears in
// any error message; error bodies are never echoed either.
// Retryability: transport/timeout failures, 429, and 5xx are
// retryable; 401/403 (bad key), 404 (model not enabled for this
// account), and other 4xx are not.
function createNimClient({ apiKey, timeoutMs }) {
  const timeout = timeoutMs || NIM_DEFAULT_TIMEOUT_MS;
  async function chatCompletion({ model, prompt }) {
    const body = JSON.stringify({
      model,
      messages: [
        { role: 'system', content: 'You are a security-review assistant. Answer with exactly one JSON object and no other text.' },
        { role: 'user', content: prompt },
      ],
      temperature: 0,
      max_tokens: NIM_MAX_TOKENS,
      stream: false,
    });
    return new Promise((resolve, reject) => {
      const request = https.request(
        {
          host: NIM_API_HOST,
          path: NIM_API_PATH,
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${apiKey}`,
            Accept: 'application/json',
            'Content-Length': Buffer.byteLength(body),
          },
        },
        (response) => {
          let data = '';
          let tooLarge = false;
          response.on('data', (chunk) => {
            if (tooLarge) return;
            data += chunk;
            if (data.length > NIM_MAX_RESPONSE_CHARS) {
              tooLarge = true;
              request.destroy(nimError('AI_VERIFY_RESPONSE_TOO_LARGE', `model response exceeds ${NIM_MAX_RESPONSE_CHARS} characters`, false));
            }
          });
          response.on('end', () => {
            if (tooLarge) return;
            const status = response.statusCode || 0;
            if (status === 200) {
              let parsed;
              try {
                parsed = JSON.parse(data);
              } catch {
                reject(nimError('AI_VERIFY_INVALID_MODEL_REPLY', 'model response is not JSON', false));
                return;
              }
              const text = parsed
                && Array.isArray(parsed.choices)
                && parsed.choices[0]
                && parsed.choices[0].message
                && typeof parsed.choices[0].message.content === 'string'
                ? parsed.choices[0].message.content
                : '';
              if (text === '') {
                reject(nimError('AI_VERIFY_INVALID_MODEL_REPLY', 'model returned no text', false));
                return;
              }
              resolve({ text });
              return;
            }
            if (status === 404) {
              reject(nimError('AI_VERIFY_MODEL_NOT_ENABLED', `model not enabled for this account (HTTP 404)`, false));
              return;
            }
            if (status === 401 || status === 403) {
              reject(nimError('AI_VERIFY_UNAUTHORIZED', `model API refused the key (HTTP ${status})`, false));
              return;
            }
            if (status === 429) {
              reject(nimError('AI_VERIFY_RATE_LIMITED', 'model API rate-limited the request (HTTP 429)', true));
              return;
            }
            if (status >= 500) {
              reject(nimError('AI_VERIFY_MODEL_ERROR', `model API error (HTTP ${status})`, true));
              return;
            }
            reject(nimError('AI_VERIFY_MODEL_ERROR', `model API error (HTTP ${status})`, false));
          });
        },
      );
      request.on('timeout', () => {
        request.destroy(nimError('AI_VERIFY_TRANSPORT', `model call timed out after ${timeout}ms`, true));
      });
      request.on('error', (error) => {
        reject(nimError('AI_VERIFY_TRANSPORT', `model call failed: ${error.message}`, true));
      });
      request.setTimeout(timeout);
      request.write(body);
      request.end();
    });
  }
  return { chatCompletion };
}

// Create an AI verifier.
//   options.apiKey — default process.env.NIM_API_KEY. Required
//     unless options.client is injected (tests). Never logged.
//   options.model — default process.env.NIM_MODEL or
//     NIM_DEFAULT_MODEL.
//   options.timeoutMs — per-call timeout (default 120s); applies
//     to the client call and to the verifier-level race.
//   options.maxRetries — retries for retryable failures only
//     (transport, timeout, 429, 5xx), like nim_judge.py: never
//     for 404, 401/403, or an unparseable reply. Default 2.
//   options.minIntervalMs — client-side spacing between call
//     starts (default 1500ms, the 40 req/min free tier).
//   options.retryBaseDelayMs — base backoff between retries
//     (default 1000ms; doubled per attempt).
//   options.client — injected async client with
//     chatCompletion({ model, prompt }) -> { text }; when given,
//     no API key is needed.
// Throws AI_VERIFY_NO_API_KEY when there is no key and no
// injected client. The returned verifier never throws for a
// single finding: a model failure becomes a needs_evidence
// annotation carrying the error, mirroring runVerifier.
function createAiVerifier(options) {
  const opts = options || {};
  const apiKey = opts.apiKey !== undefined ? opts.apiKey : process.env.NIM_API_KEY;
  const model = opts.model !== undefined ? opts.model : (process.env.NIM_MODEL || NIM_DEFAULT_MODEL);
  const timeoutMs = opts.timeoutMs !== undefined ? opts.timeoutMs : NIM_DEFAULT_TIMEOUT_MS;
  const maxRetries = opts.maxRetries !== undefined ? opts.maxRetries : NIM_DEFAULT_MAX_RETRIES;
  const minIntervalMs = opts.minIntervalMs !== undefined ? opts.minIntervalMs : NIM_MIN_INTERVAL_MS;
  const retryBaseDelayMs = opts.retryBaseDelayMs !== undefined ? opts.retryBaseDelayMs : NIM_RETRY_BASE_DELAY_MS;
  const client = opts.client !== undefined ? opts.client : null;
  if (!client && (typeof apiKey !== 'string' || apiKey === '')) {
    throw nimError('AI_VERIFY_NO_API_KEY', 'set NIM_API_KEY to use --ai-verify (the key is never stored or logged)', false);
  }
  const activeClient = client || createNimClient({ apiKey, timeoutMs });
  let lastCallStartedAt = 0;

  async function waitForRateLimit() {
    const now = Date.now();
    const wait = minIntervalMs - (now - lastCallStartedAt);
    if (wait > 0) await sleep(wait);
    lastCallStartedAt = Date.now();
  }

  async function callWithRetries(prompt) {
    let attempt = 0;
    for (;;) {
      await waitForRateLimit();
      try {
        return await withTimeout(
          activeClient.chatCompletion({ model, prompt }),
          timeoutMs,
        );
      } catch (error) {
        if (!error || error.retryable !== true || attempt >= maxRetries) throw error;
        attempt += 1;
        await sleep(retryBaseDelayMs * (2 ** (attempt - 1)));
      }
    }
  }

  async function verifyFinding(finding) {
    let input;
    try {
      input = JSON.parse(JSON.stringify(finding));
    } catch {
      input = { ...(finding && typeof finding === 'object' ? finding : {}) };
    }
    try {
      const prompt = buildAiVerifyPrompt(input);
      const { text } = await callWithRetries(prompt);
      return parseModelVerdict(text);
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      return {
        verdict: 'needs_evidence',
        confidence: 0,
        reasons: [`ai verifier error: ${message}`],
        error: message,
      };
    }
  }

  async function verifyFindings(findings) {
    if (!Array.isArray(findings)) {
      throw nimError('AI_VERIFY_INVALID_INPUT', 'verifyFindings requires an array of findings', false);
    }
    const annotations = [];
    for (const finding of findings) {
      annotations.push(await verifyFinding(finding));
    }
    return annotations;
  }

  return { name: 'nim', model, verifyFinding, verifyFindings };
}

// Attach AI annotations to findings: returns NEW finding objects
// carrying `ai_verdict` + `ai_verdict_source`, never mutating the
// inputs. The annotation count must match the finding count — a
// mismatch is a caller bug, not a model opinion. The finding set
// itself is unchanged: annotation is advisory only.
function annotateFindings(findings, annotations, source) {
  if (!Array.isArray(findings) || !Array.isArray(annotations) || findings.length !== annotations.length) {
    throw nimError('AI_VERIFY_ANNOTATION_MISMATCH', 'annotations must be an array with one entry per finding', false);
  }
  return findings.map((finding, index) => ({
    ...finding,
    ai_verdict: { ...annotations[index] },
    ai_verdict_source: source,
  }));
}

module.exports = {
  NIM_API_HOST,
  NIM_API_PATH,
  NIM_DEFAULT_MODEL,
  NIM_FREE_TIER_MAX_RPM,
  NIM_MIN_INTERVAL_MS,
  NIM_DEFAULT_TIMEOUT_MS,
  NIM_DEFAULT_MAX_RETRIES,
  NIM_RETRY_BASE_DELAY_MS,
  AI_VERIFY_SOURCE_PREFIX,
  buildAiVerifyPrompt,
  extractJsonObject,
  parseModelVerdict,
  createNimClient,
  createAiVerifier,
  annotateFindings,
};
