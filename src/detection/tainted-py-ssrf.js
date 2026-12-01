// Thirty-seventh REAL detector (Phase 5, round 137): tainted-py-ssrf.
//
// The FOURTH Python detector. It parses the `content`
// string of a local input record as Python (hand-written
// stdlib-only subset parser, `src/detection/py-parser.js`
// — never a regex, never executed) and tracks taint to
// server-side request forgery sinks (`requests.*`,
// `urllib.request.urlopen`, and the `http.client`
// connection constructors), reporting a sink call only
// when its judged argument is tainted or the call is
// reached through an alias — never carrying a literal
// value or a source line into a finding; every finding
// is confidence `potential` because the detector cannot
// prove the call is reachable or attacker-controlled.
// See docs/python-parser-v1.md for the parser scope and
// docs/detection-tainted-py-ssrf-v1.md for the detector
// doc.
//
// This is a SEPARATE analysis path: it runs on the Python
// subset AST, NOT on the JavaScript taint engine
// (`src/detection/taint-engine.js`), which is
// JavaScript-specific — its identifiers, member
// expressions, call shapes, import forms, and source
// model are all JavaScript. Reusing it for Python would
// mean lying about what the engine models. The taint
// analysis itself is the shared Python analyzer
// (`src/detection/py-taint.js`, extracted from
// `tainted-pickle` in round 130), configured here with
// this detector's sink table and sanitizers; the only
// other shared code is the finding-id helper
// (findingIdFor), the content / finding caps, and the
// finding normalizer (normalizeRawFinding) — all
// language-neutral. Even the envelope is its own function
// following createTaintDetector's pattern, because that
// factory's scanRecord parses JavaScript and runs
// TaintAnalyzer; this detector's scanRecord parses
// Python instead. The CLI and the finding record look
// identical to a caller either way.
//
// Analysis model (Python taint, shared with
// `tainted-pickle`, `tainted-py-command-execution`, and
// `tainted-py-eval-exec` — see `src/detection/py-taint.js`
// for the full model): sources are function parameters,
// `input()`, `sys.argv`, and Flask `request` attributes;
// `os.environ` is NOT a source. Taint flows
// inter-procedurally through known functions (memoized
// per tainted-parameter mask, recursion cut, call-graph
// depth capped at 8); methods are not resolved through
// the call graph.
//
// Sinks (Python, CWE-918 — Server-Side Request Forgery):
// `requests.get` / `post` / `put` / `delete` (judged
// argument 0, the URL — keyword `url`),
// `requests.request` (judged argument 1, the URL —
// argument 0 is the HTTP method; keyword `url`),
// `urllib.request.urlopen` (judged argument 0, the URL —
// keyword `url`), and the `http.client` connection
// constructors `http.client.HTTPConnection` /
// `http.client.HTTPSConnection` (judged argument 0, the
// host — keyword `host`). A bare `get(...)` /
// `urlopen(...)` with no import binding is NOT a sink —
// the names are too generic to attribute without a
// binding (the same rule the command-execution detector
// applies to a bare `system`).
//
// Import forms: every form resolves in this round.
// The round-137 coordinator fix to the shared
// analyzer's import binding (plain `import a.b` binds
// the TOP-LEVEL name `a`, not `a.b` — see
// `src/detection/py-taint.js`) means the plain dotted
// imports `import urllib.request` +
// `urllib.request.urlopen(...)` and `import http.client`
// + `http.client.HTTPConnection(...)` resolve to their
// sinks, as do the from-import forms (`from
// urllib.request import urlopen`, `from http.client
// import HTTPConnection`), the `from urllib import
// request` form, and the aliased imports (`import
// urllib.request as req`, `import http.client as hc`).
// (Before the fix, resolveChain double-prefixed the
// plain dotted chains — `urllib.request.request.urlopen`
// — which matched no sink; the detector's tests pinned
// that miss and now pin the fix.)
//
// The `http.client` `.request()` METHOD (called on a
// connection object, `conn.request("GET", path)`) is NOT
// a sink in this round: the analyzer resolves callees
// through import bindings on dotted member chains, and a
// method on a locally created object has no such chain —
// the same limit the analyzer carries for methods
// generally. The constructor call with a tainted host IS
// flagged, because the host selects the destination. A
// tainted path passed to `.request()` on a connection
// built with a clean host is therefore a documented
// miss, pinned by tests.
//
// There is NO options gate on this detector — unlike
// `yaml.load` (SafeLoader) or `subprocess` (shell=False),
// there is no proven-safe option for fetching a URL. URL
// validation / allow-listing (`urlparse`, a
// `startswith` check against a trusted prefix) does NOT
// cleanse: it is not modeled by the shared analyzer, so
// a validated-but-still-tainted URL is still flagged (a
// documented false-positive class — see the detector
// doc). Only a value that cannot be a URL cleanses (see
// Sanitizers).
//
// Sanitizers are the scalar producers ONLY: `int` /
// `float` / `bool` / `len` / `hash` / `int.from_bytes`
// (a number cannot be a URL). Deliberately NOT the
// command-execution set (`shlex.quote` / `shlex.join`
// are shell quoting, meaningless for a URL) and NOT the
// pickle set: `str`, `repr`, `json.loads` / `json.load`,
// `.decode()` / `.hex()` all return the attacker string,
// which is still a URL; `urllib.parse.urlparse` parses
// the attacker string but returns it (via `.geturl()`)
// unchanged, so it does NOT cleanse either.
//
// Out of scope this round (pinned by tests, not
// silently included): `requests.head` / `patch` /
// `options` (same family, not in the task's sink list),
// `urllib.request.Request(...)` (only builds a request
// object — the fetch happens at `urlopen`), the
// `http.client` `.request()` method (see above),
// `requests.Session().get(...)` (a method on a locally
// created session object — no resolvable member chain),
// and a tainted HTTP method alone in
// `requests.request(method, clean_url)` (only the URL
// argument is judged).
//
// Safety properties (tested, not assumed): a finding
// carries only the sink name, position, and a taint chain
// of IDENTIFIER NAMES, never a literal value or a source
// line; one finding per distinct sink call site per
// record; caps, determinism, and the no-regex-fallback
// rule are enforced by the shared analyzer.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const { PyParseError } = require('./py-parser.js');
const {
  analyzePython: analyzePythonWithConfig,
  sinkCheckerFromTable,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./py-taint.js');
const { normalizeRawFinding } = require('./normalized-record.js');

const DETECTOR_NAME = 'tainted-py-ssrf';

// Canonical sink name -> { label, judged keyword name,
// judged positional index }.
// The judged argument is positional `argIndex`
// (default 0), or the named keyword when fewer
// positionals are given. `requests.request` judges
// argument 1 (the URL — argument 0 is the HTTP method);
// the `http.client` constructors judge argument 0 (the
// host). `requests.*` and `urlopen` judge the `url`
// keyword; the constructors judge the `host` keyword.
const SINKS = {
  'requests.get': { label: 'requests.get() call', keyword: 'url' },
  'requests.post': { label: 'requests.post() call', keyword: 'url' },
  'requests.put': { label: 'requests.put() call', keyword: 'url' },
  'requests.delete': { label: 'requests.delete() call', keyword: 'url' },
  'requests.request': { label: 'requests.request() call', keyword: 'url', argIndex: 1 },
  'urllib.request.urlopen': { label: 'urllib.request.urlopen() call', keyword: 'url' },
  'http.client.HTTPConnection': { label: 'http.client.HTTPConnection() call', keyword: 'host' },
  'http.client.HTTPSConnection': { label: 'http.client.HTTPSConnection() call', keyword: 'host' },
};

// Sanitizer calls: the result cannot be a URL. Only
// scalar producers — a number cannot be a URL.
// Deliberately NOT the pickle set: `str`, `repr`,
// `json.loads` / `json.load` all return the attacker
// string, which is still a URL; `urllib.parse.urlparse`
// parses the attacker string but returns it unchanged
// (via `.geturl()`), so it does NOT cleanse;
// `shlex.quote` / `shlex.join` are shell quoting,
// meaningless for a URL. Resolved through the import
// bindings, so `from builtins import ...` forms do not
// change the set (these names are builtins, not imports).
const SANITIZER_CALLS = new Set([
  'int', 'float', 'bool', 'len', 'hash',
  'int.from_bytes',
]);

// No sanitizer methods: `.decode()` / `.hex()` return
// the attacker bytes as a string, which is still a URL,
// and `.geturl()` on a parsed URL returns the attacker
// URL unchanged.
const SANITIZER_METHODS = new Set([]);

const IMPACT = 'These calls fetch a URL or open a connection to a host taken from attacker-controlled input, so an attacker who controls the input can make the server issue requests to internal services, cloud metadata endpoints, or other hosts the attacker could not reach directly — reading internal responses, probing the private network, or triggering internal actions (a string concatenation or format into the URL breaks out of the intended host).';
const REMEDIATION = 'Never pass untrusted input to a URL fetch as-is: validate the URL against an allow-list of hosts and schemes (parse with urllib.parse.urlparse, then compare the scheme and hostname against the allow-list — do not rely on a string prefix check alone), reject private, loopback, and link-local addresses after DNS resolution, and prefer a fixed dispatch table of allowed destinations over a free-form URL.';
const PY_LANGUAGES = new Set(['python', 'py']);

const SSRF_CONFIG = {
  sinks: SINKS,
  checkSink: sinkCheckerFromTable(SINKS),
  sanitizerCalls: SANITIZER_CALLS,
  sanitizerMethods: SANITIZER_METHODS,
  // No options gate: there is no proven-safe option for
  // fetching a URL — URL validation / allow-listing is
  // not modeled by the shared analyzer (see the header).
  optionsGate: null,
};

// --- findings ------------------------------------------------------------

function makeFinding(raw) {
  const { sink, kind, line, column, chain, functionName } = raw;
  const label = SINKS[sink].label;
  const where = `line ${line}, column ${column}`;
  const chainText = chain && chain.length > 0 ? chain.join(' -> ') : 'an alias binding';
  const notes = `${label} at ${where} in function ${functionName}; taint flows via ${chainText}`;
  const finding = {
    finding_id: findingIdFor(DETECTOR_NAME, sink, line, column, kind),
    title: `Server-side request forgery: tainted data reaches ${sink}`,
    vulnerability_type: 'server-side request forgery',
    description: `Tainted data reaches ${sink} (${label}), which fetches the value as a URL or opens a connection to it as a host. An attacker who controls the input can make the server issue requests to hosts the attacker could not reach directly.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-918',
    steps_to_reproduce: [
      'Run `sentinel detect --detector tainted-py-ssrf --input <record.json>` over the record carrying the Python source.',
      `Observe the finding for ${sink} at ${where}.`,
      'Verify out of band whether the input is really attacker-controlled and the fetched URL / host is really attacker-chosen, before reporting — the detector never issues the request, so exploitability is unproven.',
    ],
    proof_of_concept: `Matched ${sink} at ${where}: ${kind} via ${chainText}`,
    evidence: [{
      type: 'ast-call',
      sink,
      kind,
      line,
      column,
      call: sink,
      function: functionName,
      chain: chain || [],
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
  // Ids come from the record (attached to the raw hit by
  // scanRecord); the normalizer reads them from the
  // finding itself, falling back to `defaults`.
  for (const field of ['session_id', 'target_id', 'asset_id']) {
    if (typeof raw[field] === 'string' && raw[field].trim() !== '') {
      finding[field] = raw[field];
    }
  }
  return finding;
}

// --- detector ------------------------------------------------------------

function analyzePython(source) {
  return analyzePythonWithConfig(source, SSRF_CONFIG);
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned; the caller counts those
// in `skipped`. Returns { rawFindings, truncated }.
//
// This envelope follows createTaintDetector's pattern
// (batch / single, content cap, finding cap, ids from
// the record, normalization through normalizeRawFinding)
// but it is its OWN function: createTaintDetector's
// scanRecord is JavaScript-specific — it parses with
// parseJavaScript, rejects non-JavaScript languages, and
// runs TaintAnalyzer. None of that applies to Python, so
// reusing it would mean parsing Python as JavaScript.
function scanRecord(record) {
  if (typeof record.content !== 'string' || record.content.trim() === '') {
    throw new Error(`${DETECTOR_NAME}: record has no non-empty string "content" to scan.`);
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`${DETECTOR_NAME}: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.language !== undefined && record.language !== null) {
    if (typeof record.language !== 'string' || !PY_LANGUAGES.has(record.language.toLowerCase())) {
      throw new Error(`${DETECTOR_NAME}: record language is "${String(record.language)}", not Python.`);
    }
  }
  let rawFindings;
  try {
    rawFindings = analyzePython(record.content);
  } catch (error) {
    if (error instanceof PyParseError) {
      throw new Error(`${DETECTOR_NAME}: failed to parse content as Python: ${error.message}`);
    }
    throw error;
  }
  const truncated = Math.max(0, rawFindings.length - MAX_FINDINGS_PER_RECORD);
  const kept = rawFindings.slice(0, MAX_FINDINGS_PER_RECORD);

  // Ids come from the record itself (else from `defaults`
  // at normalization); a detector never invents them.
  for (const raw of kept) {
    if (typeof record.session_id === 'string' && record.session_id.trim() !== '') raw.session_id = record.session_id;
    if (typeof record.target_id === 'string' && record.target_id.trim() !== '') raw.target_id = record.target_id;
    if (typeof record.asset_id === 'string' && record.asset_id.trim() !== '') raw.asset_id = record.asset_id;
  }
  return { rawFindings: kept, truncated };
}

// Build the detector envelope for this detector:
// detector(input, defaults) -> { findings, skipped, errors }.
// A batch record `{ tool, results: [...] }` scans each result
// with the batch tool forced as discovery_tool (the stub
// convention); any other object is treated as a single
// content record. A non-object input throws
// DETECTOR_INVALID_INPUT. Bad records are counted in
// `skipped`, never thrown.
function taintedPySsrfDetector(input, defaults) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('DETECTOR_INVALID_INPUT: detector input must be an object (a content record or a { tool, results } batch).');
  }
  let records;
  let tool;
  if (Array.isArray(input.results)) {
    if (input.tool !== undefined && input.tool !== null && (typeof input.tool !== 'string' || input.tool.trim() === '')) {
      throw new Error('DETECTOR_INVALID_INPUT: batch tool must be a non-empty string when present.');
    }
    records = input.results;
    tool = typeof input.tool === 'string' && input.tool.trim() !== '' ? input.tool : undefined;
  } else {
    records = [input];
    tool = undefined;
  }

  const findings = [];
  const errors = [];
  let skipped = 0;
  for (const record of records) {
    try {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        throw new Error(`${DETECTOR_NAME}: each record must be an object with a "content" string.`);
      }
      const { rawFindings, truncated } = scanRecord(record);
      for (const raw of rawFindings) {
        const finding = makeFinding(raw);
        if (tool) finding.discovery_tool = tool;
        findings.push(normalizeRawFinding(finding, defaults));
      }
      if (truncated > 0) {
        errors.push(`${DETECTOR_NAME}: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = taintedPySsrfDetector;
module.exports.taintedPySsrfDetector = taintedPySsrfDetector;
module.exports.analyzePython = analyzePython;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
