// Forty-sixth REAL detector (Phase 5, round 144): tainted-py-ldap.
//
// The SIXTH Python detector. It parses the `content`
// string of a local input record as Python (hand-written
// stdlib-only subset parser, `src/detection/py-parser.js`
// — never a regex, never executed) and tracks taint to
// LDAP search sinks (`ldap3.Connection.search` and the
// python-ldap `search` / `search_s` / `search_st` /
// `search_ext` / `search_ext_s` methods), reporting a
// sink call only when its judged argument (the LDAP
// filter string) is tainted — never carrying a literal
// value or a source line into a finding; every finding
// is confidence `potential` because the detector cannot
// prove the call is reachable or attacker-controlled.
// See docs/python-parser-v1.md for the parser scope and
// docs/detection-tainted-py-ldap-v1.md for the detector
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
// `tainted-pickle`, `tainted-py-command-execution`,
// `tainted-py-eval-exec`, `tainted-py-ssrf`, and
// `tainted-py-xpath` — see `src/detection/py-taint.js`
// for the full model): sources are function parameters,
// `input()`, `sys.argv`, and Flask `request` attributes;
// `os.environ` is NOT a source. Taint flows
// inter-procedurally through known functions (memoized
// per tainted-parameter mask, recursion cut, call-graph
// depth capped at 8); methods are not resolved through
// the call graph.
//
// Sinks (Python, CWE-90 — LDAP Injection): the search
// methods on an LDAP connection object. The judged
// argument is the LDAP filter string:
//   - `ldap3.Connection.search` — judged argument 1
//     (`search_filter`; argument 0 is the search base
//     DN), keywords `search_filter` / `filterstr` /
//     `filter`;
//   - python-ldap `LDAPObject.search` / `search_s` /
//     `search_st` / `search_ext` / `search_ext_s` —
//     judged argument 2 (`filterstr`; argument 0 is
//     the base DN, argument 1 the search scope),
//     keywords `filterstr` / `search_filter` / `filter`.
// A bare `search(...)` with no connection binding is
// NOT a sink — the name is too generic to attribute
// without a binding (the same rule the SSRF detector
// applies to a bare `get` / `urlopen`).
//
// Method resolution (round 144 — the first detector to
// need it, and the reason the shared analyzer grew the
// capability): the sinks are methods on a locally
// created connection object, so they have no
// import-bound member chain to resolve through. The
// analyzer now tracks, per state, which local names
// are bound to a known connection constructor —
// `ldap3.Connection(...)` (including `from ldap3 import
// Connection` + `Connection(...)` and `import ldap3 as
// l3` + `l3.Connection(...)`) and `ldap.initialize(...)`
// (including `from ldap import initialize` +
// `initialize(...)`) — and resolves `conn.search(...)`
// (and the other methods above) on such a name as a
// sink. An alias (`c = conn`) copies the binding; a
// reassignment to anything else clears it, so a name
// reused for a non-LDAP object does not resolve. A
// connection created at module level is visible inside
// functions. See `src/detection/py-taint.js` for the
// full method-resolution rules and limits. The xpath
// doc (round 139) recorded this detector as unbuildable
// without method resolution; this round builds it.
//
// Import forms: every form resolves, via the round-137
// analyzer fix (a plain `import a.b` binds the
// TOP-LEVEL name `a`, not `a.b` — see
// `src/detection/py-taint.js`): the plain imports
// `import ldap3` + `ldap3.Connection(...)` and `import
// ldap` + `ldap.initialize(...)`, the from-import
// forms `from ldap3 import Connection` and `from ldap
// import initialize`, and the aliased imports (`import
// ldap3 as l3`, `import ldap as l`) all resolve to
// their constructors.
//
// There is NO options gate on this detector — unlike
// `yaml.load` (SafeLoader) or `subprocess`
// (shell=False), there is no proven-safe option for
// running an LDAP search. Filter validation /
// allow-listing (a `startswith` check against a trusted
// prefix) does NOT cleanse: it is not modeled by the
// shared analyzer, so a validated-but-still-tainted
// filter is still flagged (a documented false-positive
// class — see the detector doc). Only a value that
// cannot be an LDAP filter cleanses (see Sanitizers).
//
// Sanitizers are the scalar producers ONLY (`int` /
// `float` / `bool` / `len` / `hash` / `int.from_bytes` —
// a number cannot be an LDAP filter) PLUS the LDAP
// filter escapers `ldap3.utils.conv.escape_filter_chars`
// and `ldap.filter.escape_filter_chars`, which escape
// `*`, `(`, `)`, `\`, and NUL per RFC 4515, so an
// escaped value can no longer break out of its filter
// term. The escapers resolve through the import
// bindings, so the from-import form
// (`from ldap3.utils.conv import escape_filter_chars`)
// and the member form
// (`ldap3.utils.conv.escape_filter_chars(...)`) both
// cleanse. Deliberately NOT the pickle set: `str`,
// `repr`, `json.loads` / `json.load`, `.decode()` /
// `.hex()` all return the attacker string, which is
// still an LDAP filter.
//
// Out of scope this round (pinned by tests, not
// silently included): a bare `search(...)` with no
// connection binding; a search method on an object
// that is not bound to a known constructor (including
// a connection passed as a function parameter — no
// constructor call in scope — and a method on an
// attribute receiver, `self.conn.search(...)`); the
// `search_s` / `search_st` / `search_ext` /
// `search_ext_s` methods on an ldap3 connection
// (ldap3 defines only `search` — those methods do not
// exist on it); a chained constructor call
// (`ldap3.Connection(...).search(...)`); a method
// alias (`s = conn.search`); the non-search LDAP
// operations (`bind` / `add` / `modify` / `delete`);
// and a tainted search base or scope alone (only the
// filter argument is judged).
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
  methodSinkCheckerFromTable,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./py-taint.js');
const { normalizeRawFinding } = require('./normalized-record.js');

const DETECTOR_NAME = 'tainted-py-ldap';

// Canonical sink name -> { label, judged keyword name,
// judged positional index }.
// The judged argument is the LDAP filter string:
// `ldap3.Connection.search` judges argument 1 (the
// filter — argument 0 is the search base DN), keyword
// `search_filter`; the python-ldap methods judge
// argument 2 (the filter — argument 0 is the base DN,
// argument 1 the scope), keyword `filterstr`. All
// methods also judge the `filter` keyword (and each
// other's keyword spelling — see
// CONNECTION_CONSTRUCTORS), because the judged
// argument is the filter under any of those names.
const SINKS = {
  'ldap3.Connection.search': { label: 'ldap3 Connection.search() call', keyword: 'search_filter', argIndex: 1 },
  'ldap.search': { label: 'python-ldap LDAPObject.search() call', keyword: 'filterstr', argIndex: 2 },
  'ldap.search_s': { label: 'python-ldap LDAPObject.search_s() call', keyword: 'filterstr', argIndex: 2 },
  'ldap.search_st': { label: 'python-ldap LDAPObject.search_st() call', keyword: 'filterstr', argIndex: 2 },
  'ldap.search_ext': { label: 'python-ldap LDAPObject.search_ext() call', keyword: 'filterstr', argIndex: 2 },
  'ldap.search_ext_s': { label: 'python-ldap LDAPObject.search_ext_s() call', keyword: 'filterstr', argIndex: 2 },
};

// Connection constructor -> method -> { sink, judged
// positional index, judged keyword spellings }.
// Drives the shared analyzer's method resolution (round
// 144): a call `obj.method(...)` is a sink only when
// `obj` is a bare name bound to one of these
// constructors. ldap3 defines only `search` on its
// connection — the `search_s` / `search_st` /
// `search_ext` / `search_ext_s` methods belong to
// python-ldap (`ldap.initialize`) alone.
const CONNECTION_CONSTRUCTORS = {
  'ldap3.Connection': {
    search: { sink: 'ldap3.Connection.search', argIndex: 1, keywords: ['search_filter', 'filterstr', 'filter'] },
  },
  'ldap.initialize': {
    search: { sink: 'ldap.search', argIndex: 2, keywords: ['filterstr', 'search_filter', 'filter'] },
    search_s: { sink: 'ldap.search_s', argIndex: 2, keywords: ['filterstr', 'search_filter', 'filter'] },
    search_st: { sink: 'ldap.search_st', argIndex: 2, keywords: ['filterstr', 'search_filter', 'filter'] },
    search_ext: { sink: 'ldap.search_ext', argIndex: 2, keywords: ['filterstr', 'search_filter', 'filter'] },
    search_ext_s: { sink: 'ldap.search_ext_s', argIndex: 2, keywords: ['filterstr', 'search_filter', 'filter'] },
  },
};

// Sanitizer calls: the result cannot be an LDAP filter.
// Scalar producers (a number cannot be a filter) plus
// the LDAP filter escapers (RFC 4515 escaping of `*`,
// `(`, `)`, `\`, and NUL — an escaped value cannot
// break out of its filter term). Deliberately NOT the
// pickle set: `str`, `repr`, `json.loads` / `json.load`
// all return the attacker string, which is still a
// filter; `.decode()` / `.hex()` likewise. Resolved
// through the import bindings, so the from-import
// forms do not change the set.
const SANITIZER_CALLS = new Set([
  'int', 'float', 'bool', 'len', 'hash',
  'int.from_bytes',
  'ldap3.utils.conv.escape_filter_chars',
  'ldap.filter.escape_filter_chars',
]);

// No sanitizer methods: `.decode()` / `.hex()` return
// the attacker bytes as a string, which is still an
// LDAP filter.
const SANITIZER_METHODS = new Set([]);

const IMPACT = 'These calls hand a search filter to an LDAP directory, so attacker-controlled input reaching them is LDAP injection: directory queries the attacker controls, authentication bypass through crafted filters, and disclosure of directory entries the application did not intend to expose (a string concatenation or format into the filter breaks out of the intended predicate).';
const REMEDIATION = 'Never pass untrusted input as an LDAP filter: build filters from a fixed template with escaped values (escape *, (, ), \\, and NUL per RFC 4515 — ldap3.utils.conv.escape_filter_chars or ldap.filter.escape_filter_chars), or use a parameterized LDAP API; validate the filter against an allow-list of expected shapes before searching.';
const PY_LANGUAGES = new Set(['python', 'py']);

const LDAP_CONFIG = {
  sinks: SINKS,
  checkSink: methodSinkCheckerFromTable(CONNECTION_CONSTRUCTORS),
  sanitizerCalls: SANITIZER_CALLS,
  sanitizerMethods: SANITIZER_METHODS,
  // No options gate: there is no proven-safe option for
  // running an LDAP search — filter validation /
  // allow-listing is not modeled by the shared analyzer
  // (see the header).
  optionsGate: null,
  connectionConstructors: CONNECTION_CONSTRUCTORS,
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
    title: `LDAP injection: tainted data reaches ${sink}`,
    vulnerability_type: 'ldap injection',
    description: `Tainted data reaches ${sink} (${label}), which runs the value as an LDAP search filter. An attacker who controls the input can inject LDAP filter syntax that changes which directory entries the search returns.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-90',
    steps_to_reproduce: [
      'Run `sentinel detect --detector tainted-py-ldap --input <record.json>` over the record carrying the Python source.',
      `Observe the finding for ${sink} at ${where}.`,
      'Verify out of band whether the input is really attacker-controlled and the search filter is really attacker-chosen, before reporting — the detector never runs the search, so exploitability is unproven.',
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
  return analyzePythonWithConfig(source, LDAP_CONFIG);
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
function taintedPyLdapDetector(input, defaults) {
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

module.exports = taintedPyLdapDetector;
module.exports.taintedPyLdapDetector = taintedPyLdapDetector;
module.exports.analyzePython = analyzePython;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
