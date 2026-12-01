// Fortieth REAL detector (Phase 5, round 139): tainted-py-xpath.
//
// The FIFTH Python detector. It parses the `content`
// string of a local input record as Python (hand-written
// stdlib-only subset parser, `src/detection/py-parser.js`
// — never a regex, never executed) and tracks taint to
// XPath evaluation sinks (`lxml.etree.XPath` and
// `elementpath.select`), reporting a sink call only
// when its judged argument is tainted or the call is
// reached through an alias — never carrying a literal
// value or a source line into a finding; every finding
// is confidence `potential` because the detector cannot
// prove the call is reachable or attacker-controlled.
// See docs/python-parser-v1.md for the parser scope and
// docs/detection-tainted-py-xpath-v1.md for the detector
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
// `tainted-py-eval-exec`, and `tainted-py-ssrf` — see
// `src/detection/py-taint.js` for the full model):
// sources are function parameters, `input()`,
// `sys.argv`, and Flask `request` attributes;
// `os.environ` is NOT a source. Taint flows
// inter-procedurally through known functions (memoized
// per tainted-parameter mask, recursion cut, call-graph
// depth capped at 8); methods are not resolved through
// the call graph.
//
// Sinks (Python, CWE-643 — XPath Injection):
// `lxml.etree.XPath` (judged argument 0, the XPath
// expression — keyword `path`) and `elementpath.select`
// (judged argument 1, the XPath expression — argument 0
// is the root / tree the query runs against; keyword
// `path`). A bare `XPath(...)` / `select(...)` with no
// import binding is NOT a sink — the names are too
// generic to attribute without a binding (the same rule
// the SSRF detector applies to a bare `get` /
// `urlopen`).
//
// Why `lxml.etree.XPath()` counts as a sink here, when
// the JavaScript detector (round 107) deliberately does
// NOT treat `xpath.parse` as a sink: `xpath.parse`
// returns an inert AST that does nothing until it is
// evaluated against a document, so flagging the parse
// alone would flag code that never executes the query.
// `lxml.etree.XPath(expr)` is different: it compiles
// the expression into a callable evaluator whose query
// is already fixed at compile time — calling the
// returned evaluator runs the attacker-chosen query
// against a document, with no further chance to
// sanitize or validate the expression. The injection
// happens at the constructor call, not at a later
// evaluation step, so the constructor is the sink.
// (If that distinction is judged too weak, the sink
// should be narrowed to the evaluator call — see the
// detector doc's design-doubt note.)
//
// Import forms: every form resolves in this round,
// via the round-137 analyzer fix (a plain
// `import a.b` binds the TOP-LEVEL name `a`, not
// `a.b` — see `src/detection/py-taint.js`): the plain
// dotted import `import lxml.etree` +
// `lxml.etree.XPath(...)`, the from-module form `from
// lxml import etree` + `etree.XPath(...)`, the
// from-import form `from lxml.etree import XPath`, the
// aliased import `import lxml.etree as et` +
// `et.XPath(...)`, the plain `import elementpath` +
// `elementpath.select(...)`, and the from-import form
// `from elementpath import select` all resolve to
// their sinks.
//
// The `.xpath()` METHOD on a tree / element object
// (`tree.xpath(expr)`, `element.xpath(expr)`) is NOT a
// sink in this round: the analyzer resolves callees
// through import bindings on dotted member chains, and
// a method on a locally created object has no such
// chain — the same limit the analyzer carries for
// methods generally, and the same class of limit as
// the `.request()` method in the SSRF detector (round
// 137). This is the most common XPath shape in real
// code, so it is a significant documented miss, pinned
// by tests — not hidden. `lxml.etree.XPathEvaluator`
// is NOT a sink either (its constructor takes a
// document, not an expression), and `xml.etree
// .ElementTree` has no XPath evaluation at all.
//
// There is NO options gate on this detector — unlike
// `yaml.load` (SafeLoader) or `subprocess`
// (shell=False), there is no proven-safe option for
// compiling an XPath expression. XPath validation /
// allow-listing (a `startswith` check against a trusted
// prefix, or a parse-then-inspect step) does NOT
// cleanse: it is not modeled by the shared analyzer,
// so a validated-but-still-tainted expression is still
// flagged (a documented false-positive class — see the
// detector doc). Only a value that cannot be an XPath
// expression cleanses (see Sanitizers).
//
// Sanitizers are the scalar producers ONLY: `int` /
// `float` / `bool` / `len` / `hash` / `int.from_bytes`
// (a number cannot be an XPath expression).
// Deliberately NOT the pickle set: `str`, `repr`,
// `json.loads` / `json.load`, `.decode()` / `.hex()`
// all return the attacker string, which is still an
// XPath expression.
//
// Out of scope this round (pinned by tests, not
// silently included): the `.xpath()` method on a tree /
// element object (see above), `lxml.etree
// .XPathEvaluator` (takes a document, not an
// expression), `xml.etree.ElementTree` (no XPath
// evaluation), a tainted root alone in
// `elementpath.select(tainted_root, clean_path)` (only
// the expression argument is judged), and a bare
// `XPath(...)` / `select(...)` with no import binding.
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

const DETECTOR_NAME = 'tainted-py-xpath';

// Canonical sink name -> { label, judged keyword name,
// judged positional index }.
// The judged argument is positional `argIndex`
// (default 0), or the named keyword when fewer
// positionals are given. `lxml.etree.XPath` judges
// argument 0 (the expression); `elementpath.select`
// judges argument 1 (the expression — argument 0 is
// the root / tree). Both judge the `path` keyword.
const SINKS = {
  'lxml.etree.XPath': { label: 'lxml.etree.XPath() call', keyword: 'path' },
  'elementpath.select': { label: 'elementpath.select() call', keyword: 'path', argIndex: 1 },
};

// Sanitizer calls: the result cannot be an XPath
// expression. Only scalar producers — a number cannot
// be an XPath expression. Deliberately NOT the pickle
// set: `str`, `repr`, `json.loads` / `json.load` all
// return the attacker string, which is still an XPath
// expression.
const SANITIZER_CALLS = new Set([
  'int', 'float', 'bool', 'len', 'hash',
  'int.from_bytes',
]);

// No sanitizer methods: `.decode()` / `.hex()` return
// the attacker bytes as a string, which is still an
// XPath expression.
const SANITIZER_METHODS = new Set([]);

const IMPACT = 'These calls compile or evaluate an XPath expression taken from attacker-controlled input, so an attacker who controls the input can inject XPath syntax that changes which nodes the query selects — reading data outside the intended subtree, bypassing access checks that rely on the query result, or (where the query result drives further logic) altering application behavior (a string concatenation or format into the expression breaks out of the intended predicate).';
const REMEDIATION = 'Never pass untrusted input to an XPath expression as-is: prefer a fixed dispatch table of pre-compiled, trusted XPath expressions and select among them by a validated key, or validate the input against a strict allow-list (for example a known set of element names) before interpolating it; if user input must appear as a value inside a predicate, pass it as a variable binding (lxml supports $variables in XPath expressions) instead of concatenating it into the expression string.';
const PY_LANGUAGES = new Set(['python', 'py']);

const XPATH_CONFIG = {
  sinks: SINKS,
  checkSink: sinkCheckerFromTable(SINKS),
  sanitizerCalls: SANITIZER_CALLS,
  sanitizerMethods: SANITIZER_METHODS,
  // No options gate: there is no proven-safe option for
  // compiling an XPath expression — validation /
  // allow-listing is not modeled by the shared analyzer
  // (see the header).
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
    title: `XPath injection: tainted data reaches ${sink}`,
    vulnerability_type: 'xpath injection',
    description: `Tainted data reaches ${sink} (${label}), which compiles or evaluates the value as an XPath expression. An attacker who controls the input can inject XPath syntax that changes which nodes the query selects.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-643',
    steps_to_reproduce: [
      'Run `sentinel detect --detector tainted-py-xpath --input <record.json>` over the record carrying the Python source.',
      `Observe the finding for ${sink} at ${where}.`,
      'Verify out of band whether the input is really attacker-controlled and the XPath expression is really attacker-chosen, before reporting — the detector never evaluates the expression, so exploitability is unproven.',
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
  return analyzePythonWithConfig(source, XPATH_CONFIG);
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
function taintedPyXpathDetector(input, defaults) {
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

module.exports = taintedPyXpathDetector;
module.exports.taintedPyXpathDetector = taintedPyXpathDetector;
module.exports.analyzePython = analyzePython;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
