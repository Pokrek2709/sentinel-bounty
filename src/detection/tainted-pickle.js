// Twenty-ninth REAL detector (Phase 5, round 115): tainted-pickle.
//
// The FIRST Python detector. It parses the `content`
// string of a local input record as Python (hand-written
// stdlib-only subset parser, `src/detection/py-parser.js`
// — never a regex, never executed) and tracks taint to
// unsafe deserialization sinks (pickle.load / loads,
// marshal.load / loads, yaml.load without a safe Loader,
// shelve.open), reporting a sink call only when its
// judged argument is tainted or the call is reached
// through an alias — never carrying a literal value or a
// source line into a finding; every finding is confidence
// `potential` because the detector cannot prove the call
// is reachable or attacker-controlled. See
// docs/python-parser-v1.md for the parser scope and
// docs/detection-tainted-pickle-v1.md for the detector doc.
//
// This is a SEPARATE analysis path: it runs on the Python
// subset AST, NOT on the JavaScript taint engine
// (`src/detection/taint-engine.js`), which is
// JavaScript-specific — its identifiers, member
// expressions, call shapes, import forms, and source
// model are all JavaScript. Reusing it for Python would
// mean lying about what the engine models. The taint
// analysis itself is the shared Python analyzer
// (`src/detection/py-taint.js`, extracted here in round
// 130), configured here with this detector's sink table,
// sanitizers, and Loader gate; the only other shared code
// is the finding-id helper (findingIdFor), the content /
// finding caps, and the finding normalizer
// (normalizeRawFinding) — all language-neutral. Even the
// envelope is its own function following
// createTaintDetector's pattern, because that factory's
// scanRecord parses JavaScript and runs TaintAnalyzer;
// this detector's scanRecord parses Python instead. The
// CLI and the finding record look identical to a caller
// either way.
//
// Analysis model (Python taint, shared with
// `tainted-py-command-execution` — see
// `src/detection/py-taint.js` for the full model):
// sources are function parameters, `input()`, `sys.argv`,
// and Flask `request` attributes; `os.environ` is NOT a
// source. Taint flows inter-procedurally through known
// functions (memoized per tainted-parameter mask,
// recursion cut, call-graph depth capped at 8); methods
// are not resolved through the call graph.
//
// Sinks (Python): pickle.load / loads, marshal.load /
// loads, yaml.load, shelve.open. `yaml.safe_load` /
// `safe_load_all` and `json.loads` / `json.load` are NOT
// sinks. `pickle.Unpickler(...).load()` and `dill` are
// out of scope this round (pinned by tests, not silently
// included). A bare `loads(...)` with no import binding
// is NOT a sink — `json.loads` is the commonest `loads`,
// so a name-based bare sink would misattribute it (unlike
// JavaScript's bare `unserialize`, which is distinctive).
//
// A sink call is reported in two kinds:
//   - 'tainted-arg': a direct member call (`pickle.loads`)
//     whose judged argument is tainted.
//   - 'aliased-call': a sink reached through a name
//     binding (`from pickle import loads`, `ld =
//     pickle.loads`) — reported with ANY argument, the
//     same rule the JavaScript engine applies to aliased
//     sinks, because the binding proves the call IS the
//     sink.
// A direct sink call with a clean argument is NOT
// reported. `yaml.load` with a `Loader=yaml.SafeLoader`
// (or `CSafeLoader`, or the bare names when bound by a
// from-import) is clean; any other Loader, or no Loader
// at all, is flagged (the classic unsafe pattern —
// modern PyYAML raises without a Loader, so the finding
// is about the pattern, and the doc says so).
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
  memberChain,
  resolveChain,
  sinkCheckerFromTable,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./py-taint.js');
const { normalizeRawFinding } = require('./normalized-record.js');

const DETECTOR_NAME = 'tainted-pickle';

// Canonical sink name -> { label, judged keyword name }.
// The judged argument is positional argument 0, or the
// named keyword when no positional argument is given.
const SINKS = {
  'pickle.load': { label: 'pickle.load() call', keyword: 'file' },
  'pickle.loads': { label: 'pickle.loads() call', keyword: 'data' },
  'marshal.load': { label: 'marshal.load() call', keyword: 'file' },
  'marshal.loads': { label: 'marshal.loads() call', keyword: 'data' },
  'yaml.load': { label: 'yaml.load() call', keyword: 'stream' },
  'shelve.open': { label: 'shelve.open() call', keyword: 'filename' },
};

// Loader values that make `yaml.load` safe (after
// resolving the value through the import bindings, so
// `from yaml import SafeLoader` and `yaml.SafeLoader`
// both resolve here).
const SAFE_LOADERS = new Set([
  'yaml.SafeLoader',
  'yaml.CSafeLoader',
  'SafeLoader',
  'CSafeLoader',
]);

// Sanitizer calls: the result cannot be unpickled as
// attacker bytes (a scalar, or data parsed from a
// data-only format). Resolved through the import
// bindings, so `import json as j; j.loads(x)` cleanses
// too.
const SANITIZER_CALLS = new Set([
  'int', 'float', 'str', 'bool', 'len', 'hash', 'repr',
  'json.loads', 'json.load', 'int.from_bytes',
]);

// Sanitizer methods (bytes -> str).
const SANITIZER_METHODS = new Set(['decode', 'hex']);

const IMPACT = 'These calls reconstruct objects from untrusted bytes, so attacker-controlled input reaching them can instantiate arbitrary classes and execute code during deserialization (pickle and marshal execute arbitrary code by design; yaml.load without a safe Loader does the same for YAML tags; shelve unpickles values on read).';
const REMEDIATION = 'Never deserialize untrusted input with these calls: use a data-only format (JSON) or a safe loader (yaml.safe_load, pickle only on bytes you produced yourself) and validate the result before use.';
const PY_LANGUAGES = new Set(['python', 'py']);

// Does this `yaml.load` call pass a safe Loader?
// A Loader keyword whose resolved value is SafeLoader
// / CSafeLoader (by name or by `yaml.` member) makes
// the call clean; any other Loader, or no Loader at
// all, does not.
function hasSafeLoader(node, state) {
  for (const kw of node.keywords || []) {
    if (kw.arg !== 'Loader') continue;
    const chain = memberChain(kw.value);
    if (!chain) return false;
    const resolved = resolveChain(chain, state.bindings);
    return SAFE_LOADERS.has(resolved);
  }
  return false;
}

// Per-sink options gate: only `yaml.load` has one —
// a safe Loader makes the call clean; every other sink
// is never gated clean.
function pickleOptionsGate(sink, node, state) {
  if (sink !== 'yaml.load') return false;
  return hasSafeLoader(node, state);
}

const PICKLE_CONFIG = {
  sinks: SINKS,
  checkSink: sinkCheckerFromTable(SINKS),
  sanitizerCalls: SANITIZER_CALLS,
  sanitizerMethods: SANITIZER_METHODS,
  optionsGate: pickleOptionsGate,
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
    title: `Unsafe deserialization: tainted data reaches ${sink}`,
    vulnerability_type: 'insecure deserialization',
    description: `Tainted data reaches ${sink} (${label}), which reconstructs objects from untrusted bytes. An attacker who controls the input can instantiate arbitrary classes and execute code during deserialization.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-502',
    steps_to_reproduce: [
      'Run `sentinel detect --detector tainted-pickle --input <record.json>` over the record carrying the Python source.',
      `Observe the finding for ${sink} at ${where}.`,
      'Verify out of band whether the input is really attacker-controlled and the deserialized object is used, before reporting — the detector never executes the code, so exploitability is unproven.',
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
  return analyzePythonWithConfig(source, PICKLE_CONFIG);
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
function taintedPickleDetector(input, defaults) {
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

module.exports = taintedPickleDetector;
module.exports.taintedPickleDetector = taintedPickleDetector;
module.exports.analyzePython = analyzePython;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
