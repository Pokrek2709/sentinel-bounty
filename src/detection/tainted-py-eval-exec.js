// Thirty-third REAL detector (Phase 5, round 132): tainted-py-eval-exec.
//
// The THIRD Python detector. It parses the `content`
// string of a local input record as Python (hand-written
// stdlib-only subset parser, `src/detection/py-parser.js`
// — never a regex, never executed) and tracks taint to
// code-execution sinks (`eval` / `exec`, including
// `builtins.eval` / `builtins.exec` and
// `__builtins__.eval` / `__builtins__.exec`), reporting
// a sink call only when its judged argument is tainted
// or the call is reached through an alias — never
// carrying a literal value or a source line into a
// finding; every finding is confidence `potential`
// because the detector cannot prove the call is
// reachable or attacker-controlled. See
// docs/python-parser-v1.md for the parser scope and
// docs/detection-tainted-py-eval-exec-v1.md for the
// detector doc.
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
// `tainted-pickle` and `tainted-py-command-execution` —
// see `src/detection/py-taint.js` for the full model):
// sources are function parameters, `input()`, `sys.argv`,
// and Flask `request` attributes; `os.environ` is NOT a
// source. Taint flows inter-procedurally through known
// functions (memoized per tainted-parameter mask,
// recursion cut, call-graph depth capped at 8); methods
// are not resolved through the call graph.
//
// Sinks (Python, CWE-94 — Improper Control of Generation
// of Code, "Code Injection"): `eval` and `exec` as bare
// builtins (judged argument 0, the code string —
// `eval`'s keyword is `expression`, `exec`'s is
// `object`), plus the same builtins reached through the
// module (`builtins.eval` / `builtins.exec`, `import
// builtins`) and through CPython's implicit builtins
// namespace (`__builtins__.eval` / `__builtins__.exec`).
// A bare `eval(...)` / `exec(...)` IS the builtin —
// there is no import binding to resolve — so it is a
// direct sink call, not an alias: it reports kind
// `tainted-arg` only when its judged argument is
// tainted, exactly like a member call
// (`builtins.eval(...)`). Only a bare name BOUND to the
// sink (`from builtins import eval`, `e = eval`) reports
// kind `aliased-call` with ANY argument — even a clean
// one, because the binding proves the call IS the sink
// (the same rule the command-execution detector applies
// to a from-import alias). This is the JavaScript
// engine's rule, applied to the shared Python analyzer
// in this round: an unaliased bare sink judges its
// argument, so a clean literal (`eval("1+1")`) and a
// sanitized argument (`eval(int(n))`) are NOT flagged.
// Only argument 0 is judged: a tainted globals / locals
// dict in argument 1 or 2 is data, not code, and is NOT
// flagged.
//
// There is NO options gate on this detector — unlike
// `yaml.load` (SafeLoader) or `subprocess` (shell=False),
// there is no proven-safe option for `eval` / `exec`.
// A restricted globals dict (`eval(code,
// {"__builtins__": {}})`) is still flagged: Python
// sandbox escapes via a restricted `__builtins__` are
// well documented, and the detector cannot prove the
// sandbox holds. Only a value that cannot be code
// cleanses (see Sanitizers).
//
// Sanitizers are the scalar producers ONLY: `int` /
// `float` / `bool` / `len` / `hash` / `int.from_bytes`
// (a number cannot be code). Deliberately NOT the
// pickle set and NOT the command-execution set: `str`,
// `repr`, `json.loads` / `json.load`, `.decode()` /
// `.hex()` all return the attacker string, which is
// still code; `ast.literal_eval` can return an attacker
// string literal, which `eval` would then execute, so it
// does NOT cleanse either; `shlex.quote` is shell
// quoting, meaningless for code. Taint through
// `compile(...)` is preserved — `compile` is not a sink
// (it only produces a code object), but
// `eval(compile(code, ...))` is flagged because the
// compiled object carries the taint into `eval`.
//
// Out of scope this round (pinned by tests, not
// silently included): `compile` on its own (no
// execution), dynamic dispatch (`getattr(builtins,
// 'eval')(code)` — the analyzer cannot resolve the
// callee), `exec` used as a statement (Python 2 only),
// and a user-defined function named `eval` / `exec`
// shadowing the builtin — the analyzer does not
// distinguish shadowing, so a call to a local `eval`
// is still flagged (a documented false positive, rare
// in real code).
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

const DETECTOR_NAME = 'tainted-py-eval-exec';

// Canonical sink name -> { label, judged keyword name,
// judged positional index }.
// The judged argument is positional `argIndex`
// (default 0), or the named keyword when fewer
// positionals are given. `eval`'s first parameter is
// `expression`; `exec`'s is `object`.
const SINKS = {
  eval: { label: 'eval() call', keyword: 'expression' },
  exec: { label: 'exec() call', keyword: 'object' },
  'builtins.eval': { label: 'builtins.eval() call', keyword: 'expression' },
  'builtins.exec': { label: 'builtins.exec() call', keyword: 'object' },
  '__builtins__.eval': { label: '__builtins__.eval() call', keyword: 'expression' },
  '__builtins__.exec': { label: '__builtins__.exec() call', keyword: 'object' },
};

// Sanitizer calls: the result cannot be code. Only
// scalar producers — a number cannot be a code string.
// Deliberately NOT the pickle set: `str`, `repr`,
// `json.loads` / `json.load` all return the attacker
// string, which is still code; `ast.literal_eval` can
// return an attacker string literal, which `eval` would
// then execute; `shlex.quote` is shell quoting,
// meaningless for code. Resolved through the import
// bindings, so `from builtins import ...` forms do not
// change the set (these names are builtins, not imports).
const SANITIZER_CALLS = new Set([
  'int', 'float', 'bool', 'len', 'hash',
  'int.from_bytes',
]);

// No sanitizer methods: `.decode()` / `.hex()` return
// the attacker bytes as a string, which is still code.
const SANITIZER_METHODS = new Set([]);

const IMPACT = 'These calls execute attacker-controlled text as Python code, so an attacker who controls the input can execute arbitrary code with the privileges of the process — reading files, importing modules, and running operating-system commands from inside the evaluated code (a string concatenation or format into the code argument breaks out of the intended expression).';
const REMEDIATION = 'Never pass untrusted input to eval or exec: parse the input with ast.literal_eval when only a literal is needed, or replace the dynamic code with a fixed dispatch table (a dict mapping allowed names to functions) and validate the input against it before use.';
const PY_LANGUAGES = new Set(['python', 'py']);

const EVAL_EXEC_CONFIG = {
  sinks: SINKS,
  checkSink: sinkCheckerFromTable(SINKS),
  sanitizerCalls: SANITIZER_CALLS,
  sanitizerMethods: SANITIZER_METHODS,
  // No options gate: there is no proven-safe option for
  // eval / exec — a restricted globals dict is still
  // flagged (sandbox escapes are well documented).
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
    title: `Code injection: tainted data reaches ${sink}`,
    vulnerability_type: 'code injection',
    description: `Tainted data reaches ${sink} (${label}), which executes the value as Python code. An attacker who controls the input can execute arbitrary code with the privileges of the process.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-94',
    steps_to_reproduce: [
      'Run `sentinel detect --detector tainted-py-eval-exec --input <record.json>` over the record carrying the Python source.',
      `Observe the finding for ${sink} at ${where}.`,
      'Verify out of band whether the input is really attacker-controlled and the code is really evaluated, before reporting — the detector never executes the code, so exploitability is unproven.',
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
  return analyzePythonWithConfig(source, EVAL_EXEC_CONFIG);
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
function taintedPyEvalExecDetector(input, defaults) {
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

module.exports = taintedPyEvalExecDetector;
module.exports.taintedPyEvalExecDetector = taintedPyEvalExecDetector;
module.exports.analyzePython = analyzePython;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
