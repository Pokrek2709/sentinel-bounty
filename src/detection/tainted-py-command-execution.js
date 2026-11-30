// Thirty-second REAL detector (Phase 5, round 130): tainted-py-command-execution.
//
// The SECOND Python detector. It parses the `content`
// string of a local input record as Python (hand-written
// stdlib-only subset parser, `src/detection/py-parser.js`
// — never a regex, never executed) and tracks taint to
// OS command-execution sinks (`os.system` / `os.popen` /
// `os.exec*` / `os.spawn*`, and `subprocess.*` with
// `shell=True`), reporting a sink call only when its
// judged argument is tainted or the call is reached
// through an alias — never carrying a literal value or a
// source line into a finding; every finding is confidence
// `potential` because the detector cannot prove the call
// is reachable or attacker-controlled. See
// docs/python-parser-v1.md for the parser scope and
// docs/detection-tainted-py-command-execution-v1.md for
// the detector doc.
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
// `tainted-pickle.js` in this round), configured here
// with this detector's sink table, sanitizers, and shell
// gate; the only other shared code is the finding-id
// helper (findingIdFor), the content / finding caps, and
// the finding normalizer (normalizeRawFinding) — all
// language-neutral. Even the envelope is its own function
// following createTaintDetector's pattern, because that
// factory's scanRecord parses JavaScript and runs
// TaintAnalyzer; this detector's scanRecord parses
// Python instead. The CLI and the finding record look
// identical to a caller either way.
//
// Analysis model (Python taint, shared with
// `tainted-pickle` — see `src/detection/py-taint.js`
// for the full model): sources are function parameters,
// `input()`, `sys.argv`, and Flask `request` attributes;
// `os.environ` is NOT a source. Taint flows
// inter-procedurally through known functions (memoized
// per tainted-parameter mask, recursion cut, call-graph
// depth capped at 8); methods are not resolved through
// the call graph.
//
// Sinks (Python, CWE-78 — Improper Neutralization of
// Special Elements used in an OS Command): `os.system`,
// `os.popen`, `os.execv` / `execve` / `execl` /
// `execle` / `execlp` / `execvp` / `execvpe` /
// `execlpe` (judged argument 0, the program path),
// `os.spawnl` / `spawnle` / `spawnlp` / `spawnlpe` /
// `spawnv` / `spawnve` / `spawnvp` / `spawnvpe` (judged
// argument 1, the program path — argument 0 is the
// spawn mode), `subprocess.call` / `check_call` /
// `check_output` / `run` / `Popen` (judged argument 0,
// the args — ONLY with `shell=True`, see the gate),
// `subprocess.getoutput` / `getstatusoutput` (judged
// argument 0 — these always use a shell). A bare
// `system(...)` / `run(...)` with no import binding is
// NOT a sink — the names are too generic to attribute
// without a binding (the same rule the pickle detector
// applies to a bare `loads`).
//
// The subprocess shell gate: `subprocess.*` is flagged
// only when the `shell` keyword holds a truthy constant
// (`shell=True`, `shell=1`). With `shell=False`, no
// `shell` keyword at all (the default is `shell=False`),
// or a falsy constant (`shell=0`, `shell=None`), the
// call is clean — a tainted string is only the program
// name there, not a command line. A `shell` keyword
// holding a variable is flagged (unknown shell-ness —
// the same precision rule as the `yaml.load` Loader
// gate: only a proven-safe value cleans). `shell` is
// the 9th positional parameter of the subprocess
// constructors, so it CAN be passed positionally in
// principle — but reaching it requires 8 preceding
// positional arguments, which no real call does, so
// only the keyword form is checked and a positional
// shell is a documented miss, not a hidden false
// negative.
//
// A sink call is reported in two kinds:
//   - 'tainted-arg': a direct member call (`os.system`)
//     whose judged argument is tainted.
//   - 'aliased-call': a sink reached through a name
//     binding (`from os import system`, `run =
//     subprocess.run`) — reported with ANY argument, the
//     same rule the JavaScript engine applies to aliased
//     sinks, because the binding proves the call IS the
//     sink.
// A direct sink call with a clean argument is NOT
// reported.
//
// Sanitizers are NOT the pickle set: `str`, `repr`,
// `json.loads`, `.decode()` / `.hex()` return attacker
// content as a string, which is still a command — they
// do not cleanse here. Only true shell-safe transforms
// cleanse: `shlex.quote` / `shlex.join` (the canonical
// shell quoters), and the scalar producers `int` /
// `float` / `bool` / `len` / `hash` / `int.from_bytes`
// (a number cannot be a command string). Encoding and content-preserving
// calls do not cleanse.
//
// Out of scope this round (pinned by tests, not
// silently included): Python `eval` / `exec` (code
// injection, CWE-94 — a separate class, a future
// detector candidate), `pty.spawn`, the removed
// `commands` module, and `os.startfile` (Windows-only,
// no shell).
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

const DETECTOR_NAME = 'tainted-py-command-execution';

// Canonical sink name -> { label, judged keyword name,
// judged positional index }.
// The judged argument is positional `argIndex`
// (default 0), or the named keyword when fewer
// positionals are given. `os.spawn*` judges argument 1
// (the program path — argument 0 is the spawn mode).
const SINKS = {
  'os.system': { label: 'os.system() call', keyword: 'command' },
  'os.popen': { label: 'os.popen() call', keyword: 'cmd' },
  'os.execv': { label: 'os.execv() call', keyword: 'path' },
  'os.execve': { label: 'os.execve() call', keyword: 'path' },
  'os.execl': { label: 'os.execl() call', keyword: 'path' },
  'os.execle': { label: 'os.execle() call', keyword: 'path' },
  'os.execlp': { label: 'os.execlp() call', keyword: 'file' },
  'os.execvp': { label: 'os.execvp() call', keyword: 'file' },
  'os.execvpe': { label: 'os.execvpe() call', keyword: 'file' },
  'os.execlpe': { label: 'os.execlpe() call', keyword: 'file' },
  'os.spawnl': { label: 'os.spawnl() call', keyword: 'path', argIndex: 1 },
  'os.spawnle': { label: 'os.spawnle() call', keyword: 'path', argIndex: 1 },
  'os.spawnlp': { label: 'os.spawnlp() call', keyword: 'file', argIndex: 1 },
  'os.spawnlpe': { label: 'os.spawnlpe() call', keyword: 'file', argIndex: 1 },
  'os.spawnv': { label: 'os.spawnv() call', keyword: 'path', argIndex: 1 },
  'os.spawnve': { label: 'os.spawnve() call', keyword: 'path', argIndex: 1 },
  'os.spawnvp': { label: 'os.spawnvp() call', keyword: 'file', argIndex: 1 },
  'os.spawnvpe': { label: 'os.spawnvpe() call', keyword: 'file', argIndex: 1 },
  'subprocess.call': { label: 'subprocess.call() call', keyword: 'args' },
  'subprocess.check_call': { label: 'subprocess.check_call() call', keyword: 'args' },
  'subprocess.check_output': { label: 'subprocess.check_output() call', keyword: 'args' },
  'subprocess.run': { label: 'subprocess.run() call', keyword: 'args' },
  'subprocess.Popen': { label: 'subprocess.Popen() call', keyword: 'args' },
  'subprocess.getoutput': { label: 'subprocess.getoutput() call', keyword: 'cmd' },
  'subprocess.getstatusoutput': { label: 'subprocess.getstatusoutput() call', keyword: 'cmd' },
};

// Subprocess sinks gated on a shell (see the header):
// `call` / `check_call` / `check_output` / `run` /
// `Popen`. `getoutput` / `getstatusoutput` always use a
// shell and are not gated.
const SHELL_GATED_SINKS = new Set([
  'subprocess.call',
  'subprocess.check_call',
  'subprocess.check_output',
  'subprocess.run',
  'subprocess.Popen',
]);

// Sanitizer calls: the result cannot be a command
// string. `shlex.quote` / `shlex.join` are the canonical
// shell quoters (`join` quotes every element the same
// way); the rest produce scalars (a number cannot be a
// command). Deliberately NOT the pickle set: `str`,
// `repr`, `json.loads` / `json.load`, `.decode()` /
// `.hex()` all return attacker content as a string,
// which is still a command. Resolved through the import
// bindings, so `import shlex as sx; sx.quote(x)`
// cleanses too.
const SANITIZER_CALLS = new Set([
  'int', 'float', 'bool', 'len', 'hash',
  'int.from_bytes', 'shlex.quote', 'shlex.join',
]);

// No sanitizer methods: `.decode()` / `.hex()` return
// the attacker bytes as a string, which is still a
// command.
const SANITIZER_METHODS = new Set([]);

const IMPACT = 'These calls hand attacker-controlled text to a shell or to the operating system as a program to run, so an attacker who controls the input can execute arbitrary commands with the privileges of the process (a shell metacharacter in the command string breaks out of the intended command; a tainted program path runs an attacker-chosen binary).';
const REMEDIATION = 'Never pass untrusted input to a shell: prefer subprocess with shell=False and a fixed argument list, quote shell words with shlex.quote when a shell is unavoidable, and validate any program path against an allow-list before executing it.';
const PY_LANGUAGES = new Set(['python', 'py']);

// The subset parser stores every constant value as a
// string (except None, which is null) — `True` arrives
// as { kind: 'boolean', value: 'True' }, so a plain
// JavaScript truthiness test would call "False" truthy.
// Interpret by kind instead. Returns null for a kind
// this helper does not know (treated as truthy by the
// caller — only a proven-falsy value cleans).
function constantIsTruthy(node) {
  if (!node || node.type !== 'Constant') return null;
  if (node.kind === 'none') return false;
  if (node.kind === 'boolean') return node.value === 'True';
  if (node.kind === 'number') return Number(node.value) !== 0;
  if (node.kind === 'string') return node.value !== '';
  return null;
}

// Per-sink options gate: only the shell-gated
// subprocess sinks have one. Returns true when the call
// is clean: no `shell` keyword (the default is
// shell=False), or a `shell` keyword holding a falsy
// constant (False, 0, None, ''). A truthy constant
// (True, 1) is a shell and is flagged; a variable is
// unknown and is flagged (only a proven-safe value
// cleans — the same rule as the `yaml.load` Loader
// gate). `shell` is the 9th positional parameter of
// the subprocess constructors, so it CAN be passed
// positionally in principle — but reaching it requires
// 8 preceding positional arguments, which no real call
// does, so only the keyword form is checked and a
// positional shell is a documented miss, not a hidden
// false negative.
function cmdExecOptionsGate(sink, node, state) {
  if (!SHELL_GATED_SINKS.has(sink)) return false;
  for (const kw of node.keywords || []) {
    if (kw.arg !== 'shell') continue;
    const value = kw.value;
    if (!value || value.type !== 'Constant') return false;
    const truthy = constantIsTruthy(value);
    return truthy === null ? false : !truthy;
  }
  return true;
}

const CMD_EXEC_CONFIG = {
  sinks: SINKS,
  checkSink: sinkCheckerFromTable(SINKS),
  sanitizerCalls: SANITIZER_CALLS,
  sanitizerMethods: SANITIZER_METHODS,
  optionsGate: cmdExecOptionsGate,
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
    title: `OS command injection: tainted data reaches ${sink}`,
    vulnerability_type: 'command injection',
    description: `Tainted data reaches ${sink} (${label}), which hands the value to a shell or to the operating system as a program to run. An attacker who controls the input can execute arbitrary commands with the privileges of the process.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-78',
    steps_to_reproduce: [
      'Run `sentinel detect --detector tainted-py-command-execution --input <record.json>` over the record carrying the Python source.',
      `Observe the finding for ${sink} at ${where}.`,
      'Verify out of band whether the input is really attacker-controlled and the command is really executed with a shell (or as a tainted program path), before reporting — the detector never executes the code, so exploitability is unproven.',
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
  return analyzePythonWithConfig(source, CMD_EXEC_CONFIG);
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
function taintedPyCommandExecutionDetector(input, defaults) {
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

module.exports = taintedPyCommandExecutionDetector;
module.exports.taintedPyCommandExecutionDetector = taintedPyCommandExecutionDetector;
module.exports.analyzePython = analyzePython;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
