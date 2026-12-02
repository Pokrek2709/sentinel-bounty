// Thirty-fourth REAL detector (Phase 5, round 133): tainted-php-command-execution.
//
// The THIRD PHP detector. It parses the `content` string
// of a local input record as PHP (hand-written stdlib-only
// subset parser, `src/detection/php-parser.js` — never a
// regex, never executed) and tracks taint to OS
// command-execution sinks (`shell_exec` / `exec` /
// `system` / `passthru` / `popen` / `proc_open`, and the
// backtick operator — CWE-78, severity high), reporting a
// sink call only when its judged command is tainted or
// the call is reached through a `use function` alias —
// never carrying a literal value or a source line into a
// finding; every finding is confidence `potential`
// because the detector cannot prove the call is
// reachable or attacker-controlled. See
// docs/php-parser-v1.md for the parser scope and
// docs/detection-tainted-php-command-execution-v1.md for
// the detector doc.
//
// This is a SEPARATE analysis path: it runs on the PHP
// subset AST, NOT on the JavaScript taint engine
// (`src/detection/taint-engine.js`), which is
// JavaScript-specific, and NOT on the Python analyzer
// (`src/detection/tainted-pickle.js`), whose sources and
// sinks are Python-specific. The taint analysis itself is
// the shared PHP analyzer (`src/detection/php-taint.js`),
// configured here with this detector's sink predicate,
// sanitizers, and options gate; the only other shared code
// is the finding-id helper (findingIdFor), the content /
// finding caps, and the finding normalizer
// (normalizeRawFinding) — all language-neutral. Even the
// envelope is its own function following
// createTaintDetector's pattern, because that factory's
// scanRecord parses JavaScript and runs TaintAnalyzer;
// this detector's scanRecord parses PHP instead. The CLI
// and the finding record look identical to a caller
// either way.
//
// Analysis model (PHP taint, shared with
// `tainted-include` and `tainted-unserialize` — see
// `src/detection/php-taint.js` for the full model):
// sources are function parameters, the superglobals
// `$_GET` / `$_POST` / `$_REQUEST` / `$_COOKIE` /
// `$_FILES` (bare and subscripted), and
// `file_get_contents('php://input')`; `$_SERVER`,
// `$_SESSION`, `$GLOBALS` and `$_ENV` are NOT sources.
// Taint flows inter-procedurally through known functions
// (memoized per tainted-parameter mask, recursion cut,
// call-graph depth capped at 8); methods are not
// resolved through the call graph.
//
// Sinks (PHP, CWE-78 — Improper Neutralization of
// Special Elements used in an OS Command): `shell_exec`,
// `exec`, `system`, `passthru`, `popen`, `proc_open` —
// the judged argument is positional argument 0 (the
// command string), or the named keyword `command:` when
// no positional argument is given (every one of the six
// names its first parameter `command` in PHP). A bare
// `shell_exec` always resolves to the global sink (the
// PHP fallback for unqualified function names);
// `\shell_exec` is a sink; a qualified
// `Foo\shell_exec` is NOT a sink; a call reached through
// a `use function` alias (`use function shell_exec as
// se;`) is a sink of kind `aliased-call`, reported with
// ANY argument. Function names resolve
// case-insensitively (PHP names are case-insensitive —
// `SHELL_EXEC($x)` is the same sink; the shared analyzer
// lowercases the resolved chain since round 133).
//
// The backtick operator (`` `$cmd` ``) is the same sink
// as `shell_exec` — PHP documents it as identical — and
// is reported under sink `shell_exec` with `form:
// 'backtick'`, so the finding says the operator, not a
// function call. The parser wraps a backtick string in a
// `Backtick` node (round 133); the analyzer judges its
// interpolated contents like an Include node's value.
//
// The options gate: `proc_open` with an ARRAY command
// (`proc_open(['ls', $x], ...)`) does NOT use a shell —
// the array elements are passed literally as argv, so a
// tainted element is an argument, not a command line —
// and is clean. This mirrors the Python detector's
// `subprocess` shell=False rule (round 130): only a
// proven shell-less form cleans. A string command to
// `proc_open` always uses a shell and is judged. Only
// `proc_open` takes an array command; the gate returns
// false for every other sink.
//
// Clean patterns (NOT findings) besides the gate:
// `escapeshellarg` / `escapeshellcmd` (the canonical PHP
// shell quoters — the exact counterparts of Python's
// `shlex.quote` / `shlex.join` in round 130), the scalar
// producers `intval` / `floatval` / `boolval`, and the
// `(int)` / `(float)` / `(bool)` casts (the value becomes
// a number, which cannot be a command). A `(string)` cast
// is NOT a sanitizer (the attacker string passes through
// unchanged); neither are `strval`, `addslashes` (it
// escapes quotes, not shell metacharacters — `;` / `|` /
// `$()` pass through), `htmlspecialchars` (the wrong
// context), or `json_encode` / `json_decode` (the output
// is still a string, and a double-quoted shell word still
// expands `$(...)` and backticks). Allow-list guards do
// NOT apply to this detector: the analyzer cannot verify
// that the allow-list itself is a trusted constant, so a
// guard would be unsound in the general case — the
// include detector's guard model is deliberately not
// reused here (a documented false-positive class, not a
// silent miss).
//
// Out of scope (pinned by tests, not silently included):
// `pcntl_exec` (no shell — a program-path-only call, a
// different class), the backtick operator's form is
// reported but a backtick string assigned to a variable
// and executed later is still the same node (the operator
// executes where it appears, so there is no later), and
// variable function calls (`$f($x)`).
//
// Safety properties (tested, not assumed): a finding
// carries only the sink name, position, and a taint chain
// of IDENTIFIER NAMES, never a literal value or a source
// line; one finding per distinct sink call site per
// record; caps, determinism, and the no-regex-fallback
// rule are enforced by this module's own envelope.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const { PhpParseError } = require('./php-parser.js');
const {
  analyzePhp,
  analyzePhpWithCount,
  memberChain,
  resolveChain,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./php-taint.js');
const { normalizeRawFinding } = require('./normalized-record.js');

const DETECTOR_NAME = 'tainted-php-command-execution';

// The six command-execution sinks. Every one names its
// first parameter `command` in PHP, so the named-keyword
// fallback is `command:` for all of them.
const SINKS = new Set([
  'shell_exec', 'exec', 'system', 'passthru', 'popen', 'proc_open',
]);

// The command-execution sink predicate: a Call whose
// resolved chain is one of the six sinks, or a Backtick
// node (the shell-execution operator, reported under
// sink `shell_exec` with form 'backtick'). A bare sink
// name resolves to the global sink (the PHP fallback);
// `\shell_exec` is a sink (the leading backslash is
// stripped by resolveChain); a qualified
// `Foo\shell_exec` resolves to itself and is NOT a sink.
// The kind is 'aliased-call' when the call went through
// a `use function` binding whose local name differs from
// the sink name (`use function shell_exec as se;` —
// `se($x)`), and 'tainted-arg' otherwise. The judged
// argument is positional argument 0, or the named
// keyword `command:` when no positional argument is
// given. resolveChain lowercases the resolved chain
// (round 133), so an uppercase call (`SHELL_EXEC($x)`)
// matches the lowercase sink set.
function cmdExecSink(node, state) {
  if (node.type === 'Backtick') {
    return {
      sink: 'shell_exec',
      kind: 'tainted-arg',
      judged: node.value,
      line: node.line,
      column: node.column,
      form: 'backtick',
    };
  }
  if (node.type !== 'Call') return null;
  if (node.func.type !== 'Name' && node.func.type !== 'QualifiedName') return null;
  const chain = memberChain(node.func);
  const resolved = resolveChain(chain, state.bindings);
  if (!SINKS.has(resolved)) return null;
  let kind = 'tainted-arg';
  if (node.func.type === 'Name') {
    const called = node.func.id;
    const first = called.split('\\')[0];
    const bound = state.bindings.get(first.toLowerCase());
    if (bound !== undefined
      && bound.toLowerCase() !== called.toLowerCase()) kind = 'aliased-call';
  }
  let judged = null;
  if (node.args.length > 0) {
    const first = node.args[0];
    judged = first.type === 'Spread' ? first.value : first;
  } else {
    const kw = (node.keywords || []).find((k) => k.arg === 'command');
    if (kw) judged = kw.value;
  }
  return {
    sink: resolved,
    kind,
    judged,
    line: node.line,
    column: node.column,
  };
}

// Does this call pass an array command to `proc_open`?
// An array command does not use a shell — the elements
// are passed literally as argv — so a tainted element is
// an argument, not a command line, and the call is clean.
// The judged command is positional argument 0, or the
// named keyword `command:` when no positional argument
// is given. Only `proc_open` takes an array command; the
// gate returns false for every other sink (and for a
// non-Call node, which never reaches the gate).
function isArrayProcOpen(node, state) {
  if (!node || node.type !== 'Call') return false;
  const chain = memberChain(node.func);
  if (!chain) return false;
  if (resolveChain(chain, state.bindings) !== 'proc_open') return false;
  let judged = null;
  if ((node.args || []).length > 0) {
    const first = node.args[0];
    judged = first.type === 'Spread' ? first.value : first;
  } else {
    const kw = (node.keywords || []).find((k) => k.arg === 'command');
    if (kw) judged = kw.value;
  }
  return !!judged && judged.type === 'Array';
}

// Sanitizer calls: the result cannot be a command
// string. `escapeshellarg` / `escapeshellcmd` are the
// canonical PHP shell quoters (the exact counterparts of
// Python's `shlex.quote` / `shlex.join` in round 130);
// the rest produce scalars (a number cannot be a
// command). One documented limit: `escapeshellarg`
// quotes its value as a SINGLE argument, so
// `shell_exec(escapeshellarg($x))` with a single-word
// `$x` still runs that word as a command name — the
// sanitizer prevents metacharacter / argument injection,
// not an attacker-chosen single-word command name; that
// narrower class is out of scope. Resolved through the
// `use function` bindings, so an alias cleanses too, and
// case-insensitively since round 133.
const SANITIZER_CALLS = new Set([
  'escapeshellarg', 'escapeshellcmd', 'intval', 'floatval', 'boolval',
]);

// Sanitizer casts (lowercased): the value becomes a
// number. `(string)` is deliberately NOT here — the
// attacker string passes through unchanged.
const SANITIZER_CASTS = new Set([
  'int', 'integer', 'float', 'double', 'real',
  'bool', 'boolean',
]);

const CMD_EXEC_CONFIG = {
  checkSink: cmdExecSink,
  sanitizerCalls: SANITIZER_CALLS,
  sanitizerCasts: SANITIZER_CASTS,
  useGuards: false,
  optionsGate: isArrayProcOpen,
};

const IMPACT = 'These calls hand attacker-controlled text to a shell as a command to run, so an attacker who controls the input can execute arbitrary commands with the privileges of the process (a shell metacharacter in the command string breaks out of the intended command).';
const REMEDIATION = 'Never pass untrusted input to a shell: prefer a fixed command with an allow-listed argument list, quote shell words with escapeshellarg when a shell is unavoidable, and validate any command against a trusted constant before executing it.';
const PHP_LANGUAGES = new Set(['php']);

// --- findings ------------------------------------------------------------

function makeFinding(raw) {
  const { sink, kind, line, column, chain, functionName, form } = raw;
  const isBacktick = form === 'backtick';
  const label = isBacktick ? 'backtick operator (shell_exec) call' : `${sink}() call`;
  const where = `line ${line}, column ${column}`;
  const chainText = chain && chain.length > 0 ? chain.join(' -> ') : 'an alias binding';
  const notes = `${label} at ${where} in function ${functionName}; taint flows via ${chainText}`;
  const finding = {
    finding_id: findingIdFor(DETECTOR_NAME, sink, line, column, kind),
    title: isBacktick
      ? 'OS command injection: tainted data reaches the backtick operator'
      : `OS command injection: tainted data reaches ${sink}`,
    vulnerability_type: 'command injection',
    description: `Tainted data reaches ${sink} (${label}), which hands the value to a shell as a command to run. An attacker who controls the input can execute arbitrary commands with the privileges of the process.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-78',
    steps_to_reproduce: [
      'Run `sentinel detect --detector tainted-php-command-execution --input <record.json>` over the record carrying the PHP source.',
      `Observe the finding for ${sink} at ${where}.`,
      'Verify out of band whether the input is really attacker-controlled and the command is really executed with a shell, before reporting — the detector never executes the code, so exploitability is unproven.',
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
      ...(isBacktick ? { form: 'backtick' } : {}),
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

function analyzePhpCmdExec(source) {
  return analyzePhp(source, CMD_EXEC_CONFIG);
}

// Same analysis, plus `parsedStatementCount`: the number
// of top-level statements in the parsed program (0 when
// the content holds no `<?` open tag).
function analyzePhpCmdExecWithCount(source) {
  return analyzePhpWithCount(source, CMD_EXEC_CONFIG);
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned; the caller counts those
// in `skipped`. Returns { rawFindings, truncated, parsedStatementCount }.
//
// This envelope follows createTaintDetector's pattern
// (batch / single, content cap, finding cap, ids from
// the record, normalization through normalizeRawFinding)
// but it is its OWN function: createTaintDetector's
// scanRecord is JavaScript-specific — it parses with
// parseJavaScript, rejects non-JavaScript languages, and
// runs TaintAnalyzer. None of that applies to PHP, so
// reusing it would mean parsing PHP as JavaScript.
function scanRecord(record) {
  if (typeof record.content !== 'string' || record.content.trim() === '') {
    throw new Error(`${DETECTOR_NAME}: record has no non-empty string "content" to scan.`);
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`${DETECTOR_NAME}: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.language !== undefined && record.language !== null) {
    if (typeof record.language !== 'string' || !PHP_LANGUAGES.has(record.language.toLowerCase())) {
      throw new Error(`${DETECTOR_NAME}: record language is "${String(record.language)}", not PHP.`);
    }
  }
  let rawFindings;
  let parsedStatementCount = 0;
  try {
    const parsed = analyzePhpCmdExecWithCount(record.content);
    rawFindings = parsed.findings;
    parsedStatementCount = parsed.parsedStatementCount;
  } catch (error) {
    if (error instanceof PhpParseError) {
      throw new Error(`${DETECTOR_NAME}: failed to parse content as PHP: ${error.message}`);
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
  return { rawFindings: kept, truncated, parsedStatementCount };
}

// Build the detector envelope for this detector:
// detector(input, defaults) -> { findings, skipped, errors, parsedStatementCount }.
// `parsedStatementCount` sums the per-record parsed-statement
// counts over the records scanned in this invocation; a skipped
// record adds 0. A single-record invocation carries that record's
// own count (0 when its content holds no `<?` open tag).
// A batch record `{ tool, results: [...] }` scans each result
// with the batch tool forced as discovery_tool (the stub
// convention); any other object is treated as a single
// content record. A non-object input throws
// DETECTOR_INVALID_INPUT. Bad records are counted in
// `skipped`, never thrown.
function taintedPhpCommandExecutionDetector(input, defaults) {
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
  let parsedStatementCount = 0;
  for (const record of records) {
    try {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        throw new Error(`${DETECTOR_NAME}: each record must be an object with a "content" string.`);
      }
      const { rawFindings, truncated, parsedStatementCount: recordCount } = scanRecord(record);
      parsedStatementCount += recordCount;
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
  return { findings, skipped, errors, parsedStatementCount };
}

module.exports = taintedPhpCommandExecutionDetector;
module.exports.taintedPhpCommandExecutionDetector = taintedPhpCommandExecutionDetector;
module.exports.analyzePhpCmdExec = analyzePhpCmdExec;
module.exports.analyzePhpCmdExecWithCount = analyzePhpCmdExecWithCount;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
