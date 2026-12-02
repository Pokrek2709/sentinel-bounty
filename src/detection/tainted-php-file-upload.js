// Thirty-fifth REAL detector (Phase 5, round 135): tainted-php-file-upload.
//
// The FOURTH PHP detector. It parses the `content` string
// of a local input record as PHP (hand-written stdlib-only
// subset parser, `src/detection/php-parser.js` — never a
// regex, never executed) and tracks taint to the file
// upload sink (`move_uploaded_file` — CWE-434, severity
// high), reporting a sink call only when its judged
// destination is tainted or the call is reached through a
// `use function` alias — never carrying a literal value
// or a source line into a finding; every finding is
// confidence `potential` because the detector cannot
// prove the call is reachable or attacker-controlled. See
// docs/php-parser-v1.md for the parser scope and
// docs/detection-tainted-php-file-upload-v1.md for the
// detector doc.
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
// `tainted-include`, `tainted-unserialize` and
// `tainted-php-command-execution` — see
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
// Sink (PHP, CWE-434 — Unrestricted Upload of File with
// Dangerous Type): `move_uploaded_file` — the judged
// argument is positional argument 1 (the destination
// path), or the named keyword `to:` when no positional
// argument 1 is given. Positional argument 0 (the
// temporary filename, `$from`) is NEVER judged: it is
// the server-assigned `$_FILES[...]['tmp_name']`, not a
// name the attacker chooses. A bare `move_uploaded_file`
// always resolves to the global sink (the PHP fallback
// for unqualified function names); `\move_uploaded_file`
// is a sink; a qualified `Foo\move_uploaded_file` is NOT
// a sink; a call reached through a `use function` alias
// (`use function move_uploaded_file as muf;`) is a sink
// of kind `aliased-call`, reported with ANY argument.
// Function names resolve case-insensitively (PHP names
// are case-insensitive — `MOVE_UPLOADED_FILE($x, $y)` is
// the same sink; the shared analyzer lowercases the
// resolved chain since round 133).
//
// Clean patterns (NOT findings): the scalar producers
// `intval` / `floatval` / `boolval` and the `(int)` /
// `(float)` / `(bool)` casts (the value becomes a number,
// which cannot be a filename). `basename()` does NOT
// cleanse — it strips directory components but the
// attacker-chosen extension survives (`evil.php` stays
// `evil.php`), so a tainted basename is still flagged.
// `pathinfo(..., PATHINFO_EXTENSION)` does NOT cleanse
// with it either — the extension itself is attacker
// input. A `(string)` cast is NOT a sanitizer (the
// attacker string passes through unchanged). Allow-list
// guards DO apply to this detector: `in_array($x,
// $allowed, true)` — strict `true` REQUIRED —
// `array_key_exists($x, $allowed)` and
// `isset($allowed[$x])` in an `if` test guard the
// variable in the consequent branch (the shared
// analyzer's guard model, also used by the include
// detector).
//
// Out of scope (pinned by tests, not silently included):
// `copy()` / `rename()` with a `$_FILES` tmp_name (a
// different sink shape — the same file could be moved
// without `move_uploaded_file`'s upload check, but that
// is a separate detector), and variable function calls
// (`$f($x)`).
//
// One documented false-positive class (not a silent
// miss): an extension check on a DERIVED variable in
// early-return form is still reported —
// `$ext = pathinfo($_FILES['f']['name'],
// PATHINFO_EXTENSION); if (!in_array($ext, [...],
// true)) { exit; } move_uploaded_file($tmp, 'uploads/'
// . uniqid() . '.' . $ext);` — because the guard model
// only guards the variable whose NAME is checked, and
// the early-return shape (`if (!guard) exit;`) is not
// modeled by the analyzer (only the consequent-branch
// shape is); the check on `$ext` therefore never
// reaches the sink. See the detector doc.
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

const DETECTOR_NAME = 'tainted-php-file-upload';

// The single file-upload sink. It names its parameters
// `from` and `to` in PHP, so the named-keyword fallback
// is `to:` — the destination — when no positional
// argument 1 is given.
const SINKS = new Set(['move_uploaded_file']);

// The file-upload sink predicate: a Call whose resolved
// chain is `move_uploaded_file`. A bare sink name
// resolves to the global sink (the PHP fallback);
// `\move_uploaded_file` is a sink (the leading backslash
// is stripped by resolveChain); a qualified
// `Foo\move_uploaded_file` resolves to itself and is NOT
// a sink. The kind is 'aliased-call' when the call went
// through a `use function` binding whose local name
// differs from the sink name (`use function
// move_uploaded_file as muf;` — `muf($x, $y)`), and
// 'tainted-arg' otherwise. The judged argument is
// positional argument 1 (the destination), or the named
// keyword `to:` when no positional argument 1 is given;
// positional argument 0 (the temporary filename) is
// never judged. resolveChain lowercases the resolved
// chain (round 133), so an uppercase call
// (`MOVE_UPLOADED_FILE($x, $y)`) matches the lowercase
// sink set.
function fileUploadSink(node, state) {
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
  if (node.args.length > 1) {
    const second = node.args[1];
    judged = second.type === 'Spread' ? second.value : second;
  } else {
    const kw = (node.keywords || []).find((k) => k.arg === 'to');
    if (kw) judged = kw.value;
  }
  // An aliased sink reports with ANY argument, but the
  // shared analyzer treats a statically constant judged
  // value as guarded (a Constant carries no attacker
  // input) and would suppress the report. A constant
  // judged value is therefore not passed as the judged
  // node for an aliased call — the finding's basis is
  // the alias binding, not the value's taint — so the
  // guard check does not apply to it. A tainted or
  // guarded judged value is passed through unchanged,
  // so its chain (and a real allow-list guard on it)
  // still behave as for a direct call. (Same rule as
  // the SQL-injection detector's aliased procedural
  // sinks in this round.)
  if (kind === 'aliased-call' && judged && isStaticConstant(judged)) {
    judged = null;
  }
  return {
    sink: resolved,
    kind,
    judged,
    line: node.line,
    column: node.column,
  };
}

// Is this expression statically constant — a
// literal, a concatenation of literals, or an
// interpolated string with no interpolated parts? Such
// a value carries no attacker input, so the shared
// analyzer counts it as guarded; see the aliased-call
// note in fileUploadSink.
function isStaticConstant(node) {
  if (!node || typeof node !== 'object') return false;
  if (node.type === 'Constant') return true;
  if (node.type === 'BinOp' && node.op === '.') {
    return isStaticConstant(node.left) && isStaticConstant(node.right);
  }
  if (node.type === 'JoinedStr') {
    return (node.values || []).every((part) => part.type !== 'expr');
  }
  return false;
}

// Sanitizer calls: the result cannot be a filename
// carrying attacker input. The scalar producers make the
// value a number, which cannot be a filename. `basename()`
// is deliberately NOT here — it strips directory
// components but the attacker-chosen extension survives
// (`evil.php` stays `evil.php`); neither is
// `pathinfo(..., PATHINFO_EXTENSION)`, whose result IS
// the attacker-chosen extension. Resolved through the
// `use function` bindings, so an alias cleanses too, and
// case-insensitively since round 133.
const SANITIZER_CALLS = new Set(['intval', 'floatval', 'boolval']);

// Sanitizer casts (lowercased): the value becomes a
// number. `(string)` is deliberately NOT here — the
// attacker string passes through unchanged.
const SANITIZER_CASTS = new Set([
  'int', 'integer', 'float', 'double', 'real',
  'bool', 'boolean',
]);

const FILE_UPLOAD_CONFIG = {
  checkSink: fileUploadSink,
  sanitizerCalls: SANITIZER_CALLS,
  sanitizerCasts: SANITIZER_CASTS,
  useGuards: true,
  optionsGate: null,
};

const IMPACT = 'A file whose name or extension is attacker-controlled is stored on disk, so an attacker who controls the uploaded filename can store a file with a dangerous extension (for example .php) in a web-accessible directory and have it executed or read as code by the server.';
const REMEDIATION = 'Never trust the uploaded filename: validate the extension against a strict allow-list, store the file under a server-generated name with a fixed extension, keep uploads outside the web root (or deny script execution in the upload directory), and reject dangerous MIME types and extensions.';
const PHP_LANGUAGES = new Set(['php']);

// --- findings ------------------------------------------------------------

function makeFinding(raw) {
  const { sink, kind, line, column, chain, functionName } = raw;
  const label = `${sink}() call`;
  const where = `line ${line}, column ${column}`;
  const chainText = chain && chain.length > 0 ? chain.join(' -> ') : 'an alias binding';
  const notes = `${label} at ${where} in function ${functionName}; taint flows via ${chainText}`;
  const finding = {
    finding_id: findingIdFor(DETECTOR_NAME, sink, line, column, kind),
    title: `Unrestricted file upload: tainted data reaches ${sink}`,
    vulnerability_type: 'unrestricted file upload',
    description: `Tainted data reaches ${sink} (${label}), which stores the uploaded file on disk under an attacker-influenced name. An attacker who controls the filename can store a file with a dangerous extension in a web-accessible directory and have it executed or read as code.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-434',
    steps_to_reproduce: [
      'Run `sentinel detect --detector tainted-php-file-upload --input <record.json>` over the record carrying the PHP source.',
      `Observe the finding for ${sink} at ${where}.`,
      'Verify out of band whether the filename is really attacker-controlled and the destination is really web-accessible and executable, before reporting — the detector never executes the code, so exploitability is unproven.',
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

function analyzePhpFileUpload(source) {
  return analyzePhp(source, FILE_UPLOAD_CONFIG);
}

// Same analysis, plus `parsedStatementCount`: the number
// of top-level statements in the parsed program (0 when
// the content holds no `<?` open tag).
function analyzePhpFileUploadWithCount(source) {
  return analyzePhpWithCount(source, FILE_UPLOAD_CONFIG);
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
    const parsed = analyzePhpFileUploadWithCount(record.content);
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
function taintedPhpFileUploadDetector(input, defaults) {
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

module.exports = taintedPhpFileUploadDetector;
module.exports.taintedPhpFileUploadDetector = taintedPhpFileUploadDetector;
module.exports.analyzePhpFileUpload = analyzePhpFileUpload;
module.exports.analyzePhpFileUploadWithCount = analyzePhpFileUploadWithCount;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
