// Thirty-eighth REAL detector (Phase 5, round 137): tainted-php-path-traversal.
//
// The SIXTH PHP detector. It parses the `content` string
// of a local input record as PHP (hand-written stdlib-only
// subset parser, `src/detection/php-parser.js` — never a
// regex, never executed) and tracks taint to filesystem
// path sinks (`fopen` / `readfile` / `file_get_contents` /
// `file_put_contents` / `unlink` — CWE-22, severity high),
// reporting a sink call only when its judged path is
// tainted or the call is reached through a `use function`
// alias — never carrying a literal value or a source line
// into a finding; every finding is confidence `potential`
// because the detector cannot prove the call is reachable
// or attacker-controlled. See docs/php-parser-v1.md for
// the parser scope and
// docs/detection-tainted-php-path-traversal-v1.md for the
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
// `tainted-include`, `tainted-unserialize`,
// `tainted-php-command-execution`,
// `tainted-php-file-upload` and
// `tainted-php-sql-injection` — see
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
// Sinks (PHP, CWE-22 — Improper Limitation of a
// Pathname to a Restricted Directory ('Path Traversal')):
// `fopen`, `readfile`, `file_get_contents`,
// `file_put_contents`, `unlink` — the judged argument is
// positional argument 0 (the path), or the named keyword
// `filename:` when no positional argument 0 is given
// (every one of the five names its first parameter
// `filename` in PHP). Only argument 0 is judged: a
// tainted second argument is NOT flagged
// (`file_put_contents('data.txt', $_GET['d'])` writes
// attacker data to a fixed path — a different class —
// and `fopen('data.txt', $_GET['m'])` only chooses the
// mode). A bare sink name always resolves to the global
// sink (the PHP fallback for unqualified function names);
// `\fopen` is a sink; a qualified `Foo\fopen` is NOT a
// sink; a call reached through a `use function` alias
// (`use function fopen as fo;`) is a sink of kind
// `aliased-call`, reported with ANY argument. Function
// names resolve case-insensitively (PHP names are
// case-insensitive — `FOPEN($x, 'r')` is the same sink;
// the shared analyzer lowercases the resolved chain
// since round 133).
//
// `file_get_contents` is dual-role in the shared model:
// with the literal argument `'php://input'` it is a
// SOURCE (the analyzer's step 3 returns taint for it),
// and with any other argument it is a sink here. The
// sink predicate therefore returns null when the judged
// argument is the literal `'php://input'` — positional
// or named-keyword form — so the call is analyzed as a
// source instead of a sink. A direct call needs no
// special case (a literal judged value is clean, so the
// analyzer would not report it anyway), but an ALIASED
// call would be reported with ANY argument under the
// round-135 rule, so without the exclusion an aliased
// `fgc('php://input')` would be a false positive on a
// source call. The exclusion is what makes the
// dual-role call unambiguous; it is pinned by tests for
// both the direct and the aliased form, in both
// positional and named-keyword spelling. A tainted
// variable that merely happens to hold `'php://input'`
// at runtime is still flagged — the detector cannot
// prove the value — which is the conservative choice.
//
// Clean patterns (NOT findings): the scalar producers
// `intval` / `floatval` / `boolval` and the `(int)` /
// `(float)` / `(bool)` casts (the value becomes a number,
// which cannot be a path). `basename()` does NOT cleanse
// — it strips directory components, so `../` no longer
// escapes, but the filename itself stays fully
// attacker-chosen: the sink still opens whatever file
// the attacker names inside the joined directory, and
// the detector cannot prove that directory holds nothing
// sensitive — so a tainted basename is still flagged
// (a documented conservative over-report, not a silent
// miss). `realpath()` does NOT cleanse either — it
// canonicalizes the path but returns the
// attacker-influenced path unchanged in taint terms;
// only a prefix check on the canonicalized path makes
// the pattern safe, and that check is not modeled — so
// `readfile(realpath($_GET['f']))`, and a
// `realpath` + `strpos` prefix check, are still reported
// (documented false-positive classes). A `(string)` cast
// is NOT a sanitizer (the attacker string passes through
// unchanged). Allow-list guards DO apply to this
// detector: `in_array($x, $allowed, true)` — strict
// `true` REQUIRED — `array_key_exists($x, $allowed)` and
// `isset($allowed[$x])` in an `if` test guard the
// variable in the consequent branch (the shared
// analyzer's guard model, also used by the include and
// file-upload detectors).
//
// Out of scope (pinned by tests, not silently included):
// `copy()` / `rename()` (a different sink shape —
// moving a file without an upload check is the
// file-upload detector's documented out-of-scope, and
// the same split applies here), `file()` (reads a file
// into an array — a path sink of a different shape),
// directory-listing calls (`scandir` / `opendir` /
// `glob`), handle reads (`fread` / `fgets` — they take a
// handle, not a path), metadata calls (`filemtime` /
// `filesize` / `file_exists`), and variable function
// calls (`$f($x)`).
//
// One documented false-positive class (not a silent
// miss): an allow-list / prefix check in early-return
// form is still reported —
// `$p = $_GET['f']; if (!in_array($p, [...], true))
// { exit; } readfile($p);` — because the guard model
// only guards the consequent branch of an `if`, and the
// early-return shape is not modeled by the analyzer
// (only the consequent-branch shape is); the same holds
// for a `realpath` + `strpos` prefix check, whose test
// contributes no guard at all. See the detector doc.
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

const DETECTOR_NAME = 'tainted-php-path-traversal';

// The five path-traversal sinks. Every one names its
// first parameter `filename` in PHP, so the named-keyword
// fallback is `filename:` for all of them.
const SINKS = new Set([
  'fopen', 'readfile', 'file_get_contents', 'file_put_contents', 'unlink',
]);

// Is this judged argument the literal source form
// `file_get_contents('php://input')`? Mirrors the shared
// analyzer's source check (a Constant string with value
// 'php://input') for the positional form, and applies
// the same test to the named-keyword form, so the
// dual-role call is unambiguous in both spellings: it is
// a source, never a sink. A tainted variable, a
// concatenation, or an interpolated string is NOT this
// form — only the exact literal counts.
function isPhpInputLiteral(node) {
  return !!node
    && node.type === 'Constant'
    && node.kind === 'string'
    && node.value === 'php://input';
}

// The path-traversal sink predicate: a Call whose
// resolved chain is one of the five sinks. A bare sink
// name resolves to the global sink (the PHP fallback);
// `\fopen` is a sink (the leading backslash is stripped
// by resolveChain); a qualified `Foo\fopen` resolves to
// itself and is NOT a sink. The kind is 'aliased-call'
// when the call went through a `use function` binding
// whose local name differs from the sink name (`use
// function fopen as fo;` — `fo($x, 'r')`), and
// 'tainted-arg' otherwise. The judged argument is
// positional argument 0 (the path), or the named keyword
// `filename:` when no positional argument 0 is given.
// resolveChain lowercases the resolved chain (round
// 133), so an uppercase call (`FOPEN($x, 'r')`) matches
// the lowercase sink set.
//
// The one exception is the `file_get_contents` source
// form: a judged argument that is the literal
// `'php://input'` is NOT a sink at all (see the header
// note) — the predicate returns null so the analyzer's
// source step treats the call as a source. Without this,
// an aliased `fgc('php://input')` would be reported
// with ANY argument under the aliased-call rule.
function pathTraversalSink(node, state) {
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
    const kw = (node.keywords || []).find((k) => k.arg === 'filename');
    if (kw) judged = kw.value;
  }
  // The dual-role exclusion: `file_get_contents` with
  // the literal 'php://input' is a source, not a sink.
  if (resolved === 'file_get_contents' && isPhpInputLiteral(judged)) {
    return null;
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
  // the file-upload and SQL-injection detectors'
  // aliased sinks in round 135.)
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
// note in pathTraversalSink.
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

// Sanitizer calls: the result cannot be a path carrying
// attacker input. The scalar producers make the value a
// number, which cannot be a path. `basename()` is
// deliberately NOT here — it strips directory components
// but the filename itself stays attacker-chosen, so the
// sink still opens whatever file the attacker names
// inside the joined directory. `realpath()` is
// deliberately NOT here either — it canonicalizes the
// path but returns the attacker-influenced path; only a
// prefix check on its result makes the pattern safe, and
// that check is not modeled. Resolved through the `use
// function` bindings, so an alias cleanses too, and
// case-insensitively since round 133.
const SANITIZER_CALLS = new Set(['intval', 'floatval', 'boolval']);

// Sanitizer casts (lowercased): the value becomes a
// number. `(string)` is deliberately NOT here — the
// attacker string passes through unchanged.
const SANITIZER_CASTS = new Set([
  'int', 'integer', 'float', 'double', 'real',
  'bool', 'boolean',
]);

const PATH_TRAVERSAL_CONFIG = {
  checkSink: pathTraversalSink,
  sanitizerCalls: SANITIZER_CALLS,
  sanitizerCasts: SANITIZER_CASTS,
  useGuards: true,
  optionsGate: null,
};

const IMPACT = 'These calls open, read, write, or delete a file by path, so attacker-controlled input reaching them is path traversal: an attacker who controls the path can escape the intended directory (for example with ../ segments) and read sensitive files, overwrite application files, or delete files outside the intended location.';
const REMEDIATION = 'Never build a filesystem path from untrusted input: validate the requested name against a strict allow-list, join it to a fixed base directory and verify the canonicalized path stays inside that directory (realpath plus a prefix check), and prefer server-generated filenames over attacker-chosen ones.';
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
    title: `Path traversal: tainted data reaches ${sink}`,
    vulnerability_type: 'path traversal',
    description: `Tainted data reaches ${sink} (${label}), which opens, reads, writes, or deletes a file by path. An attacker who controls the path can escape the intended directory and read, overwrite, or delete files outside it.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-22',
    steps_to_reproduce: [
      'Run `sentinel detect --detector tainted-php-path-traversal --input <record.json>` over the record carrying the PHP source.',
      `Observe the finding for ${sink} at ${where}.`,
      'Verify out of band whether the path is really attacker-controlled and the file is really outside the intended directory, before reporting — the detector never executes the code, so exploitability is unproven.',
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

function analyzePhpPathTraversal(source) {
  return analyzePhp(source, PATH_TRAVERSAL_CONFIG);
}

// Same analysis, plus `parsedStatementCount`: the number
// of top-level statements in the parsed program (0 when
// the content holds no `<?` open tag).
function analyzePhpPathTraversalWithCount(source) {
  return analyzePhpWithCount(source, PATH_TRAVERSAL_CONFIG);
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
    const parsed = analyzePhpPathTraversalWithCount(record.content);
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
function taintedPhpPathTraversalDetector(input, defaults) {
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

module.exports = taintedPhpPathTraversalDetector;
module.exports.taintedPhpPathTraversalDetector = taintedPhpPathTraversalDetector;
module.exports.analyzePhpPathTraversal = analyzePhpPathTraversal;
module.exports.analyzePhpPathTraversalWithCount = analyzePhpPathTraversalWithCount;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
