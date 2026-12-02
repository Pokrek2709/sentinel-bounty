// Thirty-sixth REAL detector (Phase 5, round 135): tainted-php-sql-injection.
//
// The FIFTH PHP detector. It parses the `content` string
// of a local input record as PHP (hand-written stdlib-only
// subset parser, `src/detection/php-parser.js` — never a
// regex, never executed) and tracks taint to SQL query
// sinks (mysqli / PDO / generic `$db` method calls and
// the procedural `mysqli_*` / `mysql_*` functions —
// CWE-89, severity high), reporting a sink call only
// when its judged query string is tainted or the call is
// reached through a `use function` alias — never carrying
// a literal value or a source line into a finding; every
// finding is confidence `potential` because the detector
// cannot prove the call is reachable or
// attacker-controlled. See docs/php-parser-v1.md for the
// parser scope and
// docs/detection-tainted-php-sql-injection-v1.md for the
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
// `tainted-include`, `tainted-unserialize`, and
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
// Sinks (PHP, CWE-89 — Improper Neutralization of
// Special Elements used in an SQL Command), in two
// shapes:
//
// Method sinks — a Call whose func is an Attribute with
// isStatic false, whose receiver is a Variable whose
// name (lowercased, without `$`) is in RECEIVERS, or an
// Attribute whose attr (lowercased) is in RECEIVERS
// (so `$this->db->query(...)` resolves through the
// `->db` attribute), and whose method (lowercased) is in
// METHODS. The judged argument is positional argument 0
// (the query string). The sink name in the finding is
// `<receiver>.<method>`, lowercased (e.g. `pdo.query`,
// `mysqli.prepare`). The kind is always 'tainted-arg':
// a method cannot be reached through a `use function`
// alias. A static call (`DB::query(...)`) is NOT a sink.
// `prepare` IS a sink here: a tainted query string
// handed to `prepare` is SQL injection — placeholders
// only protect the parameters bound afterwards, not the
// query string itself. That differs from the JavaScript
// detector `tainted-sql` (round 103), which left
// `prepare` out as future work. `$stmt->execute(...)`
// is NOT a sink: its arguments are bound parameters,
// not SQL text.
//
// Procedural sinks — a Call whose func is a Name or
// QualifiedName resolving (via memberChain +
// resolveChain, as in the command-execution detector)
// to `mysqli_query` / `mysqli_multi_query` /
// `mysqli_prepare` / `mysqli_real_query` (judged
// argument 1 — argument 0 is the connection),
// `mysql_query` / `mysql_unbuffered_query` (judged
// argument 0), or `mysql_db_query` (judged argument 1).
// When the judged positional argument is absent, the
// named keyword `query:` is judged instead. A bare name
// always resolves to the global sink (the PHP fallback
// for unqualified function names); `\mysqli_query` is a
// sink; a qualified `Foo\mysqli_query` is NOT a sink; a
// call reached through a `use function` alias is a sink
// of kind `aliased-call`, reported with ANY argument.
// Function names resolve case-insensitively
// (`MYSQLI_QUERY($c, $x)` is the same sink; the shared
// analyzer lowercases the resolved chain since round
// 133). The sink name in the finding is the function
// name, lowercased (e.g. `mysqli_query`).
//
// Only the judged argument is judged: a parameterized
// query — a constant SQL string with placeholders plus a
// parameter array (`$db->query('SELECT ... WHERE id =
// ?', [$id])`) — is clean, because only argument 0 is
// judged and the SQL string itself is constant there.
// A tainted second argument (the parameter vector) is
// NOT flagged.
//
// Clean patterns (NOT findings): the scalar producers
// `intval` / `floatval` / `boolval`, and the `(int)` /
// `(float)` / `(bool)` casts (the value becomes a
// number, which cannot be SQL text). `mysqli_real_escape_string`
// / `PDO::quote` / `addslashes` do NOT cleanse —
// escaping is context- and charset-dependent, and the
// safe pattern is a parameterized query, not an escaped
// string — so a call on an escaped value is still
// reported (a documented false-positive class, not a
// silent miss). A `(string)` cast is NOT a sanitizer
// (the attacker string passes through unchanged).
// Allow-list guards DO apply to this detector (the
// shared analyzer's guard model, as in the include
// detector): `in_array($x, $allowed, true)` — strict
// `true` REQUIRED — `array_key_exists($x, $allowed)`
// and `isset($allowed[$x])` in an `if` test guard the
// variable in the consequent branch, which covers a
// table/column identifier interpolated into a query
// string after an allow-list check. A non-strict
// `in_array` does NOT guard.
//
// Out of scope (pinned by tests, not silently included):
// `$stmt->execute()` (bound parameters), static
// `DB::query()`, variable function calls (`$f($x)`),
// and ORM / query-builder calls other than the listed
// receiver names.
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

const DETECTOR_NAME = 'tainted-php-sql-injection';

// Receiver names (lowercased, without `$`) whose
// query methods are sinks: the common database-handle
// variable names. A receiver outside this set
// (`$cache->query(...)`, `$search->query(...)`) is NOT
// a sink — the name is too generic to claim SQL.
const RECEIVERS = new Set([
  'mysqli', 'db', 'pdo', 'conn', 'connection', 'link', 'dbh', 'database',
]);

// Method names (lowercased) that are sinks on a listed
// receiver. `execute` is deliberately NOT here: on a
// statement object it takes bound parameters, not SQL
// text.
const METHODS = new Set([
  'query', 'exec', 'multi_query', 'real_query', 'prepare',
]);

// Procedural sinks: function name (lowercased) ->
// judged positional argument index. `mysqli_*` and
// `mysql_db_query` take the connection first (index 1);
// `mysql_query` / `mysql_unbuffered_query` take the
// query first (index 0).
const PROCEDURAL_SINKS = new Map([
  ['mysqli_query', 1],
  ['mysqli_multi_query', 1],
  ['mysqli_prepare', 1],
  ['mysqli_real_query', 1],
  ['mysql_query', 0],
  ['mysql_unbuffered_query', 0],
  ['mysql_db_query', 1],
]);

// The SQL-injection sink predicate: a method call on a
// listed receiver, or a procedural function call
// resolving to a listed sink. The kind is 'aliased-call'
// when a procedural call went through a `use function`
// binding whose local name differs from the sink name
// (`use function mysqli_query as mq;` — `mq($c, $x)`),
// and 'tainted-arg' otherwise (method calls are always
// 'tainted-arg' — a method cannot be aliased via `use
// function`). The judged argument is positional
// argument 0 for methods; for procedural sinks the
// mapped index, or the named keyword `query:` when no
// positional argument is given at that index.
function sqlInjectionSink(node, state) {
  if (node.type !== 'Call') return null;

  // Method sinks: `$pdo->query(...)`,
  // `$this->db->query(...)`. A static call
  // (`DB::query(...)`) has isStatic true and is NOT a
  // sink.
  if (node.func.type === 'Attribute' && !node.func.isStatic) {
    const method = String(node.func.attr).toLowerCase();
    if (!METHODS.has(method)) return null;
    let receiver = null;
    if (node.func.value.type === 'Variable') {
      receiver = String(node.func.value.name).toLowerCase();
    } else if (node.func.value.type === 'Attribute') {
      receiver = String(node.func.value.attr).toLowerCase();
    } else {
      return null;
    }
    if (!RECEIVERS.has(receiver)) return null;
    let judged = null;
    if (node.args.length > 0) {
      const first = node.args[0];
      judged = first.type === 'Spread' ? first.value : first;
    }
    return {
      sink: `${receiver}.${method}`,
      kind: 'tainted-arg',
      judged,
      line: node.line,
      column: node.column,
    };
  }

  // Procedural sinks: `mysqli_query(...)`,
  // `mysql_query(...)`, ... A bare name resolves to the
  // global sink (the PHP fallback); `\mysqli_query` is a
  // sink (the leading backslash is stripped by
  // resolveChain); a qualified `Foo\mysqli_query`
  // resolves to itself and is NOT a sink. resolveChain
  // lowercases the resolved chain (round 133), so an
  // uppercase call (`MYSQLI_QUERY($c, $x)`) matches the
  // lowercase sink set.
  if (node.func.type !== 'Name' && node.func.type !== 'QualifiedName') return null;
  const chain = memberChain(node.func);
  const resolved = resolveChain(chain, state.bindings);
  if (!PROCEDURAL_SINKS.has(resolved)) return null;
  let kind = 'tainted-arg';
  if (node.func.type === 'Name') {
    const called = node.func.id;
    const first = called.split('\\')[0];
    const bound = state.bindings.get(first.toLowerCase());
    if (bound !== undefined
      && bound.toLowerCase() !== called.toLowerCase()) kind = 'aliased-call';
  }
  const judgedIndex = PROCEDURAL_SINKS.get(resolved);
  let judged = null;
  if (node.args.length > judgedIndex) {
    const arg = node.args[judgedIndex];
    judged = arg.type === 'Spread' ? arg.value : arg;
  } else {
    const kw = (node.keywords || []).find((k) => k.arg === 'query');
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
  // still behave as for a direct call.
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
// note in sqlInjectionSink.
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

// Sanitizer calls: the result cannot be SQL text — the
// value becomes a number. `mysqli_real_escape_string` /
// `PDO::quote` / `addslashes` are deliberately NOT here:
// escaping is context- and charset-dependent, and the
// safe pattern is a parameterized query, not an escaped
// string. Resolved through the `use function` bindings,
// so an alias cleanses too, and case-insensitively
// since round 133.
const SANITIZER_CALLS = new Set([
  'intval', 'floatval', 'boolval',
]);

// Sanitizer casts (lowercased): the value becomes a
// number. `(string)` is deliberately NOT here — the
// attacker string passes through unchanged.
const SANITIZER_CASTS = new Set([
  'int', 'integer', 'float', 'double', 'real',
  'bool', 'boolean',
]);

const SQL_INJECTION_CONFIG = {
  checkSink: sqlInjectionSink,
  sanitizerCalls: SANITIZER_CALLS,
  sanitizerCasts: SANITIZER_CASTS,
  useGuards: true,
  optionsGate: null,
};

const IMPACT = 'These calls hand a SQL string to a database, so attacker-controlled input reaching them is SQL injection: data exfiltration, modification, or deletion beyond what the application intends.';
const REMEDIATION = 'Use parameterized queries (placeholders with a bound parameter array) and never interpolate untrusted input into the SQL string; validate identifiers (table/column names) against an allow-list when they must be dynamic.';
const PHP_LANGUAGES = new Set(['php']);

// --- findings ------------------------------------------------------------

function makeFinding(raw) {
  const { sink, kind, line, column, chain, functionName } = raw;
  const where = `line ${line}, column ${column}`;
  const chainText = chain && chain.length > 0 ? chain.join(' -> ') : 'an alias binding';
  const notes = `${sink}() call at ${where} in function ${functionName}; taint flows via ${chainText}`;
  const finding = {
    finding_id: findingIdFor(DETECTOR_NAME, sink, line, column, kind),
    title: `SQL injection: tainted data reaches ${sink}`,
    vulnerability_type: 'sql injection',
    description: `Tainted data reaches ${sink} (${sink}() call), which hands the value to a database as a SQL query string. An attacker who controls the input can inject SQL and read, modify, or delete data beyond what the application intends.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'high',
    cwe_id: 'CWE-89',
    steps_to_reproduce: [
      'Run `sentinel detect --detector tainted-php-sql-injection --input <record.json>` over the record carrying the PHP source.',
      `Observe the finding for ${sink} at ${where}.`,
      'Verify out of band whether the input is really attacker-controlled and the query is really executed against the database, before reporting — the detector never executes the code, so exploitability is unproven.',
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

function analyzePhpSqlInjection(source) {
  return analyzePhp(source, SQL_INJECTION_CONFIG);
}

// Same analysis, plus `parsedStatementCount`: the number
// of top-level statements in the parsed program (0 when
// the content holds no `<?` open tag).
function analyzePhpSqlInjectionWithCount(source) {
  return analyzePhpWithCount(source, SQL_INJECTION_CONFIG);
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
    const parsed = analyzePhpSqlInjectionWithCount(record.content);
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
function taintedPhpSqlInjectionDetector(input, defaults) {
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

module.exports = taintedPhpSqlInjectionDetector;
module.exports.taintedPhpSqlInjectionDetector = taintedPhpSqlInjectionDetector;
module.exports.analyzePhpSqlInjection = analyzePhpSqlInjection;
module.exports.analyzePhpSqlInjectionWithCount = analyzePhpSqlInjectionWithCount;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
