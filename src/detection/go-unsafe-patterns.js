// First Go detector (round 364): go-unsafe-patterns.
// Field recall measured r370 on 14 real advisory excerpts
// (corpus/go-field, 2 per pattern): baseline 6/14 for this
// detector's patterns within 6/18 overall, 10/14 after
// in-pattern fixes (GORM Where/Raw SQL sink, web.Params/gin
// taint sources, WriteString hand-built HTML + escape
// suppression, InsecureSkipVerify assignment form), patched
// FP 0/8 for these patterns; SSRF 0/2 (URL taint crosses
// functions in both cases) stays the named field gap.
// Round 373 adds one-hop cross-function SSRF taint (below):
// the r370 excerpts alone still carry no caller/source, so
// excerpt-level SSRF field recall stays 0/2 honestly; the
// same helper shape with a request-tainted caller in the
// same file now hits (tests/go-ssrf-xfunc.test.js).
// Round 431 adds the same one-hop helper-parameter flow for
// go-sql-format (a caller passing a formatted/tainted query
// into a helper whose parameter reaches the SQL sink, plus
// strings.Builder dynamic writes feeding .String()), which
// closes the SiYuan r370 excerpt; SSRF/path excerpts without
// caller/source stay structural misses.
//
// Why it exists, measured: the r359 curriculum left the `go`
// surface class unmeasured (no Go detector, fixture, or corpus
// label), and the Mattermost sweeps (r337: 13,535 invocations,
// 1,404 raw findings, all FP; r360 pin 681411d0) ran only five
// generic text detectors over 2,707 Go files. On the r364
// labeled Go corpus (corpus/go/, 14 positive + 14 negative
// synthetic fixtures in canonical gosec-style shapes) those
// five generic detectors catch 0/14 positives, and the JS
// tainted-* detectors error on every Go file (Acorn parse
// failure). This detector is the minimal Go-specific layer
// the fixtures prove necessary — no more.
//
// Patterns (regex + a small intra-file taint pass, no Go
// toolchain/parser; comments are blanked first, strings kept):
//   go-sql-format        db.Query/Exec/... whose query argument
//                        is fmt.Sprintf/concatenation with a
//                        variable, or a variable built that way
//                        (CWE-89, high)
//   go-command-exec      exec.Command/CommandContext with a
//                        dynamic program name, or a shell
//                        (sh/bash/cmd -c) with a dynamic command
//                        string (CWE-78, high). A constant program
//                        with separate variable arguments does
//                        NOT match (argument injection is a
//                        declared unmeasured limit).
//   go-path-traversal    os.ReadFile/Open/Create/WriteFile,
//                        http.ServeFile with a request-tainted
//                        path (CWE-22, high); suppressed when the
//                        file shows a Clean + HasPrefix/Rel
//                        containment guard (file-level, honest
//                        approximation)
//   go-ssrf              http.Get/Post/Head/PostForm,
//                        client.Get/Post/Head/PostForm,
//                        http.NewRequest(+WithContext), or
//                        client.Do(req) with a request-tainted
//                        URL (CWE-918, high). One-hop
//                        cross-function taint (r373): a
//                        request-tainted caller argument
//                        flowing into a helper parameter that
//                        reaches the sink, a helper returning
//                        a request-tainted value, and a helper
//                        returning a value derived from its
//                        parameter called with a tainted
//                        argument. A host-allowlist /
//                        url.Parse+host-validation /
//                        validateURL-style sanitizer in the
//                        helper or the caller breaks taint;
//                        a constant or config caller argument
//                        does not taint a helper parameter.
//   go-xss-template      template.HTML(non-literal) or
//                        fmt.Fprintf(w, "<...>"+tainted)
//                        (CWE-79, high)
//   go-insecure-tls      InsecureSkipVerify: true (CWE-295, high)
//   go-weak-rand         math/rand (or /v2) feeding a
//                        security-named value (token/session/
//                        password/secret/otp/nonce/key/code) or
//                        rand.Seed(time...) (CWE-338, medium).
//                        math/rand for jitter/shuffle does not
//                        match; crypto/rand never matches.
//
// Taint sources: FormValue/PostFormValue/FormFile, Form.Get,
// URL.Query/Path, RequestURI, Header.Get, mux.Vars, PathValue,
// os.Args, io.ReadAll(r.Body), json decode of r.Body, and
// gin/echo-style c.Query/PostForm/GetHeader, web.Params.
// Taint propagates through assignments, fmt.Sprintf,
// concatenation, and filepath.Join within the one supplied
// text (fixpoint over assignments), and — for SSRF only —
// across ONE function hop in the same file via the summaries
// above. It does NOT cross two hops (handler -> helper ->
// helper sink is unproven by design), struct fields, channels
// or goroutine arguments beyond a direct call expression,
// reflection/interface dispatch (a call is matched by bare
// function/method name only, so same-named methods can
// collide), or files — a parameter with no request-tainted
// caller in the supplied text is NOT tainted (broadening to
// every http.Get(variable) was rejected at r370: it flags
// legitimate config-driven fetches). A match proves the sink shape is
// present in operator-supplied local text; reachability and
// exploitability stay unproven, so confidence is `potential`.
// Test files (_test.go) are scanned like any other text; the
// operator triages fixture noise, as with the Rust detectors.
//
// Safety properties (tested):
// - Evidence carries only the sink call with string literals
//   blanked to "...", truncated; never a whole source line.
// - finding_id is deterministic per (pattern, line, column,
//   match), same discipline as insecure-transport.
// - At most MAX_FINDINGS_PER_RECORD (100); drops are recorded
//   in `errors`, never silent. Content over MAX_CONTENT_CHARS
//   (1,000,000) is skipped. Bad records count in `skipped`.
// - Language gate (go-language-gate.js): non-Go language or a
//   non-.go filename refuses with `language-mismatch`.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const crypto = require('node:crypto');
const { normalizeRawFinding } = require('./normalized-record');
const { checkGoLanguageGate } = require('./go-language-gate');

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;
const DETECTOR_NAME = 'go-unsafe-patterns';

const PATTERN_META = {
  'go-sql-format': {
    label: 'SQL query built by string formatting/concatenation',
    vulnerability_type: 'sql injection', severity: 'high', cwe_id: 'CWE-89',
    impact: 'A query assembled with fmt.Sprintf or concatenation lets attacker-controlled text change the SQL structure; bound parameters ($1/?) cannot.',
    remediation: 'Use a constant query string with bound parameters; validate any dynamic identifier (table/column) against an allowlist.',
  },
  'go-command-exec': {
    label: 'OS command with dynamic program or shell string',
    vulnerability_type: 'os command injection', severity: 'high', cwe_id: 'CWE-78',
    impact: 'A dynamic program name or a shell -c string built from input lets an attacker run arbitrary commands with the process privileges.',
    remediation: 'Call a constant program with separate arguments (no shell), and allowlist any value that selects the program.',
  },
  'go-path-traversal': {
    label: 'file path from request input without containment guard',
    vulnerability_type: 'path traversal', severity: 'high', cwe_id: 'CWE-22',
    impact: 'A request-controlled path joined to a base directory can escape it with ../ and read or write arbitrary files.',
    remediation: 'Clean the joined path and verify containment under the base directory (HasPrefix/Rel), or serve by opaque ID.',
  },
  'go-ssrf': {
    label: 'outbound HTTP request to a request-controlled URL',
    vulnerability_type: 'server-side request forgery', severity: 'high', cwe_id: 'CWE-918',
    impact: 'A server fetching an attacker-chosen URL can reach internal services and cloud metadata endpoints.',
    remediation: 'Allowlist scheme and host before fetching; resolve and reject private/reserved addresses.',
  },
  'go-xss-template': {
    label: 'unescaped HTML built from dynamic input',
    vulnerability_type: 'cross-site scripting', severity: 'high', cwe_id: 'CWE-79',
    impact: 'template.HTML or hand-built HTML markup bypasses html/template escaping, so input markup executes in the victim browser.',
    remediation: 'Pass data through html/template contextual escaping; reserve template.HTML for constant, trusted markup.',
  },
  'go-insecure-tls': {
    label: 'TLS certificate verification disabled (InsecureSkipVerify)',
    vulnerability_type: 'improper certificate validation', severity: 'high', cwe_id: 'CWE-295',
    impact: 'With verification off the client accepts any certificate, so a network attacker can intercept the connection.',
    remediation: 'Remove InsecureSkipVerify; add a private CA to RootCAs instead of disabling verification.',
  },
  'go-weak-rand': {
    label: 'math/rand used for a security value',
    vulnerability_type: 'use of insufficiently random values', severity: 'medium', cwe_id: 'CWE-338',
    impact: 'math/rand output is predictable from observed values or a time seed, so tokens/codes built from it can be guessed.',
    remediation: 'Generate tokens, codes, and keys with crypto/rand.',
  },
};

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

// Blank // and /* */ comments (preserving length, lines, and
// columns) while respecting string/rune literals, so a comment
// naming a pattern never matches and positions stay true.
function blankComments(text) {
  const out = text.split('');
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    const next = text[i + 1] || '';
    if (c === '"' || c === '`' || c === "'") {
      const quote = c;
      i += 1;
      while (i < text.length && text[i] !== quote) {
        if (quote !== '`' && text[i] === '\\') i += 1;
        i += 1;
      }
      i += 1;
    } else if (c === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') { out[i] = ' '; i += 1; }
    } else if (c === '/' && next === '*') {
      out[i] = ' '; out[i + 1] = ' '; i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] !== '\n') out[i] = ' ';
        i += 1;
      }
      if (i < text.length) { out[i] = ' '; out[i + 1] = ' '; i += 2; }
    } else {
      i += 1;
    }
  }
  return out.join('');
}

const TAINT_SOURCE = /(?:\.FormValue\s*\(|\.PostFormValue\s*\(|\.FormFile\s*\(|\.(?:Form|PostForm)\.Get\s*\(|\.URL\.Query\s*\(|\.URL\.Path\b|\.RequestURI\b|\.Header\.Get\s*\(|mux\.Vars\s*\(|\.PathValue\s*\(|os\.Args\b|web\.Params\s*\(|\.Param\s*\(|(?:c|ctx|context)\.(?:Query|PostForm|GetHeader)\s*\(|(?:io|ioutil)\.ReadAll\s*\(\s*(?:r|req|request)\.Body\b)/;
// Sanitizer call shape: validateURL / sanitizeHost /
// isAllowedHost / checkRedirect-style guard helpers. An
// assignment from such a call, or a variable passed to one
// as a guard in the same function, is treated as clean.
const SANITIZER_CALL = /\b\w*(?:[Vv]alidate|[Ss]anitize|[Aa]llowed|[Cc]heck|[Vv]erify)(?:URL|Url|Host|Redirect|Target)\w*\s*\(/;
const IDENT = /[A-Za-z_][A-Za-z0-9_]*/g;

function identifiersIn(expr) {
  // Identifiers outside string literals.
  const noStrings = expr.replace(/"(?:\\.|[^"\\])*"|`[^`]*`/g, '""');
  return noStrings.match(IDENT) || [];
}

function referencesAny(expr, names) {
  if (names.size === 0) return false;
  return identifiersIn(expr).some((id) => names.has(id));
}

// Assignments `name := expr` / `name = expr` / `var name = expr`
// with the RHS bounded by the next newline at paren depth 0 or a
// semicolon — enough for the fixture shapes and common Go style.
function assignmentsIn(text) {
  const result = [];
  const re = /(?:^|[\n;{}])\s*(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*(?::=|=(?!=))\s*/g;
  let match;
  while ((match = re.exec(text)) !== null) {
    const start = re.lastIndex;
    let depth = 0;
    let end = start;
    while (end < text.length) {
      const c = text[end];
      if (c === '(' || c === '[' || c === '{') depth += 1;
      else if (c === ')' || c === ']' || c === '}') { if (depth === 0) break; depth -= 1; }
      else if ((c === '\n' || c === ';') && depth === 0) break;
      end += 1;
    }
    const names = match[1].split(',').map((n) => n.trim());
    for (const name of names) {
      result.push({
        name, expr: text.slice(start, end), index: match.index,
        arity: names.length,
      });
    }
  }
  return result;
}

// A formatting expression: fmt.Sprintf(...) or a concatenation
// involving at least one identifier (constant-only concat is
// not dynamic).
function isFormatExpr(expr) {
  if (/fmt\.Sprintf\s*\(/.test(expr) && identifiersIn(expr).length > 1) return true;
  if (expr.includes('+') && /"[^"]*"\s*\+|\+\s*"/.test(expr)
      && identifiersIn(expr).length > 0) return true;
  return false;
}

// Function body spans (balanced braces from each `func`), so a
// variable name tainted/formatted in one function does not
// incriminate a same-named variable in another — the dominant
// FP class on the r364 Mattermost sweep (sqlstore `query`
// built by a parameterized builder in one function, formatted
// in another). File-level assignments apply everywhere.
const TYPE_KEYWORDS = new Set(['string', 'int', 'int64', 'int32', 'uint', 'uint64',
  'bool', 'error', 'byte', 'rune', 'float64', 'float32', 'any', 'interface']);

function paramNames(text, openIndex) {
  const parsed = callArgs(text, openIndex);
  if (!parsed) return [];
  const names = [];
  for (const segment of parsed.args) {
    const seg = segment.trim();
    const named = seg.match(/^([A-Za-z_][A-Za-z0-9_]*)\s+\S/);
    if (named && !TYPE_KEYWORDS.has(named[1])) { names.push(named[1]); continue; }
    // `a, b string` splits into `a` + `b string`; a bare
    // non-type identifier segment is a grouped name.
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(seg) && !TYPE_KEYWORDS.has(seg)) {
      names.push(seg);
    }
  }
  return names;
}

function functionSpans(text) {
  const spans = [];
  const re = /\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
  let match;
  while ((match = re.exec(text)) !== null) {
    const brace = text.indexOf('{', match.index);
    if (brace === -1) continue;
    let depth = 0;
    for (let i = brace; i < text.length; i += 1) {
      if (text[i] === '{') depth += 1;
      else if (text[i] === '}') {
        depth -= 1;
        if (depth === 0) {
          spans.push({
            start: brace, end: i, name: match[1],
            declIndex: match.index,
            params: paramNames(text, match.index + match[0].length - 1),
          });
          break;
        }
      }
    }
  }
  return spans;
}

// Variables proven clean in one function span by a host
// check: `parsed, _ := url.Parse(raw)` plus a check on
// parsed.Host (allowlist map, slices.Contains, HasSuffix,
// ==/!=, switch) sanitizes both parsed and raw; a variable
// passed to a validateURL-style guard is sanitized too.
function sanitizedVars(text, span, assigns) {
  const clean = new Set();
  if (!span) return clean;
  const body = text.slice(span.start, span.end + 1);
  for (const { name, expr, index } of assigns) {
    if (index < span.start || index > span.end) continue;
    if (!/\burl\.Parse(?:RequestURI)?\s*\(/.test(expr)) continue;
    const hostChecked = new RegExp(`\\b${name}\\.Host\\b`).test(body)
      && /(?:allowed|allowlist|Contains|HasSuffix|HasPrefix|==|!=|switch)/i.test(body);
    if (!hostChecked) continue;
    clean.add(name);
    for (const id of identifiersIn(expr)) {
      if (!['url', 'Parse', 'ParseRequestURI'].includes(id)) clean.add(id);
    }
  }
  for (const match of body.matchAll(new RegExp(SANITIZER_CALL.source, 'g'))) {
    const open = span.start + match.index + match[0].length - 1;
    const parsed = callArgs(text, open);
    if (!parsed) continue;
    for (const arg of parsed.args) {
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(arg.trim())) clean.add(arg.trim());
    }
  }
  return clean;
}

// Does expr call a one-hop return helper in a tainted way?
// summaries: { sourceReturn: Set<name>,
//              paramReturn: Map<name, paramIndex[]> }
function returnHelperTaint(expr, tainted, summaries) {
  if (!summaries) return false;
  for (const match of expr.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) {
    const name = match[1];
    if (summaries.sourceReturn.has(name)) return true;
    const indexes = summaries.paramReturn.get(name);
    if (!indexes) continue;
    const parsed = callArgs(expr, match.index + match[0].length - 1);
    if (!parsed) continue;
    for (const idx of indexes) {
      const arg = parsed.args[idx];
      if (arg !== undefined
          && (TAINT_SOURCE.test(arg) || referencesAny(arg, tainted))) return true;
    }
  }
  return false;
}

function computeTaint(text, span, opts = {}) {
  const spans = opts.spans || functionSpans(text);
  const allAssigns = opts.assigns || assignmentsIn(text);
  const assigns = allAssigns.filter(({ index }) => {
    if (!span) return true;
    if (index >= span.start && index <= span.end) return true;
    // File-level assignment: outside every function span.
    return !spans.some((sp) => index >= sp.start && index <= sp.end);
  });
  const clean = sanitizedVars(text, span, allAssigns);
  const tainted = new Set();
  for (const seed of opts.seed || []) {
    if (!clean.has(seed)) tainted.add(seed);
  }
  // json.NewDecoder(r.Body).Decode(&payload) taints payload.
  if (span) {
    const body = text.slice(span.start, span.end + 1);
    if (/NewDecoder\s*\(\s*(?:r|req|request)\.Body\b/.test(body)) {
      for (const m of body.matchAll(/\.Decode\s*\(\s*&([A-Za-z_][A-Za-z0-9_]*)/g)) {
        if (!clean.has(m[1])) tainted.add(m[1]);
      }
    }
  }
  const formatted = new Set();
  const builder = new Set();
  for (let pass = 0; pass < 6; pass += 1) {
    let changed = false;
    for (const { name, expr, arity } of assigns) {
      if (!tainted.has(name) && !clean.has(name)
          && !SANITIZER_CALL.test(expr)
          && (TAINT_SOURCE.test(expr)
            || (arity === 1 && referencesAny(expr, tainted))
            || returnHelperTaint(expr, tainted, opts.summaries))) {
        tainted.add(name); changed = true;
      }
      // A query from a parameterized builder (.ToSql()) is not a
      // formatted query even when a Sprintf picks a column name
      // inside the builder chain.
      if (!builder.has(name) && /\.ToSql\s*\(/.test(expr)) {
        builder.add(name); changed = true;
      }
      if (!formatted.has(name) && !builder.has(name) && isFormatExpr(expr)) {
        formatted.add(name); changed = true;
      }
    }
    if (!changed) break;
  }
  for (const name of builder) formatted.delete(name);
  return { tainted, formatted, builder, clean };
}

// Balanced-paren argument list starting at the '(' index.
// Returns { args: [expr...], end } or null when unbalanced.
function callArgs(text, openIndex) {
  let depth = 0;
  const args = [];
  let current = '';
  for (let i = openIndex; i < text.length; i += 1) {
    const c = text[i];
    if (c === '"' || c === '`') {
      const quote = c;
      current += c; i += 1;
      while (i < text.length && text[i] !== quote) {
        if (quote !== '`' && text[i] === '\\') { current += text[i]; i += 1; }
        if (i < text.length) { current += text[i]; i += 1; }
      }
      if (i < text.length) current += text[i];
      continue;
    }
    if (c === '(' || c === '[' || c === '{') {
      depth += 1;
      if (depth > 1) current += c;
      continue;
    }
    if (c === ')' || c === ']' || c === '}') {
      depth -= 1;
      if (depth === 0) {
        if (current.trim() !== '' || args.length > 0) args.push(current.trim());
        return { args, end: i };
      }
      current += c;
      continue;
    }
    if (c === ',' && depth === 1) { args.push(current.trim()); current = ''; continue; }
    current += c;
  }
  return null;
}

function isStringLiteral(expr) {
  return /^\s*"(?:\\.|[^"\\])*"\s*$/.test(expr) || /^\s*`[^`]*`\s*$/.test(expr);
}

function isDynamicExpr(expr, taint) {
  if (isStringLiteral(expr)) return false;
  if (TAINT_SOURCE.test(expr)) return true;
  if (referencesAny(expr, taint.tainted)) return true;
  if (isFormatExpr(expr)) return true;
  return false;
}

// SSRF taint test for one expression in one function:
// request source, tainted variable, or one-hop return
// helper; a sanitizer call or a bare literal is clean.
function isTaintedExpr(expr, taint, summaries) {
  if (expr === undefined || isStringLiteral(expr)) return false;
  if (SANITIZER_CALL.test(expr)) return false;
  if (TAINT_SOURCE.test(expr)) return true;
  if (referencesAny(expr, taint.tainted)) return true;
  return returnHelperTaint(expr, taint.tainted, summaries);
}

function lineColumn(text, index) {
  const before = text.slice(0, index);
  const line = before.split('\n').length;
  const column = index - before.lastIndexOf('\n');
  return { line, column };
}

function evidenceText(snippet) {
  const blanked = snippet
    .replace(/"(?:\\.|[^"\\])*"/g, '"..."')
    .replace(/`[^`]*`/g, '`...`')
    .replace(/\s+/g, ' ')
    .trim();
  return blanked.length > 90 ? `${blanked.slice(0, 87)}...` : blanked;
}

function findingIdFor(patternId, line, column, match) {
  const digest = crypto.createHash('sha256')
    .update(`${DETECTOR_NAME}:${patternId}:${line}:${column}:${match}`, 'utf8')
    .digest('hex');
  return `${DETECTOR_NAME}-${digest.slice(0, 16)}`;
}

const SQL_SINKS = /\b(?:Query|QueryContext|QueryRow|QueryRowContext|Exec|ExecContext|Prepare|PrepareContext|Where|Raw)\s*\(/g;
const PATH_SINKS = /\b(?:os\.ReadFile|os\.Open|os\.OpenFile|os\.Create|os\.WriteFile|os\.Remove|ioutil\.ReadFile|ioutil\.WriteFile)\s*\(/g;
const SSRF_SINKS = /\bhttp\.(?:Get|Post|Head|PostForm)\s*\(/g;
const CLIENT_SINKS = /\b(?:client|httpClient)\.(?:Get|Post|Head|PostForm)\s*\(/g;
const DO_SINKS = /\.Do\s*\(/g;
const NEW_REQUEST = /\bhttp\.NewRequest(?:WithContext)?\s*\(/g;
const EXEC_SINKS = /\bexec\.(Command|CommandContext)\s*\(/g;
const SECURITY_NAME = /(token|session|password|passwd|secret|otp|nonce|api[_-]?key|auth[_-]?code|verification[_-]?code)/i;

function scanRecord(record, tool) {
  if (!isNonEmptyString(record.content)) {
    throw new Error(`${DETECTOR_NAME}: record has no non-empty string "content" to scan.`);
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`${DETECTOR_NAME}: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.source !== undefined && record.source !== null && !isNonEmptyString(record.source)) {
    throw new Error(`${DETECTOR_NAME}: "source" must be a non-empty string when present.`);
  }
  checkGoLanguageGate(record, DETECTOR_NAME);
  const source = isNonEmptyString(record.source) ? record.source : null;
  const text = blankComments(record.content);
  const spans = functionSpans(text);
  const allAssigns = assignmentsIn(text);
  // One-hop return summaries (r373): helpers returning a
  // request-tainted value, and helpers returning a value
  // derived from a parameter. A return of an SSRF sink call
  // itself is not a URL return. Sanitized returns stay out
  // because sanitizedVars removes them from taint.
  const summaries = { sourceReturn: new Set(), paramReturn: new Map() };
  for (const span of spans) {
    const body = text.slice(span.start, span.end + 1);
    const returns = [...body.matchAll(/\breturn\s+([^\n;]+)/g)]
      .map((m) => m[1])
      .filter((expr) => !/\bhttp\.(?:Get|Post|Head|PostForm|NewRequest)/.test(expr)
        && !SANITIZER_CALL.test(expr));
    if (returns.length === 0) continue;
    const clean = sanitizedVars(text, span, allAssigns);
    const local = allAssigns.filter(
      ({ index }) => index >= span.start && index <= span.end);
    const derivedFrom = (seeds) => {
      const derived = new Set([...seeds].filter((n) => !clean.has(n)));
      for (let pass = 0; pass < 6; pass += 1) {
        let changed = false;
        for (const { name, expr, arity } of local) {
          if (!derived.has(name) && !clean.has(name) && arity === 1
              && !SANITIZER_CALL.test(expr)
              && referencesAny(expr, derived)) {
            derived.add(name); changed = true;
          }
        }
        if (!changed) break;
      }
      return derived;
    };
    const sourceSeeds = new Set();
    for (const { name, expr } of local) {
      if (TAINT_SOURCE.test(expr)) sourceSeeds.add(name);
    }
    if (/NewDecoder\s*\(\s*(?:r|req|request)\.Body\b/.test(body)) {
      for (const m of body.matchAll(/\.Decode\s*\(\s*&([A-Za-z_][A-Za-z0-9_]*)/g)) {
        sourceSeeds.add(m[1]);
      }
    }
    const sourceDerived = derivedFrom(sourceSeeds);
    if (returns.some((expr) => TAINT_SOURCE.test(expr)
        || referencesAny(expr, sourceDerived))) {
      summaries.sourceReturn.add(span.name);
    }
    span.params.forEach((param, idx) => {
      if (clean.has(param)) return;
      const derived = derivedFrom([param]);
      if (returns.some((expr) => referencesAny(expr, derived))) {
        if (!summaries.paramReturn.has(span.name)) {
          summaries.paramReturn.set(span.name, []);
        }
        summaries.paramReturn.get(span.name).push(idx);
      }
    });
  }
  const taintCache = new Map();
  const taintAt = (index) => {
    const span = spans.find((sp) => index >= sp.start && index <= sp.end) || null;
    const key = span ? span.start : -1;
    if (!taintCache.has(key)) {
      taintCache.set(key, computeTaint(text, span,
        { spans, assigns: allAssigns, summaries }));
    }
    return taintCache.get(key);
  };
  const taint = taintAt(0);

  // filepath.IsLocal (Go 1.20+) is the Hugo r370 fix shape:
  // a local-path check anywhere in the file suppresses the
  // path pattern, same file-level approximation as Clean+Rel.
  const hasPathGuard = (/(?:filepath|path)\.Clean\s*\(/.test(text)
    && /(?:strings\.HasPrefix\s*\(|filepath\.Rel\s*\()/.test(text))
    || /filepath\.IsLocal\s*\(/.test(text);
  const importsMathRand = /"math\/rand(?:\/v2)?"/.test(text);

  const hits = []; // { pattern, index, snippet }
  const addHit = (pattern, index, snippet) => hits.push({ pattern, index, snippet });

  // go-sql-format: query argument (first, or second for *Context)
  // is a format expression, a formatted variable, or tainted.
  for (const match of text.matchAll(SQL_SINKS)) {
    const open = match.index + match[0].length - 1;
    const parsed = callArgs(text, open);
    if (!parsed || parsed.args.length === 0) continue;
    const isContext = /Context/.test(match[0]);
    const queryArg = parsed.args[isContext ? 1 : 0];
    if (queryArg === undefined) continue;
    const local = taintAt(match.index);
    const concatOfBuilderOnly = queryArg.includes('+')
      && identifiersIn(queryArg).every((id) => local.builder.has(id));
    if (!concatOfBuilderOnly && (isFormatExpr(queryArg)
        || referencesAny(queryArg, local.formatted)
        || referencesAny(queryArg, local.tainted) || TAINT_SOURCE.test(queryArg))) {
      addHit('go-sql-format', match.index, text.slice(match.index, parsed.end + 1));
    }
  }

  // go-sql-format one-hop helper flow (r431): the sink query
  // argument is (or is built from) a parameter of the enclosing
  // helper, and a caller in the same file passes a formatted,
  // request-tainted, or dynamically-built strings.Builder query
  // for that parameter. A constant/parameterized caller, and a
  // helper with no dangerous caller in the supplied text, stay
  // silent — the same broadening rejection as SSRF (r370/r373).
  {
    const builderDynamic = (expr, callerIndex) => {
      const m = expr.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)\.String\s*\(\s*\)$/);
      if (!m) return false;
      const callerFn = spans.find((sp) => callerIndex >= sp.start && callerIndex <= sp.end);
      const scope = callerFn ? text.slice(callerFn.start, callerFn.end + 1) : text;
      const local = taintAt(callerIndex);
      for (const w of scope.matchAll(new RegExp(`\\b${m[1]}\\.WriteString\\s*\\(`, 'g'))) {
        const parsed = callArgs(scope, w.index + w[0].length - 1);
        if (!parsed || parsed.args.length === 0) continue;
        const arg = parsed.args[0];
        if (isFormatExpr(arg) || TAINT_SOURCE.test(arg)
            || referencesAny(arg, local.tainted)
            || referencesAny(arg, local.formatted)) return true;
      }
      return false;
    };
    // Parameterized builder predicate objects (squirrel sq.Eq{...},
    // xorm builder.Eq{...}/builder.Like{...}/builder.Or(...)):
    // values are bound arguments, not string queries, even when a
    // bound value was formatted beforehand (r432 Mattermost,
    // r433 Gitea models/repo/release.go builder.Eq.And(cond)
    // with caller builder.Or(builder.Like{"config", pin})).
    const isBuilderPredicate = (expr) => /^\s*(?:sq|squirrel|builder)\.(?:Eq|NotEq|Neq|Lt|LtOrEq|Gt|GtOrEq|Like|NotLike|ILike)\s*\{/.test(expr)
      || /^\s*builder\.(?:Or|And|NewCond)\s*\(/.test(expr);
    const dangerousCallerArg = (arg, callerIndex) => {
      if (arg === undefined || isStringLiteral(arg)) return false;
      if (/\.ToSql\s*\(/.test(arg)) return false;
      if (isBuilderPredicate(arg)) return false;
      const local = taintAt(callerIndex);
      const concatOfBuilderOnly = arg.includes('+')
        && identifiersIn(arg).every((id) => local.builder.has(id));
      if (concatOfBuilderOnly) return false;
      return isFormatExpr(arg) || TAINT_SOURCE.test(arg)
        || referencesAny(arg, local.formatted)
        || referencesAny(arg, local.tainted)
        || builderDynamic(arg, callerIndex);
    };
    for (const match of text.matchAll(SQL_SINKS)) {
      const open = match.index + match[0].length - 1;
      const parsed = callArgs(text, open);
      if (!parsed || parsed.args.length === 0) continue;
      const isContext = /Context/.test(match[0]);
      const queryArg = parsed.args[isContext ? 1 : 0];
      if (queryArg === undefined) continue;
      const fn = spans.find((sp) => match.index >= sp.start && match.index <= sp.end);
      if (!fn || fn.params.length === 0) continue;
      const local = taintAt(match.index);
      // Already a direct hit: no helper evidence needed.
      if (isFormatExpr(queryArg) || referencesAny(queryArg, local.formatted)
          || referencesAny(queryArg, local.tainted) || TAINT_SOURCE.test(queryArg)) continue;
      // Builder predicates (Where(sq.Eq{...}), xorm
      // Where(builder.Eq{...}.And(cond))) are parameterized by
      // construction, not string queries: r432 Mattermost hit
      // two squirrel helpers via same-name Get(...) caller
      // collisions; r433 Gitea hit one xorm helper whose caller
      // passed builder.Or(builder.Like{...}) with a formatted
      // bound value. Skip builder-predicate arguments here.
      if (isBuilderPredicate(queryArg)) continue;
      const queryIds = identifiersIn(queryArg);
      fn.params.forEach((param, paramIdx) => {
        // Parameter reaches the sink bare, or via a local
        // variable derived from it (assignment chain in fn).
        const derived = new Set([param]);
        const localAssigns = allAssigns.filter(
          ({ index }) => index >= fn.start && index <= fn.end);
        for (let pass = 0; pass < 6; pass += 1) {
          let changed = false;
          for (const { name, expr, arity } of localAssigns) {
            if (!derived.has(name) && arity === 1 && referencesAny(expr, derived)) {
              derived.add(name); changed = true;
            }
          }
          if (!changed) break;
        }
        if (!queryIds.some((id) => derived.has(id))) return;
        const callRe = new RegExp(`\\b${fn.name}\\s*\\(`, 'g');
        for (const call of text.matchAll(callRe)) {
          if (call.index >= fn.declIndex && call.index < fn.start) continue;
          const callParsed = callArgs(text, call.index + call[0].length - 1);
          if (!callParsed) continue;
          if (dangerousCallerArg(callParsed.args[paramIdx], call.index)) {
            addHit('go-sql-format', match.index, text.slice(match.index, parsed.end + 1));
            break;
          }
        }
      });
    }
  }

  // go-command-exec
  for (const match of text.matchAll(EXEC_SINKS)) {
    const open = match.index + match[0].length - 1;
    const parsed = callArgs(text, open);
    if (!parsed || parsed.args.length === 0) continue;
    const nameIndex = match[1] === 'CommandContext' ? 1 : 0;
    const program = parsed.args[nameIndex];
    if (program === undefined) continue;
    const rest = parsed.args.slice(nameIndex + 1);
    const shell = isStringLiteral(program)
      && /^"(?:sh|bash|zsh|cmd(?:\.exe)?)"$/.test(program.trim())
      && rest.length > 0 && /^"-c"$|^"\/C"$/i.test(rest[0].trim());
    if (!isStringLiteral(program) && identifiersIn(program).length > 0) {
      addHit('go-command-exec', match.index, text.slice(match.index, parsed.end + 1));
    } else if (shell && rest.slice(1).some((a) => isDynamicExpr(a, taintAt(match.index))
        || (!isStringLiteral(a) && identifiersIn(a).length > 0))) {
      addHit('go-command-exec', match.index, text.slice(match.index, parsed.end + 1));
    }
  }

  // go-path-traversal
  if (!hasPathGuard) {
    for (const match of text.matchAll(PATH_SINKS)) {
      const open = match.index + match[0].length - 1;
      const parsed = callArgs(text, open);
      if (!parsed || parsed.args.length === 0) continue;
      const pathArg = parsed.args[0];
      if (TAINT_SOURCE.test(pathArg) || referencesAny(pathArg, taintAt(match.index).tainted)) {
        addHit('go-path-traversal', match.index, text.slice(match.index, parsed.end + 1));
      }
    }
    for (const match of text.matchAll(/\bhttp\.ServeFile\s*\(/g)) {
      const open = match.index + match[0].length - 1;
      const parsed = callArgs(text, open);
      if (!parsed || parsed.args.length < 3) continue;
      const pathArg = parsed.args[2];
      if (TAINT_SOURCE.test(pathArg) || referencesAny(pathArg, taintAt(match.index).tainted)) {
        addHit('go-path-traversal', match.index, text.slice(match.index, parsed.end + 1));
      }
    }
  }

  // go-ssrf: direct sink with a tainted URL, plus one-hop
  // cross-function flow (r373). Sanitizers break taint in
  // computeTaint/sanitizedVars, so there is no file-level
  // allowlist suppression any more: a host check on one URL
  // does not silence a fetch of another tainted URL.
  {
    const sinkSites = []; // { index, urlArg, snippet }
    const collect = (regex, argIndexOf) => {
      for (const match of text.matchAll(regex)) {
        const open = match.index + match[0].length - 1;
        const parsed = callArgs(text, open);
        if (!parsed || parsed.args.length === 0) continue;
        const urlArg = parsed.args[argIndexOf(match)];
        if (urlArg === undefined) continue;
        sinkSites.push({
          index: match.index, urlArg,
          snippet: text.slice(match.index, parsed.end + 1),
        });
      }
    };
    collect(SSRF_SINKS, () => 0);
    collect(CLIENT_SINKS, () => 0);
    collect(NEW_REQUEST, (m) => (/WithContext/.test(m[0]) ? 2 : 1));
    // client.Do(req): only when req was not built by a local
    // NewRequest (that site is the finding), e.g. a request
    // arriving as a helper parameter.
    for (const match of text.matchAll(DO_SINKS)) {
      const open = match.index + match[0].length - 1;
      const parsed = callArgs(text, open);
      if (!parsed || parsed.args.length === 0) continue;
      const reqArg = parsed.args[0].trim();
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(reqArg)) continue;
      const span = spans.find((sp) => match.index >= sp.start && match.index <= sp.end);
      const localNewRequest = allAssigns.some(({ name, expr, index }) => name === reqArg
        && /\bhttp\.NewRequest/.test(expr)
        && (!span || (index >= span.start && index <= span.end)));
      if (localNewRequest) continue;
      sinkSites.push({
        index: match.index, urlArg: reqArg,
        snippet: text.slice(match.index, parsed.end + 1),
      });
    }
    for (const site of sinkSites) {
      if (isTaintedExpr(site.urlArg, taintAt(site.index), summaries)) {
        addHit('go-ssrf', site.index, site.snippet);
      }
    }
    // Helper-parameter flow: parameter p of F reaches a sink
    // in F (seeded taint, sanitizer in F breaks it), and a
    // caller in the same file passes a request-tainted
    // argument for p. Constant/config/sanitized caller
    // arguments do not hit; a helper with no tainted caller
    // in the supplied text does not hit either.
    for (const site of sinkSites) {
      const fn = spans.find((sp) => site.index >= sp.start && site.index <= sp.end);
      if (!fn || fn.params.length === 0) continue;
      const unseeded = computeTaint(text, fn, { spans, assigns: allAssigns });
      if (isTaintedExpr(site.urlArg, unseeded, null)) continue;
      fn.params.forEach((param, paramIdx) => {
        const seeded = computeTaint(text, fn,
          { spans, assigns: allAssigns, seed: [param], summaries });
        if (!isTaintedExpr(site.urlArg, seeded, summaries)) return;
        const callRe = new RegExp(`\\b${fn.name}\\s*\\(`, 'g');
        for (const call of text.matchAll(callRe)) {
          if (call.index >= fn.declIndex && call.index < fn.start) continue;
          const parsed = callArgs(text, call.index + call[0].length - 1);
          if (!parsed) continue;
          const arg = parsed.args[paramIdx];
          if (arg !== undefined
              && isTaintedExpr(arg, taintAt(call.index), summaries)) {
            addHit('go-ssrf', site.index, site.snippet);
            break;
          }
        }
      });
    }
  }

  // go-xss-template
  // Variables assigned from an HTML escape call, and variables
  // built only from literals + escaped variables (beego fix
  // shape, r370): template.HTML over those is the patched form.
  const escapedVars = new Set();
  for (const { name, expr } of assignmentsIn(text)) {
    if (/(?:HTMLEscapeString|EscapeString)\s*\(/.test(expr)) escapedVars.add(name);
  }
  const builtFromEscaped = (name) => assignmentsIn(text).some(({ name: n, expr }) => {
    if (n !== name) return false;
    const ids = identifiersIn(expr).filter((id) => !['fmt', 'Sprintf'].includes(id));
    return ids.length > 0 && ids.every((id) => escapedVars.has(id));
  });
  for (const match of text.matchAll(/\btemplate\.HTML\s*\(/g)) {
    const open = match.index + match[0].length - 1;
    const parsed = callArgs(text, open);
    if (!parsed || parsed.args.length === 0) continue;
    const arg = parsed.args[0];
    if (/(?:HTMLEscapeString|EscapeString)\s*\(/.test(arg)) continue;
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(arg.trim())
        && (escapedVars.has(arg.trim()) || builtFromEscaped(arg.trim()))) continue;
    if (!isStringLiteral(arg) && identifiersIn(arg).length > 0) {
      addHit('go-xss-template', match.index, text.slice(match.index, parsed.end + 1));
    }
  }
  // Hand-built HTML via WriteString: an HTML literal write
  // followed by a bare dynamic write in the same function
  // (Hugo wrapperClass shape, r370); an EscapeString write is
  // the patched form and stays silent.
  {
    let htmlWriteFn = null;
    for (const match of text.matchAll(/\.WriteString\s*\(/g)) {
      const open = match.index + match[0].length - 1;
      const parsed = callArgs(text, open);
      if (!parsed || parsed.args.length === 0) continue;
      const arg = parsed.args[0];
      const fn = spans.find((sp) => match.index >= sp.start && match.index <= sp.end) || null;
      if (isStringLiteral(arg) && /<[A-Za-z/!]/.test(arg)) { htmlWriteFn = fn; continue; }
      if (htmlWriteFn !== null && fn === htmlWriteFn
          && /^[A-Za-z_][A-Za-z0-9_.]*$/.test(arg.trim())) {
        addHit('go-xss-template', match.index, text.slice(match.index, parsed.end + 1));
      }
    }
  }
  for (const match of text.matchAll(/\bfmt\.Fprintf\s*\(/g)) {
    const open = match.index + match[0].length - 1;
    const parsed = callArgs(text, open);
    if (!parsed || parsed.args.length < 2) continue;
    const formatArg = parsed.args.slice(1).join(', ');
    const writesHtml = /"<[A-Za-z/!]/.test(formatArg);
    if (writesHtml && (TAINT_SOURCE.test(formatArg)
        || referencesAny(formatArg, taintAt(match.index).tainted))) {
      addHit('go-xss-template', match.index, text.slice(match.index, parsed.end + 1));
    }
  }

  // go-insecure-tls
  for (const match of text.matchAll(/\bInsecureSkipVerify\s*[:=](?!=)\s*true\b/g)) {
    addHit('go-insecure-tls', match.index, match[0]);
  }

  // go-weak-rand
  if (importsMathRand) {
    for (const match of text.matchAll(/\brand\.Seed\s*\(/g)) {
      addHit('go-weak-rand', match.index, 'rand.Seed(...)');
    }
    for (const { name, expr, index } of assignmentsIn(text)) {
      if (SECURITY_NAME.test(name) && /\brand\.(?:Int|Intn|Int31|Int31n|Int63|Int63n|Uint32|Uint64|Read|Float64)\s*\(/.test(expr)) {
        addHit('go-weak-rand', index, `${name} = rand....`);
      }
    }
    // Security-named enclosing function returning math/rand output.
    const fnRe = /func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
    for (const match of text.matchAll(fnRe)) {
      if (!SECURITY_NAME.test(match[1])) continue;
      const body = text.slice(match.index, match.index + 1200);
      const randCall = body.search(/\brand\.(?:Int|Intn|Int31|Int31n|Int63|Int63n|Uint32|Uint64|Read|Float64)\s*\(/);
      if (randCall !== -1) {
        addHit('go-weak-rand', match.index + randCall, `rand.... in ${match[1]}`);
      }
    }
  }

  hits.sort((a, b) => a.index - b.index);
  const seen = new Set();
  const rawFindings = [];
  let truncated = 0;
  for (const hit of hits) {
    const { line, column } = lineColumn(text, hit.index);
    const value = evidenceText(hit.snippet);
    const key = `${hit.pattern}:${line}:${column}:${value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (rawFindings.length >= MAX_FINDINGS_PER_RECORD) { truncated += 1; continue; }
    const meta = PATTERN_META[hit.pattern];
    const enclosing = spans.find((sp) => hit.index >= sp.start && hit.index <= sp.end);
    const where = source
      ? `source "${source}", line ${line}, column ${column}`
      : `line ${line}, column ${column}`;
    rawFindings.push({
      finding_id: findingIdFor(hit.pattern, line, column, value),
      title: `Go ${meta.label} in supplied text`,
      vulnerability_type: meta.vulnerability_type,
      description: `A ${meta.label} (${hit.pattern}) was found in operator-supplied Go text at ${where}${enclosing ? ` in function ${enclosing.name}` : ''}. The detector scans only the text it is handed and never executes it; reachability and exploitability are unproven — verify out of band before reporting.`,
      impact: meta.impact,
      remediation: meta.remediation,
      severity: meta.severity,
      cwe_id: meta.cwe_id,
      steps_to_reproduce: [
        `Run \`sentinel detect --detector ${DETECTOR_NAME} --input <record.json>\` over the record carrying the text.`,
        `Observe the finding for ${hit.pattern} at ${where}.`,
        'Verify out of band whether the sink is reachable with attacker-controlled input before reporting.',
      ],
      proof_of_concept: `Matched ${hit.pattern} at ${where}: ${value}`,
      evidence: [{
        type: 'pattern-match', pattern: hit.pattern, line, column, match: value,
        ...(enclosing ? { enclosing_function: enclosing.name } : {}),
        ...(source ? { source } : {}),
      }],
      discovery_tool: tool || DETECTOR_NAME,
      ...(isNonEmptyString(record.session_id) ? { session_id: record.session_id } : {}),
      ...(isNonEmptyString(record.target_id) ? { target_id: record.target_id } : {}),
      ...(isNonEmptyString(record.asset_id) ? { asset_id: record.asset_id } : {}),
    });
  }
  return { rawFindings, truncated };
}

function goUnsafePatternsDetector(input, defaults) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('DETECTOR_INVALID_INPUT: detector input must be an object (a content record or a { tool, results } batch).');
  }
  let records;
  let tool;
  if (Array.isArray(input.results)) {
    if (input.tool !== undefined && input.tool !== null && !isNonEmptyString(input.tool)) {
      throw new Error('DETECTOR_INVALID_INPUT: batch tool must be a non-empty string when present.');
    }
    records = input.results;
    tool = isNonEmptyString(input.tool) ? input.tool : undefined;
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
      const { rawFindings, truncated } = scanRecord(record, tool);
      for (const raw of rawFindings) findings.push(normalizeRawFinding(raw, defaults));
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

module.exports = goUnsafePatternsDetector;
module.exports.goUnsafePatternsDetector = goUnsafePatternsDetector;
module.exports.PATTERN_META = PATTERN_META;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
module.exports.blankComments = blankComments;
module.exports.computeTaint = computeTaint;
