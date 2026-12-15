// Shared Rust source-context helpers (round 237): attribute spans
// and test-code spans, used by the rust-* regex detectors to avoid
// flagging code that is not shipped program logic.
//
// Why this exists: the r234 sweep of exponent_core produced 142
// findings, all false positives. Four were bracket-arithmetic hits
// on `#[cfg(not(feature = "no-entrypoint"))]` attribute lines — the
// hyphen inside the feature string read as arithmetic. An attribute
// is compile-time metadata, never an index expression, so a match
// that starts inside an attribute span is not a finding for any
// rust-* detector. Test code (`#[cfg(test)]` modules, `#[test]`
// functions, tests/ files) is likewise not shipped logic: a panic
// there fails a test run, it does not abort a program instruction
// or a server request, so rust-unwrap-expect and
// rust-unchecked-arithmetic do not flag it.
//
// Deliberate narrowness (fail-closed): `#[cfg(not(test))]` is
// production code and is NOT a test span; `#[cfg(any(test,
// feature = "x"))]` also compiles into non-test builds and is NOT
// a test span. Only `cfg(test)` and `cfg(all(..., test, ...))`
// (test required) count. Attribute spans are column-aware, so real
// code after an attribute on the same line still scans.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const { scanRustLine } = require('./rust-enclosing-function');

// Blanked code lines (strings/chars/comments removed), 0-based.
function blankedLines(content) {
  const state = { inBlockComment: false };
  return content.split('\n').map((line) => scanRustLine(line, state).code);
}

// Attribute spans: Map<lineNumber(1-based), [{start, end}]> with
// 0-based, end-exclusive columns on the ORIGINAL line. Blanked
// lines preserve columns for code characters (string contents are
// dropped, which only shortens the blanked text after a string;
// attribute detection therefore runs on the original line with a
// string-aware bracket count).
function rustAttributeSpans(content) {
  const spans = new Map();
  if (typeof content !== 'string' || content === '') return spans;
  const lines = content.split('\n');
  let open = null; // { depth } while inside a multi-line attribute
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;
    let start = -1;
    if (open !== null) {
      start = 0;
    } else {
      const m = /^(\s*)#!?\[/.exec(line);
      if (m) start = m[1].length;
    }
    if (start < 0) continue;
    // Walk the line counting [ ] outside string literals.
    let depth = open ? open.depth : 0;
    let inString = false;
    let end = line.length;
    for (let j = start; j < line.length; j += 1) {
      const ch = line[j];
      if (inString) {
        if (ch === '\\') j += 1;
        else if (ch === '"') inString = false;
        continue;
      }
      if (ch === '"') inString = true;
      else if (ch === '[') depth += 1;
      else if (ch === ']') {
        depth -= 1;
        if (depth === 0) { end = j + 1; break; }
      }
    }
    if (!spans.has(lineNo)) spans.set(lineNo, []);
    spans.get(lineNo).push({ start, end });
    open = depth > 0 ? { depth } : null;
  }
  return spans;
}

function matchInAttribute(spans, lineNumber, index) {
  const list = spans.get(lineNumber);
  if (!list) return false;
  return list.some((s) => index >= s.start && index < s.end);
}

// True when a cfg(...) attribute requires test: cfg(test) or
// cfg(all(..., test, ...)) with test as a top-level all() member.
// cfg(not(test)) and cfg(any(test, ...)) return false.
function cfgRequiresTest(attrText) {
  const m = /cfg\s*\((.*)\)\s*$/.exec(attrText.trim());
  if (!m) return false;
  const inner = m[1].trim();
  if (inner === 'test') return true;
  const all = /^all\s*\((.*)\)$/.exec(inner);
  if (!all) return false;
  // Split top-level commas.
  const parts = [];
  let depth = 0;
  let cur = '';
  for (const ch of all[1]) {
    if (ch === '(') depth += 1;
    else if (ch === ')') depth -= 1;
    if (ch === ',' && depth === 0) { parts.push(cur); cur = ''; }
    else cur += ch;
  }
  parts.push(cur);
  return parts.some((p) => p.trim() === 'test');
}

// Test-code line set (1-based). A tests/ path or *_test.rs /
// tests.rs filename makes the whole record test code. Otherwise:
// items under #[cfg(test)]-family attributes and #[test] /
// #[tokio::test]-family attributes, spanning the item's brace body
// (a body-less `mod tests;` declaration covers only itself).
function rustTestLines(content, filename) {
  const testLines = new Set();
  if (typeof content !== 'string' || content === '') return testLines;
  const lines = content.split('\n');
  if (typeof filename === 'string'
    && (/(^|\/)tests?\//.test(filename) || /(^|\/)[^/]*_test\.rs$/.test(filename)
      || /(^|\/)tests\.rs$/.test(filename))) {
    for (let i = 1; i <= lines.length; i += 1) testLines.add(i);
    return testLines;
  }
  const blanked = blankedLines(content);
  const attrSpans = rustAttributeSpans(content);
  for (let i = 0; i < lines.length; i += 1) {
    const spans = attrSpans.get(i + 1);
    if (!spans) continue;
    const attrText = spans.map((s) => lines[i].slice(s.start, s.end)).join(' ');
    const isTestAttr = /#\[cfg\(/.test(attrText) && cfgRequiresTest(
      attrText.replace(/^#!?\[/, '').replace(/\]$/, ''));
    const isTestFn = /#\[(?:[A-Za-z_][\w:]*::)?test(?:\(|\])/.test(attrText);
    if (!isTestAttr && !isTestFn) continue;
    // Span: from the attribute line through the item body. Scan
    // forward (skipping further attribute lines) for the first
    // '{' (body) or ';' (body-less declaration).
    let depth = 0;
    let started = false;
    for (let j = i; j < lines.length; j += 1) {
      testLines.add(j + 1);
      const code = blanked[j];
      if (!started) {
        if (j > i && /;\s*$/.test(code) && !code.includes('{')) break;
        if (!code.includes('{')) continue;
        started = true;
      }
      for (const ch of code) {
        if (ch === '{') depth += 1;
        else if (ch === '}') depth -= 1;
      }
      if (started && depth <= 0) break;
    }
  }
  return testLines;
}

module.exports = { rustAttributeSpans, matchInAttribute, rustTestLines, cfgRequiresTest };
