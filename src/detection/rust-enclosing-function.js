// Enclosing Rust function name for a match line (round 160,
// G-09): the five regex-layer Rust detectors emit
// `enclosing_function` on each finding so a finding can be
// triaged by function name without opening the file, and so
// the harness name-text path can match a label by the name
// the detector itself reports.
//
// The scan mirrors the care of the harness span parser
// (scripts/measure-recall.cjs, `parseRustFunctionSpans`,
// round 159): the same function-definition pattern — optional
// visibility (`pub`, `pub(crate)`, `pub(super)`,
// `pub(in ...)`), then any of the qualifiers `unsafe` /
// `async` / `const` / `extern` (with an optional `"C"` string
// after `extern`), then `fn NAME` — and the same line blanking
// (string contents, char literals, `//` and `///` comments,
// and `/* ... */` block comments never yield a definition and
// never move the brace count). A definition that never opens a
// brace — a trait method declaration, a foreign `fn` in an
// `extern` block — yields no span. A lifetime (`'a`,
// `'static`) never starts a char literal.
//
// Two deliberate differences from the harness span parser,
// both in the direction of a correct enclosing name (the
// harness location path is a separate OR branch and does not
// read this module, so the two never have to agree line for
// line):
// - A one-line function `fn f() { ... }` opens and closes on
//   its own definition line. The harness pending logic never
//   opens it, so it yields no span there; here the line's
//   brace content is checked, and a definition line that both
//   opens and closes a brace yields a span with start == end
//   == the definition line.
// - Nested functions are tracked on a stack, so a match inside
//   a nested function reports the innermost name, not the
//   outer one.
//
// No I/O, no imports from scripts/ (the detectors must stay
// self-contained): the line blanker and the definition
// pattern are carried here in full. Node stdlib only.
// Synchronous, deterministic.
'use strict';

// Rust function-definition line: an optional visibility marker
// (pub, pub(crate), pub(super), pub(in ...)), then any of the
// qualifiers unsafe / async / const / extern (with an optional
// "C" string after extern), then `fn NAME`. The name is the
// first capture group. Lines that only declare a trait method
// (no body brace) are handled by the span scan, not by this
// pattern: a definition with no opening brace yields no span.
const FN_DEFINITION_PATTERN = /^\s*(?:(?:pub|unsafe|async|const|extern)(?:\s*\([^)]*\)|\s+"[^"]*")?\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*)\b/;

// Scan one Rust source line, returning the line with string
// contents, char literals, and comments blanked (`code`) and
// the net brace count outside strings and comments (`delta`).
// Block comments span lines, so `state.inBlockComment`
// carries across calls; strings and char literals never span
// lines in Rust, so those two states reset per line. A `'`
// starts a char literal only when the next character is a
// backslash or the character after next is a closing quote —
// a lifetime (`'a`, `'static`) does not.
function scanRustLine(line, state) {
  let code = '';
  let delta = 0;
  let inString = false;
  let inChar = false;
  let i = 0;
  while (i < line.length) {
    const ch = line[i];
    const next = line[i + 1];
    if (state.inBlockComment) {
      if (ch === '*' && next === '/') {
        state.inBlockComment = false;
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }
    if (inString) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }
    if (inChar) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === "'") inChar = false;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') break;
    if (ch === '/' && next === '*') {
      state.inBlockComment = true;
      i += 2;
      continue;
    }
    if (ch === '"') {
      inString = true;
      code += ' ';
      i += 1;
      continue;
    }
    if (ch === "'" && (next === '\\' || line[i + 2] === "'")) {
      inChar = true;
      code += ' ';
      i += 1;
      continue;
    }
    if (ch === '{') delta += 1;
    else if (ch === '}') delta -= 1;
    code += ch;
    i += 1;
  }
  return { code, delta };
}

// Derive function spans from Rust source: one { name, start,
// end } per function definition with a body, where start is
// the 1-based line of the `fn NAME` definition and end is the
// 1-based line of its closing brace (start == end for a
// one-line function). A definition that never opens a brace
// (a trait declaration, a foreign declaration) yields no
// span. The brace of a definition line belongs to the new
// definition, not to any frame already open; any other line's
// net brace count belongs to the innermost open frame.
function parseRustFunctionSpans(content) {
  if (typeof content !== 'string' || content === '') return [];
  const lines = content.split('\n');
  const state = { inBlockComment: false };
  const spans = [];
  const stack = [];
  let pending = null;

  // Record a completed span, keeping spans in file order.
  function closeFrame(frame, endLine) {
    spans.push({ name: frame.name, start: frame.start, end: endLine });
  }

  for (let i = 0; i < lines.length; i += 1) {
    const { code, delta } = scanRustLine(lines[i], state);
    const lineNo = i + 1;
    const match = FN_DEFINITION_PATTERN.exec(code);
    if (match) {
      // A new definition ends any pending body-less
      // declaration: the brace on this line (if any) belongs
      // to the new definition, not to the pending name.
      pending = null;
      if (delta > 0) {
        stack.push({ name: match[1], start: lineNo, depth: delta });
      } else if (delta === 0) {
        if (code.includes('{')) {
          // Opens and closes on its own line: a one-line
          // function body.
          closeFrame({ name: match[1], start: lineNo }, lineNo);
        } else {
          // No brace yet: the body may open on a later line
          // (after a `where` clause, or an Allman-style `{`).
          pending = { name: match[1], start: lineNo };
        }
      }
      // delta < 0 on a definition line cannot open a body.
      continue;
    }
    if (pending !== null) {
      if (delta > 0) {
        stack.push({ name: pending.name, start: pending.start, depth: delta });
        pending = null;
      } else if (delta < 0) {
        // The block closed without the pending body opening:
        // a body-less declaration.
        pending = null;
      }
      continue;
    }
    if (stack.length > 0) {
      const top = stack[stack.length - 1];
      top.depth += delta;
      if (top.depth <= 0) {
        stack.pop();
        closeFrame(top, lineNo);
      }
    }
    // A brace delta with no open frame (an `impl` / `mod` /
    // trait block opening or closing outside any function)
    // moves no frame.
  }
  return spans;
}

// The enclosing function name for a 1-based match line in a
// precomputed span list (see parseRustFunctionSpans), or null
// when the line sits outside every span. With nested
// functions the innermost name wins. Detectors compute the
// spans once per record and call this per match line, so a
// long file is scanned once, not once per line.
function enclosingFunctionInSpans(spans, lineNumber) {
  if (!Array.isArray(spans) || !Number.isInteger(lineNumber) || lineNumber < 1) return null;
  let best = null;
  for (const span of spans) {
    if (!span || typeof span.start !== 'number' || typeof span.end !== 'number') continue;
    if (lineNumber < span.start || lineNumber > span.end) continue;
    if (best === null || span.start > best.start
      || (span.start === best.start && span.end < best.end)) {
      best = span;
    }
  }
  return best === null ? null : best.name;
}

// The enclosing function name for a 1-based match line in
// Rust source, or null when the line sits outside every
// function body (a top-level item, a comment, or a line the
// span scan cannot place). With nested functions the
// innermost name wins. A non-string content, or a line number
// outside the file, yields null — never a throw.
function enclosingRustFunction(content, lineNumber) {
  if (typeof content !== 'string' || content === '') return null;
  return enclosingFunctionInSpans(parseRustFunctionSpans(content), lineNumber);
}

module.exports = { enclosingRustFunction, enclosingFunctionInSpans, parseRustFunctionSpans, scanRustLine };
module.exports.enclosingRustFunction = enclosingRustFunction;
module.exports.enclosingFunctionInSpans = enclosingFunctionInSpans;
module.exports.parseRustFunctionSpans = parseRustFunctionSpans;
