// JavaScript parser (Phase 5, round 95; Acorn-backed since round 119):
// Acorn 8.19.0, vendored at `vendor/acorn/acorn.js` (MIT, zero
// dependencies, single self-contained bundle — no npm install, ever),
// behind a thin adapter that converts Acorn's ESTree output into the
// node shapes the taint engine consumes.
//
// History: rounds 95–118 parsed JavaScript with a hand-written
// stdlib-only subset parser (tokenizer + recursive descent, 1,587
// lines). It proved the approach, but round 119 measured it against
// Acorn on the repo's own 200 JavaScript files and a 50-construct
// checklist: the subset parser failed 16 files (8%) and 8 constructs
// — nested template literals, object getters/setters, bare `get`/`set`
// identifiers, dynamic `import()`, `import.meta`, static blocks,
// `debugger` — while Acorn parsed 200/200 files and 50/50 constructs.
// Every parse failure is a skipped record, i.e. a missed finding, so
// the subset parser was replaced. The full evidence and the revert
// path are in `docs/acorn-vendoring-decision-v1.md`.
//
// Round 120 measured the adapter itself: the round-119 adapter
// mutated Acorn's nodes in place (`node.line = ...`, three `delete`s
// per node) and its conversion cost 128% of the raw Acorn parse
// (605.6 ms vs 265.0 ms per pass over the repo's 201 JavaScript
// files). The adapter was rewritten to build FRESH objects instead
// — same node shapes, same key sets (canonical comparison identical
// on 201/201 files), no `delete`, no mutation of Acorn's output —
// and conversion dropped to ~307 ms per pass (~2x). The fresh
// objects also drop `loc`/`start`/`end` instead of deleting them:
// no consumer reads them (the engine reads only `line`/`column`,
// pinned by the adapter contract test).
//
// What the adapter does (the taint engine is untouched — it still
// imports `{ parseJavaScript, JSParseError }` from this module):
// - Parse as a module first, then as a script: records are snippets,
//   and either grammar may apply. A record that is a valid module
//   parses as one; a script-only record (`with`, top-level `return`,
//   octal literals) falls back to script mode. If both fail, the
//   error from the attempt that parsed further is reported (ties go
//   to the module error) — deterministic, and the choice never
//   depends on anything but the source text.
// - Convert Acorn positions to the engine's contract: 1-based line
//   and 1-based column on every node (Acorn's columns are 0-based).
// - Unwrap the two Acorn wrappers the engine never sees:
//   `ChainExpression` (optional chains become the plain
//   MemberExpression/CallExpression with `optional: true` the hand
//   parser produced) and `ClassBody` (class members become the
//   member array directly on the class node).
// - Rename `PropertyDefinition` to the engine's `ClassField` (with
//   `value` moved to `init`) and copy `async`/`generator` from a
//   method's function value onto its `MethodDefinition` — both are
//   fields the hand parser used to carry on those nodes.
// - Normalize literal values the engine inspects: a regex literal's
//   value becomes its source text (the hand parser stored `"/a+b/g"`,
//   Acorn stores a RegExp object), and a BigInt literal's value
//   becomes its source text (the hand parser stored `null`; a string
//   also keeps the AST JSON-serializable).
// - Everything else is passed through unchanged: the engine reads
//   only the fields it knows, and extra Acorn fields (e.g.
//   `ImportDeclaration.attributes`, `Property.kind`) are inert.
//
// Safety properties (unchanged from the hand-written parser):
// - Acorn is a pure parser: it never executes the code it parses.
// - Parsing is synchronous and deterministic: the same source always
//   yields the same AST (the vendored Acorn version is frozen, and
//   `ecmaVersion: 'latest'` is stable for that version).
// - If the content does not parse under either grammar, the caller
//   gets a JSParseError carrying line and column — the detector
//   counts that record in `skipped`, it NEVER falls back to scanning
//   text with a regex. A partial or wrong answer presented as a
//   parse is worse than no answer.
// - Comments are stripped by the tokenizer and string contents are
//   single tokens in the AST, so sink text inside a comment or a
//   string never becomes a call node.
'use strict';

const acorn = require('../../vendor/acorn/acorn.js');
const { stripTypeScript } = require('./ts-type-strip.js');

class JSParseError extends Error {
  constructor(message, line, column) {
    super(`${message} (line ${line}, column ${column})`);
    this.name = 'JSParseError';
    this.line = line;
    this.column = column;
  }
}

// `locations: true` gives every node a `loc` ({ start, end }) that the
// adapter converts to the engine's 1-based line/column. `ecmaVersion:
// 'latest'` is pinned in effect by the vendored Acorn version: the
// file is frozen, so "latest" means the same grammar on every run.
const ACORN_OPTIONS = Object.freeze({ ecmaVersion: 'latest', locations: true });

function toParseError(error) {
  const loc = error && error.loc;
  const line = loc && Number.isInteger(loc.line) ? loc.line : 1;
  // Acorn columns are 0-based; the engine's contract is 1-based.
  const column = loc && Number.isInteger(loc.column) ? loc.column + 1 : 1;
  const message = error && typeof error.message === 'string' ? error.message : 'parse error';
  return new JSParseError(message, line, column);
}

function parseWith(source, sourceType) {
  // The script attempt also allows a top-level `return`: records
  // are snippets, and the old parser accepted one (a function-body
  // fragment). Module mode stays strict — a top-level `return` is
  // invalid in a real module.
  const options = sourceType === 'script'
    ? { ...ACORN_OPTIONS, sourceType, allowReturnOutsideFunction: true }
    : { ...ACORN_OPTIONS, sourceType };
  return acorn.parse(source, options);
}

function parseJavaScript(source) {
  if (typeof source !== 'string') throw new JSParseError('source must be a string', 1, 1);
  const attempts = [];
  let ast = null;
  try {
    ast = parseWith(source, 'module');
  } catch (error) {
    attempts.push(error);
  }
  if (ast) return convertProgram(ast);
  try {
    ast = parseWith(source, 'script');
  } catch (error) {
    attempts.push(error);
  }
  if (ast) return convertProgram(ast);
  // Both grammars failed on the raw source: it may be TypeScript.
  // Strip type-only syntax (same length, same newlines, so line
  // numbers still pin to the source) and retry both grammars. The
  // stripper never throws on malformed input, but a defensive
  // catch keeps a stripping failure from masking the real errors.
  let stripped = null;
  try {
    stripped = stripTypeScript(source);
  } catch (error) {
    stripped = null;
  }
  if (typeof stripped === 'string' && stripped !== source) {
    try {
      ast = parseWith(stripped, 'module');
    } catch (error) {
      attempts.push(error);
    }
    if (ast) return convertProgram(ast);
    try {
      ast = parseWith(stripped, 'script');
    } catch (error) {
      attempts.push(error);
    }
    if (ast) return convertProgram(ast);
  }
  // Every attempt failed: report the attempt that parsed further
  // into the source (the grammar that got furthest is most likely
  // the intended one); ties go to the earliest attempt (raw module,
  // raw script, stripped module, stripped script). Deterministic.
  let best = attempts[0];
  let bestPos = typeof best.pos === 'number' ? best.pos : -1;
  for (let i = 1; i < attempts.length; i += 1) {
    const pos = typeof attempts[i].pos === 'number' ? attempts[i].pos : -1;
    if (pos > bestPos) {
      best = attempts[i];
      bestPos = pos;
    }
  }
  throw toParseError(best);
}

function convertProgram(ast) {
  return convertNode(ast);
}

// Convert one child value into a fresh value: arrays become fresh
// arrays element-wise; a ChainExpression unwraps to its inner
// expression; a ClassBody unwraps to its member array; any other
// node converts into a fresh object; anything else passes through
// unchanged. Fresh objects (round 120): the round-119 adapter
// mutated Acorn's nodes in place and paid three `delete`s per node;
// building fresh objects is ~2x faster and the returned AST shares
// nothing with Acorn's (a caller may hold it without keeping
// Acorn's `loc` objects alive).
function convertChild(value) {
  if (Array.isArray(value)) {
    const out = new Array(value.length);
    for (let i = 0; i < value.length; i += 1) out[i] = convertChild(value[i]);
    return out;
  }
  if (value && typeof value === 'object' && typeof value.type === 'string') {
    if (value.type === 'ChainExpression') return convertChild(value.expression);
    if (value.type === 'ClassBody') return convertChild(value.body);
    return convertNode(value);
  }
  return value;
}

function convertNode(node) {
  const out = {};
  out.type = node.type === 'PropertyDefinition' ? 'ClassField' : node.type;
  if (node.loc) {
    out.line = node.loc.start.line;
    out.column = node.loc.start.column + 1;
  }
  for (const key of Object.keys(node)) {
    if (key === 'type' || key === 'loc' || key === 'start' || key === 'end') continue;
    if (node.type === 'PropertyDefinition' && key === 'value') continue;
    out[key] = convertChild(node[key]);
  }
  if (node.type === 'PropertyDefinition') {
    // The engine's class-field shape: `ClassField` with `init`.
    out.init = convertChild(node.value);
  }
  if (node.type === 'MethodDefinition' && node.value && typeof node.value === 'object') {
    // The hand parser carried async/generator on the definition
    // itself; Acorn carries them on the function value.
    out.async = node.value.async === true;
    out.generator = node.value.generator === true;
  }
  if (node.type === 'Literal') {
    if (node.regex) {
      // The hand parser stored the source text as the value;
      // Acorn stores a RegExp object. Findings never carry literal
      // values, but the engine does read `value` for string checks.
      out.value = node.raw;
    } else if (typeof node.value === 'bigint') {
      // The hand parser stored null; a string keeps the AST
      // JSON-serializable and preserves the literal text.
      out.value = node.raw;
    }
  }
  return out;
}

module.exports = { parseJavaScript, JSParseError };
