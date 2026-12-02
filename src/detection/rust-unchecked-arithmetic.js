// First Rust detector family (round 143, Track A, regex layer 1):
// rust-unchecked-arithmetic.
//
// There is no Rust toolchain in this VM (no cargo/rustc), so this
// detector is a line-based regex scan of operator-supplied local
// text, in the same shape as dangerous-call (round 87). It scans
// the `content` string of a local input record — text the operator
// already holds (for example Rust source or a code excerpt
// captured in the lab) and hands to
// `sentinel detect --detector rust-unchecked-arithmetic --input <record.json>`.
// It never reads a file itself, never makes a request, and never
// executes the code it scans: a match proves the arithmetic text
// is present in the supplied text; it does not prove the values
// can actually overflow, or that an overflow is reachable with
// attacker-controlled input. Every finding therefore carries the
// default confidence `potential`, and exploitability must be
// verified out of band before reporting.
//
// DELIBERATE SCOPE NARROWING (read this first): a regex layer 1
// cannot know a value's type, so GENERAL arithmetic
// (`let x = a + b;`) is NOT flagged — that is out of scope until
// a parser / type layer exists. Flagging every `+` would drown
// the operator in noise (in debug builds Rust already panics on
// overflow; in release builds it wraps — either way, plain
// addition on its own is not evidence of a bug). Only two
// contexts are flagged, where the overflow risk is direct:
//   (a) arithmetic inside square brackets — an index or a
//       repeat-count, where an overflow produces a wrong index
//       (panic) or, in unsafe code, an out-of-bounds access;
//   (b) arithmetic as an argument sizing an allocation
//       (`with_capacity` / `reserve` / `resize` / `repeat`),
//       where an overflow produces a capacity smaller than the
//       amount actually written.
// Checked arithmetic (`checked_add`, `saturating_add`,
// `wrapping_mul`, and friends) is explicitly NOT flagged: the
// operator already handled the overflow.
//
// Patterns (all matched per line with a global regex):
//   bracket-arithmetic     arithmetic inside [...]    CWE-190, medium
//   allocation-arithmetic  arithmetic in an allocation-sizing
//                          call argument              CWE-190, medium
// `vec![0; n + 1]` is reported under bracket-arithmetic only:
// its argument sits in square brackets, not in a call's
// parentheses, so the allocation pattern never touches the
// `vec![...]` form.
//
// COMMENT EXCLUSION (round 164, G-13): a bracket-arithmetic
// match whose opening bracket sits inside a comment — a `//`
// line comment (including `///` doc comments) or a `/* ... */`
// block comment, spanning lines — does NOT fire. The scan is
// string-aware, so `//` inside a string literal never starts
// a comment, and a lifetime (`'a`, `'static`) never starts a
// char literal; the state machine mirrors the line blanker in
// rust-enclosing-function.js. The exclusion covers
// bracket-arithmetic only: an allocation-arithmetic match in
// a comment still fires, and a match in a string literal
// still fires for both patterns — both stay out of scope
// until a parser layer exists. A match whose bracket opens in
// code still fires even when a comment follows inside the
// brackets; only the match START decides.
//
// LANGUAGE GATE (round 164, G-13): the record is refused
// (skipped, reason `language-mismatch`) when its `language`
// is set and not Rust, or its `filename` does not end in
// `.rs` — see rust-language-gate.js. A record carrying
// neither signal scans as written.
//
// Safety properties (tested, not assumed):
// - A finding carries only the matched text (for example
//   `[i + 1]` or `with_capacity(n + 1)`), never the whole
//   source line: the line could hold adjacent sensitive data,
//   and the match itself is the evidence.
// - `finding_id` is deterministic: `rust-unchecked-arithmetic-`
//   + the first 16 hex chars of SHA-256
//   (`rust-unchecked-arithmetic:<pattern>:<line>:<column>:<match>`).
//   The same arithmetic text on the same line at a different
//   column is a different finding (a different site); the same
//   text on a different line is a different finding.
// - Each finding carries the enclosing function name
//   (round 160, G-09): the evidence entry holds
//   `enclosing_function` and the description names the
//   function, so a finding can be triaged by name without
//   opening the file. A match outside every function body
//   carries no `enclosing_function` field at all. The field
//   never feeds `finding_id`, so identities are unchanged.
// - One finding per distinct (pattern, line, match) per record;
//   the first occurrence line is reported. At most
//   MAX_FINDINGS_PER_RECORD (100) findings per record; further
//   matches are dropped and the drop is recorded in `errors`
//   so a truncated scan is visible, never silent.
// - Content over MAX_CONTENT_CHARS (1,000,000) is skipped, not
//   scanned; the CLI already bounds the input file to 10 MiB,
//   this bound keeps the scan itself bounded.
// - A record without a non-empty string `content` is counted in
//   `skipped` with its error recorded, never thrown; a bad
//   record never aborts a batch. A non-object input throws
//   DETECTOR_INVALID_INPUT, exactly like the stub detector.
// - Batch records `{ tool, results: [...] }` follow the stub
//   convention: the batch `tool`, when present, is forced as
//   `discovery_tool` on every finding; otherwise the finding
//   carries `discovery_tool: 'rust-unchecked-arithmetic'`.
// - session_id / target_id / asset_id come from the record
//   itself, else from `defaults` (the CLI --session-id /
//   --target-id / --asset-id options); a record missing an id
//   after defaults is counted in `skipped`, never invented.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const crypto = require('node:crypto');
const { normalizeRawFinding } = require('./normalized-record');
const { parseRustFunctionSpans, enclosingFunctionInSpans } = require('./rust-enclosing-function');
const { checkRustLanguageGate } = require('./rust-language-gate');

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;

// pattern id -> { label, regex (global), vulnerability_type,
// severity, cwe_id, title, impact, remediation }.
// 'integer overflow' has no dedicated evidence-checklist class
// and resolves to the generic checklist; that mapping is the
// validator's, not this module's.
const PATTERNS = [
  {
    id: 'bracket-arithmetic',
    label: 'arithmetic inside square brackets',
    regex: /\[[^\]\n]*[+\-*][^\]\n]*\]/g,
    vulnerability_type: 'integer overflow',
    severity: 'medium',
    cwe_id: 'CWE-190',
    impact: 'An overflow in an index or repeat-count expression can produce a wrong index (a panic) or, in unsafe code, an out-of-bounds access.',
    remediation: 'Use checked_add / saturating_add / wrapping_add (or the matching checked/saturating/wrapping form for the operator) or validate the bounds before indexing.',
  },
  {
    id: 'allocation-arithmetic',
    label: 'arithmetic in allocation sizing',
    regex: /\b(?:with_capacity|reserve|resize|repeat)\s*\([^()\n]*[+\-*][^()\n]*\)/g,
    vulnerability_type: 'integer overflow',
    severity: 'medium',
    cwe_id: 'CWE-190',
    impact: 'An overflow in an allocation-sizing argument can produce a capacity smaller than the amount actually written or used.',
    remediation: 'Use checked_add / saturating_add / wrapping_add (or the matching checked/saturating/wrapping form for the operator) and validate the size before allocating.',
  },
];

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function findingIdFor(patternId, lineNumber, column, match) {
  const digest = crypto
    .createHash('sha256')
    .update(`rust-unchecked-arithmetic:${patternId}:${lineNumber}:${column}:${match}`, 'utf8')
    .digest('hex');
  return `rust-unchecked-arithmetic-${digest.slice(0, 16)}`;
}

// Comment spans per line: rustCommentSpans(content) returns
// one array of { start, end } (0-based, end-exclusive) per
// content line, covering `//` line comments (including `///`)
// and `/* ... */` block comments. The state machine mirrors
// scanRustLine in rust-enclosing-function.js: block comments
// span lines, so `inBlockComment` carries across calls;
// strings and char literals never span lines in Rust, so
// those two states reset per line; a `'` starts a char
// literal only when the next character is a backslash or the
// character after next is a closing quote — a lifetime (`'a`,
// `'static`) does not.
function rustCommentSpans(content) {
  const lines = content.split('\n');
  const spansByLine = [];
  let inBlockComment = false;
  for (const line of lines) {
    const spans = [];
    let inString = false;
    let inChar = false;
    let spanStart = inBlockComment ? 0 : -1;
    let i = 0;
    while (i < line.length) {
      const ch = line[i];
      const next = line[i + 1];
      if (inBlockComment) {
        if (ch === '*' && next === '/') {
          spans.push({ start: spanStart, end: i + 2 });
          spanStart = -1;
          inBlockComment = false;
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
      if (ch === '/' && next === '/') {
        spans.push({ start: i, end: line.length });
        break;
      }
      if (ch === '/' && next === '*') {
        inBlockComment = true;
        spanStart = i;
        i += 2;
        continue;
      }
      if (ch === '"') {
        inString = true;
        i += 1;
        continue;
      }
      if (ch === "'" && (next === '\\' || line[i + 2] === "'")) {
        inChar = true;
        i += 1;
        continue;
      }
      i += 1;
    }
    if (inBlockComment && spanStart >= 0) {
      spans.push({ start: spanStart, end: line.length });
    }
    spansByLine.push(spans);
  }
  return spansByLine;
}

// True when a 0-based column on a line falls inside one of
// that line's comment spans.
function matchStartsInComment(spans, index) {
  for (const span of spans) {
    if (index >= span.start && index < span.end) return true;
  }
  return false;
}

// Scan one content record into raw findings. Throws on a record
// that cannot be scanned (no usable content, oversized content,
// wrong-typed `source`); the caller counts those in `skipped`.
// Returns { rawFindings, truncated } where `truncated` is the
// count of matches dropped by the per-record cap (0 when none).
function scanRecord(record, tool) {
  if (!isNonEmptyString(record.content)) {
    throw new Error('rust-unchecked-arithmetic: record has no non-empty string "content" to scan.');
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`rust-unchecked-arithmetic: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.source !== undefined && record.source !== null && !isNonEmptyString(record.source)) {
    throw new Error('rust-unchecked-arithmetic: "source" must be a non-empty string when present.');
  }
  checkRustLanguageGate(record, 'rust-unchecked-arithmetic');
  const source = isNonEmptyString(record.source) ? record.source : null;

  const lines = record.content.split('\n');
  // Function spans, computed once per record: each finding
  // below carries the name of the function enclosing its
  // match line (round 160, G-09).
  const functionSpans = parseRustFunctionSpans(record.content);
  // Comment spans, computed once per record: a
  // bracket-arithmetic match whose opening bracket sits
  // inside one does not fire (round 164, G-13).
  const commentSpans = rustCommentSpans(record.content);
  const seen = new Set();
  const rawFindings = [];
  let truncated = 0;

  for (let index = 0; index < lines.length; index += 1) {
    const lineNumber = index + 1;
    const line = lines[index];
    const enclosing = enclosingFunctionInSpans(functionSpans, lineNumber);
    for (const pattern of PATTERNS) {
      pattern.regex.lastIndex = 0;
      let match;
      while ((match = pattern.regex.exec(line)) !== null) {
        if (pattern.id === 'bracket-arithmetic' && matchStartsInComment(commentSpans[index], match.index)) {
          continue;
        }
        const value = match[0];
        const column = match.index + 1;
        const key = `${pattern.id}:${lineNumber}:${column}:${value}`;
        if (seen.has(key)) continue;
        seen.add(key);
        if (rawFindings.length >= MAX_FINDINGS_PER_RECORD) {
          truncated += 1;
          continue;
        }
        const where = source
          ? `source "${source}", line ${lineNumber}, column ${column}`
          : `line ${lineNumber}, column ${column}`;
        rawFindings.push({
          finding_id: findingIdFor(pattern.id, lineNumber, column, value),
          title: `Rust ${pattern.label} in supplied text`,
          vulnerability_type: pattern.vulnerability_type,
          description: `An instance of ${pattern.label} (${pattern.id}) was found in operator-supplied local text at ${where}. The detector scans only the text it is handed and never executes it; whether the values can actually overflow is unproven — verify out of band before reporting.${enclosing ? ` The match is inside function \`${enclosing}\`.` : ''}`,
          impact: pattern.impact,
          remediation: pattern.remediation,
          severity: pattern.severity,
          cwe_id: pattern.cwe_id,
          steps_to_reproduce: [
            'Run `sentinel detect --detector rust-unchecked-arithmetic --input <record.json>` over the record carrying the text.',
            `Observe the finding for ${pattern.id} at ${where}.`,
            'Verify out of band whether the operands can actually overflow (and whether the values are attacker-controlled) before reporting — the detector never executes the code, so exploitability is unproven.',
          ],
          proof_of_concept: `Matched ${pattern.id} at ${where}: ${value}`,
          evidence: [
            {
              type: 'pattern-match',
              pattern: pattern.id,
              line: lineNumber,
              column,
              match: value,
              ...(source ? { source } : {}),
              ...(enclosing ? { enclosing_function: enclosing } : {}),
            },
          ],
          discovery_tool: tool || 'rust-unchecked-arithmetic',
          ...(isNonEmptyString(record.session_id) ? { session_id: record.session_id } : {}),
          ...(isNonEmptyString(record.target_id) ? { target_id: record.target_id } : {}),
          ...(isNonEmptyString(record.asset_id) ? { asset_id: record.asset_id } : {}),
        });
      }
    }
  }

  return { rawFindings, truncated };
}

// The detector: rustUncheckedArithmeticDetector(input, defaults)
// -> { findings, skipped, errors }. A batch record
// `{ tool, results: [...] }` scans each result with the batch
// tool forced as discovery_tool (the stub convention); any other
// object is treated as a single content record. A non-object
// input throws DETECTOR_INVALID_INPUT. Bad records are counted
// in `skipped`, never thrown.
function rustUncheckedArithmeticDetector(input, defaults) {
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
        throw new Error('rust-unchecked-arithmetic: each record must be an object with a "content" string.');
      }
      const { rawFindings, truncated } = scanRecord(record, tool);
      for (const raw of rawFindings) {
        findings.push(normalizeRawFinding(raw, defaults));
      }
      if (truncated > 0) {
        errors.push(`rust-unchecked-arithmetic: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = rustUncheckedArithmeticDetector;
module.exports.rustUncheckedArithmeticDetector = rustUncheckedArithmeticDetector;
module.exports.PATTERNS = PATTERNS;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
