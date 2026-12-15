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
// addition on its own is not evidence of a bug). Only three
// contexts are flagged, where the overflow risk is direct:
//   (a) arithmetic inside square brackets — an index or a
//       repeat-count, where an overflow produces a wrong index
//       (panic) or, in unsafe code, an out-of-bounds access;
//   (b) arithmetic as an argument sizing an allocation
//       (`with_capacity` / `reserve` / `resize` / `repeat`),
//       where an overflow produces a capacity smaller than the
//       amount actually written.
//   (c) a wrapping capacity call — `.next_power_of_two()` on
//       a receiver — where the overflow risk is the call
//       itself: it wraps silently to 0 for a large input, and
//       a caller that then grows by that capacity can loop
//       forever (RUSTSEC-2019-0033: `http` HeaderMap
//       `reserve` grew with `next_power_of_two()`). The call
//       fires only under the AND guard below, never bare:
//       a bare call on a small literal is harmless, and a
//       bare call on a runtime value in an assert or a log
//       line is only observed, never fed to a capacity —
//       neither fires, because the wrap is dangerous only
//       when the result drives growth.
// Checked arithmetic (`checked_add`, `saturating_add`,
// `wrapping_mul`, and friends) is explicitly NOT flagged: the
// operator already handled the overflow.
//
// Patterns (all matched per line with a global regex):
//   bracket-arithmetic     arithmetic inside [...]    CWE-190, medium
//   allocation-arithmetic  arithmetic in an allocation-sizing
//                          call argument              CWE-190, medium
//   wrapping-capacity-call `.next_power_of_two()` under the
//                          AND guard (capacity-feeding AND
//                          receiver not a small literal)
//                          CWE-190, medium
// `vec![0; n + 1]` is reported under bracket-arithmetic only:
// its argument sits in square brackets, not in a call's
// parentheses, so the allocation pattern never touches the
// `vec![...]` form.
//
// WRAPPING-CAPACITY-CALL GUARD (round 166, G-15): the call
// fires only when (a) its result feeds a capacity or growth
// decision, AND (b) its receiver is not a small literal.
// Both legs are required. The gap plan proposed the OR of
// the two legs, but the OR count on the clean sample was 5
// against a target of at most 2 (constant receiver, assert
// use, log use — all pure noise: the wrapped value never
// feeds a capacity, so the wrap is harmless there). The
// coordinator second pass narrowed the guard to AND: the
// corpus file still fires (line 17 satisfies both legs),
// and the clean sample yields exactly the 2 residual-noise
// findings. The AND form still satisfies the gap plan's
// guard sentence as a necessary condition — firing requires
// (a AND b), which implies (a OR b) — and it is the form
// that meets the plan's measurable target.
//   (a) capacity-feeding, any one of three regex-layer
//       signals: (a1) assigned to a variable or field whose
//       name contains `cap` / `capacity` / `size` / `grow`
//       (substring match, case-insensitive — `resize` as a
//       variable name would fire); (a2) an argument of an
//       allocation call (`with_capacity` / `reserve` /
//       `resize` / `repeat`); (a3) the tail or `return`
//       expression of a function whose name contains
//       `reserve` / `capacity` / `grow` (the enclosing
//       function comes from G-09). A compound assignment
//       (`cap += ...`) does NOT count for (a1) — only a plain
//       `=` — and leg (a) alone never fires: leg (b) must
//       hold too (a small literal feeding a capacity is
//       still a deterministic constant).
//   (b) receiver not a small literal: "small literal" is a
//       decimal or hex integer literal with value < 1024,
//       optional underscores and primitive-type suffix
//       (`8usize`, `0x10`), optionally wrapped in one pair of
//       parentheses. An identifier, a field access, a call
//       result, a parenthesised expression, or an octal/binary
//       literal is not a small literal.
// KIN DECISION (conscious): only `next_power_of_two` is in
// the pattern. `checked_next_power_of_two` returns Option, so
// the caller handles the overflow explicitly — it is NOT
// flagged, and the dot-call regex cannot match it anyway (the
// dot is followed by `checked_`, not by `next_power_of_two`).
// There is no `saturating_` / `wrapping_next_power_of_two`
// in std, so no other kin exists to decide on. The path form
// `usize::next_power_of_two()` (`::`, not `.`) is not matched:
// the flaw in the wild uses method syntax, and the corpus
// file's header comment mentions the `::` form only.
// NOISE REVIEW (round 166, G-15): counted on the clean sample
// `tests/fixtures/rust-next-power-of-two-clean.rs` BEFORE the
// pattern landed (probe `/tmp/r166-noise-probe.cjs`): raw
// matches 6, OR guard 5, AND guard 2. The OR count EXCEEDED
// the gap-plan target of at most 2 findings on the clean
// sample — the five are the constant receiver, the assert
// use, the log use, and the two capacity-feeding uses on
// runtime values. The coordinator second pass therefore
// narrowed the guard to AND (see the guard comment above):
// the shipped behavior is AND, yielding exactly the two
// capacity-feeding uses (honest residual noise: the regex
// layer cannot tell them from the flaw shape). See the
// detector doc for the per-finding list.
//
// COMMENT EXCLUSION (round 164, G-13; extended round 166,
// G-15): a bracket-arithmetic match whose opening bracket
// sits inside a comment — a `//` line comment (including
// `///` doc comments) or a `/* ... */` block comment,
// spanning lines — does NOT fire, and neither does a
// wrapping-capacity-call match whose call starts inside a
// comment. The scan is string-aware, so `//` inside a string
// literal never starts a comment, and a lifetime (`'a`,
// `'static`) never starts a char literal; the state machine
// mirrors the line blanker in rust-enclosing-function.js.
// The exclusion covers bracket-arithmetic and
// wrapping-capacity-call: an allocation-arithmetic match in
// a comment still fires, and a match in a string literal
// still fires for all patterns — both stay out of scope
// until a parser layer exists. A match whose bracket opens in
// code still fires even when a comment follows inside the
// brackets; only the match START decides. (The corpus file's
// header comment mentions `` `usize::next_power_of_two()` ``
// with `::`, so the dot-call pattern never touches it —
// verified by probe, not assumed.)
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
const { rustAttributeSpans, matchInAttribute, rustTestLines } = require('./rust-context');

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;

// --- wrapping-capacity-call guard (round 166, G-15) ---
//
// The receiver of a `.next_power_of_two()` call: a
// parenthesised expression, or a base (hex literal, decimal
// literal with optional primitive-type suffix, or an
// identifier with an optional call argument list) followed by
// any number of `.field` / `.method(...)` segments. The first
// capture group of the pattern regex is this receiver.
const TYPE_SUFFIX = '(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)?';
const NEXT_POWER_OF_TWO_RECEIVER = `(?:\\([^()\\n]*\\)|(?:0[xX][0-9a-fA-F_]+${TYPE_SUFFIX}|\\d[\\d_]*${TYPE_SUFFIX}|[A-Za-z_][A-Za-z0-9_]*(?:\\([^()\\n]*\\))?)(?:\\.[A-Za-z_][A-Za-z0-9_]*(?:\\([^()\\n]*\\))?)*)`;

// A small literal is a decimal or hex integer literal with
// value < 1024 (optional underscores and type suffix,
// optionally wrapped in one pair of parentheses).
const SMALL_LITERAL_MAX = 1024;
const CAPACITY_NAME_RE = /(?:cap|capacity|size|grow)/i;
const CAPACITY_FN_RE = /(?:reserve|capacity|grow)/i;
const ALLOC_CALL_RE = /\b(?:with_capacity|reserve|resize|repeat)\s*\(/g;

// The numeric value of a receiver when it is a decimal or hex
// integer literal (null otherwise). Parentheses are stripped
// one pair at a time; underscores are ignored; a trailing
// primitive-type suffix is ignored.
function smallLiteralValue(receiver) {
  let text = receiver.trim();
  while (text.startsWith('(') && text.endsWith(')')) text = text.slice(1, -1).trim();
  let match = /^0[xX]([0-9a-fA-F_]+?)(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)?$/.exec(text);
  if (match) return Number.parseInt(match[1].replace(/_/g, ''), 16);
  match = /^(\d[\d_]*?)(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize)?$/.exec(text);
  if (match) return Number.parseInt(match[1].replace(/_/g, ''), 10);
  return null;
}

function isSmallLiteral(receiver) {
  const value = smallLiteralValue(receiver);
  return value !== null && value < SMALL_LITERAL_MAX;
}

// Guard leg (a1): the call result is assigned to a variable
// or field whose name contains cap / capacity / size / grow.
// The text before the match on the line is scanned for the
// last `=` that is not part of ==, >=, <=, or !=; the assigned
// name is the identifier after `let` / `mut` when present
// (so `let cap: usize = ...` yields `cap`), else the last
// identifier before the `=` (so `self.cap = ...` yields
// `cap`).
function assignedToCapacityName(line, matchIndex) {
  const before = line.slice(0, matchIndex);
  for (let i = before.length - 1; i >= 0; i -= 1) {
    if (before[i] !== '=') continue;
    if (before[i - 1] === '=' || before[i - 1] === '<' || before[i - 1] === '>' || before[i - 1] === '!') continue;
    if (before[i + 1] === '=') continue;
    const lhs = before.slice(0, i);
    const letMatch = /\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)/.exec(lhs);
    if (letMatch) return CAPACITY_NAME_RE.test(letMatch[1]);
    const lastId = /([A-Za-z_][A-Za-z0-9_]*)\s*$/.exec(lhs.trim());
    return lastId ? CAPACITY_NAME_RE.test(lastId[1]) : false;
  }
  return false;
}

// Guard leg (a2): the call is an argument of an allocation
// call (with_capacity / reserve / resize / repeat) — the last
// such call opening before the match has no `)` between it
// and the match.
function isAllocationArgument(line, matchIndex) {
  ALLOC_CALL_RE.lastIndex = 0;
  let last = null;
  let match;
  while ((match = ALLOC_CALL_RE.exec(line)) !== null) {
    if (match.index < matchIndex) last = match;
    else break;
  }
  if (last === null) return false;
  const openParen = line.indexOf('(', last.index);
  return !line.slice(openParen + 1, matchIndex).includes(')');
}

// Guard leg (a3): the call is the tail or `return` expression
// of a function whose name contains reserve / capacity /
// grow — the line, stripped of a trailing comment, an
// optional leading `return`, and a trailing `;`, IS the
// matched call text.
function isCapacityFnTail(line, matchValue, enclosing) {
  if (!enclosing || !CAPACITY_FN_RE.test(enclosing)) return false;
  const stripped = line.replace(/\/\/.*$/, '').trim();
  const tail = stripped.replace(/^return\s+/, '').replace(/;\s*$/, '');
  return tail === matchValue;
}

// The AND guard for wrapping-capacity-call: fire only when
// the call result feeds a capacity or growth decision (legs
// a1-a3) AND the receiver is not a small literal. `match` is
// the regex match (group 1 is the receiver), `line` the full
// source line, `enclosing` the G-09 enclosing function name
// (or null).
function wrappingCapacityCallGuard(match, line, enclosing) {
  const capacityFeeding = assignedToCapacityName(line, match.index)
    || isAllocationArgument(line, match.index)
    || isCapacityFnTail(line, match[0], enclosing);
  return capacityFeeding && !isSmallLiteral(match[1]);
}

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
  {
    id: 'wrapping-capacity-call',
    label: 'wrapping capacity call via next_power_of_two',
    regex: new RegExp(`(${NEXT_POWER_OF_TWO_RECEIVER})\\.next_power_of_two\\s*\\(\\s*\\)`, 'g'),
    vulnerability_type: 'integer overflow',
    severity: 'medium',
    cwe_id: 'CWE-190',
    impact: 'A next_power_of_two() call wraps silently to 0 for a sufficiently large input in release mode; when the result feeds a capacity or growth decision, the caller can allocate or grow by 0 and (for a non-empty collection) loop forever.',
    remediation: 'Use checked_next_power_of_two and handle the None case, or validate the size before allocating or growing.',
    guard: wrappingCapacityCallGuard,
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
  // inside one does not fire (round 164, G-13), and neither
  // does a wrapping-capacity-call match whose call starts
  // inside one (round 166, G-15).
  const commentSpans = rustCommentSpans(record.content);
  // Attribute + test-code spans (round 237): the r234 sweep's 4
  // bracket-arithmetic findings were all #[cfg(...)] attribute
  // lines (the hyphen in "no-entrypoint" read as arithmetic);
  // test code is not shipped logic either. Both skip.
  const attributeSpans = rustAttributeSpans(record.content);
  const testLines = rustTestLines(record.content, record.filename);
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
        if (matchInAttribute(attributeSpans, lineNumber, match.index)) continue;
        if (testLines.has(lineNumber)) continue;
        if ((pattern.id === 'bracket-arithmetic' || pattern.id === 'wrapping-capacity-call')
          && matchStartsInComment(commentSpans[index], match.index)) {
          continue;
        }
        if (pattern.guard && !pattern.guard(match, line, enclosing)) {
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
