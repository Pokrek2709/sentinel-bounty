// First Rust detector family (round 143, Track A, regex layer 1):
// rust-unwrap-expect.
//
// This is the first Rust detector in Sentinel and the first of
// five regex-layer Rust detectors (round 143). There is NO Rust
// toolchain in the VM (no cargo, no rustc), so detection is
// regex over operator-supplied local text only — the same
// discipline as dangerous-call (round 87), with the detector
// name changed. It scans the `content` string of a local input
// record — text the operator already holds (for example Rust
// source code or a code excerpt captured in the lab) and hands
// to `sentinel detect --detector rust-unwrap-expect --input
// <record.json>`. It never reads a file itself, never makes a
// request, and never executes the code it scans: a match proves
// the call text is present in the supplied text; it does not
// prove the call is reachable, the value is untrusted, or a
// panic is exploitable. Every finding therefore carries the
// default confidence `potential`, and exploitability must be
// verified out of band before reporting.
//
// Patterns (both panicking accessors, word-boundary anchored
// on the leading dot so lookalikes such as `unwrap_or(`,
// `unwrap_or_else(`, `unwrap_or_default(`, or `my_unwrap(`
// do not match; no data-flow analysis, which would need a
// parser and is out of scope for this detector):
//   unwrap-call               .unwrap()                  CWE-754, medium
//   expect-call               .expect(                   CWE-754, medium
// A documentation example (for instance `opt.unwrap()` in a
// how-to, or a test fixture calling `.expect("boom")`) WILL
// match — the detector reports what it sees in the text; the
// operator triages it, and the validator's `false_positive`
// verdict exists for exactly that. A match in a comment or a
// string literal is the same: the detector has no parser and
// cannot tell code from prose, so a match is a lead, never a
// verdict.
//
// HONEST LIMIT (also in docs/detection-rust-unwrap-expect-v1.md):
// the regex cannot tell whether the value was already checked
// with `is_some()` / `is_ok()` (or `is_none()` / `is_err()`)
// before the call — `if opt.is_some() { opt.unwrap() }` is
// safe code that still matches. A match is a lead to review,
// not a verdict that the code panics.
//
// LANGUAGE GATE (round 164, G-13): the record is refused
// (skipped, reason `language-mismatch`) when its `language`
// is set and not Rust, or its `filename` does not end in
// `.rs` — see rust-language-gate.js. A record carrying
// neither signal scans as written.
// Safety properties (tested, not assumed):
// - A finding carries only the matched call text (for example
//   `.unwrap()`), never the whole source line: the line could
//   hold adjacent sensitive data, and the call itself is the
//   evidence. No secret can leak through this detector — it
//   matches call syntax, not credential formats — but the same
//   discipline as dangerous-call applies: evidence is the
//   match, not the surrounding text.
// - `finding_id` is deterministic: `rust-unwrap-expect-` +
//   the first 16 hex chars of SHA-256
//   (`rust-unwrap-expect:<pattern>:<line>:<column>:<match>`).
//   The same call text on the same line at a different column
//   is a different finding (a different call site); the same
//   call on a different line is a different finding; only the
//   exact same (pattern, line, column, match) would dedupe,
//   which cannot occur twice in one scan — the identity is
//   per call site, not per call text (like dangerous-call,
//   unlike secret-scan, where the secret value IS the
//   identity).
// - Each finding carries the enclosing function name
//   (round 160, G-09): the evidence entry holds
//   `enclosing_function` and the description names the
//   function, so a finding can be triaged by name without
//   opening the file. A match outside every function body
//   carries no `enclosing_function` field at all. The field
//   never feeds `finding_id`, so identities are unchanged.
// - One finding per distinct (pattern, line, match) per
//   record; the first occurrence line is reported. At most
//   MAX_FINDINGS_PER_RECORD (100) findings per record;
//   further matches are dropped and the drop is recorded in
//   `errors` so a truncated scan is visible, never silent.
// - Content over MAX_CONTENT_CHARS (1,000,000) is skipped,
//   not scanned; the CLI already bounds the input file to
//   10 MiB, this bound keeps the scan itself bounded.
// - A record without a non-empty string `content` is counted
//   in `skipped` with its error recorded, never thrown; a bad
//   record never aborts a batch. A non-object input throws
//   DETECTOR_INVALID_INPUT, exactly like the stub detector.
// - Batch records `{ tool, results: [...] }` follow the stub
//   convention: the batch `tool`, when present, is forced as
//   `discovery_tool` on every finding; otherwise the finding
//   carries `discovery_tool: 'rust-unwrap-expect'`.
// - session_id / target_id / asset_id come from the record
//   itself, else from `defaults` (the CLI --session-id /
//   --target-id / --asset-id options); a record missing an id
//   after defaults is counted in `skipped`, never invented.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const crypto = require('node:crypto');
const { normalizeRawFinding } = require('./normalized-record');
const { parseRustFunctionSpans, enclosingFunctionInSpans, scanRustLine } = require('./rust-enclosing-function');
const { checkRustLanguageGate } = require('./rust-language-gate');
const { rustAttributeSpans, matchInAttribute, rustTestLines } = require('./rust-context');

// FAIL-CLOSED EXEMPTIONS (round 237, from the r234 exponent_core
// sweep: 135 unwrap/expect findings, all false positives, most of
// them overflow guards). A match does NOT fire when the panic is
// provably fail-closed or the code is not shipped logic:
//   attribute   match starts inside a #[...] attribute span
//   test-code   #[cfg(test)] / #[test] span or a tests/ file
//   checked-arithmetic
//               receiver is checked_add/sub/mul/... (optionally
//               via .ok_or(...)): the unwrap IS the overflow
//               guard — panic aborts instead of wrapping. Withheld
//               when the enclosing function already performed a
//               CPI / token transfer before the match: a panic
//               after external calls in a funds handler stays a
//               finding for manual verdict, never auto-exempt.
//   sysvar-get  Clock::get() and kin: the runtime always provides
//               the sysvar; the Err arm is unreachable in a
//               deployed program.
//   literal     Some(1)/Ok(1)/Type::new(0)/[1,2].first(): the
//               value is a compile-time literal, never None/Err.
//   guarded     same-line `if x.is_some() { ... x.unwrap() }`.
// Round 258 (verdict on the 74-finding residual, grouped by
// pattern) adds only shapes whose Err/None arm is unreachable or
// input-independent — never merely abort-safe:
//   early-return-guard
//               `if x.is_none() { return ...; }` (or is_err) at a
//               brace depth no deeper than the unwrap, same
//               receiver (optionally via .as_ref()/.as_mut()), and
//               no reassignment / take() / replace() / shadowing
//               of the receiver between guard and unwrap. A guard
//               nested inside a conditional or loop that the
//               unwrap sits outside of does NOT exempt.
//   decimal-widening
//               Decimal::from_i64/u64/i32/u32/i16/u16/i8/u8(...):
//               every such value fits rust_decimal's 96-bit
//               mantissa, so the Option is always Some.
//               from_u128/from_i128/from_f64/from_f32 still fire.
//   const-constructor
//               Type::from_<int>(CONST_PATH): the argument is a
//               compile-time constant path, so the result cannot
//               depend on input. Variables, calls, expressions,
//               and float constructors still fire.
//   precise-number-widening (round 269)
//               PreciseNumber::new(ident) / new(ident.into()) where
//               ident is an enclosing-function parameter typed
//               u128 or narrower: spl-math scales by 1e12 into a
//               U256, and u128::MAX * 1e12 fits U256, so the
//               Option is always Some. Untyped/shadowed/expression
//               arguments still fire.
//   decimal-loop-bound (round 325)
//               Decimal::from_u128(ident) where a preceding
//               `while ident > CONST { ident /= <int>=2 }` loop
//               (no break, no other write to ident in or after
//               the loop) bounds ident by an in-file u128 const
//               proven <= 2^96-1, so the Option is always Some.
//   decimal-trunc-to-u128 (round 325)
//               ident.to_u128() where ident = root.trunc(),
//               root is Decimal-typed in-file (param, annotated
//               let, self.<Decimal field>, Decimal:: ctor) and
//               assert!(root.is_sign_positive()) precedes it with
//               no reassignment of root/ident: a non-negative
//               Decimal is <= 7.9e28 < u128::MAX, always Some.
//   size-of-try-to-vec
//               x.try_to_vec().unwrap().len() (or .expect(..)):
//               the Anchor/borsh size idiom — serializing an
//               in-memory struct into a Vec cannot fail on input.
//               try_to_vec() unwraps used as data still fire.
// Everything else still fires: try_into() conversions,
// get_return_data() after CPI, .expect() on CPI results,
// as_ref() on Option state, Decimal::from_* / to_u64()
// conversions, .get(idx), iter().min() — reachability there is a
// manual verdict, and a blanket Anchor-context exemption would
// hide exactly the handler panics worth reviewing.
const NESTED_ARGS = String.raw`\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)`;
const CHECKED_ARITHMETIC_RECEIVER = new RegExp(
  String.raw`checked_(?:add|sub|mul|div|rem|neg|shl|shr|add_signed|sub_signed)\s*${NESTED_ARGS}\s*(?:\.ok_or(?:_else)?\s*${NESTED_ARGS}\s*)?$`);
const CHECKED_AND_THEN_RECEIVER = new RegExp(
  String.raw`\.and_then\s*\(\s*\|[^|]*\|\s*[^;]*checked_(?:add|sub|mul|div|rem)\s*${NESTED_ARGS}\s*\)\s*$`);
const SYSVAR_GET_RECEIVER = /\b(?:Clock|Rent|EpochSchedule|SlotHashes|StakeHistory|Rewards|Fees|RecentBlockhashes)::get\(\)\s*$/;
const LITERAL_RECEIVER = /(?:\b(?:Some|Ok)\s*\(\s*-?[\d_]+(?:\.\d+)?\s*\)|::new\s*\(\s*-?[\d_]+\s*\)|\[\s*-?[\d_,\s]+\]\s*\.\s*(?:first|last)\(\))\s*$/;
// CPI execution markers only: a CpiContext TYPE in a signature is
// not an executed call, so only CpiContext::new counts.
const CPI_MARKER = /\b(?:invoke|invoke_signed|transfer_checked)\s*\(|CpiContext::new|::cpi::|\bcpi_[a-z_]+\s*\(/;
// Round 258 shapes (see the exemption list above).
const DECIMAL_WIDENING_RECEIVER = new RegExp(
  String.raw`\bDecimal::from_(?:i64|u64|i32|u32|i16|u16|i8|u8)\s*${NESTED_ARGS}\s*$`);
const CONST_CONSTRUCTOR_RECEIVER =
  /::from_(?:u128|i128|u64|i64|u32|i32|u16|i16|u8|i8|usize|isize)\s*\(\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Z][A-Z0-9_]{1,}\s*\)\s*$/;
const PRECISE_NUMBER_RECEIVER =
  /\bPreciseNumber::new\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)(?:\s*\.\s*into\s*\(\s*\))?\s*\)\s*$/;
const TRY_TO_VEC_RECEIVER = /\.try_to_vec\(\)\s*$/;
const SIZE_OF_SUFFIX = new RegExp(
  String.raw`^\.(?:unwrap\(\)|expect\s*${NESTED_ARGS})\s*\.len\(\)`);

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Brace depth at the START of each line (blanked strings/comments),
// 0-based index aligned with `lines`.
function braceDepths(lines) {
  const depths = [];
  const state = { inBlockComment: false };
  let depth = 0;
  for (const line of lines) {
    depths.push(depth);
    const { code } = scanRustLine(line, state);
    for (const ch of code) {
      if (ch === '{') depth += 1;
      else if (ch === '}') depth -= 1;
    }
  }
  return depths;
}

// Early-return guard (round 258): `if <recv>.is_none() { return
// ...; }` / is_err before the unwrap, same receiver, guard brace
// depth no deeper than the unwrap's, and nothing between guard and
// unwrap that can reset the receiver to None/Err.
function earlyReturnGuard(lines, index, linePrefix, functionSpans) {
  const recvMatch = /([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*(?:\.\s*(?:as_ref|as_mut)\s*\(\)\s*)?$/
    .exec(linePrefix);
  if (!recvMatch) return false;
  // The receiver must be a whole path, not the tail of a call
  // chain (`foo().bar.unwrap()` — receiver is not `bar`).
  const charBefore = recvMatch.index > 0 ? linePrefix[recvMatch.index - 1] : '';
  if (/[A-Za-z0-9_.()\]!]/.test(charBefore)) return false;
  const recv = recvMatch[1].replace(/\s+/g, '');
  // A bare `self`/`ctx` style single segment is fine; a receiver
  // that is only a method name is not a value — require the
  // segment before as_ref (if any) to be a path, which the regex
  // already ensures. Reject keyword receivers.
  if (/^(?:if|else|match|return|let)$/.test(recv)) return false;
  const lineNumber = index + 1;
  let fnStart = 0;
  for (const span of functionSpans) {
    if (lineNumber >= span.start && lineNumber <= span.end && span.start > fnStart) {
      fnStart = span.start;
    }
  }
  const from = fnStart > 0 ? fnStart - 1 : Math.max(0, index - 40);
  const beforeLines = lines.slice(from, index);
  const before = beforeLines.join('\n') + (beforeLines.length ? '\n' : '') + linePrefix;
  const guardRe = new RegExp(
    String.raw`\bif\s+${escapeRegExp(recv)}\s*\.\s*is_(?:none|err)\s*\(\)\s*\{[^{}]*\breturn\b[^{}]*\}`,
    'g');
  let guard = null;
  let m;
  while ((m = guardRe.exec(before)) !== null) guard = m;
  if (!guard) return false;
  const depths = braceDepths(lines);
  const guardLine = from + before.slice(0, guard.index).split('\n').length - 1;
  if (depths[guardLine] > depths[index]) return false;
  const between = before.slice(guard.index + guard[0].length);
  const firstSeg = recv.split('.')[0];
  const resetRe = new RegExp(
    String.raw`(?:\b${escapeRegExp(recv)}\s*=[^=]|\b${escapeRegExp(recv)}\s*\.\s*(?:take|replace)\s*\(|\blet\s+(?:mut\s+)?${escapeRegExp(firstSeg)}\b)`);
  return !resetRe.test(between);
}

// PreciseNumber widening (round 269): the argument identifier must
// be a parameter of the enclosing function typed u128 or narrower,
// with no shadowing `let` of the same name before the unwrap.
function preciseNumberWidening(lines, index, prefix, functionSpans, linePrefix) {
  const m = PRECISE_NUMBER_RECEIVER.exec(prefix);
  if (!m) return false;
  const ident = m[1];
  const lineNumber = index + 1;
  let fnStart = 0;
  for (const span of functionSpans) {
    if (lineNumber >= span.start && lineNumber <= span.end && span.start > fnStart) {
      fnStart = span.start;
    }
  }
  if (fnStart === 0) return false;
  const scope = lines.slice(fnStart - 1, index + 1).join('\n');
  const paramRe = new RegExp(
    String.raw`\b${escapeRegExp(ident)}\s*:\s*(?:u128|u64|u32|u16|u8|usize)\b`);
  if (!paramRe.test(scope)) return false;
  const shadowRe = new RegExp(
    String.raw`\blet\s+(?:mut\s+)?${escapeRegExp(ident)}\b`);
  // Only lines before the unwrap: `let num = PreciseNumber::new(num)`
  // shadows on the same line but its RHS still reads the parameter.
  const before = lines.slice(fnStart - 1, index).join('\n');
  if (shadowRe.test(before)) return false;
  // Same-line shadow before the receiver (`let v = f(); new(v)`)
  // also voids the parameter type; the `let x =` of the unwrap
  // statement itself is after this point in linePrefix terms only
  // when it binds a different name, so test the text before the
  // PreciseNumber::new( receiver.
  const recvAt = (linePrefix || '').lastIndexOf('PreciseNumber::new');
  const head = recvAt >= 0 ? linePrefix.slice(0, recvAt) : '';
  return !shadowRe.test(head.replace(/\blet\s+(?:mut\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*$/, ''));
}

// Enclosing-function scope text before the unwrap line, plus the
// line prefix. Returns null outside any function span.
function fnScopeBefore(lines, index, functionSpans, linePrefix) {
  const lineNumber = index + 1;
  let fnStart = 0;
  for (const span of functionSpans) {
    if (lineNumber >= span.start && lineNumber <= span.end && span.start > fnStart) {
      fnStart = span.start;
    }
  }
  if (fnStart === 0) return null;
  return lines.slice(fnStart - 1, index).join('\n')
    + (index > fnStart - 1 ? '\n' : '') + linePrefix;
}

const MAX_U96 = (1n << 96n) - 1n;

// In-file `const NAME: u128 = <expr>;` proven <= 2^96-1. Only
// literal and (1 << N) [- 1] forms are evaluated; anything else
// (cross-file const, call, arithmetic) fails closed.
function constProvenWithinU96(lines, name) {
  const re = new RegExp(
    String.raw`\bconst\s+${escapeRegExp(name)}\s*:\s*u128\s*=\s*([^;]+);`);
  const m = re.exec(lines.join('\n'));
  if (!m) return false;
  const expr = m[1].trim();
  const shift = /^\(?\s*1(?:u128)?\s*<<\s*(\d+)\s*\)?\s*(?:-\s*1)?$/.exec(expr);
  if (shift) {
    const n = BigInt(shift[1]);
    const value = expr.includes('-') ? (1n << n) - 1n : (1n << n);
    return value <= MAX_U96;
  }
  if (/^\d[\d_]*$/.test(expr)) return BigInt(expr.replace(/_/g, '')) <= MAX_U96;
  return false;
}

// Decimal loop bound (round 325): see exemption list above.
function decimalLoopBound(lines, index, prefix, functionSpans, linePrefix) {
  const m = /\bDecimal::from_u128\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*$/.exec(prefix);
  if (!m) return false;
  const ident = m[1];
  const scope = fnScopeBefore(lines, index, functionSpans, linePrefix);
  if (scope === null) return false;
  const loopRe = new RegExp(
    String.raw`\bwhile\s+${escapeRegExp(ident)}\s*>=?\s*([A-Z][A-Z0-9_]*)\s*\{`, 'g');
  let loop = null;
  let lm;
  while ((lm = loopRe.exec(scope)) !== null) loop = lm;
  if (!loop || !constProvenWithinU96(lines, loop[1])) return false;
  // Brace-match the loop body.
  const bodyStart = loop.index + loop[0].length;
  let depth = 1;
  let i = bodyStart;
  while (i < scope.length && depth > 0) {
    if (scope[i] === '{') depth += 1;
    else if (scope[i] === '}') depth -= 1;
    i += 1;
  }
  if (depth !== 0) return false;
  const body = scope.slice(bodyStart, i - 1);
  const after = scope.slice(i);
  if (/\bbreak\b/.test(body)) return false;
  // Body must divide ident by an integer >= 2 and write ident in
  // no other way (no plain/compound assignment, no &mut borrow).
  const divRe = new RegExp(
    String.raw`\b${escapeRegExp(ident)}\s*/=\s*(\d[\d_]*)\b`);
  const div = divRe.exec(body);
  if (!div || BigInt(div[1].replace(/_/g, '')) < 2n) return false;
  const writeRe = new RegExp(
    String.raw`(?:\b${escapeRegExp(ident)}\s*(?:[+\-*/%&|^]|<<|>>)?=[^=]|\blet\s+(?:mut\s+)?${escapeRegExp(ident)}\b|&\s*mut\s+${escapeRegExp(ident)}\b)`, 'g');
  const writes = [...body.matchAll(writeRe)];
  if (writes.length !== 1 || !writes[0][0].includes('/=')) return false;
  // After the loop ident must not be mentioned at all before the
  // receiver, except the `let ident =` binding of this statement.
  const head = after.replace(
    new RegExp(String.raw`\blet\s+(?:mut\s+)?${escapeRegExp(ident)}\s*=\s*Decimal::from_u128\s*\(\s*${escapeRegExp(ident)}\s*\)\s*$`), '');
  return !new RegExp(String.raw`\b${escapeRegExp(ident)}\b`).test(head);
}

// Decimal trunc to u128 (round 325): see exemption list above.
function decimalTruncToU128(lines, index, prefix, functionSpans, linePrefix) {
  const m = /(?:^|[^A-Za-z0-9_.])([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*to_u128\(\)\s*$/.exec(prefix);
  if (!m) return false;
  const ident = m[1];
  const scope = fnScopeBefore(lines, index, functionSpans, linePrefix);
  if (scope === null) return false;
  const truncRe = new RegExp(
    String.raw`\blet\s+${escapeRegExp(ident)}\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*trunc\(\)\s*;`);
  const trunc = truncRe.exec(scope);
  if (!trunc) return false;
  const root = trunc[1];
  if (root === ident) return false;
  const assertRe = new RegExp(
    String.raw`\bassert!\s*\(\s*(?:${escapeRegExp(root)}\s*\.\s*is_sign_positive\(\)|!\s*${escapeRegExp(root)}\s*\.\s*is_sign_negative\(\))\s*\)`);
  const assertion = assertRe.exec(scope);
  if (!assertion || assertion.index > trunc.index) return false;
  // Root must be Decimal-typed by in-file evidence.
  const fileText = lines.join('\n');
  let decimalTyped = new RegExp(
    String.raw`\b${escapeRegExp(root)}\s*:\s*&?\s*Decimal\b`).test(scope)
    || new RegExp(
      String.raw`\blet\s+(?:mut\s+)?${escapeRegExp(root)}\s*=\s*Decimal::`).test(scope);
  if (!decimalTyped) {
    const fieldAssign = new RegExp(
      String.raw`\blet\s+(?:mut\s+)?${escapeRegExp(root)}\s*=\s*self\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*;`)
      .exec(scope);
    if (fieldAssign) {
      decimalTyped = new RegExp(
        String.raw`\b${escapeRegExp(fieldAssign[1])}\s*:\s*Decimal\b`).test(fileText);
    }
  }
  if (!decimalTyped) return false;
  // No reassignment/shadowing of root or ident anywhere in scope
  // beyond their single bindings (the trunc let for ident; the
  // final `let ident = ...<receiver>` binding is stripped first).
  const cleaned = scope.replace(
    new RegExp(String.raw`\blet\s+(?:mut\s+)?${escapeRegExp(ident)}\s*=\s*[^;]*$`), '');
  for (const name of [root, ident]) {
    const lets = [...cleaned.matchAll(new RegExp(
      String.raw`\blet\s+(?:mut\s+)?${escapeRegExp(name)}\b`, 'g'))];
    if (lets.length > 1) return false;
    const unbound = cleaned.replace(new RegExp(
      String.raw`\blet\s+(?:mut\s+)?${escapeRegExp(name)}\b[^=;]*=`, 'g'), '');
    if (new RegExp(String.raw`\b${escapeRegExp(name)}\s*(?:[+\-*/%&|^]|<<|>>)?=[^=]`)
      .test(unbound)) return false;
    if (new RegExp(String.raw`&\s*mut\s+${escapeRegExp(name)}\b`).test(cleaned)) return false;
  }
  return true;
}


function unwrapExemption(lines, index, matchIndex, attributeSpans, testLines, functionSpans, rest) {
  const lineNumber = index + 1;
  if (matchInAttribute(attributeSpans, lineNumber, matchIndex)) return 'attribute';
  if (testLines.has(lineNumber)) return 'test-code';
  const start = Math.max(0, index - 5);
  const prefix = lines.slice(start, index).join('\n')
    + (index > start ? '\n' : '') + lines[index].slice(0, matchIndex);
  if (SYSVAR_GET_RECEIVER.test(prefix)) return 'sysvar-get';
  if (LITERAL_RECEIVER.test(prefix)) return 'literal';
  if (DECIMAL_WIDENING_RECEIVER.test(prefix)) return 'decimal-widening';
  if (CONST_CONSTRUCTOR_RECEIVER.test(prefix)) return 'const-constructor';
  if (preciseNumberWidening(lines, index, prefix, functionSpans, lines[index].slice(0, matchIndex))) {
    return 'precise-number-widening';
  }
  if (decimalLoopBound(lines, index, prefix, functionSpans, lines[index].slice(0, matchIndex))) {
    return 'decimal-loop-bound';
  }
  if (decimalTruncToU128(lines, index, prefix, functionSpans, lines[index].slice(0, matchIndex))) {
    return 'decimal-trunc-to-u128';
  }
  if (typeof rest === 'string' && TRY_TO_VEC_RECEIVER.test(prefix)
    && SIZE_OF_SUFFIX.test(rest)) return 'size-of-try-to-vec';
  const linePrefix = lines[index].slice(0, matchIndex);
  if (/\bif\b[^;]*\.is_(?:some|ok)\(\)/.test(linePrefix)) return 'guarded';
  if (earlyReturnGuard(lines, index, linePrefix, functionSpans)) {
    return 'early-return-guard';
  }
  if (CHECKED_ARITHMETIC_RECEIVER.test(prefix) || CHECKED_AND_THEN_RECEIVER.test(prefix)) {
    // Withhold after a CPI / transfer in the same function.
    let fnStart = 0;
    for (const span of functionSpans) {
      if (lineNumber >= span.start && lineNumber <= span.end && span.start > fnStart) {
        fnStart = span.start;
      }
    }
    const before = lines.slice(Math.max(0, fnStart - 1), index).join('\n');
    if (!CPI_MARKER.test(before)) return 'checked-arithmetic';
  }
  return null;
}

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;

// pattern id -> { label, regex (global), vulnerability_type,
// severity, cwe_id, title, impact, remediation }.
// Both patterns are medium: `.unwrap()` / `.expect()` panics
// only on an Err/None value, and whether that value is
// attacker-reachable is unproven by a text match. The class
// 'unhandled exception' has no dedicated evidence-checklist
// class and resolves to the generic checklist; that mapping is
// the validator's, not this module's.
const PATTERNS = [
  {
    id: 'unwrap-call',
    label: '.unwrap() call',
    regex: /\.unwrap\s*\(\)/g,
    vulnerability_type: 'unhandled exception',
    severity: 'medium',
    cwe_id: 'CWE-754',
    impact: 'Calling .unwrap() on an Err or None value panics and aborts the current thread; when the value comes from untrusted input, a reachable panic is a denial of service.',
    remediation: 'Replace .unwrap() with the `?` operator, `ok_or`/`map_err` to turn the failure into a handled error, or check `is_some()`/`is_ok()` before unwrapping.',
  },
  {
    id: 'expect-call',
    label: '.expect() call',
    regex: /\.expect\s*\(/g,
    vulnerability_type: 'unhandled exception',
    severity: 'medium',
    cwe_id: 'CWE-754',
    impact: 'Calling .expect() on an Err or None value panics (with the supplied message) and aborts the current thread; when the value comes from untrusted input, a reachable panic is a denial of service — the message does not make the panic safe.',
    remediation: 'Replace .expect() with the `?` operator, `ok_or`/`map_err` to turn the failure into a handled error, or check `is_some()`/`is_ok()` before unwrapping.',
  },
];

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function findingIdFor(patternId, lineNumber, column, match) {
  const digest = crypto
    .createHash('sha256')
    .update(`rust-unwrap-expect:${patternId}:${lineNumber}:${column}:${match}`, 'utf8')
    .digest('hex');
  return `rust-unwrap-expect-${digest.slice(0, 16)}`;
}

// Scan one content record into raw findings. Throws on a record
// that cannot be scanned (no usable content, oversized content,
// wrong-typed `source`); the caller counts those in `skipped`.
// Returns { rawFindings, truncated } where `truncated` is the
// count of matches dropped by the per-record cap (0 when none).
function scanRecord(record, tool) {
  if (!isNonEmptyString(record.content)) {
    throw new Error('rust-unwrap-expect: record has no non-empty string "content" to scan.');
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`rust-unwrap-expect: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.source !== undefined && record.source !== null && !isNonEmptyString(record.source)) {
    throw new Error('rust-unwrap-expect: "source" must be a non-empty string when present.');
  }
  checkRustLanguageGate(record, 'rust-unwrap-expect');
  const source = isNonEmptyString(record.source) ? record.source : null;

  const lines = record.content.split('\n');
  // Function spans, computed once per record: each finding
  // below carries the name of the function enclosing its
  // match line (round 160, G-09).
  const functionSpans = parseRustFunctionSpans(record.content);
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
        const rest = line.slice(match.index)
          + (index + 1 < lines.length ? `\n${lines[index + 1].trim()}` : '');
        if (unwrapExemption(lines, index, match.index, attributeSpans, testLines, functionSpans, rest)) {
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
          description: `A ${pattern.label} (${pattern.id}) was found in operator-supplied local text at ${where}. The detector scans only the text it is handed and never executes it; whether the call is reachable or the value is attacker-controlled is unproven — verify out of band before reporting. The regex cannot tell whether the value was already checked with is_some()/is_ok(), so a match is a lead, not a verdict.${enclosing ? ` The match is inside function \`${enclosing}\`.` : ''}`,
          impact: pattern.impact,
          remediation: pattern.remediation,
          severity: pattern.severity,
          cwe_id: pattern.cwe_id,
          steps_to_reproduce: [
            'Run `sentinel detect --detector rust-unwrap-expect --input <record.json>` over the record carrying the text.',
            `Observe the finding for ${pattern.id} at ${where}.`,
            'Verify out of band whether the value can be Err/None with attacker-controlled input, and whether it was already checked with is_some()/is_ok() before the call — the detector never executes the code, so exploitability is unproven.',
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
          discovery_tool: tool || 'rust-unwrap-expect',
          ...(isNonEmptyString(record.session_id) ? { session_id: record.session_id } : {}),
          ...(isNonEmptyString(record.target_id) ? { target_id: record.target_id } : {}),
          ...(isNonEmptyString(record.asset_id) ? { asset_id: record.asset_id } : {}),
        });
      }
    }
  }

  return { rawFindings, truncated };
}

// The detector: rustUnwrapExpectDetector(input, defaults) ->
// { findings, skipped, errors }. A batch record
// `{ tool, results: [...] }` scans each result with the batch
// tool forced as discovery_tool (the stub convention); any other
// object is treated as a single content record. A non-object
// input throws DETECTOR_INVALID_INPUT. Bad records are counted
// in `skipped`, never thrown.
function rustUnwrapExpectDetector(input, defaults) {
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
        throw new Error('rust-unwrap-expect: each record must be an object with a "content" string.');
      }
      const { rawFindings, truncated } = scanRecord(record, tool);
      for (const raw of rawFindings) {
        findings.push(normalizeRawFinding(raw, defaults));
      }
      if (truncated > 0) {
        errors.push(`rust-unwrap-expect: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = rustUnwrapExpectDetector;
module.exports.rustUnwrapExpectDetector = rustUnwrapExpectDetector;
module.exports.PATTERNS = PATTERNS;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
module.exports.unwrapExemption = unwrapExemption;
