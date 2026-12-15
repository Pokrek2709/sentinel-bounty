// First Rust detector family (round 143, Track A, regex layer 1):
// rust-unsafe-block.
//
// This is the second of five regex-layer Rust detectors (round
// 143). There is NO Rust toolchain in the VM (no cargo, no
// rustc), so detection is regex over operator-supplied local
// text only — the same discipline as dangerous-call (round 87),
// with the detector name changed. It scans the `content`
// string of a local input record — text the operator already
// holds (for example Rust source code or a code excerpt
// captured in the lab) and hands to `sentinel detect
// --detector rust-unsafe-block --input <record.json>`. It never
// reads a file itself, never makes a request, and never
// executes the code it scans: a match proves the `unsafe`
// text is present in the supplied text; it does not prove the
// unsafe code is reachable, incorrect, or exploitable. Every
// finding therefore carries the default confidence `potential`,
// and exploitability must be verified out of band before
// reporting.
//
// Patterns (both `unsafe` syntax, word-boundary anchored so
// lookalikes such as `unsafe_code` or a bare `unsafe` in prose
// do not match; no parser, which would be needed to tell a
// real unsafe block from a comment and is out of scope for
// this detector):
//   unsafe-block              unsafe { / unsafe{            CWE-693, medium
//   unsafe-fn                 unsafe fn / extern / impl /   CWE-693, medium
//                             trait
// The two patterns are disjoint by construction: `unsafe-block`
// requires `{` immediately after `unsafe` (plus optional
// whitespace), while `unsafe-fn` requires a keyword (`fn`,
// `extern`, `impl`, `trait`) after `unsafe` — so `unsafe fn
// foo() {}` yields exactly ONE finding (unsafe-fn), never two.
// A documentation example (for instance `unsafe { ... }` in a
// how-to) WILL match — the detector reports what it sees in
// the text; the operator triages it, and the validator's
// `false_positive` verdict exists for exactly that. A match in
// a comment or a string literal is the same: the detector has
// no parser and cannot tell code from prose, so a match is a
// lead, never a verdict.
//
// HONEST LIMIT (also in docs/detection-rust-unsafe-block-v1.md):
// the regex cannot tell whether an unsafe block is correct —
// most unsafe code in the wild is sound, and `unsafe` is
// legitimate (FFI, performance) when the safety contract is
// upheld. A match is a lead to audit, not a verdict that the
// code is memory-unsafe.
//
// LANGUAGE GATE (round 164, G-13): the record is refused
// (skipped, reason `language-mismatch`) when its `language`
// is set and not Rust, or its `filename` does not end in
// `.rs` — see rust-language-gate.js. A record carrying
// neither signal scans as written.
// Safety properties (tested, not assumed):
// - A finding carries only the matched text (for example
//   `unsafe {` or `unsafe fn`), never the whole source line:
//   the line could hold adjacent sensitive data, and the
//   match itself is the evidence. No secret can leak through
//   this detector — it matches `unsafe` syntax, not
//   credential formats — but the same discipline as
//   dangerous-call applies: evidence is the match, not the
//   surrounding text.
// - `finding_id` is deterministic: `rust-unsafe-block-` +
//   the first 16 hex chars of SHA-256
//   (`rust-unsafe-block:<pattern>:<line>:<column>:<match>`).
//   The same text on the same line at a different column is
//   a different finding (a different site); the same text on
//   a different line is a different finding; only the exact
//   same (pattern, line, column, match) would dedupe, which
//   cannot occur twice in one scan — the identity is per
//   site, not per text (like dangerous-call, unlike
//   secret-scan, where the secret value IS the identity).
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
//   carries `discovery_tool: 'rust-unsafe-block'`.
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
const { rustAttributeSpans, matchInAttribute } = require('./rust-context');

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;

// pattern id -> { label, regex (global), vulnerability_type,
// severity, cwe_id, title, impact, remediation }.
// Both patterns are medium: `unsafe` by itself is not a bug —
// it opts out of Rust's memory-safety guarantees, and whether
// the code inside upholds the safety contract is unproven by
// a text match. The class 'protection mechanism failure' has
// no dedicated evidence-checklist class and resolves to the
// generic checklist; that mapping is the validator's, not
// this module's.
const PATTERNS = [
  {
    id: 'unsafe-block',
    label: 'unsafe block',
    regex: /\bunsafe\s*\{/g,
    vulnerability_type: 'protection mechanism failure',
    severity: 'medium',
    cwe_id: 'CWE-693',
    impact: 'An unsafe block disables Rust\'s memory-safety guarantees inside it; a bug there (out-of-bounds access, use-after-free, data race) can become memory unsafety with no compiler check to catch it.',
    remediation: 'Minimize unsafe blocks, wrap them in a safe API whose safety contract is documented and upheld by construction, and audit + test the block (with Miri when available).',
  },
  {
    id: 'unsafe-fn',
    label: 'unsafe fn/item',
    regex: /\bunsafe\s+(?:fn|extern|impl|trait)\b/g,
    vulnerability_type: 'protection mechanism failure',
    severity: 'medium',
    cwe_id: 'CWE-693',
    impact: 'An unsafe fn (or extern/impl/trait item) places its safety contract on the caller or implementor; a caller that breaks the contract can cause memory unsafety with no compiler check to catch it.',
    remediation: 'Minimize unsafe items, document the exact safety contract each caller must uphold, prefer a safe wrapper API, and audit + test every call site (with Miri when available).',
  },
];

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function findingIdFor(patternId, lineNumber, column, match) {
  const digest = crypto
    .createHash('sha256')
    .update(`rust-unsafe-block:${patternId}:${lineNumber}:${column}:${match}`, 'utf8')
    .digest('hex');
  return `rust-unsafe-block-${digest.slice(0, 16)}`;
}

// Scan one content record into raw findings. Throws on a record
// that cannot be scanned (no usable content, oversized content,
// wrong-typed `source`); the caller counts those in `skipped`.
// Returns { rawFindings, truncated } where `truncated` is the
// count of matches dropped by the per-record cap (0 when none).
function scanRecord(record, tool) {
  if (!isNonEmptyString(record.content)) {
    throw new Error('rust-unsafe-block: record has no non-empty string "content" to scan.');
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`rust-unsafe-block: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.source !== undefined && record.source !== null && !isNonEmptyString(record.source)) {
    throw new Error('rust-unsafe-block: "source" must be a non-empty string when present.');
  }
  checkRustLanguageGate(record, 'rust-unsafe-block');
  const source = isNonEmptyString(record.source) ? record.source : null;

  const lines = record.content.split('\n');
  // Function spans, computed once per record: each finding
  // below carries the name of the function enclosing its
  // match line (round 160, G-09).
  const functionSpans = parseRustFunctionSpans(record.content);
  // Attribute spans (round 237): a match starting inside a
  // #[...] attribute is compile-time metadata, never a finding.
  const attributeSpans = rustAttributeSpans(record.content);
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
          description: `A ${pattern.label} (${pattern.id}) was found in operator-supplied local text at ${where}. The detector scans only the text it is handed and never executes it; whether the unsafe code is reachable, incorrect, or exploitable is unproven — verify out of band before reporting. The regex cannot tell whether the unsafe code upholds its safety contract, so a match is a lead, not a verdict.${enclosing ? ` The match is inside function \`${enclosing}\`.` : ''}`,
          impact: pattern.impact,
          remediation: pattern.remediation,
          severity: pattern.severity,
          cwe_id: pattern.cwe_id,
          steps_to_reproduce: [
            'Run `sentinel detect --detector rust-unsafe-block --input <record.json>` over the record carrying the text.',
            `Observe the finding for ${pattern.id} at ${where}.`,
            'Verify out of band whether the unsafe code upholds its safety contract and whether it is reachable — the detector never executes the code, so exploitability is unproven.',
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
          discovery_tool: tool || 'rust-unsafe-block',
          ...(isNonEmptyString(record.session_id) ? { session_id: record.session_id } : {}),
          ...(isNonEmptyString(record.target_id) ? { target_id: record.target_id } : {}),
          ...(isNonEmptyString(record.asset_id) ? { asset_id: record.asset_id } : {}),
        });
      }
    }
  }

  return { rawFindings, truncated };
}

// The detector: rustUnsafeBlockDetector(input, defaults) ->
// { findings, skipped, errors }. A batch record
// `{ tool, results: [...] }` scans each result with the batch
// tool forced as discovery_tool (the stub convention); any other
// object is treated as a single content record. A non-object
// input throws DETECTOR_INVALID_INPUT. Bad records are counted
// in `skipped`, never thrown.
function rustUnsafeBlockDetector(input, defaults) {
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
        throw new Error('rust-unsafe-block: each record must be an object with a "content" string.');
      }
      const { rawFindings, truncated } = scanRecord(record, tool);
      for (const raw of rawFindings) {
        findings.push(normalizeRawFinding(raw, defaults));
      }
      if (truncated > 0) {
        errors.push(`rust-unsafe-block: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = rustUnsafeBlockDetector;
module.exports.rustUnsafeBlockDetector = rustUnsafeBlockDetector;
module.exports.PATTERNS = PATTERNS;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
