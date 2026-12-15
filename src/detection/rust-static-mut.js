// First Rust detector family (round 143, Track A, regex layer 1):
// rust-static-mut.
//
// There is no Rust toolchain in this VM (no cargo/rustc), so this
// detector is a line-based regex scan of operator-supplied local
// text, in the same shape as dangerous-call (round 87). It scans
// the `content` string of a local input record — text the operator
// already holds (for example Rust source or a code excerpt
// captured in the lab) and hands to
// `sentinel detect --detector rust-static-mut --input <record.json>`.
// It never reads a file itself, never makes a request, and never
// executes the code it scans: a match proves the declaration text
// is present in the supplied text; it does not prove the mutable
// static is ever accessed, shared across threads, or actually
// raced. Every finding therefore carries the default confidence
// `potential`, and exploitability must be verified out of band
// before reporting.
//
// Pattern (one pattern, matched per line with a global regex):
//   static-mut   `static mut` declaration   CWE-362, medium
// `static mut` is a mutable global that any thread can access
// without synchronization — a data race / undefined behaviour
// when accessed concurrently — and accessing it is itself an
// `unsafe` operation in Rust. The word boundary keeps lookalikes
// out: `static FOO` (immutable) does not match, `let mut x`
// does not match, and `mut static FOO` (reversed order — not
// valid Rust) does not match.
//
// HONEST LIMIT: the detector has no parser. A match inside a
// comment or a string literal still matches — it cannot tell
// code from prose — so a match is a lead, never a verdict. The
// operator triages it, and the validator's `false_positive`
// verdict exists for exactly that. A documentation example (for
// instance `static mut COUNTER: u32 = 0;` in a how-to) WILL
// match — the detector reports what it sees in the text.
//
// LANGUAGE GATE (round 164, G-13): the record is refused
// (skipped, reason `language-mismatch`) when its `language`
// is set and not Rust, or its `filename` does not end in
// `.rs` — see rust-language-gate.js. A record carrying
// neither signal scans as written.
// Safety properties (tested, not assumed):
// - A finding carries only the matched declaration text (for
//   example `static mut`), never the whole source line: the
//   line could hold adjacent sensitive data, and the match
//   itself is the evidence.
// - `finding_id` is deterministic: `rust-static-mut-` + the
//   first 16 hex chars of SHA-256
//   (`rust-static-mut:<pattern>:<line>:<column>:<match>`). The
//   same declaration text on the same line at a different column
//   is a different finding (a different declaration site); the
//   same declaration on a different line is a different finding.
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
//   carries `discovery_tool: 'rust-static-mut'`.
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
// 'race condition' has no dedicated evidence-checklist class
// and resolves to the generic checklist; that mapping is the
// validator's, not this module's.
const PATTERNS = [
  {
    id: 'static-mut',
    label: 'static mut declaration',
    regex: /\bstatic\s+mut\b/g,
    vulnerability_type: 'race condition',
    severity: 'medium',
    cwe_id: 'CWE-362',
    impact: 'A `static mut` is a mutable global that any thread can access without synchronization, so concurrent access is a data race / undefined behaviour; accessing it is itself an `unsafe` operation in Rust.',
    remediation: 'Replace the `static mut` with a synchronized or interior-mutable alternative: `Mutex` / `RwLock`, an `Atomic*` type, `OnceLock` / `LazyLock`, or `thread_local!` for per-thread state.',
  },
];

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function findingIdFor(patternId, lineNumber, column, match) {
  const digest = crypto
    .createHash('sha256')
    .update(`rust-static-mut:${patternId}:${lineNumber}:${column}:${match}`, 'utf8')
    .digest('hex');
  return `rust-static-mut-${digest.slice(0, 16)}`;
}

// Scan one content record into raw findings. Throws on a record
// that cannot be scanned (no usable content, oversized content,
// wrong-typed `source`); the caller counts those in `skipped`.
// Returns { rawFindings, truncated } where `truncated` is the
// count of matches dropped by the per-record cap (0 when none).
function scanRecord(record, tool) {
  if (!isNonEmptyString(record.content)) {
    throw new Error('rust-static-mut: record has no non-empty string "content" to scan.');
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`rust-static-mut: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.source !== undefined && record.source !== null && !isNonEmptyString(record.source)) {
    throw new Error('rust-static-mut: "source" must be a non-empty string when present.');
  }
  checkRustLanguageGate(record, 'rust-static-mut');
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
          description: `A ${pattern.label} (${pattern.id}) was found in operator-supplied local text at ${where}. The detector scans only the text it is handed and never executes it; whether the mutable static is ever accessed or shared across threads is unproven — verify out of band before reporting.${enclosing ? ` The match is inside function \`${enclosing}\`.` : ''}`,
          impact: pattern.impact,
          remediation: pattern.remediation,
          severity: pattern.severity,
          cwe_id: pattern.cwe_id,
          steps_to_reproduce: [
            'Run `sentinel detect --detector rust-static-mut --input <record.json>` over the record carrying the text.',
            `Observe the finding for ${pattern.id} at ${where}.`,
            'Verify out of band whether the mutable static is accessed concurrently or from more than one thread before reporting — the detector never executes the code, so exploitability is unproven.',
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
          discovery_tool: tool || 'rust-static-mut',
          ...(isNonEmptyString(record.session_id) ? { session_id: record.session_id } : {}),
          ...(isNonEmptyString(record.target_id) ? { target_id: record.target_id } : {}),
          ...(isNonEmptyString(record.asset_id) ? { asset_id: record.asset_id } : {}),
        });
      }
    }
  }

  return { rawFindings, truncated };
}

// The detector: rustStaticMutDetector(input, defaults) ->
// { findings, skipped, errors }. A batch record
// `{ tool, results: [...] }` scans each result with the batch
// tool forced as discovery_tool (the stub convention); any other
// object is treated as a single content record. A non-object
// input throws DETECTOR_INVALID_INPUT. Bad records are counted
// in `skipped`, never thrown.
function rustStaticMutDetector(input, defaults) {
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
        throw new Error('rust-static-mut: each record must be an object with a "content" string.');
      }
      const { rawFindings, truncated } = scanRecord(record, tool);
      for (const raw of rawFindings) {
        findings.push(normalizeRawFinding(raw, defaults));
      }
      if (truncated > 0) {
        errors.push(`rust-static-mut: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = rustStaticMutDetector;
module.exports.rustStaticMutDetector = rustStaticMutDetector;
module.exports.PATTERNS = PATTERNS;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
