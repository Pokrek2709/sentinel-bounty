require('./freeze-gate.cjs').freezeGate('measure-recall.cjs'); // r324 emergency-stop freeze
// Recall-measurement harness (round 149, Track A).
//
// Runs each label's expected detector IN-PROCESS over the labeled
// corpus file and scores caught vs missed. Node stdlib only. No
// network, no signing, no submission, no live target.
//
// Match rules (the contract — the same rules are stated in
// docs/corpus-v1.md):
//   - caught: the expected detector yields >= 1 finding on the
//     labeled file AND the finding matches the label by one of
//     two paths (round 159, G-08):
//       * name-text: the finding text (title, description,
//         proof_of_concept, and the JSON form of every evidence
//         entry, joined) names the labeled function
//         (case-insensitive). When label.function is null,
//         any finding from the expected detector matches.
//       * location: an evidence entry of the finding carries a
//         numeric line that falls inside a function span
//         derived from the file content — see
//         findingMatchPath. The location path never replaces
//         name-text; it is an OR branch beside it, and it
//         needs the file content, so callers that pass no
//         content keep the name-text-only behavior.
//   - missed: no finding matches. The reason separates the
//     cases: "silent-empty" (a PHP detector returned an empty
//     program on content with no '<?' tag),
//     "language-mismatch" (the label file extension sits
//     outside the detector family), "parse-failure" (errors[]
//     holds a parse-failure string), "no-finding" (the detector
//     stayed silent) and "wrong-function" (findings exist, on
//     other functions). Precedence, most specific first:
//     silent-empty > language-mismatch > parse-failure >
//     oversize > detector-error > no-finding / wrong-function;
//     the first three apply only when findings are 0.
//     Two further reasons exist for detector-side refusals:
//     "oversize" (content over the detector's character cap) and
//     "detector-error" (the detector run itself failed).
//   - unknown: a finding on a corpus file that matches NO label
//     on that file. Unknown is NOT a false positive — the harness
//     never labels a finding a false positive on its own; only a
//     manual verdict can do that.
//   - no-detector: a label whose detector-expected is null. It is
//     counted apart and never counts as a miss.
//   - A miss is DATA, not an error: the harness exits 0 when it
//     runs. A non-zero exit means the harness itself failed
//     (labels file missing or invalid, corpus file missing or
//     outside the corpus directory, unknown detector name, bad
//     usage).
//
// Detector input: one record per label,
//   { content, filename: <label file>, session_id: 'measure-recall',
//     target_id: 'corpus', asset_id: <label id> }
// passed as the input and as the defaults to runDetector. This is
// the record shape the detector tests use (solidity-reentrancy,
// rust-unwrap-expect, and the tainted-* tests all call a detector
// with { content, ...IDS }); the language field is left unset
// because every detector treats an absent language as "scan as
// written" and only refuses a WRONG language. `filename` IS
// passed — the label's corpus-relative path — so detectors with
// a filename-based language gate can refuse cross-language
// input (round 164, G-13: the five Rust detectors refuse a
// non-`.rs` filename with reason `language-mismatch`). The
// filename is a dedicated field no detector copies into a
// finding, so it cannot leak into the name-text match path
// the way `source` would (a corpus filename can carry the
// labeled function name, for example
// `transpose-overflow.rs`).
//
// Content cap: detectors refuse content over MAX_CONTENT_CHARS
// (1,000,000 for the Rust regex detectors and the other capped
// detectors) by skipping the record. The harness NEVER truncates
// file content to fit: an over-cap file is run as-is, the refusal
// is recorded as reason "oversize" with the measured character
// count and the cap, and a warning entry is added to the output.
// Truncating silently would measure a different file than the
// one labeled.
//
// Usage:
//   node scripts/measure-recall.cjs [--labels <path>]
//       [--corpus <dir>] [--out <path>] [--detector <name>]
//   node scripts/measure-recall.cjs --help
//
// Defaults: --labels <repo>/corpus/labels.json,
// --corpus <repo>/corpus, JSON to stdout and the text table to
// stderr. With --out, the JSON goes to that file and the text
// table goes to stdout. --detector runs one named detector for
// every label instead of each label's detector-expected
// (recorded in the output as detector_override).
//
// Exit code: 0 the harness ran (misses are data), 1 harness
// error, 2 usage error.
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { getDetector, runDetector } = require('../src/detection/detector');

const SESSION_ID = 'measure-recall';
const TARGET_ID = 'corpus';
const FAMILIES = ['solidity', 'js', 'py', 'php', 'rust', 'go', 'mobile', 'api', 'npm'];

const EXTENSION_FAMILY = {
  '.sol': 'solidity',
  '.js': 'js',
  '.mjs': 'js',
  '.cjs': 'js',
  '.ts': 'js',
  '.py': 'py',
  '.php': 'php',
  '.rs': 'rust',
  '.go': 'go',
  '.kt': 'mobile',
  '.java': 'mobile',
  '.swift': 'mobile',
  '.xml': 'mobile',
  '.plist': 'mobile',
};

// Extension-to-family map used ONLY by the language-mismatch
// reason (G-03). It differs from EXTENSION_FAMILY in one place:
// '.ts' maps to null — no detector family claims TypeScript
// (the JS parser rejects `import type`, so a .ts file is
// outside every detector family, including js). An extension
// absent from this map entirely is unknown, not a mismatch: it
// falls through to the older reasons below.
const MISMATCH_EXTENSION_FAMILY = {
  '.sol': 'solidity',
  '.js': 'js',
  '.mjs': 'js',
  '.cjs': 'js',
  '.ts': null,
  '.py': 'py',
  '.php': 'php',
  '.rs': 'rust',
  '.go': 'go',
  '.kt': 'mobile',
  '.java': 'mobile',
  '.swift': 'mobile',
  '.xml': 'mobile',
  '.plist': 'mobile',
};

// Parse-failure strings (G-01). Every parser-based detector in
// src/detection throws '<name>: failed to parse content as
// <Language>: ...' into the envelope errors[] (Solidity,
// JavaScript, Python, PHP alike), so one case-insensitive
// pattern covers all four. Strings matched in tests:
//   'failed to parse content as Solidity: expected ...'
//   'failed to parse content as JavaScript: Unexpected token ...'
//   'failed to parse content as Python: unexpected character ...'
//   'failed to parse content as PHP: ...'
const PARSE_FAILURE_PATTERN = /failed to parse/i;

function detectorFamily(detectorName) {
  if (typeof detectorName !== 'string') return 'other';
  if (detectorName.startsWith('solidity-')) return 'solidity';
  if (detectorName.startsWith('tainted-py-')) return 'py';
  if (detectorName === 'tainted-pickle') return 'py';
  if (detectorName.startsWith('tainted-php-')) return 'php';
  if (detectorName === 'tainted-include' || detectorName === 'tainted-unserialize') return 'php';
  if (detectorName.startsWith('rust-')) return 'rust';
  if (detectorName.startsWith('go-')) return 'go';
  if (detectorName.startsWith('mobile-')) return 'mobile';
  if (detectorName.startsWith('api-')) return 'api';
  if (detectorName.startsWith('npm-')) return 'npm';
  return 'js';
}

function familyForLabel(label) {
  if (label.family !== undefined && label.family !== null) {
    if (typeof label.family !== 'string' || !FAMILIES.includes(label.family)) {
      throw new Error(
        `MEASURE_RECALL_INVALID_LABEL: label ${JSON.stringify(label.id)} has family ${JSON.stringify(label.family)}; expected one of ${FAMILIES.join(', ')}.`,
      );
    }
    return label.family;
  }
  const ext = path.extname(label.file || '').toLowerCase();
  if (EXTENSION_FAMILY[ext]) return EXTENSION_FAMILY[ext];
  return detectorFamily(label['detector-expected']);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function validateLabel(raw, index) {
  if (!isPlainObject(raw)) {
    throw new Error(`MEASURE_RECALL_INVALID_LABEL: label at index ${index} is not an object.`);
  }
  if (typeof raw.id !== 'string' || raw.id.trim() === '') {
    throw new Error(`MEASURE_RECALL_INVALID_LABEL: label at index ${index} has no non-empty string "id".`);
  }
  if (typeof raw.file !== 'string' || raw.file.trim() === '') {
    throw new Error(`MEASURE_RECALL_INVALID_LABEL: label ${JSON.stringify(raw.id)} has no non-empty string "file".`);
  }
  if (raw['detector-expected'] !== null && (typeof raw['detector-expected'] !== 'string' || raw['detector-expected'].trim() === '')) {
    throw new Error(
      `MEASURE_RECALL_INVALID_LABEL: label ${JSON.stringify(raw.id)} has detector-expected ${JSON.stringify(raw['detector-expected'])}; expected a detector name string or null.`,
    );
  }
  if (raw.function !== undefined && raw.function !== null && typeof raw.function !== 'string') {
    throw new Error(`MEASURE_RECALL_INVALID_LABEL: label ${JSON.stringify(raw.id)} has a non-string "function".`);
  }
  if (raw.source !== undefined && raw.source !== null && typeof raw.source !== 'string') {
    throw new Error(`MEASURE_RECALL_INVALID_LABEL: label ${JSON.stringify(raw.id)} has a non-string "source".`);
  }
  return {
    id: raw.id,
    file: raw.file,
    'detector-expected': raw['detector-expected'],
    function: raw.function === undefined ? null : raw.function,
    family: raw.family === undefined ? null : raw.family,
    source: raw.source === undefined ? null : raw.source,
  };
}

// Read and validate a labels file. Accepts a bare JSON array or an
// object with a "labels" array. Throws a named error on a missing
// file, bad JSON, or an invalid label.
function loadLabels(labelsPath) {
  let text;
  try {
    text = fs.readFileSync(labelsPath, 'utf8');
  } catch {
    throw new Error(`MEASURE_RECALL_LABELS_NOT_FOUND: labels file not found: ${labelsPath}.`);
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new Error(`MEASURE_RECALL_INVALID_LABELS: labels file ${labelsPath} is not valid JSON: ${error.message}`);
  }
  const rawLabels = Array.isArray(parsed) ? parsed : parsed.labels;
  if (!Array.isArray(rawLabels)) {
    throw new Error(`MEASURE_RECALL_INVALID_LABELS: labels file ${labelsPath} must hold a JSON array or an object with a "labels" array.`);
  }
  const labels = rawLabels.map((raw, index) => validateLabel(raw, index));
  const seen = new Set();
  for (const label of labels) {
    if (seen.has(label.id)) {
      throw new Error(`MEASURE_RECALL_INVALID_LABEL: duplicate label id ${JSON.stringify(label.id)}.`);
    }
    seen.add(label.id);
  }
  return labels;
}

// Resolve a label's file inside the corpus directory. A path that
// escapes the corpus directory (absolute, or with "..") is refused
// rather than read.
function resolveCorpusFile(corpusDir, relativeFile, labelId) {
  const resolved = path.resolve(corpusDir, relativeFile);
  const root = path.resolve(corpusDir);
  if (resolved !== root && !resolved.startsWith(`${root}${path.sep}`)) {
    throw new Error(`MEASURE_RECALL_FILE_OUTSIDE_CORPUS: label ${JSON.stringify(labelId)} file ${JSON.stringify(relativeFile)} resolves outside the corpus directory.`);
  }
  return resolved;
}

// The text a finding is matched against: title, description,
// proof_of_concept, and the JSON form of every evidence entry.
// Evidence entries carry the function name for the Solidity
// detectors (evidence[].function, title, notes); the JSON form
// keeps the match working for detectors that put the name in a
// structured field instead of prose.
function findingText(finding) {
  const parts = [];
  if (typeof finding.title === 'string') parts.push(finding.title);
  if (typeof finding.description === 'string') parts.push(finding.description);
  if (typeof finding.proof_of_concept === 'string') parts.push(finding.proof_of_concept);
  if (Array.isArray(finding.evidence)) {
    for (const entry of finding.evidence) {
      try {
        parts.push(JSON.stringify(entry));
      } catch {
        parts.push(String(entry));
      }
    }
  }
  return parts.join('\n');
}

function findingMatchesLabel(finding, label, content) {
  if (finding.discovery_tool !== label['detector-expected']) return false;
  if (label.function === null || label.function === undefined) return true;
  if (findingText(finding).toLowerCase().includes(label.function.toLowerCase())) return true;
  // Location path (round 159, G-08): only when the caller passes
  // the file content. A 2-argument call keeps the name-text-only
  // behavior, so old callers and old tests are unchanged.
  if (typeof content !== 'string') return false;
  return findingMatchPath(finding, label, content) !== null;
}

// Rust function-definition line: an optional visibility marker
// (pub, pub(crate), pub(super), pub(in ...)), then any of the
// qualifiers unsafe / async / const / extern (with an optional
// "C" string after extern), then `fn NAME`. The name is the
// first capture group. Lines that only declare a trait method
// (no body brace) are handled by the span scan, not by this
// pattern: a definition with no opening brace yields no span.
const FN_DEFINITION_PATTERN = /^\s*(?:(?:pub|unsafe|async|const|extern)(?:\s*\([^)]*\)|\s+"[^"]*")?\s+)*fn\s+([A-Za-z_][A-Za-z0-9_]*)\b/;

// Scan one Rust source line, returning the line with string
// contents, char literals, and comments blanked (`code`) and the
// net brace count outside strings and comments (`delta`). Block
// comments span lines, so `state.inBlockComment` carries across
// calls; strings and char literals never span lines in Rust, so
// those two states reset per line. A `'` starts a char literal
// only when the next character is a backslash or the character
// after next is a closing quote — a lifetime (`'a`, `'static`)
// does not.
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
// end } per function definition, where start is the 1-based line
// of the `fn NAME` definition and end is the 1-based line of its
// closing brace. Brace depth is counted from the definition line
// (the opening brace may sit on a later line, after a `where`
// clause); a definition that never opens a brace (a trait
// declaration) yields no span. Comment lines never yield a
// definition: `//` and `///` lines are blanked by the scan
// before the pattern runs.
function parseRustFunctionSpans(content) {
  if (typeof content !== 'string' || content === '') return [];
  const lines = content.split('\n');
  const state = { inBlockComment: false };
  const spans = [];
  let pending = null;
  let open = null;
  for (let i = 0; i < lines.length; i += 1) {
    const { code, delta } = scanRustLine(lines[i], state);
    const lineNo = i + 1;
    if (open !== null) {
      open.depth += delta;
      if (open.depth <= 0) {
        spans.push({ name: open.name, start: open.start, end: lineNo });
        open = null;
      }
      continue;
    }
    if (pending !== null) {
      // A new definition on this line ends the pending one: a
      // body-less declaration (a trait method) never opens a
      // brace, so a brace here belongs to the new definition,
      // not to the pending name.
      const nextMatch = FN_DEFINITION_PATTERN.exec(code);
      if (nextMatch) {
        pending = null;
        if (delta > 0) open = { name: nextMatch[1], start: lineNo, depth: delta };
        else if (delta === 0) pending = { name: nextMatch[1], start: lineNo };
        continue;
      }
      if (delta > 0) {
        open = { name: pending.name, start: pending.start, depth: delta };
        pending = null;
      } else if (delta < 0) {
        pending = null;
      }
      continue;
    }
    const match = FN_DEFINITION_PATTERN.exec(code);
    if (match) {
      if (delta > 0) open = { name: match[1], start: lineNo, depth: delta };
      else if (delta === 0) pending = { name: match[1], start: lineNo };
    }
  }
  return spans;
}

function lastSegment(name) {
  const parts = String(name).split('::');
  return parts[parts.length - 1];
}

function findingEvidenceLines(finding) {
  const lines = [];
  if (finding && Array.isArray(finding.evidence)) {
    for (const entry of finding.evidence) {
      if (entry && typeof entry.line === 'number' && Number.isFinite(entry.line)) {
        lines.push(entry.line);
      }
    }
  }
  return lines;
}

// The match path of one finding against one label, or null when
// the finding does not match. Name-text is checked first; the
// location paths need the file content and only run when the
// name-text path misses:
//   - 'name-text': the finding text names the labeled function
//     (case-insensitive), or the label names no function.
//   - 'location-span': an evidence line of the finding falls
//     inside the span of the labeled function in the file. A
//     qualified label name (for example `HeaderMap::reserve`)
//     matches on its last segment (`reserve`).
//   - 'location-single-function': the file holds exactly one
//     function span and an evidence line falls inside it. This
//     path exists for labels whose function name is absent from
//     the file (the mopa label names `downcast_ref_unchecked`
//     while the file defines `downcast_data_ptr`), so the span
//     lookup cannot find it. The single-function gate is what
//     keeps this path from over-crediting multi-function files:
//     with two or more spans it never fires.
// A finding matches by location only when at least one of its
// evidence entries carries a numeric `line` inside the span.
function findingMatchPath(finding, label, content) {
  if (!finding || typeof finding !== 'object') return null;
  if (finding.discovery_tool !== label['detector-expected']) return null;
  if (label.function === null || label.function === undefined) return 'name-text';
  if (findingText(finding).toLowerCase().includes(label.function.toLowerCase())) return 'name-text';
  if (typeof content !== 'string' || content === '') return null;
  const lines = findingEvidenceLines(finding);
  if (lines.length === 0) return null;
  const spans = parseRustFunctionSpans(content);
  if (spans.length === 0) return null;
  const wanted = lastSegment(label.function).toLowerCase();
  const labeled = spans.find((span) => span.name.toLowerCase() === wanted);
  if (labeled && lines.some((line) => line >= labeled.start && line <= labeled.end)) {
    return 'location-span';
  }
  if (spans.length === 1) {
    const only = spans[0];
    if (lines.some((line) => line >= only.start && line <= only.end)) {
      return 'location-single-function';
    }
  }
  return null;
}

// Classify a detector run for one label. Returns
// { status, reason, matched } where status is 'caught' or
// 'missed' and reason is null on a catch, else one of
// 'silent-empty', 'language-mismatch', 'parse-failure',
// 'no-finding', 'wrong-function', 'oversize', 'detector-error'.
// The oversize check reads the cap back out of the detector's
// own refusal message, so the harness never assumes a cap.
//
// Precedence (round 155, G-01/G-02/G-03 — the most specific
// signal wins; the new reasons apply ONLY when findings are 0,
// so a detector that fired keeps its caught / wrong-function
// verdict whatever the file language):
//   1. caught (a finding matches the label) — unchanged.
//   2. silent-empty (G-02): the detector is PHP-family, the
//      envelope carries parsedStatementCount === 0, and the
//      content holds no '<?' tag. The count is the contract
//      field with the PHP detector side (Builder B); without
//      the count, or without content to check for '<?', this
//      reason cannot fire and the run falls through.
//   3. language-mismatch (G-03): the label file extension maps
//      to a family outside the detector family ('.ts' maps to
//      no family, so it mismatches under every detector; an
//      unknown extension is not a mismatch). No detector
//      change: the reason is derived from extension plus
//      detector name only.
//   4. parse-failure (G-01): errors[] holds a parse-failure
//      string (PARSE_FAILURE_PATTERN). Same-family only in
//      effect: a cross-family parse failure is already caught
//      by language-mismatch above.
//   5. oversize, then detector-error, then no-finding /
//      wrong-function — the pre-round-155 logic, unchanged.
//
// classifyResult(result, label, options): options is optional
// ({ content, parsedStatementCount }) so existing 2-argument
// callers keep working. The count may arrive on the result
// envelope (result.parsedStatementCount) or in options; the
// options value wins when both are numbers. Content is needed
// for the silent-empty '<?' check and for the G-08 location
// match path; without it, matching is name-text only.
function classifyResult(result, label, options) {
  const findings = Array.isArray(result.findings) ? result.findings : [];
  const opts = options && typeof options === 'object' ? options : {};
  const content = typeof opts.content === 'string' ? opts.content : undefined;
  const matched = findings.filter((finding) => findingMatchesLabel(finding, label, content));
  if (matched.length > 0) {
    // G-08: record how the first matched finding matched, and
    // every numeric evidence line of the matched findings, so
    // the per-bug row can say which path caught the label and
    // where the credited finding sits.
    const matchPath = findingMatchPath(matched[0], label, content);
    const matchedLines = [];
    for (const finding of matched) {
      for (const line of findingEvidenceLines(finding)) {
        if (!matchedLines.includes(line)) matchedLines.push(line);
      }
    }
    return { status: 'caught', reason: null, matched, match_path: matchPath, matched_finding_lines: matchedLines };
  }
  const errorText = [
    ...(Array.isArray(result.errors) ? result.errors : []),
    ...(typeof result.error === 'string' ? [result.error] : []),
  ].join(' ');
  const detectorName = label ? label['detector-expected'] : null;
  const family = detectorFamily(detectorName);
  if (findings.length === 0) {
    // G-02 silent-empty: PHP detector, empty program, no PHP tag.
    const statementCount = typeof opts.parsedStatementCount === 'number'
      ? opts.parsedStatementCount
      : result.parsedStatementCount;
    if (
      family === 'php'
      && statementCount === 0
      && content !== undefined
      && !content.includes('<?')
    ) {
      return { status: 'missed', reason: 'silent-empty', matched };
    }
    // G-03 language-mismatch: file extension outside the
    // detector family ('.ts' maps to no family, so it
    // mismatches under every detector; an extension absent
    // from MISMATCH_EXTENSION_FAMILY is unknown, not a
    // mismatch — see the map comment).
    const ext = typeof label.file === 'string' ? path.extname(label.file).toLowerCase() : '';
    if (Object.hasOwn(MISMATCH_EXTENSION_FAMILY, ext)) {
      const labelFamily = MISMATCH_EXTENSION_FAMILY[ext];
      // r367: the api family spans Express .js and
      // FastAPI/Flask .py files, so either extension matches.
      const apiSpan = family === 'api' && (labelFamily === 'js' || labelFamily === 'py');
      // r368: the npm family spans Node .js source and
      // package.json manifests (.json is absent from the map,
      // so only the .js side needs the span).
      const npmSpan = family === 'npm' && labelFamily === 'js';
      if (labelFamily !== family && !apiSpan && !npmSpan) {
        return { status: 'missed', reason: 'language-mismatch', matched };
      }
    }
    // G-01 parse-failure: a parse-failure string in errors[].
    if (PARSE_FAILURE_PATTERN.test(errorText)) {
      return { status: 'missed', reason: 'parse-failure', matched };
    }
  }
  const capMatch = /exceeds the (\d+) character limit/.exec(errorText);
  if (capMatch) {
    return { status: 'missed', reason: 'oversize', matched, limit: Number(capMatch[1]) };
  }
  if (typeof result.error === 'string' && result.error !== '') {
    return { status: 'missed', reason: 'detector-error', matched };
  }
  if (findings.length === 0) {
    return { status: 'missed', reason: 'no-finding', matched };
  }
  return { status: 'missed', reason: 'wrong-function', matched };
}

function recallFor(total, caught) {
  if (total === 0) return null;
  return caught / total;
}

function tally(map, key) {
  if (!map[key]) map[key] = { total: 0, caught: 0, missed: 0, recall: null };
  return map[key];
}

function finishTally(map) {
  for (const entry of Object.values(map)) {
    entry.recall = recallFor(entry.total, entry.caught);
  }
  return map;
}

// Run the harness over parsed labels. Options:
//   corpusDir — directory the label files are read from.
//   detectorOverride — a detector name run for every label
//     instead of each label's detector-expected.
// Returns the full result object (JSON output shape).
function measureRecall(rawLabels, options) {
  const opts = options || {};
  const corpusDir = opts.corpusDir;
  const detectorOverride = opts.detectorOverride || null;
  if (!Array.isArray(rawLabels)) {
    throw new Error('MEASURE_RECALL_INVALID_LABELS: labels must be an array.');
  }
  // Validate here as well as in loadLabels, so a programmatic
  // caller that skips loadLabels gets the same refusals.
  const labels = rawLabels.map((raw, index) => validateLabel(raw, index));
  if (typeof corpusDir !== 'string' || corpusDir === '') {
    throw new Error('MEASURE_RECALL_INVALID_OPTIONS: corpusDir must be a non-empty string.');
  }

  // Resolve every detector up front: an unknown name is a
  // harness error, reported before any file is read.
  const detectorNames = new Set();
  for (const label of labels) {
    if (label['detector-expected'] !== null) detectorNames.add(label['detector-expected']);
  }
  if (detectorOverride !== null) detectorNames.add(detectorOverride);
  const detectors = new Map();
  for (const name of detectorNames) {
    let resolved;
    try {
      resolved = getDetector(name);
    } catch (error) {
      throw new Error(`MEASURE_RECALL_UNKNOWN_DETECTOR: detector ${JSON.stringify(name)} is not known: ${error.message}`);
    }
    if (resolved === null || typeof resolved.detector !== 'function') {
      throw new Error(`MEASURE_RECALL_UNKNOWN_DETECTOR: detector ${JSON.stringify(name)} resolved to no detector function.`);
    }
    detectors.set(name, resolved.detector);
  }

  const perBug = [];
  const warnings = [];
  const findingsByFile = new Map();
  const labelsByFile = new Map();
  const contentByFile = new Map();

  for (const label of labels) {
    const family = familyForLabel(label);
    const source = label.source === null ? 'unlabeled-source' : label.source;
    const detectorName = detectorOverride !== null ? detectorOverride : label['detector-expected'];
    const base = {
      id: label.id,
      file: label.file,
      detector: detectorName,
      'detector-expected': label['detector-expected'],
      function: label.function,
      family,
      source,
    };
    if (!labelsByFile.has(label.file)) labelsByFile.set(label.file, []);
    labelsByFile.get(label.file).push({ ...label, 'detector-expected': detectorName });

    if (label['detector-expected'] === null && detectorOverride === null) {
      perBug.push({ ...base, status: 'no-detector', reason: null, findings: 0, matched_finding_ids: [], match_path: null, matched_finding_lines: [] });
      continue;
    }

    const filePath = resolveCorpusFile(corpusDir, label.file, label.id);
    let content;
    try {
      content = fs.readFileSync(filePath, 'utf8');
    } catch {
      throw new Error(`MEASURE_RECALL_FILE_NOT_FOUND: label ${JSON.stringify(label.id)} file not found: ${filePath}.`);
    }
    if (!contentByFile.has(label.file)) contentByFile.set(label.file, content);

    const ids = { session_id: SESSION_ID, target_id: TARGET_ID, asset_id: label.id };
    const result = runDetector(detectors.get(detectorName), { content, filename: label.file, ...ids }, ids);
    // Third argument carries the file content (for the G-02
    // silent-empty '<?' check) and the envelope's
    // parsedStatementCount when the detector side supplies it
    // (contract field with Builder B; undefined until it lands).
    const classified = classifyResult(result, { ...label, 'detector-expected': detectorName }, {
      content,
      parsedStatementCount: result.parsedStatementCount,
    });
    const findings = Array.isArray(result.findings) ? result.findings : [];

    if (!findingsByFile.has(label.file)) findingsByFile.set(label.file, new Map());
    const byId = findingsByFile.get(label.file);
    for (const finding of findings) {
      if (finding && typeof finding.finding_id === 'string' && !byId.has(finding.finding_id)) {
        byId.set(finding.finding_id, finding);
      }
    }

    const entry = {
      ...base,
      status: classified.status,
      reason: classified.reason,
      findings: findings.length,
      matched_finding_ids: classified.matched.map((finding) => finding.finding_id),
      match_path: classified.status === 'caught' ? classified.match_path : null,
      matched_finding_lines: classified.status === 'caught' ? classified.matched_finding_lines : [],
      content_chars: content.length,
    };
    if (classified.reason === 'oversize') {
      entry.content_limit = classified.limit;
      warnings.push({
        label: label.id,
        file: label.file,
        detector: detectorName,
        content_chars: content.length,
        content_limit: classified.limit,
        message: `content (${content.length} chars) is over the detector cap (${classified.limit} chars); the file was run as-is and the detector refused it — the content was NOT truncated to fit.`,
      });
    }
    if (classified.reason === 'detector-error') {
      entry.detector_error = typeof result.error === 'string' ? result.error : (result.errors || []).join('; ');
    }
    perBug.push(entry);
  }

  // Unknown findings: a finding on a corpus file that matches NO
  // label on that file (same detector + function rule, with the
  // G-08 location path — the per-file content is passed so a
  // finding the location rule now catches is not counted
  // unknown). Findings are deduped by finding_id per file, so
  // two labels on one file never double-count the same finding.
  const unknown = [];
  const unknownByFile = {};
  for (const [file, byId] of findingsByFile) {
    const fileLabels = labelsByFile.get(file) || [];
    const fileContent = contentByFile.get(file);
    for (const finding of byId.values()) {
      const matchesAny = fileLabels.some((label) => findingMatchesLabel(finding, label, fileContent));
      if (!matchesAny) {
        unknown.push({
          file,
          detector: finding.discovery_tool || null,
          finding_id: finding.finding_id,
          title: finding.title || null,
        });
        unknownByFile[file] = (unknownByFile[file] || 0) + 1;
      }
    }
  }

  const measured = perBug.filter((entry) => entry.status !== 'no-detector');
  const caughtCount = measured.filter((entry) => entry.status === 'caught').length;
  const byDetector = {};
  const byFamily = {};
  const bySource = {};
  for (const entry of measured) {
    const det = tally(byDetector, entry.detector);
    det.total += 1;
    if (entry.status === 'caught') det.caught += 1;
    else det.missed += 1;
    const fam = tally(byFamily, entry.family);
    fam.total += 1;
    if (entry.status === 'caught') fam.caught += 1;
    else fam.missed += 1;
    const src = tally(bySource, entry.source);
    src.total += 1;
    if (entry.status === 'caught') src.caught += 1;
    else src.missed += 1;
  }

  return {
    tool: 'measure-recall',
    corpus_dir: path.resolve(corpusDir),
    detector_override: detectorOverride,
    totals: {
      labels: labels.length,
      measured: measured.length,
      no_detector: perBug.filter((entry) => entry.status === 'no-detector').length,
      caught: caughtCount,
      missed: measured.length - caughtCount,
      recall: recallFor(measured.length, caughtCount),
    },
    by_detector: finishTally(byDetector),
    by_family: finishTally(byFamily),
    by_source: finishTally(bySource),
    per_bug: perBug,
    unknown,
    unknown_by_file: unknownByFile,
    warnings,
  };
}

function formatRecall(value) {
  if (value === null || value === undefined) return 'n/a';
  return `${(value * 100).toFixed(1)}%`;
}

function renderTextTable(result) {
  const lines = [];
  lines.push('Recall measurement');
  lines.push(`  labels: ${result.totals.labels}  measured: ${result.totals.measured}  no-detector: ${result.totals.no_detector}  caught: ${result.totals.caught}  missed: ${result.totals.missed}  recall: ${formatRecall(result.totals.recall)}`);
  lines.push('');
  lines.push('Recall per detector');
  for (const [name, entry] of Object.entries(result.by_detector).sort()) {
    lines.push(`  ${name}: ${entry.caught}/${entry.total} (${formatRecall(entry.recall)})`);
  }
  if (Object.keys(result.by_detector).length === 0) lines.push('  (none measured)');
  lines.push('');
  lines.push('Recall per family');
  for (const [name, entry] of Object.entries(result.by_family).sort()) {
    lines.push(`  ${name}: ${entry.caught}/${entry.total} (${formatRecall(entry.recall)})`);
  }
  if (Object.keys(result.by_family).length === 0) lines.push('  (none measured)');
  lines.push('');
  lines.push('Per bug');
  lines.push('  id | detector-expected | function | status | reason');
  for (const entry of result.per_bug) {
    lines.push(`  ${entry.id} | ${entry['detector-expected'] === null ? '(none)' : entry['detector-expected']} | ${entry.function === null ? '(any)' : entry.function} | ${entry.status} | ${entry.reason === null ? '-' : entry.reason}`);
  }
  lines.push('');
  lines.push(`Unknown findings (not a false positive — needs a manual verdict): ${result.unknown.length}`);
  for (const [file, count] of Object.entries(result.unknown_by_file).sort()) {
    lines.push(`  ${file}: ${count}`);
  }
  if (result.unknown.length === 0) lines.push('  (none)');
  if (result.warnings.length > 0) {
    lines.push('');
    lines.push('Warnings');
    for (const warning of result.warnings) {
      lines.push(`  ${warning.label}: ${warning.message}`);
    }
  }
  const noDetector = result.per_bug.filter((entry) => entry.status === 'no-detector');
  if (noDetector.length > 0) {
    lines.push('');
    lines.push('No-detector labels (counted apart, never a miss)');
    for (const entry of noDetector) {
      lines.push(`  ${entry.id} | ${entry.file} | ${entry.function === null ? '(any)' : entry.function}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

function parseArgs(argv) {
  const args = {
    labels: null,
    corpus: null,
    out: null,
    detector: null,
    help: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--help' || arg === '-h') {
      args.help = true;
    } else if (arg === '--labels' || arg === '--corpus' || arg === '--out' || arg === '--detector') {
      const value = argv[index + 1];
      if (value === undefined || value.startsWith('--')) {
        throw new Error(`MEASURE_RECALL_USAGE: flag ${arg} needs a value.`);
      }
      args[arg.slice(2)] = value;
      index += 1;
    } else if (arg.startsWith('--labels=')) {
      args.labels = arg.slice('--labels='.length);
    } else if (arg.startsWith('--corpus=')) {
      args.corpus = arg.slice('--corpus='.length);
    } else if (arg.startsWith('--out=')) {
      args.out = arg.slice('--out='.length);
    } else if (arg.startsWith('--detector=')) {
      args.detector = arg.slice('--detector='.length);
    } else {
      throw new Error(`MEASURE_RECALL_USAGE: unknown argument ${JSON.stringify(arg)}.`);
    }
  }
  return args;
}

function printHelp() {
  process.stdout.write(
    'Usage:\n'
    + '  node scripts/measure-recall.cjs [--labels <path>] [--corpus <dir>] [--out <path>] [--detector <name>]\n'
    + '  node scripts/measure-recall.cjs --help\n'
    + '\n'
    + 'Defaults: --labels <repo>/corpus/labels.json, --corpus <repo>/corpus.\n'
    + 'JSON goes to stdout (or to --out); the text table goes to stderr\n'
    + '(or to stdout when --out is given). Exit 0 when the harness runs;\n'
    + 'a miss is data, not an error. Exit 1 on a harness error, 2 on bad usage.\n',
  );
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 2;
    return;
  }
  if (args.help) {
    printHelp();
    return;
  }
  const repoRoot = path.resolve(__dirname, '..');
  const labelsPath = args.labels ? path.resolve(args.labels) : path.join(repoRoot, 'corpus', 'labels.json');
  const corpusDir = args.corpus ? path.resolve(args.corpus) : path.join(repoRoot, 'corpus');
  let result;
  try {
    const labels = loadLabels(labelsPath);
    result = measureRecall(labels, { corpusDir, detectorOverride: args.detector });
    result.labels_path = labelsPath;
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
    return;
  }
  const json = `${JSON.stringify(result, null, 2)}\n`;
  if (args.out) {
    try {
      fs.writeFileSync(path.resolve(args.out), json, 'utf8');
    } catch (error) {
      process.stderr.write(`MEASURE_RECALL_WRITE_FAILED: cannot write ${args.out}: ${error.message}\n`);
      process.exitCode = 1;
      return;
    }
    process.stdout.write(renderTextTable(result));
  } else {
    process.stdout.write(json);
    process.stderr.write(renderTextTable(result));
  }
}

if (require.main === module) main();

module.exports = {
  SESSION_ID,
  TARGET_ID,
  FAMILIES,
  familyForLabel,
  loadLabels,
  resolveCorpusFile,
  findingText,
  findingMatchesLabel,
  findingMatchPath,
  parseRustFunctionSpans,
  classifyResult,
  measureRecall,
  renderTextTable,
  parseArgs,
};
