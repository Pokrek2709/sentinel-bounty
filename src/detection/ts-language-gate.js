// Language gate for the TypeScript / JavaScript regex detector
// (round 165, G-14): ts-attestor-balance-delta.
//
// The detector scans whatever text it is handed, so without a
// gate it would fire on non-TypeScript text that happens to
// carry the same shape. The gate refuses such input with the
// shared G-03 reason name `language-mismatch`, mirroring
// rust-language-gate.js (round 164, G-13).
//
// Two signals, either one refuses (an absent signal is no
// signal — a record carrying neither scans as written, exactly
// as every detector treats an absent `language`):
//   - `record.language`, when set, must name TypeScript or
//     JavaScript (`typescript` / `javascript` / `ts` / `js`,
//     case-insensitive).
//   - `record.filename`, when set, must end in `.ts`, `.tsx`,
//     `.js`, `.mjs`, `.cjs`, or `.jsx`. The filename is a
//     dedicated field: `source` is NOT read as a path, because
//     its established meaning is a free-form source label, and
//     reading it as a filename would misfire on labels. The
//     harness (scripts/measure-recall.cjs) and the FP
//     measurement pass the file path as `filename`, so the
//     gate engages on every measurement path; the CLI
//     (`sentinel detect`) passes the record through as-is,
//     so a record carrying `language` and/or `filename`
//     engages it there too. A filename with no extension is
//     not a TypeScript / JavaScript source file and refuses.
// A refusal is a throw, caught per record by the detector's
// own loop and counted in `skipped` with the reason in
// `errors` — the same shape as the content-cap and
// missing-content refusals. The gate never fires on
// TypeScript / JavaScript input: the positive controls are
// the check.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const TS_LANGUAGES = new Set(['typescript', 'javascript', 'ts', 'js']);
const TS_EXTENSIONS = new Set(['ts', 'tsx', 'js', 'mjs', 'cjs', 'jsx']);
const LANGUAGE_MISMATCH_REASON = 'language-mismatch';

// The extension of a filename: the text after the last `.`
// in the last path segment, lowercased; '' when the segment
// has no dot, or the dot is its first character (a dotfile
// such as `.ts` is not a TypeScript source file). Backslash
// and forward-slash both separate segments. Mirrors
// fileExtension in rust-language-gate.js.
function fileExtension(filename) {
  const segment = filename.split(/[\\/]/).pop();
  const dot = segment.lastIndexOf('.');
  if (dot <= 0) return '';
  return segment.slice(dot + 1).toLowerCase();
}

// Refuse non-TypeScript / non-JavaScript input for one
// TypeScript detector, or return silently when the record
// carries no refusing signal.
// Throws `<detector>: language-mismatch: ...` on refusal.
function checkTsLanguageGate(record, detectorName) {
  if (record.language !== undefined && record.language !== null) {
    if (typeof record.language !== 'string' || !TS_LANGUAGES.has(record.language.toLowerCase())) {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: record language is "${String(record.language)}", not TypeScript or JavaScript.`);
    }
  }
  if (record.filename !== undefined && record.filename !== null) {
    if (typeof record.filename !== 'string' || record.filename.trim() === '') {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: "filename" must be a non-empty string when present.`);
    }
    if (!TS_EXTENSIONS.has(fileExtension(record.filename))) {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: file "${record.filename}" is not TypeScript or JavaScript source (.ts/.tsx/.js/.mjs/.cjs/.jsx).`);
    }
  }
}

module.exports = { checkTsLanguageGate, fileExtension, TS_LANGUAGES, TS_EXTENSIONS, LANGUAGE_MISMATCH_REASON };
module.exports.checkTsLanguageGate = checkTsLanguageGate;
module.exports.fileExtension = fileExtension;
module.exports.TS_LANGUAGES = TS_LANGUAGES;
module.exports.TS_EXTENSIONS = TS_EXTENSIONS;
module.exports.LANGUAGE_MISMATCH_REASON = LANGUAGE_MISMATCH_REASON;
