// Language gate for the Go detector (round 364): go-unsafe-patterns.
//
// Mirrors rust-language-gate.js (round 164): a record whose
// `language` is set and does not name Go, or whose `filename`
// does not end in `.go`, is refused with the shared reason
// `language-mismatch`. A record carrying neither signal scans
// as written. The harness passes the file path as `filename`,
// so the gate engages on every measurement path (the FP sweep
// over the Solidity clean set skips this detector instead of
// counting cross-language noise).
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const GO_LANGUAGES = new Set(['go', 'golang']);
const LANGUAGE_MISMATCH_REASON = 'language-mismatch';

function fileExtension(filename) {
  const segment = filename.split(/[\\/]/).pop();
  const dot = segment.lastIndexOf('.');
  if (dot <= 0) return '';
  return segment.slice(dot + 1).toLowerCase();
}

function checkGoLanguageGate(record, detectorName) {
  if (record.language !== undefined && record.language !== null) {
    if (typeof record.language !== 'string' || !GO_LANGUAGES.has(record.language.toLowerCase())) {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: record language is "${String(record.language)}", not Go.`);
    }
  }
  if (record.filename !== undefined && record.filename !== null) {
    if (typeof record.filename !== 'string' || record.filename.trim() === '') {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: "filename" must be a non-empty string when present.`);
    }
    if (fileExtension(record.filename) !== 'go') {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: file "${record.filename}" is not Go source (.go).`);
    }
  }
}

module.exports = { checkGoLanguageGate, fileExtension, GO_LANGUAGES, LANGUAGE_MISMATCH_REASON };
