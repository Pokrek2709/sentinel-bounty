// Language gate for the API detector (round 367):
// api-unsafe-patterns.
//
// Mirrors mobile-language-gate.js (round 366): a record whose
// `language` is set and does not name an API surface
// (Node/Express JavaScript/TypeScript, Python FastAPI/Flask),
// or whose `filename` does not end in .js/.mjs/.cjs/.ts/.py,
// is refused with the shared reason `language-mismatch`. A
// record carrying neither signal scans as written. The harness
// passes the file path as `filename`, so the gate engages on
// every measurement path (the FP sweep over the Solidity clean
// set skips this detector instead of counting cross-language
// noise).
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const API_LANGUAGES = new Set([
  'javascript', 'typescript', 'node', 'express', 'python',
  'fastapi', 'flask', 'api',
]);
const API_EXTENSIONS = new Set(['js', 'mjs', 'cjs', 'ts', 'py']);
const LANGUAGE_MISMATCH_REASON = 'language-mismatch';

function fileExtension(filename) {
  const segment = filename.split(/[\\/]/).pop();
  const dot = segment.lastIndexOf('.');
  if (dot <= 0) return '';
  return segment.slice(dot + 1).toLowerCase();
}

function checkApiLanguageGate(record, detectorName) {
  if (record.language !== undefined && record.language !== null) {
    if (typeof record.language !== 'string'
        || !API_LANGUAGES.has(record.language.toLowerCase())) {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: record language is "${String(record.language)}", not an API surface (Express JS/TS or FastAPI/Flask Python).`);
    }
  }
  if (record.filename !== undefined && record.filename !== null) {
    if (typeof record.filename !== 'string' || record.filename.trim() === '') {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: "filename" must be a non-empty string when present.`);
    }
    if (!API_EXTENSIONS.has(fileExtension(record.filename))) {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: file "${record.filename}" is not API source (.js/.mjs/.cjs/.ts/.py).`);
    }
  }
}

module.exports = {
  checkApiLanguageGate, fileExtension,
  API_LANGUAGES, API_EXTENSIONS, LANGUAGE_MISMATCH_REASON,
};
