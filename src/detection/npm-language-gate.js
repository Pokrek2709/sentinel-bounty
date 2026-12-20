// Language gate for the npm detector (round 368):
// npm-unsafe-patterns.
//
// Mirrors api-language-gate.js (round 367): a record whose
// `language` is set and does not name an npm/package surface
// (Node JavaScript/TypeScript source or a package.json
// manifest), or whose `filename` does not end in
// .js/.mjs/.cjs/.ts/.json, is refused with the shared reason
// `language-mismatch`. A record carrying neither signal scans
// as written. The harness passes the file path as `filename`,
// so the gate engages on every measurement path (the FP sweep
// over the Solidity clean set skips this detector instead of
// counting cross-language noise).
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const NPM_LANGUAGES = new Set([
  'javascript', 'typescript', 'node', 'npm', 'package', 'json',
]);
const NPM_EXTENSIONS = new Set(['js', 'mjs', 'cjs', 'ts', 'json']);
const LANGUAGE_MISMATCH_REASON = 'language-mismatch';

function fileExtension(filename) {
  const segment = filename.split(/[\\/]/).pop();
  const dot = segment.lastIndexOf('.');
  if (dot <= 0) return '';
  return segment.slice(dot + 1).toLowerCase();
}

function checkNpmLanguageGate(record, detectorName) {
  if (record.language !== undefined && record.language !== null) {
    if (typeof record.language !== 'string'
        || !NPM_LANGUAGES.has(record.language.toLowerCase())) {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: record language is "${String(record.language)}", not an npm/package surface (Node JS/TS source or package.json).`);
    }
  }
  if (record.filename !== undefined && record.filename !== null) {
    if (typeof record.filename !== 'string' || record.filename.trim() === '') {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: "filename" must be a non-empty string when present.`);
    }
    if (!NPM_EXTENSIONS.has(fileExtension(record.filename))) {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: file "${record.filename}" is not npm/package source (.js/.mjs/.cjs/.ts/.json).`);
    }
  }
}

module.exports = {
  checkNpmLanguageGate, fileExtension,
  NPM_LANGUAGES, NPM_EXTENSIONS, LANGUAGE_MISMATCH_REASON,
};
