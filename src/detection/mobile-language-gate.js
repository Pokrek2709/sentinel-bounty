// Language gate for the mobile detector (round 366):
// mobile-unsafe-patterns.
//
// Mirrors go-language-gate.js (round 364): a record whose
// `language` is set and does not name a mobile surface
// (Kotlin/Java Android, Swift iOS, manifest/plist XML), or
// whose `filename` does not end in .kt/.kts/.java/.swift/
// .xml/.plist, is refused with the shared reason
// `language-mismatch`. A record carrying neither signal scans
// as written. The harness passes the file path as `filename`,
// so the gate engages on every measurement path (the FP sweep
// over the Solidity clean set skips this detector instead of
// counting cross-language noise).
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const MOBILE_LANGUAGES = new Set([
  'kotlin', 'java', 'swift', 'android', 'ios', 'mobile', 'xml', 'plist',
]);
const MOBILE_EXTENSIONS = new Set(['kt', 'kts', 'java', 'swift', 'xml', 'plist']);
const LANGUAGE_MISMATCH_REASON = 'language-mismatch';

function fileExtension(filename) {
  const segment = filename.split(/[\\/]/).pop();
  const dot = segment.lastIndexOf('.');
  if (dot <= 0) return '';
  return segment.slice(dot + 1).toLowerCase();
}

function checkMobileLanguageGate(record, detectorName) {
  if (record.language !== undefined && record.language !== null) {
    if (typeof record.language !== 'string'
        || !MOBILE_LANGUAGES.has(record.language.toLowerCase())) {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: record language is "${String(record.language)}", not a mobile surface (Kotlin/Java/Swift/XML/plist).`);
    }
  }
  if (record.filename !== undefined && record.filename !== null) {
    if (typeof record.filename !== 'string' || record.filename.trim() === '') {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: "filename" must be a non-empty string when present.`);
    }
    if (!MOBILE_EXTENSIONS.has(fileExtension(record.filename))) {
      throw new Error(`${detectorName}: ${LANGUAGE_MISMATCH_REASON}: file "${record.filename}" is not mobile source (.kt/.kts/.java/.swift/.xml/.plist).`);
    }
  }
}

module.exports = {
  checkMobileLanguageGate, fileExtension,
  MOBILE_LANGUAGES, MOBILE_EXTENSIONS, LANGUAGE_MISMATCH_REASON,
};
