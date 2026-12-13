'use strict';

// Web2 hunting kit (round 220): offline helpers for the Web2 hunting
// capability foundation (docs/web2-capability-v1.md,
// docs/web2-hunting-checklist-v1.md). Pure functions, zero network,
// zero target interaction: evidence redaction for report pins,
// pre-submit checklist validation, and corpus-label validation for
// the synthetic Web2 hunting corpus. Nothing here hunts, scans, or
// sends anything; a hunting round still needs its own authorization,
// program prerequisites, and the user's word.

const FINDING_CLASSES = Object.freeze([
  'auth-session',
  'idor-access-control',
  'ssrf',
  'injection',
  'xss',
  'business-logic-funds',
  'race-condition',
  'file-upload-path',
  'info-disclosure',
  'rate-limit-abuse',
]);

// Pre-submit checklist items (docs/web2-hunting-checklist-v1.md §4).
// Every item must be true before a Web2 finding may be submitted;
// failing one item means no submit, mirroring the Track C rule.
const CHECKLIST_ITEMS = Object.freeze([
  'scope-verified-live',
  'own-accounts-only',
  'no-third-party-data-or-funds',
  'rate-and-volume-within-policy',
  'evidence-pinned-and-redacted',
  'reproduction-verbatim-followable',
  'severity-quotes-program-band',
  'duplicate-search-recorded',
  'verdict-stated',
  'not-checked-section-present',
  'no-ai-or-tool-mention',
  'automated-tools-rule-checked',
  'blackout-and-enroll-checked',
]);

const REDACTED = '[REDACTED]';

// Header names whose values are always secrets in evidence pins.
const SECRET_HEADERS = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'x-auth-token',
  'x-session-token',
  'proxy-authorization',
]);

// JSON / form field names whose values are always secrets.
const SECRET_FIELDS = new Set([
  'password',
  'passwd',
  'secret',
  'token',
  'access_token',
  'refresh_token',
  'id_token',
  'api_key',
  'apikey',
  'session',
  'session_id',
  'otp',
  'totp',
  'private_key',
  'seed',
  'mnemonic',
]);

function redactHeaderLine(line) {
  const match = /^([A-Za-z0-9-]+)(\s*:\s*)(.*)$/.exec(line);
  if (!match) return line;
  if (SECRET_HEADERS.has(match[1].toLowerCase())) {
    return `${match[1]}${match[2]}${REDACTED}`;
  }
  return line;
}

function redactJsonFields(text) {
  return text.replace(
    /"([A-Za-z0-9_-]+)"(\s*:\s*)"[^"]*"/g,
    (whole, key, sep) =>
      SECRET_FIELDS.has(key.toLowerCase())
        ? `"${key}"${sep}"${REDACTED}"`
        : whole,
  );
}

function redactFormFields(text) {
  return text.replace(
    /(^|[?&\s])([A-Za-z0-9_-]+)=([^&\s]*)/g,
    (whole, prefix, key) =>
      SECRET_FIELDS.has(key.toLowerCase())
        ? `${prefix}${key}=${REDACTED}`
        : whole,
  );
}

// Bearer / Basic credentials anywhere in the text, JWT-shaped strings,
// and long hex secrets. Deliberately conservative: over-redaction is
// acceptable in evidence, under-redaction is not.
function redactCredentialShapes(text) {
  return text
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi, `$1 ${REDACTED}`)
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g, REDACTED)
    .replace(/\b[0-9a-fA-F]{64,}\b/g, REDACTED);
}

// Redact a captured request/response transcript for use as a report
// evidence pin. Returns the redacted text; the caller must still
// eyeball it — redaction is a safety net, not a proof.
function redactEvidence(text) {
  if (typeof text !== 'string') {
    throw new TypeError('redactEvidence expects a string');
  }
  const lines = text.split('\n').map(redactHeaderLine);
  return redactCredentialShapes(redactFormFields(redactJsonFields(lines.join('\n'))));
}

// Validate a pre-submit checklist record: an object mapping every
// CHECKLIST_ITEMS key to a boolean. Returns { ok, missing, failed }
// where missing = items absent or not boolean, failed = items false.
function validateChecklist(record) {
  if (record === null || typeof record !== 'object' || Array.isArray(record)) {
    throw new TypeError('validateChecklist expects an object');
  }
  const missing = [];
  const failed = [];
  for (const item of CHECKLIST_ITEMS) {
    if (typeof record[item] !== 'boolean') missing.push(item);
    else if (record[item] === false) failed.push(item);
  }
  return { ok: missing.length === 0 && failed.length === 0, missing, failed };
}

// Validate one Web2 hunting corpus label (corpus/web2-hunting/).
// Synthetic labels must say so; a label claiming a real finding must
// carry its provenance. Returns { ok, errors }.
function validateCorpusLabel(label) {
  const errors = [];
  if (label === null || typeof label !== 'object' || Array.isArray(label)) {
    return { ok: false, errors: ['label is not an object'] };
  }
  for (const field of ['id', 'class', 'file', 'flaw', 'label-source']) {
    if (typeof label[field] !== 'string' || label[field].length === 0) {
      errors.push(`missing or empty string field: ${field}`);
    }
  }
  if (typeof label.class === 'string' && !FINDING_CLASSES.includes(label.class)) {
    errors.push(`unknown finding class: ${label.class}`);
  }
  if (typeof label.synthetic !== 'boolean') {
    errors.push('synthetic must be a boolean');
  } else if (label.synthetic === false &&
      (typeof label.provenance !== 'string' || label.provenance.length === 0)) {
    errors.push('non-synthetic label requires provenance');
  }
  if (typeof label.file === 'string' && label.file.includes('..')) {
    errors.push('file must stay inside the corpus directory');
  }
  // Optional since round 221: negative fixtures (looks like a finding,
  // killed by evidence) carry expected-verdict 'not-a-finding' so the
  // corpus teaches the verdict, not only the flaw shape. Absent means
  // a plain finding label, as in the round-220 seed.
  if (label['expected-verdict'] !== undefined &&
      !['finding', 'not-a-finding'].includes(label['expected-verdict'])) {
    errors.push("expected-verdict must be 'finding' or 'not-a-finding'");
  }
  return { ok: errors.length === 0, errors };
}

module.exports = {
  FINDING_CLASSES,
  CHECKLIST_ITEMS,
  REDACTED,
  redactEvidence,
  validateChecklist,
  validateCorpusLabel,
};
