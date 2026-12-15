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

// Secret-name detection (hardened round 225 after the lab hunt
// leaked camelCase JSON fields): a header or field name is secret
// when any name segment — split on camelCase humps and [-_] — is a
// secret word, so sessionId, access_token, X-Session-Id, and
// resetToken all match, while seededRows or tokenCount-style
// evidence fields only over-redact, never under-redact. Segment
// matching keeps innocent names like "seeded" (not "seed") intact.
const SECRET_NAME_SEGMENTS = new Set([
  'password',
  'passwd',
  'secret',
  'token',
  'session',
  'otp',
  'totp',
  'seed',
  'mnemonic',
  'cookie',
  'authorization',
  'credential',
  'credentials',
]);

// Joined forms whose segments alone would not match (api+key,
// private+key).
const SECRET_NAME_JOINED = new Set([
  'apikey',
  'privatekey',
]);

function isSecretName(name) {
  const segments = name
    .replace(/([a-z0-9])([A-Z])/g, '$1-$2')
    .toLowerCase()
    .split(/[-_]+/)
    .filter(Boolean);
  const joined = segments.join('');
  for (const suffix of SECRET_NAME_JOINED) {
    if (joined.endsWith(suffix)) return true;
  }
  return segments.some((segment) => SECRET_NAME_SEGMENTS.has(segment));
}

function redactHeaderLine(line) {
  const match = /^([A-Za-z0-9-]+)(\s*:\s*)(.*)$/.exec(line);
  if (!match) return line;
  if (isSecretName(match[1])) {
    return `${match[1]}${match[2]}${REDACTED}`;
  }
  return line;
}

function redactJsonFields(text) {
  // String values and numeric values alike: {"otp":731905} is as
  // secret as {"otp":"731905"} (round-225 lab finding).
  return text.replace(
    /"([A-Za-z0-9_-]+)"(\s*:\s*)("[^"]*"|-?\d+(?:\.\d+)?)/g,
    (whole, key, sep) =>
      isSecretName(key) ? `"${key}"${sep}"${REDACTED}"` : whole,
  );
}

function redactFormFields(text) {
  return text.replace(
    /(^|[?&\s])([A-Za-z0-9_-]+)=([^&\s]*)/g,
    (whole, prefix, key) =>
      isSecretName(key)
        ? `${prefix}${key}=${REDACTED}`
        : whole,
  );
}

// Bearer / Basic credentials anywhere in the text, JWT-shaped strings,
// and long hex secrets. Deliberately conservative: over-redaction is
// acceptable in evidence, under-redaction is not.
function redactCredentialShapes(text) {
  return text
    // URL userinfo password: scheme://user:pass@host (round-225 lab:
    // the info-disclosure stack trace carried a connection string).
    .replace(/(\b[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/\s:@]+:)[^/\s@]+@/g, `$1${REDACTED}@`)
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

// --- Round 224 adoptions (ideas reimplemented in our own words/code;
// see docs/external-skills-evaluation-r224.md for sources + licences) ---

// Seven-question finding gate: a candidate is reportable only when
// every question answers yes. Adapted from the triage-validation
// idea in Claude-BugHunter / Agentic-Bug-Hunter (both MIT).
const FINDING_GATE_QUESTIONS = Object.freeze([
  'exploitable-now-step-by-step',
  'impact-on-accepted-list',
  'root-cause-in-scope',
  'no-unrealistic-privilege-required',
  'not-known-or-accepted-behaviour',
  'impact-proven-beyond-possible',
  'not-a-known-invalid-class',
]);

function validateFindingGate(record) {
  if (record === null || typeof record !== 'object' || Array.isArray(record)) {
    throw new TypeError('validateFindingGate expects an object');
  }
  const missing = [];
  const failed = [];
  for (const q of FINDING_GATE_QUESTIONS) {
    if (typeof record[q] !== 'boolean') missing.push(q);
    else if (record[q] === false) failed.push(q);
  }
  return {
    ok: missing.length === 0 && failed.length === 0,
    verdict: missing.length > 0 ? 'incomplete'
      : failed.length > 0 ? 'kill' : 'reportable',
    missing,
    failed,
  };
}

// Scanner-run trust: a clean scanner result counts as evidence only
// when a planted canary was detected in the same run and in-repo
// suppressions were reviewed by hand; otherwise the phase is
// "not-assessed", never "0 hits". Adapted from cdmx-in/security-review
// canary + suppression-distrust ideas (MIT) and Cloudflare's
// independent second check (MIT).
function validateScannerRun(run) {
  if (run === null || typeof run !== 'object' || Array.isArray(run)) {
    throw new TypeError('validateScannerRun expects an object');
  }
  const errors = [];
  if (typeof run.tool !== 'string' || run.tool.length === 0) {
    errors.push('tool must be a non-empty string');
  }
  for (const field of ['canaryPlanted', 'canaryDetected',
    'suppressionsReviewed', 'secondCheckDone']) {
    if (typeof run[field] !== 'boolean') errors.push(`${field} must be a boolean`);
  }
  if (!Number.isInteger(run.findings) || run.findings < 0) {
    errors.push('findings must be a non-negative integer');
  }
  if (errors.length > 0) return { ok: false, status: 'invalid', errors };
  if (!run.canaryPlanted || !run.canaryDetected) {
    return { ok: false, status: 'not-assessed', errors: ['canary not proven'] };
  }
  if (!run.suppressionsReviewed) {
    return { ok: false, status: 'not-assessed', errors: ['suppressions unreviewed'] };
  }
  if (run.findings > 0 && !run.secondCheckDone) {
    return { ok: false, status: 'unverified', errors: ['second check pending'] };
  }
  return { ok: true, status: run.findings > 0 ? 'verified' : 'clean', errors: [] };
}

// Coverage ledger: every planned unit/class ends in exactly one
// terminal state; a unit left "pending" means coverage is not
// claimable. Adapted from Cloudflare coverage-ledger idea (MIT).
const COVERAGE_STATES = Object.freeze([
  'checked-clean', 'checked-findings', 'not-assessed', 'out-of-scope',
]);

function validateCoverageLedger(units, expectedIds) {
  if (!Array.isArray(units)) {
    throw new TypeError('validateCoverageLedger expects an array');
  }
  const errors = [];
  const seen = new Set();
  for (const unit of units) {
    if (unit === null || typeof unit !== 'object' ||
        typeof unit.id !== 'string' || unit.id.length === 0) {
      errors.push('unit missing id');
      continue;
    }
    if (seen.has(unit.id)) errors.push(`duplicate unit: ${unit.id}`);
    seen.add(unit.id);
    if (!COVERAGE_STATES.includes(unit.state)) {
      errors.push(`unit ${unit.id} has non-terminal state: ${unit.state}`);
    }
    if (unit.state === 'not-assessed' &&
        (typeof unit.reason !== 'string' || unit.reason.length === 0)) {
      errors.push(`unit ${unit.id} not-assessed without reason`);
    }
  }
  // Round 225: without an expected set, a ledger holding 1 of 10
  // planned classes validated clean — coverage was claimable by
  // omission. When expectedIds is given, every expected unit must
  // be present and no unplanned unit may pad the ledger.
  if (expectedIds !== undefined) {
    if (!Array.isArray(expectedIds)) {
      throw new TypeError('validateCoverageLedger expectedIds must be an array');
    }
    for (const id of expectedIds) {
      if (!seen.has(id)) errors.push(`missing expected unit: ${id}`);
    }
    for (const id of seen) {
      if (!expectedIds.includes(id)) errors.push(`unexpected unit: ${id}`);
    }
  }
  return { ok: errors.length === 0 && units.length > 0, errors };
}

// --- Round 239: evidence pair, sibling ledger, pre-flight gate ---
// Mechanical validators for the manual hunting method. They check
// that evidence is complete, differential, and redacted — never that
// a finding is real. Fail-closed: anything missing or unparseable is
// an error, not a pass. Zero network; nothing here hunts.

// One captured manual request/response. Shape:
// { accountRole, request, response, status, timestamp } where
// request/response are the REDACTED transcripts as they will appear
// in a report, status the numeric HTTP status, timestamp ISO 8601.
function validateCapture(capture, label, secrets, errors) {
  if (capture === null || typeof capture !== 'object' || Array.isArray(capture)) {
    errors.push(`${label} capture missing`);
    return;
  }
  if (typeof capture.accountRole !== 'string' || capture.accountRole.length === 0) {
    errors.push(`${label} capture missing accountRole label`);
  }
  for (const field of ['request', 'response']) {
    const text = capture[field];
    if (typeof text !== 'string' || text.length === 0) {
      errors.push(`${label} ${field} missing`);
      continue;
    }
    // Already-redacted is required: if redaction would still change
    // the text, a secret shape survived into the report pin.
    if (redactEvidence(text) !== text) {
      errors.push(`${label} ${field} is not fully redacted`);
    }
    for (const secret of secrets) {
      if (typeof secret === 'string' && secret.length >= 4 && text.includes(secret)) {
        errors.push(`${label} ${field} contains a known secret value`);
      }
    }
  }
  if (typeof capture.request === 'string' &&
      !/^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) \S+/.test(capture.request)) {
    errors.push(`${label} request must start with "METHOD /path"`);
  }
  if (!Number.isInteger(capture.status) || capture.status < 100 || capture.status > 599) {
    errors.push(`${label} status must be an integer HTTP status`);
  } else if (typeof capture.response === 'string') {
    const statusLine = /^HTTP\/\d(?:\.\d)? (\d{3})\b/.exec(capture.response);
    if (statusLine && Number(statusLine[1]) !== capture.status) {
      errors.push(`${label} status ${capture.status} contradicts response status line ${statusLine[1]}`);
    }
  }
  if (typeof capture.timestamp !== 'string' ||
      Number.isNaN(Date.parse(capture.timestamp))) {
    errors.push(`${label} timestamp must be ISO 8601`);
  }
}

// A proof is a differential, not a response (round-225 lab lesson):
// every reportable verdict rested on proof-vs-control contrast.
// validateEvidencePair requires both captures, labeled own-account
// roles, fully redacted transcripts free of every known secret
// value, and a stated differential that the captures actually show:
// either the statuses differ, or a body marker present in the proof
// response and absent from the control response. For
// idor-access-control the pair must name the object's owner role
// and the proof role must differ from it (A reading B's object is
// the claim; the control is A reading its own object or B reading
// B's — either is labeled, neither is the claim).
function validateEvidencePair(pair, options = {}) {
  const errors = [];
  if (pair === null || typeof pair !== 'object' || Array.isArray(pair)) {
    return { ok: false, errors: ['evidence pair is not an object'] };
  }
  const secrets = Array.isArray(options.secrets) ? options.secrets : [];
  if (typeof pair.id !== 'string' || pair.id.length === 0) {
    errors.push('evidence pair missing id');
  }
  if (!FINDING_CLASSES.includes(pair.class)) {
    errors.push(`unknown finding class: ${pair.class}`);
  }
  validateCapture(pair.proof, 'proof', secrets, errors);
  validateCapture(pair.control, 'control', secrets, errors);
  const proof = pair.proof || {};
  const control = pair.control || {};
  if (pair.class === 'idor-access-control') {
    if (typeof pair.objectOwnerRole !== 'string' || pair.objectOwnerRole.length === 0) {
      errors.push('idor-access-control pair must name objectOwnerRole');
    } else if (proof.accountRole === pair.objectOwnerRole) {
      errors.push('idor-access-control proof role equals object owner role: no cross-account claim');
    }
  }
  const diff = pair.differential;
  if (diff === null || typeof diff !== 'object') {
    errors.push('differential missing: state how proof differs from control');
  } else if (diff.kind === 'status') {
    if (proof.status === control.status) {
      errors.push('status differential claimed but proof and control statuses are equal');
    }
  } else if (diff.kind === 'body-marker') {
    if (typeof diff.marker !== 'string' || diff.marker.length === 0) {
      errors.push('body-marker differential requires a non-empty marker');
    } else {
      if (typeof proof.response === 'string' && !proof.response.includes(diff.marker)) {
        errors.push('body marker absent from proof response');
      }
      if (typeof control.response === 'string' && control.response.includes(diff.marker)) {
        errors.push('body marker also present in control response: no differential');
      }
    }
  } else {
    errors.push(`unknown differential kind: ${diff.kind}`);
  }
  return { ok: errors.length === 0, errors };
}

// Sibling/variant ledger (checklist §5): after one confirmed seed
// finding, every planned sibling endpoint / variant class ends in a
// terminal verdict of its own — variants are separate verdicts, not
// combined bugs, and a killed sibling is recorded, never dropped.
// Expected-set discipline mirrors the coverage ledger (round 225):
// omission and padding both fail. Confirmed/killed verdicts must
// name their evidence; not-assessed/out-of-scope must say why.
const SIBLING_RELATIONS = Object.freeze([
  'sibling-endpoint', 'variant-class', 'same-root-cause',
]);
const SIBLING_VERDICTS = Object.freeze([
  'confirmed', 'killed', 'not-assessed', 'out-of-scope',
]);

function validateSiblingLedger(seedId, entries, expectedIds) {
  const errors = [];
  if (typeof seedId !== 'string' || seedId.length === 0) {
    errors.push('seed finding id missing');
  }
  if (!Array.isArray(entries)) {
    return { ok: false, errors: [...errors, 'entries must be an array'] };
  }
  const seen = new Set();
  for (const entry of entries) {
    if (entry === null || typeof entry !== 'object' ||
        typeof entry.id !== 'string' || entry.id.length === 0) {
      errors.push('sibling entry missing id');
      continue;
    }
    if (entry.id === seedId) errors.push(`seed ${seedId} listed as its own sibling`);
    if (seen.has(entry.id)) errors.push(`duplicate sibling: ${entry.id}`);
    seen.add(entry.id);
    if (!SIBLING_RELATIONS.includes(entry.relation)) {
      errors.push(`sibling ${entry.id} has unknown relation: ${entry.relation}`);
    }
    if (!SIBLING_VERDICTS.includes(entry.verdict)) {
      errors.push(`sibling ${entry.id} has non-terminal verdict: ${entry.verdict}`);
    } else if ((entry.verdict === 'confirmed' || entry.verdict === 'killed') &&
        (typeof entry.evidenceRef !== 'string' || entry.evidenceRef.length === 0)) {
      errors.push(`sibling ${entry.id} verdict ${entry.verdict} without evidenceRef`);
    } else if ((entry.verdict === 'not-assessed' || entry.verdict === 'out-of-scope') &&
        (typeof entry.reason !== 'string' || entry.reason.length === 0)) {
      errors.push(`sibling ${entry.id} verdict ${entry.verdict} without reason`);
    }
  }
  if (expectedIds !== undefined) {
    if (!Array.isArray(expectedIds)) {
      throw new TypeError('validateSiblingLedger expectedIds must be an array');
    }
    for (const id of expectedIds) {
      if (!seen.has(id)) errors.push(`missing expected sibling: ${id}`);
    }
    for (const id of seen) {
      if (!expectedIds.includes(id)) errors.push(`unexpected sibling: ${id}`);
    }
  }
  return { ok: errors.length === 0 && entries.length > 0, errors };
}

// Pre-flight / stop-condition gate (checklist §1 + §5 stop rules):
// a hunting session is 'go' only when every prerequisite is present
// and current — program scope read live today, enroll done for at
// least two own accounts, safe-harbor and automated-tools wording
// recorded, no blackout window covering `now`, kill switch off, a
// written rate budget (or explicit manual pace), the three stop
// triggers acknowledged, and the user's word for this round. Any
// gap is 'no-go': the gate never defaults to go. It authorizes
// nothing by itself; it only refuses to call an unprepared session
// ready. Blackout windows are [start, end): testing at the exact
// end instant is outside the window.
const REQUIRED_STOP_TRIGGERS = Object.freeze([
  'third-party-data', 'instability', 'scope-ambiguity',
]);
const PREFLIGHT_MAX_AGE_MS = 24 * 60 * 60 * 1000;

function validatePreflightGate(record, nowIso) {
  const errors = [];
  const now = Date.parse(nowIso);
  if (Number.isNaN(now)) {
    return { ok: false, decision: 'no-go', errors: ['now must be ISO 8601'] };
  }
  if (record === null || typeof record !== 'object' || Array.isArray(record)) {
    return { ok: false, decision: 'no-go', errors: ['preflight record is not an object'] };
  }
  const fresh = (field) => {
    const at = Date.parse(record[field]);
    if (Number.isNaN(at)) {
      errors.push(`${field} must be an ISO 8601 timestamp`);
      return false;
    }
    if (at > now) errors.push(`${field} is in the future`);
    if (now - at > PREFLIGHT_MAX_AGE_MS) {
      errors.push(`${field} is stale (>24h): re-read the program page live`);
    }
    return true;
  };
  if (typeof record.program !== 'string' || record.program.length === 0) {
    errors.push('program missing');
  }
  if (!Array.isArray(record.scopeAssets) || record.scopeAssets.length === 0) {
    errors.push('scopeAssets must list the in-scope assets read live');
  }
  fresh('scopeVerifiedAt');
  if (record.outOfScopeChecked !== true) errors.push('out-of-scope list not checked');
  if (record.safeHarborRecorded !== true) errors.push('safe-harbor wording not recorded');
  if (record.automatedToolsRuleRecorded !== true) {
    errors.push('automated-tools rule not recorded');
  }
  const enrollments = Array.isArray(record.enrollments) ? record.enrollments : [];
  const enrolled = enrollments.filter((e) => e && e.enrolled === true &&
    typeof e.account === 'string' && e.account.length > 0);
  if (enrolled.length < 2) {
    errors.push('at least two own accounts must be enrolled (per-account enroll where required)');
  }
  if (new Set(enrolled.map((e) => e.account)).size !== enrolled.length) {
    errors.push('enrolled accounts must be distinct');
  }
  fresh('blackoutCheckedAt');
  const windows = Array.isArray(record.blackoutWindows) ? record.blackoutWindows : null;
  if (windows === null) {
    errors.push('blackoutWindows must be an array (empty only if the program has none)');
  } else {
    for (const w of windows) {
      const start = Date.parse(w && w.start);
      const end = Date.parse(w && w.end);
      if (Number.isNaN(start) || Number.isNaN(end) || end <= start) {
        errors.push('blackout window with invalid start/end');
      } else if (now >= start && now < end) {
        errors.push(`inside blackout window ${w.start} to ${w.end}: no testing`);
      }
    }
  }
  if (record.killSwitchActive !== false) {
    errors.push('kill switch must be checked and inactive (active: false)');
  }
  const budget = record.rateBudget || {};
  if (!(budget.manualPace === true ||
      (typeof budget.maxRequestsPerMinute === 'number' &&
       budget.maxRequestsPerMinute > 0))) {
    errors.push('rate budget missing: maxRequestsPerMinute or explicit manualPace');
  }
  const triggers = Array.isArray(record.stopConditionsAcknowledged)
    ? record.stopConditionsAcknowledged : [];
  for (const trigger of REQUIRED_STOP_TRIGGERS) {
    if (!triggers.includes(trigger)) {
      errors.push(`stop condition not acknowledged: ${trigger}`);
    }
  }
  if (record.userWord !== true) errors.push("user's word for this hunting round missing");
  return { ok: errors.length === 0, decision: errors.length === 0 ? 'go' : 'no-go', errors };
}

module.exports = {
  FINDING_CLASSES,
  CHECKLIST_ITEMS,
  FINDING_GATE_QUESTIONS,
  COVERAGE_STATES,
  SIBLING_RELATIONS,
  SIBLING_VERDICTS,
  REQUIRED_STOP_TRIGGERS,
  REDACTED,
  isSecretName,
  redactEvidence,
  validateChecklist,
  validateCorpusLabel,
  validateFindingGate,
  validateScannerRun,
  validateCoverageLedger,
  validateEvidencePair,
  validateSiblingLedger,
  validatePreflightGate,
};
