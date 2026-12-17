// Pre-draft gate (round 237): mechanical validation that a draft
// finding has proven reachability and a real duplicate check
// BEFORE it is polished into a submission.
//
// Why this exists: the r234 Exponent draft was arithmetically
// correct and still not a finding. Two gaps killed it at r235:
// (1) the reachable instruction/state sequence was asserted, not
// pinned step by step — tracing it showed add_emission is forced
// before the first strip, so the funded-position precondition
// could not exist; (2) the duplicate check listed audit reports
// but admitted the PDFs were not read — Certora L-02 covered the
// exact lines. Both gaps were visible in the draft text itself.
// This gate reads the draft text and fails on exactly those
// shapes, so the next draft is stopped before the polish pass,
// not after.
//
// The gate is mechanical, not semantic: it checks that the
// required evidence is PRESENT and pinned, never that it is
// correct. A passing draft still needs human review; a failing
// draft is not submit-ready, full stop (Track C standard,
// pre-submit checklist item 14).
//
// Required, all of:
// reachable-sequence
//   A "Reachable sequence" section (heading or bold label) with
//   at least two ordered steps (numbered list or `->` chain),
//   EVERY step carrying a file:line pin, and a stated
//   precondition / initial state. A prose "Sequence:" paragraph
//   in the PoC section does not count: that was the r234 shape.
// duplicate-check
//   A duplicate-check record naming: the sources searched (audit
//   reports / disclosed reports, at least one named source), the
//   search terms used (quoted), the date of the check, and the
//   result. Any admission that a listed source was not read /
//   not checked / not ruled out fails the item outright.
// audit-duplicate ledger (round 256, mandatory)
//   The structured prior-audit ledger record judged by
//   src/analysis/audit-duplicate-check.js: recorded search
//   (query + sources + date, per contract/function/line) plus
//   ledger entries pinned per contract/function/line with the
//   auditor conclusion and its relation to the candidate. The
//   draft-text duplicate check above names reports; the ledger
//   proves the search happened and derives duplicate /
//   covered-distinct / no-coverage-found / unverified. No ledger
//   supplied = unverified, fail-closed (the r234 shape: reports
//   listed, PDFs unread, Certora L-02 on the exact lines).
// verdict
//   An explicit `Verdict:` line with a recognised value
//   (confirmed / not-a-finding / duplicate / needs-evidence).
//   Only `confirmed` can pass the gate as a whole; the others
//   are honest terminal states, recorded as such.
//
// Evidence receipt (round 299, mandatory for a confirmed claim):
// this gate judges the draft text; src/analysis/evidence-receipt.js
// judges the evidence files behind it (observation IDs + SHA-256,
// recomputed host-side). A "confirmed" claim must pass
// validatePreDraftGateWithReceipt — draft + receipt — not this
// gate alone.
//
// Pure functions, zero I/O, zero network.
'use strict';

const { validateFindingGate } = require('../web2/hunting-kit');
const { validateAuditDuplicateCheck } = require('./audit-duplicate-check');

const PIN = /[\w./-]+\.(?:rs|sol|js|ts|py|go|move):\d+(?:-\d+)?/;
const VERDICTS = Object.freeze(['confirmed', 'not-a-finding', 'duplicate', 'needs-evidence']);
const UNREAD_ADMISSION = /\b(?:were|was|has|have|had)?\s*not\s+(?:read|checked|searched|reviewed|ruled out)\b|\bnot ruled out\b|\bunread\b/i;

// Extract a section: from a heading/label matching `labelRe` to
// the next markdown heading or end of text. Returns '' if absent.
function extractSection(text, labelRe) {
  const lines = text.split('\n');
  let start = -1;
  for (let i = 0; i < lines.length; i += 1) {
    if (labelRe.test(lines[i])) { start = i; break; }
  }
  if (start < 0) return '';
  const out = [lines[start]];
  for (let i = start + 1; i < lines.length; i += 1) {
    if (/^#{1,6}\s/.test(lines[i])) break;
    out.push(lines[i]);
  }
  return out.join('\n');
}

function checkReachableSequence(text) {
  const section = extractSection(text, /^\s*(?:#{1,6}\s*)?(?:\*\*)?reachable sequence/i);
  if (!section) {
    return { ok: false, errors: ['no "Reachable sequence" section: reachability is asserted, not pinned step by step'] };
  }
  const errors = [];
  // Ordered steps, with wrapped continuation lines folded into
  // the step they belong to (a pin may sit on the second line).
  const steps = [];
  for (const line of section.split('\n')) {
    if (/^\s*(?:\d+[.)]|[-*])\s+/.test(line)) steps.push(line);
    else if (steps.length > 0 && /^\s+\S/.test(line)) steps[steps.length - 1] += `\n${line}`;
  }
  const arrowChain = section.includes('->') || section.includes('→');
  if (steps.length < 2 && !arrowChain) {
    errors.push('reachable sequence has fewer than two ordered steps');
  }
  const unpinned = steps.filter((l) => !PIN.test(l));
  if (steps.length >= 2 && unpinned.length > 0) {
    errors.push(`${unpinned.length} reachable-sequence step(s) without a file:line pin`);
  }
  if (arrowChain && steps.length < 2 && (section.match(new RegExp(PIN.source, 'g')) || []).length < 2) {
    errors.push('reachable-sequence chain carries fewer than two file:line pins');
  }
  if (!/precondition|initial state|starting state/i.test(section)) {
    errors.push('reachable sequence states no precondition / initial state');
  }
  return { ok: errors.length === 0, errors };
}

function checkDuplicateCheck(text) {
  const section = extractSection(text, /^\s*(?:#{1,6}\s*)?(?:\*\*)?(?:duplicate check|references)\b/i);
  const scope = section || text;
  const errors = [];
  if (!/duplicate/i.test(scope)) {
    errors.push('no duplicate check recorded');
    return { ok: false, errors };
  }
  if (UNREAD_ADMISSION.test(scope)) {
    errors.push('duplicate check admits a listed source was not read/checked — the check is incomplete');
  }
  // Named source: an audit/report/PDF/disclosed-reports mention
  // with a proper name or a file, not just the word "audits".
  if (!/(?:audit|report|pdf|disclosed)[^\n]*\b(?:19|20)\d{2}\b|\b[A-Z][A-Za-z]+\s+(?:audit|report)\b|[\w-]+\.pdf\b/i.test(scope)) {
    errors.push('duplicate check names no concrete source searched (audit/report + date, or a PDF file)');
  }
  if (!/(?:terms?|searched for|search terms?)\s*[:\-]?\s*[`"“][^`"”]+[`"”]/i.test(scope)) {
    errors.push('duplicate check lists no quoted search terms');
  }
  if (!/\b(?:19|20)\d{2}-\d{2}-\d{2}\b/.test(scope)) {
    errors.push('duplicate check has no ISO date of the check');
  }
  if (!/no (?:prior|duplicate|matching)|not a duplicate|no hits?|zero hits?|duplicate (?:found|of)|already (?:reported|known)/i.test(scope)) {
    errors.push('duplicate check states no result');
  }
  return { ok: errors.length === 0, errors };
}

function checkVerdict(text) {
  const m = /^\s*(?:[-*]\s*)?verdict\s*:\s*([a-z-]+)/im.exec(text);
  if (!m) return { ok: false, verdict: null, errors: ['no explicit "Verdict:" line'] };
  const verdict = m[1].toLowerCase();
  if (!VERDICTS.includes(verdict)) {
    return { ok: false, verdict, errors: [`unrecognised verdict "${verdict}" (expected one of ${VERDICTS.join(', ')})`] };
  }
  return { ok: true, verdict, errors: [] };
}

function checkAuditDuplicate(auditDuplicateInput) {
  if (auditDuplicateInput == null) {
    return {
      ok: false,
      verdict: 'unverified',
      errors: ['no prior-audit duplicate ledger supplied (round 256) — recorded search + ledger per contract/function/line are mandatory, fail-closed unverified'],
      reasons: [],
      matches: [],
    };
  }
  const result = validateAuditDuplicateCheck(auditDuplicateInput);
  const errors = [...result.errors];
  if (result.verdict === 'duplicate') {
    errors.push(`prior-audit duplicate check verdict is "duplicate" — ${result.reasons.join('; ')}`);
  }
  return { ...result, ok: result.ok, errors };
}

// Validate a draft finding's markdown text plus its mandatory
// prior-audit duplicate ledger record (round 256). Returns
// { ok, verdict, checks: { reachableSequence, duplicateCheck,
// auditDuplicate, verdict }, errors }. ok is true only when
// every check passes AND the verdict is `confirmed`.
function validatePreDraftGate(text, auditDuplicateInput) {
  if (typeof text !== 'string') {
    throw new TypeError('validatePreDraftGate expects the draft markdown as a string');
  }
  const reachableSequence = checkReachableSequence(text);
  const duplicateCheck = checkDuplicateCheck(text);
  const auditDuplicate = checkAuditDuplicate(auditDuplicateInput);
  const verdictCheck = checkVerdict(text);
  const errors = [
    ...reachableSequence.errors,
    ...duplicateCheck.errors,
    ...auditDuplicate.errors,
    ...verdictCheck.errors,
  ];
  if (verdictCheck.ok && verdictCheck.verdict !== 'confirmed') {
    errors.push(`verdict is "${verdictCheck.verdict}", not "confirmed" — not submit-ready`);
  }
  return {
    ok: errors.length === 0,
    verdict: verdictCheck.verdict,
    checks: { reachableSequence, duplicateCheck, auditDuplicate, verdict: verdictCheck },
    errors,
  };
}

// Compose with the seven-question finding gate
// (src/web2/hunting-kit.js validateFindingGate): a candidate is
// reportable only when both gates pass. The pre-draft gate runs
// on the draft text; the finding gate on the boolean record.
function validateFindingWithPreDraft(record, draftText, auditDuplicateInput) {
  const findingGate = validateFindingGate(record);
  const preDraftGate = validatePreDraftGate(draftText, auditDuplicateInput);
  return {
    ok: findingGate.ok && preDraftGate.ok,
    verdict: !preDraftGate.ok ? 'pre-draft-incomplete' : findingGate.verdict,
    findingGate,
    preDraftGate,
  };
}

module.exports = {
  VERDICTS,
  validatePreDraftGate,
  validateFindingWithPreDraft,
};
