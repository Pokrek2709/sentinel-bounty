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
//   (confirmed / source-proven, runtime-unconfirmed /
//   not-a-finding / duplicate / needs-evidence). Only
//   `confirmed` passes the gate as submit-ready (`ok`); the
//   terminal states are recorded as such.
//
// Source-proven, runtime-unconfirmed (round 322): the Keeper
// TON Connect case (r319) proved the reachable sequence from
// pinned source plus a lab model PoC, with the device-runtime
// condition explicitly untested — and had no honest verdict
// class: `confirmed` overclaims, `needs-evidence` understates
// what the source already proves. This verdict is that class.
// Entry requires ALL of: the pinned reachable sequence above,
// a lab model PoC with controls and an observed outcome, the
// duplicate check scoped to public sources with private
// duplicate status stated unknown, the mandatory r256 ledger,
// and an explicit runtime falsifier — the named runtime
// condition that would kill the claim, stated untested.
// Claim discipline is mechanical: the draft must state in its
// body (not only the verdict line) that runtime is not
// confirmed and name the falsifier; it must not claim
// "confirmed", device-verified/tested/reproduced, production
// exploitability, or submit-ready. Severity MAY be assessed
// against the program's own definition, quoted verbatim; a
// severity claim without that definition fails. Passing this
// class is `gatePassed`, never `ok`: sending/submitting still
// requires a separate explicit user word, every time — the
// verdict itself authorises nothing. Symmetrically, a
// `confirmed` draft that admits runtime is unconfirmed, a
// device test is pending, or only a lab model exists is
// rejected and told to downgrade to this verdict.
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

const PIN = /[\w./-]+\.(?:rs|sol|tsx|jsx|js|ts|py|go|move):\d+(?:-\d+)?/;
const SOURCE_PROVEN_VERDICT = 'source-proven-runtime-unconfirmed';
const VERDICTS = Object.freeze([
  'confirmed', SOURCE_PROVEN_VERDICT, 'not-a-finding', 'duplicate', 'needs-evidence',
]);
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
  // "source-proven, runtime-unconfirmed" (the written form) and
  // "source-proven-runtime-unconfirmed" (the normalised value)
  // are the same verdict.
  const m = /^\s*(?:[-*]\s*)?verdict\s*:\s*([a-z][a-z-]*(?:\s*,\s*[a-z][a-z-]*)?)/im.exec(text);
  if (!m) return { ok: false, verdict: null, errors: ['no explicit "Verdict:" line'] };
  const verdict = m[1].toLowerCase().replace(/\s*,\s*/g, '-');
  if (!VERDICTS.includes(verdict)) {
    return { ok: false, verdict, errors: [`unrecognised verdict "${verdict}" (expected one of ${VERDICTS.join(', ')})`] };
  }
  return { ok: true, verdict, errors: [] };
}

// Round 322 entry checks for the source-proven class. Each is
// mechanical presence, like the rest of this gate: it proves
// the evidence is stated and pinned, never that it is correct.
function checkLabModelPoc(text) {
  const section = extractSection(
    text, /^\s*(?:#{1,6}\s*)?(?:\*\*)?(?:lab (?:poc|model)|model poc|poc lab)\b/i);
  if (!section) {
    return { ok: false, errors: ['no lab model PoC section: source-proven requires a lab model of the pinned sequence, not source reading alone'] };
  }
  const errors = [];
  if (!/\bmodel\b/i.test(section)) {
    errors.push('lab PoC section does not state it is a model (a model result must not read as a runtime result)');
  }
  if (!/\bcontrols?\b/i.test(section)) {
    errors.push('lab model PoC names no control (single/serial/negative control): an uncontrolled model proves the model, not the flaw');
  }
  if (!/observed|reproduc|misrout|correct|pass(?:es|ed)?\b/i.test(section)) {
    errors.push('lab model PoC states no observed outcome');
  }
  return { ok: errors.length === 0, errors };
}

function checkPublicDuplicateScope(text) {
  const section = extractSection(text, /^\s*(?:#{1,6}\s*)?(?:\*\*)?(?:duplicate check|references)\b/i);
  const scope = section || text;
  const errors = [];
  if (!/\bpublic\b/i.test(scope)) {
    errors.push('duplicate check is not scoped to public sources: source-proven entry requires a public duplicate check');
  }
  if (!/private[^.\n]{0,60}\bunknown\b|\bunknown\b[^.\n]{0,60}private/i.test(scope)) {
    errors.push('duplicate check does not state private duplicate status unknown: a public check cannot rule out a private report');
  }
  return { ok: errors.length === 0, errors };
}

function checkRuntimeFalsifier(text) {
  const section = extractSection(
    text, /^\s*(?:#{1,6}\s*)?(?:\*\*)?runtime falsifier\b/i);
  if (!section) {
    return { ok: false, errors: ['no "Runtime falsifier" section: source-proven requires the explicit untested runtime condition that would kill the claim'] };
  }
  const errors = [];
  if (!/not (?:yet )?(?:tested|verified|confirmed)|untested|unconfirmed|belum teruji|belum terkonfirmasi/i.test(section)) {
    errors.push('runtime falsifier is not stated untested/unconfirmed');
  }
  if (!/\bif\b/i.test(section)
    || !/falsif|kills?|dies|would|then|not exploitable|no longer|gugur/i.test(section)) {
    errors.push('runtime falsifier states no conditional kill condition ("if <runtime condition>, then the claim dies")');
  }
  return { ok: errors.length === 0, errors };
}

// Claim discipline, both directions. A source-proven draft must
// carry its limits in the body and must not borrow confirmed
// language; a confirmed draft must not admit the runtime gap
// that defines the source-proven class.
function checkClaimDiscipline(text, verdict) {
  // HTML comments are fixture/operator notes, not report claims.
  const body = text
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/^\s*(?:[-*]\s*)?verdict\s*:.*$/im, '');
  const errors = [];
  if (verdict === SOURCE_PROVEN_VERDICT) {
    if (!/runtime[^.\n]{0,80}(?:not (?:yet )?confirmed|unconfirmed|not (?:yet )?tested)|runtime-unconfirmed|runtime belum terkonfirmasi/i.test(body)) {
      errors.push('draft body does not state runtime is not confirmed (the verdict line alone does not count)');
    }
    // Strip the honest negations before scanning for borrowed
    // confirmed language, so "not confirmed" / "not tested on a
    // device" stay legal and only positive claims fail.
    const stripped = body
      .replace(/runtime-unconfirmed|unconfirmed/gi, '')
      .replace(/not (?:yet )?(?:been )?confirmed/gi, '')
      .replace(/not device-verified/gi, '')
      .replace(/not (?:yet )?(?:been )?tested on (?:a |the )?device/gi, '')
      .replace(/no device (?:test|confirmation)/gi, '')
      .replace(/device confirmation (?:is )?(?:open|pending|unconfirmed)/gi, '');
    if (/\bconfirmed\b/i.test(stripped)) {
      errors.push('source-proven draft claims "confirmed": that word requires runtime confirmation this verdict explicitly lacks');
    }
    if (/device-verified|(?:verified|tested|reproduced) on (?:a |the )?device/i.test(stripped)) {
      errors.push('source-proven draft claims device verification/testing it does not have');
    }
    if (/\bsubmit-ready\b/i.test(stripped)) {
      errors.push('source-proven draft claims "submit-ready": this verdict is never submit-ready by itself; sending requires a separate explicit user word');
    }
    if (/exploitable in production|proven in production/i.test(stripped)) {
      errors.push('source-proven draft claims production exploitability without runtime confirmation');
    }
    if (/severity\s*:/i.test(text)
      && !/definition[^.\n]{0,30}verbatim|verbatim[^.\n]{0,30}definition|program(?:'s)? severity definition[^.\n]{0,30}["“]/i.test(text)) {
      errors.push('severity is assessed without quoting the program severity definition verbatim');
    }
  } else if (verdict === 'confirmed') {
    if (/runtime-unconfirmed|runtime[^.\n]{0,80}(?:not (?:yet )?(?:confirmed|tested|verified)|unconfirmed)|device confirmation (?:is )?(?:open|pending)|not (?:yet )?(?:been )?tested on (?:a |the )?device|lab model only|model poc only/i.test(body)) {
      errors.push('verdict is "confirmed" but the draft admits runtime is unconfirmed / device untested / lab model only — downgrade to "source-proven, runtime-unconfirmed" (round 322) or confirm the runtime first');
    }
  }
  return { ok: errors.length === 0, errors };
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
// { ok, gatePassed, submitReady, submitRequiresUserWord,
// blocking, verdict, checks, errors }.
//   ok / submitReady — true only when every check passes AND
//     the verdict is `confirmed` (unchanged r237 semantics;
//     compositions keying on `ok` keep meaning submit-ready).
//   gatePassed — every check applicable to the declared
//     verdict class passes. For source-proven (r322) that is
//     the entry bar above, with ok/submitReady still false.
//   submitRequiresUserWord — true for source-proven: sending
//     or submitting needs a separate explicit user word; the
//     verdict authorises nothing by itself.
function validatePreDraftGate(text, auditDuplicateInput) {
  if (typeof text !== 'string') {
    throw new TypeError('validatePreDraftGate expects the draft markdown as a string');
  }
  const reachableSequence = checkReachableSequence(text);
  const duplicateCheck = checkDuplicateCheck(text);
  const auditDuplicate = checkAuditDuplicate(auditDuplicateInput);
  const verdictCheck = checkVerdict(text);
  const sourceProven = verdictCheck.verdict === SOURCE_PROVEN_VERDICT;
  const labModelPoc = sourceProven ? checkLabModelPoc(text) : null;
  const publicDuplicate = sourceProven ? checkPublicDuplicateScope(text) : null;
  const runtimeFalsifier = sourceProven ? checkRuntimeFalsifier(text) : null;
  const claimDiscipline = checkClaimDiscipline(text, verdictCheck.verdict);
  const errors = [
    ...reachableSequence.errors,
    ...duplicateCheck.errors,
    ...auditDuplicate.errors,
    ...verdictCheck.errors,
    ...(labModelPoc ? labModelPoc.errors : []),
    ...(publicDuplicate ? publicDuplicate.errors : []),
    ...(runtimeFalsifier ? runtimeFalsifier.errors : []),
    ...claimDiscipline.errors,
  ];
  if (verdictCheck.ok && !sourceProven && verdictCheck.verdict !== 'confirmed') {
    errors.push(`verdict is "${verdictCheck.verdict}", not "confirmed" — not submit-ready`);
  }
  const gatePassed = errors.length === 0
    && (verdictCheck.verdict === 'confirmed' || sourceProven);
  const ok = gatePassed && verdictCheck.verdict === 'confirmed';
  return {
    ok,
    gatePassed,
    submitReady: ok,
    submitRequiresUserWord: sourceProven,
    blocking: sourceProven
      ? 'runtime unconfirmed — not confirmed and never submit-ready by itself; '
        + 'sending/submitting requires a separate explicit user word'
      : null,
    verdict: verdictCheck.verdict,
    checks: {
      reachableSequence, duplicateCheck, auditDuplicate,
      verdict: verdictCheck, labModelPoc, publicDuplicate,
      runtimeFalsifier, claimDiscipline,
    },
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
  const sourceProvenPassed = preDraftGate.gatePassed
    && preDraftGate.verdict === SOURCE_PROVEN_VERDICT;
  return {
    ok: findingGate.ok && preDraftGate.ok,
    verdict: preDraftGate.ok ? findingGate.verdict
      : (sourceProvenPassed ? SOURCE_PROVEN_VERDICT : 'pre-draft-incomplete'),
    submitRequiresUserWord: preDraftGate.submitRequiresUserWord,
    findingGate,
    preDraftGate,
  };
}

module.exports = {
  VERDICTS,
  SOURCE_PROVEN_VERDICT,
  validatePreDraftGate,
  validateFindingWithPreDraft,
};
