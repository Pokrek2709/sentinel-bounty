'use strict';
// POE level + verbatim evidence quote + retest status (round 310):
// "seberapa terbukti, kutipannya dicek mesin, dan masih
// bereproduksi atau sudah diperbaiki."
//
// Idea adopted from ARTEX / Decepticon / ARTEX-Ultra as an idea
// only, reimplemented here from scratch (no AGPL code copied,
// none of those tools installed or run): a proof-of-exploitation
// level ladder for claims, evidence quotes checked mechanically
// verbatim against their source, and a retest status that can
// retire a claim. Rejected, not implemented: installing those
// tools, offensive C2/lateral-movement/privesc chains, Kali
// scanners, MITM browser-session capture, wireless/hardware
// attacks, paid LLM APIs. Local lab only
// (docs/poe-evidence-r310.md).
//
// Why: r299 receipts hash evidence files and r300 falsifies
// claims by blind replay, but neither grades *how proven* a
// claim is, checks that a quoted line actually appears in the
// source it cites, or records what a later retest found. A
// paraphrased "quote", an asserted-but-unreproduced effect, and
// a since-fixed bug all read the same in prose. This module
// makes the three mechanical: level requirements are cumulative
// and fail-closed, quotes must match verbatim (exact substring,
// or whitespace-normalised when declared), and retest history is
// append-only with still-reproducible / fixed / cannot-confirm
// — a fixed or cannot-confirm latest retest blocks any
// confirmed claim until a newer retest says otherwise.

const crypto = require('node:crypto');
const { validateEvidenceReceipt } = require('./evidence-receipt');

const POE_LEVELS = Object.freeze([
  'asserted',           // stated, nothing checked
  'observed',           // verbatim quote pinned in source
  'lab-reproduced',     // + evidence receipt valid (r299)
  'lab-effect-proven',  // + falsifier survived blind replay (r300)
  'field-confirmed',    // + confirmed on the real deployment, read-only pin
]);
const RETEST_STATUSES = Object.freeze([
  'still-reproducible', 'fixed', 'cannot-confirm',
]);

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function fail(message) {
  throw new Error(`poe-evidence: ${message}`);
}
function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}
function normalizeWhitespace(text) {
  return String(text).replace(/\s+/g, ' ').trim();
}

// checkVerbatimQuote({quote, sourceText, whitespaceNormalized?})
// -> { ok, mode, quoteSha256, error } — mechanical: the quote
// either appears in the source or it does not. Ellipsis /
// paraphrase markers fail: a quote with [...] is not verbatim.
function checkVerbatimQuote(input) {
  const record = isObj(input) ? input : {};
  const quote = nonEmptyString(record.quote) ? record.quote : null;
  if (!quote) {
    return { ok: false, mode: null, quoteSha256: null, error: 'quote missing' };
  }
  if (/\[\.\.\.\]|\[\s*…\s*\]/.test(quote)) {
    return {
      ok: false, mode: null, quoteSha256: sha256(quote),
      error: 'quote contains an ellipsis marker — not verbatim, split it into separate quotes',
    };
  }
  if (!nonEmptyString(record.sourceText)) {
    return {
      ok: false, mode: null, quoteSha256: sha256(quote),
      error: 'sourceText missing — a quote cannot be checked against nothing',
    };
  }
  const exact = record.sourceText.includes(quote);
  if (exact) {
    return { ok: true, mode: 'exact', quoteSha256: sha256(quote), error: null };
  }
  if (record.whitespaceNormalized === true
      && normalizeWhitespace(record.sourceText)
        .includes(normalizeWhitespace(quote))) {
    return {
      ok: true, mode: 'whitespace-normalized',
      quoteSha256: sha256(quote), error: null,
    };
  }
  return {
    ok: false, mode: null, quoteSha256: sha256(quote),
    error: 'quote does not appear verbatim in the source text',
  };
}

// validatePoeClaim(claim, options?) -> verdict. Claim:
// { claimId, statement, level, quotes: [{quote, sourcePin,
//   whitespaceNormalized?}], receipt?, falsifierVerdict?,
//   fieldPin?, retests: [...] }
// options.sourceTexts: { [sourcePin]: text } the quotes are
// checked against; options.receiptOptions passed to r299.
// Requirements are cumulative by level; every shortfall is a
// named error, never a silent downgrade.
function validatePoeClaim(claim, options = {}) {
  const errors = [];
  if (!isObj(claim)) {
    return { ok: false, confirmed: false, level: null, errors: ['claim must be an object'] };
  }
  if (!nonEmptyString(claim.claimId)) errors.push('claimId missing');
  if (!nonEmptyString(claim.statement)) errors.push('statement missing');
  const levelIndex = POE_LEVELS.indexOf(claim.level);
  if (levelIndex === -1) {
    errors.push(`level must be ${POE_LEVELS.join('|')}, got "${claim.level}"`);
  }

  const sourceTexts = isObj(options.sourceTexts) ? options.sourceTexts : {};
  const quotes = Array.isArray(claim.quotes) ? claim.quotes : [];
  const quoteChecks = quotes.map((q, i) => {
    const entry = isObj(q) ? q : {};
    const check = checkVerbatimQuote({
      quote: entry.quote,
      sourceText: nonEmptyString(entry.sourcePin)
        ? sourceTexts[entry.sourcePin] : undefined,
      whitespaceNormalized: entry.whitespaceNormalized === true,
    });
    return { index: i, sourcePin: entry.sourcePin || null, ...check };
  });
  if (levelIndex >= 1) {
    if (quotes.length === 0) {
      errors.push(`level ${claim.level} requires at least one verbatim quote with a source pin`);
    }
    for (const check of quoteChecks) {
      if (!nonEmptyString(check.sourcePin)) {
        errors.push(`quotes[${check.index}] has no sourcePin`);
      } else if (!check.ok) {
        errors.push(`quotes[${check.index}] (${check.sourcePin}): ${check.error}`);
      }
    }
  }

  let receipt = null;
  if (levelIndex >= 2) {
    receipt = validateEvidenceReceipt(claim.receipt, options.receiptOptions);
    if (!receipt.ok) {
      errors.push(`level ${claim.level} requires a valid r299 evidence receipt: `
        + receipt.errors.join('; '));
    } else if (nonEmptyString(claim.claimId)
        && receipt.claimId !== claim.claimId) {
      errors.push(`receipt claimId "${receipt.claimId}" does not match claim "${claim.claimId}"`);
    }
  }
  if (levelIndex >= 3 && claim.falsifierVerdict !== 'survived') {
    errors.push(`level ${claim.level} requires falsifierVerdict "survived" (r300), `
      + `got "${claim.falsifierVerdict}"`);
  }
  if (levelIndex >= 4 && !nonEmptyString(claim.fieldPin)) {
    errors.push('level field-confirmed requires a fieldPin '
      + '(read-only deployment pin: address/block/doc ref)');
  }

  const retests = Array.isArray(claim.retests) ? claim.retests : [];
  const retestCheck = validateRetests(retests);
  errors.push(...retestCheck.errors);
  const latest = retests.length > 0 ? retests[retests.length - 1] : null;
  const retired = latest !== null && latest.status !== 'still-reproducible';

  const ok = errors.length === 0;
  return {
    ok,
    // Confirmed = mechanically valid at lab-reproduced or
    // above, and not retired by the latest retest.
    confirmed: ok && levelIndex >= 2 && !retired,
    level: levelIndex === -1 ? null : claim.level,
    levelIndex,
    quoteChecks,
    receiptOk: receipt === null ? null : receipt.ok,
    latestRetest: latest,
    retired,
    errors,
  };
}

function validateRetests(retests) {
  const errors = [];
  if (!Array.isArray(retests)) return { ok: false, errors: ['retests must be an array'] };
  let previousAt = null;
  retests.forEach((entry, i) => {
    if (!isObj(entry)) { errors.push(`retests[${i}] must be an object`); return; }
    if (!RETEST_STATUSES.includes(entry.status)) {
      errors.push(`retests[${i}] status must be ${RETEST_STATUSES.join('|')}, got "${entry.status}"`);
    }
    if (!nonEmptyString(entry.evidencePin)) {
      errors.push(`retests[${i}] needs an evidencePin — a retest verdict without evidence is an opinion`);
    }
    if (!nonEmptyString(entry.at) || Number.isNaN(Date.parse(entry.at))) {
      errors.push(`retests[${i}] needs an ISO "at" date`);
    } else {
      if (previousAt !== null && Date.parse(entry.at) < previousAt) {
        errors.push(`retests[${i}] is dated before the previous retest — history is append-only, in order`);
      }
      previousAt = Date.parse(entry.at);
    }
    if (!nonEmptyString(entry.by)) errors.push(`retests[${i}] needs "by" (who retested)`);
  });
  return { ok: errors.length === 0, errors };
}

// recordRetest(claim, retest) -> new claim (input untouched).
// A fixed -> still-reproducible transition is a regression and
// is flagged on the entry, not hidden.
function recordRetest(claim, retest) {
  if (!isObj(claim)) fail('claim must be an object');
  const check = validateRetests([retest]);
  if (!check.ok) fail(`invalid retest: ${check.errors.join('; ')}`);
  const retests = Array.isArray(claim.retests) ? claim.retests : [];
  const previous = retests.length > 0 ? retests[retests.length - 1] : null;
  if (previous && Date.parse(retest.at) < Date.parse(previous.at)) {
    fail('retest dated before the latest recorded retest — append-only');
  }
  const entry = {
    status: retest.status,
    evidencePin: retest.evidencePin.trim(),
    at: retest.at,
    by: retest.by.trim(),
    ...(previous && previous.status === 'fixed'
      && retest.status === 'still-reproducible'
      ? { regression: true } : {}),
  };
  return { ...claim, retests: [...retests, entry] };
}

module.exports = {
  POE_LEVELS,
  RETEST_STATUSES,
  checkVerbatimQuote,
  validatePoeClaim,
  validateRetests,
  recordRetest,
};
