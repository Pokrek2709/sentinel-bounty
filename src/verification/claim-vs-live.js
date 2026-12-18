'use strict';
// Docs-claim vs live-state gate (round 255).
//
// OFFLINE by construction: no network, no subprocess, no fs. The
// caller supplies pinned claim records (transcribed from a round
// doc / recorded fixture) and gets a structured verdict back.
//
// Why: r229 (Maxy) was submittable because the official claim was
// pinned verbatim with source+date AND the live reading was pinned
// with its time AND the contradiction carried numbers (48 h vs 0,
// multisig vs 1-of-1). r253 (PROM) was informational because no
// official claim existed to contradict — an absence that itself had
// to be searched, not assumed. r233 (Exponent) was clean because
// the pinned reading matched the pinned claim (threshold 3).
// r254 judged claim-vs-configuration over a governance
// enumeration; this gate generalises the pinning discipline to any
// docs claim (delay, threshold, supply, fee, immutability, ...)
// and refuses to judge an unpinned one.
//
// Verdicts (per claim, then overall):
//   cocok            pinned reading satisfies the pinned claim
//   kontradiksi      pinned reading violates the pinned claim,
//                    with both numbers present
//   tidak-ada-klaim  no official claim exists, proven by a pinned
//                    search record (sources + date), reading still
//                    pinned; a concentration observation, never a
//                    discrepancy finding by itself
//   unverified       anything needed to judge is unpinned
// Overall precedence: kontradiksi > unverified > cocok >
// tidak-ada-klaim (tidak-ada-klaim only when every claim is).
//
// Fail-closed rules (ok=false, verdict unverified unless noted):
//   - claim without verbatim quote, source, or date
//   - reading without value, observedAt time, or source/method
//   - kontradiksi asserted or implied without both numbers
//     (claimed value and reading value) to compare
//   - assertedVerdict that disagrees with the derived verdict
//   - tidak-ada-klaim without a search record (sources + date):
//     absence of a claim is a claim, and it needs pins too
// `ok` means the record is completely pinned and internally
// consistent; it does NOT mean submittable. A discrepancy draft
// additionally needs overall kontradiksi plus the r237 pre-draft
// gate (validateDraftWithClaimGate below).
//
// Input shape (see tests/fixtures/claim-cases-r255.json):
//   { program, source, asOf,
//     claims: [ { id, subject,
//       claim: { quote, source, date } | null,
//       claimed: { value, comparator: 'at-least'|'at-most'|'equals',
//                  unit } | null,
//       reading: { value, observedAt, source, scope },
//       noClaimSearch: { sources: [..], searchedAt, result },
//       assertedVerdict: 'cocok'|'kontradiksi'|'tidak-ada-klaim'
//     } ] }

const { validatePreDraftGate } = require('../analysis/pre-draft-gate');

const VERDICTS = Object.freeze(['cocok', 'kontradiksi', 'tidak-ada-klaim', 'unverified']);
const COMPARATORS = new Set(['at-least', 'at-most', 'equals']);
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;

const CLAIM_TEMPLATE = [
  '## Klaim docs vs state live (r255)',
  '',
  '- Program: <nama>',
  '- Subject: <yang diklaim, mis. timelock delay BNB Chain>',
  '- Klaim resmi (verbatim): "<kutipan persis dari docs resmi>"',
  '- Sumber klaim: <URL / dokumen resmi>',
  '- Tanggal klaim dibaca / diterbitkan: <YYYY-MM-DD>',
  '- Nilai diklaim: <angka> <satuan> (comparator: at-least|at-most|equals)',
  '- Bacaan live/recorded: <angka> <satuan> (scope: <chain/kontrak>)',
  '- Waktu bacaan: <YYYY-MM-DD[THH:MMZ]>',
  '- Sumber/metode bacaan: <RPC call / explorer / doc ronde>',
  '- Verdict: cocok | kontradiksi | tidak-ada-klaim | unverified',
  '',
  'Bila tidak ada klaim resmi: ganti kutipan/nilai diklaim dengan',
  'catatan pencarian — sumber yang dicari + tanggal pencarian —',
  'dan verdict tidak-ada-klaim. Bacaan tetap wajib terpin + waktu.',
  'Kontradiksi tanpa dua angka (diklaim vs terbaca) tidak lolos.',
  '',
].join('\n');

function isPinnedDate(v) {
  return typeof v === 'string' && ISO_DATE.test(v.trim())
    && !Number.isNaN(Date.parse(v.trim()));
}
function isNonEmptyString(v) { return typeof v === 'string' && v.trim().length > 0; }

function compare(claimed, readingValue) {
  // Returns true (cocok), false (kontradiksi), or null (cannot
  // compare: missing/non-numeric numbers for a numeric comparator).
  if (!claimed || claimed.value == null || readingValue == null) return null;
  const comparator = claimed.comparator || 'equals';
  if (comparator === 'equals') {
    if (typeof claimed.value === 'number' || typeof readingValue === 'number') {
      if (typeof claimed.value !== 'number' || typeof readingValue !== 'number') return null;
    }
    return claimed.value === readingValue;
  }
  if (typeof claimed.value !== 'number' || typeof readingValue !== 'number') return null;
  if (comparator === 'at-least') return readingValue >= claimed.value;
  if (comparator === 'at-most') return readingValue <= claimed.value;
  return null;
}

function evaluateClaim(entry, index) {
  const id = entry && isNonEmptyString(entry.id) ? entry.id : `claim-${index + 1}`;
  const errors = [];
  const reasons = [];
  if (!entry || typeof entry !== 'object') {
    return { id, subject: null, verdict: 'unverified', ok: false, errors: ['claim entry must be an object'], reasons };
  }
  if (!isNonEmptyString(entry.subject)) errors.push(`${id}: subject not pinned`);
  if (entry.assertedVerdict != null && !VERDICTS.includes(entry.assertedVerdict)) {
    errors.push(`${id}: unknown assertedVerdict "${entry.assertedVerdict}"`);
  }

  // Reading pins are required in every branch, including no-claim:
  // an unpinned reading judges nothing.
  const reading = entry.reading || {};
  if (reading.value == null) errors.push(`${id}: reading value not pinned`);
  if (!isPinnedDate(reading.observedAt)) {
    errors.push(`${id}: reading observedAt missing or not an ISO date/time (bacaan tanpa waktu tidak lolos)`);
  }
  if (!isNonEmptyString(reading.source)) errors.push(`${id}: reading source/method not pinned`);

  let verdict;
  if (entry.claim == null) {
    // tidak-ada-klaim: absence must be searched, not assumed.
    const search = entry.noClaimSearch || {};
    if (!Array.isArray(search.sources) || search.sources.filter(isNonEmptyString).length === 0) {
      errors.push(`${id}: tidak-ada-klaim without searched sources (ketiadaan klaim harus dicari, bukan diasumsikan)`);
    }
    if (!isPinnedDate(search.searchedAt)) {
      errors.push(`${id}: tidak-ada-klaim without search date`);
    }
    if (entry.claimed != null && entry.claimed.value != null) {
      errors.push(`${id}: claimed value present but claim is null — pin the claim or drop the value`);
    }
    verdict = errors.length === 0 ? 'tidak-ada-klaim' : 'unverified';
    if (verdict === 'tidak-ada-klaim') {
      reasons.push(`${id}: no official claim found in ${search.sources.length} searched source(s) as of ${search.searchedAt}; reading ${reading.value} pinned at ${reading.observedAt} is an observation, not a discrepancy`);
    }
  } else {
    const claim = entry.claim || {};
    if (!isNonEmptyString(claim.quote) || claim.quote.trim().length < 10) {
      errors.push(`${id}: claim without verbatim quote (klaim tanpa kutipan tidak lolos)`);
    }
    if (!isNonEmptyString(claim.source)) {
      errors.push(`${id}: claim without source (klaim tanpa sumber tidak lolos)`);
    }
    if (!isPinnedDate(claim.date)) {
      errors.push(`${id}: claim without ISO date (klaim tanpa tanggal tidak lolos)`);
    }
    const claimed = entry.claimed || {};
    if (claimed.comparator != null && !COMPARATORS.has(claimed.comparator)) {
      errors.push(`${id}: unknown comparator "${claimed.comparator}"`);
    }
    const cmp = compare(claimed, reading.value);
    if (cmp === null) {
      errors.push(`${id}: kontradiksi/cocok cannot be derived without both numbers (claimed=${claimed.value == null ? 'unpinned' : claimed.value}, reading=${reading.value == null ? 'unpinned' : reading.value}) — kontradiksi tanpa angka tidak lolos`);
    }
    if (errors.length > 0) {
      verdict = 'unverified';
    } else {
      verdict = cmp ? 'cocok' : 'kontradiksi';
      const unit = claimed.unit ? ` ${claimed.unit}` : '';
      reasons.push(`${id}: claimed ${claimed.comparator || 'equals'} ${claimed.value}${unit} ("${claim.quote.trim()}", ${claim.source}, ${claim.date}) vs reading ${reading.value}${unit} at ${reading.observedAt} (${reading.source}) -> ${verdict}`);
    }
  }

  if (entry.assertedVerdict != null && VERDICTS.includes(entry.assertedVerdict)
      && entry.assertedVerdict !== verdict) {
    errors.push(`${id}: assertedVerdict "${entry.assertedVerdict}" disagrees with derived verdict "${verdict}"`);
    if (verdict !== 'unverified') verdict = 'unverified';
  }
  return {
    id,
    subject: entry.subject || null,
    verdict,
    ok: errors.length === 0,
    errors,
    reasons,
  };
}

// validateClaimGate(input) -> { program, source, asOf, ok, verdict,
//   claims: [{id, subject, verdict, ok, errors, reasons}], errors }
function validateClaimGate(input) {
  if (!input || typeof input !== 'object') throw new Error('input must be an object');
  if (!Array.isArray(input.claims) || input.claims.length === 0) {
    throw new Error('claims must be a non-empty array');
  }
  const claims = input.claims.map((entry, i) => evaluateClaim(entry, i));
  const verdicts = claims.map((c) => c.verdict);
  let verdict = 'tidak-ada-klaim';
  if (verdicts.includes('cocok')) verdict = 'cocok';
  if (verdicts.includes('unverified')) verdict = 'unverified';
  if (verdicts.includes('kontradiksi')) verdict = 'kontradiksi';
  const errors = claims.flatMap((c) => c.errors);
  return {
    program: input.program || null,
    source: input.source || null,
    asOf: input.asOf || null,
    ok: errors.length === 0,
    verdict,
    claims,
    errors,
  };
}

// Adapter from a recorded r254 governance enumeration to r255 claim
// records, so the two helpers compose instead of duplicating pins.
// r254 inputs pin quotes + claimSource but no per-claim date and no
// reading time beyond asOf, so the caller must supply claimDate
// (and, for a no-claim enumeration, noClaimSearch); without them
// the gate fails closed to unverified, by design.
// options: { claimDate, observedAt, noClaimSearch }
function claimsFromGovernanceEnumeration(input, options = {}) {
  if (!input || !Array.isArray(input.deployments)) {
    throw new Error('governance enumeration input with deployments[] required');
  }
  const claimsIn = input.claims || {};
  const quotes = Array.isArray(claimsIn.quotes) ? claimsIn.quotes : [];
  const pickQuote = (re) => quotes.find((q) => re.test(q)) || quotes[0] || null;
  const observedAt = options.observedAt || input.asOf || null;
  const readingSource = input.source || 'recorded governance enumeration (r254)';
  const out = [];
  for (const d of input.deployments) {
    const threshold = d.multisig && d.multisig.threshold != null ? d.multisig.threshold
      : (d.upgradeAuthority && d.upgradeAuthority.threshold != null
        ? d.upgradeAuthority.threshold : null);
    const delay = d.timelock && d.timelock.delaySeconds != null ? d.timelock.delaySeconds
      : (d.upgradeAuthority && d.upgradeAuthority.timeLockSeconds != null
        ? d.upgradeAuthority.timeLockSeconds : null);
    if (claimsIn.timelockDelaySeconds != null) {
      out.push({
        id: `timelock-delay-${d.chain}`,
        subject: `timelock delay on ${d.chain}`,
        claim: {
          quote: pickQuote(/timelock|delay|hour/i),
          source: claimsIn.claimSource || null,
          date: options.claimDate || null,
        },
        claimed: { value: claimsIn.timelockDelaySeconds, comparator: 'at-least', unit: 'seconds' },
        reading: { value: delay, observedAt, source: readingSource, scope: d.chain },
      });
    }
    if (claimsIn.multisig || claimsIn.noSingleKey) {
      out.push({
        id: `multisig-threshold-${d.chain}`,
        subject: `multisig/no-single-key threshold on ${d.chain}`,
        claim: {
          quote: pickQuote(/multisig|single key/i),
          source: claimsIn.claimSource || null,
          date: options.claimDate || null,
        },
        claimed: { value: 2, comparator: 'at-least', unit: 'threshold' },
        reading: { value: threshold, observedAt, source: readingSource, scope: d.chain },
      });
    }
    if (claimsIn.timelockDelaySeconds == null && !claimsIn.multisig && !claimsIn.noSingleKey) {
      out.push({
        id: `no-claim-${d.chain}`,
        subject: `governance configuration on ${d.chain} (no official claim)`,
        claim: null,
        claimed: null,
        reading: {
          value: delay != null ? delay : threshold,
          observedAt,
          source: readingSource,
          scope: d.chain,
        },
        noClaimSearch: options.noClaimSearch || null,
      });
    }
  }
  return {
    program: input.program || null,
    source: input.source || null,
    asOf: input.asOf || null,
    claims: out,
  };
}

// Compose with the r237 pre-draft gate: a docs-vs-live discrepancy
// draft is submit-ready only when the draft itself passes
// (reachable sequence + duplicate check + mandatory r256
// prior-audit duplicate ledger + Verdict: confirmed) AND
// the claim record is fully pinned AND the derived overall verdict
// is kontradiksi. cocok / tidak-ada-klaim records are honest
// terminal states for a discrepancy draft, never submit-ready.
function validateDraftWithClaimGate(draftText, claimInput, auditDuplicateInput) {
  const preDraftGate = validatePreDraftGate(draftText, auditDuplicateInput);
  const claimGate = validateClaimGate(claimInput);
  const errors = [...preDraftGate.errors, ...claimGate.errors];
  if (claimGate.ok && claimGate.verdict !== 'kontradiksi') {
    errors.push(`claim verdict is "${claimGate.verdict}", not "kontradiksi" — no discrepancy to submit`);
  }
  // Round 322: a source-proven, runtime-unconfirmed draft has
  // no gate errors yet is not submit-ready, so `ok` keys on the
  // pre-draft gate's own ok (confirmed only), not error count.
  const sourceProvenPassed = preDraftGate.gatePassed
    && preDraftGate.verdict === 'source-proven-runtime-unconfirmed';
  return {
    ok: errors.length === 0 && preDraftGate.ok,
    verdict: !claimGate.ok ? 'claim-unverified'
      : (claimGate.verdict !== 'kontradiksi' ? claimGate.verdict
        : (preDraftGate.ok ? 'kontradiksi'
          : (sourceProvenPassed
            ? 'source-proven-runtime-unconfirmed' : 'pre-draft-incomplete'))),
    submitRequiresUserWord: preDraftGate.submitRequiresUserWord,
    preDraftGate,
    claimGate,
    errors,
  };
}

module.exports = {
  VERDICTS,
  CLAIM_TEMPLATE,
  validateClaimGate,
  claimsFromGovernanceEnumeration,
  validateDraftWithClaimGate,
};
