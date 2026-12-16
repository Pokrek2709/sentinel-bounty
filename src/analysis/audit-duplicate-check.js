'use strict';
// Prior-audit duplicate check (round 256): ledger + validator for
// the public-audit search that must happen per contract / function
// / line range BEFORE a draft is polished. Mandatory inside the
// r237 pre-draft gate (src/analysis/pre-draft-gate.js): a draft
// without this record fails closed as unverified.
//
// Why: r234 listed the Exponent audit reports but admitted the
// PDFs were not read; r235 read them and Certora L-02 covered the
// exact ensure_trackers seeding lines with the OPPOSITE conclusion
// (seeding at initial_index under-credits, zero is correct, fixed
// in #2499) — the flagged code was the auditor-recommended fix.
// A duplicate check that names reports is not a duplicate check.
// This validator requires the search itself to be recorded and
// every prior-audit ledger entry to be pinned per
// contract/function/line, then derives the verdict mechanically
// from overlap + the pinned conclusion relation.
//
// Input shape (see tests/fixtures/audit-duplicate-cases-r256.json):
//   { program, source, asOf,
//     candidate: { id, program, contract, function, file,
//                  lines: {start,end} | "134-144" | 139,
//                  conclusion },
//     searches: [ { query, sources: [..], searchedAt } ],
//     ledger: [ { id, program, auditor, date, contract, function,
//                 file, lines, conclusion,
//                 relation: 'same'|'opposite'|'distinct',
//                 distinction, source } ],
//     assertedVerdict }
// `relation` is the human judgment, pinned per overlapping entry:
// same flaw, opposite conclusion on the same lines, or a distinct
// flaw (which additionally needs a `distinction` note). The
// validator checks presence, overlap, and consistency — never
// that the judgment is correct. Human review still decides.
//
// Verdicts:
//   duplicate          a prior audit covers the candidate lines
//                      with the same flaw OR the opposite
//                      conclusion (the flagged behaviour is the
//                      auditor-recommended fix). Not draftable.
//   covered-distinct   prior audit covers the file/function (or
//                      lines) but the flaw is pinned distinct
//                      with a written distinction. Draftable.
//   no-coverage-found  recorded searches + complete ledger, no
//                      overlapping coverage. Draftable.
//   unverified         anything needed to judge is unpinned.
// `ok` is true only for covered-distinct / no-coverage-found with
// a fully recorded search and complete ledger. Fail-closed:
// no recorded search (query + sources + date, mentioning the
// candidate contract/function/file), an incomplete ledger entry,
// an overlapping entry without a relation, a distinct claim
// without a distinction, a search older than a ledger entry it
// should have found, or an assertedVerdict disagreeing with the
// derived verdict are all unverified and do not pass.
//
// Pure functions, zero I/O, zero network.

const VERDICTS = Object.freeze([
  'duplicate', 'covered-distinct', 'no-coverage-found', 'unverified',
]);
const RELATIONS = Object.freeze(['same', 'opposite', 'distinct']);
const ISO_DATE = /^\d{4}-\d{2}(?:-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?)?$/;

const AUDIT_DUPLICATE_TEMPLATE = [
  '## Duplicate-check audit terdahulu (r256)',
  '',
  '- Program: <nama program>',
  '- Kandidat: kontrak <nama> / fungsi <nama> / file <path>:<baris awal>-<baris akhir>',
  '- Kesimpulan kandidat: <flaw yang diklaim, satu kalimat>',
  '',
  'Pencarian tercatat (wajib, sebelum draft):',
  '- Query: "<kontrak/fungsi/baris + kata kunci>"',
  '- Sumber dicari: <repo audit / PDF / disclosed reports / hall of fame>',
  '- Tanggal pencarian: <YYYY-MM-DD>',
  '',
  'Ledger audit publik (satu entri per temuan relevan):',
  '- Program: <nama> | Auditor: <nama> | Tanggal: <YYYY-MM[-DD]>',
  '- Kontrak/fungsi/baris: <kontrak> / <fungsi> / <file>:<awal>-<akhir>',
  '- Kesimpulan auditor: <apa kata audit tentang baris itu>',
  '- Relasi ke kandidat: same | opposite | distinct',
  '- Distinction (wajib bila distinct): <beda root cause/fix-nya>',
  '- URL/sumber: <URL atau path dokumen audit>',
  '',
  'Verdict: duplicate | covered-distinct | no-coverage-found | unverified',
  'Tanpa pencarian tercatat verdict-nya unverified (fail-closed).',
  'Baris sama + kesimpulan berlawanan = duplicate, bukan distinct.',
  '',
].join('\n');

function isNonEmptyString(v) { return typeof v === 'string' && v.trim().length > 0; }
function isPinnedDate(v) {
  return typeof v === 'string' && ISO_DATE.test(v.trim())
    && !Number.isNaN(Date.parse(v.trim().length === 7 ? `${v.trim()}-01` : v.trim()));
}
function dateMs(v) {
  const s = v.trim();
  return Date.parse(s.length === 7 ? `${s}-01` : s);
}
function norm(v) {
  return isNonEmptyString(v) ? v.trim().toLowerCase().replace(/[^a-z0-9]+/g, '') : '';
}
function basename(v) {
  return isNonEmptyString(v) ? v.trim().split('/').pop().toLowerCase() : '';
}

// Lines accept {start,end}, "134-144", "139", or 139.
function parseLines(lines) {
  if (typeof lines === 'number' && Number.isInteger(lines) && lines > 0) {
    return { start: lines, end: lines };
  }
  if (typeof lines === 'string') {
    const m = /^\s*(\d+)\s*(?:-\s*(\d+)\s*)?$/.exec(lines);
    if (m) {
      const start = Number(m[1]);
      const end = m[2] ? Number(m[2]) : start;
      if (start > 0 && end >= start) return { start, end };
    }
    return null;
  }
  if (lines && typeof lines === 'object') {
    const { start, end } = lines;
    if (Number.isInteger(start) && Number.isInteger(end) && start > 0 && end >= start) {
      return { start, end };
    }
  }
  return null;
}
function linesOverlap(a, b) { return a.start <= b.end && b.start <= a.end; }
function fmtLines(l) { return l.start === l.end ? `${l.start}` : `${l.start}-${l.end}`; }

function validateCandidate(candidate, inputProgram, errors) {
  if (!candidate || typeof candidate !== 'object') {
    errors.push('candidate not pinned (program/contract/function/file/lines/conclusion required)');
    return null;
  }
  const c = {
    id: isNonEmptyString(candidate.id) ? candidate.id : 'candidate',
    program: candidate.program || inputProgram || null,
    contract: candidate.contract || null,
    function: candidate.function || null,
    file: candidate.file || null,
    lines: parseLines(candidate.lines),
    conclusion: candidate.conclusion || null,
  };
  if (!isNonEmptyString(c.program)) errors.push('candidate program not pinned');
  if (inputProgram && c.program && norm(inputProgram) !== norm(c.program)) {
    errors.push(`candidate program "${c.program}" disagrees with record program "${inputProgram}"`);
  }
  if (!isNonEmptyString(c.contract)) errors.push('candidate contract not pinned');
  if (!isNonEmptyString(c.function)) errors.push('candidate function not pinned');
  if (!isNonEmptyString(c.file)) errors.push('candidate file not pinned');
  if (!c.lines) errors.push('candidate lines not pinned (start-end range required)');
  if (!isNonEmptyString(c.conclusion)) errors.push('candidate conclusion not pinned');
  return c;
}

function validateSearches(searches, candidate, asOf, errors) {
  if (!Array.isArray(searches) || searches.length === 0) {
    errors.push('no recorded audit search (query + sources + date required) — pencarian tidak tercatat, fail-closed unverified');
    return { recorded: 0, latestMs: null };
  }
  let recorded = 0;
  let latestMs = null;
  let mentionsScope = false;
  const scopeTokens = candidate
    ? [norm(candidate.function), norm(candidate.contract), norm(basename(candidate.file))]
      .filter((t) => t.length >= 3)
    : [];
  searches.forEach((s, i) => {
    const id = `search-${i + 1}`;
    if (!s || typeof s !== 'object') { errors.push(`${id}: search record must be an object`); return; }
    let ok = true;
    if (!isNonEmptyString(s.query)) { errors.push(`${id}: query not recorded`); ok = false; }
    if (!Array.isArray(s.sources) || s.sources.filter(isNonEmptyString).length === 0) {
      errors.push(`${id}: sources searched not recorded`); ok = false;
    }
    if (!isPinnedDate(s.searchedAt)) {
      errors.push(`${id}: searchedAt missing or not an ISO date`); ok = false;
    }
    if (!ok) return;
    recorded += 1;
    const ms = dateMs(s.searchedAt);
    if (latestMs == null || ms > latestMs) latestMs = ms;
    if (asOf && isPinnedDate(asOf) && ms > dateMs(asOf)) {
      errors.push(`${id}: searchedAt ${s.searchedAt} is after record asOf ${asOf}`);
    }
    if (scopeTokens.some((t) => norm(s.query).includes(t))) mentionsScope = true;
  });
  if (recorded > 0 && candidate && !mentionsScope) {
    errors.push('no recorded search query mentions the candidate contract/function/file — the search was not per contract/function/line');
  }
  return { recorded, latestMs };
}

function validateLedgerEntry(entry, index, errors) {
  const id = entry && isNonEmptyString(entry.id) ? entry.id : `ledger-${index + 1}`;
  if (!entry || typeof entry !== 'object') {
    errors.push(`${id}: ledger entry must be an object`);
    return null;
  }
  const e = {
    id,
    program: entry.program || null,
    auditor: entry.auditor || null,
    date: entry.date || null,
    contract: entry.contract || null,
    function: entry.function || null,
    file: entry.file || null,
    lines: parseLines(entry.lines),
    conclusion: entry.conclusion || null,
    relation: entry.relation || null,
    distinction: entry.distinction || null,
    source: entry.source || entry.url || null,
  };
  if (!isNonEmptyString(e.program)) errors.push(`${id}: ledger program not pinned`);
  if (!isNonEmptyString(e.auditor)) errors.push(`${id}: ledger auditor not pinned`);
  if (!isPinnedDate(e.date)) errors.push(`${id}: ledger date missing or not ISO (YYYY-MM[-DD])`);
  if (!isNonEmptyString(e.contract)) errors.push(`${id}: ledger contract not pinned`);
  if (!isNonEmptyString(e.function)) errors.push(`${id}: ledger function not pinned`);
  if (!isNonEmptyString(e.file)) errors.push(`${id}: ledger file not pinned`);
  if (!e.lines) errors.push(`${id}: ledger lines not pinned (start-end range required)`);
  if (!isNonEmptyString(e.conclusion)) errors.push(`${id}: ledger conclusion not pinned`);
  if (!isNonEmptyString(e.source)) errors.push(`${id}: ledger URL/source not pinned`);
  if (e.relation != null && !RELATIONS.includes(e.relation)) {
    errors.push(`${id}: unknown relation "${e.relation}" (expected ${RELATIONS.join(', ')})`);
  }
  return e;
}

// validateAuditDuplicateCheck(input) -> { program, source, asOf,
// ok, verdict, candidate, matches, searchesRecorded, errors,
// reasons }. ok only for covered-distinct / no-coverage-found.
function validateAuditDuplicateCheck(input) {
  if (!input || typeof input !== 'object') throw new Error('input must be an object');
  if (input.ledger != null && !Array.isArray(input.ledger)) {
    throw new Error('ledger must be an array');
  }
  if (input.searches != null && !Array.isArray(input.searches)) {
    throw new Error('searches must be an array');
  }
  const errors = [];
  const reasons = [];
  const candidate = validateCandidate(input.candidate, input.program || null, errors);
  const search = validateSearches(input.searches, candidate, input.asOf || null, errors);
  const ledger = (input.ledger || []).map((e, i) => validateLedgerEntry(e, i, errors))
    .filter(Boolean);

  const matches = [];
  let derived = 'no-coverage-found';
  if (candidate && candidate.lines) {
    for (const e of ledger) {
      if (!e.lines) continue;
      const programMatch = norm(e.program) === norm(candidate.program);
      const fileMatch = basename(e.file) === basename(candidate.file) && basename(e.file) !== '';
      const functionMatch = norm(e.function) === norm(candidate.function);
      const contractMatch = norm(e.contract) === norm(candidate.contract);
      const overlap = linesOverlap(e.lines, candidate.lines);
      const strong = programMatch && overlap && (fileMatch || (contractMatch && functionMatch));
      const coveredArea = programMatch && (fileMatch || functionMatch);
      if (!strong && !coveredArea) {
        // Same file/function/lines under a different program name
        // cannot be ruled out as the same code (fork/rename).
        if (overlap && fileMatch && functionMatch) {
          errors.push(`${e.id}: same file/function/lines under different program "${e.program}" — coverage cannot be ruled out`);
          matches.push({ id: e.id, auditor: e.auditor, relation: e.relation, overlap: true, programMatch: false });
        }
        continue;
      }
      matches.push({
        id: e.id, auditor: e.auditor, relation: e.relation, overlap, programMatch: true,
      });
      const where = `${e.auditor} ${e.date} ${e.contract}/${e.function} ${e.file}:${fmtLines(e.lines)}`;
      if (e.relation == null) {
        errors.push(`${e.id}: overlapping/covering ledger entry (${where}) has no pinned relation (same/opposite/distinct)`);
        continue;
      }
      if (strong && (e.relation === 'same' || e.relation === 'opposite')) {
        derived = 'duplicate';
        reasons.push(e.relation === 'same'
          ? `${e.id}: ${where} covers candidate lines ${fmtLines(candidate.lines)} with the same flaw ("${e.conclusion}") — duplicate of prior audit`
          : `${e.id}: ${where} covers candidate lines ${fmtLines(candidate.lines)} with the opposite conclusion ("${e.conclusion}") vs candidate ("${candidate.conclusion}") — same lines, opposite conclusion is covered, not distinct`);
      } else if (e.relation === 'distinct') {
        if (!isNonEmptyString(e.distinction)) {
          errors.push(`${e.id}: covered-distinct claimed for ${where} without a written distinction`);
        } else {
          if (derived !== 'duplicate') derived = 'covered-distinct';
          reasons.push(`${e.id}: ${where} covers the ${overlap ? 'candidate lines' : 'file/function'} but is pinned distinct — ${e.distinction}`);
        }
      } else if (!strong && (e.relation === 'same' || e.relation === 'opposite')) {
        // Same conclusion in the covered area but disjoint lines:
        // not a duplicate of these lines, and not distinct either
        // until the distinction is written.
        if (!isNonEmptyString(e.distinction)) {
          errors.push(`${e.id}: ${where} shares the ${e.relation} conclusion in the covered area on disjoint lines without a written distinction`);
        } else {
          if (derived !== 'duplicate') derived = 'covered-distinct';
          reasons.push(`${e.id}: ${where} is on disjoint lines with a pinned distinction — ${e.distinction}`);
        }
      }
    }
  }

  // A search older than a ledger entry could not have found it:
  // the recorded search is stale for that entry.
  if (search.latestMs != null) {
    for (const e of ledger) {
      if (isPinnedDate(e.date) && dateMs(e.date) > search.latestMs) {
        errors.push(`${e.id}: ledger entry dated ${e.date} is newer than the latest recorded search — search is stale, re-run it`);
      }
    }
  }

  if (derived === 'no-coverage-found' && errors.length === 0) {
    reasons.push(`no prior-audit coverage of ${candidate.contract}/${candidate.function} ${candidate.file}:${fmtLines(candidate.lines)} in ${ledger.length} ledger entr${ledger.length === 1 ? 'y' : 'ies'} across ${search.recorded} recorded search(es)`);
  }
  if (input.assertedVerdict != null) {
    if (!VERDICTS.includes(input.assertedVerdict)) {
      errors.push(`unknown assertedVerdict "${input.assertedVerdict}"`);
    } else if (errors.length === 0 && input.assertedVerdict !== derived) {
      errors.push(`assertedVerdict "${input.assertedVerdict}" disagrees with derived verdict "${derived}"`);
    }
  }

  const verdict = errors.length > 0 ? 'unverified' : derived;
  return {
    program: input.program || (candidate && candidate.program) || null,
    source: input.source || null,
    asOf: input.asOf || null,
    ok: errors.length === 0 && verdict !== 'duplicate',
    verdict,
    candidate,
    matches,
    searchesRecorded: search.recorded,
    errors,
    reasons,
  };
}

module.exports = {
  VERDICTS,
  RELATIONS,
  AUDIT_DUPLICATE_TEMPLATE,
  validateAuditDuplicateCheck,
};
