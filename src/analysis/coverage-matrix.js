'use strict';
// Coverage denominator ter-anchor (round 308):
// "penyebutnya dikunci dulu, baru persennya berarti."
//
// Idea adopted from ARTEX / Decepticon / ARTEX-Ultra as an idea
// only, reimplemented here from scratch (no AGPL code copied,
// none of those tools installed or run): coverage is measured
// against an anchored denominator — in-scope assets x problem
// domains — and a negative result is a recorded cell, not an
// absence. Rejected, not implemented: installing those tools,
// offensive C2/lateral-movement/privesc chains, Kali scanners,
// MITM browser-session capture, wireless/hardware attacks, paid
// LLM APIs. Local lab only (see docs/coverage-matrix-r308.md).
//
// Why: r286 forces every surface to be enumerated and r301 turns
// gaps into work orders, but neither fixes the denominator.
// "90% covered" over a denominator chosen after the fact is
// unfalsifiable: shrink the asset list, drop a domain, and the
// percentage rises without any testing. This module anchors the
// denominator first (source pin + recorded date + a hash of the
// sorted asset/domain ids, so later drift is detectable), then
// records every cell: tested-positive, tested-negative (the
// negative result is evidence, with a pin, exactly like a
// finding), unreachable-with-reason, pending, or missing.
// Missing/pending cells become r301-shaped work orders.
// Honestly-empty is claimable only when every denominator cell
// is tested or unreachable-with-reason and none is positive.
//
// Round 326 (unreachable-denominator mitigation): field rounds
// kept landing large unreachable remainders (Intmax r314 10/56,
// r317 12/56, Keeper r318 15/56, Maxy r315 16/32, Superstate
// r316 23/56) recorded only as a reason string. A reason is not
// mitigation. An unreachable cell now additionally requires a
// cause class and a recorded attempt at every public
// alternative source, in the fixed order below, before the cell
// may be declared unreachable at all; a clean claim is banned
// while any cell is unreachable; an honestly-empty claim must
// name the denominator and the unreachable count in the same
// sentence; and once unreachable cells reach half the
// denominator they are dominant and honestly-empty stops being
// an allowed headline (partial verdict only). See
// docs/unreachable-denominator-mitigation-r326.md.

const crypto = require('node:crypto');
const { validateWorkOrders } = require('./gap-work-order');

const CELL_STATUSES = Object.freeze([
  'tested-positive', 'tested-negative', 'unreachable', 'pending',
]);
const TESTED_STATUSES = Object.freeze(['tested-positive', 'tested-negative']);

// r326: public alternative sources that must be accounted for,
// in this order, before a cell may be declared unreachable.
// Order is strongest-evidence-first: deployed verified source
// beats docs, docs beat interface-only artifacts, and audit
// archives (someone else's past review) come last. A source
// that cannot apply to the cell is recorded not-applicable
// with a justification — it is never silently skipped.
const ALTERNATIVE_SOURCE_ORDER = Object.freeze([
  'explorer-verified-source',
  'official-docs',
  'public-idl-abi',
  'release-artifact',
  'package-registry',
  'audit-archive',
]);
const ALTERNATIVE_SOURCE_OUTCOMES = Object.freeze([
  'not-found', 'found-insufficient', 'blocked', 'not-applicable',
]);

// r326: why a cell is unreachable. The class decides the next
// mitigation step, so free text alone is not accepted.
const UNREACHABLE_CAUSES = Object.freeze([
  'source-not-public',
  'native-not-in-repo',
  'backend-service',
  'runtime-device',
  'external-library',
  'execution-risk-blocked',
]);
const UNREACHABLE_NEXT_STEP = Object.freeze({
  'source-not-public': 're-check explorer/registry publication and program scope each round; request source/IDL through the program channel',
  'native-not-in-repo': 'obtain the native artifact (store build, release binary, vendor repo) or a device with the native module installed',
  'backend-service': 'needs the program rules, an own account, and an explicit user risk decision before any live API work',
  'runtime-device': 'needs a real device/browser runtime confirmation round under the user word',
  'external-library': 'pin and review the exact library version, or record the trust assumption explicitly',
  'execution-risk-blocked': 'obtain the bytes through a public alternative source above, or an explicit user word to proceed despite the block',
});

// r326 reporting thresholds over unreachable / denominator:
//   > 25%  elevated — escalation: coverage-limited label plus a
//          named remainder/mitigation note is mandatory;
//   >= 50% dominant — honestly-empty is no longer an allowed
//          headline; the verdict is partial, full stop.
const UNREACHABLE_ELEVATED_RATIO = 0.25;
const UNREACHABLE_DOMINANT_RATIO = 0.5;

// Stated domain priority for gap work orders (not learned):
// classes that produced findings in past rounds rank high.
const DOMAIN_PRIORITY = Object.freeze({
  'access-control': 'high', accounting: 'high', oracle: 'high',
  reentrancy: 'high', 'auth-session': 'high', 'input-validation': 'medium',
  crypto: 'medium', 'config-governance': 'medium', logic: 'medium',
  dos: 'low', 'info-disclosure': 'low',
});

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function fail(message) {
  throw new Error(`coverage-matrix: ${message}`);
}
function slug(text) {
  return String(text || 'target').toLowerCase()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'target';
}

function anchorHash(assetIds, domainIds) {
  const canonical = JSON.stringify({
    assets: [...assetIds].sort(), domains: [...domainIds].sort(),
  });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function normalizeAssets(raw) {
  if (!Array.isArray(raw) || raw.length === 0) {
    fail('assets must be a non-empty array (denominator kosong tidak berarti)');
  }
  const seen = new Set();
  return raw.map((entry, i) => {
    if (!isObj(entry) || !nonEmptyString(entry.id)) {
      fail(`assets[${i}] needs a non-empty id`);
    }
    const id = entry.id.trim();
    if (seen.has(id)) fail(`duplicate asset "${id}" — one row per asset`);
    seen.add(id);
    const inScope = entry.inScope !== false;
    if (!inScope && !nonEmptyString(entry.exclusionReason)) {
      fail(`asset "${id}" excluded without an exclusionReason — `
        + 'shrinking the denominator needs a stated reason');
    }
    return {
      id,
      surface: nonEmptyString(entry.surface) ? entry.surface.trim() : null,
      inScope,
      exclusionReason: inScope ? null : entry.exclusionReason.trim(),
    };
  });
}

function normalizeDomains(raw) {
  if (!Array.isArray(raw) || raw.length === 0) {
    fail('domains must be a non-empty array of problem domains');
  }
  const seen = new Set();
  return raw.map((entry, i) => {
    const id = isObj(entry) ? entry.id : entry;
    if (!nonEmptyString(id)) fail(`domains[${i}] needs a non-empty id`);
    const clean = id.trim().toLowerCase();
    if (seen.has(clean)) fail(`duplicate domain "${clean}"`);
    seen.add(clean);
    return { id: clean };
  });
}

// r326: validate the alternative-source attempt record of one
// unreachable cell. Every source in ALTERNATIVE_SOURCE_ORDER
// must appear exactly once, in order, with an outcome, an
// evidence pin (what was checked, where, what came back), and
// the date it was attempted. Anything less and the cell is not
// unreachable yet — it is pending mitigation.
function normalizeAlternativeSourceAttempts(raw, key) {
  if (!Array.isArray(raw) || raw.length === 0) {
    fail(`cell ${key} is unreachable without alternativeSourceAttempts — `
      + 'record the attempt at every public alternative source '
      + `(${ALTERNATIVE_SOURCE_ORDER.join(' -> ')}) before declaring `
      + 'a cell unreachable; until then it is pending, not unreachable');
  }
  if (raw.length !== ALTERNATIVE_SOURCE_ORDER.length) {
    fail(`cell ${key} alternativeSourceAttempts must account for all `
      + `${ALTERNATIVE_SOURCE_ORDER.length} sources in order `
      + `(${ALTERNATIVE_SOURCE_ORDER.join(' -> ')}), got ${raw.length} — `
      + 'a source that cannot apply is recorded not-applicable with a '
      + 'justification, never skipped');
  }
  return raw.map((attempt, i) => {
    const expected = ALTERNATIVE_SOURCE_ORDER[i];
    if (!isObj(attempt) || attempt.source !== expected) {
      fail(`cell ${key} alternativeSourceAttempts[${i}] must be `
        + `"${expected}" (fixed mitigation order), got `
        + `"${isObj(attempt) ? attempt.source : attempt}"`);
    }
    if (!ALTERNATIVE_SOURCE_OUTCOMES.includes(attempt.outcome)) {
      fail(`cell ${key} attempt "${expected}" outcome must be `
        + `${ALTERNATIVE_SOURCE_OUTCOMES.join('|')}, got "${attempt.outcome}"`);
    }
    if (!nonEmptyString(attempt.evidence)) {
      fail(`cell ${key} attempt "${expected}" without an evidence pin — `
        + 'what was checked and what came back is the record');
    }
    if (!nonEmptyString(attempt.attemptedAt)
        || Number.isNaN(Date.parse(attempt.attemptedAt))) {
      fail(`cell ${key} attempt "${expected}" attemptedAt must be an ISO date`);
    }
    return {
      source: expected,
      outcome: attempt.outcome,
      evidence: attempt.evidence.trim(),
      attemptedAt: attempt.attemptedAt,
    };
  });
}

// buildCoverageMatrix(input) -> anchored matrix. Structural
// nonsense throws; a well-formed but incomplete matrix returns
// complete:false with named gaps. Input:
// { target, anchor: {source, recordedAt}, assets, domains,
//   cells: [{asset, domain, status, evidence?, reason?, method?,
//            unreachableCause?, alternativeSourceAttempts?}] }
function buildCoverageMatrix(input) {
  if (!isObj(input)) fail('input must be an object');
  if (!nonEmptyString(input.target)) fail('target is required');
  const anchor = isObj(input.anchor) ? input.anchor : {};
  if (!nonEmptyString(anchor.source)) {
    fail('anchor.source is required — the denominator must be pinned '
      + 'to where the scope was read (doc/URL/program page)');
  }
  if (!nonEmptyString(anchor.recordedAt)
      || Number.isNaN(Date.parse(anchor.recordedAt))) {
    fail('anchor.recordedAt must be an ISO date — when the denominator was read');
  }
  const assets = normalizeAssets(input.assets);
  const domains = normalizeDomains(input.domains);
  const inScopeAssets = assets.filter((a) => a.inScope);
  if (inScopeAssets.length === 0) {
    fail('no in-scope assets — denominator 0, coverage is undefined, not 100%');
  }
  const assetById = new Map(assets.map((a) => [a.id, a]));
  const domainIds = new Set(domains.map((d) => d.id));

  const recorded = new Map();
  const cellsIn = input.cells === undefined ? [] : input.cells;
  if (!Array.isArray(cellsIn)) fail('cells must be an array');
  for (const [i, cell] of cellsIn.entries()) {
    if (!isObj(cell) || !nonEmptyString(cell.asset)
        || !nonEmptyString(cell.domain)) {
      fail(`cells[${i}] needs asset and domain`);
    }
    const asset = assetById.get(cell.asset.trim());
    if (!asset) fail(`cells[${i}] asset "${cell.asset}" is not in the anchored asset list`);
    const domain = cell.domain.trim().toLowerCase();
    if (!domainIds.has(domain)) {
      fail(`cells[${i}] domain "${cell.domain}" is not in the anchored domain list`);
    }
    if (!asset.inScope) {
      fail(`cells[${i}] asset "${asset.id}" is excluded from the denominator — `
        + 'testing it does not raise coverage; re-anchor if scope changed');
    }
    if (!CELL_STATUSES.includes(cell.status)) {
      fail(`cells[${i}] status must be ${CELL_STATUSES.join('|')}, got "${cell.status}"`);
    }
    const key = `${asset.id}|${domain}`;
    if (recorded.has(key)) fail(`duplicate cell ${key} — merge the record`);
    const evidence = nonEmptyString(cell.evidence) ? cell.evidence.trim() : null;
    const reason = nonEmptyString(cell.reason) ? cell.reason.trim() : null;
    const method = nonEmptyString(cell.method) ? cell.method.trim() : null;
    if (TESTED_STATUSES.includes(cell.status) && !evidence) {
      fail(`cell ${key} is ${cell.status} without an evidence pin — `
        + 'a negative result is recorded evidence, not an absence');
    }
    if (TESTED_STATUSES.includes(cell.status) && !method) {
      fail(`cell ${key} is ${cell.status} without a method — `
        + 'how it was tested is part of the record');
    }
    if (cell.status === 'unreachable' && !reason) {
      fail(`cell ${key} is unreachable without a reason`);
    }
    // r326: unreachable needs a cause class + the full ordered
    // alternative-source attempt record; other statuses must
    // not carry them (a tested cell with an unreachable cause
    // is a record contradiction, fail closed).
    let unreachableCause = null;
    let alternativeSourceAttempts = null;
    if (cell.status === 'unreachable') {
      if (!UNREACHABLE_CAUSES.includes(cell.unreachableCause)) {
        fail(`cell ${key} is unreachable without a valid unreachableCause `
          + `(${UNREACHABLE_CAUSES.join('|')}), got "${cell.unreachableCause}"`);
      }
      unreachableCause = cell.unreachableCause;
      alternativeSourceAttempts = normalizeAlternativeSourceAttempts(
        cell.alternativeSourceAttempts, key);
    } else if (cell.unreachableCause !== undefined
        || cell.alternativeSourceAttempts !== undefined) {
      fail(`cell ${key} is ${cell.status} but carries unreachableCause/`
        + 'alternativeSourceAttempts — only unreachable cells carry them');
    }
    recorded.set(key, {
      asset: asset.id, domain, status: cell.status, evidence, reason, method,
      unreachableCause, alternativeSourceAttempts,
    });
  }

  const cells = [];
  const gaps = [];
  const counts = {
    'tested-positive': 0, 'tested-negative': 0,
    unreachable: 0, pending: 0, missing: 0,
  };
  for (const asset of inScopeAssets) {
    for (const domain of domains) {
      const cell = recorded.get(`${asset.id}|${domain.id}`) || {
        asset: asset.id, domain: domain.id, status: 'missing',
        evidence: null, reason: null, method: null,
        unreachableCause: null, alternativeSourceAttempts: null,
      };
      counts[cell.status] += 1;
      cells.push(cell);
      if (cell.status === 'missing' || cell.status === 'pending') {
        gaps.push({
          asset: asset.id, domain: domain.id, status: cell.status,
          reason: cell.reason,
        });
      }
    }
  }

  const denominator = inScopeAssets.length * domains.length;
  const tested = counts['tested-positive'] + counts['tested-negative'];
  const complete = gaps.length === 0;
  // r326 unreachable accounting: ratio, cause breakdown, level.
  const unreachableRatio = denominator === 0
    ? 0 : counts.unreachable / denominator;
  const unreachableByCause = {};
  for (const cell of cells) {
    if (cell.status === 'unreachable') {
      unreachableByCause[cell.unreachableCause] =
        (unreachableByCause[cell.unreachableCause] || 0) + 1;
    }
  }
  const unreachableLevel = counts.unreachable === 0 ? 'none'
    : unreachableRatio >= UNREACHABLE_DOMINANT_RATIO ? 'dominant'
      : unreachableRatio > UNREACHABLE_ELEVATED_RATIO ? 'elevated'
        : 'noted';
  return {
    target: input.target.trim(),
    anchor: {
      source: anchor.source.trim(),
      recordedAt: anchor.recordedAt,
      hash: anchorHash(inScopeAssets.map((a) => a.id), domains.map((d) => d.id)),
    },
    assets,
    domains,
    cells,
    denominator,
    excludedAssets: assets.filter((a) => !a.inScope).map((a) => a.id),
    counts,
    tested,
    coverageRatio: denominator === 0 ? 0 : tested / denominator,
    accountedRatio: denominator === 0
      ? 0 : (tested + counts.unreachable) / denominator,
    gaps,
    complete,
    unreachableRatio,
    unreachableByCause,
    unreachableLevel,
    // Escalation (coverage-limited label + named remainder and
    // mitigation note) is mandatory once unreachable is elevated.
    escalationRequired: unreachableLevel === 'elevated'
      || unreachableLevel === 'dominant',
    // A clean claim needs every cell actually tested: complete,
    // no positive, and zero unreachable. Any unreachable cell
    // bans clean/bersih language outright (r326).
    canClaimClean: complete && counts['tested-positive'] === 0
      && counts.unreachable === 0,
    // Honestly-empty needs the whole denominator accounted for
    // and no positive cell; unreachable cells stay visible.
    // r326: at dominant unreachable (>= half the denominator)
    // honestly-empty stops being an allowed headline — the
    // honest verdict is partial, however well accounted.
    canClaimHonestlyEmpty: complete && counts['tested-positive'] === 0
      && unreachableLevel !== 'dominant',
  };
}

// Detect denominator drift: recompute the anchor hash from a
// later asset/domain list and compare with the anchored one.
function verifyCoverageAnchor(matrix, assets, domains) {
  if (!isObj(matrix) || !isObj(matrix.anchor)) {
    fail('matrix with an anchor is required');
  }
  const laterAssets = normalizeAssets(assets).filter((a) => a.inScope);
  const laterDomains = normalizeDomains(domains);
  const hash = anchorHash(
    laterAssets.map((a) => a.id), laterDomains.map((d) => d.id));
  return {
    ok: hash === matrix.anchor.hash,
    anchoredHash: matrix.anchor.hash,
    currentHash: hash,
    note: hash === matrix.anchor.hash
      ? 'denominator unchanged since anchor'
      : 'denominator drifted since anchor — re-anchor explicitly, '
        + 'do not compare coverage across different denominators',
  };
}

// Missing/pending cells become r301-shaped work orders.
function deriveCoverageWorkOrders(matrix) {
  if (!isObj(matrix) || !Array.isArray(matrix.gaps)) {
    fail('a built coverage matrix is required');
  }
  const workOrders = matrix.gaps.map((gap) => ({
    id: `WO-${slug(matrix.target)}-${slug(gap.asset)}-${slug(gap.domain)}`,
    target: matrix.target,
    surface: gap.domain,
    gap: gap.status,
    reason: gap.reason
      || `${gap.asset} x ${gap.domain} ${gap.status === 'missing'
        ? 'not recorded in the coverage matrix'
        : 'pending in the coverage matrix'}`,
    priority: DOMAIN_PRIORITY[gap.domain] || 'medium',
    status: 'open',
    source: 'coverage-matrix-r308',
  }));
  const validation = validateWorkOrders(workOrders);
  if (!validation.ok) {
    fail(`derived work orders invalid: ${validation.errors.join('; ')}`);
  }
  return workOrders;
}

// r326: unreachable cells become mitigation work orders, one
// per cell, carrying the cause class and its next step. Parked
// while the remainder is merely noted; open once escalation is
// required (elevated/dominant), so a dominant remainder cannot
// sit as a quiet footnote.
function deriveUnreachableMitigationWorkOrders(matrix) {
  if (!isObj(matrix) || !Array.isArray(matrix.cells)) {
    fail('a built coverage matrix is required');
  }
  const workOrders = matrix.cells
    .filter((cell) => cell.status === 'unreachable')
    .map((cell) => ({
      id: `WO-${slug(matrix.target)}-${slug(cell.asset)}-`
        + `${slug(cell.domain)}-unreachable`,
      target: matrix.target,
      surface: cell.domain,
      gap: 'unreachable',
      reason: `${cell.asset} x ${cell.domain} unreachable `
        + `(${cell.unreachableCause}): ${cell.reason} — all `
        + `${ALTERNATIVE_SOURCE_ORDER.length} alternative sources accounted `
        + `(${cell.alternativeSourceAttempts.map((a) => `${a.source}:${a.outcome}`).join(', ')}); `
        + `next step: ${UNREACHABLE_NEXT_STEP[cell.unreachableCause]}`,
      priority: DOMAIN_PRIORITY[cell.domain] || 'medium',
      status: matrix.escalationRequired ? 'open' : 'parked',
      source: 'unreachable-mitigation-r326',
    }));
  const validation = validateWorkOrders(workOrders);
  if (!validation.ok) {
    fail(`derived mitigation work orders invalid: ${validation.errors.join('; ')}`);
  }
  return workOrders;
}

const HONESTLY_EMPTY_RE = /honestly[-\s]empty|kosong\s+jujur/i;
// Clean-claim terms (EN + ID). Terms that are themselves a
// negation ("no findings", "tidak ada temuan") are claims, not
// negations of a claim, so the negation-window check below
// applies only to the bare adjectives.
const CLEAN_CLAIM_RES = [
  { re: /\bclean\b/gi, negatable: true },
  { re: /\bbersih\b/gi, negatable: true },
  { re: /\bfully safe\b/gi, negatable: true },
  { re: /\baman sepenuhnya\b/gi, negatable: true },
  { re: /\bno (findings|vulnerabilities|issues)\b/gi, negatable: false },
  { re: /\btidak ada (temuan|kerentanan)\b/gi, negatable: false },
  { re: /\bbebas kerentanan\b/gi, negatable: false },
];
const NEGATION_BEFORE_RE = /\b(not|n't|never|bukan|tidak|belum)\b[^.;:]*$/i;
const REMAINDER_NOTE_RE = /coverage-limited|partial|parsial|remainder|sisa|unexamined|belum terperiksa|eskalasi|escalat/i;

function sentenceNumbers(sentence) {
  return [...sentence.matchAll(/\d+/g)].map((m) => Number(m[0]));
}

// validateCoverageClaim(matrix, claim) -> { ok, errors } (r326
// reporting rules, mechanical):
// - an honestly-empty claim needs a built matrix (a claim
//   without an anchored denominator is rejected outright), the
//   matrix must allow it, and the sentence carrying the claim
//   must name the denominator and the unreachable count in
//   that same sentence — numbers elsewhere do not count;
// - a clean/bersih claim is rejected while any cell is
//   unreachable (and while incomplete or positive); negated
//   forms ("not proof ... clean", "bukan bukti bersih") are
//   the required honesty, not claims;
// - elevated/dominant unreachable additionally requires a
//   remainder/escalation note in the claim text.
// This is a lexical gate over the claim sentence, not proof
// the underlying attempts happened — the attempt records are.
function validateCoverageClaim(matrix, claim) {
  const errors = [];
  if (!isObj(matrix) || !Number.isInteger(matrix.denominator)
      || !isObj(matrix.counts)) {
    return {
      ok: false,
      errors: ['claim without an anchored denominator — build the coverage '
        + 'matrix first; an honestly-empty/clean claim with no denominator '
        + 'is rejected'],
    };
  }
  if (!nonEmptyString(claim)) {
    return { ok: false, errors: ['claim text is required'] };
  }
  const unreachable = matrix.counts.unreachable || 0;
  const sentences = claim.split(/(?<=[.!?])\s+|\n+/).filter((s) => s.trim());
  // Negated forms ("honestly-empty NOT allowed", "not
  // honestly-empty") state the gate, they do not claim it.
  const emptySentences = sentences.filter((s) => HONESTLY_EMPTY_RE.test(s)
    && !/honestly[-\s]empty[^.!?]*\bnot allowed\b/i.test(s)
    && !/\bnot\s+honestly[-\s]empty\b/i.test(s)
    && !/\bbukan\s+kosong\s+jujur\b/i.test(s));
  if (emptySentences.length > 0) {
    if (!matrix.canClaimHonestlyEmpty) {
      errors.push('honestly-empty claimed but the matrix does not allow it '
        + `(complete=${matrix.complete}, positive=${matrix.counts['tested-positive']}, `
        + `unreachable ${unreachable}/${matrix.denominator} `
        + `level=${matrix.unreachableLevel}) — dominant unreachable means a `
        + 'partial verdict, not honestly-empty');
    }
    for (const sentence of emptySentences) {
      const numbers = sentenceNumbers(sentence);
      if (!numbers.includes(matrix.denominator)
          || !numbers.includes(unreachable)) {
        errors.push('honestly-empty sentence must name the denominator and '
          + `the unreachable count in the same sentence (denominator `
          + `${matrix.denominator}, unreachable ${unreachable}); got: `
          + `"${sentence.trim()}"`);
      }
    }
    if (matrix.escalationRequired && !REMAINDER_NOTE_RE.test(claim)) {
      errors.push(`unreachable is ${matrix.unreachableLevel} `
        + `(${unreachable}/${matrix.denominator}) — escalation requires a `
        + 'coverage-limited/remainder note naming what stays unexamined');
    }
  }
  for (const { re, negatable } of CLEAN_CLAIM_RES) {
    for (const match of claim.matchAll(re)) {
      if (negatable) {
        const before = claim.slice(Math.max(0, match.index - 60), match.index);
        if (NEGATION_BEFORE_RE.test(before)) continue;
      }
      if (!matrix.canClaimClean) {
        errors.push(`clean claim "${match[0]}" rejected: unreachable `
          + `${unreachable}/${matrix.denominator}, complete=${matrix.complete}, `
          + `positive=${matrix.counts['tested-positive']} — clean/bersih `
          + 'language is banned while any cell is unreachable');
      }
    }
  }
  return { ok: errors.length === 0, errors };
}

function renderCoverageMarkdown(matrix) {
  const pct = (r) => `${(r * 100).toFixed(1)}%`;
  const lines = [
    `## Coverage matrix — ${matrix.target}`,
    '',
    `Anchor: ${matrix.anchor.source} (recorded ${matrix.anchor.recordedAt}, `
      + `hash ${matrix.anchor.hash.slice(0, 12)}…). `
      + `Denominator: ${matrix.denominator} cells `
      + `(${matrix.assets.filter((a) => a.inScope).length} in-scope assets x `
      + `${matrix.domains.length} domains). `
      + `Tested ${matrix.tested}/${matrix.denominator} (${pct(matrix.coverageRatio)}), `
      + `tested-negative ${matrix.counts['tested-negative']}, `
      + `tested-positive ${matrix.counts['tested-positive']}, `
      + `unreachable ${matrix.counts.unreachable}, `
      + `pending ${matrix.counts.pending}, missing ${matrix.counts.missing}.`,
    '',
    // r326: the rendered verdict sentence itself obeys the
    // reporting rule — denominator and unreachable count in
    // the same sentence, remainder note when escalated, and
    // no clean language while unreachable > 0.
    `Unreachable ${matrix.counts.unreachable}/${matrix.denominator} `
      + `(${pct(matrix.unreachableRatio)}, level ${matrix.unreachableLevel}`
      + `${Object.keys(matrix.unreachableByCause).length > 0
        ? `; by cause ${Object.entries(matrix.unreachableByCause)
          .map(([cause, n]) => `${cause} ${n}`).join(', ')}` : ''}).`,
    '',
    matrix.canClaimHonestlyEmpty
      ? `Honestly empty over denominator ${matrix.denominator} cells `
        + `(tested-negative ${matrix.counts['tested-negative']}, `
        + `unreachable ${matrix.counts.unreachable}, `
        + `positive ${matrix.counts['tested-positive']})`
        + `${matrix.escalationRequired
          ? ' — coverage-limited: the unreachable remainder stays '
            + 'unexamined and is named per cell below'
          : ''}; not proof of clean code while unreachable cells remain.`
      : `Honestly-empty claim NOT allowed from this matrix `
        + `(denominator ${matrix.denominator} cells, `
        + `unreachable ${matrix.counts.unreachable}, `
        + `positive ${matrix.counts['tested-positive']}, `
        + `complete ${matrix.complete}) — partial verdict only.`,
    '',
    `| asset | ${matrix.domains.map((d) => d.id).join(' | ')} |`,
    `|---|${matrix.domains.map(() => '---').join('|')}|`,
  ];
  const byKey = new Map(matrix.cells.map((c) => [`${c.asset}|${c.domain}`, c]));
  for (const asset of matrix.assets.filter((a) => a.inScope)) {
    const row = matrix.domains.map((d) => byKey.get(`${asset.id}|${d.id}`).status);
    lines.push(`| ${asset.id} | ${row.join(' | ')} |`);
  }
  if (matrix.excludedAssets.length > 0) {
    lines.push('', `Excluded from denominator (with stated reasons): ${matrix.excludedAssets.join(', ')}`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  CELL_STATUSES,
  DOMAIN_PRIORITY,
  ALTERNATIVE_SOURCE_ORDER,
  ALTERNATIVE_SOURCE_OUTCOMES,
  UNREACHABLE_CAUSES,
  UNREACHABLE_NEXT_STEP,
  UNREACHABLE_ELEVATED_RATIO,
  UNREACHABLE_DOMINANT_RATIO,
  buildCoverageMatrix,
  verifyCoverageAnchor,
  deriveCoverageWorkOrders,
  deriveUnreachableMitigationWorkOrders,
  validateCoverageClaim,
  renderCoverageMarkdown,
};
