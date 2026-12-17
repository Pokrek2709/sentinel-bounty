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

const crypto = require('node:crypto');
const { validateWorkOrders } = require('./gap-work-order');

const CELL_STATUSES = Object.freeze([
  'tested-positive', 'tested-negative', 'unreachable', 'pending',
]);
const TESTED_STATUSES = Object.freeze(['tested-positive', 'tested-negative']);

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

// buildCoverageMatrix(input) -> anchored matrix. Structural
// nonsense throws; a well-formed but incomplete matrix returns
// complete:false with named gaps. Input:
// { target, anchor: {source, recordedAt}, assets, domains,
//   cells: [{asset, domain, status, evidence?, reason?, method?}] }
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
    recorded.set(key, {
      asset: asset.id, domain, status: cell.status, evidence, reason, method,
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
    // Honestly-empty needs the whole denominator accounted for
    // and no positive cell; unreachable cells stay visible.
    canClaimHonestlyEmpty: complete && counts['tested-positive'] === 0,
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
    matrix.canClaimHonestlyEmpty
      ? 'Honestly-empty claim allowed: whole denominator accounted for, no positive cell (unreachable cells stay on the record).'
      : 'Honestly-empty claim NOT allowed from this matrix.',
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
  buildCoverageMatrix,
  verifyCoverageAnchor,
  deriveCoverageWorkOrders,
  renderCoverageMarkdown,
};
