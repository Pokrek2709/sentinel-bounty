'use strict';
// Recon template for vague-scope programs (round 259).
//
// OFFLINE by construction: no network, no subprocess, no fs. The
// caller supplies a pinned recon record (transcribed from a round
// doc / recorded fixture) and gets a structured verdict back.
//
// Why: some programs publish no official contract/program list
// (PROM r252: generic "smart contracts, bridge, consensus, proof"
// scope, every address pinned from explorer/RPC evidence) or no
// source/API docs at all (Ticko r248: black-box testnet only).
// For those, the audit surface itself is a reconstruction, and an
// unpinned reconstruction is how a round audits the wrong
// contract, claims scope the wording does not grant, or starts
// before a prerequisite (access code, second identity) exists.
// This template forces the reconstruction to be written down
// with its evidence before any audit round is authorised.
//
// Checklist (every item mandatory, fail-closed):
//   1. scope wording verbatim + source + date read/published;
//      whether official addresses are published, and if not, a
//      pinned absence search (sources + date), r255 style —
//      "no official list" is a claim and needs pins too
//   2. access surfaces: explorer, RPC, docs — each pinned with a
//      value or explicitly unpublished/unknown with a reason;
//      at least one usable surface (explorer/RPC/testnet/docs)
//   3. pinned contracts/programs/surfaces, each with identifier,
//      chain/environment, pin origin (official/explorer/RPC
//      read/registry/docs/derived) and the evidence for the pin
//   4. bridge, governance, admin — each addressed as pinned,
//      unverified, or not-applicable, always with detail
//   5. value locked / at risk: amount + unit + where + source +
//      observed-at, or an explicit none/unknown with a reason
//   6. source-verified status per pin (verified / unverified /
//      unpublished / not-applicable) plus the audit method;
//      a source-audit method with no verified source is capped
//   7. what is NOT verified, each item classified blocking or
//      not; an empty list needs a pinned none-search
//   8. stop conditions, non-empty
//   9. prerequisite gates (access, identities, user steps):
//      met / pending / blocked
//  10. asserted verdict, checked against the derived one
//
// Verdicts (derived, never merely asserted):
//   siap-audit    complete record, no pending/blocked gate, no
//                 blocking unverified item, value addressed,
//                 method matches the verified-source reality
//   recon-lanjut  complete record, but a gate is pending, a
//                 blocking item is unverified, the value at
//                 risk is unknown, or the method outruns the
//                 verified source — recon continues, audit not
//                 yet authorised by this record
//   parkir        a gate is blocked, OR the record itself is
//                 structurally incomplete / internally
//                 inconsistent (fail-closed: an unpinned recon
//                 authorises nothing, not even more recon on
//                 the strength of this record)
// `ok` means the record is completely pinned and the asserted
// verdict equals the derived one. ok + parkir is an honest
// terminal record; ok + siap-audit authorises one bounded audit
// round, never a submit (r237/r255/r256 gates still apply at
// draft time).
//
// Input shape: see tests/fixtures/recon-cases-r259.json.

const { evaluateGovernance } = require('./governance-enumeration');
const { evaluateSurfaceCompleteness } = require('../analysis/surface-completeness');

const VERDICTS = Object.freeze(['siap-audit', 'recon-lanjut', 'parkir']);
const METHODS = new Set(['source-audit', 'config-recon', 'black-box', 'mixed']);
const SOURCE_STATES = new Set(['verified', 'unverified', 'unpublished', 'not-applicable']);
const SECTION_STATES = new Set(['pinned', 'unverified', 'not-applicable']);
const SURFACE_STATES = new Set(['pinned', 'unpublished', 'unknown']);
const GATE_STATES = new Set(['met', 'pending', 'blocked']);
const ISO_DATE = /^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?$/;

const RECON_TEMPLATE = [
  '## Recon scope kabur (r259)',
  '',
  '- Program: <nama> (asOf: <YYYY-MM-DD>, sumber catatan: <doc ronde>)',
  '- Scope verbatim: "<kutipan persis wording scope resmi>"',
  '- Sumber scope: <URL/dokumen resmi> — tanggal dibaca/diterbitkan: <YYYY-MM-DD>',
  '- Alamat resmi diterbitkan: ya | tidak',
  '  Bila tidak: catatan pencarian ketiadaan — sumber dicari + tanggal.',
  '- Permukaan akses: explorer <nilai|unpublished|unknown + alasan>;',
  '  RPC <...>; docs <...>',
  '- Pin kontrak/program/permukaan (satu baris per pin):',
  '  <nama> | <chain/environment> | <alamat/identifier> |',
  '  asal pin: official|explorer|rpc-read|registry|docs|derived |',
  '  bukti: <slot/call/halaman yang membuktikan> |',
  '  source: verified|unverified|unpublished|not-applicable',
  '- Bridge: pinned|unverified|not-applicable — <detail/alasan>',
  '- Governance: pinned|unverified|not-applicable — <detail/alasan>',
  '- Admin: pinned|unverified|not-applicable — <detail/alasan>',
  '- Nilai terkunci/berisiko: <angka> <satuan> di <tempat>',
  '  (sumber + waktu baca) | none/unknown + alasan',
  '- Metode audit: source-audit|config-recon|black-box|mixed',
  '- Tidak terverifikasi: <item> (blocking: ya|tidak) per baris;',
  '  daftar kosong wajib catatan pencarian ketiadaan.',
  '- Stop condition: <satu per baris, tidak boleh kosong>',
  '- Gate prasyarat: <item> — met|pending|blocked',
  '- Ledger pola tim (r287) dibaca sebelum recon:',
  '  node scripts/team-pattern-ledger.cjs --program <program>',
  '  [--class <kelas>] --format markdown — tempel briefing-nya,',
  '  periksa check line berurutan bobot prioritas; hasil kosong',
  '  berarti belum ada pola tercatat, bukan tim ini bersih.',
  '  Pola baru dari ronde ini ditulis balik (--add, dedupe;',
  '  conflict dinyatakan, tidak ditulis diam-diam).',
  '- Checklist permukaan wajib (r286), satu baris per permukaan',
  '  termasuk yang tidak disebut wording scope: contracts,',
  '  frontend, api, sdk, relayer, keeper, deploy-scripts, docs',
  '  (+ permukaan lain yang ditemukan) — tiap baris',
  '  assessed|unreachable|pending + bukti/alasan. Permukaan',
  '  tanpa baris meng-cap siap-audit (validateReconWithSurfaces);',
  '  di akhir audit, pending memblokir verdict audit tuntas /',
  '  honestly empty (surface-completeness fase verdict).',
  '- Verdict: siap-audit | recon-lanjut | parkir',
  '',
  'Verdict diturunkan validator, bukan dinyatakan: gate pending /',
  'item blocking belum terverifikasi / nilai unknown / metode',
  'source-audit tanpa source verified => recon-lanjut; gate',
  'blocked atau catatan tidak lengkap => parkir (fail-closed).',
  '',
].join('\n');

function isPinnedDate(v) {
  return typeof v === 'string' && ISO_DATE.test(v.trim())
    && !Number.isNaN(Date.parse(v.trim()));
}
function isNonEmptyString(v) { return typeof v === 'string' && v.trim().length > 0; }
function hasSearchRecord(search) {
  return !!search && Array.isArray(search.sources)
    && search.sources.filter(isNonEmptyString).length > 0
    && isPinnedDate(search.searchedAt);
}

// validateReconScope(input) -> { program, source, asOf, ok,
//   verdict, assertedVerdict, errors, reasons, caps }
// `caps` lists why a complete record is not siap-audit.
function validateReconScope(input) {
  if (!input || typeof input !== 'object') throw new Error('input must be an object');
  const errors = [];
  const reasons = [];
  const caps = []; // { verdict: 'recon-lanjut'|'parkir', why }

  if (!isNonEmptyString(input.program)) errors.push('program not pinned');
  if (!isPinnedDate(input.asOf)) errors.push('asOf missing or not an ISO date');
  if (!isNonEmptyString(input.source)) errors.push('source (round doc / record origin) not pinned');
  if (input.assertedVerdict != null && !VERDICTS.includes(input.assertedVerdict)) {
    errors.push(`unknown assertedVerdict "${input.assertedVerdict}"`);
  }
  if (!METHODS.has(input.method)) {
    errors.push(`method missing or unknown "${input.method}" (source-audit|config-recon|black-box|mixed)`);
  }

  // 1. Scope wording verbatim + source + date; official-address
  //    absence must be searched, not assumed (r255 pattern).
  const scope = input.scope || {};
  if (!isNonEmptyString(scope.wording) || scope.wording.trim().length < 10) {
    errors.push('scope wording not pinned verbatim (scope tanpa kutipan tidak lolos)');
  }
  if (!isNonEmptyString(scope.source)) errors.push('scope source not pinned');
  if (!isPinnedDate(scope.date)) errors.push('scope date missing or not an ISO date');
  if (typeof scope.officialAddressesPublished !== 'boolean') {
    errors.push('scope.officialAddressesPublished must be true or false, not assumed');
  } else if (!scope.officialAddressesPublished && !hasSearchRecord(scope.noOfficialListSearch)) {
    errors.push('no official address list asserted without a search record (sources + date) — ketiadaan daftar resmi harus dicari, bukan diasumsikan');
  }

  // 2. Access surfaces: explorer / RPC / docs each addressed.
  const surfaces = input.surfaces || {};
  let usableSurfaces = 0;
  for (const key of ['explorer', 'rpc', 'docs']) {
    const s = surfaces[key];
    if (!s || !SURFACE_STATES.has(s.status)) {
      errors.push(`surfaces.${key} missing or status not pinned|unpublished|unknown`);
      continue;
    }
    if (s.status === 'pinned') {
      if (!isNonEmptyString(s.value)) errors.push(`surfaces.${key} pinned without a value`);
      else usableSurfaces += 1;
    } else if (!isNonEmptyString(s.reason)) {
      errors.push(`surfaces.${key} ${s.status} without a reason`);
    }
  }
  if (usableSurfaces === 0) {
    errors.push('no usable access surface pinned (explorer/RPC/docs all unpublished or unknown)');
  }

  // 3 + 6. Pins with origin + evidence + source state.
  const pins = Array.isArray(input.pins) ? input.pins : null;
  if (!pins || pins.length === 0) {
    errors.push('pins must be a non-empty array (permukaan tanpa pin tidak diaudit)');
  }
  let verifiedPins = 0;
  let officialPins = 0;
  (pins || []).forEach((pin, i) => {
    const id = pin && isNonEmptyString(pin.id) ? pin.id : `pin-${i + 1}`;
    if (!pin || typeof pin !== 'object') { errors.push(`${id}: pin must be an object`); return; }
    if (!isNonEmptyString(pin.name)) errors.push(`${id}: name not pinned`);
    if (!isNonEmptyString(pin.environment)) errors.push(`${id}: chain/environment not pinned`);
    if (!isNonEmptyString(pin.identifier)) errors.push(`${id}: address/identifier not pinned`);
    if (!isNonEmptyString(pin.pinOrigin)) {
      errors.push(`${id}: pin origin not pinned (asal pin wajib: official/explorer/rpc-read/registry/docs/derived)`);
    }
    if (!isNonEmptyString(pin.evidence)) errors.push(`${id}: pin evidence not pinned`);
    if (!SOURCE_STATES.has(pin.sourceVerified)) {
      errors.push(`${id}: sourceVerified missing or not verified|unverified|unpublished|not-applicable`);
    }
    if (pin.sourceVerified === 'verified') verifiedPins += 1;
    if (pin.pinOrigin === 'official') officialPins += 1;
  });
  if (scope.officialAddressesPublished === true && pins && pins.length > 0 && officialPins === 0) {
    caps.push({
      verdict: 'recon-lanjut',
      why: 'official addresses are published but no pin carries pinOrigin "official" — pin from the official list before auditing reconstructions',
    });
  }
  if (input.method === 'source-audit' && pins && pins.length > 0 && verifiedPins === 0) {
    caps.push({
      verdict: 'recon-lanjut',
      why: 'method is source-audit but no pin has verified source — verify source first or redeclare the method (config-recon/black-box)',
    });
  }

  // 4. Bridge / governance / admin each addressed with detail.
  const sections = input.bridgeGovernanceAdmin || {};
  for (const key of ['bridge', 'governance', 'admin']) {
    const s = sections[key];
    if (!s || !SECTION_STATES.has(s.status)) {
      errors.push(`bridgeGovernanceAdmin.${key} missing or status not pinned|unverified|not-applicable`);
    } else if (!isNonEmptyString(s.detail)) {
      errors.push(`bridgeGovernanceAdmin.${key} ${s.status} without detail (alasan wajib, termasuk not-applicable)`);
    }
  }

  // 5. Value locked / at risk.
  const value = input.valueLocked || {};
  if (value.status === 'pinned') {
    if (typeof value.amount !== 'number' || Number.isNaN(value.amount)) {
      errors.push('valueLocked pinned without a numeric amount');
    }
    if (!isNonEmptyString(value.unit)) errors.push('valueLocked pinned without a unit');
    if (!isNonEmptyString(value.where)) errors.push('valueLocked pinned without where it sits');
    if (!isNonEmptyString(value.source)) errors.push('valueLocked pinned without a source');
    if (!isPinnedDate(value.observedAt)) errors.push('valueLocked pinned without an observedAt date/time');
  } else if (value.status === 'none' || value.status === 'unknown') {
    if (!isNonEmptyString(value.reason)) {
      errors.push(`valueLocked ${value.status} without a reason`);
    }
    if (value.status === 'unknown') {
      caps.push({
        verdict: 'recon-lanjut',
        why: 'value locked / at risk is unknown — size the surface before authorising an audit round',
      });
    }
  } else {
    errors.push('valueLocked missing or status not pinned|none|unknown');
  }

  // 7. Not verified, each classified; empty needs a none-search.
  const unverified = Array.isArray(input.unverified) ? input.unverified : null;
  if (!unverified) {
    errors.push('unverified must be an array (yang tidak terverifikasi wajib ditulis, bukan dihilangkan)');
  } else if (unverified.length === 0 && !hasSearchRecord(input.unverifiedNoneSearch)) {
    errors.push('unverified list is empty without a none-search record (sources + date) — recon yang mengklaim semua terverifikasi harus membuktikannya');
  }
  (unverified || []).forEach((item, i) => {
    const id = item && isNonEmptyString(item.id) ? item.id : `unverified-${i + 1}`;
    if (!item || !isNonEmptyString(item.detail)) {
      errors.push(`${id}: unverified item without detail`);
      return;
    }
    if (typeof item.blocking !== 'boolean') {
      errors.push(`${id}: unverified item not classified blocking true/false`);
    } else if (item.blocking) {
      caps.push({ verdict: 'recon-lanjut', why: `blocking unverified item: ${item.detail}` });
    }
  });

  // 8. Stop conditions, non-empty.
  const stops = Array.isArray(input.stopConditions)
    ? input.stopConditions.filter(isNonEmptyString) : [];
  if (stops.length === 0) {
    errors.push('stopConditions must be a non-empty list (tanpa stop condition tidak mulai)');
  }

  // 9. Prerequisite gates.
  const gates = Array.isArray(input.gates) ? input.gates : null;
  if (!gates) {
    errors.push('gates must be an array (prasyarat wajib ditulis; kosong hanya bila memang tidak ada)');
  }
  (gates || []).forEach((gate, i) => {
    const id = gate && isNonEmptyString(gate.id) ? gate.id : `gate-${i + 1}`;
    if (!gate || !isNonEmptyString(gate.detail)) {
      errors.push(`${id}: gate without detail`);
      return;
    }
    if (!GATE_STATES.has(gate.status)) {
      errors.push(`${id}: gate status not met|pending|blocked`);
    } else if (gate.status === 'pending') {
      caps.push({ verdict: 'recon-lanjut', why: `prerequisite pending: ${gate.detail}` });
    } else if (gate.status === 'blocked') {
      caps.push({ verdict: 'parkir', why: `prerequisite blocked: ${gate.detail}` });
    }
  });

  // 10. Derive, then check the assertion against the derivation.
  let verdict = 'siap-audit';
  if (caps.some((c) => c.verdict === 'recon-lanjut')) verdict = 'recon-lanjut';
  if (caps.some((c) => c.verdict === 'parkir')) verdict = 'parkir';
  if (errors.length > 0) verdict = 'parkir'; // fail-closed
  if (input.assertedVerdict != null && VERDICTS.includes(input.assertedVerdict)
      && input.assertedVerdict !== verdict) {
    errors.push(`assertedVerdict "${input.assertedVerdict}" disagrees with derived verdict "${verdict}"`);
    verdict = 'parkir';
  }
  if (errors.length === 0) {
    reasons.push(`${input.program}: scope pinned verbatim (${scope.source}, ${scope.date}); ${pins.length} pin(s), ${verifiedPins} with verified source, method ${input.method}; ${unverified.length} unverified item(s), ${stops.length} stop condition(s) -> ${verdict}`);
    for (const cap of caps) reasons.push(`cap: ${cap.why}`);
  }
  return {
    program: input.program || null,
    source: input.source || null,
    asOf: input.asOf || null,
    ok: errors.length === 0,
    verdict,
    assertedVerdict: input.assertedVerdict || null,
    errors,
    reasons,
    caps,
  };
}

// Compose with the r254 governance enumeration helper: a recon
// record that is siap-audit on its own is capped to recon-lanjut
// when the recorded governance enumeration for the same program
// still judges unverified (a claim exists but its configuration
// is unpinned). flagged / informational / clean do not cap: a
// flagged configuration is an audit candidate, not a recon gap.
// The r255 claim gate and r256 duplicate ledger apply later, at
// draft time (validateDraftWithClaimGate), not at recon time.
function validateReconWithGovernance(reconInput, governanceInput) {
  const recon = validateReconScope(reconInput);
  const governance = evaluateGovernance(governanceInput);
  const errors = [...recon.errors];
  let verdict = recon.verdict;
  const caps = [...recon.caps];
  if (governance.verdict === 'unverified' && verdict === 'siap-audit') {
    verdict = 'recon-lanjut';
    caps.push({
      verdict: 'recon-lanjut',
      why: 'r254 governance enumeration judges unverified — pin the claimed configuration before the audit round',
    });
    if (recon.assertedVerdict === 'siap-audit') {
      errors.push('assertedVerdict "siap-audit" disagrees with governance-capped verdict "recon-lanjut"');
    }
  }
  return {
    ok: errors.length === 0,
    verdict,
    recon,
    governance: { verdict: governance.verdict, gaps: governance.gaps || [] },
    caps,
    errors,
  };
}

// Compose with the r286 unwritten-surface gate at recon time:
// the written scope is never the whole surface (Maxy: the SDK
// alone produced 5 of 12 reports), so a recon record that is
// siap-audit on its own is capped to recon-lanjut while any
// mandatory surface (contracts/frontend/api/sdk/relayer/keeper/
// deploy-scripts/docs) is not even enumerated, or is pending
// with no reason/plan. Pending WITH a plan is legitimate at
// recon time — assessing it is the audit round's job; the same
// checklist at phase 'verdict' then blocks any audit-complete /
// honestly-empty claim while it stays pending.
function validateReconWithSurfaces(reconInput, surfaceInput) {
  const recon = validateReconScope(reconInput);
  const surfaces = evaluateSurfaceCompleteness(surfaceInput, { phase: 'recon' });
  const errors = [...recon.errors];
  let verdict = recon.verdict;
  const caps = [...recon.caps];
  if (!surfaces.complete && verdict === 'siap-audit') {
    verdict = 'recon-lanjut';
    caps.push({
      verdict: 'recon-lanjut',
      why: `r286 surface checklist incomplete at recon: ${surfaces.blockers.join('; ')}`,
    });
    if (recon.assertedVerdict === 'siap-audit') {
      errors.push('assertedVerdict "siap-audit" disagrees with surface-capped verdict "recon-lanjut"');
    }
  }
  return {
    ok: errors.length === 0,
    verdict,
    recon,
    surfaces,
    caps,
    errors,
  };
}

module.exports = {
  VERDICTS,
  RECON_TEMPLATE,
  validateReconScope,
  validateReconWithGovernance,
  validateReconWithSurfaces,
};
