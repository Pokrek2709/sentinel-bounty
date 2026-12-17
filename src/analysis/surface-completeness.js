'use strict';
// Unwritten-surface completeness gate (round 286): "permukaan apa
// yang belum ditulis?" The written scope is never the whole
// surface. Maxy proved it: the scope line named settlers,
// verifier, Solana program, HTTP API and SDK — and the SDK alone
// produced 5 of the 12 submitted reports (r230), a surface a
// contracts-only reading would have walked past. Rysk and Zama
// proved the other side: an honestly-empty verdict is only honest
// with the remainder written down (Rysk: RFQ API/app/backend and
// off-chain infra out of scope; Zama: coprocessor/KMS/relayer/
// Gateway out, PauserSet membership and FhevmECDSA unread).
//
// This gate forces every target through the same mandatory
// surface checklist before any "audit tuntas / honestly empty"
// claim, whether or not the program's scope wording mentions
// the surface:
//
//   contracts  frontend  api  sdk  relayer  keeper
//   deploy-scripts  docs
//
// plus any extra surface the operator discovered (custom names
// are judged by the same rules — a discovered surface cannot be
// quietly dropped either).
//
// Per surface, exactly one status:
//   assessed     dinilai — evidence pin required (round doc,
//                sweep record, file:line, report ref). A bare
//                "assessed" with no evidence is an error.
//   unreachable  tidak terjangkau — reason required (out of
//                program scope, no public source, needs a user
//                step/risk decision, does not exist + how that
//                was checked). Passes, but stays visible as a
//                note on the verdict — never silently absent.
//   pending      belum dinilai — blocks. A reason explains the
//                block, it does not lift it; only assessing the
//                surface or proving it unreachable does.
//
// A mandatory surface with no entry at all reads pending/missing
// and blocks exactly like an explicit pending (fail-closed: the
// unwritten surface is the one this gate exists for).
//
// Two phases, because the same checklist is used twice:
//   phase 'verdict' (default) — end of audit. Complete only when
//     every surface is assessed or unreachable-with-reason.
//     `canClaimComplete` / `canClaimHonestlyEmpty` are true only
//     then; asserting either claim over a blocked gate is an
//     error, not a warning.
//   phase 'recon' — start of audit, integrated with the r259
//     recon template (validateReconWithSurfaces). Complete when
//     every mandatory surface is at least enumerated with a
//     status; pending is legitimate here only with a reason/plan
//     (what will assess it, or what blocks it). A surface nobody
//     wrote down caps the recon record — that is the r259
//     reconstruction failing in exactly the way r286 targets.
//
// Pure module: zero I/O, zero network. It judges the record, not
// the audit: an evidence pin can still point at a shallow review,
// and an unreachable reason can still be wrong. What it removes
// is the silent omission.

const MANDATORY_SURFACES = Object.freeze([
  'contracts', 'frontend', 'api', 'sdk', 'relayer', 'keeper',
  'deploy-scripts', 'docs',
]);

const STATUSES = Object.freeze(['assessed', 'unreachable', 'pending']);
const PHASES = Object.freeze(['verdict', 'recon']);
const CLAIMS = Object.freeze(['audit-complete', 'honestly-empty']);

const SURFACE_TEMPLATE = [
  '## Checklist permukaan wajib (r286) — satu baris per permukaan,',
  '## termasuk yang tidak disebut wording scope program:',
  '',
  '- contracts: assessed|unreachable|pending — <bukti/alasan>',
  '- frontend: assessed|unreachable|pending — <bukti/alasan>',
  '- api: assessed|unreachable|pending — <bukti/alasan>',
  '- sdk: assessed|unreachable|pending — <bukti/alasan>',
  '- relayer: assessed|unreachable|pending — <bukti/alasan>',
  '- keeper: assessed|unreachable|pending — <bukti/alasan>',
  '- deploy-scripts: assessed|unreachable|pending — <bukti/alasan>',
  '- docs: assessed|unreachable|pending — <bukti/alasan>',
  '- <permukaan lain yang ditemukan>: assessed|unreachable|pending',
  '',
  'assessed wajib pin bukti (doc ronde/sweep/report ref);',
  'unreachable wajib alasan dan tetap tampil sebagai catatan;',
  'pending (atau permukaan tanpa baris) memblokir verdict',
  '"audit tuntas / honestly empty" — alasan menjelaskan blokir,',
  'tidak mengangkatnya.',
  '',
].join('\n');

function fail(message) {
  throw new Error(`surface-completeness: ${message}`);
}

function isNonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

// Accept surfaces as an array of {surface|name|kind, status,
// evidence?, reason?} or as a map {sdk: {status, ...}, ...}.
function normalizeSurfaces(input) {
  const raw = input.surfaces;
  if (Array.isArray(raw)) {
    return raw.map((entry, i) => {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        fail(`surfaces[${i}] must be an object`);
      }
      const name = entry.surface || entry.name || entry.kind;
      if (!isNonEmptyString(name)) fail(`surfaces[${i}] needs a surface name`);
      return { ...entry, surface: name.trim().toLowerCase() };
    });
  }
  if (raw && typeof raw === 'object') {
    return Object.entries(raw).map(([name, entry]) => {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        fail(`surfaces.${name} must be an object`);
      }
      return { ...entry, surface: name.trim().toLowerCase() };
    });
  }
  fail('surfaces must be an array or a map (checklist kosong tidak lolos)');
  return [];
}

// evaluateSurfaceCompleteness(input, options?) -> {
//   target, phase, complete, canClaimComplete,
//   canClaimHonestlyEmpty, surfaces: [{surface, mandatory,
//   status, evidence, reason, blocking, note}], blockers: [],
//   notes: [], errors: [] }
// Structural nonsense (unknown status, duplicate surface, bad
// phase/claim) throws; a well-formed but incomplete checklist
// returns complete:false with named blockers.
function evaluateSurfaceCompleteness(input, options = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    fail('input must be an object');
  }
  const phase = options.phase || input.phase || 'verdict';
  if (!PHASES.includes(phase)) fail(`phase must be verdict|recon, got "${phase}"`);
  const claim = input.assertedClaim || null;
  if (claim !== null && !CLAIMS.includes(claim)) {
    fail(`assertedClaim must be audit-complete|honestly-empty, got "${claim}"`);
  }

  const entries = normalizeSurfaces(input);
  const byName = new Map();
  for (const entry of entries) {
    if (byName.has(entry.surface)) {
      fail(`duplicate surface "${entry.surface}" — one status per surface, merge the record`);
    }
    if (!STATUSES.includes(entry.status)) {
      fail(`surface "${entry.surface}" status must be assessed|unreachable|pending, got "${entry.status}"`);
    }
    byName.set(entry.surface, entry);
  }

  const errors = [];
  const blockers = [];
  const notes = [];
  const surfaces = [];

  const names = [...MANDATORY_SURFACES];
  for (const name of byName.keys()) {
    if (!names.includes(name)) names.push(name);
  }

  for (const name of names) {
    const mandatory = MANDATORY_SURFACES.includes(name);
    const entry = byName.get(name);
    if (!entry) {
      // The unwritten surface: mandatory, no entry, fail-closed.
      const why = `${name}: mandatory surface not enumerated — permukaan tak tertulis memblokir (write assessed/unreachable/pending explicitly)`;
      blockers.push(why);
      surfaces.push({
        surface: name, mandatory, status: 'missing',
        evidence: null, reason: null, blocking: true, note: why,
      });
      continue;
    }
    const evidence = isNonEmptyString(entry.evidence) ? entry.evidence.trim() : null;
    const reason = isNonEmptyString(entry.reason) ? entry.reason.trim() : null;
    let blocking = false;
    let note = null;
    if (entry.status === 'assessed') {
      if (!evidence) {
        errors.push(`${name}: assessed without an evidence pin (doc ronde/sweep/report ref wajib)`);
        blocking = true;
        note = `${name}: assessed claimed with no evidence pin`;
        blockers.push(note);
      } else {
        note = `${name}: assessed — ${evidence}`;
      }
    } else if (entry.status === 'unreachable') {
      if (!reason) {
        errors.push(`${name}: unreachable without a reason (alasan wajib: out of scope / no source / user step / does not exist + checked how)`);
        blocking = true;
        note = `${name}: unreachable claimed with no reason`;
        blockers.push(note);
      } else {
        // Passes, but stays on the record as a visible note.
        note = `${name}: unreachable — ${reason}`;
        notes.push(note);
      }
    } else { // pending
      if (phase === 'recon') {
        if (!reason) {
          blocking = true;
          note = `${name}: pending at recon without a reason/plan (what will assess it, or what blocks it)`;
          blockers.push(note);
        } else {
          note = `${name}: pending (recon plan) — ${reason}`;
          notes.push(note);
        }
      } else {
        blocking = true;
        note = reason
          ? `${name}: pending — ${reason} (reason explains the block, it does not lift it)`
          : `${name}: pending with no reason — belum dinilai memblokir verdict audit tuntas/honestly empty`;
        blockers.push(note);
      }
    }
    surfaces.push({
      surface: name, mandatory, status: entry.status,
      evidence, reason, blocking, note,
    });
  }

  const complete = blockers.length === 0 && errors.length === 0;
  const canClaim = phase === 'verdict' && complete;
  if (claim !== null && !canClaim) {
    errors.push(
      `assertedClaim "${claim}" over a blocked surface gate — `
      + `${blockers.length} blocker(s): ${blockers.join('; ')}`,
    );
  }
  return {
    target: isNonEmptyString(input.target) ? input.target : null,
    phase,
    complete,
    canClaimComplete: canClaim,
    canClaimHonestlyEmpty: canClaim,
    assertedClaim: claim,
    surfaces,
    blockers,
    notes,
    errors,
  };
}

function renderSurfaceMarkdown(result) {
  const lines = [
    `## Surface completeness${result.target ? ` — ${result.target}` : ''} (${result.phase})`,
    '',
    result.complete
      ? (result.phase === 'verdict'
        ? 'Complete: every mandatory surface assessed or unreachable-with-reason; audit-complete / honestly-empty claim allowed (notes below stay on the record).'
        : 'Recon-complete: every mandatory surface enumerated; pending surfaces carry a reason/plan.')
      : 'BLOCKED: audit-complete / honestly-empty claim not allowed.',
    '',
    '| surface | mandatory | status | evidence / reason |',
    '|---|---|---|---|',
  ];
  for (const s of result.surfaces) {
    lines.push(`| ${s.surface} | ${s.mandatory ? 'yes' : 'extra'} | ${s.status}${s.blocking ? ' (blocking)' : ''} | ${(s.evidence || s.reason || '—').replace(/\|/g, '/')} |`);
  }
  if (result.notes.length > 0) {
    lines.push('', 'Notes (unreachable / planned surfaces stay visible):');
    for (const n of result.notes) lines.push(`- ${n}`);
  }
  if (result.blockers.length > 0) {
    lines.push('', 'Blockers:');
    for (const b of result.blockers) lines.push(`- ${b}`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  MANDATORY_SURFACES,
  STATUSES,
  PHASES,
  CLAIMS,
  SURFACE_TEMPLATE,
  evaluateSurfaceCompleteness,
  renderSurfaceMarkdown,
};
