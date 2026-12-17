'use strict';
// Unwritten-surface completeness gate discrimination (round 286):
// a target with every mandatory surface assessed/unreachable must
// pass, the same target with the SDK merely pending (or simply
// not written down) must block any audit-complete/honestly-empty
// claim, and an unreachable SDK with a reason must pass while
// staying visible as a note. Retrospective: Maxy SDK is a
// mandatory surface (5 of 12 reports, r230) and Maxy overall
// stays blocked by the pending active-API surface; Rysk passes
// with its out-of-scope remainder as notes; Zama's recorded
// remainder (PauserSet, FhevmECDSA) blocks a blanket claim.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const test = require('node:test');
const {
  MANDATORY_SURFACES,
  evaluateSurfaceCompleteness,
  renderSurfaceMarkdown,
} = require('../src/analysis/surface-completeness');
const {
  RECON_TEMPLATE,
  validateReconWithSurfaces,
} = require('../src/verification/recon-scope');

const CASES = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'surface-cases-r286.json'), 'utf8',
)).cases;
const RECON = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'fixtures', 'recon-cases-r259.json'), 'utf8',
)).cases;

function completeTarget() {
  return {
    target: 'synthetic-complete',
    surfaces: MANDATORY_SURFACES.map((surface) => ({
      surface, status: 'assessed', evidence: `round doc section: ${surface}`,
    })),
  };
}
function withSurface(input, surface, patch) {
  const clone = JSON.parse(JSON.stringify(input));
  const entry = clone.surfaces.find((s) => s.surface === surface);
  Object.assign(entry, patch);
  if (patch.evidence === undefined) delete entry.evidence;
  return clone;
}

test('complete target: all mandatory surfaces assessed -> claim allowed', () => {
  const r = evaluateSurfaceCompleteness(completeTarget());
  assert.equal(r.complete, true);
  assert.equal(r.canClaimComplete, true);
  assert.equal(r.canClaimHonestlyEmpty, true);
  assert.deepEqual(r.blockers, []);
  assert.equal(r.surfaces.length, 8);
});

test('SDK pending blocks the honestly-empty claim (discriminative twin)', () => {
  const input = withSurface(completeTarget(), 'sdk', { status: 'pending' });
  input.assertedClaim = 'honestly-empty';
  const r = evaluateSurfaceCompleteness(input);
  assert.equal(r.complete, false);
  assert.equal(r.canClaimHonestlyEmpty, false);
  assert.match(r.blockers.join(' '), /sdk: pending/);
  assert.match(r.errors.join(' '), /assertedClaim "honestly-empty" over a blocked/);
});

test('SDK pending with a reason still blocks: reason explains, never lifts', () => {
  const input = withSurface(completeTarget(), 'sdk', {
    status: 'pending', reason: 'package not downloaded yet',
  });
  const r = evaluateSurfaceCompleteness(input);
  assert.equal(r.complete, false);
  assert.match(r.blockers.join(' '), /does not lift it/);
});

test('SDK not written down at all blocks exactly like pending (unwritten surface)', () => {
  const input = completeTarget();
  input.surfaces = input.surfaces.filter((s) => s.surface !== 'sdk');
  const r = evaluateSurfaceCompleteness(input);
  assert.equal(r.complete, false);
  const sdk = r.surfaces.find((s) => s.surface === 'sdk');
  assert.equal(sdk.status, 'missing');
  assert.equal(sdk.blocking, true);
  assert.match(r.blockers.join(' '), /sdk: mandatory surface not enumerated/);
});

test('SDK unreachable with reason passes and stays visible as a note', () => {
  const input = withSurface(completeTarget(), 'sdk', {
    status: 'unreachable', reason: 'no SDK published; scope lists contracts only, checked docs 2026-12-17',
  });
  const r = evaluateSurfaceCompleteness(input);
  assert.equal(r.complete, true);
  assert.equal(r.canClaimHonestlyEmpty, true);
  assert.match(r.notes.join(' '), /sdk: unreachable/);
  assert.match(renderSurfaceMarkdown(r), /sdk \| yes \| unreachable/);
});

test('unreachable without reason and assessed without evidence both fail closed', () => {
  const noReason = evaluateSurfaceCompleteness(
    withSurface(completeTarget(), 'relayer', { status: 'unreachable' }),
  );
  assert.equal(noReason.complete, false);
  assert.match(noReason.errors.join(' '), /relayer: unreachable without a reason/);
  const noEvidence = evaluateSurfaceCompleteness(
    withSurface(completeTarget(), 'keeper', { status: 'assessed' }),
  );
  assert.equal(noEvidence.complete, false);
  assert.match(noEvidence.errors.join(' '), /keeper: assessed without an evidence pin/);
});

test('extra discovered surface pending blocks; assessed extra does not', () => {
  const pending = completeTarget();
  pending.surfaces.push({ surface: 'mobile-app', status: 'pending', reason: 'found in docs, not assessed' });
  assert.equal(evaluateSurfaceCompleteness(pending).complete, false);
  const assessed = completeTarget();
  assessed.surfaces.push({ surface: 'mobile-app', status: 'assessed', evidence: 'round doc mobile section' });
  const r = evaluateSurfaceCompleteness(assessed);
  assert.equal(r.complete, true);
  assert.equal(r.surfaces.find((s) => s.surface === 'mobile-app').mandatory, false);
});

test('map form accepted; duplicate/unknown status/bad claim throw', () => {
  const map = { surfaces: {} };
  for (const s of MANDATORY_SURFACES) {
    map.surfaces[s] = { status: 'assessed', evidence: `doc ${s}` };
  }
  assert.equal(evaluateSurfaceCompleteness(map).complete, true);
  const dup = completeTarget();
  dup.surfaces.push({ surface: 'sdk', status: 'assessed', evidence: 'again' });
  assert.throws(() => evaluateSurfaceCompleteness(dup), /duplicate surface "sdk"/);
  const bad = withSurface(completeTarget(), 'api', { status: 'skipped' });
  assert.throws(() => evaluateSurfaceCompleteness(bad), /status must be/);
  assert.throws(
    () => evaluateSurfaceCompleteness({ ...completeTarget(), assertedClaim: 'safe' }),
    /assertedClaim must be/,
  );
});

test('recon phase: pending with plan is enumerated-complete, missing surface is not', () => {
  const planned = withSurface(completeTarget(), 'sdk', {
    status: 'pending', reason: 'assess package locally in the audit round',
  });
  const r = evaluateSurfaceCompleteness(planned, { phase: 'recon' });
  assert.equal(r.complete, true);
  assert.equal(r.canClaimHonestlyEmpty, false); // recon never grants the verdict claim
  const missing = completeTarget();
  missing.surfaces = missing.surfaces.filter((s) => s.surface !== 'keeper');
  assert.equal(evaluateSurfaceCompleteness(missing, { phase: 'recon' }).complete, false);
  const noPlan = withSurface(completeTarget(), 'sdk', { status: 'pending' });
  assert.equal(evaluateSurfaceCompleteness(noPlan, { phase: 'recon' }).complete, false);
});

test('r259 integration: unenumerated surface caps PROM siap-audit to recon-lanjut', () => {
  const surfaces = completeTarget();
  surfaces.surfaces = surfaces.surfaces.filter((s) => s.surface !== 'sdk');
  const capped = validateReconWithSurfaces(RECON.prom, surfaces);
  assert.equal(capped.verdict, 'recon-lanjut');
  assert.equal(capped.ok, false); // asserted siap-audit disagrees with the cap
  assert.match(capped.caps.map((c) => c.why).join(' '), /sdk: mandatory surface not enumerated/);
  const planned = withSurface(completeTarget(), 'sdk', {
    status: 'pending', reason: 'no SDK surface expected; confirm in audit round',
  });
  const ok = validateReconWithSurfaces(RECON.prom, planned);
  assert.equal(ok.verdict, 'siap-audit');
  assert.equal(ok.ok, true);
  assert.match(RECON_TEMPLATE, /Checklist permukaan wajib \(r286\)/);
});

test('retrospective Maxy: SDK assessed is mandatory (5 reports); pending API blocks blanket claim', () => {
  const r = evaluateSurfaceCompleteness(CASES.maxy);
  const sdk = r.surfaces.find((s) => s.surface === 'sdk');
  assert.equal(sdk.mandatory, true);
  assert.equal(sdk.status, 'assessed');
  assert.match(sdk.evidence, /5 PoC-confirmed reports/);
  assert.equal(r.complete, false);
  assert.match(r.blockers.join(' '), /api: pending/);
  // Removing the SDK line — the contracts-only reading — blocks
  // on the SDK itself: the gate shows it was never optional.
  const noSdk = JSON.parse(JSON.stringify(CASES.maxy));
  noSdk.surfaces = noSdk.surfaces.filter((s) => s.surface !== 'sdk');
  const r2 = evaluateSurfaceCompleteness(noSdk);
  assert.match(r2.blockers.join(' '), /sdk: mandatory surface not enumerated/);
});

test('retrospective Rysk: honestly-empty allowed, out-of-scope remainder stays as notes', () => {
  const r = evaluateSurfaceCompleteness(CASES.rysk);
  assert.equal(r.complete, true);
  assert.equal(r.canClaimHonestlyEmpty, true);
  assert.deepEqual(r.errors, []);
  assert.match(r.notes.join(' '), /api: unreachable/);
  assert.match(r.notes.join(' '), /sdk: unreachable/);
});

test('retrospective Zama: recorded remainder blocks a blanket honestly-empty claim', () => {
  const input = { ...CASES.zama, assertedClaim: 'honestly-empty' };
  const r = evaluateSurfaceCompleteness(input);
  assert.equal(r.complete, false);
  assert.match(r.blockers.join(' '), /pauserset-membership: pending/);
  assert.match(r.blockers.join(' '), /fhevm-ecdsa: pending/);
  assert.match(r.notes.join(' '), /relayer: unreachable/);
  assert.match(r.errors.join(' '), /over a blocked surface gate/);
});

test('CLI: exit 0 complete, 1 blocked, template lists mandatory surfaces', () => {
  const cli = path.join(__dirname, '..', 'scripts', 'surface-completeness.cjs');
  const fixture = path.join(__dirname, 'fixtures', 'surface-cases-r286.json');
  const out = execFileSync('node', [cli, '--input', fixture, '--case', 'rysk'], { encoding: 'utf8' });
  assert.equal(JSON.parse(out).complete, true);
  assert.throws(
    () => execFileSync('node', [cli, '--input', fixture, '--case', 'maxy'], { encoding: 'utf8' }),
    (err) => err.status === 1 && /api: pending/.test(err.stdout),
  );
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'surface-r286-'));
  const file = path.join(tmp, 'in.json');
  fs.writeFileSync(file, JSON.stringify(completeTarget()));
  const md = execFileSync('node', [cli, '--input', file, '--format', 'markdown'], { encoding: 'utf8' });
  assert.match(md, /Complete:/);
  const tpl = execFileSync('node', [cli, '--template'], { encoding: 'utf8' });
  for (const s of MANDATORY_SURFACES) assert.match(tpl, new RegExp(`- ${s}:`));
});
