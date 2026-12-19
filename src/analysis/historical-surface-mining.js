'use strict';
// Historical surface mining (round 355, 20 Dec 2026).
//
// Fifth round of the r351-r359 hunter-methodology adoption:
// r351 routes a target, r352 maps its assets, r353 diffs feature
// siblings, r354 keeps unproven candidates. r355 mines history:
// changelog, release diff, advisory, docs archive, and package
// version artifacts the operator already holds locally, pinned by
// ref + sha256, for signals that old surface may still be alive —
// a guard removed, a feature newly added, a legacy endpoint, a
// sibling the patch never reached. Every signal comes back as a
// hypothesis (finding: false, severity: null, nextCheck attached),
// never a finding; `findings` is always empty and confirmation
// belongs to the r237 pre-draft gate + r299 receipt + r300 blind
// falsifier elsewhere. Pure and offline: zero I/O, zero network.
// The caller supplies artifact content; this module verifies the
// pin against that content and refuses unpinned or mismatched
// sources fail-closed — history you cannot pin is not evidence.

const crypto = require('node:crypto');

const ARTIFACT_KINDS = Object.freeze([
  'changelog', 'release-diff', 'advisory', 'docs-archive',
  'package-version',
]);
const SIGNAL_KINDS = Object.freeze([
  'guard-removal', 'new-feature', 'legacy-endpoint',
  'unpatched-sibling', 'patch-landed', 'version-bump', 'docs-mention',
]);
// Signal kinds that can seed a hypothesis when the surface may
// still be present; the rest are context that explains history.
const HYPOTHESIS_KINDS = Object.freeze([
  'guard-removal', 'new-feature', 'legacy-endpoint',
  'unpatched-sibling',
]);
const SCOPES = Object.freeze(['in', 'unknown', 'out']);
const PRESENT = Object.freeze(['present', 'absent', 'unknown']);

const NEXT_CHECK = Object.freeze({
  'guard-removal':
    'read current source/docs for a replacement guard on this surface; '
    + 'absence of a replacement is the falsifier to chase, presence kills it',
  'new-feature':
    'map the feature flow per sibling (r353) and record untested stages '
    + 'in the hypothesis notebook (r354) before touching anything',
  'legacy-endpoint':
    'confirm from current docs/source whether the legacy surface is '
    + 'still routed; do not probe it without scope + user word (r351)',
  'unpatched-sibling':
    'diff the sibling against the patched surface stage by stage (r353); '
    + 'a matching guard on the sibling kills the hypothesis',
});

function fail(msg) { throw new Error(`historical-surface-mining: ${msg}`); }
function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function reqStr(v, what) {
  if (typeof v !== 'string' || v.trim() === '') fail(`${what} must be a non-empty string`);
  return v;
}
function optStr(v, what) {
  if (v === undefined || v === null) return null;
  return reqStr(v, what);
}
function enumOf(v, list, what) {
  if (!list.includes(v)) fail(`${what} must be one of ${list.join('/')}, got ${JSON.stringify(v)}`);
  return v;
}
function rejectUnknown(obj, allowed, what) {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) {
      // Caller-supplied finding/severity/confirmed lands here too:
      // nobody self-promotes a historical signal into a finding.
      fail(`${what} has unknown field ${JSON.stringify(k)}`);
    }
  }
}
function sha256Hex(content) {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

function normalizeArtifact(raw, seen) {
  if (!isObj(raw)) fail('artifact must be an object');
  rejectUnknown(raw, ['id', 'kind', 'pin', 'content', 'observedAt', 'title'], 'artifact');
  const id = reqStr(raw.id, 'artifact.id');
  if (seen.has(id)) fail(`duplicate artifact id ${id}`);
  seen.add(id);
  const kind = enumOf(raw.kind, ARTIFACT_KINDS, `artifact ${id}.kind`);
  if (!isObj(raw.pin)) fail(`artifact ${id} is unpinned: pin {ref, sha256} is required`);
  rejectUnknown(raw.pin, ['ref', 'sha256'], `artifact ${id}.pin`);
  const ref = reqStr(raw.pin.ref, `artifact ${id}.pin.ref`);
  const sha = reqStr(raw.pin.sha256, `artifact ${id}.pin.sha256`).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(sha)) fail(`artifact ${id}.pin.sha256 must be 64 hex chars`);
  const content = reqStr(raw.content, `artifact ${id}.content`);
  const actual = sha256Hex(content);
  if (actual !== sha) {
    fail(`artifact ${id} hash mismatch: pin ${sha} != content ${actual}`);
  }
  return {
    id, kind, pin: { ref, sha256: sha }, pinned: true,
    observedAt: optStr(raw.observedAt, `artifact ${id}.observedAt`),
    title: optStr(raw.title, `artifact ${id}.title`),
  };
}

function normalizeSignal(raw, seen, artifactIds) {
  if (!isObj(raw)) fail('signal must be an object');
  rejectUnknown(raw, [
    'id', 'artifactId', 'kind', 'surface', 'component', 'detail',
    'scope', 'presentInCurrent', 'patchedIn', 'siblingOf', 'locator',
  ], 'signal');
  const id = reqStr(raw.id, 'signal.id');
  if (seen.has(id)) fail(`duplicate signal id ${id}`);
  seen.add(id);
  const artifactId = reqStr(raw.artifactId, `signal ${id}.artifactId`);
  if (!artifactIds.has(artifactId)) {
    fail(`signal ${id} references unknown artifact ${artifactId}`);
  }
  const kind = enumOf(raw.kind, SIGNAL_KINDS, `signal ${id}.kind`);
  const sig = {
    id,
    artifactId,
    kind,
    surface: reqStr(raw.surface, `signal ${id}.surface`),
    component: optStr(raw.component, `signal ${id}.component`),
    detail: reqStr(raw.detail, `signal ${id}.detail`),
    scope: enumOf(raw.scope === undefined ? 'unknown' : raw.scope,
      SCOPES, `signal ${id}.scope`),
    presentInCurrent: enumOf(
      raw.presentInCurrent === undefined ? 'unknown' : raw.presentInCurrent,
      PRESENT, `signal ${id}.presentInCurrent`),
    patchedIn: optStr(raw.patchedIn, `signal ${id}.patchedIn`),
    siblingOf: optStr(raw.siblingOf, `signal ${id}.siblingOf`),
    locator: optStr(raw.locator, `signal ${id}.locator`),
  };
  if (kind === 'unpatched-sibling' && !sig.siblingOf) {
    fail(`signal ${id}: unpatched-sibling requires siblingOf (the patched surface)`);
  }
  if (kind !== 'unpatched-sibling' && sig.siblingOf) {
    fail(`signal ${id}: siblingOf only applies to unpatched-sibling`);
  }
  if (sig.patchedIn && sig.presentInCurrent === 'present'
    && kind === 'unpatched-sibling') {
    fail(`signal ${id}: patchedIn contradicts presentInCurrent=present`);
  }
  return sig;
}

// A hypothesis signal is settled when history itself closes it:
// the surface is gone from current, or the sibling did get patched.
function settledReason(sig) {
  if (!HYPOTHESIS_KINDS.includes(sig.kind)) return 'context-only signal kind';
  if (sig.presentInCurrent === 'absent') return 'surface absent from current';
  if (sig.kind === 'unpatched-sibling' && sig.patchedIn) {
    return `sibling patched in ${sig.patchedIn}`;
  }
  return null;
}

function hypothesisFor(sig) {
  const unknownScope = sig.scope === 'unknown';
  return {
    id: `hist-${sig.id}`,
    signalId: sig.id,
    artifactId: sig.artifactId,
    kind: sig.kind,
    surface: sig.surface,
    component: sig.component,
    observation: sig.detail,
    hypothesis:
      `historical ${sig.kind} on ${sig.surface} may still be reachable `
      + `in current (presentInCurrent=${sig.presentInCurrent})`,
    finding: false,
    severity: null,
    // Triage order only, never a severity: a removed guard and an
    // unpatched sibling outrank a merely new or legacy surface.
    priority: (sig.kind === 'guard-removal'
      || sig.kind === 'unpatched-sibling') ? 'high' : 'normal',
    scope: sig.scope,
    needsScopeDecision: unknownScope,
    touchAllowed: false,
    nextCheck: unknownScope
      ? `settle scope from the official page first (r351); then: ${NEXT_CHECK[sig.kind]}`
      : NEXT_CHECK[sig.kind],
    falsifier:
      'current pinned source/docs show the surface absent, guarded, '
      + 'or patched on every sibling',
  };
}

function buildHistoricalSurfaceMining(input) {
  if (!isObj(input)) fail('input must be an object');
  rejectUnknown(input, ['target', 'artifacts', 'signals'], 'input');
  const target = optStr(input.target, 'input.target');
  if (!Array.isArray(input.artifacts) || input.artifacts.length === 0) {
    fail('input.artifacts must be a non-empty array of pinned artifacts');
  }
  if (!Array.isArray(input.signals)) fail('input.signals must be an array');

  const artifactSeen = new Set();
  const artifacts = input.artifacts.map((a) => normalizeArtifact(a, artifactSeen));
  const signalSeen = new Set();
  const signals = input.signals.map(
    (s) => normalizeSignal(s, signalSeen, artifactSeen));

  const kindsPresent = [...new Set(artifacts.map((a) => a.kind))].sort();
  const missingKinds = ARTIFACT_KINDS.filter((k) => !kindsPresent.includes(k));

  const hypotheses = [];
  const settled = [];
  const contextOnly = [];
  for (const sig of signals) {
    if (sig.scope === 'out') {
      contextOnly.push({ signalId: sig.id, reason: 'out of scope: context only, never touched' });
      continue;
    }
    const reason = settledReason(sig);
    if (reason) settled.push({ signalId: sig.id, reason });
    else hypotheses.push(hypothesisFor(sig));
  }

  const warnings = [];
  if (missingKinds.length > 0) {
    warnings.push(
      `no pinned artifact for: ${missingKinds.join(', ')} — history `
      + 'coverage is partial, counted unreachable in the denominator');
  }
  const unknownPresent = signals.filter(
    (s) => HYPOTHESIS_KINDS.includes(s.kind) && s.scope !== 'out'
      && s.presentInCurrent === 'unknown').length;
  if (unknownPresent > 0) {
    warnings.push(
      `${unknownPresent} hypothesis signal(s) have presentInCurrent=unknown: `
      + 'history says it existed, nothing yet says it is gone');
  }
  // A landed patch with no sibling signal for the same component is
  // exactly how an unpatched sibling hides.
  const siblingComponents = new Set(signals
    .filter((s) => s.kind === 'unpatched-sibling' && s.component)
    .map((s) => s.component));
  for (const sig of signals) {
    if (sig.kind === 'patch-landed' && sig.component
      && !siblingComponents.has(sig.component)) {
      warnings.push(
        `patch ${sig.id} (${sig.component}) has no sibling check recorded: `
        + 'verify every sibling received the same guard');
    }
  }
  const artifactsWithoutSignals = artifacts
    .filter((a) => !signals.some((s) => s.artifactId === a.id))
    .map((a) => a.id);
  if (artifactsWithoutSignals.length > 0) {
    warnings.push(
      `pinned artifact(s) with no signals mined: ${artifactsWithoutSignals.join(', ')}`);
  }

  const inScope = signals.filter((s) => s.scope === 'in').length;
  const unknownScope = signals.filter((s) => s.scope === 'unknown').length;
  const denominator = {
    signals: signals.length,
    inScopeSignals: inScope,
    unknownScopeSignals: unknownScope,
    outOfScopeContextOnly: contextOnly.length,
    missingArtifactKinds: missingKinds.length,
    privateDuplicates: { status: 'unreachable' },
    // Honest total: every in/unknown signal, every artifact kind not
    // yet mined, and the always-unreachable private duplicates.
    honestTotal: inScope + unknownScope + missingKinds.length + 1,
    honestSettled: settled.filter(
      (s) => signals.find((x) => x.id === s.signalId).scope === 'in').length,
  };
  denominator.honestUnprovenOrUnreachable =
    denominator.honestTotal - denominator.honestSettled;

  return {
    target,
    artifacts,
    artifactKindsPresent: kindsPresent,
    missingArtifactKinds: missingKinds,
    signals,
    hypotheses,
    settled,
    contextOnly,
    findings: [],
    warnings,
    denominator,
    summary: {
      artifacts: artifacts.length,
      signals: signals.length,
      hypotheses: hypotheses.length,
      highPriority: hypotheses.filter((h) => h.priority === 'high').length,
      settled: settled.length,
      contextOnly: contextOnly.length,
      needsScopeDecision: hypotheses.filter((h) => h.needsScopeDecision).length,
    },
  };
}

module.exports = {
  buildHistoricalSurfaceMining,
  ARTIFACT_KINDS, SIGNAL_KINDS, HYPOTHESIS_KINDS, sha256Hex,
};
