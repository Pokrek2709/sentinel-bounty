'use strict';
// Actor trust map (round 285): "siapa bisa apa, dan kalau dia jahat
// atau ceroboh, siapa yang kena?" Before hunting a bug, enumerate
// every actor the system trusts — owner, keeper, relayer, oracle,
// solver, plain user, and any named role — and lay out the matrix
// actor x capability x impact-if-malicious-or-careless, with a
// verdict per cell:
//
//   flagged        the capability can hurt someone else without
//                  that someone's consent, or trust is concentrated
//                  past what the docs claim (1-of-1 Safe, timelock 0
//                  against a documented multisig/48h), or a
//                  privileged actor moves funds unbounded.
//   by-design      a real trust assumption, but documented, bounded,
//                  and evidenced (multisig + timelock pause, bounded
//                  keeper harvest, oracle with bounds/staleness).
//                  Trusted is not the same as flagged.
//   needs-evidence a capability is claimed but its bounds, consent
//                  binding, or documentation were not checked.
//   clean          own assets only, consent-bound, or read-only.
//
// Fail-closed enumeration: an actor kind the operator expected (or
// that source scanning was asked about) but did not enumerate is
// reported `unknown` — never silently absent, never clean. The
// overall verdict can therefore never be `clean`/`by-design` while
// an expected actor is unenumerated or a cell needs evidence.
//
// Input is structured (operator-supplied from source/docs/live
// reads) and/or raw source text scanned by enumerateActorsFromSource
// for the usual Solidity shapes (onlyOwner, onlyRole(X_ROLE),
// address state vars named owner/keeper/relayer/oracle/solver/...).
// This module is pure: zero I/O, zero network. It judges the shape
// of the trust assumptions handed to it, never their truth — a
// capability described wrongly gets a wrong verdict, which is why
// every cell carries its reason and evidence pin.

const ACTOR_KINDS = Object.freeze([
  'owner', 'keeper', 'relayer', 'oracle', 'solver', 'user',
  'admin', 'guardian', 'pauser', 'operator', 'treasury',
  'governance', 'role',
]);

// Kinds a complete enumeration is expected to account for unless the
// operator narrows the list explicitly. 'user' (anyone) always
// exists on a public system, so it is never optional in spirit, but
// it is still listed so forgetting it reads as unknown, not clean.
const DEFAULT_EXPECTED_KINDS = Object.freeze([
  'owner', 'keeper', 'relayer', 'oracle', 'solver', 'user',
]);

const VERDICTS = Object.freeze(['flagged', 'needs-evidence', 'by-design', 'clean']);
const SEVERITY = { flagged: 3, 'needs-evidence': 2, 'by-design': 1, clean: 0 };

// Effects that hurt a third party when exercised over their assets.
const HARMFUL_EFFECTS = new Set([
  'freeze-escrow', 'freeze-funds', 'move-funds', 'seize-funds',
  'block-settlement', 'set-price', 'upgrade-code', 'change-rules',
  'pause-system', 'mint', 'slash', 'liquidate',
]);

function fail(message) {
  throw new Error(`actor-trust-map: ${message}`);
}

function isNonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}

function validateCapability(actorId, cap, index) {
  const where = `actor ${actorId} capability[${index}]`;
  if (!cap || typeof cap !== 'object' || Array.isArray(cap)) fail(`${where} must be an object`);
  if (!isNonEmptyString(cap.name)) fail(`${where}.name is required`);
  if (cap.effect !== undefined && !isNonEmptyString(cap.effect)) fail(`${where}.effect must be a string`);
  if (cap.consent !== undefined
    && !['self', 'signature', 'none', 'free-parameter', 'unknown'].includes(cap.consent)) {
    fail(`${where}.consent must be self|signature|none|free-parameter|unknown`);
  }
  for (const key of ['documented', 'bounded']) {
    if (cap[key] !== undefined && cap[key] !== null && typeof cap[key] !== 'boolean') {
      fail(`${where}.${key} must be true|false|null (null = unchecked)`);
    }
  }
}

function validateGovernance(actorId, gov) {
  if (gov === undefined) return;
  if (!gov || typeof gov !== 'object' || Array.isArray(gov)) fail(`actor ${actorId}.governance must be an object`);
  for (const key of ['threshold', 'owners', 'timelockSeconds',
    'documentedThreshold', 'documentedTimelockSeconds']) {
    if (gov[key] !== undefined && gov[key] !== null
      && (!Number.isFinite(gov[key]) || gov[key] < 0)) {
      fail(`actor ${actorId}.governance.${key} must be a non-negative number or null`);
    }
  }
  if (Number.isFinite(gov.threshold) && Number.isFinite(gov.owners)
    && gov.threshold > gov.owners) {
    fail(`actor ${actorId}.governance threshold exceeds owners`);
  }
}

// Judge one capability cell. Returns {verdict, reasons[]}.
function judgeCapability(actor, cap) {
  const reasons = [];
  const effect = cap.effect || 'unknown';
  const harmful = HARMFUL_EFFECTS.has(effect);
  const overOthers = isNonEmptyString(cap.actsFor) && cap.actsFor !== actor.id
    && cap.actsFor !== actor.kind;
  const consent = cap.consent === undefined ? 'unknown' : cap.consent;
  const consentBound = consent === 'self' || consent === 'signature';

  // 1. Acting over someone else's assets/settlement with no consent
  //    binding is the Maxy candidate-4 shape: a free `filler`
  //    parameter lets anyone freeze an escrow in a solver's name.
  //    The discriminator is who holds the power: an unprivileged
  //    actor (plain user), or anyone naming the victim through a
  //    free parameter. A privileged actor with consent=none (owner
  //    pause, oracle push) is the normal trust-assumption shape and
  //    is judged by the governance/bounded/documented rules below,
  //    not flagged here — trusted is not the same as flagged.
  const unprivileged = actor.kind === 'user' && (actor.roles || []).length === 0;
  if (harmful && overOthers
    && (consent === 'free-parameter' || (consent === 'none' && unprivileged))) {
    reasons.push(
      `${actor.kind} can ${effect} over ${cap.actsFor} with consent=${consent}`
      + ' — no signature/self binding, so a third party bears the impact',
    );
    return { verdict: 'flagged', reasons };
  }

  // 2. Governance concentration / docs-vs-live discrepancy, judged
  //    on the actor's governance record when this capability is a
  //    governance-grade power (upgrade / rule change / fund move).
  const gov = actor.governance;
  if (gov && ['upgrade-code', 'change-rules', 'move-funds', 'pause-system'].includes(effect)) {
    let flagged = false;
    if (gov.threshold === 1 && gov.owners === 1) {
      reasons.push('governance is 1-of-1: a single key holds this power');
      flagged = true;
    }
    if (Number.isFinite(gov.documentedThreshold) && Number.isFinite(gov.threshold)
      && gov.threshold < gov.documentedThreshold) {
      reasons.push(
        `live threshold ${gov.threshold} is below documented ${gov.documentedThreshold}`,
      );
      flagged = true;
    }
    if (gov.timelockSeconds === 0 && Number.isFinite(gov.documentedTimelockSeconds)
      && gov.documentedTimelockSeconds > 0) {
      reasons.push(
        `timelock is 0 against a documented ${gov.documentedTimelockSeconds}s delay`,
      );
      flagged = true;
    }
    if (flagged) return { verdict: 'flagged', reasons };
  }

  // 3. Unbounded privileged fund movement: an owner/admin who can
  //    move funds to an arbitrary destination with no bound and no
  //    timelock/multisig evidence is flagged even if documented —
  //    documentation does not bound a drain.
  const privileged = ['owner', 'admin', 'governance', 'operator', 'treasury']
    .includes(actor.kind) || (actor.roles || []).length > 0;
  if (privileged && (effect === 'move-funds' || effect === 'seize-funds')
    && cap.bounded === false && cap.arbitraryDestination === true) {
    reasons.push('privileged actor can move funds to an arbitrary destination, unbounded');
    return { verdict: 'flagged', reasons };
  }

  // 4. Unchecked facts cannot clear a harmful capability.
  const unchecked = [];
  if (harmful && consent === 'unknown' && overOthers) unchecked.push('consent binding');
  if (harmful && (cap.documented === undefined || cap.documented === null)) {
    unchecked.push('whether this trust is documented');
  }
  if (harmful && (cap.bounded === undefined || cap.bounded === null)) {
    unchecked.push('bounds on the capability');
  }
  if (!isNonEmptyString(cap.evidence)) unchecked.push('evidence pin');
  if (unchecked.length > 0 && (harmful || effect === 'unknown')) {
    reasons.push(`unchecked: ${unchecked.join(', ')}`);
    return { verdict: 'needs-evidence', reasons };
  }

  // 5. Documented + bounded + evidenced harmful power = trust
  //    assumption, stated plainly, not a finding.
  if (harmful) {
    if (cap.documented === true && cap.bounded === true) {
      reasons.push('documented and bounded trust assumption');
      if (gov && Number.isFinite(gov.threshold) && gov.threshold > 1) {
        reasons.push(`threshold ${gov.threshold}-of-${gov.owners}`);
      }
      if (gov && Number.isFinite(gov.timelockSeconds) && gov.timelockSeconds > 0) {
        reasons.push(`timelock ${gov.timelockSeconds}s`);
      }
      return { verdict: 'by-design', reasons };
    }
    // Harmful, evidenced, but undocumented or unbounded in a way
    // rule 3 did not catch (e.g. unbounded pause, undocumented
    // oracle): not clean, not yet a finding — needs the docs check.
    reasons.push(
      `harmful capability with documented=${cap.documented} bounded=${cap.bounded}`
      + ' — trust assumption not established as by-design',
    );
    return { verdict: 'needs-evidence', reasons };
  }

  // 6. Non-harmful: own-asset / consent-bound / read-only.
  if (consentBound) reasons.push(`consent-bound (${consent}), own position only`);
  else if (effect === 'read-only' || effect === 'own-funds') reasons.push(`${effect} only`);
  else reasons.push('no third-party effect recorded');
  return { verdict: 'clean', reasons };
}

function impactText(actor, cap, mode) {
  if (isNonEmptyString(cap[mode === 'malicious' ? 'maliciousImpact' : 'carelessImpact'])) {
    return cap[mode === 'malicious' ? 'maliciousImpact' : 'carelessImpact'];
  }
  const effect = cap.effect || 'unknown';
  const target = isNonEmptyString(cap.actsFor) ? cap.actsFor : 'the system';
  if (mode === 'malicious') {
    return HARMFUL_EFFECTS.has(effect)
      ? `deliberately ${effect} over ${target}`
      : `abuses ${cap.name}; no third-party effect recorded`;
  }
  return HARMFUL_EFFECTS.has(effect)
    ? `mistaken/compromised key triggers ${effect} over ${target}`
    : `mistake in ${cap.name}; impact limited to own position`;
}

// Scan Solidity-ish source for actor shapes. Returns discovered
// actors (kind + evidence lines) — absence from this list means
// "not found by these patterns", which buildActorTrustMap reports
// as unknown, never as proof the actor does not exist.
function enumerateActorsFromSource(source) {
  if (!isNonEmptyString(source)) fail('source must be a non-empty string');
  const lines = source.split('\n');
  const found = new Map();
  const add = (kind, role, lineNo, text) => {
    const key = role ? `role:${role}` : kind;
    if (!found.has(key)) {
      found.set(key, { kind: role ? 'role' : kind, roles: role ? [role] : [], evidence: [] });
    }
    found.get(key).evidence.push(`line ${lineNo}: ${text.trim().slice(0, 120)}`);
  };
  const kindWord = {
    owner: 'owner', admin: 'admin', keeper: 'keeper', relayer: 'relayer',
    oracle: 'oracle', solver: 'solver', guardian: 'guardian',
    pauser: 'pauser', operator: 'operator', treasury: 'treasury',
    governance: 'governance', governor: 'governance',
  };
  lines.forEach((line, i) => {
    const n = i + 1;
    if (/\bonlyOwner\b/.test(line)) add('owner', null, n, line);
    for (const m of line.matchAll(/\bonlyRole\(\s*([A-Z][A-Z0-9_]*)\s*\)/g)) add('role', m[1], n, line);
    for (const m of line.matchAll(/\bhasRole\(\s*([A-Z][A-Z0-9_]*)\s*,/g)) add('role', m[1], n, line);
    // address state vars / params named after an actor kind, e.g.
    // `address public keeper;`, `address oracle_`, `address filler`
    // (filler is the Maxy solver-alias: anyone naming a solver).
    for (const m of line.matchAll(/\baddress(?:\s+payable)?\s+(?:public\s+|private\s+|internal\s+|immutable\s+|constant\s+)*([A-Za-z_][A-Za-z0-9_]*)/g)) {
      const name = m[1].replace(/_+$/, '').toLowerCase();
      if (kindWord[name]) add(kindWord[name], null, n, line);
      else if (name === 'filler') add('solver', null, n, line);
    }
    // A public/external function with no access modifier is callable
    // by the plain user actor.
    if (/\bfunction\s+\w+\s*\([^)]*\)\s+(?:external|public)\b/.test(line)
      && !/\bonly[A-Z]/.test(line)) {
      add('user', null, n, line);
    }
  });
  return [...found.values()];
}

function buildActorTrustMap(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    fail('input must be an object {actors, expectedKinds?, source?}');
  }
  const actors = input.actors === undefined ? [] : input.actors;
  if (!Array.isArray(actors)) fail('actors must be an array');
  const expectedKinds = input.expectedKinds === undefined
    ? [...DEFAULT_EXPECTED_KINDS] : input.expectedKinds;
  if (!Array.isArray(expectedKinds)
    || expectedKinds.some((k) => !ACTOR_KINDS.includes(k))) {
    fail(`expectedKinds must be a subset of ${ACTOR_KINDS.join('|')}`);
  }

  const seenIds = new Set();
  const matrix = actors.map((actor, ai) => {
    if (!actor || typeof actor !== 'object' || Array.isArray(actor)) {
      fail(`actors[${ai}] must be an object`);
    }
    if (!isNonEmptyString(actor.id)) fail(`actors[${ai}].id is required`);
    if (seenIds.has(actor.id)) fail(`duplicate actor id ${actor.id}`);
    seenIds.add(actor.id);
    if (!ACTOR_KINDS.includes(actor.kind)) {
      fail(`actor ${actor.id}.kind must be one of ${ACTOR_KINDS.join('|')}`);
    }
    if (actor.roles !== undefined
      && (!Array.isArray(actor.roles) || actor.roles.some((r) => !isNonEmptyString(r)))) {
      fail(`actor ${actor.id}.roles must be an array of role names`);
    }
    validateGovernance(actor.id, actor.governance);
    const capabilities = actor.capabilities === undefined ? [] : actor.capabilities;
    if (!Array.isArray(capabilities)) fail(`actor ${actor.id}.capabilities must be an array`);
    const cells = capabilities.map((cap, ci) => {
      validateCapability(actor.id, cap, ci);
      const { verdict, reasons } = judgeCapability(actor, cap);
      return {
        capability: cap.name,
        effect: cap.effect || 'unknown',
        actsFor: cap.actsFor || null,
        consent: cap.consent === undefined ? 'unknown' : cap.consent,
        maliciousImpact: impactText(actor, cap, 'malicious'),
        carelessImpact: impactText(actor, cap, 'careless'),
        verdict,
        reasons,
        evidence: cap.evidence || null,
      };
    });
    const actorVerdict = cells.length === 0
      ? 'needs-evidence'
      : cells.reduce((worst, c) => (SEVERITY[c.verdict] > SEVERITY[worst] ? c.verdict : worst), 'clean');
    return {
      id: actor.id,
      kind: actor.kind,
      roles: actor.roles || [],
      governance: actor.governance || null,
      cells,
      verdict: actorVerdict,
      ...(cells.length === 0
        ? { note: 'enumerated but no capability recorded — unchecked, not clean' }
        : {}),
    };
  });

  // Source scan, when supplied, can only ADD discovered actor kinds;
  // a kind found in source but absent from the structured actors is
  // unenumerated-in-detail and therefore unknown, not clean.
  let sourceActors = null;
  if (input.source !== undefined) sourceActors = enumerateActorsFromSource(input.source);

  const enumeratedKinds = new Set(matrix.map((a) => a.kind));
  const unknownActors = [];
  for (const kind of expectedKinds) {
    if (!enumeratedKinds.has(kind)) {
      unknownActors.push({
        kind,
        status: 'unknown',
        reason: `expected actor kind ${kind} was not enumerated — unknown, not clean`,
      });
    }
  }
  if (sourceActors) {
    for (const found of sourceActors) {
      const covered = found.kind === 'role'
        ? matrix.some((a) => (a.roles || []).includes(found.roles[0]))
        : enumeratedKinds.has(found.kind);
      if (!covered) {
        unknownActors.push({
          kind: found.kind,
          roles: found.roles,
          status: 'unknown',
          reason: 'present in source but not enumerated with capabilities — unknown, not clean',
          evidence: found.evidence,
        });
      }
    }
  }

  const counts = { flagged: 0, 'needs-evidence': 0, 'by-design': 0, clean: 0 };
  for (const row of matrix) for (const cell of row.cells) counts[cell.verdict] += 1;

  let overall;
  if (counts.flagged > 0) overall = 'flagged';
  else if (unknownActors.length > 0 || counts['needs-evidence'] > 0
    || matrix.some((a) => a.verdict === 'needs-evidence')) overall = 'unknown';
  else if (counts['by-design'] > 0) overall = 'by-design';
  else if (matrix.length > 0) overall = 'clean';
  else overall = 'unknown';

  return {
    status: overall,
    complete: unknownActors.length === 0,
    counts,
    unknownActors,
    matrix,
    ...(sourceActors ? { sourceActors } : {}),
    note: 'trust map only, not a finding: flagged cells are where a '
      + 'candidate or a docs-vs-live discrepancy lives; by-design cells '
      + 'are stated trust assumptions; unknown actors are unenumerated, '
      + 'never clean.',
  };
}

function renderTrustMapMarkdown(result) {
  const lines = [
    '# Actor trust map',
    '',
    `Status: ${result.status}. Complete enumeration: ${result.complete}. ${result.note}`,
    '',
  ];
  for (const row of result.matrix) {
    lines.push(`## ${row.id} (${row.kind}${row.roles.length ? `, roles ${row.roles.join(', ')}` : ''}) — ${row.verdict}`);
    if (row.note) lines.push(`- ${row.note}`);
    for (const cell of row.cells) {
      lines.push(`- **${cell.capability}** [${cell.verdict}] effect=${cell.effect}`
        + `${cell.actsFor ? ` actsFor=${cell.actsFor}` : ''} consent=${cell.consent}`);
      lines.push(`  - malicious: ${cell.maliciousImpact}`);
      lines.push(`  - careless: ${cell.carelessImpact}`);
      for (const reason of cell.reasons) lines.push(`  - ${reason}`);
      if (cell.evidence) lines.push(`  - evidence: ${cell.evidence}`);
    }
    lines.push('');
  }
  if (result.unknownActors.length > 0) {
    lines.push('## Unknown actors (fail-closed, not clean)');
    for (const u of result.unknownActors) {
      lines.push(`- ${u.kind}${u.roles && u.roles.length ? ` (${u.roles.join(', ')})` : ''}: ${u.reason}`);
    }
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  buildActorTrustMap,
  enumerateActorsFromSource,
  renderTrustMapMarkdown,
  ACTOR_KINDS,
  DEFAULT_EXPECTED_KINDS,
  VERDICTS,
};
