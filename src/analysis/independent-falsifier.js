'use strict';
// Independent falsifier (round 300): "kalau penulisnya tidak
// ikut menjelaskan, PoC-nya masih membuktikan?"
//
// Idea adopted from Plumb (Exploit-Garbage/Plumb, Apache-2.0) as
// an idea only, reimplemented here: a claim is not confirmed
// until someone/something that did not write it replays it blind
// — claim + evidence only, no author reasoning — and a negative
// control (the same PoC under the control condition) does NOT
// produce the effect. Plumb itself is not installed or run; its
// autonomous agents, public-target probing/exploit chaining,
// SSH lab and closed-source focus are rejected (see
// docs/independent-falsifier-r300.md).
//
// Why: the r237 pre-draft gate judges the draft text, r299 binds
// the evidence files by hash. Neither catches the author-shaped
// failure: a PoC that only "works" when the author narrates it,
// or an effect that also happens without the flaw (the control
// would have caught the r234 Exponent shape — the sequence was
// unreachable, so a blind replay from the stated precondition
// could not have produced the claimed effect). The falsifier is
// the A/B discipline the lab already uses for negative controls
// (r225), promoted to a gate on the word "confirmed".
//
// Mechanics:
//   buildBlindReplayPacket(claim)
//     Strips the claim to { claimId, statement, pocSteps,
//     expectedEffect, observationIds } — author reasoning,
//     notes, verdict and confidence are removed, and the packet
//     is deep-checked for leaked author-context keys; a leak is
//     an error, not a warning. The packet carries a SHA-256 so
//     the replay record can pin exactly what the falsifier saw.
//   runFalsifier({ claim, treatment, control, replayedBy, nowIso })
//     Runs the treatment runner and the negative-control runner,
//     each receiving ONLY the blind packet (control additionally
//     gets the control condition description). A runner that
//     throws records effectObserved: null — fail-closed, never
//     read as "no effect" for the treatment or as a clean
//     control.
//   evaluateFalsifier(record)
//     Fail-closed: blind replay present with author context
//     explicitly withheld, replayedBy named and not the claim
//     author, treatment effect observed and matching the
//     expected effect, negative control present with a stated
//     condition distinct from the treatment condition, and the
//     control effect NOT observed. A positive control falsifies
//     the claim shape: the effect happens anyway, so the PoC
//     proves nothing about the flaw.
//   validateConfirmedClaim(...)
//     Composes r237 + r299 receipt + falsifier. "Confirmed"
//     requires all three; any one failing names its errors.

const crypto = require('node:crypto');
const { validatePreDraftGateWithReceipt } = require('./evidence-receipt');

const AUTHOR_CONTEXT_KEYS = Object.freeze([
  'authorReasoning', 'reasoning', 'authorNotes', 'notes',
  'verdict', 'confidence', 'author', 'draftText',
]);

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function findAuthorContextLeaks(value, trail = '') {
  const leaks = [];
  if (Array.isArray(value)) {
    value.forEach((v, i) => leaks.push(...findAuthorContextLeaks(v, `${trail}[${i}]`)));
  } else if (isObj(value)) {
    for (const [key, v] of Object.entries(value)) {
      if (AUTHOR_CONTEXT_KEYS.includes(key)) leaks.push(`${trail}.${key}`);
      leaks.push(...findAuthorContextLeaks(v, `${trail}.${key}`));
    }
  }
  return leaks;
}

// claim: { claimId, statement, poc: { steps: [...] } | pocSteps,
// expectedEffect, evidenceReceipt?, author?, authorReasoning?... }
// Returns the blind packet; throws on an incomplete claim or a
// leaked author-context key.
function buildBlindReplayPacket(claim) {
  if (!isObj(claim)) throw new Error('falsifier: claim must be an object');
  if (!nonEmptyString(claim.claimId)) throw new Error('falsifier: claim.claimId is required');
  if (!nonEmptyString(claim.statement)) {
    throw new Error('falsifier: claim.statement is required — the falsifier replays a stated claim, not a vibe');
  }
  const steps = Array.isArray(claim.pocSteps) ? claim.pocSteps
    : (isObj(claim.poc) && Array.isArray(claim.poc.steps) ? claim.poc.steps : []);
  if (steps.length === 0 || !steps.every(nonEmptyString)) {
    throw new Error('falsifier: claim needs non-empty pocSteps for a blind replay');
  }
  if (!nonEmptyString(claim.expectedEffect)) {
    throw new Error('falsifier: claim.expectedEffect is required — without it any outcome can be narrated as success');
  }
  const observationIds = isObj(claim.evidenceReceipt) &&
    Array.isArray(claim.evidenceReceipt.observations)
    ? claim.evidenceReceipt.observations
      .map((o) => (isObj(o) ? o.observationId || o.id : null))
      .filter(nonEmptyString)
    : (Array.isArray(claim.observationIds) ? claim.observationIds.filter(nonEmptyString) : []);
  const packet = {
    claimId: claim.claimId,
    statement: claim.statement,
    pocSteps: [...steps],
    expectedEffect: claim.expectedEffect,
    observationIds,
  };
  const leaks = findAuthorContextLeaks(packet);
  if (leaks.length > 0) {
    throw new Error(`falsifier: blind packet leaks author context at ${leaks.join(', ')}`);
  }
  return { ...packet, packetSha256: sha256(JSON.stringify(packet)) };
}

// Runs treatment + negative control through blind runners.
// treatment/control: async (packet) => ({ effectObserved,
// observedEffect }). Control runner also receives
// packet.controlCondition. Returns the falsifier record.
async function runFalsifier(input) {
  const record = isObj(input) ? input : {};
  const packet = buildBlindReplayPacket(record.claim);
  if (typeof record.treatment !== 'function' || typeof record.control !== 'function') {
    throw new Error('falsifier: treatment and control runners are both required — no control, no confirmation');
  }
  if (!nonEmptyString(record.controlCondition)) {
    throw new Error('falsifier: controlCondition is required — state what differs in the control');
  }
  async function run(runner, extra) {
    try {
      const out = await runner({ ...packet, ...extra });
      if (!isObj(out) || typeof out.effectObserved !== 'boolean') {
        return { effectObserved: null, observedEffect: null, runnerError: 'runner returned no boolean effectObserved' };
      }
      return {
        effectObserved: out.effectObserved,
        observedEffect: nonEmptyString(out.observedEffect) ? out.observedEffect : null,
      };
    } catch (err) {
      return {
        effectObserved: null, observedEffect: null,
        runnerError: String(err && err.message ? err.message : err),
      };
    }
  }
  const treatment = await run(record.treatment, { condition: 'treatment' });
  const control = await run(record.control, {
    condition: 'control',
    controlCondition: record.controlCondition,
  });
  return {
    claimId: packet.claimId,
    expectedEffect: packet.expectedEffect,
    packetSha256: packet.packetSha256,
    author: nonEmptyString(record.claim.author) ? record.claim.author : null,
    blindReplay: {
      replayedBy: nonEmptyString(record.replayedBy) ? record.replayedBy : null,
      replayedAt: record.nowIso || new Date().toISOString(),
      authorContextWithheld: true,
      treatmentCondition: nonEmptyString(record.treatmentCondition)
        ? record.treatmentCondition : 'as stated in the claim',
      effectObserved: treatment.effectObserved,
      observedEffect: treatment.observedEffect,
      ...(treatment.runnerError ? { runnerError: treatment.runnerError } : {}),
    },
    negativeControl: {
      condition: record.controlCondition,
      effectObserved: control.effectObserved,
      observedEffect: control.observedEffect,
      ...(control.runnerError ? { runnerError: control.runnerError } : {}),
    },
  };
}

function effectMatches(expected, observed) {
  if (!nonEmptyString(expected) || !nonEmptyString(observed)) return false;
  const norm = (s) => s.trim().toLowerCase();
  return norm(observed).includes(norm(expected)) ||
    norm(expected).includes(norm(observed));
}

// evaluateFalsifier(record) -> { ok, verdict, errors }
// verdict: 'survived' | 'falsified' | 'incomplete'
function evaluateFalsifier(record) {
  const errors = [];
  if (!isObj(record)) {
    return {
      ok: false, verdict: 'incomplete',
      errors: ['falsifier record missing — a claim is not confirmed before an independent falsifier survives it (r300)'],
    };
  }
  if (!nonEmptyString(record.claimId)) errors.push('falsifier.claimId missing');
  if (!nonEmptyString(record.expectedEffect)) {
    errors.push('falsifier.expectedEffect missing');
  }
  const replay = isObj(record.blindReplay) ? record.blindReplay : null;
  if (replay === null) {
    errors.push('blind replay missing: nobody replayed the claim without author context');
  } else {
    if (replay.authorContextWithheld !== true) {
      errors.push('blind replay does not state authorContextWithheld: true — a replay with the author narrating is not blind');
    }
    if (!nonEmptyString(replay.replayedBy)) {
      errors.push('blind replay replayedBy missing: name the independent replayer');
    } else if (nonEmptyString(record.author) && replay.replayedBy === record.author) {
      errors.push('blind replay was run by the claim author — not independent');
    }
    if (replay.effectObserved === null || replay.effectObserved === undefined) {
      errors.push(`blind replay treatment produced no verdict${replay.runnerError ? ` (${replay.runnerError})` : ''} — fail-closed, not read as success or failure of the flaw`);
    } else if (replay.effectObserved !== true) {
      errors.push('blind replay did NOT observe the claimed effect — the PoC does not reproduce without the author');
    } else if (!effectMatches(record.expectedEffect, replay.observedEffect)) {
      errors.push(
        `blind replay observed ${JSON.stringify(replay.observedEffect)}, ` +
        `which does not match the expected effect ${JSON.stringify(record.expectedEffect)}`);
    }
  }
  const control = isObj(record.negativeControl) ? record.negativeControl : null;
  let controlPositive = false;
  if (control === null) {
    errors.push('negative control missing: without an A/B control the effect proves nothing');
  } else {
    if (!nonEmptyString(control.condition)) {
      errors.push('negative control condition not stated');
    } else if (replay && nonEmptyString(replay.treatmentCondition) &&
        control.condition.trim() === replay.treatmentCondition.trim()) {
      errors.push('negative control condition is identical to the treatment condition — not a control');
    }
    if (control.effectObserved === null || control.effectObserved === undefined) {
      errors.push(`negative control produced no verdict${control.runnerError ? ` (${control.runnerError})` : ''} — fail-closed`);
    } else if (control.effectObserved === true) {
      controlPositive = true;
      errors.push(
        'negative control POSITIVE: the effect also happens under the ' +
        'control condition, so the PoC does not prove the flaw — claim falsified in this shape');
    }
  }
  const treatmentFailed = replay !== null && replay.effectObserved === false;
  return {
    ok: errors.length === 0,
    verdict: errors.length === 0 ? 'survived'
      : (controlPositive || treatmentFailed ? 'falsified' : 'incomplete'),
    claimId: nonEmptyString(record.claimId) ? record.claimId : null,
    errors,
  };
}

// The full confirmed-claim composition: r237 draft gate + r299
// evidence receipt + r300 falsifier, with claimId agreement
// between receipt and falsifier record.
function validateConfirmedClaim(input) {
  const record = isObj(input) ? input : {};
  const gate = validatePreDraftGateWithReceipt(
    record.draftText, record.auditDuplicate, record.receipt, record.receiptOptions);
  const falsifier = evaluateFalsifier(record.falsifier);
  const errors = [...gate.errors, ...falsifier.errors.map((e) => `falsifier: ${e}`)];
  if (isObj(record.receipt) && isObj(record.falsifier) &&
      nonEmptyString(record.receipt.claimId) &&
      nonEmptyString(record.falsifier.claimId) &&
      record.receipt.claimId !== record.falsifier.claimId) {
    errors.push(
      `claimId mismatch: receipt backs ${JSON.stringify(record.receipt.claimId)} ` +
      `but falsifier replayed ${JSON.stringify(record.falsifier.claimId)}`);
  }
  const ok = gate.ok && falsifier.ok && errors.length === 0;
  return {
    ok,
    confirmed: ok && gate.verdict === 'confirmed',
    verdict: gate.verdict,
    falsifierVerdict: falsifier.verdict,
    checks: { ...gate.checks, falsifier },
    errors,
  };
}

module.exports = {
  AUTHOR_CONTEXT_KEYS,
  buildBlindReplayPacket,
  runFalsifier,
  evaluateFalsifier,
  validateConfirmedClaim,
};
