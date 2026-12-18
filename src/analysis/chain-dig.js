'use strict';
// Deep-dive chain digging (round 283): after a detector sweep,
// an experienced hunter does not read everything — they pick the
// one to three WEIRDEST functions and dig one chain all the way:
// who can call it, what state the attacker can move, in what
// transaction order, and exactly where the chain would break.
// This module makes that mode mechanical and fail-closed.
//
// Two halves, both pure functions, zero I/O, zero network:
//
// 1. Anomaly selection. The operator encodes sweep results as
//    structured per-function records (guards, state writes,
//    external calls, fund movement — read from source, never
//    fetched). scoreAnomaly() scores the oddness shape, not the
//    detector count: an unusual/absent guard, a state write with
//    no check, and an external call on the fund path are the
//    three 30-point signals; reachable fund-moving surface is
//    10. selectAnomalies() ranks deterministically and returns
//    at most 3 functions at or above the dig threshold — and
//    returns none, honestly, when nothing is weird enough.
//    Unknown fields earn 0, lower confidence, and widen
//    scoreCeiling (the r282 fail-closed data rule); an omitted
//    field means "not checked", an empty array means "checked,
//    none present". Invalid input throws.
//
// 2. Chain digging + the pre-draft gate (round 237). A dug
//    chain is a structured record: caller, manipulable state,
//    ordered tx sequence, break points, impact — every claim
//    pinned file:line. validateChainDig() returns exactly one
//    of chain-intact / chain-broken / chain-unknown. A broken
//    chain (privileged-only caller, a forced/unreachable step,
//    state the attacker cannot move, a break point proven
//    broken) is NOT a candidate, however polished the draft;
//    an unknown chain (missing pin, unproven reachability) is
//    not a candidate either. Only chain-intact passes TO the
//    pre-draft gate via validateChainWithPreDraft(), and only
//    intact + gate-pass is ok. renderReachableSequence()
//    renders an intact chain as the gate's "Reachable sequence"
//    section and refuses to render a broken/unknown one, so a
//    dead chain cannot be dressed up as reachable prose. The
//    dig template deliberately fails the gate (placeholders,
//    no pins, verdict needs-evidence).
//
// The helper judges the shape and completeness of the
// operator's evidence, never its truth: an intact verdict
// means the chain is pinned and internally reachable as
// recorded, not that the finding is real. PoC and human review
// still decide that.

const { validatePreDraftGate } = require('./pre-draft-gate');

// Same pin shape the pre-draft gate accepts, so a rendered
// reachable sequence passes its pin check by construction.
const PIN = /^[\w./-]+\.(?:rs|sol|tsx|jsx|js|ts|py|go|move):\d+(?:-\d+)?$/;
const VISIBILITIES = Object.freeze(['external', 'public', 'internal', 'private']);
const GUARD_KINDS = Object.freeze([
  'access-control', 'reentrancy', 'pause', 'input-validation', 'signature', 'custom',
]);
const STRONG_GUARDS = Object.freeze(['access-control', 'reentrancy', 'signature']);
const CALL_KINDS = Object.freeze([
  'call', 'delegatecall', 'transfer', 'token-transfer', 'oracle-read', 'callback', 'staticcall',
]);
const BREAK_STATUSES = Object.freeze(['intact', 'broken', 'unknown']);
const WEIGHTS = Object.freeze({ guard: 30, stateWrite: 30, externalCall: 30, surface: 10 });
const DEFAULT_LIMIT = 3;
const DEFAULT_MIN_SCORE = 35;

function fail(message) {
  throw new Error(`chain-dig: ${message}`);
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function checkNoUnknownFields(obj, field, allowed) {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) fail(`${field} has unknown field '${key}'`);
  }
}

function checkString(value, field) {
  if (typeof value !== 'string' || value.trim() === '') {
    fail(`${field} must be a non-empty string`);
  }
  return value;
}

function checkBoolOrNull(value, field) {
  if (value !== true && value !== false && value !== null && value !== undefined) {
    fail(`${field} must be true, false, or null (null = not checked)`);
  }
  return value === undefined ? null : value;
}

function signal(name, status, points, reason) {
  return { signal: name, status, points, weight: WEIGHTS[name], reason };
}

// --- anomaly scoring -------------------------------------------------

function scoreGuard(fn) {
  if (fn.guards === undefined) {
    return signal('guard', 'unknown', 0, 'guards not checked (field omitted)');
  }
  if (!Array.isArray(fn.guards)) fail('guards must be an array (empty = checked, none present)');
  for (const [i, guard] of fn.guards.entries()) {
    if (!isPlainObject(guard)) fail(`guards[${i}] must be an object`);
    checkNoUnknownFields(guard, `guards[${i}]`, ['kind', 'unusual', 'note']);
    if (!GUARD_KINDS.includes(guard.kind)) {
      fail(`guards[${i}].kind must be one of ${GUARD_KINDS.join('|')}`);
    }
    if (guard.unusual !== undefined && typeof guard.unusual !== 'boolean') {
      fail(`guards[${i}].unusual must be a boolean`);
    }
    if (guard.note !== undefined) checkString(guard.note, `guards[${i}].note`);
  }
  const reachable = fn.visibility === 'external' || fn.visibility === 'public';
  if (fn.guards.length === 0) {
    if (reachable) return signal('guard', 'known', 30, 'no guard at all on a reachable function');
    if (fn.visibility === undefined) {
      return signal('guard', 'partial', 20, 'no guard, and visibility not checked');
    }
    return signal('guard', 'known', 12, 'no guard, but internal/private (caller decides)');
  }
  const unusual = fn.guards.filter((g) => g.unusual === true || g.kind === 'custom');
  const strong = fn.guards.filter((g) => STRONG_GUARDS.includes(g.kind) && g.unusual !== true);
  if (unusual.length === fn.guards.length) {
    return signal('guard', 'known', 24, 'only custom/unusual guard(s) — semantics unproven, dig the guard itself');
  }
  if (unusual.length > 0) {
    return signal('guard', 'known', 14, 'unusual guard alongside standard guard(s)');
  }
  if (strong.length > 0) {
    return signal('guard', 'known', 4, 'standard strong guard present');
  }
  return signal('guard', 'known', 12, 'only weak guard(s) (pause / input-validation), no access control');
}

function scoreStateWrites(fn) {
  if (fn.stateWrites === undefined) {
    return signal('stateWrite', 'unknown', 0, 'state writes not checked (field omitted)');
  }
  if (!Array.isArray(fn.stateWrites)) fail('stateWrites must be an array (empty = checked, none present)');
  for (const [i, write] of fn.stateWrites.entries()) {
    if (!isPlainObject(write)) fail(`stateWrites[${i}] must be an object`);
    checkNoUnknownFields(write, `stateWrites[${i}]`, ['variable', 'checked', 'valueBearing', 'note']);
    checkString(write.variable, `stateWrites[${i}].variable`);
    checkBoolOrNull(write.checked, `stateWrites[${i}].checked`);
    if (write.valueBearing !== undefined && typeof write.valueBearing !== 'boolean') {
      fail(`stateWrites[${i}].valueBearing must be a boolean`);
    }
    if (write.note !== undefined) checkString(write.note, `stateWrites[${i}].note`);
  }
  if (fn.stateWrites.length === 0) {
    return signal('stateWrite', 'known', 0, 'checked: writes no state');
  }
  const unchecked = fn.stateWrites.filter((w) => w.checked === false);
  if (unchecked.length > 0) {
    const valueBearing = unchecked.some((w) => w.valueBearing === true);
    return signal(
      'stateWrite', 'known', valueBearing ? 30 : 26,
      `state write without a check: ${unchecked.map((w) => w.variable).join(', ')}${valueBearing ? ' (value-bearing)' : ''}`,
    );
  }
  if (fn.stateWrites.some((w) => w.checked === null || w.checked === undefined)) {
    return signal('stateWrite', 'partial', 15, 'state write(s) present, check status not verified');
  }
  return signal('stateWrite', 'known', 4, 'state writes present, all checked');
}

function scoreExternalCalls(fn) {
  if (fn.externalCalls === undefined) {
    return signal('externalCall', 'unknown', 0, 'external calls not checked (field omitted)');
  }
  if (!Array.isArray(fn.externalCalls)) fail('externalCalls must be an array (empty = checked, none present)');
  for (const [i, call] of fn.externalCalls.entries()) {
    if (!isPlainObject(call)) fail(`externalCalls[${i}] must be an object`);
    checkNoUnknownFields(call, `externalCalls[${i}]`, ['kind', 'inFundPath', 'checkedReturn', 'target', 'note']);
    if (!CALL_KINDS.includes(call.kind)) {
      fail(`externalCalls[${i}].kind must be one of ${CALL_KINDS.join('|')}`);
    }
    checkBoolOrNull(call.inFundPath, `externalCalls[${i}].inFundPath`);
    checkBoolOrNull(call.checkedReturn, `externalCalls[${i}].checkedReturn`);
    if (call.target !== undefined) checkString(call.target, `externalCalls[${i}].target`);
    if (call.note !== undefined) checkString(call.note, `externalCalls[${i}].note`);
  }
  if (fn.externalCalls.length === 0) {
    return signal('externalCall', 'known', 0, 'checked: no external call');
  }
  const fundPath = fn.externalCalls.filter((c) => c.inFundPath === true);
  if (fundPath.length > 0) {
    const dangerous = fundPath.some(
      (c) => c.checkedReturn === false || c.kind === 'delegatecall' || c.kind === 'callback',
    );
    const uncheckedKnown = fundPath.some(
      (c) => c.checkedReturn === null || c.checkedReturn === undefined,
    );
    // A checked ordinary transfer on the fund path is normal
    // DeFi shape, not an anomaly; the oddness is the unchecked
    // return / delegatecall / callback, or not knowing.
    const points = dangerous ? 30 : (uncheckedKnown ? 22 : 14);
    return signal(
      'externalCall', uncheckedKnown && !dangerous ? 'partial' : 'known', points,
      `external call on the fund path (${fundPath.map((c) => c.kind).join(', ')})${dangerous ? ' with unchecked return / delegatecall / callback' : ''}`,
    );
  }
  if (fn.externalCalls.some((c) => c.inFundPath === null || c.inFundPath === undefined)) {
    return signal('externalCall', 'partial', 12, 'external call present, fund-path status not verified');
  }
  const delegate = fn.externalCalls.some((c) => c.kind === 'delegatecall');
  return signal('externalCall', 'known', delegate ? 8 : 5, 'external call off the fund path');
}

function scoreSurface(fn) {
  const movesFunds = checkBoolOrNull(fn.movesFunds, 'movesFunds');
  const reachable = fn.visibility === 'external' || fn.visibility === 'public';
  if (movesFunds === null) {
    return signal('surface', 'unknown', 0, 'fund movement not checked');
  }
  if (movesFunds) {
    if (reachable) return signal('surface', 'known', 10, 'reachable and moves funds');
    if (fn.visibility === undefined) {
      return signal('surface', 'partial', 8, 'moves funds, visibility not checked');
    }
    return signal('surface', 'known', 6, 'moves funds behind an internal/private surface');
  }
  return signal('surface', 'known', reachable ? 3 : 1, 'reachable, moves no funds');
}

function digQuestions(signals) {
  const questions = [];
  const byName = Object.fromEntries(signals.map((s) => [s.signal, s]));
  if (byName.guard.points >= 14) {
    questions.push('Caller: who exactly can call this, and what does the guard actually prove? Pin the guard.');
  }
  if (byName.stateWrite.points >= 15) {
    questions.push('State: which written variable can an attacker move, and who reads it later on a fund path?');
  }
  if (byName.externalCall.points >= 12) {
    questions.push('Fund path: what does the external call control (target, amount, callback), and is state settled before it?');
  }
  if (questions.length === 0) {
    questions.push('Why is this function here at all — what would have to be true for it to matter?');
  }
  questions.push('Break point: name the one check/order fact that would kill the chain, and pin its evidence.');
  return questions;
}

function scoreAnomaly(fn) {
  if (!isPlainObject(fn)) fail('function record must be an object');
  checkNoUnknownFields(fn, 'function record', [
    'name', 'file', 'line', 'visibility', 'guards', 'stateWrites',
    'externalCalls', 'movesFunds', 'detectorFindings', 'note',
  ]);
  checkString(fn.name, 'name');
  checkString(fn.file, 'file');
  if (!Number.isInteger(fn.line) || fn.line < 1) fail('line must be an integer >= 1');
  if (fn.visibility !== undefined && !VISIBILITIES.includes(fn.visibility)) {
    fail(`visibility must be one of ${VISIBILITIES.join('|')}`);
  }
  if (fn.detectorFindings !== undefined
    && (!Number.isInteger(fn.detectorFindings) || fn.detectorFindings < 0)) {
    fail('detectorFindings must be an integer >= 0');
  }
  if (fn.note !== undefined) checkString(fn.note, 'note');

  const signals = [
    scoreGuard(fn), scoreStateWrites(fn), scoreExternalCalls(fn), scoreSurface(fn),
  ];
  const score = signals.reduce((sum, s) => sum + s.points, 0);
  const knownWeight = signals.reduce((sum, s) => {
    if (s.status === 'known') return sum + s.weight;
    if (s.status === 'partial') return sum + s.weight / 2;
    return sum;
  }, 0);
  const confidence = knownWeight / 100;
  const unknownWeight = signals.reduce(
    (sum, s) => sum + (s.status === 'unknown' ? s.weight : s.status === 'partial' ? s.weight / 2 : 0),
    0,
  );
  // Detector count is context, deliberately unscored: a noisy
  // function is not a weird function.
  let band = score >= 50 ? 'dig' : score >= DEFAULT_MIN_SCORE ? 'watch' : 'skip';
  if (band === 'dig' && confidence < 0.5) band = 'watch';
  return {
    name: fn.name,
    file: fn.file,
    line: fn.line,
    pin: `${fn.file}:${fn.line}`,
    score,
    scoreCeiling: Math.min(100, score + unknownWeight),
    confidence,
    band,
    detectorFindings: fn.detectorFindings === undefined ? null : fn.detectorFindings,
    signals,
    digQuestions: digQuestions(signals),
  };
}

function selectAnomalies(functions, options = {}) {
  if (!Array.isArray(functions)) fail('sweep input must be an array of function records');
  if (!isPlainObject(options)) fail('options must be an object');
  checkNoUnknownFields(options, 'options', ['limit', 'minScore']);
  const limit = options.limit === undefined ? DEFAULT_LIMIT : options.limit;
  const minScore = options.minScore === undefined ? DEFAULT_MIN_SCORE : options.minScore;
  if (!Number.isInteger(limit) || limit < 1 || limit > 3) {
    fail('limit must be an integer 1-3 (deep-dive mode digs one to three chains, never a list)');
  }
  if (typeof minScore !== 'number' || !Number.isFinite(minScore) || minScore < 0 || minScore > 100) {
    fail('minScore must be a number 0-100');
  }
  const ranked = functions.map(scoreAnomaly).sort((a, b) => (
    b.score - a.score
    || b.confidence - a.confidence
    || a.pin.localeCompare(b.pin)
    || a.name.localeCompare(b.name)
  )).map((entry, i) => ({ rank: i + 1, ...entry }));
  const selected = ranked.filter((entry) => entry.score >= minScore).slice(0, limit);
  return {
    selected,
    ranked,
    limit,
    minScore,
    note: selected.length === 0
      ? 'nothing at or above the dig threshold — do not force a dig; widen the sweep or lower minScore deliberately'
      : `dig ${selected.length} chain(s) in rank order; a broken chain is a result, not a candidate`,
  };
}

// --- chain record ------------------------------------------------------

function checkPin(value, field, errors) {
  if (value === null || value === undefined) {
    errors.push(`${field}: no evidence pin`);
    return false;
  }
  if (typeof value !== 'string' || !PIN.test(value)) {
    errors.push(`${field}: evidence "${value}" is not a file:line pin`);
    return false;
  }
  return true;
}

function validateChainDig(chain) {
  if (!isPlainObject(chain)) fail('chain record must be an object');
  checkNoUnknownFields(chain, 'chain record', [
    'candidate', 'precondition', 'caller', 'manipulableState',
    'txSequence', 'breakPoints', 'impact',
  ]);
  const errors = [];
  const breakReasons = [];
  const warnings = [];
  const checks = {};

  // Candidate + precondition.
  if (!isPlainObject(chain.candidate)) {
    errors.push('candidate: missing {name, file, line}');
    checks.candidate = { ok: false };
  } else {
    checkNoUnknownFields(chain.candidate, 'candidate', ['name', 'file', 'line']);
    const ok = typeof chain.candidate.name === 'string' && chain.candidate.name.trim() !== ''
      && typeof chain.candidate.file === 'string' && chain.candidate.file.trim() !== ''
      && Number.isInteger(chain.candidate.line) && chain.candidate.line >= 1;
    if (!ok) errors.push('candidate: name/file must be non-empty and line an integer >= 1');
    checks.candidate = { ok };
  }
  if (typeof chain.precondition !== 'string' || chain.precondition.trim() === '') {
    errors.push('precondition: initial state not stated');
    checks.precondition = { ok: false };
  } else {
    checks.precondition = { ok: true };
  }

  // Caller.
  if (!isPlainObject(chain.caller)) {
    errors.push('caller: missing — who can call this is unproven');
    checks.caller = { ok: false };
  } else {
    checkNoUnknownFields(chain.caller, 'caller', [
      'description', 'reachableByUnprivileged', 'evidence', 'guardNote',
    ]);
    const before = errors.length;
    if (typeof chain.caller.description !== 'string' || chain.caller.description.trim() === '') {
      errors.push('caller.description: missing');
    }
    const reachable = checkBoolOrNull(
      chain.caller.reachableByUnprivileged, 'caller.reachableByUnprivileged',
    );
    if (reachable === false) {
      breakReasons.push('caller is privileged-only — no unprivileged path into the chain');
    } else if (reachable === null) {
      errors.push('caller.reachableByUnprivileged: not checked (null)');
    }
    checkPin(chain.caller.evidence, 'caller.evidence', errors);
    checks.caller = { ok: errors.length === before && reachable === true };
  }

  // Manipulable state.
  if (!Array.isArray(chain.manipulableState) || chain.manipulableState.length === 0) {
    errors.push('manipulableState: no attacker-movable state recorded');
    checks.manipulableState = { ok: false };
  } else {
    let proven = 0;
    let allUnmovable = true;
    for (const [i, entry] of chain.manipulableState.entries()) {
      if (!isPlainObject(entry)) fail(`manipulableState[${i}] must be an object`);
      checkNoUnknownFields(entry, `manipulableState[${i}]`, [
        'variable', 'attackerControlled', 'manipulation', 'evidence',
      ]);
      checkString(entry.variable, `manipulableState[${i}].variable`);
      const controlled = checkBoolOrNull(
        entry.attackerControlled, `manipulableState[${i}].attackerControlled`,
      );
      if (controlled !== false) allUnmovable = false;
      const pinErrors = [];
      const pinned = checkPin(entry.evidence, `manipulableState[${i}].evidence`, pinErrors);
      const described = typeof entry.manipulation === 'string' && entry.manipulation.trim() !== '';
      if (controlled === true && pinned && described) proven += 1;
      else if (controlled === true) errors.push(...pinErrors, ...(described ? [] : [`manipulableState[${i}].manipulation: missing`]));
      else if (controlled === null) warnings.push(`manipulableState[${i}] (${entry.variable}): attacker control not checked`);
    }
    if (allUnmovable) {
      breakReasons.push('recorded state is not attacker-movable — the chain has no lever');
    } else if (proven === 0) {
      errors.push('manipulableState: no entry proven attacker-controlled with a pin and a manipulation');
    }
    checks.manipulableState = { ok: proven > 0 && !allUnmovable };
  }

  // Tx sequence.
  if (!Array.isArray(chain.txSequence) || chain.txSequence.length < 2) {
    errors.push('txSequence: fewer than two ordered steps');
    checks.txSequence = { ok: false };
  } else {
    const before = errors.length;
    for (const [i, step] of chain.txSequence.entries()) {
      if (!isPlainObject(step)) fail(`txSequence[${i}] must be an object`);
      checkNoUnknownFields(step, `txSequence[${i}]`, ['action', 'actor', 'reachable', 'evidence']);
      checkString(step.action, `txSequence[${i}].action`);
      if (step.actor !== undefined) checkString(step.actor, `txSequence[${i}].actor`);
      const reachable = checkBoolOrNull(step.reachable, `txSequence[${i}].reachable`);
      if (reachable === false) {
        breakReasons.push(`txSequence step ${i + 1} is unreachable/forced out of order: ${step.action}`);
      } else if (reachable === null) {
        errors.push(`txSequence[${i}].reachable: not checked (null)`);
      }
      checkPin(step.evidence, `txSequence[${i}].evidence`, errors);
    }
    checks.txSequence = { ok: errors.length === before };
  }

  // Break points: the dig must name where the chain would die
  // and pin the evidence that it does not.
  if (!Array.isArray(chain.breakPoints) || chain.breakPoints.length === 0) {
    errors.push('breakPoints: none named — an unchallenged chain is an assertion');
    checks.breakPoints = { ok: false };
  } else {
    const before = errors.length;
    for (const [i, point] of chain.breakPoints.entries()) {
      if (!isPlainObject(point)) fail(`breakPoints[${i}] must be an object`);
      checkNoUnknownFields(point, `breakPoints[${i}]`, ['description', 'status', 'evidence']);
      checkString(point.description, `breakPoints[${i}].description`);
      if (!BREAK_STATUSES.includes(point.status)) {
        fail(`breakPoints[${i}].status must be one of ${BREAK_STATUSES.join('|')}`);
      }
      if (point.status === 'broken') {
        breakReasons.push(`break point proven broken: ${point.description}`);
      } else if (point.status === 'unknown') {
        errors.push(`breakPoints[${i}]: status unknown — ${point.description}`);
      }
      checkPin(point.evidence, `breakPoints[${i}].evidence`, errors);
    }
    checks.breakPoints = { ok: errors.length === before };
  }

  // Impact.
  if (!isPlainObject(chain.impact)
    || typeof chain.impact.description !== 'string'
    || chain.impact.description.trim() === '') {
    errors.push('impact: missing description of what the chain wins');
    checks.impact = { ok: false };
  } else {
    checkNoUnknownFields(chain.impact, 'impact', ['description', 'evidence']);
    const before = errors.length;
    if (chain.impact.evidence !== undefined) {
      checkPin(chain.impact.evidence, 'impact.evidence', errors);
    }
    checks.impact = { ok: errors.length === before };
  }

  const verdict = breakReasons.length > 0
    ? 'chain-broken'
    : errors.length > 0 ? 'chain-unknown' : 'chain-intact';
  return {
    ok: verdict === 'chain-intact',
    verdict,
    candidateEligible: verdict === 'chain-intact',
    checks,
    errors,
    breakReasons,
    warnings,
  };
}

// Render an intact chain as the pre-draft gate's reachable-
// sequence section. Refuses broken/unknown chains outright.
function renderReachableSequence(chain) {
  const result = validateChainDig(chain);
  if (!result.ok) {
    fail(`refusing to render a ${result.verdict} chain as a reachable sequence: ${[...result.breakReasons, ...result.errors].join('; ')}`);
  }
  const lines = [
    '## Reachable sequence',
    '',
    `Precondition / initial state: ${chain.precondition}`,
    '',
  ];
  chain.txSequence.forEach((step, i) => {
    const actor = step.actor ? `${step.actor}: ` : '';
    lines.push(`${i + 1}. ${actor}${step.action} (\`${step.evidence}\`).`);
  });
  lines.push(
    '',
    `Caller: ${chain.caller.description} (\`${chain.caller.evidence}\`).`,
    `Manipulable state: ${chain.manipulableState
      .filter((entry) => entry.attackerControlled === true)
      .map((entry) => `${entry.variable} — ${entry.manipulation} (\`${entry.evidence}\`)`)
      .join('; ')}.`,
    `Break point checked: ${chain.breakPoints
      .map((point) => `${point.description} (\`${point.evidence}\`)`)
      .join('; ')}.`,
    `Impact: ${chain.impact.description}`,
  );
  return `${lines.join('\n')}\n`;
}

// Dig template for one selected function. Deliberately fails
// the pre-draft gate: placeholders, no pins, needs-evidence.
function renderChainDigTemplate(selected) {
  if (!isPlainObject(selected)) fail('selected anomaly must be an object');
  checkString(selected.name, 'selected.name');
  const pin = typeof selected.pin === 'string' ? selected.pin : '<file>:<line>';
  const reasons = Array.isArray(selected.signals)
    ? selected.signals.filter((s) => s.points > 0)
      .map((s) => `- ${s.signal} ${s.points}/${s.weight}: ${s.reason}`)
    : [];
  const questions = Array.isArray(selected.digQuestions)
    ? selected.digQuestions.map((q) => `- ${q}`)
    : [];
  return [
    `# Chain dig: ${selected.name} (${pin})`,
    '',
    'Verdict: needs-evidence',
    '',
    '## Why this function (anomaly signals)',
    '',
    ...(reasons.length > 0 ? reasons : ['- <signal reasons from selectAnomalies>']),
    '',
    '## Dig questions',
    '',
    ...(questions.length > 0 ? questions : ['- <dig questions from selectAnomalies>']),
    '',
    '## Caller (pemanggil)',
    '',
    '- Who can call it, privileged or not: <answer>',
    '- Guard and what it actually proves: <answer>',
    '- Evidence pin: <file>:<line>',
    '',
    '## Manipulable state (state yang bisa digerakkan penyerang)',
    '',
    '- Variable: <name>; attacker-controlled: <true|false|null>',
    '- How the attacker moves it: <answer>',
    '- Evidence pin: <file>:<line>',
    '',
    '## Reachable sequence',
    '',
    'Precondition / initial state: <state before step 1>',
    '',
    '1. <tx step 1, actor + action> (<file>:<line>)',
    '2. <tx step 2, actor + action> (<file>:<line>)',
    '',
    '## Break point (titik putus)',
    '',
    '- The check/order fact that would kill this chain: <answer>',
    '- Status: <intact|broken|unknown>; evidence pin: <file>:<line>',
    '- A broken or unknown chain is NOT a candidate: record it',
    '  as a result and stop; do not polish it into a draft.',
    '',
    '## Impact',
    '',
    '- What the intact chain wins, and from whom: <answer>',
    '',
  ].join('\n');
}

// Integration with the round-237 pre-draft gate: broken and
// unknown chains never reach the gate and are never candidates,
// however complete the draft text is. An intact chain passes TO
// the gate; ok requires the gate to pass too.
function validateChainWithPreDraft(chain, draftText, auditDuplicateInput) {
  const chainResult = validateChainDig(chain);
  if (!chainResult.ok) {
    return {
      ok: false,
      verdict: chainResult.verdict,
      candidateEligible: false,
      chain: chainResult,
      preDraftGate: null,
      errors: [
        ...chainResult.breakReasons,
        ...chainResult.errors,
        `${chainResult.verdict}: not a candidate — pre-draft gate not run`,
      ],
    };
  }
  const preDraftGate = validatePreDraftGate(draftText, auditDuplicateInput);
  // Round 322: a source-proven, runtime-unconfirmed draft that
  // passes its entry checks is a candidate of that class —
  // eligible, never ok/submit-ready, submit needs a separate
  // explicit user word.
  const sourceProvenPassed = preDraftGate.gatePassed
    && preDraftGate.verdict === 'source-proven-runtime-unconfirmed';
  return {
    ok: preDraftGate.ok,
    verdict: preDraftGate.ok ? 'candidate'
      : (sourceProvenPassed
        ? 'source-proven-runtime-unconfirmed' : 'pre-draft-incomplete'),
    candidateEligible: true,
    submitRequiresUserWord: preDraftGate.submitRequiresUserWord,
    chain: chainResult,
    preDraftGate,
    errors: preDraftGate.errors,
  };
}

const CHAIN_DIG_TEMPLATE = `Chain-dig input templates (round 283, offline).

Sweep input for selectAnomalies: a JSON array of function
records read from source. Omit a field when not checked
(fail-closed unknown); use an empty array for checked-none;
use null for a sub-field whose status is unverified.

[
  {
    "name": "settle",
    "file": "contracts/Vault.sol",
    "line": 210,
    "visibility": "external",
    "guards": [{ "kind": "custom", "unusual": true, "note": "why it looks odd" }],
    "stateWrites": [{ "variable": "credit", "checked": false, "valueBearing": true }],
    "externalCalls": [{ "kind": "callback", "inFundPath": true, "checkedReturn": false }],
    "movesFunds": true,
    "detectorFindings": 0
  }
]

Guard kinds: ${GUARD_KINDS.join(' | ')}
Call kinds: ${CALL_KINDS.join(' | ')}

Chain record for validateChainDig: every claim pinned
file:line; reachable/attackerControlled false means the
chain is broken, null means unknown — both are not candidates.

{
  "candidate": { "name": "settle", "file": "contracts/Vault.sol", "line": 210 },
  "precondition": "<initial state>",
  "caller": {
    "description": "<who can call it>",
    "reachableByUnprivileged": true,
    "evidence": "contracts/Vault.sol:210"
  },
  "manipulableState": [{
    "variable": "credit",
    "attackerControlled": true,
    "manipulation": "<how the attacker moves it>",
    "evidence": "contracts/Vault.sol:214"
  }],
  "txSequence": [
    { "action": "<step 1>", "actor": "attacker", "reachable": true, "evidence": "contracts/Vault.sol:214" },
    { "action": "<step 2>", "actor": "attacker", "reachable": true, "evidence": "contracts/Vault.sol:226" }
  ],
  "breakPoints": [{
    "description": "<fact that would kill the chain>",
    "status": "intact",
    "evidence": "contracts/Vault.sol:218"
  }],
  "impact": { "description": "<what the chain wins>", "evidence": "contracts/Vault.sol:226" }
}
`;

module.exports = {
  WEIGHTS,
  DEFAULT_LIMIT,
  DEFAULT_MIN_SCORE,
  CHAIN_DIG_TEMPLATE,
  scoreAnomaly,
  selectAnomalies,
  validateChainDig,
  renderReachableSequence,
  renderChainDigTemplate,
  validateChainWithPreDraft,
};
