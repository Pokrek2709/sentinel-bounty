'use strict';
// Caller-guard proof for library entrypoints (round 268).
//
// OFFLINE by construction. A public/external library function is
// delegatecall code: its real entrypoints are its callers. The
// parallel-array detector (r242/r257) treats the library function as
// an entry and flags arrays no caller was proven to length-check.
// Round 257 narrowed the Aave FlashLoanLogic site to
// params.interestRateModes; this helper makes the remaining question
// mechanical: does EVERY enumerated caller length-guard EVERY
// parallel array before the call?
//
// Verdicts (fail-closed):
//   protected     at least one caller enumerated, every caller has a
//                 pinned length-equality guard covering all arrays
//   not-protected at least one enumerated caller lacks a guard for
//                 some array (the Aave Pool.flashLoan shape: assets
//                 and amounts validated, interestRateModes passed
//                 through unchecked) — the finding stands
//   unverified    no callers enumerated, or a caller/guard lacks its
//                 source pin — absence of evidence is not protection
// A guard covering a subset protects only that subset; the verdict
// names the unguarded arrays per caller so the next round knows
// exactly what a caller-side fix must add.

function isPinnedString(v) { return typeof v === 'string' && v.trim().length > 0; }

function evaluateCallerGuardProof(input) {
  if (!input || typeof input !== 'object') throw new Error('input must be an object');
  if (!Array.isArray(input.arrays) || input.arrays.length < 2) {
    throw new Error('arrays must list at least two parallel arrays');
  }
  if (!Array.isArray(input.callers)) throw new Error('callers must be an array');

  const reasons = [];
  if (input.callers.length === 0) {
    return {
      library: input.library || null, function: input.function || null,
      verdict: 'unverified', unguarded: [...input.arrays],
      reasons: [{ code: 'no-callers-enumerated',
        detail: 'no caller of the library entrypoint was enumerated; caller protection is unproven' }],
    };
  }

  let unverified = false;
  const unguardedAll = new Set();
  for (const caller of input.callers) {
    const label = `${caller.contract || '?'} .${caller.function || '?'}`.replace(' .', '.');
    if (!isPinnedString(caller.pin)) {
      unverified = true;
      reasons.push({ code: 'caller-unpinned', caller: label,
        detail: `caller ${label} has no source pin` });
      continue;
    }
    const covered = new Set();
    for (const guard of caller.guards || []) {
      if (guard.kind !== 'length-equality' || !isPinnedString(guard.pin)) {
        unverified = true;
        reasons.push({ code: 'guard-unpinned-or-wrong-kind', caller: label,
          detail: `guard in ${label} is not a pinned length-equality guard` });
        continue;
      }
      for (const a of guard.arrays || []) covered.add(a);
    }
    const missing = input.arrays.filter((a) => !covered.has(a));
    for (const a of missing) unguardedAll.add(a);
    if (missing.length > 0) {
      reasons.push({ code: 'caller-missing-guard', caller: label,
        detail: `${label} does not length-guard ${missing.join(', ')} before the call` });
    }
  }

  const unguarded = [...unguardedAll].sort();
  const verdict = unguarded.length > 0 ? 'not-protected'
    : (unverified ? 'unverified' : 'protected');
  return {
    library: input.library || null, function: input.function || null,
    verdict, unguarded, reasons,
  };
}

module.exports = { evaluateCallerGuardProof };
