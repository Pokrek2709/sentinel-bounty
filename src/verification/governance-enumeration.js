'use strict';
// Governance / deployment enumeration verdict helper (round 254).
//
// OFFLINE by construction: no network, no subprocess, no fs. Callers
// supply a recorded enumeration (fixture JSON transcribed from a round
// doc, or the output of the read-only live reads listed by
// liveReadPlan(), which a real round runs OUTSIDE this module under
// its own approval) and get a structured verdict back.
//
// Generalises the three hand-derived governance verdicts that already
// exist in the docs, so the next round does not re-derive them:
//   Maxy r229     flagged        timelock delay 0 on BNB/Avalanche and
//                                Safe 1-of-1 on all five chains against
//                                the documented 48-hour multisig claim
//   PROM r253     informational  one EOA holds every timelock role on
//                                a 3,600 s timelock, but no official
//                                multisig/timelock claim exists to
//                                contradict (stock CDK shape)
//   Exponent r233 clean          Squads threshold 3, time_lock 4-10 h,
//                                matching the documented multisig claim
//
// The load-bearing distinction is claim-vs-configuration: the same
// concentrated configuration is `flagged` only when a dated official
// claim (timelock delay, multisig, no-single-key) contradicts the
// pinned on-chain values, and `informational` when no claim is
// contradicted. Concentration alone never flags; a contradicted claim
// always does. An uninitialized proxy flags on its own (that is a
// deployment flaw, not a claim question).
//
// Verdicts (fail-closed: absence of a pinned value is never clean):
//   flagged       a pinned value contradicts a stated claim, or a
//                 proxy is pinned uninitialized
//   unverified    a claim exists but the corresponding value was not
//                 pinned, so the claim can neither pass nor fail
//   informational no claim contradicted, but authority is concentrated
//                 (single EOA over the timelock roles, 1-of-1
//                 multisig, zero/short delay, unlocked implementation)
//   clean         every stated claim is met by pinned values and no
//                 concentration observation applies
// Overall = worst deployment verdict, order
// flagged > unverified > informational > clean. Non-essential gaps
// (values nobody claimed anything about and that were not read) are
// listed in `gaps`, never silently dropped and never upgraded.
//
// Input shape (see tests/fixtures/governance-cases-r254.json):
//   { program, source, asOf,
//     claims: { timelockDelaySeconds: number|null, multisig: bool,
//               noSingleKey: bool, quotes: [string], claimSource },
//     deployments: [ { chain, proxy, implementation, proxyAdmin,
//       proxyAdminOwner,
//       timelock: { address, delaySeconds, emergencyZeroDelay },
//       multisig: { kind, address, threshold, owners|members },
//       roles: [ { role, holders: [ { address, kind } ] } ],
//       upgradeAuthority: { holder, kind, threshold, members,
//                           timeLockSeconds },
//       initializer: { proxyInitialized, implementationLocked }
//                      | 'not-applicable' } ] }
// Holder kinds: eoa | contract | multisig | timelock | open | unknown.
// `open` is the OpenZeppelin address(0) executor shape: anyone may
// execute an already-scheduled operation; by itself it is not a
// concentration observation.

const VERDICT_RANK = { clean: 0, informational: 1, unverified: 2, flagged: 3 };
const HOLDER_KINDS = new Set(['eoa', 'contract', 'multisig', 'timelock', 'open', 'unknown']);
// Roles that together let one holder schedule AND execute an upgrade.
const CRITICAL_TIMELOCK_ROLES = ['TIMELOCK_ADMIN', 'PROPOSER', 'EXECUTOR'];
// Below this, a timelock delay is an observation even with no claim:
// it leaves under a day to react to a scheduled upgrade.
const SHORT_DELAY_SECONDS = 86400;

function isNonNegInt(v) { return Number.isInteger(v) && v >= 0; }

function validate(input) {
  if (!input || typeof input !== 'object') throw new Error('input must be an object');
  if (!Array.isArray(input.deployments) || input.deployments.length === 0) {
    throw new Error('deployments must be a non-empty array');
  }
  const claims = input.claims || {};
  if (claims.timelockDelaySeconds != null && !isNonNegInt(claims.timelockDelaySeconds)) {
    throw new Error('claims.timelockDelaySeconds must be a non-negative integer or null');
  }
  for (const d of input.deployments) {
    if (!d || typeof d.chain !== 'string' || !d.chain) {
      throw new Error('each deployment needs a chain label');
    }
    if (d.timelock && d.timelock.delaySeconds != null
        && !isNonNegInt(d.timelock.delaySeconds)) {
      throw new Error(`${d.chain}: timelock.delaySeconds must be a non-negative integer or null`);
    }
    const m = d.multisig;
    if (m) {
      const count = m.owners != null ? m.owners : m.members;
      if (m.threshold != null && (!Number.isInteger(m.threshold) || m.threshold < 1)) {
        throw new Error(`${d.chain}: multisig.threshold must be a positive integer or null`);
      }
      if (count != null && (!Number.isInteger(count) || count < 1)) {
        throw new Error(`${d.chain}: multisig owner/member count must be a positive integer or null`);
      }
      if (m.threshold != null && count != null && m.threshold > count) {
        throw new Error(`${d.chain}: multisig threshold ${m.threshold} exceeds owner/member count ${count}`);
      }
    }
    const ua = d.upgradeAuthority;
    if (ua && ua.kind != null && !HOLDER_KINDS.has(ua.kind)) {
      throw new Error(`${d.chain}: unknown upgradeAuthority kind ${ua.kind}`);
    }
    for (const r of d.roles || []) {
      for (const h of r.holders || []) {
        if (h.kind != null && !HOLDER_KINDS.has(h.kind)) {
          throw new Error(`${d.chain}: unknown holder kind ${h.kind} for role ${r.role}`);
        }
      }
    }
  }
}

function reason(code, verdict, chain, detail) {
  return { code, verdict, chain, detail };
}

// Effective (threshold, count, timeLockSeconds) of the body that can
// authorise an upgrade on this deployment, from whichever of
// multisig / upgradeAuthority was pinned.
function authorityShape(d) {
  if (d.multisig) {
    return {
      threshold: d.multisig.threshold != null ? d.multisig.threshold : null,
      count: d.multisig.owners != null ? d.multisig.owners
        : (d.multisig.members != null ? d.multisig.members : null),
      kind: 'multisig',
    };
  }
  if (d.upgradeAuthority) {
    return {
      threshold: d.upgradeAuthority.threshold != null ? d.upgradeAuthority.threshold : null,
      count: d.upgradeAuthority.members != null ? d.upgradeAuthority.members : null,
      kind: d.upgradeAuthority.kind || 'unknown',
    };
  }
  return null;
}

function delayOf(d) {
  if (d.timelock && d.timelock.delaySeconds != null) return d.timelock.delaySeconds;
  if (d.upgradeAuthority && d.upgradeAuthority.timeLockSeconds != null) {
    return d.upgradeAuthority.timeLockSeconds;
  }
  return null;
}

function evaluateDeployment(d, claims) {
  const reasons = [];
  const gaps = [];
  const shape = authorityShape(d);
  const delay = delayOf(d);
  const claimDelay = claims.timelockDelaySeconds != null ? claims.timelockDelaySeconds : null;

  // --- timelock delay vs claim -------------------------------------
  if (claimDelay != null) {
    if (delay == null) {
      reasons.push(reason('timelock-delay-unpinned', 'unverified', d.chain,
        `docs claim a ${claimDelay}s timelock but no delay was pinned on ${d.chain}`));
    } else if (delay < claimDelay) {
      reasons.push(reason('timelock-delay-below-claim', 'flagged', d.chain,
        `timelock delay ${delay}s on ${d.chain} is below the documented ${claimDelay}s`));
    } else {
      reasons.push(reason('timelock-delay-meets-claim', 'clean', d.chain,
        `timelock delay ${delay}s on ${d.chain} meets the documented ${claimDelay}s`));
    }
  } else if (delay != null && delay < SHORT_DELAY_SECONDS
      && !(shape && shape.threshold != null && shape.threshold >= 2)) {
    // A short delay under a genuine multisig is the Exponent r233
    // shape (threshold 3, time_lock 4-10 h, clean); a short delay
    // whose authority is concentrated or unpinned is the PROM r253
    // observation. The delay alone decides neither.
    reasons.push(reason('timelock-delay-short', 'informational', d.chain,
      `timelock delay ${delay}s on ${d.chain} is under ${SHORT_DELAY_SECONDS}s, its authority is concentrated or unpinned, and no official delay claim exists to contradict`));
  }
  if (d.timelock && d.timelock.emergencyZeroDelay) {
    reasons.push(reason('timelock-emergency-zero-delay', 'informational', d.chain,
      `timelock delay on ${d.chain} drops to 0 in emergency state (stock design, recorded not flagged)`));
  }

  // --- multisig / no-single-key claim vs threshold ------------------
  if (claims.multisig || claims.noSingleKey) {
    if (!shape || shape.threshold == null) {
      reasons.push(reason('multisig-threshold-unpinned', 'unverified', d.chain,
        `docs claim multisig/no-single-key control but no threshold was pinned on ${d.chain}`));
    } else if (shape.threshold < 2) {
      reasons.push(reason('multisig-threshold-1', 'flagged', d.chain,
        `upgrade authority on ${d.chain} is ${shape.threshold}-of-${shape.count == null ? '?' : shape.count}, contradicting the documented multisig/no-single-key claim`));
    } else {
      reasons.push(reason('multisig-threshold-meets-claim', 'clean', d.chain,
        `upgrade authority on ${d.chain} is ${shape.threshold}-of-${shape.count == null ? '?' : shape.count}, matching the documented multisig claim`));
    }
  } else if (shape && shape.threshold != null && shape.threshold < 2) {
    reasons.push(reason('multisig-threshold-1-no-claim', 'informational', d.chain,
      `upgrade authority on ${d.chain} is ${shape.threshold}-of-${shape.count == null ? '?' : shape.count} with no official multisig claim to contradict`));
  }
  if (d.upgradeAuthority && d.upgradeAuthority.kind === 'eoa'
      && (claims.multisig || claims.noSingleKey)) {
    reasons.push(reason('upgrade-authority-single-eoa', 'flagged', d.chain,
      `upgrade authority on ${d.chain} is a single EOA, contradicting the documented multisig/no-single-key claim`));
  }

  // --- role concentration -------------------------------------------
  const byHolder = new Map();
  for (const r of d.roles || []) {
    for (const h of r.holders || []) {
      if (!h.address || h.kind === 'open') continue;
      const key = String(h.address).toLowerCase();
      if (!byHolder.has(key)) byHolder.set(key, { address: h.address, kind: h.kind, roles: [] });
      byHolder.get(key).roles.push(r.role);
    }
  }
  for (const holder of byHolder.values()) {
    const critical = CRITICAL_TIMELOCK_ROLES.filter((r) => holder.roles.includes(r));
    if (holder.kind === 'eoa' && critical.length === CRITICAL_TIMELOCK_ROLES.length) {
      const contradicted = Boolean(claims.multisig || claims.noSingleKey);
      reasons.push(reason('single-eoa-all-timelock-roles',
        contradicted ? 'flagged' : 'informational', d.chain,
        `single EOA ${holder.address} holds ${holder.roles.join('+')} on ${d.chain}`
        + (contradicted
          ? ', contradicting the documented multisig/no-single-key claim'
          : ' with no official multisig/timelock claim to contradict')));
    }
  }

  // --- initializer state --------------------------------------------
  if (d.initializer === 'not-applicable') {
    // Solana-style program: upgrade authority is the control surface.
  } else if (d.initializer && typeof d.initializer === 'object') {
    if (d.initializer.proxyInitialized === false) {
      reasons.push(reason('proxy-uninitialized', 'flagged', d.chain,
        `proxy on ${d.chain} is pinned uninitialized; anyone can initialise it`));
    }
    if (d.initializer.implementationLocked === false) {
      reasons.push(reason('implementation-unlocked', 'informational', d.chain,
        `implementation on ${d.chain} is not initializer-locked (standalone takeover surface, impact deployment-dependent)`));
    }
    if (d.initializer.proxyInitialized == null) gaps.push(`${d.chain}: proxy initializer state not pinned`);
    if (d.initializer.implementationLocked == null) gaps.push(`${d.chain}: implementation initializer lock not pinned`);
  } else {
    gaps.push(`${d.chain}: initializer state not pinned`);
  }

  // --- non-essential gaps -------------------------------------------
  if (!d.proxy && !d.upgradeAuthority) gaps.push(`${d.chain}: proxy/program address not pinned`);
  if (d.proxy && !d.proxyAdmin && !d.upgradeAuthority) gaps.push(`${d.chain}: ProxyAdmin not pinned`);
  if (delay == null && claimDelay == null) gaps.push(`${d.chain}: timelock delay not pinned (no claim)`);
  if (!shape && !claims.multisig && !claims.noSingleKey) {
    gaps.push(`${d.chain}: multisig threshold not pinned (no claim)`);
  }

  let verdict = 'clean';
  for (const r of reasons) {
    if (VERDICT_RANK[r.verdict] > VERDICT_RANK[verdict]) verdict = r.verdict;
  }
  return { chain: d.chain, verdict, reasons, gaps };
}

// evaluateGovernance(input) -> { program, source, asOf, verdict,
//   deployments: [{chain, verdict, reasons, gaps}], reasons, gaps }
function evaluateGovernance(input) {
  validate(input);
  const claims = input.claims || {};
  const deployments = input.deployments.map((d) => evaluateDeployment(d, claims));
  let verdict = 'clean';
  for (const d of deployments) {
    if (VERDICT_RANK[d.verdict] > VERDICT_RANK[verdict]) verdict = d.verdict;
  }
  return {
    program: input.program || null,
    source: input.source || null,
    asOf: input.asOf || null,
    verdict,
    deployments,
    reasons: deployments.flatMap((d) => d.reasons),
    gaps: deployments.flatMap((d) => d.gaps),
  };
}

// liveReadPlan(chainKind, address) -> [string]
// The read-only reads a real round runs OUTSIDE this module to fill
// the enumeration. Printed, never executed here (r238 pattern).
function liveReadPlan(chainKind, address) {
  if (chainKind === 'evm') {
    return [
      `eth_getStorageAt ${address} EIP-1967 implementation slot 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc`,
      `eth_getStorageAt ${address} EIP-1967 admin slot 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103 (ProxyAdmin)`,
      'eth_call ProxyAdmin.owner() -> timelock or EOA/multisig',
      'eth_call timelock.getMinDelay(); hasRole(TIMELOCK_ADMIN/PROPOSER/CANCELLER/EXECUTOR, holder) per candidate holder, incl. address(0) for open executor',
      'eth_call Safe.getThreshold() + getOwners() when the holder is a Safe; eth_getCode to separate EOA from contract',
      'initializer state: read-only _initialized version / Initialized logs; never invoke initialize',
      'pin the dated official claim (delay, multisig, no-single-key) verbatim before judging',
    ];
  }
  if (chainKind === 'solana') {
    return [
      `getAccountInfo ${address} (program) -> programdata address`,
      'getAccountInfo programdata -> upgrade authority (option tag + pubkey) and deploy slot',
      'identify the authority: Squads vault PDA derivation ["multisig", multisig, "vault", 0] reproduced locally',
      'getAccountInfo multisig -> threshold, time_lock, members + permissions, config authority',
      'pin the dated official claim (multisig, no-single-key, any timelock) verbatim before judging',
    ];
  }
  throw new Error(`unknown chain kind: ${chainKind} (expected evm|solana)`);
}

module.exports = { evaluateGovernance, liveReadPlan, VERDICT_RANK };
