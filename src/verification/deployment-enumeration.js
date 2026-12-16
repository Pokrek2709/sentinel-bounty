'use strict';
// Full deployment enumeration (round 266).
//
// OFFLINE by construction: no network, no subprocess, no fs. The
// r262-r265 Wormhole audits proved the gap this closes: deployment
// configuration was only ever SAMPLED (Ethereum core bridge chainId 2,
// guardian set index 7) while every other chain stayed unverified,
// and nothing mechanical stopped a round from calling that "done".
//
// Input: an official address list (source + date pinned, per chain,
// per contract, with the fields that must be read for that contract)
// plus recorded readings (value, expected documented value, read
// time, source). Output: a verdict PER CHAIN and overall, worst wins:
//   flagged    a pinned reading contradicts its documented value
//   unverified a listed chain/contract/field has no pinned reading,
//              the address list itself is unpinned (no source/date),
//              or a chain lists no contract address at all
//   clean      every listed field on every listed chain was read and
//              matches its documented value
// Absence is never clean (fail-closed, r254 pattern). A reading for a
// chain/contract/field not in the official list is reported as an
// unlisted reading, never silently counted toward completeness:
// enumerating the wrong address set proves nothing about the right
// one. Live reads are a printed plan only (liveEnumerationPlan),
// executed by a real round outside this module under its own
// approval; this module never touches a chain.

const VERDICT_RANK = { clean: 0, unverified: 1, flagged: 2 };

function isPinnedString(v) { return typeof v === 'string' && v.trim().length > 0; }

function validate(input) {
  if (!input || typeof input !== 'object') throw new Error('input must be an object');
  const list = input.addressList;
  if (!list || typeof list !== 'object') throw new Error('addressList must be an object');
  if (!Array.isArray(list.chains) || list.chains.length === 0) {
    throw new Error('addressList.chains must be a non-empty array');
  }
  for (const c of list.chains) {
    if (!isPinnedString(c.chain)) throw new Error('each chain needs a name');
    if (!Array.isArray(c.contracts)) throw new Error(`chain ${c.chain}: contracts must be an array`);
    for (const k of c.contracts) {
      if (!isPinnedString(k.name) || !isPinnedString(k.address)) {
        throw new Error(`chain ${c.chain}: each contract needs name and address`);
      }
      if (!Array.isArray(k.requiredFields) || k.requiredFields.length === 0) {
        throw new Error(`chain ${c.chain} contract ${k.name}: requiredFields must be a non-empty array`);
      }
    }
  }
  if (input.readings != null && !Array.isArray(input.readings)) {
    throw new Error('readings must be an array');
  }
}

// evaluateDeploymentEnumeration(input) -> { program, verdict,
//   chains: [{chain, verdict, reasons, gaps}], reasons, gaps,
//   coverage: {chainsListed, chainsClean, fieldsRequired, fieldsRead} }
function evaluateDeploymentEnumeration(input) {
  validate(input);
  const list = input.addressList;
  const readings = input.readings || [];
  const listPinned = isPinnedString(list.source) && isPinnedString(list.date);

  const byKey = new Map();
  for (const r of readings) {
    byKey.set(`${r.chain}|${r.contract}|${r.field}`, r);
  }
  const listedKeys = new Set();
  let fieldsRequired = 0;
  let fieldsRead = 0;

  const chains = list.chains.map((c) => {
    const reasons = [];
    const gaps = [];
    if (!listPinned) {
      reasons.push({ chain: c.chain, verdict: 'unverified', code: 'address-list-unpinned',
        detail: 'official address list has no pinned source/date; the enumerated set itself is unverified' });
    }
    if (c.contracts.length === 0) {
      reasons.push({ chain: c.chain, verdict: 'unverified', code: 'no-official-address-pinned',
        detail: `chain ${c.chain} is in scope but no official contract address is pinned for it` });
    }
    for (const k of c.contracts) {
      for (const field of k.requiredFields) {
        fieldsRequired += 1;
        const key = `${c.chain}|${k.name}|${field}`;
        listedKeys.add(key);
        const r = byKey.get(key);
        if (!r || r.value === undefined || r.value === null
            || !isPinnedString(r.readAt) || !isPinnedString(r.source)) {
          gaps.push(`${c.chain} ${k.name} (${k.address}) field ${field}: no pinned reading`);
          reasons.push({ chain: c.chain, verdict: 'unverified', code: 'field-not-read',
            detail: `${k.name} ${field} was not read (or reading lacks time/source)` });
          continue;
        }
        fieldsRead += 1;
        if (r.expected !== undefined && String(r.value) !== String(r.expected)) {
          reasons.push({ chain: c.chain, verdict: 'flagged', code: 'reading-contradicts-documented',
            detail: `${k.name} ${field} read ${r.value}, documented ${r.expected}` });
        }
      }
    }
    let verdict = 'clean';
    for (const r of reasons) {
      if (VERDICT_RANK[r.verdict] > VERDICT_RANK[verdict]) verdict = r.verdict;
    }
    return { chain: c.chain, verdict, reasons, gaps };
  });

  const unlisted = readings.filter(
    (r) => !listedKeys.has(`${r.chain}|${r.contract}|${r.field}`));
  const gaps = chains.flatMap((c) => c.gaps);
  for (const r of unlisted) {
    gaps.push(`unlisted reading ignored: ${r.chain} ${r.contract} ${r.field} is not in the official address list`);
  }

  let verdict = 'clean';
  for (const c of chains) {
    if (VERDICT_RANK[c.verdict] > VERDICT_RANK[verdict]) verdict = c.verdict;
  }
  return {
    program: input.program || null,
    verdict,
    chains,
    reasons: chains.flatMap((c) => c.reasons),
    gaps,
    coverage: {
      chainsListed: list.chains.length,
      chainsClean: chains.filter((c) => c.verdict === 'clean').length,
      fieldsRequired,
      fieldsRead,
    },
  };
}

// liveEnumerationPlan(addressList) -> [string]
// The read-only reads a real round runs OUTSIDE this module, one line
// per required field, so "enumerate every chain" is a checklist with
// no silent skips. Printed, never executed here.
function liveEnumerationPlan(addressList) {
  validate({ addressList });
  const lines = [];
  for (const c of addressList.chains) {
    if (c.contracts.length === 0) {
      lines.push(`${c.chain}: pin the official contract address first (none pinned)`);
      continue;
    }
    for (const k of c.contracts) {
      for (const field of k.requiredFields) {
        lines.push(`${c.chain} ${k.name} ${k.address}: read ${field} (read-only), record value + documented value + time + source`);
      }
    }
  }
  return lines;
}

module.exports = { evaluateDeploymentEnumeration, liveEnumerationPlan, VERDICT_RANK };
