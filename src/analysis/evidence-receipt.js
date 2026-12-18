'use strict';
// Evidence receipt (round 299): "klaimnya menunjuk bukti yang
// mana, persisnya — dan berkasnya masih sama?"
//
// Idea adopted from Plumb (Exploit-Garbage/Plumb, Apache-2.0) as
// an idea only, reimplemented here: every finding claim carries a
// mechanical receipt — an observation ID per piece of evidence
// plus the SHA-256 of the evidence file — and the host checks it
// mechanically (file exists, hash matches) instead of trusting
// prose that says "see PoC output". Plumb itself is not
// installed or run; its autonomous agents, public-target
// probing/exploit chaining, SSH lab and closed-source focus are
// rejected (see docs/evidence-receipt-r299.md).
//
// Why: the r237 pre-draft gate checks the draft TEXT (reachable
// sequence pinned, duplicate check recorded, verdict explicit)
// and r256 added the prior-audit ledger. Neither checks that the
// evidence the draft points at still exists and is unchanged. A
// PoC log overwritten after the run, a screenshot replaced, a
// trace file from a different run — all read identically in
// prose. The receipt closes that joint: claim -> observation
// IDs -> files -> hashes, verified by recomputation.
//
// Fail-closed, all of:
//   claimId       non-empty; a receipt without a claim is loose
//                 paper.
//   observations  at least one; each with a unique observation
//                 ID, a file path, and a 64-hex SHA-256.
//   existence     every named file must exist at check time;
//                 a missing file fails, never skipped.
//   hash          recomputed SHA-256 must equal the recorded
//                 one; a changed file fails even if it exists.
//   containment   when a base directory is given, evidence paths
//                 must resolve inside it — a receipt may not
//                 point outside the evidence tree.
//
// buildEvidenceReceipt is the host-side constructor: it reads
// the files and computes the hashes itself, so the receipt is
// produced from the evidence, not typed beside it; a missing
// file aborts construction. validatePreDraftGateWithReceipt
// composes the receipt as an additional mandatory requirement
// on top of the r237 gate (reachable sequence + duplicate check
// + audit ledger + verdict): a draft that passes r237 but has
// no receipt, a missing evidence file, or a hash mismatch is
// NOT confirmed. The plain r237 gate is unchanged for drafts
// still being written; the composed gate is the one a
// "confirmed" claim must pass.

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { validatePreDraftGate } = require('./pre-draft-gate');

const SHA256_HEX = /^[0-9a-f]{64}$/;

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function resolveEvidencePath(filePath, baseDir) {
  if (baseDir) {
    const base = path.resolve(baseDir);
    const resolved = path.resolve(base, filePath);
    if (resolved !== base && !resolved.startsWith(base + path.sep)) {
      return { error: `evidence path ${JSON.stringify(filePath)} escapes the base directory` };
    }
    return { resolved };
  }
  return { resolved: path.resolve(filePath) };
}

// buildEvidenceReceipt(claimId, entries, options?) — entries:
// [{ observationId|id, path, kind? }]. Reads each file, computes
// SHA-256 + byte count. Throws on a missing/unreadable file or a
// duplicate observation ID: construction fails closed.
function buildEvidenceReceipt(claimId, entries, options = {}) {
  if (!nonEmptyString(claimId)) {
    throw new Error('evidence-receipt: claimId is required');
  }
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new Error('evidence-receipt: at least one observation entry is required');
  }
  const readFile = options.readFile || ((p) => fs.readFileSync(p));
  const seen = new Set();
  const observations = entries.map((entry, i) => {
    if (!isObj(entry)) throw new Error(`evidence-receipt: entries[${i}] must be an object`);
    const id = entry.observationId || entry.id;
    if (!nonEmptyString(id)) {
      throw new Error(`evidence-receipt: entries[${i}] needs an observationId`);
    }
    if (seen.has(id)) {
      throw new Error(`evidence-receipt: duplicate observationId ${JSON.stringify(id)}`);
    }
    seen.add(id);
    if (!nonEmptyString(entry.path)) {
      throw new Error(`evidence-receipt: observation ${id} needs a file path`);
    }
    const { resolved, error } = resolveEvidencePath(entry.path, options.baseDir);
    if (error) throw new Error(`evidence-receipt: ${error}`);
    let content;
    try {
      content = readFile(resolved);
    } catch (err) {
      throw new Error(
        `evidence-receipt: observation ${id} evidence file unreadable ` +
        `(${entry.path}): ${err.message}`);
    }
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    return {
      observationId: id,
      path: entry.path,
      ...(nonEmptyString(entry.kind) ? { kind: entry.kind } : {}),
      sha256: sha256Buffer(buf),
      bytes: buf.length,
    };
  });
  return {
    claimId,
    createdAt: options.nowIso || new Date().toISOString(),
    observations,
  };
}

// validateEvidenceReceipt(receipt, options?) -> { ok, claimId,
// checked: [{observationId, path, exists, hashMatches}], errors }
function validateEvidenceReceipt(receipt, options = {}) {
  const errors = [];
  const checked = [];
  if (!isObj(receipt)) {
    return { ok: false, claimId: null, checked, errors: ['evidence receipt missing — a claim without a receipt is not confirmed (r299)'] };
  }
  if (!nonEmptyString(receipt.claimId)) {
    errors.push('receipt.claimId missing: the receipt must name the claim it backs');
  }
  const observations = Array.isArray(receipt.observations) ? receipt.observations : [];
  if (observations.length === 0) {
    errors.push('receipt has no observations: at least one observation ID + evidence file is required');
  }
  const readFile = options.readFile || ((p) => fs.readFileSync(p));
  const seen = new Set();
  observations.forEach((obs, i) => {
    if (!isObj(obs)) {
      errors.push(`observations[${i}] is not an object`);
      return;
    }
    const id = obs.observationId || obs.id;
    const label = nonEmptyString(id) ? id : `observations[${i}]`;
    if (!nonEmptyString(id)) {
      errors.push(`observations[${i}] has no observation ID`);
    } else if (seen.has(id)) {
      errors.push(`duplicate observation ID ${JSON.stringify(id)}`);
    } else {
      seen.add(id);
    }
    if (!nonEmptyString(obs.path)) {
      errors.push(`observation ${label}: no evidence file path`);
      checked.push({ observationId: id || null, path: null, exists: false, hashMatches: false });
      return;
    }
    if (!SHA256_HEX.test(String(obs.sha256 || ''))) {
      errors.push(`observation ${label}: sha256 must be 64 lowercase hex chars`);
      checked.push({ observationId: id || null, path: obs.path, exists: false, hashMatches: false });
      return;
    }
    const { resolved, error } = resolveEvidencePath(obs.path, options.baseDir);
    if (error) {
      errors.push(`observation ${label}: ${error}`);
      checked.push({ observationId: id || null, path: obs.path, exists: false, hashMatches: false });
      return;
    }
    let content;
    try {
      content = readFile(resolved);
    } catch (err) {
      errors.push(
        `observation ${label}: evidence file missing/unreadable (${obs.path}) — ` +
        'missing evidence fails closed, never skipped');
      checked.push({ observationId: id || null, path: obs.path, exists: false, hashMatches: false });
      return;
    }
    const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
    const actual = sha256Buffer(buf);
    const hashMatches = actual === obs.sha256;
    if (!hashMatches) {
      errors.push(
        `observation ${label}: SHA-256 mismatch for ${obs.path} — the evidence ` +
        'file changed after the receipt was issued (or is not the file the ' +
        'claim was based on)');
    }
    if (typeof obs.bytes === 'number' && obs.bytes !== buf.length) {
      errors.push(
        `observation ${label}: byte count mismatch for ${obs.path} ` +
        `(receipt ${obs.bytes}, actual ${buf.length})`);
    }
    checked.push({ observationId: id || null, path: obs.path, exists: true, hashMatches });
  });
  return {
    ok: errors.length === 0,
    claimId: nonEmptyString(receipt.claimId) ? receipt.claimId : null,
    checked,
    errors,
  };
}

// The composed confirmed-claim gate: r237 pre-draft gate
// (reachable sequence + duplicate check + r256 audit ledger +
// verdict) AND a valid evidence receipt. Either failing means
// not confirmed, with both error sets named.
function validatePreDraftGateWithReceipt(draftText, auditDuplicateInput, receipt, receiptOptions) {
  const preDraftGate = validatePreDraftGate(draftText, auditDuplicateInput);
  const evidenceReceipt = validateEvidenceReceipt(receipt, receiptOptions);
  const errors = [
    ...preDraftGate.errors,
    // Round 322: source-proven passes its own entry checks with
    // no gate errors; name why it still is not a confirmed
    // claim here, so ok:false never reads as a bare mystery.
    ...(preDraftGate.verdict === 'source-proven-runtime-unconfirmed'
      ? ['verdict is "source-proven, runtime-unconfirmed" — not a confirmed claim; '
        + 'sending/submitting requires a separate explicit user word']
      : []),
    ...evidenceReceipt.errors.map((e) => `evidence-receipt: ${e}`),
  ];
  return {
    ok: preDraftGate.ok && evidenceReceipt.ok,
    verdict: preDraftGate.verdict,
    confirmed: preDraftGate.ok && evidenceReceipt.ok &&
      preDraftGate.verdict === 'confirmed',
    checks: { ...preDraftGate.checks, evidenceReceipt },
    preDraftGate,
    evidenceReceipt,
    errors,
  };
}

module.exports = {
  buildEvidenceReceipt,
  validateEvidenceReceipt,
  validatePreDraftGateWithReceipt,
};
