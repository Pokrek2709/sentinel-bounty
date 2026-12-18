'use strict';
// Jalur sweep-teks cadangan ter-pin (round 321):
// "clone gagal bukan berarti permukaan bersih — dan review teks
// bukan sweep penuh."
//
// Why: several rounds (r291-r297, r314, r317, r318) recorded
// "clone/submodule failed the execution-risk check, sweep 0
// invocations, manual text review only". That honesty lived in
// prose. Nothing stopped a later summary from flattening
// "0 invocations + text review" into "swept, clean", and nothing
// pinned WHICH bytes the text review actually read — a file
// re-fetched after the review could differ silently.
//
// This module makes the fallback a recorded, fail-closed path:
// every file carries a pin (path + expected SHA-256, taken from
// the pinned source ref) and the bytes actually obtained are
// hashed and compared before any coverage is credited.
//   - hash match + detector invocations > 0  -> sweep-penuh
//   - hash match + 0 invocations + text review -> sweep-teks
//   - hash match + neither                   -> 0-invokasi
//   - hash mismatch, or bytes never obtained -> unreachable
//     (fail-closed: even a claimed full sweep over mismatched
//     bytes credits nothing — the swept bytes are not the
//     pinned bytes)
// The overall classification is the weakest link over the pinned
// file list: sweep-penuh only when EVERY pinned file was
// full-swept, sweep-teks only when every pinned file was at
// least text-reviewed, otherwise 0-invokasi. Counts per mode are
// always reported beside the classification, so the weakest-link
// label never hides partial progress — and partial progress
// never upgrades the label.
//
// runTextSweep is the actual fallback search: operator-supplied
// patterns over the hash-verified text only. Hits on a
// mismatched/unobtained file are not counted and not returned;
// that file stays unreachable. A text sweep is pattern search
// plus recorded review, never detector equivalence: the coverage
// cells it derives (r308) carry method "text-sweep-fallback"
// distinctly from "detector-sweep", so a text-reviewed cell can
// never masquerade as a detector-swept one.
//
// Local lab only: no network, no fetch, no target contact. The
// caller supplies pins and bytes; obtaining them is outside this
// module and stays under the usual authorization rules.
// See docs/text-sweep-fallback-r321.md.

const crypto = require('node:crypto');

const SWEEP_MODES = Object.freeze(['sweep-penuh', 'sweep-teks', '0-invokasi']);
const FILE_STATUSES = Object.freeze([...SWEEP_MODES, 'unreachable']);
const SHA256_RE = /^[0-9a-f]{64}$/;

function isObj(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function nonEmptyString(v) {
  return typeof v === 'string' && v.trim().length > 0;
}
function fail(message) {
  throw new Error(`text-sweep-fallback: ${message}`);
}

function sha256Hex(content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  return crypto.createHash('sha256').update(buf).digest('hex');
}

// pinFile(path, content) -> the pin recorded when a file is read
// from the pinned source ref. Hashing is over the exact bytes.
function pinFile(path, content) {
  if (!nonEmptyString(path)) fail('pinFile needs a non-empty path');
  if (content === undefined || content === null) {
    fail(`pinFile "${path}" needs content — a pin without bytes pins nothing`);
  }
  const buf = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  return {
    path: path.trim(),
    sha256: sha256Hex(buf),
    bytes: buf.length,
    lines: buf.toString('utf8').split('\n').length,
  };
}

function normalizePin(raw, i) {
  if (!isObj(raw) || !nonEmptyString(raw.path)) {
    fail(`files[${i}] needs a non-empty path`);
  }
  const path = raw.path.trim();
  if (!nonEmptyString(raw.sha256) || !SHA256_RE.test(raw.sha256.trim().toLowerCase())) {
    fail(`files[${i}] "${path}" needs a pinned sha256 (64 hex) — `
      + 'an unpinned file cannot be credited to any sweep mode');
  }
  const invocations = raw.detectorInvocations === undefined
    ? 0 : raw.detectorInvocations;
  if (!Number.isInteger(invocations) || invocations < 0) {
    fail(`files[${i}] "${path}" detectorInvocations must be a non-negative integer`);
  }
  const findings = raw.findings === undefined ? 0 : raw.findings;
  if (!Number.isInteger(findings) || findings < 0) {
    fail(`files[${i}] "${path}" findings must be a non-negative integer`);
  }
  return {
    path,
    pinnedSha256: raw.sha256.trim().toLowerCase(),
    content: raw.content === undefined ? null : raw.content,
    actualSha256: nonEmptyString(raw.actualSha256)
      ? raw.actualSha256.trim().toLowerCase() : null,
    detectorInvocations: invocations,
    textReviewed: raw.textReviewed === true,
    findings,
    // r326 mitigation record, carried through so a derived
    // coverage cell can be declared unreachable (see below).
    unreachableCause: raw.unreachableCause,
    alternativeSourceAttempts: raw.alternativeSourceAttempts,
  };
}

// Classify one pinned file. Fail-closed order: bytes first
// (obtained? hash match?), coverage credit only after.
function classifyFile(file) {
  const actual = file.content !== null
    ? sha256Hex(file.content)
    : file.actualSha256;
  if (actual === null) {
    return {
      ...file, content: undefined, actualSha256: null,
      status: 'unreachable',
      reason: 'bytes never obtained — pin recorded, nothing read, 0 credited',
    };
  }
  if (!SHA256_RE.test(actual)) {
    fail(`file "${file.path}" actualSha256 must be 64 hex`);
  }
  if (actual !== file.pinnedSha256) {
    return {
      ...file, content: undefined, actualSha256: actual,
      status: 'unreachable',
      reason: 'sha256 mismatch vs pin — fail-closed: bytes obtained are not '
        + 'the pinned bytes, no sweep/text credit regardless of claimed work',
    };
  }
  if (file.detectorInvocations > 0) {
    return {
      ...file, content: undefined, actualSha256: actual,
      status: 'sweep-penuh', reason: null,
    };
  }
  if (file.textReviewed) {
    return {
      ...file, content: undefined, actualSha256: actual,
      status: 'sweep-teks', reason: null,
    };
  }
  return {
    ...file, content: undefined, actualSha256: actual,
    status: '0-invokasi',
    reason: 'pinned bytes verified but neither detector-swept nor text-reviewed',
  };
}

// classifySweep(input) -> weakest-link classification over the
// pinned file list. Input:
// { target, pin: {source, ref?, recordedAt},
//   files: [{path, sha256, content?|actualSha256?,
//            detectorInvocations?, textReviewed?, findings?}] }
function classifySweep(input) {
  if (!isObj(input)) fail('input must be an object');
  if (!nonEmptyString(input.target)) fail('target is required');
  const pin = isObj(input.pin) ? input.pin : {};
  if (!nonEmptyString(pin.source)) {
    fail('pin.source is required — where the file pins were read '
      + '(repo/program page/explorer), so the pin is checkable');
  }
  if (!nonEmptyString(pin.recordedAt) || Number.isNaN(Date.parse(pin.recordedAt))) {
    fail('pin.recordedAt must be an ISO date — when the pins were recorded');
  }
  if (!Array.isArray(input.files) || input.files.length === 0) {
    fail('files must be a non-empty array of pinned files — '
      + 'an empty pin list classifies nothing, not "clean"');
  }
  const seen = new Set();
  const files = input.files.map((raw, i) => {
    const file = normalizePin(raw, i);
    if (seen.has(file.path)) fail(`duplicate pinned file "${file.path}"`);
    seen.add(file.path);
    return classifyFile(file);
  });

  const counts = {
    'sweep-penuh': 0, 'sweep-teks': 0, '0-invokasi': 0, unreachable: 0,
  };
  let totalInvocations = 0;
  let totalFindings = 0;
  for (const file of files) {
    counts[file.status] += 1;
    // Claimed work on unreachable bytes credits nothing: it is
    // excluded from the totals, not silently added.
    if (file.status !== 'unreachable') {
      totalInvocations += file.detectorInvocations;
      totalFindings += file.findings;
    }
  }

  let classification;
  if (counts.unreachable > 0 || counts['0-invokasi'] > 0) {
    classification = '0-invokasi';
  } else if (counts['sweep-teks'] > 0) {
    classification = 'sweep-teks';
  } else {
    classification = 'sweep-penuh';
  }

  return {
    target: input.target.trim(),
    pin: {
      source: pin.source.trim(),
      ref: nonEmptyString(pin.ref) ? pin.ref.trim() : null,
      recordedAt: pin.recordedAt,
    },
    files,
    counts,
    pinnedFiles: files.length,
    totalInvocations,
    totalFindings,
    classification,
    // Coverage may be claimed (at the classified mode) only when
    // every pinned file is accounted for at that mode or better.
    canClaimCoverage: classification !== '0-invokasi',
    // Honestly-empty additionally needs zero findings; a text
    // sweep's empty is an empty at text-sweep strength only —
    // the classification field must travel with the claim.
    canClaimHonestlyEmpty: classification !== '0-invokasi' && totalFindings === 0,
  };
}

// runTextSweep(input, patterns) — the fallback search itself.
// patterns: [{id, pattern, flags?}] (pattern is a regex source).
// Only hash-verified files are searched; mismatched/unobtained
// files return no hits and stay unreachable. A searched file is
// credited textReviewed. Returns the classifySweep result plus
// per-file hits [{pattern, line, text}] (text truncated).
function runTextSweep(input, patterns) {
  if (!Array.isArray(patterns) || patterns.length === 0) {
    fail('patterns must be a non-empty array — a text sweep with no '
      + 'patterns is a review claim, use classifySweep textReviewed');
  }
  const compiled = patterns.map((entry, i) => {
    if (!isObj(entry) || !nonEmptyString(entry.id)
        || !nonEmptyString(entry.pattern)) {
      fail(`patterns[${i}] needs id and pattern`);
    }
    let regex;
    try {
      regex = new RegExp(entry.pattern, entry.flags || '');
    } catch (err) {
      fail(`patterns[${i}] "${entry.id}" invalid regex: ${err.message}`);
    }
    return { id: entry.id.trim(), regex };
  });
  if (!isObj(input) || !Array.isArray(input.files)) {
    fail('input with a files array is required');
  }

  const searched = input.files.map((raw, i) => {
    const file = normalizePin(raw, i);
    const actual = file.content !== null ? sha256Hex(file.content) : file.actualSha256;
    const verified = actual !== null && actual === file.pinnedSha256
      && file.content !== null;
    if (!verified) return { raw, hits: [] };
    const hits = [];
    const lines = String(file.content).split('\n');
    lines.forEach((line, idx) => {
      for (const { id, regex } of compiled) {
        regex.lastIndex = 0;
        if (regex.test(line)) {
          hits.push({ pattern: id, line: idx + 1, text: line.trim().slice(0, 200) });
        }
      }
    });
    return {
      raw: { ...raw, textReviewed: true, findings: hits.length },
      hits,
    };
  });

  const result = classifySweep({
    ...input, files: searched.map((s) => s.raw),
  });
  result.files = result.files.map((file, i) => ({
    ...file, hits: searched[i].hits,
  }));
  result.patterns = compiled.map((c) => c.id);
  return result;
}

// Derive r308 coverage-matrix cells from a classification, one
// cell per pinned file x the given domain. Method strings keep
// text-sweep and detector-sweep permanently distinguishable.
function deriveSweepCoverageCells(result, domain) {
  if (!isObj(result) || !Array.isArray(result.files)) {
    fail('a classifySweep/runTextSweep result is required');
  }
  if (!nonEmptyString(domain)) fail('domain is required');
  const cleanDomain = domain.trim().toLowerCase();
  return result.files.map((file) => {
    const evidence = `${file.path} sha256:${file.pinnedSha256.slice(0, 12)}… `
      + `pin ${result.pin.source}${result.pin.ref ? ` @ ${result.pin.ref}` : ''}`;
    if (file.status === 'unreachable') {
      // r326: a sweep-unreachable file is not yet a coverage-
      // unreachable cell. Without the cause class + ordered
      // alternative-source attempt record it derives as pending
      // (mitigation not done, honestly-empty blocked); with the
      // record it derives as unreachable and the r308 matrix
      // validates the record fail-closed.
      if (file.unreachableCause && file.alternativeSourceAttempts) {
        return {
          asset: file.path, domain: cleanDomain,
          status: 'unreachable', reason: file.reason,
          unreachableCause: file.unreachableCause,
          alternativeSourceAttempts: file.alternativeSourceAttempts,
        };
      }
      return {
        asset: file.path, domain: cleanDomain,
        status: 'pending',
        reason: `${file.reason} — r326 mitigation record missing `
          + '(unreachableCause + alternativeSourceAttempts), so this '
          + 'cell is pending mitigation, not unreachable',
      };
    }
    if (file.status === '0-invokasi') {
      return {
        asset: file.path, domain: cleanDomain,
        status: 'pending', reason: file.reason,
      };
    }
    return {
      asset: file.path, domain: cleanDomain,
      status: file.findings > 0 ? 'tested-positive' : 'tested-negative',
      evidence,
      method: file.status === 'sweep-penuh'
        ? `detector-sweep (${file.detectorInvocations} invocations)`
        : 'text-sweep-fallback (pinned text review, 0 detector invocations)',
    };
  });
}

function renderSweepMarkdown(result) {
  const lines = [
    `## Sweep classification — ${result.target}`,
    '',
    `Pin: ${result.pin.source}${result.pin.ref ? ` @ ${result.pin.ref}` : ''} `
      + `(recorded ${result.pin.recordedAt}). Pinned files: ${result.pinnedFiles} — `
      + `sweep-penuh ${result.counts['sweep-penuh']}, `
      + `sweep-teks ${result.counts['sweep-teks']}, `
      + `0-invokasi ${result.counts['0-invokasi']}, `
      + `unreachable ${result.counts.unreachable}. `
      + `Credited detector invocations: ${result.totalInvocations}, `
      + `findings: ${result.totalFindings}.`,
    '',
    `Classification (weakest link): **${result.classification}**. `
      + (result.canClaimHonestlyEmpty
        ? `Honestly-empty claim allowed at ${result.classification} strength only.`
        : 'Honestly-empty claim NOT allowed from this sweep record.'),
    '',
    '| file | status | pinned sha256 | invocations | findings |',
    '|---|---|---|---|---|',
  ];
  for (const file of result.files) {
    lines.push(`| ${file.path} | ${file.status} | ${file.pinnedSha256.slice(0, 12)}… `
      + `| ${file.status === 'unreachable' ? 0 : file.detectorInvocations} `
      + `| ${file.status === 'unreachable' ? 0 : file.findings} |`);
    if (file.reason) lines.push(`| ↳ | ${file.reason} | | | |`);
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  SWEEP_MODES,
  FILE_STATUSES,
  sha256Hex,
  pinFile,
  classifySweep,
  runTextSweep,
  deriveSweepCoverageCells,
  renderSweepMarkdown,
};
