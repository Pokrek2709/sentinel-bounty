'use strict';
// Diff-first audit prioritization (round 284): "baca diff" — read
// what changed since the last audit pin first. Given a unified diff
// between two LOCAL pins (the CLI runs `git diff base head` in a repo
// already on disk; this module is pure, zero I/O, zero network), rank
// the changed files/functions into an audit reading order weighted by
// the kind of change an experienced hunter checks first:
//
//   guard removed        60  (require/revert/assert/check deleted)
//   guard changed        45  (guard rewritten — weakened or moved logic)
//   new function         50  (42 when internal/private; new surface)
//   parameter changed    40  (same function, different parameter list)
//   access-control       35  (only*/role/owner tokens added/removed/changed)
//   function removed     35  (deleted entry point — check the callers)
//   fund path changed    30  (transfer/withdraw/mint/call{value}/...)
//   new/deleted file     20, binary uninspectable 15, other code 10
//   cosmetic/comment      2  (comment, blank, or formatting-only)
//
// Item score is its highest category weight plus 3 per additional
// distinct category (bonus capped at 6), so the stated weight order
// holds across items — a new fund-moving function (50+3) still ranks
// below a removed guard (60) — while combined changes outrank a
// single change of the same tier. Bands: audit-first >= 60, audit >= 30, skim >= 10,
// cosmetic < 10. Test/docs/example paths are capped at 5 — a guard
// deleted from a test must not outrank production changes.
//
// Anti-noise rules: a guard/access/fund line that is removed and
// re-added identically in the same function (moved by a refactor) is
// cancelled, not scored as removed. Access control is compared as a
// token set, so a signature rewrite that keeps `onlyOwner` does not
// read as an access-control change. A removed guard with a different
// guard added in its place is guard-changed, not guard-removed.
//
// Fail-closed: a missing pin returns status 'missing-pin' with an
// empty list — never a fabricated ranking. An empty diff returns
// status 'empty-diff' and says so honestly: no changes between the
// pins is NOT "the code is clean", and unchanged code is never
// cleared by this helper (the diff-first blind spot). A non-empty
// input that is not a unified diff throws.
//
// The output is a reading order with a reason per item, not a
// finding. Weights are hand-set and validated only on the synthetic
// discrimination fixture in tests/diff-priority.test.js.

const WEIGHTS = Object.freeze({
  'guard-removed': 60,
  'new-function': 50,
  'new-function-internal': 42,
  'guard-changed': 45,
  'parameter-changed': 40,
  'access-control-changed': 35,
  'function-removed': 35,
  'fund-path-changed': 30,
  'file-added-or-deleted': 20,
  'binary-uninspectable': 15,
  'other-code-change': 10,
  'cosmetic-or-comment': 2,
});

const GUARD_RE = /\b(require|assert)\s*\(|\brevert\b|\bthrow\b|\b_?check(?!Role|Owner|Admin)[A-Z]\w*\s*\(/;
const ACCESS_TOKEN_RE = /\bonly[A-Z]\w*|\bhasRole\b|\b_?check(?:Role|Owner|Admin)\w*\s*\(|\b(?:grant|revoke)Role\b|\bAccessControl\b|\bmsg\.sender\s*(?:==|!=)|\bowner\(\)\s*(?:==|!=)|\brequire\s*\(\s*msg\.sender|\bmodifier\s+only\w*|\bisOwner\b/g;
const FUND_RE = /\b(?:safeTransfer(?:From)?|transferFrom|transfer|withdraw\w*|deposit\w*|mint\w*|burn\w*|redeem\w*|claim\w*|payout\w*|sendValue|delegatecall)\b|\.call\s*(?:\{|\()|\.send\s*\(|call\{[^}]*value/;
const COMMENT_RE = /^\s*(?:\/\/|\/\*|\*(?!\/)|\*\/|#(?!!)|<!--|-->)/;
const NON_PRODUCTION_RE = /(^|\/)(?:tests?|__tests__|docs?|examples?|fixtures?)(\/|$)|\.md$/i;
const SIGNATURE_RES = [
  /\bfunction\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)/,
  /\bfn\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/,
  /\bdef\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/,
  /(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*=>/,
  /\b(?:constructor|modifier)\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/,
];

function signatureOf(line) {
  for (const re of SIGNATURE_RES) {
    const m = line.match(re);
    if (m) return { name: m[1], params: m[2].replace(/\s+/g, ' ').trim() };
  }
  return null;
}

function normalize(line) {
  return line.replace(/\s+/g, ' ').trim();
}

function parseUnifiedDiff(diff) {
  const files = [];
  let file = null;
  let hunk = null;
  for (const raw of diff.split('\n')) {
    if (raw.startsWith('diff --git ')) {
      const m = raw.match(/^diff --git a\/(.+?) b\/(.+)$/);
      file = {
        oldPath: m ? m[1] : null,
        newPath: m ? m[2] : null,
        binary: false,
        newFile: false,
        deletedFile: false,
        renamed: false,
        hunks: [],
      };
      files.push(file);
      hunk = null;
    } else if (!file) {
      continue;
    } else if (raw.startsWith('Binary files ') || raw.startsWith('GIT binary patch')) {
      file.binary = true;
    } else if (raw.startsWith('new file mode')) {
      file.newFile = true;
    } else if (raw.startsWith('deleted file mode')) {
      file.deletedFile = true;
    } else if (raw.startsWith('rename from ')) {
      file.renamed = true;
      file.oldPath = raw.slice('rename from '.length);
    } else if (raw.startsWith('rename to ')) {
      file.renamed = true;
      file.newPath = raw.slice('rename to '.length);
    } else if (raw.startsWith('--- ')) {
      const p = raw.slice(4).trim();
      if (p !== '/dev/null') file.oldPath = p.replace(/^a\//, '');
    } else if (raw.startsWith('+++ ')) {
      const p = raw.slice(4).trim();
      if (p !== '/dev/null') file.newPath = p.replace(/^b\//, '');
    } else if (raw.startsWith('@@ ')) {
      const m = raw.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@\s?(.*)$/);
      hunk = {
        oldStart: m ? Number(m[1]) : null,
        newStart: m ? Number(m[2]) : null,
        context: m ? m[3] : '',
        entries: [],
      };
      file.hunks.push(hunk);
    } else if (hunk && (raw.startsWith('+') || raw.startsWith('-') || raw.startsWith(' '))) {
      const type = raw[0] === '+' ? 'added' : raw[0] === '-' ? 'removed' : 'context';
      hunk.entries.push({ type, text: raw.slice(1) });
    }
  }
  return files;
}

// Split a file's hunks into per-function segments. A changed or
// context signature line switches the current function; the hunk
// header context (git's function-context heuristic) seeds it.
function segmentsOf(file) {
  const segments = new Map();
  const segmentFor = (fn, hunk) => {
    const key = fn || `@${hunk ? hunk.newStart : 0}`;
    if (!segments.has(key)) {
      segments.set(key, { function: fn, added: [], removed: [] });
    }
    return segments.get(key);
  };
  for (const hunk of file.hunks) {
    const seed = signatureOf(hunk.context || '');
    let current = seed ? seed.name : null;
    for (const entry of hunk.entries) {
      const sig = signatureOf(entry.text);
      if (sig) current = sig.name;
      if (entry.type === 'context') continue;
      segmentFor(current, hunk)[entry.type].push(entry.text);
    }
  }
  if (segments.size === 0) {
    // Binary / mode-only / rename-only file: one file-scope item.
    segments.set('@file', { function: null, added: [], removed: [] });
  }
  return [...segments.values()];
}

// Lines matching `re` on one side that have no identical (normalized)
// counterpart on the other side — a moved line cancels out.
function unmatched(lines, otherLines, re) {
  const pool = new Map();
  for (const line of otherLines) {
    if (re.test(line)) pool.set(normalize(line), (pool.get(normalize(line)) || 0) + 1);
  }
  const out = [];
  for (const line of lines) {
    if (!re.test(line)) continue;
    const key = normalize(line);
    if ((pool.get(key) || 0) > 0) pool.set(key, pool.get(key) - 1);
    else out.push(line);
  }
  return out;
}

function accessTokens(lines) {
  const tokens = new Set();
  for (const line of lines) {
    for (const m of line.matchAll(ACCESS_TOKEN_RE)) tokens.add(normalize(m[0]));
  }
  return tokens;
}

function evidence(lines) {
  return lines.slice(0, 3).map((l) => normalize(l).slice(0, 120));
}

function classifySegment(file, segment, fileRemovedSignatures) {
  const categories = [];
  const add = (category, reason, lines, weight) => {
    categories.push({
      category,
      weight: weight !== undefined ? weight : WEIGHTS[category],
      reason,
      evidence: evidence(lines || []),
    });
  };
  const { added, removed } = segment;

  if (file.binary) {
    add('binary-uninspectable',
      'binary file changed; contents cannot be inspected from the diff — verify separately', []);
    return categories;
  }

  // Guards: removed with no replacement > rewritten in place.
  const removedGuards = unmatched(removed, added, GUARD_RE);
  const addedGuards = unmatched(added, removed, GUARD_RE);
  if (removedGuards.length > addedGuards.length) {
    add('guard-removed',
      `${removedGuards.length - addedGuards.length} guard line(s) removed with no replacement guard in this function`,
      removedGuards);
  } else if (removedGuards.length > 0 && addedGuards.length > 0) {
    add('guard-changed',
      'guard rewritten in place — check the new condition is not weaker',
      [...removedGuards, ...addedGuards]);
  }

  // Signatures: new / removed / parameter-changed.
  const addedSigs = added.map(signatureOf).filter(Boolean);
  const removedSigs = removed.map(signatureOf).filter(Boolean);
  for (const sig of addedSigs) {
    const prior = removedSigs.find((s) => s.name === sig.name)
      || fileRemovedSignatures.find((s) => s.name === sig.name);
    if (!prior) {
      const line = added.find((l) => signatureOf(l) && signatureOf(l).name === sig.name) || '';
      const internal = /\b(?:internal|private)\b/.test(line);
      add('new-function',
        internal
          ? `new internal/private function ${sig.name}(${sig.params}) — new code path, check its callers`
          : `new function ${sig.name}(${sig.params}) — new surface since the audit pin, unaudited by definition`,
        [line],
        internal ? WEIGHTS['new-function-internal'] : WEIGHTS['new-function']);
    } else if (prior.params !== sig.params) {
      add('parameter-changed',
        `parameters of ${sig.name} changed: (${prior.params}) -> (${sig.params}) — check every caller and any validation the old shape implied`,
        added.filter((l) => signatureOf(l) && signatureOf(l).name === sig.name));
    }
  }
  for (const sig of removedSigs) {
    if (!addedSigs.some((s) => s.name === sig.name)) {
      add('function-removed',
        `function ${sig.name}(${sig.params}) removed — check remaining callers and interface/ABI drift`,
        removed.filter((l) => signatureOf(l) && signatureOf(l).name === sig.name));
    }
  }

  // Access control as a token set: keeping onlyOwner through a
  // signature rewrite is not an access-control change.
  const removedAccess = accessTokens(removed);
  const addedAccess = accessTokens(added);
  const lostAccess = [...removedAccess].filter((t) => !addedAccess.has(t));
  const gainedAccess = [...addedAccess].filter((t) => !removedAccess.has(t));
  if (lostAccess.length > 0 || gainedAccess.length > 0) {
    const parts = [];
    if (lostAccess.length > 0) parts.push(`removed: ${lostAccess.join(', ')}`);
    if (gainedAccess.length > 0) parts.push(`added: ${gainedAccess.join(', ')}`);
    add('access-control-changed',
      `access-control tokens changed (${parts.join('; ')}) — who can call this now vs at the audit pin`,
      [...removed, ...added].filter((l) => new RegExp(ACCESS_TOKEN_RE.source).test(l)));
  }

  // Fund path: unmatched transfer/withdraw/mint/call lines.
  const fundLines = [
    ...unmatched(removed, added, FUND_RE),
    ...unmatched(added, removed, FUND_RE),
  ];
  if (fundLines.length > 0) {
    add('fund-path-changed',
      'fund-moving lines changed (transfer/withdraw/mint/external call) — re-derive amounts, recipients, and ordering',
      fundLines);
  }

  if (categories.length === 0) {
    const changed = [...added, ...removed];
    const formattingOnly = changed.length > 0
      && unmatched(removed, added, /./).length === 0
      && unmatched(added, removed, /./).length === 0;
    const commentOnly = changed.length > 0
      && changed.every((l) => l.trim() === '' || COMMENT_RE.test(l));
    if (file.newFile || file.deletedFile) {
      add('file-added-or-deleted',
        file.newFile ? 'new file with no classified function change' : 'file deleted',
        changed);
    } else if (commentOnly || formattingOnly || changed.length === 0) {
      add('cosmetic-or-comment',
        changed.length === 0
          ? 'no content change (rename/mode only)'
          : 'comment/blank/formatting-only change',
        changed);
    } else {
      add('other-code-change',
        'code changed outside the weighted categories — skim for state writes and invariant breaks',
        changed);
    }
  }
  return categories;
}

function bandFor(score) {
  if (score >= 60) return 'audit-first';
  if (score >= 30) return 'audit';
  if (score >= 10) return 'skim';
  return 'cosmetic';
}

function prioritizeDiff(input) {
  if (!input || typeof input !== 'object') {
    throw new TypeError('prioritizeDiff requires { basePin, headPin, diff }');
  }
  const { basePin, headPin, diff } = input;
  if (!basePin || typeof basePin !== 'string' || !headPin || typeof headPin !== 'string') {
    return {
      status: 'missing-pin',
      basePin: basePin || null,
      headPin: headPin || null,
      priorities: [],
      summary: { files: 0, items: 0 },
      note: 'fail-closed: both pins (last-audit pin and head pin) are required; '
        + 'without them no priority list is produced — an unpinned diff is not evidence.',
    };
  }
  if (typeof diff !== 'string') {
    throw new TypeError('diff must be a unified-diff string');
  }
  if (diff.trim() === '') {
    return {
      status: 'empty-diff',
      basePin,
      headPin,
      priorities: [],
      summary: { files: 0, items: 0 },
      note: `empty diff between ${basePin} and ${headPin}: nothing changed since the audit pin. `
        + 'That is not a clean bill of health — unchanged code was not re-audited by this helper.',
    };
  }
  if (!/^diff --git /m.test(diff) && !/^--- /m.test(diff)) {
    throw new Error('input is not a unified diff (no diff --git / --- headers)');
  }

  const files = parseUnifiedDiff(diff);
  const items = [];
  for (const file of files) {
    const path = file.newPath || file.oldPath || '(unknown path)';
    const fileRemovedSignatures = file.hunks
      .flatMap((h) => h.entries)
      .filter((e) => e.type === 'removed')
      .map((e) => signatureOf(e.text))
      .filter(Boolean);
    for (const segment of segmentsOf(file)) {
      const categories = classifySegment(file, segment, fileRemovedSignatures);
      const primaryWeight = Math.max(...categories.map((c) => c.weight));
      const bonus = Math.min(6, 3 * (categories.length - 1));
      let score = primaryWeight + bonus;
      const reasons = categories.map((c) => c.reason);
      if (NON_PRODUCTION_RE.test(path) && score > 5) {
        score = 5;
        reasons.push('non-production path (test/docs/example) — capped at 5 so it cannot outrank production changes');
      }
      items.push({
        file: path,
        function: segment.function,
        scopeKnown: segment.function !== null,
        score,
        band: bandFor(score),
        categories,
        scoreBreakdown: { primaryWeight, additionalCategoryBonus: bonus },
        reasons,
        added: segment.added.length,
        removed: segment.removed.length,
        newFile: file.newFile,
        deletedFile: file.deletedFile,
        renamed: file.renamed,
      });
    }
  }

  items.sort((a, b) => b.score - a.score
    || Math.max(...b.categories.map((c) => c.weight)) - Math.max(...a.categories.map((c) => c.weight))
    || a.file.localeCompare(b.file)
    || String(a.function).localeCompare(String(b.function)));
  items.forEach((item, i) => { item.rank = i + 1; });

  return {
    status: 'ok',
    basePin,
    headPin,
    priorities: items,
    summary: {
      files: files.length,
      items: items.length,
      auditFirst: items.filter((i) => i.band === 'audit-first').length,
      audit: items.filter((i) => i.band === 'audit').length,
      skim: items.filter((i) => i.band === 'skim').length,
      cosmetic: items.filter((i) => i.band === 'cosmetic').length,
    },
    note: 'reading order only, not a finding: start at rank 1. '
      + 'Unchanged code is not cleared — a bug in untouched code, or an interaction '
      + 'between changed and unchanged code, is the diff-first blind spot.',
  };
}

function renderPriorityMarkdown(result) {
  const lines = [
    `# Diff-first audit priorities: ${result.basePin} -> ${result.headPin}`,
    '',
    `Status: ${result.status}. ${result.note}`,
    '',
  ];
  for (const item of result.priorities) {
    lines.push(`## ${item.rank}. ${item.file}${item.function ? ` — ${item.function}` : ' — (unknown scope)'} `
      + `[${item.band}, score ${item.score}, +${item.added}/-${item.removed}]`);
    for (const reason of item.reasons) lines.push(`- ${reason}`);
    lines.push('');
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  prioritizeDiff,
  parseUnifiedDiff,
  renderPriorityMarkdown,
  WEIGHTS,
};
