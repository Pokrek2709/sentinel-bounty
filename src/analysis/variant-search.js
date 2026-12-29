'use strict';

// Variant search (round 226): sibling/variant pass automation for a
// confirmed finding (docs/web2-hunting-checklist-v1.md section 5,
// adopted round 224; docs/variant-search-v1.md).
//
// Given one confirmed finding as a seed pin (file:line) or a named
// pattern shape, search source we already hold for other occurrences
// of the same pattern shape and return CANDIDATES pinned file:line
// with context and a guard annotation, for manual review.
//
// Hard limits, by design:
// - A candidate is never a finding. Every candidate carries
//   verdict: 'candidate-not-a-finding'. Promotion needs manual
//   review plus the finding gate / Track C checklist, exactly as
//   before this helper existed.
// - Matching is textual/structural (token shape of the seed line, or
//   a named regex shape), not semantic: no data-flow, no taint, no
//   proof the guard present actually guards, no proof a guard-absent
//   site is reachable or exploitable. The guard annotation only
//   orders the review queue; a guard-present candidate still needs
//   its guard implementation read (hostile-repo reading, checklist
//   section 5), and a guard-absent candidate may be intended-public.
// - Pure functions over in-memory source text. No network, no file
//   system, no target interaction. The CLI wrapper
//   (scripts/variant-search.cjs) only reads local files named by
//   the operator.

const KEYWORDS = new Set([
  // JavaScript / TypeScript
  'const', 'let', 'var', 'function', 'return', 'if', 'else', 'for',
  'while', 'await', 'async', 'new', 'typeof', 'instanceof', 'throw',
  'try', 'catch', 'switch', 'case', 'break', 'continue', 'class',
  'extends', 'import', 'export', 'default', 'delete', 'void', 'yield',
  'this', 'super', 'null', 'undefined', 'true', 'false',
  // Solidity
  'contract', 'interface', 'library', 'mapping', 'address', 'uint256',
  'uint', 'int', 'bool', 'bytes', 'string', 'memory', 'storage',
  'calldata', 'external', 'internal', 'public', 'private', 'payable',
  'view', 'pure', 'virtual', 'override', 'modifier', 'event', 'emit',
  'require', 'revert', 'assert', 'unchecked', 'constructor', 'immutable',
  'constant', 'indexed', 'assembly',
  // PHP
  'echo', 'print', 'foreach', 'as', 'fn', 'global', 'static', 'final',
  'abstract', 'namespace', 'use', 'isset', 'empty', 'array', 'list',
]);

// Identifiers whose identity is part of the pattern shape (globals
// and superglobals), kept literal in structural derivation.
const KEPT_IDENTIFIERS = new Set([
  'tx', 'msg', 'block', 'abi', 'console', 'Math', 'JSON', 'Object',
  'Array', 'Promise', 'Number', 'String', 'Boolean',
  '$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES', '$_SERVER',
  '$_SESSION', '$_ENV', '$GLOBALS',
]);

const IDENTIFIER_RE = '[A-Za-z_$][A-Za-z0-9_$]*';
const NUMBER_RE = '\\d+(?:\\.\\d+)?';
const STRING_RE = '(?:"(?:[^"\\\\]|\\\\.)*"|\'(?:[^\'\\\\]|\\\\.)*\'|`(?:[^`\\\\]|\\\\.)*`)';

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Strip //, /* */ and (PHP) # comments while preserving line count
// and string contents, so a pattern mentioned in a comment is not a
// candidate but a pattern inside a string literal (SQL text,
// template interpolation) still matches. Approximate lexer: string
// state is tracked per quote character; template-literal ${}
// nesting is not modelled.
function stripComments(content, language) {
  const lines = String(content).split('\n');
  let inBlock = false;
  return lines.map((line) => {
    let out = '';
    let quote = null;
    for (let i = 0; i < line.length; i += 1) {
      const ch = line[i];
      const next = line[i + 1] || '';
      if (inBlock) {
        if (ch === '*' && next === '/') { inBlock = false; i += 1; }
        continue;
      }
      if (quote) {
        out += ch;
        if (ch === '\\') { out += next; i += 1; } else if (ch === quote) quote = null;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') { quote = ch; out += ch; continue; }
      if (ch === '/' && next === '/') break;
      if (ch === '/' && next === '*') { inBlock = true; i += 1; continue; }
      if (language === 'php' && ch === '#') break;
      out += ch;
    }
    return out;
  });
}

function languageOf(file, explicit) {
  if (explicit) return explicit;
  const name = String(file || '').toLowerCase();
  if (name.endsWith('.sol')) return 'solidity';
  if (name.endsWith('.php')) return 'php';
  if (/\.(mjs|cjs|js|ts|tsx|jsx)$/.test(name)) return 'javascript';
  if (name.endsWith('.py')) return 'python';
  return 'text';
}

// Tokenize one seed line for structural derivation.
function tokenize(line) {
  const tokens = [];
  const re = /\s*(?:(?<string>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)|(?<number>\d+(?:\.\d+)?)|(?<ident>\$?[A-Za-z_][A-Za-z0-9_$]*)|(?<op>===|!==|==|!=|>=|<=|&&|\|\||\+\+|--|\+=|-=|\*=|\/=|=>|->|::|\.\.\.|.))/g;
  let match;
  while ((match = re.exec(line)) !== null) {
    if (match[0].trim() === '') break;
    const { string, number, ident, op } = match.groups;
    if (string !== undefined) tokens.push({ type: 'string', value: string });
    else if (number !== undefined) tokens.push({ type: 'number', value: number });
    else if (ident !== undefined) tokens.push({ type: 'ident', value: ident });
    else if (op !== undefined && op.trim() !== '') tokens.push({ type: 'op', value: op });
    if (re.lastIndex >= line.length) break;
  }
  return tokens;
}

// Derive a structural regex from a seed line: keywords, member names
// (after . / -> / ::), callee names (identifier before (), kept
// globals, and operators stay literal; other identifiers, numbers,
// and string literals become shape placeholders. Example:
//   const invoice = invoices.get(invoiceMatch[1]);
//   -> const <id> = <id>.get(<id>[<num>]);
// which also matches the notes and profile lookups in the lab.
function deriveStructuralPattern(seedLine, options = {}) {
  const code = stripComments(seedLine, 'javascript')[0].trim();
  if (!code) throw new Error('variant-search: seed line is empty or comment-only');
  const tokens = tokenize(code);
  if (tokens.length === 0) throw new Error('variant-search: seed line has no tokens');
  const parts = [];
  const shape = [];
  tokens.forEach((token, i) => {
    const prev = tokens[i - 1];
    const next = tokens[i + 1];
    if (token.type === 'string') { parts.push(STRING_RE); shape.push('<string>'); return; }
    if (token.type === 'number') { parts.push(NUMBER_RE); shape.push('<num>'); return; }
    if (token.type === 'op') { parts.push(escapeRegExp(token.value)); shape.push(token.value); return; }
    // '.' is member access in JS/Solidity but string concatenation
    // in PHP, where member access is '->'.
    const memberOps = options.language === 'php' ? ['->', '::'] : ['.', '->', '::'];
    const isMember = prev && prev.type === 'op' && memberOps.includes(prev.value);
    const isCallee = next && next.type === 'op' && next.value === '(';
    if (KEYWORDS.has(token.value) || KEPT_IDENTIFIERS.has(token.value)
      || isMember || isCallee) {
      parts.push(escapeRegExp(token.value));
      shape.push(token.value);
    } else if (token.value.startsWith('$')) {
      parts.push('\\$[A-Za-z_][A-Za-z0-9_]*');
      shape.push('<$var>');
    } else {
      parts.push(IDENTIFIER_RE);
      shape.push('<id>');
    }
  });
  return {
    regexSource: parts.join('\\s*'),
    shape: shape.join(' '),
    seedLine: code,
  };
}

// Guard signals per profile. A signal is textual evidence a guard of
// the relevant kind sits near the candidate; it is NOT proof the
// guard works. Authentication alone never counts as an ownership
// guard (the lab IDOR handler authenticates and still leaks).
const GUARD_SIGNALS = Object.freeze({
  ownership: [
    ['ownership-comparison', /\.(owner|userId|user_id|accountId|account_id|authorId)\s*(?:!==|===|!=|==)|(?:!==|===|!=|==)\s*(?:\w+\.)?(username|userId|user_id|msg\.sender|currentUser\w*|sessionUser\w*)/],
    ['sender-require', /require\s*\([^)]*msg\.sender/],
    ['access-modifier', /\bonly(Owner|Admin|Role|Authorized|Governance)\b|\bhasRole\s*\(/],
  ],
  encoding: [
    ['html-encoding', /\b(escapeHtml|encodeURIComponent|htmlspecialchars|htmlentities|DOMPurify\.sanitize|sanitizeHtml)\s*\(/],
  ],
  'return-checked': [
    // The call's bool is captured: (bool success,) = x.call(...),
    // bool ok = token.transfer(...), ok = token.transfer(...).
    ['assignment-checked', /(?:\(\s*bool\s+\w+[^)]*\)|\bbool\s+\w+|\b\w+)\s*=(?!=)[^;]*\.(?:call|delegatecall|staticcall|send|transfer|transferFrom)\b/],
    // The call sits inside a condition: if (!token.transfer(...)),
    // require(token.transfer(...)). The character class excludes
    // comparison operators so `if (balance > 0) x.transfer(...)`
    // (call outside the condition) does not count.
    ['condition-checked', /\b(?:if|require|assert)\s*\(\s*!?\s*[\w.\s()[\]]*\.(?:transfer|transferFrom|send|call|delegatecall|staticcall)\s*(?:\(|\{)/],
    // The bool is passed to a checking wrapper:
    // _requireSufficientBalance(LINK.transfer(...)).
    ['nested-argument', /\(\s*[\w.]+\.(?:transfer|transferFrom)\s*\(/],
    ['return-checked', /^\s*return\b[^;]*\.(?:transfer|transferFrom|call|send)\b/],
    ['success-checked-after', /\b(require|if)\s*\(\s*!?\s*(success|ok|sent|result)\b/],
  ],
  allowlist: [
    ['allowlist-check', /\b(allowlist|allowedHosts|allowedOrigins|isAllowed\w*|isPrivate\w*|privateAddress)\b/],
    ['host-check', /\.(hostname|host)\s*(?:!==|===|!=|==)|\bincludes\s*\([^)]*(?:hostname|host)/],
  ],
  'prepared-statement': [
    ['prepared', /\b(prepare|bindParam|bindValue|bind_param)\s*\(/],
    ['escaped', /\b(mysqli_real_escape_string|PDO::quote)\s*\(/],
  ],
  'shell-escaping': [
    ['escaped', /\b(escapeshellarg|escapeshellcmd)\s*\(/],
  ],
  initializer: [
    ['initializer-modifier', /\b(initializer|reinitializer|onlyOwner|onlyAdmin)\b/],
  ],
});

// Named pattern shapes: starting points keyed to finding classes we
// already confirm with detectors or the Web2 checklist. Each shape
// is a line regex plus the guard profile that orders review.
const PATTERN_SHAPES = Object.freeze({
  'solidity-tx-origin': {
    language: 'solidity',
    regex: /\btx\.origin\b/,
    guardProfile: null,
    description: 'tx.origin use (authorization through tx.origin shape)',
  },
  'solidity-low-level-call': {
    language: 'solidity',
    regex: /\.(?:call|delegatecall|staticcall|send)\s*(?:\{|\()/,
    guardProfile: 'return-checked',
    description: 'low-level call/send; review whether the return value is checked',
  },
  'solidity-erc20-transfer': {
    language: 'solidity',
    regex: /\.(?:transfer|transferFrom)\s*\(/,
    guardProfile: 'return-checked',
    description: 'ERC20-style transfer/transferFrom (2+/3+ args); review return-value check',
    // Native ETH .transfer(amount) (1 arg) and declarations are not
    // this shape; argument count is checked per candidate line.
    filter: (line) => {
      if (/^\s*function\b/.test(line) || /\bfunction\s+(?:transfer|transferFrom)\s*\(/.test(line)) return false;
      const open = line.search(/\.(?:transfer|transferFrom)\s*\(/);
      const args = topLevelArgCount(line, line.indexOf('(', open));
      return args >= 2;
    },
  },
  'solidity-unprotected-initializer': {
    language: 'solidity',
    regex: /\bfunction\s+initialize\w*\s*\(/,
    guardProfile: 'initializer',
    description: 'initialize* entry point; review initializer/access modifier',
  },
  'web2-object-lookup': {
    language: 'javascript',
    regex: /\.(?:get|findById|findOne|find)\s*\(\s*[^)]*(?:Match\[|(?:params|query|body)\.\w*(?:[Ii]d)\b)/,
    guardProfile: 'ownership',
    description: 'object lookup keyed by request-derived id (IDOR sibling shape); authentication is not an ownership guard',
  },
  'web2-unencoded-interpolation': {
    language: 'javascript',
    regex: /\$\{(?!\s*(?:escapeHtml|encodeURIComponent|Number|parseInt|parseFloat)\b)[^}]+\}|\.innerHTML\s*=|document\.write\s*\(/,
    guardProfile: 'encoding',
    description: 'template interpolation into an HTML-bearing line / innerHTML sink without an encoder at the sink',
    // Bare template interpolation (session ids, cookies) is not an
    // HTML sink; require markup or a DOM sink on the same line.
    filter: (line) => /<|innerHTML|document\.write/.test(line),
  },
  'web2-server-fetch': {
    language: 'javascript',
    regex: /\bfetch\s*\(|https?\.get\s*\(|axios\.(?:get|post)\s*\(/,
    guardProfile: 'allowlist',
    description: 'server-side fetch call site (SSRF sibling shape); review allowlist/private refusal',
  },
  'php-sql-interpolation': {
    language: 'php',
    regex: /\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^;]*\$[A-Za-z_]/i,
    guardProfile: 'prepared-statement',
    description: 'SQL text with an interpolated PHP variable',
  },
  'php-command-exec': {
    language: 'php',
    regex: /\b(?:shell_exec|passthru|popen|proc_open|exec|system)\s*\(/,
    guardProfile: 'shell-escaping',
    description: 'PHP command execution call site; review escaping / fixed command',
  },
  'php-server-fetch': {
    language: 'php',
    regex: /\b(?:file_get_contents|curl_exec|fopen)\s*\(/,
    guardProfile: 'allowlist',
    description: 'PHP server-side fetch call site (SSRF sibling shape)',
  },
});

function topLevelArgCount(line, openIndex) {
  if (openIndex < 0) return 0;
  let depth = 0;
  let commas = 0;
  let quote = null;
  let sawContent = false;
  for (let i = openIndex; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; sawContent = true; continue; }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') {
      depth -= 1;
      if (depth === 0) break;
    } else if (ch === ',' && depth === 1) commas += 1;
    else if (!/\s/.test(ch)) sawContent = true;
  }
  return sawContent ? commas + 1 : 0;
}

function compilePattern(spec) {
  if (!spec || typeof spec !== 'object') {
    throw new Error('variant-search: pattern spec required');
  }
  const kinds = ['shape', 'seedLine', 'regex'].filter((k) => spec[k] !== undefined);
  if (kinds.length !== 1) {
    throw new Error('variant-search: exactly one of shape, seedLine, regex is required');
  }
  if (spec.shape !== undefined) {
    const shape = PATTERN_SHAPES[spec.shape];
    if (!shape) {
      throw new Error(`variant-search: unknown shape ${spec.shape}; known: ${Object.keys(PATTERN_SHAPES).join(', ')}`);
    }
    return {
      kind: 'shape',
      name: spec.shape,
      regex: new RegExp(shape.regex.source, shape.regex.flags.replace('g', '')),
      guardProfile: spec.guardProfile !== undefined ? spec.guardProfile : shape.guardProfile,
      filter: shape.filter || null,
      description: shape.description,
    };
  }
  if (spec.seedLine !== undefined) {
    const mode = spec.mode || 'structural';
    if (mode === 'exact') {
      const literal = String(spec.seedLine).trim().replace(/\s+/g, ' ');
      return {
        kind: 'seed-exact',
        name: null,
        regex: new RegExp(escapeRegExp(literal).replace(/ /g, '\\s+')),
        guardProfile: spec.guardProfile || null,
        filter: null,
        description: `exact seed line: ${literal}`,
        shape: literal,
      };
    }
    if (mode !== 'structural') throw new Error(`variant-search: unknown mode ${mode}`);
    const derived = deriveStructuralPattern(spec.seedLine, { language: spec.language });
    return {
      kind: 'seed-structural',
      name: null,
      regex: new RegExp(derived.regexSource),
      guardProfile: spec.guardProfile || null,
      filter: null,
      description: `structural seed shape: ${derived.shape}`,
      shape: derived.shape,
    };
  }
  const source = String(spec.regex);
  if (source.length === 0 || source.length > 500) {
    throw new Error('variant-search: custom regex must be 1-500 characters');
  }
  if (/\([^)]*[+*]\)[+*{]/.test(source)) {
    throw new Error('variant-search: custom regex with nested quantifiers refused (catastrophic backtracking risk)');
  }
  return {
    kind: 'regex',
    name: null,
    regex: new RegExp(source, spec.flags || ''),
    guardProfile: spec.guardProfile || null,
    filter: null,
    description: `custom regex: /${source}/`,
  };
}

// Where a guard of each kind can sit relative to the candidate.
// Encoding must be at the sink line itself: an encoder on the next
// line encodes a different value (the lab bio sibling sits one line
// below the unencoded display-name sink and must not cover it).
const GUARD_WINDOWS = Object.freeze({
  ownership: { before: 2, after: 6 },
  encoding: { before: 0, after: 0 },
  'return-checked': { before: 0, after: 3 },
  allowlist: { before: 6, after: 2 },
  'prepared-statement': { before: 6, after: 0 },
  'shell-escaping': { before: 4, after: 0 },
  initializer: { before: 0, after: 3 },
});

function annotateGuard(codeLines, index, guardProfile, guardWindow) {
  if (!guardProfile) {
    return { guard: 'not-applicable', guardSignals: [], reviewPriority: 'review-first' };
  }
  const signals = GUARD_SIGNALS[guardProfile];
  if (!signals) throw new Error(`variant-search: unknown guard profile ${guardProfile}`);
  const window = GUARD_WINDOWS[guardProfile] || { before: 2, after: guardWindow };
  // Do not let the window cross a block boundary: a guard in the
  // next handler must not cover this candidate. A non-empty line
  // dedented below the candidate line ends the block (closing
  // braces included); blank lines do not.
  const indentOf = (line) => line.match(/^\s*/)[0].length;
  const candidateIndent = indentOf(codeLines[index]);
  let from = Math.max(0, index - window.before);
  for (let i = index - 1; i >= from; i -= 1) {
    if (codeLines[i].trim() && indentOf(codeLines[i]) < candidateIndent) {
      from = i + 1;
      break;
    }
  }
  let to = Math.min(codeLines.length - 1, index + window.after);
  for (let i = index + 1; i <= to; i += 1) {
    if (codeLines[i].trim() && indentOf(codeLines[i]) < candidateIndent) {
      to = i - 1;
      break;
    }
  }
  const found = [];
  for (const [name, re] of signals) {
    for (let i = from; i <= to; i += 1) {
      if (re.test(codeLines[i])) {
        found.push({ signal: name, line: i + 1 });
        break;
      }
    }
  }
  return found.length > 0
    ? { guard: 'present', guardSignals: found, reviewPriority: 'review-guard-present' }
    : { guard: 'absent', guardSignals: [], reviewPriority: 'review-first' };
}

// sources: [{ file, content, language? }]
// options: { pattern: spec, seedPin: {file, line} | null,
//            includeSeed: bool, contextLines: n, guardWindow: n,
//            maxCandidates: n }
// The seed pin itself is excluded unless includeSeed, and is always
// marked isSeed when included. Candidates are sorted review-first
// (guard absent / not-applicable) before guard-present, then by pin.
// Pins are portable identifiers (file:line in reports/labels), so
// Windows backslash separators normalize to '/' (r479: corpus pins
// built from path.relative on Windows never matched labelled pins).
function normalizePinFile(file) {
  return String(file).replace(/\\/g, '/');
}

function searchVariants(sources, options = {}) {
  if (!Array.isArray(sources) || sources.length === 0) {
    throw new Error('variant-search: at least one source is required');
  }
  const pattern = compilePattern(options.pattern);
  const contextLines = options.contextLines === undefined ? 2 : options.contextLines;
  const guardWindow = options.guardWindow === undefined ? 6 : options.guardWindow;
  const maxCandidates = options.maxCandidates || 500;
  const seedPin = options.seedPin ? { ...options.seedPin, file: normalizePinFile(options.seedPin.file) } : null;
  const candidates = [];
  let truncated = false;

  for (const rawSource of sources) {
    const source = { ...rawSource, file: normalizePinFile(rawSource.file) };
    const language = languageOf(source.file, source.language);
    const rawLines = String(source.content).split('\n');
    const codeLines = stripComments(source.content, language);
    for (let i = 0; i < codeLines.length; i += 1) {
      const code = codeLines[i];
      if (!code.trim()) continue;
      if (code.length > 2000) continue; // minified/generated line; not reviewable as a pin
      if (!pattern.regex.test(code)) continue;
      if (pattern.filter && !pattern.filter(code)) continue;
      const isSeed = Boolean(seedPin && seedPin.file === source.file && seedPin.line === i + 1);
      if (isSeed && !options.includeSeed) continue;
      const guard = annotateGuard(codeLines, i, pattern.guardProfile, guardWindow);
      const context = [];
      for (let j = Math.max(0, i - contextLines);
        j <= Math.min(rawLines.length - 1, i + contextLines); j += 1) {
        context.push({ line: j + 1, text: rawLines[j], isCandidate: j === i });
      }
      candidates.push({
        file: source.file,
        line: i + 1,
        pin: `${source.file}:${i + 1}`,
        language,
        text: rawLines[i].trim(),
        isSeed,
        verdict: 'candidate-not-a-finding',
        ...guard,
        context,
      });
      if (candidates.length >= maxCandidates) { truncated = true; break; }
    }
    if (truncated) break;
  }

  const rank = (c) => (c.reviewPriority === 'review-first' ? 0 : 1);
  candidates.sort((a, b) => rank(a) - rank(b)
    || a.file.localeCompare(b.file) || a.line - b.line);

  return {
    pattern: {
      kind: pattern.kind,
      name: pattern.name,
      description: pattern.description,
      shape: pattern.shape || null,
      guardProfile: pattern.guardProfile,
    },
    seedPin,
    sourcesSearched: sources.length,
    truncated,
    candidates,
    summary: {
      candidates: candidates.length,
      reviewFirst: candidates.filter((c) => c.reviewPriority === 'review-first').length,
      guardPresent: candidates.filter((c) => c.guard === 'present').length,
      guardAbsent: candidates.filter((c) => c.guard === 'absent').length,
    },
    note: 'Candidates for manual review only; none is a finding without review plus the finding gate / pre-submit checklist.',
  };
}

// Honest scoring against a hand-labelled expected set, for
// validation rounds. expected: [{file, line, label}] where label is
// 'true-sibling' (pattern occurrence a reviewer confirms belongs to
// the seed class), 'safe-sibling' (same shape, guard makes it safe),
// or 'noise' (same shape, unrelated/intended). Precision is over
// returned candidates; recall is over expected true siblings.
function scoreCandidates(result, expected) {
  const byPin = new Map(expected.map((e) => [`${normalizePinFile(e.file)}:${e.line}`, e.label]));
  const counts = { trueSibling: 0, safeSibling: 0, noise: 0, unlabelled: 0 };
  for (const candidate of result.candidates) {
    const label = byPin.get(candidate.pin);
    if (label === 'true-sibling') counts.trueSibling += 1;
    else if (label === 'safe-sibling') counts.safeSibling += 1;
    else if (label === 'noise') counts.noise += 1;
    else counts.unlabelled += 1;
  }
  const expectedTrue = expected.filter((e) => e.label === 'true-sibling');
  const foundTrue = expectedTrue.filter(
    (e) => result.candidates.some((c) => c.pin === `${normalizePinFile(e.file)}:${e.line}`)).length;
  const total = result.candidates.length;
  return {
    ...counts,
    candidates: total,
    // Pattern-occurrence precision: true + safe siblings are real
    // occurrences of the shape; noise/unlabelled are not.
    occurrencePrecision: total === 0 ? null
      : (counts.trueSibling + counts.safeSibling) / total,
    trueSiblingRecall: expectedTrue.length === 0 ? null
      : foundTrue / expectedTrue.length,
    foundTrue,
    expectedTrue: expectedTrue.length,
  };
}

function formatCandidates(result) {
  const lines = [
    `variant search: ${result.pattern.description}`,
    `sources searched: ${result.sourcesSearched}; candidates: ${result.summary.candidates}`
      + ` (review-first ${result.summary.reviewFirst}, guard-present ${result.summary.guardPresent})`
      + (result.truncated ? '; TRUNCATED at cap' : ''),
    result.note,
    '',
  ];
  for (const c of result.candidates) {
    const guardText = c.guard === 'present'
      ? `guard present (${c.guardSignals.map((g) => `${g.signal}@${g.line}`).join(', ')})`
      : `guard ${c.guard}`;
    lines.push(`[${c.reviewPriority}] ${c.pin}${c.isSeed ? ' (seed)' : ''} — ${guardText}`);
    for (const ctx of c.context) {
      lines.push(`  ${ctx.isCandidate ? '>' : ' '} ${ctx.line}: ${ctx.text.trim()}`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

module.exports = {
  PATTERN_SHAPES,
  GUARD_SIGNALS,
  GUARD_WINDOWS,
  stripComments,
  tokenize,
  deriveStructuralPattern,
  compilePattern,
  searchVariants,
  scoreCandidates,
  formatCandidates,
  languageOf,
};
