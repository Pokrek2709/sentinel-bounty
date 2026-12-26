// npm/package unsafe-pattern detector (round 368):
// npm-unsafe-patterns.
//
// Why it exists, measured: r359 declared npm the last
// unmeasured class; r364-r367 closed go/mobile/api, leaving
// npm sole unmeasured. On the r368 labeled npm corpus
// (corpus/npm/, 24 positive + 24 negative synthetic package
// fixtures — Node source + package.json manifests, 2 per
// pattern) the generic detectors catch only part, and
// guard-blind: secret-scan / hardcoded-credential /
// insecure-crypto / insecure-transport 0/24 each;
// dangerous-call 5/24 with 3/24 negatives flagged (execFile
// argv form and schema-pinned yaml.load included);
// tainted-prototype-pollution, tainted-path-traversal,
// tainted-command-execution and tainted-ssrf each 2/24 —
// their own family — while flagging both safe negatives of
// that family (guard/containment/argv/allowlist shapes not
// recognised); tainted-deserialize 1/24 plus its safe
// negative; tainted-redos 0/24. The eight manifest positives
// (postinstall, typosquat/dependency-confusion, files-field
// leak, exports bypass) have no generic coverage at all and
// the tainted-* family errors on .json manifests (8/24).
// Union of all eleven measured detectors: 11/24 positives,
// 9/24 negatives flagged. This detector is the minimal npm
// layer the fixtures prove necessary — no more.
//
// Patterns (regex over one file's text, comments blanked;
// manifest rules parse the JSON when the file is .json):
//   npm-prototype-pollution       recursive merge/extend
//                                 assigning nested keys with
//                                 no __proto__ guard token
//                                 (CWE-1321)
//   npm-redos                     regex group whose first
//                                 atom is quantified and the
//                                 group itself quantified
//                                 (nested quantifier, CWE-1333)
//   npm-path-traversal            archive entry path joined
//                                 into the destination with
//                                 no containment token
//                                 (zip-slip, CWE-22)
//   npm-command-injection         exec/execSync shell string
//                                 built by interpolation or
//                                 concatenation (CWE-78)
//   npm-ssrf                      fetch/https.get of a
//                                 url-named identifier with
//                                 no host-allowlist token
//                                 (CWE-918)
//   npm-unsafe-deserialization    node-serialize unserialize
//                                 or yaml.load with no schema
//                                 token (CWE-502)
//   npm-postinstall-dangerous     install script fetching or
//                                 piping remote code /
//                                 node -e network shape
//                                 (CWE-506)
//   npm-typosquat-dependency-confusion
//                                 dependency name a near-miss
//                                 (Damerau distance 1) of a
//                                 popular package, or an
//                                 unscoped internal/private
//                                 dependency name (CWE-1357)
//   npm-files-field-leak          files allowlist naming
//                                 .env/.npmrc/keys or a
//                                 whole-tree glob (CWE-200)
//   npm-exports-bypass            exports wildcard subpath
//                                 exposing package internals
//                                 (CWE-862)
//   npm-vm-eval-escape            eval / new Function / vm
//                                 runIn*Context with no
//                                 codeGeneration guard
//                                 (CWE-95)
//   npm-timing-unsafe-compare     ===/!== on a token /
//                                 signature / secret /
//                                 api-key named value with no
//                                 timingSafeEqual (CWE-208)
//
// Declared unmeasured (no fixture, not claimed): guards and
// config in another file (.npmignore, publishConfig, scope
// registry mapping in .npmrc, merge guard in a sibling
// module); tarball contents actually published; registry
// truth for typosquat/dependency-confusion (a near-miss name
// can be a legitimate package — signal only, below gate
// without a registry check); ReDoS alternation-overlap
// subshape ((a|aa)+); field recall beyond the r369 sample
// (20 real advisory excerpts, 10/12 patterns, recall 15/20
// after in-pattern fixes, patched FP 0/14 — corpus/npm-field;
// r436 closes three of the five remaining misses with narrow
// shapes — empty-able class + empty-able separator group and
// lazy any-char + backreference ReDoS, protocol-relative
// first-segment template SSRF — recall 18/20, patched FP
// still 0/14; decompress usage-only excerpt and event-stream
// dependency payload stay structural misses; files-field
// leak and exports bypass had no quotable published case
// and stay field-unmeasured).
//
// Guards are file-level approximations, honestly: any
// __proto__/containment/allowlist/schema/codeGeneration/
// timingSafeEqual token in the file suppresses its rule even
// if the guard covers something else. That trades recall for
// precision. A match proves the shape is present in
// operator-supplied local text; reachability and published
// state stay unproven, so confidence is `potential`.
// Test files are scanned like any other text.
//
// Safety properties (tested): evidence carries only the
// matched shape with string literals blanked, truncated —
// an install-script value or secret is never printed;
// finding_id deterministic; at most MAX_FINDINGS_PER_RECORD
// (100) with drops recorded in `errors`; content over
// MAX_CONTENT_CHARS (1,000,000) skipped; language gate via
// npm-language-gate.js. Node stdlib only, no I/O.
'use strict';

const crypto = require('node:crypto');
const { normalizeRawFinding } = require('./normalized-record');
const { checkNpmLanguageGate, fileExtension } = require('./npm-language-gate');

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;
const DETECTOR_NAME = 'npm-unsafe-patterns';

const PATTERN_META = {
  'npm-prototype-pollution': {
    label: 'recursive merge/extend with no __proto__ guard (prototype pollution)',
    vulnerability_type: 'improperly controlled modification of object prototype attributes', severity: 'high', cwe_id: 'CWE-1321',
    impact: 'A crafted __proto__ key in caller-supplied options pollutes Object.prototype for the whole process.',
    remediation: 'Skip __proto__/constructor/prototype keys at every merge depth, or merge into null-prototype objects.',
  },
  'npm-redos': {
    label: 'regex with nested quantifiers (ReDoS)',
    vulnerability_type: 'inefficient regular expression complexity', severity: 'medium', cwe_id: 'CWE-1333',
    impact: 'A crafted near-miss input makes the regex backtrack exponentially and hangs the event loop.',
    remediation: 'Rewrite as a single anchored linear pattern (one quantified class, separator-anchored groups) and cap input length.',
  },
  'npm-path-traversal': {
    label: 'archive entry path written without containment check (zip-slip)',
    vulnerability_type: 'improper limitation of a pathname to a restricted directory', severity: 'high', cwe_id: 'CWE-22',
    impact: 'A crafted ../ entry in a tar/zip archive writes files outside the extraction directory.',
    remediation: 'Resolve the destination and require it to stay under the extraction root (prefix/relative check) before writing.',
  },
  'npm-command-injection': {
    label: 'shell command string built from caller input (command injection)',
    vulnerability_type: 'improper neutralization of special elements used in an OS command', severity: 'high', cwe_id: 'CWE-78',
    impact: 'Shell metacharacters in the interpolated value run arbitrary commands with the process privileges.',
    remediation: 'Use execFile/spawn with an argument array and shell:false; never interpolate into a shell string.',
  },
  'npm-ssrf': {
    label: 'package fetches a caller-supplied URL with no host allowlist (SSRF)',
    vulnerability_type: 'server-side request forgery', severity: 'high', cwe_id: 'CWE-918',
    impact: 'Callers can make the host application request internal metadata/admin endpoints and read the responses.',
    remediation: 'Allowlist destination hosts (and block private ranges) before fetching any caller-supplied URL.',
  },
  'npm-unsafe-deserialization': {
    label: 'unsafe deserialization of caller-supplied data',
    vulnerability_type: 'deserialization of untrusted data', severity: 'high', cwe_id: 'CWE-502',
    impact: 'Crafted payloads instantiate arbitrary objects/functions (node-serialize) or custom YAML tags during load.',
    remediation: 'Parse JSON and validate against a schema, or pin yaml.load to a safe schema (JSON_SCHEMA).',
  },
  'npm-postinstall-dangerous': {
    label: 'install script fetching/piping remote code',
    vulnerability_type: 'embedded malicious code', severity: 'high', cwe_id: 'CWE-506',
    impact: 'Every install executes remote code with the installing user\u2019s privileges, outside lockfile review.',
    remediation: 'Remove network/shell install scripts; ship prebuilt artifacts in the tarball and verify checksums.',
  },
  'npm-typosquat-dependency-confusion': {
    label: 'dependency name near-miss of a popular package or unscoped internal name',
    vulnerability_type: 'reliance on insufficiently trustworthy component', severity: 'medium', cwe_id: 'CWE-1357',
    impact: 'A typosquatted or dependency-confused package can be published by an outsider and installed instead of the intended one.',
    remediation: 'Use the exact popular name, scope internal packages (@org/name) and pin the scope to the private registry.',
  },
  'npm-files-field-leak': {
    label: 'files field publishing secrets or the whole tree',
    vulnerability_type: 'exposure of sensitive information to an unauthorized actor', severity: 'medium', cwe_id: 'CWE-200',
    impact: 'The published tarball ships .env/keys or the entire working tree to anyone who installs the package.',
    remediation: 'Allowlist only build output (dist/lib) plus README/LICENSE in the files field.',
  },
  'npm-exports-bypass': {
    label: 'exports wildcard subpath exposing package internals',
    vulnerability_type: 'missing authorization', severity: 'medium', cwe_id: 'CWE-862',
    impact: 'Consumers can import internal modules the package never meant to expose, bypassing its public API boundary.',
    remediation: 'Enumerate exact export subpaths; drop wildcard mappings into src/internal trees.',
  },
  'npm-vm-eval-escape': {
    label: 'eval/new Function/vm execution of caller code without code-generation guard',
    vulnerability_type: 'improper neutralization of directives in dynamically evaluated code', severity: 'high', cwe_id: 'CWE-95',
    impact: 'Caller-supplied code runs with host access (vm contexts are not a security boundary) and escapes the sandbox.',
    remediation: 'Do not evaluate caller code; use a fixed operator table/parser, or a frozen context with codeGeneration disabled.',
  },
  'npm-timing-unsafe-compare': {
    label: 'token/signature compared with === (timing-unsafe)',
    vulnerability_type: 'observable timing discrepancy', severity: 'medium', cwe_id: 'CWE-208',
    impact: 'Response timing leaks how many leading characters of the secret matched, enabling byte-by-byte recovery.',
    remediation: 'Compare equal-length buffers/digests with crypto.timingSafeEqual.',
  },
};

// Popular package names for the typosquat near-miss signal.
// Exact matches are fine; Damerau distance 1 is the signal.
// A near-miss can be a legitimate package (preact vs react) —
// signal only, never a confirmed finding without a registry
// check.
const POPULAR_PACKAGES = [
  'lodash', 'express', 'axios', 'request', 'react', 'chalk',
  'debug', 'commander', 'moment', 'uuid', 'webpack',
  'typescript', 'eslint', 'prettier', 'jest', 'mocha', 'cors',
  'dotenv', 'jsonwebtoken', 'bcrypt', 'mongoose', 'socket.io',
  'underscore', 'async', 'bluebird', 'cheerio', 'puppeteer',
  'nodemailer', 'passport', 'sequelize', 'redis', 'mysql',
  'pg', 'mongodb', 'firebase', 'aws-sdk', 'googleapis',
  'cross-env',
];

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

// Blank comments, preserving length and newlines so
// line/column evidence stays exact. String literals are kept
// (patterns need them); evidence blanks them.
function blankComments(content) {
  const blank = (m) => m.replace(/[^\n]/g, ' ');
  return content
    .replace(/\/\*[\s\S]*?\*\//g, blank)
    .replace(/(^|[^:"'])\/\/[^\n]*/g, (m, p1) => p1 + blank(m.slice(p1.length)));
}

function lineColumn(text, index) {
  const before = text.slice(0, index);
  return { line: before.split('\n').length, column: index - before.lastIndexOf('\n') };
}

function evidenceText(snippet) {
  const blanked = snippet
    .replace(/"(?:\\.|[^"\\])*"/g, '"..."')
    .replace(/'(?:\\.|[^'\\])*'/g, "'...'")
    .replace(/`(?:\\.|[^`\\])*`/g, '`...`')
    .replace(/\s+/g, ' ')
    .trim();
  return blanked.length > 90 ? `${blanked.slice(0, 87)}...` : blanked;
}

function findingIdFor(patternId, line, column, match) {
  const digest = crypto.createHash('sha256')
    .update(`${DETECTOR_NAME}:${patternId}:${line}:${column}:${match}`, 'utf8')
    .digest('hex');
  return `${DETECTOR_NAME}-${digest.slice(0, 16)}`;
}

function enclosingFunction(text, index) {
  const before = text.slice(0, index);
  const re = /\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
  let name = null;
  let match;
  while ((match = re.exec(before)) !== null) name = match[1];
  return name;
}

// Damerau (optimal string alignment) distance, capped: only
// distance 1 matters for the near-miss signal.
function isNearMiss(a, b) {
  if (a === b) return false;
  if (Math.abs(a.length - b.length) > 1) return false;
  if (a.length === b.length) {
    const diff = [];
    for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) diff.push(i);
    if (diff.length === 1) return true;
    if (diff.length === 2 && diff[1] === diff[0] + 1
        && a[diff[0]] === b[diff[1]] && a[diff[1]] === b[diff[0]]) return true;
    return false;
  }
  const [short, long] = a.length < b.length ? [a, b] : [b, a];
  let i = 0;
  let j = 0;
  let skipped = false;
  while (i < short.length && j < long.length) {
    if (short[i] === long[j]) { i += 1; j += 1; } else {
      if (skipped) return false;
      skipped = true;
      j += 1;
    }
  }
  return true;
}

function scanManifest(text, addHit) {
  let pkg;
  try {
    pkg = JSON.parse(text);
  } catch {
    return; // not a parseable manifest; source rules already ran
  }
  if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) return;
  const indexOf = (needle) => {
    const at = text.indexOf(needle);
    return at === -1 ? 0 : at;
  };

  // npm-postinstall-dangerous.
  const scripts = pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
  for (const hook of ['preinstall', 'install', 'postinstall']) {
    const value = scripts[hook];
    if (typeof value === 'string'
        && /curl|wget|https?:|node\s+-e|eval|base64|chmod|\|\s*(?:sh|bash)\b|powershell|start\s+\/B|node\s+(?:pre|post)?install\.js|(?<!&)&(?!&)\s*node\s/i.test(value)) {
      addHit('npm-postinstall-dangerous', indexOf(`"${hook}"`),
        `${hook} script with network/shell shape`, 'npm-postinstall-dangerous');
      break;
    }
  }

  // npm-typosquat-dependency-confusion.
  const depNames = [];
  for (const field of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    const deps = pkg[field];
    if (deps && typeof deps === 'object' && !Array.isArray(deps)) {
      depNames.push(...Object.keys(deps));
    }
  }
  for (const name of depNames) {
    const unscoped = !name.startsWith('@');
    const internal = unscoped
      && /(^|[-_/])(internal|private|corp|intranet)([-_/]|$)/i.test(name);
    // r369 field case crossenv: separator-removal typosquat
    // of cross-env (exact popular name stays silent).
    const stripSep = (s) => s.replace(/[-_.]/g, '');
    const near = unscoped
      ? POPULAR_PACKAGES.find((popular) => isNearMiss(name, popular)
          || (name !== popular && stripSep(name) === stripSep(popular)))
      : null;
    if (internal || near) {
      addHit('npm-typosquat-dependency-confusion', indexOf(`"${name}"`),
        internal
          ? `unscoped internal dependency name ${name}`
          : `dependency name ${name} near-miss of ${near}`,
        'npm-typosquat-dependency-confusion');
      break;
    }
  }

  // npm-files-field-leak.
  if (Array.isArray(pkg.files)) {
    for (const entry of pkg.files) {
      if (typeof entry !== 'string') continue;
      if (/(^|\/)\.env($|\.)|(^|\/)\.npmrc$|id_rsa|\.pem$|^\*\*|^\.$/.test(entry)) {
        addHit('npm-files-field-leak', indexOf('"files"'),
          `files field entry ${entry}`, 'npm-files-field-leak');
        break;
      }
    }
  }

  // npm-exports-bypass.
  if (pkg.exports && typeof pkg.exports === 'object' && !Array.isArray(pkg.exports)) {
    for (const key of Object.keys(pkg.exports)) {
      if (key.includes('/*')) {
        addHit('npm-exports-bypass', indexOf('"exports"'),
          `exports wildcard subpath ${key}`, 'npm-exports-bypass');
        break;
      }
    }
  }
}

function scanRecord(record, tool) {
  if (!isNonEmptyString(record.content)) {
    throw new Error(`${DETECTOR_NAME}: record has no non-empty string "content" to scan.`);
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`${DETECTOR_NAME}: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.source !== undefined && record.source !== null && !isNonEmptyString(record.source)) {
    throw new Error(`${DETECTOR_NAME}: "source" must be a non-empty string when present.`);
  }
  checkNpmLanguageGate(record, DETECTOR_NAME);
  const source = isNonEmptyString(record.source) ? record.source : null;
  const isJson = isNonEmptyString(record.filename)
    && fileExtension(record.filename) === 'json';
  const text = isJson ? record.content : blankComments(record.content);
  const hits = [];
  const addHit = (pattern, index, snippet, dedupeKey) => {
    hits.push({ pattern, index, snippet, dedupeKey });
  };

  if (isJson) {
    scanManifest(text, addHit);
  } else {
    // npm-prototype-pollution.
    // r369 field cases lodash CVE-2019-10744 / minimist
    // CVE-2021-44906: a __proto__-only guard with computed
    // key assignment and no constructor/prototype guard is
    // the incomplete-guard shape both advisories exploited.
    if (/__proto__/.test(text) && !/constructor/i.test(text)) {
      for (const m of text.matchAll(/\bfunction\s+([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{[^}]*\w+\[\s*key\s*\]\s*=/g)) {
        addHit('npm-prototype-pollution', m.index,
          `${m[1]} assigns computed keys with __proto__-only guard, no constructor guard`);
      }
    }
    if (!/__proto__/.test(text)) {
      for (const m of text.matchAll(/\bfunction\s+(merge|deepExtend|deepMerge|extend)\s*\(/g)) {
        const body = text.slice(m.index, m.index + 1200);
        const recursive = new RegExp(`\\b${m[1]}\\s*\\(`).test(body.slice(m[0].length));
        const nestedAssign = /\w+\[\s*key\s*\]\s*=/.test(body);
        if (recursive && nestedAssign) {
          addHit('npm-prototype-pollution', m.index,
            `recursive ${m[1]} assigning nested keys, no __proto__ guard in file`);
        }
      }
    }

    // npm-redos: group whose first atom is quantified and the
    // group itself is quantified. Separator-anchored groups
    // ((?:-[a-z]+)*) do not match: first atom is a literal.
    for (const m of text.matchAll(/\((?:\?:)?(?:\\.|\[[^\]]*\]|[A-Za-z0-9])[+*][^()]*\)[+*]/g)) {
      // Separator-anchored groups (([\w-]+\.)+) backtrack
      // linearly enough; r368 Keeper sweep lead of that shape
      // was below gate, so it is excluded here.
      if (/\\[./-]/.test(m[0])) continue;
      addHit('npm-redos', m.index, text.slice(m.index, m.index + 60));
    }
    // r436 field case ansi-regex CVE-2021-3807: an empty-able
    // class immediately followed by a separator group whose
    // inner class is also empty-able ([...]*(?:;[...]*)*) —
    // the separator run partitions ambiguously. The patched
    // form anchors one side with + ([...]+(?:;[...]*)* or
    // (?:;[...]+)*), so requiring * on both sides keeps the
    // patched excerpt and separator-anchored slugs silent.
    for (const m of text.matchAll(/\[[^\]\n]*\]\*\(\?:[^A-Za-z0-9\s()[\]{}*+?|\\]\[[^\]\n]*\]\*\)\*/g)) {
      addHit('npm-redos', m.index, text.slice(m.index, m.index + 60));
    }
    // r436 field case @peculiar/utils GHSA-r5p3-rj5x-c7cc:
    // lazy any-char span closed by a backreference
    // ([\s\S]*? ... \1) retries the closing delimiter at
    // every position — quadratic on near-miss input. Lazy
    // spans without a backreference and backreferences
    // without a lazy any-char span stay silent; the span
    // cannot cross a / so separate literals do not join.
    // r438 highlight.js sweep: a lazy dot span (.+? ... \1)
    // is line-bounded and scaled linearly (asciidoc heading
    // grammar), so only the any-char [\s\S] form counts.
    for (const m of text.matchAll(/\[\\s\\S\][*+]\?(?:[^/\n]|\\\/){0,80}?\\[1-9]/g)) {
      addHit('npm-redos', m.index, text.slice(m.index, m.index + 60));
    }

    // npm-path-traversal.
    if (!/startsWith|path\.relative|isAbsolute|realpath/.test(text)) {
      for (const m of text.matchAll(/path\.(?:join|resolve)\s*\([^)]*\bentry\.(?:path|fileName|name)\b/g)) {
        addHit('npm-path-traversal', m.index, text.slice(m.index, m.index + 70));
      }
      // r369 field case adm-zip zip-slip: entry name used
      // directly as the write path, no containment token.
      for (const m of text.matchAll(/\b(?:createWriteStream|writeFileSync|writeFile)\s*\(\s*[A-Za-z_$][\w$]*\.(?:entryName|fileName)\b/g)) {
        addHit('npm-path-traversal', m.index, text.slice(m.index, m.index + 70));
      }
    }

    // npm-command-injection.
    for (const m of text.matchAll(/\bexec(?:Sync)?\s*\(\s*`[^`]*\$\{|\bexec(?:Sync)?\s*\(\s*['"][^'"]*['"]\s*\+/g)) {
      addHit('npm-command-injection', m.index, text.slice(m.index, m.index + 70));
    }
    // r369 field case systeminformation GHSA-hvx9-hwr7-wjj9:
    // shell string built in a variable, then execSync(cmd).
    for (const m of text.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*`[^`]*\$\{[^`]*`;/g)) {
      const use = new RegExp(`\\bexec(?:Sync)?\\s*\\(\\s*${m[1]}\\b`).exec(text.slice(m.index));
      if (use) {
        addHit('npm-command-injection', m.index + use.index,
          text.slice(m.index + use.index, m.index + use.index + 70));
      }
    }

    // npm-ssrf. A bare .hostname read is not an allowlist
    // (r369 Directus CVE-2023-26492: deny-list + DNS
    // rebinding); only allowlist tokens suppress.
    if (!/allowlist|ALLOWED_HOSTS|allowedHosts/i.test(text)) {
      for (const m of text.matchAll(/\b(?:fetch|https?\.get|axios\.(?:get|post|request))\s*\(\s*(?:[A-Za-z_$][\w$]*\s*\(\s*)?([A-Za-z_$][\w$]*)\s*[,)]/g)) {
        if (/url|uri|endpoint|target|host/i.test(m[1])
            && !/^[A-Z][A-Z0-9_]+$/.test(m[1])) {
          addHit('npm-ssrf', m.index, text.slice(m.index, m.index + 60));
        }
      }
      // r436 field case axios CVE-2024-39338: a request
      // template whose first path segment is interpolated
      // (`/${userId}`) turns a value starting with / into a
      // protocol-relative URL (//host) that escapes the
      // intended origin. A fixed first segment
      // (/users/${id}), an encodeURIComponent-wrapped value,
      // or a configured baseURL in the file stays silent.
      if (!/baseURL|baseUrl/.test(text)) {
        for (const m of text.matchAll(/\b(?:fetch|https?\.get|(?:[\w$.]+\.)?axios\.(?:get|post|request))\s*\(\s*`\/\$\{(?!encodeURIComponent\b)/g)) {
          addHit('npm-ssrf', m.index, text.slice(m.index, m.index + 60));
        }
      }
    }

    // npm-unsafe-deserialization.
    if (!/schema/i.test(text)) {
      for (const m of text.matchAll(/\bunserialize\s*\(|\bv8\.deserialize\s*\(|\byaml\.load\s*\(/g)) {
        addHit('npm-unsafe-deserialization', m.index, text.slice(m.index, m.index + 60));
      }
      // r369 field case node-serialize CVE-2017-5941:
      // library-internal eval of the function marker.
      for (const m of text.matchAll(/\beval\s*\([^)]*(?:FUNCFLAG|_\$\$ND_FUNC\$\$_)/g)) {
        addHit('npm-unsafe-deserialization', m.index, text.slice(m.index, m.index + 60));
      }
    }

    // npm-vm-eval-escape.
    if (!/codeGeneration/.test(text)) {
      for (const m of text.matchAll(/\beval\s*\(|\bnew\s+Function\s*\(|\brunIn(?:New)?Context\s*\(|\brunInThisContext\s*\(|\bcompileFunction\s*\(/g)) {
        addHit('npm-vm-eval-escape', m.index, text.slice(m.index, m.index + 60));
      }
      // r369 field case vm2 CVE-2023-32314: sandbox entry
      // shape require('vm2') + new VM()/NodeVM() + .run(.
      if (/require\(\s*['"]vm2['"]\s*\)|from\s+['"]vm2['"]/.test(text)) {
        for (const m of text.matchAll(/\bnew\s+(?:VM|NodeVM)\s*\(|\.run\s*\(\s*[A-Za-z_$][\w$]*\s*\)/g)) {
          addHit('npm-vm-eval-escape', m.index, text.slice(m.index, m.index + 60));
          break;
        }
      }
    }

    // npm-timing-unsafe-compare.
    // r369 field case hono CVE-2026-56764: a locally defined
    // timingSafeEqual with an early-exit indexed compare is
    // not the crypto primitive; flag that shape even though
    // the name is present. crypto.timingSafeEqual suppresses.
    if (!/crypto\.timingSafeEqual/.test(text)
        && /\bfunction\s+timingSafeEqual\s*\(/.test(text)) {
      for (const m of text.matchAll(/\b[A-Za-z_$][\w$]*\[[A-Za-z_$][\w$]*\]\s*(?:===|!==|==|!=)\s*[A-Za-z_$][\w$]*\[[A-Za-z_$][\w$]*\]/g)) {
        addHit('npm-timing-unsafe-compare', m.index, text.slice(m.index, m.index + 70));
      }
    }
    if (!/timingSafeEqual/.test(text)) {
      // Bare `token` is excluded: in wallet/token code it is
      // an asset, not a secret (r368 Keeper sweep: 61 naive
      // leads, mostly asset-token comparisons). Only
      // secret-shaped names count, and null/undefined/boolean
      // comparisons are presence checks, not secret compares.
      const sensitive = /signature|secret|api[-_]?key(?![A-Za-z])|password|passwd|hmac|digest|(?:auth|access|session|refresh|bearer|csrf)Token/i;
      for (const m of text.matchAll(/([A-Za-z_$][\w$.]*)\s*(?:===|!==|==|!=)\s*([A-Za-z_$][\w$.]*)/g)) {
        if (/^(null|undefined|true|false)$/.test(m[1])
            || /^(null|undefined|true|false)$/.test(m[2])) continue;
        if (sensitive.test(m[1]) || sensitive.test(m[2])) {
          addHit('npm-timing-unsafe-compare', m.index, text.slice(m.index, m.index + 70));
        }
      }
    }
  }

  hits.sort((a, b) => a.index - b.index);
  const seen = new Set();
  const rawFindings = [];
  let truncated = 0;
  for (const hit of hits) {
    const { line, column } = lineColumn(text, hit.index);
    const value = evidenceText(hit.snippet);
    const key = hit.dedupeKey || `${hit.pattern}:${line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (rawFindings.length >= MAX_FINDINGS_PER_RECORD) { truncated += 1; continue; }
    const meta = PATTERN_META[hit.pattern];
    const enclosing = isJson ? null : enclosingFunction(text, hit.index);
    const where = source
      ? `source "${source}", line ${line}, column ${column}`
      : `line ${line}, column ${column}`;
    rawFindings.push({
      finding_id: findingIdFor(hit.pattern, line, column, value),
      title: `npm ${meta.label} in supplied text`,
      vulnerability_type: meta.vulnerability_type,
      description: `A ${meta.label} (${hit.pattern}) was found in operator-supplied npm/package text at ${where}${enclosing ? ` in function ${enclosing}` : ''}. The detector scans only the text it is handed and never executes or installs it; guards/config in other files, tarball contents, and registry state are unproven — verify before reporting.`,
      impact: meta.impact,
      remediation: meta.remediation,
      severity: meta.severity,
      cwe_id: meta.cwe_id,
      steps_to_reproduce: [
        `Run \`sentinel detect --detector ${DETECTOR_NAME} --input <record.json>\` over the record carrying the text.`,
        `Observe the finding for ${hit.pattern} at ${where}.`,
        'Verify out of band whether the shape is reachable/published (dummy package, tarball listing, registry check) before reporting.',
      ],
      proof_of_concept: `Matched ${hit.pattern} at ${where}: ${value}`,
      evidence: [{
        type: 'pattern-match', pattern: hit.pattern, line, column, match: value,
        ...(enclosing ? { enclosing_function: enclosing } : {}),
        ...(source ? { source } : {}),
      }],
      discovery_tool: tool || DETECTOR_NAME,
      ...(isNonEmptyString(record.session_id) ? { session_id: record.session_id } : {}),
      ...(isNonEmptyString(record.target_id) ? { target_id: record.target_id } : {}),
      ...(isNonEmptyString(record.asset_id) ? { asset_id: record.asset_id } : {}),
    });
  }
  return { rawFindings, truncated };
}

function npmUnsafePatternsDetector(input, defaults) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('DETECTOR_INVALID_INPUT: detector input must be an object (a content record or a { tool, results } batch).');
  }
  let records;
  let tool;
  if (Array.isArray(input.results)) {
    if (input.tool !== undefined && input.tool !== null && !isNonEmptyString(input.tool)) {
      throw new Error('DETECTOR_INVALID_INPUT: batch tool must be a non-empty string when present.');
    }
    records = input.results;
    tool = isNonEmptyString(input.tool) ? input.tool : undefined;
  } else {
    records = [input];
    tool = undefined;
  }
  const findings = [];
  const errors = [];
  let skipped = 0;
  for (const record of records) {
    try {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        throw new Error(`${DETECTOR_NAME}: each record must be an object with a "content" string.`);
      }
      const { rawFindings, truncated } = scanRecord(record, tool);
      for (const raw of rawFindings) findings.push(normalizeRawFinding(raw, defaults));
      if (truncated > 0) {
        errors.push(`${DETECTOR_NAME}: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = npmUnsafePatternsDetector;
module.exports.npmUnsafePatternsDetector = npmUnsafePatternsDetector;
module.exports.PATTERN_META = PATTERN_META;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
