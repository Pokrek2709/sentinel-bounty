// API unsafe-pattern detector (round 367):
// api-unsafe-patterns.
//
// Why it exists, measured: r359 declared api unmeasured;
// r364-r366 closed go/mobile, leaving api the priority
// unmeasured class. On the r367 labeled API corpus
// (corpus/api/, 24 positive + 24 negative synthetic
// Node/Express + Python FastAPI/Flask fixtures, 2 per
// pattern) the five generic r337 text detectors catch 0/24
// each (secret-scan, dangerous-call, hardcoded-credential,
// insecure-crypto, insecure-transport); the tainted-* family
// catches tainted-ssrf 1/24 (and flags the allowlist
// negative), tainted-sql 1/24, tainted-py-ssrf 0/24 (the
// Python subset parser refuses decorators, so FastAPI/Flask
// shapes parse-fail). Ten of twelve pattern families have no
// generic coverage at all. This detector is the minimal API
// layer the fixtures prove necessary — no more.
//
// Patterns (regex over one file's text, comments blanked, no
// framework runtime or parser):
//   api-idor                        findById/findMany/updateOne
//                                   on a request-supplied id
//                                   with no ownership token
//                                   in file (CWE-639); r372:
//                                   userId: only suppresses
//                                   when caller-bound
//   api-missing-auth                admin or mutating route
//                                   (any path, r372) with
//                                   no auth
//                                   middleware/Depends/
//                                   login_required (CWE-862)
//   api-mass-assignment             req.body / request JSON
//                                   written wholesale into a
//                                   model update (CWE-915)
//   api-jwt-weak                    alg none, literal weak
//                                   secret, verify off, verify
//                                   with no pinned algorithms,
//                                   env-secret literal fallback,
//                                   or sign/encode with no
//                                   expiry token (CWE-347)
//   api-cors-wildcard-credentials   origin '*' together with
//                                   credentials enabled
//                                   (CWE-942)
//   api-rate-limit-missing          login/OTP/reset route with
//                                   no limiter token in file
//                                   (CWE-307)
//   api-ssrf                        fetch/requests to a
//                                   user-supplied URL with no
//                                   host-allowlist token
//                                   (CWE-918)
//   api-injection                   SQL string interpolation
//                                   or NoSQL findOne on raw
//                                   req.body fields (CWE-89)
//   api-pagination-uncapped         user limit reaching
//                                   .limit() with no cap token
//                                   (Math.min / Query le=)
//                                   (CWE-770)
//   api-error-stack-leak            err.stack / format_exc()
//                                   in the HTTP response
//                                   (CWE-209)
//   api-webhook-no-signature        webhook route with no
//                                   signature/hmac token in
//                                   file (CWE-345)
//   api-tenant-filter-missing       find({}) / query(Model)
//                                   .all() list with no tenant
//                                   filter shape in file
//                                   (CWE-863); r372: the bare
//                                   word tenant (e.g. a client
//                                   header name) no longer
//                                   suppresses
//
// Declared unmeasured (no fixture, not claimed): guards
// registered in another file (global middleware, router-level
// Depends, reverse-proxy rate limits); live two-account
// IDOR/tenant confirmation and deployed CORS/JWT behaviour;
// GraphQL/gRPC/Rails/Django/Laravel/Spring surfaces; Python
// SQL f-string subshape (rule present, no fixture). Field
// recall measured r372 on 23 published advisory excerpts
// (corpus/api-field): 20/23, patched-excerpt FP 0/23; the
// three misses are named in docs/api-field-recall-r372.md.
//
// Guards are file-level approximations, honestly: any
// ownership/allowlist/limiter/signature/tenant token in the
// file suppresses its rule even if the guard covers something
// else. That trades recall for precision. A match proves the
// shape is present in operator-supplied local text;
// reachability stays unproven, so confidence is `potential`.
// Test files are scanned like any other text.
//
// Safety properties (tested): evidence carries only the
// matched shape with string literals blanked, truncated — a
// JWT secret value is never printed; finding_id
// deterministic; at most MAX_FINDINGS_PER_RECORD (100) with
// drops recorded in `errors`; content over MAX_CONTENT_CHARS
// (1,000,000) skipped; language gate via
// api-language-gate.js. Node stdlib only, no I/O.
'use strict';

const crypto = require('node:crypto');
const { normalizeRawFinding } = require('./normalized-record');
const { checkApiLanguageGate, fileExtension } = require('./api-language-gate');

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;
const DETECTOR_NAME = 'api-unsafe-patterns';

const PATTERN_META = {
  'api-idor': {
    label: 'object fetched by user-supplied id with no ownership check (IDOR)',
    vulnerability_type: 'insecure direct object reference', severity: 'high', cwe_id: 'CWE-639',
    impact: 'Any authenticated user can read or modify another user\'s object by changing the id in the request.',
    remediation: 'Scope every object lookup by the caller (owner/user id in the query) or check ownership before returning the object.',
  },
  'api-missing-auth': {
    label: 'sensitive API route with no authentication/authorization middleware',
    vulnerability_type: 'missing authorization', severity: 'high', cwe_id: 'CWE-862',
    impact: 'Unauthenticated callers can invoke an admin or mutating endpoint directly.',
    remediation: 'Attach auth + role middleware (requireAuth/requireRole, Depends, login_required) to the route or router.',
  },
  'api-mass-assignment': {
    label: 'request body assigned wholesale to a model (mass assignment)',
    vulnerability_type: 'improperly controlled modification of dynamically-determined object attributes', severity: 'high', cwe_id: 'CWE-915',
    impact: 'Callers can set fields the UI never exposes (role, isAdmin, balance) by adding them to the request body.',
    remediation: 'Allowlist the writable fields explicitly (destructure/pick or a validated schema) before updating the model.',
  },
  'api-jwt-weak': {
    label: 'JWT accepted/signed with alg none, a weak literal secret, verification off, or no expiry',
    vulnerability_type: 'improper verification of cryptographic signature', severity: 'high', cwe_id: 'CWE-347',
    impact: 'Attackers can forge tokens (alg none / guessed secret) or reuse a leaked token forever (no expiry).',
    remediation: 'Pin algorithms to HS256/RS256, load a strong secret from the environment, verify signature and require a short exp.',
  },
  'api-cors-wildcard-credentials': {
    label: 'CORS wildcard origin combined with credentials',
    vulnerability_type: 'permissive cross-domain policy with untrusted domains', severity: 'medium', cwe_id: 'CWE-942',
    impact: 'Any website can make credentialed cross-origin requests and read the responses in the victim\'s browser.',
    remediation: 'Reflect only an allowlist of first-party origins when credentials are enabled.',
  },
  'api-rate-limit-missing': {
    label: 'login/OTP/password-reset route with no rate limiter',
    vulnerability_type: 'improper restriction of excessive authentication attempts', severity: 'medium', cwe_id: 'CWE-307',
    impact: 'Credential stuffing and OTP brute force run at full speed against the endpoint.',
    remediation: 'Apply a per-IP/per-account rate limiter (express-rate-limit, slowapi/flask-limiter) to auth routes.',
  },
  'api-ssrf': {
    label: 'server fetches a user-supplied URL with no host allowlist (SSRF)',
    vulnerability_type: 'server-side request forgery', severity: 'high', cwe_id: 'CWE-918',
    impact: 'Callers can make the server request internal metadata/admin endpoints and read the responses.',
    remediation: 'Allowlist destination hosts (and block private ranges) before fetching any user-supplied URL.',
  },
  'api-injection': {
    label: 'SQL string interpolation or NoSQL query on raw request fields (injection)',
    vulnerability_type: 'improper neutralization of special elements in a query', severity: 'high', cwe_id: 'CWE-89',
    impact: 'Crafted input changes the query logic — data exfiltration, auth bypass via operator objects, or worse.',
    remediation: 'Use parameterized queries and cast/validate request fields to scalars before querying.',
  },
  'api-pagination-uncapped': {
    label: 'user-controlled page limit with no cap',
    vulnerability_type: 'allocation of resources without limits', severity: 'medium', cwe_id: 'CWE-770',
    impact: 'A single request can force the API to load and serialize an unbounded result set (DoS / bulk scrape).',
    remediation: 'Cap the limit server-side (Math.min(limit, 100) or Query(..., le=100)).',
  },
  'api-error-stack-leak': {
    label: 'error stack trace returned in the HTTP response',
    vulnerability_type: 'generation of error message containing sensitive information', severity: 'medium', cwe_id: 'CWE-209',
    impact: 'Stack traces leak file paths, library versions, and query shapes that speed up further attacks.',
    remediation: 'Log the stack server-side; return a generic error body to the client.',
  },
  'api-webhook-no-signature': {
    label: 'webhook handler with no signature verification',
    vulnerability_type: 'insufficient verification of data authenticity', severity: 'high', cwe_id: 'CWE-345',
    impact: 'Anyone can POST a forged webhook event (payment paid, deploy trigger) and the handler will act on it.',
    remediation: 'Verify the provider signature (constructEvent / HMAC compare_digest) over the raw body before acting.',
  },
  'api-tenant-filter-missing': {
    label: 'list query with no tenant filter',
    vulnerability_type: 'incorrect authorization (missing tenant scope)', severity: 'high', cwe_id: 'CWE-863',
    impact: 'Authenticated users of one tenant receive every tenant\'s records in the list response.',
    remediation: 'Scope list queries by the caller\'s tenant id on every query path.',
  },
};

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

// Blank comments, preserving length and newlines so
// line/column evidence stays exact. String literals are kept
// (patterns need them); evidence blanks them.
function blankComments(content, isPy) {
  const blank = (m) => m.replace(/[^\n]/g, ' ');
  let out = content
    .replace(/\/\*[\s\S]*?\*\//g, blank)
    .replace(/(^|[^:"'])\/\/[^\n]*/g, (m, p1) => p1 + blank(m.slice(p1.length)));
  if (isPy) out = out.replace(/(^|\s)#[^\n]*/g, (m, p1) => p1 + blank(m.slice(p1.length)));
  return out;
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
  const re = /\b(?:function|def)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
  let name = null;
  let match;
  while ((match = re.exec(before)) !== null) name = match[1];
  return name;
}

const AUTH_TOKEN = /auth|admin|role|permission|passport|login_required|requireUser|verifyToken|current_user/i;
const SENSITIVE_METHODS = new Set(['delete', 'put', 'patch']);

// Route registrations in both stacks, normalized to
// { method, path, index, guardText } where guardText is the
// middleware/decorator/signature text that could carry auth.
function collectRoutes(text) {
  const routes = [];
  const jsRe = /\b(?:app|router)\.(get|post|put|patch|delete|all)\s*\(\s*(['"])([^'"]+)\2/g;
  for (const m of text.matchAll(jsRe)) {
    const rest = text.slice(m.index + m[0].length, m.index + m[0].length + 400);
    const handler = /(?:async\s*)?\(\s*(?:req|request)\b|function\s*\(/.exec(rest);
    const guardText = handler ? rest.slice(0, handler.index) : rest.slice(0, 200);
    routes.push({ method: m[1], path: m[3], index: m.index, guardText, snippet: m[0] });
  }
  const pyRe = /@\w+\.(get|post|put|patch|delete|route)\s*\(\s*(['"])([^'"]+)\2([^)]*)\)/g;
  for (const m of text.matchAll(pyRe)) {
    const after = text.slice(m.index + m[0].length, m.index + m[0].length + 600);
    const defMatch = /\ndef\s+\w+\s*\(([^)]*)\)/.exec(after);
    const between = defMatch ? after.slice(0, defMatch.index) : after.slice(0, 200);
    const signature = defMatch ? defMatch[1] : '';
    let method = m[1];
    if (method === 'route') {
      const methods = /methods\s*=\s*\[([^\]]*)\]/.exec(m[4] || '');
      method = methods && /PUT|DELETE|PATCH/.test(methods[1])
        ? methods[1].match(/PUT|DELETE|PATCH/)[0].toLowerCase() : 'get';
    }
    routes.push({
      method, path: m[3], index: m.index,
      guardText: `${between} ${signature}`, snippet: m[0],
    });
  }
  return routes;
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
  checkApiLanguageGate(record, DETECTOR_NAME);
  const source = isNonEmptyString(record.source) ? record.source : null;
  const isPy = isNonEmptyString(record.filename)
    && fileExtension(record.filename) === 'py';
  const text = blankComments(record.content, isPy);
  const hits = [];
  const addHit = (pattern, index, snippet) => hits.push({ pattern, index, snippet });
  const routes = collectRoutes(text);

  // api-idor.
  if (!/owner|belongs|Forbidden|\b403\b|user_id\s*==|userId\s*[:=]\s*(?:req\.user|current_user|user\.id|caller)/i.test(text)) {
    for (const m of text.matchAll(/\.(?:findById|findByPk)\s*\(\s*req\.params/g)) {
      addHit('api-idor', m.index, text.slice(m.index, m.index + 60));
    }
    for (const m of text.matchAll(/\.(?:findMany|findFirst|findUnique|findOne)\s*\(\s*\{[^}]*\breq\.params\./g)) {
      addHit('api-idor', m.index, text.slice(m.index, m.index + 60));
    }
    for (const m of text.matchAll(/\.(?:updateOne|findByIdAndUpdate|findOneAndUpdate)\s*\(\s*req\.(?:params|body)\./g)) {
      addHit('api-idor', m.index, text.slice(m.index, m.index + 60));
    }
    for (const m of text.matchAll(/\.query\(\w+\)\.get\(\s*\w+\s*\)|get_object_or_404\(\s*\w+\s*,\s*(?:id|pk)\s*=/g)) {
      addHit('api-idor', m.index, m[0]);
    }
  }

  // api-missing-auth.
  for (const route of routes) {
    const sensitive = /\/admin\b/.test(route.path)
      || SENSITIVE_METHODS.has(route.method);
    if (sensitive && !AUTH_TOKEN.test(route.guardText)) {
      addHit('api-missing-auth', route.index, route.snippet);
    }
  }

  // api-mass-assignment.
  for (const m of text.matchAll(/\b(?:findByIdAndUpdate|findOneAndUpdate|updateOne|updateMany|update|upsert|create|insertMany)\s*\((?:\s*req\.body\s*[,)]|[^;]*?,\s*req\.body\s*[,)])|Object\.assign\s*\(\s*\w+\s*,\s*req\.body|new\s+\w+\s*\(\s*req\.body\s*\)|\{\s*\.\.\.req\.body\s*\}/g)) {
    addHit('api-mass-assignment', m.index, text.slice(m.index, m.index + 70));
  }
  for (const m of text.matchAll(/for\s+\w+\s*,\s*\w+\s+in\s+request\.(?:get_json\(\)|json|form|args)[^\n]*\.items\(\)\s*:\s*\n\s*setattr\(|\.(?:update|create)\s*\([^)]*\*\*(?:request\.|payload\b|data\b)/g)) {
    addHit('api-mass-assignment', m.index, text.slice(m.index, m.index + 70));
  }

  // api-jwt-weak.
  for (const m of text.matchAll(/algorithms?\s*[:=]\s*\[?\s*['"]none['"]/gi)) {
    addHit('api-jwt-weak', m.index, 'algorithms: [none]');
  }
  for (const m of text.matchAll(/\bjwt\.(?:sign|encode|verify|decode)\s*\([^)]*?['"](?:secret|password|changeme|test-secret|secret123|mysecret|123456)['"]/g)) {
    addHit('api-jwt-weak', m.index, 'jwt call with literal weak secret "..."');
  }
  for (const m of text.matchAll(/verify_signature['"]?\s*[:=]\s*False|\bjwt\.decode\s*\([^)]*verify\s*=\s*False/g)) {
    addHit('api-jwt-weak', m.index, m[0]);
  }
  if (!/algorithms?\s*[:=]/i.test(text)) {
    for (const m of text.matchAll(/\bjwt\.verify\s*\(/g)) {
      addHit('api-jwt-weak', m.index, 'jwt verify with no pinned algorithms');
    }
  }
  for (const m of text.matchAll(/(?:JWT_SECRET|jwtSecret|jwt_secret)[^\n;]*\|\|\s*['"][^'"]+['"]|process\.env\.\w*SECRET\w*\s*\|\|\s*['"][^'"]+['"]/g)) {
    addHit('api-jwt-weak', m.index, 'JWT secret env fallback to a hardcoded literal "..."');
  }
  if (!/expiresIn|\bexp\b/.test(text)) {
    for (const m of text.matchAll(/\bjwt\.(?:sign|encode)\s*\(/g)) {
      addHit('api-jwt-weak', m.index, 'jwt sign/encode with no expiry in file');
    }
  }

  // api-cors-wildcard-credentials.
  const wildcard = /(?:origin|allow_origins|origins)\s*[:=]\s*\[?\s*['"]\*['"]/.exec(text);
  if (wildcard && /(?:credentials|allow_credentials|supports_credentials)\s*[:=]\s*(?:true|True)\b/.test(text)) {
    addHit('api-cors-wildcard-credentials', wildcard.index, 'cors origin "*" with credentials enabled');
  }

  // api-rate-limit-missing.
  if (!/rate.?limit|limiter|throttle|slowapi/i.test(text)) {
    for (const route of routes) {
      if (/login|signin|sign-in|otp|password[-_/]?reset|forgot/i.test(route.path)) {
        addHit('api-rate-limit-missing', route.index, route.snippet);
      }
    }
  }

  // api-ssrf.
  if (!/allowlist|allowed_hosts|ALLOWED_HOSTS|allowedHosts|\.hostname\b|urlparse/i.test(text)) {
    const tainted = new Set();
    for (const m of text.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*(?:new\s+URL\(\s*)?req\./g)) {
      tainted.add(m[1]);
    }
    for (const m of text.matchAll(/\b(?:fetch|axios\.(?:get|post|request)|got|https?\.get)\s*\(\s*([^,)\s]+)/g)) {
      const arg = m[1];
      if (/^req\./.test(arg) || tainted.has(arg) || /^\w+\.url$/.test(arg)) {
        addHit('api-ssrf', m.index, text.slice(m.index, m.index + 60));
      }
    }
    for (const m of text.matchAll(/\b(?:requests|httpx)\.(?:get|post|request)\s*\(\s*([^,)]+)/g)) {
      if (/request\./.test(m[1]) || /^\w*url\w*$/.test(m[1].trim())) {
        addHit('api-ssrf', m.index, text.slice(m.index, m.index + 60));
      }
    }
  }

  // api-injection.
  for (const m of text.matchAll(/\.(?:query|execute|raw)\s*\(\s*`[^`]*\$\{|\.(?:query|execute)\s*\([^)]*\+\s*(?:req\.|request\.)/g)) {
    addHit('api-injection', m.index, text.slice(m.index, m.index + 70));
  }
  for (const m of text.matchAll(/\.(?:findOne|find)\s*\(\s*\{[^}]*:\s*req\.body\./g)) {
    addHit('api-injection', m.index, text.slice(m.index, m.index + 70));
  }
  for (const m of text.matchAll(/\.(?:append|whereRaw|orderByRaw|selectRaw)\s*\(\s*`[^`]*\$\{|\.(?:findOne|find)\s*\(\s*req\.(?:body|query)\s*[,)]/g)) {
    addHit('api-injection', m.index, text.slice(m.index, m.index + 70));
  }
  for (const m of text.matchAll(/\.(?:execute|executemany)\s*\(\s*f['"]|\.(?:execute|executemany)\s*\(\s*['"][^'"]*['"]\s*(?:\.format\(|\+)/g)) {
    addHit('api-injection', m.index, text.slice(m.index, m.index + 70));
  }

  // api-pagination-uncapped.
  if (/\.limit\s*\(/.test(text)) {
    if (!/Math\.min|MAX_LIMIT|maxLimit/.test(text)) {
      for (const m of text.matchAll(/req\.query(?:\.(?:limit|perPage|pageSize|per_page|count)|\[\s*['"](?:limit|perPage|pageSize|per_page|count)['"]\s*\])/g)) {
        addHit('api-pagination-uncapped', m.index, text.slice(m.index, m.index + 60));
      }
    }
    for (const m of text.matchAll(/limit\s*:\s*int\s*=\s*Query\(([^)]*)\)/g)) {
      if (!/\ble\s*=/.test(m[1])) {
        addHit('api-pagination-uncapped', m.index, 'limit: int = Query(...) without le=');
      }
    }
  }

  // api-error-stack-leak.
  for (const m of text.matchAll(/\.(?:json|send)\s*\(\s*\{[^}]*\b\w+\.stack\b/g)) {
    addHit('api-error-stack-leak', m.index, text.slice(m.index, m.index + 60));
  }
  for (const m of text.matchAll(/(?:jsonify|return)[^\n]*format_exc\(\)/g)) {
    addHit('api-error-stack-leak', m.index, m[0]);
  }

  // api-webhook-no-signature.
  if (!/signature|constructEvent|hmac|compare_digest|verifyWebhook/i.test(text)) {
    for (const route of routes) {
      if (/webhook/i.test(route.path)) {
        addHit('api-webhook-no-signature', route.index, route.snippet);
      }
    }
  }

  // api-tenant-filter-missing.
  if (routes.length > 0 && !/\btenant(?:Id|_id)?\s*[:=]/i.test(text)) {
    for (const m of text.matchAll(/\.(?:find|findAll)\s*\(\s*\{\s*\}\s*\)|\.query\(\w+\)\.all\(\)/g)) {
      addHit('api-tenant-filter-missing', m.index, m[0]);
    }
  }

  hits.sort((a, b) => a.index - b.index);
  const seen = new Set();
  const rawFindings = [];
  let truncated = 0;
  for (const hit of hits) {
    const { line, column } = lineColumn(text, hit.index);
    const value = evidenceText(hit.snippet);
    const key = `${hit.pattern}:${line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (rawFindings.length >= MAX_FINDINGS_PER_RECORD) { truncated += 1; continue; }
    const meta = PATTERN_META[hit.pattern];
    const enclosing = enclosingFunction(text, hit.index);
    const where = source
      ? `source "${source}", line ${line}, column ${column}`
      : `line ${line}, column ${column}`;
    rawFindings.push({
      finding_id: findingIdFor(hit.pattern, line, column, value),
      title: `API ${meta.label} in supplied text`,
      vulnerability_type: meta.vulnerability_type,
      description: `A ${meta.label} (${hit.pattern}) was found in operator-supplied API text at ${where}${enclosing ? ` in function ${enclosing}` : ''}. The detector scans only the text it is handed and never executes it; guards in other files and runtime behaviour are unproven — verify with two dummy accounts before reporting.`,
      impact: meta.impact,
      remediation: meta.remediation,
      severity: meta.severity,
      cwe_id: meta.cwe_id,
      steps_to_reproduce: [
        `Run \`sentinel detect --detector ${DETECTOR_NAME} --input <record.json>\` over the record carrying the text.`,
        `Observe the finding for ${hit.pattern} at ${where}.`,
        'Verify out of band whether the shape is reachable (two dummy accounts / dummy tenant) before reporting.',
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

function apiUnsafePatternsDetector(input, defaults) {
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

module.exports = apiUnsafePatternsDetector;
module.exports.apiUnsafePatternsDetector = apiUnsafePatternsDetector;
module.exports.PATTERN_META = PATTERN_META;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
