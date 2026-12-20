'use strict';
// Round 372: non-synthetic field recall for
// api-unsafe-patterns (r367). Cases:
// corpus/api-field/cases.json — 23 excerpts quoted or
// shape-condensed from public advisories/write-ups (pinned by
// advisory id, affected/fixed versions, source URL, SHA-256 of
// excerpt; per-case note states verbatim vs condensed form,
// secret values redacted), 2 per pattern for 11/12 patterns,
// 1 pagination case (second quotable pagination advisory not
// found). Baseline before r372 fixes: field recall 8/23,
// patched FP 1/23. After in-pattern fixes: 20/23, patched FP
// 0/23, fixture corpus unchanged 24/24 + 0/24.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const detector = require('../src/detection/api-unsafe-patterns');
const data = require('../corpus/api-field/cases.json');

const IDS = { session_id: 's', target_id: 't', asset_id: 'a' };
const sha = (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

function patterns(c, content) {
  const result = detector({ content, filename: c.filename, ...IDS }, IDS);
  assert.equal(result.errors.length, 0, c.id);
  return result.findings.map((f) => f.evidence[0].pattern);
}

function scan(content, filename = 'route.ts') {
  const result = detector({ content, filename, ...IDS }, IDS);
  assert.equal(result.errors.length, 0);
  return result.findings.map((f) => f.evidence[0].pattern);
}

test('field cases are pinned: advisory, versions, source, sha256', () => {
  assert.equal(data.cases.length, 23);
  assert.deepEqual(data.no_case_patterns, []);
  for (const c of data.cases) {
    assert.ok(c.advisory && c.affected && c.fixed, c.id);
    assert.match(c.source, /^https?:\/\//, c.id);
    assert.equal(sha(c.vulnerable), c.vulnerable_sha256, c.id);
    if (c.patched) assert.equal(sha(c.patched), c.patched_sha256, c.id);
    else assert.equal(c.patched_sha256, null, c.id);
  }
});

test('field recall 20/23 after r372 fixes, per pattern', () => {
  const byPattern = {};
  let hits = 0;
  for (const c of data.cases) {
    const ok = patterns(c, c.vulnerable).includes(c.pattern);
    byPattern[c.pattern] = byPattern[c.pattern] || [0, 0];
    byPattern[c.pattern][1] += 1;
    if (ok) { byPattern[c.pattern][0] += 1; hits += 1; }
  }
  assert.equal(hits, 20);
  assert.deepEqual(byPattern, {
    'api-idor': [2, 2],
    'api-missing-auth': [1, 2],
    'api-mass-assignment': [2, 2],
    'api-jwt-weak': [2, 2],
    'api-cors-wildcard-credentials': [1, 2],
    'api-rate-limit-missing': [2, 2],
    'api-ssrf': [2, 2],
    'api-injection': [2, 2],
    'api-pagination-uncapped': [1, 1],
    'api-error-stack-leak': [1, 2],
    'api-webhook-no-signature': [2, 2],
    'api-tenant-filter-missing': [2, 2],
  });
});

test('patched excerpts stay silent: field FP 0/23', () => {
  let patched = 0;
  for (const c of data.cases) {
    if (!c.patched) continue;
    patched += 1;
    assert.deepEqual(patterns(c, c.patched), [], c.id);
  }
  assert.equal(patched, 23);
});

test('remaining misses are the named out-of-shape cases', () => {
  const misses = data.cases
    .filter((c) => !patterns(c, c.vulnerable).includes(c.pattern))
    .map((c) => c.id);
  assert.deepEqual(misses, [
    'langflow-validate-code-missing-auth',
    'opencode-cors-default-wildcard',
    'mcp-searxng-error-stack-log',
  ]);
});

test('r372 new shapes fire, safe variants stay silent', () => {
  // IDOR: userId from params is not an ownership check;
  // caller-bound userId is.
  assert.deepEqual(scan(
    "router.get('/n/:userId', requireAuth, async (req, res) => res.json(await N.findMany({ where: { userId: req.params.userId } })));",
  ), ['api-idor']);
  assert.deepEqual(scan(
    "router.get('/n', requireAuth, async (req, res) => res.json(await N.findMany({ where: { userId: req.user.id } })));",
  ), []);
  // Missing auth: mutating route outside /api.
  assert.deepEqual(scan(
    "router.delete('/content/items/:id', async (req, res) => res.json(await remove(req.params.id)));",
  ), ['api-missing-auth']);
  assert.deepEqual(scan(
    "router.delete('/content/items/:id', requireAuth, async (req, res) => res.json(await remove(req.params.id)));",
  ), []);
  // Mass assignment: plain update(req.body); field pick silent.
  assert.deepEqual(scan(
    "router.put('/api/profile', requireAuth, async (req, res) => res.json(await Profile.update(req.body)));",
  ), ['api-mass-assignment']);
  assert.deepEqual(scan(
    "router.put('/api/profile', requireAuth, async (req, res) => res.json(await Profile.update({ name: String(req.body.name || '') })));",
  ), []);
  // JWT: verify without pinned algorithms; env fallback literal.
  assert.deepEqual(scan(
    "const jwt = require('jsonwebtoken');\nfunction v(t) { return jwt.verify(t, process.env.JWT_SECRET); }",
  ), ['api-jwt-weak']);
  assert.deepEqual(scan(
    "const jwt = require('jsonwebtoken');\nfunction v(t) { return jwt.verify(t, process.env.JWT_SECRET, { algorithms: ['HS256'] }); }",
  ), []);
  // SSRF: stored webhook.url; allowlisted host silent.
  assert.deepEqual(scan(
    "async function deliver(hook, payload) { return fetch(hook.url, { method: 'POST', body: payload }); }",
  ), ['api-ssrf']);
  assert.deepEqual(scan(
    "const ALLOWED_HOSTS = new Set(['hooks.example.com']);\nasync function deliver(hook, payload) { if (!ALLOWED_HOSTS.has(new URL(hook.url).hostname)) throw new Error('no'); return fetch(hook.url, { method: 'POST', body: payload }); }",
  ), []);
  // Injection: SQL builder append interpolation; raw body object.
  assert.deepEqual(scan(
    "function q(statement, col) { statement.append(`SELECT ${col} FROM t`); }",
  ), ['api-injection']);
  assert.deepEqual(scan(
    "router.post('/api/search', loginLimiter, async (req, res) => res.json(await User.find(req.query)));",
  ), ['api-injection']);
  // Pagination: pageSize param; capped silent.
  assert.deepEqual(scan(
    "router.get('/api/items', requireAuth, async (req, res) => res.json(await Item.find({ type: 'x' }).limit(req.query.pageSize)));",
  ), ['api-pagination-uncapped']);
  assert.deepEqual(scan(
    "router.get('/api/items', requireAuth, async (req, res) => res.json(await Item.find({ type: 'x' }).limit(Math.min(req.query.pageSize, 100))));",
  ), []);
  // Tenant: bare word tenant in a header name does not suppress;
  // a tenantId filter does.
  assert.deepEqual(scan(
    "router.post('/api/project/get-list', requireAuth, async (req, res) => { const all = req.headers['is-multi-tenant-query']; return res.json(await Project.find({})); });",
  ), ['api-tenant-filter-missing']);
  assert.deepEqual(scan(
    "router.post('/api/project/get-list', requireAuth, async (req, res) => res.json(await Project.find({ tenantId: req.user.tenantId })));",
  ), []);
});
