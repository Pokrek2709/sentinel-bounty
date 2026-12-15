'use strict';

// Round 239: evidence-pair, sibling-ledger, and pre-flight/stop
// gate validators (src/web2/hunting-kit.js), exercised on the
// round-225 synthetic lab and on synthetic transcripts. Local only:
// in-process lab, no socket, no target.

const assert = require('node:assert/strict');
const test = require('node:test');

const {
  redactEvidence,
  validateEvidencePair,
  validateSiblingLedger,
  validatePreflightGate,
} = require('../src/web2/hunting-kit');
const { createLab, LAB_MARKERS } = require('../lab/web2-lab-app');

const TS = '2026-12-15T13:00:00.000Z';

function capture(role, method, path, status, body) {
  return {
    accountRole: role,
    request: redactEvidence(`${method} ${path} HTTP/1.1\nHost: app.example.test\nCookie: session=lab-secret-value`),
    response: redactEvidence(`HTTP/1.1 ${status} X\nContent-Type: application/json\n\n${body}`),
    status,
    timestamp: TS,
  };
}

test('evidence pair: lab IDOR proof/control validates', async () => {
  const lab = createLab();
  const login = await lab.handle({
    method: 'POST', path: '/lab/login',
    body: { username: 'alice-lab', password: 'alice-lab-password' },
  });
  const sessionA = JSON.parse(login.body).sessionId;
  const proofRes = await lab.handle({
    method: 'GET', path: '/lab/invoices/2002',
    headers: { cookie: `session=${sessionA}` },
  });
  const controlRes = await lab.handle({
    method: 'GET', path: '/lab/invoices/1001',
    headers: { cookie: `session=${sessionA}` },
  });
  assert.equal(proofRes.status, 200);
  const pair = {
    id: 'lab-idor-invoice',
    class: 'idor-access-control',
    objectOwnerRole: 'B',
    proof: capture('A', 'GET', '/lab/invoices/2002', proofRes.status, proofRes.body),
    control: capture('A', 'GET', '/lab/invoices/1001', controlRes.status, controlRes.body),
    differential: { kind: 'body-marker', marker: LAB_MARKERS.canaryInvoice },
  };
  const result = validateEvidencePair(pair, { secrets: [sessionA, 'alice-lab-password'] });
  assert.deepEqual(result, { ok: true, errors: [] });
});

test('evidence pair: missing control, no differential, unredacted, secret leak all fail', () => {
  const base = {
    id: 'x', class: 'idor-access-control', objectOwnerRole: 'B',
    proof: capture('A', 'GET', '/lab/invoices/2002', 200, '{"note":"MARKER"}'),
    control: capture('B', 'GET', '/lab/invoices/1001', 200, '{"note":"own"}'),
    differential: { kind: 'body-marker', marker: 'MARKER' },
  };
  assert.equal(validateEvidencePair(base).ok, true);

  const noControl = { ...base, control: undefined };
  assert.match(validateEvidencePair(noControl).errors.join(' '), /control capture missing/);

  const noDiff = { ...base, differential: { kind: 'status' } };
  assert.match(validateEvidencePair(noDiff).errors.join(' '), /statuses are equal/);

  const markerBoth = {
    ...base,
    control: capture('B', 'GET', '/lab/invoices/1001', 200, '{"note":"MARKER"}'),
  };
  assert.match(validateEvidencePair(markerBoth).errors.join(' '), /also present in control/);

  const unredacted = {
    ...base,
    proof: { ...base.proof, request: 'GET /x HTTP/1.1\nAuthorization: Bearer abcdefghij' },
  };
  assert.match(validateEvidencePair(unredacted).errors.join(' '), /not fully redacted/);

  const leaked = validateEvidencePair(base, { secrets: ['MARKER'] });
  assert.match(leaked.errors.join(' '), /known secret value/);

  const ownerProof = { ...base, proof: { ...base.proof, accountRole: 'B' } };
  assert.match(validateEvidencePair(ownerProof).errors.join(' '), /equals object owner role/);
  const noOwner = { ...base, objectOwnerRole: undefined };
  assert.match(validateEvidencePair(noOwner).errors.join(' '), /objectOwnerRole/);

  const statusLie = { ...base, proof: { ...base.proof, status: 403 } };
  assert.match(validateEvidencePair(statusLie).errors.join(' '), /contradicts response status line/);
});

test('sibling ledger: terminal verdicts, expected set, evidence/reason required', () => {
  const entries = [
    { id: 'notes-idor', relation: 'sibling-endpoint', verdict: 'killed', evidenceRef: 'evidence/notes-pair' },
    { id: 'profile-bio-xss', relation: 'variant-class', verdict: 'not-assessed', reason: 'no stored field in scope asset' },
    { id: 'invoice-export', relation: 'same-root-cause', verdict: 'confirmed', evidenceRef: 'evidence/export-pair' },
  ];
  const ok = validateSiblingLedger('invoice-idor', entries,
    ['notes-idor', 'profile-bio-xss', 'invoice-export']);
  assert.deepEqual(ok, { ok: true, errors: [] });

  assert.match(
    validateSiblingLedger('invoice-idor', entries.slice(0, 2),
      ['notes-idor', 'profile-bio-xss', 'invoice-export']).errors.join(' '),
    /missing expected sibling: invoice-export/);
  assert.match(
    validateSiblingLedger('invoice-idor',
      [{ id: 'a', relation: 'sibling-endpoint', verdict: 'pending' }]).errors.join(' '),
    /non-terminal verdict/);
  assert.match(
    validateSiblingLedger('invoice-idor',
      [{ id: 'a', relation: 'sibling-endpoint', verdict: 'confirmed' }]).errors.join(' '),
    /without evidenceRef/);
  assert.match(
    validateSiblingLedger('invoice-idor',
      [{ id: 'invoice-idor', relation: 'sibling-endpoint', verdict: 'killed', evidenceRef: 'e' }])
      .errors.join(' '),
    /own sibling/);
});

function preflight(overrides = {}) {
  return {
    program: 'example-program',
    scopeAssets: ['dashboard.example.test', 'api.example.test'],
    scopeVerifiedAt: '2026-12-15T12:00:00.000Z',
    outOfScopeChecked: true,
    safeHarborRecorded: true,
    automatedToolsRuleRecorded: true,
    enrollments: [
      { account: 'own-a', enrolled: true },
      { account: 'own-b', enrolled: true },
    ],
    blackoutCheckedAt: '2026-12-15T12:00:00.000Z',
    blackoutWindows: [{ start: '2026-12-08T15:00:00.000Z', end: '2026-12-15T15:00:00.000Z' }],
    killSwitchActive: false,
    rateBudget: { manualPace: true },
    stopConditionsAcknowledged: ['third-party-data', 'instability', 'scope-ambiguity'],
    userWord: true,
    ...overrides,
  };
}

test('preflight gate: inside blackout is no-go, at/after end is go', () => {
  const inside = validatePreflightGate(preflight(), '2026-12-15T14:59:59.000Z');
  assert.equal(inside.decision, 'no-go');
  assert.match(inside.errors.join(' '), /inside blackout window/);

  const atEnd = validatePreflightGate(preflight(), '2026-12-15T15:00:00.000Z');
  assert.deepEqual(atEnd, { ok: true, decision: 'go', errors: [] });
});

test('preflight gate: every missing prerequisite is no-go (fail-closed)', () => {
  const now = '2026-12-15T16:00:00.000Z';
  const cases = [
    [{ enrollments: [{ account: 'own-a', enrolled: true }] }, /two own accounts/],
    [{ enrollments: [{ account: 'own-a', enrolled: true }, { account: 'own-a', enrolled: true }] }, /distinct/],
    [{ scopeVerifiedAt: '2026-12-13T12:00:00.000Z' }, /stale/],
    [{ killSwitchActive: true }, /kill switch/],
    [{ rateBudget: {} }, /rate budget/],
    [{ stopConditionsAcknowledged: ['third-party-data'] }, /stop condition not acknowledged: instability/],
    [{ userWord: false }, /user's word/],
    [{ blackoutWindows: undefined }, /blackoutWindows must be an array/],
    [{ safeHarborRecorded: false }, /safe-harbor/],
  ];
  for (const [overrides, pattern] of cases) {
    const result = validatePreflightGate(preflight(overrides), now);
    assert.equal(result.decision, 'no-go', JSON.stringify(overrides));
    assert.match(result.errors.join(' '), pattern);
  }
  assert.equal(validatePreflightGate(null, now).decision, 'no-go');
  assert.equal(validatePreflightGate(preflight(), 'not-a-date').decision, 'no-go');
});
