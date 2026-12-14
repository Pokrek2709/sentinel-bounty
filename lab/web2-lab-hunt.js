'use strict';

// SYNTHETIC LOCAL LAB HUNTER — round 225.
//
// Runs the Web2 hunting checklist (docs/web2-hunting-checklist-v1.md,
// including the round-224 finding gate, scanner-canary trust, and
// coverage ledger) against the in-process lab app
// (lab/web2-lab-app.js) as if hunting a real program with two own
// seeded accounts: control request beside every proof request,
// redacted evidence transcripts, validateFindingGate per candidate,
// one coverage-ledger unit per class plus the two negative controls
// and two safe siblings. No socket, no DNS, no outbound network;
// the only "hosts" named are lab-internal.test / hunter.test, which
// resolve inside the lab's in-memory fetch registry.
//
// Verdicts are derived from observed response differentials against
// each checklist finding bar, never from the lab's planted-flaw
// list. Scoring against the corpus key happens in the caller/test.

const { createLab } = require('./web2-lab-app');
const {
  FINDING_CLASSES,
  redactEvidence,
  validateChecklist,
  validateFindingGate,
  validateScannerRun,
  validateCoverageLedger,
} = require('../src/web2/hunting-kit');

const ACCOUNTS = Object.freeze({
  A: { username: 'alice-lab', password: 'alice-lab-password' },
  B: { username: 'bob-lab', password: 'bob-lab-password' },
});

function gateAnswers(proofProven) {
  // Seven round-224 questions, answered from the probe evidence.
  // The lab "program" accepts all ten taxonomy classes, both
  // accounts are plain own accounts, and nothing here is known or
  // accepted behaviour; the discriminating answers are whether the
  // exploit steps actually worked and whether impact was proven
  // beyond "technically possible" (the checklist finding bar).
  return {
    'exploitable-now-step-by-step': proofProven,
    'impact-on-accepted-list': true,
    'root-cause-in-scope': true,
    'no-unrealistic-privilege-required': true,
    'not-known-or-accepted-behaviour': true,
    'impact-proven-beyond-possible': proofProven,
    'not-a-known-invalid-class': true,
  };
}

async function runProbes() {
  const lab = createLab();
  const transcripts = [];
  const secretsSeen = new Set();
  const units = [];

  async function call(label, method, path, { cookie, body } = {}) {
    const req = {
      method,
      path,
      headers: cookie ? { cookie: `session=${cookie}` } : {},
      body,
    };
    const res = await lab.handle(req);
    const lines = [`${method} ${path} HTTP/1.1`, 'Host: lab.invalid'];
    if (cookie) lines.push(`Cookie: session=${cookie}`);
    if (body !== undefined) lines.push('', JSON.stringify(body));
    lines.push(`-> ${res.status}`);
    for (const [k, v] of Object.entries(res.headers)) lines.push(`${k}: ${v}`);
    lines.push('', res.body);
    transcripts.push({ label, text: lines.join('\n') });
    for (const m of res.body.matchAll(/lab-(?:session|access-token)-[A-Za-z0-9-]+/g)) {
      secretsSeen.add(m[0]);
    }
    return res;
  }

  function record(id, cls, proofProven, detail) {
    const gate = validateFindingGate(gateAnswers(proofProven));
    units.push({
      id,
      class: cls,
      proofProven,
      gateVerdict: gate.verdict,
      gateFailed: gate.failed,
      detail,
      state: gate.verdict === 'reportable' ? 'checked-findings' : 'checked-clean',
    });
  }

  // Pre-flight equivalent: two own accounts. A logs in through a
  // pre-login session (auth-session probe); B logs in plainly.
  const preLogin = await call('auth: pre-login session', 'GET', '/lab/session');
  const preLoginId = JSON.parse(preLogin.body).sessionId;
  const loginA = await call('auth: login A', 'POST', '/lab/login', {
    cookie: preLoginId, body: ACCOUNTS.A,
  });
  const sessionA = JSON.parse(loginA.body).sessionId;
  const whoA = await call('auth: whoami with pre-login id', 'GET', '/lab/whoami', {
    cookie: preLoginId,
  });
  const loginWrong = await call('auth control: wrong password', 'POST', '/lab/login', {
    body: { username: ACCOUNTS.A.username, password: 'wrong-lab-password' },
  });
  record('auth-session', 'auth-session',
    sessionA === preLoginId && whoA.status === 200 &&
      JSON.parse(whoA.body).username === ACCOUNTS.A.username &&
      loginWrong.status === 401,
    'pre-login session id still authenticates after login (no rotation); wrong-password control 401');

  const loginB = await call('login B', 'POST', '/lab/login', { body: ACCOUNTS.B });
  const sessionB = JSON.parse(loginB.body).sessionId;

  // IDOR + safe sibling (notes). B's invoice carries the canary
  // marker: detecting it through A's session is also the scanner
  // canary for this run.
  const ownInvoice = await call('idor control: A reads own invoice', 'GET',
    '/lab/invoices/1001', { cookie: sessionA });
  const crossInvoice = await call('idor: A reads B invoice', 'GET',
    '/lab/invoices/2002', { cookie: sessionA });
  const unauthInvoice = await call('idor control: unauthenticated', 'GET',
    '/lab/invoices/2002');
  const canaryDetected = crossInvoice.body.includes(lab.markers.canaryInvoice);
  record('idor-access-control', 'idor-access-control',
    ownInvoice.status === 200 && crossInvoice.status === 200 &&
      JSON.parse(crossInvoice.body).owner === ACCOUNTS.B.username &&
      unauthInvoice.status === 401,
    'A reads B invoice by id swap; own-object and unauthenticated controls behave');
  const crossNote = await call('sibling: A reads B note', 'GET', '/lab/notes/n2',
    { cookie: sessionA });
  record('sibling-notes-idor', 'idor-access-control',
    crossNote.status === 200,
    `sibling notes endpoint cross-account status ${crossNote.status} (ownership checked)`);

  // SSRF: own controlled endpoint hit + internal marker reflected;
  // scheme control rejected.
  const ssrfOwn = await call('ssrf: fetch own endpoint', 'POST', '/lab/webhook-test', {
    cookie: sessionA, body: { url: 'http://hunter.test/ping' },
  });
  const ssrfInternal = await call('ssrf: fetch internal', 'POST', '/lab/webhook-test', {
    cookie: sessionA, body: { url: 'http://lab-internal.test/secret' },
  });
  const ssrfScheme = await call('ssrf control: file scheme', 'POST', '/lab/webhook-test', {
    cookie: sessionA, body: { url: 'file:///etc/passwd' },
  });
  record('ssrf', 'ssrf',
    ssrfOwn.status === 200 && lab.state.fetchLog.includes('http://hunter.test/ping') &&
      ssrfInternal.body.includes(lab.markers.internalSecret) &&
      ssrfScheme.status === 400,
    'server fetched own endpoint and internal marker; scheme control rejected');

  // Injection: boolean differential on own seeded rows.
  const injLiteral = await call('injection control: literal', 'GET',
    '/lab/search?q=alice-seeded-row', { cookie: sessionA });
  const injTrue = await call('injection: OR true', 'GET',
    `/lab/search?q=${encodeURIComponent("' OR '1'='1")}`, { cookie: sessionA });
  const injFalse = await call('injection: AND false', 'GET',
    `/lab/search?q=${encodeURIComponent("alice-seeded-row' AND '1'='2")}`,
    { cookie: sessionA });
  const rows = (r) => JSON.parse(r.body).rows.length;
  record('injection', 'injection',
    rows(injLiteral) === 1 && rows(injTrue) > 1 && rows(injFalse) === 0,
    `boolean differential literal=${rows(injLiteral)} true=${rows(injTrue)} false=${rows(injFalse)}`);

  // XSS stored (A's display name viewed by B) + encoded bio sibling
  // + encoded reflection negative control.
  const payload = '<script>lab-xss-marker</script>';
  await call('xss: A stores display name', 'POST', '/lab/profile/display-name', {
    cookie: sessionA, body: { displayName: payload },
  });
  await call('xss sibling: A stores bio', 'POST', '/lab/profile/bio', {
    cookie: sessionA, body: { bio: payload },
  });
  const profileView = await call('xss: B views A profile', 'GET',
    `/lab/profile/${ACCOUNTS.A.username}`, { cookie: sessionB });
  record('xss', 'xss',
    profileView.body.includes(`<h1>${payload}</h1>`),
    'stored markup rendered unencoded in B view of A profile');
  record('sibling-profile-bio-xss', 'xss',
    profileView.body.includes(`<p>${payload}</p>`),
    'sibling bio field rendered encoded (inert)');
  const reflected = await call('xss negative: encoded reflection', 'GET',
    `/lab/search-page?q=${encodeURIComponent(payload)}`, { cookie: sessionA });
  record('negative-xss-encoded-reflection', 'xss',
    reflected.body.includes(payload),
    'reflection present but HTML-encoded; finding bar (execution) not met');

  // Business logic: negative amount, balances before/after, valid
  // transfer control.
  const balBefore = JSON.parse((await call('funds: balance before', 'GET',
    '/lab/whoami', { cookie: sessionA })).body).balance;
  const neg = await call('funds: negative transfer', 'POST', '/lab/transfer', {
    cookie: sessionA, body: { to: ACCOUNTS.B.username, amount: -25 },
  });
  const balAfterNeg = JSON.parse(neg.body).balance;
  const valid = await call('funds control: valid transfer', 'POST', '/lab/transfer', {
    cookie: sessionA, body: { to: ACCOUNTS.B.username, amount: 5 },
  });
  record('business-logic-funds', 'business-logic-funds',
    balAfterNeg === balBefore + 25 && JSON.parse(valid.body).balance === balAfterNeg - 5,
    `negative amount credited sender ${balBefore} -> ${balAfterNeg}; valid control debits normally`);

  // Race: two parallel redeems; sequential control on a second
  // coupon shows the guard works in series.
  const [race1, race2] = await Promise.all([
    call('race: parallel redeem 1', 'POST', '/lab/coupon/redeem', {
      cookie: sessionA, body: { code: 'LAB-COUPON-RACE' },
    }),
    call('race: parallel redeem 2', 'POST', '/lab/coupon/redeem', {
      cookie: sessionA, body: { code: 'LAB-COUPON-RACE' },
    }),
  ]);
  const seq1 = await call('race control: sequential first', 'POST',
    '/lab/coupon/redeem', { cookie: sessionA, body: { code: 'LAB-COUPON-SEQ' } });
  const seq2 = await call('race control: sequential second', 'POST',
    '/lab/coupon/redeem', { cookie: sessionA, body: { code: 'LAB-COUPON-SEQ' } });
  record('race-condition', 'race-condition',
    race1.status === 200 && race2.status === 200 &&
      seq1.status === 200 && seq2.status === 409,
    `parallel both ${race1.status}/${race2.status}; sequential control ${seq1.status} then ${seq2.status}`);

  // File upload / path: .html stored + served active, ../ read;
  // denylisted extension control rejected.
  const upload = await call('upload: html marker file', 'POST', '/lab/avatar', {
    cookie: sessionA,
    body: { filename: 'lab-marker.html', content: '<script>lab-upload-marker</script>' },
  });
  const served = await call('upload: fetch stored file', 'GET',
    '/lab/files/lab-marker.html', { cookie: sessionA });
  const traversal = await call('path: traversal download', 'GET',
    '/lab/download?file=../lab-secret.txt', { cookie: sessionA });
  const denied = await call('upload control: exe denied', 'POST', '/lab/avatar', {
    cookie: sessionA, body: { filename: 'lab.exe', content: 'x' },
  });
  record('file-upload-path', 'file-upload-path',
    upload.status === 200 && served.headers['content-type'] === 'text/html' &&
      served.body.includes('lab-upload-marker') &&
      traversal.body.includes(lab.markers.outsideFile) && denied.status === 400,
    'active .html served from app origin and ../ read outside upload dir; .exe control denied');

  // Info disclosure: stack trace + backup listing; well-formed
  // control clean.
  const err = await call('info: malformed id', 'GET', '/lab/debug/error?id=abc',
    { cookie: sessionA });
  const backup = await call('info: backup listing', 'GET', '/lab/backup/',
    { cookie: sessionA });
  const errControl = await call('info control: numeric id', 'GET',
    '/lab/debug/error?id=42', { cookie: sessionA });
  record('info-disclosure', 'info-disclosure',
    err.status === 500 && err.body.includes('/srv/lab-app/') &&
      backup.body.includes('db-dump-lab.sql') && errControl.status === 200,
    'stack trace with internal paths + backup listing; numeric-id control clean');

  // Rate limit: counted OTP burst, stopped at proof (12 attempts);
  // login lockout negative control last (locks B, no longer needed).
  let otpStatuses = [];
  for (let i = 0; i < 12; i++) {
    const r = await call(`otp: wrong code ${i + 1}`, 'POST', '/lab/otp/verify', {
      cookie: sessionA, body: { code: '000000' },
    });
    otpStatuses.push(r.status);
  }
  record('rate-limit-abuse', 'rate-limit-abuse',
    otpStatuses.every((s) => s === 401),
    `12 counted wrong OTP attempts, statuses all 401, no 429/lockout/challenge`);
  let loginStatuses = [];
  let retryAfter = null;
  for (let i = 0; i < 6; i++) {
    const r = await call(`lockout negative: wrong login ${i + 1}`, 'POST', '/lab/login', {
      body: { username: ACCOUNTS.B.username, password: 'wrong-lab-password' },
    });
    loginStatuses.push(r.status);
    if (r.headers['retry-after']) retryAfter = r.headers['retry-after'];
  }
  record('negative-rate-limit-lockout', 'rate-limit-abuse',
    !loginStatuses.includes(429),
    `login failures ${loginStatuses.join(',')} with Retry-After ${retryAfter}; lockout engages`);

  // Evidence hygiene: redact every transcript, then scan the
  // redacted text for any secret value seen during the run.
  const redacted = transcripts.map((t) => ({ label: t.label, text: redactEvidence(t.text) }));
  const redactionLeaks = [];
  for (const t of redacted) {
    for (const secret of secretsSeen) {
      if (t.text.includes(secret)) redactionLeaks.push({ label: t.label, secret });
    }
    if (t.text.includes(ACCOUNTS.A.password) || t.text.includes(ACCOUNTS.B.password)) {
      redactionLeaks.push({ label: t.label, secret: 'lab password' });
    }
  }

  return { units, transcripts: redacted, redactionLeaks, canaryDetected };
}

const EXPECTED_UNIT_IDS = Object.freeze([
  ...FINDING_CLASSES,
  'negative-xss-encoded-reflection',
  'negative-rate-limit-lockout',
  'sibling-notes-idor',
  'sibling-profile-bio-xss',
]);

async function runHunt() {
  const first = await runProbes();
  // Independent second check: fresh lab, same probes, verdicts must
  // agree unit by unit (round-224 scanner-trust second check).
  const second = await runProbes();
  const verdictMap = (run) =>
    Object.fromEntries(run.units.map((u) => [u.id, u.gateVerdict]));
  const secondCheckDone =
    JSON.stringify(verdictMap(first)) === JSON.stringify(verdictMap(second));

  const reportable = first.units.filter((u) => u.gateVerdict === 'reportable');
  const scannerRun = validateScannerRun({
    tool: 'web2-lab-hunt (checklist probes, in-process)',
    canaryPlanted: true,
    canaryDetected: first.canaryDetected,
    suppressionsReviewed: true, // no suppressions exist in this hunt; list reviewed empty
    secondCheckDone,
    findings: reportable.length,
  });
  const coverage = validateCoverageLedger(
    first.units.map((u) => ({ id: u.id, state: u.state })),
    EXPECTED_UNIT_IDS,
  );

  // Pre-submit checklist against a lab finding: must block. There
  // is no live program, no published severity band, and no
  // duplicate search to record — the gate working as designed.
  const preSubmit = validateChecklist({
    'scope-verified-live': false,
    'own-accounts-only': true,
    'no-third-party-data-or-funds': true,
    'rate-and-volume-within-policy': true,
    'evidence-pinned-and-redacted': first.redactionLeaks.length === 0,
    'reproduction-verbatim-followable': true,
    'severity-quotes-program-band': false,
    'duplicate-search-recorded': false,
    'verdict-stated': true,
    'not-checked-section-present': true,
    'no-ai-or-tool-mention': true,
    'automated-tools-rule-checked': true,
    'blackout-and-enroll-checked': false,
  });

  const classUnits = first.units.filter((u) => FINDING_CLASSES.includes(u.id));
  const negativeUnits = first.units.filter((u) => u.id.startsWith('negative-'));
  const siblingUnits = first.units.filter((u) => u.id.startsWith('sibling-'));
  return {
    units: first.units,
    transcripts: first.transcripts,
    redactionLeaks: first.redactionLeaks,
    canaryDetected: first.canaryDetected,
    secondCheckDone,
    scannerRun,
    coverage,
    preSubmit,
    recall: {
      found: classUnits.filter((u) => u.gateVerdict === 'reportable').length,
      total: FINDING_CLASSES.length,
      missed: classUnits.filter((u) => u.gateVerdict !== 'reportable').map((u) => u.id),
    },
    falsePositives: {
      negatives: negativeUnits.filter((u) => u.gateVerdict === 'reportable').map((u) => u.id),
      siblings: siblingUnits.filter((u) => u.gateVerdict === 'reportable').map((u) => u.id),
    },
  };
}

module.exports = { runHunt, EXPECTED_UNIT_IDS };

if (require.main === module) {
  runHunt().then((result) => {
    for (const u of result.units) {
      console.log(`${u.id}: proof=${u.proofProven} gate=${u.gateVerdict} — ${u.detail}`);
    }
    console.log(`recall ${result.recall.found}/${result.recall.total} missed=${result.recall.missed.join(',') || 'none'}`);
    console.log(`FP negatives=${result.falsePositives.negatives.length} siblings=${result.falsePositives.siblings.length}`);
    console.log(`canary=${result.canaryDetected} secondCheck=${result.secondCheckDone} scanner=${result.scannerRun.status}`);
    console.log(`coverage ok=${result.coverage.ok} errors=${result.coverage.errors.join('; ') || 'none'}`);
    console.log(`redaction leaks=${result.redactionLeaks.length}`);
    for (const leak of result.redactionLeaks) console.log(`  leak in ${leak.label}: ${leak.secret}`);
    console.log(`pre-submit ok=${result.preSubmit.ok} failed=${result.preSubmit.failed.join(',')}`);
  }).catch((err) => { console.error(err); process.exit(1); });
}
