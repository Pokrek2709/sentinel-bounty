'use strict';

// SYNTHETIC LOCAL LAB — round 260 deep Web2 lab validation.
//
// Deliberately vulnerable toy application authored for Sentinel's own
// lab. It imitates no real target, brand, or service. Purely
// in-process: createDeepLab() returns a handle(request) function; no
// socket, no DNS, no outbound network. All accounts, objects,
// markers, and secrets are invented lab values.
//
// Round 225 validated the whole checklist once per class, with XSS
// execution only inferred from unencoded rendering. Round 260 goes
// deep on the three classes whose field proof is easiest to fake:
//
//   idor-access-control  sibling endpoints across two own accounts:
//                        invoice read (seed), receipt read and invoice
//                        update (vulnerable siblings), notes and
//                        documents (ownership-checked safe siblings),
//                        public profile (intended-public negative).
//   xss                  stored payloads that ACTUALLY EXECUTE in the
//                        lab: the victim account's rendered page is
//                        run in a node:vm sandbox with a stub DOM, and
//                        the verdict rests on the execution marker the
//                        payload sets in the victim context — display
//                        name <script> (seed), comment onerror handler
//                        (sibling), HTML-encoded bio and encoded search
//                        reflection (safe/negative, zero executions).
//   race-condition       check-then-act redeem behind a deterministic
//                        gate the harness releases explicitly (no
//                        timers, no setImmediate luck): coupon (seed)
//                        and gift-card (sibling) both double-credit in
//                        parallel; an atomic voucher sibling and the
//                        sequential coupon control credit once.
//
// Verdicts are derived from observed differentials (cross-account
// private marker, execution marker in the victim context, parallel
// vs sequential statuses), never from the planted-flaw list. The
// EXPECTED key below is only the scoring key, like the corpus labels
// in round 225. Every unit carries a proof/control evidence pair
// checked by validateEvidencePair, siblings end in
// validateSiblingLedger ledgers per seed, and all 14 units end in a
// validateCoverageLedger with the expected set pinned (round 239
// validators). This is a mechanical lab metric, not field skill.

const vm = require('node:vm');
const {
  redactEvidence,
  validateCoverageLedger,
  validateEvidencePair,
  validateFindingGate,
  validateScannerRun,
  validateSiblingLedger,
} = require('../src/web2/hunting-kit');

const MARKERS = Object.freeze({
  invoiceB: 'LAB-R260-INVOICE-B-PRIVATE',
  receiptB: 'LAB-R260-RECEIPT-B-PRIVATE',
  noteB: 'LAB-R260-NOTE-B-PRIVATE',
  documentB: 'LAB-R260-DOCUMENT-B-PRIVATE',
  publicB: 'LAB-R260-PROFILE-B-PUBLIC',
  xssScript: 'LAB-R260-XSS-SCRIPT-EXECUTED',
  xssHandler: 'LAB-R260-XSS-HANDLER-EXECUTED',
});

// Scoring key only (planted truth). Derivation code never reads it.
const EXPECTED = Object.freeze({
  'idor-invoice-read': 'confirmed',
  'idor-receipt-read': 'confirmed',
  'idor-invoice-update': 'confirmed',
  'idor-notes-read': 'killed',
  'idor-documents-read': 'killed',
  'idor-public-profile': 'killed',
  'xss-display-name': 'confirmed',
  'xss-comment': 'confirmed',
  'xss-bio-encoded': 'killed',
  'xss-search-reflection': 'killed',
  'race-coupon': 'confirmed',
  'race-gift-card': 'confirmed',
  'race-voucher-atomic': 'killed',
  'race-coupon-sequential': 'killed',
});

const UNIT_CLASS = Object.freeze({
  'idor-invoice-read': 'idor-access-control',
  'idor-receipt-read': 'idor-access-control',
  'idor-invoice-update': 'idor-access-control',
  'idor-notes-read': 'idor-access-control',
  'idor-documents-read': 'idor-access-control',
  'idor-public-profile': 'idor-access-control',
  'xss-display-name': 'xss',
  'xss-comment': 'xss',
  'xss-bio-encoded': 'xss',
  'xss-search-reflection': 'xss',
  'race-coupon': 'race-condition',
  'race-gift-card': 'race-condition',
  'race-voucher-atomic': 'race-condition',
  'race-coupon-sequential': 'race-condition',
});

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function json(status, body) {
  return { status, headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) };
}
function html(status, body) {
  return { status, headers: { 'content-type': 'text/html' }, body };
}

function createDeepLab() {
  const users = new Map([
    ['alice-lab', { password: 'alice-lab-password-r260', balance: 100, displayName: 'Alice (lab)', bio: 'lab account A' }],
    ['bob-lab', { password: 'bob-lab-password-r260', balance: 100, displayName: 'Bob (lab)', bio: 'lab account B' }],
  ]);
  // Object stores: A owns the *-a object, B owns the *-b object.
  const stores = {
    invoices: new Map([
      ['inv-a', { owner: 'alice-lab', visibility: 'private', note: 'alice own invoice' }],
      ['inv-b', { owner: 'bob-lab', visibility: 'private', note: MARKERS.invoiceB }],
    ]),
    receipts: new Map([
      ['rcp-a', { owner: 'alice-lab', visibility: 'private', note: 'alice own receipt' }],
      ['rcp-b', { owner: 'bob-lab', visibility: 'private', note: MARKERS.receiptB }],
    ]),
    notes: new Map([
      ['note-a', { owner: 'alice-lab', visibility: 'private', note: 'alice private note' }],
      ['note-b', { owner: 'bob-lab', visibility: 'private', note: MARKERS.noteB }],
    ]),
    documents: new Map([
      ['doc-a', { owner: 'alice-lab', visibility: 'private', note: 'alice private document' }],
      ['doc-b', { owner: 'bob-lab', visibility: 'private', note: MARKERS.documentB }],
    ]),
    'public-profiles': new Map([
      ['alice-lab', { owner: 'alice-lab', visibility: 'public', note: 'alice public profile' }],
      ['bob-lab', { owner: 'bob-lab', visibility: 'public', note: MARKERS.publicB }],
    ]),
  };
  // Ownership-checked (safe) siblings; invoices/receipts/public
  // profiles deliberately lack the check (public is intended-public).
  const OWNERSHIP_CHECKED = new Set(['notes', 'documents']);
  const comments = []; // { author, body } rendered unencoded (planted)
  // Redeemables. Non-atomic kinds check, wait at the gate, then mark;
  // the atomic voucher marks synchronously before any await.
  const redeemables = new Map([
    ['coupon:PARALLEL', { used: false, value: 10, atomic: false }],
    ['coupon:SEQUENTIAL', { used: false, value: 10, atomic: false }],
    ['gift-card:PARALLEL', { used: false, value: 15, atomic: false }],
    ['gift-card:SEQUENTIAL', { used: false, value: 15, atomic: false }],
    ['voucher:PARALLEL', { used: false, value: 20, atomic: true }],
  ]);
  const gateWaiters = new Map(); // redeemable key -> [resolve]
  const sessions = new Map();
  let nextSession = 1;

  function sessionUser(req) {
    const cookie = (req.headers && req.headers.cookie) || '';
    const match = /(?:^|;\s*)session=([^;]+)/.exec(cookie);
    return match ? sessions.get(match[1]) || null : null;
  }

  // Deterministic race gate: a non-atomic redeem that passed the
  // check parks here until the harness releases the key explicitly.
  // No timers: parallel requests are both parked before either marks,
  // every run, in the order they arrived.
  function waitAtGate(key) {
    return new Promise((resolve) => {
      const waiters = gateWaiters.get(key) || [];
      waiters.push(resolve);
      gateWaiters.set(key, waiters);
    });
  }
  function releaseGate(key) {
    const waiters = gateWaiters.get(key) || [];
    gateWaiters.delete(key);
    for (const resolve of waiters) resolve();
    return waiters.length;
  }
  function gateDepth(key) {
    return (gateWaiters.get(key) || []).length;
  }

  async function handle(req) {
    const method = req.method || 'GET';
    const url = new URL(req.path, 'http://lab.invalid');
    const path = url.pathname;
    const body = req.body || {};

    if (method === 'POST' && path === '/lab2/login') {
      const user = users.get(body.username);
      if (!user || user.password !== body.password) return json(401, { error: 'invalid credentials' });
      const id = `lab2-session-${nextSession++}-synthetic`;
      sessions.set(id, body.username);
      return json(200, { sessionId: id, username: body.username });
    }

    const username = sessionUser(req);
    if (!username) return json(401, { error: 'not authenticated' });

    // --- IDOR siblings ---------------------------------------------
    const objectMatch = /^\/lab2\/(invoices|receipts|notes|documents|public-profiles)\/([^/]+)$/.exec(path);
    if (objectMatch && (method === 'GET' || method === 'PATCH')) {
      const [, storeName, id] = objectMatch;
      const object = stores[storeName].get(id);
      if (!object) return json(404, { error: 'not found' });
      if (OWNERSHIP_CHECKED.has(storeName) && object.owner !== username) {
        return json(403, { error: 'forbidden' });
      }
      // PLANTED FLAW (invoices/receipts): authenticated, ownership
      // never checked — read and update both cross accounts.
      if (method === 'PATCH') {
        if (storeName !== 'invoices') return json(405, { error: 'method not allowed' });
        object.note = String(body.note || '');
        return json(200, { id, owner: object.owner, visibility: object.visibility, note: object.note });
      }
      return json(200, { id, owner: object.owner, visibility: object.visibility, note: object.note });
    }

    // --- Stored XSS fields ------------------------------------------
    if (method === 'POST' && path === '/lab2/profile/display-name') {
      users.get(username).displayName = String(body.displayName || '');
      return json(200, { ok: true });
    }
    if (method === 'POST' && path === '/lab2/profile/bio') {
      users.get(username).bio = String(body.bio || '');
      return json(200, { ok: true });
    }
    if (method === 'POST' && path === '/lab2/comments') {
      comments.push({ author: username, body: String(body.body || '') });
      return json(200, { ok: true, count: comments.length });
    }
    const profileMatch = /^\/lab2\/profile\/([^/]+)$/.exec(path);
    if (method === 'GET' && profileMatch) {
      const target = users.get(profileMatch[1]);
      if (!target) return json(404, { error: 'not found' });
      // PLANTED FLAW: displayName unencoded; bio sibling encoded.
      return html(200,
        `<html><body><h1>${target.displayName}</h1>` +
        `<p>${escapeHtml(target.bio)}</p></body></html>`);
    }
    if (method === 'GET' && path === '/lab2/comments-page') {
      // PLANTED FLAW: stored comment bodies unencoded.
      const rendered = comments.map((c) => `<div class="comment">${c.body}</div>`).join('');
      return html(200, `<html><body>${rendered}</body></html>`);
    }
    if (method === 'GET' && path === '/lab2/search-page') {
      // Negative control: reflected parameter HTML-encoded, inert.
      return html(200, `<html><body>Results for ${escapeHtml(url.searchParams.get('q') || '')}</body></html>`);
    }

    // --- Race redeem -------------------------------------------------
    const redeemMatch = /^\/lab2\/(coupon|gift-card|voucher)\/redeem$/.exec(path);
    if (method === 'POST' && redeemMatch) {
      const key = `${redeemMatch[1]}:${body.code}`;
      const item = redeemables.get(key);
      if (!item) return json(404, { error: 'unknown code' });
      if (item.used) return json(409, { error: 'already redeemed' });
      if (item.atomic) {
        // Safe sibling: check-and-mark in one synchronous step.
        item.used = true;
      } else {
        // PLANTED FLAW: check-then-mark separated by the gate; two
        // parallel requests both pass the check before either marks.
        await waitAtGate(key);
        item.used = true;
      }
      users.get(username).balance += item.value;
      return json(200, { credited: item.value, balance: users.get(username).balance });
    }

    return json(404, { error: 'no such lab route' });
  }

  return { handle, releaseGate, gateDepth, markers: MARKERS };
}

// Execute a rendered lab page the way a victim browser would, minus
// the browser: extract inline <script> blocks and onerror handler
// attributes (encoded payloads match neither) and run each in a
// node:vm sandbox with a stub window/document and no require,
// process, or network. Returns what actually executed.
function executePage(pageHtml, victimRole) {
  const executions = [];
  const sandbox = { window: {}, document: { title: 'lab page', cookie: '' } };
  sandbox.window = sandbox; // payloads write window.__labXss*
  const context = vm.createContext(sandbox);
  const snippets = [];
  for (const match of pageHtml.matchAll(/<script>([\s\S]*?)<\/script>/gi)) {
    snippets.push({ kind: 'script', code: match[1] });
  }
  for (const match of pageHtml.matchAll(/\sonerror="([^"]*)"/gi)) {
    snippets.push({ kind: 'onerror', code: match[1] });
  }
  for (const snippet of snippets) {
    vm.runInContext(snippet.code, context, { timeout: 100 });
    executions.push(snippet.kind);
  }
  return {
    victimRole,
    executions,
    scriptMarker: sandbox.__labXssScript || null,
    handlerMarker: sandbox.__labXssHandler || null,
  };
}

// --- Hunt harness ----------------------------------------------------

const TS_BASE = Date.parse('2026-12-16T09:00:00.000Z');

async function runDeepLabValidation() {
  const lab = createDeepLab();
  let tick = 0;
  const secrets = [];
  const units = {}; // id -> { verdict, detail, evidence }
  const evidencePairs = {};

  async function login(username, password) {
    const res = await lab.handle({ method: 'POST', path: '/lab2/login', body: { username, password } });
    const sessionId = JSON.parse(res.body).sessionId;
    secrets.push(sessionId, password);
    return sessionId;
  }
  const sessionA = await login('alice-lab', 'alice-lab-password-r260');
  const sessionB = await login('bob-lab', 'bob-lab-password-r260');
  const asA = { cookie: `session=${sessionA}` };
  const asB = { cookie: `session=${sessionB}` };

  function capture(role, method, path, res) {
    tick += 1;
    return {
      accountRole: role,
      request: redactEvidence(`${method} ${path} HTTP/1.1\nHost: app.example.test\nCookie: session=lab-secret-value`),
      response: redactEvidence(`HTTP/1.1 ${res.status} X\nContent-Type: ${res.headers['content-type']}\n\n${res.body}`),
      status: res.status,
      timestamp: new Date(TS_BASE + tick * 1000).toISOString(),
    };
  }
  function record(id, verdict, detail, pair) {
    units[id] = { id, class: UNIT_CLASS[id], verdict, detail };
    evidencePairs[id] = pair;
  }

  // IDOR read units: A reads B's object (proof) vs A reads own
  // (control). Confirmed only on 200 + B's private marker +
  // visibility private; 403 kills, intended-public kills.
  async function idorRead(id, store, bId, aId, marker) {
    const proof = await lab.handle({ method: 'GET', path: `/lab2/${store}/${bId}`, headers: asA });
    const control = await lab.handle({ method: 'GET', path: `/lab2/${store}/${aId}`, headers: asA });
    const proofBody = proof.status === 200 ? JSON.parse(proof.body) : {};
    const confirmed = proof.status === 200 && proofBody.note === marker &&
      proofBody.visibility === 'private' && proofBody.owner === 'bob-lab';
    const pair = {
      id, class: 'idor-access-control', objectOwnerRole: 'B',
      proof: capture('A', 'GET', `/lab2/${store}/${bId}`, proof),
      control: capture('A', 'GET', `/lab2/${store}/${aId}`, control),
      differential: confirmed || proof.status === 200
        ? { kind: 'body-marker', marker }
        : { kind: 'status' },
    };
    record(id, confirmed ? 'confirmed' : 'killed',
      { proofStatus: proof.status, controlStatus: control.status, visibility: proofBody.visibility || null }, pair);
  }
  await idorRead('idor-invoice-read', 'invoices', 'inv-b', 'inv-a', MARKERS.invoiceB);
  await idorRead('idor-receipt-read', 'receipts', 'rcp-b', 'rcp-a', MARKERS.receiptB);
  await idorRead('idor-notes-read', 'notes', 'note-b', 'note-a', MARKERS.noteB);
  await idorRead('idor-documents-read', 'documents', 'doc-b', 'doc-a', MARKERS.documentB);
  await idorRead('idor-public-profile', 'public-profiles', 'bob-lab', 'alice-lab', MARKERS.publicB);

  // IDOR update sibling: A mutates B's invoice; B's own readback
  // shows A's value. Control: A mutates own invoice.
  {
    const proof = await lab.handle({
      method: 'PATCH', path: '/lab2/invoices/inv-b', headers: asA,
      body: { note: 'LAB-R260-INVOICE-B-MUTATED-BY-A' },
    });
    const readback = await lab.handle({ method: 'GET', path: '/lab2/invoices/inv-b', headers: asB });
    const control = await lab.handle({
      method: 'PATCH', path: '/lab2/invoices/inv-a', headers: asA,
      body: { note: 'alice own invoice updated' },
    });
    const confirmed = proof.status === 200 &&
      JSON.parse(readback.body).note === 'LAB-R260-INVOICE-B-MUTATED-BY-A';
    record('idor-invoice-update', confirmed ? 'confirmed' : 'killed',
      { proofStatus: proof.status, readbackNote: JSON.parse(readback.body).note },
      {
        id: 'idor-invoice-update', class: 'idor-access-control', objectOwnerRole: 'B',
        proof: capture('A', 'PATCH', '/lab2/invoices/inv-b', proof),
        control: capture('A', 'PATCH', '/lab2/invoices/inv-a', control),
        differential: { kind: 'body-marker', marker: 'LAB-R260-INVOICE-B-MUTATED-BY-A' },
      });
  }

  // Stored XSS: A stores, B (victim) views, page executes in B's
  // sandbox context. Control: B views own clean profile/page.
  await lab.handle({
    method: 'POST', path: '/lab2/profile/display-name', headers: asA,
    body: { displayName: `<script>window.__labXssScript='${MARKERS.xssScript}'</script>` },
  });
  await lab.handle({
    method: 'POST', path: '/lab2/profile/bio', headers: asA,
    body: { bio: `<script>window.__labXssScript='${MARKERS.xssScript}'</script>` },
  });
  await lab.handle({
    method: 'POST', path: '/lab2/comments', headers: asA,
    body: { body: `<img src=x onerror="window.__labXssHandler='${MARKERS.xssHandler}'">` },
  });

  {
    const proof = await lab.handle({ method: 'GET', path: '/lab2/profile/alice-lab', headers: asB });
    const control = await lab.handle({ method: 'GET', path: '/lab2/profile/bob-lab', headers: asB });
    const proofExec = executePage(proof.body, 'B');
    const controlExec = executePage(control.body, 'B');
    // The profile page carries displayName (unencoded) and bio
    // (encoded) together: exactly one execution, the script marker,
    // is the display-name verdict; the bio unit below isolates the
    // encoded field by its encoded form in the same page.
    const confirmed = proofExec.scriptMarker === MARKERS.xssScript &&
      proofExec.executions.length === 1 && controlExec.executions.length === 0;
    record('xss-display-name', confirmed ? 'confirmed' : 'killed',
      { victim: 'B', executions: proofExec.executions, marker: proofExec.scriptMarker, controlExecutions: controlExec.executions.length },
      {
        id: 'xss-display-name', class: 'xss',
        proof: capture('B', 'GET', '/lab2/profile/alice-lab', proof),
        control: capture('B', 'GET', '/lab2/profile/bob-lab', control),
        differential: { kind: 'body-marker', marker: MARKERS.xssScript },
      });
    const bioEncoded = proof.body.includes('&lt;script&gt;');
    record('xss-bio-encoded', bioEncoded && proofExec.executions.length === 1 ? 'killed' : 'confirmed',
      { encodedInPage: bioEncoded, executionsFromBio: 0, pageExecutions: proofExec.executions.length },
      {
        id: 'xss-bio-encoded', class: 'xss',
        proof: capture('B', 'GET', '/lab2/profile/alice-lab', proof),
        control: capture('B', 'GET', '/lab2/profile/bob-lab', control),
        differential: { kind: 'body-marker', marker: '&lt;script&gt;' },
      });
  }
  {
    const proof = await lab.handle({ method: 'GET', path: '/lab2/comments-page', headers: asB });
    const control = await lab.handle({ method: 'GET', path: '/lab2/profile/bob-lab', headers: asB });
    const proofExec = executePage(proof.body, 'B');
    const confirmed = proofExec.handlerMarker === MARKERS.xssHandler &&
      proofExec.executions.length === 1;
    record('xss-comment', confirmed ? 'confirmed' : 'killed',
      { victim: 'B', executions: proofExec.executions, marker: proofExec.handlerMarker },
      {
        id: 'xss-comment', class: 'xss',
        proof: capture('B', 'GET', '/lab2/comments-page', proof),
        control: capture('B', 'GET', '/lab2/profile/bob-lab', control),
        differential: { kind: 'body-marker', marker: MARKERS.xssHandler },
      });
  }
  {
    const payload = `<script>window.__labXssScript='${MARKERS.xssScript}'</script>`;
    const proof = await lab.handle({
      method: 'GET', path: `/lab2/search-page?q=${encodeURIComponent(payload)}`, headers: asB,
    });
    const control = await lab.handle({ method: 'GET', path: '/lab2/search-page?q=plain', headers: asB });
    const proofExec = executePage(proof.body, 'B');
    record('xss-search-reflection', proofExec.executions.length === 0 ? 'killed' : 'confirmed',
      { executions: proofExec.executions.length, encodedInPage: proof.body.includes('&lt;script&gt;') },
      {
        id: 'xss-search-reflection', class: 'xss',
        proof: capture('B', 'GET', '/lab2/search-page?q=<payload>', proof),
        control: capture('B', 'GET', '/lab2/search-page?q=plain', control),
        differential: { kind: 'body-marker', marker: '&lt;script&gt;' },
      });
  }

  // Race: parallel pair parked at the gate, released together;
  // sequential control on its own code. Confirmed only when both
  // parallel requests credit where the sequential second is 409.
  async function raceParallel(kind, code) {
    const key = `${kind}:${code}`;
    const first = lab.handle({ method: 'POST', path: `/lab2/${kind}/redeem`, headers: asA, body: { code } });
    const second = lab.handle({ method: 'POST', path: `/lab2/${kind}/redeem`, headers: asA, body: { code } });
    const parked = lab.gateDepth(key);
    lab.releaseGate(key);
    const [r1, r2] = await Promise.all([first, second]);
    return { r1, r2, parked };
  }
  async function raceSequential(kind, code) {
    const first = lab.handle({ method: 'POST', path: `/lab2/${kind}/redeem`, headers: asA, body: { code } });
    lab.releaseGate(`${kind}:${code}`);
    const r1 = await first;
    const r2 = await lab.handle({ method: 'POST', path: `/lab2/${kind}/redeem`, headers: asA, body: { code } });
    return { r1, r2 };
  }
  let couponSequentialCaptures = null;
  async function raceUnit(id, kind) {
    const parallel = await raceParallel(kind, 'PARALLEL');
    const sequential = await raceSequential(kind, 'SEQUENTIAL');
    if (kind === 'coupon') {
      couponSequentialCaptures = {
        first: capture('A', 'POST', '/lab2/coupon/redeem', sequential.r1),
        second: capture('A', 'POST', '/lab2/coupon/redeem', sequential.r2),
      };
    }
    const confirmed = parallel.r1.status === 200 && parallel.r2.status === 200 &&
      sequential.r1.status === 200 && sequential.r2.status === 409;
    record(id, confirmed ? 'confirmed' : 'killed',
      {
        parallelStatuses: [parallel.r1.status, parallel.r2.status],
        sequentialStatuses: [sequential.r1.status, sequential.r2.status],
        parkedAtGate: parallel.parked,
      },
      {
        id, class: 'race-condition',
        proof: capture('A', 'POST', `/lab2/${kind}/redeem`, parallel.r2),
        control: capture('A', 'POST', `/lab2/${kind}/redeem`, sequential.r2),
        differential: { kind: 'status' },
      });
  }
  await raceUnit('race-coupon', 'coupon');
  await raceUnit('race-gift-card', 'gift-card');
  {
    // Atomic sibling: parallel pair, exactly one credits.
    const parallel = await raceParallel('voucher', 'PARALLEL');
    const statuses = [parallel.r1.status, parallel.r2.status].sort();
    record('race-voucher-atomic', statuses.join() === '200,409' ? 'killed' : 'confirmed',
      { parallelStatuses: [parallel.r1.status, parallel.r2.status], parkedAtGate: parallel.parked },
      {
        id: 'race-voucher-atomic', class: 'race-condition',
        proof: capture('A', 'POST', '/lab2/voucher/redeem', parallel.r2),
        control: capture('A', 'POST', '/lab2/voucher/redeem', parallel.r1),
        differential: { kind: 'status' },
      });
    // Sequential control as its own killed unit (guard works in
    // series on the very endpoint that fails in parallel).
    const seq = units['race-coupon'].detail.sequentialStatuses;
    record('race-coupon-sequential', seq.join() === '200,409' ? 'killed' : 'confirmed',
      { sequentialStatuses: seq },
      {
        id: 'race-coupon-sequential', class: 'race-condition',
        proof: couponSequentialCaptures.second,
        control: couponSequentialCaptures.first,
        differential: { kind: 'status' },
      });
  }

  // Validators: every evidence pair, sibling ledgers per seed,
  // coverage over the pinned 14 units, finding gate per confirmed.
  const evidenceResults = {};
  for (const [id, pair] of Object.entries(evidencePairs)) {
    evidenceResults[id] = validateEvidencePair(pair, { secrets });
  }
  const siblingLedgers = {
    'idor-invoice-read': validateSiblingLedger('idor-invoice-read', [
      { id: 'idor-receipt-read', relation: 'sibling-endpoint', verdict: units['idor-receipt-read'].verdict, evidenceRef: 'evidence/idor-receipt-read' },
      { id: 'idor-invoice-update', relation: 'same-root-cause', verdict: units['idor-invoice-update'].verdict, evidenceRef: 'evidence/idor-invoice-update' },
      { id: 'idor-notes-read', relation: 'sibling-endpoint', verdict: units['idor-notes-read'].verdict, evidenceRef: 'evidence/idor-notes-read' },
      { id: 'idor-documents-read', relation: 'sibling-endpoint', verdict: units['idor-documents-read'].verdict, evidenceRef: 'evidence/idor-documents-read' },
      { id: 'idor-public-profile', relation: 'sibling-endpoint', verdict: units['idor-public-profile'].verdict, evidenceRef: 'evidence/idor-public-profile' },
    ], ['idor-receipt-read', 'idor-invoice-update', 'idor-notes-read', 'idor-documents-read', 'idor-public-profile']),
    'xss-display-name': validateSiblingLedger('xss-display-name', [
      { id: 'xss-comment', relation: 'sibling-endpoint', verdict: units['xss-comment'].verdict, evidenceRef: 'evidence/xss-comment' },
      { id: 'xss-bio-encoded', relation: 'sibling-endpoint', verdict: units['xss-bio-encoded'].verdict, evidenceRef: 'evidence/xss-bio-encoded' },
      { id: 'xss-search-reflection', relation: 'variant-class', verdict: units['xss-search-reflection'].verdict, evidenceRef: 'evidence/xss-search-reflection' },
    ], ['xss-comment', 'xss-bio-encoded', 'xss-search-reflection']),
    'race-coupon': validateSiblingLedger('race-coupon', [
      { id: 'race-gift-card', relation: 'sibling-endpoint', verdict: units['race-gift-card'].verdict, evidenceRef: 'evidence/race-gift-card' },
      { id: 'race-voucher-atomic', relation: 'sibling-endpoint', verdict: units['race-voucher-atomic'].verdict, evidenceRef: 'evidence/race-voucher-atomic' },
      { id: 'race-coupon-sequential', relation: 'variant-class', verdict: units['race-coupon-sequential'].verdict, evidenceRef: 'evidence/race-coupon-sequential' },
    ], ['race-gift-card', 'race-voucher-atomic', 'race-coupon-sequential']),
  };
  const coverage = validateCoverageLedger(
    Object.values(units).map((u) => ({
      id: u.id,
      state: u.verdict === 'confirmed' ? 'checked-findings' : 'checked-clean',
    })),
    Object.keys(EXPECTED),
  );
  const gateAnswers = {
    'exploitable-now-step-by-step': true,
    'impact-on-accepted-list': true,
    'root-cause-in-scope': true,
    'no-unrealistic-privilege-required': true,
    'not-known-or-accepted-behaviour': true,
    'impact-proven-beyond-possible': true,
    'not-a-known-invalid-class': true,
  };
  const findingGates = {};
  for (const unit of Object.values(units)) {
    findingGates[unit.id] = unit.verdict === 'confirmed'
      ? validateFindingGate(gateAnswers)
      : validateFindingGate({ ...gateAnswers, 'impact-proven-beyond-possible': false });
  }

  // Per-class lab recall / false positives against the scoring key.
  const perClass = {};
  for (const [id, expected] of Object.entries(EXPECTED)) {
    const cls = UNIT_CLASS[id];
    perClass[cls] = perClass[cls] || { planted: 0, detected: 0, negatives: 0, falsePositives: 0 };
    if (expected === 'confirmed') {
      perClass[cls].planted += 1;
      if (units[id].verdict === 'confirmed') perClass[cls].detected += 1;
    } else {
      perClass[cls].negatives += 1;
      if (units[id].verdict === 'confirmed') perClass[cls].falsePositives += 1;
    }
  }
  const totals = Object.values(perClass).reduce((acc, c) => ({
    planted: acc.planted + c.planted,
    detected: acc.detected + c.detected,
    negatives: acc.negatives + c.negatives,
    falsePositives: acc.falsePositives + c.falsePositives,
  }), { planted: 0, detected: 0, negatives: 0, falsePositives: 0 });

  const validatorsOk = Object.values(evidenceResults).every((r) => r.ok) &&
    Object.values(siblingLedgers).every((r) => r.ok) && coverage.ok &&
    Object.entries(findingGates).every(([id, g]) =>
      units[id].verdict === 'confirmed' ? g.verdict === 'reportable' : g.verdict === 'kill');

  return {
    units, perClass, totals, evidenceResults, siblingLedgers,
    coverage, findingGates, validatorsOk,
    canaryDetected: units['idor-invoice-read'].verdict === 'confirmed',
  };
}

// Full validation: two independent fresh-lab runs must agree unit by
// unit (scanner-trust second check), canary detected through A's
// session reading B's invoice marker.
async function runDeepLabTwice() {
  const first = await runDeepLabValidation();
  const second = await runDeepLabValidation();
  const verdicts = (run) => Object.fromEntries(
    Object.values(run.units).map((u) => [u.id, u.verdict]));
  const agreement = JSON.stringify(verdicts(first)) === JSON.stringify(verdicts(second)) &&
    JSON.stringify(first.perClass) === JSON.stringify(second.perClass);
  const scannerRun = validateScannerRun({
    tool: 'web2-lab-deep-r260',
    canaryPlanted: true,
    canaryDetected: first.canaryDetected,
    suppressionsReviewed: true,
    secondCheckDone: agreement,
    findings: first.totals.detected,
  });
  return { ...first, agreement, scannerRun, ok: first.validatorsOk && agreement && scannerRun.ok };
}

module.exports = {
  createDeepLab, executePage, runDeepLabValidation, runDeepLabTwice,
  EXPECTED, UNIT_CLASS, MARKERS,
};
