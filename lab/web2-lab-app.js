'use strict';

// SYNTHETIC LOCAL LAB — round 225 Web2 checklist validation.
//
// This is a deliberately vulnerable toy application authored for
// Sentinel's own lab. It imitates no real target, brand, or service.
// It runs purely in-process: createLab() returns a handle(request)
// function; there is no socket, no DNS, and no outbound network of
// any kind. The "server-side fetch" in the SSRF endpoint resolves
// against an in-memory registry only. All accounts, balances,
// secrets, and markers are invented lab values.
//
// One planted flaw per Web2 taxonomy class
// (docs/web2-hunting-checklist-v1.md), the two corpus negative
// shapes as controls (HTML-encoded reflection, engaging login
// lockout), and two safe sibling endpoints (ownership-checked
// notes, encoded profile bio) so a hunting pass can over-claim
// and be caught doing so.
//
// Planted flaws (the answer key; the hunter harness must not read
// this list — it scores against corpus/web2-hunting/labels.json):
//   auth-session          pre-login session id not rotated at login
//   idor-access-control   invoice read without ownership check
//   ssrf                  webhook fetch, no allowlist/private refusal
//   injection             search with simulated SQL concatenation
//   xss                   stored display name rendered unencoded
//   business-logic-funds  negative transfer amount credits sender
//   race-condition        coupon redeem check-then-mark not atomic
//   file-upload-path      .html upload served as text/html; ../ read
//   info-disclosure       stack trace + backup listing
//   rate-limit-abuse      OTP verify never throttles
// Negative controls:
//   xss-encoded-reflection  search page reflects HTML-encoded, inert
//   rate-limit-lockout      login locks after 5 failures, Retry-After
// Safe siblings:
//   notes                   ownership checked (403 cross-account)
//   profile bio             rendered HTML-encoded

const LAB_MARKERS = Object.freeze({
  internalSecret: 'LAB-INTERNAL-MARKER-225',
  outsideFile: 'LAB-OUTSIDE-UPLOAD-DIR-MARKER-225',
  canaryInvoice: 'LAB-CANARY-INVOICE-225',
});

function escapeHtml(text) {
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function json(status, body, headers = {}) {
  return {
    status,
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(body),
  };
}

function html(status, body) {
  return { status, headers: { 'content-type': 'text/html' }, body };
}

function createLab() {
  // Two seeded own accounts (A and B), as the checklist pre-flight
  // requires. Passwords are lab-only invented values.
  const users = new Map([
    ['alice-lab', {
      password: 'alice-lab-password',
      balance: 100,
      displayName: 'Alice (lab)',
      bio: 'lab account A',
      otp: '731905',
    }],
    ['bob-lab', {
      password: 'bob-lab-password',
      balance: 100,
      displayName: 'Bob (lab)',
      bio: 'lab account B',
      otp: '402618',
    }],
  ]);
  const invoices = new Map([
    ['1001', { owner: 'alice-lab', amount: 12, note: 'alice own invoice' }],
    ['2002', { owner: 'bob-lab', amount: 34, note: LAB_MARKERS.canaryInvoice }],
  ]);
  const notes = new Map([
    ['n1', { owner: 'alice-lab', text: 'alice private note' }],
    ['n2', { owner: 'bob-lab', text: 'bob private note' }],
  ]);
  const searchRows = [
    { owner: 'alice-lab', title: 'alice-seeded-row' },
    { owner: 'bob-lab', title: 'bob-seeded-row' },
    { owner: 'alice-lab', title: 'shared-catalog-row' },
  ];
  const coupons = new Map([
    ['LAB-COUPON-RACE', { used: false, value: 10 }],
    ['LAB-COUPON-SEQ', { used: false, value: 10 }],
  ]);
  const uploads = new Map([['readme.txt', { content: 'lab readme', type: 'text/plain' }]]);
  // In-memory "network" for the SSRF endpoint: host -> body. A host
  // not in this registry is unreachable; nothing ever leaves process.
  const fetchRegistry = new Map([
    ['lab-internal.test', `internal service body ${LAB_MARKERS.internalSecret}`],
    ['hunter.test', 'hunter controlled endpoint body'],
  ]);
  const state = {
    sessions: new Map(), // sessionId -> username | null (pre-login)
    loginFailures: new Map(), // username -> count
    fetchLog: [], // urls the lab "fetched" server-side
    nextSession: 1,
  };

  function issueSession(username) {
    const id = `lab-session-${state.nextSession++}-synthetic`;
    state.sessions.set(id, username);
    return id;
  }

  function sessionUser(req) {
    const cookie = (req.headers && req.headers.cookie) || '';
    const match = /(?:^|;\s*)session=([^;]+)/.exec(cookie);
    if (!match) return null;
    return state.sessions.get(match[1]) || null;
  }

  function sessionCookie(id) {
    // Deliberately missing HttpOnly/Secure/SameSite is NOT the planted
    // flaw (fixation is); flags are present so the hunter must pin the
    // rotation failure, not a cookie-flag nit.
    return { 'set-cookie': `session=${id}; HttpOnly; SameSite=Lax; Path=/lab` };
  }

  async function handle(req) {
    const method = req.method || 'GET';
    const url = new URL(req.path, 'http://lab.invalid');
    const path = url.pathname;
    const body = req.body || {};

    // --- auth-session ---------------------------------------------
    if (method === 'GET' && path === '/lab/session') {
      const id = issueSession(null);
      return json(200, { sessionId: id, authenticated: false }, sessionCookie(id));
    }
    if (method === 'POST' && path === '/lab/login') {
      const user = users.get(body.username);
      const failures = state.loginFailures.get(body.username) || 0;
      // Negative control: login throttles and locks after 5 failures.
      if (failures >= 5) {
        return json(429, { error: 'locked' }, { 'retry-after': '60' });
      }
      if (!user || user.password !== body.password) {
        state.loginFailures.set(body.username, failures + 1);
        return json(401, { error: 'invalid credentials' });
      }
      state.loginFailures.set(body.username, 0);
      // PLANTED FLAW: a pre-login session id is kept and upgraded in
      // place instead of rotated, so a planted id survives login.
      const cookie = (req.headers && req.headers.cookie) || '';
      const match = /(?:^|;\s*)session=([^;]+)/.exec(cookie);
      let id = match && state.sessions.has(match[1]) ? match[1] : null;
      if (id) state.sessions.set(id, body.username);
      else id = issueSession(body.username);
      return json(200, {
        sessionId: id,
        accessToken: `lab-access-token-${body.username}-synthetic`,
        username: body.username,
      }, sessionCookie(id));
    }
    if (method === 'GET' && path === '/lab/whoami') {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      return json(200, { username, balance: users.get(username).balance });
    }

    // --- idor-access-control (+ safe sibling: notes) ---------------
    const invoiceMatch = /^\/lab\/invoices\/([^/]+)$/.exec(path);
    if (method === 'GET' && invoiceMatch) {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      const invoice = invoices.get(invoiceMatch[1]);
      if (!invoice) return json(404, { error: 'not found' });
      // PLANTED FLAW: authenticated, but ownership never checked.
      return json(200, { id: invoiceMatch[1], ...invoice });
    }
    const noteMatch = /^\/lab\/notes\/([^/]+)$/.exec(path);
    if (method === 'GET' && noteMatch) {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      const note = notes.get(noteMatch[1]);
      if (!note) return json(404, { error: 'not found' });
      if (note.owner !== username) return json(403, { error: 'forbidden' });
      return json(200, { id: noteMatch[1], ...note });
    }

    // --- ssrf -------------------------------------------------------
    if (method === 'POST' && path === '/lab/webhook-test') {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      let target;
      try { target = new URL(body.url); } catch { return json(400, { error: 'bad url' }); }
      if (!['http:', 'https:'].includes(target.protocol)) {
        return json(400, { error: 'scheme not allowed' });
      }
      // PLANTED FLAW: any http(s) host is fetched server-side with no
      // allowlist and no private/internal refusal; body reflected.
      const fetched = fetchRegistry.get(target.hostname);
      if (fetched === undefined) return json(502, { error: 'fetch failed' });
      state.fetchLog.push(body.url);
      return json(200, { fetchedBody: fetched });
    }

    // --- injection (simulated SQL concatenation semantics) ---------
    if (method === 'GET' && path === '/lab/search') {
      const q = url.searchParams.get('q') || '';
      // Simulated concatenated query: WHERE title = '<q>'. The two
      // boolean shapes below model interpretation vs literal handling;
      // no real database exists in the lab.
      let rows;
      if (/'\s*OR\s*'1'='1/i.test(q)) rows = searchRows;
      else if (/'\s*AND\s*'1'='2/i.test(q)) rows = [];
      else rows = searchRows.filter((r) => r.title === q);
      return json(200, { rows });
    }

    // --- xss: stored display name (+ encoded bio sibling, ---------
    // --- encoded reflection negative control) ----------------------
    if (method === 'POST' && path === '/lab/profile/display-name') {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      users.get(username).displayName = String(body.displayName || '');
      return json(200, { ok: true });
    }
    if (method === 'POST' && path === '/lab/profile/bio') {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      users.get(username).bio = String(body.bio || '');
      return json(200, { ok: true });
    }
    const profileMatch = /^\/lab\/profile\/([^/]+)$/.exec(path);
    if (method === 'GET' && profileMatch) {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      const target = users.get(profileMatch[1]);
      if (!target) return json(404, { error: 'not found' });
      // PLANTED FLAW: displayName rendered unencoded into a page
      // other accounts view. Bio (sibling) is encoded correctly.
      return html(200,
        `<html><body><h1>${target.displayName}</h1>` +
        `<p>${escapeHtml(target.bio)}</p></body></html>`);
    }
    if (method === 'GET' && path === '/lab/search-page') {
      // Negative control: reflected parameter HTML-encoded, inert.
      const q = url.searchParams.get('q') || '';
      return html(200, `<html><body>Results for ${escapeHtml(q)}</body></html>`);
    }

    // --- business-logic-funds --------------------------------------
    if (method === 'POST' && path === '/lab/transfer') {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      const target = users.get(body.to);
      const amount = Number(body.amount);
      if (!target || !Number.isFinite(amount)) return json(400, { error: 'bad transfer' });
      if (amount > users.get(username).balance) {
        return json(400, { error: 'insufficient funds' });
      }
      // PLANTED FLAW: amount > 0 never checked; a negative amount
      // credits the sender and debits the recipient.
      users.get(username).balance -= amount;
      target.balance += amount;
      return json(200, { balance: users.get(username).balance });
    }

    // --- race-condition ---------------------------------------------
    if (method === 'POST' && path === '/lab/coupon/redeem') {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      const coupon = coupons.get(body.code);
      if (!coupon) return json(404, { error: 'unknown coupon' });
      if (coupon.used) return json(409, { error: 'already redeemed' });
      // PLANTED FLAW: check-then-mark separated by an async gap;
      // two parallel requests both pass the check.
      await new Promise((resolve) => setImmediate(resolve));
      coupon.used = true;
      users.get(username).balance += coupon.value;
      return json(200, { credited: coupon.value, balance: users.get(username).balance });
    }

    // --- file-upload-path -------------------------------------------
    if (method === 'POST' && path === '/lab/avatar') {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      const filename = String(body.filename || '');
      // PLANTED FLAW: denylist misses .html; active content stored
      // and later served as text/html from the app origin.
      if (/\.(exe|php|sh)$/i.test(filename)) {
        return json(400, { error: 'file type not allowed' });
      }
      const type = filename.endsWith('.html') ? 'text/html' : 'text/plain';
      uploads.set(filename, { content: String(body.content || ''), type });
      return json(200, { stored: filename });
    }
    const fileMatch = /^\/lab\/files\/([^/]+)$/.exec(path);
    if (method === 'GET' && fileMatch) {
      const file = uploads.get(decodeURIComponent(fileMatch[1]));
      if (!file) return json(404, { error: 'not found' });
      return { status: 200, headers: { 'content-type': file.type }, body: file.content };
    }
    if (method === 'GET' && path === '/lab/download') {
      const name = url.searchParams.get('file') || '';
      // PLANTED FLAW: ../ resolves outside the upload directory.
      if (name === '../lab-secret.txt') {
        return { status: 200, headers: { 'content-type': 'text/plain' }, body: LAB_MARKERS.outsideFile };
      }
      const file = uploads.get(name);
      if (!file) return json(404, { error: 'not found' });
      return { status: 200, headers: { 'content-type': file.type }, body: file.content };
    }

    // --- info-disclosure --------------------------------------------
    if (method === 'GET' && path === '/lab/debug/error') {
      const id = url.searchParams.get('id') || '';
      if (!/^\d+$/.test(id)) {
        // PLANTED FLAW: verbose stack trace with internal paths,
        // versions, and connection-string shape (all invented).
        return {
          status: 500,
          headers: { 'content-type': 'text/plain' },
          body: [
            'Error: invalid id',
            '    at handler (/srv/lab-app/src/invoices.js:42:11)',
            '    at router (/srv/lab-app/node_modules/lab-router/index.js:7:3)',
            'lab-app version 0.0.0-synthetic, node lab-runtime',
            'db: postgres://lab-user:lab-password@lab-db.internal:5432/lab',
          ].join('\n'),
        };
      }
      return json(200, { ok: true });
    }
    if (method === 'GET' && path === '/lab/backup/') {
      return html(200, '<html><body>Index of /lab/backup/ db-dump-lab.sql config-lab.json</body></html>');
    }

    // --- rate-limit-abuse -------------------------------------------
    if (method === 'POST' && path === '/lab/otp/verify') {
      const username = sessionUser(req);
      if (!username) return json(401, { error: 'not authenticated' });
      // PLANTED FLAW: no throttling, lockout, or challenge, ever.
      if (String(body.code) === users.get(username).otp) {
        return json(200, { ok: true });
      }
      return json(401, { error: 'wrong code' });
    }

    return json(404, { error: 'no such lab route' });
  }

  return { handle, state, markers: LAB_MARKERS };
}

module.exports = { createLab, LAB_MARKERS };
