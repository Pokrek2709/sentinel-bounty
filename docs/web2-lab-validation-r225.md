# Web2 lab validation (round 225)

First field validation of the Web2 hunting checklist
(`docs/web2-hunting-checklist-v1.md`, including the round-224
finding gate, scanner-canary trust, and coverage ledger) against
a deliberately vulnerable application we built and run ourselves.
Purely local: in-process harness, no socket, no DNS, no outbound
network, no real target imitated, nothing enrolled or submitted.

## Lab

- `lab/web2-lab-app.js` — synthetic toy app, clearly labeled.
  `createLab()` returns an in-process `handle(request)`; the SSRF
  endpoint "fetches" only from an in-memory registry
  (`lab-internal.test`, `hunter.test`). Two seeded own accounts
  (A/B), invented balances, markers, and secrets.
- One planted flaw per taxonomy class, matching the corpus
  fixtures: session fixation (pre-login id not rotated), invoice
  IDOR, webhook SSRF with internal-marker reflection, search
  injection (simulated SQL concatenation semantics — no real
  database), stored XSS in display name, negative-amount
  transfer, non-atomic coupon redeem, `.html` upload served as
  `text/html` plus `../` download, stack-trace/backup info
  disclosure, unthrottled OTP verify.
- Two negative controls from the corpus: HTML-encoded reflected
  search page (inert), login lockout engaging after 5 failures
  with `Retry-After`.
- Two safe siblings so the sibling pass can over-claim and be
  caught: ownership-checked notes (403 cross-account) and an
  HTML-encoded profile bio beside the unencoded display name.

## Hunt

`lab/web2-lab-hunt.js` runs the checklist as if hunting a real
program with the two own accounts: a control request beside
every proof request, verdicts derived from observed response
differentials against each checklist finding bar (never from
the planted-flaw list), `validateFindingGate` per candidate,
redacted evidence transcripts scanned for every secret value
seen during the run, a coverage ledger over 14 units (10
classes + 2 negatives + 2 siblings) with the expected set
pinned, and scanner trust via a planted canary (B's invoice
marker detected through A's session) plus an independent second
run on a fresh lab whose verdicts must agree unit by unit.
Scored against the corpus expected-verdict key
(`corpus/web2-hunting/labels.json`); tests in
`tests/web2-lab.test.js`.

## Result

- **Recall 10/10** — every planted class proven against its
  finding bar and passed the seven-question gate: auth-session,
  idor-access-control, ssrf, injection (boolean differential
  literal 1 / true 3 / false 0), xss, business-logic-funds
  (balance 100 → 125 on a −25 transfer, valid control debits),
  race-condition (parallel 200/200, sequential control 200 then
  409), file-upload-path, info-disclosure, rate-limit-abuse
  (12 counted wrong OTP attempts, all 401, no throttle).
- **False positives 0/2 negatives, 0/2 siblings** — encoded
  reflection, engaging lockout, ownership-checked notes, and
  encoded bio all killed at the gate on
  `impact-proven-beyond-possible`.
- Scanner run `verified` (canary detected, second check
  agreed); coverage ledger complete over the 14 expected units;
  deterministic across repeated runs.
- Pre-submit checklist correctly **blocks** every lab finding:
  no live scope, no program severity band, no duplicate search,
  no blackout/enroll state. The gate working as designed — lab
  findings are not submittable findings.

## What failed first, and the fixes

Recall/FP were clean on the first pass; evidence hygiene and
the coverage ledger were not. Fixes in `src/web2/hunting-kit.js`
with tests, no gate weakened:

1. **Redaction leaked camelCase JSON fields** — `sessionId` and
   `accessToken` in login responses survived `redactEvidence`
   (5 leaked secret values across transcripts); the old field
   list knew `session_id`/`access_token` only. Secret-name
   detection is now segment-based (camelCase/`-`/`_` split), so
   `sessionId`, `resetToken`, and `X-Session-Id` match while
   innocent names like `seededRows` stay intact.
2. **Numeric secret values leaked** — `{"otp":731905}` was not
   redacted (string values only). Numeric JSON values of secret
   fields now redact too.
3. **URL userinfo passwords leaked** — the info-disclosure
   stack trace's connection string
   (`postgres://user:pass@host`) survived redaction. URL
   credentials now redact.
4. **Coverage by omission** — `validateCoverageLedger` accepted
   a ledger holding 1 of 10 planned classes. It now takes an
   expected unit set; missing expected units and unplanned
   padding units both fail. The hunt pins its 14 units.

One regression was caught by the existing kit tests during the
fix (`X-Api-Key` stopped matching) and repaired before landing.

## Honest limits

- This is a lab metric, not field skill. The hunter knew the
  endpoint map (as program documentation would state it) and
  the flaw shapes come from our own corpus; a real program's
  flaws will be less canonical and less evenly distributed.
- Injection is simulated concatenation semantics, XSS execution
  is inferred from unencoded rendering (no browser), and SSRF
  resolves against an in-memory registry (no real fetch). The
  checklist mechanics — controls, differentials, gate, ledger,
  redaction — are what this round validates.
- No live hunting has happened. First real program still waits
  for its prerequisites verified live and the user's word
  (Hookdeck blackout ends 15 Dec 2026 22:00 WIB).
