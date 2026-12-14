# Hookdeck hunting plan (round 228) — preparation only

**Status: NOT STARTED. Execution waits for the user's word after
the blackout ends (15 Dec 2026, 15:00 UTC = 22:00 WIB) and after
the user completes the enrollment prerequisites in §3.** This
document is a ready-to-run plan built from the live program
policy and the lab-validated Web2 checklist
(`docs/web2-hunting-checklist-v1.md`, validated round 225:
recall 10/10, FP 0). No Hookdeck endpoint was tested, no account
was created or enrolled, and nothing was submitted to produce it;
the only network read was the public policy page itself.

## 1. Policy re-verification (live, 14 Dec 2026 ~09:00 WIB)

Source: `https://hookdeck.com/bug-bounty`, read live 14 Dec 2026
09:00 WIB (page crawl stamp 02:00 UTC the same minute).
**No change from the verification earlier that morning.** Recorded
verbatim points the plan depends on:

- Effective date 2026-11-18. Reports at every severity welcome;
  cash only for eligible Critical/High/Medium.
- **Enrollment mandatory per testing account**: turn on "Enroll
  in the bug bounty program" in Account Settings for *every*
  account used for testing. Hookdeck may auto-enroll accounts it
  identifies as research accounts.
- **Blackout**: 8 Dec 2026 15:00 UTC to 15 Dec 2026 15:00 UTC
  (22:00 WIB) — "pausing security testing to review recent
  reports and perform maintenance". During a blackout, testing
  of any kind is not authorized and findings discovered through
  testing in the window are not eligible. Enrolled accounts
  cannot access dashboard or API during the window; access is
  restored automatically at the end. Earlier windows (20 Nov
  15:00–16:00 UTC enforcement test; 22 Nov–7 Dec BFCM) show
  blackouts are a recurring, enforced mechanism — re-check the
  page at the start of every hunting session, not once.
- **Scope** (only these targets authorized): `dashboard.hookdeck.com`
  (Event Gateway dashboard, own test accounts/organizations),
  `api.hookdeck.com` (public API, own accounts/keys/resources),
  `console.hookdeck.com` (console + own Test URLs, synthetic
  data), `outpost.hookdeck.com` (managed Outpost, own deployments
  and test tenants), Hookdeck-issued Outpost deployment URLs
  (own deployment/tenants only), `api.outpost.hookdeck.com`
  (hosted Outpost API, own keys/deployments/tenants),
  Hookdeck-issued Event Gateway source URLs (own test
  organizations only). Shared Outpost server-implementation
  reports are accepted if impact is demonstrated on resources we
  control, with the affected version named.
- **Out of scope**: early-release products — MCP server
  (`mcp.hookdeck.com`) and CLI MCP commands — do not test.
  Other Hookdeck domains, internal infrastructure, dev
  environments, third-party/self-hosted deployments, and
  customer-operated destinations reachable through Hookdeck.
  Scanner alerts / dependency advisories / hypothetical chains
  without reachable-behavior evidence, missing headers, version
  disclosure, public information, own-account-only effects of
  intended functionality, normal product bugs, and MTA-record
  reports are ineligible.
- **Prioritized findings** (Hookdeck's own list, drives §4):
  access to another organization's event payloads, credentials,
  or configuration; authentication bypass, unauthorized account
  access, privilege escalation; unauthorized replay,
  modification, deletion, or delivery of another organization's
  events; access beyond the intended boundaries of
  transformations or server-side network requests.
- **Safe testing rules**: own accounts/organizations/sources/
  destinations/data only; demonstrate org isolation between two
  test organizations we own; only the testing needed to establish
  the issue; low traffic volumes, stop if availability is
  affected; no DoS, flooding, bulk account creation, credential
  guessing, phishing, social engineering, physical attacks; no
  altering/deleting other users' data, persistent access,
  malware, or pivoting; on unexpectedly encountering another
  person's data or credentials, stop immediately and notify,
  describing the exposure without retrieving more or sending the
  contents. "We can assess broader impact from a limited
  demonstration."
- **AI/automated**: explicitly welcome. Verify before submitting,
  explain testing, distinguish observed from assumed; tool output
  or AI explanation alone is insufficient evidence.
- **Rewards (USD)**: P1 Critical $1,500; P2 High $1,000; P3
  Medium $500; P4/P5 Low/Informational reviewed, no cash.
  Bounty requires a working PoC and a reproducible demo of actual
  impact; Hookdeck sets severity after validation; duplicates:
  first sufficient report wins, same root cause = one award.
  Payment aimed within 30 calendar days of receiving required
  details (legal/tax info may be needed — the user's step).
- **Submit**: email `security@hookdeck.com`, subject
  `Security report: [short description]`. Never copy other
  Hookdeck addresses. Include affected hostname/endpoint/feature,
  impact explanation, written reproduction steps with required
  permissions/account setup/configuration, redacted
  requests/responses/screenshots or small PoC, approximate
  testing time, identifiers of test accounts/organizations we
  control. Synthetic event data only; replace live credentials
  with placeholders; no customer payloads, unrelated personal
  information, or production API keys; evidence off public
  hosting; reply in the same thread.
- **Safe harbor**: strong — research on listed targets within
  the boundaries with reasonable care is authorized; Hookdeck
  will not initiate or support legal action for covered research
  and waives conflicting ToS restrictions; protection independent
  of confirmation or bounty; accidental deviation assessed in
  good faith if stopped and reported promptly; third-party
  systems not covered.
- **Process expectations**: first response aimed within two
  business days, weekly updates on active investigations,
  severity/reward explanation, reconsideration by reply with
  added evidence. Coordinated disclosure: keep details private,
  default 90 calendar days from initial report, at least seven
  days' notice before planned publication, no customer data /
  live credentials / others' private information in write-ups.

## 2. What this plan is not

No hunting round is authorized by this document. The standing
rules still apply in full: the user's word opens the hunting
round and any submit; kill switch checked at session start;
checklist pre-flight (§1 of the checklist) completed live that
day, including a fresh blackout check; own accounts/data only;
smallest safe reproduction; no scanner/crawler/fuzzing tooling;
rate and volume at manual pace (policy says "keep traffic
volumes low" and states no numeric limit, so the budget in §6
is ours, written down before the first request).

## 3. User prerequisites (before any test request)

These steps belong to the user; the agent has no Hookdeck
account or credentials and must not create one unilaterally.

1. After 15 Dec 2026 22:00 WIB (blackout end): confirm the
   policy page shows no new blackout window. (Agent re-reads it
   live at session start regardless.)
2. Create (or designate) the test accounts in §4.1 — two
   accounts, each owning its own organization, using email
   addresses the user controls. No bulk creation: two, three at
   most.
3. In **each** account's Account Settings, turn on **Enroll in
   the bug bounty program**. Note: enrolled accounts lose
   dashboard/API access during any future blackout window —
   that is expected program behavior, and the reason test
   accounts must be separate from any account the user needs
   for real work.
4. Hand the agent the session access the user chooses (logged-in
   browser session or API keys for the test organizations).
   Credentials stay out of chat, files, and reports; evidence
   uses placeholders per policy.
5. Say the word to open the hunting round, with any session
   bounds (duration, classes in/out). A submit still needs its
   own explicit word later, after the finding gate and
   pre-submit checklist pass.

## 4. Hunting plan per checklist class

### 4.1 Test setup (own resources only)

- **Account A / Organization A** and **Account B / Organization
  B**: the isolation pair every cross-organization proof needs
  (policy explicitly asks for org-isolation issues demonstrated
  between two test organizations we own). Each seeded with its
  own source, destination (pointing at an endpoint we control),
  connection, transformation, and synthetic events carrying a
  unique marker payload per organization (e.g. `marker-A-<rand>`
  / `marker-B-<rand>`) so any cross-org appearance is
  unambiguous and no real data is involved.
- **Optional Account C**: low-privilege member invited into
  Organization A, only if the product's role model offers one
  and privilege-escalation checks need a third vantage point.
  Created only if session 1 shows roles worth testing; not
  created speculatively.
- **Own controlled destination endpoint**: receives deliveries
  for both organizations (separate paths per org), logs method,
  headers, body. This is the SSRF/delivery observation point;
  customer-operated or third-party destinations are never used.
- API keys per organization, labeled, rotatable; session cookies
  captured per account. All secrets redacted in evidence via
  `redactEvidence` plus the secret-value scan from round 225.

### 4.2 Priority classes for this surface

Ordered by Hookdeck's prioritized-findings list mapped onto the
checklist taxonomy; every class still ends in a coverage-ledger
terminal state (confirmed / killed / not-assessed with reason).

1. **`idor-access-control` — cross-organization isolation (top
   priority).** Every object id the API/dashboard exposes
   (sources, destinations, connections, transformations, events,
   requests/attempts, API keys, organization settings, Outpost
   tenants/destinations) read/updated/deleted/replayed with the
   other organization's session and API key. Event payload
   access and event replay/modify/delete/deliver across orgs are
   the named P1/P2 shapes. Evidence: A-session request for B's
   object + response, controls = A's own object with A's session
   and B's object with B's session (round-225 differential rule).
   Bar: A reads or mutates B's object. Stop at one object per
   root cause; never enumerate ids beyond our own two orgs.
2. **`ssrf` — destination/transformation network boundary.**
   Webhook destinations and transformations are the product's
   server-side request surface, and "access beyond the intended
   boundaries of transformations or server-side network requests"
   is a named priority. Checks: destination URL validation
   (scheme, redirects to a second own endpoint, URL parsing
   edges) against our controlled endpoint only; transformation
   code reaching network/filesystem beyond its sandbox, proven
   only by a fetch to our endpoint or a marker in our own event.
   Bar: server fetches our endpoint in a way the boundary should
   prevent, or transformation escapes its intended surface.
   Internal-address/metadata probing is **not** in this plan:
   policy does not explicitly allow it, and the checklist bars
   it as a first proof; if a boundary break is proven against
   our endpoint, impact is argued from that, and any further
   step needs the user's explicit word first.
3. **`auth-session` — account access and privilege.**
   Session rotation at login/privilege change, logout
   invalidation, password-reset token single-use/expiry/binding,
   cookie flags, API-key scope enforcement (a key for org A
   against org B is class 1; a read-scoped key mutating is this
   class), member-role boundaries if Account C exists. Bar:
   pre-login/logged-out session or reset token still
   authenticates as our own test account, or a lower privilege
   performs a higher-privilege action in our own org.
4. **`business-logic-funds` — plan/limit logic (no real money).**
   Event/throughput limits, retention, retry counts, billing
   plan boundaries between our two orgs: negative/zero values,
   quantity tampering in API bodies, limit counters not
   decrementing. Only where a security boundary (another org's
   quota, paid-tier capability without entitlement) is crossed;
   own-account-only effects of intended functionality are
   ineligible per policy and get killed at the finding gate.
5. **`xss` — stored/reflected in dashboard and console.**
   Stored fields rendered cross-view (source/destination names,
   transformation names, event payload rendering in console),
   reflected parameters. Bar: script executes in a context
   another org member would load — proven in our own accounts
   (payload stored by A rendering in A's other view is
   self-XSS-shaped and likely ineligible; the reportable shape
   is stored content crossing to a different user/org context,
   demonstrated with our own B/C account as the victim context).
6. **`info-disclosure`.** Verbose errors/stack traces from API
   and console, predictable ids leaking other objects' existence
   (status-code differential between our B object id and a
   random id, from A's session — existence oracle only, no data
   read), exposed config in responses beyond what the UI shows
   our own account. Bar: sensitive information per policy, one
   minimal sample, redacted. Missing headers/version disclosure
   are explicitly ineligible — recorded, not reported.
7. **`rate-limit-abuse`.** Login, password-reset, API-key
   creation, event ingestion with source URLs: small counted
   burst on our own account, timestamps captured, stop as soon
   as absence of throttling is proven. Credential guessing is
   prohibited by policy — this class is throttling-absence on
   our own account only, and only reportable if the impact
   argument clears the finding gate (policy does not name it;
   expect P4/no-cash at best, so it is last priority).
8. **`injection`, `file-upload-path`, `race-condition` —
   opportunistic, surface permitting.** Injection: search/filter
   parameters over our seeded events, boolean differential only,
   no extraction. Upload: only if a feature accepts files
   (transformation/import), harmless marker content, never a
   working shell. Race: single-use actions (invite accept,
   key rotation, event replay) with exactly two parallel
   requests plus sequential control. Each is attempted only
   where session-1 mapping shows the surface exists; otherwise
   ledgered not-assessed with that reason.

### 4.3 Evidence and controls (every class)

- Proof request + control request pairs, verbatim, redacted with
  `redactEvidence`, then scanned for every secret value seen in
  the session (round-225 lesson), then eyeballed.
- Account/org roles labeled (A/B/C, all ours), timestamps WIB +
  UTC, approximate testing time and test account/org identifiers
  recorded for the report (policy asks for them; identifiers of
  our own test orgs only, credentials as placeholders).
- Coverage ledger over planned units (classes × assets:
  dashboard, api, console, outpost) with the expected set passed
  to `validateCoverageLedger`; omission and padding both fail.
- Finding gate (`validateFindingGate`, seven questions) per
  candidate before any draft; sibling/variant pass after a
  confirmed finding (same root cause in neighbouring
  endpoints/objects, variants as separate verdicts).
- Duplicate check recorded with dates (policy page, changelog /
  known-issue pages if public) before drafting.

## 5. First session sequence (once §3 is done and user says go)

1. Re-read policy page live; confirm no active/new blackout,
   scope and rewards unchanged; record check time. Kill switch
   `active: false` confirmed.
2. Confirm enrollment toggle on for both accounts (screenshot /
   settings state noted, no credentials captured).
3. Seed orgs A and B (source, destination to our endpoint,
   connection, transformation, marker events); verify normal
   delivery end-to-end as the baseline control.
4. Map object ids and API surface from our own traffic only
   (dashboard/API calls our accounts make); write the planned
   coverage units into the ledger.
5. Class 1 (cross-org IDOR) sweep over mapped objects, read
   first, then mutate/replay on our own objects only.
6. Class 2 (destination/transformation boundary) against our
   controlled endpoint.
7. Class 3 (auth-session) checks.
8. Remaining classes in priority order as time/bounds allow;
   ledger every unit to a terminal state.
9. Session report: per-unit verdicts, evidence pins, anything
   killed by evidence, not-checked list. No submit in the same
   step — a confirmed finding gets a draft + finding-gate record
   for the user's submit decision.

## 6. Budgets, stop conditions, and what is not done

- **Rate/volume**: manual pace; single-digit requests per check,
  proof+control pairs; no scanner, crawler, directory
  brute-forcing, or fuzzing; counted bursts only for the
  rate-limit class and stopped at proof. Any sign of service
  impact stops the session (policy: stop if activity affects
  availability).
- **Stop conditions** (immediate, session or test): unexpected
  access to another person's data or credentials (stop, notify
  Hookdeck per policy, describe without retrieving more);
  production instability; scope ambiguity (target not on the
  list — ask Hookdeck by email before proceeding, per policy);
  a new blackout window published; enrollment found off for an
  account in use.
- **Not done, ever, under this plan**: testing during a
  blackout; testing MCP/CLI early-release, other domains,
  internal/dev systems, third-party or customer destinations;
  DoS/flooding/bulk account creation/credential guessing/
  phishing/social engineering; reading, altering, or deleting
  other users' data; persistent access, malware, pivoting;
  internal-address/cloud-metadata SSRF proof; uploading working
  shells; extracting data through injection; posting anything
  publicly (X included); submitting without the user's explicit
  word; sending evidence to any address other than
  `security@hookdeck.com` or copying other Hookdeck addresses.

## 7. Evidence note template (redacted)

```text
Unit: <class>/<asset>            Verdict: confirmed|killed|not-assessed
Date/time: <YYYY-MM-DD HH:MM WIB / UTC>
Accounts: A=<org A id> B=<org B id> (both ours, enrolled: yes/yes)
Hypothesis: <one line, boundary expected>
Control request:  <method, host, path with our object id, auth role>
Control response: <status, key fields, marker observed>
Proof request:    <same shape, crossed variable named>
Proof response:   <status, key fields, marker observed>
Secrets scan: redactEvidence applied; secret-value scan clean: yes/no
Finding gate: <7 answers or the killing "no">
Impact proven: <bounded by what was demonstrated>
Not checked: <adjacent units left, why>
```

## 8. Report criteria (what earns a draft, then a submit ask)

A candidate becomes a draft only if all hold: finding gate 7/7;
impact inside Hookdeck's prioritized list or otherwise a real
boundary crossing (not own-account intended functionality, not
headers/version/scanner output); working PoC + reproducible demo
with two fresh accounts following written steps verbatim;
severity argued against the published bands (P1 $1,500 /
P2 $1,000 / P3 $500; P4/P5 no cash — a Low-only result is
reported to the user as such before any submit decision);
pre-submit checklist 13/13 (`validateChecklist`), including
blackout-and-enroll and automated-tools items; report follows
policy format (subject line, hostname/endpoint, impact, repro
steps with permissions/setup, redacted evidence, testing time,
test account/org identifiers, synthetic data, placeholders for
credentials, no AI/tool mention per checklist standard — policy
welcomes AI assistance but requires observed-vs-assumed honesty,
which the evidence format already enforces). Submit itself, and
any payment/tax step, remain the user's explicit decisions.

## 9. Open items waiting on the user

1. Blackout end: 15 Dec 2026 22:00 WIB — no testing before.
2. Test accounts + enrollment toggles (§3), kept separate from
   any real-work account.
3. Session access method and hunting-round word with bounds.
4. Later, separately: submit word per confirmed finding;
   payment/tax details if a bounty is approved.

Until then this plan sits ready; the next round on this track is
the first hunting session itself, opened only by the user's word
after the blackout.
