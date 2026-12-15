# Capability report r244 — Hookdeck opening attempt, blocked at credential gate (2026-12-15)

On the user word 15 Dec 2026 20:53 WIB ("Sudah enroll dua
akun, buka Hookdeck setelah 22:00"), scheduled 22:05 WIB.
Plan: `docs/hookdeck-hunting-plan-r228.md`. Verdict:
**hunting did NOT run** — policy gate passed, credential
gate blocked. No test request was sent to any Hookdeck
target, no account was created, nothing was submitted.

## Gate 1 — plan read

`SKILL.md` (current) and `docs/hookdeck-hunting-plan-r228.md`
read in full before any request. Priorities and stop
conditions as written there (cross-org IDOR first, then
destination/transformation boundary, auth-session,
business-logic; no scanner/fuzzing; stop on other users'
data, production impact, or a new blackout).

## Gate 2 — policy re-check live: PASS

Source `https://hookdeck.com/bug-bounty`, page crawl stamp
2026-12-15 15:06 UTC (22:06 WIB), read this session:

- Blackout table unchanged: last window December 8, 2026,
  15:00 to December 15, 2026, 15:00 UTC — ended 22:00 WIB
  tonight. **No new blackout window published.**
- Scope unchanged: `dashboard.hookdeck.com`,
  `api.hookdeck.com`, `console.hookdeck.com`,
  `outpost.hookdeck.com`, `api.outpost.hookdeck.com`,
  Hookdeck-issued Outpost deployment URLs and Event
  Gateway source URLs (own test orgs only); MCP/CLI
  early-release still out of scope.
- Enrollment still mandatory per testing account
  ("Enroll in the bug bounty program" in Account Settings).
- Rewards unchanged: P1 Critical $1,500, P2 High $1,000,
  P3 Medium $500, P4/P5 reviewed, no cash.
- Submit still `security@hookdeck.com`, subject
  `Security report: [short description]`, never copy other
  Hookdeck addresses. AI/automated assistance still
  explicitly welcome with manual verification.

No material rule change. Hunting would have been
authorized from 22:00 WIB on enrolled test accounts.

## Gate 3 — account access: BLOCKED

- The user confirmed both test accounts are enrolled, but
  no credential path is available to the agent: no API
  keys on file, no `~/.hookdeck`, nothing in memory beyond
  the enrollment confirmation itself.
- Browser check 22:07 WIB: opening
  `https://dashboard.hookdeck.com` redirected to
  `/signin?redirect=%2F` — **not signed in**. Sign-in
  methods offered: GitHub, Google, SSO, email+password.
  No login was attempted, no credentials guessed, no
  account created (per plan §3 and the round instructions).

Per the round's gate rule, the session stops at
preparation. Cross-org IDOR (class 1) inherently needs
two organizations' sessions/keys; one signed-in browser
profile alone would not suffice either.

## What is needed from the user (exact)

One of these, then the round reopens immediately under
the same r228 plan (policy re-checked again at start):

1. **API keys for both test organizations** (preferred:
   enables the A/B differential requests directly), handed
   over through a secure path — not pasted into files or
   reports; evidence will use placeholders per policy. Or:
2. **Sign in both test accounts in the Muse browser**
   (one profile holds one session, so this means sign in
   account A, let the agent seed/map org A, then sign in
   account B — workable but slower, and session cookies
   still need handling for crossed requests).

Also confirm each account's enrollment toggle stayed on
after the blackout (access should have been restored
automatically at 22:00 WIB).

## Not done / not checked

- Zero hunting classes executed; coverage ledger empty by
  design (blocked before seeding, plan §5 step 3).
- Enrollment state of the two accounts not independently
  verified (no access to verify with).
- `bugbounty-list.md`: Hookdeck stays under "Belum
  dikerjakan" — no ✓, hunting did not run. Entry updated
  with tonight's gate result only.
- No email to Hookdeck, no X post, no transaction.

## Next options

1. User provides API keys (option 1 above) → first
   hunting session same night/next session: seed orgs
   A/B with marker events, class 1 cross-org IDOR sweep.
2. User signs in via browser (option 2) → same session,
   slower crossed-request handling.
3. Park Hookdeck and pick another track; policy gate
   result (no new blackout as of 22:06 WIB 15 Dec) ages
   quickly — re-check before any later start regardless.
