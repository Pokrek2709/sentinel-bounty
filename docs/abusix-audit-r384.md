# Abusix audit (round 384, 21 Dec 2026)

Operator word 17:30 WIB: "Audit Abusix". Official policy re-verified
before any request (https://abusix.com/security/disclosure/, read
21 Dec 2026): in scope app.abusix.com portal + its APIs, Abusix
Mail/Intel/Ops, public APIs, sign-in/account management; third
parties (WorkOS login.abusix.com, Chargebee, HubSpot, Intercom,
Customer.io) out. Manual testing only — automated scanners, fuzzers
and mass crawling prohibited; under 5 requests/second; every request
carries `X-Abusix-Research: <reporting email>`; test accounts use an
email containing `+abusixtest`; only own accounts/data; do not send
abuse reports/spam-trap/data-channel events that could reach real
networks (one test and stop if a finding involves that flow). Safe
harbor explicit for good-faith policy-following research. Rewards
discretionary, not guaranteed: Critical $500–1,000, High $250–500,
Medium $100–250, Low $0–50, PayPal, first valid report only, working
PoC + real impact required, one vulnerability per email in English.
No fee/deposit/enroll stated; free own accounts for testing.

## Method this round

No operator Abusix account exists in the workspace, and creating one
in the operator's name is the operator's step. Manual, limited,
unauthenticated requests only, each with the required
`X-Abusix-Research` header, ~1 request/second, no scanner/crawler:

1. `GET https://app.abusix.com/` → 307 to WorkOS authorize
   (provider=authkit, redirect_uri app.abusix.com/auth/callback).
2. `GET https://app.abusix.com/abuse-report` → 307 to
   `/next-api/auth/workos/login?returnPathname=%2Fabuse-report`
   (the public abuse-report form now sits behind sign-in).
3. `GET https://app.abusix.com/data-channels` → 307 to login with
   returnPathname preserved.
4. Open-redirect check on the login route: `returnPathname` set to
   `https://example.com/` and to `//example.com/` — both sanitized
   to `/` in the WorkOS state; no open redirect.
5. `POST https://datachannels.abusix.com/data/xarf` with empty JSON
   and no API key → 403 `{"error":"permission denied"}`; no
   unauthenticated XARF ingestion. No abuse report was sent.

Security headers on the portal redirect (observation only, headers
alone are out of scope without a demonstrated attack): CSP,
X-Frame-Options DENY, HSTS preload, nosniff, referrer-policy.

## Denominator (8 groups)

1. Unauthenticated portal surface + login return-path — tested,
   negative (redirect to WorkOS; returnPathname sanitized).
2. Public XARF/data-channel API without key — tested, negative
   (403 permission denied).
3. Authenticated portal: tenant/org boundaries, roles — unreachable,
   needs operator test accounts.
4. Data Channels CRUD + API-key scope/lifecycle — unreachable,
   needs account.
5. Mail/Intel/Ops product surfaces — unreachable, needs account
   (and possibly paid tier; stop if capital is required).
6. Abuse-report form + XARF parsing/rendering (stored XSS, parser
   abuse) — unreachable behind sign-in; sending test reports also
   constrained by the one-test rule.
7. Sign-in/account management (WorkOS is third-party out of scope;
   Abusix-side account settings in scope) — unreachable, needs
   account.
8. Private duplicates / known issues — unreachable by design.

0 candidates. Not honestly-empty: the valuable surface is
authenticated and untested. No checkmark, no draft, no email, no
submit.

## Hypotheses after operator accounts exist

Two free accounts with `+abusixtest` emails, manual requests under
5/second with the research header, own data only, control beside
every cross-account attempt, stop at smallest proof:

1. Cross-tenant IDOR sibling-first: data-channel, API-key, tag and
   report IDs replayed across the two accounts.
2. Role boundary: viewer/member attempting admin mutations via API.
3. API-key scope: key for one channel/org used against another;
   revoked-key reuse.
4. Stored XSS via XARF fields / abuse-report content rendered in
   portal (one test event only, per policy).
5. Mass assignment on org/profile update (role, plan, verified).
6. Export/report injection (CSV formula, HTML) via own records.
7. Session/logout invalidation and account-settings CSRF.
8. Intel lookup authorization: paid data reachable on free tier.

## Blocker / next step

Operator creates two free Abusix test accounts
(`<email>+abusixtest…` variants) personally and signs in; hunting
then resumes under the same manual rules. If the valuable Mail/
Intel/Ops surface requires a paid tier, that part is skipped under
the standing no-capital rule.
