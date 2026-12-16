# Hookdeck dashboard session (round 246) — 16 Dec 2026

Second live Web2 hunting session under the round-228
plan, covering the dashboard/console/Outpost and
session-cookie surfaces left not-assessed in round 245.
Session ran 16 Dec 2026 ~09:30–09:41 WIB in the live
browser, manual pace, no scanner, no fuzzing.
Verdict: **dashboard session ran; no confirmed
finding; nothing submitted, no email sent.**

## Access and enrollment gate

- Sign-in via Google SSO succeeded on the user's test
  account (account signs in via Gmail, not
  email+password). Organizations visible: **Pokrek**
  (project Outpost Starter) and **Testing** (project
  Event Gateway Starter).
- The "Enroll in the bug bounty program" toggle
  (Settings > Account > Profile) was initially **OFF**,
  contradicting the round-245 premise that enrollment
  rested on user confirmation. Testing stopped before
  any security probe. On the user's explicit
  authorization (16 Dec 2026 09:38 WIB) the toggle was
  activated and verified ON with the confirmation
  "Enrolled in the bug bounty program".
- Billing, API keys, and members were not changed.

## Console surfaces assessed

- **Outpost console:** Tenants, Events, Deliveries,
  Metrics, Operator Events; Settings General,
  Destinations, User Portal (disabled), Publishing.
- **Event Gateway console:** Events, Requests, Issues,
  Connections, Sources, Destinations, Transformations,
  Bookmarks. The `sentinel-*` resources seeded in
  round 245 were visible; event/request bodies rendered
  as plain JSON text. No other user's data and no
  cross-organization data observed.

## Auth-session (dashboard surface)

Keys & Sessions showed one active session (Linux,
"This browser", 16 Dec); "Revoke all" inactive.
Logout was not executed. MFA not active on the test
account — recorded as account configuration, not a
finding.

## Stored XSS probe — killed

Synthetic marker tenant `sentinel-dashboard-20261216`
created with metadata `sentinel-<b>marker20261216</b>`.
The marker rendered as literal escaped text in the
tenant list, the tenant detail, and the Sources
filter — no HTML execution. Tenant deleted after the
check.

## Not assessed

Actual logout/revoke behavior, MFA flows, User Portal
(disabled), Outpost destination with marker,
Transformation execution from the dashboard, new
event/request bodies carrying HTML markers, and
dashboard cross-organization IDOR.

No stop condition triggered; no other user's data
touched; detectors/recall/FP untouched (recall 43/43,
FP 12).
