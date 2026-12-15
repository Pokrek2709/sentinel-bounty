# Hookdeck first hunting session (round 245) — 15 Dec 2026

First live Web2 hunting session under the round-228 plan,
opened after the user enrolled two test accounts, the
blackout ended 15 Dec 2026 22:00 WIB, and API keys for both
test organizations were provided through the secure vault
(never printed; helper uses the credential surrogate).
Verdict: **hunting ran; no confirmed finding; nothing
submitted.** Cross-organization isolation held on every
object type tested.

## Gates

- Policy re-checked live 15 Dec 2026 ~22:50 WIB
  (page crawl 15:50 UTC): last blackout window
  Dec 8 15:00 – Dec 15 15:00 UTC, **no new blackout**;
  scope, enrollment, rewards (P1 $1,500 / P2 $1,000 /
  P3 $500), submit address, and AI/automated welcome
  unchanged from round 244.
- Both keys verified live with read-only list calls.
  First attempt returned Cloudflare 403 error 1010
  (Python user-agent signature), not a key rejection;
  with a descriptive research user-agent both returned
  200. The two keys belong to **different organizations**
  (distinct `team_id` values on seeded resources).
- Enrollment state itself was not independently readable
  via API; it rests on the user's confirmation plus
  restored API access after blackout end.

## Seeding (own resources only)

Each organization seeded with source, HTTP destination
(pointing at a user-controlled workers.dev endpoint),
connection, and transformation, all named `sentinel-*-a/b`.
One synthetic marker event per organization delivered
(destination answered 404 on the marker path; event and
request records created as baseline controls).

## Class 1 — cross-organization IDOR: killed

Read sweep, both directions (A key → B objects, B key →
A objects), six object types: sources, destinations,
connections, transformations, events, requests.
**All 12 crossed reads returned 404 NOT_FOUND**;
own-organization controls returned 200. Existence is not
leaked (404, not 403).

Mutate/replay: A-key PUT rename on B's source and B's
connection → 404; A-key POST retry of B's event → 404;
B's source verified unchanged afterwards (200, original
name). List filter: A-key `GET /events?source_id=<B>`
→ 200 with count 0 (no cross-org rows).

## Class 2 — destination/transformation boundary: killed

- Destination URL validation: `ftp://` and `javascript:`
  URLs rejected 422 ("config.url must be a valid uri").
  A URL with embedded credentials was accepted in the
  own organization (deleted after the check) — intended
  destination configuration, own-account only, not a
  boundary crossing; killed at the finding gate.
- Transformation sandbox: probe transformation attached
  to the own connection and executed via a marker event.
  Delivered body showed `fetch` undefined
  (ReferenceError on use) and an empty `process.env`,
  matching the documented no-IO runtime. No network
  egress from the transformation was demonstrated.
  Probe code restored to identity and rule removed after.

## Class 3 — auth-session (API surface): killed

No key → 401; invalid bearer key → 401. Session-cookie
checks (rotation, logout, reset tokens) need dashboard
sign-in, which this session did not have; ledgered
not-assessed with that reason.

## Class 4 — business logic: killed (one probe)

Negative destination `rate_limit` rejected 422
("must be greater than or equal to 0"). Plan/limit and
quota boundaries not otherwise assessed this session.

## Not assessed

Dashboard/console/Outpost surfaces (no sign-in session,
no Outpost deployment), XSS stored/reflected (dashboard
rendering), rate-limit absence, injection, file-upload,
race — session 1 covered the API isolation core the plan
prioritized; remaining classes need the dashboard session
or a second session.

## Evidence discipline

Manual pace, proof+control pairs, own synthetic data
only, no scanner/fuzzing, no other user's data touched,
no stop condition triggered. Egress through the platform
proxy was intermittently slow (several requests timed out
client-side and were retried once); no availability
impact observed on Hookdeck's side.

## Next options

1. Second session with dashboard sign-in: auth-session
   proper, stored-XSS rendering, console/Test URLs,
   Outpost tenant isolation.
2. Deeper API pass: connection rules referencing the
   other org's transformation/destination ids at create
   time, event bulk operations, API-key management
   endpoints.
3. Park Hookdeck and move to Ticko (testnet) per queue.
