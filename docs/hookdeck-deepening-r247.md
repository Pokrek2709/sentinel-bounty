# Hookdeck deepening (round 247) — 16 Dec 2026

Third live Web2 hunting session under the round-228
plan, covering the remainder surfaces left not-assessed
in rounds 245–246. Dashboard part ran 16 Dec 2026
~09:47–09:56 WIB in the live browser; API part ran
~10:13–10:23 WIB after the user approved the credential
sharing card (first attempt earlier that morning timed
out at the approval card and sent no request). Manual
pace, no scanner, no fuzzing, own two test
organizations only (A `tm_BTdQNlHX6jxU`,
B `tm_VaOn2dYu5a7F`), enroll toggle ON since round 246,
no new blackout window.
Verdict: **deepening ran; no confirmed finding;
nothing submitted, no email sent.**

## Dashboard remainder

1. **Outpost destination marker — killed.** Tenant
   `sentinel-r247-tenant` with metadata
   `<b>SENTINEL_R247_TENANT</b>` and a webhook
   destination to `https://example.com/...` with header
   `x-sentinel-r247: <b>SENTINEL_R247_DEST</b>` (no real
   credentials). Markers rendered literal escaped in
   tenant list/detail; destination detail showed the
   header JSON-escaped (`\u003c`/`\u003e`), edit form
   showed the literal input value. No HTML rendering.
   Destination and tenant deleted, list verified empty.
2. **Transformation execution — assessed, no finding.**
   `sentinel-tr-a` editor opened; stored code is the
   identity handler. "Run transformation" with the
   existing sentinel input returned the same body, no
   console output; Variables panel empty (page states
   variables are AES-encrypted at rest). Nothing saved.
3. **Event/request bodies — assessed, no finding.**
   Existing sentinel event/request bodies render as
   plain JSON text in list and detail. Creating a new
   HTML-marker event through the UI was not available
   on the surfaces checked (no send-test-event on the
   source page, replay has no body edit), so rendering
   of a body that truly contains HTML was not directly
   assessed; escape evidence comes from item 1.
4. **Dashboard cross-org IDOR — killed.** Pokrek
   destination detail URL opened under Testing context
   redirected to Events with no data shown; Testing
   transformation URL under Pokrek context redirected
   to Tenants; Testing event id under Pokrek context
   showed an empty list and a detail panel spinner
   that never resolved, with no event body/data shown
   (UX behavior, not a security finding). Only the two
   own test organizations' sentinel ids were used.
5. **User Portal — not assessed.** Settings show
   "Enable user portal" off/disabled; the portal was
   not activated, so the public portal surface itself
   remains not assessed.
6. **Logout/revoke — not assessed.** Sign out exists;
   actual logout deliberately skipped so the account
   could not be locked out if Google SSO re-sign-in
   stalled.

## API remainder

Inventory controls first: both keys live, each org
lists exactly its own sentinel source/destination/
connection/transformation (200), events/requests own
team only.

1. **Create-time cross-org references — killed.**
   `POST /connections` with A key referencing B source
   (A destination), A source + B destination, and
   B source + B destination: all 404 Not Found.
   Reverse direction (B key, A source): 404. A
   connection with a rule referencing B's
   transformation: 422 "Transformation not found".
   No connection was created.
2. **Bulk event operations — killed.** Correct route
   per docs is `POST /bulk/events/retry` with a query
   object. A key with query `{"source_id": <B source>}`:
   422 "The query filter for the batch operations does
   not include any events" — the other org's events
   are not matched. Single-event retry of B's event
   with A key: 404 NOT_FOUND. `GET /bulk/events/retry`
   with A key: 200, count 0 (own operations only).
   Guessed legacy routes (`/events/bulk/retry`,
   `/events/bulk`, `/events/retry`) all 404.
3. **API-key endpoints — no surface found.**
   `GET /api-keys`, `/auth/api-keys`, `/keys`: 404.
   `GET /projects` and `/teams`: 200, own project only
   (`tm_BTdQNlHX6jxU`, organization
   `org_lzDn2wmaqfMf`). `GET /organizations`: 401.
   Key management appears dashboard-only; the key in
   use was never touched.
4. **Injection / filter abuse — killed.**
   `events?source_id=' OR '1'='1` and B-source-id plus
   injection suffix: 200 count 0. `sources?search=`
   injection string: 200, own count only.
   `limit=-1`, `limit=100000`,
   `order_by=created_at; DROP TABLE events`, and an
   injected `status` value: all 422
   UNPROCESSABLE_ENTITY.
5. **Upload — no surface found.** `POST`/`GET
   /uploads` and `POST /events/import`: 404.
6. **Race — killed.** Four parallel creates of source
   `sentinel-r247-race` in org A: one 200, three 409
   "Resource already exists". The created source was
   deleted (200) after.
7. **Rate-limit absence — not proven absent, not
   tested to the limit.** 20 light reads all 200 with
   no 429 at manual pace (approval-card latency kept
   the pace near 5 s/request). Documented API limit
   is 240 requests/minute per API key; reaching it
   would need traffic volume outside this session's
   bounds, so absence was not assessed beyond manual
   pace.

No stop condition triggered; no other user's data
touched; resources created this round (dashboard
tenant/destination, race source) deleted and verified.

## Not assessed / remainder

- User Portal public surface (disabled, not activated).
- Actual logout/revoke behavior.
- Rendering of an event body that truly contains HTML
  (no UI path to create one; API publish not used).
- Rate limit at the documented 240/minute ceiling.
- MFA activation (account configuration).

Hookdeck has now had three sessions (API, dashboard,
deepening) with no confirmed finding. Recommendation:
park Hookdeck and move to the next queue target
(Ticko testnet) unless the user reopens it.
