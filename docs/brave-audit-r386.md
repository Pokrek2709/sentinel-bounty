# Brave small-repo audit, second set — r386 (2026-12-22)

Operator word 11:18 WIB: "Audit Brave repo lain". Same HackerOne
scope as r385 (non-fork, non-deprecated/archived repos under
github.com/brave and brave-intl; Chromium upstream out; PoC
required; AI reports without human validation risk N/A). Clone +
sweep of public source under standing authorization; code stayed
in the local lab; no live hunting, account, email, or submit. The
three r385 repos (accounts, go-update, bx402) were not repeated.

## Repos chosen

Small, active (pushed within a day), non-browser, valuable
surface; brave-core deliberately avoided:

- `brave/go-sync` @ `76745a6` — Brave Sync server v2 (Go).
  Ed25519 client auth, datastore, cache.
- `brave/brave-talk` @ `9c0363d` — Brave Talk web client
  (TypeScript). Room JWT/refresh-token store, Jitsi handlers,
  subscriptions; Talk is a named in-scope service.
- `brave/store-brave-com` @ `a315638` — Brave merch store
  (TypeScript, SvelteKit + Keystone API). Products, Stripe
  checkout webhook, Printful fulfilment, shipping-data keys.

## Method and results

Detector sweep in-process (same detector set as r385; generated
`*.pb.go` and store seed data excluded): **1,188 invocations, 20
findings, all false positives** — cleartext-URL literals in
comments/config, dynamic-key/spread patterns on server-side or
locally-built objects, a dev-only session secret that throws in
production (`api/auth.ts:22-28`), Printful fetch against a fixed
env base URL, regex `exec` flagged as command execution. Manual
review of the valuable paths, tested-negative except as noted:

- go-sync auth: token format regex-pinned, Ed25519 signature
  verified over the timestamp, ±1 day window, blocked-client list
  (`auth/auth.go:43-88`). No alg confusion surface.
- brave-talk: room JWTs/refresh tokens stored client-side by
  design with expiry pruning (`src/jwt-store.ts`); no server-side
  issuance code in this repo to audit.
- store checkout: Stripe webhook decrypts shipping data with a
  per-order secretbox key fetched server-side
  (`src/routes/webhooks/stripe/+server.ts:71-75`); `/rest` routes
  session-gated (`api/keystone.ts` extendExpressApp); Admin UI
  session-gated.

Below-gate observations (not candidates):

1. Keystone list access is `allowAll` for every list, including
   `User` (email + password field), `ProcessedOrder`, and
   `ShippingDataKey` whose `key` decrypts customer shipping PII
   (`api/schema.ts:23,232,250`). In Keystone 6 list access governs
   GraphQL operations, so this is safe only if the GraphQL API
   (`${API_URL}/api/graphql`, called server-side from a private
   env var, `src/lib/graphql/sdk.js:6`) is not internet-facing.
   Reachability is deployment-conditional and was not tested (no
   live hunting this round), so it fails the r237
   reachable-sequence gate today; it is the first thing to verify
   if live hunting is ever authorized.
2. Non-local database TLS uses `rejectUnauthorized: false`
   (`api/keystone.ts:39`) — internal DB link, deployment-
   conditional, below gate.

Public duplicate check: no disclosed Brave report matching these
repos or observations found; private duplicate status remains
unknowable.

## Denominator

8 groups: 5 tested-negative (go-sync auth source; brave-talk
token-store source; store checkout/webhook source; detector sweep
across all three repos; public duplicate check), 3 unreachable
(live sync/talk/store services incl. GraphQL reachability — no
live hunting this round; brave-core/browser surface — out of
this round's small-repo scope; private duplicate status).
0 candidates above the gate, 2 below-gate observations. Honestly
empty for the three repos audited at source level, with the
allowAll reachability question explicitly open; the Brave program
as a whole is not honestly empty, so no checkmark. No draft,
email, or submit.

Metrics unchanged: recall 154/154, FP 12, suite 4,151,
crossref 8/8, curriculum 8/8.
