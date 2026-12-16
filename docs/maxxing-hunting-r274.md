# MAXXING active hunting — round 274 (16 Dec 2026)

User word "Gas" 23:02 WIB after r273: explicit risk decision for
API/web production hunting. Rules re-verified live at
developers.maxxing.ad/security: safe harbour good-faith, own
wallets/accounts/apps only, small amounts, no DoS/heavy automated
scanning, scanner reports without impact out of scope. Manual pace.

## What was tested without an account (5 requests total)

- `GET /v1/public/openapi.json` 200: Data API v1.2.0, 42 paths.
  Every call names an app: server secret bearer, or web page
  `x-maxxing-app` accepted only from a website the app serves.
  New apps start in test mode (localhost origins or secret),
  webhooks work in test mode, live requires verified https site.
- `GET /v1/wallet-apps/.well-known/jwks.json` 200: two Ed25519
  EdDSA keys, as documented for identity-token verification.
- `GET /v1/public/tokens?limit=1` no key: 401 `API_KEY_REQUIRED`.
- Same with fake app id + localhost Origin: 401 `API_KEY_INVALID`.
- `GET /v1/wallet-apps/<nonexistent>/usage?days=1` no secret:
  404 `APP_NOT_FOUND` (existence answer only, no data).

Unauthenticated boundary holds on these checks. No candidate.

## Blocker: own account/app creation needs a user sign-in step

Developer portal app registration (documented in the SDK README,
npm @maxxing/wallet-sdk 1.3.0): sign in at developers.maxxing.ad
with Google or a MAXXING wallet, create an app, list websites
(localhost allowed in test mode), receive app id; server secret
and webhook endpoints are created on the app's Keys/Webhooks
tabs. There is no email/password or API-only registration path
documented. Creating the account/app therefore needs the user to
sign in in the live browser (Google account or MAXXING wallet
creation + password/passkey vault). No KYC/deposit/real funds are
needed for test mode; gas sponsorship prepay and live-mode site
verification are not needed and must not be done.

## Exact browser specification for the parent

1. Open developers.maxxing.ad, sign in with the user's Google
   account (user completes Google sign-in / any code themselves;
   never ask for password in chat). Alternative: MAXXING wallet
   sign-in, which creates a wallet behind a user-set password.
2. Create two test-mode apps owned by the user, e.g.
   `sentinel-r274-a` and `sentinel-r274-b`, each listing only
   `http://localhost:3000` as website. Do not verify a live
   site, do not prepay gas, do not set an earnings wallet.
3. Record app ids (public). Create a server secret for each app
   only if the dashboard offers it in test mode; secrets go to
   Secure Vault / private file mode 600, never chat or repo.
4. With app A secret (manual pace, small counts): tokens list,
   usage, webhook endpoint create/list/delete against a
   user-owned https receiver; verify webhook.test signature with
   the SDK server helper; tampered body/timestamp must fail.
5. Sibling IDOR: app B secret against app A usage/webhook ids,
   and app A id from a non-listed Origin; expect 401/403/404,
   never data. Crossed app-id/secret pair must fail.
6. Wallet/consent: from a localhost page using app A, connect
   the user's own MAXXING wallet, signIn identity token verify
   server-side (aud=app A; token for app B must fail), session-key
   permission scope caps, consent shown==signed, locked wallet
   refuses signing. No real funds, no trades.
7. Stop conditions: any other person's data, KYC/deposit/funds
   demand, or rate-limit warning. End state: delete webhook
   endpoints, revoke/rotate secrets if dashboard allows, apps
   left in test mode, positions none.
8. Candidate only if confirmed exploitation + control passes
   pre-draft gate; draft local, reply-to
   muhammadfaizalazmi@gmail.com, never send without separate
   user word.

Interim verdict before sign-in: unauthenticated API boundary
clean on tested checks; own-account surface pending the user
sign-in step above.

## Completion — own-account browser session (16 Dec 2026, 23:11 WIB)

The user signed in with Google themselves in the live browser.
Two test-mode apps owned by the user were created, each listing
only `http://localhost:3000` as website:

- `sentinel-r274-a` — `app_3f1d9235b033a5ea0ea5`
- `sentinel-r274-b` — `app_64066c15c495a847a6b8`

No server secret was created or displayed. Manual own-account
checks, no funds/trades/gas/heavy scanning:

- Tokens for app A: 2 requests, both 502 `UPSTREAM_UNAVAILABLE`.
- Chains for app A: 200.
- Webhook for app A: created and listed (1 endpoint).
- Sibling check from app B: webhook list 0; DELETE of app A's
  webhook resource from app B returned 404.
- Unregistered Origin: rejected with `ORIGIN_NOT_ALLOWED`.
- Usage for app A: 7 calls, 2 errors.
- Cleanup: webhook deleted (200); final webhook list 0.

Verdict r274 (final): sibling isolation and Origin allowlist
held on these checks. The tokens endpoint failing upstream
(502 `UPSTREAM_UNAVAILABLE`, twice) is an availability
candidate at low/info only, not a confirmed security finding.
No email or submit.
