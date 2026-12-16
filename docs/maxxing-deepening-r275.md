# MAXXING deepening — round 275 (16 Dec 2026)

User word "Gas" 23:22 WIB after r274 empty. Own-account, manual
pace, no heavy scanning/funds/trades/gas. No email/submit.
Remainder from r273/r274: extension runtime, deployed build vs
source, social sign-in backend, wallet/consent from localhost
app A, identity-token aud sibling, session-key caps,
shown==signed, locked wallet refuses signing.

## Done locally / publicly this round

Source re-pinned: github.com/maxxingdotad/maxxing-wallet main
1697d1e (wallet window 1.4.3), unchanged from r273.

Extension runtime (source review, apps/extension v1.2.0, MV3):
manifest permissions storage/alarms/sidePanel/clipboardWrite/
offscreen only, clipboardRead optional; content scripts https +
localhost, top frame only. Content script checks event.source,
event.origin, channel, direction, method allowlist; answers
checked sender.id and origin, dropped if tab moved on.
Background never holds a key: sender origin/tab/frame-0/method/
id-length/params-size (256 KiB) gates, phishing blocklist and
lookalike warning, one request per tab serialized, decline/window
rate limits, connect only returns addresses for the granted
account, signing only for the connected account, callsStatus
origin-bound, session storage TRUSTED_CONTEXTS. Lock: data key
in chrome.storage.session memory only, auto-lock from last user
activity (site windows do not count), lock on browser startup,
lockNow forgets sessions + account and notifies tabs. No
candidate from this review; runtime behaviour in a real browser
profile not executed here.

Deployed build vs source (public reads, wallet.maxxing.ad):
200, HSTS preload, CSP default-src 'self', script-src 'self',
connect-src self + api.maxxing.ad, object-src/base-uri/form-action
'none', frame-ancestors only maxxing.ad/www, report-only CSP with
trusted-types 'none', CORP same-site, referrer no-referrer,
nosniff, permissions-policy all denied. HTML shell 599 bytes,
assets index-BE8iAohH.js / registry-CwwrnLz8.js /
sign-in-y6FtmrTe.js, no sourcemap (404). Sign-in bundle contains
600000 PBKDF2 iterations matching packages/core vault.ts
PIN/BACKUP_ITERATIONS 600_000 at the pin. This is consistency
evidence only, not a reproducible-build proof: no published
build hash/signature was found to verify byte identity, so
deployed==source stays unverified in the strong sense. No
candidate.

Social sign-in (source + manual API checks): wallet window
social.ts uses PKCE-like verifier/challenge (32-byte verifier,
SHA-256 challenge) + nonce for provider popup, BroadcastChannel
ticket accepted only on matching nonce, redeem requires the
verifier; email code and browser-wallet flows bind the same
challenge; session message binds app name/id, both wallet
addresses, nonce, issued-at, account and grant hash, signed by
both keys. SDK verifyIdentityToken enforces EdDSA-only, JWKS
Ed25519 keys, iss, aud == appId, exp; JWKS cache refresh rate
limited. Live manual checks (own apps): login-methods for
sentinel-r274-a and -b both 200 methods [] (no social provider
enabled on either test app); JWKS 200 two EdDSA keys as before;
POST login/redeem with an invalid ticket for app A and app B
without wallet Origin both 403 WALLET_ORIGIN_REQUIRED; same
invalid redeem for app A with wallet Origin 400 VALIDATION_ERROR
(verifier too short). No ticket was issued or redeemed, no email
code requested. Backend social sign-in beyond these boundaries
not assessed: no provider enabled on the test apps.

## Blocked on live browser / user wallet (exact specification)

Wallet/consent surfaces need the user's own MAXXING wallet in
the live browser; a generic subagent cannot operate it. Parent
browser specification:

1. Serve a localhost:3000 page using app A
   (app_3f1d9235b033a5ea0ea5) with @maxxing/wallet-sdk; user
   creates/unlocks their own MAXXING wallet themselves (password/
   passkey never in chat). No funds, no trades, no gas prepay.
2. Connect + signIn: capture identity token for app A; verify
   server-side with verifyIdentityToken appId=A (must pass) and
   appId=B app_64066c15c495a847a6b8 (must fail WRONG_DOMAIN).
   Tampered payload/exp must fail BAD_SIGNATURE/EXPIRED.
3. Consent shown==signed: request evm.signMessage and a
   signTypedData from app A; screenshot/record shown text vs
   signed payload byte-for-byte; switch wallet account mid-
   consent if UI allows and confirm recheck/abort.
4. Session-key caps: grant the smallest session permission the
   UI offers; confirm 7-day expiry cap, per-tx and total caps,
   allowance/transfer selectors never covered, origin binding
   (same key from app B origin must fail). No real transaction
   broadcast; signing-only checks, amounts zero/test where the
   UI permits, otherwise stop before broadcast.
5. Locked wallet: lock the wallet, repeat signMessage from
   app A; must refuse/prompt unlock, never sign silently.
   Repeat connect while locked: no addresses beyond the
   documented granted-account behaviour.
6. Extension runtime (optional, same session): install the
   store extension in the browser profile only if the user
   agrees; connect localhost app A, signMessage approval
   window shows registrable domain, decline 3x triggers the
   minute wait, locked extension refuses signing.
7. Stop conditions: any other person's data, KYC/deposit/funds
   demand, broadcast requirement, rate-limit warning. End
   state: disconnect app A/B, lock wallet, no webhook/secret
   left behind.
8. Candidate only if confirmed exploitation + control passes
   the pre-draft gate; draft local, reply-to
   muhammadfaizalazmi@gmail.com, never send without separate
   user word.

Verdict r275 (local/public part): honestly empty, no candidate,
draft, or email. Wallet/consent, identity-token aud sibling in
a real session, session-key caps, shown==signed, locked-wallet
refusal, and extension runtime execution remain pending the
browser specification above. Recall 43/43, FP 12 unchanged.
