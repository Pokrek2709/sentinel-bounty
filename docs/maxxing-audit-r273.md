# MAXXING audit — round 273 (16 Dec 2026)

User word "Gas" 22:57 WIB. No email/submit/account. Program verified
live at developers.maxxing.ad/security: Critical 5,000-25,000 USDC,
High 1,000-5,000, Medium 250-1,000, Low 50-250; scope wallet window,
SDK @maxxing/wallet-sdk + wallet core public repo, api.maxxing.ad
(Data API/stream/webhooks), web app + developer portal; submit
support@maxxing.ad subject "Security", English, no account needed to
report; KYC/deposit/fee not stated. Safe harbour explicit
good-faith; testing rules: own wallets/accounts/apps only, small
amounts, no DoS/heavy automated scanning, automated-scanner reports
without demonstrated impact out of scope. Therefore API/web
production = public read-only recon only this round; active hunting
needs own account/app + user risk decision.

Source pin: github.com/maxxingdotad/maxxing-wallet main
1697d1e20625094d2b863ed53efb16b12e177870 (14 Dec 2026, wallet
window 1.4.3), 203 TS/TSX files / 28,119 lines (packages+apps).
Threat model + SELF-CUSTODY read in full. Manual review: frame
message handler (parent-source + registered-origin + app-id match),
consent (locked check, shown==signed, wallet-switch recheck),
permissions/session-keys (7-day cap, per-tx+total coin/token caps,
allowance/transfer selectors never covered, origin-bound, spend
recorded at signing), trade-autosign policy parse fail-closed,
vault (PBKDF2-SHA256 600k, AES-256-GCM, AAD-bound wraps, random
salt/IV), SDK transport (origin+source checked postMessage),
server sign-in (nonce required, domain/expiry/signature), identity
token (EdDSA-only, JWKS, aud/iss/exp), webhooks (HMAC-SHA256
constant-time, timestamp tolerance). Grep sweep: innerHTML only
static icons/markup, no eval/Function/document.write, Math.random
only provider uuid/inpage id.

Candidate examined and killed by duplicate/known-limit check:
home app askFor always true (maxxing.ad signs any request with no
wallet screen) contradicts threat-model summary "everything else
asks", but SELF-CUSTODY states it explicitly as trust point 2
(embedded wallet, site shows own confirmations, keys never
readable, lock stops signing) — known stated limit, out of scope.

Verdict: honestly empty on public source; no candidate, draft, or
email. Not assessed: API/web production active surface, extension
runtime, deployed build vs source, social sign-in backend.
