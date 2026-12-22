# Brave small-repo audit — r385 (2026-12-22)

Operator word 11:14 WIB: "Audit Brave repo kecil". Scope (HackerOne
policy, re-verified): security/privacy issues in any non-fork,
non-deprecated/archived repo under github.com/brave and
github.com/brave-intl; high-impact web services (search, account,
talk, creators, subscriptions) named; Chromium upstream out unless
fixed in Brave directly; tool output alone is not a report, PoC
required; AI reports without human validation risk N/A. Clone +
sweep of public source under standing authorization; code stayed
in the local lab; no live hunting, account, email, or submit.

## Repos chosen

Small, active (pushed within days), non-browser, valuable surface;
brave-core deliberately avoided:

- `brave/accounts` @ `7aa2bca` — Brave Accounts backend (Go,
  44 files / 10,562 lines incl. tests). Auth, OPAQUE, JWT, TOTP,
  email verification, sessions, server keys.
- `brave/go-update` @ `933fbe9` — component update server (Go,
  28 files / 5,886 lines). Omaha protocol, extension update
  redirects, pinned SHA256 data.
- `brave/bx402` @ `039d65a` — micropayment proxy for Brave Search
  API over x402/MPP (TypeScript, 53 files / 11,445 lines).
  Payment verify/settle, replay claims, facilitator calls.

## Method and results

Detector sweep in-process (go-unsafe, go-race, api-unsafe,
npm-unsafe, hardcoded-credential, insecure-crypto,
insecure-transport, dangerous-call, tainted-xss/ssrf/
open-redirect/path-traversal/sql/prototype-pollution,
ts-async-response-slot-race): **773 invocations, 11 findings, all
false positives** — 8 in bx402 test support fixtures, 1 spread of
a server-side config object (`claims/init.ts:52`), 1 regex exec in
a template renderer (`discovery.ts:384`), 1 placeholder URL base
(`x402.ts:453`). Zero findings in either Go repo.

Manual review of the valuable paths, all tested-negative:

- accounts JWT: signing method pinned per key type (ES256/HS256
  type-asserted on parse, `services/jwt.go:140-146`); keys from
  crypto/rand. Verification codes: crypto/rand, pattern entropy
  ~37.7M, 15-minute expiry, max 5 code attempts, max 4 email
  attempts, daily limit. Constant-time compare where user input
  meets expected secrets (`util/util.go:99,321`).
- go-update redirects: scheme/host/path fixed in code, only the
  raw query is carried (`controller.go:239-245,372-378`) — no
  open redirect. Extension SHA256 values pinned in source data.
- bx402 payment flow: replay claim taken before facilitator
  verify, nonce format pinned (EIP-3009), payload rebuilt from
  authorization + signature only, generic rejection messages,
  fail-closed 502 when the claim store is unreachable.

Below-gate observation (not a candidate): services-key middleware
compares secrets non-constant-time (`slices.Contains`,
`headerSecret != secret`, `middleware/auth.go:115-160`) and
fail-opens when no key is configured outside production (panic in
production). Internal service-to-service surface, deployment-
conditional, timing attack impractical over a network boundary;
fails the r237 reachable-impact gate. Public duplicate check:
disclosed Brave HackerOne reports found are browser/iOS issues,
none matching these repos or this observation; private duplicate
status remains unknowable.

## Denominator

8 groups: 5 tested-negative (accounts auth/session/verification
source; go-update update/redirect source; bx402 payment/replay
source; detector sweep across all three repos; public duplicate
check), 3 unreachable (live account/search/subscription services
— no live hunting this round; brave-core/browser surface —
deliberately out of this round's small-repo scope; private
duplicate status). 0 candidates above the gate, 1 below-gate
observation. Honestly empty for the three repos audited; the Brave
program as a whole is not honestly empty (browser + remaining
repos untested), so no checkmark. No draft, email, or submit.

Metrics unchanged: recall 154/154, FP 12, suite 4,151,
crossref 8/8, curriculum 8/8.
