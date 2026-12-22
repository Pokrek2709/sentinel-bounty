# Brave small-repo audit, fifth set — r390 (2026-12-22)

Operator word 11:31 WIB: "Audit Brave repo lain lagi". Same
HackerOne scope as r385–r389 (non-fork, non-deprecated/archived
repos under github.com/brave and brave-intl; creators service
explicitly in scope; Chromium upstream out; PoC required).
Clone + sweep of public source under standing authorization;
code stayed in the local lab; no live hunting, account, email,
or submit. The twelve r385–r389 repos were not repeated.
Deprecated candidates brave/eyeshade and brave/ledger were
rejected at selection (README redirects to bat-ledger).

## Repos chosen

- `brave/publishers` @ `e0d8ab1` (2026-12-18) — Brave Creators
  platform backend (Rails/Ruby + JS/TS, 814 files / 43,714
  lines swept). Publisher login tokens, OAuth2, channel
  verification, Uphold/Bitflyer/Gemini wallet connections.
- `brave-intl/bat-ledger` @ `ecb93cd` (2025-07-28) — BAT
  back-end servers: ledger, eyeshade, balance (Node/Hapi,
  69 files / 7,766 lines). Settlements, referrals, accounts.
- `brave/swap` @ `e92de1d` (2023-06-08) — open-source swap
  interface (TypeScript/React, 100 files / 10,011 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as r389;
vendor, node_modules, testdata excluded): **26,541
invocations, 258 findings, all false positives** on triage —
publishers 118 (61 in test/spec/fixture files; the rest
http:// strings in static views/migrations, example-token
comments in Uphold/Zendesk code with real secrets from
`Rails.configuration.pub_secrets`, bundled fetch polyfill),
bat-ledger 39 (prototype-pollution keyword matches on plain
object merges in runtime utilities, no user-keyed assignment
into shared prototypes in the flagged paths), swap 101
(91 insecure-transport hits are the MPL license URL
`http://mozilla.org/MPL/2.0/` in file headers).

Manual review of the valuable paths, tested-negative:

- publishers token compares are constant-time throughout:
  API base controller, OAuth2 controllers, channel-transfer
  contest token, Bitflyer PKCE session binding, and publisher
  token authenticator all use
  `ActiveSupport::SecurityUtils.secure_compare`; the
  email-change flow compares a SHA256 digest of the login
  token, never the token itself (`app/models/publisher.rb:500`).
  No `redirect_to` to a raw request parameter in the reviewed
  controllers; `html_safe` uses are static i18n/admin strings.
- bat-ledger simple-token auth compares with
  `crypto.timingSafeEqual` behind a length-mismatch accumulator
  (`bat-utils/lib/extras-hapi.js:35-53`); settlement/referral
  controllers flagged only for object-merge keywords.
- swap is a client interface; no server surface, no key
  handling in the swept source beyond wallet-connection UI.

Below-gate observations: none new this round. Public duplicate
check: disclosed Brave reports include a 2020 publishers
email-enumeration/rate-limit issue and browser/account issues,
none matching these repos' current source; private duplicate
status remains unknowable.

## Denominator

8 groups: 5 tested-negative (publishers auth/token source;
bat-ledger token/settlement source; swap client source;
detector sweep across all three repos; public duplicate
check), 3 unreachable (live creators/ledger/swap services —
no live hunting this round; brave-core/browser surface — out
of this round's small-repo scope; private duplicate status).
0 candidates above the gate, 0 below-gate observations.
Honestly empty for the three repos audited at source level
(15 Brave small repos audited across r385–r390); the Brave
program as a whole is not honestly empty, so no checkmark.
No draft, email, or submit.

Metrics unchanged: recall 154/154, FP 12, suite 4,151,
crossref 8/8, curriculum 8/8.
