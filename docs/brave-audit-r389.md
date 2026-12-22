# Brave small-repo audit, fourth set — r389 (2026-12-22)

Operator word 11:25 WIB: "Audit Brave repo lain lagi". Same
HackerOne scope as r385–r388 (non-fork, non-deprecated/archived
repos under github.com/brave and brave-intl; Chromium upstream
out; PoC required; AI reports without human validation risk
N/A). Clone + sweep of public source under standing
authorization; code stayed in the local lab; no live hunting,
account, email, or submit. The nine r385–r388 repos (accounts,
go-update, bx402, go-sync, brave-talk, store-brave-com, bat-go,
web-discovery-project, adblock-rust) were not repeated.

## Repos chosen

Active, non-browser, valuable server surface; brave-core
deliberately avoided:

- `brave/ai-gateway` @ `8d7e641` (2026-12-17) — backend for
  Brave AI services / Leo (Python, 306 source files / 69,030
  lines swept). API-key chat, internal models key, SKU/auth
  verdicts, media/search backends.
- `brave/go-translate` @ `aa81828` (2026-11-11) — translation
  adapter/relay server (Go + bundled static JS, 11 files /
  2,024 lines). Google-format requests relayed to configured
  Lingvanex endpoints.
- `brave/gate3` @ `59ad532` (2026-12-16) — Gate API for web3
  applications (Python/FastAPI, 126 files / 23,431 lines).
  OAuth redirects (Bitflyer/Gemini/Uphold/Zebpay), NFT/swap APIs.

## Method and results

Detector sweep in-process (27 detectors: the r388 set plus
tainted-pickle, tainted-py-command-execution, tainted-py-eval-exec,
tainted-py-ssrf, tainted-py-xpath, tainted-py-ldap; vendor,
node_modules, testdata excluded): **11,961 invocations, 357
findings, all false positives** on triage — ai-gateway 192
(182 in test/fixture files; the rest URL strings in prompts/
settings and keyword matches, no eval/exec in the flagged
service files), go-translate 132 (all in the bundled Google
Translate static JS under `assets/static/v1/`, plus the script
loader), gate3 33 (31 test files, 2 model-field keyword matches).

Manual review of the valuable paths, tested-negative except as
noted:

- ai-gateway internal key: bearer extraction rejects non-bearer
  schemes and the key is compared with `secrets.compare_digest`
  (`aichat/serve/common_api.py:69-85`); session tokens use
  `secrets.token_hex(32)` (`aichat/serve/auth.py:137`).
- go-translate relay: upstream endpoints come from server
  configuration, not the request (`controller/controller.go`
  endpoint configuration); language codes pass an allowlist
  mapping before the upstream POST is built
  (`translate/translate.go:120-146`). No user-controlled host.
- gate3 OAuth: redirect URIs are fixed `rewards://…/authorization`
  values per provider; the Zebpay handler rebuilds returnUrl
  from a fixed path and overwrites client_id/redirect_uri
  (`app/api/oauth/zebpay.py:28-46`). No open redirect from
  request parameters in the reviewed handlers.

Below-gate observation (not a candidate): ai-gateway fails open
when unconfigured — `is_valid_internal_models_api_key` returns
True when no internal key is set (`common_api.py:78-80`), and
`internal_api_enabled` defaults False with auth/SKU/rate-limit
checks bypassed (`aichat/serve/internal_settings.py:5-8`),
documented as the self-host default. Exploitable only if a
production deployment ships that default, which source alone
cannot show; it fails the r237 reachable-impact gate today.
Public duplicate check: disclosed Brave reports found are
browser/Leo prompt-injection issues, none matching these repos
or this observation; private duplicate status remains
unknowable.

## Denominator

8 groups: 5 tested-negative (ai-gateway auth/key source;
go-translate relay/endpoint source; gate3 OAuth redirect source;
detector sweep across all three repos; public duplicate check),
3 unreachable (live Leo/AI, translate, and Gate services — no
live hunting this round; brave-core/browser surface — out of
this round's small-repo scope; private duplicate status).
0 candidates above the gate, 1 below-gate observation. Honestly
empty for the three repos audited at source level; the Brave
program as a whole is not honestly empty (browser + remaining
repos untested), so no checkmark. No draft, email, or submit.

Metrics unchanged: recall 154/154, FP 12, suite 4,151,
crossref 8/8, curriculum 8/8.
