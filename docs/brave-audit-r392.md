# Brave small-repo audit, seventh set — r392 (2026-12-22)

Operator word 13:54 WIB: "Audit repo lain lagi". Same
HackerOne scope as r385–r391 (non-fork, non-deprecated/archived
repos under github.com/brave and brave-intl; Chromium upstream
out; PoC required). Clone + sweep of public source under
standing authorization; code stayed in the local lab; no live
hunting, account, email, or submit. The eighteen r385–r391
repos were not repeated. Selection rejected
`brave/nitriding-daemon` (README: archived, unmaintained).

## Repos chosen

- `brave/opaque` @ `00a0d93` (2026-12-09) — OPAQUE asymmetric
  PAKE implementation (Go, 45 files / 12,697 lines swept).
- `brave/brave-search-mcp-server` @ `11c2711` (2026-12-09) —
  Brave Search MCP server, stdio + HTTP transports
  (TypeScript, 72 files / 8,714 lines).
- `brave/tokenizer` @ `f847315` (2025-06-23) — sensitive-input
  tokenizer service, HMAC-SHA256 / Kafka forwarding
  (Go, 29 files / 2,867 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r391; vendor, node_modules, testdata excluded):
**3,942 invocations, 24 findings, all false positives** on
triage — opaque 0 findings; brave-search-mcp-server 22
(15 in test/e2e/testUtils files, SSRF keyword hits against
the fixed `https://api.search.brave.com` base URL in
`src/BraveAPI/request.ts:4`, path-traversal keyword hits on
config/test paths, hardcoded-credential hits on test
fixtures); tokenizer 2 (secret-scan hit in
`forwarder_kafka_test.go`, insecure-transport hit on the
Prometheus metrics help string in `main.go:96`).

Manual review of the valuable paths, tested-negative:

- opaque randomness comes from `crypto/rand`
  (`opaque.go:251` wrapper); no `math/rand` in non-test
  source; sweep found no credential/crypto pattern hits in
  the PAKE implementation.
- brave-search-mcp-server API key comes from env/file config
  (`src/config.ts:36-58`), upstream host is a fixed constant,
  and the HTTP transport ships a dedicated DNS-rebinding
  guard (`src/protocols/rebinding.ts`) validating Origin
  (loopback or allowlist, opaque origins rejected) and,
  when configured, Host. Idle MCP sessions expire
  (HEAD commit).
- tokenizer HMAC key is 20 bytes from `crypto/rand`
  (`tokenizer_hmac.go:61-68`), tokenization is HMAC-SHA256,
  Kafka forwarder TLS minimum is TLS 1.2
  (`forwarder_kafka.go:167-171`).

Below-gate observation (1): tokenizer's web receiver serves
plain HTTP with no authentication and trusts the
`Fastly-Client-IP` header for the client address
(`receiver_web.go:84-93,131-141`). This is safe only behind
Fastly with the origin unreachable directly; deployment
reachability is not provable from source, so it fails the
r237 reachable-sequence gate today. Public duplicate check:
disclosed Brave reports are browser/CVE issues and MCP SDK
dependency advisories, none matching these repos' current
source; private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (opaque PAKE source;
brave-search-mcp-server transport/API-key source; tokenizer
HMAC/Kafka source; detector sweep across all three repos;
public duplicate check), 3 unreachable (live Search API /
tokenizer deployment incl. Fastly origin reachability — no
live hunting this round; brave-core/browser surface — out of
this round's small-repo scope; private duplicate status).
0 candidates above the gate, 1 below-gate observation.
Honestly empty for the three repos audited at source level
(21 Brave small repos audited across r385–r392); the Brave
program as a whole is not honestly empty, so no checkmark.
No draft, email, or submit.

Metrics unchanged: recall 154/154, FP 12, suite 4,151,
crossref 8/8, curriculum 8/8.
