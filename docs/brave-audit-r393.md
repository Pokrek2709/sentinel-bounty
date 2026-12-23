# Brave small-repo audit, eighth set — r393 (2026-12-23)

Operator word 11:13 WIB: "Audit Brave repo lain lagi". Same
HackerOne scope as r385–r392 (non-fork, non-deprecated/archived
repos under github.com/brave and brave-intl; Chromium upstream
out; PoC required). Clone + sweep of public source under
standing authorization; code stayed in the local lab; no live
hunting, account, email, or submit. The twenty-one r385–r392
repos were not repeated.

## Repos chosen

- `brave/vsock-relay` @ `9127b2a` (2026-02-05) — TCP
  IPv4/IPv6 to vsock enclave relay (Rust, 1 file / 284 lines
  swept).
- `brave/constellation-processors` @ `d81a3bd` (2026-12-07) —
  server-side collector/aggregator for STAR-protected data
  (Rust, 28 files / 6,278 lines).
- `brave/n8n-nodes-brave-search` @ `b4a5f8e` (2026-12-08) —
  n8n node for Brave Search (TypeScript, 36 files / 4,638
  lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r392; vendor, node_modules, testdata excluded):
**1,755 invocations, 148 findings, all false positives** on
triage — vsock-relay 3 (dangerous-call on connect/bind, one
expect on the tracing filter); constellation-processors 132
(113 rust-unwrap-expect, mostly test-client/startup paths,
dangerous-call on `process::exit` and similar, 2
unchecked-arithmetic in the test client, 1 insecure-transport
on the standard IMDS endpoint); n8n-nodes-brave-search 13
(hardcoded-credential on the apiKey field definition,
prototype-pollution keyword hits on fixed parameter
assignments).

Manual review of the valuable paths, tested-negative:

- constellation-processors IMDS access uses an IMDSv2 token
  (PUT `/latest/api/token` with TTL header,
  `src/aggregator/spot.rs:22-34`); the plain-HTTP hit is the
  standard link-local metadata endpoint.
- n8n apiKey is a password-type credential field supplied by
  the credential owner, sent as `X-Subscription-Token`
  (`credentials/BraveSearchApi.credentials.ts:16-40`).
- vsock-relay caps concurrent connections with a semaphore
  (`src/main.rs:228-242`).

Below-gate observations (2): (1) vsock-relay listens on
`0.0.0.0:8443` by default with no authentication
(`src/main.rs:104-115,228`) — that is the relay's design and
is safe only on a trusted host network; deployment
reachability is not provable from source, so it fails the
r237 reachable-sequence gate today. (2) The n8n credential
`baseUrl` is owner-configurable and the apiKey is sent to
that baseUrl (`credentials/BraveSearchApi.credentials.ts:26-56`)
— the owner's own configuration, not an attacker path.
Public duplicate check: disclosed advisories are browser
CVEs and n8n platform CVEs, none matching these repos'
current source; private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (vsock-relay relay source;
constellation-processors aggregator/IMDS source; n8n node
credential/operation source; detector sweep across all three
repos; public duplicate check), 3 unreachable (live
services/deployments incl. vsock-relay host-network
reachability — no live hunting this round; brave-core/browser
surface — out of this round's small-repo scope; private
duplicate status). 0 candidates above the gate, 2 below-gate
observations. Honestly empty for the three repos audited at
source level (24 Brave small repos audited across
r385–r393); the Brave program as a whole is not honestly
empty, so no checkmark. No draft, email, or submit.
