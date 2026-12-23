# Brave small-repo audit — r398 (2026-12-23)

Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email, or
submit.

## Repos chosen

- `brave/netlog2wpr` @ `6f33863` (2026-11-23) — Chromium
  NetLog to WebPageReplay archive converter (JS, 24 files /
  5,084 lines).
- `brave-intl/challenge-bypass-ristretto` @ `4f04f13`
  (2026-07-14) — VOPRF/DLEQ privacy-token library (Rust, 10
  files / 2,479 lines).
- `brave-intl/publist-tools` @ `2d914a6` (2026-10-21) — CLI
  for querying Brave Rewards publisher data (JS, 4 files /
  333 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata excluded):
**1,026 invocations, 109 findings, all false positives** on
triage — netlog2wpr 102 (73 insecure-transport on http URLs
in test fixtures/header parser, 23 dangerous-call on
`RegExp.exec`, 5 prototype-pollution keyword hits, 1
path-traversal in tests); ristretto 2 rust-unwrap-expect (HMAC
fixed key length, `ct_eq().unwrap_u8()`); publist-tools 5
(ssrf/path-traversal/npm keyword hits on fixed-URL fetch).

Manual review of the valuable paths, tested-negative:

- netlog2wpr rejects files at ≥90% of the size cap
  (`src/netlog/reader.mjs:43-58`), streams NDJSON, and
  validates constants/end records.
- publist-tools URLs come only from a fixed staging/prod
  switch (`src/channel_reader.js:19-26`); the URL prefix is
  the SHA-256 hash of the publisher ID, not raw input.
- ristretto production unwraps sit on internal invariants;
  the rest are in tests.

Below-gate observations (2): (1) publist-tools `unpad()`
reads `readUInt32BE` without a ≥4-byte length check and
brotli-decompresses without an output cap
(`src/channel_reader.js:28-35`) — input is Brave's own CDN
response or an operator file; local crash only, no attacker
path. (2) ristretto's curve25519-dalek v4 dependency falls in
the public RUSTSEC-2026-0620 range (AVX-512, fixed in 5.1.0)
— a known dependency issue, not a new finding. Public
duplicate check: no disclosed advisory matches these repos'
current source; private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (netlog2wpr parser/serializer
source; ristretto VOPRF/DLEQ source; publist-tools CLI/fetch
source; detector sweep across all three repos; public
duplicate check), 3 unreachable (live services/deployments
incl. the publisher CDN and wpr replay — no live hunting
this round; brave-core/browser surface — out of this round's
small-repo scope; private duplicate status). 0 candidates
above the gate, 2 below-gate observations. Honestly empty
for the three repos audited at source level; the Brave
program as a whole is not honestly empty, so no checkmark.
No draft, email, or submit.
