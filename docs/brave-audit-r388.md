# Brave small-repo audit, third set — r388 (2026-12-22)

Operator word 11:21 WIB: "Audit repo lain". Same HackerOne scope
as r385–r387 (non-fork, non-deprecated/archived repos under
github.com/brave and brave-intl; Chromium upstream out; PoC
required; AI reports without human validation risk N/A). Clone +
sweep of public source under standing authorization; code stayed
in the local lab; no live hunting, account, email, or submit. The
six r385–r386 repos (accounts, go-update, bx402, go-sync,
brave-talk, store-brave-com) were not repeated. GitHub API was
rate-limited, so candidate existence/activity was verified by
`git ls-remote` + shallow clone commit dates.

## Repos chosen

Active (pushed within days), non-browser, valuable surface;
brave-core deliberately avoided:

- `brave-intl/bat-go` @ `f3d88aa` (2026-12-18) — BAT/Rewards
  backend (Go, 341 source files / 98,655 lines swept). Wallet,
  grant, promotion, SKUs/subscriptions, ratios, HTTP signatures.
- `brave/web-discovery-project` @ `a550ae7` (2026-12-05) — Web
  Discovery Project client (TypeScript/JS, 64 files / 7,849
  lines). Content extraction, anonymization/sanitizer, signed
  remote-resource fetching.
- `brave/adblock-rust` @ `f14703e` (2026-12-20) — adblock engine
  (Rust, 129 files / 39,754 lines). Filter parsing, flatbuffer
  deserialization with unsafe slice conversion.

## Method and results

Detector sweep in-process (21 detectors: go-unsafe, go-race,
api-unsafe, npm-unsafe, hardcoded-credential, insecure-crypto,
insecure-transport, dangerous-call, tainted-xss/ssrf/
open-redirect/path-traversal/sql/prototype-pollution,
ts-async-response-slot-race, rust-unwrap-expect/unsafe-block/
transmute/static-mut/unchecked-arithmetic, secret-scan; generated
`*.pb.go`, vendor, node_modules, testdata excluded):
**11,214 invocations, 684 findings, all false positives** on
triage — bat-go 67 (test-fixture credentials/SQL formatting,
gowrap comment URLs, env/context-sourced secrets in
`services/skus/service.go:251-325`), web-discovery-project 35
(test runners/fixtures, build tooling, dynamic-key patterns on
locally-built objects, `Math.random` only as fetch-cooldown
jitter, eval only in a comment example), adblock-rust 582
(unwrap/unsafe/arithmetic idioms in a parser crate, cleartext
URLs in filter test data, generated flatbuffer code).

Manual review of the valuable paths, tested-negative except as
noted:

- bat-go auth: HMAC and time-limited tokens compared with
  `subtle.ConstantTimeCompare` (`libs/httpsignature/hmac.go:34`,
  `libs/cryptography/time_limited.go:31`,
  `libs/middleware/simple_token.go:39`, Radom webhook
  `services/skus/radom/notification.go:228`); Stripe/Radom/Gemini
  secrets from env/context, panic/fail-closed when missing.
- web-discovery-project: remote pattern resources verified with
  WebCrypto `crypto.subtle.verify` before use
  (`sources/signature-verifier.ts:221`); fetcher throttled with
  exponential cooldown (`sources/remote-resource-fetcher.ts`).
- adblock-rust unsafe: `fb_vector_to_slice` asserts alignment and
  length before `from_raw_parts`
  (`src/flatbuffers/unsafe_tools.rs:14-35`); raw flatbuffers run
  the verifier (`VerifiedFlatbufferMemory::from_raw`).

Below-gate observation (not a candidate): `Engine::deserialize`
skips FlatBuffer verification when the crate version matches and
the SeaHash checksum matches (`src/engine.rs:445-457,503-511`),
so a crafted same-version DAT file with a recomputed checksum
reaches unsafe slice conversion unverified. The code documents
this explicitly: the checksum catches corruption, and a local
rewrite of the stored file is outside the crate's threat model.
No remote/unprivileged sequence to write that file was shown, so
it fails the r237 reachable-impact gate today. Public duplicate
check: disclosed Brave reports found are browser/iOS/Leo issues,
none matching these repos or this observation; private duplicate
status remains unknowable.

## Denominator

8 groups: 5 tested-negative (bat-go auth/secret-handling source;
web-discovery-project signature/fetch source; adblock-rust
unsafe/deserialize source; detector sweep across all three
repos; public duplicate check), 3 unreachable (live
Rewards/creators/subscriptions services — no live hunting this
round; brave-core/browser surface — out of this round's
small-repo scope; private duplicate status). 0 candidates above
the gate, 1 below-gate observation. Honestly empty for the three
repos audited at source level; the Brave program as a whole is
not honestly empty (browser + remaining repos untested), so no
checkmark. No draft, email, or submit.

Metrics unchanged: recall 154/154, FP 12, suite 4,151,
crossref 8/8, curriculum 8/8.
