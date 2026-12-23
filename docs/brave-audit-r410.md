# Brave larger-repo audit, second set — r410 (2026-12-23)

Batch r409–r411. Same HackerOne scope as r385–r393. Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email,
submit, scanner, commit, or push. Minified/vendor/generated/
data blobs excluded; swept subsets stated honestly.

## Repos chosen

- `brave/leo-local-models` @ `750f6fc` — Leo local model
  blobs (ONNX/TFLite, ~92 MB) plus tools; 1 file / 193 lines
  swept, models counted in the denominator, not as code.
- `brave/bravebot` @ `3bef57d` — general-purpose agent
  (Rust/TS monorepo); its README states it is not a released
  or supported Brave product yet (2,112 files / 1,526,235
  lines swept, 3 files >1 MB skipped).
- `brave/wallet-lists` @ `a929624` — Brave Wallet token-list
  pipeline (6 files / 1,420 lines swept; `data/` 76 files and
  `build/` 1,972 image/JSON files as denominator).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393): **57,213 invocations, 6,258 findings, all false
positives** on class triage — bravebot 6,252 (1,810
dangerous-call, mostly the agent's own command execution;
1,453 rust-unwrap-expect; 713 fs path-traversal; 701
unchecked-arithmetic; 413 unsafe-block; 399
prototype-pollution keywords; 329 insecure-transport; 238
hardcoded-credential; 147 npm-unsafe eval/Function in
tests/tooling; 15 secret-scan hits that are all fixtures of
its own credential scanner in
`crates/core/src/credentials.rs` and tests; 1 dlsym
`transmute_copy` with a SAFETY comment); wallet-lists 6
(fixed-API fetch, staging-path writeFile); leo-local-models 0.

Manual review of the valuable paths, tested-negative:

- bravebot `install.sh` makes the sha256 checksum mandatory
  and verifies a GPG signature against a pinned embedded key
  (Linux) or Developer ID team + Gatekeeper assessment
  (macOS); a good signature from any other key is a refusal.
- The listener uses per-device P-256 mTLS pairing
  (`crates/listener/src/identity.rs`).
- The net crate refuses non-public/loopback/metadata
  addresses for agent egress, including IPv4-mapped IPv6
  (`crates/net/src/address.rs`, `crates/net/src/lib.rs:129`).
- wallet-lists fetches only fixed APIs (CoinGecko, Coinbase,
  Sardine, chainid.network, GitHub OFAC lists), keys from env,
  releases carry signed build-provenance attestations.
- leo tools are a local protobuf metadata generator only.

Below-gate observations (3): (1) bravebot is not a released/
supported product per its README — program-scope eligibility
is not provable from source. (2) wallet-lists trusts upstream
content (CoinGecko/chainid.network) into published lists;
attestation proves build provenance, not content truth, and
no attacker path is proven. (3) leo model blobs carry no
recorded checksum in-repo; provenance is upstream HuggingFace
links only. Public duplicate check: disclosed advisories are
browser/Leo CVEs in brave-core, none matching these repos;
private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (bravebot install/update
verification; bravebot listener mTLS + net egress guard;
wallet-lists fetch/publish pipeline; leo tools; detector
sweep + public duplicate check across all three),
3 unreachable (bravebot runtime incl. full sandbox/approval
behavior on a real machine; leo model blobs inside the
browser runtime; private duplicate status). 0 candidates
above the gate, 3 below-gate observations. Honestly empty for
the audited subsets at source level; the Brave program as a
whole is not honestly empty, so no checkmark. No draft,
email, or submit.
