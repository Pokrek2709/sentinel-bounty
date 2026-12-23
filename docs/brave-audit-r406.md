# Brave small-repo audit — r406 (2026-12-23)

Batch r406–r408. Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab and was read as text only; no live
hunting, account, email, submit, scanner, commit, or push.

## Repos chosen

- `brave/brave-search-evals` @ `e4b396f` — Brave Search
  evaluation harness (Python, 33 files / 6,129 lines swept).
- `brave/config-attestation` @ `ab3a5f4` — service-config
  attestation site/workflow (JS, 3 files / 2,100 lines).
- `brave/brave-core-crx-packager` @ `bdbb4aa` — CRX component
  packaging/signing (JS, 60 files / 5,619 lines; one 357,463B
  data file, `scripts/ntp-sponsored-images/region-platform-component-metadata.js`,
  capped out of the sweep and recorded below).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata, dist, minified
excluded; files over 350,000B capped out): **2,592
invocations, 179 findings, all false positives** on triage —
brave-search-evals 14 (plain-HTTP/dummy-key fixtures in the
guard tests, non-crypto `random` for retry backoff and
sampling); config-attestation 30 (all in vendored
`site/js/prism.js`); brave-core-crx-packager 135 (MPL-license
and test http URLs, operator packaging-script path/fetch
shapes, one MD5 used only to hash a list URL into a mirror
filename, `scripts/generateAdBlockRustDataFiles.js:95-98`).

Manual review of the valuable paths, tested-negative:

- evals `check_base_url` refuses plain HTTP plus an API key
  to a non-loopback host (`harness/client.py:112-127`); keys
  come from the environment; dataset downloads are
  sha256-pinned and verified on every run
  (`harness/spec.py:52-79`).
- config-attestation site renders `result.json` via
  `textContent`, not HTML injection (`site/js/main.js`
  `appendData`); the workflow reads Cloudflare config with
  repo secrets and publishes only the attested fields.
- crx-packager signing is RSA-SHA256 / SHA-256
  (`lib/contentSign.js:111-117`, `lib/crx.js:45-65`); NTP
  asset downloads validate the target path stays under the
  root (sibling-prefix safe) and verify sha256
  (`lib/ntpUtil.js:47-85`).

Below-gate observation (1): shell-string `execSync`
interpolation of operator-supplied paths/URLs
(`lib/localModelsDownloader.js:53-67`, `lib/ntpUtil.js:12`).
Current callers pass fixed literals or the operator's own
CLI key-file argument, so no attacker-controlled sequence is
reachable from source; it fails the r237 reachable-sequence
gate today. Public duplicate check: disclosed advisories are
browser/Chromium CVEs, none matching these repos' current
source; private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (brave-search-evals harness
source; config-attestation site/workflow source;
brave-core-crx-packager lib/scripts source; detector sweep
across all three repos; public duplicate check), 3
unreachable (live services/deployments incl. CI workflows and
S3 buckets — no live hunting this round; brave-core/browser
surface — out of this round's small-repo scope; private
duplicate status). The capped 357,463B data file above was
not swept. 0 candidates above the gate, 1 below-gate
observation. Honestly empty for the three repos audited at
source level; the Brave program as a whole is not honestly
empty, so no checkmark. No draft, email, or submit.
