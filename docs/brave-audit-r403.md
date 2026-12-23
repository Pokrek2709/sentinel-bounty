# Brave small-repo audit — r403 (2026-12-23)

Batch r403–r405. Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email,
submit, commit, or push.

## Repos chosen

- `brave/brave-search-extension` @ `875d788` — Brave Search
  browser extension / new-tab page (JavaScript, 16 files /
  990 lines swept).
- `brave/brave-search-cli` @ `67e0b17` — `bx` CLI for the
  Brave Search API (Rust, 38 files / 46,602 lines).
- `brave/tor_build_scripts` @ `37315f6` — Tor binary build
  scripts (shell, 8 files / 397 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata excluded; file
extensions widened with `.sh/.c/.h/.cc/.cpp/.java` so shell/C
repos are not zero-file): **1,674 invocations, 230 findings,
all false positives** on triage — extension 16 (static-template
innerHTML, `http://` only as SVG xmlns, zip-slip/path hits in
local build packaging); cli 214 (mostly tests: 94
dangerous-call and 34 unsafe in tests/tty libc calls, 41
insecure-transport in tests/loopback handling, 13
hardcoded-credential in tests, 19 unchecked-arithmetic);
tor_build_scripts 0.

Manual review of the valuable paths, tested-negative:

- Extension manifest declares no permissions or
  host_permissions; search goes to `https://search.brave.com`
  (`src/manifest.jsonc`, `src/newtab/components/search/index.js`).
- CLI config (holding the API key) is written atomically at
  mode 0600 with the directory tightened to 0700
  (`src/config.rs:75-133`); a non-default base URL is accepted
  only as verified loopback http, literal-IP/rebinding-safe
  (`src/main.rs:1308-1360`, `src/council/cfg.rs:352-395`);
  redirects are disabled (`src/api.rs:57-64`); `install.sh`
  is https-only and verifies the release sha256.
- tor_build_scripts downloads are `--proto '=https' --tlsv1.2`
  with GPG verification and pinned hashes for every tarball
  (`build_darwin.sh:4-23`, `env.sh`).

Below-gate observations (2): (1) a `BX_COUNCIL_*_BASE_URL`
environment variable can have a provider key sent to a local
loopback port (`src/council/cfg.rs:351-352`, documented in
code) — the env setter is already a local process, not an
attacker path. (2) The README `curl | sh` install is an
operator choice; the script itself is https-only with
checksum verification. Public duplicate check: disclosed
advisories are browser CVEs, none matching these repos'
current source; private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (extension source; cli
config/endpoint/install source; tor build scripts; detector
sweep across all three repos; public duplicate check), 3
unreachable (live services/deployments — no live hunting
this round; brave-core/browser surface — out of this round's
small-repo scope; private duplicate status). 0 candidates
above the r237 gate, 2 below-gate observations. Honestly
empty for the three repos audited at source level; the Brave
program as a whole is not honestly empty, so no checkmark.
No draft, email, or submit.
