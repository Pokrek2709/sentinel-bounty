# Brave small-repo audit — r407 (2026-12-23)

Batch r406–r408. Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab and was read as text only; no live
hunting, account, email, submit, scanner, commit, or push.

## Repos chosen

- `brave/security-action` @ `b5e368d` — composite GitHub CI
  security-lint action (JS/Python, 168 files / 23,513 lines
  swept).
- `brave/brave-manager` @ `04ce843` — Brave version manager
  for macOS/Windows (Python, 35 files / 2,632 lines).
- `brave/sugarcoat-resources` @ `fc212ab` — generated
  SugarCoat script-replacement resources (10 near-identical
  ~922KB async variants; 1 representative of 12,131 lines
  swept, 9 generated variants capped out and recorded below).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata, dist, minified
excluded; files over 350,000B capped out except the one
sugarcoat representative): **5,508 invocations, 349
findings, all false positives** on triage — security-action
206 (mostly test fixtures and opengrep rule examples,
including 2 secret-scan hits on the example AWS key inside
`assets/opengrep_rules/services/detected-aws-access-key-id-value.js`,
hardcoded-credential hits in step definitions, dynamic-key
shapes in `src/opengrepCompare.js` and tests); brave-manager
3 (fetch of GitHub release URLs); sugarcoat representative
140 (mock-XHR / dynamic-property shapes in generated
resource code).

Manual review of the valuable paths, tested-negative:

- security-action landrun/opengrep installers pin SHA256
  digests and fail closed on mismatch or missing pin
  (`src/installLandrun.js:18-28,68-78`,
  `src/installOpengrep.js:16-24,80-94`); PR-controlled
  installers/scanners run under a Landlock sandbox per the
  README threat model.
- brave-manager reads releases only from the official
  `brave/brave-browser` GitHub API
  (`impl/releases.py:142-160`); the historic-releases zip is
  a local JSON cache, read via `zipfile` without extraction
  (`impl/releases.py:162-185`).

Below-gate observations (2): (1) brave-manager installer
downloads have no checksum/signature check beyond TLS plus
the GitHub API response (`impl/util.py:24-37`,
`impl/actions.py:62-70`) — the URL comes from the official
release API, so no attacker path is reachable from source.
(2) security-action shell-string `execSync` over CI
paths/refs (`src/opengrepCompare.js`) — operator workflow
inputs inside the sandbox design; a PR-attacker sequence
escaping that design is not provable from source alone.
Both fail the r237 reachable-sequence gate today. Public
duplicate check: disclosed advisories are browser/Chromium
CVEs, none matching these repos' current source; private
duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (security-action src/actions
source; brave-manager impl source; sugarcoat-resources
representative generated resource; detector sweep across all
three repos; public duplicate check), 3 unreachable (live
services/deployments incl. CI runners and local installs —
no live hunting this round; brave-core/browser surface — out
of this round's small-repo scope; private duplicate status).
The 9 capped sugarcoat variants above were not swept.
0 candidates above the gate, 2 below-gate observations.
Honestly empty for the three repos audited at source level;
the Brave program as a whole is not honestly empty, so no
checkmark. No draft, email, or submit.
