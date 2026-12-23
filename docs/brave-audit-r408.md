# Brave small-repo audit — r408 (2026-12-23)

Batch r406–r408. Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab and was read as text only; no live
hunting, account, email, submit, scanner, commit, or push.

## Repos chosen

- `brave/source-suggestions` @ `52cb2e8` — Brave News source
  embedding/similarity jobs (Python, 5 files / 471 lines
  swept).
- `brave/leo` @ `3a684d0` — Leo/Nala design system, not the
  Leo AI assistant (Svelte/TS, 180 files / 23,304 lines;
  2,292 icon SVGs are outside the code extensions swept).
- `brave/adblock-resources` @ `f86113b` — adblock-rust
  resources/scriptlets (JS, 71 files / 48,845 lines;
  generated `dist/` excluded and the 444,108B
  `resources/vaft-ublock-origin.js` capped out of the sweep,
  recorded below).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata, dist, minified
excluded; files over 350,000B capped out): **6,912
invocations, 327 findings, all false positives** on triage —
source-suggestions 0; leo 87 (component spread/dynamic-key
shapes, SVG-namespace and MPL-license http URLs, build-script
fs shapes); adblock-resources 240 (consent/sugarcoat
scriptlet shapes that by design run in page context,
dynamic-property and mock-API patterns).

Manual review of the valuable paths, tested-negative:

- source-suggestions is batch-only: feed accumulation and
  similarity-matrix jobs over S3 with operator env config
  (`config.py`, `utils.py`); no public request surface, no
  eval/pickle/subprocess in the swept Python.
- leo `src/` has no `@html`, `innerHTML`, `document.write`,
  or `eval` (grep-negative); the one `execSync` is a fixed
  `pnpm audit --json` in `scripts/audit_deps.js:30`.
- adblock-resources `readResources` reads local files named
  by the repo's own `metadata.json` (`index.js`); `verify.js`
  checks metadata/resources consistency and list-catalog
  component IDs against their public keys.

Below-gate observation (1): the video-swap/vaft scriptlets
call `eval(workerString)`
(`resources/video-swap-new-ublock-origin.js:373`; vaft at
:606, capped out of the sweep and checked by manual grep).
The string is the Twitch page's own worker code inside the
uBO scriptlet design, not attacker input reachable from this
repo's source; it fails the r237 reachable-sequence gate
today. Public duplicate check: disclosed advisories are
browser/Chromium CVEs (including Leo AI fixes in brave-core,
not this design-system repo), none matching these repos'
current source; private duplicate status remains
unknowable.

## Denominator

8 groups: 5 tested-negative (source-suggestions job source;
leo component/token source; adblock-resources scriptlet
source; detector sweep across all three repos; public
duplicate check), 3 unreachable (live services/deployments
incl. EKS/S3 jobs and in-browser scriptlet injection — no
live hunting this round; brave-core/browser surface — out of
this round's small-repo scope; private duplicate status).
The capped/generated files above were not swept.
0 candidates above the gate, 1 below-gate observation.
Honestly empty for the three repos audited at source level;
the Brave program as a whole is not honestly empty, so no
checkmark. No draft, email, or submit.
