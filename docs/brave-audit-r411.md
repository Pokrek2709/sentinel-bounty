# Brave larger-repo audit, third set — r411 (2026-12-23)

Batch r409–r411. Same HackerOne scope as r385–r393. Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email,
submit, scanner, commit, or push. A full cookiecrumbler clone
timed out and was replaced with a partial+sparse clone (code
only; 78 third-party site HTML snapshots under `test/data`
counted in the denominator).

## Repos chosen

- `brave/cookiecrumbler` @ `d215ce4` — cookie-consent
  detector, Koa server driving a real browser (21 files /
  3,704 lines swept).
- `brave/adblock-lists-mirror` @ `8787dce` — partial clone;
  the default branch holds only 14 files, the filter lists
  live on a separate `lists` branch counted in the
  denominator (1 code file / 209 lines swept:
  `update-lists.py`).
- `brave/qa-resources` @ `0d72f69` — QA/changelog scripts
  (3 files / 1,469 lines swept; components/samples/wiki
  ~59 MB as denominator).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393): **675 invocations, 42 findings, all false
positives** on triage — cookiecrumbler 39
(prototype-pollution keywords, profile-setup fs
path-traversal, Math.random util token); adblock-lists-mirror
3 (MD5 list-format checksum + filename hash); qa-resources 0.

Manual review of the valuable paths, tested-negative:

- Cookiecrumbler's zod schema is strict, URLs must be
  http(s) (file:// closed), `wpr.path` is rejected at the API
  boundary (arbitrary local file read closed; archives upload
  to a randomized tmp path), proxy/device/viewport/
  disableFeatures are allowlisted, concurrency is
  semaphore-capped (`src/schemas/check.mjs`, `src/api.mjs`).
- `update-lists.py` caps downloads at 100 MB, names files
  `md5(url).txt` (no traversal), and validates list checksums.
- qa-resources reads the GitHub token from an operator-local
  file.

Below-gate observations (3): (1) cookiecrumbler's
unauthenticated `POST /check` navigates arbitrary http(s)
URLs including private addresses — its own README warns of
the SSRF risk and requires isolated deployment behind
network controls; real deployment reachability is not
provable from source, so it fails the r237 reachable-sequence
gate today. Its stream errors also return stack traces to
the client. (2) qa-resources instructs operators to create a
`github.secret` token file but the repo has no `.gitignore`
— accidental-commit risk for the operator, not an attacker
path. (3) update-lists trusts upstream catalog/list content;
the MD5 checksum is a format self-checksum, not source
authentication. Public duplicate check: no disclosed
advisory matches these repos; private duplicate status
remains unknowable.

## Denominator

8 groups: 5 tested-negative (cookiecrumbler request
validation/API boundary; cookiecrumbler browser/profile
setup source; adblock update-lists download pipeline;
qa-resources scripts; detector sweep + public duplicate
check across all three), 3 unreachable (live cookiecrumbler
deployment — no live hunting this round; adblock-lists-mirror
`lists` branch contents; private duplicate status).
0 candidates above the gate, 3 below-gate observations.
Honestly empty for the audited subsets at source level; the
Brave program as a whole is not honestly empty, so no
checkmark. No draft, email, or submit.
