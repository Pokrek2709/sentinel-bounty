# Brave small-repo audit — r405 (2026-12-23)

Batch r403–r405. Same HackerOne scope as r385–r393 (non-fork,
non-deprecated/archived repos under github.com/brave and
brave-intl; Chromium upstream out; PoC required). Clone +
sweep of public source under standing authorization; code
stayed in the local lab; no live hunting, account, email,
submit, commit, or push.

## Repos chosen

- `brave/release-boss` @ `6f9d002` — release-triage nag bot
  for Slack/GitHub (Python, 9 files / 713 lines swept).
- `brave/slim-list-lambda` @ `e4d6aa5` — AWS Lambda crawler
  building the iOS slim adblock list (JavaScript, 18 files /
  2,228 lines).
- `brave/brave-talk-gcalendar-extension` @ `5048424` — Brave
  Talk extension for Google/Proton Calendar (TypeScript, 19
  files / 2,348 lines).

## Method and results

Detector sweep in-process (27 detectors, same set as
r389–r393; vendor, node_modules, testdata excluded;
extensions widened with `.sh/.c/.h/.cc/.cpp/.java`):
**1,242 invocations, 27 findings, all false positives** on
triage — release-boss 0; slim-list-lambda 22 (9 tainted-sql
in `brave/db.js`, SSRF/fetch hits on filter-list downloads,
`http://` S3 ACL URIs); gcalendar extension 5
(path-traversal in local webpack/create-zip build code, 1
insecure-crypto in tests).

Manual review of the valuable paths, tested-negative:

- slim-list SQL binds values as `$n` parameters; interpolation
  is limited to internal literal table/column names, sha256
  hex, and numeric ids from the DB (`brave/db.js:29-45,448-528`).
  Lambda dispatch is an allowlist of 5 actions with argument
  validation (`index.js`, `brave/validation.js`).
- Brave Talk room names come from `crypto.getRandomValues`
  (32 bytes) and room URLs are pattern-validated as
  `talk.brave.com/<43 chars>` before opening with
  noopener/noreferrer (`src/brave/brave-talk.ts:9-17,36-58`);
  the manifest requests only `storage` plus content scripts
  on the two calendar domains.
- release-boss takes Slack/GitHub tokens from the environment;
  no subprocess or eval.

Below-gate observations (2): (1) the slim-list crawler by
design fetches arbitrary http(s) URLs from internal
Lambda/SQS events (`brave/lambda_actions/crawl*.js`) — no
public trigger exists in source and deployment reachability
is not provable from source. (2) `LIMIT ${maxRules}` is
interpolated (`brave/db.js:448-528`) but the value is
type-validated as a number and only arrives via internal
invocation. Public duplicate check: disclosed advisories
are browser CVEs, none matching these repos' current source;
private duplicate status remains unknowable.

## Denominator

8 groups: 5 tested-negative (release-boss source;
slim-list-lambda source; gcalendar extension source;
detector sweep across all three repos; public duplicate
check), 3 unreachable (live Lambda/SQS/S3 deployment — no
live hunting this round; brave-core/browser surface — out
of this round's small-repo scope; private duplicate status).
0 candidates above the r237 gate, 2 below-gate observations.
Honestly empty for the three repos audited at source level;
the Brave program as a whole is not honestly empty, so no
checkmark. No draft, email, or submit.
