# Go precision sweep r434 — Tyk (quota-dense third codebase)

Round 434, 26 Dec 2026, on the operator's explicit word
"Tetap lanjutkan sweep Tyk terparkir" (the round parked
once on an execution-risk check over the fresh clone; the
word above is the explicit approval to process it in the
local lab). Local lab only: text sweep over the Tyk clone
(TykTechnologies/tyk, pin 0b2bb46, module
github.com/TykTechnologies/tyk, go 1.27.4), target code
never executed, no hunting/submit/email/account/X.
Evidence: `~/workspace/sentinel-r434-work/` (sweep.cjs,
sweep-result.json, recall.json, fp.json, suite.txt).

## Why a third codebase

r432 (Mattermost, 1,603 files) and r433 (Gitea, 2,201
files) both produced 0 quota-TOCTOU hits: across 3,804
own-code non-test Go files the shape had no field
evidence in either direction. Tyk was chosen for quota/
rate-limit density: an API gateway whose core job is
per-key quota and rate limiting (84 non-test Go files
mention quota/rate-limit).

## Denominator

Tyk whole repo: 624 Go own-code non-test files (vendor
excluded), two Go detectors = 1,248 invocations per set.
Pre-r431 detectors (007ae41) 16 hits vs r433 detectors
(2870dee) 16 hits: added 0, removed 0. The 16 older hits
(12 go-insecure-tls, 2 go-command-exec, 2 go-race-loopvar)
were not reclassified this round.

## Classification of added hits: none

SQL helper-parameter: 0 added. Tyk has no SQL sink
surface in own code (no db.Query/Exec; `.Query()` hits
are URL query parsing) — the shape is structurally
absent here, so this sweep adds no SQL-helper precision
evidence either way.

Loopvar address-capture: 0 added. The 2 go-race-loopvar
hits exist identically in the pre-r431 set (older capture
form, not the r431 address-capture shape).

Quota TOCTOU counter: 0 hits again — third sweep, now
4,428 own-code non-test Go files across Mattermost +
Gitea + Tyk with no field hit in either direction. The
reason is structural, verified by reading the quota path:
Tyk's quota counter is externalized to Redis.
`RedisQuotaExceeded` (gateway/session_manager.go:441)
increments atomically first (`pipe.Incr`, line ~513) and
compares after (`blocked := quota-1 >= limit.QuotaMax`)
— increment-then-check on an atomic counter, not
check-then-act on an in-process field; renewal reset runs
under a distributed locker. The r431 shape (in-process
counter field compared to a limit, lock released,
increment without recheck) does not occur in a
quota-dense gateway because production quota counters
live in Redis/atomics, not mutex-guarded struct fields.
The goshs advisory shape is a small self-hosted file
server pattern; field proof would need that class of
codebase (single-binary, in-process quota) or disclosure
cases, not another large gateway/store codebase.

Precision on added hits: undefined (0 added, 0 FP).
No detector change this round; no fixture added.

## Re-measure (no code change)

- Field recall Go stays 14/18, patched FP 0/12, fixture
  r431 6/6 + 0/8, r432 negatives 0/2, r433 negative 0/1
  (go-field r431–r433 tests 6/6 pass).
- Corpus recall 160/160; clean-code FP 12 unchanged
  (118 files, 68 detectors, 8,024 invocations).
- Suite 4,157 (4,152 pass/0 fail/5 skipped, no new
  tests), crossref 8/8.

## Honest limits

Three codebases, one pin each, non-test only; older hits
not reclassified. TOCTOU field evidence remains absent
after three sweeps (4,428 files) — now with a structural
explanation (externalized atomic counters in production
quota code) rather than mere absence. The shape's only
positive evidence remains the goshs excerpt + synthetic
fixtures; a fourth sweep should target small self-hosted
Go servers with in-process quotas, or stop sweeping and
accept fixture-only evidence.
