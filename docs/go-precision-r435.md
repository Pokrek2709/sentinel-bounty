# Go precision sweep r435 — Gokapi (small self-hosted server)

Round 435, 26 Dec 2026, on the operator's explicit word
"Tetap lanjutkan sweep Gokapi terparkir" (the round parked
once on an execution-risk check over the fresh clone; the
word above is the explicit approval to process it in the
local lab). Local lab only: text sweep over the Gokapi
clone (Forceu/Gokapi, pin 0ff1dd9, module
github.com/forceu/gokapi, go 1.27.4), target code never
executed, no hunting/submit/email/account/X.
Evidence: `~/workspace/sentinel-r435-work/` (sweep.cjs,
sweep-result.json, recall.json, fp.json, suite.txt).

## Why a small self-hosted server

r432–r434 (Mattermost 1,603 + Gitea 2,201 + Tyk 624 =
4,428 own-code non-test Go files) produced 0 quota-TOCTOU
hits. r434 explained Tyk structurally (Redis atomic
increment-then-check) and named the missing class: a
small self-hosted file server like goshs, whose advisory
shape the r431 detector encodes. Gokapi is that class:
single-binary file sharing with per-file download limits
(`DownloadsRemaining`) and expiry.

## Denominator

Gokapi whole repo: 115 Go own-code non-test files (vendor
excluded), two Go detectors = 230 invocations per set.
Pre-r431 detectors (007ae41) 4 hits vs r434 detectors
(90851a8) 5 hits: added 1, removed 0. The 4 older hits
(3 go-weak-rand, 1 go-sql-format) were not reclassified
this round.

## Classification of the 1 added hit

Loopvar address-capture: 1 hit, 1 FP — `&user` stored
into `result[user.Id]` in `getUserMap`
(internal/webserver/Webserver.go:820). The shape is the
r431 form exactly, but the module declares go 1.27.4:
since Go 1.22 each iteration has its own variable, so
the stored pointers are distinct and correct. This is
the declared known-FP class in the detector header
("the detector cannot see the module go directive, so on
modern modules this is a known FP class"); the detector
input is one file's text, so no narrow in-file fix exists
without losing the pre-1.22 shape the goshs/goxmldsig
field cases need. No detector change; the FP is measured
here instead: loopvar added precision on a modern-module
small server 0/1.

SQL helper-parameter: 0 added. Gokapi has a real SQL
surface (60 Query/Exec/QueryRow sites in own code,
sqlite provider), all parameterized with `?` binds; no
helper-parameter flow shape present.

Quota TOCTOU counter: 0 hits — fourth sweep, now 4,543
own-code non-test Go files across Mattermost + Gitea +
Tyk + Gokapi with no field hit in either direction, this
time in the exact server class the shape came from. The
reason is again structural, verified by reading the
download path: `ServeFile`
(internal/storage/FileServing.go:631) holds a per-file
`apimutex` lock across the expiry recheck
(`GetDownloadsRemaining` + `IsExpiredFile`, lines
633–640) and the decrement (lines 641–646), and the
persistent decrement itself is one atomic SQL statement
(`DownloadsRemaining = DownloadsRemaining - 1`,
internal/configuration/database/provider/sqlite/metadata.go:157;
Redis provider decrements the hash field server-side).
Check and act are never separated by a released lock on
an in-process counter field — the r431 shape does not
occur even here. Well-maintained quota code externalizes
or serializes the counter; the goshs shape survives in
the wild mainly where a project hand-rolls both the
counter and the locking.

Recommendation: close the TOCTOU sweep line. Four
sweeps, 4,543 files, both large and small-server classes,
0 hits, each absence structurally explained. The shape's
positive evidence stays the goshs excerpt + synthetic
fixtures; further field proof should come from disclosure
cases, not more codebase sweeps.

Precision on added hits: 0/1 (1 known-class loopvar FP).
No detector change this round; no fixture added.

## Re-measure (no code change)

- Field recall Go stays 14/18, patched FP 0/12, fixture
  r431 6/6 + 0/8, r432 negatives 0/2, r433 negative 0/1.
- Corpus recall 160/160; clean-code FP 12 unchanged
  (118 files, 68 detectors, 8,024 invocations).
- Suite 4,157 (4,152 pass/0 fail/5 skipped, no new
  tests), crossref 8/8.

## Honest limits

Four codebases, one pin each, non-test only; older hits
not reclassified. Gokapi is small (115 files), so this
sweep's denominator is thin — its value is class match,
not volume. Loopvar address-capture will keep firing on
modern modules until the detector can see a go directive;
that FP class is declared, now field-measured 0/1 here
after 3/3 field-address FPs in r432 (fixed) and 0 added
in r433/r434.
