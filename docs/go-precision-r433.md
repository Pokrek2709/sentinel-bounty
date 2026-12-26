# Go precision sweep r433 — Gitea

Round 433, 26 Dec 2026, on the operator's explicit word
"Tetap lanjutkan sweep Gitea terparkir" (the round parked
once on an execution-risk check over the fresh clone; the
word above is the explicit approval to process it in the
local lab). Local lab only: text sweep over the Gitea clone
(go-gitea/gitea, pin 8168d58, module gitea.dev, go 1.27),
target code never executed, no hunting/submit/email/
account/X. Evidence: `~/workspace/sentinel-r433-work/`
(sweep.cjs, sweep-result.json, recall.json, fp.json,
suite.txt).

## Why a second codebase

r432 swept the three r431 shapes on Mattermost server/
(1,603 files): 6 added hits, 5 FP narrowed, quota TOCTOU
0 hits — precision/recall in the field unproven both ways.
Gitea differs in character: a large xorm store layer with
builder predicates plus limit/quota surface, exercising
the SQL-helper and TOCTOU shapes differently.

## Denominator

Gitea whole repo: 2,201 Go own-code non-test files
(vendor excluded), two Go detectors = 4,402 invocations
per set. Pre-r431 detectors (007ae41) 139 hits vs r432
detectors (35c5389) 140 hits: added 1, removed 0. The
added hit is the r431-shape surface; the 139 older hits
were not reclassified this round.

## Classification of the 1 added hit

SQL helper-parameter: 1 hit, 1 FP —
`setLatestReleaseID` (models/repo/release.go:440):
sink argument `builder.Eq{"repo_id": repo.ID, "type":
unit.TypeReleases}.And(cond)`, caller
`UnsetLatestReleaseID` passes
`builder.Or(builder.Like{"config", pin + ","}, ...)`
where `pin` is `fmt.Sprintf` over an int64. xorm builder
predicates bind values as arguments — parameterized by
construction, the same class as the squirrel `sq.Eq`
FPs narrowed in r432, which the r432 skip did not cover
(xorm `builder.*` names, combinator `builder.Or(...)`
caller argument, formatted bound value).

Loopvar address-capture: 0 added hits in 2,201 files —
no FP from the direct `&rangeVar` form here (Mattermost's
3 FPs were the field-address form narrowed in r432).

Quota TOCTOU counter: 0 hits again. Across Mattermost +
Gitea (3,804 own-code non-test Go files) the shape has
produced no field hit in either direction: no FP, and
field recall still unproven — the only positive evidence
remains the goshs advisory excerpt and synthetic fixtures.

Pre-fix precision on added hits: SQL helper 0/1,
loopvar 0 added, TOCTOU 0 hits.

## Narrow fix + re-measure

Builder-predicate recognition extended from squirrel
(`sq|squirrel`.Eq/Like/...`{`) to xorm
(`builder`.Eq/Neq/Like/...`{`, `builder.Or/And/NewCond(`),
applied both at the sink argument and at the caller
argument (a caller passing a builder predicate object is
not a dangerous string-query caller, even with a formatted
bound value). Negative fixture
`corpus/go-field-r433/` 0/1, pinned by
`tests/go-field-r433.test.js`.

- Re-sweep Gitea: added 1 → 0, removed 0, added FP 0.
- Mattermost regression: the r432 clone is no longer on
  disk, so no empirical re-sweep; regression is pinned by
  the r432 negatives (0/2) and r431 positives in tests,
  and the fix only skips builder-predicate arguments —
  the surviving Mattermost added hit (execAsRoot concat
  SQL) is not that form.
- Field recall Go stays 14/18, patched FP 0/12, fixture
  r431 6/6 + 0/8, r432 negatives 0/2.
- Corpus recall 160/160; clean-code FP 12 unchanged.
- Suite and crossref: see capability report r433.

## Honest limits

Two codebases, one pin each, non-test only; older hits
(139) not reclassified. TOCTOU remains without field
evidence either way after two sweeps — a third codebase
chosen for quota/rate-limit density, or disclosure cases,
would be needed to prove it. Builder-predicate skip
trusts the predicate-object form: a raw SQL fragment
smuggled as a map key would be missed (same accepted
trade as squirrel in r432). Same-name caller collisions
remain outside builder predicates.
