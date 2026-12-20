# Go field recall — round 370 (20 Dec 2026)

Non-synthetic field recall for `go-unsafe-patterns` (r364) and
`go-race-patterns` (r365), following the r369 npm methodology.
Dataset `corpus/go-field/cases.json`: 18 cases from published
advisories/write-ups read 2026-12-20, each pinned by advisory
id, affected/fixed versions, source URL, and SHA-256 of the
excerpt. Per-case `note` states whether the excerpt is quoted
or shape-condensed from the advisory description / fix
recommendation; 12 cases carry a patched excerpt as a field
negative, 6 have `patched: null` (no patched excerpt taken).
Excerpts are scanned as text only — never executed, no clone,
no install, no hunting/submit.

Coverage: 2 cases per pattern for sql, command-exec,
path-traversal, ssrf, xss-template, insecure-tls, weak-rand,
race-map; 1 each for race-counter and race-loopvar (only one
quotable case found each). `go-race-slot`, `go-race-chanclose`
and `go-race-waitgroup`: no published advisory with a quotable
excerpt was found this round — 0 cases, field recall honestly
unmeasured there, not 0% and not 100%.

## Baseline (detectors as of r369) and after in-pattern fixes

Baseline field recall **6/18**, patched FP **1/12**.
After fixes **11/18**, patched FP **0/12**, fixture corpora
unchanged (go 14/14 + 0/14, go-race 12/12 + 0/12).

| pattern | cases | baseline | after |
|---|---:|---:|---:|
| go-sql-format | 2 | 0/2 | 1/2 |
| go-command-exec | 2 | 2/2 | 2/2 |
| go-path-traversal | 2 | 0/2 | 1/2 |
| go-ssrf | 2 | 0/2 | 0/2 |
| go-xss-template | 2 | 1/2 | 2/2 |
| go-insecure-tls | 2 | 1/2 | 2/2 |
| go-weak-rand | 2 | 2/2 | 2/2 |
| go-race-map | 2 | 0/2 | 1/2 |
| go-race-counter | 1 | 0/1 | 0/1 |
| go-race-loopvar | 1 | 0/1 | 0/1 |
| go-race-slot / chanclose / waitgroup | 0 | unmeasured | unmeasured |

Hits at baseline: Atlantis + OliveTin `sh -c` dynamic command,
beego `template.HTML`, go-micro `InsecureSkipVerify: true`,
CubeFS + gotp `rand.Seed` weak-rand. The one baseline patched
FP was beego's fix shape (`template.HTML(field)` where field
is built only from `HTMLEscapeString` values).

## In-pattern fixes (miss shape = pattern shape, detector too narrow)

1. **GORM SQL sink** — `Where`/`Raw` added as SQL sinks
   (Receipt Wrangler CVE-2026-63665: `Where(fmt.Sprintf(...))`;
   patched `Where("name = ?", v)` stays silent).
2. **Framework taint sources** — `web.Params(` (Grafana
   CVE-2021-43798), `.Param(`, gin/echo `c|ctx.Query/PostForm/
   GetHeader(`. Grafana's patched `Clean(Join("/",…))` +
   `filepath.Rel` guard stays silent via the existing
   Clean+Rel suppression.
3. **Hand-built HTML** — `WriteString` HTML literal followed by
   a bare dynamic `WriteString` in the same function (Hugo
   wrapperClass CVE-2026-140394); `EscapeString(...)` write is
   the patched form and stays silent. Plus escape suppression:
   `template.HTML` over an escape-call result or a variable
   built only from escaped variables is not flagged (beego
   patched FP removed).
4. **TLS assignment form** — `InsecureSkipVerify = true`
   (anacrolix/torrent CVE-2026-134757) beside the struct-field
   form; `false` and comments stay silent.
5. **errgroup goroutine literals** — `.Go(func() error {...})`
   counts as a goroutine span for map/counter/waitgroup, and a
   map write inside a loop-launched literal counts as
   concurrent with itself (Gotenberg CVE-2026-45742 fan-out).
   Loopvar stays scoped to plain `go func` literals (the r365
   measured shape); errgroup loop-var capture is not claimed.

## Remaining misses (out of shape, named, not forced)

- `siyuan-sql` (CVE-2026-69085): concatenation and `db.Query`
  sit in different functions; intra-file taint does not cross
  functions (declared r364 limit).
- `hugo-vendor-path` (GHSA-r48v-r4vw-h9v8): path source is
  `_vendor/modules.txt` metadata and the read sink is
  elsewhere; excerpt has no tainted file sink.
- `gitea-ssrf` (CVE-2026-34966) + `zitadel-ssrf`
  (CVE-2026-110800): both are `http.Get(url)` where the URL is
  user-controlled across functions / by API contract, with no
  in-file request taint. Broadening to every `http.Get(variable)`
  was rejected: it would change the pattern definition and
  flag legitimate config-driven fetches. SSRF field recall
  stays 0/2 — the named gap.
- `otel-map-race` (CVE-2026-45404): map shared by API
  contract across methods, no goroutine literal in file;
  broadening to all cross-method map write/read was rejected
  (no concurrency evidence in file, large FP risk).
- `goshs-counter-race` (CVE-2026-50139): check-then-act
  TOCTOU under a mutex (RLock check, serve, Lock increment),
  not an unsynchronized increment in a goroutine.
- `goxmldsig-loopvar` (CVE-2026-33487): address of loop
  variable captured without a goroutine closure (pre-Go-1.22
  aliasing), outside the loopvar-closure pattern.

## Honest limits

18 short excerpts are not a random sample of Go code; this is
recall over retrieved advisory shapes, not a population
estimate or field precision. Several excerpts are
shape-condensed from advisory prose (flagged per case), so a
hit proves the detector covers that shape, not that it would
fire on the full upstream file with its guards and helpers.
Reachability, cross-file guards, runtime exploitability and
installed-version truth are not proven by excerpt-level scans.
Slot/chanclose/waitgroup field recall remains unmeasured.
