# Go SSRF cross-function taint r373

Round 373, 21 Dec 2026, on the user's word "Taint lintas
fungsi Go SSRF". Local lab only: no hunting, submit, email,
account, or live target. This closes the mechanism behind
the named r370 field gap — Gitea (CVE-2026-34966) and
ZITADEL (CVE-2026-110800) SSRF, field 0/2 because the URL
taint crosses a function boundary — without the broadening
r370 rejected (flagging every `http.Get(variable)`, which
flags legitimate config-driven fetches).

## What was implemented

One-hop cross-function taint for `go-ssrf` in
`go-unsafe-patterns`, same file only:

- **Helper parameter**: a request-tainted caller argument
  flows into a helper parameter that reaches the sink in
  the helper (seeded taint per parameter; the sink must
  depend on that parameter, not only on a source inside
  the helper). Method helpers match by bare method name.
- **Helper return (source)**: a helper returning a
  request-tainted value (`targetURL(r)` returning
  `r.URL.Query().Get("url")`) taints the caller's variable
  and a direct sink argument.
- **Helper return (parameter)**: a helper returning a value
  derived from its parameter (`buildTarget(host)`)
  taints the call site when called with a tainted argument.
- **Sinks**: `http.Get/Post/Head/PostForm`,
  `client.Get/Post/Head/PostForm` (new),
  `http.NewRequest`/`NewRequestWithContext`, and
  `client.Do(req)` when `req` was not built by a local
  `NewRequest` (that site is the finding), e.g. a request
  arriving as a helper parameter.
- **Sources added**: `PostFormValue`, `Form.Get`/
  `PostForm.Get`, `RequestURI`, `io.ReadAll(r.Body)`
  (request body only — `resp.Body` is not a source), and
  `json.NewDecoder(r.Body).Decode(&payload)`.
- **Sanitizers break taint**: `url.Parse` + host check
  (allowlist map `allowedHosts[parsed.Host]`,
  `slices.Contains(hosts, parsed.Host)`, `HasSuffix`,
  `parsed.Host ==/!=`, `switch parsed.Host`) in the helper
  or the caller sanitizes both the parsed value and the
  raw variable it was parsed from; a `validateURL`/
  `sanitizeHost`/`isAllowedHost`-style guard call
  sanitizes its argument and its return value. The old
  file-level allowlist suppression is gone: a host check
  on one URL no longer silences a fetch of another
  tainted URL in the same file.
- **Precision fix from the sweep**: a multi-return
  assignment (`reportPath, n, err := Generate(...)`) no
  longer taints every return value merely because an
  argument was tainted; single-return propagation and
  return-helper taint are unchanged.

## Fixtures

`corpus/go-xfunc-ssrf/`: 6 positive + 7 negative labeled
synthetic fixtures (`manifest.json`; positives also in
`corpus/labels.json`).

- Positive 6/6 `go-ssrf`: helper parameter, helper return
  (source), helper return (parameter), helper
  `NewRequest`+`client.Do`, request-body → helper
  parameter → `http.Post`, method helper with a gin-style
  `c.Query` source.
- Negative 0/7: constant caller, sanitizer in helper,
  sanitizer in caller, `slices.Contains` host allowlist,
  config caller (`cfg.UpstreamURL`), `validateURL` return,
  constant return.

Existing fixtures unchanged: r364 `go-unsafe-patterns`
14/14 recall + 0/14 FP, r365 race 12/12 + 0/12, r370
patched field FP 0/12.

## The two r370 advisory cases, before/after

Honest result: **excerpt-level SSRF field recall stays
0/2**. Both pinned excerpts are the helper alone —
`downloadReleaseAsset(downloadURL string)` /
`verifyDomain(challengeURL string)` returning
`http.Get(param)` — with no caller and no request source
in the supplied text. A parameter with no request-tainted
caller in the same file is intentionally not tainted;
flagging it is exactly the `http.Get(variable)` broadening
rejected at r370. What changed is the shape: the same
helper plus a request-tainted caller in the same file
(`handler` passing `r.FormValue("url")`) now hits for
both cases (2/2, pinned in `tests/go-ssrf-xfunc.test.js`).
Go field recall therefore stays 11/18, patched FP 0/12;
the remaining excerpt gap is a dataset/context limit, not
a mechanism limit. Closing it at excerpt level would
require either caller context in the dataset or the
rejected broadening — a user decision, not taken here.

## Mattermost sweep

Clone already local (r364 sparse server clone, pin
`681411d0`), text only. All 2,707 Go files under
`server/`, `go-unsafe-patterns` before (r372) vs after
(r373): 125 → 126 findings, 0 removed, exactly **1 added
lead**, triaged individually:

- `server/channels/api4/system.go:676`
  `getRedirectLocation`: `client.Head(url)` with
  `url := r.URL.Query().Get("url")` — a true taint shape,
  newly visible via the `client.Head` sink. Below gate /
  FP as a vulnerability: the endpoint is session-required
  and gated on `EnableLinkPreviews`, and the client is
  `c.App.HTTPService().MakeClient(false)` —
  `trustURLs=false` selects the untrusted transport whose
  dialer rejects reserved/self-assigned IPs unless listed
  in `AllowedUntrustedInternalConnections`
  (`server/public/shared/httpservice/httpservice.go`).
  No candidate; honestly-empty stands.

Two further naive leads during development (path sinks on
a server-generated temp report path; test `NewRequest`
via `io.ReadAll(resp.Body)`) were precision bugs in the
new code, fixed before the final sweep (multi-return
taint, request-body-only source) — recorded here so the
1-lead result is not read as a first-try result.

## Metrics

- Fixture: xfunc SSRF 6/6 + 0/7; r364 14/14 + 0/14;
  r365 12/12 + 0/12; r370 field 11/18, patched FP 0/12.
- Corpus recall **144/144** (138 + 6 new labels;
  `scripts/measure-recall.cjs`).
- Clean-code FP **12** unchanged (118 files, 68
  detectors, 8,024 invocations; `scripts/measure-fp.cjs`).
- Suite **4,144** (4,139 pass / 0 fail / 5 skipped, +4 tests
  `tests/go-ssrf-xfunc.test.js`), crossref **8/8**.

## Limits, explicit

- **One hop only.** Handler → relay helper → fetch helper
  sink (two hops) is not proven and stays silent; a test
  pins this. Two hops were not proven necessary by the
  r370 cases or the sweep.
- **Same file only.** A caller in another file, or a
  source arriving via a struct field
  (`input.DownloadURL`), is invisible.
- **Name matching.** Calls match by bare function/method
  name; reflection and interface dispatch are not
  resolved, and same-named methods on different types can
  collide.
- **Channels/goroutines.** Taint through a channel
  (`ch <- url`, helper receives) is not tracked; a direct
  `go fetch(tainted)` call expression is matched as a
  call site.
- **Sanitizer shape.** Only the host-check and
  guard-name shapes above break taint; a correct custom
  validator with another name/shape still flags, and a
  broken `validateURL` is trusted by name.
- Reachability and exploitability stay unproven;
  confidence remains `potential`.
