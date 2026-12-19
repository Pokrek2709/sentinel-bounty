# Bundle / JS / API artifact miner — round 356 (20 Dec 2026)

Sixth round of the r351–r359 hunter-methodology adoption the user
authorized 20 Dec 2026 (zseano/Jhaddix/NahamSec principles,
reimplemented — no third-party text, code, or toolchain copied).
Local lab only: no target contacted, no crawling, no scanner, no
account, no submit. Builds on r351 (how a target may be worked),
r352 (what the program consists of), r353 (how a feature flows
per sibling), r354 (where unproven candidates are kept), and
r355 (what history says may still be alive): r356 mines the
artifacts themselves — the JS bundle, HTML, JSON config, OpenAPI
spec, GraphQL schema, or source map the operator already holds
locally — for the surface they name.

## What was built

- `src/analysis/bundle-artifact-miner.js` — pure
  `buildBundleArtifactMining(input)`, zero I/O, zero network.
  The caller supplies pinned artifact content; the module
  verifies every pin, extracts the named surface, dedupes it
  across artifacts with provenance, and returns inventory plus
  hypotheses with next checks. Artifact content is never echoed
  back — pins and metadata only.
- `scripts/bundle-artifact-miner.cjs` — offline CLI
  (`--input mining.json [--case <name>]`, freeze-gated like the
  other scripts). Exit 0 built with at least one hypothesis,
  1 built but no hypothesis (clean inventory / context only),
  2 usage/IO/validation error.
- `tests/bundle-artifact-miner.test.js` (18 tests) +
  `tests/fixtures/bundle-artifact-miner-r356.json` (4 synthetic
  cases: mixed bundle across four artifact kinds, public clean
  bundle, unknown-scope bundle, out-of-scope partner bundle).

## Pinned, passive artifacts only

An artifact is evidence only when it is pinned and passively
acquired. Each artifact is one of `js-bundle`, `html`,
`json-config`, `openapi`, `graphql-schema`, or `source-map`,
carries `pin: {ref, sha256}` plus the `content` itself, a
`scope` (`in`/`unknown`/`out`, default `unknown`), and a passive
`source` (`public-bundle`, `public-docs`, `package-registry`,
`store-listing`, `operator-supplied-local`). The module
recomputes the sha256 and throws on an unpinned artifact, a
malformed pin, or any hash mismatch; active acquisition sources
(`crawler`, `scanner`, `enumeration`, `live-probe`,
`brute-force`, `fuzzing`, `port-scan`, `active-recon`) are
refused by name. Binary (NUL-bearing) or oversized content
throws. Artifact kinds with no pinned artifact are named in
`missingArtifactKinds` and counted unreachable in the
denominator; a pinned artifact with no surface extracted warns,
and a source-map artifact warns that original source may be
recoverable from it.

## What is extracted

Seven surface categories plus secret-like material, deduped by
normalized value with `artifactIds` provenance and occurrence
counts (an item's scope is the most permissive scope among its
artifacts: in > unknown > out):

- **route** — quoted paths, `fetch`/`axios`/`api` call targets
  (method captured from the call or its options), HTML
  `href`/`action`, OpenAPI path keys, absolute-URL paths beyond
  the API base. Template holes and `{param}` normalize to
  `:param`; static assets are excluded.
- **parameter** — path params, query keys (names only, values
  never kept), `searchParams.get(...)` reads, OpenAPI parameter
  declarations, GraphQL variables.
- **role** — `hasRole`/`requireRole`/`hasPermission` gates,
  `requiredRole`/`role` assignments, `roles: [...]` lists,
  `ROLE_*` constants.
- **feature-flag** — `isEnabled`/`useFlag` lookups, flag maps
  (`featureFlags: { betaSearch: false }`, JSON keys included)
  with enabled/disabled state, `FF_*`/`FEATURE_*`/`ENABLE_*`
  constants. A flag both enabled and disabled across artifacts
  warns.
- **graphql** — named query/mutation/subscription operations,
  `operationName`, and `type Mutation`/`Subscription` schema
  fields.
- **websocket** — `ws(s)://` endpoints, `new WebSocket(...)`,
  socket.io namespaces, `socket.emit/on` event names.
- **api-base** — `baseURL`/`API_BASE_URL` config, absolute-URL
  origins with their `/api/vN` prefix, relative `/api/vN` bases.
  Userinfo and query strings are stripped.
- **secret-like** — key/token/password assignments, bearer
  tokens, provider token shapes, private-key markers.
  **Values are never printed**: the item value is `[redacted]`
  with a sha256 prefix and length only, token-like route
  segments and query values are redacted the same way, and
  secret material smuggled into echoed metadata (target, title,
  pin ref) is refused outright. Publishable-looking keys
  (`pk_live_…`, `publishableKey`) classify `publishable-like`
  and stay inventory.

## Surface becomes hypotheses, never findings

Interesting surface is hypothesized, ordinary surface is
inventory: privileged or legacy route segments
(admin/internal/debug/legacy/impersonate/…), sensitive
parameters (userId/accountId/tenantId/workspaceId/debug/
impersonate/…) on a route or standalone, privileged
client-side role gates, disabled or beta/internal/admin feature
flags, GraphQL mutations/subscriptions, WebSocket
endpoints/namespaces (privileged events rank higher),
non-production API bases (staging/dev/internal/localhost), and
secret-like material. Every hypothesis comes back
`finding: false`, `severity: null`, `touchAllowed: false`,
with an observation, a falsifier (current pinned source/docs
showing the surface absent, server-side guarded on every
sibling, or the key class publishable by design), a next check
routed to the earlier rounds (scope decision r351, sibling diff
r353, notebook r354), and a triage priority that is explicitly
not a severity. `findings` is always empty; confirmation
belongs to the r237 pre-draft gate + r299 evidence receipt +
r300 blind falsifier elsewhere — a bundle naming a route proves
neither reachability nor a missing guard.

Out-of-scope items are context only, never hypothesized, and
excluded from the honest denominator (their secret-like values
are still redacted); unknown-scope items are hypothesized but
flagged `needsScopeDecision` and counted unreachable until the
official scope page decides them. Honest denominator = in-scope
+ unknown-scope items + missing artifact kinds + the
always-unreachable `private-duplicates` group (same honesty
rule as r351–r355); settled = in-scope inventory with nothing
to chase.

## Fail-closed rules

- Unpinned artifact, empty pin ref, non-hex/short sha256, or
  content whose sha256 differs from the pin: throw. Surface you
  cannot pin is not evidence.
- Active acquisition source, binary/oversized content, secret
  material in echoed metadata: throw.
- Caller-supplied `finding`/`severity`/`confirmed`/`status`/
  `touchAllowed` (artifact or top level), unknown
  field/kind/enum, duplicate artifact id, empty content: throw.
  Nobody self-promotes mined surface into a confirmed finding.

## Fixture results

Mixed bundle (4 artifacts: JS bundle, JSON config, HTML,
OpenAPI; 26 items across all eight categories): 15 hypotheses
(7 high priority — admin impersonate route, legacy export
route, admin + staff role gates, `admin:alert` socket event,
staging API base, redacted secret-like value), flag
`betaSearch` conflicting enabled/disabled across bundle and
config, denominator 29, 0 findings, no secret value anywhere
in the output. Public clean bundle: 6 inventory items
(public route, user role, enabled flag, GraphQL query,
production API base, publishable key), 0 hypotheses, CLI
exit 1. Unknown-scope bundle: 2 hypotheses flagged
`needsScopeDecision`. Out-of-scope partner bundle: 2
context-only items, secret redacted, 0 hypotheses.

Recall 44/44, FP 12 unchanged (no detector touched). Suite and
crossref measured at commit time; see CHANGELOG r356.
