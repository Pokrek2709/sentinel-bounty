# Passive asset graph + surface inventory — round 352 (20 Dec 2026)

Second round of the r351–r359 hunter-methodology adoption the user
authorized 20 Dec 2026 (zseano/Jhaddix/NahamSec principles,
reimplemented — no third-party text, code, or toolchain copied).
Local lab only: no target contacted, no scanner, no enumeration,
no account, no submit. Builds on the r351 target-condition
router: r351 decides *how* a target may be worked, r352 maps
*what the program consists of* before a round is spent.

## What was built

- `src/analysis/asset-graph.js` — pure `buildAssetGraph(input)`,
  zero I/O, zero network. Nodes: `program`, `domain`, `repo`,
  `package`, `api`, `mobile`, `extension`, `contract`, `docs`,
  `deployment`. Edges: `owned`, `calls`, `imports`, `deploys`,
  `shared-auth`, `shared-data`. Every node and edge must cite a
  passive source: `official-scope`, `official-docs`,
  `public-source`, `package-registry`, `store-listing`, or
  `deployment-registry`. Conditions mirror r351:
  `sourceAvailability`, `accountAvailability`, `accountCount`.
- `scripts/asset-graph.cjs` — offline CLI
  (`--input graph.json [--case <name>]`, freeze-gated like the
  other scripts). Exit 0 built with a reachable asset, 1 built
  but nothing reachable, 2 usage/IO/validation error.
- `tests/asset-graph.test.js` (13 tests) +
  `tests/fixtures/asset-graph-r352.json` (4 synthetic cases:
  mixed program with all ten node kinds, closed source + two
  accounts, public source + no account, unknown-scope-heavy).

## Inventory classes (per source/account condition)

- Source kinds (`repo`/`package`/`extension`/`contract`):
  `reachable-local` on public source, `reachable-local-partial`
  on partial, else `unreachable-source-closed`.
- Account kinds (`domain`/`api`/`mobile`): `reachable-manual`
  with a legitimate free/provided account route (two accounts
  note the cross-account route; r351 hunting gates still apply),
  else `unreachable-no-account`. A paid account is not a route.
- `docs` and `deployment`: `reachable-passive`,
  `touchAllowed: false` — passive reading / registry-state reads
  only, never touched from the lab.
- `out-of-scope`: `context-only`, `touchAllowed: false`, listed
  but excluded from the honest denominator.
- `unknown` scope: `unknown-scope`, context-only until the
  official scope page settles it, counted in the denominator as
  unreachable — never assumed in-scope.

## Output

- Enriched `nodes` (class, touchAllowed, reason) and `edges`
  (`boundary` when an edge crosses into out-of-scope,
  `trustBoundary` for in-scope `shared-auth`/`shared-data` —
  hypothesis seeds for later rounds, not findings).
- `inventory`: counts by kind and class, reachable / unreachable
  / context-only id lists, trust-boundary and boundary edge
  lists.
- `denominator`: honest total = in-scope + unknown-scope assets
  plus the always-unreachable `private-duplicates` group (same
  honesty rule as r351), split reachable/unreachable;
  out-of-scope context never inflates or deflates coverage.
- `warnings` / `gaps`: orphan nodes, boundary stop lines,
  in-scope nodes linked only from out-of-scope (re-verify the
  scope claim), unknown-scope verification items, closed-source
  and no-account gaps, deployments with no `deploys` edge
  (deployed-vs-source identity unmapped).

## Fail-closed rules

- Active sources (`scanner`, `enumeration`, `live-probe`,
  `brute-force`, `fuzzing`, `port-scan`, `active-recon`) are
  rejected loud on nodes and edges — the graph must not launder
  active recon into an inventory.
- The caller cannot self-authorize: a `touchAllowed` field in
  the input is an unknown-field error.
- Exactly one `program` root; duplicate node ids, duplicate
  edges, self-edges, edges to missing nodes, unknown
  kind/scope/source/field, and negative account counts all
  throw.

## Fixture results

Mixed program (public source, two accounts, all ten kinds, one
out-of-scope third-party auth, one unknown legacy domain):
9 reachable / honest denominator 11 (9 in-scope + 1 unknown +
private-duplicates), 2 trust-boundary edges, 1 boundary stop
line. Closed source + two accounts: domain/api/mobile manual,
repo unreachable-source-closed, denominator 6. Public source +
no account: repo/package/contract local, domain/api
unreachable-no-account, deployment passive, denominator 7.
Unknown-scope-heavy: 0 reachable, denominator 3, CLI exit 1.

Recall 44/44, FP 12 unchanged (no detector touched). Suite and
crossref measured at commit time; see CHANGELOG r352.
