# Dependency-advisory reachability v1 (round 227)

The dependency pass deferred at round 224
(`docs/external-skills-evaluation-r224.md`: "Dependency-advisory
reachability (Cloudflare deps pass) not adopted; would need a
network step and its own approval"), built round 227 on the user's
word 2026-12-14 ("Jalankan r225 sampai r228", network step for this
round included). Idea adopted from the Cloudflare/netresearch
dependency checkpoint framing; implementation is our own, nothing
copied, no installer or package-manager script run.

Question it answers, per dependency of source we already hold or
audit: is the pinned version inside a public advisory's affected
range, and if so is the vulnerable code plausibly reachable from
the audited source — or is it a transitive/unused dependency whose
vulnerable function is never called? Output is candidates pinned
to import sites for manual review, never an automated verdict.

## Pieces

- `src/analysis/dependency-advisory.js` — pure functions, no
  network, no file system: dependency validation (pinned version
  required; ranges, URLs, unknown ecosystems refused), semver-shaped
  version comparison and range checks (OSV `introduced`/`fixed`/
  `last_affected` events, GitHub `vulnerable_version_range`
  expressions, explicit version lists), advisory normalization
  (OSV records, GitHub Advisory records, unified fixtures),
  textual import/symbol reachability scan over held source,
  manifest parsers (`package.json`, `requirements*.txt`, `go.mod`;
  exact pins only, unpinned entries flagged and skipped), and the
  live-query URL builder.
- `scripts/dependency-advisory.cjs` — CLI. Offline by default
  (manifest/deps file + advisory file + held source paths; URL
  paths refused). `--live` is the single network step, explicit
  opt-in per run.

## Live step bounds

- Unauthenticated **GET** only, to the public GitHub Advisory
  Database (`https://api.github.com/advisories`), one request per
  dependency, sending only `ecosystem` + `affects=<name>@<version>`
  — public package name and version, nothing else. No credentials,
  no user code, no secrets, no upload of any kind.
- Sequential with a pause between requests, capped at 25
  dependencies per run, 15 s timeout per request.
- **429 or rate-limit 403 stops the whole live pass immediately** —
  no retry, no lower-rate workaround. Dependencies not reached are
  reported as assessed without live records.
- A live run needs the operator's authorization for the round;
  `--live` is how that is expressed at run time. There is no
  default-on and no scheduled querying.

## Result classes (review order)

1. `vulnerable-reachable-candidate` — version in range, package
   imported, and at least one advisory-named affected symbol
   observed in use (named import, destructured require, or
   `alias.member`). Still `verdict: candidate-not-a-finding`.
2. `vulnerable-imported-reachability-unknown` — version in range,
   package imported, advisory names no affected functions/modules
   (the common GitHub Advisory case: `vulnerable_functions` is
   usually empty), so reachability cannot be narrowed statically.
3. `vulnerable-not-observed-reachable` — version in range but no
   import observed, or imported with none of the affected symbols
   observed. Wording is deliberate: not-observed is **not** proof
   of unreachability (dynamic import, reflection, re-export
   wrappers, generated code, a direct dependency calling into a
   transitive one).
4. `version-outside-affected-range` — advisory names the package,
   pinned version outside every affected range in the record.
5. `no-advisory-found` — no advisory in the records consulted.
   Advisory databases are incomplete; this is never a safety claim.

Every vulnerable class carries `candidate-not-a-finding`.
Promotion needs manual review of the advisory and the import
sites, a reachability argument a human signs, and the finding
gate / Track C checklist — exactly as before this helper existed.
A dependency advisory in a test/script-only dependency, or one
whose vulnerable path needs attacker-controlled input the audited
code never supplies, usually dies at the gate; record the kill.

## Usage

```text
node scripts/dependency-advisory.cjs --manifest requirements.txt \
  [--only aiohttp,requests] [--live] [--json] <held-source-path...>
node scripts/dependency-advisory.cjs --deps deps.json \
  --advisories advisories.json <held-source-path...>
```

`deps.json`: `[{name, version, ecosystem, direct?}]` (ecosystems:
npm, pip, go, maven, nuget, rubygems, composer, rust, erlang, pub,
actions; OSV spellings like PyPI accepted). Mark transitive
dependencies `direct: false` when the lockfile says so — a flat
`requirements.txt` freeze cannot distinguish direct from
transitive, and the helper does not pretend otherwise.

## Validation (round 227)

Offline tests (`tests/dependency-advisory.test.js`, 16 tests, no
network — the live fetcher is exercised with an injected fake):
synthetic advisory fixtures covering vulnerable+reachable,
vulnerable+imported-symbol-not-observed, vulnerable+not-imported
(transitive), vulnerable+imported-symbol-unknown, version outside
range, no advisory, GitHub/OSV record shapes, manifest parsers,
live-URL contents pinned to ecosystem+name@version, GET-only/no-
auth/stop-on-429 fetcher behavior, CLI offline end-to-end.

Live example (read-only, 5 GETs, no failures): five exact pins
from the round-215 Circle audit material
(`evm-cctp-contracts/requirements.txt`) against 91 held source
files. All five pinned versions are inside affected ranges
(79 advisory records returned):

| dependency | advisories | class | import sites in held source |
|---|---|---|---|
| aiohttp 3.8.1 | 61 (15 high / 30 medium / 16 low) | not-observed | none |
| urllib3 1.26.11 | 10 (7 high / 3 medium) | not-observed | none |
| certifi 2022.12.7 | 3 (1 critical / 1 high / 1 low) | not-observed | none |
| requests 2.28.1 | 4 (medium) | imported-unknown | `anvil/crosschainTransferITV2.py:7` |
| web3 6.20.3 | 1 (medium) | imported-unknown | 3 Python sites (anvil tests, scripts) |

Reading, honestly: these are test/script tooling pins in a
smart-contract repo, not production runtime dependencies of the
audited contracts; aiohttp/urllib3/certifi show no direct import
(consistent with transitive pins in a flat freeze); requests/web3
are imported only by integration-test/script code, and the GitHub
records name no vulnerable functions, so reachability stays
unknown without reading each advisory against those call sites.
No candidate here was promoted, drafted, or submitted — this was
a capability example over material already held, not a finding
against Circle.

The live pass also found a real defect, fixed with a regression
test: JS `require('web3')` in `docs/index.js` was counted as an
import site for the pip `web3` package. The scan now restricts
import sites to file extensions that can import from the
dependency's ecosystem (unknown extensions still scan).

## Limits

- Advisory databases are incomplete and lag disclosure; absence
  of an advisory proves nothing.
- Reachability is static and textual: comments count as observed
  (errs toward review), aliasing/re-export/dynamic dispatch can
  hide real use, and a transitive dependency's internal calls are
  invisible from the audited tree.
- Version comparison is semver-shaped; ecosystem schemes with
  epochs/post-releases/distro suffixes can misorder at boundaries
  — check boundary results against the advisory text.
- GitHub Advisory records rarely name vulnerable functions, so
  class 2 (imported-unknown) is the expected common case live;
  symbol-level narrowing mostly helps with OSV records that carry
  import/symbol data or hand-written fixtures.
- Only exact pins are assessed. Resolve lockfile versions first;
  a range in a manifest is not a version.
