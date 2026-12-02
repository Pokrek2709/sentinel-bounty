# Release process v1 (round 98)

How a release of the sentinel-bounty skill is cut, what the
version numbers mean, and what v1.0.0 contains. For operators
cutting a release and reviewers checking that a tag means what it
says.

## How a release is cut

1. Rounds land on `main` with a CHANGELOG entry each, under
   `## [Unreleased]`, in the round's own commit.
2. Decide the version (see the numbering rules below).
3. Move the entries for the rounds in the release out of
   `[Unreleased]` into a `## [x.y.z] — YYYY-MM-DD` section, newest
   round first, verbatim — a release section is a record, not a
   rewrite.
4. Bump `package.json` `version` to the release version, so the
   tag line and the package agree.
5. Run the full suite (`npm test`, 0 fail), the win32 simulation,
   and `verify-install` (11/11 since round 99). A release never
   ships on a red suite.
6. Commit the release (CHANGELOG + version bump + any last
   packaging changes) with a `feat(round-N)` / `chore(release)`
   message naming the version.
7. Create an annotated tag `vX.Y.Z` on the release commit, with a
   message describing what the release contains.
8. Push the commit and the tag, then verify both from the remote
   (`git ls-remote` for HEAD and for the tag) — a tag is not
   released until the remote shows it.

`[Unreleased]` stays as a header with nothing under it between
releases; the next round's entry repopulates it.

## Version numbering

The release line is `v0.x`, pre-1.0, following semver for a 0.x
line:

- **MINOR** (`0.1.0` → `0.2.0`) when the release adds capability
  in a backward-compatible way — the normal case for a round that
  builds a feature.
- **PATCH** (`0.2.0` → `0.2.1`) when the release is fixes only,
  with no new capability.
- **MAJOR stays 0** until a first real fetch against a real
  registered target is done. 1.0.0 before that would claim a
  stability the project does not have: the fetch path is built
  and drilled (rounds 93–94) but unproven against a real target.
  The former Meta integration items are parked (round 102, see
  `docs/meta-integration-deferred-v1.md`) and are not part of
  the 1.0 gate; F0/F1 completion is judged on local scope only.

Update 2026-12-02: the gate is met — the first real fetch succeeded in round 127 and was confirmed by real fetches in rounds 138, 140, and 142 — so v1.0.0 is cut, closing the 0.x line. The rules above describe the 0.x line's history.

Three other `1.0.0` numbers in the repo are NOT the release
version and must not be confused with it:

- `package.json` said `1.0.0` before round 98 — the pre-tagging
  internal version, matching the PRD. Round 98 aligns it to the
  release line (0.2.0); the PRD's `Version: 1.0.0` is a frozen
  2026-11-26 snapshot and is left as it is, not rewritten.
- `config/environment-tools.json` `version: 1.0.0` is the tool
  config schema version.
- `src/environment/checker.js` `reportVersion: '1.0.0'` is the
  check-env report format version, and `POLICY_VERSION = '1.0.0'`
  (`docs/policy-versioning-v1.md`) is the F6 decision-set
  version. Both track their own thing, not the release.

## The [1.0.0] CHANGELOG section

The CHANGELOG section headed `## [1.0.0] — 2026-11-26` was
written before the release-tag line existed. It narrates rounds
1–32 (head commit `f42c61b`, 2026-11-25, verified present in
history after the clone was deepened in round 98) and was never
a tagged release — the first tagged release is v0.1.0 (round 90,
commit `c4c9060`). Round 98 retitles that section
`Pre-release baseline — rounds 1–32` and records this note on
it, without rewriting its content: the `1.0.0` label predates
the tag line and must not be read as a release version. The tagged v1.0.0 (2026-12-02) is a different section; see its release notes below.

## Release notes — v1.0.0 (2026-12-02)

The first 1.0 release, on the release-packaging commit. It covers rounds 122–142 — the first-real-fetch stretch, the detector-breadth continuation, and the phase-tail closure that takes F0–F8 to 100% on local-scope criteria. The 1.0 gate — a first real fetch against a real registered target — is met in round 127 and confirmed by real fetches in rounds 138, 140, and 142.

- **Round 122** — `tainted-redos` crash fix (one-line guard in the taint engine; redos findings 935 → 937, both false positives).
- **Round 123** — windows-test fake-unzip fixture fix, repair round 1 (dual `unzip` + `unzip.cmd` fake; CI still red).
- **Round 124** — windows-test PATH shadowing fix, repair round 2 (`PATH = binDir` alone).
- **Round 125** — windows-test fake-unzip.exe fix, repair round 3 (the `.exe` fake maps to UNZIP_FAILED).
- **Round 126** — first real fetch (Merkl) environmentally blocked by egress CGNAT; the Track C submission-report standard is recorded.
- **Round 127** — proxy-aware fetch mode, second-pass review fixes, and the FIRST REAL FETCH (Merkl, 2 files, blob-SHA-verified); F4 reaches 100% and the 1.0 gate opens.
- **Round 128** — Solidity subset parser tolerates inline assembly; the access-control detector recognizes delegated guards; Merkl regression fixtures.
- **Round 129** — Merkl deep pass on `DistributionCreator` (720 lines), honestly empty.
- **Round 130** — `tainted-py-command-execution` (second Python detector); the shared Python taint engine is extracted.
- **Round 131** — Aave v3.7.0 audit (test-only), honestly empty; six Solidity parser gaps closed.
- **Round 132** — `tainted-py-eval-exec` (third Python detector); the bare-name vs alias rule is fixed.
- **Round 133** — `tainted-php-command-execution` (third PHP detector); PHP analyzer case-insensitivity and the backtick sink shape.
- **Round 134** — Symbiotic Core V2 audit (test-only), honestly empty; four Solidity parser gaps closed.
- **Round 135** — `tainted-php-file-upload` + `tainted-php-sql-injection` (fourth + fifth PHP detectors); the PHP parser braceless-suite gap is closed.
- **Round 136** — no entry: the round is parked (Ethena fetch blocked by approval-card timeouts, 0/6 fetched); superseded by round 138's curl+proxy path.
- **Round 137** — `tainted-py-ssrf` + `tainted-php-path-traversal` (fourth Python + sixth PHP detectors); the shared Python analyzer import-binding fix.
- **Round 138** — Ethena USDe audit (test-only), honestly empty; the curl+proxy alternative fetch path (6/6 files SHA-verified).
- **Round 139** — `solidity-unchecked-erc20-transfer` + `tainted-py-xpath` (eleventh Solidity + fifth Python detectors); detectors total 40.
- **Round 140** — no CHANGELOG entry (process miss, same class as round 141 before round 142): Usual UsualM audit (test-only), honestly empty; only UsualM fetchable (1 of 16 contracts).
- **Round 141** — ratification of the NIM minimax AI verifier (F6) + closure of the F7 reporting tail; F0–F8 all reach 100% locally.
- **Round 142** — SSV Network audit (test-only), honestly empty; the O-1 reentrancy candidate is killed by a Foundry PoC (STATICCALL).
- **Release packaging** — this document, the CHANGELOG restructure, the version bump to 1.0.0, the annotated tag `v1.0.0`.

What is still NOT in any release: Rust detectors (round 143+, after v1.0.0 by the user's 2 Dec decision); the former Meta integration items stay parked (round 102); the `sentinel fetch` card path is still unproven (curl+proxy is the proven fetch path).

## Release notes — v0.3.0 (2026-11-29)

The third tagged release, on the round-121 commit. It covers
rounds 99–120 — the detector-breadth stretch and the two
infrastructure rounds that closed it:

- **Round 99** — CI hardening for the four-red-run saga: the
  Windows-simulation preload is committed as
  `scripts/fake-win32.cjs`, a `ci-guards.yml` workflow runs the
  suite, the simulation, `verify-install`, and the changelog
  rule on every push, and a pre-push gate (`npm run pre-push`)
  runs the same four steps locally; `verify-install` grows
  from 10 checks to 11. No capability change.
- **Round 100** — the second AST detector,
  `tainted-command-execution` (child_process sinks, first
  argument judged, intra-procedural, no sanitizer or import
  resolution yet).
- **Round 101** — the shared taint engine
  (`src/detection/taint-engine.js`): inter-procedural taint
  (call graph, return values, recursion set, depth cap 8,
  memoization) and sanitizer modeling (Number / parseInt /
  parseFloat / Boolean cleanse); the two AST detectors become
  thin wrappers.
- **Round 102** — the Meta integration items are parked (user
  decision 28 Nov 2026), not deleted, in
  `docs/meta-integration-deferred-v1.md`; F0/F1/F2/F3/F8 reach
  100% on local-scope criteria (criteria change, no new
  capability). The 1.0 gate now rests on a first real fetch
  only.
- **Round 103** — `tainted-sql` (10 driver sinks), the first
  detector built on the shared engine without touching it.
- **Round 104** — `tainted-xss` (assignment sinks, method
  sinks, per-sink judged-argument index), the first round to
  extend the shared engine for a new sink shape.
- **Round 105** — `tainted-ssti`, `tainted-path-traversal`,
  and `tainted-ssrf`, plus the bare-name alias fix
  (`aliasSinkOf`).
- **Round 106** — import resolution (require/ESM) on the
  shared engine, for all seven parser-based detectors at
  once, with per-detector import tables.
- **Round 107** — `tainted-ldap`, `tainted-xpath`, and
  `tainted-open-redirect`, all thin wrappers with no engine
  change.
- **Round 108** — the second language: a hand-written
  stdlib-only Solidity subset parser plus
  `solidity-reentrancy`. F5 ~99% → 100%.
- **Round 109** — `solidity-access-control` and
  `solidity-unprotected-initializer` on the shared guard rule
  (`sol-guards.js`); the parser records `visibility` and
  parses `revert` statements.
- **Round 110** — `solidity-rounding`, `solidity-tx-origin`,
  and `solidity-weak-randomness`, sharing the
  `renderExpression` evidence renderer; modifier bodies are
  kept on the contract.
- **Round 111** — `solidity-oracle-dependence` and
  `solidity-signature-replay`, sharing name-based assignment
  tracking (and the declarator-initial-value fix it
  exposed).
- **Round 112** — `solidity-unchecked-call` and
  `solidity-cross-function-reentrancy`; the Solidity detector
  set is complete (10).
- **Round 113** — `tainted-xxe` and `tainted-redos`; the
  engine gains the `dangerousOptions` gate and
  `new`-expression sink checks.
- **Round 114** — `tainted-prototype-pollution`, the last
  JavaScript class on the map; four engine extensions
  (`argIndexFrom`, `flagAssignmentKeys`,
  `flagTaintedSpread`, `nullProtoTargetSafe`) and the
  bare-sink collision rule overturned (alias wins over bare
  sink).
- **Round 115** — the third language: a hand-written
  stdlib-only Python subset parser plus `tainted-pickle`
  (CWE-502). Total detectors 29.
- **Round 116** — the fourth language: a hand-written
  stdlib-only PHP subset parser plus `tainted-include`
  (CWE-98) and `tainted-unserialize` (CWE-502). Total
  detectors 31.
- **Round 117** — the AI verifier on the free NVIDIA NIM
  model (`sentinel detect --ai-verify`, annotation-only,
  default OFF, `POLICY_VERSION` unchanged).
- **Round 118** — phase-tail closure for F2, F3, F7, and F8:
  30 new tests, coverage 95.07% → 97.36% lines, and two real
  bugs fixed (approval-gate validate-before-mutate,
  `validateFinding` numeric title).
- **Round 119** — Acorn 8.19.0 vendored behind the existing
  parser interface, replacing the hand-written JavaScript
  subset parser (the subset parser skipped 16 of the repo's
  own 200 files; Acorn parses 200/200).
- **Round 120** — performance and determinism: the
  shared-parse multi-detector `all-js` (2.76x vs the 13
  singles on the same code, 4.33x vs the pre-round singles,
  findings byte-identical) and the fresh-object Acorn adapter
  (overhead 128.5% → 28.1% over the raw parse); determinism
  pinned by `tests/determinism.test.js`.
- **Round 121** — this release's packaging (this document,
  the CHANGELOG restructure, the version bump, the annotated
  tag) and the clean-clone verification.

What is still NOT in any release: a first real fetch (needs the
user's word, a registered target, and a verified authorization
reference). It is recorded as the remaining work, not as shipped.
The former Meta integration items are parked (round 102, see
`docs/meta-integration-deferred-v1.md`) and are not part of any
release gate.

## Release notes — v0.2.0 (2026-11-28)

The second tagged release, on the round-98 commit. It covers
rounds 91–98 (round 92 made no code change — log verification
only — and has no entry):

- **Round 91** — the Windows run for `c4c9060`, diagnosed by
  name from the user-supplied log: one failing test
  (`environment-checker.test.js:71`, `docker --version` exits
  non-zero on the runner, so the probe reports `not_verified`),
  fixed test-only by accepting `not_verified` as a legitimate
  probe outcome.
- **Round 93** — the public-fetch invocation path: `sentinel
  target add/list/remove` and `sentinel fetch` (registration,
  preview, explicit human approval — interactive YA or a
  5-minute one-time token — SSRF guard, redirect never
  followed, metadata-only audit).
- **Round 94** — the activation drill: end-to-end chain,
  refusal matrix, kill-switch drill at every point including
  in-flight abort, and the operator runbook.
- **Round 95** — parser/taint scoping and the first AST-based
  detector, `tainted-deserialize` (stdlib-only JavaScript
  subset parser, intra-procedural taint; Acorn evaluated and
  not adopted).
- **Round 96** — F6 policy hardening: enforcement wired at
  report generation (false-positive exclusion first, then
  conservative semantic dedup), policy versioning
  (`POLICY_VERSION` 1.0.0), `sentinel policy`, and the AST
  evidence fallback.
- **Round 97** — F2/F3/F7/F8 tails: five pinned branches, the
  hyphen matcher fix, six stale docs corrected.
- **Round 98** — this release's packaging (this document, the
  CHANGELOG restructure, `verify-install` 7 → 10 checks) and
  local operator sessions (`sentinel session`, token /
  heartbeat / lease / rotation, fetch binding).

What is still NOT in any release: a first real fetch (needs the
user's word, a registered target, and a verified authorization
reference). It is recorded as the remaining work, not as shipped.
The former Meta integration items are parked (round 102, see
`docs/meta-integration-deferred-v1.md`) and are not part of any
release gate.

## Release notes — v0.1.0 (2026-11-28)

The first tagged release, on the round-90 commit (`c4c9060`).
It covers rounds 34–90: the kill switch and token lifecycle,
scope and policy, the detector set (stub plus five regex
detectors), validation and dedup, the report pipeline in six
formats, the public HTTP adapter groundwork, the F6 policies,
and the `asset_url` scrub. Rounds 1–32 are narrated in the
pre-release baseline section below it.
