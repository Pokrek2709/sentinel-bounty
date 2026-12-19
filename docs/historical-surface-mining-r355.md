# Historical surface mining — round 355 (20 Dec 2026)

Fifth round of the r351–r359 hunter-methodology adoption the user
authorized 20 Dec 2026 (zseano/Jhaddix/NahamSec principles,
reimplemented — no third-party text, code, or toolchain copied).
Local lab only: no target contacted, no scanner, no account, no
submit. Builds on r351 (how a target may be worked), r352 (what
the program consists of), r353 (how a feature flows per sibling),
and r354 (where unproven candidates are kept): r355 mines
*history* — the artifacts the operator already holds locally —
for surface that may still be alive after the team moved on.

## What was built

- `src/analysis/historical-surface-mining.js` — pure
  `buildHistoricalSurfaceMining(input)`, zero I/O, zero network.
  The caller supplies pinned artifact content plus the signals
  mined from it; the module verifies every pin, classifies every
  signal, and returns hypotheses with next checks.
- `scripts/historical-surface-mining.cjs` — offline CLI
  (`--input mining.json [--case <name>]`, freeze-gated like the
  other scripts). Exit 0 built with at least one hypothesis,
  1 built but every signal settled/context-only, 2 usage/IO/
  validation error.
- `tests/historical-surface-mining.test.js` (15 tests) +
  `tests/fixtures/historical-surface-mining-r355.json` (4 synthetic
  cases: mixed history across all five artifact kinds, settled
  history, unknown-scope history, bare guard removal).

## Pinned artifacts only

History is evidence only when it is pinned. Each artifact is one
of `changelog`, `release-diff`, `advisory`, `docs-archive`, or
`package-version`, and must carry `pin: {ref, sha256}` plus the
`content` itself; the module recomputes the sha256 and throws on
an unpinned artifact, a malformed pin, or any hash mismatch.
Artifact kinds with no pinned artifact are named in
`missingArtifactKinds` and counted unreachable in the denominator
— partial history coverage is stated, never silently assumed
complete. A pinned artifact with no signals mined from it warns.

## Signals become hypotheses, never findings

Each signal names its artifact, kind, surface, and detail, with
`scope` (`in`/`unknown`/`out`, default `unknown`) and
`presentInCurrent` (`present`/`absent`/`unknown`, default
`unknown` — history saying it existed is not evidence it is gone).
Four kinds can seed a hypothesis: `guard-removal` (a check
dropped in a release, no replacement named), `new-feature`
(fresh surface, untested by construction), `legacy-endpoint`
(old route still documented or routed), and `unpatched-sibling`
(a patch that reached one sibling; `siblingOf` names the patched
surface and is required). `patch-landed`, `version-bump`, and
`docs-mention` are context that explains history. Every
hypothesis comes back `finding: false`, `severity: null`,
`touchAllowed: false`, with an observation, a falsifier (current
pinned source/docs showing the surface absent, guarded, or
patched on every sibling), a next check routed to the earlier
rounds (scope decision r351, sibling diff r353, notebook r354),
and a triage priority — guard removals and unpatched siblings
first — that is explicitly not a severity. `findings` is always
empty; confirmation belongs to the r237 pre-draft gate + r299
evidence receipt + r300 blind falsifier elsewhere.

A hypothesis signal is *settled* when history itself closes it:
the surface is `absent` from current, or the sibling did get
patched (`patchedIn`). Out-of-scope signals are context only,
never hypothesized, and excluded from the honest denominator;
unknown-scope signals are hypothesized but flagged
`needsScopeDecision` and counted unreachable until the official
scope page decides them. A `patch-landed` signal whose component
has no sibling check recorded warns — that is exactly how an
unpatched sibling hides. Honest denominator = in-scope +
unknown-scope signals + missing artifact kinds + the
always-unreachable `private-duplicates` group (same honesty rule
as r351–r354).

## Fail-closed rules

- Unpinned artifact, empty pin ref, non-hex/short sha256, or
  content whose sha256 differs from the pin: throw. History you
  cannot pin is not evidence.
- Caller-supplied `finding`/`severity`/`confirmed`/`status`/
  `touchAllowed` (signal or top level), unknown field/kind/enum,
  duplicate artifact/signal id, signal referencing an unknown
  artifact, empty detail/surface: throw. Nobody self-promotes a
  historical signal into a confirmed finding.
- `unpatched-sibling` without `siblingOf`, `siblingOf` on any
  other kind, or `patchedIn` contradicting
  `presentInCurrent: present` on a sibling: throw.

## Fixture results

Mixed history (5 artifacts, one per kind; 7 signals): 4
hypotheses (guard removal + unpatched mobile sibling high
priority, new share-sheet feature, legacy export endpoint), 2
settled/context in scope (patch landed, version bump), 1
out-of-scope docs mention context-only, denominator 7, 0
findings. Settled history: legacy endpoint absent + sibling
patched + version bump = 0 hypotheses, CLI exit 1, 3 artifact
kinds missing and counted unreachable. Unknown-scope history:
1 hypothesis flagged `needsScopeDecision`, 4 kinds missing.
Bare guard removal: 1 high-priority hypothesis.

Recall 44/44, FP 12 unchanged (no detector touched). Suite and
crossref measured at commit time; see CHANGELOG r355.
