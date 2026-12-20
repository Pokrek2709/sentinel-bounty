# r361 — Gap closure: directory artifact inventory + shared program facts (20 Dec 2026)

On the user's word "Perbaiki celah r356-r357 dulu": the two gaps the
r360 Mattermost field test proved, fixed and re-tested on the same
case. Local lab only; no hunting, account, submit, email, or X.
The r282 smell score is untouched (its partial-signal calibration
is a separate gap).

## Gap 1 — r356 miner depended on operator-supplied samples

r360: 4 items from a hand-supplied sample, while the clone held
4,518 webapp TS/TSX files the miner never inventoried.

`src/analysis/local-artifact-inventory.js` walks a local directory
the operator already holds (pinned clone, lab only, target code
read as text, never executed), turns every in-bounds file into a
pinned artifact (`pin.ref = <pinRef>:<relpath>`, sha256 of exact
content), and feeds the r356 miner. CLI:
`bundle-artifact-miner.cjs --dir <tree> --pin-ref <commit>
[--scope in|unknown|out] [--exclude-tests] [--max-files N]
[--max-file-bytes N]`.

- Bounds fail closed: file count (default 10,000) and total bytes
  (64 MiB) throw, never silently truncate; a single oversized
  (>1 MB default), binary, empty, or symlinked file is skipped,
  named, and counted unreachable in the denominator. Symlinks are
  never followed. Unsupported extensions and excluded dirs
  (`node_modules`, `.git`, …) are listed, not counted as claimed
  surface. Traversal is sorted: same tree, byte-identical output.
- New artifact kind `source-file`; `expectedArtifactKinds` lets a
  directory inventory declare its own coverage expectation instead
  of being penalized for lacking a source map.
- TS/TSX source patterns the bundle patterns missed, taken from
  the real Mattermost webapp shapes: route-builder suffixes
  (`` `${Client4.getBaseRoute()}/channels/${id}/members` `` →
  `getBaseRoute()/channels/:id/members`, `getUserRoute(id) +
  '/custom_profile_attributes'`), `Permissions.CREATE_POST`
  constants, role literals (`'system_admin'`), flag reads
  (`getFeatureFlagValue(state, 'X')`, `config.FeatureFlagX`,
  `FeatureFlags.IsXEnabled()`), and `WebSocketEvents.Posted`.
  Permission-constant hypotheses are triage-normal unless
  admin-like; provenance id lists cap at 25 with an honest
  `artifactCount`.
- Secret-like values keep the r356 redaction: `[redacted]` +
  sha256 prefix + length, never echoed.

Mattermost re-run (clone pin `681411d0`,
`webapp/channels/src`, `--scope in --exclude-tests`): before 4
items / denominator 10 from one sample; after **934 items**
(route 344, parameter 94, role/permission 307, feature-flag 29,
websocket 95, api-base 60, secret-like 5 redacted, graphql 0),
93 hypotheses (25 high), 3,108 files mined of 8,605 seen,
1,449 skipped files counted in the denominator (1,439 test files
excluded by flag, oversized/empty rest), honest denominator
2,385 (841 settled). Limits, honestly: the `@mattermost/client`
package is outside the sparse clone, so `getBaseRoute()`'s value
(`/api/v4`) is named only where literal — builder routes carry
the builder name, not a resolved base; most API surface hides
behind `Client4.*` method calls (589 distinct), which are not
invented into routes; role inventory includes ARIA-style noise
(`role: 'alert'`); 5 secret-like hits (incl. test helpers) are
hash-only hypotheses to classify publishable/dummy, not findings.

## Gap 2 — r357 heat-map re-asked facts the r351 router knew

r360: router verified capital none / fee none / AI unstated /
mode `source-audit`; heat-map still answered `needs-evidence`
because its own input had no `capitalRequired`.

`src/analysis/program-facts.js` is the one shared record: capital,
submit fee, AI policy, automation, scope/safe-harbor, source and
account availability, router mode + blockers (computed by r351,
never caller-claimed), and the r282 smell *signals* (score still
computed by `scoreTarget` at consumption, never carried). The
router emits `programFacts` in its output; `buildProgramFacts`
builds it directly. The heat-map accepts `programFacts` (CLI:
`--router-input <router.json>` or `--program-facts <facts.json>`);
explicit input contradicting the record throws, applied fields
are reported as provenance. Capital derivation: required / paid
account / non-refundable fee → `true`; requirement and fee both
verified none → `false`; anything else (incl. refundable fee) →
`unknown`, never free.

Verdict ladder, two changes: a computed smell-`skip` is a decided
rejection and now outranks health-confidence `needs-evidence`
(unknown health cannot un-skip a program); AI unstated with a
router `source-audit` verdict no longer blocks selecting the next
*source-reading* path — the hunting/submit block is recorded on
the gate and the path is marked source-audit-only, exactly what
r351 allowed. Without that router verdict, unstated stays
`needs-evidence`. Router `no-go`/`recon-only` verdicts bind the
heat-map.

Mattermost re-run (r360 inputs verbatim, fixture
`tests/fixtures/gap-closure-r361.json`): before `needs-evidence`
(capital unknown); after **`program-skip`** — smell 18 skip at
confidence 0.50, capital/smell applied from the shared record,
`plugin-ai` still ranked eligible for the record, no path
selected, `findings: []`. A reasoned rejection from facts, not a
selection and not needs-evidence.

## Verification

15 new tests (`tests/program-facts-r361.test.js`,
`tests/local-artifact-inventory.test.js`) plus the r356/r357/r351
suites unchanged. Full suite, recall, FP, and crossref are
measured in the round report (`capability-report-r361.md`);
detectors untouched.
