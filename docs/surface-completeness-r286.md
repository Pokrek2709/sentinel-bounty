# Unwritten-surface completeness gate (round 286, 17 Dec 2026)

Round 5 of the r282–r290 experienced-hunter adaptation sequence
approved 17 Dec 2026. Local lab only: no target contacted, no
login/submit/scanner/X. Retrospective validation from round docs
only.

## Why

The written scope is never the whole surface. Maxy proved it in
the profitable direction: the published scope line named the
settlers, the verifier, the Solana program, the HTTP API and the
SDK — and the SDK alone (r230, maxy-labs 1.1.25, local audit)
produced 5 of the 12 submitted reports (3 High, 2 Low). A
contracts-only reading would have walked past the richest
surface on the target. Rysk (r278) and Zama (r279/r280) proved
the other direction: an honestly-empty verdict is only honest
with the remainder written down — Rysk's RFQ API/app/backend and
off-chain infra out of scope, Zama's coprocessor/KMS/relayer/
Gateway out of program scope with PauserSet membership and
FhevmECDSA recorded unread. Until now that remainder lived in
prose at the end of a round doc, where nothing stopped a later
summary from dropping it and calling the audit complete.

## What shipped

- `src/analysis/surface-completeness.js` — offline helper
  (`evaluateSurfaceCompleteness`, `renderSurfaceMarkdown`,
  `SURFACE_TEMPLATE`). Zero I/O, zero network.
- `scripts/surface-completeness.cjs` — CLI: `--template`,
  `--input <json> [--case <name>] [--phase verdict|recon]
  [--format json|markdown]`; exit 0 complete, 1 blocked,
  2 usage/IO.
- Integration with the r259 recon template:
  `RECON_TEMPLATE` now carries the mandatory-surface checklist,
  and `validateReconWithSurfaces(recon, surfaces)` in
  `src/verification/recon-scope.js` caps a siap-audit recon
  record to recon-lanjut while any mandatory surface is not
  even enumerated.
- `tests/fixtures/surface-cases-r286.json` +
  `tests/surface-completeness.test.js` — 14 discriminative
  tests.

## The gate

Every target goes through the same mandatory checklist, whether
or not the program's scope wording mentions the surface:
**contracts, frontend, api, sdk, relayer, keeper,
deploy-scripts, docs** — plus any extra surface the operator
discovered, judged by the same rules (a discovered surface
cannot be quietly dropped either). Per surface, exactly one
status:

- **assessed** (dinilai) — evidence pin required (round doc,
  sweep record, report ref). A bare "assessed" is an error.
- **unreachable** (tidak terjangkau) — reason required (out of
  program scope, no public source, needs a user step or risk
  decision, does not exist + how that was checked). Passes, but
  stays visible as a note on the verdict.
- **pending** (belum dinilai) — blocks. A reason explains the
  block; it does not lift it. Only assessing the surface or
  proving it unreachable does.

A mandatory surface with no entry at all reads `missing` and
blocks exactly like an explicit pending — fail-closed, because
the unwritten surface is the one this gate exists for. While
blocked, `canClaimComplete` and `canClaimHonestlyEmpty` are
false, and asserting `assertedClaim: "audit-complete"` or
`"honestly-empty"` over the block is an error naming every
blocker, not a warning.

Two phases, because the checklist is used twice. At **recon**
(r259 integration) complete means every mandatory surface is at
least enumerated; pending is legitimate only with a reason/plan
— assessing it is the audit round's job — and a missing surface
caps siap-audit to recon-lanjut. At **verdict** (end of audit)
complete means every surface is assessed or
unreachable-with-reason; pending blocks the claim. Recon-phase
completeness never grants the verdict claim.

## Retrospective validation

- **Maxy — SDK is mandatory, overall still blocked.** Contracts
  assessed (r219/r222/r223), SDK assessed (r230, 5 reports),
  relayer assessed (r223 designatedFiller), Solana program
  assessed as an extra surface (r231/r232), frontend/keeper/
  deploy-scripts unreachable with reasons — and the active HTTP
  API still pending behind an explicit user risk decision, so
  the gate blocks any blanket "Maxy audit complete" claim,
  matching the recorded state. Deleting the SDK line (the
  contracts-only reading) blocks on the SDK itself: the gate
  shows it was never optional.
- **Rysk — honestly-empty allowed, remainder as notes.** All 8
  mandatory surfaces addressed; frontend/api/sdk/relayer/keeper
  unreachable with the program-rule reasons (RFQ API/app/backend
  beyond ordinary use prohibited, off-chain infra out, 27
  contracts only), deploy-scripts assessed inside the r278
  sweep. The r278 honestly-empty verdict survives the gate, with
  its scope limits printed as notes instead of buried in prose.
- **Zama — recorded remainder blocks a blanket claim.** Host
  contracts and the generated FHE.sol SDK surface assessed,
  relayer unreachable (coprocessor/KMS/relayer/Gateway out of
  program scope) — but the r280 remainder (PauserSet membership
  not enumerable, FhevmECDSA unread) enters as pending extra
  surfaces and blocks an unqualified honestly-empty assertion.
  The honest claim is "empty on the assessed surfaces, remainder
  recorded", and now the gate says so mechanically.

Synthetic twins: complete target passes; flipping only the SDK
to pending blocks (with or without a reason); deleting the SDK
line blocks identically; SDK unreachable-with-reason passes with
the note visible; unreachable without reason and assessed
without evidence fail closed; a pending extra surface blocks;
duplicate surface, unknown status, and unknown claim throw.

## Limits

The gate judges the record, not the audit: an evidence pin can
point at a shallow review, an unreachable reason can be wrong
("no SDK" checked badly), and the mandatory list is a floor,
not a ceiling — a target can hide a surface nobody has named
yet, which is why discovered extras are first-class. It also
cannot judge depth inside a surface (contracts assessed may
still mean one contract of twenty-seven); per-surface depth
stays with the round doc, the r259 pins, and the r237 pre-draft
gate. What it removes is the silent omission: every surface is
assessed, unreachable-with-reason on the record, or visibly
blocking the claim.

## Metrics

Detectors untouched. Recall 43/43 re-measured, FP 12 unchanged
(no detector touched, FP harness not re-run), crossref 8/8,
suite 3,706 (3,701 pass / 5 skipped / 0 fail, +14 new).
