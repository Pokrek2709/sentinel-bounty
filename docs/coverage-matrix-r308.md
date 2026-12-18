# Coverage denominator ter-anchor (round 308, 17 Dec 2026)

Round 1 of the r308–r313 ARTEX / Decepticon / ARTEX-Ultra
idea-adoption sequence approved by the user 17 Dec 2026
("Adopsi ke skill sentinel bounty"). Local lab only: no target
contacted, no login/submit/scanner/X, no transaction.

## What was adopted, what was rejected

Adopted as an idea only, reimplemented from scratch (no AGPL
code copied): coverage is measured against an anchored
denominator — in-scope assets × problem domains — and a
negative result is a recorded, evidence-pinned cell, not an
absence. Rejected and NOT implemented: installing/running
ARTEX, Decepticon, ARTEX-Ultra or Phantom32; copying AGPL
code; offensive C2 / lateral-movement / privilege-escalation
chains; Kali scanners; MITM browser-session capture;
wireless/hardware attacks; paid LLM APIs.

## Why

r286 forces every surface to be enumerated and r301 turns gaps
into work orders, but neither fixes the denominator. "90%
covered" over a denominator chosen after the fact is
unfalsifiable: shrink the asset list or drop a domain and the
percentage rises without any testing. A negative result that
lives only in prose ("checked, nothing there") is
indistinguishable from never having looked.

## The matrix

`src/analysis/coverage-matrix.js` + CLI
`scripts/coverage-matrix.cjs` (exit 0 complete, 1
incomplete/invalid, 2 usage/IO). `buildCoverageMatrix` takes
`{target, anchor:{source, recordedAt}, assets, domains, cells}`:

- the anchor pins where the scope was read and when, plus a
  SHA-256 hash of the sorted in-scope asset/domain ids;
  `verifyCoverageAnchor` detects later denominator drift —
  coverage across different denominators is not comparable,
  re-anchor explicitly instead;
- excluded assets leave the denominator only with a stated
  `exclusionReason`, and stay listed; denominator 0 is
  undefined coverage, never 100%;
- every in-scope asset × domain cell is one of
  `tested-positive`, `tested-negative`, `unreachable`
  (reason required), `pending`, or implicit `missing`;
- tested cells — negative included — require an evidence pin
  and a method; a negative without a pin throws;
- cells naming assets/domains outside the anchored lists, or
  testing an excluded asset, throw: testing outside the
  denominator does not raise coverage;
- `coverageRatio` = tested / denominator,
  `accountedRatio` adds unreachable; `canClaimHonestlyEmpty`
  only when the whole denominator is accounted for and no
  cell is positive;
- `deriveCoverageWorkOrders` turns missing/pending cells into
  r301-shaped work orders (validated by r301
  `validateWorkOrders`), priority from stated domain rules
  (access-control/accounting/oracle/reentrancy/auth-session
  high, input-validation/crypto/config-governance/logic
  medium, dos/info-disclosure low);
- `renderCoverageMarkdown` renders the matrix table with the
  anchor and counts.

## Validation and limits

8 new tests: denominator arithmetic with excluded assets,
honestly-empty allowed/blocked (positive cell), unanchored and
denominator-shrinking input fail-closed, tested-without-pin /
unknown / excluded / duplicate cells throw, anchor drift,
gap work orders, CLI exit codes. Lab/synthetic fixtures only —
the matrix measures recorded testing against a recorded
denominator; it cannot prove a cell was tested well, only
that the claim is pinned, counted, and comparable. Field
validation waits for a real audit round to carry a matrix.

Also in this round: docs-index/SKILL anchors for the r302–r307
audit/recon docs, which were missing — measured baseline at
r307 was crossref 6/8, not 8/8 as previously recorded.

## Round 326 addendum — unreachable mitigation + reporting rules

Field rounds landed large unreachable remainders (Intmax
r314 10/56, r317 12/56, Keeper r318 15/56, Maxy r315 16/32,
Superstate r316 23/56) recorded only as reason strings. Since
r326 an unreachable cell additionally requires a cause class
and a recorded attempt at all six public alternative sources
in fixed order (explorer verified source, official docs,
public IDL/ABI, release artifact, package registry, audit
archive) before it may be declared unreachable; clean claims
are banned while unreachable > 0; honestly-empty must name
denominator + unreachable in the same sentence; elevated
(>25%) requires escalation, dominant (>=50%) blocks
honestly-empty. Full procedure:
`docs/unreachable-denominator-mitigation-r326.md`.
