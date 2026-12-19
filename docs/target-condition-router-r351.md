# Target-condition router — round 351 (20 Dec 2026)

First round of the r351–r359 hunter-methodology adoption the user
authorized 20 Dec 2026 (zseano/Jhaddix/NahamSec principles,
reimplemented — no third-party text, code, or toolchain copied).
Local lab only: no target contacted, no scanner, no account, no
submit.

## What was built

- `src/analysis/target-condition-router.js` — pure
  `routeTarget(input)`, zero I/O, zero network. Input is the
  target's conditions as read verbatim from the official program
  page: scope status + safe harbor, source availability, account
  route + count, capital requirement + submit fee, AI rule,
  automation rule + rate limit, hunting authorization, and the
  surface list (source/package/contract/web/api/mobile/extension/
  infra).
- `scripts/target-condition-router.cjs` — offline CLI
  (`--input target.json [--case <name>]`, freeze-gated like the
  other scripts). Exit 0 routed, 1 no-go, 2 usage/IO error.
- `tests/target-condition-router.test.js` (13 tests) +
  `tests/fixtures/target-condition-router-r351.json` (7 synthetic
  cases shaped after prior-round patterns, generic names).

## Output

- `mode`: `source-audit` | `manual-two-account` |
  `manual-single-account` | `recon-only` | `no-go`, with a
  one-line `verdictReason`.
- `denominator`: initial coverage groups, one per surface plus an
  always-unreachable `private-duplicates` group, each
  reachable/unreachable/blocked with its reason — so a round starts
  with the honest denominator instead of reconstructing it after.
- `evidenceNeeded`: every unknown/unstated condition turned into a
  concrete verification item (scope verbatim, safe-harbor wording,
  AI rule, automation/rate rule, capital, source pin, account
  route, own-validation evidence when the program requires it).
- `huntingLimits`: live-hunting allowed or the exact blocks,
  automation limit, rate limit, and standing conditions (own
  accounts only, no scanner unless explicitly allowed, stop at
  out-of-scope/third-party data).
- `submitAllowed`: separate from hunting — a source audit may run
  while submit stays blocked.

## Fail-closed rules

- AI prohibited → hard `no-go` (`AI_PROHIBITED`), however good the
  surface (r349 pattern).
- Capital required, paid account, or non-refundable submit fee →
  hard `no-go` (standing skip-capital rule, 17 Dec 2026).
- Scope not verified verbatim → `recon-only`; an aggregator summary
  never routes to an audit claim.
- AI rule unstated/unknown → live hunting and submit blocked;
  local source reading may proceed with the block recorded
  (r347 pattern).
- Automation unstated/unknown → manual-only assumed; prohibited /
  manual-only → manual-only, no scanner ever.
- Live hunting needs all of: verified scope, explicit safe
  harbor, AI rule not unstated, legitimate account, and the user's
  hunting word. Any one missing blocks hunting while leaving
  source/recon routes open.
- Unknown is never permissive; invalid input (unknown field/enum,
  duplicate surface id, negative count) throws loud.

## Fixture results

Public packages + AI allowed-with-validation → `source-audit`
(submit allowed, own-validation evidence required); anti-AI →
`no-go`; capital/paid/non-refundable → `no-go` with both blocker
codes; closed source + two free accounts + all gates green →
`manual-two-account` at the stated 5 req/s; AI-unstated extension
→ `source-audit` with web unreachable and submit blocked;
unverified scope → `recon-only`; closed source + no account →
`no-go`.

Recall 44/44, FP 12 unchanged (no detector touched). Suite and
crossref measured at commit time; see CHANGELOG r351.
