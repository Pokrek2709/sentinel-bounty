# Web2 funds lab (round 271, 2026-12-16)

Last round of the user-authorised r266–r271 gap-closure sequence.
Local lab only: no live target, no hunting, no submit.

## Gap

Web2 field tests so far (Hookdeck r245–r247, Ticko testnet
r249–r250) came back empty, and the funds-bearing shapes were
never exercised: the watchlist programs (Bullpen, WhiteBIT,
Flexa) sit behind an explicit risk decision partly because the
method is unproven where money moves. Ticko r250 also left a
conditional-overcommit candidate (margin not frozen at placement)
with trigger-time exploitability unproven.

## What was built

`lab/web2-funds-lab.js`: three vulnerable/safe twin scenarios,
deterministic gate for the race (r260 pattern):

- balance-race: check-then-debit across an await overdraws
  (100 → −60, both withdrawals 200); atomic debit admits one
  (200/409, balance 20).
- funds-idor-sibling: B transfers 500 out of A's wallet by id
  when the sibling endpoint lacks the ownership check the seed
  endpoint has; checked twin returns 403, balances untouched.
- conditional-overcommit: three 80-notional conditionals against
  100 balance commit 240 without margin freeze (the Ticko shape,
  now with a discriminating lab witness); freezing at placement
  admits one (200/409/409, committed 80).

Measured 3/3 discriminating.

## Limits

Lab metric, not field skill: in-process twins prove the evidence
pattern (differential balances, sibling readback, committed-vs-
balance arithmetic), not that any live program has these flaws.
Production-funds hunting still needs the user's explicit risk
decision per program. Recall 43/43, FP 12 unchanged.
