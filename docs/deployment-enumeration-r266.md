# Full deployment enumeration (round 266, 2026-12-16)

First round of the user-authorised r266–r271 gap-closure sequence
(16 Dec 2026 18:33 WIB). Local lab / read-only only: no submit, no
new live target, no transaction.

## Gap

The Wormhole audits r262–r265 sampled deployment configuration
(Ethereum core bridge `0x98f3c9e6E3fAce36bAAd05FE09d375Ef1464288B`,
chainId 2, guardian set index 7, cocok) and honestly recorded that
full per-chain enumeration was not done. Nothing mechanical stopped
a sampled read from being reported as an enumerated deployment.
Maxy r229 and PROM r253 already proved live configuration is where
real findings hide (timelock delay 0, 1-of-1 Safe, single-EOA
roles), so the enumeration itself needs a fail-closed verdict.

## What was built

`src/verification/deployment-enumeration.js` (offline: no network,
no subprocess, no fs) plus `liveEnumerationPlan()`:

- Input: an official address list with pinned source + date, per
  chain, per contract, each contract declaring its `requiredFields`;
  plus recorded readings (value, documented value, read time,
  source).
- Verdict per chain and overall (worst wins, r254 pattern):
  `flagged` a pinned reading contradicts its documented value;
  `unverified` a listed chain has no pinned official address, a
  required field has no pinned reading, or the address list itself
  is unpinned; `clean` only when every required field on every
  listed chain was read and matches.
- A reading for a chain/contract/field outside the official list is
  reported as unlisted and never counts toward completeness:
  enumerating the wrong address set proves nothing about the right
  one.
- `liveEnumerationPlan()` prints one read-only line per required
  field and one pin-the-address line per unpinned chain, so a real
  round's enumeration is a checklist with no silent skips. Live
  reads stay outside the module under the round's own approval.

## Validation

Recorded Wormhole r265 fixture in
`tests/deployment-enumeration.test.js`: Ethereum clean, Solana and
Sui unverified (no pinned official address in that round),
enumeration overall `unverified`, coverage 3 chains listed / 1
clean / 2 of 2 fields read. Dangerous twins pinned: contradicted
reading flags, missing field unverified, reading without time/source
does not count, unpinned address list caps at unverified, unlisted
reading ignored-but-reported.

## Limits

The helper judges recorded readings; it does not fetch them, and a
complete enumeration still needs a round to run the printed plan
against every chain. Field choice per contract remains the
operator's judgement. Recall 43/43, FP 12 unchanged (detectors
untouched).
