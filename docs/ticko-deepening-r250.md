# Ticko testnet deepening (round 250, 16 Dec 2026) — no confirmed finding

Second live Ticko session, deepening the round-249 remainder
(sibling/sub-account authorization, oracle/mark logic,
liquidation/funding), on the user's own testnet account. Session
16 Dec 2026 14:15–14:20 WIB, manual only. **No confirmed finding,
nothing submitted, no email sent.** Three informational/low-grade
observations only. No production contact, no other user's account,
no real funds, no deposit, no KYC step, no scanner, no fuzzing.

## Sub-account / sibling authorization

- Sub-account `sentinel-r250` created: UID `616707665783`, address
  `0xd1b3e5863b6a0fb27dfbde371aa01d0a3c32c8b7`, sub-account count
  1/10.
- Internal transfer Main → sub 100 USDT: gas-free, fee 0, exact.
- Switching to the sub-account, Buy/Sell were **immediately active
  with no new "Enable trading" consent**, even though the
  `ticko-desktop` session was created (round 249) before this
  sub-account existed. A limit BTC 0.001 @ 40,000 order placed and
  cancelled cleanly from the sub-account.
- Candidate (informational/low, same root as round 249): the
  30-day Read,Trade authorization silently extends to
  **future-created sub-accounts** with no separate consent, and the
  original consent dialog never mentions sub-account scope at all.
  Controls that bound it: the API wallet still cannot withdraw,
  and Renew/Revoke remain available in API management (revoke not
  executed, session left active).

## Oracle / mark logic

- BTC Oracle sat consistently about **+0.051% above Mark**; ETH
  about **+0.04–0.055% above Mark**, throughout the session.
- Conditional orders with basis **Mark** behaved per their label;
  they did not trigger off Oracle. No basis confusion observed.
- Conditional orders **do not freeze margin**: two conditional
  orders of 0.9 ETH each (trigger 2,000, total cost 180 USDT) were
  accepted on the sub-account holding about 99.86 USDT. Both were
  cancelled without triggering.
- Candidate (low/informational): conditional-order overcommit —
  accepted conditional cost can exceed available balance because no
  margin is reserved. Exploitation is **not proven**: it needs an
  environment where the mark price can actually be driven through
  the triggers; what happens at trigger time (reject, partial,
  negative balance) was not observed.

## Liquidation / funding

- Isolated ETH 60x long 0.1 @ 1,387.92: margin 2.3132 USDT,
  liquidation price 1,370.96 — the 0.45% maintenance-margin formula
  recomputes exactly. Adjust-margin max reduce read 0.
- Display candidate (low): the isolated-margin panel shows
  maintenance/frozen margin 0 and margin ratio `--`, and adjusted
  equity does not count the isolated margin. The position-level
  numbers themselves are correct; this is a display/accounting
  presentation gap, not a liquidation-math error.
- Funding: 0.0013%/hour, cap/floor ±0.3750%, settlement 15:00 WIB;
  estimated funding for the open position about 0.0018 USDT,
  realized 0 (position closed before settlement).

## End state

- Main 9,899.9259649 USDT, sub-account 99.85623435 USDT, total
  9,999.78219925 USDT (mock). Positions and open orders empty.
- Session `ticko-desktop` left active, not revoked.
- Not assessed: conditional overcommit at actual trigger time,
  liquidation execution under a fast mark move, funding settlement
  with a position held across 15:00 WIB, sibling authorization
  between two separate sign-in identities (this round used
  sub-accounts of one identity), availability.
