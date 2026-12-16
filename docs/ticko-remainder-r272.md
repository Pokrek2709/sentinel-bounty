# Ticko remainder hunting — round 272 (16 Dec 2026)

Testnet only (`testnet.ticko.xyz`), production untouched, no email/submit.
Login via user-supplied Privy email code after the prior session expired.
Account `0x25f3316246a2393243a988f6a39630d87ddca6c1`, sub-account
`sentinel-r250`. Main 9,899.9259649 USDT mock unchanged, empty at end.
Sub 99.85623435 → 99.23742142 USDT mock, empty at end.

## Liquidation

Isolated 150x position: maintenance-margin formula 0.45% reproduced
exactly. Natural liquidation observed: close 43,933.5 vs liquidation
price 43,933.9, PnL −0.38. Execution consistent with the formula; no
candidate.

## Funding

Settlement 20:00 WIB: exact rate 0.00125%, oracle-basis, realised
−0.00110218, reproduced exactly (`rate × notional`). Cap/floor ±0.3750%
not violated. No candidate.

## Conditional overcommit at trigger

Total conditional notional 176.48 > sub balance. Margin is not frozen at
placement (r250 shape confirmed), but at trigger the backend filled the
first and fully rejected the second — no partial fill, no negative
balance. The r250 overcommit candidate therefore drops to info UI/UX:
placement accepts what trigger will reject, with no funds impact proven.

## UI anomaly

Open-orders list went stale until reload; modify/cancel on the stale
entry returned "order not found". Display-state candidate, low/info.

## Isolation and session scope

Main↔sub isolation proven (orders/positions/balances do not leak across
views). API session `ticko-desktop` Read,Trade over Main + all
sub-accounts until 2027-01-15, cannot withdraw — unchanged from r249/r250.

## Verdict

No confirmed exploitation. Two low/info candidates only: conditional
overcommit placement UX, stale open-orders display. Neither meets the
email bar alone. Ticko parked; sibling across two separate sign-in
identities remains unassessed (second identity never existed).
