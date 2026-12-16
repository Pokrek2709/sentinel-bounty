# Ticko testnet hunting (round 249, 16 Dec 2026) — no confirmed finding

First live Ticko session, following the round-248 plan, on the user's
own testnet account. Session 16 Dec 2026 14:10–14:14 WIB.
**No confirmed finding, nothing submitted, no email sent.** One
disclosure-grade observation only (session-permission consent dialog,
below). No production contact, no other user's account, no real
funds, no scanner, no fuzzing.

## Access and account state

- Sign-in: email via Privy on `testnet.ticko.xyz`; **no access code
  was requested at sign-in** (the Discord-code gate from Ticko's
  announcement is not enforced on this path, at least for this
  account).
- Test account: `0x25f3316246a2393243a988f6a39630d87ddca6c1`.
- Mock balance: 10,000 USDT at start, **9,999.9259649 USDT** at end
  (the difference is the session's own trading fees/loss, recomputed
  below). Positions and open orders empty at end.
- Trading session `ticko-desktop` left active, valid until
  2027-01-15 14:10:13; revocation deliberately not executed.

## Session keys / API wallet (plan step 1)

- The "Enable trading" consent dialog shows **no permission scope,
  no expiry, and no revoke path** at consent time.
- API management afterwards shows the API wallet `ticko-desktop`
  `0x3e771c3e020eff936c62e6ffe6fa5a73b2c3f55d`, Permission
  **Read, Trade**, valid **30 days**. It can place/modify/cancel
  orders on the main account **and all sub-accounts**; it cannot
  withdraw. Renew and Revoke controls exist (revoke not executed).
- Verdict: **disclosure / informational-low candidate only** — the
  consent surface understates a 30-day, all-sub-account trade
  permission that is only visible after granting. No privilege
  boundary was crossed: withdrawal is excluded and revocation
  exists. Not submitted; severity claim would be weak against the
  program's assessed classes.
- Settings/account pages expose no session-management surface beyond
  the above.

## Order matching / TP-SL (plan step 2) — correct

- Limit BTC 0.001 @ 40,000 with TP 45,000 / SL 39,000: estimated
  +5 / −1 exactly, cost 2.00; cancelled cleanly.
- Far resting orders accepted on both sides.
- The 5% marketable-side price band enforced verbatim on XAG.
- Self-trade prevention (cancel-maker) worked.
- Modify attempting to bypass the band was rejected.

## Margin / fee / PnL (plan step 3) — exact

- Market buy 0.001 @ 44,050.1; fee 0.05% exact.
- Position TP/SL attached correctly.
- Closed @ 44,020.1; net −0.07403510, matching independent
  recomputation. TP/SL auto-removed on close.
- Breakeven figure counts only one side's fee — recorded as a
  definition note, not a finding.

## Not assessed

Sibling authorization between two test identities (only one identity
this session), oracle/mark-price logic beyond own-position
observation, liquidation/funding settlement under stress,
availability. Source and API docs remain unpublished, so the method
stays black-box testnet.

## Bookkeeping

Detectors/recall/FP untouched (recall 43/43, FP 12). Ticko marked
✓ in the bug-bounty list. Next step is the user's call: a second
test identity for the sibling-authorization pass, or park Ticko and
move to Betterteam.
