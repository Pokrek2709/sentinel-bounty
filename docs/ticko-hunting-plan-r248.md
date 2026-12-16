# Ticko hunting plan (round 248, 16 Dec 2026) — preparation only

Preparation round on the user word 16 Dec 2026 14:01 WIB ("Lanjut ke
ticko"), after Hookdeck was parked following three empty sessions
(r245–r247). **No hunting ran:** no access code, no account, no
sign-in, no testnet transaction, no probing, no email. This round
re-verified the official program pages and mapped the black-box
testnet test order so the first session can start as soon as the
user provides access.

## Official verification (re-read live 16 Dec 2026 ~14:02 WIB)

Source: `https://docs.ticko.xyz/resources/ticko-bug-bounty` and the
Testnet Guide `https://docs.ticko.xyz/testnet-guide`, both crawled
2026-12-16 07:02 UTC. Facts unchanged from the 15 Dec verification:

- Rewards in USDT, maximums: Critical **200,000**, High **25,000**,
  Medium **3,000**, Others **50**. Classification and amount are at
  Ticko's sole discretion, based on impact and exploitability.
- Testing **must** be on Ticko Testnet or another non-production
  environment. Reports based on production testing are disqualified.
  The vulnerabilities assessed are Mainnet (Beta) ones: loss/freezing
  of funds, unauthorized state changes/withdrawals/transfers,
  incorrect order matching, incorrect margin/liquidation/funding/
  settlement, oracle or mark-price manipulation from a Ticko logic
  flaw, misuse of trading session keys or signatures (acting beyond
  granted permissions, replay), node/API outages, state divergence,
  and Ticko Core logic errors. Testnet-only features are in scope at
  possibly lower rewards; other experimental testnet features are
  not in scope unless announced.
- Submit by email to **security@ticko.market** with description,
  impact assessment, detailed reproduction steps, and PoC where
  applicable. First valid report only; already-known/internal/audit/
  under-remediation issues are not eligible; confidentiality until
  Ticko authorizes disclosure.
- Payout requires KYC/KYB checks, sanctions screening, and receiving
  USDT by Ticko's designated method/network.
- Safe harbor is explicit but brief: Ticko will not take legal
  action against good-faith research complying with the program.
- Prohibited: production testing, phishing/social engineering,
  extended or large-scale DDoS, testing third-party systems unless
  the issue leads directly to an in-scope Ticko vulnerability,
  extortion, early disclosure, exploiting a vulnerability for gain
  beyond the reward, and using another person's credentials, private
  keys, or trading session keys encountered during testing.
- Not eligible: scanner output or reports the submitter has not
  personally verified; issues needing highly unusual user behavior,
  root/compromised devices, or extreme market conditions.
- Not stated on the official page: fee, deposit, enrollment,
  automated/AI rules, a provided test account, or a deadline.
- Testnet access: sign in at `testnet.ticko.xyz` with a supported
  wallet or email, claim mock USDT from the faucet (24-hour
  cooldown), then sign to create a gasless trading session. A
  testnet invitation/access code is obtained in Ticko's Discord
  (per Ticko's own announcement); the guide itself does not mention
  the code, so whether the gate is enforced at sign-in is unverified
  until the first session.
- Contract source and API docs are not published (external audit
  still running per Ticko's town-hall recap), so the method is
  black-box testnet logic testing, not source sweep.

## Prerequisites (user steps, before any session)

1. Access code from Ticko's Discord (one per Discord account).
2. Sign-in identity for testnet: wallet the user controls or email.
   Two separate test identities are preferred (sibling/IDOR checks
   need a second account); never a real-funds wallet.
3. Explicit acceptance of KYC/KYB + sanctions screening at payout,
   and of the confidentiality rule until disclosure is authorized.
4. Fresh policy re-check at session start (terms may change; the
   page announces changes in place).

## Test order once access exists (manual, own accounts only)

Smallest safe reproduction first; every candidate needs a control
(the same action behaving correctly) before it is a finding.

1. **Session keys / signatures** (highest value, explicitly in
   scope): grant a trading session, then probe its permission
   boundary — order placement vs withdrawal vs settings changes,
   expiry behavior, revocation, replay of a captured own signature,
   cross-account use of own session material between the two test
   identities. Never touch another person's keys.
2. **Order matching**: limit/market behavior at price boundaries,
   self-matching between the two test accounts, cancel/replace
   races at manual pace, partial fills, order types the UI exposes
   (TP/SL) triggering correctly.
3. **Margin / liquidation / funding / settlement**: margin adjust
   at boundaries, liquidation price consistency vs displayed mark,
   funding accrual over a funding interval, settlement amounts
   after close — recompute expected values independently and diff.
4. **Oracle / mark price logic**: only logic flaws observable from
   own positions (stale mark acceptance, mark/index divergence the
   UI itself displays); no capital-driven price moves, no extreme
   market dependence.
5. **Account/API authorization**: sibling checks between the two
   test identities on positions, orders, history, and settings;
   deposit/withdrawal/transfer flows with mock funds only.
6. **Availability**: only to the extent necessary to show mishandling
   of a short spike, without material disruption — last, and only
   if a concrete hypothesis exists. No DDoS.

## Stop conditions

- Any sign of touching production, another user's account/funds, or
  real assets: stop immediately, record minimal evidence, report.
- Any candidate whose proof needs another person's credentials,
  keys, or session material: stop; that use is prohibited.
- Any effect beyond the two test identities (state divergence,
  node/API degradation visible to others): stop, do not repeat.
- Rate/volume: manual pace, smallest reproduction; no scanner, no
  fuzzing, no automated request floods (automated/AI rules are
  unstated, scanner output is explicitly ineligible).

## Evidence per candidate

Timestamped steps verbatim-followable from a fresh sign-in, both
identities' roles, order/position IDs, before/after balances and
margin figures, the independent recomputation where arithmetic is
claimed, the control run, and screenshots or exported history with
secrets redacted. Draft standard: anti-slop, severity quoted from
the tier table above, reachable sequence pinned, duplicate check
against published audits/announcements, "Not checked" section,
max 600 words of finding prose. Nothing is emailed without the
user's word.

## Not assessed / open

Everything live: no access code yet, so no surface has been tested.
Whether the access-code gate is enforced, which markets/session
permissions testnet exposes, and whether API docs have since been
published are all to be confirmed at session start.
