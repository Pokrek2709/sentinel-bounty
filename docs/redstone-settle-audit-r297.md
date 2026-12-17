# Capability report r297 — RedStone Settle audit (17 Dec 2026)

User ordered RedStone Settle continued (r291 first reserve:
smell 33 watchlist, confidence 0.65, crowd low 5 submissions).
Local/read-only: no submit, fee, login, transaction, scanner, X.

## Verified program

HackenProof page re-read 17 Dec 2026: live since 27 Nov 2026,
updated 11 Dec, 5 submissions, $100 paid, submission fee $5,
reputation 100 points required, PoC required on a mainnet fork
at a stated block against deployed addresses, report within
24 hours via HackenProof only, no mainnet exploitation, no
heavy-traffic automated scanners. Rewards by worst impact:
Critical $10,000–50,000 (theft >50% of funds and ≥$10,000 in
one transaction, or proxy ownership/upgrade not owner-approved),
High $5,000–10,000 (>25%, ≥$5,000), Medium $500–5,000 (>10%,
≥$2,000; unpause by non-owner; sale past a safeguard; freeze
>24h), Low $50–500. Scope: SnapMidas + SnapOpenEden deployed
proxies, RedeemingSnap/SettleNativeAtomicProvider(+StorageV1)
source, settle.redstone.finance (High), api.settle (Low).
Out of scope: sellReceived (no filler on mainnet), feed/issuer
NAV, Midas/OpenEden/Morpho/USDC/Safe/sanctions contracts,
sanctions bypass via forwarding (REDS-1), known issues in
redstone-public-contracts audits folder, STAR/SnapSolver,
front-running-only, privileged-role compromise/wrong settings.
KYC, safe harbor, automated/AI: not stated on the fetched
official text — unverified.

## Work

Text clone only (redstone-public-contracts HEAD dac46d9;
scope pin f06cfcc per HackenProof links, also NM-1163 final
commit); clone result failed the execution-risk check, so
sweep/git-diff/PoC/build NOT run — 0 invocations, manual text
review only. Read in full all 5 in-scope files (678 lines:
SettleNativeAtomicProvider 373, SnapMidas 119, SnapOpenEden
86, RedeemingSnap 69, StorageV1 31), SNAP_KNOWN_ISSUES.md
(REDS-1..7), and Nethermind NM-1163 (20 Nov 2026, redeeming,
10 findings 0C/0H/1M/4L/5I-BP, final f06cfcc); NM-1102
(Settle core) listed completed in RedStone docs.
Actor map: seller (unprivileged), filler (none on mainnet,
out of scope), redeemer/owner (privileged, good faith
assumed), pauser, issuer vaults, feed, Morpho vault.
Surface checklist: contracts done; web/API not tested
(production surface, no login/scanner authorization this
round) — honestly pending, not claimed clean.
Chain-dig: sell transferFrom+balance-delta+accounted check,
fee-on-transfer reverts; quote rounds down in SNAP's favour,
maxPrice gate before payout (rounding = REDS-7 known);
_readPrice rejects stale/future/non-positive, decimals >18
rejected (live-decimals loosening = REDS-2 known); depeg
check fail-closed without feed; exposure cap includes
queued/filed until booked; Midas per-request status gates
book/accountReturned, writeOff owner-only; OpenEden delta
inference + third-party receiver queue = REDS-5 known,
donated TBILL counted returned harms only the donor;
UUPS upgrade owner-only with stable/vault-asset check,
implementation initializers disabled, renounce blocked;
pause pauser/owner, unpause owner-only.
Duplicate check vs REDS-1..7 + NM-1163 findings (lowerQueued
Medium fixed at f06cfcc, minRedeem fixed, booking-deposit
fixed, rest acknowledged/mitigated) + NM-1102 completed:
every candidate shape is known, by-design, privileged-only,
or out of scope. Pre-draft gate r237: nothing survived.

## Verdict

Honestly empty, no candidate/draft/submit. Observations only:
leftover Midas approval if redeemRequest under-pulls (trusted
issuer, out of scope), _readPrice ignores answeredInRound
(staleness still bounded by maxAge), web/API surface untested.
Smell 33 watchlist proven in direction: crowd really is low
(5 submissions) and the code is small, but two completed
Nethermind audits plus a maintained known-issues list mean
the reachable contract surface is disciplined — watchlist
was right, priority would have been wrong. Fifth consecutive
field confirmation of the r282 bands (Polyester 33, Exactly
22, Veda 22, Mezzanine 29, NoirWallet/Metric 30, now
RedStone 33). Remainder: web/API hunting needs its own
authorization decision; sweep/PoC/diff blocked on
execution-risk word; live deployed config not read.
