# Exactly audit r292 (17 Dec 2026)

User: "Coba extactly jadi target baru" — audit Exactly despite
smell score 22 (skip, r291 screening). Local/read-only only: no
submit, deposit, login, transaction, scanner, or X.

## Verified program (17 Dec 2026)

Cantina "Exactly Bug Bounty", live self-triaged, launched
12 Nov 2026, 133 findings submitted by 16 Dec. Official Cantina
page readable without sign-in for instruction text; metadata
cross-checked against the verbatim bugbounty.fyi copy (16 Dec).
Only two paid severities: Critical $10,000–$25,000 (capped at
10% of economic damage, team discretion), High $5,000–$10,000;
Medium/Low unpaid. Deposit $50 per pending submission (forfeit
for spam/low-effort/unreviewed-AI/inflated severity; rejected or
duplicate not auto-refunded) — submitting is a paid step needing
the user's separate word. KYC required to join plus sanctions
and W-9/W-8 before payout. No explicit safe harbor in the
outline; Cantina terms grant safe harbor only via the sponsor
outline. Testing local fork only; mainnet/testnet/oracle/
third-party testing prohibited. Significant automated traffic
prohibited; AI allowed only with own review/verification.
Runnable PoC required for High/Critical; duplicates/known
issues unpaid; only Confirmed paid.

Scope correction: 54 named smart contracts (Optimism 22 + Base
32, incl. Base tokenized-stock markets AAPLc/AMZNc/GOOGLc/
METAc/NVDAc) plus 2 repos (exactly/protocol, exactly/exa).
Groups: Markets, IRM, Auditor/VerifiedAuditor, periphery
(DebtManager/DebtRoller/InstallmentsRouter/FlashLoanAdapter/
Firewall), Escrowed/StakedEXA, governance, Exa App plugins.

## Audit history / duplicate map

Trustblock lists 16 reports / 6 firms (ABDK 6, Coinspect 4,
Sherlock 2, Hashlock 2, OpenZeppelin 1, CertiK 1; 2021-11-01 to
ABDK 2025-10-31). Exactly's own docs list ~35 entries, incl.
Chainsafe (5), Quantstamp Exa Plugin (to Oct 2025), and 2026
audits: ABDK EXA Cross-Chain (Mar 2026), Non-Collateral Markets
(Sep 2026), Flash Loan Adapter & Inverse Price Feed (Oct 2026).
A duplicate check against only the 16 Trustblock reports would
leak. Known-issue anchor in the outline: EXA-36 deprecated
Chainlink API. Trustblock: 91 acknowledged + 6 open (CertiK
Jun 2022), incl. an acknowledged Sherlock High rounding-drain
and 6 acknowledged Mediums in ABDK Oct 2025 (8 Medium total,
2 fixed, 0 Critical/High open).

## Work

Source: exactly/protocol HEAD
a03d3827ea92c6432bbe3f62bd3918088cdae082 (2026-11-27, package
0.2.25). The clone failed the execution-risk check, so nothing
from that tree was executed: no detector sweep (0 invocations —
not a clean sweep, simply not run), no git diff, no build/test,
no PoC. Review was plain-text reading plus public web sources.
Running the sweep/PoC/git-diff over this tree needs the user's
explicit word to process it with code execution, as in prior
blocked-entry rounds.

Diff since ABDK Oct 2025 reconstructed from CHANGELOG (no git):
newest surface 0.2.23–0.2.25 is Auditor non-collateral markets,
PriceFeedInverse (wARS), FlashLoanAdapter to Morpho, EXA
crosschain mint/burn + proxy-admin initialize, maxSupply
double-count fix, Base tokenized-stock markets. No clearly
removed guard found; new code mostly adds gates.

Manual review: Market/MarketBase/MarketExtension, Auditor,
RewardsController, DebtManager/DebtRoller/FlashLoanAdapter/
Permit2, Verified suite/Firewall, price feeds, IRM/FixedLib,
StakedEXA, EscrowedEXA, EXA, Swapper, Installments,
MarketETHRouter, Airdrop, Pauser, previewers, deploy/
deployments. Actor map r285 and surface checklist r286 in the
working notes (SDK/frontend/relayer absent from repo; keeper =
RewardsController.keepers).

Two strongest candidates died at reachable-sequence (pre-draft
gate r237): (1) RewardsController permit-claim reentrancy via a
fake market to exceed permit.assets — accountBalanceOperations
(RewardsController.sol:645-670) is view, so the market call is
STATICCALL and cannot reenter/mutate _claimSender; (2)
VerifiedMarket disallowed holder transferring eTokens to an
allowed accomplice to escape lock() — transfer delegatecalls
the extension, which calls VerifiedAuditor.checkShortfall with
onlyAllowed(msg.sender/from).

Observations, not confirmed findings: DebtManager permit
front-running (operation parameters — leverage ratio,
withdraw/deleverage ratio, roll maturity/percentage — are not
signed; a signature holder can submit first with different
parameters: position manipulation/griefing, not direct theft;
duplicate-check vs full ABDK text + PoC not done);
nonCollateral liquidation panic (div-by-zero in
Auditor.maxRepayAmount ~L255-280 at totalCollateral=0 instead
of ZeroRepay; admin-flag misuse class with explicit in-code
warning); Auditor.assetPrice has no staleness/sequencer check
(more relevant for Base tokenized stocks/wARS feeds that freeze
off-hours); FlashLoanAdapter stuck balance drainable via an
arbitrary flash-loan recipient; PriceFeedWrapper ignores the
staticcall success flag; RewardsController ClaimPermit EIP-712
encoding non-standard (interop, not theft); admin parameter
bounds absent.

## Verdict

Honestly empty: no confirmed Critical/High candidate, no draft,
no submit. Remainder, honestly: detector sweep, git diff, PoC,
and on-chain deployment reads not done (execution-risk stop);
exactly/exa repo not reviewed.

Smell score check: 22 skip predicted correctly — a mature,
multiply-audited lending protocol (16 Trustblock reports, ~35
docs entries incl. 2026 audits, 133 submissions already) yielded
no confirmed candidate from text review. Second data point
after Polyester 33 watchlist → empty (r291): the r282 score's
skip/watchlist bands are behaving as designed so far.
