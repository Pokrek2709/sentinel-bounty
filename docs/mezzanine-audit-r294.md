# Mezzanine audit r294 (17 Dec 2026)

User: "Lanjut veda dan mezzanine" 17 Dec 2026 19:41 WIB —
Mezzanine second (r294) after Veda r293, combined report.
Local/read-only only: no submit, deposit, login, transaction,
scanner, or X.

## Verified program (17 Dec 2026)

Sherlock bug bounty, launched 14 Dec 2026, scope 1 target,
Critical up to $250,000 with lifetime program cap $250,000
(r291 screening). Sherlock default: 250 USDC deposit per
submission (refunded first valid/duplicate/known/non-spam
invalid; forfeit spam/AI-generated low quality), no identity
verification to submit by default, program may require KYC
before payout, mainnet/testnet testing prohibited by default
rules. No explicit safe harbor in public copy (aggregator
lists none) — unverified. Automated/AI: no program allowance
found; AI low-quality forfeiture is the platform rule.
Submit = paid deposit step, user's separate word required.
Protocol: structured-credit tranches, live Oct/Nov 2026,
TVL $8.95M at 14 Dec 2026 (DefiLlama), Ethereum + Solana.

## Work

Source is not public: woof-software/mezzanine-sc and the
Sherlock collaborative-audit repos both refuse anonymous
clone (private). Sweep/PoC/git-diff therefore NOT run
(0 invocations) — no source to sweep, honest stop, and no
claim of a code-level audit. Manual review of the public
audit record instead, duplicate-check first: Sherlock
collaborative Feb 26–Mar 5 2026 (1 High oracle time-point
mismatch, 2 Medium incl. LossManager disabled tranches —
acknowledged, 7 Low/Info; final commit 7c05a6c), Sherlock
update Mar 20–21 2026 (Allowlist/MZUSD, 0H/0M/2L,
be773e3), ChainSecurity Apr 30 2026 (0 Critical/0 High/
1 Medium paused-tranche blocks global yield/loss — corrected,
5 Low, 15 Info; fixed version 4838b62), Certora formal
verification Jun 2026. Architecture from reports: MZUSD
1:1 USDC mint/redeem gateway with allowlist+sanctions and
global redemption cap, IssuanceVault treasury/epoch/yield
minting, ERC4626 tranches (Senior/Mezzanine/Junior, umbrella
epoch withdrawals, yield streaming), LossManager waterfall
burns, NavOracleAutomation (trusted NAV submit, veto period,
performUpkeep routes yield/loss), ReservoirUSDC, PauseManager
categories, UUPS upgradeable. Actor map r285: allowlisted
user, governance/operator (honesty assumed), NAV oracle
role, automation keeper, curator (reservoir withdrawals),
pauser. Surface checklist r286: contracts (report-level
only), frontend/app, API, SDK, relayer/keeper, deploy
scripts, docs — enumerated, none code-audited here.
Chain-dig r283 on documented strange behaviours: disabled
tranches stay in loss path (intended, acknowledged twice),
spot-allocation late capital joins epoch yield (intended),
direct-withdraw evades later loss (intended), zero-TVL
hard cutoff premium skip (intended), claim sandwich around
upward asset reset (Low, risk accepted), redemption-cap
window blocking (Low, risk accepted), registered tranches
cannot be removed (Low, acknowledged). Every candidate
shape is already in the public audit record — duplicate
check kills all of them at the r237 pre-draft gate before
any reachable-sequence claim. Diff r284: audited pins
4b022b7 → 7c05a6c → be773e3 → 4838b62 show layered fix
rounds; deployed Oct 2026 per-vault generation (mx/ms/mj
tokens, Hastra Optimizer first vault) postdates the April
audit — that delta is unreviewed by us and is the honest
remainder, not a finding.

## Verdict

Honestly empty within what could be reviewed: no candidate,
no draft, no submit. This is a weaker empty than r293 —
source-private, report-level only. Smell score 29 (skip
borderline) predicted correctly in outcome: layered audits
(Sherlock x2 + ChainSecurity + Certora FV) plus private
source plus $250k lifetime cap make expected value low;
the one real unknown is the post-April deployed generation,
which needs source access or deployed-bytecode work beyond
this round's method. Remainder: source access, deployed
generation review, Solana side, live role/config reads.
