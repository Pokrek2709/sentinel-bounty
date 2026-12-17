# Capability report r296 — Metric audit (17 Dec 2026)

User ordered NoirWallet + Metric continued; this round is
Metric only. Local/read-only: no submit, fee, login,
transaction, scanner, X, commit, or list edit.

## Verified program

Immunefi (information + scope pages re-read 17 Dec 2026):
Critical $50,000–500,000 (20% of funds affected; permanent
freezing capped $200,000; Critical needs ≥$10,000 at risk),
High $10,000–50,000, Medium $2,500–10,000, Low $1,000 flat,
USDC on Ethereum, KYC not required, runnable PoC on a local
fork always required, mainnet/testnet testing and significant
automated traffic prohibited, publication approval required.
Scope: pool/periphery/oracle contracts (29 Oct 2026),
authority-contracts (added 11 Dec 2026), metric.xyz;
malicious price provider out of scope (discretionary Low),
attacker-created pool/provider downgrades severity one level.
Safe harbor not stated on either page — unverified. Submit
fee not on the program pages (Immunefi Credits, nominal
unknown) — unverified. Correction to r291: not 5 audits
ending 9 Oct — Known_issues lists 6 reports, latest Sherlock
10 Dec 2026 (audited 12–17 Nov), and it covers the
MultiplierOracle + adapters; Immunefi's own audit list is
stale. Authority-contracts is the genuinely unaudited surface.

## Work

Text clones only (authority 1fe8801, oracle 22df191, pool
ddf8ae0, periphery 639357b, Known_issues b357264); clone
results failed the execution-risk check, so sweep/git-diff/
PoC/build NOT run — 0 invocations, manual text review only.
Read in full: authority-contracts (245 lines: RolesAuthority,
ImmutableAppPoolHelper, ProtocolPauseHelper),
MultiplierOracle + 3 params adapters, AnchoredPriceProvider;
plus Auth/Auth2Step and factory auth/fee-cap/timelock/pause
sections. Actor map, surface checklist, chain-dig on
asymmetry override, pause helper, role escalation, scheduled
multiplier, APP source widening/plain-call change, and
tx.origin quote bypass; duplicate check vs all 6 audit
reports + Known_issues (fix-pending: LiquidityAdder,
SwapMath, ScheduledMultiplier, BNB multiplier pricing).
Pre-draft gate r237: nothing survived — asymmetry override
is documented/by-design with pool-admin + immutable-APP
gates (helper authorization still pending per README),
ProtocolPauseHelper is not deployed yet (out of scope),
multiplier issues are known/audited, source widening is
trusted-curator behaviour with the tight side clamped.

## Verdict

Honestly empty, no candidate/draft/submit. Observations only:
helper authorization pending, pause helper undeployed, APP
source plain-call widening surface, tx.origin eth_call quote
path. Smell 30 watchlist only partly proven: the post-audit
premise was stale for the multiplier oracle (audited Nov
2026) and authority-contracts, while new and unaudited, is
245 lines of Solmate-derived roles plus two gated helpers —
real surface, low expected value, closer to skip than the
score implied. Remainder: live RolesAuthority/helper
authorization config and deployed-vs-main checks (not read),
sweep/PoC/diff blocked on execution-risk word.
