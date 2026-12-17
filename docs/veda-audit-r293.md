# Veda audit r293 (17 Dec 2026)

User: "Lanjut veda dan mezzanine" 17 Dec 2026 19:41 WIB — audit
Veda first (r293), then Mezzanine (r294), combined report.
Local/read-only only: no submit, deposit, login, transaction,
scanner, or X.

## Verified program (17 Dec 2026)

Sherlock bug bounty, launched 17 Nov 2026, scope 86 targets,
Critical up to $1,000,000 (10% of funds directly affected, min
$100,000), High $10,000–$25,000 (prior Immunefi terms carried
over in the public copy; payout USDC on Ethereum, KYC required
for payout, coded PoC required, unfixed audit-report issues
ineligible). Sherlock default: 250 USDC deposit per submission
(refunded for first valid/duplicate/known/non-spam invalid;
forfeit for spam/AI-generated low quality), no identity
verification to submit by default, mainnet/testnet testing
prohibited by default rules. No explicit safe harbor found in
public program copy (aggregator lists none) — unverified, not
assumed. Automated/AI: no program-specific allowance found;
deposit forfeiture for AI-generated low-quality reports is the
stated platform rule. Submit would be a paid step (deposit)
needing the user's separate word. TVL ~$1.2B (r291 screening);
69 audit PDFs in the public repo audit/ folder (0xMacro
SevenSeas/Veda series, Certora, Sigma Prime, Spearbit) —
duplicate surface is exceptionally deep.

## Work

Clone of Veda-Labs/boring-vault failed the execution-risk
check: sweep/git-diff/PoC NOT run (0 invocations, honest stop).
Manual text review only, per standing instruction not to ask
mid-round. Read in full: BoringVault (enter/exit/manage all
requiresAuth, beforeTransfer hook), ManagerWithMerkleVerification
(per-strategist Merkle root, decoder+target+valueNonZero+
selector+packed addresses leaf, totalSupply constant check,
Balancer flash-loan intent-hash single-use), TellerWithMultiAssetSupport
(deposit/depositWithPermit/bulkDeposit/withdraw all requiresAuth,
share lock + refundDeposit hash-bound, deposit cap, share
premium cap 10%, deny lists, native wrap), AccountantWithYieldStreaming
(vestYield overwrite semantics documented deliberate, TWAS
deviation cap 500bps/day, postLoss absorbs unvested first then
principal with pause over maxDeviationLoss, getRate includes
pending vested gains), BoringOnChainQueue (hash-only requests,
discount/maturity/deadline bounds, rescue cannot take active
request shares, solve dequeues before solver callback and
pulls requiredAssets from solver or reverts),
CrossChainTellerWithGenericBridge (burn-then-message,
uint96 cap, beforeTransfer enforced on bridge).
Actor map r285: unprivileged user (deposit/withdraw/queue/
bridge), strategist/curator (Merkle-bounded manage, vestYield/
postLoss), solver (queue solve), owner/multisig (roots, pause,
asset data, refund), rate updater (bounded accountant).
Surface checklist r286: contracts reviewed (core roles);
~140 DecoderAndSanitizer files enumerated not individually
read (remainder); frontend/Console, API/SDK, relayer/keeper
offchain, deploy scripts — out of local method, noted not
claimed. Diff r284: no git history available under the
execution-risk stop; last-audited pins in file headers
(Sigma Prime 3c768bd, Certora 568d946, Macro b7ad406/edfcba3)
show core files unchanged since their audits per header;
newest audited surface is Certora Incentive Teller Apr 2026
(2 Medium/5 Low, duplicate-checked: recipient-routing and
queue-rate findings are known/fixed class, not re-claimed).
Chain-dig r283 on strange functions: vestYield overwrite
(strategist-only, documented), refundDeposit (role-gated,
hash+lock-window bound), solve callback reentrancy (requests
dequeued first, payment pulled after, whole tx reverts on
shortfall), flash-loan self-call (intent hash + performing
flag + Merkle root of manager itself).

## Verdict

Honestly empty for unprivileged Critical/High. No candidate
survived the r237 pre-draft gate (reachable sequence +
duplicate check); no draft, no submit. Observations only:
fee-on-transfer/rebasing solveAsset in queue solve would
short-change users (asset allowlist is admin-controlled,
known class); updateWithdrawAsset resets withdrawCapacity to
unlimited (admin action); strategist trust remains the real
risk surface (Merkle root + vesting posts), which Sherlock
terms treat as trusted/informational. Smell score 22 (skip)
predicted correctly — third consecutive confirmation after
Polyester 33 and Exactly 22. Remainder: decoder fleet
individual review, sweep/PoC/git-diff blocked on
execution-risk word, deployed-vs-source and live role reads
not done.
