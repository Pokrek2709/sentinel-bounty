# r303 — Osero SDK and Swap API audit (17 Dec 2026)

User ordered Osero audited (r291 candidate: smell 35 watchlist,
highest raw score, confidence 0.50). Local/read-only: no submit,
deposit, login, transaction, scanner, X, live API testing.

## Verified program

Sherlock policy copy re-read 17 Dec 2026 (copied 15 Dec, live
since 25 Nov 2026, last updated 14 Dec): Critical $7,500–15,000,
High $1,500–3,500, Medium $500–1,000, Low $100–250 USDC; deposit
250 USDC every severity; KYC + sanctions screening for High/
Critical payout; full safe harbor for good-faith in-scope testing;
PoC required; black-box API max 10 req/min with X-Bug-Bounty
header, no fuzzers/credential stuffing/load tests, intrusive
findings on staging api-dev only with own API key. Scope:
@osero/client 1.1.0 white-box packages/client/src at commit
63f918f, hosted Swap API black-box five endpoints
(GET /v1/swap/assets, POST /v1/swap/quote,
POST /v1/swap/quote/refresh, GET /v1/swap/status/:txHash,
GET /health) plus staging. Sky/Spark/DEX/bridge contracts out.
Design decision stated: API authoritative for approval.spender,
executionStep recipient and opaque router calldata; missing
router allowlist out of scope unless paired with API compromise
or invariant bypass. Previous audits: pre-release findings
F01–F21 fixed in 1.1.0, bypass of a fix eligible; known
limitations/deferred column out of scope; known API issues none.

## Work

Source cloned read-only text review (clone failed execution-risk
check: no code run, no git commands inside the tree, sweep/PoC
0 invocations — not a clean sweep). Package version read 1.1.0.
Surface checklist r286: SDK (api.ts 3,410 lines, validation,
plan, prepareSwap/quoteSwap, allowance, adapters
viem/ethers/privy/eip5792), hosted API (private source, not
tested — no API key, no live requests), docs/findings file,
relayer/keeper none, deploy npm. Actor map: user/integrator
wallet (signs), SDK (invariant gate), hosted API (quote/router
authority), upstream Enso/LI.FI/0x (crafted-data boundary),
Sky PSM/sUSDS contracts (out), Privy (executor), Sherlock
(triage/deposit/KYC).

Manual review: assertSwapQuoteInvariants binds sender, amount,
assets, slippage, referral, provider, expiry, amount formats;
each approval step canonical approve(spender, requiredAmount)
byte-for-byte, requiredAmount ≤ input, token = source, value 0
(F03 fix holds as read). validateExecutionPlan/
validateExecutorBinding bind account+chain, mixed plans
rejected, approval integrity canonical. Local routes:
enforcedBy 'none' requires allowUnprotectedSlippage opt-in,
allowance-capped exact-out rejects 'max' policy. Telemetry
states no secrets/PII. baseUrl integrator-configured (trusted
config, API key follows it — integrator's own choice).

Two real mechanisms found, both already public claims, both
killed at duplicate-check (pre-draft r237), no candidate:
1. Execution step opaque: only sender+chain checked
   (assertPreparedTransaction), recipient/calldata/value
   API-authoritative — a crafted API response passing all
   invariants can carry a fund-moving transaction. Exactly
   GitHub osero-io/kit issue #120 (27 Nov 2026, Critical claim,
   details withheld, deposit waiver requested), and the policy
   design-decision clause narrows it further.
2. Aggregate approval exposure: per-step cap requiredAmount ≤
   input, but no aggregate cap across approvalSteps or across
   executeSwap refresh cycles; multiple spenders each up to the
   full input can be approved sequentially and persist. Exactly
   issue #135 (15 Dec 2026, High claim, open, deposit-blocked).
Recovery plan carries opaque recipient/calldata for any named
submitter — same class as #120, documented sender-free design,
gated to failed+action-required only.

Evidence receipt r299 / falsifier r300: not invoked, nothing
reached claim stage, nothing called confirmed. Deployment gate
r298: no lab service, live API untouched (needs own API key +
user risk word).

## Verdict

Honestly empty for submittable findings: the two strongest
mechanisms are public duplicates (#120/#135) on a narrow scope,
the rest of the SDK invariant surface reads disciplined
post-F01–F21. Smell 35 highest raw score did not convert —
duplicate risk flagged in r291 was the deciding signal; score
direction watchlist holds, priority would have been wrong.
Remainder parked: hosted API black-box with researcher API key,
upstream crafted-data paths, both behind explicit user word
(deposit 250 USDC + KYC also user decisions). No
candidate/draft/submit.
