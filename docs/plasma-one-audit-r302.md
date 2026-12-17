# Capability report r302 — Plasma One audit (17 Dec 2026)

User ordered Plasma One audited (r291 candidate: smell 33
watchlist, confidence 0.50). Local/read-only: no submit,
deposit, login, transaction, scanner, X, production hunting.

## Verified program

Cantina policy copy re-read 17 Dec 2026 (copied 16 Dec):
live since 27 Nov 2026, Critical $25,000 / High $10,000 /
Medium $5,000 / Low $1,000 at Plasma's sole discretion,
deposit $30, 23 findings submitted, no KYC to get paid.
Scope: plasma-one.tech / plasma.org / plasma.to + wildcards,
iOS app, Android app, "Plasma One Smart Contracts" (user and
card account smart contracts; apps+contracts added to scope
13 Dec per tracker). Rules verbatim in substance: no testing
on mainnet/public testnet without prior authorization, local
or private test setups only; no public disclosure without
written permission; no exploitation beyond minimum demo, no
private-data access/social engineering/disruption; discussion
only on Cantina. Safe harbor and automated/AI rules: not
stated in the policy text read — unverified, fail-closed.

## Work

Surface checklist r286: contracts — no public source repo,
no contract addresses in scope, no published Plasma One
audit found (DefiLlama lists none; chain-level Plasma audits
exist but are not this product); frontend/API — production
consumer domains, testing prohibited by program without
authorization, not touched; mobile — closed apps, no binary
analysis this round; SDK/relayer/keeper/deploy — Privy TEE
key management, Rain card issuance, Bridge account services,
Veda Earn vaults per official terms/help pages; docs — read.
Actor map: user (self-custody smart account), Plasma
(fintech, claims no custody/access), Privy (key infra),
Rain (issuer, approves card payments, never holds balance),
Bridge (fiat account services), Veda/third-party DeFi (Earn),
card merchant/ATM rails. Claims checked docs-vs-docs:
non-custodial claim consistent across terms/help/product
pages; Earn described both as Veda vaults (help, 2 Dec) and
Aave lending (learn page) — routing description drift,
informational only, no fund-loss mechanism shown.
Deployment-first gate r298: no lab service exists to prove
alive — dynamic Web2 audit correctly no-go. Evidence
receipt r299 / falsifier r300 / pre-draft r237: no candidate
survived to claim stage, gates not invoked, nothing called
confirmed. Sweep/PoC: 0 invocations — no source to sweep,
not a clean sweep. Duplicate check: 23 submitted findings
are private on Cantina; no public CVE/advisory matched.

## Verdict

Honestly empty on the reachable surface, no
candidate/draft/submit. This is a closed-surface result,
not a clean-code result: the in-scope contracts and apps
publish no source or addresses, and the web surface is
production with testing expressly unauthorized. Smell 33
watchlist direction holds (young program, no published
product audit, TVL ~$29.8m per DefiLlama 16 Dec) but the
reachable expected value is lower than the score — closer
to Metric r296 than RedStone r297. Remainder parked as
gap work orders r301: contract source/addresses if Plasma
publishes them, mobile binary review, authorized own-account
app/API hunting behind an explicit user risk decision.
