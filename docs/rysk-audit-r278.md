# Rysk Finance audit — round 278 (17 Dec 2026)

User word "Gas audit Rysk Finance dengan Sentinel lokal"
11:55 WIB. Local/read-only only: no platform login, no
submit (Immunefi submit credits need a separate user word),
no on-chain transaction, no scanner, no X post. Public
source, official program pages, Sourcify verified source and
read-only RPC state reads only.

## Program verified (immunefi.com/bug-bounty/rysk-finance)

Launched 3 Dec 2026; assets added 3 Dec 2026. Rewards USDC
on Ethereum: Critical 10% of funds at risk, min $50,000,
max $150,000; High 10%, min $10,000, max $50,000 (freeze
released only by privileged action: 1%, min $10,000, max
$50,000 at >= $500,000 frozen); Low flat $1,000. No Medium
tier. Severity rows are theft / permanent freezing /
protocol insolvency only, funds at risk >= $500,000
Critical, >= $10,000 High, >= $1,000 Low; below $1,000 out
of scope (empty-vault exception rated Low). PoC always
required: runnable fork test at a block from the 30 days
before the report; never test mainnet/public testnets;
do not interact with the RFQ API/app/backend beyond
ordinary use. Responsible publication category 2 (notice
required). Payment note contradicts itself on the page:
rewards body says "KYC is required before payment" while
the KYC badge says "No KYC information is required for
payout processing" — unresolved, treat KYC as required.
Automated/AI rules: only the default prohibition on
automated testing generating significant traffic; local
detector sweep of verified source is not service testing.
Scope: 27 listed contracts — V12 Gamma cores (HyperEVM
chain 999 + Ethereum chain 1) with operator contracts and
MMarkets, Premium physical vaults and the Lean Gamma core
each settles through; plus AddressBook-resolved contracts,
operator/MMarket/Parser, and physical-vault handler,
Protocol, PhysicalAccounting, Authority and allowlisted
LSD adapters. Out: cash-settled Premium vaults, type-0
vaults/oTokens they create, Rysk V1 Arbitrum, Base
deployment, off-chain infra. Known issues out of scope:
user signatures no deadline/cannot revoke (Trust mk1 M-2),
rounding can block redemption (Lean Gamma M-7), oracle
price mode cannot change (M-6), first-depositor share
inflation in physical vaults (M-4), physical withdrawal
queue starvation (M-3). Prior audits (duplicate map):
Trust Security V12 mk0 (1 Jul 2025), V12 EIP-712 mk1
(1 Nov 2025), Premium mk0 (1 Jan 2026), V12 gas mk2
(1 Feb 2026), V12 mk3 + Lean Gamma (1 May 2026), Lean
Gamma upgrade procedure (1 Jun 2026), Physical Vaults
(1 Sep 2026), published at docs.rysk.finance/resources/
security. Findings in those audits are out of scope.

Correction to the morning claim: launch/rewards/27
contracts were right; Low is flat $1,000 with no Medium,
and KYC is contradicted on the page (above).

## Recon: deployed enumeration (read-only)

All 27 listed addresses read (proxy implementation/admin
slots ERC-1967 + OpenZeppelin zeppelinos, owner()/
proxyOwner()): 14 implementations resolved and fetched
from Sourcify verified source (Controller, ControllerLogic,
MarginPool, Rysk/RyskHype operator, MMarket,
PhysicalLiquidityPool x3, PhysicalOptionRegistry,
MarginCalculator, Oracle, OtokenFactory, Whitelist,
AddressBook, VaultRegistry), plus the HyperEVM physical
vault's Protocol and PhysicalAccounting implementations
resolved the same way. Three listed addresses have no
Sourcify source (Ethereum operator, Ethereum MMarket,
HyperEVM Lean Gamma AddressBook) — all three are proxies
whose implementations are verified, so the code that
counts was still read. Governance: core/operator/MMarket
owners and ProxyAdmin owners resolve to
0xAFE32eB89391DFd5900F98857f009477e4423Db4 on both chains,
a Safe with threshold 3 of 5 owners (same five owners
Ethereum and HyperEVM, read via getThreshold/getOwners).
No timelock read; no governance claim in the program
rules is contradicted — verdict informational/clean, not
a finding. No deployment-governance discrepancy of the
Maxy kind.

## Sweep

25 Solidity detectors over the content-deduplicated
verified source: 154 unique files, 45,690 lines, 3,850
invocations, 77 findings, 50 detector errors (parser
rejects 2 library files, Vm.sol/ECDSA.sol, across all
detectors). Findings: access-control 58, unchecked-call
18, signature-replay 1. All false positives: own-code
access-control hits are guarded by _checkOwner()/
_checkOperator()/_revertIfNotAuthorized() helpers or
onlyPricer/onlyHandler modifiers the detector does not
credit (known caller-guard wiring gap), public
deposit/withdraw by design, createOtoken permissionless
by design; the rest are OpenZeppelin/solmate/forge-std
library and deploy-script code. No rounding, reentrancy,
oracle, initializer or arbitrary-call finding on own code.

## Manual review

Gamma core (Controller, ControllerLogic, MarginPool,
Oracle, MarginCalculator, Actions, MarginVault,
ManualPricer, Otoken/Factory, Whitelist read in full or
near-full): operate() authorized-caller only, handlers
onlyController, MarginPool transfers Controller/Logic
only, expiry price pricer-only with dispute window and
canSettleAssets finality guard on redeem/settle, physical
margin strike-per-put / 1-collateral-per-call with
peg-capped payout, settle/redeem accounting bounded by
collateral + strike payment. Operator/MMarket/Premium
(Rysk, Parser, MMarket, PhysicalLiquidityPool,
PhysicalOptionRegistry, VaultRegistry read in full;
PhysicalAccounting rounding verified floor both ways):
EIP-712 digests bind all economic fields except the
trusted unsigned fee, digest-used set marked before
external calls, batch/single replay closed both ways,
MMarket ledger operator-only with debit-before-transfer,
vault epoch whole-queue both-legs, handler write/buyback
onlyHandler with ceil collateral, registry settle
balance-delta based. No unprivileged theft, freeze or
insolvency path at or above the $1,000 floor was found.

One observation, killed at the pre-draft gate: anyone can
create a cash-settled oToken variant of a whitelisted
physical product (Whitelist product hash excludes
settlement type; OtokenFactory.createOtoken takes
_isPhysicallySettled from the caller), and Actions accepts
vaultType 0. But opening/minting/settling such a vault
still requires Controller.operate() from the authorized
operator, who is trusted to relay only ordinary terms the
app accepts; no theft/freeze/insolvency impact row is
reached and margin formulas for cash series are solvent
in unit analysis. Reachable sequence therefore depends
on a trusted role acting outside normal operation, so
the r237 gate fails it: not a candidate, no draft.

## Verdict

Honestly empty at payable severity. No candidate, PoC,
draft or submit. Not audited this round: RFQ handler
implementation source (only pool side + types read),
Authority and LSD adapter implementations, pricers
resolved per-asset from the Oracles, Lean Gamma core
contracts beyond the shared Gamma code read, live
configuration (authorized callers, selfServiceAllowed,
whitelisted products, TVL/notional for funds-at-risk
sizing). Next round options: r279 handler/adapter/pricer
remainder, or park Rysk and take the next lead.
