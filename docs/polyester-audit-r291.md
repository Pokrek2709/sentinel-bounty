# Polyester audit — round 291 (17 Dec 2026)

User word 17 Dec 2026: "Cari target baru skor bau tinggi lalu audit
yang terbaik". Stage 1 (r291-work/kandidat-skor-bau.md) scored 9
candidates with the r282 target-smell helper; none reached priority
(>=50 + confidence >=0.60). Polyester Audit Competition (watchlist
33, ceiling 83, confidence 0.50) was chosen over the raw top scorer
Osero (35) for the hard deadline, the officially stated unreviewed
core, and the local-only PoC shape. Local/read-only only: no login,
no submit (Immunefi submission credits need a separate user word),
no transaction, no scanner, no X post. Public program pages, public
source at the competition pin, and local Hardhat probes only; one
read-only testnet RPC enumeration attempt failed to connect and was
not retried (see Deployment).

## Program verified (immunefi.com/audit-competition/audit-comp-polyester)

Re-read live 17 Dec 2026 (information/scope/resources). Stage 1 was
accurate; no correction needed.

- Live 8 Dec 2026 10:00 UTC, ends **20 Dec 2026 23:00 UTC**;
  results published 13 Jan 2027, payment 14 Jan 2027.
- Pool **$25,000 USDC** total (not per report), portion-of-pool for
  Critical/High/Medium, **no Low**; 17 custom impacts + standard
  Permanent freezing. Pool unlocks in full if >=1 valid bug, else
  15% ($3,750) Insight formula. Vault shows $24,989.98 / 25k USDC.
- **KYC not required.** Runnable PoC required for Critical/High/
  Medium; Insights accepted without runnable PoC.
- Scope verbatim: ZipperEndpoint, ZipperFactoryChain/Key/Fee/Token,
  DepositBatchRouter, ValidationBatchRouter, ZToken,
  FundingAccount, GuardRegistry, MathLib/StringLib, RepeatCallGuard
  + interfaces; ~2,236 nSLOC, 19 files, repo
  immunefi-team/audit-comp-polyester frozen at commit
  **86c7854d74967dd4db5db672eb5b07cf963cd67d**. Out:
  ZipperFactoryVault/SubVault, SToken, scripts/test, OpenZeppelin
  5.1.0 itself, other Polychain contracts (DepositRequestAgent,
  TradingGateway, Safe/4337), exchange, off-chain backend.
- PoC rules are unusually precise: Hardhat local only from
  `deployLocal()`, unmodified code at the pin, honest
  relayer/validators/executor with three stated exceptions (allowed
  app reaching another uAsset; executor/refund further call on a
  settled request; relayer resubmitting the identical deposit).
  Testing on Polychain testnet/mainnet prohibited. 23 intended
  behaviours and per-impact notes prevail over short impact text.
- Coverage statement verbatim: "No previous review covered
  FundingAccount, GuardRegistry, ZToken, DepositBatchRouter or
  ValidationBatchRouter. They are fully in scope." Known issues:
  none listed; private known issues paid at full severity.
- Submission fee: Immunefi Credits apply to audit competitions
  (fees since 10 Apr 2026, 1 credit = $1, returned for valid
  reports incl. duplicates/private known issues; Immunefi blog
  2 Nov 2026). The per-report nominal for this competition is not
  on the public pages — still unknown, check at submit time; a
  comparable Nov 2026 competition charged $20/report. Submit needs
  the user's separate word either way.

## Sweep

25 Solidity detectors over the 19 in-scope files (3,990 lines):
475 invocations, 19 findings, 0 errors. All false positives:
access-control 17 (initializers behind `initializer`,
`validateRequest` behind custom `onlyValidator`, own-funds
`reqWithdrawZToken`/FundingAccount withdraw/transfer family,
app functions behind `onlyAllowedApp`/manual allowed-app check,
`createZToken` behind CREATE_TOKEN_ROLE signature, `rotateSigner`
behind guard approval — the known caller-guard wiring gap),
unchecked-call 1 (`ZipperFactoryFee._tryTransfer` checks success
and returndata), noop-verifier 1 (`validateRequestsBySig` recovers
ECDSA signers and the endpoint re-checks validator/reason/dup).
No reentrancy, rounding, signature-replay, initializer,
arbitrary-call or oracle finding on own code.

## Manual review (unreviewed five first, then the rest)

All 19 in-scope files read in full. Actor map (r285): unprivileged
user/delegate/guard-signer vs trusted relayer/validators/executor/
refund roles, editors/admins, allowed apps (trusted within their
uAssets, intended behaviour 17), route receiver. No unprivileged
cell flags; every harmful capability is consent-bound (own balance,
allowlist, guard approval), role-bound, or documented trust.

- **FundingAccount** (1,055 lines): balance-delta `_deposit`,
  pool/user/poolU deducted before transfer in `_withdraw` and
  `_withdrawToChain`, app freeze/unfreeze/withdraw check the
  app's allowed uAssets (withdraw derives the uAsset from the
  zToken mapping, so an app cannot reach another uAsset through a
  mismatched request), route-receiver credit only for allowed
  apps allowed that uAsset, allowlist checks on transfer and
  chain withdrawal, local withdraw blocked while the external
  allowlist is required. Delegate powers stay inside both
  allowlists; `setDelegate` needs no guard approval but a delegate
  gains nothing outside the allowlists. The two allowlists are
  independent by documented design (docs: when the relevant flag
  is disabled, unlisted destinations are accepted), so escaping
  one required allowlist through the other, unrequired, path is
  intended configuration, not a finding.
- **GuardRegistry**: EIP-712 approval binds account, target,
  selector, paramsHash, nonceSpace, nonce, deadline;
  `consumeApproval` is AUTHORIZED_CALLER-only with
  target == msg.sender; rotation binds current+new signer;
  nonce increments on consume; signer cannot be the account or
  zero; first signer set once by the account itself. ERC-1271
  signer reentrancy during signature check cannot consume a
  victim approval (account binding + authorized-caller gate).
- **ZToken**: plain ERC20Permit, mint/burn/description owner-only
  (owner = ZipperFactoryToken), 18 decimals.
- **DepositBatchRouter**: relayer-only batch, bitmap on partial
  failure, endpoint sees the router's RELAYER_ROLE; duplicates in
  a batch fail per-item. One wiring observation below.
- **ValidationBatchRouter** (added at the head commit 86c7854,
  diff-first r284: newest surface, read first): EIP-712 vote binds
  requestId/accept/deadline/reasonCode, ECDSA recovery, endpoint
  re-checks current validator, reason-code match, already-voted,
  pending status, pause. Direct + relayed votes share
  `validatorApprovals`, so no double count either way.
- **ZipperEndpoint**: deposit nonce hash binds type/chain/payload
  incl. resolved account (identical resubmit reverts, probe-
  verified); vote math approve `approve*3 >= quorum*2`, reject
  `reject*3 >= quorum` on the creation-time quorum snapshot
  (quorum 4: 3 approve / 2 reject, as documented); execution
  state machine blocks second execute, refund-after-mint,
  pay-and-refund, fulfill-after-fail (probe-verified for deposit
  paths); fee locked at creation, amount must exceed fee;
  withdrawal net to endpoint + fee to fee factory, refund returns
  net to fromAccount with fee settled (intended), fail sends net
  to recovery and sweeps fee; retired deposit addresses refused
  as withdrawal destinations on any chain.
- **Factories**: createZToken signature binds requester/chain/
  rawToken/name/symbol/description/deadline (15-minute window);
  mint routing try/catch falls back to wallet mint on any
  FundingAccount rejection (intended behaviour 10) with the
  subcall reverting cleanly; fee settle/sweep/pending-payout
  accounting has no second-call path per request; key factory
  family/chain namespaces, retirement is global and blocks
  resolution; chain address validation enforces canonical
  encoding (lowercase for case-insensitive chains, `:tag` digits
  only). MathLib truncation is identity at 18 decimals for real
  zTokens. RepeatCallGuard is per-caller per-block.

Chain-dig (r283) on the three weirdest shapes — guard-approval
consumption, vote relay + quorum, mint routing fallback — each
chain breaks at a named check above; local probes confirmed the
breaks (below). Diff (r284): no prior-audit pin exists in this
repo (previous reviews were on a private repo); repo history is
5 commits, ValidationBatchRouter is new at the pin, the two
"sync with testnet" commits add the retired-address withdrawal
check and allowlist-requirement no-op handling — both read.

## Local probes (Hardhat, deployLocal, unmodified pin)

Official flow test passes (deposit 100 -> 99 credited, withdrawal
50 -> 49 paid/burned, supply = backing). Probe test (r291 work
dir, not submitted): identical deposit resubmit reverts
RequestAlreadyAdded; relayed replay of a direct vote reverts and
approveCount stays 1; non-validator signed vote reverts; second
execute reverts RequestAlreadyExecuted; refund of approved+
executed deposit reverts RequestNotRejected; one mint only
(+99 uUSD). With both allowlists required: unlisted chain
withdrawal, unlisted internal transfer, local withdraw,
withdrawTo, and delegate variants of both all revert.

Three observations, none reaching Medium (out-of-scope item 14:
no effect on deposits/withdrawals/balances; Insight class at
best, not drafted as candidates):

1. `DepositBatchRouter.setRelayer` (DepositBatchRouter.sol) calls
   public `grantRole`/`revokeRole`, which require DEFAULT_ADMIN,
   so an EDITOR-only holder cannot manage the relayer list
   despite the resources table listing it as an EDITOR power
   (probe: AccessControlUnauthorizedAccount). Live holder is the
   deployer key with both roles, so nothing is broken today;
   contrast `ZipperFactoryFee.setEndpoint`, which uses internal
   `_grantRole`. Admin-wiring bug, no fund effect.
2. `FundingAccount` uAsset `enabled` flag is only checked when
   mapping a zToken; deposit/withdraw check the deposit/withdraw
   flags (probe: deposit credited with enabled=false,
   deposit=true). Consistent with intended behaviour 13 naming
   the deposit/withdraw flags as operative; editor semantics only.
3. RepeatCallGuard covers `deposit`/`withdraw`/`reqWithdrawZToken`
   but not `withdrawTo`/`withdrawFrom`/`withdrawToChain` (probe:
   withdraw + withdrawTo in one block both succeed), and the
   shared per-caller mapping also blocks deposit-then-withdraw in
   one block. Own-funds rate limit only; no listed impact.

## Deployment / governance (read-only)

Published testnet addresses (contracts page, read 17 Dec 2026):
FundingAccount 0x57D15F393772041b4107943CAFa8A70b620212D1,
GuardRegistry 0xB0E23DDa102c5d37AcBA583cf84E5aC214e7521C,
DepositBatchRouter 0x5BCdF712B23cA33b6ccd46850Af3B98edbDb9AE2,
ValidationBatchRouter 0x3FC43b1497FB0b0e35Fd864935Ac74E68343d6D1,
ZipperEndpoint 0xD439270f881b56727EaaB878CE4e80eB08A25BEB, plus
factory chain/fee/token/key addresses. Resources state the role
holders (5 Dec 2026): single keys, no multisig, no timelock on
testnet, 4 validators quorum 4, mainnet promised multisigs;
reports judged on code, not testnet keys — so no governance
finding is available by the program's own rules, and no
docs-vs-live claim is contradicted on paper. A read-only RPC
enumeration attempt (rpc.polyester.live, chain 888169 per docs)
failed to connect / approval timed out and was not retried;
live state (proxy admins, quorum, pauses) is therefore
**not verified** — recorded as the honest remainder, not assumed.

## Duplicate check + pre-draft gate (r237)

Previous reviews: Trail of Bits Fabric Labs Zipper (Apr–May 2025,
3 Informational: failed-transfer recovery, validator-manager role
name, feeTo validation) and Pashov Zipper (5–9 May 2025, 7 Low:
vault/key assignment conflicts, vaultToToken cleanup, fee config
unset, fee-token change mid-request, votes after validator
removal, key change to dead addresses) — titles read from the
published reports 17 Dec 2026; scope page states all resolved at
the pin and none covered the five unreviewed components. Known
issues: none listed. No candidate survived manual review +
probes, so no draft was written and the pre-draft gate had
nothing to pass; the three observations fail the impact gate
(item 14) before duplicate/reachability questions arise. Verdict:
**honestly empty** for Critical/High/Medium; no submit, no draft.

## Surface checklist (r286)

- contracts: assessed (19/19 in-scope files, sweep + manual +
  probes, this doc).
- frontend/app: unreachable — testnet app out of program scope,
  testing it prohibited.
- api/sdk: unreachable — off-chain backend/exchange out of scope;
  docs read only for allowlist semantics.
- relayer/keeper/validators/executor: unreachable — trusted
  backend, out of scope; their on-chain entry points assessed.
- deploy-scripts: assessed as configuration reference
  (deployLocal wiring matches resources role table); scripts
  themselves out of scope.
- docs: assessed (information/scope/resources + whitelist/
  GuardSigner docs for intended behaviour).
- deployment live state: pending — RPC read failed, not retried;
  does not block the code verdict because the program judges the
  pin and forbids testnet testing, but it is not claimed read.

## Did the smell score predict this?

Watchlist 33 said "worth a look, not a priority" and that is what
happened: the unreviewed-core signal was real (five components,
full severity), but the code behind it is disciplined — exhaustive
intended-behaviour/impact notes, honest-role PoC exceptions that
close the usual bridge double-mint/refund/vote shapes, and probe-
verified state machines. Confidence 0.50 was the honest part:
unknown TVL/team/config hid a mature spec. The score correctly
ranked Polyester below priority and the deadline, not the score,
justified auditing it now. Ledger entry recorded (r287):
polyester / shallow-audit / unreviewed-components.

Remainder: live testnet state unverified (above); competition
closes 20 Dec 2026 23:00 UTC — if the user wants the three
Insight-class observations submitted, that needs their word plus
the unknown credit fee checked at submit time, before the
deadline. Otherwise parked honestly empty.
