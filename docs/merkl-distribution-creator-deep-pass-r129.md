# Merkl DistributionCreator deep pass (round 129, Track C)

Scope: the two in-scope Merkl contract sources fetched in round 127
(`DistributionCreator.sol` 41,635 bytes, sha256 `57e64eb1…`;
`Distributor.sol` 28,671 bytes, sha256 `536d06d8…`), byte-identical to
the round-127 fetch (git blob SHA-256 verified against the GitHub contents
API in round 127) and pinned as regression fixtures in
`tests/fixtures/merkl-*.sol` (round 128). No on-chain interaction, no
testnet deployment, no funds moved. This document records the manual
line-by-line review of `DistributionCreator` that round 127 could not do
(all 10 Solidity detectors SKIPPED on it then — the subset parser
rejected the whole file for one benign inline-assembly `mstore` at line
708) and the re-verification of the four remaining `Distributor`
candidates with the round-128 detectors.

## Method

1. Re-ran all 10 Solidity detectors + `secret-scan` +
   `hardcoded-credential` via `sentinel detect` (CLI, one record per file)
   on both fixtures. Findings saved in
   `~/workspace/sentinel-bounty/r129-audit/findings/`.
2. Read `DistributionCreator.sol` in full (720 lines), function by
   function, tracing fund flows, roles, and edge cases. Re-read the four
   `Distributor` candidate sites in context.
3. Security Architect second pass over every dismissal below (in-round,
   sequential).

## Detector results (round 129, with round-128 detectors)

| File | Detector | Findings | Verdict |
| --- | --- | --- | --- |
| DistributionCreator | solidity-access-control | 2 (`initialize` L183, `acceptConditions` L232) | false positives (§1) |
| DistributionCreator | solidity-tx-origin | 2 (`hasSigned` L158, L160) | false positive (§2) |
| DistributionCreator | other 8 Solidity + secret-scan + hardcoded-credential | 0 | — |
| Distributor | solidity-access-control | 2 (`initialize` L179, `disputeTree` L287) | false positives (§3) |
| Distributor | solidity-rounding | 1 (`_revokeTree` L499) | false positive (§4) |
| Distributor | solidity-tx-origin | 1 (`_claim` L448) | false positive (§5) |
| Distributor | other 7 Solidity + secret-scan + hardcoded-credential | 0 | — |

Skipped = 0 on every detector on both files: full automated coverage
this round (round 127's limitation 1 is closed).

## §1 — DistributionCreator `initialize` / `acceptConditions` (access-control)

- `initialize` is `external initializer` with zero-address checks on the
  access-control manager and the distributor and a fee bound
  (`_fees < BASE_9`). The deployed proxy is already initialized, so the
  `initializer` modifier cannot fire again; the implementation contract's
  `constructor() initializer {}` blocks direct initialization of the
  implementation. Front-running the initialization is a deployment-process
  concern, not an exploitable state of the deployed instance.
- `acceptConditions` is public by design and self-service only: it writes
  `userSignatures[msg.sender] = messageHash` — the caller's own slot, no
  other address's state, no funds. No privilege is gained.

## §2 — DistributionCreator `hasSigned` tx.origin OR-allowlist

The modifier passes when `msg.sender` **or** `tx.origin` is whitelisted
or has accepted the current `messageHash`. The worst case, traced through
`_pullTokens`: an attacker contract called by a victim who has signed
creates a campaign with `creator = victim`. The victim's predeposited
balance is used only if the victim granted that contract an allowance
(`creatorAllowance[victim][attacker] >= amount`); otherwise the fallback
branch pulls the full amount from `msg.sender` — the attacker's own funds.
The campaign is attributed to the victim, but its rewards are the
attacker's tokens distributed by the Merkl engine. Impact is attribution
spoofing, not fund loss; the OR-allowlist is documented in the modifier
NatSpec ("Checks both msg.sender and tx.origin"). Not PoC-confirmable as
a fund-safety finding.

## §3 — Distributor `initialize` / `disputeTree` (access-control)

- `initialize` is `external initializer` with a zero-address check; the
  deployed proxy is already initialized.
- `disputeTree` is permissionless by design and requires the caller to
  post `disputeAmount` of `disputeToken` as collateral
  (`safeTransferFrom` before the `disputer` write; a re-entrant token
  would make the caller pay the collateral twice, not steal anything).
  The NatSpec documents the mechanism and the DoS consideration (raise the
  dispute amount via governance).

## §4 — Distributor `_revokeTree` rounding

`(uint48(block.timestamp) / epochDuration) * epochDuration` floors to the
epoch boundary — intentional, and the value is used only in the
`TreeUpdated` event ("Last hour"). No funds move on it.

## §5 — Distributor `_claim` tx.origin

The OR-allowlist (`msg.sender == user || tx.origin == user || operator
approvals || governor/guardian`) lets a contract called by the user claim
for the user — but the payout cannot be redirected: when the caller is
not the user, the recipient is forced to the user's own set recipient
(`claimRecipient[user][token]`, falling back to `claimRecipient[user][0]`,
falling back to `user` itself). The `claimed` mapping is updated before
the `safeTransfer` and before the recipient's `onClaim` callback, so a
re-entrant callback sees the claim already recorded (`toSend = 0`).

## Manual review — DistributionCreator, function by function

### Fund flows (`_pullTokens`, `_computeFees`, `_createCampaign`)

- `_pullTokens` has three branches, all accounted: (a) predeposit covers
  the amount and the caller is the creator — balance debited, fees and net
  transferred from the contract's holdings; (b) predeposit covers it and
  the caller is an operator with sufficient allowance — allowance and
  balance debited first, then transfers (checks-effects-interactions);
  (c) otherwise the full amount is pulled from `msg.sender`
  (`safeTransferFrom`), and the creator's predeposit is left untouched.
  Branch (c) is a documented WARNING in the code (operators must monitor
  allowance) and an efficiency quirk — a partial predeposit is ignored,
  never stolen. `createCampaign*` are all `nonReentrant`.
- `_computeFees`: campaign-specific fee of `1` means waiver, `0` means the
  default fee; the rebate is applied to `msg.sender`, not the creator
  (documented); `_fees < BASE_9` always, so the net amount is positive
  except for dust (a 1-wei amount with a near-maximum fee can round to a
  0 net amount — the minimum-amount check runs on the gross amount, so
  the campaign is created with 0 rewards and the engine parses it invalid;
  impact is dust).
- `_createCampaign` validates duration ≥ 1, token whitelisted, and the
  gross-amount minimum before fees; the campaign ID is
  `keccak256(CHAIN_ID, creator, rewardToken, campaignType, startTimestamp,
  duration, campaignData)` and duplicates revert (`CampaignAlreadyExists`).

### Roles — governor is omnipotent by design, no new privilege found

`recover` (any token, any amount, any recipient), `decreaseTokenBalance`
(any user's predeposit to any address), `increaseTokenAllowance` (grant any
operator allowance over any user's predeposit), and the governor path of
`increaseTokenBalance` (credit a user without pulling tokens — the NatSpec
requires the tokens to have been pre-sent) are all `onlyGovernor` or
`onlyUserOrGovernor`. Each is within the privilege `recover` already
grants outright, so none of them extends what a governor can do. The
governor is a trusted role (Merkl team); no path lets a non-governor
acquire governor powers through this contract — `accessControlManager` is
set once in `initialize` and has no setter, and upgrades are gated by
`onlyGovernorUpgrader`.

### Operators — explicit trust grants

`campaignOperators` (toggle) and `creatorAllowance` (increase/decrease)
are set by the user themselves or by the governor (`onlyUserOrGovernor`).
An operator spending a creator's predeposit on campaigns is the documented
purpose of the allowance; an operator redirecting a campaign's parameters
via `overrideCampaign` or reallocating unclaimed rewards via
`reallocateCampaignRewards` acts within the trust the creator granted,
and the creator can revoke the operator at any time. The Merkl engine
validates overrides and reallocations off-chain. No path lets a stranger
touch another creator's campaign: both functions call
`_isSenderValidOperatorForCampaign(_campaign.creator)` first.

### `overrideCampaign` / `reallocateCampaignRewards`

- `overrideCampaign` preserves the immutable fields (campaignId, creator,
  amount, rewardToken) and reverts on a start-timestamp change after the
  campaign started or on a below-minimum amount. A zero duration or a
  past start timestamp can pass the on-chain checks; the NatSpec documents
  that the engine then parses the campaign invalid while fees are still
  deducted — a footgun for the operator themselves, callable only by the
  creator/operator.
- `reallocateCampaignRewards` requires the campaign to have ended and a
  non-zero recipient; validity is decided by the engine.

### Reentrancy — checked on every fund-moving path

- `createCampaign*`: `nonReentrant`.
- `decreaseTokenBalance`: balance updated before `safeTransfer`; a
  re-entrant call sees the reduced balance and reverts on underflow
  (Solidity 0.8 checked arithmetic).
- `increaseTokenBalance`: `safeTransferFrom` precedes the balance update,
  but a re-entrant token can only make the caller pay again and be
  credited again — self-harming, no theft; the governor path makes no
  external call before the update.
- `disputeTree` (Distributor): collateral is pulled before `disputer` is
  set; re-entry pays twice.
- `_claim` (Distributor): `claimed` updated before transfer and callback.

### Assembly, storage, miscellany

- The line-708 `mstore(validRewardTokens, length)` in
  `_getValidRewardTokens` resizes a memory array to the counted length;
  `length` is bounded by `returnSize` by the loop break. Standard
  pattern, benign. (Detector note, not a contract issue: `sstore` inside
  assembly remains invisible to the detectors — documented in
  `docs/solidity-parser-v1.md`.)
- `setMessage` (governor/guardian) changes `messageHash`, invalidating
  all prior acceptances until users re-accept — trusted-role action,
  documented.
- `setRewardTokenMinAmounts`: removing then re-adding a token pushes a
  duplicate into `rewardTokens`; the duplicate only surfaces in the
  view-only `getValidRewardTokens` pagination (comment acknowledges it).
- `campaignList` grows unboundedly but is append-only O(1) per campaign
  and read only by view functions.
- `signAndCreateCampaign` takes an unused signature parameter for backward
  compatibility — documented as functionally equivalent to
  `createCampaign`; the `hasSigned` modifier still applies.

## Reviewed and dismissed (observations, not findings)

| # | Observation | Why dismissed |
| --- | --- | --- |
| O1 | Campaign IDs have no nonce: an attacker can front-run a creator's exact parameter set and create the identical campaign first, blocking the victim's creation (`CampaignAlreadyExists`). | The attacker must fully fund the duplicate campaign (gross amount + fees) from their own tokens — the victim's predeposit is untouched without an explicit allowance. The victim circumvents it by changing any hashed field. Cost to the attacker is the full campaign; impact is narrow, temporary griefing with no fund loss. Not PoC-confirmable as an exploitable, in-scope finding under the bounty rules (no impact). |
| O2 | `hasSigned` tx.origin OR-allowlist lets a contract called by a signed user act in their name (§2). | Worst case is attribution spoofing funded by the attacker's own tokens; no fund loss without an explicit allowance. Documented design, previously audited. |
| O3 | Governor can credit unbacked predeposits (`increaseTokenBalance` governor path) or drain predeposits (`decreaseTokenBalance`, `recover`). | Within the privilege `recover` already grants; trusted role by design. |
| O4 | `_pullTokens` ignores a partial predeposit when the balance is short. | Efficiency quirk, documented; no fund loss — the predeposit stays withdrawable. |
| O5 | Dust rounding in `_computeFees` can produce a 0 net amount for a 1-wei campaign. | Impact is dust; the engine parses the campaign invalid. |

## Second pass (Security Architect, in-round, sequential)

- Challenged the governor-omnipotence dismissal: confirmed no
  non-governor path reaches any governor-only function, and
  `accessControlManager` cannot be swapped after initialization.
- Challenged the `hasSigned` dismissal: traced the funding path a second
  time through `_pullTokens` — the allowance gate and the
  pull-from-`msg.sender` fallback both hold; the only leak is
  attribution, funded by the attacker.
- Challenged O1: confirmed the attacker pays in full and the victim's
  circumvention is a one-field change; also noted the Code4rena audit
  (`code-423n4/2025-11-merkl`, Nov 2025) covered these contracts, so a
  duplicate check would be required before any submission — no submission
  arises from this round, so no new target registration was made for the
  Code4rena repo (the registered `raw.githubusercontent.com` scope is
  `/AngleProtocol/merkl-contracts` only).
- Challenged the reentrancy verdicts: re-checked `increaseTokenBalance`
  (self-harming re-entry), `decreaseTokenBalance` (CEI + checked math),
  `_claim` (claimed-before-transfer), `disputeTree` (pay-twice re-entry).
  All hold.

## Conclusion

**Audit honestly empty, with the deep pass complete.** All 8 detector
findings across both contracts are false positives with stated reasons;
the full manual review of `DistributionCreator` produced no
PoC-confirmable finding — five observations were reviewed and dismissed
with reasoning above. Round 127's limitation 1 (no automated coverage of
`DistributionCreator`) is closed by the round-128 detector fixes plus this
round's re-run (0 skipped on every detector). The remaining limit is the
same as round 127's limitation 2: the audit covers the two fetched source
files only — not the deployed bytecode, not the Merkl App/Studio/API, not
the token wrappers. Nothing was submitted to `security@merkl.xyz`.
