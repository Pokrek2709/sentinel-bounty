# Superstate audit — round 276 (17 Dec 2026)

User word "Gas" 01:57 WIB, then explicit approval 02:02 WIB to
process the cloned Superstate repositories with local Sentinel
detectors after the execution-risk gate stopped the first attempt.
Local/read-only only. No email/submit, no mainnet testing, no
account, no transaction. Default report email on file:
muhammadfaizalazmi@gmail.com (unused).

## Program and scope

Verified live at docs.superstate.com/investors/security:
Superstate Bug Bounty Program, Critical minimum $50,000, lower
severities case-by-case, scope smart contracts + superstate.co +
Superstate-operated infrastructure, third-party services out,
submit security@superstate.co with reproduction steps, explicit
safe harbor, AI/LLM allowed with a human in the loop, smart-contract
PoC on local fork/testnet only, own test accounts only, identity
verification and sanctions screening required at payout.

Recon (r259): official docs point at two public repositories,
`superstateinc/ustb` main `78e8ca22a319efd265e7d6ba2c326475cb6b6e2e`
(19 src files / 4,570 lines) and
`superstateinc/onchain-redemptions` master
`59534af26d209ff5d3da5fda311c3a98471c1e71`
(18 src files / 2,006 lines), both last touched 14 Apr 2025.
Deployed contracts are materially newer (AllowlistV4.2 migration
Sep 2026, VBDC/IROXX/APRIME/CUSHY tokens, Solana Token-2022) and
that generation's source is not public in these repositories, so
the locally auditable surface is the Apr 2025 generation; the
deployed generation was assessed only for governance/configuration
by read-only reads in the first attempt.

## Sweep

25 Solidity detectors over all 37 src files of both repositories
(index-consuming detectors received the per-repository file
bundle): 925 invocations, 69 findings, 0 detector errors.
ustb: 475 invocations / 56 findings. onchain-redemptions:
450 invocations / 13 findings. By detector: access-control 54,
oracle-dependence 5, oracle-staleness-underflow 5,
oracle-zero-answer 5. Every finding was manually verdicted;
all 69 are false positives or already-known classes:

- Access-control 54: every flagged setter/pause/initializer body
  calls `_checkOwner()` (or `_requireAuthorized()` in V1) as its
  first guard — initializeV3, accountingPause/Unpause,
  setChainIdSupport, setRedemptionContract, setOracle,
  setMaximumOracleDelay, setStablecoinConfig, all AllowList
  entity/protocol setters, setRedemptionFee, setSweepDestination,
  setMaximumAcceptablePriceDelta. The detector does not model the
  internal `_checkOwner()` call. `permit` (5) is signature-gated:
  deadline, per-owner nonce, EIP-712 digest with chainid + contract
  in the domain separator, `isValidSignature` reverts on bad or
  malleable signatures before the nonce increments.
  `transferFrom`/`encumber`/`encumberFrom`/`release` (12, V1–V3)
  spend allowance and/or the caller's own encumbrance and check
  allowlist permission on source/destination; encumber only
  encumbers the caller's (or allowance-approved owner's) balance.
- Oracle-zero-answer 5: `_getChainlinkPrice` marks any answer
  below the positive MINIMUM_ACCEPTABLE_PRICE as bad data, and
  every calculation path (`calculateSuperstateTokenOut`,
  `calculateUstbIn`, `_calculateUsdcOut`) reverts
  BadChainlinkData before dividing by the price. Zero/negative
  answers never reach the divisor.
- Oracle-staleness-underflow 5: `block.timestamp -
  _chainlinkUpdatedAt` panics if a feed ever reports a future
  `updatedAt`. Real code shape, but impact is subscribe/redeem
  denial-of-service only, it needs the Superstate-operated NAV
  oracle itself to publish a future timestamp, and the class is
  already covered by prior audits (below). Not a candidate.
- Oracle-dependence 5: single-source NAV pricing is the product
  design (SuperstateOracle checkpoint extrapolation with owner-only
  checkpoints, delta cap, chronology checks, 5-day stale
  expiration; consumers add stale + minimum-price guards). No
  unprivileged price-manipulation path was found.

## Manual review

Token (V1–V4 + current): mint/bulkMint/adminBurn/pause/setters
owner-gated; transfer/transferFrom check allowlist on both sides,
burn-to-self is the offchain-redeem path; subscribe requires the
same entity for payer and recipient (or self) and an allowlisted
destination in `_mintLogic`, oracle stale/min-price guard, fee cap
10 bps; bridge burns only the caller's tokens to an
owner-enabled chain id. AllowList: entity/protocol permissions
mutually exclusive, protocol addresses must have code, entity id
changes must pass through zero. Redemption: Idle and Yield redeem
at the guarded oracle price after pulling the caller's tokens;
withdraw/deposit owner-only; fee setter capped at 10 bps (the
initializer writes the fee directly, so an owner-chosen initial
fee above the cap is a deployment-conditional observation only).
SuperstateOracle: checkpoints owner-only with delta cap and
chronology; `calculateRealtimeNavs` decreasing branch can
underflow on extreme extrapolation, again a known class.
RedemptionYield pays USDC to `msg.sender` while recording the
`to` parameter in the RedeemV2 event (RedemptionIdle pays `to`);
the V3 test suite explicitly asserts the redeemer receives the
USDC, so this is encoded intended behaviour, not a new candidate.

## Governance, claim-vs-live, duplicate check

Governance verdict (r254), from the first attempt's read-only
Ethereum reads: each proxy owner is a distinct EOA (Allowlist,
USTB, USCC, RedemptionIdle, oracle) and ProxyAdmin owners are
EOAs, not multisigs. Claim-vs-live (r255): official docs claim
only a "Superstate Admin Address" with Turnkey-facilitated keys;
no multisig/timelock claim exists to contradict, so the verdict
is informational, not a finding. Duplicate check (r256): 13 prior
audits on record (0xMacro A-1..A-11, ChainSecurity SUPTB, Zellic
Feb 2026 over the private superstate-evm-audit repository —
AllowlistV4, FundToken/EquityToken, RedemptionV2, DIP — 4 Low +
2 Info), no open Critical. No candidate survived manual review
plus duplicate check, so the pre-draft gate was never reached and
no PoC or draft was built.

## Verdict and remainder

Honestly empty on the auditable Apr 2025 public source: 69/69
sweep findings false positives or known classes, manual review
clean for unprivileged exploitation, governance informational.
Not assessed: deployed post-Apr-2025 generation source (not
public), Solana Token-2022 programs, superstate.co and operated
infrastructure beyond public reads, offchain book-entry/bridge
relayer behaviour. Park Superstate; reopen only on user word or
a fresh public surface.
