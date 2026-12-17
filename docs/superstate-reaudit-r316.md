# r316 — Superstate reaudit generasi baru (18 Dec 2026)

User: "Lanjut reaudit" 18 Dec 2026 00:01 WIB. Local/read-only:
no modal, submit, email, login, transaction, scanner, X, live
hunting. Public source + deployed read-only only (RPC
eth_call/eth_getCode/eth_getStorageAt, Solana getAccountInfo).
Recall/FP/suite unchanged, no detector touched.

## Program re-verified, duplicate fence (r276/r277)

docs.superstate.com/investors/security re-read 18 Dec 2026:
Critical minimum $50,000, lower severities case-by-case, scope
smart contracts + superstate.co + Superstate-operated
infrastructure, third-party out, security@superstate.co,
explicit safe harbor, AI/LLM human-in-loop, local fork/testnet
PoC only, identity verification + sanctions screening at payout.
Unchanged from r276/r277. Fence: r276 Apr-2025 source honestly
empty (925 invocations, 69 FP/known), r277 deployed governance
informational (single-EOA owners, no multisig claim
contradicted), 13 prior audits incl. Zellic Feb 2026 (4 Low +
2 Info over AllowlistV4/FundToken/EquityToken/RedemptionV2/DIP)
and 0xMacro A-11 DIP. Nothing below re-claims those.

## What changed since r277 — the reachable surface moved

Correction to r276/r277, stated plainly: the deployed
generation's source was already public before r276, just not in
the GitHub org. The org is unchanged (6 repos; ustb +
onchain-redemptions still Apr 2025), but the deployed Ethereum
implementations are explorer-verified:

- FundTokenV1_3_0 (USTB impl 0xb3ac55dd, USCC 0x7e906c00,
  IROXX 0xfef24e68, APRIME 0x6439be76 Sourcify match, verified
  Sep–Nov 2026; VBDC 0xb796cb3c Blockscout verified) — all five
  flattened sources byte-identical (4,741 lines, md5
  14e1d42c…), solc 0.8.28.
- AllowlistV4_2 impl 0x2151706c and AllowlistV3_1 impl
  0x2f67d98b Blockscout verified (Sourcify 404).
- RedemptionIdle impl 0x8efba8af Sourcify match (Apr 2025),
  SuperstateOracle 0xe4fa682f exact_match (Dec 2024).

Deployed state re-read and unchanged from r277 where r277
completed a read: same impl/admin/owner for AllowlistV3/V4,
RedemptionIdle, USTB, USCC, VBDC; owners still single EOAs
(code length 0); token paused() false. IROXX/APRIME impls now
read (r277 dropped): 0xfef24e68 / 0x6439be76. Token config:
all five VERSION "1.3.0", allowlist = AllowlistV4 proxy,
private instrument, accounting unpaused; only USTB has oracle
(SuperstateOracle, maxDelay 3600), redemption contract, and a
USDC stablecoin config (fee 0); USCC/VBDC/IROXX/APRIME oracle
= 0, subscriptions disabled on-chain. USTB/USCC initialized
version 6, so initializeV1_2_0 reinitializer(6) is spent;
AllowlistV4 version 1. Official address list unchanged in
substance (Ethereum/Plume/Base CUSHY/Tempo APRIME/Solana five
mints + allowlist program). Solana USTB mint re-read slot
482687420: Token-2022 extensions, freeze authority and
permanent delegate identical to r277. One read did not
complete (USTB ProxyAdmin owner; approval timed out) and was
not retried — recorded as a gap, not filled by inference.

## Coverage denominator (r308)

Anchor: official security + smart-contracts pages read
2026-12-18, matrix hash 27d14d0bbc1b…, CLI exit 0. Denominator
56 cells = 7 in-scope assets × 8 domains (access-control,
accounting-oracle, signature-replay, initializer-upgrade,
allowlist-compliance, bridge-bookentry, dos-griefing,
config-governance). Tested-negative 33, tested-positive 0,
unreachable 23, pending/missing 0. Excluded with reasons:
Apr-2025 repos (audited r276, org unchanged), DIP/EquityToken
(no deployed address on the official Ethereum list), third-party
Chainlink/Pyth/RedStone feeds (out of scope).

- Ethereum FundToken/AllowlistV4/AllowlistV3/Redemption+Oracle:
  32 cells tested-negative (below).
- Solana Token-2022: config-governance tested-negative (mint
  config sample + official list), 7 cells unreachable — no
  public allowlist program source, logic not auditable.
- Plume/Base/Tempo and web/relayer: 16 cells unreachable this
  round (official list only; no fresh enumeration, no
  login/probing). r277 enumeration stands unverified-fresh,
  not read as clean.

Honestly-empty only in the r308 sense: whole denominator
accounted, no positive cell, unreachable cells stay on record.
Empty over the now-reachable deployed Ethereum generation, not
proof Superstate is clean.

## Sweep + manual review

25 Solidity detectors (r276 set) over 5 unique files: 125
invocations, 11 findings, 50 parse errors. FundToken and
AllowlistV4 flattened sources fail the subset parser on the OZ
ECDSA `error` parameter name (line 434 shape) — those 50
invocations produced nothing and are not counted as coverage;
manual text review substituted. The 11 findings (AllowlistV3
setUserPermissionForInstrument; Redemption transfer/approve/
transferFrom/setRedemptionFee/setSweepDestination/
setMaximumOracleDelay + oracle dependence/staleness/zero-answer;
Oracle setMaximumAcceptablePriceDelta) are all false positives
or r276-known classes: signature-gated or _checkOwner() first
guard, ERC20 base functions, bad-data guard before division,
future-updatedAt panic is subscribe/redeem DoS needing the
operator's own feed, single-source NAV is the design.

Manual, FundTokenV1_3_0 own code (abstracts + core): mint/
bulkMint/adminBurn/pause/setters owner-gated (_checkOwner/
_requireAuth), _mint enforces allowlist on every path,
transfer/transferFrom check sender+recipient, transfer-to-self
burns as book-entry (accounting pause only, by design),
bridge burns only caller's tokens to owner-enabled chain ids
(chainId 0 = book entry, destinations mutually exclusive),
offchainRedeem burns caller's, subscribe pulls stablecoin to
the configured sweep destination and mints at guarded oracle
price (fee cap 10 bps, $7 minimum price floor, stale/bad-data
revert, zero-out revert), permit is nonce/deadline/EIP-712
bound (chainId + contract + name + version), initializer
disable in constructor, migration reinitializer owner-gated
and spent. AllowlistV4_2: setAllowed/batch onlyOwner,
setAllowedWithSignature owner-signer + per-address nonce +
deadline + domain (chainId + contract), private-instrument
checks keyed by msg.sender token, renounce disabled.
AllowlistV3_1: entity/protocol setters onlyOwner or
owner-signature with nonce/deadline, entity/protocol mutually
exclusive, protocol addresses must have code. RedemptionIdle:
redeem pulls caller's token, pays USDC to `to`, burns via
offchainRedeem; withdraw/fee/sweep/delay owner-only, fee cap
10 bps in setter. Oracle: owner-only checkpoints with delta
cap, chronology, 5-day expiration.

## Surface checklist (r286) + actor map (r285) + ledger (r287)

Surfaces: deployed EVM tokens/allowlist/redemption/oracle
(now source-reachable), Solana mints/program, Plume/Base/Tempo,
superstate.co + operated infra, book-entry/bridge relayer,
DIP/EquityToken (excluded, no deployed pin), third-party feeds
(excluded). Actors: fund-token owners (distinct EOAs),
allowlist owner, redemption owner, oracle owner, ProxyAdmin
owners, allowlisted holders, non-allowlisted payers (subscribe),
relayer (signature submitter), NAV calculation agent (oracle
checkpoints), Uniswap-v4-style allowlist checker callers.
Ledger patterns applied: config-vs-claim governance (EOA
control, informational since r276 — no claim contradicted),
explorer-verified-source as reachable surface (the r276 miss),
signature-gated setter FP class.

## Chain-dig (r283): weirdest functions

1. `subscribe(to, …)` (Subscribable): payer msg.sender is not
   allowlist-checked and need not share an entity with `to`
   (Apr-2025 code required same entity, r276). Chain: a
   non-allowlisted payer mints to an allowlisted recipient.
   Break point: payer spends own stablecoin at oracle price,
   recipient must be allowlisted, no fund extraction or
   compliance holding by the payer. Tested-negative for loss;
   payer-identity is a policy question for Superstate, POE
   asserted observation only, not a candidate.
2. `permit` (Permittable): invalid signature silently no-ops
   instead of reverting, and DOMAIN_SEPARATOR binds the
   owner-settable token name. Chain: front-run permit griefing
   or name-change invalidation. Break point: no allowance is
   granted on bad signature, nonce only increments on valid
   signature, name change is owner-only. Known-class
   observation, not a candidate.
3. `checkAllowlist` / `_callerSymbolMatches` (AllowlistV4_2):
   arbitrary tokenAddress/caller symbol. Chain: fake token
   claiming public instrument or symbol "USTB". Break point:
   scope is PUBLIC or the caller's own address key — a fake
   token only ever reads its own permission map, never the
   real token's. Tested-negative.

## Gates and verdict

Receipt r299 / falsifier r300 / POE r310: not invoked, nothing
reached claim stage; observations stay POE asserted. Pre-draft
r237 + duplicate-check vs r276/r277 and prior audits: applied
to every mechanism above; all are negatives, known classes, or
informational governance. No candidate, PoC, draft, email, or
submit. Honestly empty for new submittable findings over the
accounted denominator: 33 tested-negative, 23 unreachable, 0
positive. The remainder is exactly the unreachable set —
Solana program source, Plume/Base/Tempo fresh enumeration,
web/relayer runtime, DIP/EquityToken deployed pins if they
appear. Park Superstate; reopen on user word or fresh surface.
