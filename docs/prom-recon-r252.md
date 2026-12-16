# PROM recon (round 252, 16 Dec 2026)

Read-only recon on the user word 16 Dec 2026 14:42 WIB ("Jalankan"),
after the PROM program was verified from the official GitBook page
(Critical up to $50,000 / High $10,000 / Medium $2,000 / Low $500 /
Informational $100; generic scope smart contracts, bridge, consensus,
state management, transaction processing, proof generation/verification;
submit tech@prometeus.io with PoC; no contract addresses, repo, safe
harbor, automated/AI rules, or page date published). No transaction, no
active probing, no email. Sources: Promscan (Blockscout) API, public
Ethereum RPC `eth_call`/`eth_getCode`/`eth_getStorageAt` reads, Prom RPC
reads, and public registries for the token addresses.

## Chain state

Prom mainnet chain ID 227, RPC `rpc.prom.io`, explorer `promscan.io`,
native PROM. Explorer stats read live 16 Dec 2026 ~14:43 WIB:
10,988,245 blocks, 4,324,465 total transactions, 12,159 transactions
that day, 335,903 addresses. The chain is live; the bridge surface is
small (see deposit counts below).

## Pinned contracts

Deterministic CDK deployment: the bridge proxy, its implementation, and
the ProxyAdmin sit at the **same addresses on Ethereum and on Prom**.

| Component | Chain | Address | Evidence |
|---|---|---|---|
| Bridge proxy (TransparentUpgradeableProxy, EIP-1967) | Ethereum + Prom | `0x19Cc29954A602761aa3180cd0A33752DcBF4c290` | Promscan verified proxy; impl slot read on both chains |
| Bridge implementation `PolygonZkEVMBridgeV2` | Ethereum + Prom | `0xD42055F1620B57427A39f5899ED2eB53cA88271D` | Promscan verified source (Solidity 0.8.20, verified 2025-02-06); 23,135-byte runtime on both chains; uninitialized standalone (all state reads zero) |
| ProxyAdmin | Ethereum + Prom | `0x4bd367de3efdca2cad9066dd0d794296dffd2e84` | Promscan verified `ProxyAdmin`; admin slot on bridge/RollupManager/GER proxies |
| RollupManager proxy | Ethereum | `0xa1f563b1a471ff796683a19cb1adc8162eeeb879` | `bridge.polygonRollupManager()` on L1; `bridgeAddress()` returns the bridge proxy; `rollupCount()` = 1 |
| RollupManager implementation | Ethereum | `0xbee50bfb28d21627b17f3ad5fa8a72e4b4eb366a` | EIP-1967 impl slot; 23,755-byte runtime |
| GlobalExitRootManager proxy | Ethereum | `0xd0fc94e602e91a63f0ca18440960c30dd2689473` | `bridge.globalExitRootManager()` L1 and `rollupManager.globalExitRootManager()` agree |
| GER implementation | Ethereum | `0x4853fb868476da9e5bb6f8af2ee5fab75070b647` | EIP-1967 impl slot |
| GlobalExitRootL2 proxy | Prom | `0xa40d5f56745a118d0906a34e69aec8c0db1cb8fa` | `bridge.globalExitRootManager()` on Prom; Promscan proxy, impl `0xA7b62203E910708bC438cb87F17906A4FEB8a6FE` (unverified on Promscan) |
| Rollup contract (rollupID 1) | Ethereum | `0xe004b6d296ca19c470fff67fa065bc5dee0bc8c8` | `rollupIDToRollupData(1)`: chainID 227, verifier `0xe1b2acde4c00d5559e34694dc4ffff05db0d84f0`, forkID 9 |
| Trusted sequencer | Ethereum (rollup contract) | `0x62932c83c4a226679c1af67ed46e1871cd0a6b4a` | `trustedSequencer()` |
| Rollup admin | Ethereum (rollup contract) | `0x75da61d6394497eaed410670d1c0fc34c4b2a06a` | `admin()` |
| PROM token | Ethereum | `0xfc82bb4ba86045af6f327323a46e80412b91b27d` | CoinGecko registry address; `totalSupply()` = 20,000,000 PROM read live |
| PROM token | BNB Chain | `0xaf53d56ff99f1322515e54fdde93ff8b3b7dafd5` | CoinGecko registry address; relationship to the Ethereum deployment unpublished |
| Wrapped PROM (WPROM) | Prom | `0x04A21a38D5E275d6023B27504beB3095dC43B0C0` | Promscan verified `WPROM9`, supply = balance 39,490.85 WPROM |
| Hyperlane Mailbox | Prom | `0x81EbEdfc1220BE33C3B9c5E09c1FCab849a392A6` | Promscan verified `Mailbox` |
| Hyperlane ValidatorAnnounce | Prom | `0x5ae1ECA065aC8ee92Ce98E584fc3CE43070020e7` | Promscan verified |
| Hyperlane InterchainGasPaymaster | Prom | `0x7c30ac3a632dA86f012Ed0E174937182E0070C60` | Promscan verified |
| Synthetic USDT (largest) | Prom | `0x7e942605B5028E3B751dBB5Ef8afC5CF85a5A7eD` | Promscan verified, supply 93,779,886,233 raw units; several same-name USDT/USDC contracts exist, canonical one not officially pinned |
| Synthetic USDC (largest) | Prom | `0xd9c95e2ad330E11D7Dfa58f18504049f625E955e` | Promscan verified, supply 6,081,667,199 raw units |

## Live state reads

- Bridge L1 (Ethereum): `networkID()` = 0, `depositCount()` = 191,
  ETH balance 0, PROM balance **263,310.48 PROM** locked
  (`balanceOf(bridge)` read live). At the ~$4.34 spot noted 16 Dec that
  is roughly $1.14M of locked PROM — the bridge escrow is the value at
  risk, not the ~$700k application TVL.
- Bridge L2 (Prom): `networkID()` = 1, `depositCount()` = 259,
  `gasTokenNetwork()` = 0, `gasTokenAddress()` = zero address (native
  PROM gas), `isEmergencyState()` = false.
- RollupManager: `rollupCount()` = 1 — Prom is the only rollup on this
  manager; it is a sovereign CDK deployment, not the shared Agglayer
  manager. Last verified batch word in `rollupIDToRollupData(1)` reads
  0x96c7 (38,695) in both batch fields at read time.
- Upgrade authority: ProxyAdmin owner on Ethereum is
  `0x8984eeb3958b34907d59c60524c61aba2612ed48`, a contract answering
  `getMinDelay()` = 3,600 seconds (1-hour timelock). On Prom the
  ProxyAdmin owner is `0x49047B253bb31498b6d4F26380a7ba09986413f9`,
  Promscan-verified `PolygonZkEVMTimelock`, `getMinDelay()` = 3,600
  seconds. Proposer/executor role holders were not enumerated this
  round.
- The bridge implementation standalone is uninitialized (networkID,
  GER manager, rollup manager, depositCount all zero; no proxy slots) —
  normal for an implementation behind a proxy, recorded so a future
  audit does not mistake it for the live bridge.

## Not verified / not pinned

- No official contract list exists; every address above is pinned from
  explorer/RPC evidence, not from Prom documentation. Scope wording
  ("smart contracts, bridge, consensus, proof") does not name these
  contracts, so a finding would need the scope argument made from the
  generic wording.
- L1 implementation source verification on Etherscan/Sourcify was not
  confirmed this round (Sourcify API returned 400 for the query shape
  used); the L2 bridge source is Promscan-verified and the runtime is
  byte-size-identical on L1, but source identity L1↔L2 is inferred from
  the shared deterministic addresses, not proven by hash comparison.
- GER L2 implementation is unverified on Promscan.
- Canonical synthetic USDT/USDC and the Hyperlane warp-route collateral
  contracts on Ethereum/BSC/Polygon/Optimism/Arbitrum are not pinned;
  multiple same-name tokens exist on Prom.
- Governance beyond the timelocks (proposer/executor holders, DAO
  contracts, VPROM `0x2F29aa023e6d75CD7f83E8371B1B06fDd64De8Cc`
  supply 1,161,000) was observed but not mapped; several same-name
  VPROM contracts exist.
- Sequencer/aggregator are trusted single addresses by CDK design;
  whether that matches Prom's public decentralisation claims was not
  checked against a dated official claim, so no discrepancy is claimed.

## Audit candidates, ranked

1. **Bridge + RollupManager + GER (L1) and bridge/GER (L2)** — the
   escrow (263k PROM) and the exit-root path. This is stock Polygon
   CDK / Agglayer-family code, heavily audited upstream (the same
   family Sentinel audited empty in round 180 for Agglayer), so value
   is in deployment-specific configuration: initializer state, emergency
   manager roles, gas-token configuration, wrapper-token deployment,
   and version drift versus upstream audited releases. ForkID 9 dates
   the rollup configuration; version pinning against upstream is the
   first audit step.
2. **Hyperlane warp routes** — synthetic USDT/USDC mint authority and
   ISM/validator configuration on Prom; configuration-class findings
   are more likely than code flaws in stock Hyperlane contracts.
3. **PROM token (Ethereum)** — 2019-era verified ERC-20, no
   mint/burn/pause/owner per public source summaries; low expected
   yield, cheap to close.
4. **Governance/timelock role holders** — 1-hour timelock is short;
   who proposes/executes decides whether that is a finding or a design
   note. Needs role enumeration before any claim.

## Recommendation

Audit, one bounded round: pin deployed versions against upstream CDK
releases, read initializer/role/emergency configuration on both
chains, enumerate timelock proposers/executors, and sweep the verified
bridge source. Expected yield is honestly low — stock audited code,
small escrow, self-hosted program with no safe harbor and no page
date, so payment certainty is the weakest part. Park after that round
if configuration reads are clean; do not start with Hyperlane or the
token.
