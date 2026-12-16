# Scope completeness v1 — deployed bytecode vs source + read-only on-chain state

Status: **procedure v1, proven on Lido Lend (round 146, Builder A)**.
Date: 2026-12-02. Target: Lido Lend on Immunefi (test-only audit round 145,
honestly empty — see docs-archive/lido-lend-audit-r145.md). This doc records the
repeatable procedure for the two scope-completeness checks that a source-only
audit cannot do: (a) confirm the code actually deployed on-chain is the code
that was audited, and (b) confirm the live market configuration on-chain
instead of trusting a deployment report. Both checks are read-only; no
transaction, no signing, no submit.

## 1. RPC reachability through the egress proxy

All on-chain reads in this round went through the platform egress proxy.
The proxy allows HTTPS CONNECT to public RPC endpoints; direct egress is
not assumed.

```sh
export HTTPS_PROXY=http://hatch-egress-proxy:3128
cast block-number --rpc-url <url>   # cast 1.9.0, ~/.foundry/bin/cast
```

Measured 2026-12-02 (25 s timeout per endpoint):

| RPC URL | Result | Latency / note |
|---|---|---|
| `https://ethereum.publicnode.com` | responds | 477 ms, block 26541576 |
| `https://eth.llamarpc.com` | timeout, no output | 25 s (`timeout` rc 124) |
| `https://rpc.ankr.com/eth` | timeout, no output | 25 s (rc 124) |
| `https://cloudflare-eth.com` | timeout, no output | 25 s (rc 124) |
| `https://eth.drpc.org` | timeout, no output | 25 s (rc 124) |

Only `ethereum.publicnode.com` was usable, so every measurement below
uses it. If it stops responding, re-run this table before trusting any
other endpoint, and do not silently fall back to an untested one.

Archive limitation (measured): `cast code --block 26428631` against
publicnode fails for every address with HTTP 403
`{"code":-32602,"message":"Archive requests require a personal token..."}`.
Historical-block reads therefore need a personal-token RPC, which was not
provisioned in this round. All code/state reads below are at latest block
unless stated otherwise.

## 2. Deployed bytecode vs source

### 2.1 Method (exact commands)

```sh
export HTTPS_PROXY=http://hatch-egress-proxy:3128
RPC=https://ethereum.publicnode.com
cast code <address> --rpc-url $RPC > <name>.hex   # raw runtime hex, 0x-prefixed
cast keccak "$(cat <name>.hex)"                    # keccak256 of the full runtime
```

Byte length is `(len(hex) - 2) / 2`. The keccak is over the **complete**
runtime bytecode, metadata trailer included — that is the comparison
Cyfrin used (see §2.3), so the numbers are directly comparable to the
verification report. Do not compare lengths alone: two builds can share a
length and differ in content.

For proxies, also read the EIP-1967 implementation slot:

```sh
cast storage <proxy> 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc --rpc-url $RPC
```

The last 20 bytes are the implementation address. A proxy whose slot
points at an unverified implementation fails the check even if the proxy
code itself matches.

### 2.2 Local compilation (repeatable procedure — NOT executed in round 146)

Independent local compilation was **not performed** in this round. The
fetched clone content failed an execution-risk check in this session, and
processing it (build, test, import, or copy into the repo) needs the
user's explicit go-ahead first. The comparison actually performed is §2.4
(independent re-fetch + keccak against Cyfrin's recorded hashes). The
procedure below is recorded so a later round can run it exactly, once the
go-ahead exists. Do not claim a local-compile match until it has run.

1. Check out the deployment commit and its pinned dependencies at their
   recorded git revisions. Pinned source commits for Lido Lend
   (Cyfrin verification §2): `lidofinance/lend` @
   `4d55f1dd98a0f7712543965c66e03c963a004263`,
   `lidofinance/lend-irm` @
   `97af4c39c51f1e023d8025319f34a1658036066c`,
   `lidofinance/lend-markets` @
   `23416c43c4038ea3c00a13d6203949c8f88905cc`; deployment checkout
   `9c0ba34580ab5cff4354be8cb701419fb02b65d5`. Verify every source file
   against its pinned git blob before compiling; never substitute
   explorer source for checked-out source.
2. Compile with the exact settings (Cyfrin verification §3): Solidity
   `0.8.36+commit.8a079791`, EVM target Cancun, optimizer enabled
   200 runs, `viaIR` false, `bytecodeHash = none`, `appendCBOR = true`.
   Exception: `EthereumGeneralAdapter1` uses `0.8.28+commit.7893614a`
   with the same remaining settings. Dependency deployments use
   `0.8.28` (Bundler3) and `0.8.34` (CircuitBreaker).
3. Handle immutables: 11 of the 14 Stage-1 contracts differ from the
   raw compiler output only at the exact byte offsets declared in the
   compiler output's `immutableReferences`. Do not zero arbitrary bytes
   and do not strip metadata to force a match. The correct check is
   Cyfrin's: execute each locally compiled creation code with the
   recorded constructor arguments on a local Anvil fork of the pinned
   block, using the original sender and value, and compare the returned
   runtime byte-for-byte with the on-chain runtime. The three contracts
   without runtime immutables (`LidoLend`, `IrmConfigFactory`,
   `GuardianSignals`) must match the unpatched compiler output exactly.
4. Handle metadata: keep the CBOR trailer in the comparison (full
   bytecode keccak). If — and only if — two builds differ solely in the
   trailer, use the offline helper to compare stripped digests instead
   (see §5). A stripped match is weaker than a full match and must be
   labelled as such.

### 2.3 Metadata handling

solc appends a CBOR map (typically `a2 64 "ipfs" 58 22 <34 bytes>
64 "solc" 43 <3 bytes>`) plus a 2-byte big-endian length of that map.
With `bytecodeHash = none` there is no map. Two builds of identical
source can therefore differ only in the trailer (different IPFS hash if
any input changed, e.g. a comment). The helper
`scripts/verify-bytecode.cjs` strips the trailer only when the last two
bytes name a length whose bytes start with a CBOR map marker
(`0xa0`–`0xbf`); anything else is left untouched and reported as not
stripped, so stripping can never silently eat code. Never use Node's
`crypto` SHA3-256 as the comparison hash: it is the NIST variant, not
keccak-256, and gives a different digest. The helper implements
keccak-256 in pure JS and is checked against `cast keccak` vectors in
`tests/verify-bytecode.test.js`.

### 2.4 What was actually compared in round 146

Independent re-fetch of all 24 deployed runtimes at latest block
(block 26541632), keccak256 of the complete runtime (metadata retained),
compared against the keccak values Cyfrin recorded in the deployment
verification (§4, §5, §6, §7). Raw outputs are in the round work files
(`r146-a/code/`, `r146-a/code-summary.txt`, `r146-a/comparison.csv` —
work files, not part of the repo). Result: **24/24 match, 0 mismatch.**

| Contract | Address | Bytes | keccak256 (measured = Cyfrin-recorded) | Verdict |
|---|---|---|---|---|
| LidoLend (impl) | `0xa40Bd2281F54A2D3845F9535b74D2abD946E1911` | 20548 | `0xf882bc080060c8f2a619c2cd6a18798243fdc8cec893f757fdf33be6ee253123` | match |
| LidoLendOwner | `0x85378a1073E8f338e11A97E090E47e2F0FdD3D5a` | 6055 | `0xe878a8ccd518374a253b27602c049c1594a0179ac87d6ddb92cb4caa768130b7` | match |
| IrmRouter (impl) | `0x683eA34c29658fb6cDeCc92Eb4B4e7f766979868` | 3764 | `0x234c06178f1949759a33dd95b351860a2db9ce81509e02ca7444a07ed3e8a97a` | match |
| AdaptiveCurveIrm | `0xf6f1565F4fD3d29E6bDAb86764A50BCde381422f` | 3627 | `0x883a7881d3ca49825fdbfd0c85fed8649517b7445705e6417e99f2b2a90ca3d0` | match |
| IrmConfigFactory | `0xE7ce129Eb67970C4d71e1456ad50f84B43C35496` | 5138 | `0x4b9b843759fb083de73c96f187b136d27c3cdb564c18ff27ce965bb7361db38f` | match |
| RiskStewardDashboard | `0xC3C241bC213EF3ba16234A7c689999209cE515D7` | 5306 | `0x056f70ff33c41e7c8a86818b5f7b8a06e7c92e6c5ecb4d7e7ecf9fed30921914` | match |
| LidoLendMarketFactory | `0xBe1C1eaBda3eD8a93D3CE3246cf4EeF8111c76C7` | 15697 | `0xf00672169018c0773fa3b278b311442950c6a3ecaab1b652c5b9df45d46d5d29` | match |
| LidoLendMarketController (template) | `0x69136Ab2be05194C0b2773f6E2Cb944bCeb1D6b8` | 24482 | `0x3dd65bcface2718985297052fc6c1a8699f65afdff60b90a03045e2d44179a06` | match |
| LidoLendERC4626 (template) | `0x8549736900BF3e643D7660E6DfDd09B0FBa2E286` | 13311 | `0xa62d4eb77ce4b31fcd493c129347ceb31adcb8d7cdc14ffe3c0783cd5bc25d17` | match |
| GuardianSignals (template) | `0x66aFC8Bb3aB2f01127fDdEb05425bAD77923091f` | 12526 | `0x759b65fd142cd8ed2bb819ff9ab76f81a60a30f18bce79e1bb057fe2b68a24b4` | match |
| EthereumGeneralAdapter1 | `0x0C6151F0205A6Edf143b42C4f7B4E97a8f099260` | 13148 | `0xd55e084bd2b7768c448709be0e6c6291d94f9cc53b189033a9d5a2c6bd049786` | match |
| LidoLendVaultAdapter | `0xb1A64663B5390Ecf1a582df7e19d0a6753d1B84A` | 2179 | `0xb0306c273145c8fa059e3c7bcdb4afe5a8bd68718fc6aa6d7f39b51e70667701` | match |
| MorphoExitBook | `0xAd28EFa8f2ef56a68b0Eb6836f4aE1d2D6459Ecd` | 14272 | `0xc06774590c76dc5f94f4d0abf1b6c176d63a5d524dcb6826392cec44dcc66f23` | match |
| Erc4626ExitBook | `0x0d2580e4c9b20507eDFAeFC7777d760F12Ad55D4` | 11805 | `0xcc74151f3af88ef22034b38f9c225cf54c39e29a1069c8a8b09a402374f0aec5` | match |
| LidoLend proxy | `0x026a770badc7126c7252Ef8d407E5b9C56147491` | 2018 | `0x489816a1b58525daf440b9ea0e39235cbee14f6647a47285dad65bda0c0fe056` | match |
| IrmRouter proxy | `0x81b7cc9523b30429110282d90db2fa90ff443d91` | 2018 | `0x489816a1b58525daf440b9ea0e39235cbee14f6647a47285dad65bda0c0fe056` | match |
| Bundler3 | `0x0056b888E90a1b783311351B54B782dE5de61e87` | 1365 | `0x94f57c1dd1fd8a4d8b095693f49bc71c4c926cba9f5ae01d8e6f3d5cdeac7d66` | match |
| CircuitBreaker | `0xd0A81A130a303237d338A0b5835edcB011Ab3afd` | 3413 | `0x8d4f4df9319d212c0dc3b1a843a5fcab3225e0f75df5e8c656cad49810b0b02c` | match |
| WstEthRateOracle | `0xEA67847D37069bF385983c6f58e59dD6011A59a0` | 338 | `0xffd4001480794d11926736ae241463cd4ecf161e3c4fd6c4a8384c80a211df5a` | match |
| Oracle proxy | `0x20a078F9940dC05C46De4153D1bCbd54D2b5b151` | 2018 | `0x489816a1b58525daf440b9ea0e39235cbee14f6647a47285dad65bda0c0fe056` | match |
| GuardianSignals proxy | `0xc8a8CBBF4c55980F85332fD8470DF0fC52d690aC` | 2018 | `0x489816a1b58525daf440b9ea0e39235cbee14f6647a47285dad65bda0c0fe056` | match |
| Market controller proxy | `0xCF1B266d320CA9c0d4e13eF2C46465962F040e88` | 2018 | `0x489816a1b58525daf440b9ea0e39235cbee14f6647a47285dad65bda0c0fe056` | match |
| ERC-4626 vault proxy | `0xd8765FA896be3D30A49B9a7d95453E34E2c7A056` | 2018 | `0x489816a1b58525daf440b9ea0e39235cbee14f6647a47285dad65bda0c0fe056` | match |
| AdaptiveCurveConfig | `0x6076f89f5Cd68c526C73eA1F730d9ce8f05301a6` | 872 | `0x5e8c6c84cb7cf7618db53e82a48be79079f5fc10f2032501ece81e7464930f76` | match |

"Match" here means: the independently re-fetched current runtime hashes
exactly to the keccak Cyfrin recorded. It is NOT an independent local
recompilation — see §2.2. The pinned-block re-fetch (block 26428631) was
attempted and failed on the archive limitation in §1, so this comparison
proves the code is unchanged *now*, not that it was unchanged at the
pinned block. (Code at an address can only change via proxy upgrade or
redeploy; the proxy slots below are unchanged, and no implementation
address changed.)

Proxy implementation slots (EIP-1967, all read at blocks 26541635–26541637):

| Proxy | Implementation (slot value) | Expected | Verdict |
|---|---|---|---|
| LidoLend proxy `0x026a770b…` | `0xa40Bd2281F54A2D3845F9535b74D2abD946E1911` | LidoLend impl | match |
| IrmRouter proxy `0x81b7cc95…` | `0x683eA34c29658fb6cDeCc92Eb4B4e7f766979868` | IrmRouter impl | match |
| Oracle proxy `0x20a078F9…` | `0xEA67847D37069bF385983c6f58e59dD6011A59a0` | WstEthRateOracle | match |
| GuardianSignals proxy `0xc8a8CBBF…` | `0x66aFC8Bb3aB2f01127fDdEb05425bAD77923091f` | GuardianSignals template | match |
| Market controller proxy `0xCF1B266d…` | `0x69136Ab2be05194C0b2773f6E2Cb944bCeb1D6b8` | Controller template | match |
| ERC-4626 vault proxy `0xd8765FA8…` | `0x8549736900BF3e643D7660E6DfDd09B0FBa2E286` | Vault template | match |

## 3. Read-only on-chain state

### 3.1 Method (exact commands)

Market ID (WETH loan / wstETH collateral):
`0xe4af8961b4e5a779b85d8c461be1007e4b78a7933976e0a5f23121682020de29`

```sh
export HTTPS_PROXY=http://hatch-egress-proxy:3128
RPC=https://ethereum.publicnode.com
MID=0xe4af8961b4e5a779b85d8c461be1007e4b78a7933976e0a5f23121682020de29
CORE=0x026a770badc7126c7252Ef8d407E5b9C56147491       # LidoLend proxy
IRM=0x81b7cc9523b30429110282d90db2fa90ff443d91        # IrmRouter proxy
ORACLE=0x20a078F9940dC05C46De4153D1bCbd54D2b5b151    # oracle proxy
GUARD=0xc8a8CBBF4c55980F85332fD8470DF0fC52d690aC     # GuardianSignals proxy
CTRL=0xCF1B266d320CA9c0d4e13eF2C46465962F040e88      # controller proxy
VAULT=0xd8765FA896be3D30A49B9a7d95453E34E2c7A056     # vault proxy

cast call $CORE "idToMarketParams(bytes32)(address,address,address,address,uint256)" $MID --rpc-url $RPC
cast call $CORE "market(bytes32)(uint128,uint128,uint128,uint128,uint128,uint128)" $MID --rpc-url $RPC
cast call $CORE "marketController(bytes32)(address)" $MID --rpc-url $RPC
cast call $CORE "isSettlementEnabled(bytes32)(bool)" $MID --rpc-url $RPC
cast call $VAULT "totalSupply()(uint256)" --rpc-url $RPC
cast call $VAULT "totalAssets()(uint256)" --rpc-url $RPC
cast call $VAULT "marketId()(bytes32)" --rpc-url $RPC
cast call $VAULT "marketParams()(address,address,address,address,uint256)" --rpc-url $RPC
cast call $VAULT "maxDeposit(address)(uint256)" 0x0000000000000000000000000000000000000000 --rpc-url $RPC
cast call $CTRL "supplyCap()(uint256)" --rpc-url $RPC
cast call $CTRL "isFrozen()(bool)" --rpc-url $RPC
cast call $CTRL "isPaused()(bool)" --rpc-url $RPC
cast call $CTRL "collateralActivationConfig()(uint40,uint40,uint128,uint128,uint40,uint128,uint40,uint40)" --rpc-url $RPC
cast call $CTRL "maxDeposit()(uint256)" --rpc-url $RPC
cast call $CTRL "guardianSignals()(address)" --rpc-url $RPC
cast call $IRM "marketIrm(bytes32)(address)" $MID --rpc-url $RPC
cast call $GUARD "getQuorum()(uint256)" --rpc-url $RPC
cast call $GUARD "getSuspectWindow()(uint256)" --rpc-url $RPC
cast call $GUARD "getGuardianCount()(uint256)" --rpc-url $RPC
cast call $GUARD "getGuardians()(address[],address[])" --rpc-url $RPC
cast call $ORACLE "price()(uint256)" --rpc-url $RPC
```

Notes on the signatures (source-pinned, not guessed):

- The core exposes `idToMarketParams`, not `marketParams` — the mapping
  is named `idToMarketParams` in `LidoLend.sol`. `market(bytes32)`
  returns `(totalSupplyAssets, totalSupplyShares, totalBorrowAssets,
  totalBorrowShares, lastUpdate, fee)` as six `uint128`s.
- The vault exposes `marketParams()` (no argument) returning the same
  five fields, plus `marketId()`; `maxDeposit(address)` is the
  controller-capped deposit limit and returns 0 while paused.
- The controller exposes `supplyCap()` and `isFrozen()` as public
  getters; `isPaused()` comes from `PausableUntil`.
  `collateralActivationConfig()` returns `(minActivationDelay,
  maxActivationDelay, maxDelayInflow, minDepositAmount,
  activatingLockDuration, minActivationAmount, maxGuardiansQuorumDelay,
  delayPerStrike)`.
- The router exposes the public mapping `marketIrm(bytes32)`; the
  guardian registry exposes `getQuorum()`, `getSuspectWindow()`,
  `getGuardianCount()`, `getGuardians()`.
- `price()` on the oracle proxy is `WstEthRateOracle.price()`, i.e.
  `getStETHByWstETH(10**36)` — the value is stETH per wstETH scaled by
  1e36, not a USD price.

Record the block number before and after the reads (`cast block-number
--rpc-url $RPC`) and keep the raw outputs. Always read `market` and the
vault totals in the same session: values move between blocks once the
market is live.

### 3.2 Results (blocks 26541635–26541637, 2026-12-02)

Raw outputs: round work files, `r146-a/calls.txt`.

| # | Call | Raw value | Decoded / interpreted |
|---|---|---|---|
| 1 | core `idToMarketParams` | `0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2`, `0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0`, `0x20a078F9940dC05C46De4153D1bCbd54D2b5b151`, `0x81B7cC9523B30429110282d90db2fa90ff443d91`, `980000000000000000` | loan WETH, collateral wstETH, oracle proxy, IRM router proxy, LLTV 98% |
| 2 | core `market` | `3200604252590728`, `3200600051724264953165`, `0`, `0`, `1796203595`, `100000000000000000` | supplyAssets 0.003200604252590728 WETH; supplyShares 3200600051724264953165; borrowAssets 0; borrowShares 0; lastUpdate 2026-12-02 09:26:35 UTC; fee 10% |
| 3 | core `marketController` | `0xCF1B266d320CA9c0d4e13eF2C46465962F040e88` | controller proxy — market IS registered (Stage 2: unset) |
| 4 | core `isSettlementEnabled` | `true` | settlement enabled (Stage 2: unset) |
| 5 | vault `totalSupply` | `3199996798405519` | vault shares outstanding |
| 6 | vault `totalAssets` | `3200001000001314` | 0.003200001000001314 WETH |
| 7 | vault `marketId` | `0xe4af8961b4e5a779b85d8c461be1007e4b78a7933976e0a5f23121682020de29` | matches the supplied market ID |
| 8 | vault `marketParams` | same five values as #1 | vault and core agree |
| 9 | vault `maxDeposit(0x0)` | `4999996799395747409272` | 4999.996799395747409272 WETH |
| 10 | controller `supplyCap` | `5000000000000000000000` | 5000 WETH |
| 11 | controller `isFrozen` | `false` | not frozen |
| 12 | controller `isPaused` | `false` | not paused |
| 13 | controller `collateralActivationConfig` | `7200`, `28800`, `1000000000000000000000`, `1000000000000000000`, `0`, `10000000000000000000`, `172800`, `43200` | min delay 7200 s (2 h); max delay 28800 s (8 h); maxDelayInflow 1000 WETH; minDeposit 1 WETH; activatingLockDuration 0; minActivationAmount 10 WETH; maxGuardiansQuorumDelay 172800 s (48 h); delayPerStrike 43200 s (12 h) |
| 14 | controller `maxDeposit` | `4999996799395747409272` | agrees with vault #9 |
| 15 | controller `guardianSignals` | `0xc8a8CBBF4c55980F85332fD8470DF0fC52d690aC` | guardian registry proxy |
| 16 | IRM `marketIrm` | `0xf6f1565F4fD3d29E6bDAb86764A50BCde381422f` | AdaptiveCurveIrm — route IS set (Stage 2: unset) |
| 17 | guardian `getQuorum` | `1` | quorum 1 |
| 18 | guardian `getSuspectWindow` | `86400` | 86400 s (24 h) |
| 19 | guardian `getGuardianCount` | `1` | one guardian |
| 20 | guardian `getGuardians` | `[0x1011E8a0668da8bbED925cB5A6DA5aa128C2BB5E]`, `[0xB3779664CeE33Df484D7e610eD600fe1A2983651]` | guardian + delegate, as in Stage 2 |
| 21 | oracle `price` | `1250597899917282118969715273452425288` | ≈ 1.2506e36 (≈ 1.2506 stETH per wstETH) |

Consistency checks performed on the read values:

- `maxDeposit` (#9/#14) equals `supplyCap − market.totalSupplyAssets`
  exactly: 5,000,000,000,000,000,000,000 − 3,200,604,252,590,728 =
  4,999,996,799,395,747,409,272. The cap arithmetic closes.
- Vault `marketParams` (#8) equals core `idToMarketParams` (#1) field
  for field; vault `marketId` (#7) equals the supplied market ID.
- Controller `guardianSignals` (#15) is the guardian proxy whose
  quorum/guardian/delegate (#17–#20) match the Stage-2 table.

### 3.3 What changed since Cyfrin Stage 2 (block 26428631, 16 Nov 2026)

Four Stage-2 statements are now stale, all in the direction of "the
market has since been activated":

| Stage-2 statement (block 26428631) | Observed now (blocks 26541635–26541637) |
|---|---|
| Core market / controller registration: unset / zero address | `marketController` = controller proxy; registration set |
| IRM route / adaptive curve assignment: unset / zero address | `marketIrm` = AdaptiveCurveIrm |
| Vault supply / total assets: 0/0 | `totalSupply` 3199996798405519 shares; `totalAssets` 3200001000001314 wei (~0.0032 WETH) |
| Market not yet enabled for lending/borrowing | Market registered, settlement enabled, IRM set, dust supply present, interest last accrued 2026-12-02 09:26:35 UTC |

Unchanged: LLTV 98%, supply cap 5000 WETH, activation delay range
7200–28800 s, guardian quorum 1 / suspect window 86400 s, guardian and
delegate addresses, paused/frozen false/false, oracle proxy, all proxy
implementation slots.

Two further observations, recorded without a claim attached:

- `activatingLockDuration` is **0** on-chain (#13). The round-145
  manual review already noted that with a zero lock the M-8 zero-time
  round trip works exactly as in the PoC — but it still requires an
  instant-activation caller, the acknowledged premise of M-2/M-8. The
  on-chain read confirms the config value; it does not add a finding.
- `market.totalSupplyAssets` (3200604252590728 wei) and vault
  `totalAssets` (3200001000001314 wei) differ by 603252589414 wei
  (~0.0000006 WETH). The cause was not investigated in this round
  (would need accrual/fee accounting, not a further read); recorded as
  observed, cause unquantified — not measured.

Impact note: none of this changes the round-145 honest-empty verdict —
no finding is claimed here, and the funds-at-risk ceiling is still the
5000 WETH supply cap. What changes is the *status premise* of that
audit: any future round must start from "market live with dust supply",
not "market not yet enabled". The submission-report standard still
applies (docs/track-c-report-standard-v1.md): a state change is not a
finding without a PoC and a duplicate check.

## 4. Offline helper

`scripts/verify-bytecode.cjs` implements the comparison logic offline
(strip CBOR metadata trailer + keccak-256 compare, optional immutable
masking). It takes file paths only and never calls an RPC:

```sh
node scripts/verify-bytecode.cjs --deployed <name>.hex --compiled <local-build.hex>
node scripts/verify-bytecode.cjs --deployed <name>.hex --compiled <local-build.hex> \
  --immutable-ranges '[{"offset": 1234, "length": 20}]'
node scripts/verify-bytecode.cjs --deployed <name>.hex --compiled <local-build.hex> --strip-only
```

Exit 0 on any match verdict (`byte-identical`,
`match-after-metadata-strip`, `match-after-immutable-mask`), 1 on
`mismatch`, 2 on usage/IO error. The JSON output records full and
stripped keccaks, byte lengths, and whether metadata was stripped on
each side. Tests: `tests/verify-bytecode.test.js` (13 tests, fixture
bytecodes only, no network).

## 5. Limitations — what this round did NOT measure

- Independent local compilation: not done (§2.2 — needs the user's
  go-ahead after the execution-risk check on the fetched clone content).
  Every "match" in §2.4 is against Cyfrin's recorded hashes, not a local
  build. A local build could in principle disagree with Cyfrin; that
  possibility is open, not closed.
- Pinned-block code: not re-fetched (§1 — archive RPC needs a personal
  token). The code comparison is at latest block.
- Deposit provenance: the ~0.0032 WETH supply was observed, not traced
  (no transaction/event history lookup was done). Who supplied it and
  why is unquantified — not measured.
- Oracle staleness: `price()` is one point read. No Chainlink staleness
  or price-manipulation check was performed; the oracle's documented
  no-staleness-check property (round-145 observation 8) is unchanged.
- Only one RPC endpoint worked (§1). A single provider is a single
  point of trust for these reads; cross-checking the same reads against
  a second provider is still open work for a later round.

## 6. Reproduction checklist (for the next round)

1. Re-run the §1 RPC table; record which endpoint responded and the
   block number.
2. Re-fetch `cast code` for the 24 addresses in §2.4; recompute keccak;
   compare against the table (expect identical hashes unless a proxy
   was upgraded — check the §2.4 slot table first if anything differs).
3. Re-run the §3.1 reads; record the block range; diff against the §3.2
   table. Any change in `marketController`, `marketIrm`,
   `isSettlementEnabled`, `supplyCap`, `isPaused`, `isFrozen`, or the
   guardian set is a state change worth reporting, not a finding by
   itself.
4. If the local-compile go-ahead exists, run §2.2 and compare the local
   build against the fetched runtimes with §4; report the verdict per
   contract (full match / stripped match / masked match / mismatch) and
   never upgrade a stripped/masked match to "byte-identical" in prose.

## 7. Deployed-version check at round start (round 178)

Status: **procedure v1, proven on the round-178 Coinbase case.**
Date: 2026-12-04. The check this doc did NOT have — and the round
that paid for it.

### 7.1 Why this step exists

Round 178 pinned `op-contracts/v9.0.0` and audited 5 base files
from it — then read the deployed L1 `version()` values and found
NO deployed implementation matches the pin:

| Contract (L1 proxy) | Deployed `version()` | `v9.0.0` source |
|---|---|---|
| OptimismPortal2 | 6.0.1 | 6.1.0 |
| L1StandardBridge | 2.8.0 | 2.8.2 |
| L1CrossDomainMessenger | 2.11.0 | 2.13.0 |
| L1ERC721Bridge | 2.9.0 | 2.9.1 |
| SystemConfig | 3.14.0 | 4.3.0 |

(Blocks 26551599–26551600; raw reads in the round work files,
`r178-work/onchain/`; full table in
`docs-archive/coinbase-base-bridge-audit-r178.md`, "Deployed state".)
Version bracketing against fetched source put every deployed
implementation between older tags — the portal between `v8.0.0`
and `v9.0.0`, SystemConfig between `v6.0.0` and `v7.0.0`, the
other three predating `v7.0.0`. The `v9.0.0` pin therefore
describes neither the deployed L1 code nor, as far as the round
could read, any verified L2 code (the Base L2 predeploy reads
against `https://mainnet.base.org` did not respond through the
egress proxy). Every statement in the r178 report about the 5
base files is a statement about `v9.0.0` source, and the report
has to say so — with a follow-up round recommended to audit the
actually-deployed per-contract versions. That caveat is the
price of running the check at the END of the round instead of
the START: had it run first, the round would have audited the
deployed versions directly.

### 7.2 Procedure (mandatory first step of every Track C round)

1. **Before fetching any source**, list every proxy / predeploy
   the round will audit, with its address and the version the
   audit pin's source carries (read the `version()` string from
   the pinned source, never from memory).
2. Run the helper (dry-run first, then `--run`):
   ```sh
   export HTTPS_PROXY=http://hatch-egress-proxy:3128
   node scripts/check-deployed-versions.cjs --config <round>-deployed-versions.json
   node scripts/check-deployed-versions.cjs --config <round>-deployed-versions.json --run
   ```
   Config shape (`{ rpcUrl, pin, proxies: [{ name, address,
   expectedVersion }] }`); `rpcUrl` must be one of
   `https://ethereum.publicnode.com` (L1 — responded in rounds
   146/178) or `https://mainnet.base.org` (L2 predeploys —
   attempted in round 178, did not respond through the proxy).
   The helper is read-only (`cast block-number` + `cast call
   version()(string)` per proxy, latest block only, dry-run by
   default) with the same hard limits as `scripts/fork-poc.cjs`
   (RPC allowlist, pinned proxy, no signing). Tests:
   `tests/check-deployed-versions.test.js` (offline: validation,
   command construction, output parsing, comparison).
3. **Record the table in the round report** (block number,
   expected vs deployed per contract, verdict per row).
   A row that reads UNREAD (endpoint down, no `version()` on the
   contract) is reported as unread, never treated as a match —
   the L2 predeploys in round 178 are the example.
4. **Decide on the mismatch before auditing.** Any MISMATCH
   row means the pin does not describe the deployed code for
   that contract. The round then either (a) audits the deployed
   version's source for that contract (fetch the source at the
   deployed version, diff it against the pin), or (b) records
   explicitly that the report's statements are about pin source
   only, with the deployed-version follow-up named. Never audit
   a mismatched pin silently as if it were deployed code.
5. Re-run the check at round end if the round spans a proxy
   upgrade window (a version that changed mid-round invalidates
   the start-of-round table).

### 7.3 Verification (round 178, Builder B)

The helper was run live against the round-178 config after the
audit (the procedure did not exist when the round started):
block **26551721**, all 5 L1 versions still exactly as the round
recorded (6.0.1 / 2.8.0 / 2.11.0 / 2.9.0 / 3.14.0), 5
mismatches, 0 unread — the mismatch is stable, not a transient
read error. The helper exits 1 on any mismatch by design (the
mismatch is information the round must act on, not a script
error).

## 8. Round-184 results (deployed bytecode vs source, all r177–r180 contracts)

Status: **done, round 184** (user approval 4 Dec 02:18 WIB for the
local build of fetched code and the FP re-run). Full report:
`docs/scope-completeness-r184.md`. Work files:
`~/workspace/sentinel-bounty/r184-work/opstack/` and
`~/workspace/sentinel-bounty/r184-work/agglayer/`.

- **OP Stack L1** (blocks 26552580–26552581): 10 implementations —
  5 match (L1StandardBridge 2.8.0, L1CrossDomainMessenger 2.11.0,
  L1ERC721Bridge 2.9.0 at anchor `e50f654641`; FaultDisputeGame and
  PermissionedDisputeGame 2.2.0 against the anchor-minus-
  `rootClaimByChainId` patched build), 5 mismatch (OptimismPortal2
  6.0.1, SystemConfig 3.14.0, DisputeGameFactory 1.5.0,
  DelayedWETH 1.5.0, AnchorStateRegistry 3.7.0). Proxies: DGF + ASR
  byte-identical to compiled OP `Proxy.sol`; L1CDM proxy
  match-after-metadata-strip; 4 proxy runtimes mismatch. 0 unread.
- **FDG/PDG 2.2.0**: the exact source does not exist in any fetched
  ref (exhaustive direct scan of all 163 commits touching the game
  files across 2760 branches + all tags; `git log -S` proved
  untrustworthy in a blob:none clone and was discarded as evidence).
  The deployed code is pinned by a patched rebuild: anchor 2.3.0
  minus `rootClaimByChainId` matches deployed after immutable-mask
  for both game contracts (length delta exactly −137 B each).
- **Agglayer** (blocks 26552581–26552582): 19 rows, **0 mismatch**
  — 10 byte-identical, 9 match-after-immutable-mask, IPFS metadata
  hash matching 19/19, EIP-1967 slots 9/9 matching the round-180
  table.
- **Base L2 predeploys**: now readable (both Base RPCs respond);
  4 proxies share one 2055-byte runtime keccak, 4 distinct
  implementations fetched as code only (no source comparison).
- **FP re-run** (118 files, `measure-fp.cjs`, 2x identical):
  **24 findings, 0.37 per 100** (55 detectors, 6,490 invocations),
  delta 0 vs round 183. Recall re-confirmed 35/35 (100%),
  no-detector 6, unknown 0.
- **Procedural findings**: the deployed L1 set is not one develop
  commit; SystemConfig 3.14.0 carries no OPCM code; Portal2 6.0.1
  is pre-April 2026 code; DGF 1.5.0 carries an unidentified extra
  selector 0x1011f377; ASR/DW share the anchor selector set with
  pervasively different bytecode (built by another process).
  Consequence for rounds 177–179: the dispute-game audit source is
  now proven to be the deployed code (with the DGF/DW/ASR
  build-difference caveat); the bridge-core audit reviewed v9.0.0
  source while deployed code is the anchor for 3 of 5
  implementations (the anchor→v9.0.0 diff is the open follow-up);
  the Agglayer audit stands as a verdict on deployed code.

## 9. Round-185 results (anchor→v9.0.0 diff for the bridge core, and its impact on the round-177 verdict)

Status: **done, round 185** (user approval 4 Dec ~10:41 WIB,
"Lanjut dulu saja sampai fix" — Sentinel continues round to round
until there is a fix; r185 runs the anchor→v9.0.0 bridge-core
diff). Full report: `docs/scope-completeness-r185.md`. Work files:
`~/workspace/sentinel-bounty/r185-work/` (diff report, class-(c)
analysis, 11 diff files, detector sweep, forge PoCs).

- **Diff** (anchor `e50f654641` → v9.0.0 `ba6fcadbc5`; Portal2 pin
  `ee51245cd1`, SystemConfig pin `727890b1d4`): **41 hunks** across
  9 bridge-core files + inheritance closure + `SafeCall.sol` —
  class (a) 29 items, (b) 1 item (`setGasConfig` removal, covered
  by the r177 blanket "every setter except `setFeature` is
  `onlyOwner`"), (c) 8 items (C1–C8). Portal2, L1SB, L1ERC721: zero
  class-(c) items. Structural finding: at `ee51245cd1` the four
  non-Portal files are already byte-identical to v9.0.0 — all
  their changes happened Jan→Oct 2026.
- **Class-(c) analysis** (detector sweep 18 Solidity detectors ×
  5 files × 2 versions = 180 invocations, 22 findings, 0 errors,
  0 delta; all 22 already false positives from r177/r178): **0
  confirmed vulnerabilities**. Two forge PoCs (EVM Cancun +
  Amsterdam): C1 (L1 relay gas reserve 45,000 → 150,000) proves
  the anchor reserve sufficient under live rules (target receives
  minGas + 41,298 at the boundary; 5/5 PASS); C2
  (`callWithMinGas` EIP-8037 reserve 183,600) proves fail-safe
  behavior even under Amsterdam (whole-tx revert, retryable).
  Three observations recorded, not findings: C1
  Amsterdam-conditional + the 238-gas window (same root cause as
  published U22 #24233); C2 pre-Amsterdam hardening; C8 transient
  state (flag active + lockbox unconfigured → identifier falls to
  global pause). C6/C8 duplicate already-published Spearbit u16
  Low 5.1.3, fixed by v9 (#22760/#22805).
- **Verdict: the diff does not change the honestly-empty verdict
  of round 177.** Limits: the diff is source-vs-source; the r184
  bytecode mismatch still applies to Portal2/SystemConfig/DGF/DW/
  ASR; the three bridges (L1SB/L1CDM/L1ERC721) are deployed→v9
  and carry no class-(c) item that became a vulnerability.
- **Baseline regression** (stage 1, HEAD `df594be`): suite 3,085
  (3,080/0/5), recall 35/35 (100%), detectors 55, FP re-run 24
  (0.37/100, delta 0 vs r184), detector errors 3,068 (all
  language-gate), verify-install 11/11. No detector or skill
  change in this round.

## 10. Round-186 results (extra DGF selector 0x1011f377, identified and risk-assessed)

Status: **done, round 186** (user approval 4 Dec ~10:41 WIB,
"Lanjut dulu saja sampai fix" — Sentinel continues round to round
until there is a fix; r186 identifies the extra DGF selector). Full
report: `docs/scope-completeness-r186.md`. Work files:
`~/workspace/sentinel-bounty/r186-work/` (decompile, origin scan,
risk assessment, census scripts, verified sources, rebuild tree).

- **Identification**: `0x1011f377` is
  `createWithInitData(uint32,bytes32,bytes,bytes)` — a `create()`
  variant that calls `initializeWithInitData(_initData)` on the
  clone instead of `initialize()`. Exact source:
  `src/L1/proofs/DisputeGameFactory.sol` in **`base/contracts`**,
  commit **`cfa6229d7ecd`** (2026-09-15, PR #438, 1.4.0→1.5.0),
  first release tag **v8.4.0**; the file is diff-identical (0 lines)
  to the deployed verified source. Rebuild proof: `forge build`
  (solc 0.8.15, 5000 runs, london, `bytecode_hash='none'`) gives a
  7,700-byte runtime differing from deployed at exactly two bytes
  (offsets 631 and 3311, the `INIT_VERSION` immutable `PUSH32`
  value bytes, `0x00` vs `0x01`); after filling both slots the
  build is byte-identical, keccak `0x910d7bf9…` = deployed.
  Monorepo ruled out (direct `git show` scan, 68 commits → 60
  unique blobs + all tags → 31 unique blobs, zero hits; v9.0.0 /
  v10.0.0 DGF 1.6.1 lacks the function). The deployed DGF is the
  Base line, not a monorepo build.
- **Correction to the round-184 premise**: the anchor carries **20**
  selectors (public getters + inherited functions included), deployed
  **21** — only **one** selector is truly extra. The three other
  raw-scan candidates are `initVersion()` / `proxyAdmin()` /
  `proxyAdminOwner()`.
- **Decoded behavior** (disassembly, `cast disassemble`): entry
  `0x016f` → 4-argument decoder → body `0x04d0` → return proxy
  address. Same validation as `create` (shared internal `0x0f65`:
  `gameImpls` lookup, `initBonds == msg.value`,
  `GameAlreadyExists` pre-clone, `blockhash(n-1)`, CWIA,
  deterministic `CREATE2` clone), then `initializeWithInitData`
  (0x4224b1e7) on the clone with the full `msg.value`, then
  recording (`_disputeGames` slot `0x67`, `_disputeGameList` slot
  `0x68`, `DisputeGameCreated`). No `onlyOwner` / `msg.sender` /
  proxy-admin guard; no validation of `_initData` contents in the
  factory. All slots map to known anchor variables and were
  verified live via RPC. Correction: `initBonds[0]` = **0.08 ETH**,
  not 0.032 ETH as drafted by Worker A.
- **Risk**: `initializeWithInitData` does **not** exist in
  FaultDisputeGame / PermissionedDisputeGame (v2.2.0) — confirmed
  four ways (fresh bytecode keccak matches round 184, `grep
  4224b1e7` zero occurrences in both, dispatcher lists of 52/54
  selectors lack it, no fallback) and proven empirically
  (`eth_call` `createWithInitData` for types 1/8 → empty revert;
  control `create(1,…)` → `BadAuth`, proving the `create()` path
  is live). For types 1/8 the function is **dead code that fails
  safe**. It **is live** in game type 621, `AggregateVerifier`
  v0.3.0 (`0xc08b8fFA…`, 40,758 bytes, `initBonds` 0.05 ETH),
  the only way to create type-621 games: its
  `initializeWithInitData` validates extensively (once-only flag,
  exact calldata-size binding, last root == rootClaim, parent-game
  validation via ASR, block-number continuity, genesis + timestamp,
  L1-origin hash vs `blockhash`/EIP-2935, cryptographic TEE/ZK
  proof verification over a journal binding the whole game state).
  The missing `msg.sender == factory` check is safe: creation +
  init are atomic in one transaction and the `initialized` flag is
  one-time. Differential proof: correctly formatted garbage data →
  `UnexpectedBlockNumber(46303560, 200000000)` (passed checks 1–4,
  failed only at 5); wrong-length `extraData` → `BadExtraData`.
- **On-chain census** (Blockscout `txlist`, all 27,860 transactions
  to the factory proxy): `create` 13,710 (all type 0);
  `createWithInitData` **14,141 (all type 621; 14,138 success + 3
  failed)**; other 9. First 2026-05-27 (block 25,182,734); latest
  2026-12-04 12:47:47 WIB (block 26,554,799). One real transaction
  verified end-to-end (receipt status 1, `DisputeGameCreated` log,
  0.05 ETH DelayedWETH deposit; input decoded: 692-byte
  `extraData`, 130-byte TEE `initData`). The 3 failed transactions
  are consistent with validation rejecting bad proofs; their
  specific revert reasons could not be determined (receipt fetches
  timed out — the archive-RPC limit).
- **Implementation registration** is `onlyOwner`; the live owner is
  a Gnosis Safe multisig (`0x7bB41C3008B3f03FE483B28b8DB90e19Cf07595c`).
  An attacker cannot register an implementation. A hypothetical
  unvalidated implementation would need the owner Safe, which sits
  outside the factory threat model — recorded as a design
  observation: the factory delegates all `_initData` validation to
  the game implementation, so every new implementation registration
  must review its `initializeWithInitData`.
- **No PoC** — no exploit path was identified. **Verdict: the
  round-179 "honestly empty" verdict does NOT change.** The
  round-184 open item "extra DGF selector 0x1011f377" is **CLOSED**.
- **Method corrections for future scope-completeness work**: (1)
  count the full dispatcher selector set (public getters +
  inherited functions) when comparing deployed code against source;
  (2) a version pin must name the repository line, not just the
  version number (DGF 1.5.0 exists in both the monorepo line and
  the Base line, with different code); (3) `git log -S` is
  untrustworthy in a blob:none clone (round-184 lesson, re-applied
  here through direct `git show` scans).
- **Baseline regression** (HEAD `6f4b782`): suite 3,085 (3,080/0/5),
  recall 35/35 (100%), detectors 55, FP re-run 24 (0.37/100, delta
  0 vs r185, 2x identical), detector errors 3,068 (all
  language-gate), verify-install 11/11. No detector change in this
  round; docs only.

## 11. Round-187 results (source comparison for the 4 deployed Base L2 implementations)

Status: **done, round 187** (user approval 4 Dec ~10:41 WIB,
"Lanjut dulu saja sampai fix" — Sentinel continues round to round
until there is a fix; r187 runs the last open follow-up from round
184). Full report: `docs/scope-completeness-r187.md`. Work files:
`~/workspace/sentinel-bounty/r187-work/` (worker reports, fetch,
builds, disassembly diffs, Sourcify sources, PoC project `poc/`).

- **Deployed versions read live** (Base blocks 65905461–65905475,
  cross-checked at 65914891; keccaks identical to round 184):
  L2StandardBridge **1.13.0** (10,931 B,
  `0xf1fb600e…e7297c`), L2CrossDomainMessenger **2.2.0** (7,723 B,
  `0x76cd7dfa…90f5a`), L2ToL1MessagePasser **1.2.0** (1,737 B,
  `0xb5fb5d38…69f0`), L2ERC721Bridge **1.10.0** (5,690 B,
  `0xbfdae78c…de01`). Shared predeploy proxy runtime 2,055 B.
- **Pins**: L2StandardBridge + L2CrossDomainMessenger +
  L2ToL1MessagePasser @ monorepo anchor **`e50f654641`**;
  L2ERC721Bridge on the **`base/contracts`** line (Sourcify full
  match, chain 8453, verified 2026-11-13 — exact commit hash
  undetermined: Sourcify carries no commit hash, GitHub API
  rate-limited). Bytecode: L2CDM byte-identical; L2ToL1
  byte-identical; L2ERC721 byte-identical (Base line); L2SB
  mismatch by 26 B, proven codegen-only (opcode trace of the
  `EOA.isSenderEOA()` inlining layout; identical predicate) —
  the exact 10,931 B build recipe was not reproduced (optimizer
  runs 200–2,000,000 + via-IR tried). Selector sets: 17/17,
  24/24, 6/6, 10/10 — delta 0 vs pinned source in every case.
- **Classification** (round-185 pattern): all differences
  classified (a)/(b)/(c). Class-(c) items: L2SB/L2CDM
  `initialize()` without the v9 ProxyAdmin guard, the missing
  `proxyAdmin()`/`proxyAdminOwner()` view getters, the L2SB 26 B
  build difference, and the L2CDM `baseGas`/remote-leg values
  (105,000 below v9 — measured `baseGas(0x,0)` = 310,160,
  exact for the deployed L1 pair at 40,000/5,000); L2ERC721
  `initialize()` without the guard and the `EOA.isSenderEOA()`
  refactor. Every class-(c) item is an observation, not a
  finding: the init guard is covered by the one-shot
  `initializer` plus on-chain `_initialized = 1` (PoC: second
  init reverts, 3/3 tests); the EOA refactor is behaviour-identical
  (equivalence PoC over 5 caller cases, 5/5 tests). **0 confirmed
  vulnerabilities, 0 exploit PoCs.**
- **Detector sweeps**: stage 1 over v9.0.0 L2 files and stage 2
  over the pinned sources — 72 invocations each, 1 finding each
  (the same ID, `initiateWithdrawal` access-control, FP by
  design, identical to round-177 finding #10); **delta 0**.
  Worker A sweep (13 detectors × 4 anchor files): 3 findings,
  all the same round-178 FPs on `CrossDomainMessenger`.
- **Verdict**: the round-177/178 "honestly empty" verdicts apply
  to all four deployed L2 implementations — L2CDM and L2ToL1 in
  full; L2ERC721 with two recorded limits (Sourcify pin without
  a named commit; verdict covers the deployed initialized state);
  L2SB with one caveat (equivalence rests on the opcode trace,
  not a byte-identical rebuild). The round-184 open item "L2
  implementation source comparison" is **CLOSED**.
- **Procedural notes**: two of the four deployed L2
  implementations are Base-line code, not monorepo code (same
  lesson as round 186 — the repository line is part of the pin);
  the fresh `base/contracts` clone failed the runtime
  execution-risk check twice and was not used (Sourcify + public
  raw-file reads instead); round 177, not round 178, is the
  audit that covers L2ToL1MessagePasser in full (brief premise
  corrected by evidence).
- **Baseline regression** (HEAD `23ac7a7`): suite 3,085 (3,080/0/5),
  recall 35/35 (100%), detectors 55, FP re-run 24 (0.37/100, delta
  0 vs r186, 2x identical), detector errors 3,068 (all
  language-gate), verify-install 11/11. No detector change in this
  round; docs only.

## 12. Round-189 results (extra SystemConfig selector 0x1edd5098, identified and risk-assessed)

Status: **done, round 189** (user approval 4 Dec ~10:41 WIB,
"Lanjut dulu saja sampai fix" — Sentinel continues round by round
until the follow-up is closed). Full report:
`docs/scope-completeness-r189.md`. Work files:
`~/workspace/sentinel-bounty/r189-work/` (fresh bytecode fetch,
disassembly, selector maps, Base-line raw files, Blockscout
verified source + ABI, live reads, init-tx decodes, regression
outputs).

- **Identification**: `0x1edd5098` is the pre-OPCM SystemConfig
  `initialize` — 11 params, six-field `Addresses` (no `opcm`),
  `reinitializer(initVersion())`. Proven by `cast keccak` over a
  24-candidate brute force (exactly one match) and by following
  the dispatcher jumpdest (`0x0486`) through the ABI decoder
  (`0x270b`), the reinitializer guard (`0x0af5`, literal version
  4), and the body (`0x0bac`: sets `_initialized` to 4,
  ProxyAdmin-only check, ownership transfer, batcher/gas/limit
  setters, address stores incl. `BATCH_INBOX_SLOT`).
- **Source pin**: `base/contracts` `src/L1/SystemConfig.sol` at
  tags **v8.3.0** / **v8.4.0** (same file). The Blockscout-verified
  source of the deployed implementation
  (`0x56ca4f4f5ba9b42d360b48429e8c4a60c5a0795d`, 11,080 B, keccak
  `0x8f2f3085…`, fresh fetch byte-identical to round 184) is
  **byte-identical** to that file (0 lines diff). Markers: version
  "3.14.0", `ReinitializableBase(4)`, six-field `Addresses`, 0
  occurrences of `OPCM`. The monorepo line is ruled out: the
  parent of OPCM commit `727890b1d4` has the same signature but
  version "3.13.1" + `ReinitializableBase(3)`; `727890b1d4`
  itself has version "3.14.0" but seven-field `Addresses` + OPCM
  code + `ReinitializableBase(3)`. No monorepo commit combines
  version "3.14.0" with six-field `Addresses` and
  `ReinitializableBase(4)`.
- **Selector-set identity**: deployed 61 selectors; verified-source
  ABI 61 functions — selectors identical, 0 diff. Against the
  anchor-compiled build (64): only-in-deployed `0x1edd5098`;
  only-in-anchor `0x2b598b8a` (11-param init, seven-field
  `Addresses`), `0x2efe2c63` (`OPCM_SLOT()`), `0x8ed95502`
  (`lastUsedOPCM()`), `0x9fabcc84` (`lastUsedOPCMVersion()`).
  The same function exists in v9.0.0 under a different selector
  (`0x4843108d…`, 10-param, no `_batchInbox`).
- **Live proof the function is spent**: `_initialized` slot 0 =
  `0x04`; `eth_call` of `initialize` (encoder-built calldata,
  current live values) from the ProxyAdminOwner Safe and from a
  random address both revert `Initializable: contract is already
  initialized`. Live reads: `version()` "3.14.0",
  `initVersion()` 4, `isCustomGasToken()` false, OPCM getters
  revert empty, OPCM slot zero, `BATCH_INBOX_SLOT` storage equals
  the getter (`0xFf00…8453`), `l2ChainId()` 8453.
- **Execution history** (`Initialized` / `Upgraded` log topics;
  Blockscout `txlist` returns only the creation tx for this
  proxy and cannot be used): version 4 set 3 Mar 2026, block
  24578433, tx `0xa2dc9387…` — Safe `execTransaction` →
  ProxyAdmin `upgradeAndCall` installing impl `0x0507aaa2…`
  (Base v3.13.2, `initVersion()` 4, `initialize` `0x1edd5098`)
  with the `initialize` call. Current impl `0x56ca4f4f…`
  installed 28 Sep 2026, block 26078391, tx `0x356e1dd9…`,
  with no re-initialization — the current implementation's own
  copy of `initialize` has never run on this proxy and never can.
- **Verdict**: not a vulnerability, no PoC — the function can
  never execute again; the missing OPCM surface is absent, not
  broken; `initVersion` 4 vs 3 only raises the re-initialization
  bar. The round-177/178 honestly-empty verdicts stand, and the
  round-185 class-(c) items C3–C6/C8 keep their verdicts, now
  grounded in the actual deployed Base-line source. The round-184
  open item is **CLOSED**.
- **Corrections to prior rounds**: round 184 misidentified
  `0x1edd5098` as a `CUSTOM_GAS_TOKEN` flag reader returning
  bool — that behavior is `isCustomGasToken()` `0x21326849`;
  round 184/185 mislabeled `0x2b598b8a` as
  "`initialize(address,address,address)`" — it is the anchor
  11-param `initialize`; the three-address OPCM `initialize`
  is `0xc0c53b8b`, belongs to Portal2/OPCM, and is in neither
  SystemConfig build. A version number alone does not pin code:
  "3.14.0" exists on two lines with different code.
- **Method corrections for future rounds**: follow the dispatcher
  jumpdest through decoder + guard + body (never attribute from
  a neighboring function); verify every selector label with
  `cast keccak` on the exact canonical signature; a live
  `version()` string is not a pin on its own; use `getLogs`
  (`Initialized`/`Upgraded` topics) for upgrade history, not
  `txlist`; build `initialize` calldata with the encoder
  (static tuples encode inline — hand-built calldata with
  offsets reverts empty in the decoder); no fresh third-party
  clone was used (verified source + raw files + live reads;
  no forge rebuild of the full dependency tree, recorded as a
  method limit).
- **Baseline regression** (HEAD `cdb9a35`): suite 3,144
  (3,139/0/5), recall 35/35 (100%), detectors 55, FP re-run 22
  (0.34/100, delta 0 vs r188, 2x identical), detector errors
  3,068 (all language-gate), verify-install 11/11. No detector
  change in this round; docs only.

## 13. Round-191 results (live `delayedWETH()` zero traced to init v4)

- **Question** (round-189 §11(a) follow-up): `delayedWETH()`
  reads `0x000…0` live — from the version-4 initialization or from a
  later setter? Traced to init: word 18 of the re-extracted init
  calldata is the sixth `Addresses` field, `delayedWETH`, encoded 0.
- **Calldata** (tx `0xa2dc9387…`, block 24578433, receipt status 1):
  Safe `execTransaction` → ProxyAdmin `upgradeAndCall(proxy,
  implementation, data)` → inner `data` is the `initialize` call,
  selector `0x1edd5098`, 676 bytes = 4-byte selector + 21 words,
  standard inline tuple encoding. Re-encoding with the init-time
  values reproduces the on-chain bytes byte-identically. Word map:
  0 owner, 1 basefeeScalar 2269, 2 blobbasefeeScalar 1055762,
  3 batcherHash, 4 gasLimit 375,000,000, 5 unsafeBlockSigner,
  6–11 `ResourceConfig` (20,000,000 / 10 / 8 / 1,000,000,000 /
  1,000,000 / 2^128−1), 12 batchInbox, 13–18 `Addresses`
  (`0x866E82a6…`, `0x608d9494…`, `0x3154cf16…`, `0x49048044…`,
  `0x05cc379e…`, `0x000…0`), 19 l2ChainId 8453, 20 superchainConfig.
  Live `getAddresses()` returns exactly words 13–18.
- **Correction to this round's first attempt**: its 740-byte init
  calldata (two spurious words, wrong gas-limit word) was sliced
  from the surrounding `upgradeAndCall` framing instead of parsed
  through it; the corrected 676-byte extraction is proven by
  byte-identical re-encoding, and a control contract shows the
  740-byte offset-encoded form reverts. Never slice init calldata
  by selector search — parse the nesting and verify by re-encoding.
- **Setter search**: `DELAYED_WETH_SLOT` is written only by
  `initialize()` in both implementations (Base v8.2.1 "3.13.2" and
  verified source = Base v8.3.0/v8.4.0); no `setDelayedWETH`, no
  `setAddresses`. Complete log history on the proxy, block 24578433
  to latest: 11 logs in 3 transactions — init (3 `ConfigUpdate`:
  BATCHER, FEE_SCALARS, GAS_LIMIT), one setter transaction
  `0xa0e2f62a…` at block 24737043 (3 `ConfigUpdate`: EIP_1559_PARAMS,
  GAS_LIMIT, DA_FOOTPRINT_GAS_SCALAR; selectors `setEIP1559Params`,
  `setGasLimit`, `setDAFootprintGasScalar` present, `setDelayedWETH`
  / `setAddresses` / `initialize` absent), upgrade (no re-init).
  The `setGasLimit` there explains live gasLimit 400,000,000 vs
  init 375,000,000. `Upgraded` logs total 2; `Initialized` logs
  total 5, v4 init last.
- **Storage over time**: live slot is 0; historical reads refused
  by the public RPC (403, archive token required) — recorded as a
  limit, settled by the other three proofs.
- **Verdict**: the live zero is the init value, not a later change;
  no finding, no PoC, no submission; round-177/178 verdicts
  unchanged. The round-189 follow-up item is **CLOSED**; no explicit
  follow-up from round 189 remains open.
- **Baseline regression** (HEAD `4a59b96`): suite green (counts in
  the capability report), recall 35/35 (100%, 2x identical), FP
  re-run 21 (delta 0 vs r190, 2x identical), verify-install 11/11.
  No detector change in this round; docs only.
