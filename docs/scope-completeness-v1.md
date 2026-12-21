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


## Detail archive (round 380)

The historical detail sections of this document were moved verbatim to `docs/scope-completeness-v1-detail.md` in the round-380 docs restructuring; this file keeps the current summary above. Open the detail file when a round's own evidence, pins, or metrics are needed.
