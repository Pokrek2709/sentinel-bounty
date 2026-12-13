# Circle initializer deployment verification — round 218 (Track C, read-only, no submit)

On the user word 14 Dec 2026 ("Verifikasi deploy initializer
on-chain"): read-only verification of the deployment-conditional
initializer observations left by rounds 214–217, against live
deployments. Methods used: `eth_call` (view getters only),
`eth_getStorageAt`, `eth_getCode`, `eth_getBalance` over public RPC
(Ethereum `ethereum-rpc.publicnode.com`, Arbitrum
`arb1.arbitrum.io/rpc`, Celo `forno.celo.org`), plus Circle's
published address pages. No transaction, no state-changing call, and
no `initialize`/`reinitialize` invocation of any kind was made or
simulated against a live contract. Addresses come from Circle's
developer documentation or the in-scope repositories; none was
guessed. Blocks at read time: Ethereum 26,624,375, Arbitrum
533,065,675, Celo 85,300,721.

The Initializable version was read from the ERC-7201 slot
`0xf0c57e16840df040f15088dc2f81fe391c3923bec73e23a9662efc9c229c6a00`
(`openzeppelin.storage.Initializable`, as pinned in the audited
`evm-cctp-contracts/src/proxy/Initializable.sol`); `_initialized` is
the low uint64. `2**64 - 1` is the `_disableInitializers()` lock.

## Verdicts

### 1. SeizureRegistry `reinitializer(2)` (r214) — NOT VERIFIED

`SeizureRegistry.initialize` (`seizure-registry-contracts/src/
SeizureRegistry.sol:63-71`) is `external reinitializer(2)` with no
caller check; the NatSpec (`:56-62`) states the constraint is
procedural (owner calls it via `upgradeToAndCall`). The
implementation constructor does call `_disableInitializers()`
(`:49-51`), so only a non-atomic proxy upgrade leaves a window.

No official deployment address exists to check: the repository
carries no address (all deploy inputs are env vars,
`deploy-contracts/shared/Constants.sol`), Circle's developer docs
publish no SeizureRegistry address, and web search found no verified
deployment. The repository entered scope 7 Dec 2026 and its README
describes deployment as a procedure, consistent with a contract not
yet deployed or not yet published. Verdict: unverified for lack of a
published address — not evidence of an open window, and not evidence
of a closed one. Re-check if Circle publishes the proxy address; the
read that settles it is the ERC-7201 `_initialized` value on the
proxy (≥ 2 closes the window) plus `owner()` and the four role
getters.

### 2. CctpExtension implementation without `_disableInitializers` (r214) — CLOSED on the live deployment

Official address (Circle docs, HyperCore CCTP-enablement addresses):
Arbitrum `0xA95d9c1F655341597C94393fDdc30cf3c08E4fcE`. Live state:
the address is **not a proxy** (EIP-1967 implementation and admin
slots are zero; runtime code 6,630 bytes), `_initialized = 1`,
`owner() = 0x10a43bcc3ad44a290c7d94e9f349efcfa7a8fe49`,
`pendingOwner() = 0`, `rescuer() =
0x9610a0f934b3da0c108d0da64b4e5c44df82368a`, `tokenMessenger()` =
the canonical TokenMessengerV2, `token()` = Arbitrum USDC, balance
0. The audited source indeed never calls `_disableInitializers`
(`hyperevm-circle-contracts/src/CctpExtension.sol:35,85`), but the
only live instance is the contract itself and it is already
initialized, so there is no separate uninitialized implementation
for anyone to claim. The conditional observation does not survive
contact with the deployment. (A future redeploy behind a proxy
without atomic initialization would reopen the pattern; nothing
live does.)

### 3. CCTP V2 / sponsored extension proxy atomicity (r215) — CLOSED

Official addresses (Circle docs, CCTP EVM contract addresses and
HyperCore addresses). Ethereum: MessageTransmitterV2
`0x81D40F21F12A8F0E3252Bccb954D722d4c464B64` — proxy
`_initialized = 1`, `owner() =
0xb43aa882f497c0ecb395a5a54f8fa29d12289f65`, `localDomain() = 0`,
implementation `0xa30c41865729c248067704d4db9f38385cbe1186` with
`_initialized = 2**64 - 1` (locked). TokenMessengerV2
`0x28b5a0e9C621a5BadaA536219b3a228C8168cf5d` — proxy
`_initialized = 1`, `owner() =
0x2329baf15f86023e5b0f5592e230d02a51116cd5`, implementation
`0x555e272506c06e7e559d57418563742afe363ec8` locked at
`2**64 - 1`. TokenMessengerWithFees (fee-orchestrator, r214 slice)
`0x71f54F818671cD0D7ea140Da213e5C8b5C92a408` — proxy
`_initialized = 1`, `owner() =
0x928584e23ad3dc399727edd61f927f6e988b59ec`, implementation
`0x5fb936acceadbe82e1474cbda0a44cf5a600210f` locked. Arbitrum
CctpExtensionV2 `0x3289e443a95B28Bcedacc4B33C689b0C9b84ffAB` —
proxy `_initialized = 1`, `owner() =
0x9ee1a04f4ba5eb9ebb0225be8be58e720b3cd10e`, rescuer set,
implementation `0x222e520b503d60abe1e213b78ab0b7d6ba1dfd04` locked
at `2**64 - 1`, balance 0.

Every checked proxy was initialized and every implementation is
`_disableInitializers`-locked, exactly as the r215 source review
predicted. Residual risk was a proxy deployed without atomic
initialization data; none of the canonical deployments shows that.
Scope note: the same proxy addresses repeat across ~25 EVM chains;
Ethereum and Arbitrum were read, the other chains were not.

### 4. FiatToken initialize family + Celo fee adapter (r217) — CLOSED

Ethereum USDC proxy `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`
(Circle USDC address page): `version() = "2"`, `symbol() = "USDC"`,
`owner() = 0xfcb19e6a322b27c06842a71e8c725399f049ae3a`,
`masterMinter() = 0xe982615d461dd5cd06575bbea87624fda4e3de17`,
`paused() = false`, and `isBlacklisted(proxy itself) = true` — the
state `initializeV2_2` sets on itself
(`stablecoin-evm/contracts/v2/FiatTokenV2_2.sol:61`), which only
that initializer (or the trusted blacklister) produces. The
implementation behind the proxy (`0x43506849d7c04f9138d1a2050bbf3a0c054402dd`,
zeppelinos implementation slot) reports `version() = "2"` and
`owner() = 0x0000000000000000000000000000000000000001`, i.e. its own
initializer state was consumed and ownership burned to a dead
address. The permissionless one-shot windows (`initialize`,
`initializeV2`, `initializeV2_1`, `initializeV2_2`) are all behind
the live state. Honest limit: `_initializedVersion` itself was not
read directly (its slot needs the full inherited layout); the
verdict rests on version + self-blacklist + role state, which
together leave no callable initializer that changes roles, symbol,
or balances.

Celo USDC `0xcebA9300f2b948710d2653dD7B07f33A8B32118C`:
`version() = "2"`, owner and masterMinter set,
`isBlacklisted(self) = true` — same closed verdict. Celo fee
adapter `0x2F25deB3848C207fc8E0c34035B3Ba7fC157602B` (Celo
fee-currency adapter for USDC): `adaptedToken()` = Celo USDC,
storage slot 0 packs `adaptedToken` with `_initializedVersion = 1`,
`adapterDecimals = 18`, `tokenDecimals = 6`, and
`upscaleFactor() = 10**12`. `initializeV1`
(`contracts/v2/celo/FiatTokenFeeAdapterV1.sol:49-74`) requires
`_initializedVersion == 0`, so its window is closed and the adapter
points at the genuine token.

### 5. buidl-wallet SponsorPaymaster / DeploymentFactory (r216 residual) — paymaster CLOSED, factory NOT VERIFIED

SponsorPaymaster proxy `0x03dF76C8c30A88f424CF3CBBC36A1Ca02763103b`
(address from the in-scope repo,
`buidl-wallet-contracts/script/000_ContractAddress.sol:32`),
Ethereum: proxy `_initialized = 2`, `owner() =
0x199fc47fbcfd85d05b409d2333363b96beeeb0cf`; current implementation
`0xb717f3b4c4d3aa40da1ee9c92f3d5e291bfd8d05` and the legacy
implementation `0x36058Cc257967db1912FC276F9CBEC072CD572cb` both
read `_initialized = 2**64 - 1` (locked, matching
`SponsorPaymaster.sol:70`). DeploymentFactory
(`src/factory/DeploymentFactory.sol:74-78`, implementation locked
in source, proxy `initialize(address)` permissionless one-shot) has
no published deployment address in the repo constants or Circle
docs, so its proxy state is unverified for the same reason as
SeizureRegistry.

## Summary

Of the deployment-conditional initializer observations from
r214–r217, every one with a published deployment address is closed
by live state: proxies initialized, implementations locked, the
one non-proxy instance (CctpExtension) already initialized, the
FiatToken family past every one-shot window, the Celo adapter
initialized against the genuine token. Two observations remain
unverified solely because Circle publishes no deployment address
(SeizureRegistry proxy, DeploymentFactory proxy); neither is
evidence of an open window. No finding, no draft, no submit. The
Circle EVM scope is now closed at both source level (r214–r217)
and deployment level for every published address; what remains is
the 7 non-EVM repositories outside this method and the two
unpublished-address conditionals above.

Not checked: CCTP V2 deployments on chains other than Ethereum and
Arbitrum (same canonical addresses, unread), historical
initialization transactions (atomicity at deploy time is inferred
from current state, not proven from receipts), testnet deployments,
and any contract whose address Circle does not publish.
