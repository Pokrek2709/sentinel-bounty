# Circle audit — round 217 (Track C, test-only, no submit)

Fourth Circle slice, on the user word 14 Dec 2026 ("Audit slice Circle
tersisa"). Program facts verified round 214 and re-checked live this
round against the published scope listing (27 assets; 17 smart-contract
repositories, unchanged since the 7 Dec additions): Circle on
HackerOne (`hackerone.com/circle-bbp`), free submit, max $5,000, no
automated-tools ban.

## Scope map (17 smart-contract repositories)

Audited honestly empty in rounds 214–217 (10): fee-orchestrator,
seizure-registry, hyperevm-circle, evm-xreserve, evm-gateway (r214);
evm-cctp, sponsored-cctp-extension (r215); buidl-wallet (r216);
evm-cpn, stablecoin-evm (r217).

Not audited (7), all non-EVM, where the Solidity detector set and this
method do not apply: noble-cctp and noble-fiattokenfactory
(Cosmos/Go), solana-cctp-contracts and solana-gateway-contracts
(Rust/Anchor), stablecoin-canton (Daml), stablecoin-near (Rust),
starknet-cctp (Cairo). The 6 SOURCE_CODE repositories (aptos-cctp,
stablecoin-aptos, stablecoin-starknet, stablecoin-sui,
stablecoin-xlm, sui-cctp) and the 4 web assets are likewise outside
this method. Every EVM smart-contract repository in scope has now
been audited.

## Slice audited

`evm-cpn-contracts` at HEAD `bde0fa75` (remote HEAD verified equal),
`src/**/*.sol`, 8 files / 2,572 lines: BatchPayment,
PaymentSettlement, PaymentSettlementV2 (attester-executed payer
intents over Permit2 witness signatures), Create2Factory, and
Configurable/Pausable/Rescuable utilities. `stablecoin-evm` at HEAD
`fc85788b` (remote HEAD verified equal), `contracts/**/*.sol`
excluding `contracts/test/`, 44 files / 5,349 lines: FiatToken
V1/V1.1/V2/V2.1/V2.2, NativeFiatTokenV2_2, the Celo variant and fee
adapter, EIP-2612/EIP-3009, minting controllers, the upgradeability
proxy family, V2/V2.1/V2.2 upgraders and helpers, and signature
utilities. Cloned source read as text only; the clones failed the
execution-risk check, so nothing was built, tested, or executed and
no PoC was run.

Sweep: 22 Solidity detectors × 52 files = 1,144 invocations, 34
findings (25 access-control, 7 fee-cap, 1 signature-replay, 1
unchecked-call; two are duplicate overload reports on
NativeFiatTokenV2_2), all false positives or deployment-conditional:

- access-control ×13 on evm-cpn (`execute`/`cancel`/`refund`,
  `addAttester`/`removeAttester`, `rescueNative`): every entry is
  gated by `onlyAttester` plus a named-attester check
  (`BatchPayment.sol:268,274-275`, `PaymentSettlement.sol:247,251,253`,
  `PaymentSettlementV2.sol:402,408-409`), `onlyConfigurator`
  (`Configurable.sol:45-46`), or `onlyRescuer` (`Rescuable.sol:125`).
- fee-cap ×7 on evm-cpn: `fee <= maxFee` is enforced before the pull
  in every path (`PaymentSettlement.sol:270,318`,
  `PaymentSettlementV2.sol:419,501`), `maxFee` is bound into the
  signed witness hashes, the payment-record fee is written from the
  already-capped actual fee and must match on refund
  (`PaymentSettlementV2.sol:435,821-826`), and `hashPaymentRecord`
  is pure. Permit amounts are exact (`value+maxFee`,
  `totalValue+maxFee`).
- access-control on FiatTokenV1 `mint`/`transferFrom`/`burn`:
  `onlyMinters`, pause, blacklist, and allowance checks in the
  bodies (`v1/FiatTokenV1.sol:121-141,258-278,363-375`).
- access-control on `FiatTokenUtil.transferWithMultipleAuthorizations`:
  permissionless relayer by design; each item is an EIP-3009
  signature verified by the token, so a front-runner only executes
  the transfer exactly as signed (`v2/FiatTokenUtil.sol:55-108`).
- access-control on NativeFiatTokenV2_2 `transfer`/`transferFrom`/
  `transferWithAuthorization`/`receiveWithAuthorization`: allowance,
  pause, spender blacklist, and EIP-3009 signature/nonce/expiry in
  the wrappers; from/to blacklist is delegated to the native coin
  authority (see below).
- access-control on `FiatTokenV2.initializeV2` and
  `FiatTokenFeeAdapterV1.initializeV1`: genuinely permissionless
  one-shot initializers (`v2/FiatTokenV2.sol:37-45`,
  `v2/celo/FiatTokenFeeAdapterV1.sol:49-74`) — exploitable only in a
  non-atomic deploy/upgrade window, closed by the upgraders'
  single-transaction flow under normal procedure (see below).
- signature-replay on `ECRecover.recover`: lower-half `s`, `v` in
  {27,28}, non-zero signer (`util/ECRecover.sol:51-64`); the library
  is digest-agnostic by design and replay protection lives in the
  callers (domain separator + nonce).
- unchecked-call on `SignatureChecker.isValidERC1271SignatureNow`:
  the `staticcall` result is fully checked — success, length, and
  magic value (`util/SignatureChecker.sol:64-74`).

The sweep first produced 110 parse errors over 5 files, from two
subset-parser gaps: adjacent string-literal concatenation
(`"a" "b"`, the Permit2 witness type strings in BatchPayment and
both PaymentSettlement versions) and `virtual` modifier definitions
(`modifier onlyFeeCaller() virtual` in the Celo contracts). Both
fixed narrowly with regression tests; re-sweep errors 110 → 0.

## Manual review verdict

Honestly empty for unprivileged exploitable findings under normal
deployment/configuration assumptions in both repositories. The
strongest candidates were raised and killed or reduced to
deployment-conditional / trusted-role observations:

- **Payer-signature replay V1 → V2 (evm-cpn) — killed by Permit2.**
  The payer typehash and witness are byte-identical between
  PaymentSettlement and PaymentSettlementV2
  (`PaymentSettlement.sol:54-65`, `PaymentSettlementV2.sol:63,99`),
  and no in-repo domain binding separates them; protection rests
  entirely on canonical Permit2 binding the spender address and
  chainId in its domain. With canonical Permit2 there is no replay;
  initializing `permit2_` to a non-canonical contract without
  spender binding would reopen it for an attester registered on
  both. Payee signatures are separately bound (different domain
  names, `PaymentSettlement.sol:43` vs `PaymentSettlementV2.sol:50`).
- **Refund redirection (evm-cpn V2) — killed for amount > 0.** The
  record hash does not bind the original attester/payee/beneficiary
  (`PaymentSettlementV2.sol:794-803`) and the destination signature
  is optional when `requireDestinationRefundSig=false` (`:834,849`),
  but each refund source's signed witness binds destination, amount,
  attester, and that flag itself (`:88,93,705,726`), source totals
  must equal the refund total (`:878`), and cumulative caps bound
  refunds to settlement + fee (`:540-545`). Redirecting needs the
  refund funder's own signature. Residue: a zero-amount refund can
  be called by any registered attester naming itself, emitting an
  event and flipping state to `Refunded` when both caps are zero
  (`:959-961`) — trusted-role griefing/event spoofing, not theft.
- **Cancel attester not signed (evm-cpn V1) — trusted role.** The V1
  cancel typehash omits the attester (`PaymentSettlement.sol:59-60`),
  so any registered attester can submit a payer's cancel signature
  naming itself; economics stay inside the signed bounds (fee
  ≤ maxFee to the signed beneficiary, nonce burned). Fixed in V2
  (`PaymentSettlementV2.sol:68,677`).
- **Batch accounting / reentrancy (evm-cpn) — sound.** Rows sum
  exactly to `totalValue`, pull deltas and per-row/fee/residual
  balance asserts hold (`BatchPayment.sol:294-305,421-425,477-489`),
  partial-debit skipped rows revert; execute/cancel/refund are
  `nonReentrant` everywhere. A token-hook recipient returning tokens
  mid-transfer fails the asserts and reverts the whole batch (nonce
  unburned) — conditional DoS on a recipient the payer signed.
- **Initialize front-running family (stablecoin-evm) —
  deployment-conditional.** Every initializer is permissionless
  behind a one-shot version gate, and the stakes are real:
  `initialize` seizes all roles (`v1/FiatTokenV1.sol:67-104`),
  `initializeV2_1` sends proxy-locked balance to a caller-chosen
  `lostAndFound` (`v2/FiatTokenV2_1.sol:34-45`), `initializeV2_2`
  with an empty/subset list leaves legacy blacklisted accounts
  unmigrated as `_isBlacklisted` switches to the high-bit structure
  (`v2/FiatTokenV2_2.sol:41-65,231-239`), the fee adapter's
  `initializeV1` can point at an attacker token. Killed under normal
  procedure: the upgraders perform upgrade + changeAdmin +
  initialize + sanity + teardown in one `onlyOwner` transaction
  (`v2/upgrader/V2Upgrader.sol:70,92-99` and siblings) and the proxy
  offers atomic `upgradeToAndCall`
  (`upgradeability/AdminUpgradeabilityProxy.sol:121-132`). Residual
  risk is only a fresh deploy initialized in a separate transaction.
- **Native blacklist delegation (stablecoin-evm) — by-design,
  precompile-dependent.** NativeFiatTokenV2_2 wrappers omit from/to
  blacklist checks exactly where the native coin authority sees the
  parties (`v2/NativeFiatTokenV2_2.sol:133-136,193-199,232-235`) and
  keep them where it does not (spender, minter); blocklist state
  itself is delegated to Native Coin Control (`:261-290`). Without
  native-level blocklisting the blacklist would be meaningless for
  direct native transfers anyway. One inconsistency: the
  `blocklist`/`unBlocklist` boolean returns are unchecked (`:286-288`
  vs `INativeCoinControl.sol:32-39`) while every authority return is
  `require`d — if the precompile could fail silently instead of
  reverting, the `Blacklisted` event would be false assurance.
  Low, conditional, and the caller is the trusted blacklister.
- **Signature/replay (stablecoin-evm) — sound.** Domain separator
  binds name, version "2", chainId, and `address(this)`
  (`util/EIP712.sol:38-48`); V2.2 recomputes with the live chainId
  (`v2/FiatTokenV2_2.sol:82-84`); EIP-3009 nonces are marked before
  transfer, cancel needs the authorizer's signature, time windows
  are strict (`v2/EIP3009.sol:143-144,257-267,319-323`). Legacy
  note: V2/V2.1 cached the separator at `initializeV2`, so era
  signatures would replay on a state-copying fork with a new
  chainId — fixed in V2.2, version-conditional.

Further observations, all conditional / trusted-role / by-design:
evm-cpn V2 caches its EIP-712 domain as an immutable (construction
chainId, `PaymentSettlementV2.sol:191,354-356`), so payee/refund
signatures could replay across a fork — V1 recomputes dynamically;
the Create2Factory path bricks a settlement deployed with `deploy()`
alone (owner = factory, `initialize` unreachable) and requires
atomic `deployAndMultiCall`; intent nonces are global with no payer
namespace in all three CPN contracts, uniqueness delegated to
off-chain composition; the Batch fee is paid even when every row is
skipped (documented). Stablecoin: V2.2 `approve`/`permit` drop the
blacklist check but only create allowances whose use stays blocked;
`cancelAuthorization` is blocked while paused; Native pause stops
only the ERC20 wrapper, not chain-level native movement; the Celo
fee adapter's `onlyCeloVm` (`msg.sender == address(0)`) cannot be
forged by a normal account, downscale truncation and ≤2-unit
rounding to the community fund are by-design, and its single
`_debitedValue` state is safe only under VM debit→credit atomicity;
proxy admin separation is strict and admin upgrade is full control
by design, without timelock; upgrader `selfdestruct` teardown
post-Cancun may leave code behind but the spent upgrader is no
longer admin and cannot re-run.

## Not checked

External dependency internals (Permit2, OpenZeppelin), native coin
authority/control precompile semantics, Celo VM debit-credit
atomicity and `address(0)` caller semantics, live deployment
configuration and on-chain state (including which Permit2 the CPN
contracts were initialized with and whether any fresh stablecoin
deploy was initialized non-atomically), compiler storage layout
(assessed append-only from text), `contracts/test/` mocks, deploy
scripts and procedure documents outside the audited trees, and the
7 non-EVM smart-contract repositories plus SOURCE_CODE and web
assets listed in the scope map. No submit was made; any submission
needs the operator's word.
