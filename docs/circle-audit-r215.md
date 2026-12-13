# Circle audit — round 215 (Track C, test-only, no submit)

Second Circle slice, on the user word 14 Dec 2026 ("Audit slice Circle
lain"). Program facts verified round 214 and re-checked against public
scope listings this round: Circle on HackerOne
(`hackerone.com/circle-bbp`), free submit, max $5,000, no
automated-tools ban, 17 smart-contract repositories in scope.

## Slice audited

Two repositories, `src/**/*.sol` only, 46 files / 6,837 lines, at HEAD
evm-cctp-contracts `a92a2b4e` (38 files / 5,541 lines) and
sponsored-cctp-extension-contracts `58409ea8` (8 files / 1,296 lines).
These are the CCTP core (MessageTransmitter/TokenMessenger/TokenMinter
v1+v2) and the sponsored EIP-3009 deposit extension — the largest
remaining unprivileged surface; stablecoin-evm was deprioritized
(FiatToken V2_1 already audited honestly empty as CDCETH/CDCBTC) and
buidl-wallet-contracts (89 files) left for its own round. Cloned
source is read as text only; nothing from the clones was built, tested,
or executed, and no PoC was run.

Sweep: 22 Solidity detectors × 46 files = 1,012 invocations, 0 errors,
7 findings, all false positives:

- `solidity-access-control` ×3 on `MessageTransmitter.sol`
  `sendMessage` / `sendMessageWithCaller` / `receiveMessage`:
  permissionless by design. Sending only emits `MessageSent` with the
  sender bound to `msg.sender` (`:115`) and a monotonic nonce
  (`:114`); receiving is attestation-gated
  (`_verifyAttestationSignatures` `:255`, exactly `signatureThreshold`
  65-byte signatures from active attesters in strictly ascending order,
  `roles/Attestable.sol:227-258`), destination-domain and
  destination-caller checked (`:263-275`), and the (sourceDomain,
  nonce) pair is marked used before the handler callback (`:283-286`
  before `:291-295`), closing replay/reentrancy on the same nonce.
- `solidity-access-control` + `solidity-unchecked-call` on
  `examples/CCTPHookWrapper.sol`: illustrative example; `relay` is
  `_checkOwner()`-gated (`:104`) and `_executeHook` returns the call
  success flag to its caller (`:154-159`) instead of ignoring it.
- `solidity-access-control` on `roles/Ownable2Step.sol`
  `acceptOwnership`: guarded by `pendingOwner() == sender`
  (`:77-84`).
- `solidity-tx-origin` on `roles/v2/Denylistable.sol`
  `notDenylistedCallers`: `tx.origin` is only an additional denylist
  screening check alongside `msg.sender` (`:87-93`); it grants no
  privilege. Same FP class as round 214.

## Manual review verdict

Honestly empty for unprivileged exploitable findings under normal
deployment assumptions. Strongest observations, all conditional or
trusted-role:

- **Initializer front-running is deployment-conditional, and the
  round-214 pattern does not repeat unmitigated here.**
  `MessageTransmitterV2.initialize` (`v2/MessageTransmitterV2.sol:91`)
  and `TokenMessengerV2.initialize` (`v2/TokenMessengerV2.sol:109`)
  are `external initializer` without a caller check, and
  `CctpExtensionV2.initialize` likewise
  (`sponsored-cctp-extension-contracts/src/CctpExtensionV2.sol:162`).
  But every implementation constructor calls `_disableInitializers()`
  (`MessageTransmitterV2.sol:75`, `TokenMessengerV2.sol:93`,
  `CctpExtensionV2.sol:48-50`), so the implementations themselves are
  locked — unlike the round-214 `CctpExtension` observation. The only
  residual risk is a proxy deployed without atomic initialization
  data; `AdminUpgradableProxy` supports constructor `_data`
  (`proxy/AdminUpgradableProxy.sol:64-75`). Submit-grade only with
  evidence a live deployment skipped atomic initialization, which was
  not checked on-chain this round.
- **Attesters are the full root of trust.** The attestation digest is
  `keccak256(_message)` with no contract/chain domain separator
  (`roles/Attestable.sol:240`); replay across deployments needs the
  same localDomain, version, and attester set, since the message
  itself binds destination domain/version/nonce/sender/recipient/body.
  In v2 the attester/relay fills nonce, `feeExecuted`,
  `expirationBlock`, and `finalityThresholdExecuted`; the contracts
  enforce `fee < amount`, `fee <= maxFee`
  (`v2/TokenMessengerV2.sol:470-471`), expiry (`:461-465`), and
  finality floors (`:286-289`, `v2/MessageTransmitterV2.sol:224`),
  but not `finalityThresholdExecuted >= minFinalityThreshold` from
  the burn message, and v2 nonce uniqueness is global and
  attester-asserted (`v2/BaseMessageTransmitter.sol:57-58`).
  Compromised attester = arbitrary mint, v1 and v2. Trusted role.
- **Sponsored extension intent binding is sound.** The EIP-3009 auth
  nonce is derived from payer, amount, validity window, and the full
  deposit parameters (`CctpExtensionV2.sol:299-310`, `:373-384`), so
  a copied authorization can only execute the signed burn to the
  signed recipient; `receiveWithAuthorization` pays the extension
  itself, consumed-nonce and insufficient-balance entries are skipped
  idempotently (`:328-338`), and amounts must divide exactly
  (`:256-260`, `:433-441`). Residuals are trusted-role or by-design:
  unlimited token approvals to TokenMessenger/TokenMessengerWithFees
  (`:187-191`), reusable fee quotes with nonce 0 (same observation as
  round 214), quote decoding delegated to the external FeeManager
  (`:424-431`), and owner-only UUPS upgrade (`:224`) with renounce
  disabled (`:212-215`).
- **Deposit/mint gating holds.** `depositForBurn` pulls only from
  `msg.sender` (v1 `TokenMessenger.sol:443-450`; v2
  `v2/BaseTokenMessenger.sol:314-318`), burn is
  `onlyLocalTokenMessenger + onlyWithinBurnLimit`
  (`TokenMinter.sol:111-119`), mint only via the local messenger and
  the registered remote messenger (v1 `TokenMessenger.sol:320-321`;
  v2 `v2/TokenMessengerV2.sol:253-254`). Denylist screening applies on
  the source deposit side only, not mint/receive — partial by design.
  `Create2Factory` deploy/multicall is `onlyOwner` and atomic
  (`v2/Create2Factory.sol:41-66`), closing initialize front-running
  for factory-deployed contracts.
- **Self-inflicted edges, documented in NatSpec:** bytes32
  recipient/caller values with nonzero high bytes truncate on
  `toAddress` (`messages/v2/AddressUtils.sol:35-41`); v1
  `sendMessage` does not forbid `destinationDomain == localDomain`
  (v2 does, `v2/MessageTransmitterV2.sol:150`) but no local remote
  messenger is registered, so no mint path exists. V1 pauser/rescuer
  default to `address(0)` until the owner sets them
  (`roles/Pausable.sol:80-88`, `roles/Rescuable.sol:70-79`) — an
  incident-response gap if forgotten, not an attacker path.

## Not checked

External dependencies (OpenZeppelin, the EIP-3009 token, FeeManager /
TokenMessengerWithFees internals beyond their interfaces), deployment
scripts and whether live proxies were initialized atomically, on-chain
state and role holders, off-chain attester/relay services, test
suites, and the remaining in-scope repositories (stablecoin-evm,
buidl-wallet-contracts, evm-cpn-contracts, noble-fiattokenfactory,
and the non-EVM repos). No submit was made; any submission needs the
operator's word.
