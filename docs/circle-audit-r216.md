# Circle audit — round 216 (Track C, test-only, no submit)

Third Circle slice, on the user word 14 Dec 2026 ("Audit buidl-wallet
Circle"). Program facts verified round 214 and re-checked live this
round: Circle on HackerOne (`hackerone.com/circle-bbp`), free submit,
max $5,000, no automated-tools ban, 17 smart-contract repositories in
scope, `circlefin/buidl-wallet-contracts` listed SMART_CONTRACT
bounty-eligible.

## Slice audited

`buidl-wallet-contracts` at HEAD `33301ec` (remote HEAD verified equal),
`src/**/*.sol` only, 61 files / 9,291 lines: ERC-4337/ERC-6900 modular
smart accounts (CoreAccount, ECDSAAccount, BaseMSCA/UpgradableMSCA/
SingleOwnerMSCA, PluginManager/PluginExecutor/StandardExecutor),
plugins (SingleOwner, weighted/WebAuthn multisig, cold-storage address
book), factories (CREATE2/CREATE3, DeploymentFactory), and the
permissioned SponsorPaymaster. Cloned source read as text only; nothing
from the clone was built, tested, or executed, and no PoC was run. The
one dependency read to settle a candidate was FreshCryptoLib at the
pinned commit `8179e08c` from `package.json`.

Sweep: 22 Solidity detectors × 61 files = 1,342 invocations, 3
findings, all false positives:

- `solidity-unchecked-call` on `BaseMSCA.validateUserOp`
  (`msca/6900/v0.7/account/BaseMSCA.sol:189-193`): the standard
  ERC-4337 `_payPrefund` pattern — EntryPoint-only caller, prefund
  paid to the EntryPoint itself, failure ignored by design because the
  EntryPoint verifies the prefund; validation result does not depend
  on the call success.
- `solidity-access-control` on `BaseWeightedMultisigPlugin.onUninstall`
  (`plugins/v1_0_0/multisig/BaseWeightedMultisigPlugin.sol:112-122`):
  all state is `msg.sender`-keyed, so a direct caller only clears its
  own entry; touching a victim MSCA's entry requires
  `msg.sender == MSCA`, reachable only through owner-gated
  uninstall/execute. Same ERC-6900 pattern in SingleOwner and
  ColdStorage plugins.
- `solidity-rounding` on `WebAuthnLib._encode`
  (`libs/WebAuthnLib.sol:250,267`): the flagged `4*((len+2)/3)` branch
  is the exact padded base64 length and is never called with padding
  in `src/`; the used branch `(4*len+2)/3` is exact ceil(4len/3)
  (43 for the 32-byte challenge). Forked OpenZeppelin Base64.

The sweep first produced 22 parse errors, all in
`SponsorPaymaster.sol:116`: `(address recovered, ECDSA.RecoverError
error,) = ECDSA.tryRecover(...)` — `error` is a contextual keyword in
Solidity and remains a valid identifier, but the subset parser treated
it as reserved in declaration-name and primary positions. Fixed
narrowly (`isDeclName` plus the primary-expression exception) with two
regression tests; re-sweep errors 22 → 0, findings unchanged.

## Manual review verdict

Honestly empty for unprivileged exploitable findings under normal
deployment/configuration assumptions. The strongest candidate was
raised and killed on dependency evidence:

- **Address owner presented as a WebAuthn signer with key (0,0) —
  killed.** `_validateWebauthnSignature`
  (`WeightedWebauthnMultisigPlugin.sol:498-557`) reads `x,y` from
  owner data without checking `credType` (written at
  `BaseWeightedMultisigPlugin.sol:473,480`, never read in `src/`), so
  an address owner's unset public key is (0,0), and `WebAuthnLib.verify`
  (`libs/WebAuthnLib.sol:140-208`) does not itself reject (0,0),
  falling through to FCL even on RIP-7212 chains (`:198-207`). But the
  pinned FCL `ecdsa_verify` gates on `ecAff_isOnCurve`
  (`FCL_ecdsa.sol:46-48`), which explicitly rejects (0,0)
  (`FCL_elliptic.sol:309-311`). No forgery path; the unread `credType`
  is a defense-in-depth observation only.
- **Native-function gating is fully delegated to plugin validation
  (by-design ERC-6900).** `execute`/`executeBatch`/`installPlugin`/
  `uninstallPlugin` (`BaseMSCA.sol:219-273`) and `upgradeToAndCall`
  (`UpgradableMSCA.sol:89-97`, `SingleOwnerMSCA.sol:337-345`, with empty
  `_authorizeUpgrade`) carry only `validateNativeFunction`. An
  `ALWAYS_ALLOW` runtime validation for those selectors would open
  them, but that is exactly the manifest content hash-approved at
  install (`PluginManager.sol:110-113`) and factory-allowlisted at
  creation (`UpgradableMSCAFactory.sol:181-185`); the userOp path
  forbids ALWAYS_ALLOW (`BaseMSCA.sol:384-390`). Conversely a native
  selector with no validation registered is bricked, upgrade included
  — configuration/self-inflicted. SingleOwnerMSCA with owner ≠ 0 is
  stricter (runtime owner/self only, userOp owner signature only).
- **CREATE3 counterfactual squatting needs a trusted caller.** The
  address binds `(factory, salt)` only; `mixedSalt` binds
  namespace/sender/owner (`SingleOwnerMSCAFactory.sol:156`) but not
  implementation/init data. `Create3Factory.deploy` is restricted to
  owner-managed `isCallerAllowed` (`factory/Create3Factory.sol:77-79,
  110-125`), and the only in-repo caller deploys its own creation code.
  A malicious/compromised allowed caller exposing raw-salt deploy
  could squat a funded counterfactual address — inter-caller trust,
  not unprivileged.
- **Initializers locked, factory init atomic.** Implementations call
  `_disableInitializers`/`_disableWalletStorageInitializers`
  (`CoreAccount.sol:68-72`, `ECDSAAccount.sol:57-60`,
  `BaseMSCA.sol:132-137`, `DeploymentFactory.sol:74-76`,
  `SponsorPaymaster.sol:70`); factories initialize inside the proxy
  constructor / creation code with CREATE2 addresses binding owner and
  plugin data, so front-running deploys the identical account.
  Residual: proxies deployed manually outside the official factories,
  and `DeploymentFactory`/`SponsorPaymaster` proxy deployment
  atomicity, are deployment-procedure conditionals not checked
  on-chain.
- **WebAuthn policy observations (by-design).**
  `requireUserVerification` comes from submitter-supplied calldata and
  is only enforced when the submitter sets it (`WebAuthnLib.sol:
  181-186`; User Presence always checked `:175`), so UV cannot be
  forced on-chain. Origin/rpIdHash/topOrigin are not verified
  (documented `WebAuthnLib.sol:98-131`); challenge and type are
  strongly bound in the signed clientDataJSON (`:155-170`).
- **Address book is a guardrail, not a boundary.** Only the extracted
  recipient is allowlisted, not the token target; `transferFrom` does
  not check `from` (`ColdStorageAddressBookPlugin.sol:364-393`,
  `libs/RecipientAddressLib.sol:54-152`); a legitimate/compromised
  owner can add recipients or uninstall. Stale allowlist survives
  uninstall at ≥5,000 recipients and revives on reinstall
  (`:84,127-150`) — documented, surprising.
- **Multisig accounting, paymaster binding, replay: sound.**
  Strictly-increasing owner ids prevent double-counting, threshold 0
  rejected, weights bounded; SponsorPaymaster hash binds all userOp
  fields, gas limits, chainid, `address(this)`, validity window
  (`SponsorPaymaster.sol:172-192`), `tryRecover` error checked before
  signer membership (`:116-119`) so a registered `address(0)` signer
  is not exploitable; ERC-1271 uses EIP-712 replay-safe hashes with
  chain/account domain binding. Revert-vs-failure edges (short
  authenticatorData, short paymasterAndData) are per-op DoS only.

## Not checked

External dependency internals beyond the FCL check above
(OpenZeppelin UUPS/Initializable/SignatureChecker, account-abstraction
EntryPoint/BaseAccount, solady CREATE3, AssociatedLinkedListSetLib,
DLL libraries line-by-line — hook pagination >10 and
`_removeDependencies` depend on them; worst plausible impact is
self-inflicted uninstall DoS), live deployment configuration
(factory allowlists, installed manifests, EntryPoint/PluginManager
immutables, proxy init atomicity), on-chain state, test suites, and
the remaining in-scope repositories (stablecoin-evm, evm-cpn-contracts,
noble-fiattokenfactory, non-EVM repos). No submit was made; any
submission needs the operator's word.
