# Circle audit — round 214 (Track C, test-only, no submit)

Program: Circle on HackerOne (`hackerone.com/circle-bbp`), verified live
14 Dec 2026. HackerOne charges the program, not the researcher — submit
is free. Policy read in full: no automated-tools ban, safe harbor,
signal requirement 1.0 (trial reports below it), severity bands
$150–$400 / $400–$800 / $800–$3,000 / $3,000–$5,000 (max $5,000).
Smart-contract scope is 17 `circlefin/*` repositories; three were added
7 Dec 2026 (`fee-orchestrator-contracts`, `seizure-registry-contracts`,
`hyperevm-circle-contracts`).

Candidates eliminated this round: Paxos on Cantina (deposit $20),
Aztec Network on Cantina ($50,000 max; deposit status not verifiable
from public pages, so not confirmed free), plus the round-195
eliminations (Plasma One $30, Exactly $50, Rain $5 + Web2 scope,
Metric Immunefi-only) and the standing exclusions (SKALE automated-
tools ban, Immunefi credits, Uniswap on hold, Beanstalk paused).

## Slice audited

Five repositories, `src/**/*.sol` only, 108 files / 14,883 lines, at
HEAD: fee-orchestrator `aaffb067`, seizure-registry `602cdb2e`,
hyperevm `ffcc9788`, evm-xreserve `12236a2b`, evm-gateway `c21d2d2e`.
Cloned source failed the execution-risk check, so the audit was
text-only: detector sweep over source text plus full manual reading.
Nothing from the clones was built, tested, or executed; no PoC was run.

Sweep: 22 Solidity detectors × 108 files = 2,376 invocations (bundled
records per repo for the index-consuming detectors), 3 findings, all
false positives:

- `solidity-tx-origin` on `TokenMessengerWithFees._checkDenylist`
  (fee-orchestrator): `msg.sender == tx.origin` only skips a denylist
  check for a direct EOA caller; it grants no privilege, funds are
  pulled from `msg.sender`, and contract callers are checked against
  both denylists. FP by design; the claimed downstream `tx.origin`
  screening in TokenMessengerV2 is outside `src/` and unverified.
- `solidity-access-control` ×2 on `evm-xreserve/src/examples/USDCx.sol`
  `mint`/`burn`: illustrative example (explicitly not production),
  mint is attester-signature-gated with nonce replay protection, burn
  only burns the caller's own balance. FP.

The sweep also found a detector bug: both oracle detectors
(`solidity-oracle-zero-answer`, `solidity-oracle-staleness-underflow`)
crashed on 24 module files — `resolveCall` falls back to same-file
functions in other contracts, which have no summary in the current
contract's analysis. Fixed round 214 (callee treated as unknown call)
with regression tests; sweep errors 48 → 0, findings unchanged.

## Manual review verdict

Honestly empty for unprivileged exploitable findings under normal
deployment assumptions. Strongest observations, all conditional or
trusted-role:

- `SeizureRegistry.initialize` is `external reinitializer(2)` with no
  `onlyOwner`/`onlyProxy`; NatSpec states the constraint is
  procedural (atomic `upgradeToAndCall`). A non-atomic upgrade or a
  fresh proxy pointed straight at the implementation would let anyone
  set all four roles. Submit-grade only with evidence the deployment
  flow is non-atomic.
- `CctpExtension` (hyperevm) never calls `_disableInitializers`; the
  implementation itself can be initialized by anyone. Proxy unaffected
  if initialization is atomic; only funds sent to the implementation
  address are exposed.
- Gateway batch accounting credits positive entries in full while
  underfunded debits are partially applied (net-zero checked on
  nominal values) — a trusted batch signer could create unbacked
  available balance; invariant not enforced on-chain.
- Revoked delegates/contract signers remain valid for new burn
  intents (`_wasEverAuthorizedForBalance`); revocation is not an
  on-chain kill switch, execution still needs the operator burn
  signer. Denylist does not gate withdrawals (possible escape hatch).
- xReserve withdrawal forwarding passes attested calldata to the
  token messengers without binding the forwarded value to the minted
  amount, with unlimited allowances outstanding; exploitation needs
  the attestation signer to copy user calldata without off-chain
  amount validation (not checked).
- Fee-orchestrator signed quotes are reusable until expiry (nonce
  pinned to 0, no consumption marking); FORWARD quotes do not bind
  amount/recipient/payer. Economic impact depends on off-chain
  pricing intent; no direct theft.

## Not checked

External dependencies (OpenZeppelin, CCTP TokenMessenger/Message-
Transmitter, FiatToken), deployment scripts and proxy upgrade
procedures, off-chain signer/API validation, on-chain state, test
suites, and the remaining 12 in-scope repositories (stablecoin-evm,
evm-cctp-contracts, buidl-wallet, sponsored-cctp-extension, and the
non-EVM repos). No submit was made; any submission needs the
operator's word.
