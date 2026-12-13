# Maxy audit — round 219 (Track C, no submit)

Audit round, on the user word 14 Des 2026 06:15 WIB ("sambil
membangun kemampuan web2, kita juga melakukan audit maxy"), run in
parallel with the Web2-capability round (r220). Program verified
live at `https://maxy.co/docs/audits-and-bug-bounty` and
`https://maxy.co/docs/contracts`: in scope the settlers, the
verifier, the Solana program, the HTTP API and the SDK; rewards in
USDC, Critical up to $100,000 (theft or permanent freezing of user
funds in a settler or the verifier; a payment proof accepted
without the Bitcoin payment), High up to $25,000 (temporary
freezing; a solver paid without delivering; an escrow taken outside
its four exits), Medium up to $5,000, Low up to $1,000; reports to
`POST /security-reports`, no key, no deposit/fee/enroll/KYC named;
independent audits stated as under way. No explicit safe-harbor
promise; good-faith research that leaves other users' funds
untouched is welcomed. This round touched no live contract beyond
read-only `eth_call` getters, sent no transaction, and submitted
nothing.

## Slice audited

Sourcify-verified sources at the official addresses (docs
Contracts page), Base as the reference chain:

- Settler implementation `0x3f6034368dba100918774ee2d7e40ffcb87ba74f`
  (proxy `0xeC5a05b28dd848F628e19CB26Df32f053e64ab86`), Sourcify
  `match` (creation and runtime), verified 2026-08-18. The
  Arbitrum implementation
  `0xc3166fad4df7c7213cb52771cb1a9ffc096a737f` source set is
  byte-identical to Base's (`diff -rq` clean); docs state Robinhood
  Chain runs the Arbitrum implementation byte for byte and
  BNB/Avalanche run the same code apart from five embedded
  addresses and metadata.
- Bitcoin verifier `0x8dFED41f68b3749a06a0A9451E6d1701A9C75F9f`,
  Sourcify `exact_match`, verified 2026-07-28; docs state the
  verifier bytecode is identical on all five chains.
- The two components the settler reads, also Sourcify
  `exact_match` on Base: usage registry
  `0x868b12bC380fB3Eb746E1fb429409D13d7F0a533` and intent oracle
  `0x6D6eE8f009Dc835c4174E14A65e44E53261fDF32`. The program page
  names "the settlers, the verifier" and does not name these two
  separately; they were audited as part of the settler system and
  that scope reading is recorded here rather than assumed.

Own-code files swept and read in full: 18 files / 5,933 lines
(settler 11 files incl. intake/pricing/hashing/fee libraries,
verifier 2, registry 3, oracle 2). OpenZeppelin dependencies were
bundle context only. Sweep: 22 Solidity detectors, 396
invocations, 0 errors, 27 findings (21 access-control, 2
unchecked-call, 1 reentrancy, 1 cross-function-reentrancy, 1
oracle-staleness-underflow, 1 oracle-dependence), every one a
false positive or a pointer into the manual candidates below:
permissionless-by-design entries whose payouts go to parties locked
in the commitment (cancel/fill/slash/refund), EIP-1271 staticcall
with success/length/magic checks (`BitcoinIntentIntakeLib.sol:643`,
`BitcoinIntentSettlerUpgradeable.sol:998`), rebate paid after the
balance decrement (`BitcoinVerifier.sol:963` before the call at
`:965`, all paying entries `nonReentrant`), writer-gated registry
entries (`_requireReservedLease`, `BitcoinTxUsageRegistryV3.sol:420`),
and a Chainlink sequencer check that is correct where configured
(`AssetBoundIntentOracle.sol:192`). The staleness-underflow flag is
real code shape (`BitcoinVerifier.sol:1438` subtracts `updatedAt`
without a future check) but only reachable on the paid-fee path,
which is live at fee rate 0 with an admin-set feed; conditional
low, not a standalone candidate.

## Manual review verdict

**Not honestly empty.** Four candidates survive manual review, none
PoC-confirmed this round, so no draft was prepared and nothing was
submitted. In impact order:

### 1. First retarget boundary after the checkpoint seed has no difficulty check (Critical mechanism, live window closed on all five chains)

`updateHeader` (`BitcoinVerifier.sol:421`) refuses a retarget
boundary only when `_hasRetargetHistory(height)` — a stored header
at `height - 2016` (`:742`). The checkpoint seed stores exactly one
header (`seedCheckpoint`, `:619`). At the first boundary `B1` after
a non-boundary seed, `B1 - 2016` was never stored, so the boundary
falls through to `_validateRegularHeader` (`:762`), which checks
`nBits == previousNBits` only for non-boundary heights and, for a
boundary without history, checks nothing about `nBits` at all.
`_validateBasicHeader` (`:747`) verifies proof of work only against
the header's own claimed `nBits`, and `_calculateTarget` (`:672`)
returns `type(uint256).max` for exponent > 32. An attacker racing
the honest relayer at `B1` can therefore append a trivial-PoW
header with an arbitrary Merkle root, then further trivial headers
(each must repeat the planted `nBits`), putting recovery beyond
`MAX_REORG_DEPTH = 7` (`:85`). With `minConfirmations = 1` live, a
fabricated payment in the forged block verifies
(`_verifyTransactionWithOutputCore`, `:1327`) and the settler
releases escrow against a Bitcoin payment that never happened —
the program's Critical example verbatim. The same hole is reachable
through `validateAndUpdateHeaders`/`updateHeaders` and a
`submitReorg` fork crossing `B1` while it is within depth 7.
Attack cost is EVM gas only; the constraint is timing — headers
append strictly sequentially (`_enforceAppendHeight`, `:1829`), so
the attacker must win the race to append `B1` itself.

Live state, read-only `eth_call` 14 Des 2026 (public RPCs): every
chain is already past its `B1` with the genuine Bitcoin header
stored, cross-checked against mempool.space block hashes.

| Chain | Seed height | B1 | Latest height | B1 header genuine |
| --- | --- | --- | --- | --- |
| Base | 957,907 | 959,616 | 980,050 | yes |
| Arbitrum | 964,011 | 965,664 | 980,050 | yes |
| Robinhood Chain | 963,890 | 965,664 | 980,051 | yes |
| BNB Chain | 957,907 | 959,616 | 980,051 | yes |
| Avalanche | 957,907 | 959,616 | 980,051 | yes |

`minConfirmations = 1` and `checkpointSeeded = true` on all five.
So the flaw is not exploitable on any current deployment; it
reopens for the first ~2,016 blocks of any future chain deployment
seeded off-boundary, which is exactly how all five current chains
were seeded. Honest severity: Critical-class mechanism, currently
latent. A local PoC (seed off-boundary, forge the boundary header,
verify a fabricated payment) is the next step before any draft;
the fix is one line of policy — require `nBits == previousNBits`
at a boundary without history, or seed only on a boundary / seed
the epoch-start header too.

### 2. One Bitcoin payment can settle the same script+amount intent on two chains (High, conditional on duplicate live intents)

Anti-replay is per-chain: `registry.consumeAndFill` records the
outpoint in that chain's registry only
(`BitcoinIntentSettlerUpgradeable.sol:932`), and the usage key
carries no chain or order binding
(`BitcoinTxUsageRegistryV3.sol:64`). SELL proofs bind only
`satAmount` + `scriptPubKey` + timing — the identifier output is
validated for BUY only (`BitcoinIntentSettlerUpgradeable.sol:917`).
BUY does bind an identifier `0x6a21 ‖ chainTag ‖ intentHash`
(`IntentHashing.sol:202`), but nothing stops one Bitcoin
transaction from carrying two identifier outputs, one per chain,
beside one payment output; `validateIdentifierOutput` checks only
the index the caller names. So identical script+amount intents
committed on two chains (a maker listing the same SELL on two
chains, or the same BUY escrow open on two chains) can both be
filled by a single Bitcoin payment, collecting settlement twice.
Same-chain duplicates are blocked by the registry lease; the docs
pages read this round (audits/bug-bounty, contracts, contract
architecture, bitcoin-verification) state no prohibition on reusing
a script+amount across chains. Conditional on duplicate live
intents with overlapping windows, which the API/solver flow may or
may not ever produce; needs a local two-instance PoC and a check of
whether the API prevents duplicate listings before severity is
claimed above High.

### 3. Bond amount is not normalised to the bond token (Medium, live allowlist confirms the condition)

`bondAmount = settlementAmount * bondBps / 10_000`
(`BitcoinIntentIntakeLib.sol:562`) is computed in settlement-asset
smallest units (`PricingLib.sol:204` scales by the asset's
decimals) and then collected in whatever allowed bond token the
filler picks, unit for unit (`_collectBondValue`, `:591`), with no
decimal or price conversion. The maker's signature binds `bondBps`
but not the bond token. Live reads: USDC (6 decimals) is an allowed
settlement asset and native is an allowed bond token on Base and
Arbitrum, both settlers unpaused. A $10,000 USDC settlement at the
documented default 1% bond therefore posts a bond of 10^8 wei —
economically zero. The filler can commit, never deliver, and the
maker's escrow stays locked until the Bitcoin deadline with
slash compensation of the same negligible amount
(`_splitSlashedBond`, `BitcoinIntentSettlerUpgradeable.sol:1053`).
Principal returns, so this is temporary freezing without the
signed-for compensation: Medium on the program's band. The plain
`commitIntent` path forces bond token = asset and is safe; the
open paths are `commitIntentWithBond`, `commitIntentWithPermit2`
and `commitBuyEscrow`.

### 4. `commitBuyEscrow` takes a free `filler` parameter (Low–Medium, design-conditional)

`effectiveFiller = filler == 0 ? msg.sender : filler`
(`BitcoinIntentIntakeLib.sol:364`); the designated-filler check
runs against `effectiveFiller`, the bond is pulled from
`msg.sender`, and payout goes to the recorded filler. Anyone can
commit a maker's escrow in the designated filler's name without
that filler's consent, starting the deadline clock and removing
the maker's cancel, at a cost of the bond (half recoverable by
self-slashing after expiry at the default 50% split). This may be
intended relayer flow, but unlike the signature/native commit
paths nothing authenticates the filler. Temporary freezing, no
direct theft.

Killed on inspection: the registry generation race (an old lease
stays `Reserved` in its own slot and `slash(oldGeneration)` still
succeeds after replacement — `_requireReservedLease` checks the
lease's own generation field, not currency), the verifier-fee
fee-on-transfer path (conditional on an FoT fee asset being
configured; fee rate is live 0 and no such asset was verified),
registry pause not covering `consumeAndFill`/`slash` (in-flight
leases finishing under pause is consistent with the settler's
pause design), and the 1-confirmation reorg exposure (documented
policy, confirmations scale with order size in the docs).

Verified safe, guards named: escrow intake exact balance-delta
checks (`_pullExact`, `BitcoinIntentIntakeLib.sol:607`), EIP-712
domain binding chain and settler, per-maker nonce consumption,
Permit2 witness binding the intent hash, constructor
`_disableInitializers` with a validated one-shot `initialize`
starting paused, `nonReentrant` on every state-changing entry with
state written before payout, pause covering only open/commit so
cancel/fill/slash/refund can never be trapped (docs claim
verified), Merkle/header canonicality checks, and writer-only
registry mutation with timelocked writer activation.

## Not checked

- Solana program, HTTP API, SDK — in program scope, outside this
  method and round.
- OpenZeppelin dependency internals (bundle context only, taken as
  standard).
- BNB/Avalanche settler bytecode beyond the docs' same-code claim
  and the verifier reads above; Robinhood settler implementation
  beyond the docs' byte-for-byte claim.
- Whether the API/solver flow can produce duplicate script+amount
  intents across chains (candidate 2's precondition), and the full
  live allowlist/fee-asset configuration beyond the Base/Arbitrum
  reads recorded.
- Timelock, governance Safe and solver Safe internals; privileged
  roles were read as configuration, not audited.
- No PoC was run this round; no draft, form or zip exists.

## Scope-completeness checklist

- **Deployed bytecode vs source** — not compared by rebuild;
  sources are Sourcify-verified (`match`/`exact_match`, creation
  and runtime) at the official addresses, and the Arbitrum
  settler source set is byte-identical to Base's.
- **Test files swept** — 0; the verified source bundles contain no
  test or mock files.
- **Read-only on-chain reads** — verifier `latestHeight`,
  `minConfirmations`, `checkpointSeeded`, `blockHeaders` /
  `blockDifficultyBits` at seed/B1/latest heights on all five
  chains (values in candidate 1's table), settler `paused`,
  `settlementAssetAllowed(USDC)`, `bondTokenAllowed(USDC/native)`
  on Base and Arbitrum; public RPCs (publicnode; Robinhood public
  RPC), `eth_call` only, no transaction and no state-changing
  simulation.
- **Off-chain boundary** — API, SDK, solver operations, relayer
  and governance left out; the audit covers the EVM contracts the
  docs name, plus the registry/oracle components the settler
  reads.
