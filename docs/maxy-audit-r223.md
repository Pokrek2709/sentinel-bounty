# Maxy audit continuation r223 — candidates 2 + 4 PoC-confirmed, bytecode/config verification, API/SDK mapping

Round 223, 2026-12-14, on the user word "Lanjutkan" (06:59 WIB)
after the r219 audit and the r222 PoC round. Candidates 1
(retarget-boundary, Critical latent) and 3 (unnormalised bond,
Medium) were submitted by the user 2026-12-14 06:53–06:54 WIB
(refs `3ef63f89-eb31-4280-8010-714bc575bd1e`,
`a93ffa3b-fe05-4298-a6b5-a4de9b4d14f4`) and are not touched here.
Nothing in this round was submitted. PoC work is local Foundry
only; live reads are read-only (`eth_call`, `eth_getCode`,
`eth_getStorageAt`, public docs, one public `GET /config`).

## Candidate 2 — cross-chain proof replay: confirmed, High claim

One Bitcoin payment can settle identical script+amount intents on
two chains. The outpoint usage registry is per-chain
(`BitcoinTxUsageRegistryV3.sol:64-79` usage key carries no
chain/order binding; `:162-200` records outpoints per chain),
SELL intents carry no identifier
(`BitcoinIntentSettlerUpgradeable.sol:917-924` — identifier only
for BUY), the BUY identifier is checked only at the caller-named
index (`IntentHashing.sol:202-206,225-245`), and the commit lease
is per-chain (`BitcoinIntentIntakeLib.sol:462-468`).

Duplicate intents are reachable in the documented flow, not only
in contract theory: the solver Safe is the same on all EVM chains
and its one BTC custody address "is the address the SDK accepts
as a sell deposit" (maxy.co/docs/system-overview), so the SELL
script is identical across chains; `satAmount` is user-chosen;
up to 3 open sells per wallet are allowed
(maxy.co/docs/sell-btc), so two identical sells on two chains sit
inside the limit. No docs page prohibits cross-chain
script+amount reuse. The docs state the violated invariant
themselves: "Each Bitcoin output settles one order only"
(maxy.co/docs/proof-versus-spv).

PoC (local lab, verified sources unmodified, two independent
settler+verifier+registry deployments, chainTag 1 vs 2; 3 tests):
SELL — 0.1 BTC intent to the same script, 10,000 USDC locked per
chain, one payment output, the identical proof fills both: maker
receives 20,000 USDC, solver receives 0.1 BTC once, bonds return
on both, `consumedOutpointCount = 1` in both registries. BUY —
two 10,000 USDC escrows, one payment tx carrying two identifier
outputs: solver collects both escrows for one 0.1 BTC delivery.
Intra-chain control: a second identical SELL on the same chain
reverts at commit (registry lease) and a filled intent cannot be
filled again — anti-replay works intra-chain and fails
cross-chain.

Severity honest: the Bitcoin payment is real, so this is not the
program's Critical example ("a payment proof accepted without
the Bitcoin payment"); it mirrors the High example of a solver
paid without delivering — the second settlement is paid without a
second delivery. Claimed High (up to $25,000). Maximum extractable
is unquantified (bounded by order caps and locked solver payout).
Not verified: whether the off-chain solver system rejects
duplicate script+amount commits across chains (undocumented;
testing it would need real orders — not done).

## Candidate 4 — free `filler` on `commitBuyEscrow`: confirmed, Low claim

`commitBuyEscrow` accepts a free `filler` parameter
(`BitcoinIntentIntakeLib.sol:364-372`); the bond is taken from
`msg.sender` (`:405-419`) while payout goes to the recorded
filler (`BitcoinIntentSettlerUpgradeable.sol:1007-1018`). Every
other commit path authenticates the filler as `msg.sender`
(`BitcoinIntentIntakeLib.sol:127-131`; native aliases pass
`address(0)`, settler `:553-601`). No relayer/commit-on-behalf
flow is documented; the docs define `designatedFiller` as "The
only solver that may commit" (maxy.co/docs/intent-fields).

PoC (2 tests): 10,000 USDC BUY escrow, designatedFiller = solver,
36-block timeout (the API value in docs). Committing as the
attacker reverts (control); naming the solver in `filler`
succeeds — the solver sends and signs nothing, bond 100 USDC from
the attacker, maker cancel reverts, escrow frozen to the
deadline. After expiry slash: maker receives principal + 50,
attacker self-slashes back 50 — net cost 50 USDC to freeze
10,000 USDC for 36 BTC blocks, commitment recorded under the
solver's name. Second test: on fill, settlement and bond refund
go to the recorded filler, not the bond payer.

Live condition (public `GET /config`, 2026-12-14):
`designatedFiller` is zero on all five chains and the API sends
zero, so current API orders are open to any solver committing as
itself; the free parameter adds solver impersonation there and
defeats the designated-filler guarantee whenever an intent names
one. Severity honest: Low (up to $1,000) — freeze lasts only the
signed window, principal returns, maker is bond-compensated; not
the High freezing example.

Drafts for both candidates (Track C standard v2, 13-point
checklist passed, prose 599/554 words) plus ready-to-paste
`{ summary, details, replyTo }` bodies for
`POST https://openapi.maxy.co/v1/security-reports` and the PoC zip
(clean-extraction rerun 10/10: 5 r222 tests + 5 new) are prepared
outside the repo in `~/workspace/sentinel-bounty/r223-work/`,
waiting on the user word. Nothing submitted.

## Bytecode verification — docs claim confirmed, one count corrected

Read-only `eth_getCode`/`eth_getStorageAt`/`eth_call`, tag
`latest`, 2026-12-14 07:52–08:05 WIB (block numbers not taken —
`eth_blockNumber` outside this round's method list). Explicit
normalisation: strip the 53-byte solc CBOR metadata tail (only
the 32-byte IPFS hash differs between groups; solc 0.8.24) and
account PUSH20 operands per site. All settler implementations
22,155 bytes.

- Robinhood: byte-identical to the Arbitrum implementation
  `0xc3166fad…737f`, hash `0xd9be2e9a…3392fa`, metadata included.
- BNB: matches modulo immutables+metadata — implementation
  `0x11450691…a759`, hash `0x151ea352…859059` (matches the docs
  table). Diff vs Base: 25 ranges / 416 bytes, all inside PUSH20
  operands, exactly 4 linked library addresses at 21 sites
  (IntakeLib ×8, IntentHashing ×8, VerifierFeeLib ×3,
  PricingLib ×2; 25 ranges because the PricingLib address shares
  2 coincidental bytes). All four BNB addresses are the ones the
  docs name (IntakeLib `0xdb5c6f82…44de` also matches the
  `intakeLibrary()` getter). Correction: the docs say "five
  embedded addresses"; four differing addresses were observed.
- Avalanche: identical to BNB, metadata included.
- Verifier: byte-identical on all five chains (23,863 bytes,
  hash `0x579a5789…fab149`) — the docs claim is now verified
  directly, not per docs.
- Settler proxies 799 bytes on all chains, sole diff the
  ProxyAdmin immutable at offset 27. TimelockController,
  ProxyAdmin, and oracle code identical on all five chains;
  registry differs by 9×20 address bytes vs Base. Library
  bytecode itself was not compared.

## Timelock/Safe configuration — docs claim wrong on BNB + Avalanche

`getMinDelay()`: Base/Arbitrum/Robinhood = 172800 (48 hours, as
documented), **BNB = 0, Avalanche = 0** — re-verified with a
single call on a second RPC (BNB publicnode also 0; Base/Arbitrum
controls 0x2a300). The contracts and upgrades-and-roles docs
claim 172800 on all five chains.

The governance Safe is **threshold 1, single owner** on every
chain: Base/Arbitrum/Robinhood sole owner
`0xd731812cbd52dd726a6f46a804642c84c7846663`; BNB/Avalanche sole
owner `0x327c2972d53ee0347a8338061b1fcf889431afdc`. The docs call
it a "Safe multisig" and state "no single key can replace a
contract's code".

Combined: on BNB/Avalanche that one key holds timelock
PROPOSER+CANCELLER, EXECUTOR is open (address 0), ProxyAdmin is
owned by the timelock, and DEFAULT_ADMIN of settler+verifier sits
in the timelock — a settler upgrade or verifier admin action can
be scheduled and executed with no delay at all. On the other
three chains it is still one key, held back 48 hours. The solver
Safe `0x36E6B9FC…837dA7` is a genuine 2-of-3 on all chains.

Everything else matches the docs on all chains: EIP-1967
impl/admin slots match the docs table, `ProxyAdmin.owner()` =
timelock, settler DEFAULT_ADMIN = timelock, GOVERN+PAUSER = gov
Safe, verifier DEFAULT_ADMIN = timelock, FEE_ADMIN = gov Safe,
treasury = gov Safe, `feeRateBps = 0`, `minConfirmations = 1`,
settler not paused, `bondShareBps = 5000` with no pending change.

This is recorded as a new configuration candidate (docs-vs-live
governance discrepancy). No draft was prepared this round; whether
to report it, and at what severity, is the user's decision.
Whether delay-0/1-of-1 is intentional and who holds the Safe key
is not verified.

## Allowlist (as far as getters allow)

Settler allowlist mappings are not enumerable; probed candidates
were native plus the verifier's enumerable
`getAcceptedPaymentAssets()`, with symbol/decimals read on-chain:

- Base: native, USDC 6, USDT 6, WBTC 8, cbBTC 8, MORPHO 18,
  USDe 18 — all settlement+bond+fee true.
- Arbitrum: native, USDC 6, USD₮0 6, WBTC 8 — all true.
- Robinhood: native, USDG 6 — true.
- BNB: native true/true; USDC/USDT/FDUSD/USDe (all 18 decimals)
  settlement true, bond false.
- Avalanche: native true/true; USDC 6, USDt 6 settlement true,
  bond false.

Candidate-3 relevance: the 6-decimal-settlement + native-bond
condition is also live on Robinhood (USDG 6) and Avalanche
(USDC 6); on BNB the stablecoins are 18-decimal so a native bond
is unit-comparable, and the only probed bond-allowed asset is
native.

## API/SDK surface mapping (documentation only, no active testing)

Base `https://openapi.maxy.co/v1` (legacy `api.maxy.co` sunsets
2027-02-23). Groups: chain/token, quote (60-second quotes, batch
≤20, SSE stream with 10-minute browser ticket), orders (create,
submit, signature/cancel/refund/deposit/claim/bridge/steps, 7
swap routes), status (by id, by txHash, events/stream, watch),
webhooks (≤5 per key, public HTTPS 443/8443 only, HMAC-SHA256,
replay), account/keys (rotate/revoke/origins, limits, usage,
statements with anti-formula-injection), public no-key system
routes (`/health`, `/system/*`, `/openapi.json`,
`/checkout/verify`, `/feedback`, `/security-reports`,
`/sandbox/keys`), sandbox test keys, hosted checkout
`buy.maxy.co` with HMAC-signed links. Extra documented surface
under `/v1/x/*` (orders/auth/views/loans, btc, EVM/Solana RPC
proxy, Solana/LI.FI gateway) has no stated scope status.

Auth: bearer key header, hash-only server-side, four kinds
(secret/publishable × live/test); secret = all scopes,
publishable = `read/quote/place` origin-bound (docs themselves
note a server can spoof origin — value is rate limiting only);
quotes placeable only by the requesting account; orders still
need a wallet signature (EIP-712 intent/witness+permit, Solana
quote); idempotency keys; documented rate limits (600/min live,
120 test/IP, price 10×, ≤10 streams, $100 new-key cap). No API
nonce, per-request signature, or key expiry beyond revoke and
30-day idle test-key revocation.

SDKs: `maxy-labs` TypeScript on npm (alias `@maxy-labs/sdk`,
v1.1.25 in docs, MIT), Python on PyPI, `@maxy-labs/loans`, React
partner-kit hooks, CLI `npx -p maxy-labs maxy`. The SDK never
holds a key; the signer comes from the caller; the CLI stores a
local wallet (Keychain / scrypt+AES-256-GCM). Pre-signing local
checks: compiled-in addresses/domain, published solver list,
intent hash vs `hashIntent`, on-chain nonce, deposit/price
bounds, local BTC script decode, escrow simulation.

Web2 class mapping (hypotheses from documentation, not findings;
facts vs inference separated in the working notes): strongest
plausible — `idor-access-control` (the program's own Medium
example is "leaking another partner's orders or keys"; docs
distinguish account-bound routes from `/orders/{id}`, `/status`,
`/explorer`, whose binding is unstated — but ids are 32-byte
hashes, so the impact bar is non-public data or action, not
status), `business-logic-funds` (quote→order fee/recipient/cap/
decimals; on-chain settler bounds part of the impact),
`race-condition` (idempotency, cancel-vs-commit, revoke "within a
minute"), `auth-session` in API form (scope/origin/ticket/
checkout-link; `/v1/x/auth` sign-in ambiguous). `ssrf` (webhooks)
and `xss` (checkout) surfaces exist with ambiguous scope.
`info-disclosure` rides on IDOR. `injection` weak,
`file-upload-path` not relevant, `rate-limit-abuse` well
documented and volume DoS out of scope.

Open prerequisites: the program docs state API+SDK in scope,
server/RPC/proxy/third-party/social-engineering/volume-DoS out,
"good-faith research that leaves other users' funds untouched is
welcome", keyless submit. Not stated: explicit safe harbor,
automated/AI tool rules, permission or limits for active API
testing (sandbox as test target? live API with own key? account
count?), `/x/*`/checkout/app/CLI boundaries, webhook-SSRF status,
KYC/duplicate/SLA. No testnet — live-funds evidence means
mainnet. Under our Web2 checklist the pre-flight fails on
safe-harbor + automated-tools; active hunting needs an explicit
user risk decision, ideally written scope clarification from Maxy
first. Recommendation recorded: Hookdeck remains the healthier
first Web2 target after its blackout ends 2026-12-15 22:00 WIB
(written permission, clear enroll, strong safe harbor, no funds);
Maxy API second, sandbox first.

Solana program: immutable escrow-holding program with its own
Bitcoin node; outside this method (EVM/Solidity detectors plus
Web2 foundation — no Anchor/Rust detector, corpus, or harness).
Not audited.

## Not checked

Off-chain solver duplicate-commit rejection (candidate 2);
library/registry/oracle bytecode vs source; settler allowlist
beyond probed candidates (enumeration needs `eth_getLogs`,
outside this round's methods); verifier fee assets seen but no
longer accepted; role holders beyond probed accounts
(AccessControl non-enumerable — "only gov Safe proposer" is
verified for probed accounts, not exhaustive); pending timelock
operations; block numbers for the live reads; Safe key holder
identity and whether delay-0/1-of-1 is intentional; Solana
program; active API/SDK testing (documentation mapping only);
internal OpenZeppelin.
