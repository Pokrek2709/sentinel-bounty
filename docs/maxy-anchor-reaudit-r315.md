# r315 — Maxy Anchor/Solana reaudit mendalam (18 Dec 2026)

User: "Lanjut reaudit" 18 Dec 2026 00:01 WIB. Local/read-only:
no submit, email, login, transaction, scanner, X, live HTTP API
testing (keputusan risiko API live belum ada — permukaan itu
tidak disentuh), no modal. Detector sweep 0 invocations, stated
honestly: there is no Anchor program source to sweep, and the
client text was reviewed manually (execution-risk pattern of
r292–r303: no target code run). Recall/FP/suite unchanged, no
detector touched.

## Duplicate fence (12 submitted, 14 Dec 2026)

Boundary retarget Critical, bond Medium, cross-chain replay
High, commitBuyEscrow free-filler Low, governance timelock/Safe
Medium, 5 SDK findings (sell floor, one-leg-as-two-legs,
BTC→SOL raw-tx handover, Python repr leak, deposit allowlist),
Solana not-immutable Medium + Squads 1-of-1 follow-up. Nothing
below re-claims any of these; mechanisms that collapse into
them are named as duplicates at the r237 pre-draft gate.

## Coverage denominator (r308)

Anchor: SDK `maxy-labs` 1.1.25 local `ts-src` (r230-work,
tarball integrity pinned r230) + r231/r232 program pins,
recorded 2026-12-18, matrix hash `2c84f3b8d03e…`, CLI exit 0.
Denominator 32 cells = 4 in-scope assets × 8 domains
(access-control, account-validation, accounting-binding,
replay, config-pins, input-validation, dos-griefing,
info-disclosure). Tested-negative 16, tested-positive 0,
unreachable 16, pending 0, missing 0. Excluded with reasons:
Maxy HTTP API live (risk decision pending), EVM
settler/verifier (not this round), Solana governance authority
(already submitted r231/r232).

- `btc_intents` `97CyZ9qdv7tec4LBM9d459mWLcZDv5CDcEH7Pw15QBHN`
  and `btc_spv` `AVna5sHdDYF5uhS8KK7muNxCFe92nveopbHrfuq8Q12o`:
  all 16 cells unreachable. No program source or IDL exists
  locally, IDL PDA accounts were nonexistent at r232, and a
  public web search this round found no published source/IDL.
  Anchor-internal constraints (seeds/owner/signer/has_one in
  the program) remain unverified — unreachable is recorded,
  not read as clean.
- SDK solanaV2 client (`btcToSolCore.ts` 683,
  `fillBuilder.ts` 389, `solToBtc.ts` 893, `settlerPins.ts` 33)
  and SDK swap/API Solana (`swap/solana.ts` 256,
  `swap/solanaPins.ts`, `api/solana.ts` 691,
  `api/solanaCodec.ts` 109): all 16 cells tested-negative by
  manual text review with evidence pins per cell in the
  matrix record (`r315-work/coverage-r315.json`, workspace).

Honestly-empty is claimable only in the r308 sense: whole
denominator accounted, no positive cell, unreachable cells
stay on the record. It is empty over the client-visible
instruction surface, not proof the programs are clean.

## Surface checklist (r286) + actor map (r285) + ledger (r287)

Surfaces: Anchor programs (source absent), SDK client,
gateway/MM-built transactions the wallet signs, gateway
/config, MM answers, BTC payment plan, API order route
(code read only, never called), deploy/upgrade authority
(excluded, submitted), docs claims (submitted). Actors:
user wallet (maker in BTC→SOL, taker in SOL→BTC), market
maker (fills escrow / opens offer, fee-pays user txs, holds
raw BTC payment before broadcast), gateway (config + offer
reads), settler programs (escrow + SPV proof), Squads 1-of-1
authority (submitted), RPC nodes (offer reads at confirmed).
Ledger patterns applied: config-vs-claim governance (already
submitted on Solana) and SDK-as-richest-surface (r230) — this
round re-read the SDK Solana slice first for that reason.

## Chain-dig (r283): three weirdest functions

1. `settlerIxRefusal` append/seal + init_payment_tx
   (`btcToSolCore.ts`): append/seal bind only the payment
   account identity (`samePayment(accounts[1])`); chunk bytes,
   payer position, `attempt_id`, `expected_sats`,
   `expected_script_hash`, `total_len` are not matched to the
   order, and `stageAndLock` passes no sats/script expectation
   (only makerNonce + intentId, both checked). Chain: a
   malicious MM stages garbage/wrong-script payment data, user
   signs stage+lock, settle proof fails, escrow refunds to
   the MM, user BTC already with the MM. Break point: the MM
   already holds the raw BTC payment and can simply not
   settle — exactly the submitted r230 High (BTC→SOL raw-tx
   handover, no on-chain escrow read). Duplicate class,
   killed at pre-draft; no new candidate. The 8 r231
   client-validation candidates were re-checked against the
   text and all still hold as stated (unbound config/escrow
   positions, signer/writable flags and duplication unchecked,
   open decimals/script-hash unchecked, minimum-length data,
   `takerSourceToken` override unused, classic Token program
   hardcoded in fill while ATA derives from the asset's
   program) — each needs program constraints to become a
   finding, which are unreachable.
2. `settlerAsset` (`api/solana.ts:164`) takes mint/decimals/
   token program from gateway /config without the SDK pin
   table (r231 candidate 8). Chain dug: a lying config names
   a fake mint/decimals; the quote signature binds mint +
   raw amount (SPL) or lamports (native); `prepareLocalFill`
   then requires the on-chain offer's mint, token program,
   decimals, is_native, amount and sats to match exactly, so
   a config lie that the MM's real offer does not repeat is
   refused before signing, and a lie the offer does repeat
   means the MM opened that offer itself. No user-fund path
   found. Tested-negative. Contrast `swap/solana.ts`, which
   does pin (`checkSettlerAsset`, SOL/USDC/USDT only) before
   both order directions; `solanaAsset` by-mint returns an
   unpinned config asset but both create-order paths pin-check
   it, previews move nothing.
3. `gatewayPost` (`solToBtc.ts:483`) signs an authorization
   over the config's own profile fields, not the pins.
   Chain dug: no caller exists in the SDK source (exported
   helper only), the message binds path, body hash, wallet,
   nonce and 240 s expiry, and fills never use it
   (`v2Profile` pin-checks before building). Observation,
   not a candidate.

Further negatives: `userTxRefusal` refuses lookup tables,
user-as-fee-payer, non-allowlisted programs, System transfers
from the user, non-transfer System instructions, unexpected
compute-budget and foreign memos; open binds maker, side,
nonce, offer PDA, recipient, mint, amount, sats and own ATA;
cancel binds maker/offer/recipient; lock binds payer/offer/
single payment account. `prepareLocalFill` binds offer
owner/discriminator/length, maker, id, side, asset tuple,
amount, sats and Open state, and refuses (never falls back
to a gateway-built fill) on mismatch or invisibility.
`submitDeposit` requires the signed bytes to equal a freshly
built deposit apart from the single wallet signature, with
the landed-fill exception (`isOrderFill`) bound to program,
discriminator, taker, recipient, script hash and offer.
`taker_nonce` is always 0 at both callers; fill PDA seeds
`[offer]` make one fill per offer regardless, intent id
still unique per offer. `signAndSend` checks
signed-same-message only on the signTransaction path, not
signAndSendTransaction — the wallet is the user's own, no
third-party path. `createBtcToSolOrder` calls `buildOpen`
without a signer, so the open request goes unsigned (code
comment: MM still accepts); the open still needs the user's
on-chain signature to land, worst case is MM fee/rent
griefing on unfilled offers, documented in code (NEW-89).

Observation (POE asserted, not a candidate): offer expiry is
never decoded or enforced client-side — `decodeOfferAccount`
reads state at offset 291 of a ≥301-byte account and no
expiry field, `fillSolToBtcOffer` ignores `quote.expires_at`,
and `api/solana.ts` carries `offerExpiresAt` without ever
checking it. Whether an expired-but-Open offer can be filled
and how long escrow then locks depends on program logic that
is unreachable here; recorded so a future source/IDL round
checks it first.

## Gates

Receipt r299 / falsifier r300 / POE r310: not invoked, nothing
reached claim stage, nothing called confirmed; the expiry
observation stays at POE asserted. Pre-draft r237 +
duplicate-check: applied to every mechanism above; the
strongest (stage-data binding) is a duplicate of the
submitted r230 High, the rest are negatives or unreachable.

## Verdict

Honestly empty for new submittable findings over the
accounted denominator: 16 tested-negative client cells, 16
unreachable program cells, 0 positive. The Anchor-deep
remainder is exactly the unreachable half — program source/
IDL publication (or a verified-build route) is the unlock,
plus the offer-expiry question above. HTTP API live remains
parked behind the user's explicit risk decision. No
candidate, draft, or submit.
