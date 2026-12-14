# Maxy Solana recon r231 (2026-12-14)

Recon only, local + read-only. No transactions, no live Maxy API calls, no
funds touched. This is not a full Anchor audit: no program source or IDL was
available to this round, so on-chain constraint checks (seeds/owner/signer in
the program) remain unverified.

## Programs (pinned in SDK 1.1.25)

- `btc_intents`: `97CyZ9qdv7tec4LBM9d459mWLcZDv5CDcEH7Pw15QBHN`
  (`settlerPins.ts:11`, duplicated `btcToSolCore.ts:115`)
- `btc_spv`: `AVna5sHdDYF5uhS8KK7muNxCFe92nveopbHrfuq8Q12o`
  (`settlerPins.ts:12`, duplicated `btcToSolCore.ts:116`)

Profile pins: chain `solana:mainnet`, domain tag `SOLMAIN1`; gateway config
must match every pin, and fills are built from the pins, not the config.

## Instruction surface visible from the SDK

The SDK builds only two settler instructions plus ATA creation:

- `fill_native_offer_v2` (disc `6d1f59f9edaeaf90`) and `fill_spl_offer_v2`
  (disc `675553fc78598ef2`), 80-byte data:
  `disc || taker_nonce u64-LE || taker_asset_recipient || sha256(btc script)`.
  Accounts in order: taker (signer/writable), fee_payer = taker,
  `protocol_config_v2` PDA, `recovery_guard_v2` PDA (writable),
  `asset_config_v2` PDA, `spv_config` PDA (btc_spv), `header_ring` PDA
  (btc_spv), `offer_v2` PDA (writable), `escrow_v2` PDA (writable), then SPL
  extras (`escrow_token_v2`, taker token account, mint, Token program),
  `fill_v2` PDA (writable), System program.
- `create_associated_token_account_idempotent` as a separate setup tx.

Nine further instructions are built by the gateway/market maker and only
partially validated before the user signs (`btcToSolCore.ts:120-140,173-271`):
`initialize_maker_sequence_v2`, `open_native/spl_offer_v2`,
`cancel_unfilled_native/spl_offer_v2`, `lock_payment_v2` (btc_intents), and
`initialize/append/seal_payment_tx_v2` (btc_spv), each bound to a step by
(program, discriminator). No settle/claim/refund/prove/header-submit/config
instruction is visible from the client.

PDA seeds: `offer-v2` [maker, maker_nonce], `maker-sequence-v2` [maker],
`protocol-config-v2` [], `recovery-guard-v2` [btc_spv, domain tag],
`asset-v2` [mint] (System program id as native sentinel), `escrow-v2` /
`escrow-token-v2` / `fill-v2` [offer], btc_spv `config` [], `header-ring` [].

State decoded by the SDK: `offer_v2` (owner + discriminator + length checked,
fields at fixed offsets, fully matched against the quote),
`maker_sequence_v2` next-nonce, taker ATA mint/owner.

## Documentation claim

https://maxy.co/docs/upgrades-and-roles (read 2026-12-14):

> "The Solana settlement program cannot be changed. Its upgrade authority has
> been revoked, which makes the deployed code immutable: the code that was
> reviewed is the code that runs. The remaining governance roles are held by
> three multisigs, so no single key can change a setting."

https://maxy.co/docs/contracts lists the settlement program as
"No: immutable | The upgrade authority is revoked."

## On-chain verification — completed in part, discrepancy submitted

Read-only `getAccountInfo` on `https://api.mainnet-beta.solana.com`,
14 Dec 2026, context slots 481339693 / 481340315:

- `btc_intents` `97CyZ9qdv7tec4LBM9d459mWLcZDv5CDcEH7Pw15QBHN`:
  owner `BPFLoaderUpgradeab1e111111111111111111111111`
  (upgradeable loader). Programdata
  `DQqiESPYXTh6tgXtu5Thqfesfg4fjsXzYt61TzoLRJcT`, deploy slot
  452531334, upgrade authority **present**:
  `uzQY6w3CUEbRtZaaCUqMRMExAGmg5qL6L15nzC4JUNR`. This contradicts
  the revoked-authority / immutable docs claim above.
- `btc_spv` programdata
  `HtJmFodiPKgfXwY4sMZfQY2bTRuB7S63gYvScseF9mzi`: not read —
  attempts 14 Dec 2026 09:03 and 09:08 UTC both timed out
  (recorded in r231-work/solana-reads.json). Authority unknown.
- Authority account `uzQY6w3CUEbRtZaaCUqMRMExAGmg5qL6L15nzC4JUNR`
  type/owners: not read (same stalled pass), so no single-key
  claim is made. Docs name no Solana multisig addresses; the
  three-multisig claim stays unverified.
- IDL PDA accounts `48VGVf4hMWDqW4ePH5urrAKkjJXockNgb4x7r9rjzwU3`
  (btc_intents) and `213J3L71Y3GnqfHMcFKi3C2RcnAdc7J9yRcxSCXzUkLg`
  (btc_spv): not read; no public IDL found.

Submitted 14 Dec 2026 as a Medium governance discrepancy
(Track C v2 draft, 595 words prose, banned phrases 0 hits,
checklist 13/13 with PoC-rerun caveat: fresh reads timed out,
values pinned from the completed reads above) via POST
`https://openapi.maxy.co/v1/security-reports`, HTTP 201,
reference `ff4b9da2-0e85-4cbe-abe3-bb1dfd94ca66`. Draft and
receipt in `r231-work/` (workspace sentinel-bounty).

## Candidates (all unconfirmed, client-side validation gaps)

Whether any of these is exploitable depends on the program's Anchor
constraints, which are not visible without the IDL/source:

1. Gateway-built open/cancel/lock/init instructions: several account
   positions (config/escrow/sequence positions) are not bound to their PDAs
   by the SDK validator, and extra accounts are unrestricted.
2. Signer/writable flags and instruction count/duplication are not validated.
3. `append/seal_payment_tx_v2`: only the payment account identity is bound;
   chunk data and payer position are unchecked.
4. The payment account is never derived from intent/attempt; attempt_id,
   expected_sats, script hash and total_len in init data are not matched to
   the order.
5. Open data: decimals and maker BTC script hash unchecked; cancel/lock
   offer binding is conditional on the caller supplying the maker nonce.
6. Minimum-length (not exact) instruction data; trailing bytes free.
7. `fillBuilder` takes the program profile as a parameter (pins live in
   callers); `takerSourceToken` override unchecked (no caller uses it);
   Token program hardcoded classic while the ATA derives from a variable
   token program (current pinned assets are all classic).
8. API path takes asset mint/decimals/token program from gateway config
   without the app-side pin list; mitigated by matching against the on-chain
   offer before filling.

## Verdict

Surface mapped; docs immutable claim contradicted on-chain for
`btc_intents` (authority set, slot 452531334 deploy) and submitted
Medium, ref `ff4b9da2-0e85-4cbe-abe3-bb1dfd94ca66`. Still open:
`btc_spv` authority, authority account type, multisig addresses, IDL
retrieval, and the eight client-validation candidates below.
