# Maxy Solana verification r232 (2026-12-14)

Read-only retry of the three r231 reads that timed out.
`getAccountInfo` / `getSignaturesForAddress` / `getTransaction`
on `https://api.mainnet-beta.solana.com` only; no transactions,
no live Maxy API calls besides the report submit below, no
funds. Kill switch `active: false` at round start. Evidence in
`r232-work/` (workspace sentinel-bounty): `solana-reads.json`,
`authority-evidence.json`, `read_solana.py`,
`identify_authority.py`.

## Reads completed (14 Dec 2026, ~14:13 UTC)

- `btc_spv` program `AVna5sHdDYF5uhS8KK7muNxCFe92nveopbHrfuq8Q12o`
  (slot 481438645): owner upgradeable loader. Programdata
  `HtJmFodiPKgfXwY4sMZfQY2bTRuB7S63gYvScseF9mzi` (slot
  481438744): deploy slot 452530826, authority option 1,
  upgrade authority
  `uzQY6w3CUEbRtZaaCUqMRMExAGmg5qL6L15nzC4JUNR` — the same
  authority as `btc_intents`, re-read at slot 481438618
  (deploy slot 452531334, option 1, same authority). Neither
  program is immutable.
- Authority account (slot 481438772): owner System program,
  650240 lamports, empty data, off-curve address. Not a plain
  keypair: it derives as the Squads v4 vault PDA, seeds
  `["multisig", Dxj4vHSFo8FrBRgXMxYCVSrPPxCjckgaR9bjreSKy9St,
  "vault", 0]`, program
  `SQDS4ep65T869zMMBKyuUq6aD6EgTu8psMjkvj52pCf`, bump 255
  (derivation reproduced locally; history tx
  `3sJYkGQZZ1x6CMDFNgion4a6txtHfC6chHWo3qiNpPwTHrxH2BsavKCzffxdaAZBNqZq7XLzM9Woa4QvSZooc73b`,
  slot 452568620, involves the Squads program and both Maxy
  programs).
- Multisig `Dxj4vHSFo8FrBRgXMxYCVSrPPxCjckgaR9bjreSKy9St`
  (slot 481439177): threshold 1, time_lock 0, one member
  `C4CVLiBLmRSJZQRibHr4kPCZCdp81Zn4bgroQtnYRNNV` permissions
  7, config authority unset, transaction_index 6. Effective
  single-key control with no delay, against the docs claim of
  three multisigs and no single key
  (`https://maxy.co/docs/upgrades-and-roles`).
- IDL PDA accounts `48VGVf4hMWDqW4ePH5urrAKkjJXockNgb4x7r9rjzwU3`
  (slot 481438809) and `213J3L71Y3GnqfHMcFKi3C2RcnAdc7J9yRcxSCXzUkLg`
  (slot 481438837): both nonexistent. No on-chain IDL.

## Submit

Material new evidence over r231 (second program not immutable;
authority proven 1-of-1), so a follow-up report went in,
stated as a follow-up to `ff4b9da2-0e85-4cbe-abe3-bb1dfd94ca66`:
Medium claim, 530 words prose, banned phrases 0 hits,
checklist 13/13, POST
`https://openapi.maxy.co/v1/security-reports` HTTP 201,
reference `c587636b-ea16-4f17-9772-61776190f281`. Draft, body,
receipt in `r232-work/`.

## Not checked

The other two documented multisigs (no addresses published);
who holds the member key; escrow balances; program instruction
logic (no IDL/source). Scope-completeness: deployed bytecode
vs source not compared (no source); no test files; read-only
reads above with slots; off-chain boundary = Maxy API/gateway,
not touched.
