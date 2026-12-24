# Laporan r430 — Audit source Creek (24 Des 2026)

Kata user 10:14 WIB, lanjut terparkir 10:29 WIB.
Review manual lab lokal clone creek-finance/core
HEAD bc7b41a: 76 file Move own-code non-test
non-vendor, 9.140 baris (130 file/23.126 baris
termasuk vendor+test). Sentinel belum punya
detektor Sui Move, jadi review manual 3 irisan,
bukan sweep. Tanpa wallet/hunting/submit.

Triase vs audit internal terbit (0 Critical /
12 High / 7 Medium / 4 Low / 3 Info): kelas
known-issue tidak diulang. Kandidat baru lolos
gerbang r237: **2**, keduanya verdict
source-proven, runtime-unconfirmed (config
deployment beta + duplikat privat email belum
terverifikasi; PoC testnet butuh wallet user).

1. **Harga GR basi di-refresh siapa pun, Medium.**
`x_oracle.move:462-467` confirm jalur GR memakai
cache `gr_computed_value_u64` dan menstempel feed
dengan `now`, tanpa cek umur
`gr_indicator_last_updated` (field ada :27,
tidak pernah dibaca di jalur confirm). Primary
rule GR dummy 0 selalu fresh
(`gr_rule/rule.move:15-22`). PTB tanpa cap:
price_update_request<COIN_GR> →
set_price_as_primary → confirm, diulang tiap
blok, menjaga harga GR lama tampak fresh
selamanya bila keeper indikator berhenti —
mengalahkan cek staleness downstream, GR
overvalued sebagai collateral borrow GUSD.
Syarat config: gr_coin_type ter-set, cache >0,
tanpa secondary rule GR (dummy 0 tak pernah
match secondary). Bukan duplikat manual_rule
(nilai tak dipilih penyerang), exact-second
(mekanisme ini justru memenuhinya), atau delta
indikator (indikator tak diubah).

2. **Borrow tanpa accrue market dulu, Medium
kondisional.** `borrow.move:162-201` satu-satunya
jalur tambah utang yang tidak accrue market
dulu (repay/liquidate/withdraw accrue):
init_debt + accrue obligation terhadap index
basi, max/health dari utang basi, increase_debt,
baru handle_borrow→mint_gusd accrue market
(`market.move:351`) sehingga index melompat.
Accrual berikutnya menagih bunga periode idle
retroaktif atas principal baru; posisi dekat max
langsung tidak sehat dan bisa dilikuidasi pihak
ketiga. Beda dari known borrow_limit pre-accrual
(limit global sheet; ini index+health
per-obligation). Turun Low bila keeper accrue
rutin; naik di market testnet sepi.

Di bawah gerbang: accrual permissionless tiap
detik memangkas bunga via floor index (Low
kondisional rate/gas), deposit collateral tanpa
key mem-poison set tipe korban sehingga
likuidasi bergantung feed dust (Low kondisional
kadens feed), deposit_swap_cap router first-fill
tanpa auth (SwapCap hanya diterbitkan owner
swap_pool, jadi bukan unprivileged), mul_div
u128/u256 abort semu, registry decimals
first-write permanen, legacy oracle rule tak
ditegakkan, price_feed_match div-zero/overflow.

Denominator 8 grup: 2 tested source (protocol/
oracle/staking/rewards/libs/coins/query manual),
6 unreachable tanpa wallet/kata hunting (live
testnet swap/stake/borrow/liquidation, config
oracle+keeper deployment, status fix temuan
terbit di beta, duplikat privat, judging/payout,
frontend). Bukan honestly-empty, tanpa ✓ —
submit butuh PoC/tx hash testnet + wallet user
+ kata submit; plafon Medium 500 USDC.

Metrik tidak berubah: recall 154/154, FP 12,
suite 4.151, crossref 8/8, curriculum 8/8.
Doc repo `docs/creek-audit-r430.md`.
