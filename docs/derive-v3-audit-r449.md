# Laporan r449 — Audit sisa scope Derive v3 (27 Des 2026)

Kata user 20:25 WIB "Audit sisa scope Derive v3".
Source terverifikasi Sourcify/explorer + repo
publik lab lokal plain-read, read-only RPC,
tanpa akun/email/submit, tanpa transaksi
mainnet/testnet.

Sisa scope r448 dienumerasi dari Immunefi
resmi (30 aset): DRV 6 chain, stDRV/
DividendsV2/WeeklyDrip, hub OFT 6 aset +
adapter Base/HyperEVM/Flare, Solana OFT
program + 2 store, zk program Sepolia.
Aturan resmi: black-box zk di Sepolia
diizinkan tanpa DoS, PoC wajib, mainnet
testing diskualifikasi, audit privat =
known-issue, known issue terbit hanya
throttle WithdrawalOutbox.

Denominator: DividendsV2 525 baris,
StakedDeriveToken 559, WeeklyDrip 127,
Derive (DRV Ethereum) 15, DeriveL2 14
(hash identik OP/Arbitrum/Base), DeriveL2M
Robinhood 22 (oneTimeMint onlyOwner sekali)
— 6 file unik 1.262 baris dibaca penuh.
Hub OFTToken8/18/6/9Seeded + adapter Base
source hash identik file repo yang diaudit
r448; adapter Flare terverifikasi explorer
pola TokenOFTAdapter sama. DRV HyperEVM +
adapter HYPE HyperEVM: implementation slot
terbaca, source tidak ada di Sourcify —
tidak diklaim diaudit. Solana OFT Rust
1.585 baris plain-read (clone terflag
execution-risk, tidak dijalankan): pola
LayerZero OFT standar, send burn/lock
signer sendiri, lz_receive peer+clear
endpoint+dest dari pesan, set config/peer/
withdraw fee has_one admin, overflow-checks
true. Sweep 26 detektor × 6 file = 156
invokasi, 10 temuan semua false positive:
poke keeper-gated require, fungsi user
self-scoped/approval-gated, unchecked
transfer DRV ERC20 OpenZeppelin yang revert
bila gagal dengan saldo backing cukup.

Hipotesis terfalsifikasi: curi dividen via
alokasi sesaat (_updateUser meng-update
acc sebelum alokasi dicatat), siklus idle
multi-pekan (distribusi ter-cap
currentDistribution, akselerasi ke allocator
lama bukan pencurian), totalAllocation 0
(pending tertahan ke siklus berikut, tidak
hilang), harvest token terhapus (sisa acc
tetap bisa diklaim), fee-token pending
(delta saldo), convert mint-sebelum-bayar
(revert atomik, nonReentrant, DRV tanpa
fee), callback usage jahat (guard transient
memblokir reentry allocate/deallocate),
redeem/vesting (rasio ≤100%, entry milik
pemanggil), whitelist stDRV (DividendsV2
whitelisted live, WeeklyDrip tidak perlu),
WeeklyDrip poke ganda (nextDrip maju +
keeper saja, rate live 100.000 DRV/minggu,
nextDrip 30 Des 07:00 WIB selaras siklus
DividendsV2 mulai 23 Des, tidak paused),
mint DRV L2 berulang (initialize sekali,
oneTimeMint onlyOwner+flag), adapter/hub
seed (r448). Konfigurasi live: 1 token
distribusi = stDRV, totalAllocation
2,086e26.

zk Sepolia: programVKey testnet =
mainnet (0x00bc…855b, eth_call read-only
27 Des), jadi testnet menjalankan program
produksi dan temuan eligible. Sender
terikat di leaf admin action
(OnchainActionManager), jadi validasi
sender admin ada di zk program closed-
source. Uji aktif submit admin action
sender tak sah berhenti di gerbang: butuh
Sepolia ETH dari faucet (akun/captcha =
langkah user, modal testnet), format
payload admin tidak publik, dan action
sampah berisiko men-stall batch testnet
orang lain (larangan DoS program). Log
AdminActionQueued historis tidak terbaca
RPC publik (pruned/403) — tidak diklaim.

Hasil **0 kandidat** — honestly empty di
sisa permukaan source terjangkau, tanpa ✓:
zk black-box aktif belum diuji (gerbang
faucet di atas), source DRV/adapter
HyperEVM belum terverifikasi, duplikat
privat Immunefi/audit privat tidak tercek,
submit berfee/KYC belum diputuskan user
(tidak ada yang perlu disubmit). Skor bau
tetap 45,5.

Not checked: zk program aktif Sepolia
(sender admin), source HyperEVM,
konfigurasi peer/bucket LayerZero live
selain staking, duplikat privat.

Langkah user: sediakan Sepolia ETH ke
wallet uji agent bila mau uji zk aktif,
atau tutup Derive v3 dengan ✓.

Metrik tidak berubah: npm 18/20, Go 14/18,
recall 163/163, FP 12, suite 4.160, crossref
8/8. Doc repo `docs/derive-v3-audit-r449.md`.
