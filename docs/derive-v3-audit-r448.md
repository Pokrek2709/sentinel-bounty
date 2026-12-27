# Laporan r448 — Audit source Derive v3 (27 Des 2026)

Kata user 18:20 WIB "Audit source Derive v3".
Source terverifikasi explorer + repo publik
lab lokal, tanpa akun/email/submit, tanpa
transaksi mainnet/testnet.

Program diverifikasi ulang di Immunefi resmi
27 Des: live 17 Des, update 23 Des, Primacy
of Rules, Critical $20.000–250.000 (10% dana
terdampak), High $2.000–20.000, Medium $2.000,
Low $1.000, USDC Ethereum, KYC payout, PoC
wajib semua severity (kontrak: fork mainnet;
zk program closed-source: black-box Sepolia),
submit berfee kredit butuh kata user. Scope
30 aset: core VerifiableApp/OnchainActionManager/
WithdrawalOutbox/SpotVault (proxy) + SlowDeposit/
WithdrawFactory + 2 escrow implementation,
LayerZero OFT bridges, DRV 6 chain, stDRV/
DividendsV2/WeeklyDrip. Core closed-source di
repo, verified source dibaca dari Sourcify;
audit Derive/zk privat = known-issue; known
issue terbit: throttle WithdrawalOutbox bisa
dihabiskan cycling funds (27 Nov 2026).

Denominator: implementation core dibaca dari
slot ERC-1967 read-only (VerifiableApp
0x3d35…91cb, OnchainActionManager 0x42fd…a4e5,
WithdrawalOutbox 0xda21…2418, SpotVault
0x5d6d…8245) + SlowDeposit/WithdrawFactory;
9 file own-code 2.598 baris dibaca penuh
manual, hash source konsisten antar-kompilasi
Sourcify. Repo publik derive-bridges: 4 file
EVM OFT/adapter 108 baris dibaca plain-text
(clone terflag execution-risk, tidak
dijalankan/dibangun; program Solana Rust
tidak diaudit ronde ini). Owner keenam core
sama 0x62c0…390f7 (eth_call read-only),
initialize bukan permukaan terbuka. Sweep
26 detektor Solidity × 13 file = 338 invokasi,
3 temuan semua false positive: clearBatchSubmitter
permissionless by-design (deadman stall),
processWithdrawal onlyKeeper, unchecked-call
pada bridge send yang revert bila gagal.

Hipotesis diuji dan terfalsifikasi dari kode/
scope: replay withdrawal (consumed id sha256
seluruh field + digest proof), throttle bypass
partial-pay (floor, charge ceil, FIFO, dust ke
deferred), bucket-config ganti di tengah antrean
(processQueue kunci langsung tetap jalan),
native-ETH recipient jahat (fallback WETH,
gas cap), deposit fee-token (delta vault persis
+ cap int128), escrow clone salt tabrakan
(owner/subaccount/manager dan recipient/chainId
terpisah factory), seed OFT berulang (onlyOwner
+ seeded sekali), submitBatch tanpa proof valid
(publicValues mengikat root/acc/digest/DA,
acc index monoton + acc on-chain), Celestia
head mundur/replay (head strictly advance +
blob-chain tip + umur header ≤2 hari).
Mismatch asset/token di DepositFactory dan
route WithdrawFactory hanya bisa keeper/owner
— peran trusted out-of-scope program.
`submit` actionType ≥10000 masuk admin queue
tanpa cek sender on-chain: keamanan bergantung
zk program memvalidasi sender admin; itu
permukaan black-box Sepolia, bukan kandidat
source ronde ini.

Hasil **0 kandidat** — honestly empty di
permukaan source core+bridge EVM terjangkau,
tanpa ✓: DRV/stDRV/DividendsV2/WeeklyDrip,
adapter chain lain, dan program Solana OFT
belum diaudit; zk program belum diuji
black-box; duplikat privat Immunefi/audit
privat tidak tercek; submit berfee/KYC belum
diputuskan user (tidak ada yang perlu
disubmit). Skor bau tetap 45,5.

Not checked: zk program Sepolia (termasuk
sender admin action), Solana OFT Rust,
DRV/stDRV staking, konfigurasi live bucket/
asset/peer LayerZero, duplikat privat.

Langkah user: tidak ada, kecuali mau uji
black-box zk Sepolia, audit sisa scope, atau
menutup Derive v3 dengan ✓.

Metrik tidak berubah: npm 18/20, Go 14/18,
recall 163/163, FP 12, suite 4.160, crossref
8/8. Doc repo `docs/derive-v3-audit-r448.md`.
