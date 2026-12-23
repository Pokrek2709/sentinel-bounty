# Laporan r420 — Audit Goldfish (GGBR) (23 Des 2026)

Kata user 14:08 WIB. Program CertiK Hunt terverifikasi resmi
(hunt.certik.com/explore/goldfish): reward USDT di Ethereum
denominasi USD, maks $250.000 menurut listing; target scope
& exclusions, PoC guidance, dan severity rewards terkunci
Vanguard — sign in untuk cek akses Vanguard. Tanpa
akun/aplikasi, tanpa hunting live/transaksi/submit/email.

Audit source publik terverifikasi Sourcify (exact/match)
kontrak Ethereum yang terhubung on-chain (read-only
eth_call/eth_getStorageAt): token proxy
0x7e2ac793f3E692f388e66c7DC28F739d13B0B71A → implementasi
GoldfishToken 0x35FEF16fea897DD6CA2E28041dbfb8D56e2978D6
(315 baris own-code); minterContract → factory proxy
0xeed4c1ab31bbb95f53c66dcf40c58880f6f070a6 → implementasi
GoldfishTokenFactory 0x628f7b07b93c3669318378aad1daa1c5a9d906d2
(434 baris); redemptionContract → proxy
0x7856001e687694212697d67e810b0e05e0d4a046 → implementasi
Redemption 0x1bc1370b0347d51a52e66c5279cece365f5b7359
(597 baris); kycRegistry → proxy
0x3e807e417d59a32f0ee97325a7676b4e8d9ef48e → implementasi
KYCRegistry 0x664e28b4aab85e0f962736815d64e442462d0e37
(117 baris). Repo GitHub publik resmi tidak ditemukan;
source on-chain terverifikasi adalah permukaan publiknya.

Hasil: 79 file .sol (termasuk OpenZeppelin vendored),
sweep 25 detektor Solidity **1.975 invokasi, 13 finding,
semua false positive** setelah triase: access-control 1
(`GoldfishToken.burn(address,uint256)` ter-gate
`msg.sender == minterContract`, detektor tidak mengenal
gate alamat), unchecked-call 12 (library OpenZeppelin
Address memeriksa return di verifyCallResult). Review
manual penuh 1.463 baris own-code (token/factory/
redemption/KYC). Kandidat lolos gerbang r237: **0**.

Observasi bawah gerbang, semua kelas sentralisasi/
dikenal: admin dapat upgrade/mint via factory/burn
alamat mana pun/freeze/blacklist/forceTransfer (CertiK
7 Apr 2026: 16 finding, 2 acknowledged termasuk
centralization; Cyfrin 10 Okt 2025: 1 medium + 5 low
resolved, centralization di luar scope); factory
issueTokens tanpa cek cadangan on-chain, hanya role
MINT_OPERATOR; maxSupply awal 1 miliar vs pemasaran
25 juta, diubah SUPPLY_MANAGER. Tidak ada jalur
unprivileged: mint/burn ter-gate minterContract,
burnFrom dinonaktifkan, _update memeriksa frozen/
blacklist spender+from+to dan pause, redemption
request KYC+lock transferFrom, complete/reject admin
nonReentrant dengan status machine, emergencyWithdraw
hanya surplus di atas totalGGBRLocked.

Duplikat publik: dua audit terbit (CertiK 16 finding
12 resolved/2 mitigated multisig/2 acknowledged;
Cyfrin 6 finding resolved) — observasi di atas cocok
kelas acknowledged/centralization, gugur duplicate-check.

Denominator 8 grup: 5 tested-negative (token, factory,
redemption, KYC registry, proxy/upgrade wiring), 3
unreachable (scope Vanguard terkunci, front-end app
dalam scope whitepaper tanpa source publik, duplikat
privat). Verdict: honestly empty level source permukaan
publik terjangkau; program keseluruhan belum ✓ karena
scope resmi tidak terlihat tanpa Vanguard.

Metrik tidak berubah: recall 154/154, FP 12, suite 4.151,
crossref 8/8, curriculum 8/8. Doc repo
`docs/goldfish-audit-r420.md`.
