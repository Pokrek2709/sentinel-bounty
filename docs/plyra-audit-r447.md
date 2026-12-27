# Laporan r447 — Audit source Plyra (27 Des 2026)

Kata user 17:54 WIB "Audit source Plyra".
Clone+sweep source publik lab lokal, tanpa
akun/email/submit, tanpa sentuh mainnet.

Program diverifikasi ulang di Immunefi resmi
27 Des: Critical flat $1.000 saja (Primacy of
Rules, hanya impact terdaftar), USDC Avalanche,
PoC runnable wajib (vault: DeployLocal anvil
fee 0, timelock min 1 hari; bug yang butuh fee
>0 tidak eligible), KYC Stripe Identity sebelum
payout, fee kredit Immunefi untuk submit butuh
kata user. Scope: PortfolioSeal terdeploy
Avalanche + 5 file vault belum terdeploy di
commit 40d69402835026df50ef90aa95c92cd2aed10d41
(ForgeVaultV2, ForgeFactoryV2+Deployer,
WaterfallDistributor, MeridianMath,
IPortfolioSealLike). Known issue: Hexens
PLYRA1-3 + PLYRA1-10 acknowledged; dua temuan
vault 21 Des sudah fix di commit scope.

Denominator: 5 file scope 1.475 baris dibaca
penuh manual + PortfolioSeal repo 235 baris
sebagai konteks seal (total 6 file/1.710 baris),
TRUST.md di commit scope. Sweep detektor
Sentinel 26 detektor Solidity × 6 file = 156
invokasi, 25 temuan, semua false positive:
access-control pada fungsi permissionless
by-design (deposit/withdraw/claimYield milik
sendiri, collectFees ke treasury tetap,
realizeLoss sesudah timelock, submitReport
bertanda tangan publisher), weak-randomness
pada hitung hari block.timestamp, parallel-array
pada array tetap [3]. Lab: forge build scope
sukses; ForgeVaultV2BountyTest 2/2 PASS.
Suite penuh repo tidak dijalankan sampai
selesai (fuzz 10.000 run, dihentikan).

Hipotesis diuji dan terfalsifikasi dari kode:
share-inflation deposit (Open saja, NAV=supply,
donasi tidak dihitung), exit-window sybil
(fraksi per holder sama, share tak bisa
ditransfer), yield delta-0 menghanguskan kupon
(butuh supply >1e18 unit, di luar kapasitas
realistis), equity kosong mengunci residual
(draw butuh NAV equity; last-share membawa
writtenDown/yieldUnsettled keluar), replay
report (EIP-712 verifying contract + period
berurutan + digest cancel), seal/confirm
(publisher/institution key + hash seluruh
field + seq terbaru), tapeKey tabrakan salt
(terdokumentasi TRUST.md, hanya publisher),
originator/guardian melampaui peran (draw
dibatasi cover tiap tranche, veto hanya
pending loss ber-id, return dibatasi
gatheredLoss). Audit Hexens 13 temuan dicek:
11 fixed, 2 acknowledged di atas; tidak ada
kandidat yang mengulang known issue.

Hasil **0 kandidat** — honestly empty di
permukaan source terjangkau, tanpa ✓: source/
bytecode PortfolioSeal terdeploy tidak
dicocokkan ke Snowtrace ronde ini, dan submit
Immunefi berfee/KYC belum diputuskan user
(tidak ada yang perlu disubmit). Skor bau
tetap 40,5.

Not checked: kesesuaian bytecode/source
PortfolioSeal terdeploy, duplikat privat
Immunefi, perilaku token issuer (pause/block
terdokumentasi), suite fuzz penuh repo.

Langkah user: tidak ada, kecuali mau menutup
Plyra dengan ✓ atau membuka target berikut.

Metrik tidak berubah: npm 18/20, Go 14/18,
recall 163/163, FP 12, suite 4.160, crossref
8/8. Doc repo `docs/plyra-audit-r447.md`.
